//! Shared hardened archive extraction engine with cumulative size/entry/ratio
//! budgets, no-symlink/traversal checks, and case-insensitive collision guards.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};

#[cfg(feature = "archive-gzip")]
use flate2::read::GzDecoder;
use tar::Archive;
use vaelget_core::{CoreError, Outcome, validate_relative_path};
use vaelget_manifest::ArchiveFormat;
#[cfg(feature = "archive-xz")]
use xz2::read::XzDecoder;
#[cfg(feature = "archive-zip")]
use zip::ZipArchive;

use crate::safety::{
    OverwrittenFileBackup, atomic_write_bytes, resolve_contained_file,
    validate_and_resolve_symlink_target, write_ephemeral_symlink,
};
use crate::{write_install_bytes, write_install_symlink};

/// Maximum single extracted file size (256 MiB).
pub const MAX_EXTRACTED_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum cumulative extracted bytes across all archive extractions in one install (2 GiB).
pub const MAX_TOTAL_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum cumulative archive entries across one install.
pub const MAX_ARCHIVE_ENTRIES: usize = 65_536;

/// Shared cumulative budget across chained nested archive extractions.
#[derive(Clone, Debug)]
pub struct ExtractionBudget {
    /// Remaining byte budget.
    pub remaining_bytes: u64,
    /// Remaining entry count budget.
    pub remaining_entries: usize,
}

impl Default for ExtractionBudget {
    fn default() -> Self {
        Self {
            remaining_bytes: MAX_TOTAL_EXTRACTED_BYTES,
            remaining_entries: MAX_ARCHIVE_ENTRIES,
        }
    }
}

/// Extracted regular file record returned when extracting into a persistent root.
#[derive(Clone, Debug)]
pub struct ExtractedFileRecord {
    /// Absolute path written.
    pub abs_path: PathBuf,
    /// SHA-256 hex digest of written bytes.
    pub sha256: String,
    /// Optional backup if an existing file was overwritten.
    pub backup: Option<OverwrittenFileBackup>,
    /// Whether identical pre-existing bytes were reused instead of written.
    pub shared: bool,
}

/// Materialized relative symlink record returned when extracting into a persistent root.
#[derive(Clone, Debug)]
pub struct ExtractedSymlinkRecord {
    /// Absolute symlink path written.
    pub abs_path: PathBuf,
    /// Relative symlink target stored in the link.
    pub target: String,
    /// Optional backup if an existing regular file was overwritten.
    pub file_backup: Option<OverwrittenFileBackup>,
    /// Optional backup if an existing symlink was overwritten `(path, prev_target)`.
    pub symlink_backup: Option<(PathBuf, String)>,
    /// Whether an identical pre-existing symlink was reused instead of written.
    pub shared: bool,
}

/// Sink abstraction so extraction works identically for staging/tmp AND journaled persistent roots.
pub trait ExtractionSink {
    /// Writes one extracted regular file `rel_path` with `bytes` and `executable` bit.
    fn write_entry(&mut self, rel_path: &Path, bytes: &[u8], executable: bool) -> Outcome<()>;
    /// Materializes one validated relative file symlink `rel_path -> target`.
    fn write_symlink(&mut self, rel_path: &Path, target: &str) -> Outcome<()>;
}

/// Simple filesystem sink used for ephemeral staging/tmp directories.
pub struct EphemeralDirSink {
    /// Root directory (already created and contained).
    pub root: PathBuf,
    /// Allow overwriting existing files inside tmp/staging.
    pub overwrite: bool,
}

impl ExtractionSink for EphemeralDirSink {
    fn write_entry(&mut self, rel_path: &Path, bytes: &[u8], executable: bool) -> Outcome<()> {
        let mut created = Vec::new();
        let abs = resolve_contained_file(&self.root, rel_path, &mut created)?;
        let _ = atomic_write_bytes(&abs, bytes, executable, self.overwrite)?;
        Ok(())
    }

    fn write_symlink(&mut self, rel_path: &Path, target: &str) -> Outcome<()> {
        write_ephemeral_symlink(&self.root, rel_path, target, self.overwrite)
    }
}

/// Persistent root sink recording every newly created directory and extracted file.
pub struct PersistentRootSink<'a> {
    /// Target safe root base path.
    pub root: &'a Path,
    /// Subdirectory prefix (`Path::new("")` for `"."`).
    pub dest_prefix: &'a Path,
    /// Allow overwriting pre-existing files.
    pub overwrite: bool,
    /// Reuse identical pre-existing regular files without taking ownership.
    pub allow_identical: bool,
    /// Slot whose files must not be changed while another owner holds it.
    pub protected_slot: Option<&'a Path>,
    /// Newly created directories (forwarded to `PendingJournal`).
    pub created_dirs: &'a mut Vec<PathBuf>,
    /// Extracted file records (forwarded to `PendingJournal`).
    pub extracted_files: &'a mut Vec<ExtractedFileRecord>,
    /// Extracted symlink records (forwarded to `PendingJournal`).
    pub extracted_symlinks: &'a mut Vec<ExtractedSymlinkRecord>,
}

impl ExtractionSink for PersistentRootSink<'_> {
    fn write_entry(&mut self, rel_path: &Path, bytes: &[u8], executable: bool) -> Outcome<()> {
        let combined = if self.dest_prefix.as_os_str().is_empty() {
            rel_path.to_path_buf()
        } else {
            self.dest_prefix.join(rel_path)
        };
        let abs = resolve_contained_file(self.root, &combined, self.created_dirs)?;
        let (sha256, backup, shared) = write_install_bytes(
            &abs,
            self.root,
            bytes,
            executable,
            self.overwrite,
            self.allow_identical,
            self.protected_slot,
        )?;
        self.extracted_files.push(ExtractedFileRecord {
            abs_path: abs,
            sha256,
            backup,
            shared,
        });
        Ok(())
    }

    fn write_symlink(&mut self, rel_path: &Path, target: &str) -> Outcome<()> {
        let combined = if self.dest_prefix.as_os_str().is_empty() {
            rel_path.to_path_buf()
        } else {
            self.dest_prefix.join(rel_path)
        };
        let res = write_install_symlink(
            self.root,
            &combined,
            target,
            self.overwrite,
            self.allow_identical,
            self.protected_slot,
            self.created_dirs,
        )?;
        self.extracted_symlinks.push(ExtractedSymlinkRecord {
            abs_path: res.abs_path,
            target: target.to_owned(),
            file_backup: res.file_backup,
            symlink_backup: res.symlink_backup,
            shared: res.shared,
        });
        Ok(())
    }
}

/// Streams and extracts an archive file from `archive_path` into `sink` (fail-closed on symlinks).
pub fn extract_archive_file(
    archive_path: &Path,
    format: ArchiveFormat,
    strip_components: u32,
    members: &[String],
    budget: &mut ExtractionBudget,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    extract_archive_file_with_options(
        archive_path,
        format,
        strip_components,
        members,
        false,
        budget,
        sink,
    )
}

/// Streams and extracts an archive file from `archive_path` into `sink`, optionally allowing
/// strictly-contained relative file symlinks on Unix targets when `allow_relative_symlinks` is `true`.
pub fn extract_archive_file_with_options(
    archive_path: &Path,
    format: ArchiveFormat,
    strip_components: u32,
    members: &[String],
    allow_relative_symlinks: bool,
    budget: &mut ExtractionBudget,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    let meta = fs::symlink_metadata(archive_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoreError::Archive(format!(
            "archive path {} is not a regular file",
            archive_path.display()
        )));
    }
    let compressed_len = meta.len();
    let file = File::open(archive_path)?;
    extract_archive_dispatch(
        BufReader::new(file),
        compressed_len,
        format,
        strip_components,
        members,
        allow_relative_symlinks,
        budget,
        sink,
    )
}

/// Extracts an archive held in memory into `sink`, with the same budgets,
/// traversal, symlink, duplicate, and case-collision hardening as
/// [`extract_archive_file_with_options`]. The bytes are consumed directly
/// from `bytes` (never reopened by path), so a digest verified over the
/// slice authenticates the archive that is extracted.
#[allow(clippy::too_many_arguments)]
pub fn extract_archive_bytes_with_options(
    bytes: &[u8],
    format: ArchiveFormat,
    strip_components: u32,
    members: &[String],
    allow_relative_symlinks: bool,
    budget: &mut ExtractionBudget,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    extract_archive_dispatch(
        io::Cursor::new(bytes),
        u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        format,
        strip_components,
        members,
        allow_relative_symlinks,
        budget,
        sink,
    )
}

/// Extracts an in-memory archive into `sink` (fail-closed on symlinks).
pub fn extract_archive_bytes(
    bytes: &[u8],
    format: ArchiveFormat,
    strip_components: u32,
    members: &[String],
    budget: &mut ExtractionBudget,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    extract_archive_bytes_with_options(
        bytes,
        format,
        strip_components,
        members,
        false,
        budget,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_archive_dispatch<R: Read + io::Seek>(
    reader: R,
    compressed_len: u64,
    format: ArchiveFormat,
    strip_components: u32,
    members: &[String],
    allow_relative_symlinks: bool,
    budget: &mut ExtractionBudget,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    match format {
        ArchiveFormat::Raw => Err(CoreError::Archive(
            "archive extraction does not accept ArchiveFormat::Raw".to_owned(),
        )),
        ArchiveFormat::Tar => extract_tar(
            reader,
            compressed_len,
            strip_components,
            members,
            allow_relative_symlinks,
            budget,
            sink,
        ),
        ArchiveFormat::TarGz => {
            #[cfg(feature = "archive-gzip")]
            {
                extract_tar(
                    GzDecoder::new(reader),
                    compressed_len,
                    strip_components,
                    members,
                    allow_relative_symlinks,
                    budget,
                    sink,
                )
            }
            #[cfg(not(feature = "archive-gzip"))]
            {
                let _ = reader;
                Err(CoreError::Unsupported(
                    "archive format requires the `archive-gzip` feature on `vaelget-installer`",
                ))
            }
        }
        ArchiveFormat::TarZst => {
            #[cfg(feature = "archive-zstd")]
            {
                let dec = zstd::stream::read::Decoder::new(reader)
                    .map_err(|e| CoreError::Archive(format!("zstd init failed: {e}")))?;
                extract_tar(
                    dec,
                    compressed_len,
                    strip_components,
                    members,
                    allow_relative_symlinks,
                    budget,
                    sink,
                )
            }
            #[cfg(not(feature = "archive-zstd"))]
            {
                let _ = reader;
                Err(CoreError::Unsupported(
                    "archive format requires the `archive-zstd` feature on `vaelget-installer`",
                ))
            }
        }
        ArchiveFormat::TarXz => {
            #[cfg(feature = "archive-xz")]
            {
                extract_tar(
                    XzDecoder::new(reader),
                    compressed_len,
                    strip_components,
                    members,
                    allow_relative_symlinks,
                    budget,
                    sink,
                )
            }
            #[cfg(not(feature = "archive-xz"))]
            {
                let _ = reader;
                Err(CoreError::Unsupported(
                    "archive format requires the `archive-xz` feature on `vaelget-installer`",
                ))
            }
        }
        ArchiveFormat::Zip => {
            #[cfg(feature = "archive-zip")]
            {
                extract_zip(
                    reader,
                    compressed_len,
                    strip_components,
                    members,
                    allow_relative_symlinks,
                    budget,
                    sink,
                )
            }
            #[cfg(not(feature = "archive-zip"))]
            {
                let _ = reader;
                Err(CoreError::Unsupported(
                    "archive format requires the `archive-zip` feature on `vaelget-installer`",
                ))
            }
        }
    }
}

fn check_bomb_ratio(compressed_len: u64, extracted_so_far: u64) -> Outcome<()> {
    if compressed_len > 1024 * 1024 && extracted_so_far > compressed_len.saturating_mul(100) {
        return Err(CoreError::Archive(
            "archive exceeded 100:1 expansion ratio guard".to_owned(),
        ));
    }
    Ok(())
}

fn extract_tar<R: Read>(
    reader: R,
    compressed_len: u64,
    strip_components: u32,
    members: &[String],
    allow_relative_symlinks: bool,
    budget: &mut ExtractionBudget,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    let mut archive = Archive::new(BufReader::new(reader));
    let entries = archive
        .entries()
        .map_err(|e| CoreError::Archive(format!("failed to read tar entries: {e}")))?;

    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    let mut extracted_regular_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pending_symlinks: Vec<(PathBuf, String, PathBuf)> = Vec::new();
    let mut total_this_archive = 0u64;

    for entry_res in entries {
        if budget.remaining_entries == 0 {
            return Err(CoreError::Archive("archive exceeds entry limit".to_owned()));
        }
        budget.remaining_entries -= 1;

        let mut entry =
            entry_res.map_err(|e| CoreError::Archive(format!("corrupt tar entry: {e}")))?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            continue;
        }
        let is_symlink = entry_type.is_symlink();
        if !entry_type.is_file() && !(allow_relative_symlinks && is_symlink) {
            return Err(CoreError::Archive(format!(
                "refusing non-regular tar entry (symlink/hardlink/device): {:?}",
                entry.path().ok()
            )));
        }

        let raw_path = entry
            .path()
            .map_err(|e| CoreError::Archive(format!("invalid tar path: {e}")))?
            .into_owned();
        let Some(rel_dest) = sanitize_and_strip(&raw_path, strip_components)? else {
            continue;
        };
        if !matches_members(&rel_dest, members) {
            continue;
        }

        let key_lower = rel_dest.to_string_lossy().to_ascii_lowercase();
        if !seen_lower.insert(key_lower) {
            return Err(CoreError::Archive(format!(
                "case-insensitive path collision in archive: {}",
                rel_dest.display()
            )));
        }

        if is_symlink {
            let link_path = entry
                .link_name()
                .map_err(|e| CoreError::Archive(format!("invalid tar symlink target: {e}")))?
                .ok_or_else(|| {
                    CoreError::Archive(format!(
                        "tar symlink missing link target: {}",
                        raw_path.display()
                    ))
                })?;
            let link_target = link_path
                .to_str()
                .ok_or_else(|| {
                    CoreError::Archive("non-UTF8 symlink target in tar archive".to_owned())
                })?
                .to_owned();
            let resolved = validate_and_resolve_symlink_target(&rel_dest, &link_target)?;
            pending_symlinks.push((rel_dest, link_target, resolved));
            continue;
        }

        let declared_size = entry.header().size().unwrap_or(0);
        if declared_size > MAX_EXTRACTED_FILE_BYTES {
            return Err(CoreError::Archive(
                "tar entry exceeds 256 MiB file size cap".to_owned(),
            ));
        }

        let mut buf = Vec::new();
        let max_read = MAX_EXTRACTED_FILE_BYTES.min(budget.remaining_bytes);
        let copied = io::copy(&mut (&mut entry).take(max_read + 1), &mut buf)?;
        if copied > MAX_EXTRACTED_FILE_BYTES || copied > budget.remaining_bytes {
            return Err(CoreError::Archive(
                "archive exceeded file or cumulative extraction byte limit".to_owned(),
            ));
        }
        budget.remaining_bytes -= copied;
        total_this_archive = total_this_archive.saturating_add(copied);
        check_bomb_ratio(compressed_len, total_this_archive)?;

        let executable = entry.header().mode().is_ok_and(|m| (m & 0o111) != 0);
        sink.write_entry(&rel_dest, &buf, executable)?;
        extracted_regular_files.insert(rel_dest);
    }

    materialize_pending_symlinks(&pending_symlinks, &extracted_regular_files, sink)
}

#[cfg(feature = "archive-zip")]
fn extract_zip<R: Read + io::Seek>(
    reader: R,
    compressed_len: u64,
    strip_components: u32,
    members: &[String],
    allow_relative_symlinks: bool,
    budget: &mut ExtractionBudget,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    let mut archive = ZipArchive::new(BufReader::new(reader))
        .map_err(|e| CoreError::Archive(format!("invalid zip archive: {e}")))?;
    if archive.len() > budget.remaining_entries {
        return Err(CoreError::Archive("zip exceeds entry limit".to_owned()));
    }

    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    let mut extracted_regular_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pending_symlinks: Vec<(PathBuf, String, PathBuf)> = Vec::new();
    let mut total_this_archive = 0u64;

    for i in 0..archive.len() {
        budget.remaining_entries -= 1;
        let mut entry = archive
            .by_index(i)
            .map_err(|e| CoreError::Archive(format!("corrupt zip entry: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry
            .name()
            .map_err(|e| CoreError::Archive(format!("invalid zip entry name: {e}")))?
            .into_owned();
        let is_symlink = entry.is_symlink();
        if is_symlink && !allow_relative_symlinks {
            return Err(CoreError::Archive(format!(
                "refusing symlink entry in zip: {entry_name}"
            )));
        }
        let raw_path = PathBuf::from(&entry_name);
        let Some(rel_dest) = sanitize_and_strip(&raw_path, strip_components)? else {
            continue;
        };
        if !matches_members(&rel_dest, members) {
            continue;
        }

        let key_lower = rel_dest.to_string_lossy().to_ascii_lowercase();
        if !seen_lower.insert(key_lower) {
            return Err(CoreError::Archive(format!(
                "case-insensitive path collision in zip: {}",
                rel_dest.display()
            )));
        }

        if is_symlink {
            if entry.size() > 512 {
                return Err(CoreError::Archive(format!(
                    "zip symlink target exceeds 512 bytes: {entry_name}"
                )));
            }
            let mut buf = Vec::new();
            let max_read = 512u64.min(budget.remaining_bytes);
            let copied = io::copy(&mut (&mut entry).take(max_read + 1), &mut buf)?;
            if copied > 512 || copied > budget.remaining_bytes {
                return Err(CoreError::Archive(
                    "zip symlink target exceeds 512 bytes or cumulative byte limit".to_owned(),
                ));
            }
            budget.remaining_bytes -= copied;
            total_this_archive = total_this_archive.saturating_add(copied);
            let link_target = String::from_utf8(buf)
                .map_err(|_| CoreError::Archive("non-UTF8 symlink target in zip".to_owned()))?;
            let resolved = validate_and_resolve_symlink_target(&rel_dest, &link_target)?;
            pending_symlinks.push((rel_dest, link_target, resolved));
            continue;
        }

        if entry.size() > MAX_EXTRACTED_FILE_BYTES {
            return Err(CoreError::Archive(
                "zip entry exceeds 256 MiB file size cap".to_owned(),
            ));
        }

        let mut buf = Vec::new();
        let max_read = MAX_EXTRACTED_FILE_BYTES.min(budget.remaining_bytes);
        let copied = io::copy(&mut (&mut entry).take(max_read + 1), &mut buf)?;
        if copied > MAX_EXTRACTED_FILE_BYTES || copied > budget.remaining_bytes {
            return Err(CoreError::Archive(
                "zip exceeded file or cumulative extraction byte limit".to_owned(),
            ));
        }
        budget.remaining_bytes -= copied;
        total_this_archive = total_this_archive.saturating_add(copied);
        check_bomb_ratio(compressed_len, total_this_archive)?;

        let executable = entry.unix_mode().is_some_and(|m| (m & 0o111) != 0);
        sink.write_entry(&rel_dest, &buf, executable)?;
        extracted_regular_files.insert(rel_dest);
    }

    materialize_pending_symlinks(&pending_symlinks, &extracted_regular_files, sink)
}

fn materialize_pending_symlinks(
    pending_symlinks: &[(PathBuf, String, PathBuf)],
    extracted_regular_files: &BTreeSet<PathBuf>,
    sink: &mut dyn ExtractionSink,
) -> Outcome<()> {
    for (rel_dest, link_target, resolved) in pending_symlinks {
        if !extracted_regular_files.contains(resolved) {
            return Err(CoreError::Archive(format!(
                "symlink {} -> {} target {:?} is missing, a directory, or another symlink",
                rel_dest.display(),
                link_target,
                resolved.display()
            )));
        }
        sink.write_symlink(rel_dest, link_target)?;
    }
    Ok(())
}

fn sanitize_and_strip(raw: &Path, strip_components: u32) -> Outcome<Option<PathBuf>> {
    let mut normal_segs = Vec::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                let text = s
                    .to_str()
                    .ok_or_else(|| CoreError::Archive("non-UTF8 archive path".to_owned()))?;
                normal_segs.push(text.to_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::Archive(format!(
                    "unsafe archive path {}",
                    raw.display()
                )));
            }
        }
    }
    if normal_segs.len() <= strip_components as usize {
        return Ok(None);
    }
    let joined = normal_segs[strip_components as usize..].join("/");
    let rel = validate_relative_path(&joined)?;
    Ok(Some(rel))
}

fn matches_members(rel: &Path, members: &[String]) -> bool {
    if members.is_empty() {
        return true;
    }
    let s = rel.to_string_lossy().replace('\\', "/");
    members.iter().any(|m| m == &s)
}
