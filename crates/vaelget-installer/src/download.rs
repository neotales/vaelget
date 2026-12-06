//! Hardened download, mandatory checksum verification, and bounded archive
//! extraction for `kind = "external"` manifests.

use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use tar::Archive;
use vaelget_core::{Checksum, CoreError, Outcome, validate_relative_path};
use vaelget_manifest::{ArchiveFormat, ExternalSource};
use xz2::read::XzDecoder;
use zip::ZipArchive;

const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_EXTRACTED_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TOTAL_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 16_384;

/// Downloads (HTTPS or explicit `file://`), verifies mandatory SHA-256 (and
/// optional BLAKE3) checksum BEFORE any extraction, and unpacks into `staging_dir`.
///
/// Returns the verified SHA-256 hex digest.
pub fn fetch_and_extract_external(
    source: &ExternalSource,
    staging_dir: &Path,
    allow_file_urls: bool,
) -> Outcome<String> {
    let url = resolve_source_url(source)?;
    let bytes = fetch_bytes(&url, allow_file_urls)?;

    let sha = Checksum::sha256(&source.sha256)?;
    sha.verify_bytes(&bytes)?;
    if let Some(ref b3_hex) = source.blake3 {
        let b3 = Checksum::blake3(b3_hex)?;
        b3.verify_bytes(&bytes)?;
    }

    fs::create_dir_all(staging_dir)?;
    match source.format {
        ArchiveFormat::Raw => {
            let name = url
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("artifact.bin");
            let rel = validate_relative_path(name)?;
            let dest = staging_dir.join(rel);
            fs::write(&dest, &bytes)?;
        }
        ArchiveFormat::TarGz => {
            let dec = GzDecoder::new(Cursor::new(&bytes));
            extract_tar(dec, staging_dir, source.strip_components, &source.members)?;
        }
        ArchiveFormat::TarZst => {
            let dec = zstd::stream::read::Decoder::new(Cursor::new(&bytes))
                .map_err(|e| CoreError::Archive(format!("zstd init failed: {e}")))?;
            extract_tar(dec, staging_dir, source.strip_components, &source.members)?;
        }
        ArchiveFormat::TarXz => {
            let dec = XzDecoder::new(Cursor::new(&bytes));
            extract_tar(dec, staging_dir, source.strip_components, &source.members)?;
        }
        ArchiveFormat::Zip => {
            extract_zip(
                &bytes,
                staging_dir,
                source.strip_components,
                &source.members,
            )?;
        }
    }

    if let Some(ref verify_bin) = source.verify_bin {
        let rel = validate_relative_path(verify_bin)?;
        let bin_path = staging_dir.join(rel);
        if !bin_path.is_file() {
            return Err(CoreError::Archive(format!(
                "verify_bin {:?} missing after archive extraction",
                verify_bin
            )));
        }
    }

    Ok(sha.hex().to_owned())
}

fn resolve_source_url(source: &ExternalSource) -> Outcome<String> {
    if let Some(ref url) = source.url {
        return Ok(url.clone());
    }
    if let Some(ref gh) = source.github {
        return Ok(format!(
            "https://github.com/{}/releases/download/{}/{}",
            gh.repo, gh.tag, gh.asset
        ));
    }
    Err(CoreError::Manifest(
        "external source missing url and github fields".to_owned(),
    ))
}

fn fetch_bytes(url: &str, allow_file_urls: bool) -> Outcome<Vec<u8>> {
    if let Some(file_path) = url.strip_prefix("file://") {
        if !allow_file_urls {
            return Err(CoreError::Installer(
                "file:// external source URLs are disabled by policy".to_owned(),
            ));
        }
        let path = Path::new(file_path);
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_DOWNLOAD_BYTES {
            return Err(CoreError::Archive(
                "local artifact exceeds size limit".to_owned(),
            ));
        }
        return Ok(fs::read(path)?);
    }

    if !url.starts_with("https://") {
        return Err(CoreError::Installer(format!(
            "refusing non-HTTPS external download URL: {url}"
        )));
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(60))
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| CoreError::Installer(format!("HTTPS download failed for {url}: {e}")))?;

    if !resp.get_url().starts_with("https://") {
        return Err(CoreError::Installer(
            "redirect downgraded connection away from HTTPS".to_owned(),
        ));
    }

    let mut out = Vec::new();
    let mut reader = resp.into_reader().take(MAX_DOWNLOAD_BYTES + 1);
    reader.read_to_end(&mut out)?;
    if out.len() as u64 > MAX_DOWNLOAD_BYTES {
        return Err(CoreError::Archive(
            "download exceeds 512 MiB limit".to_owned(),
        ));
    }
    Ok(out)
}

fn extract_tar<R: Read>(
    reader: R,
    staging_dir: &Path,
    strip_components: u32,
    members: &[String],
) -> Outcome<()> {
    let mut archive = Archive::new(BufReader::new(reader));
    let entries = archive
        .entries()
        .map_err(|e| CoreError::Archive(format!("failed to read tar entries: {e}")))?;

    let mut total_bytes = 0u64;
    for (idx, entry_res) in entries.enumerate() {
        if idx >= MAX_ARCHIVE_ENTRIES {
            return Err(CoreError::Archive("archive exceeds entry limit".to_owned()));
        }
        let mut entry =
            entry_res.map_err(|e| CoreError::Archive(format!("corrupt tar entry: {e}")))?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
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

        let size = entry.header().size().unwrap_or(0);
        if size > MAX_EXTRACTED_FILE_BYTES {
            return Err(CoreError::Archive(
                "tar entry exceeds file size cap".to_owned(),
            ));
        }
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_TOTAL_EXTRACTED_BYTES {
            return Err(CoreError::Archive(
                "archive exceeds total extracted size cap".to_owned(),
            ));
        }

        let dest = staging_dir.join(&rel_dest);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(&dest)?;
        let copied = io::copy(
            &mut (&mut entry).take(MAX_EXTRACTED_FILE_BYTES + 1),
            &mut out_file,
        )?;
        if copied > MAX_EXTRACTED_FILE_BYTES {
            return Err(CoreError::Archive(
                "decompressed tar entry exceeded size limit".to_owned(),
            ));
        }
    }
    Ok(())
}

fn extract_zip(
    bytes: &[u8],
    staging_dir: &Path,
    strip_components: u32,
    members: &[String],
) -> Outcome<()> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| CoreError::Archive(format!("invalid zip archive: {e}")))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(CoreError::Archive("zip exceeds entry limit".to_owned()));
    }

    let mut total_bytes = 0u64;
    for i in 0..archive.len() {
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
        if entry.is_symlink() {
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

        if entry.size() > MAX_EXTRACTED_FILE_BYTES {
            return Err(CoreError::Archive(
                "zip entry exceeds file size cap".to_owned(),
            ));
        }

        let dest = staging_dir.join(&rel_dest);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(&dest)?;
        let copied = io::copy(
            &mut (&mut entry).take(MAX_EXTRACTED_FILE_BYTES + 1),
            &mut out_file,
        )?;
        if copied > MAX_EXTRACTED_FILE_BYTES {
            return Err(CoreError::Archive(
                "decompressed zip entry exceeded size limit".to_owned(),
            ));
        }
        total_bytes = total_bytes.saturating_add(copied);
        if total_bytes > MAX_TOTAL_EXTRACTED_BYTES {
            return Err(CoreError::Archive(
                "zip archive exceeds total extracted size cap".to_owned(),
            ));
        }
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
