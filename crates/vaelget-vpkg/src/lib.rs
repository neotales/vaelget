//! Deterministic `.vpkg` package container (`.tar.zst`) packer, inspector,
//! and checksum-verified extractor.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Write};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, Header};
use vaelget_core::{Checksum, CoreError, Outcome, PackageId, sha256_hex, validate_relative_path};
use vaelget_manifest::{ManifestFormat, PackageKind, VaelManifest};

const MAX_VPKG_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_VPKG_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_VPKG_ENTRIES: usize = 8192;

/// Metadata returned after packing a `.vpkg` archive.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpkgMetadata {
    /// Package identifier.
    pub id: PackageId,
    /// Package SemVer version.
    pub version: String,
    /// SHA-256 hex digest of the `.vpkg` archive file.
    pub sha256: String,
    /// Total compressed `.vpkg` archive byte size.
    pub archive_bytes: u64,
    /// Number of payload + script files included.
    pub file_count: usize,
}

/// Summary returned when inspecting a `.vpkg` archive without extracting it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpkgInspection {
    /// Parsed & validated manifest inside `vpkg.toml`.
    pub manifest: VaelManifest,
    /// Archive-level SHA-256 hex digest.
    pub archive_sha256: String,
    /// Per-file SHA-256 digests from `CHECKSUMS.sha256`.
    pub checksums: BTreeMap<String, String>,
    /// Sorted list of archive entry paths.
    pub entries: Vec<String>,
}

/// Verified unpacked `.vpkg` contents in a staging directory.
#[derive(Clone, Debug)]
pub struct UnpackedVpkg {
    /// Parsed & validated manifest.
    pub manifest: VaelManifest,
    /// Archive-level SHA-256 hex digest.
    pub archive_sha256: String,
    /// Raw manifest TOML text (`vpkg.toml`).
    pub manifest_toml: String,
    /// Verified payload files (`files/...` stripped of `files/` prefix or full relative path).
    pub staging_files: Vec<String>,
    /// Optional install script relative path and bytes.
    pub install_script: Option<(String, Vec<u8>)>,
    /// Extra script/module files under `scripts/` for `vaeljs-lite` imports.
    pub script_modules: BTreeMap<String, Vec<u8>>,
}

/// Packs `source_dir` into a deterministic `.vpkg` archive at `output_vpkg`.
///
/// Expected layout inside `source_dir`:
/// - `vpkg.toml` (mandatory `VaelManifest`, must have `kind = "package"`)
/// - `files/...` (optional payload files)
/// - `scripts/...` (optional `vaeljs-lite` scripts)
pub fn pack(source_dir: &Path, output_vpkg: &Path) -> Outcome<VpkgMetadata> {
    let manifest_path = source_dir.join("vpkg.toml");
    if !manifest_path.is_file() {
        return Err(CoreError::Archive(format!(
            "missing vpkg.toml in {}",
            source_dir.display()
        )));
    }
    let manifest_raw = fs::read_to_string(&manifest_path)?;
    let manifest = VaelManifest::parse(&manifest_raw, ManifestFormat::Toml)?;
    if manifest.package.kind != PackageKind::Package {
        return Err(CoreError::Archive(
            "only kind = \"package\" manifests can be packed into a .vpkg archive; meta/external manifests are published directly".to_owned(),
        ));
    }

    let mut entries: BTreeMap<String, (Vec<u8>, bool)> = BTreeMap::new();
    entries.insert(
        "vpkg.toml".to_owned(),
        (manifest_raw.as_bytes().to_vec(), false),
    );

    for sub in ["files", "scripts"] {
        let dir = source_dir.join(sub);
        if dir.exists() {
            let meta = fs::symlink_metadata(&dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CoreError::Archive(format!(
                    "{} must be a real directory",
                    dir.display()
                )));
            }
            collect_source_files(&dir, sub, &mut entries)?;
        }
    }

    if let Some(ref script) = manifest.install.script {
        let full = format!("scripts/{script}");
        if !entries.contains_key(script) && !entries.contains_key(&full) {
            return Err(CoreError::Archive(format!(
                "manifest install.script {:?} was not found in {}",
                script,
                source_dir.display()
            )));
        }
    }

    // Build deterministic CHECKSUMS.sha256 over all entries (except CHECKSUMS.sha256 itself).
    let mut checksum_lines = String::new();
    for (rel, (bytes, _)) in &entries {
        let digest = sha256_hex(bytes);
        checksum_lines.push_str(&format!("{digest}  {rel}\n"));
    }
    entries.insert(
        "CHECKSUMS.sha256".to_owned(),
        (checksum_lines.into_bytes(), false),
    );

    if let Some(parent) = output_vpkg.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut tar_buf = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_buf);
        for (rel, (bytes, executable)) in &entries {
            let mut header = Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(if *executable { 0o755 } else { 0o644 });
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, rel, Cursor::new(bytes))
                .map_err(|e| CoreError::Archive(format!("failed to write tar entry {rel}: {e}")))?;
        }
        builder
            .finish()
            .map_err(|e| CoreError::Archive(format!("failed to finalize tar: {e}")))?;
    }

    let compressed = zstd::stream::encode_all(Cursor::new(&tar_buf), 3)
        .map_err(|e| CoreError::Archive(format!("zstd compression failed: {e}")))?;
    let archive_sha256 = sha256_hex(&compressed);
    let archive_bytes = compressed.len() as u64;

    let mut out_file = File::create(output_vpkg)?;
    out_file.write_all(&compressed)?;
    out_file.flush()?;

    let payload_count = entries
        .keys()
        .filter(|k| *k != "CHECKSUMS.sha256" && *k != "vpkg.toml")
        .count();
    Ok(VpkgMetadata {
        id: manifest.package.id,
        version: manifest.package.version,
        sha256: archive_sha256,
        archive_bytes,
        file_count: payload_count,
    })
}

/// Inspects a `.vpkg` archive in-memory without writing extracted files to disk.
pub fn inspect(vpkg_path: &Path) -> Outcome<VpkgInspection> {
    let raw_archive = fs::read(vpkg_path)?;
    let archive_sha256 = sha256_hex(&raw_archive);
    let entries = decode_vpkg_entries(&raw_archive)?;

    let manifest_bytes = entries
        .get("vpkg.toml")
        .ok_or_else(|| CoreError::Archive("missing vpkg.toml in .vpkg archive".to_owned()))?;
    let manifest_str = std::str::from_utf8(manifest_bytes)
        .map_err(|_| CoreError::Archive("vpkg.toml is not valid UTF-8".to_owned()))?;
    let manifest = VaelManifest::parse(manifest_str, ManifestFormat::Toml)?;

    let checksums = parse_and_verify_checksums(&entries)?;
    let entry_names = entries.keys().cloned().collect();

    Ok(VpkgInspection {
        manifest,
        archive_sha256,
        checksums,
        entries: entry_names,
    })
}

/// Verifies archive-level SHA-256 (if provided) and per-file `CHECKSUMS.sha256`,
/// then unpacks payload files into `staging_dir`.
pub fn verify_and_extract(
    vpkg_path: &Path,
    expected_sha256: Option<&str>,
    staging_dir: &Path,
) -> Outcome<UnpackedVpkg> {
    let raw_archive = fs::read(vpkg_path)?;
    let archive_sha256 = sha256_hex(&raw_archive);
    if let Some(expected) = expected_sha256 {
        Checksum::sha256(expected)?.verify_bytes(&raw_archive)?;
    }

    let entries = decode_vpkg_entries(&raw_archive)?;
    let manifest_bytes = entries
        .get("vpkg.toml")
        .ok_or_else(|| CoreError::Archive("missing vpkg.toml in .vpkg archive".to_owned()))?;
    let manifest_toml = std::str::from_utf8(manifest_bytes)
        .map_err(|_| CoreError::Archive("vpkg.toml is not valid UTF-8".to_owned()))?
        .to_owned();
    let manifest = VaelManifest::parse(&manifest_toml, ManifestFormat::Toml)?;

    let _checksums = parse_and_verify_checksums(&entries)?;

    fs::create_dir_all(staging_dir)?;
    let mut staging_files = Vec::new();
    let mut script_modules = BTreeMap::new();

    let mut seen_lower = BTreeSet::new();
    for (rel, bytes) in &entries {
        if !seen_lower.insert(rel.to_ascii_lowercase()) {
            return Err(CoreError::Archive(format!(
                "case-insensitive path collision in .vpkg: {rel}"
            )));
        }
        if rel == "vpkg.toml" || rel == "CHECKSUMS.sha256" {
            continue;
        }
        if let Some(stripped) = rel.strip_prefix("files/") {
            let rel_path = validate_relative_path(stripped)?;
            let dest = staging_dir.join(&rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, bytes)?;
            staging_files.push(stripped.to_owned());
        } else if let Some(script_rel) = rel.strip_prefix("scripts/") {
            validate_relative_path(script_rel)?;
            script_modules.insert(rel.clone(), bytes.clone());
        }
    }

    let install_script = match &manifest.install.script {
        Some(script_path) => {
            let normalized_rel = script_path
                .strip_prefix("scripts/")
                .unwrap_or(script_path.as_str())
                .to_owned();
            let bytes = entries
                .get(script_path)
                .or_else(|| entries.get(&format!("scripts/{normalized_rel}")))
                .cloned()
                .ok_or_else(|| {
                    CoreError::Archive(format!(
                        "declared install.script {:?} missing from .vpkg",
                        script_path
                    ))
                })?;
            Some((normalized_rel, bytes))
        }
        None => None,
    };

    Ok(UnpackedVpkg {
        manifest,
        archive_sha256,
        manifest_toml,
        staging_files,
        install_script,
        script_modules,
    })
}

fn decode_vpkg_entries(raw_archive: &[u8]) -> Outcome<BTreeMap<String, Vec<u8>>> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(raw_archive))
        .map_err(|e| CoreError::Archive(format!("invalid .vpkg zstd stream: {e}")))?;
    let mut archive = Archive::new(BufReader::new(decoder));
    let tar_entries = archive
        .entries()
        .map_err(|e| CoreError::Archive(format!("failed to read .vpkg tar headers: {e}")))?;

    let mut out = BTreeMap::new();
    let mut total_bytes = 0u64;
    for (idx, entry_res) in tar_entries.enumerate() {
        if idx >= MAX_VPKG_ENTRIES {
            return Err(CoreError::Archive(".vpkg exceeds entry limit".to_owned()));
        }
        let mut entry =
            entry_res.map_err(|e| CoreError::Archive(format!("corrupt .vpkg entry: {e}")))?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            return Err(CoreError::Archive(
                "refusing non-regular entry in .vpkg archive".to_owned(),
            ));
        }

        let raw_path = entry
            .path()
            .map_err(|e| CoreError::Archive(format!("invalid path in .vpkg: {e}")))?
            .into_owned();
        let norm = normalize_tar_rel_path(&raw_path)?;
        if norm != "vpkg.toml"
            && norm != "CHECKSUMS.sha256"
            && !norm.starts_with("files/")
            && !norm.starts_with("scripts/")
        {
            return Err(CoreError::Archive(format!(
                "unexpected entry outside vpkg.toml/files/scripts in .vpkg: {norm}"
            )));
        }

        let size = entry.header().size().unwrap_or(0);
        if size > MAX_VPKG_FILE_BYTES {
            return Err(CoreError::Archive(
                ".vpkg entry exceeds file size limit".to_owned(),
            ));
        }
        let mut buf = Vec::new();
        (&mut entry)
            .take(MAX_VPKG_FILE_BYTES + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_VPKG_FILE_BYTES {
            return Err(CoreError::Archive(
                ".vpkg entry exceeded size limit".to_owned(),
            ));
        }
        total_bytes = total_bytes.saturating_add(buf.len() as u64);
        if total_bytes > MAX_VPKG_TOTAL_BYTES {
            return Err(CoreError::Archive(
                ".vpkg exceeds total extracted size limit".to_owned(),
            ));
        }

        if out.insert(norm.clone(), buf).is_some() {
            return Err(CoreError::Archive(format!(
                "duplicate entry in .vpkg archive: {norm}"
            )));
        }
    }
    Ok(out)
}

fn parse_and_verify_checksums(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Outcome<BTreeMap<String, String>> {
    let raw = entries
        .get("CHECKSUMS.sha256")
        .ok_or_else(|| CoreError::Archive("missing CHECKSUMS.sha256 in .vpkg".to_owned()))?;
    let text = std::str::from_utf8(raw)
        .map_err(|_| CoreError::Archive("CHECKSUMS.sha256 is not valid UTF-8".to_owned()))?;

    let mut expected = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((hex, path)) = trimmed.split_once("  ") else {
            return Err(CoreError::Archive(format!(
                "malformed CHECKSUMS.sha256 line: {trimmed:?}"
            )));
        };
        let norm_path = path.trim().to_owned();
        let csum = Checksum::sha256(hex)?;
        if expected
            .insert(norm_path.clone(), csum.hex().to_owned())
            .is_some()
        {
            return Err(CoreError::Archive(format!(
                "duplicate path in CHECKSUMS.sha256: {norm_path}"
            )));
        }
    }

    for (path, bytes) in entries {
        if path == "CHECKSUMS.sha256" {
            continue;
        }
        let exp = expected
            .get(path)
            .ok_or_else(|| CoreError::Archive(format!("unchecksummed file in .vpkg: {path}")))?;
        Checksum::sha256(exp)?.verify_bytes(bytes)?;
    }
    for path in expected.keys() {
        if !entries.contains_key(path) {
            return Err(CoreError::Archive(format!(
                "CHECKSUMS.sha256 references missing entry: {path}"
            )));
        }
    }

    Ok(expected)
}

fn collect_source_files(
    dir: &Path,
    prefix: &str,
    out: &mut BTreeMap<String, (Vec<u8>, bool)>,
) -> Outcome<()> {
    let mut children = Vec::new();
    for entry in fs::read_dir(dir)? {
        children.push(entry?);
    }
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Archive(format!(
                "refusing symlink in package source dir: {}",
                path.display()
            )));
        }
        let name = entry.file_name();
        let name_str = name
            .to_str()
            .ok_or_else(|| CoreError::Archive("non-UTF8 filename in source dir".to_owned()))?;
        let rel = format!("{prefix}/{name_str}");
        validate_relative_path(&rel)?;
        if meta.is_dir() {
            collect_source_files(&path, &rel, out)?;
        } else if meta.is_file() {
            let executable = is_executable(&meta);
            out.insert(rel, (fs::read(&path)?, executable));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &fs::Metadata) -> bool {
    false
}

fn normalize_tar_rel_path(path: &Path) -> Outcome<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| CoreError::Archive("non-UTF8 entry path".to_owned()))?;
                parts.push(s.to_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::Archive(format!(
                    "unsafe path in .vpkg archive: {}",
                    path.display()
                )));
            }
        }
    }
    let joined = parts.join("/");
    validate_relative_path(&joined)?;
    Ok(joined)
}
