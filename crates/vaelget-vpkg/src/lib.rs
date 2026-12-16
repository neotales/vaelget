//! Deterministic `.vpkg` package container (`.tar.zst`) builder, inspector,
//! and checksum-verified extractor.
//!
//! Supports both full embedded `.vpkg` archives (`kind = "package"`, carrying
//! dedicated top-level `bin/`, optional `files/`, and optional `scripts/`) and
//! manifest-only `.vpkg` containers (`kind = "external"` or `kind = "meta"`
//! without `bin/` or `files/` payloads) for use by `vaelpack` and `vaelhearth`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use tar::{Archive, Builder, Header};
use vaelget_core::{
    Checksum, CoreError, Outcome, PackageId, Sha256Hasher, sha256_hex, validate_filename,
    validate_relative_path, verify_envelope_against_keys,
};
use vaelget_manifest::{
    BinEntry, InstallSpec, ManifestDemands, ManifestFormat, PackageKind, PackageMetadata,
    VaelManifest,
};

pub use vaelget_core::{SignatureEnvelope, SigningKeyPair, VerifyingKey};

const MAX_VPKG_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_VPKG_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_VPKG_ENTRIES: usize = 8192;
const MAX_VPKG_DECOMPRESSION_RATIO: u64 = 100;
const RATIO_FLOOR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST_ENTRY_BYTES: u64 = 1024 * 1024;
const MAX_CHECKSUMS_ENTRY_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_ZSTD_LEVEL: i32 = 3;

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

impl VpkgInspection {
    /// Returns `true` if the `.vpkg` contains no embedded `bin/` or `files/` payload entries.
    pub fn is_manifest_only(&self) -> bool {
        !self
            .entries
            .iter()
            .any(|entry| entry.starts_with("bin/") || entry.starts_with("files/"))
    }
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
    /// Verified executable binary paths relative to `bin/` (extracted to `<staging>/bin/...`).
    pub bin_files: Vec<String>,
    /// Verified staging relative paths (`bin/<rel>` and `files/...` stripped of `files/`).
    pub staging_files: Vec<String>,
    /// Optional install script relative path and bytes.
    pub install_script: Option<(String, Vec<u8>)>,
    /// Extra script/module files under `scripts/` for `vaeljs-lite` imports.
    pub script_modules: BTreeMap<String, Vec<u8>>,
}

impl UnpackedVpkg {
    /// Returns `true` if no embedded `bin/` or `files/` payload entries were unpacked.
    pub fn is_manifest_only(&self) -> bool {
        self.bin_files.is_empty() && self.staging_files.is_empty()
    }
}

/// Programmatic, deterministic builder for `.vpkg` archives.
///
/// Designed for `vaelpack` and tests to assemble both full embedded packages
/// (`kind = "package"`) and manifest-only packages (`kind = "external"` or
/// `kind = "meta"`) in memory or from directories without temporary staging.
#[derive(Clone, Debug)]
pub struct VpkgBuilder {
    manifest: VaelManifest,
    manifest_toml: String,
    entries: BTreeMap<String, (Vec<u8>, bool)>,
    compression_level: i32,
}

impl VpkgBuilder {
    /// Starts building a `.vpkg` archive from a validated [`VaelManifest`].
    pub fn new(manifest: VaelManifest) -> Outcome<Self> {
        let manifest_toml = manifest.to_toml_string()?;
        let mut entries = BTreeMap::new();
        entries.insert(
            "vpkg.toml".to_owned(),
            (manifest_toml.as_bytes().to_vec(), false),
        );
        Ok(Self {
            manifest,
            manifest_toml,
            entries,
            compression_level: DEFAULT_ZSTD_LEVEL,
        })
    }

    /// Starts building a `.vpkg` archive from raw TOML manifest text, preserving
    /// its exact bytes in `vpkg.toml` for reproducible builds.
    pub fn from_toml(manifest_toml: impl Into<String>) -> Outcome<Self> {
        let manifest_toml = manifest_toml.into();
        let manifest = VaelManifest::parse(&manifest_toml, ManifestFormat::Toml)?;
        let mut entries = BTreeMap::new();
        entries.insert(
            "vpkg.toml".to_owned(),
            (manifest_toml.as_bytes().to_vec(), false),
        );
        Ok(Self {
            manifest,
            manifest_toml,
            entries,
            compression_level: DEFAULT_ZSTD_LEVEL,
        })
    }

    /// Starts building a `.vpkg` archive embedding a canonical `vpkg.json` manifest.
    pub fn from_manifest_json(manifest: VaelManifest) -> Outcome<Self> {
        manifest.validate()?;
        let manifest_json = manifest.to_json_string()?;
        let manifest_toml = manifest.to_toml_string()?;
        let mut entries = BTreeMap::new();
        entries.insert("vpkg.json".to_owned(), (manifest_json.into_bytes(), false));
        Ok(Self {
            manifest,
            manifest_toml,
            entries,
            compression_level: DEFAULT_ZSTD_LEVEL,
        })
    }

    /// Builds a single-binary `.vpkg` package in memory without requiring a `vpkg.toml` file.
    pub fn for_binary(
        id: PackageId,
        version: impl Into<String>,
        bin_name: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> Outcome<Self> {
        let safe_bin = validate_filename(bin_name)?;
        let bin_rel = format!("bin/{safe_bin}");
        let name = id.as_str().to_owned();
        let manifest = VaelManifest {
            schema_version: 1,
            package: PackageMetadata {
                id,
                name,
                version: version.into(),
                kind: PackageKind::Package,
                description: None,
                homepage: None,
                license: None,
                authors: Vec::new(),
                aliases: Vec::new(),
                tags: Vec::new(),
            },
            demands: ManifestDemands::default(),
            dependencies: Vec::new(),
            targets: Vec::new(),
            sources: Vec::new(),
            install: InstallSpec {
                bin: Some(BinEntry::Path(bin_rel.clone())),
                ..Default::default()
            },
        };
        let mut builder = Self::new(manifest)?;
        builder.add_bin(&safe_bin, bytes)?;
        Ok(builder)
    }

    /// Returns the parsed manifest associated with this builder.
    pub fn manifest(&self) -> &VaelManifest {
        &self.manifest
    }

    /// Returns the raw `vpkg.toml` text that will be embedded.
    pub fn manifest_toml(&self) -> &str {
        &self.manifest_toml
    }

    /// Sets the Zstandard compression level (defaults to `3`).
    pub fn compression_level(&mut self, level: i32) -> &mut Self {
        self.compression_level = level;
        self
    }

    /// Adds an executable binary under top-level `bin/` (mode `0o755`).
    ///
    /// Rejects non-`package` manifests (`external` and `meta` are manifest-only).
    /// Accepts `rel_path` with or without a leading `bin/` prefix.
    pub fn add_bin(&mut self, rel_path: &str, bytes: impl Into<Vec<u8>>) -> Outcome<&mut Self> {
        if self.manifest.package.kind != PackageKind::Package {
            return Err(CoreError::Archive(
                "only kind = \"package\" manifests can embed bin/ payloads".to_owned(),
            ));
        }
        let key = normalize_builder_key(rel_path, "bin")?;
        let data = bytes.into();
        ensure_file_size_within_limit(&key, data.len())?;
        self.entries.insert(key, (data, true));
        Ok(self)
    }

    /// Recursively collects executable binaries from `src_dir` into top-level `bin/`.
    ///
    /// Rejects symlinks and non-`package` manifests.
    pub fn add_bins_dir(&mut self, src_dir: &Path) -> Outcome<&mut Self> {
        if self.manifest.package.kind != PackageKind::Package {
            return Err(CoreError::Archive(
                "only kind = \"package\" manifests can embed bin/ directories".to_owned(),
            ));
        }
        ensure_real_directory(src_dir)?;
        collect_source_files(src_dir, "bin", true, &mut self.entries)?;
        Ok(self)
    }

    /// Adds an embedded non-binary payload file under `files/`.
    ///
    /// Rejects non-`package` manifests (`external` and `meta` are manifest-only) and
    /// refuses `files/bin/...` paths (use [`Self::add_bin`] instead).
    /// Accepts `rel_path` with or without a leading `files/` prefix.
    pub fn add_file(
        &mut self,
        rel_path: &str,
        bytes: impl Into<Vec<u8>>,
        executable: bool,
    ) -> Outcome<&mut Self> {
        if self.manifest.package.kind != PackageKind::Package {
            return Err(CoreError::Archive(
                "only kind = \"package\" manifests can embed files/ payloads".to_owned(),
            ));
        }
        let key = normalize_builder_key(rel_path, "files")?;
        reject_files_bin_entry(&key)?;
        let data = bytes.into();
        ensure_file_size_within_limit(&key, data.len())?;
        self.entries.insert(key, (data, executable));
        Ok(self)
    }

    /// Recursively collects payload files from `src_dir` into `files/`.
    ///
    /// Rejects symlinks, `files/bin/...` subdirectories, and non-`package` manifests.
    pub fn add_dir(&mut self, src_dir: &Path) -> Outcome<&mut Self> {
        if self.manifest.package.kind != PackageKind::Package {
            return Err(CoreError::Archive(
                "only kind = \"package\" manifests can embed files/ directories".to_owned(),
            ));
        }
        ensure_real_directory(src_dir)?;
        collect_source_files(src_dir, "files", false, &mut self.entries)?;
        Ok(self)
    }

    /// Adds an install/uninstall script or helper module under `scripts/`.
    ///
    /// Rejects `kind = "meta"` manifests (which cannot execute scripts).
    /// Accepts `rel_path` with or without a leading `scripts/` prefix.
    pub fn add_script(&mut self, rel_path: &str, bytes: impl Into<Vec<u8>>) -> Outcome<&mut Self> {
        if self.manifest.package.kind == PackageKind::Meta {
            return Err(CoreError::Archive(
                "kind = \"meta\" manifests cannot embed scripts/".to_owned(),
            ));
        }
        let key = normalize_builder_key(rel_path, "scripts")?;
        let data = bytes.into();
        ensure_file_size_within_limit(&key, data.len())?;
        self.entries.insert(key, (data, false));
        Ok(self)
    }

    /// Recursively collects script modules from `src_dir` into `scripts/`.
    ///
    /// Rejects symlinks and `kind = "meta"` manifests.
    pub fn add_scripts_dir(&mut self, src_dir: &Path) -> Outcome<&mut Self> {
        if self.manifest.package.kind == PackageKind::Meta {
            return Err(CoreError::Archive(
                "kind = \"meta\" manifests cannot embed scripts/".to_owned(),
            ));
        }
        ensure_real_directory(src_dir)?;
        collect_source_files(src_dir, "scripts", false, &mut self.entries)?;
        Ok(self)
    }

    /// Finalizes and encodes the deterministic `.vpkg` archive into an in-memory buffer.
    pub fn build_bytes(&self) -> Outcome<(Vec<u8>, VpkgMetadata)> {
        self.verify_declared_scripts()?;
        self.verify_declared_payloads()?;

        // +1 accounts for CHECKSUMS.sha256 appended below.
        if self.entries.len() + 1 > MAX_VPKG_ENTRIES {
            return Err(CoreError::Archive(".vpkg exceeds entry limit".to_owned()));
        }

        let mut total_bytes = 0u64;
        for (rel, (bytes, _)) in &self.entries {
            ensure_file_size_within_limit(rel, bytes.len())?;
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if total_bytes > MAX_VPKG_TOTAL_BYTES {
                return Err(CoreError::Archive(
                    ".vpkg exceeds total uncompressed size limit".to_owned(),
                ));
            }
        }

        let mut final_entries = self.entries.clone();
        let mut checksum_lines = String::new();
        for (rel, (bytes, _)) in &final_entries {
            let digest = sha256_hex(bytes);
            checksum_lines.push_str(&format!("{digest}  {rel}\n"));
        }
        final_entries.insert(
            "CHECKSUMS.sha256".to_owned(),
            (checksum_lines.into_bytes(), false),
        );

        let mut tar_buf = Vec::new();
        {
            let mut builder = Builder::new(&mut tar_buf);
            for (rel, (bytes, executable)) in &final_entries {
                let mut header = Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(if *executable { 0o755 } else { 0o644 });
                header.set_uid(0);
                header.set_gid(0);
                header.set_mtime(0);
                header.set_cksum();
                builder
                    .append_data(&mut header, rel, Cursor::new(bytes))
                    .map_err(|e| {
                        CoreError::Archive(format!("failed to write tar entry {rel}: {e}"))
                    })?;
            }
            builder
                .finish()
                .map_err(|e| CoreError::Archive(format!("failed to finalize tar: {e}")))?;
        }

        let compressed = zstd::stream::encode_all(Cursor::new(&tar_buf), self.compression_level)
            .map_err(|e| CoreError::Archive(format!("zstd compression failed: {e}")))?;
        let archive_sha256 = sha256_hex(&compressed);
        let archive_bytes = compressed.len() as u64;

        let payload_count = final_entries
            .keys()
            .filter(|k| *k != "CHECKSUMS.sha256" && *k != "vpkg.toml" && *k != "vpkg.json")
            .count();

        let metadata = VpkgMetadata {
            id: self.manifest.package.id.clone(),
            version: self.manifest.package.version.clone(),
            sha256: archive_sha256,
            archive_bytes,
            file_count: payload_count,
        };
        Ok((compressed, metadata))
    }

    /// Writes the deterministic `.vpkg` archive to any `std::io::Write` sink.
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Outcome<VpkgMetadata> {
        let (compressed, metadata) = self.build_bytes()?;
        writer.write_all(&compressed)?;
        writer.flush()?;
        Ok(metadata)
    }

    /// Writes the deterministic `.vpkg` archive to `output_vpkg`, creating parent dirs if needed.
    pub fn write_file(&self, output_vpkg: &Path) -> Outcome<VpkgMetadata> {
        let (compressed, metadata) = self.build_bytes()?;
        if let Some(parent) = output_vpkg.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(output_vpkg)?;
        out_file.write_all(&compressed)?;
        out_file.flush()?;
        Ok(metadata)
    }

    /// Checks that all declarative package payloads were added to this builder.
    pub fn verify_declared_payloads(&self) -> Outcome<()> {
        if self.manifest.package.kind != PackageKind::Package {
            return Ok(());
        }
        let install = &self.manifest.install;
        let mut filtered_total = 0usize;
        let mut filtered_matched = 0usize;
        for bin in install.bin.iter().chain(&install.bins) {
            let spec = bin.to_spec();
            let src = spec.src;
            if src.starts_with("tmp:") || src.starts_with("app:") {
                continue;
            }
            let name = src.strip_prefix("bin/").unwrap_or(&src);
            let mut present = self.entries.contains_key(&format!("bin/{name}"))
                || self.entries.contains_key(&src);
            if !present && windows_exec_ext(name).is_none() {
                for ext in [".exe", ".cmd", ".bat"] {
                    let candidate_bin = format!("bin/{name}{ext}");
                    let candidate_raw = format!("{src}{ext}");
                    if self.entries.keys().any(|k| {
                        k.eq_ignore_ascii_case(&candidate_bin)
                            || k.eq_ignore_ascii_case(&candidate_raw)
                    }) {
                        present = true;
                        break;
                    }
                }
            }
            if spec.os.is_some() || spec.arch.is_some() {
                filtered_total += 1;
                filtered_matched += usize::from(present);
            } else if !present {
                return Err(CoreError::Archive(format!("missing payload {src:?}")));
            }
        }
        macro_rules! check_category {
            ($items:expr) => {{
                for item in $items {
                    let src = &item.src;
                    if src.starts_with("tmp:") {
                        continue;
                    }
                    let key = if src.starts_with("bin/") {
                        src.clone()
                    } else {
                        format!("files/{src}")
                    };
                    let present = self.entries.contains_key(&key);
                    if item.os.is_some() || item.arch.is_some() {
                        filtered_total += 1;
                        filtered_matched += usize::from(present);
                    } else {
                        if !present {
                            return Err(CoreError::Archive(format!("missing payload {src:?}")));
                        }
                    }
                }
            }};
        }
        check_category!(&install.files);
        check_category!(&install.fonts);
        check_category!(&install.icons);
        check_category!(&install.completions);
        check_category!(&install.man_pages);
        check_category!(&install.extract_archives);
        for dir in &install.copy_dirs {
            if dir.src.starts_with("tmp:") {
                continue;
            }
            let trimmed = dir.src.trim_end_matches('/');
            let present = if trimmed == "." {
                self.entries
                    .keys()
                    .any(|key| key.starts_with("files/") || key.starts_with("bin/"))
            } else {
                let prefix = format!("files/{trimmed}/");
                self.entries.keys().any(|key| key.starts_with(&prefix))
            };
            if dir.os.is_some() || dir.arch.is_some() {
                filtered_total += 1;
                filtered_matched += usize::from(present);
            } else if !present {
                return Err(CoreError::Archive(format!(
                    "missing payload directory {:?}",
                    dir.src
                )));
            }
        }
        if filtered_total > 0 && filtered_matched == 0 {
            return Err(CoreError::Archive("missing all filtered payloads".into()));
        }
        Ok(())
    }

    fn verify_declared_scripts(&self) -> Outcome<()> {
        for script in [
            self.manifest.install.script.as_deref(),
            self.manifest.install.uninstall_script.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let normalized = script.strip_prefix("scripts/").unwrap_or(script);
            let full = format!("scripts/{normalized}");
            if !self.entries.contains_key(script) && !self.entries.contains_key(&full) {
                return Err(CoreError::Archive(format!(
                    "manifest script {script:?} was not added to .vpkg archive"
                )));
            }
        }
        Ok(())
    }
}

fn windows_exec_ext(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        Some(".exe")
    } else if lower.ends_with(".cmd") {
        Some(".cmd")
    } else if lower.ends_with(".bat") {
        Some(".bat")
    } else {
        None
    }
}

/// Returns the artifact path with `.sig` appended.
pub fn signature_path_for(artifact: &Path) -> PathBuf {
    let mut path = artifact.as_os_str().to_os_string();
    path.push(".sig");
    PathBuf::from(path)
}

/// Signs a regular artifact and creates a new JSON sidecar without replacing existing files.
pub fn sign_artifact_file(
    artifact: &Path,
    key: &SigningKeyPair,
    sig_out: Option<&Path>,
) -> Outcome<(PathBuf, SignatureEnvelope)> {
    let envelope = key.sign_file(artifact)?;
    let path = sig_out.map_or_else(|| signature_path_for(artifact), Path::to_path_buf);
    if path == artifact {
        return Err(CoreError::Archive(
            "signature path must differ from artifact".into(),
        ));
    }
    let bytes = serde_json::to_vec_pretty(&envelope)
        .map_err(|e| CoreError::Archive(format!("signature serialization failed: {e}")))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    output.write_all(&bytes)?;
    Ok((path, envelope))
}

/// Reads a JSON signature from a regular non-symlink file, limited to 64 KiB.
pub fn read_signature_file(sig_path: &Path) -> Outcome<SignatureEnvelope> {
    let meta = fs::symlink_metadata(sig_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 65536 {
        return Err(CoreError::Archive("invalid signature file".into()));
    }
    let mut bytes = Vec::new();
    File::open(sig_path)?.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(CoreError::Archive("signature file too large".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| CoreError::Archive(format!("invalid signature JSON: {e}")))
}

/// Verifies an artifact against its sidecar and trusted keys.
pub fn verify_artifact_signature(
    artifact: &Path,
    sig_path: Option<&Path>,
    trusted_keys: &[VerifyingKey],
) -> Outcome<VerifyingKey> {
    let path = sig_path.map_or_else(|| signature_path_for(artifact), Path::to_path_buf);
    verify_envelope_against_keys(artifact, &read_signature_file(&path)?, trusted_keys)
}

/// Verifies the supplied artifact bytes against a sidecar and trusted keys.
pub fn verify_bytes_signature(
    bytes: &[u8],
    sig_path: &Path,
    trusted_keys: &[VerifyingKey],
) -> Outcome<VerifyingKey> {
    let envelope = read_signature_file(sig_path)?;
    for key in trusted_keys {
        if key.verify_bytes(bytes, &envelope).is_ok() {
            return Ok(key.clone());
        }
    }
    Err(CoreError::Archive(
        "signature does not match any trusted key".into(),
    ))
}

/// Ordered list of declarative manifest filenames recognized inside a source directory.
const DECLARATIVE_MANIFEST_FILENAMES: &[&str] =
    &["vpkg.json", "vpkg.toml", "vpkg.yaml", "vpkg.yml"];

/// Finds the highest-precedence declarative manifest file inside `source_dir` (`vpkg.json` >
/// `vpkg.toml` > `vpkg.yaml` > `vpkg.yml`), refusing symlinks.
pub fn discover_declarative_manifest(source_dir: &Path) -> Option<PathBuf> {
    for name in DECLARATIVE_MANIFEST_FILENAMES {
        let candidate = source_dir.join(name);
        if fs::symlink_metadata(&candidate)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
        {
            return Some(candidate);
        }
    }
    None
}

/// Packs `source_dir` into a deterministic `.vpkg` archive at `output_vpkg`.
///
/// Expected layout inside `source_dir`:
/// - Declarative manifest (`vpkg.json`, `vpkg.toml`, `vpkg.yaml`, or `vpkg.yml`)
/// - `bin/...` (optional executable binaries; only valid for `kind = "package"`)
/// - `files/...` (optional non-binary payload files; only valid for `kind = "package"`)
/// - `scripts/...` (optional `vaeljs-lite` scripts; valid for `kind = "package"` and `kind = "external"`)
///
/// `vpkg.json`, `vpkg.yaml`, and `vpkg.yml` sources are consolidated as canonical `vpkg.json`
/// inside the archive; `vpkg.toml` preserves exact manifest bytes for reproducible builds.
pub fn pack(source_dir: &Path, output_vpkg: &Path) -> Outcome<VpkgMetadata> {
    let manifest_path = discover_declarative_manifest(source_dir).ok_or_else(|| {
        CoreError::Archive(format!(
            "missing vpkg.json/vpkg.toml/vpkg.yaml in {}",
            source_dir.display()
        ))
    })?;
    let mut builder = if manifest_path.file_name().and_then(|s| s.to_str()) == Some("vpkg.toml") {
        let manifest_raw = fs::read_to_string(&manifest_path)?;
        VpkgBuilder::from_toml(manifest_raw)?
    } else {
        let manifest_raw = fs::read_to_string(&manifest_path)?;
        let format = ManifestFormat::from_path(&manifest_path)?;
        let manifest = VaelManifest::parse(&manifest_raw, format)?;
        VpkgBuilder::from_manifest_json(manifest)?
    };
    attach_source_dirs_and_write(&mut builder, source_dir, output_vpkg)
}

/// Packs an already-evaluated [`VaelManifest`] with `bin/`, `files/`, and `scripts/` from
/// `source_dir` into `output_vpkg` using canonical `vpkg.json`.
pub fn pack_manifest_json(
    manifest: VaelManifest,
    source_dir: &Path,
    output_vpkg: &Path,
) -> Outcome<VpkgMetadata> {
    let mut builder = VpkgBuilder::from_manifest_json(manifest)?;
    attach_source_dirs_and_write(&mut builder, source_dir, output_vpkg)
}

fn attach_source_dirs_and_write(
    builder: &mut VpkgBuilder,
    source_dir: &Path,
    output_vpkg: &Path,
) -> Outcome<VpkgMetadata> {
    let bin_dir = source_dir.join("bin");
    if bin_dir.exists() {
        builder.add_bins_dir(&bin_dir)?;
    }

    let files_dir = source_dir.join("files");
    if files_dir.exists() {
        builder.add_dir(&files_dir)?;
    }

    let scripts_dir = source_dir.join("scripts");
    if scripts_dir.exists() {
        builder.add_scripts_dir(&scripts_dir)?;
    }

    builder.write_file(output_vpkg)
}

/// Packs a single standalone binary at `bin_path` into a deterministic `.vpkg` archive
/// at `output_vpkg` without needing any manifest file or directory structure.
pub fn pack_binary(
    bin_path: &Path,
    id: PackageId,
    version: &str,
    bin_name: Option<&str>,
    output_vpkg: &Path,
) -> Outcome<VpkgMetadata> {
    let meta = fs::symlink_metadata(bin_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoreError::Archive(format!(
            "binary source {} must be a real regular file",
            bin_path.display()
        )));
    }
    let resolved_name = match bin_name {
        Some(n) => validate_filename(n)?,
        None => {
            let base = bin_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| CoreError::Archive("invalid binary filename".to_owned()))?;
            validate_filename(base)?
        }
    };
    let bytes = fs::read(bin_path)?;
    let builder = VpkgBuilder::for_binary(id, version, &resolved_name, bytes)?;
    builder.write_file(output_vpkg)
}

/// Inspects a `.vpkg` archive from raw bytes without buffering payload files or writing to disk.
pub fn inspect_bytes(raw_archive: &[u8]) -> Outcome<VpkgInspection> {
    let archive_sha256 = sha256_hex(raw_archive);
    let summary = stream_inspect_vpkg_entries(raw_archive)?;

    let (manifest_format, manifest_bytes) = summary.manifest_entry.ok_or_else(|| {
        CoreError::Archive("missing vpkg.json/vpkg.toml in .vpkg archive".to_owned())
    })?;
    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| CoreError::Archive("manifest in .vpkg is not valid UTF-8".to_owned()))?;
    let manifest = VaelManifest::parse(manifest_str, manifest_format)?;

    let checksum_bytes = summary
        .checksums_bytes
        .ok_or_else(|| CoreError::Archive("missing CHECKSUMS.sha256 in .vpkg".to_owned()))?;
    let checksums = parse_checksums_file(&checksum_bytes)?;
    verify_digest_map(&checksums, &summary.observed_digests)?;

    Ok(VpkgInspection {
        manifest,
        archive_sha256,
        checksums,
        entries: summary.entries.into_iter().collect(),
    })
}

/// Inspects a `.vpkg` archive read from any `std::io::Read` stream (bounded by `MAX_VPKG_TOTAL_BYTES`).
pub fn inspect_reader(reader: impl Read) -> Outcome<VpkgInspection> {
    let raw_archive = read_bounded_archive(reader)?;
    inspect_bytes(&raw_archive)
}

/// Inspects a `.vpkg` archive file in-memory without writing extracted files to disk.
pub fn inspect(vpkg_path: &Path) -> Outcome<VpkgInspection> {
    let raw_archive = fs::read(vpkg_path)?;
    inspect_bytes(&raw_archive)
}

/// Verifies archive-level SHA-256 (if provided) and per-file `CHECKSUMS.sha256`
/// from in-memory bytes, then unpacks payload files into `staging_dir`.
///
/// Works identically for both full embedded `.vpkg` archives and manifest-only
/// `.vpkg` containers (`kind = "external"` or `kind = "meta"`).
pub fn verify_and_extract_bytes(
    raw_archive: &[u8],
    expected_sha256: Option<&str>,
    staging_dir: &Path,
) -> Outcome<UnpackedVpkg> {
    let archive_sha256 = sha256_hex(raw_archive);
    if let Some(expected) = expected_sha256 {
        Checksum::sha256(expected)?.verify_bytes(raw_archive)?;
    }

    let entries = decode_vpkg_entries(raw_archive)?;
    let (manifest_toml, manifest) = match (entries.get("vpkg.json"), entries.get("vpkg.toml")) {
        (Some(_), Some(_)) => {
            return Err(CoreError::Archive(
                "archive cannot contain both vpkg.json and vpkg.toml".to_owned(),
            ));
        }
        (Some(json_bytes), None) => {
            let manifest_json = std::str::from_utf8(json_bytes)
                .map_err(|_| CoreError::Archive("vpkg.json is not valid UTF-8".to_owned()))?;
            let manifest = VaelManifest::parse(manifest_json, ManifestFormat::Json)?;
            let manifest_toml = manifest.to_toml_string()?;
            (manifest_toml, manifest)
        }
        (None, Some(toml_bytes)) => {
            let manifest_toml = std::str::from_utf8(toml_bytes)
                .map_err(|_| CoreError::Archive("vpkg.toml is not valid UTF-8".to_owned()))?
                .to_owned();
            let manifest = VaelManifest::parse(&manifest_toml, ManifestFormat::Toml)?;
            (manifest_toml, manifest)
        }
        (None, None) => {
            return Err(CoreError::Archive(
                "missing vpkg.json/vpkg.toml in .vpkg archive".to_owned(),
            ));
        }
    };

    let _checksums = parse_and_verify_checksums(&entries)?;

    fs::create_dir_all(staging_dir)?;
    let mut bin_files = Vec::new();
    let mut staging_files = Vec::new();
    let mut script_modules = BTreeMap::new();

    let mut seen_lower = BTreeSet::new();
    for (rel, bytes) in &entries {
        if !seen_lower.insert(rel.to_ascii_lowercase()) {
            return Err(CoreError::Archive(format!(
                "case-insensitive path collision in .vpkg: {rel}"
            )));
        }
        if rel == "vpkg.json" || rel == "vpkg.toml" || rel == "CHECKSUMS.sha256" {
            continue;
        }
        if let Some(stripped) = rel.strip_prefix("bin/") {
            if manifest.package.kind != PackageKind::Package {
                return Err(CoreError::Archive(
                    "only kind = \"package\" .vpkg archives may contain bin/ entries".to_owned(),
                ));
            }
            let rel_path = validate_relative_path(stripped)?;
            let dest = staging_dir.join("bin").join(&rel_path);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
            }
            bin_files.push(stripped.to_owned());
            staging_files.push(rel.clone());
        } else if let Some(stripped) = rel.strip_prefix("files/") {
            if manifest.package.kind != PackageKind::Package {
                return Err(CoreError::Archive(
                    "only kind = \"package\" .vpkg archives may contain files/ entries".to_owned(),
                ));
            }
            reject_files_bin_entry(rel)?;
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
        bin_files,
        staging_files,
        install_script,
        script_modules,
    })
}

/// Verifies and unpacks a `.vpkg` archive read from a stream (bounded by `MAX_VPKG_TOTAL_BYTES`).
pub fn verify_and_extract_reader(
    reader: impl Read,
    expected_sha256: Option<&str>,
    staging_dir: &Path,
) -> Outcome<UnpackedVpkg> {
    let raw_archive = read_bounded_archive(reader)?;
    verify_and_extract_bytes(&raw_archive, expected_sha256, staging_dir)
}

/// Verifies archive-level SHA-256 (if provided) and per-file `CHECKSUMS.sha256`
/// from `vpkg_path`, then unpacks payload files into `staging_dir`.
pub fn verify_and_extract(
    vpkg_path: &Path,
    expected_sha256: Option<&str>,
    staging_dir: &Path,
) -> Outcome<UnpackedVpkg> {
    let raw_archive = fs::read(vpkg_path)?;
    verify_and_extract_bytes(&raw_archive, expected_sha256, staging_dir)
}

fn read_bounded_archive(reader: impl Read) -> Outcome<Vec<u8>> {
    let mut raw_archive = Vec::new();
    reader
        .take(MAX_VPKG_TOTAL_BYTES + 1)
        .read_to_end(&mut raw_archive)?;
    if raw_archive.len() as u64 > MAX_VPKG_TOTAL_BYTES {
        return Err(CoreError::Archive(
            ".vpkg archive stream exceeds maximum compressed byte limit".to_owned(),
        ));
    }
    Ok(raw_archive)
}

fn normalize_builder_key(rel_path: &str, prefix: &str) -> Outcome<String> {
    validate_relative_path(rel_path)?;
    let with_slash = format!("{prefix}/");
    let stripped = rel_path.strip_prefix(&with_slash).unwrap_or(rel_path);
    validate_relative_path(stripped)?;
    let full = format!("{prefix}/{stripped}");
    validate_relative_path(&full)?;
    Ok(full)
}

fn ensure_file_size_within_limit(rel: &str, len: usize) -> Outcome<()> {
    if len as u64 > MAX_VPKG_FILE_BYTES {
        return Err(CoreError::Archive(format!(
            ".vpkg entry {rel} exceeds maximum file size limit ({MAX_VPKG_FILE_BYTES} bytes)"
        )));
    }
    Ok(())
}

fn ensure_real_directory(dir: &Path) -> Outcome<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::Archive(format!(
            "{} must be a real directory",
            dir.display()
        )));
    }
    Ok(())
}

struct StreamInspectionSummary {
    entries: BTreeSet<String>,
    observed_digests: BTreeMap<String, String>,
    manifest_entry: Option<(ManifestFormat, Vec<u8>)>,
    checksums_bytes: Option<Vec<u8>>,
}

fn check_vpkg_bomb_ratio(compressed_len: u64, extracted_so_far: u64) -> Outcome<()> {
    if extracted_so_far > RATIO_FLOOR_BYTES
        && extracted_so_far > compressed_len.saturating_mul(MAX_VPKG_DECOMPRESSION_RATIO)
    {
        return Err(CoreError::Archive(
            ".vpkg exceeded 100:1 decompression ratio guard".to_owned(),
        ));
    }
    Ok(())
}

fn stream_inspect_vpkg_entries(raw_archive: &[u8]) -> Outcome<StreamInspectionSummary> {
    let compressed_len = raw_archive.len() as u64;
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(raw_archive))
        .map_err(|e| CoreError::Archive(format!("invalid .vpkg zstd stream: {e}")))?;
    let mut archive = Archive::new(BufReader::new(decoder));
    let tar_entries = archive
        .entries()
        .map_err(|e| CoreError::Archive(format!("failed to read .vpkg tar headers: {e}")))?;

    let mut entries = BTreeSet::new();
    let mut seen_lower = BTreeSet::new();
    let mut observed_digests = BTreeMap::new();
    let mut manifest_entry = None;
    let mut checksums_bytes = None;
    let mut total_bytes = 0u64;
    let mut chunk = [0u8; 64 * 1024];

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
        let norm = validate_archive_entry_path(&raw_path)?;
        if !seen_lower.insert(norm.to_ascii_lowercase()) {
            return Err(CoreError::Archive(format!(
                "case-insensitive path collision in .vpkg: {norm}"
            )));
        }
        if !entries.insert(norm.clone()) {
            return Err(CoreError::Archive(format!(
                "duplicate entry in .vpkg archive: {norm}"
            )));
        }

        let header_size = entry.header().size().unwrap_or(0);
        if header_size > MAX_VPKG_FILE_BYTES {
            return Err(CoreError::Archive(
                ".vpkg entry exceeds file size limit".to_owned(),
            ));
        }

        if norm == "vpkg.json" || norm == "vpkg.toml" || norm == "CHECKSUMS.sha256" {
            let cap = if norm == "CHECKSUMS.sha256" {
                MAX_CHECKSUMS_ENTRY_BYTES
            } else {
                MAX_MANIFEST_ENTRY_BYTES
            };
            let mut buf = Vec::new();
            (&mut entry).take(cap + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > cap {
                return Err(CoreError::Archive(format!(
                    ".vpkg metadata entry {norm} exceeds size limit"
                )));
            }
            total_bytes = total_bytes.saturating_add(buf.len() as u64);
            if total_bytes > MAX_VPKG_TOTAL_BYTES {
                return Err(CoreError::Archive(
                    ".vpkg exceeds total extracted size limit".to_owned(),
                ));
            }
            check_vpkg_bomb_ratio(compressed_len, total_bytes)?;
            if norm == "vpkg.json" || norm == "vpkg.toml" {
                if manifest_entry.is_some() {
                    return Err(CoreError::Archive(
                        "archive cannot contain both vpkg.json and vpkg.toml".to_owned(),
                    ));
                }
                let fmt = if norm == "vpkg.json" {
                    ManifestFormat::Json
                } else {
                    ManifestFormat::Toml
                };
                observed_digests.insert(norm, sha256_hex(&buf));
                manifest_entry = Some((fmt, buf));
            } else {
                checksums_bytes = Some(buf);
            }
            continue;
        }

        let mut hasher = Sha256Hasher::new();
        let mut entry_bytes = 0u64;
        loop {
            let n = entry.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            entry_bytes = entry_bytes.saturating_add(n as u64);
            if entry_bytes > MAX_VPKG_FILE_BYTES {
                return Err(CoreError::Archive(
                    ".vpkg entry exceeded file size limit".to_owned(),
                ));
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_VPKG_TOTAL_BYTES {
                return Err(CoreError::Archive(
                    ".vpkg exceeds total extracted size limit".to_owned(),
                ));
            }
            check_vpkg_bomb_ratio(compressed_len, total_bytes)?;
            hasher.update(&chunk[..n]);
        }
        observed_digests.insert(norm, hasher.finalize_hex());
    }

    Ok(StreamInspectionSummary {
        entries,
        observed_digests,
        manifest_entry,
        checksums_bytes,
    })
}

fn validate_archive_entry_path(raw_path: &Path) -> Outcome<String> {
    let norm = normalize_tar_rel_path(raw_path)?;
    if norm != "vpkg.json"
        && norm != "vpkg.toml"
        && norm != "CHECKSUMS.sha256"
        && !norm.starts_with("bin/")
        && !norm.starts_with("files/")
        && !norm.starts_with("scripts/")
    {
        return Err(CoreError::Archive(format!(
            "unexpected entry outside vpkg.json/vpkg.toml/bin/files/scripts in .vpkg: {norm}"
        )));
    }
    reject_files_bin_entry(&norm)?;
    Ok(norm)
}

fn decode_vpkg_entries(raw_archive: &[u8]) -> Outcome<BTreeMap<String, Vec<u8>>> {
    let compressed_len = raw_archive.len() as u64;
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(raw_archive))
        .map_err(|e| CoreError::Archive(format!("invalid .vpkg zstd stream: {e}")))?;
    let mut archive = Archive::new(BufReader::new(decoder));
    let tar_entries = archive
        .entries()
        .map_err(|e| CoreError::Archive(format!("failed to read .vpkg tar headers: {e}")))?;

    let mut out = BTreeMap::new();
    let mut seen_lower = BTreeSet::new();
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
        let norm = validate_archive_entry_path(&raw_path)?;
        if !seen_lower.insert(norm.to_ascii_lowercase()) {
            return Err(CoreError::Archive(format!(
                "case-insensitive path collision in .vpkg: {norm}"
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
        check_vpkg_bomb_ratio(compressed_len, total_bytes)?;

        if out.insert(norm.clone(), buf).is_some() {
            return Err(CoreError::Archive(format!(
                "duplicate entry in .vpkg archive: {norm}"
            )));
        }
    }
    Ok(out)
}

fn parse_checksums_file(raw: &[u8]) -> Outcome<BTreeMap<String, String>> {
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
    Ok(expected)
}

fn verify_digest_map(
    expected: &BTreeMap<String, String>,
    observed: &BTreeMap<String, String>,
) -> Outcome<()> {
    for (path, actual) in observed {
        let exp = expected
            .get(path)
            .ok_or_else(|| CoreError::Archive(format!("unchecksummed file in .vpkg: {path}")))?;
        if actual != exp {
            return Err(CoreError::ChecksumMismatch {
                expected: exp.clone(),
                actual: actual.clone(),
            });
        }
    }
    for path in expected.keys() {
        if !observed.contains_key(path) {
            return Err(CoreError::Archive(format!(
                "CHECKSUMS.sha256 references missing entry: {path}"
            )));
        }
    }
    Ok(())
}

fn parse_and_verify_checksums(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Outcome<BTreeMap<String, String>> {
    let raw = entries
        .get("CHECKSUMS.sha256")
        .ok_or_else(|| CoreError::Archive("missing CHECKSUMS.sha256 in .vpkg".to_owned()))?;
    let expected = parse_checksums_file(raw)?;
    let observed: BTreeMap<String, String> = entries
        .iter()
        .filter(|(path, _)| path.as_str() != "CHECKSUMS.sha256")
        .map(|(path, bytes)| (path.clone(), sha256_hex(bytes)))
        .collect();
    verify_digest_map(&expected, &observed)?;
    Ok(expected)
}

fn reject_files_bin_entry(norm: &str) -> Outcome<()> {
    if let Some(after_files) = norm.strip_prefix("files/") {
        let first_seg = after_files.split('/').next().unwrap_or("");
        if first_seg.eq_ignore_ascii_case("bin") {
            return Err(CoreError::Archive(format!(
                "binaries must be placed in top-level bin/ rather than {norm}"
            )));
        }
    }
    Ok(())
}

fn collect_source_files(
    dir: &Path,
    prefix: &str,
    force_executable: bool,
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
        reject_files_bin_entry(&rel)?;
        if meta.is_dir() {
            collect_source_files(&path, &rel, force_executable, out)?;
        } else if meta.is_file() {
            let bytes = fs::read(&path)?;
            ensure_file_size_within_limit(&rel, bytes.len())?;
            let executable = force_executable || is_executable(&meta);
            out.insert(rel, (bytes, executable));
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
