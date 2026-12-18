//! Cross-platform atomic self-update for the managed `vget` and `vpm` binaries.
//!
//! Updates are resolved from GitHub Release archives (`latest.txt` plus
//! `SHA256SUMS.txt` under the release base), verified against SHA-256 before
//! extraction, extracted under tight entry/size budgets, and swapped into the
//! install directory transactionally: both binaries are staged first, then
//! renamed into place with rollback to `.old` backups if any rename fails.
//!
//! The release matrix, tag rules, and size caps mirror `install.sh` and
//! `.github/workflows/release.yml` exactly.

use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    Checksum, CoreError, InstallScope, Outcome, PackageId, SafeRoot, TargetArch, TargetOs,
    checksum::sha256_reader,
};
use vaelget_manifest::ArchiveFormat;

use crate::archive::{EphemeralDirSink, ExtractionBudget, extract_archive_file_with_options};
use crate::download::{download_to_path_bounded, validate_https_host};
use crate::user_path::{WindowsPathStatus, ensure_windows_user_path};

/// Default GitHub Release download base (mirrors `install.sh`).
pub const DEFAULT_RELEASE_BASE: &str = "https://github.com/vaelworks/vaelget/releases/download";
/// Default `latest.txt` URL (mirrors `install.sh`).
pub const DEFAULT_LATEST_URL: &str =
    "https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/latest.txt";
/// Managed self binaries updated atomically, in swap order.
pub const MANAGED_SELF_BINARIES: &[&str] = &["vget", "vpm"];
/// Maximum `latest.txt` download size in bytes (128 B).
pub const MAX_LATEST_BYTES: u64 = 128;
/// Maximum `SHA256SUMS.txt` download size in bytes (1 MiB).
pub const MAX_SUMS_BYTES: u64 = 1024 * 1024;
/// Maximum release archive download size in bytes (100 MiB).
pub const MAX_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum entries allowed in a release archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 256;
/// Maximum release tag length in bytes.
pub const MAX_TAG_LEN: usize = 80;

/// Release target resolved from an OS, architecture, and (Linux) libc flavor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseTarget {
    /// Release slug, e.g. `linux-amd64-glibc` or `macos-arm64`.
    pub slug: String,
    /// Target operating system.
    pub os: TargetOs,
    /// Target CPU architecture.
    pub arch: TargetArch,
    /// Linux libc flavor (`glibc`/`musl`); `None` on macOS/Windows.
    pub libc: Option<String>,
    /// Archive container format for this target.
    pub archive_format: ArchiveFormat,
    /// Archive extension (`tar.gz` or `zip`).
    pub archive_ext: &'static str,
    /// Binary filename suffix (`.exe` on Windows, empty elsewhere).
    pub bin_suffix: &'static str,
}

fn arch_slug(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "amd64",
        TargetArch::Aarch64 => "arm64",
        TargetArch::X86 => "amd32",
        TargetArch::Arm => "arm32",
        TargetArch::Riscv64 => "riscv64",
        TargetArch::Any => "any",
    }
}

impl ReleaseTarget {
    fn build(
        slug: String,
        os: TargetOs,
        arch: TargetArch,
        libc: Option<String>,
        archive_format: ArchiveFormat,
        archive_ext: &'static str,
        bin_suffix: &'static str,
    ) -> Self {
        Self {
            slug,
            os,
            arch,
            libc,
            archive_format,
            archive_ext,
            bin_suffix,
        }
    }

    /// Detects a supported release target for `os`/`arch`.
    ///
    /// `libc_override` must be `glibc` or `musl` when present; it is only
    /// meaningful on Linux (matching `install.sh`, where the libc flavor is
    /// ignored on macOS/Windows). When no override is given on Linux,
    /// `running_is_musl` selects `musl` instead of the `glibc` default.
    ///
    /// Supported slugs are exactly the 10-target release matrix in
    /// `.github/workflows/release.yml`; anything else (for example
    /// `windows-amd32`, `linux-amd32-musl`, `linux-arm32-musl`, `riscv64`,
    /// or `any`) is rejected with a clear error.
    pub fn detect(
        os: TargetOs,
        arch: TargetArch,
        libc_override: Option<&str>,
        running_is_musl: bool,
    ) -> Outcome<Self> {
        let validated_libc = match libc_override {
            Some("glibc") => Some("glibc"),
            Some("musl") => Some("musl"),
            Some(other) => {
                return Err(CoreError::Installer(format!(
                    "unsupported libc '{other}' (expected glibc or musl)"
                )));
            }
            None => None,
        };
        match os {
            TargetOs::Linux => {
                let libc: &'static str =
                    validated_libc.unwrap_or(if running_is_musl { "musl" } else { "glibc" });
                let slug = format!("linux-{}-{libc}", arch_slug(arch));
                let supported = matches!(
                    (arch, libc),
                    (TargetArch::X86_64, "glibc")
                        | (TargetArch::X86_64, "musl")
                        | (TargetArch::X86, "glibc")
                        | (TargetArch::Arm, "glibc")
                        | (TargetArch::Aarch64, "glibc")
                        | (TargetArch::Aarch64, "musl")
                );
                if supported {
                    Ok(Self::build(
                        slug,
                        os,
                        arch,
                        Some(libc.to_owned()),
                        ArchiveFormat::TarGz,
                        "tar.gz",
                        "",
                    ))
                } else if matches!(
                    (arch, libc),
                    (TargetArch::X86, "musl") | (TargetArch::Arm, "musl")
                ) {
                    Err(CoreError::Installer(format!(
                        "unsupported target: {slug} ({slug} is not shipped; use linux-{}-glibc)",
                        arch_slug(arch)
                    )))
                } else {
                    Err(CoreError::Installer(format!("unsupported target: {slug}")))
                }
            }
            TargetOs::Macos => {
                let slug = format!("macos-{}", arch_slug(arch));
                match arch {
                    TargetArch::X86_64 | TargetArch::Aarch64 => Ok(Self::build(
                        slug,
                        os,
                        arch,
                        None,
                        ArchiveFormat::TarGz,
                        "tar.gz",
                        "",
                    )),
                    _ => Err(CoreError::Installer(format!("unsupported target: {slug}"))),
                }
            }
            TargetOs::Windows => {
                let slug = format!("windows-{}", arch_slug(arch));
                match arch {
                    TargetArch::X86_64 | TargetArch::Aarch64 => Ok(Self::build(
                        slug,
                        os,
                        arch,
                        None,
                        ArchiveFormat::Zip,
                        "zip",
                        ".exe",
                    )),
                    TargetArch::X86 => Err(CoreError::Installer(format!(
                        "unsupported target: {slug} ({slug} is not shipped)"
                    ))),
                    _ => Err(CoreError::Installer(format!("unsupported target: {slug}"))),
                }
            }
            TargetOs::Any => Err(CoreError::Installer(format!(
                "unsupported target: {}-{}",
                os.as_str(),
                arch_slug(arch)
            ))),
        }
    }

    /// Detects the release target for the current host.
    ///
    /// Uses [`TargetOs::current`], [`TargetArch::current`], and
    /// `cfg!(target_env = "musl")` for auto-detection; `libc_override`
    /// forces a Linux libc flavor when given.
    pub fn current(libc_override: Option<&str>) -> Outcome<Self> {
        Self::detect(
            TargetOs::current(),
            TargetArch::current(),
            libc_override,
            cfg!(target_env = "musl"),
        )
    }

    /// Returns the release archive asset name for a bare (no `v`) version.
    pub fn asset_name(&self, bare_version: &str) -> String {
        format!("vaelget-{bare_version}-{}.{}", self.slug, self.archive_ext)
    }
}

/// Owned wire form of [`ReleaseTarget`] used for deserialization, since
/// `archive_ext`/`bin_suffix` are `&'static str` and cannot be borrowed
/// from an owned input buffer by a derived `Deserialize`.
#[derive(Deserialize)]
struct ReleaseTargetWire {
    slug: String,
    os: TargetOs,
    arch: TargetArch,
    libc: Option<String>,
    archive_format: ArchiveFormat,
    archive_ext: String,
    bin_suffix: String,
}

impl<'de> Deserialize<'de> for ReleaseTarget {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = ReleaseTargetWire::deserialize(deserializer)?;
        let detected = ReleaseTarget::detect(
            wire.os,
            wire.arch,
            wire.libc.as_deref(),
            wire.libc.as_deref() == Some("musl"),
        )
        .map_err(serde::de::Error::custom)?;
        if detected.slug != wire.slug
            || detected.archive_format != wire.archive_format
            || detected.archive_ext != wire.archive_ext
            || detected.bin_suffix != wire.bin_suffix
        {
            return Err(serde::de::Error::custom(
                "inconsistent release target fields",
            ));
        }
        Ok(detected)
    }
}

/// Fallback used only by [`SelfUpdateOptions::default`] on hosts whose
/// current target is unsupported (so `Default` can never panic).
fn fallback_release_target() -> ReleaseTarget {
    ReleaseTarget::build(
        "linux-amd64-glibc".to_owned(),
        TargetOs::Linux,
        TargetArch::X86_64,
        Some("glibc".to_owned()),
        ArchiveFormat::TarGz,
        "tar.gz",
        "",
    )
}

/// Comparison between the current version and the resolved release version.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SelfUpdateComparison {
    /// The release is newer than the current version.
    UpdateAvailable,
    /// The release equals the current version.
    UpToDate,
    /// The release is older than the current version.
    Downgrade,
}

/// Outcome status of a [`perform_self_update`] call.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SelfUpdateStatus {
    /// Both managed binaries were replaced.
    Updated,
    /// Already at the target version; nothing was downloaded or changed.
    UpToDate,
    /// Dry run: the plan was computed but no archive was fetched or changed.
    DryRun,
}

/// Options controlling a self-update check/perform.
///
/// `requested_version` (explicit `--version` tag) overrides `latest_url`.
/// Downloads are HTTPS-only unless `allow_file_urls` is set (intended for
/// offline tests and mirrors). `sandboxed` (true under `--root`) skips host
/// Windows `PATH` modification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SelfUpdateOptions {
    /// Currently installed version (default: crate version).
    pub current_version: String,
    /// Explicit release tag/version to install; overrides `latest_url`.
    pub requested_version: Option<String>,
    /// Directory receiving `vget`/`vpm` (their live bin directory).
    pub install_dir: PathBuf,
    /// Release download base URL (default: [`DEFAULT_RELEASE_BASE`]).
    pub release_base: String,
    /// `latest.txt` URL (default: [`DEFAULT_LATEST_URL`]).
    pub latest_url: String,
    /// Release target (default: [`ReleaseTarget::current`]).
    pub target: ReleaseTarget,
    /// Allow reinstalling the same version and downgrading.
    pub force: bool,
    /// Compute the plan without downloading the archive or mutating disk.
    pub dry_run: bool,
    /// True under `--root`: never modify host state such as Windows `PATH`.
    pub sandboxed: bool,
    /// Allow `file://` URLs (default false: HTTPS-only).
    pub allow_file_urls: bool,
}

impl Default for SelfUpdateOptions {
    fn default() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            requested_version: None,
            install_dir: PathBuf::new(),
            release_base: DEFAULT_RELEASE_BASE.to_owned(),
            latest_url: DEFAULT_LATEST_URL.to_owned(),
            target: ReleaseTarget::current(None).unwrap_or_else(|_| fallback_release_target()),
            force: false,
            dry_run: false,
            sandboxed: false,
            allow_file_urls: false,
        }
    }
}

impl SelfUpdateOptions {
    /// Creates options for `install_dir` with the current host target and
    /// crate version, rejecting hosts outside the supported release matrix.
    pub fn new(install_dir: impl Into<PathBuf>) -> Outcome<Self> {
        Ok(Self {
            install_dir: install_dir.into(),
            target: ReleaseTarget::current(None)?,
            ..Self::default()
        })
    }
}

/// Resolved self-update plan produced by [`check_self_update`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SelfUpdatePlan {
    /// Currently installed bare version.
    pub current_version: String,
    /// Target bare release version (no leading `v`).
    pub target_version: String,
    /// Target release tag (normalized `v<bare>`).
    pub target_tag: String,
    /// Comparison of target against the current version.
    pub comparison: SelfUpdateComparison,
    /// Release target slug (e.g. `linux-amd64-glibc`).
    pub target_slug: String,
    /// Release archive asset filename.
    pub asset_name: String,
    /// Fully resolved archive download URL.
    pub archive_url: String,
    /// Fully resolved `SHA256SUMS.txt` download URL.
    pub sums_url: String,
    /// Directory receiving the managed binaries.
    pub install_dir: PathBuf,
    /// Destination paths `[install_dir/vget<suffix>, install_dir/vpm<suffix>]`.
    pub binaries: Vec<PathBuf>,
}

/// Per-binary result of a successful atomic swap.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BinaryUpdateResult {
    /// Managed binary name (`vget` or `vpm`).
    pub name: String,
    /// Destination path that was replaced.
    pub path: PathBuf,
    /// SHA-256 hex digest of the installed bytes.
    pub sha256: String,
    /// Whether a previous binary existed at `path`.
    pub replaced_existing: bool,
    /// Leftover `.old` backup that could not be removed (expected for a
    /// running executable on Windows); `None` when cleaned up.
    pub pending_old_cleanup: Option<PathBuf>,
}

/// Report returned by [`perform_self_update`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelfUpdateReport {
    /// What happened (updated, already up to date, or dry run).
    pub status: SelfUpdateStatus,
    /// The plan that was executed.
    pub plan: SelfUpdatePlan,
    /// Verified SHA-256 of the release archive; `None` when not downloaded.
    pub archive_sha256: Option<String>,
    /// Per-binary results in [`MANAGED_SELF_BINARIES`] order.
    pub updated_binaries: Vec<BinaryUpdateResult>,
    /// Windows user-`PATH` outcome when applicable (`None` when sandboxed
    /// or on the no-op paths).
    pub windows_path_status: Option<WindowsPathStatus>,
}

/// Validates and normalizes a release tag.
///
/// Trims whitespace/CR/LF, rejects empty values, tags over
/// [`MAX_TAG_LEN`] bytes, control characters, `/`, `\`, `?`, `#`, `@`,
/// `..`, and `+` build metadata. Accepts an optional leading `v`,
/// normalizes to `v<bare>`, checks `<digits>.<digits>.<digits>` with an
/// optional `-[0-9A-Za-z.-]+` prerelease, and parses with
/// `semver::Version::parse`. Returns `(normalized_tag, version)`.
pub fn validate_release_tag(raw: &str) -> Outcome<(String, semver::Version)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Installer("release version is empty".to_owned()));
    }
    if trimmed.len() > MAX_TAG_LEN {
        return Err(CoreError::Installer(format!(
            "release version is too long (>{MAX_TAG_LEN} bytes)"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::Installer(
            "release version contains control characters".to_owned(),
        ));
    }
    for bad in ['/', '\\', '?', '#', '@', '+'] {
        if trimmed.contains(bad) {
            return Err(CoreError::Installer(format!(
                "invalid release version: contains '{bad}'"
            )));
        }
    }
    if trimmed.contains("..") {
        return Err(CoreError::Installer(
            "invalid release version: contains '..'".to_owned(),
        ));
    }
    let bare = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if !is_valid_bare_version(bare) {
        return Err(CoreError::Installer(format!(
            "invalid release version: {trimmed}"
        )));
    }
    let version = semver::Version::parse(bare).map_err(|error| {
        CoreError::Installer(format!("invalid release version {bare}: {error}"))
    })?;
    Ok((format!("v{bare}"), version))
}

/// Checks `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$` without a regex engine.
fn is_valid_bare_version(bare: &str) -> bool {
    let (core, prerelease) = match bare.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (bare, None),
    };
    let mut parts = core.split('.');
    for _ in 0..3 {
        match parts.next() {
            Some(part) if !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()) => {}
            _ => return false,
        }
    }
    if parts.next().is_some() {
        return false;
    }
    match prerelease {
        Some(pre) => {
            !pre.is_empty()
                && pre
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
        }
        None => true,
    }
}

/// Returns the lowercase SHA-256 hex digest for `asset_name` in
/// `SHA256SUMS.txt` contents.
///
/// Parses `<hex><whitespace>[*]<filename>` lines, ignoring blank lines and
/// stripping one optional leading `*` binary marker from the filename.
/// Rejects a missing entry, a malformed 64-hex digest for the asset, and
/// duplicate entries for the asset with conflicting digests.
pub fn parse_sha256sums(contents: &str, asset_name: &str) -> Outcome<String> {
    if asset_name.is_empty() {
        return Err(CoreError::Installer(
            "SHA256SUMS.txt asset name is empty".to_owned(),
        ));
    }
    let mut found: Option<String> = None;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(split) = line.find(|ch: char| ch.is_whitespace()) else {
            continue;
        };
        let hex = &line[..split];
        let mut filename = line[split..].trim();
        if let Some(stripped) = filename.strip_prefix('*') {
            filename = stripped.trim_start();
        }
        if filename != asset_name {
            continue;
        }
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(CoreError::Installer(format!(
                "malformed SHA-256 entry for {asset_name} in SHA256SUMS.txt"
            )));
        }
        let normalized = hex.to_ascii_lowercase();
        match &found {
            None => found = Some(normalized),
            Some(previous) if *previous == normalized => {}
            Some(_) => {
                return Err(CoreError::Installer(format!(
                    "conflicting SHA-256 entries for {asset_name} in SHA256SUMS.txt"
                )));
            }
        }
    }
    found.ok_or_else(|| {
        CoreError::Installer(format!(
            "checksum for {asset_name} not found in SHA256SUMS.txt"
        ))
    })
}

fn validate_install_path(path: &Path, label: &str) -> Outcome<()> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::Installer(format!("{label} is empty")));
    }
    if path.to_string_lossy().chars().any(char::is_control) {
        return Err(CoreError::Installer(format!(
            "{label} contains control characters"
        )));
    }
    Ok(())
}

/// Resolves the directory that receives updated `vget`/`vpm` binaries.
///
/// Precedence: (1) `--root` sandbox `root/user/bin`; (2) explicit install
/// dir; (3) `VAELGET_INSTALL_DIR`-style env install dir; (4) the parent
/// directory of the running executable, where the live binaries actually
/// live; (5) the user-scope platform bin root from [`PlatformRoots`]
/// (honoring `XDG_BIN_HOME`, `~/.local/bin` on Unix, and
/// `%LOCALAPPDATA%\Programs\bin` on Windows). Empty paths and paths with
/// control characters are rejected.
pub fn resolve_self_update_install_dir(
    explicit_install_dir: Option<&Path>,
    env_install_dir: Option<&Path>,
    current_exe: Option<&Path>,
    host: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
) -> Outcome<PathBuf> {
    if let Some(root) = sandbox_root {
        validate_install_path(root, "sandbox root")?;
        return Ok(root.join("user").join("bin"));
    }
    if let Some(dir) = explicit_install_dir {
        validate_install_path(dir, "install directory")?;
        return Ok(dir.to_path_buf());
    }
    if let Some(dir) = env_install_dir {
        validate_install_path(dir, "install directory")?;
        return Ok(dir.to_path_buf());
    }
    if let Some(exe) = current_exe
        && let Some(parent) = exe.parent()
        && !parent.as_os_str().is_empty()
    {
        validate_install_path(parent, "current executable directory")?;
        return Ok(parent.to_path_buf());
    }
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        host,
        bases,
        &PackageId::new("vaelworks/vaelget")?,
        None,
    )?;
    Ok(roots.get(SafeRoot::Bin).to_path_buf())
}

fn validate_release_base(base: &str, allow_file_urls: bool) -> Outcome<String> {
    let trimmed = base.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Installer("release base URL is empty".to_owned()));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::Installer(
            "release base URL contains control characters".to_owned(),
        ));
    }
    let trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CoreError::Installer("release base URL is empty".to_owned()));
    }
    if allow_file_urls
        && let Some(rest) = trimmed.strip_prefix("file://")
        && !rest.is_empty()
    {
        return Ok(trimmed.to_owned());
    }
    validate_https_host(trimmed, &[])?;
    Ok(trimmed.to_owned())
}

fn parse_current_version(raw: &str) -> Outcome<semver::Version> {
    let trimmed = raw.trim();
    let bare = trimmed.strip_prefix('v').unwrap_or(trimmed);
    semver::Version::parse(bare)
        .map_err(|error| CoreError::Installer(format!("invalid current version {bare}: {error}")))
}

/// Resolves the target release and builds a [`SelfUpdatePlan`] without
/// mutating the install directory.
///
/// The target tag comes from `requested_version` when set, otherwise from
/// a bounded (128 B, HTTPS-only unless `allow_file_urls`) `latest.txt`
/// download into a private temp file.
pub fn check_self_update(opts: &SelfUpdateOptions) -> Outcome<SelfUpdatePlan> {
    let current = parse_current_version(&opts.current_version)?;
    let (target_tag, target_version) = match &opts.requested_version {
        Some(requested) => validate_release_tag(requested)?,
        None => {
            let temp = tempfile::Builder::new()
                .prefix("vaelget-latest-")
                .tempfile()?;
            download_to_path_bounded(
                &opts.latest_url,
                temp.path(),
                opts.allow_file_urls,
                &[],
                MAX_LATEST_BYTES,
            )?;
            let contents = fs::read_to_string(temp.path())?;
            validate_release_tag(&contents)?
        }
    };
    let base = validate_release_base(&opts.release_base, opts.allow_file_urls)?;
    let bare_target = target_version.to_string();
    let asset_name = opts.target.asset_name(&bare_target);
    let archive_url = format!("{base}/{target_tag}/{asset_name}");
    let sums_url = format!("{base}/{target_tag}/SHA256SUMS.txt");
    let comparison = match target_version.cmp(&current) {
        std::cmp::Ordering::Greater => SelfUpdateComparison::UpdateAvailable,
        std::cmp::Ordering::Equal => SelfUpdateComparison::UpToDate,
        std::cmp::Ordering::Less => SelfUpdateComparison::Downgrade,
    };
    let binaries = MANAGED_SELF_BINARIES
        .iter()
        .map(|name| {
            opts.install_dir
                .join(format!("{name}{}", opts.target.bin_suffix))
        })
        .collect();
    Ok(SelfUpdatePlan {
        current_version: current.to_string(),
        target_version: bare_target,
        target_tag,
        comparison,
        target_slug: opts.target.slug.clone(),
        asset_name,
        archive_url,
        sums_url,
        install_dir: opts.install_dir.clone(),
        binaries,
    })
}

fn sha256_of_file(path: &Path) -> Outcome<String> {
    let mut file = File::open(path)?;
    Ok(sha256_reader(&mut file)?)
}

/// Locates `filename` at the extraction root or one directory below it.
/// Fails closed when missing, a symlink, non-regular, empty, or ambiguous.
fn locate_extracted_binary(extract_dir: &Path, filename: &str) -> Outcome<PathBuf> {
    let mut candidates = vec![extract_dir.join(filename)];
    for entry in fs::read_dir(extract_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() && !file_type.is_symlink() {
            candidates.push(entry.path().join(filename));
        }
    }
    let mut found: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(CoreError::Installer(format!(
                    "refusing symlinked binary in release archive: {}",
                    candidate.display()
                )));
            }
            Ok(metadata) if !metadata.is_file() => {
                return Err(CoreError::Installer(format!(
                    "release archive binary is not a regular file: {}",
                    candidate.display()
                )));
            }
            Ok(metadata) if metadata.len() == 0 => {
                return Err(CoreError::Installer(format!(
                    "release archive binary is empty: {}",
                    candidate.display()
                )));
            }
            Ok(_) => found.push(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(CoreError::Installer(format!(
            "expected binary '{filename}' not found in release archive"
        ))),
        _ => Err(CoreError::Installer(format!(
            "ambiguous binary '{filename}' in release archive"
        ))),
    }
}

/// Returns whether `dest` exists as a regular file; refuses symlinks and
/// non-regular destinations before any mutation.
fn check_destination(dest: &Path) -> Outcome<bool> {
    match fs::symlink_metadata(dest) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(CoreError::Installer(format!(
            "refusing symlink destination: {}",
            dest.display()
        ))),
        Ok(metadata) if !metadata.is_file() => Err(CoreError::Installer(format!(
            "destination is not a regular file: {}",
            dest.display()
        ))),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Best-effort removal of stale `.{name}{suffix}.old.*` regular,
/// non-symlink files left by an interrupted earlier swap.
fn cleanup_stale_old_backups(install_dir: &Path, bin_suffix: &str) {
    let Ok(entries) = fs::read_dir(install_dir) else {
        return;
    };
    let prefixes: Vec<String> = MANAGED_SELF_BINARIES
        .iter()
        .map(|name| format!(".{name}{bin_suffix}.old."))
        .collect();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !prefixes
            .iter()
            .any(|prefix| name.starts_with(prefix.as_str()))
        {
            continue;
        }
        let path = entry.path();
        if let Ok(metadata) = fs::symlink_metadata(&path)
            && metadata.is_file()
            && !metadata.file_type().is_symlink()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

fn stage_binary(source: &Path, staged: &Path) -> Outcome<()> {
    if let Ok(metadata) = fs::symlink_metadata(staged) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(CoreError::Installer(format!(
                "refusing non-regular staging path: {}",
                staged.display()
            )));
        }
        fs::remove_file(staged)?;
    }
    fs::copy(source, staged)?;
    #[cfg(unix)]
    fs::set_permissions(staged, fs::Permissions::from_mode(0o755))?;
    let file = OpenOptions::new().write(true).open(staged)?;
    file.sync_all()?;
    Ok(())
}

struct ExtractedBinary {
    name: String,
    filename: String,
    source: PathBuf,
    sha256: String,
}

struct SwapItem {
    name: String,
    dest: PathBuf,
    staged: PathBuf,
    backup: PathBuf,
    sha256: String,
    replaced_existing: bool,
    dest_moved_to_backup: bool,
    swapped: bool,
}

/// Rolls every partially swapped binary back from its `.old.{pid}` backup
/// and removes leftover `.new.{pid}` staging files (best effort).
fn rollback_swap(items: &mut [SwapItem]) {
    for item in items.iter_mut().rev() {
        if item.swapped {
            let _ = fs::remove_file(&item.dest);
            if item.dest_moved_to_backup {
                let _ = fs::rename(&item.backup, &item.dest);
                item.dest_moved_to_backup = false;
            }
            item.swapped = false;
        } else if item.dest_moved_to_backup {
            let _ = fs::rename(&item.backup, &item.dest);
            item.dest_moved_to_backup = false;
        }
    }
    for item in items.iter() {
        let _ = fs::remove_file(&item.staged);
    }
}

fn windows_path_status_for(opts: &SelfUpdateOptions) -> Outcome<Option<WindowsPathStatus>> {
    if opts.sandboxed {
        return Ok(None);
    }
    // `ensure_windows_user_path` returns `Skipped` on non-Windows hosts and
    // under `VAELGET_NO_MODIFY_PATH`, so this is a safe unconditional call.
    Ok(Some(ensure_windows_user_path(&opts.install_dir)?))
}

/// Performs the self-update described by `opts`.
///
/// Returns up-to-date and dry-run reports without downloading the archive.
/// Otherwise downloads `SHA256SUMS.txt` and the release archive under tight
/// byte caps, verifies the archive SHA-256 before extraction, extracts with
/// entry/size budgets and no symlinks, stages both binaries, and swaps them
/// transactionally with rollback on any rename failure.
pub fn perform_self_update(opts: &SelfUpdateOptions) -> Outcome<SelfUpdateReport> {
    let plan = check_self_update(opts)?;
    if plan.comparison == SelfUpdateComparison::UpToDate && !opts.force {
        return Ok(SelfUpdateReport {
            status: SelfUpdateStatus::UpToDate,
            plan,
            archive_sha256: None,
            updated_binaries: Vec::new(),
            windows_path_status: None,
        });
    }
    if plan.comparison == SelfUpdateComparison::Downgrade && !opts.force {
        return Err(CoreError::Installer(format!(
            "refusing to downgrade from {} to {} without --force",
            plan.current_version, plan.target_version
        )));
    }
    if opts.dry_run {
        return Ok(SelfUpdateReport {
            status: SelfUpdateStatus::DryRun,
            plan,
            archive_sha256: None,
            updated_binaries: Vec::new(),
            windows_path_status: None,
        });
    }

    let temp = tempfile::Builder::new()
        .prefix("vaelget-self-update-")
        .tempdir()?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700));
    }
    let sums_path = temp.path().join("SHA256SUMS.txt");
    let archive_path = temp.path().join(&plan.asset_name);
    download_to_path_bounded(
        &plan.sums_url,
        &sums_path,
        opts.allow_file_urls,
        &[],
        MAX_SUMS_BYTES,
    )?;
    download_to_path_bounded(
        &plan.archive_url,
        &archive_path,
        opts.allow_file_urls,
        &[],
        MAX_ARCHIVE_BYTES,
    )?;

    let sums_contents = fs::read_to_string(&sums_path)?;
    let expected_sha = parse_sha256sums(&sums_contents, &plan.asset_name)?;
    // Verify the exact downloaded bytes before any extraction.
    Checksum::sha256(&expected_sha)?.verify_file(&archive_path)?;

    let extract_dir = temp.path().join("extract");
    fs::create_dir_all(&extract_dir)?;
    let mut budget = ExtractionBudget {
        remaining_bytes: MAX_ARCHIVE_BYTES * 4,
        remaining_entries: MAX_ARCHIVE_ENTRIES,
    };
    let mut sink = EphemeralDirSink {
        root: extract_dir.clone(),
        overwrite: false,
    };
    extract_archive_file_with_options(
        &archive_path,
        opts.target.archive_format,
        0,
        &[],
        false,
        &mut budget,
        &mut sink,
    )?;

    let mut extracted: Vec<ExtractedBinary> = Vec::new();
    for name in MANAGED_SELF_BINARIES {
        let filename = format!("{name}{}", opts.target.bin_suffix);
        let source = locate_extracted_binary(&extract_dir, &filename)?;
        let sha256 = sha256_of_file(&source)?;
        extracted.push(ExtractedBinary {
            name: (*name).to_owned(),
            filename,
            source,
            sha256,
        });
    }

    fs::create_dir_all(&opts.install_dir)?;
    for binary in &extracted {
        check_destination(&opts.install_dir.join(&binary.filename))?;
    }
    cleanup_stale_old_backups(&opts.install_dir, opts.target.bin_suffix);

    let pid = std::process::id();
    let mut staged_paths: Vec<PathBuf> = Vec::new();
    for binary in &extracted {
        let staged = opts
            .install_dir
            .join(format!(".{}.new.{pid}", binary.filename));
        if let Err(error) = stage_binary(&binary.source, &staged) {
            let _ = fs::remove_file(&staged);
            for path in &staged_paths {
                let _ = fs::remove_file(path);
            }
            return Err(error);
        }
        staged_paths.push(staged);
    }

    let mut items: Vec<SwapItem> = extracted
        .into_iter()
        .enumerate()
        .map(|(index, binary)| SwapItem {
            dest: opts.install_dir.join(&binary.filename),
            backup: opts
                .install_dir
                .join(format!(".{}.old.{pid}", binary.filename)),
            staged: staged_paths[index].clone(),
            name: binary.name,
            sha256: binary.sha256,
            replaced_existing: false,
            dest_moved_to_backup: false,
            swapped: false,
        })
        .collect();

    for index in 0..items.len() {
        let swap_error: Option<CoreError> = (|| {
            let dest = items[index].dest.clone();
            let backup = items[index].backup.clone();
            let staged = items[index].staged.clone();
            match check_destination(&dest)? {
                true => {
                    if fs::symlink_metadata(&backup).is_ok() {
                        return Err(CoreError::Installer(format!(
                            "stale backup already exists: {}",
                            backup.display()
                        )));
                    }
                    fs::rename(&dest, &backup)?;
                    items[index].replaced_existing = true;
                    items[index].dest_moved_to_backup = true;
                }
                false => {
                    items[index].replaced_existing = false;
                }
            }
            fs::rename(&staged, &dest)?;
            items[index].swapped = true;
            Ok(())
        })()
        .err();
        if let Some(error) = swap_error {
            rollback_swap(&mut items);
            return Err(error);
        }
    }

    let mut updated_binaries: Vec<BinaryUpdateResult> = Vec::new();
    for item in &items {
        let pending_old_cleanup = if item.dest_moved_to_backup {
            match fs::remove_file(&item.backup) {
                Ok(()) => None,
                Err(_) => Some(item.backup.clone()),
            }
        } else {
            None
        };
        updated_binaries.push(BinaryUpdateResult {
            name: item.name.clone(),
            path: item.dest.clone(),
            sha256: item.sha256.clone(),
            replaced_existing: item.replaced_existing,
            pending_old_cleanup,
        });
    }

    let windows_path_status = windows_path_status_for(opts)?;
    Ok(SelfUpdateReport {
        status: SelfUpdateStatus::Updated,
        plan,
        archive_sha256: Some(expected_sha),
        updated_binaries,
        windows_path_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(os: TargetOs, arch: TargetArch, libc: Option<&str>, musl: bool) -> ReleaseTarget {
        ReleaseTarget::detect(os, arch, libc, musl).unwrap()
    }

    #[test]
    fn detect_covers_the_ten_target_release_matrix() {
        let linux64 = target(TargetOs::Linux, TargetArch::X86_64, None, false);
        assert_eq!(linux64.slug, "linux-amd64-glibc");
        assert_eq!(linux64.libc.as_deref(), Some("glibc"));
        assert_eq!(linux64.archive_format, ArchiveFormat::TarGz);
        assert_eq!(linux64.archive_ext, "tar.gz");
        assert_eq!(linux64.bin_suffix, "");
        assert_eq!(
            linux64.asset_name("0.0.0-alpha.1"),
            "vaelget-0.0.0-alpha.1-linux-amd64-glibc.tar.gz"
        );

        let linux64_musl = target(TargetOs::Linux, TargetArch::X86_64, Some("musl"), false);
        assert_eq!(linux64_musl.slug, "linux-amd64-musl");
        let linux64_musl_auto = target(TargetOs::Linux, TargetArch::X86_64, None, true);
        assert_eq!(linux64_musl_auto.slug, "linux-amd64-musl");

        let linux32 = target(TargetOs::Linux, TargetArch::X86, None, false);
        assert_eq!(linux32.slug, "linux-amd32-glibc");
        let linux_arm32 = target(TargetOs::Linux, TargetArch::Arm, None, false);
        assert_eq!(linux_arm32.slug, "linux-arm32-glibc");
        let linux_arm64 = target(TargetOs::Linux, TargetArch::Aarch64, None, false);
        assert_eq!(linux_arm64.slug, "linux-arm64-glibc");
        let linux_arm64_musl = target(TargetOs::Linux, TargetArch::Aarch64, Some("musl"), false);
        assert_eq!(linux_arm64_musl.slug, "linux-arm64-musl");

        let mac64 = target(TargetOs::Macos, TargetArch::X86_64, None, false);
        assert_eq!(mac64.slug, "macos-amd64");
        assert_eq!(mac64.libc, None);
        let mac_arm = target(TargetOs::Macos, TargetArch::Aarch64, None, false);
        assert_eq!(mac_arm.slug, "macos-arm64");
        assert_eq!(mac_arm.archive_ext, "tar.gz");

        let win64 = target(TargetOs::Windows, TargetArch::X86_64, None, false);
        assert_eq!(win64.slug, "windows-amd64");
        assert_eq!(win64.archive_format, ArchiveFormat::Zip);
        assert_eq!(win64.archive_ext, "zip");
        assert_eq!(win64.bin_suffix, ".exe");
        assert_eq!(win64.asset_name("1.2.3"), "vaelget-1.2.3-windows-amd64.zip");
        let win_arm = target(TargetOs::Windows, TargetArch::Aarch64, None, false);
        assert_eq!(win_arm.slug, "windows-arm64");
    }

    #[test]
    fn detect_rejects_unsupported_targets_and_libc() {
        for (os, arch, libc, musl, needle) in [
            (
                TargetOs::Windows,
                TargetArch::X86,
                None,
                false,
                "windows-amd32",
            ),
            (
                TargetOs::Linux,
                TargetArch::X86,
                Some("musl"),
                false,
                "linux-amd32-musl",
            ),
            (
                TargetOs::Linux,
                TargetArch::Arm,
                Some("musl"),
                false,
                "linux-arm32-musl",
            ),
            (TargetOs::Linux, TargetArch::Riscv64, None, false, "riscv64"),
            (TargetOs::Any, TargetArch::X86_64, None, false, "any"),
            (TargetOs::Linux, TargetArch::Any, None, false, "any"),
            (TargetOs::Macos, TargetArch::Arm, None, false, "macos-arm32"),
            (
                TargetOs::Windows,
                TargetArch::Riscv64,
                None,
                false,
                "riscv64",
            ),
        ] {
            let err = ReleaseTarget::detect(os, arch, libc, musl).unwrap_err();
            assert!(
                err.to_string().contains(needle),
                "expected {needle} in error: {err}"
            );
        }
        for bad_libc in ["uclibc", "", "GNU", "glibc-musl"] {
            assert!(
                ReleaseTarget::detect(TargetOs::Linux, TargetArch::X86_64, Some(bad_libc), false)
                    .is_err(),
                "expected rejection for libc {bad_libc:?}"
            );
        }
        // current() must agree with detect() on the host running the tests
        // whenever the host is inside the supported matrix.
        if let Ok(detected) = ReleaseTarget::detect(
            TargetOs::current(),
            TargetArch::current(),
            None,
            cfg!(target_env = "musl"),
        ) {
            assert_eq!(ReleaseTarget::current(None).unwrap(), detected);
        }
    }

    #[test]
    fn validate_release_tag_accepts_and_normalizes() {
        for (raw, tag, version) in [
            ("v1.2.3", "v1.2.3", "1.2.3"),
            ("1.2.3", "v1.2.3", "1.2.3"),
            ("  v0.0.0-alpha.1\r\n", "v0.0.0-alpha.1", "0.0.0-alpha.1"),
            ("0.0.0-alpha.1", "v0.0.0-alpha.1", "0.0.0-alpha.1"),
            ("v1.0.0-rc.1", "v1.0.0-rc.1", "1.0.0-rc.1"),
            ("v10.20.30-x-y-z.7", "v10.20.30-x-y-z.7", "10.20.30-x-y-z.7"),
        ] {
            let (normalized, parsed) = validate_release_tag(raw).unwrap();
            assert_eq!(normalized, tag, "raw={raw:?}");
            assert_eq!(parsed.to_string(), version, "raw={raw:?}");
        }
    }

    #[test]
    fn validate_release_tag_rejects_bad_inputs() {
        let long = format!("v{}", "1".repeat(81));
        for raw in [
            "",
            "   ",
            "\r\n",
            "v1.2",
            "v1.2.3.4",
            "1.2.3+build",
            "v1.0.0+21",
            "../v1.2.3",
            "v1.2.3/evil",
            "v1.2.3\\evil",
            "v1.2.3?x",
            "v1.2.3#x",
            "user@v1.2.3",
            "v1.2.3\u{1}",
            "v1.2.3\u{7f}",
            "v1.2.3-",
            "v1.2.x",
            "v01.2.3",
            "va1.2.3",
            "v1.2.3-alpha..1",
            "v1.2.3-alpha_1",
            "v 1.2.3",
        ] {
            assert!(
                validate_release_tag(raw).is_err(),
                "expected rejection: {raw:?}"
            );
        }
        assert!(validate_release_tag(&long).is_err());
        let exactly80 = validate_release_tag(&format!("v1.2.3-{}", "a".repeat(70)));
        assert!(exactly80.is_ok_and(|(tag, _)| tag.len() <= MAX_TAG_LEN));
    }

    #[test]
    fn parse_sha256sums_parses_plain_and_binary_markers() {
        let hex = "a".repeat(64);
        let other = "b".repeat(64);
        let contents = format!("\n{other}  other.tar.gz\n{hex}  vaelget-1.0.0-linux.tar.gz\n\n");
        assert_eq!(
            parse_sha256sums(&contents, "vaelget-1.0.0-linux.tar.gz").unwrap(),
            hex
        );
        let binary = format!("{} *vaelget-1.0.0-linux.tar.gz\n", hex.to_uppercase());
        assert_eq!(
            parse_sha256sums(&binary, "vaelget-1.0.0-linux.tar.gz").unwrap(),
            hex
        );
        let duplicate_same = format!("{hex}  a.tar.gz\n{hex} *a.tar.gz\n");
        assert_eq!(parse_sha256sums(&duplicate_same, "a.tar.gz").unwrap(), hex);
    }

    #[test]
    fn parse_sha256sums_rejects_missing_malformed_and_conflicting() {
        let hex = "a".repeat(64);
        let other = "b".repeat(64);
        assert!(parse_sha256sums("", "a.tar.gz").is_err());
        assert!(parse_sha256sums(&format!("{hex}  other.tar.gz\n"), "a.tar.gz").is_err());
        assert!(parse_sha256sums(&format!("{hex}  a.tar.gz.bak\n"), "a.tar.gz").is_err());
        assert!(parse_sha256sums("abc123  a.tar.gz\n", "a.tar.gz").is_err());
        assert!(parse_sha256sums(&format!("{}  a.tar.gz\n", "g".repeat(64)), "a.tar.gz").is_err());
        assert!(
            parse_sha256sums(
                &format!("{}  a.tar.gz\n{other}  a.tar.gz\n", hex),
                "a.tar.gz"
            )
            .is_err()
        );
    }

    fn bases_with(home: &str, xdg_bin: Option<&str>) -> PlatformEnvBases {
        PlatformEnvBases {
            home: Some(PathBuf::from(home)),
            xdg_bin_home: xdg_bin.map(PathBuf::from),
            local_app_data: Some(PathBuf::from("/localappdata")),
            ..PlatformEnvBases::default()
        }
    }

    #[test]
    fn resolve_install_dir_precedence() {
        let bases = bases_with("/home/test", Some("/xdg/bin"));
        let sandbox = PathBuf::from("/sandbox");
        let explicit = PathBuf::from("/explicit/bin");
        let env_dir = PathBuf::from("/env/bin");
        let current_exe = PathBuf::from("/live/bin/vget");

        // --root sandbox beats everything.
        assert_eq!(
            resolve_self_update_install_dir(
                Some(&explicit),
                Some(&env_dir),
                Some(&current_exe),
                TargetOs::Linux,
                &bases,
                Some(&sandbox),
            )
            .unwrap(),
            PathBuf::from("/sandbox/user/bin")
        );
        // Explicit beats env, current_exe, and platform.
        assert_eq!(
            resolve_self_update_install_dir(
                Some(&explicit),
                Some(&env_dir),
                Some(&current_exe),
                TargetOs::Linux,
                &bases,
                None,
            )
            .unwrap(),
            explicit
        );
        // Env beats current_exe and platform.
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                Some(&env_dir),
                Some(&current_exe),
                TargetOs::Linux,
                &bases,
                None,
            )
            .unwrap(),
            env_dir
        );
        // current_exe parent beats platform defaults (incl. XDG_BIN_HOME).
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                Some(&current_exe),
                TargetOs::Linux,
                &bases,
                None,
            )
            .unwrap(),
            PathBuf::from("/live/bin")
        );
        // Bare current_exe name has no usable parent: fall through.
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                Some(Path::new("vget")),
                TargetOs::Linux,
                &bases,
                None,
            )
            .unwrap(),
            PathBuf::from("/xdg/bin")
        );
        // Platform fallbacks per OS.
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Linux,
                &bases_with("/home/test", None),
                None,
            )
            .unwrap(),
            PathBuf::from("/home/test/.local/bin")
        );
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Macos,
                &bases_with("/Users/test", None),
                None,
            )
            .unwrap(),
            PathBuf::from("/Users/test/.local/bin")
        );
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Windows,
                &bases_with("/home/test", None),
                None,
            )
            .unwrap(),
            PathBuf::from("/localappdata/Programs/bin")
        );
        // Rejects empty/control-character paths.
        assert!(
            resolve_self_update_install_dir(
                Some(Path::new("")),
                None,
                None,
                TargetOs::Linux,
                &bases,
                None,
            )
            .is_err()
        );
        assert!(
            resolve_self_update_install_dir(
                Some(Path::new("/bad\npath")),
                None,
                None,
                TargetOs::Linux,
                &bases,
                None,
            )
            .is_err()
        );
        assert!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Linux,
                &bases,
                Some(Path::new("")),
            )
            .is_err()
        );
    }

    fn file_url(path: &Path) -> String {
        format!("file://{}", path.display())
    }

    fn check_opts(
        release_base: String,
        latest_url: String,
        allow_file_urls: bool,
    ) -> SelfUpdateOptions {
        SelfUpdateOptions {
            current_version: "0.0.0-alpha.0".to_owned(),
            requested_version: None,
            install_dir: PathBuf::from("/nonexistent/bin"),
            release_base,
            latest_url,
            target: target(TargetOs::Linux, TargetArch::X86_64, Some("glibc"), false),
            force: false,
            dry_run: false,
            sandboxed: true,
            allow_file_urls,
        }
    }

    #[test]
    fn check_resolves_latest_txt_and_builds_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let latest = tmp.path().join("latest.txt");
        fs::write(&latest, "v0.0.0-alpha.1\n").unwrap();
        let mut opts = check_opts(
            "https://example.invalid/downloads/".to_owned(),
            file_url(&latest),
            true,
        );
        opts.install_dir = tmp.path().join("bin");
        let plan = check_self_update(&opts).unwrap();
        assert_eq!(plan.current_version, "0.0.0-alpha.0");
        assert_eq!(plan.target_version, "0.0.0-alpha.1");
        assert_eq!(plan.target_tag, "v0.0.0-alpha.1");
        assert_eq!(plan.comparison, SelfUpdateComparison::UpdateAvailable);
        assert_eq!(plan.target_slug, "linux-amd64-glibc");
        assert_eq!(
            plan.asset_name,
            "vaelget-0.0.0-alpha.1-linux-amd64-glibc.tar.gz"
        );
        assert_eq!(
            plan.archive_url,
            "https://example.invalid/downloads/v0.0.0-alpha.1/vaelget-0.0.0-alpha.1-linux-amd64-glibc.tar.gz"
        );
        assert_eq!(
            plan.sums_url,
            "https://example.invalid/downloads/v0.0.0-alpha.1/SHA256SUMS.txt"
        );
        assert_eq!(
            plan.binaries,
            vec![
                tmp.path().join("bin").join("vget"),
                tmp.path().join("bin").join("vpm"),
            ]
        );

        // Requested version overrides latest_url entirely.
        opts.requested_version = Some("0.0.0-alpha.0".to_owned());
        opts.latest_url = "http://127.0.0.1:9/latest.txt".to_owned();
        let plan = check_self_update(&opts).unwrap();
        assert_eq!(plan.comparison, SelfUpdateComparison::UpToDate);

        opts.requested_version = Some("v0.0.0-alpha.0".to_owned());
        opts.current_version = "0.0.0-alpha.2".to_owned();
        let plan = check_self_update(&opts).unwrap();
        assert_eq!(plan.comparison, SelfUpdateComparison::Downgrade);
    }

    #[test]
    fn check_and_download_reject_non_https_and_disallowed_file_urls() {
        let tmp = tempfile::tempdir().unwrap();
        let latest = tmp.path().join("latest.txt");
        fs::write(&latest, "v1.0.0\n").unwrap();

        // http:// latest is refused even when file URLs are allowed.
        let opts = check_opts(
            DEFAULT_RELEASE_BASE.to_owned(),
            "http://example.invalid/latest.txt".to_owned(),
            true,
        );
        assert!(check_self_update(&opts).is_err());
        // file:// latest is refused when allow_file_urls is false.
        let opts = check_opts(DEFAULT_RELEASE_BASE.to_owned(), file_url(&latest), false);
        assert!(check_self_update(&opts).is_err());
        // http:// release base is refused even with a requested version.
        let mut opts = check_opts(
            "http://example.invalid/releases".to_owned(),
            file_url(&latest),
            true,
        );
        opts.requested_version = Some("v1.0.0".to_owned());
        assert!(check_self_update(&opts).is_err());
        // Oversized latest.txt exceeds the 128 B bounded-download cap.
        let big_latest = tmp.path().join("big-latest.txt");
        fs::write(&big_latest, format!("v1.0.0{}\n", " ".repeat(200))).unwrap();
        let opts = check_opts(DEFAULT_RELEASE_BASE.to_owned(), file_url(&big_latest), true);
        assert!(check_self_update(&opts).is_err());
        // Bounded download itself enforces file:// policy and size caps.
        let dest = tmp.path().join("out.bin");
        assert!(
            crate::download::download_to_path_bounded(
                &file_url(&latest),
                &dest,
                false,
                &[],
                MAX_LATEST_BYTES,
            )
            .is_err()
        );
        assert!(
            crate::download::download_to_path_bounded(&file_url(&latest), &dest, true, &[], 4,)
                .is_err()
        );
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    fn tar_gz_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        // Hand-build ustar headers: `tar::Builder` refuse paths containing
        // `..`, but the traversal test needs exactly such an entry so the
        // production extractor can be proven to reject it.
        let mut raw: Vec<u8> = Vec::new();
        for (path, data) in entries {
            let mut hdr = [0u8; 512];
            hdr[..path.len()].copy_from_slice(path.as_bytes());
            let mode = b"0000755\0";
            hdr[100..108].copy_from_slice(mode);
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let checksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let chksum = format!("{:06o}\0 ", checksum);
            hdr[148..156].copy_from_slice(chksum.as_bytes());
            raw.extend_from_slice(&hdr);
            raw.extend_from_slice(data);
            let padding = (512 - data.len() % 512) % 512;
            raw.extend(std::iter::repeat_n(0, padding));
        }
        raw.extend(std::iter::repeat_n(0, 1024));
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap()
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    fn zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default();
            for (path, data) in entries {
                zw.start_file(*path, options).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    fn write_release(
        base_dir: &Path,
        target: &ReleaseTarget,
        bare_version: &str,
        archive: &[u8],
    ) -> String {
        let tag_dir = base_dir.join(format!("v{bare_version}"));
        fs::create_dir_all(&tag_dir).unwrap();
        let asset = target.asset_name(bare_version);
        fs::write(tag_dir.join(&asset), archive).unwrap();
        let sums = format!("{}  {}\n", vaelget_core::sha256_hex(archive), asset);
        fs::write(tag_dir.join("SHA256SUMS.txt"), sums).unwrap();
        asset
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    fn exercise_end_to_end<F>(target: ReleaseTarget, build: F)
    where
        F: Fn(&[(&str, &[u8])]) -> Vec<u8>,
    {
        let tmp = tempfile::tempdir().unwrap();
        let release_base_dir = tmp.path().join("releases");
        let install_dir = tmp.path().join("bin");
        fs::create_dir_all(&install_dir).unwrap();
        let vget_name = format!("vget{}", target.bin_suffix);
        let vpm_name = format!("vpm{}", target.bin_suffix);
        let vget_path = install_dir.join(&vget_name);
        let vpm_path = install_dir.join(&vpm_name);
        fs::write(&vget_path, b"old vget\n").unwrap();
        fs::write(&vpm_path, b"old vpm\n").unwrap();

        let new_vget: &[u8] = b"new vget binary\n";
        let new_vpm: &[u8] = b"new vpm binary\n";
        let archive = build(&[
            (vget_name.as_str(), new_vget),
            (vpm_name.as_str(), new_vpm),
            ("README.md", b"release notes\n"),
        ]);
        let asset = write_release(&release_base_dir, &target, "0.0.0-alpha.1", &archive);
        let release_base = file_url(&release_base_dir);

        let make_opts = |current: &str| SelfUpdateOptions {
            current_version: current.to_owned(),
            requested_version: Some("0.0.0-alpha.1".to_owned()),
            install_dir: install_dir.clone(),
            release_base: release_base.clone(),
            latest_url: DEFAULT_LATEST_URL.to_owned(),
            target: target.clone(),
            force: false,
            dry_run: false,
            sandboxed: true,
            allow_file_urls: true,
        };

        // 0.0.0-alpha.0 -> 0.0.0-alpha.1 updates both binaries atomically.
        let report = perform_self_update(&make_opts("0.0.0-alpha.0")).unwrap();
        assert_eq!(report.status, SelfUpdateStatus::Updated);
        assert_eq!(
            report.archive_sha256.as_deref(),
            Some(vaelget_core::sha256_hex(&archive).as_str())
        );
        assert_eq!(report.updated_binaries.len(), 2);
        assert_eq!(report.updated_binaries[0].name, "vget");
        assert_eq!(report.updated_binaries[1].name, "vpm");
        assert_eq!(report.updated_binaries[0].path, vget_path);
        assert_eq!(report.updated_binaries[1].path, vpm_path);
        assert_eq!(
            report.updated_binaries[0].sha256,
            vaelget_core::sha256_hex(new_vget)
        );
        assert_eq!(
            report.updated_binaries[1].sha256,
            vaelget_core::sha256_hex(new_vpm)
        );
        assert!(report.updated_binaries.iter().all(|b| b.replaced_existing));
        assert!(
            report
                .updated_binaries
                .iter()
                .all(|b| b.pending_old_cleanup.is_none())
        );
        assert_eq!(fs::read(&vget_path).unwrap(), new_vget);
        assert_eq!(fs::read(&vpm_path).unwrap(), new_vpm);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for path in [&vget_path, &vpm_path] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o755
                );
            }
            let leftovers: Vec<_> = fs::read_dir(&install_dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains(".new.") || n.contains(".old."))
                .collect();
            assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        }

        // Re-running at the target returns UpToDate without touching the
        // release area (the tag directory is removed entirely).
        let tag_dir = release_base_dir.join("v0.0.0-alpha.1");
        fs::rename(&tag_dir, tmp.path().join("tag-aside")).unwrap();
        let report = perform_self_update(&make_opts("0.0.0-alpha.1")).unwrap();
        assert_eq!(report.status, SelfUpdateStatus::UpToDate);
        assert_eq!(report.archive_sha256, None);
        assert!(report.updated_binaries.is_empty());
        fs::rename(tmp.path().join("tag-aside"), &tag_dir).unwrap();
        assert_eq!(fs::read(&vget_path).unwrap(), new_vget);

        // --force reinstalls the same version.
        let mut forced = make_opts("0.0.0-alpha.1");
        forced.force = true;
        let report = perform_self_update(&forced).unwrap();
        assert_eq!(report.status, SelfUpdateStatus::Updated);
        assert_eq!(fs::read(&vpm_path).unwrap(), new_vpm);

        // Downgrade fails closed without force, succeeds with it.
        fs::write(&vget_path, b"sentinel vget\n").unwrap();
        fs::write(&vpm_path, b"sentinel vpm\n").unwrap();
        let downgrade = perform_self_update(&make_opts("0.0.0-alpha.2")).unwrap_err();
        assert!(
            downgrade.to_string().contains("refusing to downgrade"),
            "unexpected error: {downgrade}"
        );
        assert_eq!(fs::read(&vget_path).unwrap(), b"sentinel vget\n");
        assert_eq!(fs::read(&vpm_path).unwrap(), b"sentinel vpm\n");
        let mut forced = make_opts("0.0.0-alpha.2");
        forced.force = true;
        let report = perform_self_update(&forced).unwrap();
        assert_eq!(report.status, SelfUpdateStatus::Updated);
        assert_eq!(fs::read(&vget_path).unwrap(), new_vget);

        // Dry run reports DryRun and mutates nothing (bogus release base
        // proves no sums/archive download is attempted).
        fs::write(&vget_path, b"sentinel vget\n").unwrap();
        fs::write(&vpm_path, b"sentinel vpm\n").unwrap();
        let mut dry = make_opts("0.0.0-alpha.0");
        dry.dry_run = true;
        dry.release_base = file_url(&tmp.path().join("no-such-release"));
        let report = perform_self_update(&dry).unwrap();
        assert_eq!(report.status, SelfUpdateStatus::DryRun);
        assert_eq!(fs::read(&vget_path).unwrap(), b"sentinel vget\n");

        // Tampered archive fails SHA-256 before extraction.
        let mut tampered = archive.clone();
        tampered.push(b'x');
        fs::write(tag_dir.join(&asset), &tampered).unwrap();
        assert!(perform_self_update(&make_opts("0.0.0-alpha.0")).is_err());
        assert_eq!(fs::read(&vget_path).unwrap(), b"sentinel vget\n");
        assert_eq!(fs::read(&vpm_path).unwrap(), b"sentinel vpm\n");
        write_release(&release_base_dir, &target, "0.0.0-alpha.1", &archive);

        // Archive missing vpm fails closed, leaving vget untouched.
        let incomplete = build(&[(vget_name.as_str(), new_vget)]);
        write_release(&release_base_dir, &target, "0.0.0-alpha.1", &incomplete);
        assert!(perform_self_update(&make_opts("0.0.0-alpha.0")).is_err());
        assert_eq!(fs::read(&vget_path).unwrap(), b"sentinel vget\n");
        assert_eq!(fs::read(&vpm_path).unwrap(), b"sentinel vpm\n");

        // Path traversal inside the archive fails closed.
        let traversal = build(&[
            (vget_name.as_str(), new_vget),
            (vpm_name.as_str(), new_vpm),
            ("../evil", b"evil\n"),
        ]);
        write_release(&release_base_dir, &target, "0.0.0-alpha.1", &traversal);
        assert!(perform_self_update(&make_opts("0.0.0-alpha.0")).is_err());
        assert_eq!(fs::read(&vget_path).unwrap(), b"sentinel vget\n");
        assert!(!tmp.path().join("evil").exists());
        assert!(!install_dir.parent().unwrap().join("evil").exists());

        // Symlinked destination fails closed on Unix.
        #[cfg(unix)]
        {
            write_release(&release_base_dir, &target, "0.0.0-alpha.1", &archive);
            let victim = tmp.path().join("victim.txt");
            fs::write(&victim, b"precious\n").unwrap();
            fs::remove_file(&vget_path).unwrap();
            std::os::unix::fs::symlink(&victim, &vget_path).unwrap();
            assert!(perform_self_update(&make_opts("0.0.0-alpha.0")).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"precious\n");
            assert!(
                fs::symlink_metadata(&vget_path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(fs::read(&vpm_path).unwrap(), b"sentinel vpm\n");
        }
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    #[test]
    fn end_to_end_tar_gz_self_update() {
        exercise_end_to_end(
            target(TargetOs::Linux, TargetArch::X86_64, Some("glibc"), false),
            tar_gz_archive,
        );
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    #[test]
    fn end_to_end_zip_self_update() {
        exercise_end_to_end(
            target(TargetOs::Windows, TargetArch::X86_64, None, false),
            zip_archive,
        );
    }

    #[test]
    fn options_default_and_new() {
        let opts = SelfUpdateOptions::default();
        assert_eq!(opts.current_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(opts.release_base, DEFAULT_RELEASE_BASE);
        assert_eq!(opts.latest_url, DEFAULT_LATEST_URL);
        assert!(!opts.force && !opts.dry_run && !opts.sandboxed && !opts.allow_file_urls);
        assert_eq!(MANAGED_SELF_BINARIES, &["vget", "vpm"]);
        if let Ok(current) = ReleaseTarget::current(None) {
            assert_eq!(opts.target, current);
            let made = SelfUpdateOptions::new("/tmp/bin").unwrap();
            assert_eq!(made.install_dir, PathBuf::from("/tmp/bin"));
            assert_eq!(made.target, current);
        }
    }
}
