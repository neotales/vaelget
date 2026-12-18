//! Cross-platform self-update for the managed `vget` and `vpm` binaries.
//!
//! Updates are resolved from GitHub Release archives (`latest.txt` plus
//! `SHA256SUMS.txt` under the release base), downloaded into memory under
//! tight byte caps, verified against SHA-256 over that exact buffer, and
//! extracted from the same buffer under tight entry/size budgets. The two
//! binaries are then staged in the install directory with exclusively
//! created temp files and swapped one rename at a time. Two individual
//! renames are **not** an atomic two-file commit: a crash or power loss
//! between the renames can leave a mixed-version pair. Recovery is driven
//! by the `.vaelget-self-update.json` journal in the install directory,
//! which lists only staging files and backups this updater created (with
//! their destination paths); a failed rollback keeps its entries and the
//! returned error lists the exact `backup -> destination` recovery paths.
//! Concurrent updates are serialized with an exclusive
//! `.vaelget-self-update.lock` file.
//!
//! **Trust model:** releases are verified against `SHA256SUMS.txt` fetched
//! from the same HTTPS release origin as the archive. That detects
//! transport corruption and checksum mismatch, but releases are **not
//! publisher-signed yet** — an actor able to replace both files at the
//! origin could supply a matching malicious binary. Signed checksums are
//! a documented follow-up.
//!
//! The release matrix, tag rules, and size caps mirror `install.sh` and
//! `.github/workflows/release.yml` exactly.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    Checksum, CoreError, InstallScope, Outcome, PackageId, SafeRoot, TargetArch, TargetOs,
    sha256_hex,
};
use vaelget_manifest::ArchiveFormat;

use crate::archive::{EphemeralDirSink, ExtractionBudget, extract_archive_bytes_with_options};
use crate::download::{download_to_bytes_bounded, validate_https_host};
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
/// Exclusive self-update lock file name in the install directory.
pub const SELF_UPDATE_LOCK_NAME: &str = ".vaelget-self-update.lock";
/// Transaction journal file name in the install directory, listing only the
/// staging files and backups this updater created.
pub const SELF_UPDATE_JOURNAL_NAME: &str = ".vaelget-self-update.json";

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

/// How the install directory was selected. Shown in `self info`, the plan,
/// and the confirmation prompt so the destination is never a mystery.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum InstallDirSource {
    /// `--root` sandbox: `<root>/user/bin`.
    Sandbox,
    /// Explicit `--install-dir`.
    ExplicitInstallDir,
    /// `VAELGET_INSTALL_DIR` environment variable.
    EnvInstallDir,
    /// Parent directory of the running executable.
    CurrentExe,
    /// Platform user bin directory (`XDG_BIN_HOME`/`~/.local/bin` etc.).
    #[default]
    UserBin,
}

impl InstallDirSource {
    /// Short human label for the selection mechanism.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::ExplicitInstallDir => "--install-dir",
            Self::EnvInstallDir => "VAELGET_INSTALL_DIR",
            Self::CurrentExe => "current-exe",
            Self::UserBin => "user-bin",
        }
    }
}

/// Sentinel target carried by [`SelfUpdateOptions::default`]: deliberately
/// invalid (`any-any`) so defaults never silently fall back to a wrong
/// platform. [`check_self_update`] rejects it before any download; callers
/// must set a real target (see [`SelfUpdateOptions::new`]).
fn unsupported_sentinel_target() -> ReleaseTarget {
    ReleaseTarget::build(
        "unsupported".to_owned(),
        TargetOs::Any,
        TargetArch::Any,
        None,
        ArchiveFormat::TarGz,
        "tar.gz",
        "",
    )
}

/// Validates that `target` is a supported, internally consistent release
/// target. Runs before any download so an unsupported or tampered target
/// fails closed with a clear error instead of fetching the wrong binary.
pub fn validate_release_target(target: &ReleaseTarget) -> Outcome<()> {
    let detected = ReleaseTarget::detect(
        target.os,
        target.arch,
        target.libc.as_deref(),
        target.libc.as_deref() == Some("musl"),
    )
    .map_err(|error| CoreError::Installer(format!("unsupported self-update target: {error}")))?;
    if detected.slug != target.slug
        || detected.archive_format != target.archive_format
        || detected.archive_ext != target.archive_ext
        || detected.bin_suffix != target.bin_suffix
        || detected.libc != target.libc
    {
        return Err(CoreError::Installer(format!(
            "release target '{}' has inconsistent fields (expected slug '{}')",
            target.slug, detected.slug
        )));
    }
    Ok(())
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
    /// `--root` sandbox root when sandboxed; the install directory is then
    /// verified as `<root>/user/bin` under the canonicalized root.
    #[serde(default)]
    pub sandbox_root: Option<PathBuf>,
    /// How `install_dir` was selected (for display in info/plan/prompt).
    #[serde(default)]
    pub install_dir_source: InstallDirSource,
}

impl Default for SelfUpdateOptions {
    /// Defaults with an intentionally invalid sentinel target: callers must
    /// set a supported [`ReleaseTarget`] (or use [`SelfUpdateOptions::new`])
    /// instead of silently falling back to some host platform.
    fn default() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            requested_version: None,
            install_dir: PathBuf::new(),
            release_base: DEFAULT_RELEASE_BASE.to_owned(),
            latest_url: DEFAULT_LATEST_URL.to_owned(),
            target: unsupported_sentinel_target(),
            force: false,
            dry_run: false,
            sandboxed: false,
            allow_file_urls: false,
            sandbox_root: None,
            install_dir_source: InstallDirSource::UserBin,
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
            install_dir_source: InstallDirSource::ExplicitInstallDir,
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
    /// How `install_dir` was selected.
    #[serde(default)]
    pub install_dir_source: InstallDirSource,
    /// Release download base the plan was resolved against.
    #[serde(default)]
    pub release_base: String,
    /// `latest.txt` URL the plan was resolved against (unused when pinned).
    #[serde(default)]
    pub latest_url: String,
    /// Explicitly pinned tag when the target came from `requested_version`.
    #[serde(default)]
    pub pinned_tag: Option<String>,
}

impl SelfUpdatePlan {
    /// Returns `true` when the release origin differs from the built-in
    /// defaults (a non-default mirror), so prompts can label it as such.
    pub fn is_non_default_origin(&self) -> bool {
        let base_is_default = self
            .release_base
            .trim_end_matches('/')
            .eq_ignore_ascii_case(DEFAULT_RELEASE_BASE.trim_end_matches('/'));
        let latest_is_default = self
            .latest_url
            .trim()
            .eq_ignore_ascii_case(DEFAULT_LATEST_URL);
        !base_is_default || (self.pinned_tag.is_none() && !latest_is_default)
    }

    /// Human-readable release-origin label for prompts and plan output,
    /// suffixed with `(non-default mirror)` when applicable.
    pub fn release_origin_label(&self) -> String {
        let origin = match &self.pinned_tag {
            Some(tag) => format!(
                "{} (pinned tag {})",
                self.release_base.trim_end_matches('/'),
                tag
            ),
            None if !self.latest_url.trim().is_empty() => self.latest_url.trim().to_owned(),
            None => self.release_base.trim_end_matches('/').to_owned(),
        };
        if self.is_non_default_origin() {
            format!("{origin} (non-default mirror)")
        } else {
            origin
        }
    }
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
    /// Retryable warning when a post-commit Windows `PATH` update failed.
    /// The update itself is already committed; re-running `self update`
    /// retries the `PATH` change. `None` on success or non-Windows hosts.
    pub windows_path_warning: Option<String>,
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
/// control characters are rejected. When the running executable lives in a
/// Cargo build directory (`target/debug`, `target/release`, or
/// `target/deps`), step (4) is refused unless an explicit install dir was
/// given, so a release update never overwrites build artifacts.
pub fn resolve_self_update_install_dir(
    explicit_install_dir: Option<&Path>,
    env_install_dir: Option<&Path>,
    current_exe: Option<&Path>,
    host: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
) -> Outcome<PathBuf> {
    Ok(resolve_self_update_install_dir_with_source(
        explicit_install_dir,
        env_install_dir,
        current_exe,
        host,
        bases,
        sandbox_root,
    )?
    .0)
}

/// Like [`resolve_self_update_install_dir`], also reporting how the
/// directory was selected (see [`InstallDirSource`]).
pub fn resolve_self_update_install_dir_with_source(
    explicit_install_dir: Option<&Path>,
    env_install_dir: Option<&Path>,
    current_exe: Option<&Path>,
    host: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
) -> Outcome<(PathBuf, InstallDirSource)> {
    if let Some(root) = sandbox_root {
        validate_install_path(root, "sandbox root")?;
        return Ok((root.join("user").join("bin"), InstallDirSource::Sandbox));
    }
    if let Some(dir) = explicit_install_dir {
        validate_install_path(dir, "install directory")?;
        return Ok((dir.to_path_buf(), InstallDirSource::ExplicitInstallDir));
    }
    if let Some(dir) = env_install_dir {
        validate_install_path(dir, "install directory")?;
        return Ok((dir.to_path_buf(), InstallDirSource::EnvInstallDir));
    }
    if let Some(exe) = current_exe
        && let Some(parent) = exe.parent()
        && !parent.as_os_str().is_empty()
    {
        validate_install_path(parent, "current executable directory")?;
        if is_cargo_build_dir(parent) {
            return Err(CoreError::Installer(format!(
                "refusing to self-update in Cargo build directory {}; pass --install-dir (or set VAELGET_INSTALL_DIR) to choose the real install directory",
                parent.display()
            )));
        }
        return Ok((parent.to_path_buf(), InstallDirSource::CurrentExe));
    }
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        host,
        bases,
        &PackageId::new("vaelworks/vaelget")?,
        None,
    )?;
    Ok((
        roots.get(SafeRoot::Bin).to_path_buf(),
        InstallDirSource::UserBin,
    ))
}

/// Returns `true` when `path` has a `target` component immediately followed
/// by `debug`, `release`, or `deps` (a Cargo build output directory).
fn is_cargo_build_dir(path: &Path) -> bool {
    let parts: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(segment) => Some(segment.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    parts
        .windows(2)
        .any(|pair| pair[0] == "target" && matches!(pair[1].as_str(), "debug" | "release" | "deps"))
}

/// Lexically absolutizes `path` against the current directory and normalizes
/// `.`/`..` segments without resolving symlinks. Used during plan
/// resolution so later steps (notably the Windows user `PATH` update, which
/// requires an absolute directory) never fail on a relative install dir
/// after binaries have already been replaced.
pub fn absolutize_install_path(path: &Path) -> Outcome<PathBuf> {
    validate_install_path(path, "install directory")?;
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::RootDir => out.push(component.as_os_str()),
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(segment) => out.push(segment),
        }
    }
    if out.as_os_str().is_empty() {
        out = std::env::current_dir()?;
    }
    Ok(out)
}

/// Ensures one child directory under `parent`, refusing symlinks and
/// non-directories. Missing directories are created; a creation race is
/// resolved by re-verifying the winner.
fn ensure_child_dir(parent: &Path, name: &str) -> Outcome<PathBuf> {
    let path = parent.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(CoreError::Installer(format!(
            "refusing symlinked sandbox component: {}",
            path.display()
        ))),
        Ok(metadata) if metadata.is_dir() => Ok(path),
        Ok(_) => Err(CoreError::Installer(format!(
            "sandbox component is not a directory: {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(&path) {
            Ok(()) => Ok(path),
            Err(create_error) if create_error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(CoreError::Installer(format!(
                        "refusing symlinked or non-directory sandbox component: {}",
                        path.display()
                    )));
                }
                Ok(path)
            }
            Err(create_error) => Err(create_error.into()),
        },
        Err(error) => Err(error.into()),
    }
}

/// Canonicalizes the `--root` sandbox root (creating it only if absent) and
/// creates/verifies `user` and `bin` beneath it one component at a time
/// with no-follow checks, returning the verified `<root>/user/bin`
/// directory. Any symlinked or non-directory `user`/`bin` component, or a
/// final path escaping the canonical root, is refused — so a pre-planted
/// `<root>/user` symlink can never redirect the update outside the
/// sandbox. Symlinked ancestors *above* the root are resolved by
/// canonicalization (e.g. macOS `/var` -> `/private/var`).
pub fn ensure_sandbox_install_dir(sandbox_root: &Path) -> Outcome<PathBuf> {
    let absolute = absolutize_install_path(sandbox_root)?;
    // Canonicalize the nearest existing ancestor, then create the missing
    // tail component-by-component under it with no-follow checks.
    let mut ancestor = absolute.clone();
    let mut tail: Vec<PathBuf> = Vec::new();
    loop {
        match fs::symlink_metadata(&ancestor) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = ancestor.file_name().map(PathBuf::from) else {
                    break;
                };
                tail.push(name);
                let Some(parent) = ancestor.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                ancestor = parent.to_path_buf();
            }
            Err(error) => return Err(error.into()),
        }
    }
    let mut canonical_root = fs::canonicalize(&ancestor)?;
    for segment in tail.iter().rev() {
        canonical_root = ensure_child_dir(&canonical_root, &segment.to_string_lossy())?;
    }
    let user_dir = ensure_child_dir(&canonical_root, "user")?;
    let bin_dir = ensure_child_dir(&user_dir, "bin")?;
    let canonical_bin = fs::canonicalize(&bin_dir)?;
    let expected = canonical_root.join("user").join("bin");
    if canonical_bin != expected || !canonical_bin.starts_with(&canonical_root) {
        return Err(CoreError::Installer(format!(
            "sandbox install directory {} escapes sandbox root {}",
            canonical_bin.display(),
            canonical_root.display()
        )));
    }
    Ok(canonical_bin)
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
    // Validate the target before any download: an unsupported (or default
    // sentinel) target must fail closed, never fetch a wrong-platform binary.
    validate_release_target(&opts.target)?;
    let install_dir = absolutize_install_path(&opts.install_dir)?;
    let current = parse_current_version(&opts.current_version)?;
    let (target_tag, target_version) = match &opts.requested_version {
        Some(requested) => validate_release_tag(requested)?,
        None => {
            let bytes = download_to_bytes_bounded(
                &opts.latest_url,
                opts.allow_file_urls,
                &[],
                MAX_LATEST_BYTES,
            )?;
            let contents = String::from_utf8(bytes)
                .map_err(|_| CoreError::Installer("latest.txt is not valid UTF-8".to_owned()))?;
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
        .map(|name| install_dir.join(format!("{name}{}", opts.target.bin_suffix)))
        .collect();
    Ok(SelfUpdatePlan {
        current_version: current.to_string(),
        target_version: bare_target,
        pinned_tag: opts.requested_version.as_ref().map(|_| target_tag.clone()),
        target_tag,
        comparison,
        target_slug: opts.target.slug.clone(),
        asset_name,
        archive_url,
        sums_url,
        install_dir,
        binaries,
        install_dir_source: opts.install_dir_source,
        release_base: base,
        latest_url: opts.latest_url.clone(),
    })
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

/// One file created by this updater, recorded in the transaction journal.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct JournalEntry {
    /// Bare file name inside the install directory.
    name: String,
    /// `staged` or `backup`.
    kind: String,
    /// Managed binary file name this entry belongs to (`vget`/`vpm` + suffix).
    dest: Option<String>,
}

/// Transaction journal (`.vaelget-self-update.json`) listing only paths this
/// updater created. Backups are dropped only after both swaps commit; a
/// failed rollback keeps its entries so recovery paths are never lost.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct SelfUpdateJournal {
    version: u32,
    committed: bool,
    entries: Vec<JournalEntry>,
}

fn journal_path(install_dir: &Path) -> PathBuf {
    install_dir.join(SELF_UPDATE_JOURNAL_NAME)
}

fn plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && Path::new(name)
            .file_name()
            .is_some_and(|file_name| file_name == name)
}

fn read_journal(install_dir: &Path) -> Outcome<Option<SelfUpdateJournal>> {
    let path = journal_path(install_dir);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(CoreError::Installer(format!(
                "refusing non-regular self-update journal: {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let contents = fs::read_to_string(&path)?;
    let journal: SelfUpdateJournal = serde_json::from_str(&contents).map_err(|error| {
        CoreError::Installer(format!(
            "corrupt self-update journal {}: {error}",
            path.display()
        ))
    })?;
    for entry in &journal.entries {
        if !plain_file_name(&entry.name) {
            return Err(CoreError::Installer(format!(
                "self-update journal entry is not a plain file name: {}",
                path.display()
            )));
        }
    }
    Ok(Some(journal))
}

fn write_journal(install_dir: &Path, journal: &SelfUpdateJournal) -> Outcome<()> {
    let path = journal_path(install_dir);
    if let Ok(metadata) = fs::symlink_metadata(&path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(CoreError::Installer(format!(
            "refusing non-regular self-update journal: {}",
            path.display()
        )));
    }
    let contents = serde_json::to_string_pretty(journal)
        .map_err(|error| CoreError::Installer(error.to_string()))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn remove_journal_file(install_dir: &Path) {
    let path = journal_path(install_dir);
    if let Ok(metadata) = fs::symlink_metadata(&path)
        && metadata.is_file()
        && !metadata.file_type().is_symlink()
    {
        let _ = fs::remove_file(&path);
    }
}

/// Removes a journal-listed file only after re-verifying it is a regular,
/// non-symlink file directly inside `install_dir`. Symlinks and
/// non-regular entries are never unlinked. Returns whether the path is
/// now absent.
fn remove_journal_entry(install_dir: &Path, name: &str) -> bool {
    if !plain_file_name(name) {
        return false;
    }
    let path = install_dir.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            let _ = fs::remove_file(&path);
        }
        Ok(_) => {}
        Err(_) => return true,
    }
    !path.exists()
}

/// Deletes journal-listed entries (verified, see [`remove_journal_entry`])
/// and returns the entries that still survive on disk.
fn delete_journal_entries(install_dir: &Path, entries: &[JournalEntry]) -> Vec<JournalEntry> {
    let mut remaining = Vec::new();
    for entry in entries {
        if !remove_journal_entry(install_dir, &entry.name) {
            remaining.push(entry.clone());
        }
    }
    remaining
}

/// Exclusive self-update lock: created with `create_new` and removed on
/// drop. A leftover lock (crashed update) fails the next run with a clear
/// message naming the path instead of waiting forever.
struct SelfUpdateLock {
    path: PathBuf,
    _file: File,
}

impl Drop for SelfUpdateLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_self_update_lock(install_dir: &Path) -> Outcome<SelfUpdateLock> {
    let path = install_dir.join(SELF_UPDATE_LOCK_NAME);
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(file) => Ok(SelfUpdateLock { path, _file: file }),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(CoreError::Installer(format!(
                "another self-update is already in progress or a stale lock \
                 remains (lock file: {}); remove the lock file manually if \
                 no update is running",
                path.display()
            )))
        }
        Err(error) => Err(error.into()),
    }
}

struct ExtractedBinary {
    name: String,
    filename: String,
    bytes: Vec<u8>,
    sha256: String,
}

struct SwapItem {
    name: String,
    dest: PathBuf,
    backup: Option<PathBuf>,
    staged: PathBuf,
    sha256: String,
    replaced_existing: bool,
    dest_moved_to_backup: bool,
    swapped: bool,
}

/// Stages `bytes` through an exclusively created, unguessable temp file in
/// the install directory (O_EXCL via `tempfile`), chmodded `0o755` on Unix
/// through the open handle and synced before it is kept at its staged path.
/// Never touches a pre-existing path.
fn stage_binary_bytes(bytes: &[u8], filename: &str, install_dir: &Path) -> Outcome<PathBuf> {
    let mut temp = tempfile::Builder::new()
        .prefix(&format!(".{filename}.new."))
        .tempfile_in(install_dir)?;
    temp.write_all(bytes)?;
    temp.flush()?;
    #[cfg(unix)]
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o755))?;
    temp.as_file().sync_all()?;
    let path = temp
        .into_temp_path()
        .keep()
        .map_err(|error| CoreError::Io(error.error))?;
    Ok(path)
}

/// Reserves an unguessable backup path: an exclusively created placeholder
/// (dropped, freeing the random name) that the caller journals before
/// renaming the live destination onto it.
fn reserve_backup_path(filename: &str, install_dir: &Path) -> Outcome<PathBuf> {
    let temp = tempfile::Builder::new()
        .prefix(&format!(".{filename}.old."))
        .tempfile_in(install_dir)?;
    let path = temp.path().to_owned();
    drop(temp);
    Ok(path)
}

/// Rolls every partially swapped binary back from its journaled backup.
/// Returns human-readable recovery lines for every step that failed;
/// empty means rollback fully restored the originals.
fn rollback_swap(items: &[SwapItem]) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for item in items.iter().rev() {
        if item.swapped {
            match fs::symlink_metadata(&item.dest) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                    if let Err(error) = fs::remove_file(&item.dest) {
                        failures.push(format!(
                            "failed to remove swapped binary {}: {error}",
                            item.dest.display()
                        ));
                    }
                }
                Ok(_) => failures.push(format!(
                    "refusing to remove non-regular swapped destination {}",
                    item.dest.display()
                )),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => failures.push(format!(
                    "failed to inspect swapped destination {}: {error}",
                    item.dest.display()
                )),
            }
        }
        if item.dest_moved_to_backup
            && let Some(backup) = &item.backup
        {
            match fs::rename(backup, &item.dest) {
                Ok(()) => {}
                Err(error) => failures.push(format!(
                    "failed to restore backup {} -> {}: {error}; recover manually by moving the backup over the destination",
                    backup.display(),
                    item.dest.display()
                )),
            }
        }
    }
    failures
}

/// Maps a Windows `PATH` attempt to `(status, warning)`. A failure becomes
/// a retryable warning, never a failed (already committed) update.
fn windows_path_outcome(
    result: Outcome<WindowsPathStatus>,
) -> (Option<WindowsPathStatus>, Option<String>) {
    match result {
        Ok(status) => (Some(status), None),
        Err(error) => (
            None,
            Some(format!(
                "update committed, but adding the install directory to the \
                 Windows user PATH failed: {error}; re-run `self update` to retry"
            )),
        ),
    }
}

fn windows_path_attempt(
    opts: &SelfUpdateOptions,
    install_dir: &Path,
) -> (Option<WindowsPathStatus>, Option<String>) {
    if opts.sandboxed {
        (None, None)
    } else {
        windows_path_outcome(ensure_windows_user_path(install_dir))
    }
}

/// Derives the sandbox root from a `<root>/user/bin` install directory.
fn sandbox_root_of(install_dir: &Path) -> Option<PathBuf> {
    let bin = install_dir.file_name()?;
    let user_dir = install_dir.parent()?;
    let user = user_dir.file_name()?;
    if bin == "bin" && user == "user" {
        user_dir.parent().map(Path::to_path_buf)
    } else {
        None
    }
}

/// Resolves the effective install directory for a real (non-dry-run)
/// update. Under `--root` the sandbox is canonicalized and verified first
/// and every later file operation goes through that verified directory.
fn effective_install_dir(opts: &SelfUpdateOptions, plan: &SelfUpdatePlan) -> Outcome<PathBuf> {
    if let Some(root) = &opts.sandbox_root {
        return ensure_sandbox_install_dir(root);
    }
    if opts.sandboxed
        && let Some(root) = sandbox_root_of(&plan.install_dir)
    {
        return ensure_sandbox_install_dir(&root);
    }
    absolutize_install_path(&plan.install_dir)
}

fn plan_with_install_dir(
    plan: &SelfUpdatePlan,
    install_dir: &Path,
    bin_suffix: &str,
) -> SelfUpdatePlan {
    let mut plan = plan.clone();
    plan.install_dir = install_dir.to_path_buf();
    plan.binaries = MANAGED_SELF_BINARIES
        .iter()
        .map(|name| install_dir.join(format!("{name}{bin_suffix}")))
        .collect();
    plan
}

/// Performs the self-update described by `opts` and the previously
/// confirmed `plan`, downloading from the plan's pinned URLs only. This
/// function never re-reads `latest.txt`: the tag the user confirmed (or
/// `-y` approved) is the tag that gets installed.
pub fn perform_self_update_with_plan(
    opts: &SelfUpdateOptions,
    plan: &SelfUpdatePlan,
) -> Outcome<SelfUpdateReport> {
    validate_release_target(&opts.target)?;
    validate_release_tag(&plan.target_tag)?;
    if plan.target_slug != opts.target.slug {
        return Err(CoreError::Installer(format!(
            "self-update plan target '{}' does not match options target '{}'",
            plan.target_slug, opts.target.slug
        )));
    }
    let current = parse_current_version(&opts.current_version)?;
    if plan.current_version != current.to_string() {
        return Err(CoreError::Installer(
            "self-update plan current version does not match options".to_owned(),
        ));
    }
    let absolute_dir = absolutize_install_path(&plan.install_dir)?;
    let report_plan = plan_with_install_dir(plan, &absolute_dir, opts.target.bin_suffix);

    if plan.comparison == SelfUpdateComparison::UpToDate && !opts.force {
        // Best-effort Windows PATH repair on the no-op path (Windows only).
        let (windows_path_status, windows_path_warning) = if cfg!(target_os = "windows") {
            windows_path_attempt(opts, &absolute_dir)
        } else {
            (None, None)
        };
        return Ok(SelfUpdateReport {
            status: SelfUpdateStatus::UpToDate,
            plan: report_plan,
            archive_sha256: None,
            updated_binaries: Vec::new(),
            windows_path_status,
            windows_path_warning,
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
            plan: report_plan,
            archive_sha256: None,
            updated_binaries: Vec::new(),
            windows_path_status: None,
            windows_path_warning: None,
        });
    }

    // Download bounded into memory and verify/extract the same buffer:
    // the archive path is never reopened after verification.
    let sums_bytes =
        download_to_bytes_bounded(&plan.sums_url, opts.allow_file_urls, &[], MAX_SUMS_BYTES)?;
    let sums_contents = String::from_utf8(sums_bytes)
        .map_err(|_| CoreError::Installer("SHA256SUMS.txt is not valid UTF-8".to_owned()))?;
    let expected_sha = parse_sha256sums(&sums_contents, &plan.asset_name)?;
    let archive_bytes = download_to_bytes_bounded(
        &plan.archive_url,
        opts.allow_file_urls,
        &[],
        MAX_ARCHIVE_BYTES,
    )?;
    Checksum::sha256(&expected_sha)?.verify_bytes(&archive_bytes)?;

    let temp = tempfile::Builder::new()
        .prefix("vaelget-self-update-")
        .tempdir()?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700));
    }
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
    extract_archive_bytes_with_options(
        &archive_bytes,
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
        let bytes = fs::read(&source)?;
        if bytes.is_empty() {
            return Err(CoreError::Installer(format!(
                "release archive binary is empty: {}",
                source.display()
            )));
        }
        let sha256 = sha256_hex(&bytes);
        extracted.push(ExtractedBinary {
            name: (*name).to_owned(),
            filename,
            bytes,
            sha256,
        });
    }

    // Verified install directory + exclusive lock serialize the swap.
    let install_dir = effective_install_dir(opts, plan)?;
    fs::create_dir_all(&install_dir)?;
    let _lock = acquire_self_update_lock(&install_dir)?;

    // Prior journal: committed leftovers are cleaned (verified, journal-
    // listed only); uncommitted backups are carried into the new journal
    // and never dropped before a commit.
    let mut journal = SelfUpdateJournal {
        version: 1,
        committed: false,
        entries: Vec::new(),
    };
    if let Some(prior) = read_journal(&install_dir)? {
        if prior.committed {
            journal.entries = delete_journal_entries(&install_dir, &prior.entries);
        } else {
            let staged: Vec<JournalEntry> = prior
                .entries
                .iter()
                .filter(|entry| entry.kind == "staged")
                .cloned()
                .collect();
            let staged_remaining = delete_journal_entries(&install_dir, &staged);
            journal.entries = prior
                .entries
                .into_iter()
                .filter(|entry| entry.kind != "staged")
                .collect();
            journal.entries.extend(staged_remaining);
        }
    }
    write_journal(&install_dir, &journal)?;

    // Stage both binaries exclusively; journal each staged file as created.
    let mut staged_paths: Vec<PathBuf> = Vec::new();
    let mut stage_error: Option<CoreError> = None;
    for binary in &extracted {
        match stage_binary_bytes(&binary.bytes, &binary.filename, &install_dir) {
            Ok(staged) => {
                if let Some(name) = staged.file_name().and_then(|n| n.to_str()) {
                    journal.entries.push(JournalEntry {
                        name: name.to_owned(),
                        kind: "staged".to_owned(),
                        dest: Some(binary.filename.clone()),
                    });
                    if let Err(error) = write_journal(&install_dir, &journal) {
                        stage_error = Some(error);
                        staged_paths.push(staged);
                        break;
                    }
                }
                staged_paths.push(staged);
            }
            Err(error) => {
                stage_error = Some(error);
                break;
            }
        }
    }
    if let Some(error) = stage_error {
        for path in &staged_paths {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let _ = remove_journal_entry(&install_dir, name);
            }
        }
        journal.entries.retain(|entry| entry.kind != "staged");
        if journal.entries.is_empty() {
            remove_journal_file(&install_dir);
        } else {
            let _ = write_journal(&install_dir, &journal);
        }
        return Err(error);
    }

    let mut items: Vec<SwapItem> = extracted
        .into_iter()
        .enumerate()
        .map(|(index, binary)| SwapItem {
            dest: install_dir.join(&binary.filename),
            backup: None,
            staged: staged_paths[index].clone(),
            name: binary.name,
            sha256: binary.sha256,
            replaced_existing: false,
            dest_moved_to_backup: false,
            swapped: false,
        })
        .collect();

    for index in 0..items.len() {
        let swap_result: Outcome<()> = (|| {
            let dest = items[index].dest.clone();
            let staged = items[index].staged.clone();
            let filename = dest
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vget")
                .to_owned();
            match check_destination(&dest)? {
                true => {
                    let backup = reserve_backup_path(&filename, &install_dir)?;
                    items[index].backup = Some(backup.clone());
                    if let Some(name) = backup.file_name().and_then(|n| n.to_str()) {
                        journal.entries.push(JournalEntry {
                            name: name.to_owned(),
                            kind: "backup".to_owned(),
                            dest: Some(filename.clone()),
                        });
                        write_journal(&install_dir, &journal)?;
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
        })();
        if let Err(error) = swap_result {
            let rollback_failures = rollback_swap(&items);
            // Rebuild the journal from entries still on disk (verified
            // regular files only) so nothing needed for recovery is lost.
            let mut remaining: Vec<JournalEntry> = Vec::new();
            for entry in &journal.entries {
                let path = install_dir.join(&entry.name);
                if let Ok(metadata) = fs::symlink_metadata(&path)
                    && metadata.is_file()
                    && !metadata.file_type().is_symlink()
                {
                    remaining.push(entry.clone());
                }
            }
            if rollback_failures.is_empty() {
                // Rollback restored the originals: staged leftovers are
                // safe to drop (journal-listed, re-verified).
                let staged_names: Vec<String> = items
                    .iter()
                    .filter_map(|item| {
                        item.staged
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(str::to_owned)
                    })
                    .collect();
                for name in &staged_names {
                    let _ = remove_journal_entry(&install_dir, name);
                }
                remaining
                    .retain(|entry| entry.kind != "staged" || !staged_names.contains(&entry.name));
                remaining.retain(|entry| {
                    let path = install_dir.join(&entry.name);
                    matches!(fs::symlink_metadata(&path), Ok(m) if m.is_file() && !m.file_type().is_symlink())
                });
            }
            journal.entries = remaining;
            journal.committed = false;
            if journal.entries.is_empty() {
                remove_journal_file(&install_dir);
            } else {
                let _ = write_journal(&install_dir, &journal);
            }
            let mut message = format!("self-update swap failed: {error}");
            if !rollback_failures.is_empty() {
                message.push_str("\nrollback incomplete; recover manually:");
                for failure in &rollback_failures {
                    message.push_str(&format!("\n  {failure}"));
                }
                message.push_str(&format!(
                    "\nrecovery journal kept at {}",
                    journal_path(&install_dir).display()
                ));
            }
            return Err(CoreError::Installer(message));
        }
    }

    // Both swaps committed. Mark the journal committed before dropping any
    // backup, then delete every journal-listed leftover (verified).
    journal.committed = true;
    let _ = write_journal(&install_dir, &journal);
    let remaining = delete_journal_entries(&install_dir, &journal.entries.clone());
    journal.entries = remaining;
    if journal.entries.is_empty() {
        remove_journal_file(&install_dir);
    } else {
        let _ = write_journal(&install_dir, &journal);
    }

    let mut updated_binaries: Vec<BinaryUpdateResult> = Vec::new();
    for item in &items {
        let pending_old_cleanup = match &item.backup {
            Some(backup) if fs::symlink_metadata(backup).is_ok() => Some(backup.clone()),
            _ => None,
        };
        updated_binaries.push(BinaryUpdateResult {
            name: item.name.clone(),
            path: item.dest.clone(),
            sha256: item.sha256.clone(),
            replaced_existing: item.replaced_existing,
            pending_old_cleanup,
        });
    }

    // Post-commit PATH update: failure is a retryable warning on an
    // otherwise successful (committed) update, never an error.
    let (windows_path_status, windows_path_warning) = windows_path_attempt(opts, &install_dir);
    Ok(SelfUpdateReport {
        status: SelfUpdateStatus::Updated,
        plan: plan_with_install_dir(plan, &install_dir, opts.target.bin_suffix),
        archive_sha256: Some(expected_sha),
        updated_binaries,
        windows_path_status,
        windows_path_warning,
    })
}

/// Performs the self-update described by `opts`, resolving the plan with
/// [`check_self_update`] first. Prefer
/// [`perform_self_update_with_plan`] after confirming a plan interactively
/// so the confirmed tag is the installed tag.
///
/// Returns up-to-date and dry-run reports without downloading the archive.
/// Otherwise downloads `SHA256SUMS.txt` and the release archive into
/// memory under tight byte caps, verifies the archive SHA-256 over that
/// buffer, extracts from the same buffer, stages both binaries under an
/// exclusive lock, and swaps them with journaled rollback on failure.
pub fn perform_self_update(opts: &SelfUpdateOptions) -> Outcome<SelfUpdateReport> {
    let plan = check_self_update(opts)?;
    perform_self_update_with_plan(opts, &plan)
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

    // Fixtures must be absolute on the host running the test:
    // `Path::is_absolute` is host-dependent (e.g. `/xdg/bin` is rooted but
    // relative on Windows, so `abs_path_opt` correctly discards it).
    // Callers build paths under a tempdir; relative inputs still exercise
    // the relative-path rejection/fallback in `PlatformRoots`.
    fn bases_with(home: &Path, xdg_bin: Option<&Path>) -> PlatformEnvBases {
        PlatformEnvBases {
            home: Some(home.to_path_buf()),
            xdg_bin_home: xdg_bin.map(|path| path.to_path_buf()),
            local_app_data: Some(home.join("localappdata")),
            ..PlatformEnvBases::default()
        }
    }

    #[test]
    fn resolve_install_dir_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let home = root.join("home").join("test");
        let xdg_bin = root.join("xdg").join("bin");
        let bases = bases_with(&home, Some(&xdg_bin));
        let sandbox = root.join("sandbox");
        let explicit = root.join("explicit").join("bin");
        let env_dir = root.join("env").join("bin");
        let current_exe = root.join("live").join("bin").join("vget");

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
            sandbox.join("user").join("bin")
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
            root.join("live").join("bin")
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
            xdg_bin
        );
        // Relative XDG_BIN_HOME is rejected (not absolute on any host):
        // fall through to the home-based default.
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Linux,
                &bases_with(&home, Some(Path::new("relative/bin"))),
                None,
            )
            .unwrap(),
            home.join(".local").join("bin")
        );
        // Platform fallbacks per OS.
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Linux,
                &bases_with(&home, None),
                None,
            )
            .unwrap(),
            home.join(".local").join("bin")
        );
        let mac_home = root.join("Users").join("test");
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Macos,
                &bases_with(&mac_home, None),
                None,
            )
            .unwrap(),
            mac_home.join(".local").join("bin")
        );
        assert_eq!(
            resolve_self_update_install_dir(
                None,
                None,
                None,
                TargetOs::Windows,
                &bases_with(&home, None),
                None,
            )
            .unwrap(),
            home.join("localappdata").join("Programs").join("bin")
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
                Some(&root.join("bad\npath")),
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
            sandbox_root: None,
            install_dir_source: InstallDirSource::UserBin,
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
            sandbox_root: None,
            install_dir_source: InstallDirSource::ExplicitInstallDir,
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

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    fn release_fixture(
        tmp: &Path,
        bare: &str,
        new_vget: &[u8],
        new_vpm: &[u8],
    ) -> (ReleaseTarget, String) {
        let target = target(TargetOs::Linux, TargetArch::X86_64, Some("glibc"), false);
        let archive = tar_gz_archive(&[("vget", new_vget), ("vpm", new_vpm)]);
        let base_dir = tmp.join("releases");
        write_release(&base_dir, &target, bare, &archive);
        (target, file_url(&base_dir))
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    #[cfg(unix)]
    #[test]
    fn sandbox_symlinked_user_and_bin_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (_target, release_base) =
            release_fixture(tmp.path(), "0.0.0-alpha.1", b"new vget\n", b"new vpm\n");

        // Symlinked <root>/user must refuse and write nothing outside.
        let root = tmp.path().join("sandbox-userlink");
        fs::create_dir_all(&root).unwrap();
        let outside = tmp.path().join("outside-user");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("user")).unwrap();
        let mut opts = check_opts(release_base.clone(), DEFAULT_LATEST_URL.to_owned(), true);
        opts.requested_version = Some("0.0.0-alpha.1".to_owned());
        opts.sandbox_root = Some(root.clone());
        opts.sandboxed = true;
        opts.install_dir = root.join("user").join("bin");
        opts.install_dir_source = InstallDirSource::Sandbox;
        let err = perform_self_update(&opts).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);

        // Symlinked <root>/user/bin must refuse and write nothing outside.
        let root2 = tmp.path().join("sandbox-binlink");
        fs::create_dir_all(root2.join("user")).unwrap();
        let outside2 = tmp.path().join("outside-bin");
        fs::create_dir_all(&outside2).unwrap();
        std::os::unix::fs::symlink(&outside2, root2.join("user").join("bin")).unwrap();
        let mut opts2 = opts.clone();
        opts2.sandbox_root = Some(root2.clone());
        opts2.install_dir = root2.join("user").join("bin");
        let err = perform_self_update(&opts2).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(fs::read_dir(&outside2).unwrap().count(), 0);
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    #[test]
    fn preexisting_unknown_old_backup_survives_update() {
        let tmp = tempfile::tempdir().unwrap();
        let (_target, release_base) =
            release_fixture(tmp.path(), "0.0.0-alpha.1", b"new vget\n", b"new vpm\n");
        let install_dir = tmp.path().join("bin");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("vget"), b"old vget\n").unwrap();
        fs::write(install_dir.join("vpm"), b"old vpm\n").unwrap();
        let cherished = install_dir.join(".vget.old.personal-backup");
        fs::write(&cherished, b"precious\n").unwrap();

        let mut opts = check_opts(release_base, DEFAULT_LATEST_URL.to_owned(), true);
        opts.requested_version = Some("0.0.0-alpha.1".to_owned());
        opts.install_dir = install_dir.clone();
        let report = perform_self_update(&opts).unwrap();
        assert_eq!(report.status, SelfUpdateStatus::Updated);
        assert_eq!(fs::read(&cherished).unwrap(), b"precious\n");
        assert_eq!(fs::read(install_dir.join("vget")).unwrap(), b"new vget\n");
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    #[test]
    fn second_destination_directory_rolls_back_first_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let (_target, release_base) =
            release_fixture(tmp.path(), "0.0.0-alpha.1", b"new vget\n", b"new vpm\n");
        let install_dir = tmp.path().join("bin");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("vget"), b"old vget\n").unwrap();
        // Fault injection: a directory at the second destination makes the
        // second swap fail after the first binary was already replaced.
        fs::create_dir(install_dir.join("vpm")).unwrap();

        let mut opts = check_opts(release_base, DEFAULT_LATEST_URL.to_owned(), true);
        opts.requested_version = Some("0.0.0-alpha.1".to_owned());
        opts.install_dir = install_dir.clone();
        assert!(perform_self_update(&opts).is_err());
        assert_eq!(
            fs::read(install_dir.join("vget")).unwrap(),
            b"old vget\n",
            "first binary must be rolled back"
        );
        assert!(install_dir.join("vpm").is_dir());
        assert!(!install_dir.join(SELF_UPDATE_JOURNAL_NAME).exists());
        let leftovers: Vec<String> = fs::read_dir(&install_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".new.") || n.contains(".old."))
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    }

    #[cfg(all(feature = "archive-gzip", feature = "archive-zip"))]
    #[test]
    fn pinned_plan_ignores_latest_txt_change() {
        let tmp = tempfile::tempdir().unwrap();
        let (target, release_base) = release_fixture(
            tmp.path(),
            "0.0.0-alpha.1",
            b"alpha1 vget\n",
            b"alpha1 vpm\n",
        );
        let base_dir = tmp.path().join("releases");
        let latest = base_dir.join("latest.txt");
        fs::write(&latest, "v0.0.0-alpha.1\n").unwrap();
        let install_dir = tmp.path().join("bin");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("vget"), b"old vget\n").unwrap();
        fs::write(install_dir.join("vpm"), b"old vpm\n").unwrap();

        let mut opts = check_opts(release_base.clone(), file_url(&latest), true);
        opts.install_dir = install_dir.clone();
        let plan = check_self_update(&opts).unwrap();
        assert_eq!(plan.target_tag, "v0.0.0-alpha.1");

        // latest.txt moves on (with a valid newer release) after the check.
        let archive2 = tar_gz_archive(&[("vget", b"alpha2 vget\n"), ("vpm", b"alpha2 vpm\n")]);
        write_release(&base_dir, &target, "0.0.0-alpha.2", &archive2);
        fs::write(&latest, "v0.0.0-alpha.2\n").unwrap();

        let report = perform_self_update_with_plan(&opts, &plan).unwrap();
        assert_eq!(report.status, SelfUpdateStatus::Updated);
        assert_eq!(report.plan.target_tag, "v0.0.0-alpha.1");
        assert_eq!(
            fs::read(install_dir.join("vget")).unwrap(),
            b"alpha1 vget\n",
            "pinned plan tag must be installed, not the moved latest.txt"
        );
    }

    #[test]
    fn cargo_build_dir_refused_and_install_dir_source_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let bases = bases_with(
            &root.join("home").join("test"),
            Some(&root.join("xdg").join("bin")),
        );
        let cargo_exe = root
            .join("work")
            .join("proj")
            .join("target")
            .join("debug")
            .join("vget");
        let err = resolve_self_update_install_dir(
            None,
            None,
            Some(&cargo_exe),
            TargetOs::Linux,
            &bases,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Cargo build"), "{err}");
        // Explicit --install-dir overrides the refusal.
        let explicit = root.join("explicit").join("bin");
        let (dir, source) = resolve_self_update_install_dir_with_source(
            Some(&explicit),
            None,
            Some(&cargo_exe),
            TargetOs::Linux,
            &bases,
            None,
        )
        .unwrap();
        assert_eq!(dir, explicit);
        assert_eq!(source, InstallDirSource::ExplicitInstallDir);
        assert_eq!(source.label(), "--install-dir");
        let (dir, source) = resolve_self_update_install_dir_with_source(
            None,
            None,
            Some(&root.join("live").join("bin").join("vget")),
            TargetOs::Linux,
            &bases,
            None,
        )
        .unwrap();
        assert_eq!(dir, root.join("live").join("bin"));
        assert_eq!(source, InstallDirSource::CurrentExe);
        assert_eq!(InstallDirSource::Sandbox.label(), "sandbox");
        assert_eq!(
            InstallDirSource::EnvInstallDir.label(),
            "VAELGET_INSTALL_DIR"
        );
        assert_eq!(InstallDirSource::UserBin.label(), "user-bin");
    }

    #[test]
    fn windows_path_failure_becomes_retryable_warning_not_error() {
        let (status, warning) =
            windows_path_outcome(Err(CoreError::Installer("registry boom".to_owned())));
        assert_eq!(status, None);
        let warning = warning.unwrap();
        assert!(warning.contains("committed"), "{warning}");
        assert!(warning.contains("registry boom"), "{warning}");
        assert!(warning.contains("retry"), "{warning}");

        let (status, warning) = windows_path_outcome(Ok(WindowsPathStatus::Skipped));
        assert_eq!(status, Some(WindowsPathStatus::Skipped));
        assert_eq!(warning, None);
    }

    #[test]
    fn relative_install_dir_is_absolutized_in_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let latest = tmp.path().join("latest.txt");
        fs::write(&latest, "v1.0.0\n").unwrap();
        let mut opts = check_opts(DEFAULT_RELEASE_BASE.to_owned(), file_url(&latest), true);
        opts.install_dir = PathBuf::from("relative/bin");
        let plan = check_self_update(&opts).unwrap();
        assert!(
            plan.install_dir.is_absolute(),
            "{}",
            plan.install_dir.display()
        );
        assert!(plan.install_dir.ends_with("relative/bin"));
    }

    #[test]
    fn options_default_and_new() {
        let opts = SelfUpdateOptions::default();
        assert_eq!(opts.current_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(opts.release_base, DEFAULT_RELEASE_BASE);
        assert_eq!(opts.latest_url, DEFAULT_LATEST_URL);
        assert!(!opts.force && !opts.dry_run && !opts.sandboxed && !opts.allow_file_urls);
        assert_eq!(opts.sandbox_root, None);
        // Default must not silently fall back to a host platform target:
        // it carries the unsupported sentinel, rejected before downloads.
        assert_eq!(opts.target.os, TargetOs::Any);
        assert!(validate_release_target(&opts.target).is_err());
        let err = check_self_update(&opts).unwrap_err();
        assert!(
            err.to_string().contains("unsupported"),
            "default target must fail closed: {err}"
        );
        assert_eq!(MANAGED_SELF_BINARIES, &["vget", "vpm"]);
        if let Ok(current) = ReleaseTarget::current(None) {
            let made = SelfUpdateOptions::new("/tmp/bin").unwrap();
            assert_eq!(made.install_dir, PathBuf::from("/tmp/bin"));
            assert_eq!(made.target, current);
            assert_eq!(
                made.install_dir_source,
                InstallDirSource::ExplicitInstallDir
            );
        }
    }
}
