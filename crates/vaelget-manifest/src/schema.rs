//! Cross-platform `VaelManifest` schema, parsing, `[demands]`, and strict validation.

use std::path::Path;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use vaelget_core::checksum::normalize_hex_64;
use vaelget_core::{
    CoreError, EnvPathRoot, EnvVarOp, InstallScope, Outcome, PackageAlias, PackageId, PackageTag,
    ProviderId, SafeRoot, TargetArch, TargetOs, validate_filename, validate_process_name,
    validate_registry_subkey, validate_relative_path, validate_safe_label,
};

use crate::action::{
    CompletionShell, InstallAction, PermissionPreset, RegistryHive, RegistryValueData, ServiceSpec,
    WindowsAclSpec, validate_action_with_demands,
};
use crate::compiler::compile_declarative_actions;
use crate::script_modules::validate_script_module;

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

const fn default_schema_version() -> u32 {
    1
}

const fn is_false(b: &bool) -> bool {
    !*b
}

const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Supported manifest serialization formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestFormat {
    /// TOML (`.toml`).
    Toml,
    /// YAML (`.yaml`, `.yml`).
    Yaml,
    /// JSON (`.json`).
    Json,
}

impl ManifestFormat {
    /// Infers format strictly from a path's extension.
    pub fn from_path(path: &Path) -> Outcome<Self> {
        match path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("toml") => Ok(Self::Toml),
            Some("yaml" | "yml") => Ok(Self::Yaml),
            Some("json") => Ok(Self::Json),
            _ => Err(CoreError::Manifest(format!(
                "unsupported manifest extension on {}",
                path.display()
            ))),
        }
    }
}

/// Package classification in a [`VaelManifest`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageKind {
    /// Native `.vpkg` payload + declarative/scripted install actions.
    #[default]
    Package,
    /// Metapackage resolving to platform/arch-specific packages, URLs, or `ospm` targets.
    Meta,
    /// Manifest-only installer for existing upstream software (URL + mandatory checksum).
    External,
}

impl PackageKind {
    /// Returns canonical lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Meta => "meta",
            Self::External => "external",
        }
    }
}

/// Explicit capability demands declared upfront in `vpkg.toml`.
///
/// Both declarative `[install]` items and constrained `vaeljs-lite` scripts
/// are forbidden from using `tmp`, folder permissions/nested extraction, OS
/// services, environment/PATH changes, or Windows Registry entries unless declared here.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestDemands {
    /// Allow ephemeral `SafeRoot::Tmp` scratch dir and `tmp:<rel>` source chaining.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tmp: bool,
    /// Allow installing OS services (`systemd`, Windows Task Scheduler, `launchd`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub services: bool,
    /// Allow installing periodic/boot/logon scheduled tasks (`systemd` timer, `launchd`, Windows Task Scheduler).
    #[serde(default, skip_serializing_if = "is_false")]
    pub scheduled_tasks: bool,
    /// Allowlisted target process names that may be stopped before install/uninstall (`KillProcess`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kill_processes: Vec<String>,
    /// Allowlisted Windows Registry subkey prefixes under `Software\<Vendor>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub win_registry: Vec<String>,
    /// Allow managed environment variables (`SetEnv`) and PATH additions (`AddToPath`) in `SafeRoot::Env`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub env: bool,
    /// Explicit demand for file extension / MIME type registrations (`install.file_extensions`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub file_extensions: bool,
    /// Explicit demand for desktop shortcut launchers (`install.desktop_icons`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub desktop_shortcuts: bool,
    /// Explicit demand for OS application menu entries (`install.menu_entries`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub menu_entries: bool,
    /// Explicit advisory flag indicating the manifest executes a JS/TS install script.
    #[serde(default, skip_serializing_if = "is_false")]
    pub script: bool,
    /// Explicit `vael:*` script modules requested by `install.script` / `install.uninstall_script`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_modules: Vec<String>,
    /// Explicit advisory flag indicating external HTTPS archive/binary downloads.
    #[serde(default, skip_serializing_if = "is_false")]
    pub network: bool,
    /// Require machine-wide (`global` / `machine`) install scope; rejected under `user` scope.
    #[serde(default, skip_serializing_if = "is_false")]
    pub machine: bool,
    /// Package-private folders demanded for `chmod`/`ACL` and/or nested archive extraction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<FolderDemand>,
}

impl ManifestDemands {
    /// Returns `true` if no capability demands are declared.
    pub fn is_empty(&self) -> bool {
        !self.tmp
            && !self.services
            && !self.scheduled_tasks
            && self.kill_processes.is_empty()
            && self.win_registry.is_empty()
            && !self.env
            && !self.file_extensions
            && !self.desktop_shortcuts
            && !self.menu_entries
            && !self.script
            && self.script_modules.is_empty()
            && !self.network
            && !self.machine
            && self.folders.is_empty()
    }
}

/// One demanded package-private folder and its granted operations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderDemand {
    /// Package-private root (`app`, `data`, `config`, or `cache`).
    pub root: SafeRoot,
    /// Safe relative folder path inside `root` (or `"."` for the package root itself).
    pub path: String,
    /// Permit `SetPermissions` Unix `chmod` / portable preset on owned files/dirs here.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_chmod: bool,
    /// Permit `SetPermissions` Windows ACL / portable preset on owned files/dirs here.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_acl: bool,
    /// Permit `ExtractArchive` directly into this folder.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_extract: bool,
}

/// Top-level cross-platform Vaelget manifest (`schema_version = 1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaelManifest {
    /// Schema version (defaults to `1`, must equal `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Package identity & metadata.
    pub package: PackageMetadata,
    /// Explicit capability demands (`tmp`, `folders`, `services`, `win_registry`, `env`, `machine`, `script`, `network`).
    #[serde(default, skip_serializing_if = "ManifestDemands::is_empty")]
    pub demands: ManifestDemands,
    /// Optional dependencies filtered by OS/arch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<DependencySpec>,
    /// Platform/arch targets when `package.kind == PackageKind::Meta`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<MetaTarget>,
    /// Upstream software sources when `package.kind == PackageKind::External`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<ExternalSource>,
    /// Declarative installer actions and optional constrained `vaeljs-lite` script.
    #[serde(default, skip_serializing_if = "InstallSpec::is_empty")]
    pub install: InstallSpec,
}

/// Package identity and descriptive metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageMetadata {
    /// Canonical lowercase package identifier.
    pub id: PackageId,
    /// Human-readable display name (defaults to `id` when omitted in TOML/YAML/JSON).
    #[serde(default)]
    pub name: String,
    /// SemVer 2.0 version string.
    pub version: String,
    /// Package kind (`package`, `meta`, or `external`).
    #[serde(default)]
    pub kind: PackageKind,
    /// Short description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Homepage URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// SPDX license expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Authors list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<String>,
    /// Approved short aliases for this package (max 16, unique, no `/`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<PackageAlias>,
    /// Search tags (max 16, unique).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<PackageTag>,
}

/// Conditional cross-platform dependency declaration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencySpec {
    /// Dependent package ID.
    pub id: PackageId,
    /// Optional SemVer requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_req: Option<String>,
    /// Optional OS allow-list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture allow-list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
    /// Whether installation can continue if omitted/optional.
    #[serde(default, skip_serializing_if = "is_false")]
    pub optional: bool,
}

/// Metapackage platform/architecture mapping target.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaTarget {
    /// Target OS (`linux`, `macos`, `windows`, `any`).
    pub os: TargetOs,
    /// Target architecture (`x86_64`, `aarch64`, `any`, ...).
    pub arch: TargetArch,
    /// Optional ABI qualifier (`gnu`, `musl`, `msvc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    /// Target a Vaelget registry package ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageId>,
    /// Optional version requirement for the target registry package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Direct `.vpkg` HTTPS/file URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Mandatory SHA-256 hex digest when `url` is specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Fallback OS package manager reference (`apt`, `winget`, `chocolatey`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospm: Option<OspmTarget>,
}

/// OS package manager package mapping used inside a metapackage target.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OspmTarget {
    /// Provider ID (`apt`, `pacman`, `winget`, `chocolatey`, etc.).
    pub provider: ProviderId,
    /// Provider-native package name.
    pub package: String,
    /// Optional exact version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Archive format for external upstream software downloads and nested extraction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveFormat {
    /// Single raw file or binary (valid for external URL downloads; rejected by `extract_archive`).
    #[default]
    Raw,
    /// Uncompressed tar archive (`.tar`).
    Tar,
    /// Gzipped tar archive (`.tar.gz` / `.tgz`).
    #[serde(rename = "tar.gz", alias = "tgz")]
    TarGz,
    /// Zstandard-compressed tar archive (`.tar.zst` / `.tzst`).
    #[serde(rename = "tar.zst", alias = "tzst")]
    TarZst,
    /// XZ-compressed tar archive (`.tar.xz`).
    #[serde(rename = "tar.xz")]
    TarXz,
    /// ZIP archive (`.zip`).
    Zip,
}

/// External upstream software download + mandatory checksum verification source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSource {
    /// Target OS.
    pub os: TargetOs,
    /// Target CPU architecture.
    pub arch: TargetArch,
    /// Optional ABI qualifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    /// Direct download URL (`https://...`, or `file://...` when allowed by policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Mandatory 64-hex SHA-256 digest of the downloaded artifact.
    pub sha256: String,
    /// Optional additional 64-hex BLAKE3 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    /// Download format (`raw`, `tar`, `tar.gz`, `tar.zst`, `tar.xz`, `zip`).
    #[serde(default)]
    pub format: ArchiveFormat,
    /// Number of leading directory components to strip when extracting archives.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub strip_components: u32,
    /// Optional relative path allowlist of members to extract.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Optional relative path within staging verified to exist after extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_bin: Option<String>,
    /// Allow strictly-contained relative file symlinks during archive extraction (Unix only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_relative_symlinks: bool,
    /// GitHub release asset coordinates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<GithubReleaseRef>,
}

/// Explicit GitHub release download reference for external software manifests.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubReleaseRef {
    /// `owner/repo` slug.
    pub repo: String,
    /// Exact release tag.
    pub tag: String,
    /// Exact asset filename.
    pub asset: String,
}

/// Binary install entry supporting both shorthand path (`"bin/rg"`) and full [`BinSpec`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BinEntry {
    /// Shorthand path inside staging or `tmp:<rel>` (e.g. `"bin/hello"` or `"rg"`).
    Path(String),
    /// Detailed binary specification with optional rename and OS/arch filters.
    Spec(BinSpec),
}

impl BinEntry {
    /// Converts this entry into a canonical [`BinSpec`].
    pub fn to_spec(&self) -> BinSpec {
        match self {
            Self::Path(src) => BinSpec {
                src: src.clone(),
                name: None,
                os: None,
                arch: None,
            },
            Self::Spec(spec) => spec.clone(),
        }
    }
}

/// Declarative installer actions and optional constrained `vaeljs-lite` script.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallSpec {
    /// Whether installation requires a reboot.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reboot_required: bool,
    /// Optional explanation of the required reboot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_reason: Option<String>,
    /// Optional relative path to a constrained `vaeljs-lite` JS/TS install script.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// Optional relative path to a constrained `vaeljs-lite` JS/TS uninstall hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_script: Option<String>,
    /// Single-binary shorthand (`install.bin = "hello"` or `{ src = "bin/hello", name = "hi" }`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<BinEntry>,
    /// Directories to create inside safe roots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<DirSpec>,
    /// Individual files to copy into safe roots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileCopySpec>,
    /// Directories to recursively copy into safe roots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copy_dirs: Vec<DirCopySpec>,
    /// Executable binaries to publish into `SafeRoot::Bin` (`["rg", "fd"]` or `[[install.bins]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bins: Vec<BinEntry>,
    /// Font files to install into `SafeRoot::Fonts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fonts: Vec<FontSpec>,
    /// Icon assets to install into `SafeRoot::Icons`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub icons: Vec<IconSpec>,
    /// Desktop shortcuts to install into `SafeRoot::Desktop`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub desktop_icons: Vec<DesktopEntrySpec>,
    /// OS menu entries to install into `SafeRoot::Menu`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub menu_entries: Vec<MenuEntrySpec>,
    /// File extensions & MIME associations to register in `SafeRoot::Mime`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_extensions: Vec<FileExtensionSpec>,
    /// Managed shell completion scripts to install into `SafeRoot::Completions`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completions: Vec<CompletionSpec>,
    /// Manual pages to install into `SafeRoot::Man` on Unix targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub man_pages: Vec<ManPageSpec>,
    /// Managed environment variable entries emitted in `SafeRoot::Env` (`demands.env = true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<EnvVarSpec>,
    /// Managed PATH entries emitted in `SafeRoot::Env` (`demands.env = true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_to_path: Vec<PathEntrySpec>,
    /// Generated configuration files (with optional safe `{{key}}` templating).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configs: Vec<ConfigFileSpec>,
    /// Nested archives to extract into `SafeRoot::Tmp` or `demands.folders` (`allow_extract`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extract_archives: Vec<ExtractArchiveSpec>,
    /// Bounded chmod / Windows ACL updates on demanded package-owned paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<PermissionSpec>,
    /// OS background services (`demands.services = true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceSpec>,
    /// OS scheduled tasks (`demands.scheduled_tasks = true` or `demands.services = true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scheduled_tasks: Vec<ServiceSpec>,
    /// Target process names to terminate before file replacement (`demands.kill_processes`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kill_processes: Vec<KillProcessSpec>,
    /// Windows Registry values under `demands.win_registry`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub win_registry: Vec<WinRegistrySpec>,
}

const fn default_graceful_timeout_ms() -> u64 {
    5_000
}

/// Declarative process termination item (`demands.kill_processes`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillProcessSpec {
    /// Target process image name (validated via `validate_process_name`).
    pub name: String,
    /// Milliseconds to wait after graceful termination before optional force kill (default 5000).
    #[serde(default = "default_graceful_timeout_ms")]
    pub graceful_timeout_ms: u64,
    /// Forcefully terminate if the process is still running after `graceful_timeout_ms`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative nested archive extraction item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractArchiveSpec {
    /// Archive source (`<rel>` or `tmp:<rel>`).
    pub src: String,
    /// Archive format (`tar`, `tar.gz`, `tar.zst`, `tar.xz`, `zip`).
    pub format: ArchiveFormat,
    /// Target safe root (`tmp` or demanded package-private root).
    pub root: SafeRoot,
    /// Target relative subdirectory (or `"."`).
    pub dest: String,
    /// Leading directory components to strip.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub strip_components: u32,
    /// Optional explicit member allowlist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Optional expected SHA-256 hex digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Allow overwriting existing files.
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
    /// Allow strictly-contained relative file symlinks during extraction (Unix only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_relative_symlinks: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative permission update item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionSpec {
    /// Demanded package-private root.
    pub root: SafeRoot,
    /// Relative path covered by `demands.folders` (or `"."`).
    pub path: String,
    /// Portable permission preset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<PermissionPreset>,
    /// Explicit Unix mode (`0o400..=0o777`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_mode: Option<u32>,
    /// Apply recursively to owned descendants.
    #[serde(default, skip_serializing_if = "is_false")]
    pub recursive: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
    /// Explicit Windows ACL rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_acl: Option<WindowsAclSpec>,
}

/// Declarative Windows Registry value item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WinRegistrySpec {
    /// Registry hive (`hkcu` or `hklm`).
    pub hive: RegistryHive,
    /// Safe subkey under `Software\<Vendor>`.
    pub subkey: String,
    /// Value name (`""` for default).
    pub name: String,
    /// Allow overwriting existing value (snapshotted for rollback).
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
    /// Typed value payload.
    pub value: RegistryValueData,
}

/// Declarative directory creation item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirSpec {
    /// Destination safe root.
    pub root: SafeRoot,
    /// Relative directory path.
    pub path: String,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative file copy item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCopySpec {
    /// Relative source path in staging or `tmp:<rel>`.
    pub src: String,
    /// Destination safe root.
    pub root: SafeRoot,
    /// Relative destination path.
    pub dest: String,
    /// Set executable permissions on Unix.
    #[serde(default, skip_serializing_if = "is_false")]
    pub executable: bool,
    /// Overwrite unmanaged destination if present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative recursive directory copy item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirCopySpec {
    /// Relative source directory in staging or `tmp:<rel>`.
    pub src: String,
    /// Destination safe root.
    pub root: SafeRoot,
    /// Relative destination directory.
    pub dest: String,
    /// Overwrite unmanaged files if present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
    /// Allow strictly-contained relative file symlinks when copying (Unix only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_relative_symlinks: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative binary install item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinSpec {
    /// Relative source binary path in staging or `tmp:<rel>`.
    pub src: String,
    /// Optional target binary filename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative font install item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontSpec {
    /// Relative source font path in staging or `tmp:<rel>`.
    pub src: String,
    /// Optional target font filename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative icon install item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IconSpec {
    /// Relative source icon path in staging or `tmp:<rel>`.
    pub src: String,
    /// Target icon filename.
    pub name: String,
    /// Optional size category (e.g. `"scalable"`, `"64x64"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative desktop shortcut item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopEntrySpec {
    /// Shortcut display name.
    pub name: String,
    /// Validated executable reference.
    pub exec: String,
    /// Optional icon name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Optional comment/description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Desktop categories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// Terminal flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub terminal: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative OS menu entry item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MenuEntrySpec {
    /// Menu display name.
    pub name: String,
    /// Validated executable reference.
    pub exec: String,
    /// Optional icon name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Optional comment/description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Menu categories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// Terminal flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub terminal: bool,
    /// Associated MIME types.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mime_types: Vec<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative file extension registration item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileExtensionSpec {
    /// Extension (e.g. `.vhello`).
    pub extension: String,
    /// MIME type (e.g. `application/x-vaelget-hello`).
    pub mime_type: String,
    /// Human-readable application name.
    pub app_name: String,
    /// Validated executable reference.
    pub exec: String,
    /// Optional icon name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative shell completion script item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionSpec {
    /// Source script path in staging or `tmp:<rel>`.
    pub src: String,
    /// Target shell (`bash`, `zsh`, `fish`, `powershell`, `nushell`).
    pub shell: CompletionShell,
    /// Optional output filename (defaults to source basename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative manual page install item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManPageSpec {
    /// Source man page path in staging or `tmp:<rel>`.
    pub src: String,
    /// Manual section (`1..=8`).
    pub section: u8,
    /// Optional output filename (defaults to source basename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

/// Declarative managed environment variable item (`demands.env = true`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvVarSpec {
    /// Validated environment variable name (`validate_env_key`).
    pub key: String,
    /// Literal or template value (supports compile-time `{{package_id}}`, `{{version}}`,
    /// `{{os}}`, `{{arch}}`, `{{scope}}`, install-time `{{install_dir}}`, `{{bin_dir}}`,
    /// `{{app_dir}}`, `{{data_dir}}`, `{{config_dir}}`, `{{cache_dir}}`, and
    /// activation-time `{{project_dir}}`). Mutually exclusive with `root`/`path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Base path root (`app`, `bin`, `data`, `config`, `cache`, `system`/`/`, or `${ENV_VAR}`).
    /// When omitted while `path` is set, defaults to OS primary root (`/` or `%SystemDrive%\`).
    /// Mutually exclusive with `value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<EnvPathRoot>,
    /// Optional relative path joined onto `root` (or OS primary root when `root` is omitted).
    /// Mutually exclusive with `value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// How to apply this entry to the shell environment (`set`, `default`, `prepend_path`,
    /// `append_path`). Defaults to `set`.
    #[serde(default, skip_serializing_if = "is_default_env_op")]
    pub op: EnvVarOp,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

const fn is_default_env_op(op: &EnvVarOp) -> bool {
    matches!(op, EnvVarOp::Set)
}

/// Declarative managed PATH entry item (`demands.env = true`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathEntrySpec {
    /// Base safe root (`bin`, `app`, or `data`).
    #[serde(default = "default_bin_root")]
    pub root: SafeRoot,
    /// Optional subdirectory relative to `root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

const fn default_bin_root() -> SafeRoot {
    SafeRoot::Bin
}

/// Declarative generated config file item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFileSpec {
    /// Relative destination path inside `SafeRoot::Config`.
    pub path: String,
    /// File text content.
    pub content: String,
    /// Whether to expand safe `{{key}}` variables from installer context.
    #[serde(default, skip_serializing_if = "is_false")]
    pub template: bool,
    /// Whether overwriting existing config files is allowed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub overwrite: bool,
    /// Optional OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
}

impl InstallSpec {
    /// Returns true if no declarative items and no scripts are configured.
    pub fn is_empty(&self) -> bool {
        !self.reboot_required
            && self.reboot_reason.is_none()
            && self.script.is_none()
            && self.uninstall_script.is_none()
            && self.bin.is_none()
            && self.dirs.is_empty()
            && self.files.is_empty()
            && self.copy_dirs.is_empty()
            && self.bins.is_empty()
            && self.fonts.is_empty()
            && self.icons.is_empty()
            && self.desktop_icons.is_empty()
            && self.menu_entries.is_empty()
            && self.file_extensions.is_empty()
            && self.completions.is_empty()
            && self.man_pages.is_empty()
            && self.env.is_empty()
            && self.add_to_path.is_empty()
            && self.configs.is_empty()
            && self.extract_archives.is_empty()
            && self.permissions.is_empty()
            && self.services.is_empty()
            && self.scheduled_tasks.is_empty()
            && self.kill_processes.is_empty()
            && self.win_registry.is_empty()
    }
}

impl VaelManifest {
    /// Parses and validates a [`VaelManifest`] from text in `format`.
    pub fn parse(input: &str, format: ManifestFormat) -> Outcome<Self> {
        if input.len() > MAX_MANIFEST_BYTES {
            return Err(CoreError::Manifest(
                "manifest exceeds 1 MiB size limit".to_owned(),
            ));
        }
        let mut manifest: Self = match format {
            ManifestFormat::Toml => toml::from_str(input)
                .map_err(|e| CoreError::Manifest(format!("invalid TOML manifest: {e}")))?,
            ManifestFormat::Yaml => serde_yaml_ng::from_str(input)
                .map_err(|e| CoreError::Manifest(format!("invalid YAML manifest: {e}")))?,
            ManifestFormat::Json => serde_json::from_str(input)
                .map_err(|e| CoreError::Manifest(format!("invalid JSON manifest: {e}")))?,
        };
        if manifest.package.name.trim().is_empty() {
            manifest.package.name = manifest.package.id.as_str().to_owned();
        }
        manifest.validate()?;
        Ok(manifest)
    }

    /// Reads, parses, and validates a manifest file based on its extension.
    pub fn from_file(path: &Path) -> Outcome<Self> {
        let format = ManifestFormat::from_path(path)?;
        let content = std::fs::read_to_string(path)?;
        Self::parse(&content, format)
    }

    /// Validates this manifest and serializes it to canonical TOML text.
    pub fn to_toml_string(&self) -> Outcome<String> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|e| CoreError::Manifest(format!("failed to serialize TOML manifest: {e}")))
    }

    /// Validates this manifest and serializes it to canonical YAML text.
    pub fn to_yaml_string(&self) -> Outcome<String> {
        self.validate()?;
        serde_yaml_ng::to_string(self)
            .map_err(|e| CoreError::Manifest(format!("failed to serialize YAML manifest: {e}")))
    }

    /// Validates this manifest and serializes it to pretty JSON text.
    pub fn to_json_string(&self) -> Outcome<String> {
        self.validate()?;
        serde_json::to_string_pretty(self)
            .map_err(|e| CoreError::Manifest(format!("failed to serialize JSON manifest: {e}")))
    }

    /// Validates this manifest and serializes it in the requested [`ManifestFormat`].
    pub fn to_format_string(&self, format: ManifestFormat) -> Outcome<String> {
        match format {
            ManifestFormat::Toml => self.to_toml_string(),
            ManifestFormat::Yaml => self.to_yaml_string(),
            ManifestFormat::Json => self.to_json_string(),
        }
    }

    /// Validates all fields, SemVer version, `[demands]`, kind invariants, and actions.
    pub fn validate(&self) -> Outcome<()> {
        if let Some(reason) = &self.install.reboot_reason {
            validate_safe_label(reason, "install.reboot_reason", 256)?;
            if !self.install.reboot_required {
                return Err(CoreError::Manifest(
                    "install.reboot_reason requires install.reboot_required = true".to_owned(),
                ));
            }
        }
        if self.schema_version != 1 {
            return Err(CoreError::Manifest(format!(
                "unsupported schema_version {}; expected 1",
                self.schema_version
            )));
        }
        validate_safe_label(&self.package.name, "package.name", 128)?;
        Version::parse(&self.package.version).map_err(|e| {
            CoreError::Manifest(format!(
                "invalid SemVer package.version {:?}: {e}",
                self.package.version
            ))
        })?;
        if let Some(ref desc) = self.package.description {
            validate_safe_label(desc, "package.description", 512)?;
        }
        if let Some(ref hp) = self.package.homepage {
            validate_https_url(hp, "package.homepage")?;
        }
        if let Some(ref lic) = self.package.license {
            validate_safe_label(lic, "package.license", 128)?;
        }
        if self.package.aliases.len() > 16 {
            return Err(CoreError::Manifest(
                "package.aliases must contain at most 16 entries".to_owned(),
            ));
        }
        let mut seen_aliases = std::collections::BTreeSet::new();
        for alias in &self.package.aliases {
            if !seen_aliases.insert(alias.as_str()) {
                return Err(CoreError::Manifest(format!(
                    "duplicate package alias `{alias}`"
                )));
            }
        }
        if self.package.tags.len() > 16 {
            return Err(CoreError::Manifest(
                "package.tags must contain at most 16 entries".to_owned(),
            ));
        }
        let mut seen_tags = std::collections::BTreeSet::new();
        for tag in &self.package.tags {
            if !seen_tags.insert(tag.as_str()) {
                return Err(CoreError::Manifest(format!(
                    "duplicate package tag `{tag}`"
                )));
            }
        }

        validate_demands(&self.demands)?;

        for dep in &self.dependencies {
            if let Some(ref req) = dep.version_req {
                VersionReq::parse(req).map_err(|e| {
                    CoreError::Manifest(format!("invalid dependency version_req {req:?}: {e}"))
                })?;
            }
        }

        match self.package.kind {
            PackageKind::Package => {
                if !self.targets.is_empty() {
                    return Err(CoreError::Manifest(
                        "kind = \"package\" cannot declare metapackage [[targets]]".to_owned(),
                    ));
                }
                if !self.sources.is_empty() {
                    return Err(CoreError::Manifest(
                        "kind = \"package\" cannot declare external [[sources]]".to_owned(),
                    ));
                }
            }
            PackageKind::Meta => {
                if self.targets.is_empty() {
                    return Err(CoreError::Manifest(
                        "kind = \"meta\" requires at least one [[targets]] entry".to_owned(),
                    ));
                }
                if !self.sources.is_empty() || !self.install.is_empty() {
                    return Err(CoreError::Manifest(
                        "kind = \"meta\" cannot declare [[sources]] or [install] actions"
                            .to_owned(),
                    ));
                }
            }
            PackageKind::External => {
                if self.sources.is_empty() {
                    return Err(CoreError::Manifest(
                        "kind = \"external\" requires at least one [[sources]] entry".to_owned(),
                    ));
                }
                if !self.targets.is_empty() {
                    return Err(CoreError::Manifest(
                        "kind = \"external\" cannot declare metapackage [[targets]]".to_owned(),
                    ));
                }
            }
        }

        for target in &self.targets {
            validate_meta_target(target)?;
        }
        for source in &self.sources {
            validate_external_source(source)?;
        }

        if let Some(ref script) = self.install.script {
            validate_script_path(script, "install.script")?;
        }
        if let Some(ref script) = self.install.uninstall_script {
            validate_script_path(script, "install.uninstall_script")?;
        }

        if !self.demands.script_modules.is_empty()
            && !self.demands.script
            && self.install.script.is_none()
            && self.install.uninstall_script.is_none()
        {
            return Err(CoreError::Manifest(
                "demands.script_modules requires a script or demands.script = true".to_owned(),
            ));
        }

        let actions = compile_declarative_actions(&self.install, &Default::default())?;
        for action in &actions {
            let check_scope = if self.demands.machine {
                InstallScope::Global
            } else {
                match action {
                    InstallAction::SetRegistryValue {
                        hive: RegistryHive::Hklm,
                        ..
                    } => InstallScope::Global,
                    _ => InstallScope::User,
                }
            };
            validate_action_with_demands(action, check_scope, &self.demands)?;
        }
        Ok(())
    }
}

fn validate_demands(demands: &ManifestDemands) -> Outcome<()> {
    for f in &demands.folders {
        if !f.root.is_package_private() {
            return Err(CoreError::Manifest(format!(
                "demands.folders root `{}` must be a package-private root (app, data, config, or cache)",
                f.root
            )));
        }
        if f.path != "." {
            validate_relative_path(&f.path)?;
        }
        if !f.allow_chmod && !f.allow_acl && !f.allow_extract {
            return Err(CoreError::Manifest(format!(
                "demands.folders entry `{}/{}` must enable at least one of allow_chmod, allow_acl, or allow_extract",
                f.root, f.path
            )));
        }
    }
    if demands.kill_processes.len() > 64 {
        return Err(CoreError::Manifest(
            "demands.kill_processes exceeds 64 entries".to_owned(),
        ));
    }
    for proc_name in &demands.kill_processes {
        validate_process_name(proc_name)?;
    }
    if demands.script_modules.len() > 64 {
        return Err(CoreError::Manifest(
            "demands.script_modules exceeds 64 entries".to_owned(),
        ));
    }
    for spec in &demands.script_modules {
        validate_script_module(spec)?;
    }
    for prefix in &demands.win_registry {
        validate_registry_subkey(prefix)?;
    }
    Ok(())
}

fn validate_meta_target(target: &MetaTarget) -> Outcome<()> {
    let mut ref_count = 0u8;
    if target.package.is_some() {
        ref_count += 1;
    }
    if target.url.is_some() {
        ref_count += 1;
    }
    if target.ospm.is_some() {
        ref_count += 1;
    }
    if ref_count != 1 {
        return Err(CoreError::Manifest(
            "metapackage target must specify exactly one of `package`, `url`, or `ospm`".to_owned(),
        ));
    }
    if let Some(ref version) = target.version {
        if target.package.is_none() {
            return Err(CoreError::Manifest(
                "metapackage `version` requires `package`".to_owned(),
            ));
        }
        VersionReq::parse(version).map_err(|e| {
            CoreError::Manifest(format!("invalid metapackage version {version:?}: {e}"))
        })?;
    }
    if let Some(ref url) = target.url {
        validate_download_url(url, "targets[].url")?;
        let sha = target.sha256.as_deref().ok_or_else(|| {
            CoreError::Manifest("metapackage `url` target requires `sha256` checksum".to_owned())
        })?;
        normalize_hex_64(sha, "targets[].sha256")?;
    } else if target.sha256.is_some() {
        return Err(CoreError::Manifest(
            "metapackage `sha256` is only valid with `url`".to_owned(),
        ));
    }
    if let Some(ref ospm) = target.ospm {
        validate_safe_label(&ospm.package, "ospm.package", 256)?;
    }
    Ok(())
}

fn validate_external_source(source: &ExternalSource) -> Outcome<()> {
    match (&source.url, &source.github) {
        (Some(url), None) => validate_download_url(url, "sources[].url")?,
        (None, Some(gh)) => {
            let parts: Vec<_> = gh.repo.split('/').collect();
            if parts.len() != 2 || parts.iter().any(|p| p.is_empty() || p.contains("..")) {
                return Err(CoreError::Manifest(
                    "github.repo must be `owner/repo`".to_owned(),
                ));
            }
            validate_safe_label(&gh.tag, "github.tag", 128)?;
            validate_filename(&gh.asset)?;
        }
        _ => {
            return Err(CoreError::Manifest(
                "external source requires exactly one of `url` or `github`".to_owned(),
            ));
        }
    }
    normalize_hex_64(&source.sha256, "sources[].sha256")?;
    if let Some(ref b3) = source.blake3 {
        normalize_hex_64(b3, "sources[].blake3")?;
    }
    for member in &source.members {
        validate_relative_path(member)?;
    }
    if let Some(ref verify_bin) = source.verify_bin {
        validate_relative_path(verify_bin)?;
    }
    Ok(())
}

fn validate_script_path(path: &str, field: &str) -> Outcome<()> {
    validate_relative_path(path)?;
    let lower = path.to_ascii_lowercase();
    if !(lower.ends_with(".js")
        || lower.ends_with(".vjs")
        || lower.ends_with(".mjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".vts")
        || lower.ends_with(".mts"))
    {
        return Err(CoreError::Manifest(format!(
            "{field} must point to a .vts, .ts, .mts, .vjs, .js, or .mjs file"
        )));
    }
    Ok(())
}

fn validate_https_url(url: &str, field: &str) -> Outcome<()> {
    if !url.starts_with("https://")
        || url.len() <= 8
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CoreError::Manifest(format!(
            "{field} must be a valid https:// URL"
        )));
    }
    Ok(())
}

fn validate_download_url(url: &str, field: &str) -> Outcome<()> {
    let valid_scheme = url.starts_with("https://") || url.starts_with("file://");
    if !valid_scheme || url.len() <= 8 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::Manifest(format!(
            "{field} must be a valid https:// (or file:// for local testing) URL"
        )));
    }
    Ok(())
}
