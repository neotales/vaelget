//! Unified, validated installer action IR shared by declarative manifests and
//! constrained `vaeljs-lite` scripts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vaelget_core::checksum::normalize_hex_64;
use vaelget_core::{
    CoreError, EnvPathRoot, EnvVarOp, InstallScope, Outcome, PackageId, SafeRoot, SourceRef,
    TargetArch, TargetOs, TargetTriple, is_dangerous_file_extension, is_reserved_system_binary,
    is_safe_env_root, validate_env_key, validate_env_root_var_name, validate_exec_ref,
    validate_extension, validate_filename, validate_mime_type, validate_process_name,
    validate_registry_subkey, validate_relative_path, validate_safe_label, validate_service_name,
};

use crate::schema::{ArchiveFormat, ManifestDemands};

/// Portable filesystem permission presets mapped safely to Unix modes and Windows DACLs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionPreset {
    /// Owner-only read/write(/execute): Unix `0o700` dir / `0o600` file; Windows protected owner DACL.
    Private,
    /// Owner + standard read-only: Unix `0o555` dir / `0o444` file.
    ReadOnly,
    /// Owner-only read-only: Unix `0o500` dir / `0o400` file; Windows protected owner read DACL.
    PrivateReadOnly,
    /// Standard shared read: Unix `0o755` dir / `0o644` file.
    Standard,
}

/// Windows ACL principal target.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsAclPrincipal {
    /// Current installing user.
    CurrentUser,
    /// Built-in Administrators group (Global scope).
    Administrators,
    /// LocalSystem (`NT AUTHORITY\SYSTEM`).
    System,
    /// Built-in Users group (read-only/read-execute only).
    Users,
}

/// Windows ACL access right level.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsAclAccess {
    /// Read data/attributes.
    Read,
    /// Read and execute.
    ReadExecute,
    /// Read, write, and delete.
    Modify,
    /// Full control.
    FullControl,
}

/// One Windows ACL grant rule.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsAclGrant {
    /// Principal receiving access.
    pub principal: WindowsAclPrincipal,
    /// Access level granted.
    pub access: WindowsAclAccess,
}

/// Structured Windows ACL specification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsAclSpec {
    /// Break parent ACL inheritance when `true` (`PROTECTED_DACL_SECURITY_INFORMATION`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub protected: bool,
    /// Explicit access control entries.
    pub grants: Vec<WindowsAclGrant>,
}

/// Target shell for managed completion script installation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompletionShell {
    /// GNU Bash completion script.
    Bash,
    /// Zsh `_command` completion function.
    Zsh,
    /// Fish shell `.fish` completion script.
    Fish,
    /// PowerShell `.ps1` argument completer script.
    Powershell,
    /// Nushell `.nu` completion script.
    Nushell,
}

impl CompletionShell {
    /// Returns canonical lowercase shell name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Powershell => "powershell",
            Self::Nushell => "nushell",
        }
    }
}

/// Service schedule/activation trigger.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceTrigger {
    /// Persistent service started on boot/login.
    Always {
        /// Restart automatically if the process exits.
        #[serde(default)]
        keep_alive: bool,
    },
    /// One-shot startup trigger at machine boot (`systemd` `multi-user`, Task Scheduler `<BootTrigger>`).
    OnBoot,
    /// One-shot trigger at user interactive logon (`systemd --user`, `launchd` `RunAtLoad`, Task Scheduler `<LogonTrigger>`).
    OnLogon,
    /// Periodic interval trigger (`systemd` timer / `launchd` `StartInterval` / Task Scheduler).
    Interval {
        /// Interval in seconds (must be >= 10).
        seconds: u64,
    },
    /// Daily wall-clock schedule (`00..=23` hour, `00..=59` minute).
    Daily {
        /// Hour of day (0-23).
        hour: u8,
        /// Minute of hour (0-59).
        minute: u8,
    },
    /// Weekly wall-clock schedule (`weekday` 0=Sun..=6=Sat, `hour` 0..=23, `minute` 0..=59).
    Weekly {
        /// Day of week (`0` = Sunday .. `6` = Saturday).
        weekday: u8,
        /// Hour of day (`0..=23`).
        hour: u8,
        /// Minute of hour (`0..=59`).
        minute: u8,
    },
}

/// Cross-platform OS service / scheduled task specification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    /// Sub-name (`[a-z0-9_-]`, 1..=48); namespaced by package ID when rendered.
    pub name: String,
    /// Single-line description.
    pub description: String,
    /// Safe executable reference (`<bin>`, `bin:<name>`, or `app:<rel>`).
    pub exec: String,
    /// Literal CLI arguments (no shell interpolation).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Optional working directory (must be a package-private root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<SafeRoot>,
    /// Enable service on boot/login.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enable: bool,
    /// Start service immediately during install (live host only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub start_now: bool,
    /// Optional target OS filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Optional target architecture filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
    /// Safe environment variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Execution/schedule trigger.
    pub trigger: ServiceTrigger,
}

const fn default_true() -> bool {
    true
}

const fn is_true(b: &bool) -> bool {
    *b
}

const fn is_false(b: &bool) -> bool {
    !*b
}

/// Windows Registry hive target.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryHive {
    /// `HKEY_CURRENT_USER` (allowed ONLY under `InstallScope::User`).
    Hkcu,
    /// `HKEY_LOCAL_MACHINE` (allowed ONLY under `InstallScope::Global`).
    Hklm,
}

impl RegistryHive {
    /// Canonical uppercase hive name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
        }
    }
}

/// Typed Windows Registry value payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RegistryValueData {
    /// `REG_SZ`
    String(String),
    /// `REG_EXPAND_SZ`
    ExpandString(String),
    /// `REG_DWORD`
    Dword(u32),
    /// `REG_QWORD`
    Qword(u64),
    /// `REG_MULTI_SZ`
    MultiString(Vec<String>),
    /// `REG_BINARY`
    Binary(Vec<u8>),
}

/// A single cross-platform safe installer operation.
///
/// Every action emitted by a declarative manifest OR a `vaeljs-lite` script
/// passes through [`validate_action_with_demands`] before any filesystem or OS mutation occurs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum InstallAction {
    /// Create a directory inside a [`SafeRoot`].
    CreateDir {
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative subdirectory path within `root`.
        path: String,
    },
    /// Copy a file from staging or `tmp:` into a [`SafeRoot`].
    CopyFile {
        /// Safe relative path (`<rel>` or `tmp:<rel>`).
        src: String,
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative destination path within `root`.
        dest: String,
        /// Whether to set executable permissions on Unix.
        #[serde(default)]
        executable: bool,
        /// Whether overwriting an existing unmanaged file is allowed.
        #[serde(default)]
        overwrite: bool,
    },
    /// Recursively copy a directory from staging or `tmp:` into a [`SafeRoot`].
    CopyDir {
        /// Safe relative directory path (`<rel>`, `"."`, `tmp:<rel>`, or `"tmp:."`).
        src: String,
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative destination directory path within `root` (or `"."`).
        dest: String,
        /// Whether overwriting existing unmanaged files is allowed.
        #[serde(default)]
        overwrite: bool,
        /// Whether strictly-contained relative file symlinks are allowed (Unix only).
        #[serde(default, skip_serializing_if = "is_false")]
        allow_relative_symlinks: bool,
    },
    /// Write generated text content (e.g. rendered config) into a [`SafeRoot`].
    WriteFile {
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative destination path within `root`.
        dest: String,
        /// UTF-8 file contents (bounded to 1 MiB).
        content: String,
        /// Whether to set executable permissions on Unix.
        #[serde(default)]
        executable: bool,
        /// Whether overwriting existing unmanaged files is allowed.
        #[serde(default)]
        overwrite: bool,
    },
    /// Install an executable binary into `SafeRoot::Bin` (plus `.cmd` shim on Windows).
    InstallBin {
        /// Safe relative path (`<rel>`, `tmp:<rel>`, or `app:<rel>` trampoline shim).
        src: String,
        /// Optional published binary filename (defaults to source basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Install a font file into `SafeRoot::Fonts`.
    InstallFont {
        /// Safe relative path (`<rel>` or `tmp:<rel>`).
        src: String,
        /// Optional target font filename (defaults to source basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Install an icon asset into `SafeRoot::Icons`.
    InstallIcon {
        /// Safe relative path (`<rel>` or `tmp:<rel>`).
        src: String,
        /// Published icon filename.
        name: String,
        /// Optional icon size bucket (e.g. `"scalable"`, `"128x128"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<String>,
    },
    /// Install a desktop shortcut / launcher into `SafeRoot::Desktop`.
    InstallDesktopIcon {
        /// Display name of the shortcut.
        name: String,
        /// Validated executable reference (`<bin>`, `bin:<name>`, or `app:<rel>`).
        exec: String,
        /// Optional icon name or filename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        /// Optional single-line description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        /// Optional application categories.
        #[serde(default)]
        categories: Vec<String>,
        /// Whether the application runs inside a terminal.
        #[serde(default)]
        terminal: bool,
    },
    /// Install an OS application menu / Start Menu / Applications entry into `SafeRoot::Menu`.
    InstallMenuEntry {
        /// Display name in the OS menu.
        name: String,
        /// Validated executable reference (`<bin>`, `bin:<name>`, or `app:<rel>`).
        exec: String,
        /// Optional icon name or filename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        /// Optional single-line description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        /// Optional application categories.
        #[serde(default)]
        categories: Vec<String>,
        /// Whether the application runs inside a terminal.
        #[serde(default)]
        terminal: bool,
        /// Optional associated MIME types.
        #[serde(default)]
        mime_types: Vec<String>,
    },
    /// Register a file extension + MIME association in `SafeRoot::Mime`.
    RegisterFileExtension {
        /// Safe extension with or without leading dot (e.g. `.vhello`).
        extension: String,
        /// MIME type (e.g. `application/x-vaelget-hello`).
        mime_type: String,
        /// Human-readable application name.
        app_name: String,
        /// Validated executable reference.
        exec: String,
        /// Optional icon name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        /// Optional description for the file type.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
    /// Extract a nested archive into `SafeRoot::Tmp` or a `demands.folders` (`allow_extract`) directory.
    ExtractArchive {
        /// Safe archive path (`<rel>` in staging or `tmp:<rel>`).
        src: String,
        /// Archive format (`tar`, `tar.gz`, `tar.zst`, `tar.xz`, `zip`). `raw` is rejected.
        format: ArchiveFormat,
        /// Destination safe root (`Tmp` or a demanded package-private root).
        root: SafeRoot,
        /// Relative subdirectory inside `root` (or `"."` for the root/tmp base).
        dest: String,
        /// Leading directory components to strip.
        #[serde(default)]
        strip_components: u32,
        /// Optional explicit member allowlist.
        #[serde(default)]
        members: Vec<String>,
        /// Optional expected SHA-256 hex digest of the nested archive before extraction.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
        /// Whether extracting over existing files in persistent roots is allowed.
        #[serde(default)]
        overwrite: bool,
        /// Whether strictly-contained relative file symlinks are allowed (Unix only).
        #[serde(default, skip_serializing_if = "is_false")]
        allow_relative_symlinks: bool,
    },
    /// Apply bounded chmod / Windows ACL permissions ONLY to demanded, package-owned directories/files.
    SetPermissions {
        /// Must be a package-private root declared in `demands.folders`.
        root: SafeRoot,
        /// Relative path covered by a `demands.folders` entry (or `"."`).
        path: String,
        /// Portable permission preset.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preset: Option<PermissionPreset>,
        /// Optional explicit Unix mode (`0o400..=0o777`, no setuid/setgid/sticky/world-write).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unix_mode: Option<u32>,
        /// Optional explicit Windows ACL rules.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        windows_acl: Option<WindowsAclSpec>,
        /// Apply recursively to existing owned descendants.
        #[serde(default)]
        recursive: bool,
    },
    /// Install a cross-platform OS background service (`demands.services = true`).
    InstallService(ServiceSpec),
    /// Install a cross-platform scheduled task (`demands.scheduled_tasks = true` or `demands.services = true`).
    InstallScheduledTask(ServiceSpec),
    /// Terminate running instances of `name` before replacing files (`demands.kill_processes`).
    KillProcess {
        /// Validated process image name (no paths or wildcards).
        name: String,
        /// Milliseconds to wait gracefully before optional force kill.
        #[serde(default = "default_kill_timeout_ms")]
        graceful_timeout_ms: u64,
        /// Forcefully terminate after `graceful_timeout_ms` if still running.
        #[serde(default)]
        force: bool,
    },
    /// Set a Windows Registry value under an allowlisted `demands.win_registry` prefix.
    SetRegistryValue {
        /// Target hive (`hkcu` for User scope, `hklm` for Global scope).
        hive: RegistryHive,
        /// Safe registry subkey under `Software\<Vendor>`.
        subkey: String,
        /// Value name (`""` for default `(Default)` value).
        name: String,
        /// Typed registry value payload.
        value: RegistryValueData,
        /// Allow overwriting an existing value (which is snapshotted for exact rollback).
        #[serde(default)]
        overwrite: bool,
    },
    /// Install a managed shell completion script into `SafeRoot::Completions`.
    InstallCompletion {
        /// Safe relative source path (`<rel>` or `tmp:<rel>`).
        src: String,
        /// Target shell (`bash`, `zsh`, `fish`, `powershell`, `nushell`).
        shell: CompletionShell,
        /// Optional destination filename (defaults to source basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Install a manual page into `SafeRoot::Man/man<section>` on Unix targets.
    InstallManPage {
        /// Safe relative source path (`<rel>` or `tmp:<rel>`).
        src: String,
        /// Manual section (`1..=8`).
        section: u8,
        /// Optional destination filename (defaults to source basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Emit a managed environment variable entry inside `SafeRoot::Env` (`demands.env = true`).
    SetEnv {
        /// Validated environment variable name (`validate_env_key`).
        key: String,
        /// Safe single-line environment variable value (mutually exclusive with `root`/`rel_path`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
        /// Base path root (`app`, `bin`, `data`, `config`, `cache`, `system`, or `${ENV_VAR}`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root: Option<EnvPathRoot>,
        /// Optional relative path under `root`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rel_path: Option<String>,
        /// How this variable is applied to the shell environment (defaults to `set`).
        #[serde(default, skip_serializing_if = "is_default_env_op")]
        op: EnvVarOp,
    },
    /// Prepend `SafeRoot::Bin`, `SafeRoot::App/<rel>`, or `SafeRoot::Data/<rel>` to PATH via `SafeRoot::Env` (`demands.env = true`).
    AddToPath {
        /// Base safe root (`bin`, `app`, or `data`).
        root: SafeRoot,
        /// Optional subdirectory relative to `root`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rel_path: Option<String>,
    },
}

/// Complete resolved installation plan ready for preview (`--dry-run`) or execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstallPlan {
    /// Target package ID.
    pub package_id: PackageId,
    /// Package version.
    pub version: String,
    /// Target triple the plan was compiled for.
    pub target: TargetTriple,
    /// Target install scope.
    pub scope: InstallScope,
    /// Declared capability demands enforced during planning and execution.
    #[serde(default)]
    pub demands: ManifestDemands,
    /// Ordered, validated installer actions.
    pub actions: Vec<InstallAction>,
}

const MAX_WRITE_FILE_BYTES: usize = 1024 * 1024;
const MAX_REGISTRY_BINARY_BYTES: usize = 64 * 1024;

const fn default_kill_timeout_ms() -> u64 {
    5_000
}

/// Validates `action` structurally (without demand checks).
pub fn validate_action(action: &InstallAction) -> Outcome<()> {
    match action {
        InstallAction::CreateDir { root, path } => {
            ensure_file_root_writable(*root, "create_dir")?;
            validate_relative_path(path)?;
        }
        InstallAction::CopyFile {
            src, root, dest, ..
        } => {
            SourceRef::parse(src)?;
            ensure_file_root_writable(*root, "copy")?;
            validate_relative_path(dest)?;
        }
        InstallAction::CopyDir {
            src, root, dest, ..
        } => {
            if src != "." && src != "tmp:." {
                SourceRef::parse(src)?;
            }
            ensure_file_root_writable(*root, "copy")?;
            if dest != "." {
                validate_relative_path(dest)?;
            }
        }
        InstallAction::WriteFile {
            root,
            dest,
            content,
            ..
        } => {
            ensure_file_root_writable(*root, "write_file")?;
            validate_relative_path(dest)?;
            if content.len() > MAX_WRITE_FILE_BYTES {
                return Err(CoreError::Manifest(
                    "write_file content exceeds 1 MiB limit".to_owned(),
                ));
            }
        }
        InstallAction::InstallBin { src, name } => {
            let fallback_name = if let Some(app_rel) = src.strip_prefix("app:") {
                validate_relative_path(app_rel)?;
                app_rel.rsplit('/').next().unwrap_or(app_rel)
            } else {
                SourceRef::parse(src)?;
                src.strip_prefix("tmp:")
                    .unwrap_or(src.as_str())
                    .rsplit('/')
                    .next()
                    .unwrap_or(src.as_str())
            };
            let published_name = match name {
                Some(n) => {
                    validate_filename(n)?;
                    n.as_str()
                }
                None => {
                    validate_filename(fallback_name)?;
                    fallback_name
                }
            };
            if is_reserved_system_binary(published_name) {
                return Err(CoreError::Manifest(format!(
                    "refusing to publish reserved system binary name {published_name:?}"
                )));
            }
        }
        InstallAction::InstallFont { src, name } => {
            SourceRef::parse(src)?;
            let check_name = name.as_deref().unwrap_or(src.as_str());
            let lower = check_name.to_ascii_lowercase();
            if !(lower.ends_with(".ttf")
                || lower.ends_with(".otf")
                || lower.ends_with(".ttc")
                || lower.ends_with(".woff")
                || lower.ends_with(".woff2"))
            {
                return Err(CoreError::Manifest(format!(
                    "unsupported font extension in {check_name:?}; expected .ttf, .otf, .ttc, .woff, or .woff2"
                )));
            }
            if let Some(name) = name {
                validate_filename(name)?;
            } else {
                // Execution derives the published font filename from the
                // source basename when `name` is `None`; validate that
                // derived name here so unsafe names (e.g. leading `-`)
                // fail at validation time rather than at execution time.
                let fallback_name = src
                    .strip_prefix("tmp:")
                    .unwrap_or(src.as_str())
                    .rsplit('/')
                    .next()
                    .unwrap_or(src.as_str());
                validate_filename(fallback_name)?;
            }
        }
        InstallAction::InstallIcon { src, name, size } => {
            SourceRef::parse(src)?;
            validate_filename(name)?;
            if let Some(size) = size {
                validate_filename(size)?;
            }
        }
        InstallAction::InstallDesktopIcon {
            name,
            exec,
            icon,
            comment,
            categories,
            ..
        } => {
            validate_desktop_fields(name, exec, icon.as_deref(), comment.as_deref(), categories)?;
        }
        InstallAction::InstallMenuEntry {
            name,
            exec,
            icon,
            comment,
            categories,
            mime_types,
            ..
        } => {
            validate_desktop_fields(name, exec, icon.as_deref(), comment.as_deref(), categories)?;
            for mime in mime_types {
                validate_mime_type(mime)?;
            }
        }
        InstallAction::RegisterFileExtension {
            extension,
            mime_type,
            app_name,
            exec,
            icon,
            description,
        } => {
            let norm_ext = validate_extension(extension)?;
            if is_dangerous_file_extension(&norm_ext) {
                return Err(CoreError::Manifest(format!(
                    "refusing to register dangerous executable file extension {norm_ext:?}"
                )));
            }
            validate_mime_type(mime_type)?;
            validate_safe_label(app_name, "app_name", 128)?;
            validate_exec_ref(exec)?;
            if let Some(icon) = icon {
                validate_safe_label(icon, "icon", 128)?;
            }
            if let Some(desc) = description {
                validate_safe_label(desc, "description", 256)?;
            }
        }
        InstallAction::ExtractArchive {
            src,
            format,
            root,
            dest,
            members,
            sha256,
            ..
        } => {
            SourceRef::parse(src)?;
            if *format == ArchiveFormat::Raw {
                return Err(CoreError::Manifest(
                    "extract_archive requires an archive format (not `raw`)".to_owned(),
                ));
            }
            if *root != SafeRoot::Tmp && !root.is_package_private() {
                return Err(CoreError::Manifest(format!(
                    "extract_archive cannot target shared/special root {root}"
                )));
            }
            if dest != "." {
                validate_relative_path(dest)?;
            }
            for m in members {
                validate_relative_path(m)?;
            }
            if let Some(hex) = sha256 {
                normalize_hex_64(hex, "extract_archive.sha256")?;
            }
        }
        InstallAction::SetPermissions {
            root,
            path,
            preset,
            unix_mode,
            windows_acl,
            ..
        } => {
            if !root.is_package_private() {
                return Err(CoreError::Manifest(format!(
                    "set_permissions is restricted to package-private roots (not {root})"
                )));
            }
            if path != "." {
                validate_relative_path(path)?;
            }
            if preset.is_none() && unix_mode.is_none() && windows_acl.is_none() {
                return Err(CoreError::Manifest(
                    "set_permissions requires at least one of preset, unix_mode, or windows_acl"
                        .to_owned(),
                ));
            }
            if let Some(mode) = unix_mode {
                validate_unix_mode(*mode)?;
            }
            if let Some(acl) = windows_acl {
                validate_windows_acl(acl)?;
            }
        }
        InstallAction::InstallService(spec) | InstallAction::InstallScheduledTask(spec) => {
            validate_service_spec(spec)?;
        }
        InstallAction::KillProcess {
            name,
            graceful_timeout_ms,
            ..
        } => {
            validate_process_name(name)?;
            if *graceful_timeout_ms > 60_000 {
                return Err(CoreError::Manifest(
                    "kill_process graceful_timeout_ms must be <= 60000".to_owned(),
                ));
            }
        }
        InstallAction::SetRegistryValue {
            subkey,
            name,
            value,
            ..
        } => {
            validate_registry_subkey(subkey)?;
            if !name.is_empty() {
                validate_safe_label(name, "registry.name", 128)?;
            }
            validate_registry_value(value)?;
        }
        InstallAction::InstallCompletion { src, name, .. } => {
            SourceRef::parse(src)?;
            if let Some(name) = name {
                validate_filename(name)?;
            }
        }
        InstallAction::InstallManPage { src, section, name } => {
            SourceRef::parse(src)?;
            if !(1..=8).contains(section) {
                return Err(CoreError::Manifest(format!(
                    "man page section {section} must be between 1 and 8"
                )));
            }
            if let Some(name) = name {
                validate_filename(name)?;
            }
        }
        InstallAction::SetEnv {
            key,
            value,
            root,
            rel_path,
            op,
        } => {
            validate_env_key(key)?;
            match (value, root, rel_path) {
                (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                    return Err(CoreError::Manifest(format!(
                        "env entry for {key} cannot combine `value` with `root` or `path`"
                    )));
                }
                (None, None, None) => {
                    return Err(CoreError::Manifest(format!(
                        "env entry for {key} must specify either `value` or `root`/`path`"
                    )));
                }
                (Some(v), None, None) => {
                    if v.len() > 1024 || v.chars().any(|c| c == '\0' || c.is_control()) {
                        return Err(CoreError::Manifest(format!(
                            "invalid environment value for {key}"
                        )));
                    }
                    if matches!(op, EnvVarOp::PrependPath | EnvVarOp::AppendPath)
                        && v.trim().is_empty()
                    {
                        return Err(CoreError::Manifest(format!(
                            "env entry for {key} with {op:?} must not have an empty value"
                        )));
                    }
                }
                (None, root_opt, rel_opt) => {
                    match root_opt {
                        Some(EnvPathRoot::Safe(sr)) => {
                            if !is_safe_env_root(*sr) {
                                return Err(CoreError::Manifest(format!(
                                    "env entry for {key} only supports app, bin, data, config, or cache roots (not {sr})"
                                )));
                            }
                        }
                        Some(EnvPathRoot::EnvVar(var_name)) => {
                            validate_env_root_var_name(var_name)?;
                        }
                        Some(EnvPathRoot::SystemRoot) | None => {}
                    }
                    if let Some(rel) = rel_opt {
                        validate_relative_path(rel)?;
                    }
                }
            }
        }
        InstallAction::AddToPath { root, rel_path } => {
            if !matches!(root, SafeRoot::Bin | SafeRoot::App | SafeRoot::Data) {
                return Err(CoreError::Manifest(format!(
                    "add_to_path only supports bin, app, or data roots (not {root})"
                )));
            }
            if let Some(rel) = rel_path {
                validate_relative_path(rel)?;
            }
        }
    }
    Ok(())
}

/// Validates `action` structurally AND enforces capability gates declared in `demands` and `scope`.
pub fn validate_action_with_demands(
    action: &InstallAction,
    scope: InstallScope,
    demands: &ManifestDemands,
) -> Outcome<()> {
    validate_action(action)?;

    if scope == InstallScope::Project && demands.machine {
        return Err(CoreError::Manifest(
            "demands.machine = true is forbidden in project scope".to_owned(),
        ));
    }
    if demands.machine && scope != InstallScope::Global {
        return Err(CoreError::Manifest(
            "manifest declares `[demands] machine = true`, which requires machine/global install scope"
                .to_owned(),
        ));
    }

    // Check `tmp:` source references and `SafeRoot::Tmp` targets.
    let uses_tmp_src = match action {
        InstallAction::CopyDir { src, .. } => {
            if src == "." {
                false
            } else if src == "tmp:." {
                true
            } else {
                SourceRef::parse(src)?.is_tmp()
            }
        }
        InstallAction::InstallBin { src, .. } => {
            if src.starts_with("app:") {
                false
            } else {
                SourceRef::parse(src)?.is_tmp()
            }
        }
        InstallAction::CopyFile { src, .. }
        | InstallAction::InstallFont { src, .. }
        | InstallAction::InstallIcon { src, .. }
        | InstallAction::InstallCompletion { src, .. }
        | InstallAction::InstallManPage { src, .. }
        | InstallAction::ExtractArchive { src, .. } => SourceRef::parse(src)?.is_tmp(),
        _ => false,
    };
    let uses_tmp_dest = matches!(
        action,
        InstallAction::CreateDir {
            root: SafeRoot::Tmp,
            ..
        } | InstallAction::CopyFile {
            root: SafeRoot::Tmp,
            ..
        } | InstallAction::CopyDir {
            root: SafeRoot::Tmp,
            ..
        } | InstallAction::WriteFile {
            root: SafeRoot::Tmp,
            ..
        } | InstallAction::ExtractArchive {
            root: SafeRoot::Tmp,
            ..
        }
    );
    if (uses_tmp_src || uses_tmp_dest) && !demands.tmp {
        return Err(CoreError::Manifest(
            "action uses SafeRoot::Tmp or `tmp:` reference, which requires `[demands] tmp = true`"
                .to_owned(),
        ));
    }

    match action {
        InstallAction::InstallService(_) if scope == InstallScope::Project => {
            return Err(CoreError::Manifest(
                "install_service is forbidden in project scope".to_owned(),
            ));
        }
        InstallAction::InstallScheduledTask(_) if scope == InstallScope::Project => {
            return Err(CoreError::Manifest(
                "install_scheduled_task is forbidden in project scope".to_owned(),
            ));
        }
        InstallAction::KillProcess { .. } if scope == InstallScope::Project => {
            return Err(CoreError::Manifest(
                "kill_process is forbidden in project scope".to_owned(),
            ));
        }
        InstallAction::SetRegistryValue { .. } if scope == InstallScope::Project => {
            return Err(CoreError::Manifest(
                "set_registry_value is forbidden in project scope".to_owned(),
            ));
        }
        InstallAction::InstallDesktopIcon { .. } if scope == InstallScope::Project => {
            return Err(CoreError::Manifest(
                "install_desktop_icon is forbidden in project scope".to_owned(),
            ));
        }
        InstallAction::InstallMenuEntry { .. } if scope == InstallScope::Project => {
            return Err(CoreError::Manifest(
                "install_menu_entry is forbidden in project scope".to_owned(),
            ));
        }
        InstallAction::RegisterFileExtension { .. } if scope == InstallScope::Project => {
            return Err(CoreError::Manifest(
                "register_file_extension is forbidden in project scope".to_owned(),
            ));
        }
        InstallAction::ExtractArchive { root, dest, .. } if *root != SafeRoot::Tmp => {
            let covered = demands
                .folders
                .iter()
                .any(|f| f.allow_extract && f.root == *root && folder_covers(&f.path, dest));
            if !covered {
                return Err(CoreError::Manifest(format!(
                    "extract_archive into {root}/{dest} requires a matching `[demands.folders]` entry with `allow_extract = true`"
                )));
            }
        }
        InstallAction::SetPermissions {
            root,
            path,
            preset,
            unix_mode,
            windows_acl,
            ..
        } => {
            let need_chmod = unix_mode.is_some() || preset.is_some();
            let need_acl = windows_acl.is_some() || preset.is_some();
            let covered = demands.folders.iter().any(|f| {
                f.root == *root
                    && folder_covers(&f.path, path)
                    && (!need_chmod || f.allow_chmod)
                    && (!need_acl || f.allow_acl)
            });
            if !covered {
                return Err(CoreError::Manifest(format!(
                    "set_permissions on {root}/{path} requires matching `[demands.folders]` permissions (`allow_chmod` / `allow_acl`)"
                )));
            }
            if let Some(acl) = windows_acl {
                let invalid_principal = acl.grants.iter().any(|grant| {
                    if scope == InstallScope::Project {
                        grant.principal != WindowsAclPrincipal::CurrentUser
                    } else {
                        matches!(
                            grant.principal,
                            WindowsAclPrincipal::Administrators | WindowsAclPrincipal::System
                        )
                    }
                });
                if invalid_principal && matches!(scope, InstallScope::User | InstallScope::Project)
                {
                    return Err(CoreError::Manifest(
                        "windows_acl principals are restricted under user/project scope; use current_user (or machine/global scope)".to_owned(),
                    ));
                }
            }
        }
        InstallAction::InstallDesktopIcon { .. } if !demands.desktop_shortcuts => {
            return Err(CoreError::Manifest(
                "install_desktop_icon requires `[demands] desktop_shortcuts = true`".to_owned(),
            ));
        }
        InstallAction::InstallMenuEntry { .. } if !demands.menu_entries => {
            return Err(CoreError::Manifest(
                "install_menu_entry requires `[demands] menu_entries = true`".to_owned(),
            ));
        }
        InstallAction::RegisterFileExtension { .. } if !demands.file_extensions => {
            return Err(CoreError::Manifest(
                "register_file_extension requires `[demands] file_extensions = true`".to_owned(),
            ));
        }
        InstallAction::InstallService(_) => {
            if !demands.services {
                return Err(CoreError::Manifest(
                    "install_service requires `[demands] services = true`".to_owned(),
                ));
            }
        }
        InstallAction::InstallScheduledTask(_) => {
            if !(demands.scheduled_tasks || demands.services) {
                return Err(CoreError::Manifest(
                    "install_scheduled_task requires `[demands] scheduled_tasks = true` (or `services = true`)"
                        .to_owned(),
                ));
            }
        }
        InstallAction::KillProcess { name, .. } => {
            let norm = name
                .strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".EXE"))
                .unwrap_or(name)
                .to_ascii_lowercase();
            let allowed = demands.kill_processes.iter().any(|d| {
                let d_norm = d
                    .strip_suffix(".exe")
                    .or_else(|| d.strip_suffix(".EXE"))
                    .unwrap_or(d)
                    .to_ascii_lowercase();
                d_norm == norm
            });
            if !allowed {
                return Err(CoreError::Manifest(format!(
                    "kill_process {name:?} is not listed in `[demands] kill_processes`"
                )));
            }
        }
        InstallAction::SetRegistryValue { hive, subkey, .. } => {
            match (scope, *hive) {
                (InstallScope::User, RegistryHive::Hkcu)
                | (InstallScope::Global, RegistryHive::Hklm) => {}
                _ => {
                    return Err(CoreError::Manifest(format!(
                        "registry hive {} is incompatible with install scope {}",
                        hive.as_str(),
                        scope
                    )));
                }
            }
            let allowed = demands
                .win_registry
                .iter()
                .any(|prefix| registry_prefix_matches(prefix, subkey));
            if !allowed {
                return Err(CoreError::Manifest(format!(
                    "registry subkey {subkey:?} is not covered by `[demands] win_registry`"
                )));
            }
        }
        InstallAction::SetEnv { .. } | InstallAction::AddToPath { .. } if !demands.env => {
            return Err(CoreError::Manifest(
                "set_env / add_to_path requires `[demands] env = true`".to_owned(),
            ));
        }
        _ => {}
    }

    Ok(())
}

fn is_default_env_op(op: &EnvVarOp) -> bool {
    matches!(op, EnvVarOp::Set)
}

fn ensure_file_root_writable(root: SafeRoot, op: &str) -> Outcome<()> {
    if matches!(
        root,
        SafeRoot::Services | SafeRoot::Registry | SafeRoot::Env
    ) {
        return Err(CoreError::Manifest(format!(
            "{op} cannot target {root}; use dedicated install_service, set_registry_value, or env actions"
        )));
    }
    Ok(())
}

/// Returns true if demanded `folder_path` covers target `target_path` at a component boundary.
pub fn folder_covers(folder_path: &str, target_path: &str) -> bool {
    if folder_path == "." {
        return true;
    }
    if target_path == "." {
        return false;
    }
    if folder_path == target_path {
        return true;
    }
    let prefix = format!("{folder_path}/");
    target_path.starts_with(&prefix)
}

/// Case-insensitive `\`-boundary prefix match for demanded registry subkey prefixes.
pub fn registry_prefix_matches(prefix: &str, subkey: &str) -> bool {
    let p = prefix.trim_end_matches('\\').to_ascii_lowercase();
    let s = subkey.trim_end_matches('\\').to_ascii_lowercase();
    if p == s {
        return true;
    }
    s.starts_with(&format!("{p}\\"))
}

fn validate_unix_mode(mode: u32) -> Outcome<()> {
    if (mode & !0o777) != 0 {
        return Err(CoreError::Manifest(format!(
            "unix_mode {mode:#o} must not set suid, sgid, or sticky bits"
        )));
    }
    if (mode & 0o002) != 0 {
        return Err(CoreError::Manifest(format!(
            "unix_mode {mode:#o} must not be world-writable"
        )));
    }
    if (mode & 0o400) == 0 {
        return Err(CoreError::Manifest(format!(
            "unix_mode {mode:#o} must retain owner read permission (0o400)"
        )));
    }
    Ok(())
}

fn validate_windows_acl(acl: &WindowsAclSpec) -> Outcome<()> {
    if acl.grants.is_empty() || acl.grants.len() > 16 {
        return Err(CoreError::Manifest(
            "windows_acl must declare between 1 and 16 grants".to_owned(),
        ));
    }
    for grant in &acl.grants {
        if grant.principal == WindowsAclPrincipal::Users
            && matches!(
                grant.access,
                WindowsAclAccess::Modify | WindowsAclAccess::FullControl
            )
        {
            return Err(CoreError::Manifest(
                "windows_acl cannot grant Modify or FullControl to `users`".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_service_spec(spec: &ServiceSpec) -> Outcome<()> {
    validate_service_name(&spec.name)?;
    validate_safe_label(&spec.description, "service.description", 256)?;
    validate_exec_ref(&spec.exec)?;
    if spec.args.len() > 64 {
        return Err(CoreError::Manifest(
            "service.args exceeds 64 arguments".to_owned(),
        ));
    }
    for arg in &spec.args {
        if arg.len() > 512 || arg.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CoreError::Manifest(
                "service argument contains control chars or exceeds 512 bytes".to_owned(),
            ));
        }
    }
    if let Some(wd) = spec.working_dir
        && !wd.is_package_private()
    {
        return Err(CoreError::Manifest(format!(
            "service.working_dir must be a package-private root (not {wd})"
        )));
    }
    for (k, v) in &spec.env {
        validate_env_key(k)?;
        if v.len() > 1024 || v.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CoreError::Manifest(format!(
                "invalid service environment value for {k}"
            )));
        }
    }
    match spec.trigger {
        ServiceTrigger::Always { .. } | ServiceTrigger::OnBoot | ServiceTrigger::OnLogon => {}
        ServiceTrigger::Interval { seconds } => {
            if !(10..=31_536_000).contains(&seconds) {
                return Err(CoreError::Manifest(
                    "service interval trigger seconds must be between 10 and 31536000".to_owned(),
                ));
            }
        }
        ServiceTrigger::Daily { hour, minute } => {
            if hour > 23 || minute > 59 {
                return Err(CoreError::Manifest(
                    "service daily trigger requires hour <= 23 and minute <= 59".to_owned(),
                ));
            }
        }
        ServiceTrigger::Weekly {
            weekday,
            hour,
            minute,
        } => {
            if weekday > 6 || hour > 23 || minute > 59 {
                return Err(CoreError::Manifest(
                    "service weekly trigger requires weekday <= 6, hour <= 23, minute <= 59"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_registry_value(val: &RegistryValueData) -> Outcome<()> {
    match val {
        RegistryValueData::String(s) | RegistryValueData::ExpandString(s) => {
            if s.len() > 4096 || s.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(CoreError::Manifest(
                    "registry string value exceeds 4096 bytes or contains control chars".to_owned(),
                ));
            }
        }
        RegistryValueData::Dword(_) | RegistryValueData::Qword(_) => {}
        RegistryValueData::MultiString(items) => {
            if items.len() > 256 {
                return Err(CoreError::Manifest(
                    "registry multi_string exceeds 256 items".to_owned(),
                ));
            }
            for item in items {
                if item.len() > 1024 || item.chars().any(|c| c == '\0' || c.is_control()) {
                    return Err(CoreError::Manifest(
                        "registry multi_string element invalid".to_owned(),
                    ));
                }
            }
        }
        RegistryValueData::Binary(bytes) => {
            if bytes.len() > MAX_REGISTRY_BINARY_BYTES {
                return Err(CoreError::Manifest(
                    "registry binary value exceeds 64 KiB".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_desktop_fields(
    name: &str,
    exec: &str,
    icon: Option<&str>,
    comment: Option<&str>,
    categories: &[String],
) -> Outcome<()> {
    validate_safe_label(name, "name", 128)?;
    validate_exec_ref(exec)?;
    if let Some(icon) = icon {
        validate_safe_label(icon, "icon", 128)?;
    }
    if let Some(comment) = comment {
        validate_safe_label(comment, "comment", 256)?;
    }
    for cat in categories {
        validate_safe_label(cat, "category", 64)?;
        if cat.contains(';') {
            return Err(CoreError::Manifest(
                "desktop category must not contain ';'".to_owned(),
            ));
        }
    }
    Ok(())
}
