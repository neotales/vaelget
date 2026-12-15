//! Cross-platform path, filename, extension, registry, service, and metadata label safety checks.

use std::path::{Component, Path, PathBuf};

use crate::{CoreError, Outcome};

const MAX_RELATIVE_PATH_BYTES: usize = 512;
const MAX_COMPONENT_BYTES: usize = 128;

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const DANGEROUS_FILE_EXTENSIONS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".com", ".msi", ".msp", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".lnk", ".scr", ".pif", ".dll", ".cpl", ".reg", ".hta", ".inf",
    ".sct",
];

const BLOCKED_ENV_KEYS: &[&str] = &[
    "PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "COMSPEC",
    "PATHEXT",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "SHELLOPTS",
    "PS4",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
];

const RESERVED_SYSTEM_BINARIES: &[&str] = &[
    "sudo",
    "su",
    "doas",
    "pkexec",
    "sudoedit",
    "ssh",
    "sshd",
    "scp",
    "sftp",
    "gpg",
    "gpg2",
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "cmd",
    "powershell",
    "pwsh",
    "passwd",
    "login",
    "mount",
    "umount",
    "chmod",
    "chown",
    "rm",
    "mv",
    "cp",
    "dd",
    "vget",
    "vpm",
];

/// Returns true if `name` (or its stem before `.exe`/`.cmd`/`.bat`/`.com`/`.ps1`) is a
/// sensitive OS/auth/shell/package-manager executable name that packages must not shadow.
pub fn is_reserved_system_binary(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stem = [".exe", ".cmd", ".bat", ".com", ".ps1"]
        .into_iter()
        .find_map(|ext| lower.strip_suffix(ext))
        .unwrap_or(&lower);
    RESERVED_SYSTEM_BINARIES.contains(&stem)
}

/// Returns true if `name` (or its stem before `.`) is a Windows reserved device name.
pub fn is_windows_reserved_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
}

/// Returns true if `ext` (normalized with leading `.`) is a dangerous Windows/script executable extension.
pub fn is_dangerous_file_extension(ext: &str) -> bool {
    let norm = ext.trim().to_ascii_lowercase();
    let dotted = if norm.starts_with('.') {
        norm
    } else {
        format!(".{norm}")
    };
    DANGEROUS_FILE_EXTENSIONS.contains(&dotted.as_str())
}

/// Validates a relative path across POSIX and Windows safety rules.
///
/// Rejects empty paths, leading/trailing slashes, backslashes, `..` or `.`
/// segments, NUL/control characters, colon drive prefixes, Windows reserved
/// device names, trailing dots/spaces on segments, and oversized paths.
/// A leading `-` is rejected only on the first (top-level) segment, so
/// flag-like top-level names stay forbidden while legitimately nested
/// segments such as Go toolchain testdata (`.../testdata/-not-hidden/...`)
/// are allowed.
pub fn validate_relative_path(raw: &str) -> Outcome<PathBuf> {
    if raw.is_empty() || raw.len() > MAX_RELATIVE_PATH_BYTES {
        return Err(CoreError::InvalidPath(format!(
            "relative path length out of bounds: {raw:?}"
        )));
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains('\\') || raw.contains(':') {
        return Err(CoreError::InvalidPath(format!(
            "relative path contains forbidden separator or drive prefix: {raw:?}"
        )));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidPath(
            "relative path contains control character".to_owned(),
        ));
    }

    let mut normalized = PathBuf::new();
    let mut segment_count = 0usize;
    for (idx, segment) in raw.split('/').enumerate() {
        validate_segment(segment, idx > 0)?;
        normalized.push(segment);
        segment_count += 1;
    }
    if segment_count == 0 {
        return Err(CoreError::InvalidPath("empty relative path".to_owned()));
    }

    for comp in Path::new(raw).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CoreError::InvalidPath(format!(
                "non-normal path component in {raw:?}"
            )));
        }
    }

    Ok(normalized)
}

/// Validates a single safe filename (no `/` or path separators).
pub fn validate_filename(raw: &str) -> Outcome<String> {
    if raw.contains('/') || raw.contains('\\') || raw.contains(':') {
        return Err(CoreError::InvalidPath(format!(
            "filename must not contain path separators: {raw:?}"
        )));
    }
    validate_segment(raw, false)?;
    Ok(raw.to_owned())
}

/// Validates a single filename or path segment.
///
/// When `allow_leading_dash` is false, a leading `-` is rejected (standalone
/// filenames and top-level relative-path segments, where it would look like
/// a CLI flag); nested segments may start with `-`.
fn validate_segment(segment: &str, allow_leading_dash: bool) -> Outcome<()> {
    if segment.is_empty()
        || segment.len() > MAX_COMPONENT_BYTES
        || segment == "."
        || segment == ".."
        || (!allow_leading_dash && segment.starts_with('-'))
        || segment.ends_with('.')
        || segment.ends_with(' ')
        || segment.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
    {
        return Err(CoreError::InvalidPath(format!(
            "unsafe path segment: {segment:?}"
        )));
    }
    if is_windows_reserved_device(segment) {
        return Err(CoreError::InvalidPath(format!(
            "reserved device name in segment: {segment:?}"
        )));
    }
    Ok(())
}

/// Validates a file extension such as `.vhello` or `vhello` and normalizes it with a leading dot.
pub fn validate_extension(raw: &str) -> Outcome<String> {
    let trimmed = raw.trim().strip_prefix('.').unwrap_or(raw.trim());
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid file extension: {raw:?}"
        )));
    }
    Ok(format!(".{}", trimmed.to_ascii_lowercase()))
}

/// Validates a MIME type string (e.g. `application/x-vaelget-hello`).
pub fn validate_mime_type(raw: &str) -> Outcome<String> {
    let trimmed = raw.trim();
    let Some((top, sub)) = trimmed.split_once('/') else {
        return Err(CoreError::InvalidPath(format!(
            "invalid MIME type (missing '/'): {raw:?}"
        )));
    };
    if top.is_empty()
        || sub.is_empty()
        || sub.contains('/')
        || trimmed.len() > 128
        || !is_mime_token(top)
        || !is_mime_token(sub)
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid MIME type: {raw:?}"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn is_mime_token(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Validates a single-line human-readable label (for `.desktop`, `.plist`, registry entries).
pub fn validate_safe_label(raw: &str, field: &str, max_len: usize) -> Outcome<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid {field}: empty, oversized, or contains control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates an executable reference used in desktop entries, menu entries,
/// file associations, and OS services.
///
/// Accepts:
/// - `<filename>` (published binary name in `SafeRoot::Bin`)
/// - `bin:<filename>` (explicit binary in `SafeRoot::Bin`)
/// - `app:<rel_path>` (relative path inside `SafeRoot::App`)
///
/// Rejects shell metacharacters, quotes, whitespace, control characters, and traversal.
pub fn validate_exec_ref(raw: &str) -> Outcome<String> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '"' | '\'' | '&' | '|' | ';' | '$' | '`' | '%' | '^' | '<' | '>' | '(' | ')'
                )
        })
    {
        return Err(CoreError::InvalidPath(format!(
            "unsafe executable reference {raw:?}: shell metacharacters, quotes, and whitespace are forbidden"
        )));
    }
    if let Some(bin_name) = raw.strip_prefix("bin:") {
        validate_filename(bin_name)?;
        if is_reserved_system_binary(bin_name) {
            return Err(CoreError::InvalidPath(format!(
                "refusing reserved system executable reference {raw:?}"
            )));
        }
        return Ok(raw.to_owned());
    }
    if let Some(app_rel) = raw.strip_prefix("app:") {
        validate_relative_path(app_rel)?;
        return Ok(raw.to_owned());
    }
    validate_filename(raw)?;
    if is_reserved_system_binary(raw) {
        return Err(CoreError::InvalidPath(format!(
            "refusing reserved system executable reference {raw:?}"
        )));
    }
    Ok(raw.to_owned())
}

/// Validates a service sub-name (`[a-z0-9_-]`, 1..=48 bytes, starting with ASCII alphanumeric).
pub fn validate_service_name(raw: &str) -> Outcome<String> {
    if raw.is_empty()
        || raw.len() > 48
        || !raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid service name {raw:?}: expected [a-z0-9][a-z0-9_-]* (max 48 chars)"
        )));
    }
    Ok(raw.to_owned())
}

/// Validates a service environment variable key, rejecting linker/shell-hijacking variables.
pub fn validate_env_key(raw: &str) -> Outcome<String> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid environment variable name {raw:?}"
        )));
    }
    if raw.starts_with("LD_") || raw.starts_with("DYLD_") || BLOCKED_ENV_KEYS.contains(&raw) {
        return Err(CoreError::InvalidPath(format!(
            "forbidden security-sensitive environment variable {raw:?}"
        )));
    }
    Ok(raw.to_owned())
}

/// Validates a Windows Registry subkey path against traversal and persistence blocklists.
///
/// Requires `\` separators, no `/` or `..`, starts with `Software\`, and blocks
/// system/Microsoft/Classes/Run persistence locations.
pub fn validate_registry_subkey(raw: &str) -> Outcome<String> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.starts_with('\\')
        || raw.ends_with('\\')
        || raw.contains('/')
        || raw.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(CoreError::InvalidPath(format!(
            "invalid Windows registry subkey: {raw:?}"
        )));
    }

    let segments: Vec<&str> = raw.split('\\').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(CoreError::InvalidPath(format!(
            "unsafe segment in registry subkey: {raw:?}"
        )));
    }

    let lower = raw.to_ascii_lowercase();
    if !lower.starts_with("software\\") || segments.len() < 2 {
        return Err(CoreError::InvalidPath(format!(
            "registry subkey must live under Software\\<Vendor>: {raw:?}"
        )));
    }

    let second = segments[1].to_ascii_lowercase();
    if matches!(
        second.as_str(),
        "microsoft" | "policies" | "classes" | "clients" | "registeredapplications" | "wow6432node"
    ) {
        return Err(CoreError::InvalidPath(format!(
            "registry subkey {raw:?} targets a protected Windows system/persistence namespace"
        )));
    }

    for blocked in [
        "\\currentversion\\run",
        "\\image file execution options",
        "\\command processor",
        "\\winlogon",
    ] {
        if lower.contains(blocked) {
            return Err(CoreError::InvalidPath(format!(
                "registry subkey {raw:?} matches blocked persistence pattern"
            )));
        }
    }

    Ok(raw.to_owned())
}

const CRITICAL_SYSTEM_PROCESSES: &[&str] = &[
    "init",
    "systemd",
    "launchd",
    "kernel_task",
    "sshd",
    "login",
    "dbus-daemon",
    "csrss",
    "lsass",
    "smss",
    "wininit",
    "winlogon",
    "services",
    "svchost",
    "explorer",
    "system",
    "ntoskrnl",
    "dwm",
];

/// Validates a target process image name for safe pre-install/uninstall termination.
///
/// Rejects path separators, wildcards (`*`, `?`), control characters, and critical
/// OS system processes (with or without `.exe`, case-insensitively).
pub fn validate_process_name(raw: &str) -> Outcome<String> {
    if raw.contains('*') || raw.contains('?') {
        return Err(CoreError::InvalidPath(format!(
            "invalid process name {raw:?}: wildcards are forbidden"
        )));
    }
    let validated = validate_filename(raw)?;
    let lower = validated.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if CRITICAL_SYSTEM_PROCESSES.contains(&stem) {
        return Err(CoreError::InvalidPath(format!(
            "refusing to target critical OS system process {raw:?}"
        )));
    }
    Ok(validated)
}
