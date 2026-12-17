//! Windows user `PATH` helpers for shared user-scope binary installations.
//!
//! All string merging is pure and cross-platform testable. Registry access is
//! compiled only on Windows and fails closed on unexpected value types.

#![forbid(unsafe_code)]

use std::path::Path;

use vaelget_core::{CoreError, Outcome};

/// Result of attempting to add a bin directory to the Windows user `PATH`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsPathStatus {
    /// The directory was appended to `HKCU\Environment\Path`.
    Added,
    /// The directory was already present in `HKCU\Environment\Path`.
    AlreadyPresent,
    /// The operation was skipped (non-Windows platform or opt-out env var).
    Skipped,
}

/// Returns true when `VAELGET_NO_MODIFY_PATH` is `1` or `true` (ASCII case-insensitive).
pub fn should_skip_modify_path<F>(env_lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    env_lookup("VAELGET_NO_MODIFY_PATH").is_some_and(|value| {
        let trimmed = value.trim();
        trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
    })
}

/// Appends `bin_dir` to `current` Windows `PATH` when not already present.
///
/// Uses the current process environment for `%VAR%` expansion. Returns `Ok(None)`
/// when an equivalent entry is already present, otherwise the updated `PATH`.
pub fn merge_windows_path_entry(current: &str, bin_dir: &str) -> Outcome<Option<String>> {
    merge_windows_path_entry_with_env(current, bin_dir, |key| std::env::var(key).ok())
}

/// Appends `bin_dir` to `current` Windows `PATH` when not already present.
///
/// Existing entries are compared case-insensitively after normalizing Windows path
/// separators and expanding `%NAME%` spans through `env_lookup`. Returns `Ok(None)`
/// when an equivalent entry is already present, otherwise the updated `PATH`.
pub fn merge_windows_path_entry_with_env<F>(
    current: &str,
    bin_dir: &str,
    env_lookup: F,
) -> Outcome<Option<String>>
where
    F: Fn(&str) -> Option<String>,
{
    if current.chars().any(char::is_control) {
        return Err(CoreError::Installer(
            "existing Windows PATH contains control characters".to_owned(),
        ));
    }
    let canonical = canonical_bin_dir(bin_dir)?;
    let expanded_canonical =
        normalize_windows_path(&expand_windows_percent_vars(&canonical, &env_lookup));

    for segment in current.split(';') {
        let trimmed = segment.trim_matches(|ch: char| ch.is_ascii_whitespace());
        if trimmed.is_empty() {
            continue;
        }
        let unquoted = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };
        if unquoted.is_empty() {
            continue;
        }
        let raw_segment = normalize_windows_path(unquoted);
        if raw_segment.eq_ignore_ascii_case(&canonical) {
            return Ok(None);
        }
        let expanded_segment =
            normalize_windows_path(&expand_windows_percent_vars(unquoted, &env_lookup));
        if expanded_segment.eq_ignore_ascii_case(&canonical)
            || expanded_segment.eq_ignore_ascii_case(&expanded_canonical)
        {
            return Ok(None);
        }
    }

    let base = current.trim_end_matches(';');
    if base.is_empty() {
        Ok(Some(canonical))
    } else {
        Ok(Some(format!("{base};{canonical}")))
    }
}

fn canonical_bin_dir(bin_dir: &str) -> Outcome<String> {
    if bin_dir.trim().is_empty()
        || bin_dir
            .chars()
            .any(|ch| ch.is_control() || ch == ';' || ch == '"' || ch == '\0')
    {
        return Err(CoreError::Installer(
            "invalid Windows PATH bin directory".to_owned(),
        ));
    }
    let canonical = normalize_windows_path(bin_dir);
    if canonical.is_empty() {
        return Err(CoreError::Installer(
            "invalid Windows PATH bin directory".to_owned(),
        ));
    }
    Ok(canonical)
}

fn normalize_windows_path(path: &str) -> String {
    let mut normalized = path.trim().replace('/', "\\");
    while normalized.ends_with('\\') && !is_drive_root(&normalized) && !is_unc_root(&normalized) {
        normalized.pop();
    }
    normalized
}

fn is_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

fn is_unc_root(path: &str) -> bool {
    let Some(rest) = path.strip_prefix(r"\\") else {
        return false;
    };
    let mut parts = rest.split('\\');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(server), Some(share), Some("")) if !server.is_empty() && !share.is_empty()
    )
}

fn expand_windows_percent_vars<F>(input: &str, env_lookup: &F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push('%');
            out.push_str(after);
            return out;
        };
        let name = &after[..end];
        if name.is_empty()
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            out.push('%');
            out.push_str(name);
            out.push('%');
        } else if let Some(value) = env_lookup(name)
            .or_else(|| env_lookup(&name.to_ascii_uppercase()))
            .or_else(|| env_lookup(&name.to_ascii_lowercase()))
        {
            out.push_str(&value);
        } else {
            out.push('%');
            out.push_str(name);
            out.push('%');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Returns whether `HKCU\Environment\Path` already contains `bin_dir`.
///
/// Always returns `Ok(false)` on non-Windows platforms.
pub fn windows_user_path_contains(bin_dir: &Path) -> Outcome<bool> {
    #[cfg(not(windows))]
    {
        let _ = bin_dir;
        Ok(false)
    }
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

        let bin_str = windows_bin_dir_text(bin_dir)?;
        let root = RegKey::predef(HKEY_CURRENT_USER);
        let key = match root.open_subkey_with_flags("Environment", KEY_READ) {
            Ok(key) => key,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(CoreError::Io(error)),
        };
        let raw = match key.get_raw_value("Path") {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(CoreError::Io(error)),
        };
        let current = decode_windows_path_raw(&raw)?;
        Ok(merge_windows_path_entry(&current, &bin_str)?.is_none())
    }
}

/// Ensures `bin_dir` is present in `HKCU\Environment\Path`, returning what happened.
///
/// Always returns `Ok(WindowsPathStatus::Skipped)` on non-Windows platforms and when
/// [`should_skip_modify_path`] is true.
pub fn ensure_windows_user_path(bin_dir: &Path) -> Outcome<WindowsPathStatus> {
    #[cfg(not(windows))]
    {
        let _ = bin_dir;
        Ok(WindowsPathStatus::Skipped)
    }
    #[cfg(windows)]
    {
        use std::borrow::Cow;
        use winreg::RegKey;
        use winreg::RegValue;
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_SZ};

        if should_skip_modify_path(|key| std::env::var(key).ok()) {
            return Ok(WindowsPathStatus::Skipped);
        }
        let bin_str = windows_bin_dir_text(bin_dir)?;
        let root = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = root.create_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)?;
        let (current, orig_type) = match key.get_raw_value("Path") {
            Ok(raw) => (decode_windows_path_raw(&raw)?, raw.vtype),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (String::new(), REG_EXPAND_SZ)
            }
            Err(error) => return Err(CoreError::Io(error)),
        };
        let Some(updated) = merge_windows_path_entry(&current, &bin_str)? else {
            return Ok(WindowsPathStatus::AlreadyPresent);
        };
        let vtype = if orig_type == REG_EXPAND_SZ || updated.contains('%') {
            REG_EXPAND_SZ
        } else {
            REG_SZ
        };
        let mut wide: Vec<u16> = updated.encode_utf16().collect();
        wide.push(0);
        let bytes: Vec<u8> = wide
            .into_iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        key.set_raw_value(
            "Path",
            &RegValue {
                bytes: Cow::Owned(bytes),
                vtype,
            },
        )?;
        broadcast_environment_change();
        Ok(WindowsPathStatus::Added)
    }
}

#[cfg(windows)]
fn windows_bin_dir_text(bin_dir: &Path) -> Outcome<String> {
    if !bin_dir.is_absolute() {
        return Err(CoreError::Installer(
            "user PATH bin directory must be absolute".to_owned(),
        ));
    }
    let raw = bin_dir.to_str().ok_or_else(|| {
        CoreError::Installer("user PATH bin directory is not valid UTF-8".to_owned())
    })?;
    canonical_bin_dir(raw)
}

#[cfg(windows)]
fn decode_windows_path_raw(raw: &winreg::RegValue<'_>) -> Outcome<String> {
    use winreg::enums::{REG_EXPAND_SZ, REG_SZ};

    match &raw.vtype {
        REG_SZ | REG_EXPAND_SZ => decode_windows_path_bytes(&raw.bytes),
        other => Err(CoreError::Installer(format!(
            "refusing unexpected HKCU\\Environment\\Path registry value type ({other:?})"
        ))),
    }
}

#[cfg(any(windows, test))]
fn decode_windows_path_bytes(bytes: &[u8]) -> Outcome<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(CoreError::Installer(
            "refusing malformed HKCU\\Environment\\Path value: odd UTF-16LE byte length".to_owned(),
        ));
    }
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[low, high]| u16::from_le_bytes([*low, *high]))
        .take_while(|&unit| unit != 0)
        .collect();
    let decoded = String::from_utf16(&words).map_err(|_| {
        CoreError::Installer(
            "refusing malformed HKCU\\Environment\\Path value: invalid UTF-16LE".to_owned(),
        )
    })?;
    if decoded.chars().any(char::is_control) {
        return Err(CoreError::Installer(
            "refusing HKCU\\Environment\\Path containing control characters".to_owned(),
        ));
    }
    Ok(decoded)
}

#[cfg(windows)]
fn broadcast_environment_change() {
    use std::process::Stdio;

    static SCRIPT: &str = r#"Add-Type -Namespace VaelgetBroadcast -Name NativeMethods -MemberDefinition '[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'; $result = [UIntPtr]::Zero; [void][VaelgetBroadcast.NativeMethods]::SendMessageTimeout([IntPtr]65535, 26, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)"#;

    for program in ["powershell.exe", "pwsh.exe"] {
        let ok = neotales_exec::Command::new(program)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                SCRIPT,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if ok {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIN: &str = r"C:\Users\Alice\AppData\Local\Programs\bin";

    fn env_var<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key: &str| {
            vars.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn merge_appends_canonical_entry_to_empty_path() {
        let merged = merge_windows_path_entry_with_env("", BIN, env_var(&[])).unwrap();
        assert_eq!(merged.as_deref(), Some(BIN));
    }

    #[test]
    fn merge_appends_with_semicolon_and_avoids_double_separators() {
        let merged =
            merge_windows_path_entry_with_env(r"C:\Windows;C:\Tools", BIN, env_var(&[])).unwrap();
        assert_eq!(merged, Some(format!(r"C:\Windows;C:\Tools;{BIN}")));

        let trailing =
            merge_windows_path_entry_with_env(r"C:\Windows;C:\Tools;", BIN, env_var(&[])).unwrap();
        assert_eq!(trailing, Some(format!(r"C:\Windows;C:\Tools;{BIN}")));
    }

    #[test]
    fn merge_normalizes_slashes_and_trailing_backslashes() {
        let merged = merge_windows_path_entry_with_env("", r"C:/Tools/Bin/", env_var(&[])).unwrap();
        assert_eq!(merged.as_deref(), Some(r"C:\Tools\Bin"));

        let drive_root = merge_windows_path_entry_with_env("", r"C:\", env_var(&[])).unwrap();
        assert_eq!(drive_root.as_deref(), Some(r"C:\"));

        let duplicate_drive_root =
            merge_windows_path_entry_with_env(r"C:\;C:\Windows", r"C:/", env_var(&[])).unwrap();
        assert_eq!(duplicate_drive_root, None);
    }

    #[test]
    fn merge_matches_existing_entries_case_insensitively() {
        let current = r"c:\users\alice\appdata\local\programs\bin";
        assert_eq!(
            merge_windows_path_entry_with_env(current, BIN, env_var(&[])).unwrap(),
            None
        );
    }

    #[test]
    fn merge_matches_existing_entry_with_trailing_backslash() {
        let current = r"C:\Windows;C:\Users\Alice\AppData\Local\Programs\bin\;C:\Tools";
        assert_eq!(
            merge_windows_path_entry_with_env(current, BIN, env_var(&[])).unwrap(),
            None
        );
    }

    #[test]
    fn merge_matches_quoted_existing_entry() {
        let current = r#""C:\Users\Alice\AppData\Local\Programs\bin""#;
        assert_eq!(
            merge_windows_path_entry_with_env(current, BIN, env_var(&[])).unwrap(),
            None
        );
    }

    #[test]
    fn merge_expands_environment_variables_when_comparing() {
        let vars = [
            ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
            ("USERPROFILE", r"C:\Users\Alice"),
        ];
        assert_eq!(
            merge_windows_path_entry_with_env(r"%LOCALAPPDATA%\Programs\bin", BIN, env_var(&vars))
                .unwrap(),
            None
        );
        assert_eq!(
            merge_windows_path_entry_with_env(
                r"%USERPROFILE%\AppData\Local\Programs\bin",
                BIN,
                env_var(&vars)
            )
            .unwrap(),
            None
        );
        assert_eq!(
            merge_windows_path_entry_with_env(r"%localappdata%\Programs\bin", BIN, env_var(&vars))
                .unwrap(),
            None
        );
    }

    #[test]
    fn merge_preserves_literal_unknown_variables_when_appending() {
        let current = r"%UNKNOWN%\bin;C:\Windows";
        let merged = merge_windows_path_entry_with_env(current, BIN, env_var(&[])).unwrap();
        assert_eq!(merged, Some(format!("{current};{BIN}")));
    }

    #[test]
    fn merge_rejects_invalid_bin_directories() {
        for bad in [
            "",
            "   ",
            r"C:\Tools;rm",
            r#"C:\Tools"quoted"#,
            "C:\\bad\nnewline",
            "C:\\bad\u{7f}char",
            "C:\\bad\0nul",
        ] {
            assert!(
                merge_windows_path_entry_with_env("", bad, env_var(&[])).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn merge_rejects_control_characters_in_existing_path() {
        for bad in [
            "C:\\Windows\nC:\\Tools",
            "C:\\Windows\x1b[31m",
            "C:\\Windows\u{7f}",
            "C:\\Windows\0C:\\Tools",
            "C:\\Windows\r\n",
        ] {
            let err = merge_windows_path_entry_with_env(bad, BIN, env_var(&[])).unwrap_err();
            match err {
                CoreError::Installer(message) => assert_eq!(
                    message, "existing Windows PATH contains control characters",
                    "unexpected message for {bad:?}"
                ),
                other => panic!("unexpected error for {bad:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn decode_windows_path_bytes_fails_closed_on_malformed_values() {
        let utf16 = |value: &str| -> Vec<u8> {
            value
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        assert_eq!(
            decode_windows_path_bytes(&utf16(r"C:\Tools")).unwrap(),
            r"C:\Tools"
        );
        let mut null_terminated = utf16(r"C:\Tools");
        null_terminated.extend_from_slice(&[0, 0]);
        assert_eq!(
            decode_windows_path_bytes(&null_terminated).unwrap(),
            r"C:\Tools"
        );
        assert!(decode_windows_path_bytes(&[0x41]).is_err());
        assert!(decode_windows_path_bytes(&[0x00, 0xD8]).is_err());
        assert!(decode_windows_path_bytes(&utf16("C:\\Tools\n")).is_err());
        assert!(decode_windows_path_bytes(&utf16("C:\\Tools\x1b")).is_err());
    }

    #[test]
    fn skip_modify_path_recognizes_opt_out_values() {
        assert!(should_skip_modify_path(|key| {
            (key == "VAELGET_NO_MODIFY_PATH").then(|| "1".to_owned())
        }));
        assert!(should_skip_modify_path(|key| {
            (key == "VAELGET_NO_MODIFY_PATH").then(|| "true".to_owned())
        }));
        assert!(should_skip_modify_path(|key| {
            (key == "VAELGET_NO_MODIFY_PATH").then(|| "TRUE".to_owned())
        }));
        assert!(should_skip_modify_path(|key| {
            (key == "VAELGET_NO_MODIFY_PATH").then(|| " true ".to_owned())
        }));
        assert!(!should_skip_modify_path(|key| {
            (key == "VAELGET_NO_MODIFY_PATH").then(|| "0".to_owned())
        }));
        assert!(!should_skip_modify_path(|key| {
            (key == "VAELGET_NO_MODIFY_PATH").then(|| "false".to_owned())
        }));
        assert!(!should_skip_modify_path(|_| None));
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_path_helpers_are_noops() {
        let bin = Path::new("/tmp/vael/bin");
        assert_eq!(
            ensure_windows_user_path(bin).unwrap(),
            WindowsPathStatus::Skipped
        );
        assert!(!windows_user_path_contains(bin).unwrap());
    }
}
