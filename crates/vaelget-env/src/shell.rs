//! Reusable shell activation engine for directory-switching hooks.
//!
//! Computes minimal, reversible environment diffs for entering, switching, or
//! leaving a project, and renders them for Bash, Zsh, Fish, PowerShell, and
//! Nushell. The module has no archive, network, database, or script-engine
//! dependencies so both `vget` and embedders such as Vaelhearth can share it.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use vaelget_core::{CoreError, Outcome, TargetOs};

use crate::env::ResolvedEnv;

/// Supported shells for activation scripts and directory hooks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellKind {
    /// Bourne Again SHell.
    Bash,
    /// Z shell.
    Zsh,
    /// Friendly Interactive SHell.
    Fish,
    /// Windows PowerShell / PowerShell 7.
    PowerShell,
    /// Nushell.
    Nushell,
    /// POSIX `sh` (activation scripts only; directory hooks are unsupported).
    Sh,
}

impl ShellKind {
    /// Parses a shell name (ASCII case-insensitive; `pwsh` alias for PowerShell,
    /// `nu` alias for Nushell).
    pub fn parse(raw: &str) -> Outcome<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "powershell" | "pwsh" => Ok(Self::PowerShell),
            "nushell" | "nu" => Ok(Self::Nushell),
            "sh" => Ok(Self::Sh),
            _ => Err(CoreError::InvalidIdentity(
                "unsupported shell: expected bash, zsh, fish, powershell, nushell, or sh",
            )),
        }
    }

    /// Returns the canonical lowercase shell name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::PowerShell => "powershell",
            Self::Nushell => "nushell",
            Self::Sh => "sh",
        }
    }
}

/// Names of the shell variables that track previously applied hook state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookStateVars {
    /// Variable holding the path separator-joined tool paths added by the hook.
    pub prev_tool_paths: String,
    /// Variable holding the JSON-encoded map of prior managed environment values.
    pub prev_managed_env: String,
}

impl HookStateVars {
    /// Returns the default `vget` tracking variables (`__VGET_PREV_TOOL_PATHS`,
    /// `__VGET_PREV_MANAGED_ENV`).
    pub fn vget() -> Self {
        Self::with_prefix("__VGET")
    }

    /// Returns tracking variables for a custom prefix (for example `__VH` yields
    /// `__VH_PREV_TOOL_PATHS` and `__VH_PREV_MANAGED_ENV`).
    pub fn with_prefix(prefix: &str) -> Self {
        Self {
            prev_tool_paths: format!("{prefix}_PREV_TOOL_PATHS"),
            prev_managed_env: format!("{prefix}_PREV_MANAGED_ENV"),
        }
    }
}

/// Returns `true` when `key` is a safe, non-sensitive environment key that a
/// shell hook may manage. `PATH` is handled separately and therefore rejected.
pub fn is_allowed_hook_env_key(key: &str) -> bool {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || key.eq_ignore_ascii_case("PATH")
    {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    if upper.starts_with("LD_") || upper.starts_with("DYLD_") {
        return false;
    }
    !matches!(
        upper.as_str(),
        "PROMPT_COMMAND"
            | "BASH_ENV"
            | "ENV"
            | "IFS"
            | "PS4"
            | "ZDOTDIR"
            | "SHELLOPTS"
            | "BASHOPTS"
            | "CDPATH"
            | "GLOBIGNORE"
            | "FPATH"
            | "PERL5OPT"
            | "PYTHONSTARTUP"
            | "NODE_OPTIONS"
            | "RUBYOPT"
            | "RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WRAPPER"
    )
}

fn is_valid_shell_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("PATH") || is_allowed_hook_env_key(key)
}

/// One environment mutation emitted by a shell activation diff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShellEnvOp {
    /// Set an environment variable to `value`.
    Set {
        /// Variable name.
        key: String,
        /// Variable value.
        value: String,
    },
    /// Unset an environment variable.
    Unset {
        /// Variable name.
        key: String,
    },
}

/// Ordered, shell-renderable environment mutations.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShellEnvDiff {
    ops: Vec<ShellEnvOp>,
}

impl ShellEnvDiff {
    /// Creates an empty diff.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when no operations are queued.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Returns the queued operations in emission order.
    pub fn ops(&self) -> &[ShellEnvOp] {
        &self.ops
    }

    /// Appends a `Set` operation after validating `key` and `value`.
    pub fn set(&mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> Outcome<()> {
        let key = key.as_ref();
        let value = value.as_ref();
        validate_key(key)?;
        validate_value(value)?;
        self.ops.push(ShellEnvOp::Set {
            key: key.to_owned(),
            value: value.to_owned(),
        });
        Ok(())
    }

    /// Appends an `Unset` operation after validating `key`.
    pub fn unset(&mut self, key: impl AsRef<str>) -> Outcome<()> {
        let key = key.as_ref();
        validate_key(key)?;
        self.ops.push(ShellEnvOp::Unset {
            key: key.to_owned(),
        });
        Ok(())
    }

    /// Renders the diff as a structured JSON delta for Nushell hooks.
    ///
    /// The output is always valid JSON of the form
    /// `{"set": {...}, "unset": [...]}`. `PATH` (matched case-insensitively)
    /// is encoded as an array of path strings with empty segments preserved so
    /// Nushell's `load-env` assigns a native list to `$env.PATH`; all other
    /// set variables are JSON strings, and unset names are JSON strings.
    pub fn to_nushell_json(&self, target_os: TargetOs) -> Outcome<String> {
        let sep = target_path_separator(target_os);
        let mut set = serde_json::Map::new();
        let mut unset = Vec::new();
        for op in &self.ops {
            match op {
                ShellEnvOp::Set { key, value } => {
                    if key.eq_ignore_ascii_case("PATH") {
                        let parts: Vec<serde_json::Value> = value
                            .split(sep)
                            .map(|part| serde_json::Value::String(part.to_owned()))
                            .collect();
                        set.insert("PATH".to_owned(), serde_json::Value::Array(parts));
                    } else {
                        set.insert(key.clone(), serde_json::Value::String(value.clone()));
                    }
                }
                ShellEnvOp::Unset { key } => unset.push(serde_json::Value::String(key.clone())),
            }
        }
        let payload = serde_json::json!({ "set": set, "unset": unset });
        serde_json::to_string(&payload)
            .map_err(|err| CoreError::Installer(format!("failed to encode shell delta: {err}")))
    }

    /// Renders the diff as shell statements for `shell`.
    pub fn render(&self, shell: ShellKind) -> String {
        let mut out = String::new();
        for op in &self.ops {
            match op {
                ShellEnvOp::Set { key, value } => match shell {
                    ShellKind::Bash | ShellKind::Zsh | ShellKind::Sh => {
                        let _ = writeln!(out, "export {key}={}", posix_quote(value));
                    }
                    ShellKind::Fish => {
                        if key.eq_ignore_ascii_case("PATH") {
                            let sep = host_path_separator();
                            let mut line = String::from("set -gx PATH");
                            for part in value.split(sep).filter(|part| !part.is_empty()) {
                                line.push(' ');
                                line.push_str(&fish_quote(part));
                            }
                            line.push('\n');
                            out.push_str(&line);
                        } else {
                            let _ = writeln!(out, "set -gx {key} {}", fish_quote(value));
                        }
                    }
                    ShellKind::PowerShell => {
                        let _ = writeln!(out, "$env:{key} = {}", powershell_quote(value));
                    }
                    ShellKind::Nushell => {
                        if key.eq_ignore_ascii_case("PATH") {
                            let sep = host_path_separator();
                            let items: Vec<String> = value
                                .split(sep)
                                .filter(|part| !part.is_empty())
                                .map(json_nu_string)
                                .collect();
                            let _ = writeln!(out, "$env.PATH = [{}]", items.join(", "));
                        } else {
                            let _ = writeln!(out, "$env.{key} = {}", json_nu_string(value));
                        }
                    }
                },
                ShellEnvOp::Unset { key } => match shell {
                    ShellKind::Bash | ShellKind::Zsh | ShellKind::Sh => {
                        let _ = writeln!(out, "unset {key}");
                    }
                    ShellKind::Fish => {
                        let _ = writeln!(out, "set -e {key}");
                    }
                    ShellKind::PowerShell => {
                        let _ =
                            writeln!(out, "Remove-Item Env:{key} -ErrorAction SilentlyContinue");
                    }
                    ShellKind::Nushell => {
                        let _ = writeln!(out, "hide-env {key}");
                    }
                },
            }
        }
        out
    }
}

fn validate_key(key: &str) -> Outcome<()> {
    if !is_valid_shell_key(key) {
        return Err(CoreError::InvalidIdentity(
            "invalid or forbidden shell environment key",
        ));
    }
    Ok(())
}

fn validate_value(value: &str) -> Outcome<()> {
    if value.chars().any(char::is_control) {
        return Err(CoreError::InvalidIdentity(
            "shell environment value contains control characters",
        ));
    }
    Ok(())
}

fn posix_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn fish_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

fn powershell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

fn json_nu_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization cannot fail")
}

fn host_path_separator() -> char {
    if cfg!(windows) { ';' } else { ':' }
}

fn target_path_separator(target_os: TargetOs) -> char {
    if target_os == TargetOs::Windows {
        ';'
    } else {
        ':'
    }
}

fn split_target_paths(raw: &str, target_os: TargetOs) -> impl Iterator<Item = &str> {
    let sep = target_path_separator(target_os);
    raw.split(sep)
}

fn path_entry_matches(entry: &str, previous: &str, target_os: TargetOs) -> bool {
    if target_os == TargetOs::Windows {
        entry.eq_ignore_ascii_case(previous)
    } else {
        entry == previous
    }
}

fn env_value<'a>(
    env: &'a BTreeMap<String, String>,
    key: &str,
    target_os: TargetOs,
) -> Option<&'a String> {
    if target_os == TargetOs::Windows {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    } else {
        env.get(key)
    }
}

fn canonical_env_key(env: &BTreeMap<String, String>, key: &str, target_os: TargetOs) -> String {
    if target_os == TargetOs::Windows {
        env.keys()
            .find(|k| k.eq_ignore_ascii_case(key))
            .cloned()
            .unwrap_or_else(|| key.to_owned())
    } else {
        key.to_owned()
    }
}

fn remove_env_key(env: &mut BTreeMap<String, String>, key: &str, target_os: TargetOs) {
    if target_os == TargetOs::Windows {
        let existing = env.keys().find(|k| k.eq_ignore_ascii_case(key)).cloned();
        if let Some(existing) = existing {
            env.remove(&existing);
        }
    } else {
        env.remove(key);
    }
}

fn map_contains_key(map: &BTreeMap<String, String>, key: &str, target_os: TargetOs) -> bool {
    if target_os == TargetOs::Windows {
        map.keys().any(|k| k.eq_ignore_ascii_case(key))
    } else {
        map.contains_key(key)
    }
}

fn parse_prev_managed_env(
    raw: Option<&str>,
    state_vars: &HookStateVars,
) -> BTreeMap<String, Option<String>> {
    let Some(raw) = raw else {
        return BTreeMap::new();
    };
    let parsed: BTreeMap<String, Option<String>> = match serde_json::from_str(raw) {
        Ok(parsed) => parsed,
        Err(_) => return BTreeMap::new(),
    };
    parsed
        .into_iter()
        .filter(|(key, _)| {
            is_allowed_hook_env_key(key)
                && !key.eq_ignore_ascii_case(&state_vars.prev_tool_paths)
                && !key.eq_ignore_ascii_case(&state_vars.prev_managed_env)
        })
        .collect()
}

/// Computes the minimal shell diff for entering, switching, or leaving a project.
///
/// The previous tool paths and overridden environment values are read from
/// `state_vars` in `current_env`, removed/restored to reconstruct the host
/// environment, and then `resolved` is applied on top unless `deactivate` is
/// `true` or `resolved` is `None`. Calling this twice in the same directory
/// yields an empty [`ShellEnvDiff`].
///
/// `PATH` restoration is exact: every segment, including empty entries and
/// pre-existing duplicates, is preserved, and only one occurrence of each
/// previously inserted tool path is removed.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use std::path::PathBuf;
/// use vaelget_core::TargetOs;
/// use vaelget_env::{
///     HookStateVars, ResolvedEnv, ShellEnvDiff, ShellEnvOp, ShellKind,
///     compute_shell_activation_diff,
/// };
///
/// let state = HookStateVars::vget();
/// let host = BTreeMap::from([("PATH".to_owned(), "/usr/bin".to_owned())]);
/// let mut shell = host.clone();
/// let apply = |env: &mut BTreeMap<String, String>, diff: &ShellEnvDiff| {
///     for op in diff.ops() {
///         match op {
///             ShellEnvOp::Set { key, value } => {
///                 env.insert(key.clone(), value.clone());
///             }
///             ShellEnvOp::Unset { key } => {
///                 env.remove(key);
///             }
///         }
///     }
/// };
/// let project = ResolvedEnv {
///     path_entries: vec![PathBuf::from("/opt/tool/bin")],
///     ..Default::default()
/// };
///
/// // Enter the project and render the Bash statements.
/// let enter = compute_shell_activation_diff(
///     &shell,
///     Some(&project),
///     TargetOs::Linux,
///     &state,
///     false,
/// )
/// .unwrap();
/// assert!(
///     enter
///         .render(ShellKind::Bash)
///         .contains("export PATH='/opt/tool/bin:/usr/bin'")
/// );
/// apply(&mut shell, &enter);
/// assert_eq!(shell["PATH"], "/opt/tool/bin:/usr/bin");
///
/// // Re-entering in the same directory is idempotent.
/// let again = compute_shell_activation_diff(
///     &shell,
///     Some(&project),
///     TargetOs::Linux,
///     &state,
///     false,
/// )
/// .unwrap();
/// assert!(again.is_empty());
///
/// // Leaving restores the exact host environment.
/// let leave = compute_shell_activation_diff(
///     &shell,
///     None,
///     TargetOs::Linux,
///     &state,
///     false,
/// )
/// .unwrap();
/// apply(&mut shell, &leave);
/// assert_eq!(shell, host);
/// ```
pub fn compute_shell_activation_diff(
    current_env: &BTreeMap<String, String>,
    resolved: Option<&ResolvedEnv>,
    target_os: TargetOs,
    state_vars: &HookStateVars,
    deactivate: bool,
) -> Outcome<ShellEnvDiff> {
    let sep = target_path_separator(target_os);
    let path_key = canonical_env_key(current_env, "PATH", target_os);
    let current_path = env_value(current_env, "PATH", target_os).cloned();

    let prev_paths_raw = env_value(current_env, &state_vars.prev_tool_paths, target_os)
        .cloned()
        .unwrap_or_default();
    let prev_path_entries: Vec<String> = split_target_paths(&prev_paths_raw, target_os)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect();

    let prev_managed = parse_prev_managed_env(
        env_value(current_env, &state_vars.prev_managed_env, target_os).map(String::as_str),
        state_vars,
    );

    // Reconstruct the host environment: remove exactly one occurrence of each
    // previously added tool path while preserving every other segment
    // (including empty entries and pre-existing duplicates), then restore
    // previously overridden environment variables.
    let mut cleaned_env = current_env.clone();
    let cleaned_path_parts: Vec<String> = match current_path.as_deref() {
        Some(raw) => {
            let mut parts: Vec<String> = split_target_paths(raw, target_os)
                .map(str::to_owned)
                .collect();
            for previous in &prev_path_entries {
                if let Some(index) = parts
                    .iter()
                    .position(|part| path_entry_matches(part, previous, target_os))
                {
                    parts.remove(index);
                }
            }
            parts
        }
        None => Vec::new(),
    };
    let cleaned_path = if current_path.is_some() && !cleaned_path_parts.is_empty() {
        Some(cleaned_path_parts.join(&sep.to_string()))
    } else {
        None
    };
    match &cleaned_path {
        Some(path) => {
            cleaned_env.insert(path_key.clone(), path.clone());
        }
        None => remove_env_key(&mut cleaned_env, "PATH", target_os),
    }
    for (key, previous) in &prev_managed {
        match previous {
            Some(old_value) => {
                let actual_key = canonical_env_key(&cleaned_env, key, target_os);
                cleaned_env.insert(actual_key, old_value.clone());
            }
            None => remove_env_key(&mut cleaned_env, key, target_os),
        }
    }

    let mut next_managed_overrides: BTreeMap<String, String> = BTreeMap::new();
    let mut next_prev_managed: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut next_added: Vec<String> = Vec::new();

    if !deactivate && let Some(resolved) = resolved {
        let applied = resolved.apply_to_env(&cleaned_env, target_os);
        for (key, value) in applied {
            if !is_allowed_hook_env_key(&key)
                || key.eq_ignore_ascii_case(&state_vars.prev_tool_paths)
                || key.eq_ignore_ascii_case(&state_vars.prev_managed_env)
            {
                continue;
            }
            if env_value(&cleaned_env, &key, target_os).map(String::as_str) == Some(value.as_str())
            {
                continue;
            }
            next_managed_overrides.insert(key, value);
        }
        for entry in &resolved.path_entries {
            let text = entry.to_string_lossy().into_owned();
            if !text.is_empty() && !next_added.contains(&text) {
                next_added.push(text);
            }
        }
        for key in next_managed_overrides.keys() {
            let prior = env_value(&cleaned_env, key, target_os).cloned();
            next_prev_managed.insert(key.clone(), prior);
        }
    }

    let mut next_path_parts: Vec<String> =
        Vec::with_capacity(next_added.len() + cleaned_path_parts.len());
    next_path_parts.extend(next_added.iter().cloned());
    next_path_parts.extend(cleaned_path_parts);
    let next_path = if next_path_parts.is_empty() {
        None
    } else {
        Some(next_path_parts.join(&sep.to_string()))
    };

    let mut diff = ShellEnvDiff::new();

    // 1. Restore/unset previously managed keys that are no longer overridden.
    for (key, previous) in &prev_managed {
        if map_contains_key(&next_managed_overrides, key, target_os) {
            continue;
        }
        let current = env_value(current_env, key, target_os).cloned();
        let emit_key = canonical_env_key(current_env, key, target_os);
        match previous {
            Some(old_value) => {
                if current.as_deref() != Some(old_value.as_str()) {
                    diff.set(&emit_key, old_value)?;
                }
            }
            None => {
                if current.is_some() {
                    diff.unset(&emit_key)?;
                }
            }
        }
    }

    // 2. Set newly overridden keys whose values differ from the current shell.
    for (key, value) in &next_managed_overrides {
        if env_value(current_env, key, target_os).map(String::as_str) != Some(value.as_str()) {
            let emit_key = canonical_env_key(current_env, key, target_os);
            diff.set(&emit_key, value)?;
        }
    }

    // 3. Update or clear the managed-environment state variable.
    let desired_managed_state = if next_prev_managed.is_empty() {
        None
    } else {
        Some(
            serde_json::to_string(&next_prev_managed)
                .map_err(|e| CoreError::Installer(format!("failed to encode hook state: {e}")))?,
        )
    };
    let current_managed_state =
        env_value(current_env, &state_vars.prev_managed_env, target_os).cloned();
    match desired_managed_state {
        Some(desired) => {
            if current_managed_state.as_deref() != Some(desired.as_str()) {
                diff.set(&state_vars.prev_managed_env, &desired)?;
            }
        }
        None => {
            if current_managed_state.is_some() {
                diff.unset(&state_vars.prev_managed_env)?;
            }
        }
    }

    // 4. Update PATH only when it differs from the current shell.
    match (&next_path, &current_path) {
        (Some(next), Some(current)) if next != current => diff.set(&path_key, next)?,
        (Some(next), None) => diff.set(&path_key, next)?,
        (None, Some(_)) => diff.unset("PATH")?,
        _ => {}
    }

    // 5. Update or clear the previous-tool-paths state variable.
    let desired_tool_state = if next_added.is_empty() {
        None
    } else {
        Some(next_added.join(&sep.to_string()))
    };
    let current_tool_state =
        env_value(current_env, &state_vars.prev_tool_paths, target_os).cloned();
    match desired_tool_state {
        Some(desired) => {
            if current_tool_state.as_deref() != Some(desired.as_str()) {
                diff.set(&state_vars.prev_tool_paths, &desired)?;
            }
        }
        None => {
            if current_tool_state.is_some() {
                diff.unset(&state_vars.prev_tool_paths)?;
            }
        }
    }

    Ok(diff)
}

fn validate_hook_identifier(value: &str, _label: &str) -> Outcome<()> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(CoreError::InvalidIdentity(
            "invalid shell hook identifier: expected [A-Za-z0-9_-]+",
        ));
    }
    Ok(())
}

/// Renders a shell directory-change hook that invokes
/// `<bin_name> shell activate <shell> --hook`.
///
/// When `shims_dir` is `Some`, the hook prepends that directory to `PATH`
/// before installing the directory hook. `ShellKind::Sh` is rejected because
/// `sh` has no portable directory-change hook.
pub fn render_shell_hook(
    bin_name: &str,
    fn_prefix: &str,
    shell: ShellKind,
    shims_dir: Option<&Path>,
) -> Outcome<String> {
    validate_hook_identifier(bin_name, "bin name")?;
    validate_hook_identifier(fn_prefix, "hook function prefix")?;
    if shell == ShellKind::Sh {
        return Err(CoreError::Unsupported(
            "directory hooks are not supported for sh",
        ));
    }
    let hook_fn = format!("{fn_prefix}_hook");
    let shell_name = shell.as_str();
    let shims = shims_dir.map(|path| path.to_string_lossy().into_owned());
    let mut out = String::new();
    let _ = writeln!(out, "# {bin_name} shell hook ({shell_name})");
    if let Some(shims) = shims.as_deref() {
        match shell {
            ShellKind::Bash | ShellKind::Zsh | ShellKind::Sh => {
                let shims_var = format!("_{fn_prefix}_shims");
                let _ = writeln!(out, "{shims_var}={}", posix_quote(shims));
                let _ = writeln!(
                    out,
                    "case \":${{PATH:-}}:\" in *\":${{{shims_var}}}:\"*) ;; *) export PATH=\"${{{shims_var}}}${{PATH:+:$PATH}}\" ;; esac"
                );
                let _ = writeln!(out, "unset {shims_var}");
            }
            ShellKind::Fish => {
                let quoted = fish_quote(shims);
                let _ = writeln!(
                    out,
                    "if not contains -- {quoted} $PATH; set -gx PATH {quoted} $PATH; end"
                );
            }
            ShellKind::PowerShell => {
                let quoted = powershell_quote(shims);
                let _ = writeln!(
                    out,
                    "$__shims = {quoted}; if (-not (($env:PATH -split [IO.Path]::PathSeparator) -contains $__shims)) {{ $env:PATH = if ($env:PATH) {{ $__shims + [IO.Path]::PathSeparator + $env:PATH }} else {{ $__shims }} }}"
                );
            }
            ShellKind::Nushell => {
                let quoted = json_nu_string(shims);
                let _ = writeln!(
                    out,
                    "let __shims = {quoted}; if not ($__shims in $env.PATH) {{ $env.PATH = ($env.PATH | prepend $__shims) }}"
                );
            }
        }
    }
    match shell {
        ShellKind::Bash => {
            let _ = writeln!(
                out,
                "{hook_fn}() {{\n  local out\n  out=\"$({bin_name} shell activate bash --hook 2>/dev/null)\" || return 0\n  [ -n \"$out\" ] && eval \"$out\"\n}}"
            );
            let _ = writeln!(
                out,
                "case \";${{PROMPT_COMMAND:-}};\" in\n  *\";{hook_fn};\"*) ;;\n  *) PROMPT_COMMAND=\"{hook_fn}${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}\" ;;\nesac"
            );
            let _ = writeln!(out, "{hook_fn}");
        }
        ShellKind::Zsh => {
            let _ = writeln!(
                out,
                "autoload -Uz add-zsh-hook\n{hook_fn}() {{\n  local out\n  out=\"$({bin_name} shell activate zsh --hook 2>/dev/null)\" || return 0\n  [[ -n \"$out\" ]] && eval \"$out\"\n}}\nadd-zsh-hook chpwd {hook_fn}\n{hook_fn}"
            );
        }
        ShellKind::Fish => {
            let _ = writeln!(
                out,
                "function {hook_fn} --on-variable PWD\n    set -l out ({bin_name} shell activate fish --hook 2>/dev/null)\n    test -n \"$out\"; and eval $out\nend\n{hook_fn}"
            );
        }
        ShellKind::PowerShell => {
            let _ = writeln!(
                out,
                "function global:{hook_fn} {{\n    $out = & {bin_name} shell activate powershell --hook 2>$null | Out-String\n    if ($out.Trim()) {{ Invoke-Expression $out }}\n}}\nif (-not (Get-Variable -Scope Global -Name {fn_prefix}_original_prompt -ErrorAction SilentlyContinue)) {{\n    $global:{fn_prefix}_original_prompt = $function:prompt\n}}\nif (-not $global:{fn_prefix}_last_pwd) {{ $global:{fn_prefix}_last_pwd = $null }}\nfunction global:prompt {{\n    if ($global:{fn_prefix}_last_pwd -ne $PWD.Path) {{\n        $global:{fn_prefix}_last_pwd = $PWD.Path\n        {hook_fn}\n    }}\n    if ($global:{fn_prefix}_original_prompt) {{ & $global:{fn_prefix}_original_prompt }} else {{ \"PS $PWD> \" }}\n}}\n{hook_fn}"
            );
        }
        ShellKind::Nushell => {
            let sentinel = format!(
                "__{}_HOOK_REGISTERED",
                fn_prefix.trim_start_matches('_').to_ascii_uppercase()
            );
            let _ = writeln!(
                out,
                "def --env {hook_fn} [] {{\n    let out = (^{bin_name} shell activate nushell --hook --json | complete)\n    if $out.exit_code == 0 {{\n        let delta = ($out.stdout | from json)\n        if ($delta.set | is-not-empty) {{ load-env $delta.set }}\n        for k in $delta.unset {{ hide-env -i $k }}\n    }}\n}}"
            );
            let _ = writeln!(
                out,
                "if not (\"{sentinel}\" in $env) {{\n    $env.config = ($env.config | upsert hooks.env_change.PWD ($env.config.hooks.env_change.PWD? | default [] | append {{|before, after|\n        {hook_fn}\n    }}))\n    $env.{sentinel} = true\n}}"
            );
            let _ = writeln!(out, "{hook_fn}");
        }
        ShellKind::Sh => unreachable!("sh rejected above"),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use vaelget_core::{EnvVarOp, TargetArch, TargetTriple};

    fn resolved_project(path_entries: &[&str], ops: &[(&str, EnvVarOp, &str)]) -> ResolvedEnv {
        ResolvedEnv {
            path_entries: path_entries.iter().map(PathBuf::from).collect(),
            env_ops: ops
                .iter()
                .map(|(key, op, value)| crate::ResolvedEnvOp {
                    key: (*key).to_owned(),
                    op: *op,
                    value: (*value).to_owned(),
                    source_package: None,
                })
                .collect(),
            env: BTreeMap::new(),
        }
    }

    fn apply_diff(env: &mut BTreeMap<String, String>, diff: &ShellEnvDiff) {
        for op in diff.ops() {
            match op {
                ShellEnvOp::Set { key, value } => {
                    env.insert(key.clone(), value.clone());
                }
                ShellEnvOp::Unset { key } => {
                    env.remove(key);
                }
            }
        }
    }

    #[test]
    fn enter_switch_idempotent_and_leave_restore_exactly() {
        let state = HookStateVars::vget();
        let host = BTreeMap::from([
            ("PATH".to_owned(), "/usr/local/bin:/usr/bin".to_owned()),
            ("JAVA_HOME".to_owned(), "/host/jdk".to_owned()),
            ("PKG_CONFIG_PATH".to_owned(), "/host/pc".to_owned()),
            ("KEEP".to_owned(), "host".to_owned()),
        ]);
        let mut shell = host.clone();

        let project_a = resolved_project(
            &["/store/a/bin"],
            &[
                ("JAVA_HOME", EnvVarOp::Set, "/store/a/jdk"),
                ("PKG_CONFIG_PATH", EnvVarOp::PrependPath, "/store/a/pc"),
                ("NEW_A", EnvVarOp::Set, "a"),
                ("KEEP", EnvVarOp::Default, "fallback"),
            ],
        );
        let diff =
            compute_shell_activation_diff(&shell, Some(&project_a), TargetOs::Linux, &state, false)
                .unwrap();
        assert!(!diff.is_empty());
        apply_diff(&mut shell, &diff);
        assert_eq!(
            shell.get("PATH").map(String::as_str),
            Some("/store/a/bin:/usr/local/bin:/usr/bin")
        );
        assert_eq!(
            shell.get("JAVA_HOME").map(String::as_str),
            Some("/store/a/jdk")
        );
        assert_eq!(
            shell.get("PKG_CONFIG_PATH").map(String::as_str),
            Some("/store/a/pc:/host/pc")
        );
        assert_eq!(shell.get("NEW_A").map(String::as_str), Some("a"));
        assert_eq!(shell.get("KEEP").map(String::as_str), Some("host"));
        assert!(shell.contains_key(&state.prev_tool_paths));
        assert!(shell.contains_key(&state.prev_managed_env));

        // Idempotent re-entry emits an empty diff.
        let again =
            compute_shell_activation_diff(&shell, Some(&project_a), TargetOs::Linux, &state, false)
                .unwrap();
        assert!(again.is_empty(), "{:?}", again.ops());

        // Switch to project B: restores removed keys and adds B's values.
        let project_b = resolved_project(
            &["/store/b/bin"],
            &[
                ("JAVA_HOME", EnvVarOp::Set, "/store/b/jdk"),
                ("NEW_B", EnvVarOp::Set, "b"),
            ],
        );
        let switch =
            compute_shell_activation_diff(&shell, Some(&project_b), TargetOs::Linux, &state, false)
                .unwrap();
        apply_diff(&mut shell, &switch);
        assert_eq!(
            shell.get("PATH").map(String::as_str),
            Some("/store/b/bin:/usr/local/bin:/usr/bin")
        );
        assert_eq!(
            shell.get("JAVA_HOME").map(String::as_str),
            Some("/store/b/jdk")
        );
        assert_eq!(
            shell.get("PKG_CONFIG_PATH").map(String::as_str),
            Some("/host/pc")
        );
        assert!(!shell.contains_key("NEW_A"));
        assert_eq!(shell.get("NEW_B").map(String::as_str), Some("b"));

        // Leave the project: exact host environment restored.
        let leave =
            compute_shell_activation_diff(&shell, None, TargetOs::Linux, &state, false).unwrap();
        apply_diff(&mut shell, &leave);
        assert_eq!(shell, host);

        // Deactivate also restores exactly.
        let enter =
            compute_shell_activation_diff(&host, Some(&project_a), TargetOs::Linux, &state, false)
                .unwrap();
        let mut active = host.clone();
        apply_diff(&mut active, &enter);
        let deactivate =
            compute_shell_activation_diff(&active, Some(&project_a), TargetOs::Linux, &state, true)
                .unwrap();
        apply_diff(&mut active, &deactivate);
        assert_eq!(active, host);
    }

    #[test]
    fn poisoned_or_malformed_managed_state_is_ignored() {
        let state = HookStateVars::with_prefix("__VH");
        let host = BTreeMap::from([("PATH".to_owned(), "/usr/bin".to_owned())]);
        let mut poisoned = host.clone();
        poisoned.insert(
            state.prev_managed_env.clone(),
            r#"{"LD_PRELOAD":"/evil.so","PROMPT_COMMAND":"pwn","SAFE_VAR":"old"}"#.to_owned(),
        );
        poisoned.insert("LD_PRELOAD".to_owned(), "/evil.so".to_owned());
        poisoned.insert("PROMPT_COMMAND".to_owned(), "pwn".to_owned());
        let resolved = resolved_project(&[], &[("SAFE_VAR", EnvVarOp::Set, "new")]);
        let out = compute_shell_activation_diff(
            &poisoned,
            Some(&resolved),
            TargetOs::Linux,
            &state,
            false,
        )
        .unwrap();
        apply_diff(&mut poisoned, &out);
        // Blocked keys from poisoned state are never touched by our diff.
        assert_eq!(
            poisoned.get("LD_PRELOAD").map(String::as_str),
            Some("/evil.so")
        );
        assert_eq!(
            poisoned.get("PROMPT_COMMAND").map(String::as_str),
            Some("pwn")
        );
        assert_eq!(poisoned.get("SAFE_VAR").map(String::as_str), Some("new"));

        // Malformed JSON state does not crash and still restores PATH.
        let mut malformed = host.clone();
        malformed.insert(state.prev_managed_env.clone(), "not json".to_owned());
        malformed.insert("PATH".to_owned(), "/pkg/bin:/usr/bin".to_owned());
        malformed.insert(state.prev_tool_paths.clone(), "/pkg/bin".to_owned());
        let leave = compute_shell_activation_diff(&malformed, None, TargetOs::Linux, &state, false)
            .unwrap();
        apply_diff(&mut malformed, &leave);
        assert_eq!(malformed.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert!(!malformed.contains_key(&state.prev_managed_env));
        assert!(!malformed.contains_key(&state.prev_tool_paths));
    }

    #[test]
    fn rejects_invalid_keys_and_control_values() {
        let mut diff = ShellEnvDiff::new();
        for key in [
            "",
            "1BAD",
            "BAD-KEY",
            "BAD KEY",
            "BAD=KEY",
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "PROMPT_COMMAND",
            "BASH_ENV",
            "IFS",
            "PS4",
            "BASHOPTS",
            "NODE_OPTIONS",
        ] {
            assert!(diff.set(key, "x").is_err(), "accepted key {key:?}");
            assert!(diff.unset(key).is_err(), "accepted unset {key:?}");
        }
        for value in ["a\0b", "line\nbreak", "tab\there", "esc\x1b[31m"] {
            assert!(diff.set("GOOD_KEY", value).is_err(), "accepted {value:?}");
        }
        diff.set("PATH", "/bin").unwrap();
        diff.set("GOOD_KEY", "hello 'world' \"quoted\"").unwrap();
        assert_eq!(diff.ops().len(), 2);
    }

    #[test]
    fn renders_all_shells_with_quotes_and_path_lists() {
        let sep = host_path_separator();
        let mut diff = ShellEnvDiff::new();
        diff.set("SPECIAL", "it's a \"test\" \\ value").unwrap();
        diff.set("PATH", format!("/opt/bin dir{sep}/opt/it's/bin"))
            .unwrap();
        diff.unset("OLD_VAR").unwrap();

        let bash = diff.render(ShellKind::Bash);
        assert!(
            bash.contains("export SPECIAL='it'\\''s a \"test\" \\ value'\n"),
            "{bash}"
        );
        assert!(
            bash.contains(&format!(
                "export PATH='/opt/bin dir{sep}/opt/it'\\''s/bin'\n"
            )),
            "{bash}"
        );
        assert!(bash.contains("unset OLD_VAR\n"));
        assert_eq!(diff.render(ShellKind::Zsh), bash);
        assert_eq!(diff.render(ShellKind::Sh), bash);

        let fish = diff.render(ShellKind::Fish);
        assert!(
            fish.contains("set -gx SPECIAL 'it\\'s a \"test\" \\\\ value'\n"),
            "{fish}"
        );
        assert!(
            fish.contains("set -gx PATH '/opt/bin dir' '/opt/it\\'s/bin'\n"),
            "{fish}"
        );
        assert!(fish.contains("set -e OLD_VAR\n"));

        let ps = diff.render(ShellKind::PowerShell);
        assert!(
            ps.contains("$env:SPECIAL = 'it''s a \"test\" \\ value'\n"),
            "{ps}"
        );
        assert!(
            ps.contains("Remove-Item Env:OLD_VAR -ErrorAction SilentlyContinue\n"),
            "{ps}"
        );

        let nu = diff.render(ShellKind::Nushell);
        assert!(
            nu.contains("$env.SPECIAL = \"it's a \\\"test\\\" \\\\ value\"\n"),
            "{nu}"
        );
        assert!(
            nu.contains("$env.PATH = [\"/opt/bin dir\", \"/opt/it's/bin\"]\n"),
            "{nu}"
        );
        assert!(nu.contains("hide-env OLD_VAR\n"));
    }

    #[test]
    fn shell_kind_parse_and_hook_rendering() {
        assert_eq!(ShellKind::parse("BASH").unwrap(), ShellKind::Bash);
        assert_eq!(ShellKind::parse("pwsh").unwrap(), ShellKind::PowerShell);
        assert_eq!(ShellKind::parse("nu").unwrap(), ShellKind::Nushell);
        assert_eq!(ShellKind::parse("sh").unwrap(), ShellKind::Sh);
        assert!(ShellKind::parse("csh").is_err());
        assert_eq!(ShellKind::Bash.as_str(), "bash");
        assert_eq!(
            HookStateVars::vget().prev_tool_paths,
            "__VGET_PREV_TOOL_PATHS"
        );
        assert_eq!(
            HookStateVars::vget().prev_managed_env,
            "__VGET_PREV_MANAGED_ENV"
        );
        assert_eq!(
            HookStateVars::with_prefix("__VH").prev_tool_paths,
            "__VH_PREV_TOOL_PATHS"
        );

        let shims = Path::new("/opt/vael/shims");
        for (shell, expected) in [
            (ShellKind::Bash, "PROMPT_COMMAND"),
            (ShellKind::Zsh, "add-zsh-hook chpwd"),
            (ShellKind::Fish, "--on-variable PWD"),
            (ShellKind::PowerShell, "function global:prompt"),
            (ShellKind::Nushell, "hooks.env_change.PWD"),
        ] {
            let hook = render_shell_hook("vget", "_vget", shell, Some(shims)).unwrap();
            assert!(hook.contains(expected), "{shell:?}: {hook}");
            assert!(
                hook.contains(&format!("vget shell activate {} --hook", shell.as_str())),
                "{shell:?}: {hook}"
            );
            assert!(hook.contains("/opt/vael/shims"), "{shell:?}: {hook}");
            let no_shims = render_shell_hook("vget", "_vget", shell, None).unwrap();
            assert!(
                !no_shims.contains("/opt/vael/shims"),
                "{shell:?}: {no_shims}"
            );
        }
        assert!(render_shell_hook("vget", "_vget", ShellKind::Sh, None).is_err());
        assert!(render_shell_hook("vget;rm", "_vget", ShellKind::Bash, None).is_err());
        assert!(render_shell_hook("vget", "_vget$(", ShellKind::Bash, None).is_err());
    }

    #[test]
    fn target_windows_path_uses_semicolon() {
        let state = HookStateVars::vget();
        let host = BTreeMap::from([("Path".to_owned(), "C:\\Windows".to_owned())]);
        let resolved = ResolvedEnv {
            path_entries: vec![PathBuf::from("C:\\tools\\bin")],
            ..Default::default()
        };
        let target = TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap();
        assert_eq!(target.os, TargetOs::Windows);
        let diff =
            compute_shell_activation_diff(&host, Some(&resolved), TargetOs::Windows, &state, false)
                .unwrap();
        let rendered = diff.render(ShellKind::PowerShell);
        assert!(
            rendered.contains("$env:Path = 'C:\\tools\\bin;C:\\Windows'"),
            "{rendered}"
        );
    }

    #[test]
    fn path_restoration_preserves_empty_and_duplicate_segments() {
        let state = HookStateVars::vget();
        let resolved = resolved_project(&["/x"], &[]);

        // Empty segments are preserved through enter and leave.
        let host = BTreeMap::from([("PATH".to_owned(), "/usr/bin::/bin:".to_owned())]);
        let mut shell = host.clone();
        let enter =
            compute_shell_activation_diff(&shell, Some(&resolved), TargetOs::Linux, &state, false)
                .unwrap();
        apply_diff(&mut shell, &enter);
        assert_eq!(
            shell.get("PATH").map(String::as_str),
            Some("/x:/usr/bin::/bin:")
        );
        let leave =
            compute_shell_activation_diff(&shell, None, TargetOs::Linux, &state, false).unwrap();
        apply_diff(&mut shell, &leave);
        assert_eq!(shell, host);

        // Pre-existing duplicate occurrences of the inserted path are preserved.
        let host_dup = BTreeMap::from([("PATH".to_owned(), "/x:/usr/bin:/x".to_owned())]);
        let mut shell_dup = host_dup.clone();
        let enter = compute_shell_activation_diff(
            &shell_dup,
            Some(&resolved),
            TargetOs::Linux,
            &state,
            false,
        )
        .unwrap();
        apply_diff(&mut shell_dup, &enter);
        assert_eq!(
            shell_dup.get("PATH").map(String::as_str),
            Some("/x:/x:/usr/bin:/x")
        );
        let leave = compute_shell_activation_diff(&shell_dup, None, TargetOs::Linux, &state, false)
            .unwrap();
        apply_diff(&mut shell_dup, &leave);
        assert_eq!(shell_dup, host_dup);

        // Removing a tracked path that is not present leaves PATH untouched.
        let mut absent = BTreeMap::from([
            ("PATH".to_owned(), "/usr/bin::/bin:".to_owned()),
            (state.prev_tool_paths.clone(), "/x".to_owned()),
        ]);
        let diff =
            compute_shell_activation_diff(&absent, None, TargetOs::Linux, &state, true).unwrap();
        assert!(diff.ops().iter().all(|op| match op {
            ShellEnvOp::Set { key, .. } | ShellEnvOp::Unset { key } => {
                !key.eq_ignore_ascii_case("PATH")
            }
        }));
        apply_diff(&mut absent, &diff);
        assert_eq!(
            absent.get("PATH").map(String::as_str),
            Some("/usr/bin::/bin:")
        );
        assert!(!absent.contains_key(&state.prev_tool_paths));

        // An unset host PATH is restored by unsetting PATH on leave.
        let mut unset_host = BTreeMap::new();
        let enter = compute_shell_activation_diff(
            &unset_host,
            Some(&resolved),
            TargetOs::Linux,
            &state,
            false,
        )
        .unwrap();
        apply_diff(&mut unset_host, &enter);
        assert_eq!(unset_host.get("PATH").map(String::as_str), Some("/x"));
        let leave =
            compute_shell_activation_diff(&unset_host, None, TargetOs::Linux, &state, false)
                .unwrap();
        apply_diff(&mut unset_host, &leave);
        assert!(!unset_host.contains_key("PATH"));
    }

    #[test]
    fn renders_nushell_structured_json_delta() {
        let mut diff = ShellEnvDiff::new();
        diff.set("PATH", "/x:/usr/bin::/bin").unwrap();
        diff.set("MARKER", "value").unwrap();
        diff.unset("OLD_VAR").unwrap();
        let rendered = diff.to_nushell_json(TargetOs::Linux).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(
            parsed["set"]["PATH"],
            serde_json::json!(["/x", "/usr/bin", "", "/bin"])
        );
        assert_eq!(parsed["set"]["MARKER"], "value");
        assert_eq!(parsed["unset"], serde_json::json!(["OLD_VAR"]));

        let empty: serde_json::Value = serde_json::from_str(
            &ShellEnvDiff::new()
                .to_nushell_json(TargetOs::Linux)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(empty["set"], serde_json::json!({}));
        assert_eq!(empty["unset"], serde_json::json!([]));

        let mut windows = ShellEnvDiff::new();
        windows.set("Path", "C:\\A;;C:\\B").unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&windows.to_nushell_json(TargetOs::Windows).unwrap()).unwrap();
        assert_eq!(
            parsed["set"]["PATH"],
            serde_json::json!(["C:\\A", "", "C:\\B"])
        );
    }

    #[test]
    fn hooks_are_idempotent_and_deduplicate_shims() {
        let shims = Path::new("/opt/vael/shims");
        for shell in [ShellKind::Bash, ShellKind::Zsh] {
            let hook = render_shell_hook("vget", "_vget", shell, Some(shims)).unwrap();
            assert!(
                hook.contains("__vget_shims='/opt/vael/shims'"),
                "{shell:?}: {hook}"
            );
            assert!(
                hook.contains(
                    "case \":${PATH:-}:\" in *\":${__vget_shims}:\"*) ;; *) export PATH=\"${__vget_shims}${PATH:+:$PATH}\" ;; esac"
                ),
                "{shell:?}: {hook}"
            );
            assert!(hook.contains("unset __vget_shims"), "{shell:?}: {hook}");
        }

        let fish = render_shell_hook("vget", "_vget", ShellKind::Fish, Some(shims)).unwrap();
        assert!(
            fish.contains(
                "if not contains -- '/opt/vael/shims' $PATH; set -gx PATH '/opt/vael/shims' $PATH; end"
            ),
            "{fish}"
        );

        let powershell =
            render_shell_hook("vget", "_vget", ShellKind::PowerShell, Some(shims)).unwrap();
        assert!(
            powershell.contains(
                "if (-not (Get-Variable -Scope Global -Name _vget_original_prompt -ErrorAction SilentlyContinue)) {\n    $global:_vget_original_prompt = $function:prompt\n}"
            ),
            "{powershell}"
        );
        assert!(
            powershell.contains(
                "$__shims = '/opt/vael/shims'; if (-not (($env:PATH -split [IO.Path]::PathSeparator) -contains $__shims))"
            ),
            "{powershell}"
        );

        let nushell = render_shell_hook("vget", "_vget", ShellKind::Nushell, Some(shims)).unwrap();
        assert!(
            nushell.contains(
                "let __shims = \"/opt/vael/shims\"; if not ($__shims in $env.PATH) { $env.PATH = ($env.PATH | prepend $__shims) }"
            ),
            "{nushell}"
        );
        assert!(nushell.contains("def --env _vget_hook []"), "{nushell}");
        assert!(nushell.contains("load-env $delta.set"), "{nushell}");
        assert!(
            nushell.contains("for k in $delta.unset { hide-env -i $k }"),
            "{nushell}"
        );
        assert!(nushell.contains("__VGET_HOOK_REGISTERED"), "{nushell}");
        assert!(nushell.ends_with("_vget_hook\n"), "{nushell}");
    }

    #[cfg(unix)]
    #[test]
    fn bash_hook_shims_apply_once_across_repeated_sourcing() {
        use std::process::Command;

        let Ok(probe) = Command::new("bash").arg("-c").arg("exit 0").output() else {
            return;
        };
        if !probe.status.success() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let shims = dir.path().join("shims dir");
        std::fs::create_dir_all(&shims).unwrap();
        let hook = render_shell_hook("true", "_vget", ShellKind::Bash, Some(&shims)).unwrap();
        let hook_path = dir.path().join("hook.sh");
        std::fs::write(&hook_path, &hook).unwrap();
        let script = format!(
            "export PATH='/usr/bin:/bin'\n. '{hook}'\n. '{hook}'\nprintf '%s\\n' \"$PATH\"\nprintf '%s\\n' \"$PROMPT_COMMAND\"\n",
            hook = hook_path.display()
        );
        let output = Command::new("bash").arg("-c").arg(script).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut lines = stdout.lines();
        assert_eq!(
            lines.next().unwrap(),
            format!("{}:/usr/bin:/bin", shims.display())
        );
        let prompt_command = lines.next().unwrap();
        assert_eq!(
            prompt_command.matches("_vget_hook").count(),
            1,
            "{prompt_command}"
        );
    }
}
