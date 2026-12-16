//! Cross-platform managed environment resolution and activation helpers.
//!
//! Reads package-managed `.json`, `.env`, and legacy `.sh`/`.ps1` environment
//! fragments using symlink-confined reads, expands dynamic OS-root, host env-var,
//! and project-directory references, and computes reversible environment diffs.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    CoreError, EnvVarOp, InstallJournal, InstallScope, Outcome, PackageId, SafeRoot, TargetOs,
    validate_env_key, validate_env_root_var_name, validate_relative_path,
};

use crate::fs::{list_dir_filenames_confined_from_anchor, read_regular_file_confined_from_anchor};
use crate::paths::resolve_project_env_paths;

/// Maximum size in bytes allowed for a single managed environment fragment file.
pub const MAX_MANAGED_ENV_FILE_BYTES: usize = 1_048_576;

/// Serialized record inside `vaelget-<pkg>.json` environment metadata files.
///
/// Backwards-compatible with existing `{"path": "..."}` and
/// `{"key": "...", "value": "..."}` entries.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManagedEnvRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// PATH-style entry value, when this record adds a directory.
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Environment variable name, when this record sets a variable.
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Literal value assigned to `key`.
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    /// Resolves the value relative to the OS filesystem root.
    pub root_system: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Resolves the value relative to the named host environment variable.
    pub root_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Safe relative path appended to the resolved root.
    pub rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "is_default_env_op")]
    /// Operation applied to the target environment.
    pub op: EnvVarOp,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_default_env_op(op: &EnvVarOp) -> bool {
    matches!(op, EnvVarOp::Set)
}

/// A single resolved environment variable operation emitted by a managed package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedEnvOp {
    /// Validated environment variable name.
    pub key: String,
    /// How this operation modifies the target environment.
    #[serde(default)]
    pub op: EnvVarOp,
    /// Resolved string value to apply.
    pub value: String,
    /// Package identifier from `vaelget-<pkg>.*`, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_package: Option<String>,
}

/// Resolved `PATH` additions and environment variable operations for a scope or project.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedEnv {
    /// Ordered directory entries to prepend to `PATH` (highest priority first).
    pub path_entries: Vec<PathBuf>,
    /// Ordered environment variable operations with operator and package provenance.
    pub env_ops: Vec<ResolvedEnvOp>,
    /// Folded flat environment map computed from `env_ops` for backwards compatibility.
    pub env: BTreeMap<String, String>,
}

impl ResolvedEnv {
    /// Applies `self.env_ops` and `self.path_entries` onto `base_env` for `target_os`,
    /// returning **only** the keys modified or added relative to `base_env`.
    ///
    /// Unlike [`Self::env`], which is folded starting from an empty environment,
    /// `apply_to_env` evaluates [`EnvVarOp::Default`], [`EnvVarOp::PrependPath`],
    /// and [`EnvVarOp::AppendPath`] against `base_env` (matching keys
    /// case-insensitively on [`TargetOs::Windows`]) and suppresses entries whose
    /// resulting value already equals `base_env`. Callers such as directory-switching
    /// hooks can snapshot `base_env.get(&key)` for every key in the returned map and
    /// restore or unset them on exit.
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use vaelget_core::{EnvVarOp, TargetOs};
    /// use vaelget_env::{ResolvedEnv, ResolvedEnvOp};
    ///
    /// let resolved = ResolvedEnv {
    ///     env_ops: vec![ResolvedEnvOp {
    ///         key: "PLUGIN_PATH".into(),
    ///         op: EnvVarOp::PrependPath,
    ///         value: "/opt/plugin".into(),
    ///         source_package: None,
    ///     }],
    ///     ..Default::default()
    /// };
    /// let base = BTreeMap::from([("PLUGIN_PATH".into(), "/usr/lib/plugin".into())]);
    /// let delta = resolved.apply_to_env(&base, TargetOs::Linux);
    /// assert_eq!(delta.get("PLUGIN_PATH").map(String::as_str), Some("/opt/plugin:/usr/lib/plugin"));
    /// ```
    pub fn apply_to_env(
        &self,
        base_env: &BTreeMap<String, String>,
        target_os: TargetOs,
    ) -> BTreeMap<String, String> {
        let mut overrides: BTreeMap<String, String> = BTreeMap::new();

        for op in &self.env_ops {
            let target_key = resolve_target_key(&op.key, &overrides, base_env, target_os);
            let current = current_value(&target_key, &overrides, base_env);
            if let Some(next) = apply_env_op(current, op.op, &op.value, target_os) {
                overrides.insert(target_key, next);
            }
        }

        if !self.path_entries.is_empty() {
            let path_key = resolve_target_key("PATH", &overrides, base_env, target_os);
            let current = current_value(&path_key, &overrides, base_env);
            let next_path = prepend_path_entries(current, &self.path_entries, target_os);
            if let Some(next) = next_path {
                overrides.insert(path_key, next);
            }
        }

        overrides.retain(|k, v| base_env.get(k) != Some(v));
        overrides
    }
}

/// Resolves the active managed environment for [`InstallScope::Project`] using the
/// current process environment.
///
/// Convenience wrapper around [`resolve_project_env_with_env`] reading
/// `std::env::vars()`. Returns errors on tampered/blocked keys, control
/// characters, malformed `.json` metadata, or symlinks/reparse points under the
/// trusted project store anchor. Entries referencing `{{project_dir}}` are
/// omitted when `project_root` is `None`, and `${ENV_VAR}` path-root entries are
/// omitted when the referenced variable is unset or whitespace-only.
pub fn resolve_project_env<J: InstallJournal>(
    journal: &J,
    os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
) -> Outcome<ResolvedEnv> {
    let base_env: BTreeMap<String, String> = std::env::vars().collect();
    resolve_project_env_with_env(journal, os, bases, sandbox_root, project_root, &base_env)
}

/// Resolves the active managed environment for [`InstallScope::Project`] against an
/// explicit `base_env` map (for deterministic testing and cross-platform simulation).
///
/// See [`resolve_scope_env_with_env`] for absence semantics, ordering guarantees,
/// and fail-closed validation behavior.
pub fn resolve_project_env_with_env<J: InstallJournal>(
    journal: &J,
    os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
    base_env: &BTreeMap<String, String>,
) -> Outcome<ResolvedEnv> {
    resolve_scope_env_with_env(
        InstallScope::Project,
        Some(journal),
        os,
        bases,
        sandbox_root,
        project_root,
        base_env,
    )
}

/// Resolves the active managed environment for `scope` using the current process environment.
///
/// Convenience wrapper around [`resolve_scope_env_with_env`] reading
/// `std::env::vars()`. Passing `journal: None` is valid for [`InstallScope::User`]
/// and [`InstallScope::Global`], and returns an empty [`ResolvedEnv`] for
/// [`InstallScope::Project`].
///
/// ```no_run
/// use vaelget_config::PlatformEnvBases;
/// use vaelget_core::{InstallScope, TargetOs};
/// use vaelget_env::resolve_scope_env;
///
/// let bases = PlatformEnvBases::from_env();
/// let resolved = resolve_scope_env(InstallScope::User, None, TargetOs::Linux, &bases, None, None)?;
/// # Ok::<(), vaelget_core::CoreError>(())
/// ```
pub fn resolve_scope_env(
    scope: InstallScope,
    journal: Option<&dyn InstallJournal>,
    os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
) -> Outcome<ResolvedEnv> {
    let base_env: BTreeMap<String, String> = std::env::vars().collect();
    resolve_scope_env_with_env(
        scope,
        journal,
        os,
        bases,
        sandbox_root,
        project_root,
        &base_env,
    )
}

/// Resolves the active managed environment for `scope` against an explicit `base_env` map.
///
/// - **Absence semantics:** In [`InstallScope::Project`], `journal: None` returns
///   `Ok(ResolvedEnv::default())`. Entries using `{{project_dir}}` are omitted
///   outside `Project` scope or when `project_root` is `None`. Entries using
///   `${ENV_VAR}` roots are omitted when the variable is unset or whitespace-only
///   in `base_env`.
/// - **Failure modes:** Fails closed on symlinks or Windows reparse points under
///   the scope anchor, tampered or blocked keys (`BLOCKED_ENV_KEYS`), control
///   characters, empty values on `PrependPath`/`AppendPath`, or malformed `.json`
///   metadata. Legacy `.env`/`.sh`/`.ps1` files skip blocked/invalid keys.
/// - **Ordering & folding:** `path_entries` places highest-priority directories
///   first; `env_ops` preserves sorted file and record order; `ResolvedEnv::env`
///   folds `env_ops` from an empty environment (use [`ResolvedEnv::apply_to_env`]
///   to apply against an existing host environment).
pub fn resolve_scope_env_with_env(
    scope: InstallScope,
    journal: Option<&dyn InstallJournal>,
    os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
    base_env: &BTreeMap<String, String>,
) -> Outcome<ResolvedEnv> {
    let (mut entries, env_roots, project_anchor) = if scope == InstallScope::Project {
        let Some(j) = journal else {
            return Ok(ResolvedEnv::default());
        };
        let resolved = resolve_project_env_paths(j, os, bases, sandbox_root, project_root)?;
        let anchor = match sandbox_root {
            Some(root) => root.to_path_buf(),
            None => PlatformRoots::vael_data_home(os, bases, None)?,
        };
        (
            dedup_paths_preserve_first(resolved.bin_dirs),
            resolved.env_dirs,
            Some(anchor),
        )
    } else {
        let roots = PlatformRoots::resolve_with_project(
            scope,
            os,
            bases,
            &PackageId::new("neotales/vget")?,
            sandbox_root,
            project_root,
        )?;
        let bin = roots.get(SafeRoot::Bin).to_path_buf();
        let shims =
            PlatformRoots::shims_dir_with_project(scope, os, bases, sandbox_root, project_root)?;
        let mut initial = vec![bin];
        if shims.is_dir() {
            initial.insert(0, shims);
        }
        let env_root = roots.get(SafeRoot::Env).to_path_buf();
        (dedup_paths_preserve_first(initial), vec![env_root], None)
    };

    let mut env_ops = Vec::new();
    for env_root in env_roots {
        let anchor = match (&project_anchor, sandbox_root) {
            (Some(anchor), _) => anchor.clone(),
            (None, Some(root)) => root.to_path_buf(),
            (None, None) => env_root.clone(),
        };
        let Some(mut filenames) = list_dir_filenames_confined_from_anchor(&anchor, &env_root)?
        else {
            continue;
        };
        filenames.sort();
        let filename_set: BTreeSet<&str> = filenames.iter().map(String::as_str).collect();

        for filename in &filenames {
            let path = Path::new(filename);
            let extension = path.extension().and_then(|ext| ext.to_str());
            let source_package = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| stem.strip_prefix("vaelget-"))
                .filter(|pkg| !pkg.is_empty())
                .map(str::to_owned);

            let read_confined = |name: &str| -> Outcome<Option<Vec<u8>>> {
                read_regular_file_confined_from_anchor(
                    &anchor,
                    &env_root,
                    name,
                    MAX_MANAGED_ENV_FILE_BYTES,
                )
            };

            if extension == Some("json") {
                let Some(content) = read_confined(filename)? else {
                    continue;
                };
                let records: Vec<ManagedEnvRecord> =
                    serde_json::from_slice(&content).map_err(|e| {
                        CoreError::Installer(format!("invalid managed environment: {e}"))
                    })?;
                for rec in records {
                    process_json_record(
                        rec,
                        scope,
                        os,
                        project_root,
                        base_env,
                        source_package.as_deref(),
                        &mut entries,
                        &mut env_ops,
                    )?;
                }
            } else if extension == Some("env") {
                let Some(content) = read_confined(filename)? else {
                    continue;
                };
                let content = String::from_utf8(content).map_err(|e| {
                    CoreError::Installer(format!(
                        "invalid managed environment file {filename}: {e}"
                    ))
                })?;
                for line in content.lines() {
                    if let Some((key, value)) = line.split_once('=')
                        && validate_env_key(key).is_ok()
                        && !has_control_chars(value)
                    {
                        env_ops.push(ResolvedEnvOp {
                            key: key.to_owned(),
                            op: EnvVarOp::Set,
                            value: value.to_owned(),
                            source_package: source_package.clone(),
                        });
                    }
                }
            } else if matches!(extension, Some("sh" | "ps1")) && source_package.is_some() {
                let companion = path.with_extension("json");
                let companion = companion.to_string_lossy().into_owned();
                if !filename_set.contains(companion.as_str()) {
                    let Some(content) = read_confined(filename)? else {
                        continue;
                    };
                    let content = String::from_utf8(content).map_err(|e| {
                        CoreError::Installer(format!(
                            "invalid managed environment file {filename}: {e}"
                        ))
                    })?;
                    for line in content.lines() {
                        let parsed = match extension {
                            Some("sh") => parse_legacy_posix_env_line(line),
                            Some("ps1") => parse_legacy_powershell_env_line(line),
                            _ => None,
                        };
                        let Some((key, value, is_path)) = parsed else {
                            continue;
                        };
                        if has_control_chars(&value) {
                            continue;
                        }
                        if is_path {
                            if !value.is_empty() {
                                push_front_unique_path(&mut entries, PathBuf::from(value));
                            }
                        } else if validate_env_key(&key).is_ok() {
                            env_ops.push(ResolvedEnvOp {
                                key,
                                op: EnvVarOp::Set,
                                value,
                                source_package: source_package.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    let env = fold_env_ops(&env_ops, os);
    Ok(ResolvedEnv {
        path_entries: entries,
        env_ops,
        env,
    })
}

/// Joins `rel` (if present, validated as a safe forward-slash relative path) onto `base`
/// using `target_os` path separators while preserving OS filesystem roots.
pub fn join_target_os_path(base: &str, rel: Option<&str>, target_os: TargetOs) -> Outcome<String> {
    if has_control_chars(base) {
        return Err(CoreError::Installer(
            "environment path base contains control characters".to_owned(),
        ));
    }
    if let Some(rel_raw) = rel {
        validate_relative_path(rel_raw)?;
    }

    if target_os == TargetOs::Windows {
        let normalized = base.replace('/', "\\");
        let trimmed = normalized.trim_end_matches('\\');
        let norm_base = if trimmed.is_empty() && normalized.starts_with('\\') {
            "\\".to_owned()
        } else {
            let bytes = trimmed.as_bytes();
            if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                format!("{trimmed}\\")
            } else {
                trimmed.to_owned()
            }
        };
        match rel {
            None => Ok(norm_base),
            Some(rel_raw) => {
                let joined_rel = rel_raw.split('/').collect::<Vec<_>>().join("\\");
                if norm_base.is_empty() {
                    Ok(joined_rel)
                } else if norm_base.ends_with('\\') {
                    Ok(format!("{norm_base}{joined_rel}"))
                } else {
                    Ok(format!("{norm_base}\\{joined_rel}"))
                }
            }
        }
    } else {
        let trimmed = base.trim_end_matches('/');
        let norm_base = if trimmed.is_empty() && base.starts_with('/') {
            "/".to_owned()
        } else {
            trimmed.to_owned()
        };
        match rel {
            None => Ok(norm_base),
            Some(rel_raw) => {
                if norm_base.is_empty() {
                    Ok(rel_raw.to_owned())
                } else if norm_base == "/" {
                    Ok(format!("/{rel_raw}"))
                } else {
                    Ok(format!("{norm_base}/{rel_raw}"))
                }
            }
        }
    }
}

/// Resolves the primary OS filesystem root for `target_os` from `base_env`.
pub fn resolve_system_root(base_env: &BTreeMap<String, String>, target_os: TargetOs) -> String {
    if target_os != TargetOs::Windows {
        return "/".to_owned();
    }
    if let Some((_, val)) = base_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("SystemDrive"))
    {
        let trimmed = val.trim_end_matches(['\\', '/']);
        let bytes = trimmed.as_bytes();
        if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
        }
    }
    "C:\\".to_owned()
}

#[allow(clippy::too_many_arguments)]
fn process_json_record(
    rec: ManagedEnvRecord,
    scope: InstallScope,
    os: TargetOs,
    project_root: Option<&Path>,
    base_env: &BTreeMap<String, String>,
    source_package: Option<&str>,
    entries: &mut Vec<PathBuf>,
    env_ops: &mut Vec<ResolvedEnvOp>,
) -> Outcome<()> {
    if let Some(path) = rec.path {
        if rec.key.is_some()
            || rec.value.is_some()
            || rec.root_system
            || rec.root_env.is_some()
            || rec.rel_path.is_some()
        {
            return Err(CoreError::Installer(
                "invalid managed environment record: path entry cannot combine key/value/root"
                    .to_owned(),
            ));
        }
        if path.is_empty() || has_control_chars(&path) {
            return Err(CoreError::Installer(
                "managed PATH entry contains invalid or control characters".to_owned(),
            ));
        }
        push_front_unique_path(entries, PathBuf::from(path));
        return Ok(());
    }

    let Some(key) = rec.key else {
        return Err(CoreError::Installer(
            "invalid managed environment record: missing path or key".to_owned(),
        ));
    };
    validate_env_key(&key).map_err(|e| {
        CoreError::Installer(format!("forbidden or invalid managed env key {key:?}: {e}"))
    })?;

    let mode_count = usize::from(rec.value.is_some())
        + usize::from(rec.root_system)
        + usize::from(rec.root_env.is_some());
    if mode_count != 1 {
        return Err(CoreError::Installer(format!(
            "invalid managed environment record for {key}: expected exactly one of value, root_system, or root_env"
        )));
    }
    if rec.value.is_some() && rec.rel_path.is_some() {
        return Err(CoreError::Installer(format!(
            "invalid managed environment record for {key}: value cannot combine with rel_path"
        )));
    }

    let resolved_value = if rec.root_system {
        let sys_root = resolve_system_root(base_env, os);
        join_target_os_path(&sys_root, rec.rel_path.as_deref(), os)?
    } else if let Some(var_name) = rec.root_env.as_deref() {
        validate_env_root_var_name(var_name)
            .map_err(|e| CoreError::Installer(format!("invalid env root var {var_name:?}: {e}")))?;
        let base_val = lookup_env_value(base_env, var_name, os);
        let Some(base_val) = base_val.filter(|v| !v.trim().is_empty()) else {
            return Ok(());
        };
        if has_control_chars(base_val) {
            return Err(CoreError::Installer(format!(
                "environment root variable {var_name:?} contains control characters"
            )));
        }
        join_target_os_path(base_val, rec.rel_path.as_deref(), os)?
    } else {
        let raw = rec.value.as_deref().expect("validated single mode");
        if has_control_chars(raw) {
            return Err(CoreError::Installer(format!(
                "managed environment value for {key} contains control characters"
            )));
        }
        if raw.contains("{{project_dir}}") {
            if scope == InstallScope::Project
                && let Some(proj) = project_root
            {
                let proj_str = proj.to_string_lossy();
                if has_control_chars(&proj_str) {
                    return Err(CoreError::Installer(
                        "project_root contains control characters".to_owned(),
                    ));
                }
                raw.replace("{{project_dir}}", &proj_str)
            } else {
                return Ok(());
            }
        } else {
            raw.to_owned()
        }
    };

    if matches!(rec.op, EnvVarOp::PrependPath | EnvVarOp::AppendPath)
        && resolved_value.trim().is_empty()
    {
        return Err(CoreError::Installer(format!(
            "managed environment entry for {key} with {:?} must not have an empty value",
            rec.op
        )));
    }

    env_ops.push(ResolvedEnvOp {
        key,
        op: rec.op,
        value: resolved_value,
        source_package: source_package.map(str::to_owned),
    });
    Ok(())
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || c.is_control())
}

fn lookup_env_value<'a>(
    env: &'a BTreeMap<String, String>,
    key: &str,
    target_os: TargetOs,
) -> Option<&'a str> {
    if target_os == TargetOs::Windows {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    } else {
        env.get(key).map(String::as_str)
    }
}

fn resolve_target_key(
    key: &str,
    overrides: &BTreeMap<String, String>,
    base_env: &BTreeMap<String, String>,
    target_os: TargetOs,
) -> String {
    if target_os == TargetOs::Windows {
        if let Some((existing, _)) = overrides.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            return existing.clone();
        }
        if let Some((existing, _)) = base_env.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            return existing.clone();
        }
    }
    key.to_owned()
}

fn current_value<'a>(
    key: &str,
    overrides: &'a BTreeMap<String, String>,
    base_env: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    overrides
        .get(key)
        .map(String::as_str)
        .or_else(|| base_env.get(key).map(String::as_str))
}

fn path_separator(target_os: TargetOs) -> char {
    if target_os == TargetOs::Windows {
        ';'
    } else {
        ':'
    }
}

fn apply_env_op(
    current: Option<&str>,
    op: EnvVarOp,
    value: &str,
    target_os: TargetOs,
) -> Option<String> {
    let sep = path_separator(target_os);
    match op {
        EnvVarOp::Set => Some(value.to_owned()),
        EnvVarOp::Default => {
            if current.is_none_or(str::is_empty) {
                Some(value.to_owned())
            } else {
                None
            }
        }
        EnvVarOp::PrependPath => {
            if value.trim().is_empty() {
                return None;
            }
            let mut parts: Vec<&str> = Vec::new();
            parts.push(value);
            if let Some(existing) = current {
                for seg in existing.split(sep).filter(|s| !s.is_empty()) {
                    if seg != value {
                        parts.push(seg);
                    }
                }
            }
            Some(parts.join(&sep.to_string()))
        }
        EnvVarOp::AppendPath => {
            if value.trim().is_empty() {
                return None;
            }
            let mut parts: Vec<&str> = Vec::new();
            if let Some(existing) = current {
                for seg in existing.split(sep).filter(|s| !s.is_empty()) {
                    if seg != value {
                        parts.push(seg);
                    }
                }
            }
            parts.push(value);
            Some(parts.join(&sep.to_string()))
        }
    }
}

fn prepend_path_entries(
    current: Option<&str>,
    path_entries: &[PathBuf],
    target_os: TargetOs,
) -> Option<String> {
    let sep = path_separator(target_os);
    let mut parts: Vec<String> = Vec::new();
    for entry in path_entries {
        let s = entry.to_string_lossy();
        if !s.is_empty() && !parts.iter().any(|existing| existing == s.as_ref()) {
            parts.push(s.into_owned());
        }
    }
    if parts.is_empty() {
        return None;
    }
    if let Some(existing) = current {
        for seg in existing.split(sep).filter(|s| !s.is_empty()) {
            if !parts.iter().any(|existing| existing == seg) {
                parts.push(seg.to_owned());
            }
        }
    }
    Some(parts.join(&sep.to_string()))
}

fn fold_env_ops(env_ops: &[ResolvedEnvOp], target_os: TargetOs) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for op in env_ops {
        let current = out.get(&op.key).map(String::as_str);
        if let Some(next) = apply_env_op(current, op.op, &op.value, target_os) {
            out.insert(op.key.clone(), next);
        }
    }
    out
}

fn dedup_paths_preserve_first(entries: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    out
}

fn push_front_unique_path(entries: &mut Vec<PathBuf>, path: PathBuf) {
    entries.retain(|existing| existing != &path);
    entries.insert(0, path);
}

fn parse_legacy_posix_env_line(line: &str) -> Option<(String, String, bool)> {
    if let Some(value) = line
        .strip_prefix("export PATH=")
        .and_then(|value| value.strip_suffix(":\"$PATH\""))
        .and_then(parse_posix_single_quoted)
    {
        return Some((String::new(), value, true));
    }
    let assignment = line.strip_prefix("export ")?;
    let (key, value) = assignment.split_once('=')?;
    let value = parse_posix_single_quoted(value)?;
    Some((key.to_owned(), value, false))
}

fn parse_posix_single_quoted(raw: &str) -> Option<String> {
    let mut chars = raw.strip_prefix('\'')?.chars().peekable();
    let mut value = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.next_if_eq(&'\\').is_some() {
                if chars.next()? != '\'' || chars.next()? != '\'' {
                    return None;
                }
                value.push('\'');
            } else {
                return chars.next().is_none().then_some(value);
            }
        } else {
            value.push(ch);
        }
    }
    None
}

fn parse_legacy_powershell_env_line(line: &str) -> Option<(String, String, bool)> {
    if let Some(value) = line
        .strip_prefix("$env:PATH = '")
        .and_then(|value| value.strip_suffix(";' + $env:PATH"))
    {
        return Some((String::new(), parse_powershell_single_quoted(value)?, true));
    }
    let assignment = line.strip_prefix("$env:")?;
    let (key, value) = assignment.split_once(" = '")?;
    let value = value.strip_suffix('\'')?;
    Some((
        key.to_owned(),
        parse_powershell_single_quoted(value)?,
        false,
    ))
}

fn is_ps_single_quote(ch: char) -> bool {
    matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
}

fn parse_powershell_single_quoted(raw: &str) -> Option<String> {
    let mut chars = raw.chars().peekable();
    let mut value = String::new();
    while let Some(ch) = chars.next() {
        if is_ps_single_quote(ch) {
            if chars.next_if(|next| *next == ch).is_some() {
                value.push(ch);
            } else {
                return None;
            }
        } else {
            value.push(ch);
        }
    }
    Some(value)
}
