//! Managed environment resolution and diff-only activation for Vaelget embedders.
//!
//! This crate is the thin embedder surface extracted from
//! `vaelget-installer`: it resolves [`ResolvedEnv`] values from a package
//! [`InstallJournal`](vaelget_core::InstallJournal) and the shared project
//! store, reading managed environment fragments through symlink-confined
//! filesystem helpers. It deliberately has no archive, network, script, or
//! database dependencies, so directory-switching hooks and other embedders
//! can depend on it without compiling the full installer.
//!
//! ```
//! use std::collections::BTreeMap;
//! use vaelget_core::{EnvVarOp, TargetOs};
//! use vaelget_env::{ResolvedEnv, ResolvedEnvOp};
//!
//! let resolved = ResolvedEnv {
//!     env_ops: vec![ResolvedEnvOp {
//!         key: "PLUGIN_PATH".into(),
//!         op: EnvVarOp::PrependPath,
//!         value: "/opt/plugin".into(),
//!         source_package: None,
//!     }],
//!     ..Default::default()
//! };
//! let base = BTreeMap::from([("PLUGIN_PATH".into(), "/usr/lib/plugin".into())]);
//! let delta = resolved.apply_to_env(&base, TargetOs::Linux);
//! assert_eq!(delta.get("PLUGIN_PATH").map(String::as_str), Some("/opt/plugin:/usr/lib/plugin"));
//! ```
#![forbid(unsafe_code)]

/// Managed environment resolution and diff-only activation.
pub mod env;
/// Minimal confined-filesystem and symlink-safety helpers used by env resolution.
pub mod fs;
/// Project environment path resolution in the shared Vaelget store.
pub mod paths;
/// Reusable shell activation diff computation and hook rendering.
pub mod shell;

pub use env::{
    MAX_MANAGED_ENV_FILE_BYTES, ManagedEnvRecord, ResolvedEnv, ResolvedEnvOp, join_target_os_path,
    resolve_project_env, resolve_project_env_with_env, resolve_scope_env,
    resolve_scope_env_with_env, resolve_system_root,
};
pub use fs::{
    ensure_removable_permissions, is_symlink_or_reparse, list_dir_filenames_confined,
    list_dir_filenames_confined_from_anchor, open_regular_nofollow, read_regular_file_confined,
    read_regular_file_confined_from_anchor, remove_regular_file_confined_from_anchor,
    verify_no_symlinks_from_anchor, verify_no_symlinks_path,
};
#[cfg(unix)]
pub use fs::{normalize_unix_system_root, open_directory_nofollow};
pub use paths::{ProjectEnvPaths, resolve_project_env_paths};
pub use shell::{
    HookStateVars, ShellEnvDiff, ShellEnvOp, ShellKind, compute_shell_activation_diff,
    is_allowed_hook_env_key, render_shell_hook,
};
