//! Integration tests for `vaelget-env` resolution, expansion, and activation.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use tempfile::tempdir;
use vaelget_config::PlatformEnvBases;
use vaelget_core::{
    EnvVarOp, InstallJournal, InstallScope, InstalledVersion, MemoryJournal, TargetOs,
};
use vaelget_env::{
    ResolvedEnv, ResolvedEnvOp, resolve_project_env_with_env, resolve_scope_env_with_env,
};

#[test]
fn apply_to_env_is_diff_only_and_honours_operators() {
    let resolved = ResolvedEnv {
        path_entries: vec![PathBuf::from("/p1/bin")],
        env_ops: vec![
            ResolvedEnvOp {
                key: "SET_VAR".to_owned(),
                op: EnvVarOp::Set,
                value: "new".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "SAME_VAR".to_owned(),
                op: EnvVarOp::Set,
                value: "same".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "KEEP_DEFAULT".to_owned(),
                op: EnvVarOp::Default,
                value: "fallback".to_owned(),
                source_package: None,
            },
            ResolvedEnvOp {
                key: "LIST_PRE".to_owned(),
                op: EnvVarOp::PrependPath,
                value: "/b".to_owned(),
                source_package: None,
            },
        ],
        env: BTreeMap::new(),
    };
    let base = BTreeMap::from([
        ("SET_VAR".to_owned(), "old".to_owned()),
        ("SAME_VAR".to_owned(), "same".to_owned()),
        ("KEEP_DEFAULT".to_owned(), "existing".to_owned()),
        ("LIST_PRE".to_owned(), "/a:/b:/c".to_owned()),
        ("PATH".to_owned(), "/usr/bin".to_owned()),
    ]);
    let diff = resolved.apply_to_env(&base, TargetOs::Linux);
    assert_eq!(diff.get("SET_VAR").map(String::as_str), Some("new"));
    assert!(
        !diff.contains_key("SAME_VAR"),
        "unchanged values are suppressed"
    );
    assert!(!diff.contains_key("KEEP_DEFAULT"));
    assert_eq!(diff.get("LIST_PRE").map(String::as_str), Some("/b:/a:/c"));
    assert_eq!(
        diff.get("PATH").map(String::as_str),
        Some("/p1/bin:/usr/bin")
    );
}

fn project_journal(sandbox: &std::path::Path) -> (MemoryJournal, PathBuf) {
    let ver_dir = sandbox
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("neotales")
        .join("env-tool")
        .join("1.0.0");
    fs::create_dir_all(ver_dir.join("bin")).unwrap();
    fs::create_dir_all(ver_dir.join("env")).unwrap();
    let mut journal = MemoryJournal::default();
    journal
        .record_version(
            &InstalledVersion {
                id: "neotales/env-tool".to_owned(),
                version: "1.0.0".to_owned(),
                scope: InstallScope::Project,
                kind: "package".to_owned(),
                source: "test".to_owned(),
                manifest_sha256: "0".repeat(64),
                install_dir: ver_dir.to_string_lossy().into_owned(),
                bins: vec![],
                active: true,
                installed_at: "0".to_owned(),
            },
            &[],
        )
        .unwrap();
    (journal, ver_dir)
}

#[test]
fn project_env_expands_project_dir_and_env_root() {
    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let (journal, ver_dir) = project_journal(&sandbox);
    fs::write(
        ver_dir.join("env").join("vaelget-env-tool.json"),
        r#"[
            {"key":"PROJECT_CACHE","value":"{{project_dir}}/.cache/env-tool"},
            {"key":"DYNAMIC_ROOT","root_env":"MY_DYNAMIC_ROOT","rel_path":"sub"},
            {"key":"MISSING_ROOT","root_env":"NOT_SET_ANYWHERE","rel_path":"sub"}
        ]"#,
    )
    .unwrap();

    let bases = PlatformEnvBases::default();
    let base_env = BTreeMap::from([("MY_DYNAMIC_ROOT".to_owned(), "/custom/root".to_owned())]);
    let resolved = resolve_project_env_with_env(
        &journal,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        Some(&project),
        &base_env,
    )
    .unwrap();
    assert_eq!(
        resolved.env.get("PROJECT_CACHE").map(String::as_str),
        Some(format!("{}/.cache/env-tool", project.display()).as_str())
    );
    assert_eq!(
        resolved.env.get("DYNAMIC_ROOT").map(String::as_str),
        Some("/custom/root/sub")
    );
    assert!(!resolved.env.contains_key("MISSING_ROOT"));

    // Without a project root, {{project_dir}} entries are cleanly omitted.
    let no_project = resolve_project_env_with_env(
        &journal,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &base_env,
    )
    .unwrap();
    assert!(!no_project.env.contains_key("PROJECT_CACHE"));
    assert!(no_project.env.contains_key("DYNAMIC_ROOT"));
}

#[test]
fn scope_env_rejects_blocked_keys_and_skips_them_in_legacy_files() {
    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let bases = PlatformEnvBases::default();
    let env_dir = sandbox.join("user").join("env.d");
    fs::create_dir_all(&env_dir).unwrap();

    fs::write(
        env_dir.join("vaelget-tampered.json"),
        r#"[{"key":"LD_PRELOAD","value":"/tmp/evil.so"}]"#,
    )
    .unwrap();
    assert!(
        resolve_scope_env_with_env(
            InstallScope::User,
            None,
            TargetOs::Linux,
            &bases,
            Some(&sandbox),
            None,
            &BTreeMap::new(),
        )
        .is_err(),
        "blocked keys in JSON metadata must fail closed"
    );
    fs::remove_file(env_dir.join("vaelget-tampered.json")).unwrap();

    fs::write(
        env_dir.join("vaelget-legacy.env"),
        "NODE_OPTIONS=--require=/evil.js\nSAFE_ENV_VAR=ok\n",
    )
    .unwrap();
    let loaded = resolve_scope_env_with_env(
        InstallScope::User,
        None,
        TargetOs::Linux,
        &bases,
        Some(&sandbox),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(!loaded.env.contains_key("NODE_OPTIONS"));
    assert_eq!(
        loaded.env.get("SAFE_ENV_VAR").map(String::as_str),
        Some("ok")
    );
}

#[cfg(unix)]
#[test]
fn project_env_rejects_symlinked_env_dir() {
    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let (journal, ver_dir) = project_journal(&sandbox);
    fs::remove_dir(ver_dir.join("env")).unwrap();
    std::os::unix::fs::symlink(&outside, ver_dir.join("env")).unwrap();

    let bases = PlatformEnvBases::default();
    assert!(
        resolve_project_env_with_env(
            &journal,
            TargetOs::Linux,
            &bases,
            Some(&sandbox),
            Some(&project),
            &BTreeMap::new(),
        )
        .is_err()
    );
}

#[test]
fn scope_env_without_journal_is_empty_for_project() {
    let tmp = tempdir().unwrap();
    let bases = PlatformEnvBases::default();
    let resolved = resolve_scope_env_with_env(
        InstallScope::Project,
        None,
        TargetOs::Linux,
        &bases,
        Some(tmp.path()),
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(resolved, ResolvedEnv::default());
}
