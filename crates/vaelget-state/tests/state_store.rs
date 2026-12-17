//! Integration tests for `vaelget-state` SQLite persistence.

use tempfile::tempdir;
use vaelget_core::{InstallJournal, InstallScope, PackageId, PackageIdentity, ProviderId};
use vaelget_state::{
    DscRunRecord, DscRunStatus, DscStepRecord, DscStepStatus, InstallBundleCommit,
    InstalledArtifact, InstalledDependency, InstalledPackage, InstalledVersion, Source, StateStore,
    StoredUninstallScript,
};

#[test]
fn dsc_checkpoint_lifecycle_and_atomic_creation() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("dsc.sqlite");
    let mut store = StateStore::open(&db).unwrap();
    let mut run = DscRunRecord {
        run_id: "run1".into(),
        profile_id: "profile".into(),
        profile_sha256: "hash".into(),
        profile_path: Some("profile.toml".into()),
        status: DscRunStatus::Running,
        reboot_policy: "defer".into(),
        reboot_reason: None,
        started_at: "1".into(),
        updated_at: "1".into(),
        boot_id: None,
        resume_scope: None,
        target_triple: "linux-x86_64-gnu".into(),
        profile_section: Some("deploy.packages".into()),
    };
    let mut step = DscStepRecord {
        run_id: run.run_id.clone(),
        seq: 1,
        step_id: "first".into(),
        scope: "user".into(),
        ensure: "present".into(),
        status: DscStepStatus::Pending,
        action: "install".into(),
        detail: None,
        reboot_triggered: false,
        updated_at: "1".into(),
        target_version: Some("1.0.0".into()),
    };
    assert!(
        store
            .create_dsc_run(&run, &[step.clone(), step.clone()])
            .is_err()
    );
    assert!(store.get_dsc_run("run1").unwrap().is_none());
    store.create_dsc_run(&run, &[step.clone()]).unwrap();
    assert_eq!(
        store.get_dsc_run("run1").unwrap(),
        Some((run.clone(), vec![step.clone()]))
    );
    step.status = DscStepStatus::Completed;
    step.reboot_triggered = true;
    step.updated_at = "2".into();
    // Force the second write to fail after the step update.
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER reject_dsc_update BEFORE UPDATE ON dsc_runs \
         BEGIN SELECT RAISE(ABORT, 'test failure'); END;",
    )
    .unwrap();
    let record_boundary = |store: &mut StateStore| {
        store.record_dsc_step_and_run_status(
            "run1",
            &step,
            DscRunStatus::AwaitingReboot,
            Some("restart"),
            Some("boot-1"),
            Some("user"),
        )
    };
    assert!(record_boundary(&mut store).is_err());
    let (unchanged, steps) = store.get_dsc_run("run1").unwrap().unwrap();
    assert_eq!(unchanged, run);
    assert_eq!(steps[0].status, DscStepStatus::Pending);
    conn.execute_batch("DROP TRIGGER reject_dsc_update")
        .unwrap();
    record_boundary(&mut store).unwrap();
    run.status = DscRunStatus::AwaitingReboot;
    run.reboot_reason = Some("restart".into());
    run.updated_at = "2".into();
    run.boot_id = Some("boot-1".into());
    run.resume_scope = Some("user".into());
    assert_eq!(
        store.latest_dsc_run(Some("profile")).unwrap(),
        Some((run.clone(), vec![step.clone()]))
    );
    store
        .update_dsc_run_status("run1", DscRunStatus::Completed, None, "3")
        .unwrap();
    run.status = DscRunStatus::Completed;
    run.reboot_reason = None;
    run.updated_at = "3".into();
    run.boot_id = None;
    run.resume_scope = None;
    let mut second = run.clone();
    second.run_id = "run2".into();
    second.profile_id = "other".into();
    store.create_dsc_run(&second, &[]).unwrap();
    assert_eq!(store.latest_dsc_run(None).unwrap().unwrap().0, second);
    assert_eq!(
        store.latest_dsc_run(Some("profile")).unwrap().unwrap(),
        (run.clone(), vec![step])
    );
    assert!(store.latest_dsc_run(Some("missing")).unwrap().is_none());
    assert_eq!(store.list_dsc_runs().unwrap(), vec![second, run]);
    drop(store);
    assert_eq!(
        StateStore::open(&db)
            .unwrap()
            .list_dsc_runs()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn bundle_is_atomic_and_manifest_is_removed() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("bundle.sqlite");
    let mut store = StateStore::open(&db).unwrap();
    let id = PackageId::new("neotales/app").unwrap();
    let scope = InstallScope::User;
    let mut bundle = InstallBundleCommit {
        package: InstalledPackage {
            id: "neotales/app".into(),
            scope,
            version: "1".into(),
            kind: "package".into(),
            source: "local".into(),
            manifest_sha256: "archive".into(),
            installed_at: "1".into(),
        },
        artifacts: vec![InstalledArtifact {
            seq: 1,
            kind: "file".into(),
            path: "old".into(),
            sha256: None,
            metadata_json: "{}".into(),
        }],
        manifest_toml: Some("old manifest".into()),
        dependencies: vec![InstalledDependency {
            package_id: "neotales/app".into(),
            scope,
            dep_id: "neotales/dep".into(),
            version_req: None,
            optional: false,
        }],
        explicit: false,
        uninstall_script: Some(StoredUninstallScript {
            package_id: "neotales/app".into(),
            scope,
            script_rel_path: "uninstall.js".into(),
            script_sha256: "old".into(),
            script_bytes: vec![1],
            helper_files_json: "{}".into(),
            manifest_toml: "old manifest".into(),
        }),
    };
    store.record_install_bundle(&bundle).unwrap();
    let manifest = store.get_installed_manifest(&id, scope).unwrap().unwrap();
    assert_eq!(manifest.manifest_toml, "old manifest");
    assert_eq!(
        manifest.manifest_sha256,
        vaelget_core::sha256_hex(b"old manifest")
    );
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TRIGGER deny_bundle BEFORE INSERT ON package_uninstall_scripts BEGIN SELECT RAISE(ABORT, 'denied'); END;").unwrap();
    let old = bundle.clone();
    bundle.package.version = "2".into();
    bundle.artifacts[0].path = "new".into();
    bundle.manifest_toml = Some("new manifest".into());
    bundle.dependencies[0].dep_id = "neotales/new-dep".into();
    bundle.explicit = true;
    assert!(store.record_install_bundle(&bundle).is_err());
    assert_eq!(store.get_installed(&id, scope).unwrap(), Some(old.package));
    assert_eq!(store.get_artifacts(&id, scope).unwrap(), old.artifacts);
    assert_eq!(
        store.get_installed_manifest(&id, scope).unwrap(),
        Some(manifest)
    );
    assert_eq!(
        store.get_dependencies(&id, scope).unwrap(),
        old.dependencies
    );
    assert!(!store.is_package_explicit(&id, scope).unwrap());
    assert_eq!(
        store.get_uninstall_script(&id, scope).unwrap(),
        old.uninstall_script
    );
    store.remove_installed(&id, scope).unwrap();
    assert!(store.get_installed_manifest(&id, scope).unwrap().is_none());
}

#[test]
fn v1_to_v5_migrations_then_v6_and_future_schema() {
    let dir = tempdir().unwrap();
    for version in [1, 2, 3, 4, 5, 6, 7] {
        let db = dir.path().join(format!("{version}.sqlite"));
        drop(StateStore::open(&db).unwrap());
        let conn = rusqlite::Connection::open(&db).unwrap();
        // Fresh state is v6. Downgrade the on-disk shape to the target version.
        conn.execute_batch("DELETE FROM schema_migrations;")
            .unwrap();
        if version < 6 {
            conn.execute_batch("DROP TABLE package_pins;").unwrap();
        }
        if version < 5 {
            conn.execute_batch(
                "DROP INDEX idx_dsc_run_steps_run; DROP TABLE dsc_run_steps; DROP TABLE dsc_runs;",
            )
            .unwrap();
        }
        if version < 4 {
            conn.execute_batch("DROP INDEX idx_package_dependencies_dep; DROP TABLE package_dependencies; DROP TABLE package_install_flags; DROP TABLE package_uninstall_scripts; DROP TABLE package_manifests;")
                .unwrap();
        }
        if version < 3 {
            conn.execute_batch("DROP INDEX idx_versioned_artifacts_pkg; DROP TABLE versioned_artifacts; DROP TABLE installed_versions;")
                .unwrap();
        }
        if version < 2 {
            conn.execute_batch("DROP INDEX idx_installed_artifacts_pkg;")
                .unwrap();
            conn.execute_batch(
                "DROP TABLE schema_migrations; CREATE TABLE schema_migrations(version INTEGER NOT NULL PRIMARY KEY CHECK(version=1)); INSERT INTO schema_migrations VALUES(1);",
            )
            .unwrap();
        } else {
            conn.execute("INSERT INTO schema_migrations VALUES(?1)", [version])
                .unwrap();
        }
        drop(conn);
        if version == 7 {
            let err = StateStore::open(&db).err().unwrap().to_string();
            assert!(err.contains("STATE_SCHEMA_FUTURE"), "{err}");
        } else {
            drop(StateStore::open(&db).unwrap());
            let conn = rusqlite::Connection::open(&db).unwrap();
            assert_eq!(
                conn.query_row("SELECT COUNT(*) FROM package_manifests", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
            assert_eq!(
                conn.query_row("SELECT COUNT(*) FROM package_pins", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
            assert_eq!(
                conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                6
            );
            drop(conn);
            drop(StateStore::open(&db).unwrap());
        }
    }
}

#[test]
fn dependency_orphans_and_uninstall_script_cleanup() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::open(dir.path().join("state.sqlite")).unwrap();
    let scope = InstallScope::User;
    let ids: Vec<_> = ["neotales/a", "neotales/b", "neotales/c"]
        .into_iter()
        .map(|s| PackageId::new(s).unwrap())
        .collect();
    for id in &ids {
        store
            .record_install(
                &InstalledPackage {
                    id: id.to_string(),
                    scope,
                    version: "1".into(),
                    kind: "package".into(),
                    source: "local".into(),
                    manifest_sha256: "hash".into(),
                    installed_at: "1".into(),
                },
                &[],
            )
            .unwrap();
    }
    for index in 0..2 {
        store
            .record_dependencies(
                &ids[index],
                scope,
                &[InstalledDependency {
                    package_id: ids[index].to_string(),
                    scope,
                    dep_id: ids[index + 1].to_string(),
                    version_req: Some("^1".into()),
                    optional: false,
                }],
            )
            .unwrap();
        store
            .set_package_explicit(&ids[index + 1], scope, false)
            .unwrap();
    }
    assert_eq!(
        store.get_dependents(&ids[1], scope).unwrap(),
        vec![ids[0].clone()]
    );
    assert!(store.find_orphaned_packages(scope).unwrap().is_empty());
    let script = StoredUninstallScript {
        package_id: "neotales/a".into(),
        scope,
        script_rel_path: "scripts/uninstall.js".into(),
        script_sha256: "hash".into(),
        script_bytes: vec![0, 255],
        helper_files_json: "{}".into(),
        manifest_toml: "manifest".into(),
    };
    store.record_uninstall_script(&script).unwrap();
    assert_eq!(
        store.get_uninstall_script(&ids[0], scope).unwrap(),
        Some(script)
    );
    store.remove_installed(&ids[0], scope).unwrap();
    assert!(
        store
            .get_uninstall_script(&ids[0], scope)
            .unwrap()
            .is_none()
    );
    assert!(store.get_dependencies(&ids[0], scope).unwrap().is_empty());
    assert_eq!(
        store.find_orphaned_packages(scope).unwrap(),
        vec![ids[1].clone(), ids[2].clone()]
    );
}

#[test]
fn project_scope_standard_and_side_by_side_records_roundtrip() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::open(dir.path().join("project.sqlite")).unwrap();
    let id = PackageId::new("neotales/project-tool").unwrap();
    let package = InstalledPackage {
        id: id.as_str().into(),
        scope: InstallScope::Project,
        version: "1.0".into(),
        kind: "package".into(),
        source: "local".into(),
        manifest_sha256: "a".repeat(64),
        installed_at: "1700000000".into(),
    };
    store.record_install(&package, &[]).unwrap();
    assert_eq!(
        store.get_installed(&id, InstallScope::Project).unwrap(),
        Some(package)
    );
    assert_eq!(
        store
            .list_installed(Some(InstallScope::Project))
            .unwrap()
            .len(),
        1
    );
    let version = InstalledVersion {
        id: id.as_str().into(),
        version: "2.0".into(),
        scope: InstallScope::Project,
        kind: "package".into(),
        source: "local".into(),
        manifest_sha256: "b".repeat(64),
        install_dir: "/project/.vael/vget".into(),
        bins: vec!["tool".into()],
        active: true,
        installed_at: "1700000001".into(),
    };
    store.record_version(&version, &[]).unwrap();
    assert_eq!(
        store
            .get_version(&id, "2.0", InstallScope::Project)
            .unwrap(),
        Some(version)
    );
    assert_eq!(
        store
            .list_versions(Some(&id), Some(InstallScope::Project))
            .unwrap()
            .len(),
        1
    );
    store
        .remove_version(&id, "2.0", InstallScope::Project)
        .unwrap();
    store.remove_installed(&id, InstallScope::Project).unwrap();
    assert!(
        store
            .list_versions(Some(&id), Some(InstallScope::Project))
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_installed(Some(InstallScope::Project))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn sources_pins_and_bundle_plans_roundtrip() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let mut store = StateStore::open(&db).unwrap();

    store
        .import_sources(&[Source {
            driver: "apt".into(),
            scope: "global".into(),
            name: "main".into(),
            location: "https://deb.debian.org".into(),
        }])
        .unwrap();
    assert_eq!(store.sources().unwrap().len(), 1);

    let pkg = PackageIdentity::new(ProviderId::new("apt").unwrap(), "curl", None).unwrap();
    store.pin(&pkg, "8.0").unwrap();
    store.pin(&pkg, "8.0").unwrap(); // idempotent
    let conflict = store.pin(&pkg, "9.0").unwrap_err();
    assert!(conflict.to_string().starts_with("PIN_CONFLICT:"));

    let plan = store.save_bundle_plan(&[pkg]).unwrap();
    let loaded = store.load_bundle_plan(&plan.digest).unwrap().unwrap();
    assert_eq!(loaded, plan);
}

#[test]
fn installed_package_journal_and_cleanup() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let mut store = StateStore::open(&db).unwrap();
    let id = PackageId::new("neotales/hello-app").unwrap();

    let pkg = InstalledPackage {
        id: id.as_str().into(),
        scope: InstallScope::User,
        version: "0.1.0".into(),
        kind: "package".into(),
        source: "local".into(),
        manifest_sha256: "0".repeat(64),
        installed_at: "1700000000".into(),
    };
    let artifacts = vec![
        InstalledArtifact {
            seq: 1,
            kind: "dir".into(),
            path: "/tmp/a".into(),
            sha256: None,
            metadata_json: "{}".into(),
        },
        InstalledArtifact {
            seq: 2,
            kind: "bin".into(),
            path: "/tmp/a/hello".into(),
            sha256: Some("a".repeat(64)),
            metadata_json: "{}".into(),
        },
    ];
    store.record_install(&pkg, &artifacts).unwrap();

    assert_eq!(
        store.get_installed(&id, InstallScope::User).unwrap(),
        Some(pkg)
    );
    assert_eq!(store.list_installed(None).unwrap().len(), 1);
    assert_eq!(
        store.get_artifacts(&id, InstallScope::User).unwrap().len(),
        2
    );

    store.remove_installed(&id, InstallScope::User).unwrap();
    assert!(
        store
            .get_installed(&id, InstallScope::User)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_artifacts(&id, InstallScope::User)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn migrates_v1_database_to_v6_without_losing_data() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("legacy-v1.sqlite");

    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        for ddl in [
            "CREATE TABLE schema_migrations(version INTEGER NOT NULL PRIMARY KEY CHECK(version=1))",
            "CREATE TABLE sources(driver TEXT NOT NULL,scope TEXT NOT NULL,name TEXT NOT NULL,location TEXT NOT NULL,PRIMARY KEY(driver,scope,name))",
            "CREATE TABLE pins(driver TEXT NOT NULL,name TEXT NOT NULL,version TEXT NOT NULL,PRIMARY KEY(driver,name))",
            "CREATE TABLE bundle_plans(digest TEXT NOT NULL PRIMARY KEY,intents BLOB NOT NULL)",
            "CREATE TABLE installed_packages(id TEXT NOT NULL,scope TEXT NOT NULL,version TEXT NOT NULL,kind TEXT NOT NULL,source TEXT NOT NULL,manifest_sha256 TEXT NOT NULL,installed_at TEXT NOT NULL,PRIMARY KEY(id,scope))",
            "CREATE TABLE installed_artifacts(id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,package_id TEXT NOT NULL,scope TEXT NOT NULL,seq INTEGER NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,sha256 TEXT,metadata_json TEXT NOT NULL)",
        ] {
            conn.execute(ddl, []).unwrap();
        }
        conn.execute("INSERT INTO schema_migrations(version) VALUES(1)", [])
            .unwrap();
        conn.execute("INSERT INTO pins VALUES('apt','git','2.45')", [])
            .unwrap();
    }

    let store = StateStore::open(&db).unwrap();
    let pins = store.pins().unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].name, "git");
    drop(store);

    let connection = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM package_manifests", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        connection
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        6
    );
    drop(connection);
    // Reopening migrated v6 database succeeds cleanly.
    let reopened = StateStore::open(&db).unwrap();
    assert_eq!(reopened.pins().unwrap().len(), 1);
}

#[test]
fn removal_rolls_back_all_metadata_on_failure() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("state.sqlite");
    let mut store = StateStore::open(&db).unwrap();
    let scope = InstallScope::User;
    let id = PackageId::new("neotales/a").unwrap();
    store
        .record_install(
            &InstalledPackage {
                id: "neotales/a".into(),
                scope,
                version: "1".into(),
                kind: "package".into(),
                source: "local".into(),
                manifest_sha256: "hash".into(),
                installed_at: "1".into(),
            },
            &[],
        )
        .unwrap();
    store
        .record_dependencies(
            &id,
            scope,
            &[InstalledDependency {
                package_id: "neotales/a".into(),
                scope,
                dep_id: "neotales/b".into(),
                version_req: None,
                optional: false,
            }],
        )
        .unwrap();
    store.set_package_explicit(&id, scope, false).unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TRIGGER deny_removal BEFORE DELETE ON installed_packages BEGIN SELECT RAISE(ABORT, 'denied'); END;").unwrap();
    assert!(store.remove_installed(&id, scope).is_err());
    assert_eq!(store.get_dependencies(&id, scope).unwrap().len(), 1);
    assert!(!store.is_package_explicit(&id, scope).unwrap());
    assert!(store.get_installed(&id, scope).unwrap().is_some());
}

#[test]
fn side_by_side_versions_journal_roundtrip_and_activation() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("versions.sqlite");
    let mut store = StateStore::open(&db).unwrap();
    let id = PackageId::new("neotales/rg").unwrap();

    let v1 = InstalledVersion {
        id: id.as_str().into(),
        version: "14.0.0".into(),
        scope: InstallScope::User,
        kind: "package".into(),
        source: "local".into(),
        manifest_sha256: "1".repeat(64),
        install_dir: "/tmp/installs/rg/14.0.0".into(),
        bins: vec!["rg".into()],
        active: false,
        installed_at: "1700000000".into(),
    };
    let v2 = InstalledVersion {
        version: "14.1.0".into(),
        manifest_sha256: "2".repeat(64),
        install_dir: "/tmp/installs/rg/14.1.0".into(),
        active: true,
        ..v1.clone()
    };

    let arts = vec![InstalledArtifact {
        seq: 1,
        kind: "bin".into(),
        path: "/tmp/installs/rg/14.0.0/bin/rg".into(),
        sha256: Some("a".repeat(64)),
        metadata_json: "{}".into(),
    }];
    store.record_version(&v1, &arts).unwrap();
    store.record_version(&v2, &[]).unwrap();

    let list = InstallJournal::list_versions(&store, Some(&id), Some(InstallScope::User)).unwrap();
    assert_eq!(list.len(), 2);
    assert!(
        !store
            .get_version(&id, "14.0.0", InstallScope::User)
            .unwrap()
            .unwrap()
            .active
    );
    assert!(
        store
            .get_version(&id, "14.1.0", InstallScope::User)
            .unwrap()
            .unwrap()
            .active
    );

    InstallJournal::set_active_version(&mut store, &id, "14.0.0", InstallScope::User).unwrap();
    assert!(
        store
            .get_version(&id, "14.0.0", InstallScope::User)
            .unwrap()
            .unwrap()
            .active
    );
    assert!(
        !store
            .get_version(&id, "14.1.0", InstallScope::User)
            .unwrap()
            .unwrap()
            .active
    );
    assert_eq!(
        store
            .get_version_artifacts(&id, "14.0.0", InstallScope::User)
            .unwrap()
            .len(),
        1
    );

    store
        .remove_version(&id, "14.0.0", InstallScope::User)
        .unwrap();
    assert!(
        store
            .get_version(&id, "14.0.0", InstallScope::User)
            .unwrap()
            .is_none()
    );
}

#[test]
fn v5_database_without_profile_section_migrates_and_preserves_section() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("v5-old.sqlite");
    drop(StateStore::open(&db).unwrap());
    // Downgrade to the pre-profile_section v5 shape.
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "DROP TABLE dsc_runs; CREATE TABLE dsc_runs(run_id TEXT NOT NULL PRIMARY KEY,profile_id TEXT NOT NULL,profile_sha256 TEXT NOT NULL,profile_path TEXT,status TEXT NOT NULL,reboot_policy TEXT NOT NULL,reboot_reason TEXT,started_at TEXT NOT NULL,updated_at TEXT NOT NULL,boot_id TEXT,resume_scope TEXT,target_triple TEXT NOT NULL); DROP TABLE package_pins; DELETE FROM schema_migrations; INSERT INTO schema_migrations VALUES(5);",
    )
    .unwrap();
    drop(conn);
    let mut store = StateStore::open(&db).unwrap();
    let run = DscRunRecord {
        run_id: "run-section".into(),
        profile_id: "profile".into(),
        profile_sha256: "hash".into(),
        profile_path: Some("profile.yaml".into()),
        status: DscRunStatus::Running,
        reboot_policy: "defer".into(),
        reboot_reason: None,
        started_at: "1".into(),
        updated_at: "1".into(),
        boot_id: None,
        resume_scope: None,
        target_triple: "linux-x86_64-gnu".into(),
        profile_section: Some("deploy.packages".into()),
    };
    store.create_dsc_run(&run, &[]).unwrap();
    assert_eq!(store.get_dsc_run("run-section").unwrap().unwrap().0, run);
    drop(store);
    // Reopening the ALTER-migrated database also succeeds.
    let store = StateStore::open(&db).unwrap();
    assert_eq!(store.list_dsc_runs().unwrap(), vec![run]);
}

#[test]
fn open_read_only_inspects_versions_and_never_creates_or_migrates() {
    let dir = tempdir().unwrap();

    // 1. Missing database fails without creating a file.
    let missing = dir.path().join("does-not-exist.sqlite");
    assert!(StateStore::open_read_only(&missing).is_err());
    assert!(!missing.exists());

    // 2. Empty file fails without writing schema tables.
    let empty = dir.path().join("empty.sqlite");
    std::fs::write(&empty, b"").unwrap();
    assert!(StateStore::open_read_only(&empty).is_err());
    assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);

    // 3. Read-only access on v6 and v5 DBs returns installed packages, side-by-side
    // versions, and pins (empty on v5), while refusing writes.
    let v6_db = dir.path().join("v6.sqlite");
    let id = PackageId::new("neotales/node").unwrap();
    {
        let mut store = StateStore::open(&v6_db).unwrap();
        store
            .record_install(
                &InstalledPackage {
                    id: id.as_str().into(),
                    scope: InstallScope::Project,
                    version: "22.0.0".into(),
                    kind: "external".into(),
                    source: "local".into(),
                    manifest_sha256: "a".repeat(64),
                    installed_at: "1".into(),
                },
                &[],
            )
            .unwrap();
        store
            .record_version(
                &InstalledVersion {
                    id: id.as_str().into(),
                    version: "22.0.0".into(),
                    scope: InstallScope::Project,
                    kind: "external".into(),
                    source: "local".into(),
                    manifest_sha256: "a".repeat(64),
                    install_dir: "/tmp/vael/node/22.0.0".into(),
                    bins: vec!["node".into()],
                    active: true,
                    installed_at: "1".into(),
                },
                &[],
            )
            .unwrap();
        store
            .set_package_pinned(&id, InstallScope::Project, true)
            .unwrap();
    }
    let mut ro = StateStore::open_read_only(&v6_db).unwrap();
    assert_eq!(
        InstallJournal::list_installed_packages(&ro, Some(InstallScope::Project))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        ro.list_versions(Some(&id), Some(InstallScope::Project))
            .unwrap()
            .len(),
        1
    );
    assert!(ro.is_package_pinned(&id, InstallScope::Project).unwrap());
    assert_eq!(
        ro.list_pinned_packages(Some(InstallScope::Project))
            .unwrap(),
        vec![(id.clone(), InstallScope::Project)]
    );
    assert!(
        ro.set_active_version(&id, "22.0.0", InstallScope::Project)
            .is_err()
    );
    drop(ro);

    // Downgrade the same database file to a v5 shape without `package_pins`.
    {
        let conn = rusqlite::Connection::open(&v6_db).unwrap();
        conn.execute_batch(
            "DROP TABLE package_pins; DELETE FROM schema_migrations; INSERT INTO schema_migrations VALUES(5);",
        )
        .unwrap();
    }
    let ro_v5 = StateStore::open_read_only(&v6_db).unwrap();
    assert_eq!(
        InstallJournal::list_installed_packages(&ro_v5, Some(InstallScope::Project))
            .unwrap()
            .len(),
        1
    );
    assert!(!ro_v5.is_package_pinned(&id, InstallScope::Project).unwrap());
    assert!(ro_v5.list_pinned_packages(None).unwrap().is_empty());

    // 4. Older schemas (v1-v4) open read-only without running write migrations; v1/v2
    // predate `installed_versions` and gracefully return an empty list.
    for version in [1i64, 2, 3, 4] {
        let legacy_db = dir.path().join(format!("v{version}.sqlite"));
        {
            let mut store = StateStore::open(&legacy_db).unwrap();
            store
                .record_install(
                    &InstalledPackage {
                        id: "neotales/legacy".into(),
                        scope: InstallScope::User,
                        version: "1.0.0".into(),
                        kind: "package".into(),
                        source: "local".into(),
                        manifest_sha256: "b".repeat(64),
                        installed_at: "1".into(),
                    },
                    &[],
                )
                .unwrap();
        }
        {
            let conn = rusqlite::Connection::open(&legacy_db).unwrap();
            conn.execute_batch(
                "DROP TABLE package_pins; DROP INDEX idx_dsc_run_steps_run; DROP TABLE dsc_run_steps; DROP TABLE dsc_runs;",
            )
            .unwrap();
            if version < 4 {
                conn.execute_batch(
                    "DROP INDEX idx_package_dependencies_dep; DROP TABLE package_dependencies; DROP TABLE package_install_flags; DROP TABLE package_uninstall_scripts; DROP TABLE package_manifests;",
                )
                .unwrap();
            }
            if version < 3 {
                conn.execute_batch(
                    "DROP INDEX idx_versioned_artifacts_pkg; DROP TABLE versioned_artifacts; DROP TABLE installed_versions;",
                )
                .unwrap();
            }
            if version == 1 {
                conn.execute_batch(
                    "DROP INDEX idx_installed_artifacts_pkg; DROP TABLE schema_migrations; CREATE TABLE schema_migrations(version INTEGER NOT NULL PRIMARY KEY CHECK(version=1)); INSERT INTO schema_migrations VALUES(1);",
                )
                .unwrap();
            } else {
                conn.execute("DELETE FROM schema_migrations", []).unwrap();
                conn.execute("INSERT INTO schema_migrations VALUES(?1)", [version])
                    .unwrap();
            }
        }
        let ro_legacy = StateStore::open_read_only(&legacy_db).unwrap();
        let installed =
            InstallJournal::list_installed_packages(&ro_legacy, Some(InstallScope::User)).unwrap();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].id, "neotales/legacy");
        assert!(ro_legacy.list_versions(None, None).unwrap().is_empty());
        assert!(ro_legacy.list_pinned_packages(None).unwrap().is_empty());
        drop(ro_legacy);

        // Confirm read-only open did not migrate the schema version on disk.
        let verify_conn = rusqlite::Connection::open(&legacy_db).unwrap();
        let stored_ver: i64 = verify_conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(stored_ver, version);
    }
}

#[test]
fn package_pins_persist_clean_up_on_remove_and_protect_orphans() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("pins.sqlite");
    let mut store = StateStore::open(&db).unwrap();
    let scope = InstallScope::User;
    let pinned_id = PackageId::new("acme/pinned").unwrap();
    let other_id = PackageId::new("acme/other").unwrap();
    for id in [&pinned_id, &other_id] {
        store
            .record_install(
                &InstalledPackage {
                    id: id.to_string(),
                    scope,
                    version: "1.0.0".into(),
                    kind: "package".into(),
                    source: "local".into(),
                    manifest_sha256: "h".repeat(64),
                    installed_at: "1".into(),
                },
                &[],
            )
            .unwrap();
    }
    // Both are automatic dependencies, but the pinned one stays reachable.
    store
        .set_package_explicit(&pinned_id, scope, false)
        .unwrap();
    store.set_package_explicit(&other_id, scope, false).unwrap();
    store.set_package_pinned(&pinned_id, scope, true).unwrap();
    // Setting the same pin is idempotent.
    store.set_package_pinned(&pinned_id, scope, true).unwrap();
    assert!(store.is_package_pinned(&pinned_id, scope).unwrap());
    assert!(!store.is_package_pinned(&other_id, scope).unwrap());
    assert_eq!(
        store.list_pinned_packages(None).unwrap(),
        vec![(pinned_id.clone(), scope)]
    );
    assert!(
        store
            .list_pinned_packages(Some(InstallScope::Global))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.find_orphaned_packages(scope).unwrap(),
        vec![other_id.clone()]
    );
    // Trait methods route to the same persistent state.
    assert!(InstallJournal::is_package_pinned(&store, &pinned_id, scope).unwrap());
    InstallJournal::set_package_pinned(&mut store, &other_id, scope, true).unwrap();
    assert_eq!(
        InstallJournal::list_pinned_packages(&store, Some(scope))
            .unwrap()
            .len(),
        2
    );
    drop(store);

    let mut reopened = StateStore::open(&db).unwrap();
    assert!(reopened.is_package_pinned(&pinned_id, scope).unwrap());
    assert!(reopened.is_package_pinned(&other_id, scope).unwrap());
    reopened
        .set_package_pinned(&other_id, scope, false)
        .unwrap();
    assert!(!reopened.is_package_pinned(&other_id, scope).unwrap());
    // Removing the installed package also clears its pin.
    reopened.remove_installed(&pinned_id, scope).unwrap();
    assert!(!reopened.is_package_pinned(&pinned_id, scope).unwrap());
    assert!(reopened.list_pinned_packages(None).unwrap().is_empty());
}
