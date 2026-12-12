//! Integration tests for `vaelget-state` SQLite persistence.

use tempfile::tempdir;
use vaelget_core::{InstallJournal, InstallScope, PackageId, PackageIdentity, ProviderId};
use vaelget_state::{InstalledArtifact, InstalledPackage, InstalledVersion, Source, StateStore};

#[test]
fn project_scope_standard_and_side_by_side_records_roundtrip() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::open(dir.path().join("project.sqlite")).unwrap();
    let id = PackageId::new("project-tool").unwrap();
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
    let id = PackageId::new("hello-app").unwrap();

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
fn migrates_v1_database_to_v2_without_losing_data() {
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

    // Reopening migrated v3 database succeeds cleanly.
    let reopened = StateStore::open(&db).unwrap();
    assert_eq!(reopened.pins().unwrap().len(), 1);
}

#[test]
fn side_by_side_versions_journal_roundtrip_and_activation() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("versions.sqlite");
    let mut store = StateStore::open(&db).unwrap();
    let id = PackageId::new("rg").unwrap();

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
