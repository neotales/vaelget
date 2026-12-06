//! Integration tests for `vaelget-state` SQLite persistence.

use tempfile::tempdir;
use vaelget_core::{InstallScope, PackageId, PackageIdentity, ProviderId};
use vaelget_state::{InstalledArtifact, InstalledPackage, Source, StateStore};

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
