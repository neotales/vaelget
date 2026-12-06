//! Integration tests for `vaelget-installer` transactions, verification, and download.

use std::fs;

use flate2::Compression;
use flate2::write::GzEncoder;
use tempfile::tempdir;
use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    InstallScope, PackageId, SafeRoot, TargetArch, TargetOs, TargetTriple, sha256_hex,
};
use vaelget_installer::download::fetch_and_extract_external;
use vaelget_installer::{InstallOptions, execute_plan, uninstall_package, verify_package};
use vaelget_manifest::{ArchiveFormat, ExternalSource, InstallAction, InstallPlan};
use vaelget_state::StateStore;

#[test]
fn installs_verifies_and_cleanly_uninstalls_all_artifact_types() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    let db_path = tmp.path().join("state.sqlite");

    fs::create_dir_all(staging.join("bin")).unwrap();
    fs::create_dir_all(staging.join("fonts")).unwrap();
    fs::create_dir_all(staging.join("icons")).unwrap();
    fs::write(staging.join("bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(staging.join("fonts/Vael.ttf"), b"TTF-STUB").unwrap();
    fs::write(staging.join("icons/hello.svg"), b"<svg/>").unwrap();

    let pkg_id = PackageId::new("hello-app").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut store = StateStore::open(&db_path).unwrap();

    let plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "0.1.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        actions: vec![
            InstallAction::CreateDir {
                root: SafeRoot::Data,
                path: "themes".into(),
            },
            InstallAction::InstallBin {
                src: "bin/hello".into(),
                name: None,
            },
            InstallAction::InstallFont {
                src: "fonts/Vael.ttf".into(),
                name: None,
            },
            InstallAction::InstallIcon {
                src: "icons/hello.svg".into(),
                name: "hello.svg".into(),
                size: Some("scalable".into()),
            },
            InstallAction::InstallDesktopIcon {
                name: "Hello App".into(),
                exec: "hello".into(),
                icon: Some("hello".into()),
                comment: Some("Demo".into()),
                categories: vec!["Utility".into()],
                terminal: false,
            },
            InstallAction::InstallMenuEntry {
                name: "Hello App".into(),
                exec: "hello".into(),
                icon: Some("hello".into()),
                comment: Some("Demo".into()),
                categories: vec!["Utility".into()],
                terminal: false,
                mime_types: vec!["application/x-hello".into()],
            },
            InstallAction::RegisterFileExtension {
                extension: ".vhello".into(),
                mime_type: "application/x-hello".into(),
                app_name: "Hello App".into(),
                exec: "hello".into(),
                icon: Some("hello".into()),
                description: Some("Hello File".into()),
            },
        ],
    };

    let report = execute_plan(
        &plan,
        &staging,
        &roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "0".repeat(64),
            force_overwrite: false,
        },
    )
    .unwrap();
    assert!(!report.artifacts.is_empty());

    assert!(roots.get(SafeRoot::Bin).join("hello").is_file());
    assert!(roots.get(SafeRoot::Fonts).join("Vael.ttf").is_file());
    assert!(
        roots
            .get(SafeRoot::Menu)
            .join("hello-app-hello-app.desktop")
            .is_file()
    );
    assert!(
        roots
            .get(SafeRoot::Mime)
            .join("hello-app-vhello.xml")
            .is_file()
    );

    let v1 = verify_package(&pkg_id, InstallScope::User, &store).unwrap();
    assert!(v1.is_ok());

    // Tamper with installed font and confirm verification catches it.
    fs::write(roots.get(SafeRoot::Fonts).join("Vael.ttf"), b"TAMPERED").unwrap();
    let v2 = verify_package(&pkg_id, InstallScope::User, &store).unwrap();
    assert!(!v2.is_ok());
    assert_eq!(v2.mismatched.len(), 1);

    let removed = uninstall_package(&pkg_id, InstallScope::User, &mut store).unwrap();
    assert!(removed >= 6);
    assert!(!roots.get(SafeRoot::Bin).join("hello").exists());
    assert!(!roots.get(SafeRoot::Fonts).join("Vael.ttf").exists());
}

#[test]
fn external_download_verifies_sha256_before_extraction() {
    let tmp = tempdir().unwrap();
    let archive_path = tmp.path().join("tool.tar.gz");
    let staging = tmp.path().join("staging");

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        let data = b"binary-content";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "tool-1.0/bin/demo", &data[..])
            .unwrap();
        tar.finish().unwrap();
    }
    let tar_gz_bytes = enc.finish().unwrap();
    fs::write(&archive_path, &tar_gz_bytes).unwrap();
    let good_sha = sha256_hex(&tar_gz_bytes);

    let bad_source = ExternalSource {
        os: TargetOs::Linux,
        arch: TargetArch::X86_64,
        abi: None,
        url: Some(format!("file://{}", archive_path.display())),
        github: None,
        sha256: "f".repeat(64),
        blake3: None,
        format: ArchiveFormat::TarGz,
        strip_components: 1,
        members: vec![],
        verify_bin: Some("bin/demo".into()),
    };
    assert!(fetch_and_extract_external(&bad_source, &staging, true).is_err());
    assert!(!staging.join("bin/demo").exists());

    let mut good_source = bad_source;
    good_source.sha256 = good_sha.clone();
    let actual_sha = fetch_and_extract_external(&good_source, &staging, true).unwrap();
    assert_eq!(actual_sha, good_sha);
    assert_eq!(
        fs::read(staging.join("bin/demo")).unwrap(),
        b"binary-content"
    );
}
