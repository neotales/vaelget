//! Integration tests for `vaelget-installer` transactions, verification, permissions,
//! nested archives, services, Windows registry, and reverse-journal uninstall.

use std::collections::BTreeMap;
use std::fs;

use flate2::Compression;
use flate2::write::GzEncoder;
use tempfile::tempdir;
use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    InstallJournal, InstallScope, MemoryJournal, PackageId, SafeRoot, TargetArch, TargetOs,
    TargetTriple, sha256_hex,
};
use vaelget_installer::download::fetch_and_extract_external;
use vaelget_installer::{
    InstallOptions, PackageSource, PrepareOptions, execute_plan, install_package, plan_package,
    uninstall_package, verify_package,
};
use vaelget_manifest::{
    ArchiveFormat, ExternalSource, FolderDemand, InstallAction, InstallPlan, ManifestDemands,
    PermissionPreset, RegistryHive, RegistryValueData, ServiceSpec, ServiceTrigger,
};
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
        demands: ManifestDemands::default(),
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
            sandboxed: true,
            demands: ManifestDemands::default(),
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

    let tar_gz_bytes = build_tar_gz(&[("tool-1.0/bin/demo", b"binary-content", 0o755)]);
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

#[test]
fn nested_archive_tmp_chaining_permissions_services_and_registry_reverse_cleanly() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    let db_path = tmp.path().join("state.sqlite");

    fs::create_dir_all(&staging).unwrap();
    let nested_tgz = build_tar_gz(&[
        ("inner/bin/worker", b"#!/bin/sh\necho worker\n", 0o755),
        ("inner/assets/logo.txt", b"logo", 0o644),
    ]);
    fs::write(staging.join("payload.tar.gz"), &nested_tgz).unwrap();

    let pkg_id = PackageId::new("advanced-app").unwrap();
    let demands = ManifestDemands {
        tmp: true,
        folders: vec![FolderDemand {
            root: SafeRoot::Data,
            path: "vault".into(),
            allow_chmod: true,
            allow_acl: true,
            allow_extract: true,
        }],
        services: true,
        win_registry: vec![r"Software\NeoTales\Advanced".into()],
    };

    // Test on Linux (systemd .service + .timer) and Windows (registry + Task Scheduler XML)
    let linux_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut store = StateStore::open(&db_path).unwrap();

    let linux_plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "0.2.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: demands.clone(),
        actions: vec![
            // Extract into ephemeral tmp, then install binary from tmp:
            InstallAction::ExtractArchive {
                src: "payload.tar.gz".into(),
                format: ArchiveFormat::TarGz,
                root: SafeRoot::Tmp,
                dest: ".".into(),
                strip_components: 1,
                members: vec![],
                sha256: Some(sha256_hex(&nested_tgz)),
                overwrite: false,
            },
            InstallAction::InstallBin {
                src: "tmp:bin/worker".into(),
                name: Some("adv-worker".into()),
            },
            // Extract into demanded Data/vault, then lock down permissions to PrivateReadOnly (0o500/0o400)!
            InstallAction::ExtractArchive {
                src: "payload.tar.gz".into(),
                format: ArchiveFormat::TarGz,
                root: SafeRoot::Data,
                dest: "vault".into(),
                strip_components: 1,
                members: vec!["assets/logo.txt".into()],
                sha256: None,
                overwrite: false,
            },
            InstallAction::SetPermissions {
                root: SafeRoot::Data,
                path: "vault".into(),
                preset: Some(PermissionPreset::PrivateReadOnly),
                unix_mode: None,
                windows_acl: None,
                recursive: true,
            },
            // Install systemd service + timer
            InstallAction::InstallService(ServiceSpec {
                name: "sync".into(),
                description: "Sync Worker".into(),
                exec: "bin:adv-worker".into(),
                args: vec!["--once".into()],
                working_dir: Some(SafeRoot::Data),
                env: BTreeMap::from([("VAEL_ENV".into(), "prod".into())]),
                trigger: ServiceTrigger::Interval { seconds: 300 },
                enable: true,
                start_now: false,
            }),
        ],
    };

    execute_plan(
        &linux_plan,
        &staging,
        &linux_roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Linux,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "1".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands: demands.clone(),
        },
    )
    .unwrap();

    assert!(linux_roots.get(SafeRoot::Bin).join("adv-worker").is_file());
    assert!(
        linux_roots
            .get(SafeRoot::Data)
            .join("vault/assets/logo.txt")
            .is_file()
    );
    assert!(
        linux_roots
            .get(SafeRoot::Services)
            .join("vaelget-advanced-app-sync.service")
            .is_file()
    );
    assert!(
        linux_roots
            .get(SafeRoot::Services)
            .join("vaelget-advanced-app-sync.timer")
            .is_file()
    );

    assert!(
        verify_package(&pkg_id, InstallScope::User, &store)
            .unwrap()
            .is_ok()
    );

    // Uninstall MUST succeed even though `vault` was marked PrivateReadOnly (0o500/0o400)!
    uninstall_package(&pkg_id, InstallScope::User, &mut store).unwrap();
    assert!(!linux_roots.get(SafeRoot::Bin).join("adv-worker").exists());
    assert!(!linux_roots.get(SafeRoot::Data).join("vault").exists());
    assert!(
        !linux_roots
            .get(SafeRoot::Services)
            .join("vaelget-advanced-app-sync.service")
            .exists()
    );

    // Now test Windows registry snapshotting & restoration + Task Scheduler XML under sandbox.
    let win_sandbox = tmp.path().join("win-sandbox");
    let win_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Windows,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&win_sandbox),
    )
    .unwrap();

    // Pre-seed an existing registry value to verify exact restoration on uninstall!
    fs::create_dir_all(win_roots.get(SafeRoot::Registry)).unwrap();
    fs::write(
        win_roots.get(SafeRoot::Registry).join("registry.json"),
        r#"{
  "keys": {
    "HKCU\\Software\\NeoTales\\Advanced": {
      "ExistingKey": { "type": "string", "data": "original-val" }
    }
  }
}"#,
    )
    .unwrap();

    let win_plan = InstallPlan {
        package_id: pkg_id.clone(),
        version: "0.2.0".into(),
        target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: demands.clone(),
        actions: vec![
            InstallAction::SetRegistryValue {
                hive: RegistryHive::Hkcu,
                subkey: r"Software\NeoTales\Advanced".into(),
                name: "ExistingKey".into(),
                value: RegistryValueData::String("overwritten-val".into()),
                overwrite: true,
            },
            InstallAction::SetRegistryValue {
                hive: RegistryHive::Hkcu,
                subkey: r"Software\NeoTales\Advanced\NewSub".into(),
                name: "Port".into(),
                value: RegistryValueData::Dword(8080),
                overwrite: false,
            },
            InstallAction::InstallService(ServiceSpec {
                name: "sync".into(),
                description: "Sync Worker".into(),
                exec: "adv-worker".into(),
                args: vec![],
                working_dir: None,
                env: BTreeMap::new(),
                trigger: ServiceTrigger::Daily {
                    hour: 3,
                    minute: 30,
                },
                enable: true,
                start_now: false,
            }),
        ],
    };

    execute_plan(
        &win_plan,
        &staging,
        &win_roots,
        &mut store,
        &InstallOptions {
            scope: InstallScope::User,
            target_os: TargetOs::Windows,
            package_kind: "package".into(),
            source_label: "test".into(),
            manifest_sha256: "2".repeat(64),
            force_overwrite: false,
            sandboxed: true,
            demands,
        },
    )
    .unwrap();

    let reg_after_install =
        fs::read_to_string(win_roots.get(SafeRoot::Registry).join("registry.json")).unwrap();
    assert!(reg_after_install.contains("overwritten-val"));
    assert!(reg_after_install.contains("8080"));
    assert!(
        win_roots
            .get(SafeRoot::Services)
            .join("vaelget-advanced-app-sync.xml")
            .is_file()
    );

    uninstall_package(&pkg_id, InstallScope::User, &mut store).unwrap();

    let reg_after_uninstall =
        fs::read_to_string(win_roots.get(SafeRoot::Registry).join("registry.json")).unwrap();
    assert!(reg_after_uninstall.contains("original-val"));
    assert!(!reg_after_uninstall.contains("overwritten-val"));
    assert!(!reg_after_uninstall.contains("NewSub"));
    assert!(
        !win_roots
            .get(SafeRoot::Services)
            .join("vaelget-advanced-app-sync.xml")
            .exists()
    );
}

#[test]
fn rollback_restores_overwritten_files_instead_of_deleting_them() {
    let tmp = tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let sandbox = tmp.path().join("sandbox");
    let db_path = tmp.path().join("state.sqlite");

    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("new.conf"), b"new-content").unwrap();

    let pkg_id = PackageId::new("rollback-test").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let mut store = StateStore::open(&db_path).unwrap();

    // Pre-existing user config file.
    fs::create_dir_all(roots.get(SafeRoot::Config)).unwrap();
    let user_cfg = roots.get(SafeRoot::Config).join("app.conf");
    fs::write(&user_cfg, b"precious-user-config").unwrap();

    // First action overwrites app.conf; second action fails due to missing staging file.
    let failing_plan = InstallPlan {
        package_id: pkg_id,
        version: "0.1.0".into(),
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        scope: InstallScope::User,
        demands: ManifestDemands::default(),
        actions: vec![
            InstallAction::CopyFile {
                src: "new.conf".into(),
                root: SafeRoot::Config,
                dest: "app.conf".into(),
                executable: false,
                overwrite: true,
            },
            InstallAction::CopyFile {
                src: "does-not-exist.txt".into(),
                root: SafeRoot::Data,
                dest: "fail.txt".into(),
                executable: false,
                overwrite: false,
            },
        ],
    };

    assert!(
        execute_plan(
            &failing_plan,
            &staging,
            &roots,
            &mut store,
            &InstallOptions {
                scope: InstallScope::User,
                target_os: TargetOs::Linux,
                package_kind: "package".into(),
                source_label: "test".into(),
                manifest_sha256: "3".repeat(64),
                force_overwrite: false,
                sandboxed: true,
                demands: ManifestDemands::default(),
            },
        )
        .is_err()
    );

    assert_eq!(fs::read(&user_cfg).unwrap(), b"precious-user-config");
}

fn build_tar_gz(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        for (path, data, mode) in files {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(*mode);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, *data).unwrap();
        }
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

#[test]
fn memory_journal_installs_verifies_and_uninstalls_manifest_file() {
    let tmp = tempdir().unwrap();
    let pkg_dir = tmp.path().join("standalone-pkg");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(pkg_dir.join("files/bin")).unwrap();
    fs::write(pkg_dir.join("files/bin/hi"), b"#!/bin/sh\necho hi\n").unwrap();
    let manifest_path = pkg_dir.join("vpkg.toml");
    fs::write(
        &manifest_path,
        r#"
schema_version = 1

[package]
id = "standalone-hi"
name = "Standalone Hi"
version = "0.1.0"
kind = "package"

[[install.bins]]
src = "bin/hi"
"#,
    )
    .unwrap();

    let pkg_id = PackageId::new("standalone-hi").unwrap();
    let roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &pkg_id,
        Some(&sandbox),
    )
    .unwrap();
    let opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        allow_file_urls: false,
        expected_sha256: None,
    };

    let planned = plan_package(PackageSource::ManifestFile(&manifest_path), &opts).unwrap();
    assert_eq!(planned.plan.actions.len(), 1);

    let mut journal = MemoryJournal::new();
    let (compiled, report) = install_package(
        PackageSource::ManifestFile(&manifest_path),
        &roots,
        &mut journal,
        &opts,
        false,
        true,
    )
    .unwrap();
    assert_eq!(compiled.manifest.package.id, pkg_id);
    assert_eq!(report.package_id, "standalone-hi");
    assert_eq!(journal.list_installed(None).len(), 1);
    assert!(roots.get(SafeRoot::Bin).join("hi").is_file());

    let verify = verify_package(&pkg_id, InstallScope::User, &journal).unwrap();
    assert!(verify.is_ok());

    let removed = uninstall_package(&pkg_id, InstallScope::User, &mut journal).unwrap();
    assert!(removed >= 1);
    assert!(
        journal
            .get_installed(&pkg_id, InstallScope::User)
            .unwrap()
            .is_none()
    );
    assert!(!roots.get(SafeRoot::Bin).join("hi").exists());
}

#[cfg(feature = "vpkg")]
#[test]
fn installs_embedded_and_manifest_only_vpkg_bytes_with_memory_journal() {
    use vaelget_vpkg::VpkgBuilder;

    let tmp = tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");

    // 1. Embedded .vpkg assembled in memory (vaelpack -> vaelhearth workflow)
    let embedded_toml = r#"
schema_version = 1

[package]
id = "hearth-embedded"
name = "Hearth Embedded"
version = "1.0.0"
kind = "package"

[[install.bins]]
src = "bin/hearth-tool"
"#;
    let mut emb_builder = VpkgBuilder::from_toml(embedded_toml).unwrap();
    emb_builder
        .add_file(
            "bin/hearth-tool",
            b"#!/bin/sh\necho embedded\n".to_vec(),
            true,
        )
        .unwrap();
    let (emb_bytes, emb_meta) = emb_builder.build_bytes().unwrap();

    let emb_id = PackageId::new("hearth-embedded").unwrap();
    let emb_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &emb_id,
        Some(&sandbox),
    )
    .unwrap();
    let emb_opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        allow_file_urls: false,
        expected_sha256: Some(emb_meta.sha256.clone()),
    };

    let mut journal = MemoryJournal::new();
    let (_, emb_report) = install_package(
        PackageSource::VpkgBytes {
            bytes: &emb_bytes,
            expected_sha256: None,
            label: "vaelhearth:memory",
        },
        &emb_roots,
        &mut journal,
        &emb_opts,
        false,
        true,
    )
    .unwrap();
    assert_eq!(emb_report.package_id, "hearth-embedded");
    assert!(emb_roots.get(SafeRoot::Bin).join("hearth-tool").is_file());
    assert!(
        verify_package(&emb_id, InstallScope::User, &journal)
            .unwrap()
            .is_ok()
    );
    uninstall_package(&emb_id, InstallScope::User, &mut journal).unwrap();
    assert!(!emb_roots.get(SafeRoot::Bin).join("hearth-tool").exists());

    // 2. Manifest-only external .vpkg assembled in memory backed by local tar.gz file:// URL
    let archive_path = tmp.path().join("ext.tar.gz");
    let archive_bytes = build_tar_gz(&[("ext/bin/tool", b"#!/bin/sh\necho ext\n", 0o755)]);
    fs::write(&archive_path, &archive_bytes).unwrap();
    let archive_sha = sha256_hex(&archive_bytes);

    let ext_toml = format!(
        r#"
schema_version = 1

[package]
id = "hearth-external"
name = "Hearth External"
version = "0.2.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "file://{}"
format = "tar.gz"
strip_components = 1
sha256 = "{}"

[[install.bins]]
src = "bin/tool"
"#,
        archive_path.display(),
        archive_sha
    );
    let (ext_bytes, ext_meta) = VpkgBuilder::from_toml(ext_toml)
        .unwrap()
        .build_bytes()
        .unwrap();

    let ext_id = PackageId::new("hearth-external").unwrap();
    let ext_roots = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &PlatformEnvBases::default(),
        &ext_id,
        Some(&sandbox),
    )
    .unwrap();
    let ext_opts = PrepareOptions {
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        allow_file_urls: true,
        expected_sha256: Some(ext_meta.sha256),
    };

    let (ext_compiled, ext_report) = install_package(
        PackageSource::VpkgBytes {
            bytes: &ext_bytes,
            expected_sha256: None,
            label: "vaelhearth:ext",
        },
        &ext_roots,
        &mut journal,
        &ext_opts,
        false,
        true,
    )
    .unwrap();
    assert_eq!(
        ext_compiled.package_kind(),
        vaelget_manifest::PackageKind::External
    );
    assert_eq!(ext_report.package_id, "hearth-external");
    assert!(ext_roots.get(SafeRoot::Bin).join("tool").is_file());
    assert!(
        verify_package(&ext_id, InstallScope::User, &journal)
            .unwrap()
            .is_ok()
    );
    uninstall_package(&ext_id, InstallScope::User, &mut journal).unwrap();
    assert!(!ext_roots.get(SafeRoot::Bin).join("tool").exists());
}
