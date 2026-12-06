//! End-to-end CLI tests for `vget`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use tempfile::tempdir;
use vaelget_core::sha256_hex;

fn vget_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vget"))
}

#[test]
fn end_to_end_vpkg_pack_registry_meta_install_verify_uninstall() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    let hello_src = repo_root.join("examples/hello-vpkg");
    let meta_manifest = repo_root.join("examples/hello-meta/vpkg.toml");
    let vpkg_out = tmp.path().join("hello-vpkg-0.1.0.vpkg");
    let reg_dir = tmp.path().join("registry");
    let install_root = tmp.path().join("install-root");

    // 1. Pack example package.
    let status = Command::new(vget_bin())
        .args(["pack"])
        .arg(&hello_src)
        .arg("-o")
        .arg(&vpkg_out)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(vpkg_out.is_file());

    // 2. Inspect packed .vpkg.
    let inspect_out = Command::new(vget_bin())
        .args(["inspect"])
        .arg(&vpkg_out)
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_stdout = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(inspect_stdout.contains("hello-vpkg 0.1.0"));

    // 3. Init registry and publish both .vpkg and metapackage.
    assert!(
        Command::new(vget_bin())
            .args(["registry", "init"])
            .arg(&reg_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(vget_bin())
            .args(["registry", "publish"])
            .arg(&reg_dir)
            .arg(&vpkg_out)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(vget_bin())
            .args(["registry", "publish"])
            .arg(&reg_dir)
            .arg(&meta_manifest)
            .status()
            .unwrap()
            .success()
    );

    // 4. Resolve metapackage `hello` for linux/x86_64 -> hello-vpkg.
    let resolve_out = Command::new(vget_bin())
        .args(["--os", "linux", "--arch", "x86_64", "--registry"])
        .arg(&reg_dir)
        .args(["registry", "resolve", "hello"])
        .output()
        .unwrap();
    assert!(resolve_out.status.success());
    let resolved_str = String::from_utf8_lossy(&resolve_out.stdout);
    assert!(resolved_str.contains("hello-vpkg"));

    // 5. Install `hello` metapackage via registry into isolated --root (runs vaeljs-lite script!).
    let install_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args(["--os", "linux", "--arch", "x86_64", "--registry"])
        .arg(&reg_dir)
        .args(["install", "hello"])
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    assert!(install_root.join("user/bin/hello-vpkg").is_file());
    assert!(install_root.join("user/fonts/VaelMono.ttf").is_file());
    assert!(
        install_root
            .join("user/config/hello-vpkg/hello.conf")
            .is_file()
    );
    assert!(
        install_root
            .join("user/desktop/hello-vpkg-hello-vpkg.desktop")
            .is_file()
    );
    assert!(
        install_root
            .join("user/mime/hello-vpkg-vhello.xml")
            .is_file()
    );

    // 6. Verify installed package.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["verify", "hello-vpkg"])
            .status()
            .unwrap()
            .success()
    );

    // 7. List installed packages.
    let list_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args(["list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    assert!(String::from_utf8_lossy(&list_out.stdout).contains("hello-vpkg 0.1.0"));

    // 8. Uninstall cleanly.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["uninstall", "hello-vpkg"])
            .status()
            .unwrap()
            .success()
    );
    assert!(!install_root.join("user/bin/hello-vpkg").exists());
    assert!(!install_root.join("user/fonts/VaelMono.ttf").exists());
    assert!(
        !install_root
            .join("user/mime/hello-vpkg-vhello.xml")
            .exists()
    );
}

#[test]
fn external_manifest_downloads_verifies_sha256_and_installs() {
    let tmp = tempdir().unwrap();
    let archive_path = tmp.path().join("ext.tar.gz");
    let manifest_path = tmp.path().join("ext.toml");
    let install_root = tmp.path().join("root");

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        let data = b"#!/bin/sh\necho external-ok\n";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "ext-1.0/extbin", &data[..])
            .unwrap();
        tar.finish().unwrap();
    }
    let archive_bytes = enc.finish().unwrap();
    fs::write(&archive_path, &archive_bytes).unwrap();
    let sha = sha256_hex(&archive_bytes);

    fs::write(
        &manifest_path,
        format!(
            r#"
schema_version = 1
[package]
id = "ext-tool"
name = "External Tool"
version = "1.0.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "file://{url}"
sha256 = "{sha}"
format = "tar.gz"
strip_components = 1
verify_bin = "extbin"

[[install.bins]]
src = "extbin"
"#,
            url = archive_path.display()
        ),
    )
    .unwrap();

    let status = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "--allow-file-urls",
            "install",
        ])
        .arg(&manifest_path)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(install_root.join("user/bin/extbin").is_file());

    // Tampered SHA-256 must fail closed and write nothing to --root.
    let bad_manifest = tmp.path().join("ext-bad.toml");
    let bad_root = tmp.path().join("bad-root");
    fs::write(
        &bad_manifest,
        format!(
            r#"
schema_version = 1
[package]
id = "ext-tool"
name = "External Tool"
version = "1.0.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "file://{url}"
sha256 = "{bad_sha}"
format = "tar.gz"
strip_components = 1

[[install.bins]]
src = "extbin"
"#,
            url = archive_path.display(),
            bad_sha = "0".repeat(64)
        ),
    )
    .unwrap();
    let bad_status = Command::new(vget_bin())
        .arg("--root")
        .arg(&bad_root)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "--allow-file-urls",
            "install",
        ])
        .arg(&bad_manifest)
        .status()
        .unwrap();
    assert!(!bad_status.success());
    assert!(!bad_root.join("user/bin/extbin").exists());
}

#[test]
fn validates_example_external_manifest_and_plans_hello_vpkg_without_side_effects() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    assert!(
        Command::new(vget_bin())
            .arg("validate")
            .arg(repo_root.join("examples/external-tool/vpkg.toml"))
            .status()
            .unwrap()
            .success()
    );

    let plan_out = Command::new(vget_bin())
        .args(["--os", "linux", "--arch", "x86_64", "plan"])
        .arg(repo_root.join("examples/hello-vpkg/vpkg.toml"))
        .output()
        .unwrap();
    assert!(plan_out.status.success());
    let text = String::from_utf8_lossy(&plan_out.stdout);
    assert!(text.contains("plan for hello-vpkg 0.1.0"));
    assert!(text.contains("InstallBin"));
    assert!(text.contains("RegisterFileExtension"));
}

#[test]
fn packs_installs_verifies_and_uninstalls_advanced_vpkg_with_demands() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    let adv_src = repo_root.join("examples/advanced-vpkg");
    let vpkg_out = tmp.path().join("advanced-vpkg-0.1.0.vpkg");
    let install_root = tmp.path().join("adv-root");

    assert!(
        Command::new(vget_bin())
            .args(["pack"])
            .arg(&adv_src)
            .arg("-o")
            .arg(&vpkg_out)
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["--os", "linux", "--arch", "x86_64", "install"])
            .arg(&vpkg_out)
            .status()
            .unwrap()
            .success()
    );

    assert!(install_root.join("user/bin/adv-daemon").is_file());
    assert!(
        install_root
            .join("user/data/advanced-vpkg/secrets/token.txt")
            .is_file()
    );
    assert!(
        install_root
            .join("user/services/vaelget-advanced-vpkg-daemon.service")
            .is_file()
    );
    assert!(
        install_root
            .join("user/services/vaelget-advanced-vpkg-daemon.timer")
            .is_file()
    );

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["verify", "advanced-vpkg"])
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["uninstall", "advanced-vpkg"])
            .status()
            .unwrap()
            .success()
    );

    assert!(!install_root.join("user/bin/adv-daemon").exists());
    assert!(
        !install_root
            .join("user/data/advanced-vpkg/secrets")
            .exists()
    );
    assert!(
        !install_root
            .join("user/services/vaelget-advanced-vpkg-daemon.service")
            .exists()
    );
}

#[test]
fn cli_demands_pack_bin_side_by_side_use_versions_and_machine_scope() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let install_root = tmp.path().join("cli-root");

    // 1. `vget demands` reports services, tmp, folders, win_registry upfront.
    let demands_out = Command::new(vget_bin())
        .args(["--os", "linux", "--arch", "x86_64", "demands"])
        .arg(repo_root.join("examples/advanced-vpkg/vpkg.toml"))
        .output()
        .unwrap();
    assert!(demands_out.status.success());
    let demands_text = String::from_utf8_lossy(&demands_out.stdout);
    assert!(demands_text.contains("Demands for advanced-vpkg"));
    assert!(demands_text.contains("systemd unit/timer"));

    // 2. Policy flags `--deny-scripts` and `--deny-services` reject gated installs cleanly.
    assert!(
        !Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "install",
                "--deny-services"
            ])
            .arg(repo_root.join("examples/advanced-vpkg/vpkg.toml"))
            .status()
            .unwrap()
            .success()
    );

    // 3. `vget pack-bin` packs a bare executable with no manifest file.
    let bin_v1 = tmp.path().join("tiny_v1");
    let bin_v2 = tmp.path().join("tiny_v2");
    fs::write(&bin_v1, b"#!/bin/sh\necho tiny-1.0\n").unwrap();
    fs::write(&bin_v2, b"#!/bin/sh\necho tiny-2.0\n").unwrap();
    let packed_vpkg = tmp.path().join("tiny.vpkg");
    assert!(
        Command::new(vget_bin())
            .args(["pack-bin"])
            .arg(&bin_v1)
            .args(["--id", "tiny", "--version", "1.0.0", "--name", "tiny", "-o"])
            .arg(&packed_vpkg)
            .status()
            .unwrap()
            .success()
    );
    assert!(packed_vpkg.is_file());

    // 4. `vget install --side-by-side` + `vget install-bin --side-by-side` + `versions` + `use` + `uninstall --version`.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "install",
                "--side-by-side"
            ])
            .arg(&packed_vpkg)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["--os", "linux", "--arch", "x86_64", "install-bin"])
            .arg(&bin_v2)
            .args([
                "--id",
                "tiny",
                "--version",
                "2.0.0",
                "--name",
                "tiny",
                "--side-by-side"
            ])
            .status()
            .unwrap()
            .success()
    );

    let versions_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args(["versions", "tiny"])
        .output()
        .unwrap();
    assert!(versions_out.status.success());
    let ver_text = String::from_utf8_lossy(&versions_out.stdout);
    assert!(ver_text.contains("tiny 1.0.0"));
    assert!(ver_text.contains("* tiny 2.0.0"));

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["--os", "linux", "--arch", "x86_64", "use", "tiny@1.0.0"])
            .status()
            .unwrap()
            .success()
    );
    let shim_after_use = fs::read_to_string(install_root.join("user/bin/tiny")).unwrap();
    assert!(shim_after_use.contains("tiny/1.0.0/bin/tiny"));

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "uninstall",
                "tiny",
                "--version",
                "1.0.0"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        !install_root
            .join("user/installs/tiny/1.0.0/bin/tiny")
            .exists()
    );
    let shim_after_un = fs::read_to_string(install_root.join("user/bin/tiny")).unwrap();
    assert!(shim_after_un.contains("tiny/2.0.0/bin/tiny"));

    // 5. `--scope machine` installs into global/machine sandbox paths.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--scope",
                "machine",
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "install-bin"
            ])
            .arg(&bin_v1)
            .args([
                "--id",
                "sys-tiny",
                "--version",
                "1.0.0",
                "--name",
                "sys-tiny"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(install_root.join("global/bin/sys-tiny").is_file());
}
