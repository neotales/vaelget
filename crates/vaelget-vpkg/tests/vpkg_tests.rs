//! Integration tests for `vaelget-vpkg` packing, inspection, and verification.

use std::fs;

use tempfile::tempdir;
use vaelget_vpkg::{inspect, pack, verify_and_extract};

#[test]
fn packs_inspects_and_verifies_vpkg_deterministically() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("files/bin")).unwrap();
    fs::create_dir_all(src.join("scripts")).unwrap();

    fs::write(
        src.join("vpkg.toml"),
        r#"
schema_version = 1

[package]
id = "hello-vpkg"
name = "Hello Vpkg"
version = "0.1.0"
kind = "package"

[install]
script = "scripts/install.js"
"#,
    )
    .unwrap();
    fs::write(src.join("files/bin/hello"), b"#!/bin/sh\necho hello\n").unwrap();
    fs::write(
        src.join("scripts/install.js"),
        b"export function install(vg) { vg.installBin('bin/hello'); }\n",
    )
    .unwrap();

    let vpkg_a = tmp.path().join("a.vpkg");
    let vpkg_b = tmp.path().join("b.vpkg");
    let meta_a = pack(&src, &vpkg_a).unwrap();
    let meta_b = pack(&src, &vpkg_b).unwrap();
    assert_eq!(meta_a.sha256, meta_b.sha256, "builds must be reproducible");

    let info = inspect(&vpkg_a).unwrap();
    assert_eq!(info.manifest.package.id.as_str(), "hello-vpkg");
    assert!(info.checksums.contains_key("files/bin/hello"));

    // Wrong archive hash fails closed.
    let staging = tmp.path().join("staging");
    assert!(verify_and_extract(&vpkg_a, Some(&"f".repeat(64)), &staging).is_err());

    let unpacked = verify_and_extract(&vpkg_a, Some(&meta_a.sha256), &staging).unwrap();
    assert_eq!(unpacked.staging_files, vec!["bin/hello"]);
    assert!(unpacked.install_script.is_some());
    assert!(staging.join("bin/hello").is_file());
}

#[test]
fn rejects_case_insensitive_path_collisions_in_vpkg() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("collide");
    fs::create_dir_all(src.join("files/bin")).unwrap();
    fs::write(
        src.join("vpkg.toml"),
        r#"
schema_version = 1
[package]
id = "collide"
name = "Collide"
version = "0.1.0"
kind = "package"
"#,
    )
    .unwrap();
    fs::write(src.join("files/bin/Tool"), b"A").unwrap();
    fs::write(src.join("files/bin/tool"), b"B").unwrap();

    let vpkg = tmp.path().join("collide.vpkg");
    pack(&src, &vpkg).unwrap();
    let staging = tmp.path().join("staging");
    assert!(verify_and_extract(&vpkg, None, &staging).is_err());
}
