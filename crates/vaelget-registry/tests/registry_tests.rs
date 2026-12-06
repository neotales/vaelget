//! Integration tests for `vaelget-registry` publishing and metapackage resolution.

use std::fs;

use tempfile::tempdir;
use vaelget_core::{PackageId, TargetArch, TargetOs, TargetTriple};
use vaelget_registry::{
    RegistryClient, ResolvedArtifact, init_registry, publish_manifest, publish_vpkg,
};
use vaelget_vpkg::pack;

#[test]
fn publishes_vpkg_and_resolves_metapackage_by_target() {
    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("registry");
    init_registry(&reg_dir, "local-test", None).unwrap();

    // Create a Linux x86_64 concrete package and pack it.
    let pkg_src = tmp.path().join("hello-linux");
    fs::create_dir_all(pkg_src.join("files/bin")).unwrap();
    fs::write(
        pkg_src.join("vpkg.toml"),
        r#"
schema_version = 1
[package]
id = "hello-linux-x86_64"
name = "Hello Linux"
version = "0.1.0"
kind = "package"

[[install.bins]]
src = "bin/hello"
"#,
    )
    .unwrap();
    fs::write(pkg_src.join("files/bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();

    let vpkg_file = tmp.path().join("hello-linux-x86_64-0.1.0.vpkg");
    let packed = pack(&pkg_src, &vpkg_file).unwrap();
    let pub_pkg = publish_vpkg(&reg_dir, &vpkg_file, false).unwrap();
    assert_eq!(pub_pkg.sha256, packed.sha256);

    // Publish a metapackage pointing to Linux concrete package OR Windows winget.
    let meta_manifest = tmp.path().join("hello.toml");
    fs::write(
        &meta_manifest,
        r#"
schema_version = 1
[package]
id = "hello"
name = "Hello"
version = "0.1.0"
kind = "meta"
description = "Cross-platform hello metapackage"
tags = ["demo"]

[[targets]]
os = "linux"
arch = "x86_64"
package = "hello-linux-x86_64"
version = "^0.1.0"

[[targets]]
os = "windows"
arch = "x86_64"
[targets.ospm]
provider = "winget"
package = "NeoTales.Hello"
"#,
    )
    .unwrap();
    publish_manifest(&reg_dir, &meta_manifest, false).unwrap();

    let client = RegistryClient::open(reg_dir.to_str().unwrap()).unwrap();
    let results = client.search("hello").unwrap();
    assert_eq!(results.len(), 2);

    let linux_res = client
        .resolve(
            &PackageId::new("hello").unwrap(),
            None,
            &TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        )
        .unwrap();
    match linux_res {
        ResolvedArtifact::Vpkg { id, sha256, .. } => {
            assert_eq!(id.as_str(), "hello-linux-x86_64");
            assert_eq!(sha256, packed.sha256);
        }
        other => panic!("expected Vpkg, got {other:?}"),
    }

    let win_res = client
        .resolve(
            &PackageId::new("hello").unwrap(),
            None,
            &TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap(),
        )
        .unwrap();
    match win_res {
        ResolvedArtifact::Ospm { ospm, .. } => {
            assert_eq!(ospm.provider.as_str(), "winget");
            assert_eq!(ospm.package, "NeoTales.Hello");
        }
        other => panic!("expected Ospm, got {other:?}"),
    }
}
