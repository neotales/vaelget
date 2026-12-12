//! Integration tests for `vaelget-registry` publishing and metapackage resolution.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tempfile::tempdir;
use vaelget_core::{CoreError, PackageId, TargetArch, TargetOs, TargetTriple};
use vaelget_manifest::{ManifestFormat, VaelManifest};
use vaelget_registry::{
    RegistryClient, ResolvedArtifact, init_registry, publish_manifest, publish_manifest_value,
    publish_vpkg,
};
use vaelget_vpkg::pack;

#[test]
fn publishes_vpkg_and_resolves_metapackage_by_target() {
    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("registry");
    init_registry(&reg_dir, "local-test", None).unwrap();

    // Create a Linux x86_64 concrete package and pack it.
    let pkg_src = tmp.path().join("hello-linux");
    fs::create_dir_all(pkg_src.join("bin")).unwrap();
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
    fs::write(pkg_src.join("bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();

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

fn manifest(id: &str, version: &str, deps: &str) -> VaelManifest {
    VaelManifest::parse(
        &format!(
            r#"schema_version = 1
[package]
id = "{id}"
name = "{id}"
version = "{version}"
kind = "meta"
{deps}
[[targets]]
os = "linux"
arch = "x86_64"
[targets.ospm]
provider = "apt"
package = "{id}"
"#
        ),
        ManifestFormat::Toml,
    )
    .unwrap()
}

fn dep(id: &str, req: &str) -> String {
    format!("\n[[dependencies]]\nid = \"{id}\"\nversion_req = \"{req}\"\n")
}

fn publish(root: &Path, id: &str, version: &str, deps: &str) {
    publish_manifest_value(root, &manifest(id, version, deps), false).unwrap();
}

fn linux() -> TargetTriple {
    TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap()
}

fn id(s: &str) -> PackageId {
    PackageId::new(s).unwrap()
}

#[test]
fn dag_linear_filter_optional_and_installed() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    publish(tmp.path(), "c", "1.0.0", "");
    publish(tmp.path(), "b", "1.0.0", &dep("c", "^1"));
    let deps = format!(
        "{}\n[[dependencies]]\nid = \"missing\"\noptional = true\n\
         [[dependencies]]\nid = \"windows-only\"\nos = [\"windows\"]\n",
        dep("b", "^1")
    );
    publish(tmp.path(), "a", "1.0.0", &deps);
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let installed = BTreeMap::from([(id("b"), "1.0.0".to_owned()), (id("a"), "1.0.0".to_owned())]);
    let result = client
        .resolve_dependency_graph(&id("a"), None, &linux(), &installed)
        .unwrap();
    assert_eq!(
        result
            .install_order
            .iter()
            .map(|n| n.id.as_str())
            .collect::<Vec<_>>(),
        ["c", "b", "a"]
    );
    assert_eq!(
        result.install_order[1].already_installed_version.as_deref(),
        Some("1.0.0")
    );
    assert!(result.install_order[2].is_root);
    assert!(result.install_order[2].already_installed_version.is_none());
    let local = manifest("local", "1.0.0", &dep("b", "^1"));
    let result = client
        .resolve_manifest_dependencies(&local, &linux(), &installed)
        .unwrap();
    assert_eq!(
        result
            .install_order
            .iter()
            .map(|n| n.id.as_str())
            .collect::<Vec<_>>(),
        ["c", "b"]
    );
}

#[test]
fn diamond_intersection_and_conflict() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    for version in ["1.1.0", "1.5.0", "2.0.0"] {
        publish(tmp.path(), "d", version, "");
    }
    publish(tmp.path(), "b", "1.0.0", &dep("d", ">=1.0, <2.0"));
    publish(tmp.path(), "c", "1.0.0", &dep("d", ">=1.2"));
    publish(
        tmp.path(),
        "a",
        "1.0.0",
        &format!("{}{}", dep("b", "*"), dep("c", "*")),
    );
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let result = client
        .resolve_dependency_graph(&id("a"), None, &linux(), &BTreeMap::new())
        .unwrap();
    assert_eq!(
        result
            .install_order
            .iter()
            .map(|n| n.id.as_str())
            .collect::<Vec<_>>(),
        ["d", "b", "c", "a"]
    );
    assert_eq!(result.install_order[0].version, "1.5.0");
    publish(tmp.path(), "c", "2.0.0", &dep("d", "^2.0"));
    let result = client
        .resolve_dependency_graph(&id("a"), None, &linux(), &BTreeMap::new())
        .unwrap();
    assert_eq!(
        result
            .install_order
            .iter()
            .find(|n| n.id == id("c"))
            .unwrap()
            .version,
        "1.0.0"
    );
}

#[test]
fn detects_exact_cycle_chains() {
    for (third, expected) in [(false, "a -> b -> a"), (true, "a -> b -> c -> a")] {
        let tmp = tempdir().unwrap();
        init_registry(tmp.path(), "test", None).unwrap();
        publish(tmp.path(), "a", "1.0.0", &dep("b", "*"));
        publish(
            tmp.path(),
            "b",
            "1.0.0",
            &dep(if third { "c" } else { "a" }, "*"),
        );
        if third {
            publish(tmp.path(), "c", "1.0.0", &dep("a", "*"));
        }
        let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
        let error = client
            .resolve_dependency_graph(&id("a"), None, &linux(), &BTreeMap::new())
            .unwrap_err();
        assert!(matches!(error, CoreError::Registry(_)));
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn resolving_changed_version_replaces_transitive_dependencies() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    publish(tmp.path(), "old", "1.0.0", "");
    publish(tmp.path(), "new", "1.0.0", "");
    publish(tmp.path(), "d", "1.0.0", &dep("old", "*"));
    publish(tmp.path(), "d", "2.0.0", &dep("new", "*"));
    publish(tmp.path(), "b", "1.0.0", &dep("d", "*"));
    publish(tmp.path(), "c", "1.0.0", &dep("d", "^1"));
    publish(
        tmp.path(),
        "a",
        "1.0.0",
        &format!("{}{}", dep("b", "*"), dep("c", "*")),
    );
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let result = client
        .resolve_dependency_graph(&id("a"), None, &linux(), &BTreeMap::new())
        .unwrap();
    assert_eq!(
        result
            .install_order
            .iter()
            .map(|n| n.id.as_str())
            .collect::<Vec<_>>(),
        ["old", "d", "b", "c", "a"]
    );
}

#[test]
fn latest_compatible_version_respects_zero_major_and_yanks() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    let path = tmp.path().join("index/p/pkg.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let versions = [
        ("0.1.1", false),
        ("0.2.0", false),
        ("1.0.0", false),
        ("1.4.0", false),
        ("1.5.0", true),
        ("2.0.0", false),
    ];
    let mut index = String::from("id = \"pkg\"\nname = \"pkg\"\n");
    for (version, yanked) in versions {
        index.push_str(&format!(
            "\n[[versions]]\nversion = \"{version}\"\nkind = \"package\"\nsha256 = \"x\"\nartifact = \"x\"\nmanifest_toml = \"\"\nyanked = {yanked}\n"
        ));
    }
    fs::write(path, index).unwrap();
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let id = PackageId::new("pkg").unwrap();
    let latest = |current, allow_major| {
        client
            .latest_compatible_version(&id, current, allow_major)
            .unwrap()
            .map(|version| version.version)
    };
    assert_eq!(latest("0.1.0", false).as_deref(), Some("0.1.1"));
    assert_eq!(latest("1.0.0", false).as_deref(), Some("1.4.0"));
    assert_eq!(latest("1.0.0", true).as_deref(), Some("2.0.0"));
    assert_eq!(latest("2.0.0", true), None);
    assert!(
        client
            .latest_compatible_version(&id, "invalid", true)
            .is_err()
    );
}

#[test]
fn installed_version_drives_transitive_graph() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    publish(tmp.path(), "old", "1.0.0", "");
    publish(tmp.path(), "new", "1.0.0", "");
    publish(tmp.path(), "b", "1.0.0", &dep("old", "*"));
    publish(tmp.path(), "b", "2.0.0", &dep("new", "*"));
    publish(tmp.path(), "a", "1.0.0", &dep("b", "*"));
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let graph = client
        .resolve_dependency_graph(
            &id("a"),
            None,
            &linux(),
            &BTreeMap::from([(id("b"), "1.0.0".to_owned())]),
        )
        .unwrap();
    assert_eq!(
        graph
            .install_order
            .iter()
            .map(|n| n.id.as_str())
            .collect::<Vec<_>>(),
        ["old", "b", "a"]
    );
    assert_eq!(graph.install_order[1].version, "1.0.0");
    assert_eq!(
        graph.install_order[1].already_installed_version.as_deref(),
        Some("1.0.0")
    );
}

#[test]
fn backtracks_parent_and_removes_stale_requirements() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    publish(tmp.path(), "c", "1.0.0", "");
    publish(tmp.path(), "c", "2.0.0", "");
    publish(tmp.path(), "b", "1.0.0", &dep("c", "^1"));
    publish(tmp.path(), "b", "2.0.0", &dep("c", "^2"));
    publish(tmp.path(), "d", "1.0.0", &dep("c", "^1"));
    publish(
        tmp.path(),
        "a",
        "1.0.0",
        &format!("{}{}", dep("b", "*"), dep("d", "*")),
    );
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let graph = client
        .resolve_dependency_graph(&id("a"), None, &linux(), &BTreeMap::new())
        .unwrap();
    assert_eq!(
        graph
            .install_order
            .iter()
            .find(|n| n.id == id("b"))
            .unwrap()
            .version,
        "1.0.0"
    );
    assert_eq!(
        graph
            .install_order
            .iter()
            .find(|n| n.id == id("c"))
            .unwrap()
            .version,
        "1.0.0"
    );
}

#[test]
fn root_and_transitive_meta_include_concrete_dependencies_and_identity() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    for name in ["meta-dep", "concrete-dep"] {
        publish(tmp.path(), name, "1.0.0", "");
    }
    let concrete = VaelManifest::parse(
        &format!(
            r#"schema_version = 1
[package]
id = "concrete"
name = "concrete"
version = "1.0.0"
kind = "external"
{}
[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.com/file"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
            dep("concrete-dep", "*")
        ),
        ManifestFormat::Toml,
    )
    .unwrap();
    publish_manifest_value(tmp.path(), &concrete, false).unwrap();
    let meta = VaelManifest::parse(
        &format!(
            r#"schema_version = 1
[package]
id = "alias"
name = "alias"
version = "1.0.0"
kind = "meta"
{}
[[targets]]
os = "linux"
arch = "x86_64"
package = "concrete"
"#,
            dep("meta-dep", "*")
        ),
        ManifestFormat::Toml,
    )
    .unwrap();
    publish_manifest_value(tmp.path(), &meta, false).unwrap();
    publish(tmp.path(), "root", "1.0.0", &dep("alias", "*"));
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    for root in ["alias", "root"] {
        let graph = client
            .resolve_dependency_graph(&id(root), None, &linux(), &BTreeMap::new())
            .unwrap();
        let names: Vec<_> = graph.install_order.iter().map(|n| n.id.as_str()).collect();
        assert!(names.contains(&"meta-dep") && names.contains(&"concrete-dep"));
        let alias = graph
            .install_order
            .iter()
            .find(|n| n.id == id("alias"))
            .unwrap();
        assert_eq!(alias.resolved_id, id("concrete"));
        assert_eq!(alias.manifest.as_ref().unwrap().package.id, id("alias"));
        assert_eq!(
            alias.concrete_manifest.as_ref().unwrap().package.id,
            id("concrete")
        );
        assert_eq!(alias.dependencies.len(), 2);
    }
}
