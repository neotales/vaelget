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

#[test]
fn show_optional_and_latest_compatible_version_optional_handle_absent_packages() {
    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    publish(tmp.path(), "present", "1.0.0", "");
    publish(tmp.path(), "present", "1.2.0", "");

    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let missing = PackageId::new("missing-local-only").unwrap();
    let present = PackageId::new("present").unwrap();

    assert!(client.show_optional(&missing).unwrap().is_none());
    assert!(
        client
            .latest_compatible_version_optional(&missing, "1.0.0", true)
            .unwrap()
            .is_none()
    );
    assert!(client.show_optional(&present).unwrap().is_some());
    assert_eq!(
        client
            .latest_compatible_version_optional(&present, "1.0.0", false)
            .unwrap()
            .map(|v| v.version)
            .as_deref(),
        Some("1.2.0")
    );
}

#[test]
fn v2_flat_feed_layout_signing_tamper_detection_and_o_deps_resolution() {
    use vaelget_core::SigningKeyPair;
    use vaelget_registry::{
        FeedDescriptor, PublishStatus, index_shard_rel_path, publish_manifest_value_idempotent,
        publish_vpkg_idempotent, sign_feed,
    };

    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("feed");
    init_registry(&reg_dir, "corp-feed", Some("https://feeds.example.invalid")).unwrap();

    // Build and sign a .vpkg artifact.
    let key = SigningKeyPair::generate().unwrap();
    let other_key = SigningKeyPair::generate().unwrap();
    let pkg_src = tmp.path().join("widget");
    fs::create_dir_all(pkg_src.join("bin")).unwrap();
    fs::write(pkg_src.join("bin/widget"), b"#!/bin/sh\necho widget\n").unwrap();
    fs::write(
        pkg_src.join("vpkg.yaml"),
        "schema_version: 1\npackage:\n  id: widget-tool\n  name: Widget Tool\n  version: 1.0.0\ninstall:\n  bin: bin/widget\n",
    )
    .unwrap();
    let vpkg_path = tmp.path().join("widget-tool-1.0.0.vpkg");
    pack(&pkg_src, &vpkg_path).unwrap();

    // Idempotent publish writes Tier 0/1/2/3 layout, and second call is Unchanged.
    assert!(
        publish_vpkg_idempotent(&reg_dir, &vpkg_path, false)
            .unwrap()
            .was_published()
    );
    assert!(matches!(
        publish_vpkg_idempotent(&reg_dir, &vpkg_path, false).unwrap(),
        PublishStatus::Unchanged(_)
    ));

    // Same version with changed content fails closed without --force, succeeds with --force.
    let pkg2_vpkg_src = tmp.path().join("widget2");
    fs::create_dir_all(pkg2_vpkg_src.join("bin")).unwrap();
    fs::write(
        pkg2_vpkg_src.join("bin/widget"),
        b"#!/bin/sh\necho mutated\n",
    )
    .unwrap();
    fs::write(
        pkg2_vpkg_src.join("vpkg.yaml"),
        "schema_version: 1\npackage:\n  id: widget-tool\n  name: Widget Tool\n  version: 1.0.0\ninstall:\n  bin: bin/widget\n",
    )
    .unwrap();
    let vpkg2 = tmp.path().join("widget-mutated.vpkg");
    pack(&pkg2_vpkg_src, &vpkg2).unwrap();
    assert!(publish_vpkg_idempotent(&reg_dir, &vpkg2, false).is_err());
    assert!(
        publish_vpkg_idempotent(&reg_dir, &vpkg2, true)
            .unwrap()
            .was_published()
    );

    // Also publish a dependency + meta package idempotently.
    let meta = manifest("alias-widget", "1.0.0", &dep("widget-tool", "^1.0"));
    assert!(
        publish_manifest_value_idempotent(&reg_dir, &meta, false)
            .unwrap()
            .was_published()
    );
    assert!(
        !publish_manifest_value_idempotent(&reg_dir, &meta, false)
            .unwrap()
            .was_published()
    );

    // Verify Cargo 2-level sharding + canonical JSON Tier 3 manifest exist.
    let widget_id = id("widget-tool");
    let shard_rel = index_shard_rel_path(&widget_id);
    assert_eq!(shard_rel, "index/wi/dg/widget-tool.ndjson");
    assert!(reg_dir.join(&shard_rel).is_file());
    assert!(
        reg_dir
            .join("packages/widget-tool/1.0.0/manifest.json")
            .is_file()
    );
    assert!(reg_dir.join("catalog.ndjson.zst").is_file());

    // Sign the feed and verify with trusted key.
    let desc = sign_feed(&reg_dir, &key, Some(3600)).unwrap();
    assert!(desc.expires_at.is_some());
    assert!(reg_dir.join("feed.json.sig").is_file());

    let client = RegistryClient::open(reg_dir.to_str().unwrap()).unwrap();
    let report = client
        .verify_feed(std::slice::from_ref(&key.public_key()), true)
        .unwrap();
    assert!(report.signature_verified);
    assert_eq!(report.package_count, 2);
    client
        .verify_client_trust(std::slice::from_ref(&key.public_key()), true)
        .unwrap();

    // Untrusted key or cross-domain package signature must fail closed.
    assert!(
        client
            .verify_feed(std::slice::from_ref(&other_key.public_key()), true)
            .is_err()
    );
    let saved_feed_sig = fs::read(reg_dir.join("feed.json.sig")).unwrap();
    let pkg_sig = key
        .sign_bytes(&fs::read(reg_dir.join("feed.json")).unwrap())
        .unwrap();
    fs::write(
        reg_dir.join("feed.json.sig"),
        serde_json::to_vec(&pkg_sig).unwrap(),
    )
    .unwrap();
    assert!(
        client
            .verify_feed(std::slice::from_ref(&key.public_key()), true)
            .is_err()
    );
    fs::write(reg_dir.join("feed.json.sig"), &saved_feed_sig).unwrap();

    // Removing catalog.ndjson.zst still allows O(deps) dependency resolution!
    let saved_catalog = fs::read(reg_dir.join("catalog.ndjson.zst")).unwrap();
    fs::remove_file(reg_dir.join("catalog.ndjson.zst")).unwrap();
    let resolved = client
        .resolve_dependency_graph(&id("alias-widget"), None, &linux(), &BTreeMap::new())
        .unwrap();
    assert_eq!(
        resolved
            .install_order
            .iter()
            .map(|n| n.id.as_str())
            .collect::<Vec<_>>(),
        vec!["widget-tool", "alias-widget"]
    );
    fs::write(reg_dir.join("catalog.ndjson.zst"), &saved_catalog).unwrap();

    // Tampering a shard without updating catalog index_sha256 fails verify_feed.
    let saved_shard = fs::read(reg_dir.join(&shard_rel)).unwrap();
    fs::write(reg_dir.join(&shard_rel), b"{}\n").unwrap();
    assert!(
        client
            .verify_feed(std::slice::from_ref(&key.public_key()), true)
            .is_err()
    );
    fs::write(reg_dir.join(&shard_rel), saved_shard).unwrap();

    // Expired signed feed fails closed.
    let mut expired: FeedDescriptor =
        serde_json::from_slice(&fs::read(reg_dir.join("feed.json")).unwrap()).unwrap();
    expired.expires_at = Some("2020-01-01T00:00:00Z".to_owned());
    let expired_bytes = serde_json::to_vec_pretty(&expired).unwrap();
    fs::write(reg_dir.join("feed.json"), &expired_bytes).unwrap();
    let exp_env = key.sign_feed_bytes(&expired_bytes).unwrap();
    fs::write(
        reg_dir.join("feed.json.sig"),
        serde_json::to_vec(&vaelget_core::FeedSignatureFile::from_single(exp_env)).unwrap(),
    )
    .unwrap();
    assert!(
        client
            .verify_client_trust(std::slice::from_ref(&key.public_key()), true)
            .is_err()
    );
}

#[cfg(not(feature = "network"))]
#[test]
fn https_registry_without_network_feature_is_unsupported() {
    let client = RegistryClient::open("https://example.invalid/registry").unwrap();
    let err = client.feed_descriptor_optional().unwrap_err();
    assert!(
        matches!(err, CoreError::Unsupported(msg) if msg.contains("network")),
        "expected Unsupported(network) error, got {err:?}"
    );
    assert!(matches!(
        client.search("anything"),
        Err(CoreError::Unsupported(_))
    ));
}
