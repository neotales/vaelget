//! Integration tests for `vaelget-registry` publishing and metapackage resolution.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tempfile::tempdir;
use vaelget_core::{CoreError, PackageId, TargetArch, TargetOs, TargetTriple};
use vaelget_manifest::{ManifestFormat, VaelManifest};
use vaelget_registry::{
    RegistryClient, ResolvedArtifact, init_registry, package_manifest_rel_path, package_shard,
    package_sig_rel_path, package_vpkg_rel_path, publish_manifest, publish_manifest_value,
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
            .join("packages/w/widget-tool/vpkg.1.0.0.json")
            .is_file()
    );
    assert!(
        reg_dir
            .join("packages/w/widget-tool/widget-tool-1.0.0.vpkg")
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

    // Removing catalog.ndjson.zst makes v2 flat-feed resolution fail closed.
    let saved_catalog = fs::read(reg_dir.join("catalog.ndjson.zst")).unwrap();
    fs::remove_file(reg_dir.join("catalog.ndjson.zst")).unwrap();
    let err = client
        .resolve_dependency_graph(&id("alias-widget"), None, &linux(), &BTreeMap::new())
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Registry(msg) if msg.contains("missing catalog")),
        "unexpected error: {err}"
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

fn external_manifest(id: &str, version: &str) -> VaelManifest {
    VaelManifest::parse(
        &format!(
            r#"schema_version = 1
[package]
id = "{id}"
name = "{id}"
version = "{version}"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.com/{id}-{version}.tar.gz"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
format = "tar.gz"
"#
        ),
        ManifestFormat::Toml,
    )
    .unwrap()
}

#[test]
fn set_package_latest_pins_older_version_idempotently_and_resolves_explicitly() {
    use vaelget_registry::{FeedDescriptor, ResolvedArtifact, set_package_latest};

    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    for version in ["1.0.0", "2.0.0"] {
        let manifest = external_manifest("pin-tool", version);
        publish_manifest_value(tmp.path(), &manifest, false).unwrap();
    }
    let pkg_id = id("pin-tool");
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();

    // Before pinning, resolve(None) picks highest non-yanked SemVer.
    match client.resolve(&pkg_id, None, &linux()).unwrap() {
        ResolvedArtifact::External { version, .. } => assert_eq!(version, "2.0.0"),
        other => panic!("expected external, got {other:?}"),
    }

    assert!(set_package_latest(tmp.path(), &pkg_id, "1.0.0").unwrap());
    let feed_after_pin: FeedDescriptor =
        serde_json::from_slice(&fs::read(tmp.path().join("feed.json")).unwrap()).unwrap();
    // Second call is a no-op and must not bump snapshot_version.
    assert!(!set_package_latest(tmp.path(), &pkg_id, "1.0.0").unwrap());
    let feed_after_noop: FeedDescriptor =
        serde_json::from_slice(&fs::read(tmp.path().join("feed.json")).unwrap()).unwrap();
    assert_eq!(
        feed_after_pin.snapshot_version,
        feed_after_noop.snapshot_version
    );
    assert_eq!(
        feed_after_pin.flat.as_ref().unwrap().catalog_sha256,
        feed_after_noop.flat.as_ref().unwrap().catalog_sha256
    );

    // resolve(None) honors explicit catalog latest; explicit reqs still select other versions.
    match client.resolve(&pkg_id, None, &linux()).unwrap() {
        ResolvedArtifact::External { version, .. } => assert_eq!(version, "1.0.0"),
        other => panic!("expected external, got {other:?}"),
    }
    match client.resolve(&pkg_id, Some("=2.0.0"), &linux()).unwrap() {
        ResolvedArtifact::External { version, .. } => assert_eq!(version, "2.0.0"),
        other => panic!("expected external, got {other:?}"),
    }
    // Dependency graph root with no version req also honors explicit latest.
    let graph = client
        .resolve_dependency_graph(&pkg_id, None, &linux(), &BTreeMap::new())
        .unwrap();
    assert_eq!(graph.install_order[0].version, "1.0.0");

    // Missing and yanked versions fail closed.
    let missing = set_package_latest(tmp.path(), &pkg_id, "9.9.9").unwrap_err();
    assert!(matches!(missing, CoreError::Registry(_)));

    // Mark 1.0.0 yanked in the shard; set_package_latest must reject it.
    let shard_rel = vaelget_registry::index_shard_rel_path(&pkg_id);
    let raw = fs::read_to_string(tmp.path().join(&shard_rel)).unwrap();
    let mut versions = vaelget_registry::feed::decode_ndjson_versions(&raw).unwrap();
    for entry in &mut versions {
        if entry.version == "1.0.0" {
            entry.yanked = true;
        }
    }
    let shard_bytes = vaelget_registry::feed::encode_ndjson_versions(&versions).unwrap();
    fs::write(tmp.path().join(&shard_rel), &shard_bytes).unwrap();
    let yanked_err = set_package_latest(tmp.path(), &pkg_id, "1.0.0").unwrap_err();
    assert!(
        matches!(&yanked_err, CoreError::Registry(msg) if msg.contains("yanked")),
        "unexpected error: {yanked_err}"
    );

    // Now catalog latest (1.0.0) points at a yanked version; verify_feed fails closed.
    let mut feed_for_verify: FeedDescriptor =
        serde_json::from_slice(&fs::read(tmp.path().join("feed.json")).unwrap()).unwrap();
    let mut catalog_for_verify = vaelget_registry::feed::decode_catalog_zst(
        &fs::read(tmp.path().join("catalog.ndjson.zst")).unwrap(),
    )
    .unwrap();
    catalog_for_verify[0].index_sha256 = vaelget_core::sha256_hex(&shard_bytes);
    let catalog_bytes = vaelget_registry::feed::encode_catalog_zst(&catalog_for_verify).unwrap();
    fs::write(tmp.path().join("catalog.ndjson.zst"), &catalog_bytes).unwrap();
    feed_for_verify.flat.as_mut().unwrap().catalog_sha256 =
        vaelget_core::sha256_hex(&catalog_bytes);
    fs::write(
        tmp.path().join("feed.json"),
        serde_json::to_vec_pretty(&feed_for_verify).unwrap(),
    )
    .unwrap();
    let err = client.verify_feed(&[], false).unwrap_err();
    assert!(
        matches!(&err, CoreError::Registry(msg) if msg.contains("yanked")),
        "unexpected error: {err}"
    );
}

#[test]
fn verify_feed_rejects_dangling_and_yanked_latest() {
    use vaelget_registry::feed::{decode_catalog_zst, encode_catalog_zst};
    use vaelget_registry::{
        CatalogEntry, FeedDescriptor, index_shard_rel_path, set_package_latest,
    };

    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    let manifest = external_manifest("broken-latest", "1.0.0");
    publish_manifest_value(tmp.path(), &manifest, false).unwrap();
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    client.verify_feed(&[], false).unwrap();

    let feed_path = tmp.path().join("feed.json");
    let catalog_path = tmp.path().join("catalog.ndjson.zst");
    let saved_feed = fs::read(&feed_path).unwrap();
    let saved_catalog = fs::read(&catalog_path).unwrap();

    // Dangling latest version: rewrite catalog with latest="9.9.9" and matching feed digest.
    let mut feed: FeedDescriptor = serde_json::from_slice(&saved_feed).unwrap();
    let mut catalog: Vec<CatalogEntry> = decode_catalog_zst(&saved_catalog).unwrap();
    assert_eq!(catalog.len(), 1);
    catalog[0].latest = "9.9.9".to_owned();
    let bad_catalog = encode_catalog_zst(&catalog).unwrap();
    fs::write(&catalog_path, &bad_catalog).unwrap();
    feed.flat.as_mut().unwrap().catalog_sha256 = vaelget_core::sha256_hex(&bad_catalog);
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed).unwrap()).unwrap();
    let err = client.verify_feed(&[], false).unwrap_err();
    assert!(
        matches!(err, CoreError::Registry(ref msg) if msg.contains("missing from shard")),
        "unexpected error: {err}"
    );
    fs::write(&catalog_path, &saved_catalog).unwrap();
    fs::write(&feed_path, &saved_feed).unwrap();

    // Yanked latest version still present in shard: verify_feed must fail closed.
    let pkg_id = id("broken-latest");
    let shard_rel = index_shard_rel_path(&pkg_id);
    let shard_path = tmp.path().join(&shard_rel);
    let mut shard_versions =
        vaelget_registry::feed::decode_ndjson_versions(&fs::read_to_string(&shard_path).unwrap())
            .unwrap();
    shard_versions[0].yanked = true;
    let shard_bytes = vaelget_registry::feed::encode_ndjson_versions(&shard_versions).unwrap();
    fs::write(&shard_path, &shard_bytes).unwrap();
    let mut feed2: FeedDescriptor = serde_json::from_slice(&fs::read(&feed_path).unwrap()).unwrap();
    let mut catalog2: Vec<CatalogEntry> =
        decode_catalog_zst(&fs::read(&catalog_path).unwrap()).unwrap();
    catalog2[0].index_sha256 = vaelget_core::sha256_hex(&shard_bytes);
    let updated_catalog = encode_catalog_zst(&catalog2).unwrap();
    fs::write(&catalog_path, &updated_catalog).unwrap();
    feed2.flat.as_mut().unwrap().catalog_sha256 = vaelget_core::sha256_hex(&updated_catalog);
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed2).unwrap()).unwrap();
    let err = client.verify_feed(&[], false).unwrap_err();
    assert!(
        matches!(err, CoreError::Registry(ref msg) if msg.contains("yanked")),
        "unexpected error: {err}"
    );
    assert!(set_package_latest(tmp.path(), &pkg_id, "1.0.0").is_err());
}

#[test]
fn resolve_and_dependency_graph_fail_closed_on_dangling_and_yanked_catalog_latest() {
    use vaelget_registry::feed::{decode_catalog_zst, encode_catalog_zst};
    use vaelget_registry::{CatalogEntry, FeedDescriptor, index_shard_rel_path};

    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    for version in ["1.0.0", "2.0.0"] {
        publish_manifest_value(
            tmp.path(),
            &external_manifest("broken-resolve", version),
            false,
        )
        .unwrap();
    }
    let pkg_id = id("broken-resolve");
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let feed_path = tmp.path().join("feed.json");
    let catalog_path = tmp.path().join("catalog.ndjson.zst");

    let mut feed: FeedDescriptor = serde_json::from_slice(&fs::read(&feed_path).unwrap()).unwrap();
    let mut catalog: Vec<CatalogEntry> =
        decode_catalog_zst(&fs::read(&catalog_path).unwrap()).unwrap();
    catalog[0].latest = "9.9.9".to_owned();
    let bad_catalog = encode_catalog_zst(&catalog).unwrap();
    fs::write(&catalog_path, &bad_catalog).unwrap();
    feed.flat.as_mut().unwrap().catalog_sha256 = vaelget_core::sha256_hex(&bad_catalog);
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed).unwrap()).unwrap();

    let resolve_err = client.resolve(&pkg_id, None, &linux()).unwrap_err();
    assert!(
        matches!(&resolve_err, CoreError::Registry(msg) if msg.contains("missing from package index")),
        "unexpected error: {resolve_err}"
    );
    let graph_err = client
        .resolve_dependency_graph(&pkg_id, None, &linux(), &BTreeMap::new())
        .unwrap_err();
    assert!(
        matches!(&graph_err, CoreError::Registry(msg) if msg.contains("missing from package index")),
        "unexpected error: {graph_err}"
    );

    // Yanked latest version still present in the shard fails closed for both paths.
    catalog[0].latest = "1.0.0".to_owned();
    let shard_rel = index_shard_rel_path(&pkg_id);
    let shard_path = tmp.path().join(&shard_rel);
    let mut shard_versions =
        vaelget_registry::feed::decode_ndjson_versions(&fs::read_to_string(&shard_path).unwrap())
            .unwrap();
    for entry in &mut shard_versions {
        if entry.version == "1.0.0" {
            entry.yanked = true;
        }
    }
    let shard_bytes = vaelget_registry::feed::encode_ndjson_versions(&shard_versions).unwrap();
    fs::write(&shard_path, &shard_bytes).unwrap();
    catalog[0].index_sha256 = vaelget_core::sha256_hex(&shard_bytes);
    let yanked_catalog = encode_catalog_zst(&catalog).unwrap();
    fs::write(&catalog_path, &yanked_catalog).unwrap();
    feed.flat.as_mut().unwrap().catalog_sha256 = vaelget_core::sha256_hex(&yanked_catalog);
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed).unwrap()).unwrap();

    let resolve_err = client.resolve(&pkg_id, None, &linux()).unwrap_err();
    assert!(
        matches!(&resolve_err, CoreError::Registry(msg) if msg.contains("yanked")),
        "unexpected error: {resolve_err}"
    );
    let graph_err = client
        .resolve_dependency_graph(&pkg_id, None, &linux(), &BTreeMap::new())
        .unwrap_err();
    assert!(
        matches!(&graph_err, CoreError::Registry(msg) if msg.contains("yanked")),
        "unexpected error: {graph_err}"
    );
}

#[test]
fn v2_flat_feed_resolution_fails_closed_when_catalog_or_entry_missing() {
    use vaelget_registry::FeedDescriptor;
    use vaelget_registry::feed::encode_catalog_zst;

    let tmp = tempdir().unwrap();
    init_registry(tmp.path(), "test", None).unwrap();
    for version in ["1.0.0", "2.0.0"] {
        publish_manifest_value(
            tmp.path(),
            &external_manifest("catalog-pkg", version),
            false,
        )
        .unwrap();
    }
    let pkg_id = id("catalog-pkg");
    let client = RegistryClient::open(tmp.path().to_str().unwrap()).unwrap();
    let feed_path = tmp.path().join("feed.json");
    let catalog_path = tmp.path().join("catalog.ndjson.zst");
    let saved_feed = fs::read(&feed_path).unwrap();
    let saved_catalog = fs::read(&catalog_path).unwrap();

    // Deleting the catalog referenced by a v2 flat feed fails closed for both resolution paths.
    fs::remove_file(&catalog_path).unwrap();
    let resolve_err = client.resolve(&pkg_id, None, &linux()).unwrap_err();
    assert!(
        matches!(&resolve_err, CoreError::Registry(msg) if msg.contains("missing catalog")),
        "unexpected resolve error: {resolve_err}"
    );
    let graph_err = client
        .resolve_dependency_graph(&pkg_id, None, &linux(), &BTreeMap::new())
        .unwrap_err();
    assert!(
        matches!(&graph_err, CoreError::Registry(msg) if msg.contains("missing catalog")),
        "unexpected dependency graph error: {graph_err}"
    );
    fs::write(&catalog_path, &saved_catalog).unwrap();

    // A catalog that omits the resolved package also fails closed instead of falling back.
    let mut feed: FeedDescriptor = serde_json::from_slice(&saved_feed).unwrap();
    let empty_catalog = encode_catalog_zst(&[]).unwrap();
    fs::write(&catalog_path, &empty_catalog).unwrap();
    feed.flat.as_mut().unwrap().catalog_sha256 = vaelget_core::sha256_hex(&empty_catalog);
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed).unwrap()).unwrap();
    let resolve_err = client.resolve(&pkg_id, None, &linux()).unwrap_err();
    assert!(
        matches!(&resolve_err, CoreError::Registry(msg) if msg.contains("missing catalog entry")),
        "unexpected resolve error: {resolve_err}"
    );
    let graph_err = client
        .resolve_dependency_graph(&pkg_id, None, &linux(), &BTreeMap::new())
        .unwrap_err();
    assert!(
        matches!(&graph_err, CoreError::Registry(msg) if msg.contains("missing catalog entry")),
        "unexpected dependency graph error: {graph_err}"
    );
}

#[cfg(unix)]
#[test]
fn set_package_latest_rejects_symlinked_targets_without_modifying_targets() {
    use std::os::unix::fs::symlink;
    use vaelget_registry::{index_shard_rel_path, set_package_latest};

    let valid_legacy = "schema_version = 1\nname = \"test\"\n\n[[packages]]\nid = \"sym-pkg\"\nname = \"sym-pkg\"\nkind = \"external\"\nlatest_version = \"2.0.0\"\ntags = []\n";
    for kind in ["feed.json", "catalog.ndjson.zst", "shard", "registry.toml"] {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("feed");
        init_registry(&root, "test", None).unwrap();
        for version in ["1.0.0", "2.0.0"] {
            publish_manifest_value(&root, &external_manifest("sym-pkg", version), false).unwrap();
        }
        let pkg_id = id("sym-pkg");
        let target_rel = match kind {
            "shard" => index_shard_rel_path(&pkg_id),
            other => other.to_owned(),
        };
        let target_path = root.join(&target_rel);
        let original = if kind == "registry.toml" {
            valid_legacy.as_bytes().to_vec()
        } else {
            fs::read(&target_path).unwrap()
        };
        let outside = tmp
            .path()
            .join(format!("outside-{}", kind.replace('.', "-")));
        fs::write(&outside, &original).unwrap();
        if fs::symlink_metadata(&target_path).is_ok() {
            fs::remove_file(&target_path).unwrap();
        }
        symlink(&outside, &target_path).unwrap();

        let err = set_package_latest(&root, &pkg_id, "1.0.0").unwrap_err();
        assert!(
            matches!(err, CoreError::Registry(_)),
            "case {kind}: unexpected error: {err:?}"
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            original,
            "case {kind}: symlink target was modified"
        );
        assert!(
            fs::symlink_metadata(&target_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "case {kind}: symlink was replaced"
        );
    }
}

#[cfg(unix)]
#[test]
fn set_package_latest_rejects_symlinked_root_ancestor_without_modifying_target() {
    use std::os::unix::fs::symlink;
    use vaelget_registry::set_package_latest;

    let tmp = tempdir().unwrap();
    let real_parent = tmp.path().join("real");
    let root = real_parent.join("feed");
    init_registry(&root, "test", None).unwrap();
    for version in ["1.0.0", "2.0.0"] {
        publish_manifest_value(&root, &external_manifest("ancestor-pkg", version), false).unwrap();
    }
    let pkg_id = id("ancestor-pkg");
    let feed_before = fs::read(root.join("feed.json")).unwrap();
    let catalog_before = fs::read(root.join("catalog.ndjson.zst")).unwrap();
    let linked_parent = tmp.path().join("linked");
    symlink(&real_parent, &linked_parent).unwrap();

    let err = set_package_latest(&linked_parent.join("feed"), &pkg_id, "1.0.0").unwrap_err();
    assert!(
        matches!(err, CoreError::Registry(_)),
        "unexpected error: {err:?}"
    );
    assert_eq!(fs::read(root.join("feed.json")).unwrap(), feed_before);
    assert_eq!(
        fs::read(root.join("catalog.ndjson.zst")).unwrap(),
        catalog_before
    );
}

#[test]
fn set_package_latest_rolls_back_partial_writes_on_failure() {
    use vaelget_registry::{FeedDescriptor, set_package_latest};

    let occupy_temp_names = |dir: &Path, file_name: &str| {
        for counter in 0..1024u64 {
            let candidate = dir.join(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));
            fs::File::create(candidate).unwrap();
        }
    };

    // Fail writing feed.json after catalog.ndjson.zst was already replaced: catalog rolls back.
    {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        init_registry(root, "test", None).unwrap();
        for version in ["1.0.0", "2.0.0"] {
            publish_manifest_value(root, &external_manifest("rollback-pkg", version), false)
                .unwrap();
        }
        let pkg_id = id("rollback-pkg");
        let feed_before = fs::read(root.join("feed.json")).unwrap();
        let catalog_before = fs::read(root.join("catalog.ndjson.zst")).unwrap();
        occupy_temp_names(root, "feed.json");

        let err = set_package_latest(root, &pkg_id, "1.0.0").unwrap_err();
        assert!(
            matches!(err, CoreError::Registry(_)),
            "unexpected error: {err:?}"
        );
        assert_eq!(fs::read(root.join("feed.json")).unwrap(), feed_before);
        assert_eq!(
            fs::read(root.join("catalog.ndjson.zst")).unwrap(),
            catalog_before
        );
    }

    // Fail writing registry.toml after catalog + feed were replaced: both roll back.
    {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        init_registry(root, "test", None).unwrap();
        for version in ["1.0.0", "2.0.0"] {
            publish_manifest_value(root, &external_manifest("legacy-pkg", version), false).unwrap();
        }
        let legacy = "schema_version = 1\nname = \"test\"\n\n[[packages]]\nid = \"legacy-pkg\"\nname = \"legacy-pkg\"\nkind = \"external\"\nlatest_version = \"2.0.0\"\ntags = []\n";
        fs::write(root.join("registry.toml"), legacy).unwrap();
        let pkg_id = id("legacy-pkg");
        let feed_before = fs::read(root.join("feed.json")).unwrap();
        let catalog_before = fs::read(root.join("catalog.ndjson.zst")).unwrap();
        occupy_temp_names(root, "registry.toml");

        let err = set_package_latest(root, &pkg_id, "1.0.0").unwrap_err();
        assert!(
            matches!(err, CoreError::Registry(_)),
            "unexpected error: {err:?}"
        );
        assert_eq!(fs::read(root.join("feed.json")).unwrap(), feed_before);
        assert_eq!(
            fs::read(root.join("catalog.ndjson.zst")).unwrap(),
            catalog_before
        );
        assert_eq!(
            fs::read_to_string(root.join("registry.toml")).unwrap(),
            legacy
        );
        let feed: FeedDescriptor = serde_json::from_slice(&feed_before).unwrap();
        assert_eq!(
            feed.flat.as_ref().unwrap().catalog_sha256,
            vaelget_core::sha256_hex(&catalog_before)
        );
    }
}

#[test]
fn tier3_package_shard_and_rel_paths_follow_27_bucket_rule() {
    for (raw, expected) in [
        ("a", "a"),
        ("age", "a"),
        ("a1-tool", "a"),
        ("zoxide", "z"),
        ("0x", "0"),
        ("7zip", "0"),
        ("1password", "0"),
        ("_internal", "0"),
    ] {
        assert_eq!(package_shard(&id(raw)), expected, "shard for {raw}");
    }

    let age = id("age");
    assert_eq!(
        package_manifest_rel_path(&age, "1.2.3").unwrap(),
        "packages/a/age/vpkg.1.2.3.json"
    );
    assert_eq!(
        package_vpkg_rel_path(&age, "1.2.3").unwrap(),
        "packages/a/age/age-1.2.3.vpkg"
    );
    assert_eq!(
        package_sig_rel_path(&age, "1.2.3").unwrap(),
        "packages/a/age/age-1.2.3.vpkg.sig"
    );

    let zip = id("7zip");
    assert_eq!(
        package_manifest_rel_path(&zip, "0.1.0").unwrap(),
        "packages/0/7zip/vpkg.0.1.0.json"
    );
    assert_eq!(
        package_vpkg_rel_path(&zip, "0.1.0").unwrap(),
        "packages/0/7zip/7zip-0.1.0.vpkg"
    );
    assert_eq!(
        package_sig_rel_path(&zip, "0.1.0").unwrap(),
        "packages/0/7zip/7zip-0.1.0.vpkg.sig"
    );
}

#[test]
fn tier3_rel_path_helpers_reject_invalid_and_traversal_versions() {
    let pkg = id("age");
    for version in [
        "../evil",
        "1.0.0/../../etc/passwd",
        "1.0.0\\evil",
        "",
        "not-semver",
    ] {
        for result in [
            package_manifest_rel_path(&pkg, version),
            package_vpkg_rel_path(&pkg, version),
            package_sig_rel_path(&pkg, version),
        ] {
            assert!(
                matches!(result, Err(CoreError::Registry(_))),
                "version {version:?} should be rejected, got {result:?}"
            );
        }
    }
}

#[test]
fn publishing_multiple_versions_shares_package_directory_without_collision() {
    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("registry");
    init_registry(&reg_dir, "test", None).unwrap();
    let pkg_id = "multi-tool";
    for version in ["1.0.0", "2.0.0"] {
        let src = tmp.path().join(format!("{pkg_id}-{version}"));
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::write(
            src.join("bin/multi-tool"),
            format!("multi-tool-{version}\n"),
        )
        .unwrap();
        fs::write(
            src.join("vpkg.toml"),
            format!(
                "schema_version = 1\n[package]\nid = \"{pkg_id}\"\nname = \"Multi Tool\"\nversion = \"{version}\"\nkind = \"package\"\n\n[[install.bins]]\nsrc = \"bin/multi-tool\"\n"
            ),
        )
        .unwrap();
        let vpkg = tmp.path().join(format!("{pkg_id}-{version}.vpkg"));
        pack(&src, &vpkg).unwrap();
        publish_vpkg(&reg_dir, &vpkg, false).unwrap();
    }

    let dir = reg_dir.join("packages/m/multi-tool");
    for version in ["1.0.0", "2.0.0"] {
        assert!(dir.join(format!("vpkg.{version}.json")).is_file());
        assert!(dir.join(format!("{pkg_id}-{version}.vpkg")).is_file());
    }
    assert!(!reg_dir.join("packages/multi-tool").exists());

    let client = RegistryClient::open(reg_dir.to_str().unwrap()).unwrap();
    client.verify_feed(&[], false).unwrap();
    let pkg = id(pkg_id);
    for (req, expected) in [(None, "2.0.0"), (Some("=1.0.0"), "1.0.0")] {
        match client.resolve(&pkg, req, &linux()).unwrap() {
            ResolvedArtifact::Vpkg {
                version, location, ..
            } => {
                assert_eq!(version, expected);
                assert!(
                    location.ends_with(&format!("packages/m/{pkg_id}/{pkg_id}-{expected}.vpkg")),
                    "unexpected artifact location: {location}"
                );
            }
            other => panic!("expected Vpkg, got {other:?}"),
        }
    }
}

#[test]
fn legacy_tier3_package_paths_remain_readable_and_verifiable() {
    use vaelget_registry::FeedDescriptor;
    use vaelget_registry::feed::{
        decode_catalog_zst, decode_ndjson_versions, encode_catalog_zst, encode_ndjson_versions,
    };

    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("registry");
    init_registry(&reg_dir, "test", None).unwrap();
    let pkg_id = "legacy-tool";
    let version = "1.0.0";
    let src = tmp.path().join("legacy-src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(src.join("bin/legacy-tool"), b"#!/bin/sh\necho legacy\n").unwrap();
    fs::write(
        src.join("vpkg.toml"),
        format!(
            "schema_version = 1\n[package]\nid = \"{pkg_id}\"\nname = \"Legacy Tool\"\nversion = \"{version}\"\nkind = \"package\"\n\n[[install.bins]]\nsrc = \"bin/legacy-tool\"\n"
        ),
    )
    .unwrap();
    let vpkg = tmp.path().join("legacy-tool-1.0.0.vpkg");
    pack(&src, &vpkg).unwrap();
    publish_vpkg(&reg_dir, &vpkg, false).unwrap();

    let pkg = id(pkg_id);
    let legacy_dir = reg_dir.join(format!("packages/{pkg_id}/{version}"));
    fs::create_dir_all(&legacy_dir).unwrap();
    let new_manifest = package_manifest_rel_path(&pkg, version).unwrap();
    let new_vpkg = package_vpkg_rel_path(&pkg, version).unwrap();
    let legacy_manifest = format!("packages/{pkg_id}/{version}/manifest.json");
    let legacy_vpkg = format!("packages/{pkg_id}/{version}/{pkg_id}-{version}.vpkg");
    fs::rename(reg_dir.join(&new_manifest), reg_dir.join(&legacy_manifest)).unwrap();
    fs::rename(reg_dir.join(&new_vpkg), reg_dir.join(&legacy_vpkg)).unwrap();
    if let Some(parent) = reg_dir.join(&new_manifest).parent() {
        let _ = fs::remove_dir(parent);
    }

    // Rewrite the shard to point at legacy Tier-3 paths and re-bind catalog + feed digests.
    let shard_rel = vaelget_registry::index_shard_rel_path(&pkg);
    let mut versions =
        decode_ndjson_versions(&fs::read_to_string(reg_dir.join(&shard_rel)).unwrap()).unwrap();
    assert_eq!(versions.len(), 1);
    versions[0].manifest = legacy_manifest;
    versions[0].artifact = legacy_vpkg.clone();
    versions[0].sig = None;
    let shard_bytes = encode_ndjson_versions(&versions).unwrap();
    fs::write(reg_dir.join(&shard_rel), &shard_bytes).unwrap();

    let mut catalog =
        decode_catalog_zst(&fs::read(reg_dir.join("catalog.ndjson.zst")).unwrap()).unwrap();
    catalog[0].index_sha256 = vaelget_core::sha256_hex(&shard_bytes);
    let catalog_bytes = encode_catalog_zst(&catalog).unwrap();
    fs::write(reg_dir.join("catalog.ndjson.zst"), &catalog_bytes).unwrap();
    let feed_path = reg_dir.join("feed.json");
    let mut feed: FeedDescriptor = serde_json::from_slice(&fs::read(&feed_path).unwrap()).unwrap();
    feed.flat.as_mut().unwrap().catalog_sha256 = vaelget_core::sha256_hex(&catalog_bytes);
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed).unwrap()).unwrap();

    let client = RegistryClient::open(reg_dir.to_str().unwrap()).unwrap();
    client.verify_feed(&[], false).unwrap();
    match client.resolve(&pkg, None, &linux()).unwrap() {
        ResolvedArtifact::Vpkg {
            version: resolved_version,
            location,
            manifest,
            ..
        } => {
            assert_eq!(resolved_version, version);
            assert!(
                location.ends_with(&legacy_vpkg),
                "unexpected location: {location}"
            );
            assert_eq!(manifest.package.id, pkg);
        }
        other => panic!("expected Vpkg, got {other:?}"),
    }
}

fn rewrite_v2_feed_shard_and_digests(
    reg_dir: &Path,
    pkg: &PackageId,
    versions: &[vaelget_registry::FlatIndexVersion],
) {
    use vaelget_registry::FeedDescriptor;
    use vaelget_registry::feed::{decode_catalog_zst, encode_catalog_zst, encode_ndjson_versions};

    let shard_rel = vaelget_registry::index_shard_rel_path(pkg);
    let shard_bytes = encode_ndjson_versions(versions).unwrap();
    fs::write(reg_dir.join(&shard_rel), &shard_bytes).unwrap();

    let mut catalog =
        decode_catalog_zst(&fs::read(reg_dir.join("catalog.ndjson.zst")).unwrap()).unwrap();
    let pos = catalog.iter().position(|e| &e.id == pkg).unwrap();
    catalog[pos].index_sha256 = vaelget_core::sha256_hex(&shard_bytes);
    let catalog_bytes = encode_catalog_zst(&catalog).unwrap();
    fs::write(reg_dir.join("catalog.ndjson.zst"), &catalog_bytes).unwrap();

    let feed_path = reg_dir.join("feed.json");
    let mut feed: FeedDescriptor = serde_json::from_slice(&fs::read(&feed_path).unwrap()).unwrap();
    feed.flat.as_mut().unwrap().catalog_sha256 = vaelget_core::sha256_hex(&catalog_bytes);
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed).unwrap()).unwrap();
}

fn sign_vpkg_for_test(key: &vaelget_core::SigningKeyPair, vpkg: &Path, sig_path: &Path) {
    let envelope = key.sign_bytes(&fs::read(vpkg).unwrap()).unwrap();
    fs::write(sig_path, serde_json::to_vec(&envelope).unwrap()).unwrap();
}

#[test]
fn legacy_signed_v2_entry_reindexes_idempotently_and_rejects_changed_signature() {
    use vaelget_core::SigningKeyPair;
    use vaelget_registry::feed::decode_ndjson_versions;
    use vaelget_registry::{PublishStatus, publish_vpkg_idempotent};

    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("registry");
    init_registry(&reg_dir, "test", None).unwrap();
    let pkg_id = "legacy-signed";
    let version = "1.0.0";
    let src = tmp.path().join("legacy-signed-src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(src.join("bin/legacy-signed"), b"#!/bin/sh\necho signed\n").unwrap();
    fs::write(
        src.join("vpkg.toml"),
        format!(
            "schema_version = 1\n[package]\nid = \"{pkg_id}\"\nname = \"Legacy Signed\"\nversion = \"{version}\"\nkind = \"package\"\n\n[[install.bins]]\nsrc = \"bin/legacy-signed\"\n"
        ),
    )
    .unwrap();
    let vpkg = tmp.path().join(format!("{pkg_id}-{version}.vpkg"));
    pack(&src, &vpkg).unwrap();
    let key = SigningKeyPair::generate().unwrap();
    let sig_path = tmp.path().join(format!("{pkg_id}-{version}.vpkg.sig"));
    sign_vpkg_for_test(&key, &vpkg, &sig_path);

    assert!(
        publish_vpkg_idempotent(&reg_dir, &vpkg, false)
            .unwrap()
            .was_published()
    );

    let pkg = id(pkg_id);
    let legacy_dir = reg_dir.join(format!("packages/{pkg_id}/{version}"));
    fs::create_dir_all(&legacy_dir).unwrap();
    let new_manifest = package_manifest_rel_path(&pkg, version).unwrap();
    let new_vpkg = package_vpkg_rel_path(&pkg, version).unwrap();
    let new_sig = package_sig_rel_path(&pkg, version).unwrap();
    let legacy_manifest = format!("packages/{pkg_id}/{version}/manifest.json");
    let legacy_vpkg = format!("packages/{pkg_id}/{version}/{pkg_id}-{version}.vpkg");
    let legacy_sig = format!("packages/{pkg_id}/{version}/{pkg_id}-{version}.vpkg.sig");
    fs::rename(reg_dir.join(&new_manifest), reg_dir.join(&legacy_manifest)).unwrap();
    fs::rename(reg_dir.join(&new_vpkg), reg_dir.join(&legacy_vpkg)).unwrap();
    fs::rename(reg_dir.join(&new_sig), reg_dir.join(&legacy_sig)).unwrap();
    if let Some(parent) = reg_dir.join(&new_manifest).parent() {
        let _ = fs::remove_dir(parent);
    }

    let shard_rel = vaelget_registry::index_shard_rel_path(&pkg);
    let mut versions =
        decode_ndjson_versions(&fs::read_to_string(reg_dir.join(&shard_rel)).unwrap()).unwrap();
    versions[0].manifest = legacy_manifest;
    versions[0].artifact = legacy_vpkg.clone();
    versions[0].sig = Some(legacy_sig);
    rewrite_v2_feed_shard_and_digests(&reg_dir, &pkg, &versions);

    match publish_vpkg_idempotent(&reg_dir, &vpkg, false).unwrap() {
        PublishStatus::Unchanged(entry) => assert_eq!(entry.artifact, legacy_vpkg),
        other => panic!("expected Unchanged, got {other:?}"),
    }

    // A different valid signature must fail closed instead of reporting unchanged content.
    let other_key = SigningKeyPair::generate().unwrap();
    sign_vpkg_for_test(&other_key, &vpkg, &sig_path);
    let err = publish_vpkg_idempotent(&reg_dir, &vpkg, false).unwrap_err();
    assert!(
        matches!(err, CoreError::Registry(_)),
        "unexpected error: {err:?}"
    );
}

#[test]
fn legacy_standalone_manifest_reindexes_unchanged_with_legacy_artifact_path() {
    use vaelget_registry::feed::decode_ndjson_versions;
    use vaelget_registry::{PublishStatus, publish_manifest_value_idempotent};

    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("registry");
    init_registry(&reg_dir, "test", None).unwrap();
    let pkg_id = "legacy-manifest";
    let version = "2.0.0";
    let manifest = external_manifest(pkg_id, version);
    assert!(
        publish_manifest_value_idempotent(&reg_dir, &manifest, false)
            .unwrap()
            .was_published()
    );

    let pkg = id(pkg_id);
    let legacy_dir = reg_dir.join(format!("packages/{pkg_id}/{version}"));
    fs::create_dir_all(&legacy_dir).unwrap();
    let new_manifest = package_manifest_rel_path(&pkg, version).unwrap();
    let legacy_manifest = format!("packages/{pkg_id}/{version}/manifest.json");
    fs::rename(reg_dir.join(&new_manifest), reg_dir.join(&legacy_manifest)).unwrap();
    if let Some(parent) = reg_dir.join(&new_manifest).parent() {
        let _ = fs::remove_dir(parent);
    }

    let shard_rel = vaelget_registry::index_shard_rel_path(&pkg);
    let mut versions =
        decode_ndjson_versions(&fs::read_to_string(reg_dir.join(&shard_rel)).unwrap()).unwrap();
    versions[0].manifest = legacy_manifest.clone();
    versions[0].artifact = legacy_manifest.clone();
    versions[0].sig = None;
    rewrite_v2_feed_shard_and_digests(&reg_dir, &pkg, &versions);

    match publish_manifest_value_idempotent(&reg_dir, &manifest, false).unwrap() {
        PublishStatus::Unchanged(entry) => assert_eq!(entry.artifact, legacy_manifest),
        other => panic!("expected Unchanged, got {other:?}"),
    }
    assert!(reg_dir.join(&legacy_manifest).is_file());
}

#[test]
fn legacy_archive_reindexes_unchanged_with_legacy_artifact_path() {
    use vaelget_registry::feed::decode_ndjson_versions;
    use vaelget_registry::{PublishStatus, publish_vpkg_idempotent};

    let tmp = tempdir().unwrap();
    let reg_dir = tmp.path().join("registry");
    init_registry(&reg_dir, "test", None).unwrap();
    let pkg_id = "legacy-archive";
    let version = "1.0.0";
    let src = tmp.path().join("legacy-archive-src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(src.join("bin/legacy-archive"), b"#!/bin/sh\necho archive\n").unwrap();
    fs::write(
        src.join("vpkg.toml"),
        format!(
            "schema_version = 1\n[package]\nid = \"{pkg_id}\"\nname = \"Legacy Archive\"\nversion = \"{version}\"\nkind = \"package\"\n\n[[install.bins]]\nsrc = \"bin/legacy-archive\"\n"
        ),
    )
    .unwrap();
    let vpkg = tmp.path().join(format!("{pkg_id}-{version}.vpkg"));
    pack(&src, &vpkg).unwrap();
    assert!(
        publish_vpkg_idempotent(&reg_dir, &vpkg, false)
            .unwrap()
            .was_published()
    );

    let pkg = id(pkg_id);
    let legacy_dir = reg_dir.join(format!("packages/{pkg_id}/{version}"));
    fs::create_dir_all(&legacy_dir).unwrap();
    let new_manifest = package_manifest_rel_path(&pkg, version).unwrap();
    let new_vpkg = package_vpkg_rel_path(&pkg, version).unwrap();
    let legacy_manifest = format!("packages/{pkg_id}/{version}/manifest.json");
    let legacy_vpkg = format!("packages/{pkg_id}/{version}/{pkg_id}-{version}.vpkg");
    fs::rename(reg_dir.join(&new_manifest), reg_dir.join(&legacy_manifest)).unwrap();
    fs::rename(reg_dir.join(&new_vpkg), reg_dir.join(&legacy_vpkg)).unwrap();
    if let Some(parent) = reg_dir.join(&new_manifest).parent() {
        let _ = fs::remove_dir(parent);
    }

    let shard_rel = vaelget_registry::index_shard_rel_path(&pkg);
    let mut versions =
        decode_ndjson_versions(&fs::read_to_string(reg_dir.join(&shard_rel)).unwrap()).unwrap();
    versions[0].manifest = legacy_manifest;
    versions[0].artifact = legacy_vpkg.clone();
    versions[0].sig = None;
    rewrite_v2_feed_shard_and_digests(&reg_dir, &pkg, &versions);

    match publish_vpkg_idempotent(&reg_dir, &vpkg, false).unwrap() {
        PublishStatus::Unchanged(entry) => assert_eq!(entry.artifact, legacy_vpkg),
        other => panic!("expected Unchanged, got {other:?}"),
    }
    assert!(reg_dir.join(&legacy_vpkg).is_file());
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
