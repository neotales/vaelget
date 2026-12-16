//! Integration tests for `vaelget-vpkg` packing, programmatic building,
//! streaming inspection, manifest-only containers, and verification.

use std::fs;
use std::io::Cursor;

use tempfile::tempdir;
use vaelget_core::PackageId;
use vaelget_manifest::{ManifestFormat, VaelManifest};
use vaelget_vpkg::{
    VpkgBuilder, inspect, inspect_bytes, inspect_reader, pack, pack_binary, verify_and_extract,
    verify_and_extract_bytes, verify_and_extract_reader,
};

#[test]
fn packs_inspects_and_verifies_vpkg_deterministically() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::create_dir_all(src.join("files/assets")).unwrap();
    fs::create_dir_all(src.join("scripts")).unwrap();

    fs::write(
        src.join("vpkg.toml"),
        r#"
schema_version = 1

[package]
id = "neotales/hello-vpkg"
name = "Hello Vpkg"
version = "0.1.0"
kind = "package"

[install]
script = "scripts/install.js"
"#,
    )
    .unwrap();
    fs::write(src.join("bin/hello"), b"#!/bin/sh\necho hello\n").unwrap();
    fs::write(src.join("files/assets/note.txt"), b"note\n").unwrap();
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
    assert_eq!(info.manifest.package.id.as_str(), "neotales/hello-vpkg");
    assert!(info.checksums.contains_key("bin/hello"));
    assert!(info.checksums.contains_key("files/assets/note.txt"));

    // Wrong archive hash fails closed.
    let staging = tmp.path().join("staging");
    assert!(verify_and_extract(&vpkg_a, Some(&"f".repeat(64)), &staging).is_err());

    let unpacked = verify_and_extract(&vpkg_a, Some(&meta_a.sha256), &staging).unwrap();
    assert_eq!(unpacked.bin_files, vec!["hello"]);
    assert_eq!(unpacked.staging_files, vec!["bin/hello", "assets/note.txt"]);
    assert!(unpacked.install_script.is_some());
    assert!(staging.join("bin/hello").is_file());
    assert!(staging.join("assets/note.txt").is_file());
}

#[test]
fn rejects_case_insensitive_path_collisions_in_vpkg() {
    let tmp = tempdir().unwrap();
    let manifest = br#"
schema_version = 1
[package]
id = "neotales/collide"
name = "Collide"
version = "0.1.0"
kind = "package"
"#;

    // Build the tar directly so both distinct path headers are present even on
    // filesystems that treat their names as equivalent.
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, contents) in [
            ("vpkg.toml", manifest.as_slice()),
            ("files/Config.txt", b"A".as_slice()),
            ("files/config.txt", b"B".as_slice()),
            ("CHECKSUMS.sha256", b"".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, path, Cursor::new(contents))
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let vpkg_bytes = zstd::stream::encode_all(Cursor::new(tar_bytes), 0).unwrap();

    let vpkg = tmp.path().join("collide.vpkg");
    fs::write(&vpkg, vpkg_bytes).unwrap();
    assert!(inspect(&vpkg).is_err());
    let out = tmp.path().join("out");
    assert!(verify_and_extract(&vpkg, None, &out).is_err());
}

#[test]
fn rejects_decompression_bomb_in_inspect_and_extract() {
    let mut builder = VpkgBuilder::from_toml(
        r#"
schema_version = 1
[package]
id = "neotales/bomb-test"
version = "0.1.0"
"#,
    )
    .unwrap();
    // 18 MiB of zeros compresses under zstd to a few KiB (>100:1 past 16 MiB floor).
    builder
        .add_file("zero.bin", vec![0u8; 18 * 1024 * 1024], false)
        .unwrap();
    let (bytes, _) = builder.build_bytes().unwrap();
    assert!(bytes.len() < 32 * 1024);

    assert!(inspect_bytes(&bytes).is_err());
    let staging = tempdir().unwrap();
    assert!(verify_and_extract_bytes(&bytes, None, staging.path()).is_err());
}

#[test]
fn builder_matches_pack_and_supports_streaming_bytes_and_reader() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::create_dir_all(src.join("scripts")).unwrap();

    let toml_raw = r#"
schema_version = 1

[package]
id = "neotales/builder-app"
name = "Builder App"
version = "1.2.3"
kind = "package"

[install]
script = "scripts/install.js"
"#;
    let payload = b"#!/bin/sh\necho built\n";
    let script = b"export function install(vg) { vg.installBin('bin/built'); }\n";

    fs::write(src.join("vpkg.toml"), toml_raw).unwrap();
    fs::write(src.join("bin/built"), payload).unwrap();
    fs::write(src.join("scripts/install.js"), script).unwrap();

    let packed_path = tmp.path().join("packed.vpkg");
    let packed_meta = pack(&src, &packed_path).unwrap();

    let mut builder = VpkgBuilder::from_toml(toml_raw).unwrap();
    builder
        .add_bin("built", payload.to_vec())
        .unwrap()
        .add_script("install.js", script.to_vec())
        .unwrap();
    let (bytes, built_meta) = builder.build_bytes().unwrap();

    assert_eq!(built_meta.sha256, packed_meta.sha256);
    assert_eq!(built_meta.archive_bytes, packed_meta.archive_bytes);
    assert_eq!(built_meta.file_count, 2);

    let info_bytes = inspect_bytes(&bytes).unwrap();
    assert!(!info_bytes.is_manifest_only());
    assert_eq!(
        info_bytes.manifest.package.id.as_str(),
        "neotales/builder-app"
    );
    assert!(info_bytes.checksums.contains_key("bin/built"));

    let info_reader = inspect_reader(Cursor::new(&bytes)).unwrap();
    assert_eq!(info_reader, info_bytes);

    let staging_a = tmp.path().join("staging_a");
    let unpacked_a =
        verify_and_extract_bytes(&bytes, Some(&built_meta.sha256), &staging_a).unwrap();
    assert!(!unpacked_a.is_manifest_only());
    assert_eq!(unpacked_a.bin_files, vec!["built"]);
    assert_eq!(unpacked_a.staging_files, vec!["bin/built"]);
    assert!(staging_a.join("bin/built").is_file());

    let staging_b = tmp.path().join("staging_b");
    let unpacked_b =
        verify_and_extract_reader(Cursor::new(&bytes), Some(&built_meta.sha256), &staging_b)
            .unwrap();
    assert_eq!(unpacked_b.archive_sha256, unpacked_a.archive_sha256);
    assert!(staging_b.join("bin/built").is_file());

    // Also verify VpkgBuilder::new(VaelManifest) programmatic serialization roundtrip.
    let parsed = VaelManifest::parse(toml_raw, ManifestFormat::Toml).unwrap();
    let mut mem_builder = VpkgBuilder::new(parsed).unwrap();
    mem_builder
        .add_bin("bin/built", payload.to_vec())
        .unwrap()
        .add_script("scripts/install.js", script.to_vec())
        .unwrap();
    let (mem_bytes, mem_meta) = mem_builder.build_bytes().unwrap();
    let mem_info = inspect_bytes(&mem_bytes).unwrap();
    assert_eq!(mem_info.archive_sha256, mem_meta.sha256);
    assert_eq!(
        mem_info.manifest.package.id.as_str(),
        "neotales/builder-app"
    );

    // files/bin/... is rejected in both VpkgBuilder and directory pack().
    assert!(
        mem_builder
            .add_file("bin/wrong", b"x".to_vec(), true)
            .is_err(),
        "add_file must reject files/bin/*"
    );
    let bad_src = tmp.path().join("bad-src");
    fs::create_dir_all(bad_src.join("files/bin")).unwrap();
    fs::write(bad_src.join("vpkg.toml"), toml_raw).unwrap();
    fs::write(bad_src.join("files/bin/wrong"), b"x").unwrap();
    assert!(
        pack(&bad_src, &tmp.path().join("bad.vpkg")).is_err(),
        "pack() must reject files/bin/*"
    );
}

#[test]
fn packs_and_extracts_manifest_only_external_and_meta_vpkg() {
    let tmp = tempdir().unwrap();

    // 1. Manifest-only external .vpkg (with optional install script, no files/)
    let ext_toml = r#"
schema_version = 1

[package]
id = "neotales/ext-tool"
name = "External Tool"
version = "0.5.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.invalid/ext-tool.tar.gz"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[install]
script = "scripts/install.js"
"#;
    let mut ext_builder = VpkgBuilder::from_toml(ext_toml).unwrap();
    assert!(
        ext_builder
            .add_file("bin/nope", b"nope".to_vec(), true)
            .is_err(),
        "external .vpkg must reject embedded files/"
    );
    ext_builder
        .add_script("install.js", b"export function install(vg) {}\n".to_vec())
        .unwrap();
    let (ext_bytes, ext_meta) = ext_builder.build_bytes().unwrap();
    assert_eq!(ext_meta.file_count, 1);

    let ext_info = inspect_bytes(&ext_bytes).unwrap();
    assert!(ext_info.is_manifest_only());
    let ext_staging = tmp.path().join("ext_staging");
    let ext_unpacked = verify_and_extract_bytes(&ext_bytes, None, &ext_staging).unwrap();
    assert!(ext_unpacked.is_manifest_only());
    assert!(ext_unpacked.install_script.is_some());

    // 2. Directory-packed manifest-only meta .vpkg
    let meta_src = tmp.path().join("meta-src");
    fs::create_dir_all(&meta_src).unwrap();
    fs::write(
        meta_src.join("vpkg.toml"),
        r#"
schema_version = 1

[package]
id = "neotales/meta-bundle"
name = "Meta Bundle"
version = "2.0.0"
kind = "meta"

[[targets]]
os = "linux"
arch = "x86_64"
package = "neotales/ext-tool"
"#,
    )
    .unwrap();
    let meta_vpkg = tmp.path().join("meta-bundle.vpkg");
    let meta_packed = pack(&meta_src, &meta_vpkg).unwrap();
    assert_eq!(meta_packed.file_count, 0);

    let meta_info = inspect(&meta_vpkg).unwrap();
    assert!(meta_info.is_manifest_only());
    let meta_staging = tmp.path().join("meta_staging");
    let meta_unpacked =
        verify_and_extract(&meta_vpkg, Some(&meta_packed.sha256), &meta_staging).unwrap();
    assert!(meta_unpacked.is_manifest_only());
    assert!(meta_unpacked.install_script.is_none());

    // Programmatic meta builder rejects scripts too.
    let meta_parsed = meta_info.manifest;
    let mut meta_builder = VpkgBuilder::new(meta_parsed).unwrap();
    assert!(meta_builder.add_script("install.js", b"".to_vec()).is_err());
}

#[test]
fn packs_single_binary_without_manifest_file() {
    let tmp = tempdir().unwrap();
    let bin_file = tmp.path().join("mycli");
    fs::write(&bin_file, b"#!/bin/sh\necho mycli\n").unwrap();

    let out_vpkg = tmp.path().join("mycli.vpkg");
    let meta = pack_binary(
        &bin_file,
        PackageId::new("neotales/mycli").unwrap(),
        "0.3.0",
        None,
        &out_vpkg,
    )
    .unwrap();
    assert_eq!(meta.file_count, 1);

    let info = inspect(&out_vpkg).unwrap();
    assert_eq!(info.manifest.package.id.as_str(), "neotales/mycli");
    assert_eq!(info.manifest.package.version, "0.3.0");
    assert!(info.manifest.install.bin.is_some());
    assert!(info.checksums.contains_key("bin/mycli"));
}

#[test]
fn declared_payload_and_signature_sidecar() {
    use vaelget_core::SigningKeyPair;
    use vaelget_vpkg::{sign_artifact_file, verify_artifact_signature};
    let mut builder = VpkgBuilder::from_toml(
        r#"
[package]
id = "neotales/signed"
version = "1.0.0"
[install]
bin = "bin/app"
"#,
    )
    .unwrap();
    assert!(
        builder
            .build_bytes()
            .unwrap_err()
            .to_string()
            .contains("bin/app")
    );
    builder.add_bin("app", b"content").unwrap();
    let dir = tempdir().unwrap();
    let artifact = dir.path().join("signed.vpkg");
    builder.write_file(&artifact).unwrap();
    let key = SigningKeyPair::generate().unwrap();
    let (sidecar, _) = sign_artifact_file(&artifact, &key, None).unwrap();
    assert!(sidecar.ends_with("signed.vpkg.sig"));
    verify_artifact_signature(&artifact, None, &[key.public_key()]).unwrap();
    fs::write(&artifact, b"tamper").unwrap();
    assert!(verify_artifact_signature(&artifact, None, &[key.public_key()]).is_err());
}

#[test]
fn pack_validates_platform_filtered_bins_and_windows_fallback() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("bin")).unwrap();
    let manifest = "[package]\nid = \"neotales/tool\"\nversion = \"1.0.0\"\n[[install.bins]]\nsrc = \"tool\"\n";
    fs::write(src.join("vpkg.toml"), manifest).unwrap();
    fs::write(src.join("bin/tool.exe"), b"windows").unwrap();
    pack(&src, &tmp.path().join("windows.vpkg")).unwrap();
    fs::remove_file(src.join("bin/tool.exe")).unwrap();
    assert!(pack(&src, &tmp.path().join("missing.vpkg")).is_err());

    fs::write(
        src.join("vpkg.toml"),
        format!(
            "{manifest}os = [\"linux\"]\n[[install.bins]]\nsrc = \"other\"\nos = [\"windows\"]\n"
        ),
    )
    .unwrap();
    fs::write(src.join("bin/tool"), b"linux").unwrap();
    pack(&src, &tmp.path().join("linux.vpkg")).unwrap();
    fs::remove_file(src.join("bin/tool")).unwrap();
    assert!(pack(&src, &tmp.path().join("none.vpkg")).is_err());
}

#[test]
fn pack_validates_filtered_payloads_across_categories() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::create_dir_all(src.join("files/windows-data")).unwrap();
    fs::write(src.join("bin/tool"), b"linux").unwrap();
    fs::write(src.join("files/windows-data/data"), b"windows").unwrap();
    fs::write(
        src.join("vpkg.toml"),
        r#"
[package]
id = "neotales/filtered-cross-category"
version = "1.0.0"
[[install.bins]]
src = "tool"
os = ["linux"]
[[install.copy_dirs]]
src = "windows-data"
root = "data"
dest = "windows-data"
os = ["windows"]
"#,
    )
    .unwrap();
    pack(&src, &tmp.path().join("cross-category.vpkg")).unwrap();
}

#[test]
fn pack_requires_unfiltered_copy_dirs_and_a_matching_filtered_payload() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("vpkg.toml"),
        r#"
[package]
id = "neotales/missing-copy-dir"
version = "1.0.0"
[[install.copy_dirs]]
src = "missing"
root = "data"
dest = "missing"
"#,
    )
    .unwrap();
    assert!(pack(&src, &tmp.path().join("missing-copy-dir.vpkg")).is_err());

    fs::write(
        src.join("vpkg.toml"),
        r#"
[package]
id = "neotales/filtered-missing"
version = "1.0.0"
[[install.bins]]
src = "missing-bin"
os = ["linux"]
[[install.copy_dirs]]
src = "missing-dir"
root = "data"
dest = "missing-dir"
os = ["windows"]
"#,
    )
    .unwrap();
    assert!(pack(&src, &tmp.path().join("filtered-missing.vpkg")).is_err());
}

#[test]
fn canonical_vpkg_json_packs_from_yaml_and_rejects_dual_manifests() {
    use vaelget_core::{PackageId, sha256_hex};
    use vaelget_manifest::VaelManifest;
    use vaelget_vpkg::{VpkgBuilder, inspect, pack, verify_and_extract};

    let tmp = tempdir().unwrap();
    let yaml_src = tmp.path().join("yaml-pkg");
    fs::create_dir_all(yaml_src.join("bin")).unwrap();
    fs::write(yaml_src.join("bin/demo"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(
        yaml_src.join("vpkg.yaml"),
        "schema_version: 1\npackage:\n  id: neotales/yaml-demo\n  version: 1.0.0\ninstall:\n  bin: bin/demo\n",
    )
    .unwrap();

    let vpkg_path = tmp.path().join("yaml-demo.vpkg");
    let meta = pack(&yaml_src, &vpkg_path).unwrap();
    assert_eq!(meta.id, PackageId::new("neotales/yaml-demo").unwrap());
    let inspected = inspect(&vpkg_path).unwrap();
    assert!(inspected.entries.contains(&"vpkg.json".to_owned()));
    assert!(!inspected.entries.contains(&"vpkg.toml".to_owned()));

    let stage = tmp.path().join("stage");
    let unpacked = verify_and_extract(&vpkg_path, Some(&meta.sha256), &stage).unwrap();
    assert_eq!(unpacked.manifest.package.id.as_str(), "neotales/yaml-demo");
    assert_eq!(unpacked.bin_files, vec!["demo"]);

    // Builder::from_manifest_json directly works cleanly too.
    let mut direct = VpkgBuilder::from_manifest_json(
        VaelManifest::from_file(&yaml_src.join("vpkg.yaml")).unwrap(),
    )
    .unwrap();
    direct.add_bin("demo", b"bin".as_slice()).unwrap();
    let direct_path = tmp.path().join("direct.vpkg");
    direct.write_file(&direct_path).unwrap();
    assert!(
        inspect(&direct_path)
            .unwrap()
            .entries
            .contains(&"vpkg.json".to_owned())
    );

    // Manually crafted archive containing both vpkg.json and vpkg.toml must fail closed.
    let json_bytes = br#"{"schema_version":1,"package":{"id":"neotales/dual","version":"1.0.0"}}"#;
    let toml_bytes = b"[package]\nid = \"neotales/dual\"\nversion = \"1.0.0\"\n";
    let checksums = format!(
        "{}  vpkg.json\n{}  vpkg.toml\n",
        sha256_hex(json_bytes),
        sha256_hex(toml_bytes)
    );
    let dual_path = tmp.path().join("dual.vpkg");
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, contents) in [
            ("CHECKSUMS.sha256", checksums.as_bytes()),
            ("vpkg.json", json_bytes.as_slice()),
            ("vpkg.toml", toml_bytes.as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, path, Cursor::new(contents))
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let vpkg_bytes = zstd::stream::encode_all(Cursor::new(tar_bytes), 0).unwrap();
    fs::write(&dual_path, vpkg_bytes).unwrap();
    assert!(inspect(&dual_path).is_err());
    assert!(verify_and_extract(&dual_path, None, &tmp.path().join("dual-stage")).is_err());
}

#[test]
fn packs_extensionless_bins_when_windows_exe_cmd_or_bat_exists() {
    for ext in [".exe", ".cmd", ".bat"] {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("winpkg");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::write(src.join(format!("bin/tool{ext}")), b"@echo off\r\n").unwrap();
        fs::write(
            src.join("vpkg.toml"),
            "[package]\nid = \"neotales/winpkg\"\nversion = \"1.0.0\"\n[install]\nbin = \"bin/tool\"\n",
        )
        .unwrap();
        let out = tmp.path().join("winpkg.vpkg");
        pack(&src, &out).unwrap();
        assert!(
            inspect(&out)
                .unwrap()
                .entries
                .contains(&format!("bin/tool{ext}"))
        );
    }
}

#[test]
fn packs_package_with_copy_dir_dot_and_app_trampoline_bins() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("rt-pkg");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::create_dir_all(src.join("files/lib")).unwrap();
    fs::write(src.join("bin/demo-rt"), b"#!/bin/sh\necho rt\n").unwrap();
    fs::write(src.join("files/lib/runtime.dat"), b"payload").unwrap();
    fs::write(
        src.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "neotales/demo-rt"
version = "1.0.0"

[[install.copy_dirs]]
src = "."
root = "app"
dest = "."

[[install.bins]]
src = "app:bin/demo-rt"
"#,
    )
    .unwrap();

    let out = tmp.path().join("demo-rt.vpkg");
    pack(&src, &out).unwrap();
    let inspected = inspect(&out).unwrap();
    assert!(inspected.entries.contains(&"bin/demo-rt".to_owned()));
    assert!(
        inspected
            .entries
            .contains(&"files/lib/runtime.dat".to_owned())
    );

    // Missing any staging payload for copy_dirs src = "." must still fail closed.
    let empty_src = tmp.path().join("empty-rt-pkg");
    fs::create_dir_all(&empty_src).unwrap();
    fs::write(
        empty_src.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "neotales/empty-rt"
version = "1.0.0"

[[install.copy_dirs]]
src = "."
root = "app"
dest = "."
"#,
    )
    .unwrap();
    assert!(pack(&empty_src, &tmp.path().join("empty-rt.vpkg")).is_err());
}
