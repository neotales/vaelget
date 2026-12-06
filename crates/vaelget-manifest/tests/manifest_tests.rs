//! Integration tests for `vaelget-manifest` schema, metapackage, and IR compilation.

use std::collections::BTreeMap;

use vaelget_core::{InstallScope, SafeRoot, TargetArch, TargetOs, TargetTriple};
use vaelget_manifest::{
    CompletionShell, DemandCategory, DemandRisk, InstallAction, ManifestDemands, ManifestFormat,
    PackageKind, RegistryHive, RegistryValueData, VaelManifest, compile_declarative_actions,
    compile_declarative_actions_for_target, validate_action_with_demands,
};

#[test]
fn parses_and_resolves_metapackage_by_target_specificity() {
    let toml = r#"
schema_version = 1

[package]
id = "ripgrep"
name = "ripgrep"
version = "14.1.0"
kind = "meta"

[[targets]]
os = "linux"
arch = "x86_64"
abi = "musl"
package = "ripgrep-linux-x86_64-musl"
version = "^14.1.0"

[[targets]]
os = "linux"
arch = "x86_64"
package = "ripgrep-linux-x86_64"

[[targets]]
os = "windows"
arch = "x86_64"
[targets.ospm]
provider = "winget"
package = "BurntSushi.ripgrep.MSVC"
"#;

    let manifest = VaelManifest::parse(toml, ManifestFormat::Toml).unwrap();
    assert_eq!(manifest.package.kind, PackageKind::Meta);

    let musl = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, Some("musl".into())).unwrap();
    assert_eq!(
        manifest
            .resolve_meta_target(&musl)
            .unwrap()
            .package
            .as_ref()
            .unwrap()
            .as_str(),
        "ripgrep-linux-x86_64-musl"
    );

    let gnu = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, Some("gnu".into())).unwrap();
    assert_eq!(
        manifest
            .resolve_meta_target(&gnu)
            .unwrap()
            .package
            .as_ref()
            .unwrap()
            .as_str(),
        "ripgrep-linux-x86_64"
    );

    let win = TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap();
    assert_eq!(
        manifest
            .resolve_meta_target(&win)
            .unwrap()
            .ospm
            .as_ref()
            .unwrap()
            .provider
            .as_str(),
        "winget"
    );
}

#[test]
fn external_manifest_requires_sha256_and_compiles_actions() {
    let missing_sha = r#"
schema_version = 1
[package]
id = "demo"
name = "Demo"
version = "1.0.0"
kind = "external"
[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.org/demo.tar.gz"
"#;
    assert!(VaelManifest::parse(missing_sha, ManifestFormat::Toml).is_err());

    let valid = format!(
        r#"
schema_version = 1
[package]
id = "demo"
name = "Demo"
version = "1.0.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.org/demo.tar.gz"
sha256 = "{sha}"
format = "tar.gz"

[[install.bins]]
src = "demo"

[[install.configs]]
path = "demo.toml"
content = "os = \"{{{{os}}}}\""
template = true
"#,
        sha = "a".repeat(64)
    );
    let m = VaelManifest::parse(&valid, ManifestFormat::Toml).unwrap();
    let mut vars = BTreeMap::new();
    vars.insert("os".into(), "linux".into());
    let actions = compile_declarative_actions(&m.install, &vars).unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(
        actions[1],
        InstallAction::WriteFile {
            root: SafeRoot::Config,
            dest: "demo.toml".into(),
            content: "os = \"linux\"".into(),
            executable: false,
            overwrite: false,
        }
    );
}

#[test]
fn demands_gate_enforces_tmp_folders_services_and_registry() {
    let empty_demands = ManifestDemands::default();

    let tmp_action = InstallAction::CopyFile {
        src: "tmp:bin/tool".into(),
        root: SafeRoot::Bin,
        dest: "tool".into(),
        executable: true,
        overwrite: false,
    };
    assert!(validate_action_with_demands(&tmp_action, InstallScope::User, &empty_demands).is_err());

    let reg_action = InstallAction::SetRegistryValue {
        hive: RegistryHive::Hkcu,
        subkey: r"Software\NeoTales\Hello".into(),
        name: "Version".into(),
        value: RegistryValueData::String("1.0.0".into()),
        overwrite: true,
    };
    assert!(validate_action_with_demands(&reg_action, InstallScope::User, &empty_demands).is_err());

    let mut reg_demands = ManifestDemands::default();
    reg_demands
        .win_registry
        .push(r"Software\NeoTales\Hello".into());
    assert!(validate_action_with_demands(&reg_action, InstallScope::User, &reg_demands).is_ok());
    // Cross-hive HKCU in Global scope must fail closed!
    assert!(validate_action_with_demands(&reg_action, InstallScope::Global, &reg_demands).is_err());

    // Unknown fields in InstallAction JSON must fail closed.
    let unknown_field_json = r#"{"action":"create_dir","root":"data","path":"sub","extra":123}"#;
    assert!(serde_json::from_str::<InstallAction>(unknown_field_json).is_err());
}

#[test]
fn supports_minimal_binary_shorthand_platform_filters_and_demands_report() {
    // Ultra-minimal manifest (no schema_version, no package.name, shorthand install.bin + bins)
    let minimal_toml = r#"
[package]
id = "quick-tool"
version = "0.4.2"

[demands]
env = true
services = true
machine = true

[install]
bin = "bin/quick-tool"
bins = ["bin/extra", { src = "bin/win-only.exe", name = "extra.exe", os = ["windows"] }]

[[install.completions]]
src = "share/quick.fish"
shell = "fish"
os = ["linux", "macos"]

[[install.man_pages]]
src = "man/quick.1"
section = 1
os = ["linux", "macos"]

[[install.env]]
key = "QUICK_HOME"
value = "{{version}}"

[[install.add_to_path]]
root = "bin"

[[install.services]]
name = "cleanup"
description = "Weekly Cleanup"
exec = "quick-tool"
trigger = { kind = "weekly", weekday = 0, hour = 2, minute = 15 }
"#;

    let manifest = VaelManifest::parse(minimal_toml, ManifestFormat::Toml).unwrap();
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.package.name, "quick-tool");

    let mut vars = BTreeMap::new();
    vars.insert("version".into(), "0.4.2".into());

    let linux = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let linux_actions =
        compile_declarative_actions_for_target(&manifest.install, &linux, &vars).unwrap();
    assert!(
        linux_actions
            .iter()
            .any(|a| matches!(a, InstallAction::InstallBin { src, .. } if src == "bin/quick-tool"))
    );
    assert!(
        !linux_actions.iter().any(
            |a| matches!(a, InstallAction::InstallBin { src, .. } if src == "bin/win-only.exe")
        ),
        "windows-only binary must be filtered out on linux"
    );
    assert!(linux_actions.iter().any(|a| matches!(
        a,
        InstallAction::InstallCompletion {
            shell: CompletionShell::Fish,
            ..
        }
    )));

    let windows = TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap();
    let win_actions =
        compile_declarative_actions_for_target(&manifest.install, &windows, &vars).unwrap();
    assert!(
        win_actions.iter().any(
            |a| matches!(a, InstallAction::InstallBin { src, .. } if src == "bin/win-only.exe")
        )
    );
    assert!(
        !win_actions
            .iter()
            .any(|a| matches!(a, InstallAction::InstallManPage { .. }))
    );

    // Enforcing demands.machine rejects User scope.
    assert!(
        validate_action_with_demands(&linux_actions[0], InstallScope::User, &manifest.demands)
            .is_err()
    );
    assert!(
        validate_action_with_demands(&linux_actions[0], InstallScope::Global, &manifest.demands)
            .is_ok()
    );

    // Report surfaces scope, scheduler, env, and integration cleanly.
    let report = manifest.demands_report(InstallScope::Global, &windows);
    assert_eq!(report.highest_risk, DemandRisk::High);
    assert!(report.has_high_risk());
    assert!(
        report
            .items
            .iter()
            .any(|i| i.category == DemandCategory::Scheduler)
    );
    assert!(
        report
            .items
            .iter()
            .any(|i| i.category == DemandCategory::Environment)
    );
    let human = report.format_human();
    assert!(human.contains("Windows Task Scheduler"));
    assert!(human.contains("Sunday at 02:15"));
}
