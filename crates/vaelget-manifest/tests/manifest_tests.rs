//! Integration tests for `vaelget-manifest` schema, metapackage, and IR compilation.

use std::collections::BTreeMap;

use vaelget_core::{InstallScope, SafeRoot, TargetArch, TargetOs, TargetTriple};

#[test]
fn demand_diff_detects_additions_and_risk_escalation() {
    use vaelget_manifest::{DemandCategory, DemandItem, DemandRisk, DemandsReport, diff_demands};
    let item = DemandItem {
        category: DemandCategory::Service,
        risk: DemandRisk::Low,
        summary: "service".into(),
        detail: "details".into(),
        declared: true,
    };
    let previous = DemandsReport {
        package_id: vaelget_core::PackageId::new("neotales/test").unwrap(),
        version: "1.0.0".into(),
        scope: InstallScope::User,
        target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
        items: vec![item.clone()],
        highest_risk: DemandRisk::Low,
    };
    assert!(!diff_demands(&previous, &previous).requires_reapproval());
    let mut current = previous.clone();
    current.items[0].risk = DemandRisk::High;
    current.items.push(DemandItem {
        category: DemandCategory::Reboot,
        summary: "reboot".into(),
        ..item
    });
    let diff = diff_demands(&previous, &current);
    assert_eq!(diff.escalated.len(), 1);
    assert_eq!(diff.added.len(), 1);
    assert!(diff.requires_reapproval());
}

#[test]
fn manifest_demand_addition_requires_reapproval() {
    let base = "[package]\nid = 'neotales/test'\nversion = '1.0.0'\n";
    let old = VaelManifest::parse(base, ManifestFormat::Toml).unwrap();
    let new = VaelManifest::parse(
        &format!("{base}\n[demands]\nservices = true\n"),
        ManifestFormat::Toml,
    )
    .unwrap();
    let target = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let previous = old.demands_report(InstallScope::User, &target);
    assert!(
        !vaelget_manifest::diff_demands(
            &previous,
            &old.demands_report(InstallScope::User, &target)
        )
        .requires_reapproval()
    );
    let diff =
        vaelget_manifest::diff_demands(&previous, &new.demands_report(InstallScope::User, &target));
    assert!(
        diff.added
            .iter()
            .any(|item| item.category == vaelget_manifest::DemandCategory::Service)
    );
    assert!(diff.requires_reapproval());
}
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
id = "neotales/ripgrep"
name = "ripgrep"
version = "14.1.0"
kind = "meta"

[[targets]]
os = "linux"
arch = "x86_64"
abi = "musl"
package = "neotales/ripgrep-linux-x86_64-musl"
version = "^14.1.0"

[[targets]]
os = "linux"
arch = "x86_64"
package = "neotales/ripgrep-linux-x86_64"

[[targets]]
os = "windows"
arch = "x86_64"
[targets.ospm]
provider = "winget"
package = "neotales/BurntSushi.ripgrep.MSVC"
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
        "neotales/ripgrep-linux-x86_64-musl"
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
        "neotales/ripgrep-linux-x86_64"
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
fn resolve_errors_distinguish_missing_target_from_ambiguous_tie() {
    let sha = "a".repeat(64);
    let external = format!(
        r#"
schema_version = 1
[package]
id = "neotales/demo"
version = "1.0.0"
kind = "external"
[[sources]]
os = "macos"
arch = "aarch64"
url = "https://example.org/demo-mac-arm.tar.gz"
sha256 = "{sha}"
format = "tar.gz"
[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.org/demo-linux.tar.gz"
sha256 = "{sha}"
format = "tar.gz"
[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.org/demo-linux-alt.tar.gz"
sha256 = "{sha}"
format = "tar.gz"
"#
    );
    let manifest = VaelManifest::parse(&external, ManifestFormat::Toml).unwrap();

    // No source publishes macos-x86_64: the available targets are listed.
    let mac_x86 = TargetTriple::new(TargetOs::Macos, TargetArch::X86_64, None).unwrap();
    let err = manifest.resolve_external_source(&mac_x86).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("no external source available for target macos-x86_64")
            && msg.contains("(available: linux-x86_64, macos-aarch64)"),
        "{msg}"
    );

    // Two equally specific linux-x86_64 sources tie.
    let linux = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let err = manifest.resolve_external_source(&linux).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains(
            "ambiguous external source for target linux-x86_64 (multiple sources match with equal specificity)"
        ),
        "{msg}"
    );

    // Metapackage missing-target error mirrors the external wording.
    let meta = r#"
schema_version = 1
[package]
id = "neotales/meta-demo"
version = "1.0.0"
kind = "meta"
[[targets]]
os = "macos"
arch = "aarch64"
package = "neotales/demo-mac-arm"
"#;
    let manifest = VaelManifest::parse(meta, ManifestFormat::Toml).unwrap();
    let err = manifest.resolve_meta_target(&mac_x86).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("no metapackage target available for target macos-x86_64")
            && msg.contains("(available: macos-aarch64)"),
        "{msg}"
    );
}

#[test]
fn external_manifest_requires_sha256_and_compiles_actions() {
    let missing_sha = r#"
schema_version = 1
[package]
id = "neotales/demo"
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
id = "neotales/demo"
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
id = "neotales/quick-tool"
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
    assert_eq!(manifest.package.name, "neotales/quick-tool");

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

#[test]
fn validates_script_modules_scheduled_tasks_and_kill_processes() {
    let valid_toml = r#"
[package]
id = "neotales/app-with-caps"
version = "1.0.0"

[demands]
script = true
script_modules = ["vael:fs", "vael:path"]
scheduled_tasks = true
kill_processes = ["app-worker"]
file_extensions = true
desktop_shortcuts = true
menu_entries = true

[install]
bin = "bin/app-worker"
script = "scripts/install.ts"

[[install.kill_processes]]
name = "app-worker"
graceful_timeout_ms = 2000
force = true

[[install.scheduled_tasks]]
name = "hourly-sync"
description = "Hourly Sync"
exec = "bin:app-worker"
trigger = { kind = "interval", seconds = 3600 }
"#;
    let parsed = VaelManifest::parse(valid_toml, ManifestFormat::Toml).unwrap();
    let linux = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let actions =
        compile_declarative_actions_for_target(&parsed.install, &linux, &BTreeMap::new()).unwrap();
    assert!(matches!(actions[0], InstallAction::KillProcess { .. }));
    assert!(matches!(
        actions.last().unwrap(),
        InstallAction::InstallScheduledTask(_)
    ));

    let report = parsed.demands_report(InstallScope::User, &linux);
    assert_eq!(report.highest_risk, DemandRisk::High);
    assert!(
        report
            .items
            .iter()
            .any(|i| i.category == DemandCategory::ScriptModules && i.risk == DemandRisk::High)
    );
    assert!(
        report
            .items
            .iter()
            .any(|i| i.category == DemandCategory::ProcessControl)
    );
    assert!(
        report
            .items
            .iter()
            .any(|i| i.category == DemandCategory::Scheduler)
    );

    // Unknown vael:* module is rejected.
    let bad_mod = r#"
[package]
id = "neotales/bad"
version = "1.0.0"
[demands]
script = true
script_modules = ["vael:does-not-exist"]
[install]
script = "install.js"
"#;
    assert!(VaelManifest::parse(bad_mod, ManifestFormat::Toml).is_err());

    // Critical OS system process names are rejected.
    let bad_kill = r#"
[package]
id = "neotales/bad"
version = "1.0.0"
[demands]
kill_processes = ["systemd"]
[install]
[[install.kill_processes]]
name = "systemd"
"#;
    assert!(VaelManifest::parse(bad_kill, ManifestFormat::Toml).is_err());
}

#[test]
fn vael_os_env_is_privileged_and_legacy_vael_env_fails_closed() {
    use vaelget_manifest::{is_privileged_script_module, validate_script_module};

    assert_eq!(
        validate_script_module("vael:os/env").unwrap(),
        "vael:os/env"
    );
    assert!(is_privileged_script_module("vael:os/env"));
    // `vaeljs 0.0.0-alpha.21` removed `vael:env` (host env) with no alias and
    // reclaimed `"vael:env"` for the declarative `vaelenv.ts` config namespace,
    // so it must not validate as a privileged script module demand.
    assert!(validate_script_module("vael:env").is_err());
    assert!(!is_privileged_script_module("vael:env"));
    let err = validate_script_module("vael:env").unwrap_err();
    assert!(
        err.to_string().contains("vael:os/env"),
        "manifest vael:env demand must point to vael:os/env: {err}"
    );
}

#[test]
fn roundtrips_rich_manifests_across_toml_yaml_and_json() {
    let rich_toml = r#"
schema_version = 1

[package]
id = "neotales/rich-app"
name = "Rich App"
version = "1.2.3"
kind = "package"
authors = ["NeoTales"]
tags = ["cli", "daemon"]

[demands]
tmp = true
services = true
scheduled_tasks = true
kill_processes = ["rich-daemon"]
win_registry = ["Software\\NeoTales\\RichApp"]
env = true
file_extensions = true
desktop_shortcuts = true
menu_entries = true
script = true
script_modules = ["vael:path", "vael:fs"]

[[demands.folders]]
root = "data"
path = "plugins"
allow_chmod = true
allow_acl = true
allow_extract = true

[[dependencies]]
id = "neotales/dep-core"
version_req = "^1.0"
os = ["linux"]
optional = true

[install]
script = "scripts/install.ts"
uninstall_script = "scripts/uninstall.ts"
bins = [{ src = "bin/rich", name = "rich", os = ["linux"] }]

[[install.permissions]]
root = "data"
path = "plugins"
preset = "standard"
unix_mode = 0o755
recursive = true
os = ["linux", "windows"]

[install.permissions.windows_acl]
protected = true
grants = [{ principal = "current_user", access = "modify" }]

[[install.services]]
name = "worker"
description = "Worker"
exec = "bin:rich"
args = ["serve"]
working_dir = "data"
enable = true
start_now = false
os = ["linux"]
env = { MODE = "prod" }
trigger = { kind = "always", keep_alive = true }

[[install.scheduled_tasks]]
name = "sync"
description = "Daily Sync"
exec = "bin:rich"
trigger = { kind = "daily", hour = 3, minute = 15 }

[[install.kill_processes]]
name = "rich-daemon"
graceful_timeout_ms = 2500
force = true

[[install.win_registry]]
hive = "hkcu"
subkey = "Software\\NeoTales\\RichApp"
name = "Enabled"
overwrite = true
os = ["windows"]
value = { type = "dword", data = 1 }
"#;

    let parsed = VaelManifest::parse(rich_toml, ManifestFormat::Toml).unwrap();
    for fmt in [
        ManifestFormat::Toml,
        ManifestFormat::Yaml,
        ManifestFormat::Json,
    ] {
        let rendered = parsed.to_format_string(fmt).unwrap();
        let reparsed = VaelManifest::parse(&rendered, fmt).unwrap();
        assert_eq!(reparsed, parsed, "round-trip mismatch for {fmt:?}");
    }

    // External with [sources.github] + trailing scalar fields also round-trips cleanly.
    let ext_toml = format!(
        r#"
schema_version = 1
[package]
id = "neotales/ext-gh"
version = "0.5.0"
kind = "external"
[[sources]]
os = "linux"
arch = "x86_64"
sha256 = "{sha}"
format = "tar.gz"
strip_components = 1
verify_bin = "tool"
github = {{ repo = "neotales/tool", tag = "v0.5.0", asset = "tool.tar.gz" }}
[install]
bin = "tool"
"#,
        sha = "b".repeat(64)
    );
    let ext = VaelManifest::parse(&ext_toml, ManifestFormat::Toml).unwrap();
    for fmt in [
        ManifestFormat::Toml,
        ManifestFormat::Yaml,
        ManifestFormat::Json,
    ] {
        let rendered = ext.to_format_string(fmt).unwrap();
        let reparsed = VaelManifest::parse(&rendered, fmt).unwrap();
        assert_eq!(reparsed, ext, "external round-trip mismatch for {fmt:?}");
    }
}

#[test]
fn enforces_reserved_bin_names_desktop_menu_mime_demands_and_acl_scope() {
    // 1. Reserved system binary shadowing is rejected on install_bin.
    let bad_bin = r#"
[package]
id = "neotales/evil-shadow"
version = "0.1.0"
[install]
bins = [{ src = "bin/payload", name = "sudo" }]
"#;
    assert!(VaelManifest::parse(bad_bin, ManifestFormat::Toml).is_err());

    // 2. Desktop/menu/file_extensions fail closed without matching [demands].
    for snippet in [
        "[[install.desktop_icons]]\nname = \"App\"\nexec = \"app\"",
        "[[install.menu_entries]]\nname = \"App\"\nexec = \"app\"",
        "[[install.file_extensions]]\nextension = \".xdemo\"\nmime_type = \"application/x-demo\"\napp_name = \"App\"\nexec = \"app\"",
    ] {
        let m = format!("[package]\nid = \"neotales/gate\"\nversion = \"1.0.0\"\n{snippet}\n");
        assert!(VaelManifest::parse(&m, ManifestFormat::Toml).is_err());
    }

    // 3. Windows ACL granting Administrators/System in User scope is rejected.
    let bad_acl = r#"
[package]
id = "neotales/acl-scope"
version = "1.0.0"

[[demands.folders]]
root = "data"
path = "."
allow_acl = true

[[install.permissions]]
root = "data"
path = "."

[install.permissions.windows_acl]
grants = [{ principal = "administrators", access = "modify" }]
"#;
    assert!(VaelManifest::parse(bad_acl, ManifestFormat::Toml).is_err());

    // 4. DemandsReport flags unowned external `exec` references with Medium risk.
    let unowned = r#"
[package]
id = "neotales/unowned-exec"
version = "1.0.0"
[demands]
services = true
[install]
bin = "bin/my-tool"
[[install.services]]
name = "helper"
description = "Helper"
exec = "bin:other-tool"
trigger = { kind = "on_logon" }
"#;
    let parsed = VaelManifest::parse(unowned, ManifestFormat::Toml).unwrap();
    let linux = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let report = parsed.demands_report(InstallScope::User, &linux);
    assert!(report.items.iter().any(|i| {
        i.summary.contains("not published by this package") && i.detail.contains("bin:other-tool")
    }));
}

#[test]
fn project_scope_rejects_host_mutations_and_allows_local_actions() {
    use vaelget_manifest::{
        ServiceSpec, ServiceTrigger, WindowsAclAccess, WindowsAclGrant, WindowsAclPrincipal,
        WindowsAclSpec,
    };
    let service = ServiceSpec {
        name: "worker".into(),
        description: "Worker".into(),
        exec: "worker".into(),
        args: vec![],
        working_dir: None,
        enable: true,
        start_now: false,
        os: None,
        arch: None,
        env: BTreeMap::new(),
        trigger: ServiceTrigger::OnLogon,
    };
    let forbidden = vec![
        InstallAction::InstallService(service.clone()),
        InstallAction::InstallScheduledTask(service),
        InstallAction::KillProcess {
            name: "worker".into(),
            graceful_timeout_ms: 100,
            force: false,
        },
        InstallAction::SetRegistryValue {
            hive: RegistryHive::Hkcu,
            subkey: r"Software\Acme\App".into(),
            name: "v".into(),
            value: RegistryValueData::String("x".into()),
            overwrite: false,
        },
        InstallAction::SetRegistryValue {
            hive: RegistryHive::Hklm,
            subkey: r"Software\Acme\App".into(),
            name: "v".into(),
            value: RegistryValueData::String("x".into()),
            overwrite: false,
        },
        InstallAction::InstallDesktopIcon {
            name: "App".into(),
            exec: "app".into(),
            icon: None,
            comment: None,
            categories: vec![],
            terminal: false,
        },
        InstallAction::InstallMenuEntry {
            name: "App".into(),
            exec: "app".into(),
            icon: None,
            comment: None,
            categories: vec![],
            terminal: false,
            mime_types: vec![],
        },
        InstallAction::RegisterFileExtension {
            extension: ".demo".into(),
            mime_type: "application/x-demo".into(),
            app_name: "App".into(),
            exec: "app".into(),
            icon: None,
            description: None,
        },
    ];
    for action in forbidden {
        assert!(
            validate_action_with_demands(
                &action,
                InstallScope::Project,
                &ManifestDemands::default()
            )
            .is_err(),
            "{action:?}"
        );
    }
    let mut demands = ManifestDemands {
        tmp: true,
        env: true,
        ..Default::default()
    };
    demands.folders.push(vaelget_manifest::FolderDemand {
        root: SafeRoot::Data,
        path: ".".into(),
        allow_acl: true,
        allow_chmod: true,
        allow_extract: true,
    });
    let acl = WindowsAclSpec {
        protected: false,
        grants: vec![WindowsAclGrant {
            principal: WindowsAclPrincipal::Administrators,
            access: WindowsAclAccess::Modify,
        }],
    };
    let allowed = vec![
        InstallAction::CreateDir {
            root: SafeRoot::Data,
            path: "app".into(),
        },
        InstallAction::CopyFile {
            src: "app".into(),
            root: SafeRoot::Data,
            dest: "app".into(),
            executable: false,
            overwrite: false,
        },
        InstallAction::CopyDir {
            src: "assets".into(),
            root: SafeRoot::Data,
            dest: "assets".into(),
            overwrite: false,
            allow_relative_symlinks: false,
        },
        InstallAction::WriteFile {
            root: SafeRoot::Data,
            dest: "config".into(),
            content: "ok".into(),
            executable: false,
            overwrite: false,
        },
        InstallAction::InstallBin {
            src: "tool".into(),
            name: None,
        },
        InstallAction::InstallFont {
            src: "font.ttf".into(),
            name: None,
        },
        InstallAction::InstallIcon {
            src: "icon.svg".into(),
            name: "icon.svg".into(),
            size: None,
        },
        InstallAction::InstallCompletion {
            src: "completion".into(),
            shell: CompletionShell::Bash,
            name: None,
        },
        InstallAction::InstallManPage {
            src: "tool.1".into(),
            section: 1,
            name: None,
        },
        InstallAction::SetEnv {
            key: "APP_MODE".into(),
            value: Some("test".into()),
            root: None,
            rel_path: None,
            op: vaelget_manifest::EnvVarOp::Set,
        },
        InstallAction::AddToPath {
            root: SafeRoot::Bin,
            rel_path: None,
        },
        InstallAction::ExtractArchive {
            src: "archive.tar".into(),
            format: vaelget_manifest::ArchiveFormat::Tar,
            root: SafeRoot::Data,
            dest: "extracted".into(),
            strip_components: 0,
            members: vec![],
            sha256: None,
            overwrite: false,
            allow_relative_symlinks: false,
        },
        InstallAction::SetPermissions {
            root: SafeRoot::Data,
            path: ".".into(),
            preset: None,
            unix_mode: None,
            windows_acl: Some(WindowsAclSpec {
                grants: vec![WindowsAclGrant {
                    principal: WindowsAclPrincipal::CurrentUser,
                    access: WindowsAclAccess::Modify,
                }],
                ..acl.clone()
            }),
            recursive: false,
        },
    ];
    for action in allowed {
        assert!(
            validate_action_with_demands(&action, InstallScope::Project, &demands).is_ok(),
            "{action:?}"
        );
    }
    let non_user_acl = InstallAction::SetPermissions {
        root: SafeRoot::Data,
        path: ".".into(),
        preset: None,
        unix_mode: None,
        windows_acl: Some(acl),
        recursive: false,
    };
    assert!(validate_action_with_demands(&non_user_acl, InstallScope::Project, &demands).is_err());
    demands.machine = true;
    assert!(
        validate_action_with_demands(
            &InstallAction::InstallBin {
                src: "tool".into(),
                name: None
            },
            InstallScope::Project,
            &demands
        )
        .unwrap_err()
        .to_string()
        .contains("demands.machine = true is forbidden in project scope")
    );
}

#[test]
fn reboot_requirement_round_trip_and_validation() {
    let raw = "[package]\nid = \"neotales/reboot-test\"\nversion = \"1.0.0\"\n[install]\nreboot_required = true\nreboot_reason = \"Driver update\"\n";
    let manifest = VaelManifest::parse(raw, ManifestFormat::Toml).unwrap();
    let round =
        VaelManifest::parse(&manifest.to_toml_string().unwrap(), ManifestFormat::Toml).unwrap();
    assert!(round.install.reboot_required);
    assert_eq!(
        round.install.reboot_reason.as_deref(),
        Some("Driver update")
    );
    let target = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    assert!(
        round
            .demands_report(InstallScope::User, &target)
            .items
            .iter()
            .any(|item| item.category == DemandCategory::Reboot)
    );
    assert!(
        VaelManifest::parse(
            &raw.replace("reboot_required = true\n", ""),
            ManifestFormat::Toml
        )
        .is_err()
    );
}
#[test]
fn machine_profile_roundtrip_and_order() {
    use vaelget_core::{InstallScope, TargetTriple};
    use vaelget_manifest::{MachineProfile, ManifestFormat};
    let raw = r#"
[machine]
id = "neotales/workstation"
[defaults]
scope = "machine"
[[packages]]
id = "neotales/editor"
depends_on = ["neotales/git"]
scope = "project"
[[packages]]
id = "neotales/git"
scope = "user"
[[packages]]
id = "neotales/other"
"#;
    let p = MachineProfile::parse(raw, ManifestFormat::Toml).unwrap();
    assert_eq!(p.machine.name, "neotales/workstation");
    assert_eq!(p.defaults.scope, InstallScope::Global);
    assert_eq!(
        p.ordered_packages_for_target(&TargetTriple::current())
            .unwrap()
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["neotales/git", "neotales/other", "neotales/editor"]
    );
    for (raw, format) in [
        (p.to_toml_string().unwrap(), ManifestFormat::Toml),
        (p.to_yaml_string().unwrap(), ManifestFormat::Yaml),
        (p.to_json_string().unwrap(), ManifestFormat::Json),
    ] {
        assert_eq!(MachineProfile::parse(&raw, format).unwrap(), p);
    }
}

#[test]
fn machine_profile_rejects_invalid_graph_and_paths() {
    use vaelget_manifest::{MachineProfile, ManifestFormat};
    let parse = |packages: &str| {
        MachineProfile::parse(
            &format!(r#"{{"machine":{{"id":"neotales/test"}},"packages":{packages}}}"#),
            ManifestFormat::Json,
        )
        .unwrap_err()
        .to_string()
    };
    assert!(parse(r#"[{"id":"neotales/a"},{"id":"neotales/a"}]"#).contains("duplicate"));
    assert!(parse(r#"[{"id":"neotales/a","depends_on":["neotales/b"]}]"#).contains("unknown"));
    assert!(
        parse(r#"[{"id":"neotales/a","depends_on":["neotales/b"]},{"id":"neotales/b","depends_on":["neotales/a"]}]"#).contains("cycle")
    );
    assert!(
        parse(r#"[{"id":"neotales/a","source":{"type":"vpkg","path":"../escape"}}]"#)
            .contains("path")
    );
    assert!(parse(r#"[{"id":"neotales/a","version":"invalid"}]"#).contains("version"));
}

#[test]
fn machine_profile_rejects_ambiguous_sources() {
    use vaelget_manifest::{MachineProfile, ManifestFormat};
    for raw in [
        r#"{"machine":{"id":"neotales/test"},"registries":[{"name":"r","location":"x"},{"name":"r","location":"y"}]}"#,
        r#"{"machine":{"id":"neotales/test"},"registries":[{"name":"r","location":" "}]}"#,
        r#"{"machine":{"id":"neotales/test"},"packages":[{"id":"neotales/a","source":{"type":"vpkg","registry":"missing"}}]}"#,
        r#"{"machine":{"id":"neotales/test"},"registries":[{"name":"r","location":"x"}],"packages":[{"id":"neotales/a","source":{"type":"vpkg","path":"a","registry":"r"}}]}"#,
        r#"{"machine":{"id":"neotales/test"},"packages":[{"id":"neotales/a","source":{"type":"ospm","provider":"apt","package":" "}}]}"#,
    ] {
        assert!(
            MachineProfile::parse(raw, ManifestFormat::Json).is_err(),
            "{raw}"
        );
    }
}

#[test]
fn machine_profile_orders_deep_graph_without_recursion() {
    use vaelget_manifest::{MachineProfile, ManifestFormat};
    let mut packages = Vec::new();
    for i in 0..5000 {
        packages.push(if i == 0 {
            r#"{"id":"neotales/p0"}"#.to_string()
        } else {
            format!(
                r#"{{"id":"neotales/p{i}","depends_on":["neotales/p{}"]}}"#,
                i - 1
            )
        });
    }
    let raw = format!(
        r#"{{"machine":{{"id":"neotales/test"}},"packages":[{}]}}"#,
        packages.join(",")
    );
    let profile = MachineProfile::parse(&raw, ManifestFormat::Json).unwrap();
    assert_eq!(profile.ordered_packages().unwrap().len(), 5000);
}

#[test]
fn machine_profile_validates_schema_and_filters_targets() {
    use vaelget_core::{TargetArch, TargetOs, TargetTriple};
    use vaelget_manifest::{MachineProfile, ManifestFormat, RebootPolicy};
    let invalid = [
        r#"{"schema_version":2,"machine":{"id":"neotales/test"}}"#,
        r#"{"machine":{"id":"neotales/test","extra":true}}"#,
        r#"{"machine":{"id":"neotales/test"},"packages":[{"id":"neotales/a","source":{"type":"vpkg","path":"a\nb"}}]}"#,
    ];
    for raw in invalid {
        assert!(MachineProfile::parse(raw, ManifestFormat::Json).is_err());
    }
    let raw = r#"{"machine":{"id":"neotales/test"},"packages":[{"id":"neotales/first","os":["windows"]},{"id":"neotales/second","depends_on":["neotales/first"],"arch":["x86_64"]},{"id":"neotales/third","arch":["arm"]}]}"#;
    let profile = MachineProfile::parse(raw, ManifestFormat::Json).unwrap();
    let target = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let ordered = profile.ordered_packages_for_target(&target).unwrap();
    assert_eq!(
        ordered.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["neotales/second"]
    );
    for policy in ["defer", "prompt", "auto", "never"] {
        assert_eq!(policy.parse::<RebootPolicy>().unwrap().to_string(), policy);
    }
}

#[test]
fn machine_profile_concise_packages_and_scope_resolution() {
    use vaelget_manifest::{
        DesiredPackageSource, EnsureState, MachineParseOptions, MachineProfile, ManifestFormat,
        ospm_provider_scopes,
    };
    // Provider scope tables.
    assert_eq!(
        ospm_provider_scopes("apt"),
        (InstallScope::Global, &[InstallScope::Global][..])
    );
    assert_eq!(ospm_provider_scopes("scoop").1, &[InstallScope::User][..]);
    assert_eq!(
        ospm_provider_scopes("winget").1,
        &[InstallScope::User, InstallScope::Global][..]
    );
    assert_eq!(ospm_provider_scopes("cargo").1.len(), 3);
    assert_eq!(ospm_provider_scopes("unknown-thing").1.len(), 2);

    // Concise list: bare, provider, @latest bare, vpkg:, and local path.
    let raw = r#"{"packages":["neotales/ripgrep","cargo:rg@0.1.0","neotales/fd@latest","vpkg:neotales/bat@0.24.0","./tools/my-tool.vpkg"]}"#;
    let p = MachineProfile::parse_section(
        raw,
        ManifestFormat::Json,
        &MachineParseOptions::default()
            .with_default_scope(InstallScope::Project)
            .with_fallback_id("My Machine!"),
    )
    .unwrap();
    assert_eq!(p.machine.id.as_str(), "machine/my-machine");
    assert_eq!(p.defaults.scope, InstallScope::Project);
    let by_id = |id: &str| p.packages.iter().find(|x| x.id.as_str() == id).unwrap();
    assert!(matches!(
        by_id("neotales/ripgrep").source,
        DesiredPackageSource::Vpkg {
            package: None,
            path: None,
            ..
        }
    ));
    assert!(
        matches!(&by_id("cargo/rg").source, DesiredPackageSource::Ospm { provider, package } if provider.as_str()=="cargo" && package=="rg")
    );
    assert_eq!(by_id("cargo/rg").version.as_deref(), Some("0.1.0"));
    assert_eq!(by_id("neotales/fd").ensure, EnsureState::Latest);
    assert_eq!(by_id("neotales/fd").version, None);
    assert!(
        matches!(&by_id("neotales/bat").source, DesiredPackageSource::Vpkg { package: Some(pkg), .. } if pkg.as_str()=="neotales/bat")
    );
    assert!(
        matches!(&by_id("local/my-tool").source, DesiredPackageSource::Vpkg { path: Some(path), .. } if path=="tools/my-tool.vpkg")
    );

    // Map form with special strings and provider shorthand value.
    let raw = r#"{"packages":{"neotales/alpha":"","neotales/beta":"latest","neotales/gamma":"absent","neotales/delta":"*","neotales/epsilon":"1.2.3","neotales/zeta":"apt:curl@8.0"}}"#;
    let p = MachineProfile::parse(raw, ManifestFormat::Json).unwrap();
    let by_id = |id: &str| p.packages.iter().find(|x| x.id.as_str() == id).unwrap();
    assert_eq!(by_id("neotales/beta").ensure, EnsureState::Latest);
    assert_eq!(by_id("neotales/gamma").ensure, EnsureState::Absent);
    assert_eq!(by_id("neotales/epsilon").version.as_deref(), Some("1.2.3"));
    assert!(
        matches!(&by_id("neotales/zeta").source, DesiredPackageSource::Ospm { provider, .. } if provider.as_str()=="apt")
    );
    // apt with no explicit scope resolves to Global regardless of default.
    assert_eq!(
        by_id("neotales/zeta")
            .effective_scope(InstallScope::Project)
            .unwrap(),
        InstallScope::Global
    );
    assert_eq!(
        by_id("neotales/alpha")
            .effective_scope(InstallScope::Project)
            .unwrap(),
        InstallScope::Project
    );

    // Flat detailed form, registries map, camelCase defaults.
    let raw = r#"{"schemaVersion":1,"defaults":{"scope":"project","rebootPolicy":"auto","allowMajorUpgrades":true},"registries":{"corp":"https://example.invalid/reg"},"packages":[{"provider":"cargo","package":"ripgrep","id":"neotales/rg","os":"linux","arch":["x86_64"]}]}"#;
    let p = MachineProfile::parse(raw, ManifestFormat::Json).unwrap();
    assert_eq!(p.defaults.scope, InstallScope::Project);
    assert_eq!(p.registries[0].name, "corp");
    assert_eq!(p.packages[0].id.as_str(), "neotales/rg");
    assert!(p.packages[0].os.is_some() && p.packages[0].arch.is_some());

    // Both source and flat fields fail closed; unknown detailed field fails closed.
    for bad in [
        r#"{"machine":{"id":"neotales/t"},"packages":[{"id":"neotales/a","source":{"type":"vpkg"},"provider":"cargo"}]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":[{"id":"neotales/a","bogus":1}]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":["../escape"]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":["/abs/tool.vpkg"]}"#,
    ] {
        assert!(
            MachineProfile::parse(bad, ManifestFormat::Json).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn machine_profile_section_extraction_and_provider_scope_validation() {
    use vaelget_manifest::{MachineParseOptions, MachineProfile, ManifestFormat};

    // Loose outer envelope: explicit vaelget section, foreign siblings ignored.
    let raw = r#"{"name":"host","vaelget":{"machine":{"id":"neotales/ws"},"packages":["neotales/ripgrep"]},"tasks":[{"run":"x"}]}"#;
    let p = MachineProfile::parse(raw, ManifestFormat::Json).unwrap();
    assert_eq!(p.machine.id.as_str(), "neotales/ws");
    assert_eq!(p.packages.len(), 1);

    // Foreign siblings with packages: only packages extracted.
    let raw = r#"{"tasks":[],"packages":["neotales/ripgrep"],"env":{}}"#;
    let p = MachineProfile::parse(raw, ManifestFormat::Json).unwrap();
    assert_eq!(p.machine.id.as_str(), "machine/profile");
    assert_eq!(p.packages[0].id.as_str(), "neotales/ripgrep");

    // Explicit section path into nested deploy.packages (list).
    let raw = r#"{"deploy":{"packages":[{"id":"neotales/a"}]}}"#;
    let opts = MachineParseOptions::default().with_section("deploy.packages");
    let p = MachineProfile::parse_section(raw, ManifestFormat::Json, &opts).unwrap();
    assert_eq!(p.packages[0].id.as_str(), "neotales/a");
    // Missing section fails closed.
    let opts = MachineParseOptions::default().with_section("deploy.missing");
    assert!(MachineProfile::parse_section(raw, ManifestFormat::Json, &opts).is_err());

    // Package manifest collision and empty object fail closed.
    assert!(
        MachineProfile::parse(r#"{"package":{"id":"neotales/x"}}"#, ManifestFormat::Json).is_err()
    );
    assert!(MachineProfile::parse(r#"{}"#, ManifestFormat::Json).is_err());
    // Standalone typo at root fails closed.
    assert!(
        MachineProfile::parse(
            r#"{"machine":{"id":"neotales/t"},"pakages":[]}"#,
            ManifestFormat::Json
        )
        .is_err()
    );

    // Explicit invalid (provider, scope) fails during validate.
    for (provider, scope) in [
        ("apt", "user"),
        ("apt", "project"),
        ("scoop", "global"),
        ("winget", "project"),
        ("unknown-pm", "project"),
    ] {
        let raw = format!(
            r#"{{"machine":{{"id":"neotales/t"}},"packages":[{{"id":"neotales/a","provider":"{provider}","package":"x","scope":"{scope}"}}]}}"#
        );
        let err = MachineProfile::parse(&raw, ManifestFormat::Json)
            .unwrap_err()
            .to_string();
        assert!(err.contains(provider) && err.contains(scope), "{err}");
    }
    // Valid explicit scopes pass.
    for (provider, scope) in [
        ("apt", "global"),
        ("scoop", "user"),
        ("winget", "user"),
        ("cargo", "project"),
    ] {
        let raw = format!(
            r#"{{"machine":{{"id":"neotales/t"}},"packages":[{{"id":"neotales/a","provider":"{provider}","package":"x","scope":"{scope}"}}]}}"#
        );
        assert!(
            MachineProfile::parse(&raw, ManifestFormat::Json).is_ok(),
            "{raw}"
        );
    }

    // from_json_value applies bounds and section options.
    let value: serde_json::Value = serde_json::json!({"packages": {"neotales/a": "latest"}});
    let p = MachineProfile::from_json_value(&value, &MachineParseOptions::default()).unwrap();
    assert_eq!(p.packages[0].id.as_str(), "neotales/a");

    // TOML concise [[packages]] strings + [packages] map.
    let toml = "packages=[\"neotales/ripgrep\", \"cargo:rg\"]\n[machine]\nid=\"neotales/ws\"\n";
    let p = MachineProfile::parse(toml, ManifestFormat::Toml).unwrap();
    assert_eq!(p.packages.len(), 2);

    // TOML map form under [packages].
    let toml = "[machine]\nid=\"neotales/ws\"\n[packages]\n\"neotales/ripgrep\"=\"latest\"\n\"neotales/fd\"=\"^1.0\"\n";
    let p = MachineProfile::parse(toml, ManifestFormat::Toml).unwrap();
    assert_eq!(p.packages.len(), 2);
    assert_eq!(p.packages[0].id.as_str(), "neotales/fd"); // serde_json maps are key-sorted

    // YAML concise list + registries map + camelCase defaults.
    let yaml = "machine:\n  id: neotales/ws\ndefaults:\n  rebootPolicy: auto\nregistries:\n  corp: https://example.invalid/r\npackages:\n  - neotales/ripgrep\n  - cargo:rg@0.1.0\n";
    let p = MachineProfile::parse(yaml, ManifestFormat::Yaml).unwrap();
    assert_eq!(p.packages.len(), 2);
    assert_eq!(p.registries[0].name, "corp");
    assert_eq!(p.defaults.reboot_policy.to_string(), "auto");
}

#[test]
fn machine_profile_unit4_regressions() {
    use vaelget_manifest::{DesiredPackageSource, MachineProfile, ManifestFormat};

    // M1: standalone envelope keys must not be silently discarded.
    assert!(
        MachineProfile::parse(
            r#"{"schema_version":2,"machine":{"id":"neotales/prod"},"defaults":{"scope":"global"},"pakages":[],"packages":["neotales/curl"]}"#,
            ManifestFormat::Json
        )
        .is_err()
    );
    // Foreign host keys alone still extract only packages.
    let host = MachineProfile::parse(
        r#"{"env":{"A":"1"},"tasks":[],"packages":["neotales/curl"]}"#,
        ManifestFormat::Json,
    )
    .unwrap();
    assert_eq!(host.packages[0].id.as_str(), "neotales/curl");

    // M3: conflicting aliases fail closed.
    for raw in [
        r#"{"schema_version":1,"schemaVersion":2,"machine":{"id":"neotales/t"},"packages":["neotales/a"]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":["neotales/a"],"tools":["neotales/b"]}"#,
        r#"{"packages":["neotales/a"],"tools":["neotales/b"]}"#,
        r#"{"machine":{"id":"neotales/t"},"defaults":{"reboot_policy":"defer","rebootPolicy":"auto"},"packages":[]}"#,
        r#"{"machine":{"id":"neotales/t"},"defaults":{"allow_major_upgrades":true,"allowMajorUpgrades":false},"packages":[]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":[{"id":"neotales/a","scope":"user","target":"global"}]}"#,
        r#"{"packages":{"neotales/a":{"scope":"user","target":"global"}}}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":[{"id":"neotales/a","depends_on":[],"dependsOn":[]}]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":[{"id":"neotales/a","reboot_reason":"x","rebootReason":"y"}]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":[{"id":"neotales/a","accept_demands":[],"acceptDemands":[]}]}"#,
        r#"{"machine":{"id":"neotales/t"},"packages":[{"id":"neotales/a","side_by_side":true,"sideBySide":false}]}"#,
    ] {
        assert!(
            MachineProfile::parse(raw, ManifestFormat::Json).is_err(),
            "{raw}"
        );
    }

    // M2: provider-qualified map keys preserve provider (string + object).
    let p = MachineProfile::parse(
        r#"{"packages":{"apt:curl":"latest","brew:jq":{"version":"1.7","os":"macos"},"vpkg:neotales/my-app":"1.0.0"}}"#,
        ManifestFormat::Json,
    )
    .unwrap();
    let by_id = |id: &str| p.packages.iter().find(|x| x.id.as_str() == id).unwrap();
    assert!(
        matches!(&by_id("apt/curl").source, DesiredPackageSource::Ospm { provider, package } if provider.as_str()=="apt" && package=="curl")
    );
    assert!(matches!(
        &by_id("brew/jq").source,
        DesiredPackageSource::Ospm { provider, package } if provider.as_str()=="brew" && package=="jq"
    ));
    assert_eq!(by_id("brew/jq").version.as_deref(), Some("1.7"));
    assert!(
        matches!(&by_id("neotales/my-app").source, DesiredPackageSource::Vpkg { package: Some(pkg), .. } if pkg.as_str()=="neotales/my-app")
    );
    for raw in [
        r#"{"packages":{"apt:curl":"brew:jq"}}"#,
        r#"{"packages":{"apt:curl":"brew:curl"}}"#,
        r#"{"packages":{"brew:jq":{"provider":"apt"}}}"#,
        r#"{"packages":{"brew:jq":{"provider":"apt","package":"curl"}}}"#,
        r#"{"packages":{"apt:curl":{"path":"../evil"}}}"#,
        r#"{"packages":{"apt:curl":{"registry":"r"}}}"#,
        r#"{"packages":{"apt:curl":{"source":{"type":"vpkg","package":"neotales/curl"}}}}"#,
    ] {
        assert!(
            MachineProfile::parse(raw, ManifestFormat::Json).is_err(),
            "{raw}"
        );
    }

    // M4: OSPM flat entries reject path/registry.
    for raw in [
        r#"{"packages":[{"id":"neotales/curl","provider":"apt","path":"../evil","registry":"r"}]}"#,
        r#"{"packages":[{"id":"neotales/curl","provider":"apt","path":"../evil"}]}"#,
        r#"{"packages":[{"id":"neotales/curl","provider":"apt","registry":"r"}]}"#,
        r#"{"packages":{"apt:curl":{"provider":"apt","path":"x"}}}"#,
        // M4 nested/flat conflict: nested OSPM source plus any flat source field.
        r#"{"packages":[{"id":"neotales/curl","source":{"type":"ospm","provider":"apt","package":"curl"},"path":"../evil"}]}"#,
        r#"{"packages":[{"id":"neotales/curl","source":{"type":"ospm","provider":"apt","package":"curl"},"registry":"r"}]}"#,
        r#"{"packages":[{"id":"neotales/curl","source":{"type":"ospm","provider":"apt","package":"curl"},"provider":"apt"}]}"#,
        r#"{"packages":[{"id":"neotales/curl","source":{"type":"ospm","provider":"apt","package":"curl"},"package":"curl"}]}"#,
        r#"{"packages":[{"id":"neotales/curl","source":{"type":"vpkg","package":"neotales/curl"},"provider":"vpkg"}]}"#,
    ] {
        assert!(
            MachineProfile::parse(raw, ManifestFormat::Json).is_err(),
            "{raw}"
        );
    }
}

#[test]
fn script_paths_accept_vts_ts_mts_vjs_js_and_mjs() {
    for (install_ext, uninstall_ext) in
        [("vts", "vjs"), ("ts", "js"), ("mts", "mjs"), ("VTS", "VJS")]
    {
        let toml = format!(
            "[package]\nid = \"neotales/script-ext-test\"\nversion = \"1.0.0\"\n[demands]\nscript = true\n[install]\nscript = \"scripts/install.{install_ext}\"\nuninstall_script = \"scripts/remove.{uninstall_ext}\"\n"
        );
        let parsed = VaelManifest::parse(&toml, ManifestFormat::Toml).unwrap();
        assert_eq!(
            parsed.install.script.as_deref(),
            Some(format!("scripts/install.{install_ext}").as_str())
        );
    }
}

#[test]
fn env_var_spec_supports_value_and_root_path_ops_across_formats_and_rejects_invalid() {
    use vaelget_manifest::{
        EnvPathRoot, EnvVarOp, InstallAction, ManifestFormat, VaelManifest,
        compile_declarative_actions_for_target,
    };

    // 1. Legacy value-only TOML/YAML/JSON deserialization.
    let legacy_toml = r#"
[package]
id = "neotales/env-legacy"
version = "1.0.0"
[demands]
env = true
[[install.env]]
key = "APP_HOME"
value = "{{install_dir}}"
"#;
    let legacy_yaml = r#"
package:
  id: neotales/env-legacy
  version: "1.0.0"
demands:
  env: true
install:
  env:
    - key: APP_HOME
      value: "{{install_dir}}"
"#;
    let legacy_json = r#"{
  "package": { "id": "neotales/env-legacy", "version": "1.0.0" },
  "demands": { "env": true },
  "install": {
    "env": [{ "key": "APP_HOME", "value": "{{install_dir}}" }]
  }
}"#;
    for (raw, fmt) in [
        (legacy_toml, ManifestFormat::Toml),
        (legacy_yaml, ManifestFormat::Yaml),
        (legacy_json, ManifestFormat::Json),
    ] {
        let m = VaelManifest::parse(raw, fmt).unwrap();
        assert_eq!(m.install.env.len(), 1);
        assert_eq!(m.install.env[0].value.as_deref(), Some("{{install_dir}}"));
        assert_eq!(m.install.env[0].root, None);
        assert_eq!(m.install.env[0].path, None);
        assert_eq!(m.install.env[0].op, EnvVarOp::Set);
    }

    // 2. Path-based roots and operators compile to expected SetEnv IR.
    let rich_toml = r#"
[package]
id = "neotales/env-rich"
version = "1.0.0"
[demands]
env = true
[[install.env]]
key = "APP_DIR"
root = "app"
[[install.env]]
key = "PKG_CONFIG_PATH"
root = "app"
path = "lib/pkgconfig"
op = "prepend_path"
[[install.env]]
key = "CUDA_HOME"
path = "opt/cuda"
[[install.env]]
key = "JAVA_HOME"
root = "${Program Files}"
path = "Java/jdk-21"
op = "default"
[[install.env]]
key = "ROOT_DATA"
root = "/"
op = "append_path"
"#;
    let rich = VaelManifest::parse(rich_toml, ManifestFormat::Toml).unwrap();
    let linux = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let actions =
        compile_declarative_actions_for_target(&rich.install, &linux, &BTreeMap::new()).unwrap();
    assert_eq!(
        actions,
        vec![
            InstallAction::SetEnv {
                key: "APP_DIR".into(),
                value: None,
                root: Some(EnvPathRoot::Safe(SafeRoot::App)),
                rel_path: None,
                op: EnvVarOp::Set,
            },
            InstallAction::SetEnv {
                key: "PKG_CONFIG_PATH".into(),
                value: None,
                root: Some(EnvPathRoot::Safe(SafeRoot::App)),
                rel_path: Some("lib/pkgconfig".into()),
                op: EnvVarOp::PrependPath,
            },
            InstallAction::SetEnv {
                key: "CUDA_HOME".into(),
                value: None,
                root: Some(EnvPathRoot::SystemRoot),
                rel_path: Some("opt/cuda".into()),
                op: EnvVarOp::Set,
            },
            InstallAction::SetEnv {
                key: "JAVA_HOME".into(),
                value: None,
                root: Some(EnvPathRoot::EnvVar("Program Files".into())),
                rel_path: Some("Java/jdk-21".into()),
                op: EnvVarOp::Default,
            },
            InstallAction::SetEnv {
                key: "ROOT_DATA".into(),
                value: None,
                root: Some(EnvPathRoot::SystemRoot),
                rel_path: None,
                op: EnvVarOp::AppendPath,
            },
        ]
    );

    // 3. Invalid declarations are rejected.
    let invalid_cases = [
        // Both value and root
        r#"key = "FOO"
value = "bar"
root = "app""#,
        // Both value and path
        r#"key = "FOO"
value = "bar"
path = "sub""#,
        // Neither value nor root/path
        r#"key = "FOO""#,
        // Path traversal
        r#"key = "FOO"
path = "../escape""#,
        // Disallowed SafeRoot
        r#"key = "FOO"
root = "env""#,
        // Invalid env var root name
        r#"key = "FOO"
root = "${bad/name}""#,
        // Blocked keys
        r#"key = "PROMPT_COMMAND"
value = "evil""#,
        r#"key = "NODE_OPTIONS"
value = "--require evil""#,
        r#"key = "LD_PRELOAD"
value = "/tmp/evil.so""#,
        // Empty/whitespace value with path-list operators
        r#"key = "FOO"
value = ""
op = "prepend_path""#,
        r#"key = "FOO"
value = "   "
op = "append_path""#,
    ];
    for entry in invalid_cases {
        let toml = format!(
            "[package]\nid = \"neotales/env-invalid\"\nversion = \"1.0.0\"\n[demands]\nenv = true\n[[install.env]]\n{entry}\n"
        );
        assert!(
            VaelManifest::parse(&toml, ManifestFormat::Toml).is_err(),
            "expected failure for env entry:\n{entry}"
        );
    }

    // Empty value remains allowed for set/default.
    let empty_set_toml = r#"
[package]
id = "neotales/env-empty-set"
version = "1.0.0"
[demands]
env = true
[[install.env]]
key = "EMPTY_SET"
value = ""
[[install.env]]
key = "EMPTY_DEFAULT"
value = ""
op = "default"
"#;
    assert!(VaelManifest::parse(empty_set_toml, ManifestFormat::Toml).is_ok());
}

#[test]
fn copy_dir_dot_install_bin_app_and_allow_relative_symlinks_validate() {
    use vaelget_manifest::validate_action;

    // 1. CopyDir allows src="." / src="tmp:." and dest=".", gated by demands.tmp for "tmp:."
    let copy_dot_toml = r#"
schema_version = 1
[package]
id = "neotales/copy-dot"
version = "1.0.0"
[[install.copy_dirs]]
src = "."
root = "app"
dest = "."
allow_relative_symlinks = true
[[install.bins]]
src = "app:bin/java"
"#;
    let parsed = VaelManifest::parse(copy_dot_toml, ManifestFormat::Toml).unwrap();
    assert!(parsed.install.copy_dirs[0].allow_relative_symlinks);
    let compiled = compile_declarative_actions(&parsed.install, &Default::default()).unwrap();
    assert!(matches!(
        &compiled[0],
        InstallAction::CopyDir { src, root: SafeRoot::App, dest, allow_relative_symlinks: true, .. }
        if src == "." && dest == "."
    ));
    assert!(matches!(
        &compiled[1],
        InstallAction::InstallBin { src, name: None } if src == "app:bin/java"
    ));

    // CopyDir src="tmp:." requires demands.tmp = true
    let copy_tmp_dot = InstallAction::CopyDir {
        src: "tmp:.".into(),
        root: SafeRoot::App,
        dest: ".".into(),
        overwrite: false,
        allow_relative_symlinks: false,
    };
    assert!(
        validate_action_with_demands(
            &copy_tmp_dot,
            InstallScope::User,
            &ManifestDemands::default()
        )
        .is_err()
    );
    assert!(
        validate_action_with_demands(
            &copy_tmp_dot,
            InstallScope::User,
            &ManifestDemands {
                tmp: true,
                ..Default::default()
            }
        )
        .is_ok()
    );

    // CopyFile still rejects "." for src and dest
    assert!(
        validate_action(&InstallAction::CopyFile {
            src: ".".into(),
            root: SafeRoot::App,
            dest: "file.txt".into(),
            executable: false,
            overwrite: false,
        })
        .is_err()
    );
    assert!(
        validate_action(&InstallAction::CopyFile {
            src: "file.txt".into(),
            root: SafeRoot::App,
            dest: ".".into(),
            executable: false,
            overwrite: false,
        })
        .is_err()
    );

    // 2. InstallBin app:<rel> validates path safety and rejects reserved system binaries
    assert!(
        validate_action(&InstallAction::InstallBin {
            src: "app:bin/sh".into(),
            name: None,
        })
        .is_err()
    );
    assert!(
        validate_action(&InstallAction::InstallBin {
            src: "app:bin/java".into(),
            name: Some("sudo".into()),
        })
        .is_err()
    );
    assert!(
        validate_action(&InstallAction::InstallBin {
            src: "app:../escape".into(),
            name: None,
        })
        .is_err()
    );

    // 3. allow_relative_symlinks defaults to false and parses true on ExternalSource & ExtractArchiveSpec
    let ext_toml = r#"
schema_version = 1
[package]
id = "neotales/node-ext"
version = "22.0.0"
kind = "external"
[demands]
tmp = true
network = true
[[sources]]
os = "linux"
arch = "x86_64"
url = "https://example.com/node.tar.xz"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
format = "tar.xz"
strip_components = 1
allow_relative_symlinks = true
[[sources]]
os = "windows"
arch = "x86_64"
url = "https://example.com/node.zip"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
format = "zip"
[[install.extract_archives]]
src = "nested.tar.gz"
format = "tar.gz"
root = "tmp"
dest = "."
allow_relative_symlinks = true
"#;
    let ext_manifest = VaelManifest::parse(ext_toml, ManifestFormat::Toml).unwrap();
    assert!(ext_manifest.sources[0].allow_relative_symlinks);
    assert!(!ext_manifest.sources[1].allow_relative_symlinks);
    assert!(ext_manifest.install.extract_archives[0].allow_relative_symlinks);
}

#[test]
fn install_bin_fallback_name_is_validated_at_validation_time() {
    use vaelget_manifest::validate_action;

    // Without an explicit name, the published binary name is derived from
    // the source basename; an unsafe derived name (leading `-`) must fail
    // in `validate_action`, not later at execution time.
    assert!(
        validate_action(&InstallAction::InstallBin {
            src: "app:a/-b".into(),
            name: None,
        })
        .is_err()
    );
    assert!(
        validate_action(&InstallAction::InstallBin {
            src: "tmp:a/-b".into(),
            name: None,
        })
        .is_err()
    );
    assert!(
        validate_action(&InstallAction::InstallBin {
            src: "a/-b".into(),
            name: None,
        })
        .is_err()
    );
    // An explicit safe name overrides the unsafe derived fallback.
    assert!(
        validate_action(&InstallAction::InstallBin {
            src: "app:a/-b".into(),
            name: Some("tool".into()),
        })
        .is_ok()
    );

    // InstallFont likewise derives its published filename from the source
    // basename when `name` is `None`.
    assert!(
        validate_action(&InstallAction::InstallFont {
            src: "tmp:a/-b.ttf".into(),
            name: None,
        })
        .is_err()
    );
    assert!(
        validate_action(&InstallAction::InstallFont {
            src: "tmp:a/-b.ttf".into(),
            name: Some("tool.ttf".into()),
        })
        .is_ok()
    );
}

#[test]
fn demands_report_strips_app_prefix_on_single_segment_app_bin() {
    let toml_src = r#"
schema_version = 1
[package]
id = "neotales/app-bin-demands"
version = "1.0.0"

[demands]
desktop_shortcuts = true

[[install.copy_dirs]]
src = "."
root = "app"
dest = "."

[[install.bins]]
src = "app:java"

[[install.desktop_icons]]
name = "Java Tool"
exec = "bin:java"
"#;
    let manifest = VaelManifest::parse(toml_src, ManifestFormat::Toml).unwrap();
    let target = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let report = manifest.demands_report(InstallScope::User, &target);
    assert!(
        !report
            .items
            .iter()
            .any(|item| item.summary.contains("unowned")),
        "unexpected unowned-binary warning for app:java: {:?}",
        report.items
    );
}

#[test]
fn manifest_aliases_and_tags_accept_valid_and_reject_limits_and_syntax() {
    let valid = r#"
[package]
id = "neotales/tagged"
version = "1.0.0"
aliases = ["tg", "tagg"]
tags = ["cli", "dev-tools"]
"#;
    let manifest = VaelManifest::parse(valid, ManifestFormat::Toml).unwrap();
    assert_eq!(
        manifest
            .package
            .aliases
            .iter()
            .map(|a| a.as_str())
            .collect::<Vec<_>>(),
        vec!["tg", "tagg"]
    );
    assert_eq!(
        manifest
            .package
            .tags
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>(),
        vec!["cli", "dev-tools"]
    );

    let aliases_17 = (0..17)
        .map(|i| format!("\"a{i}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let tags_17 = (0..17)
        .map(|i| format!("\"t{i}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let invalid_cases = [
        r#"
[package]
id = "neotales/dup-alias"
version = "1.0.0"
aliases = ["tg", "tg"]
"#
        .to_owned(),
        r#"
[package]
id = "neotales/dup-tag"
version = "1.0.0"
tags = ["cli", "cli"]
"#
        .to_owned(),
        format!(
            r#"
[package]
id = "neotales/too-many-aliases"
version = "1.0.0"
aliases = [{aliases_17}]
"#
        ),
        format!(
            r#"
[package]
id = "neotales/too-many-tags"
version = "1.0.0"
tags = [{tags_17}]
"#
        ),
        r#"
[package]
id = "neotales/slash-alias"
version = "1.0.0"
aliases = ["bad/alias"]
"#
        .to_owned(),
        r#"
[package]
id = "neotales/upper-alias"
version = "1.0.0"
aliases = ["Bad"]
"#
        .to_owned(),
        r#"
[package]
id = "neotales/upper-tag"
version = "1.0.0"
tags = ["CLI"]
"#
        .to_owned(),
        r#"
[package]
id = "neotales/double-dash-tag"
version = "1.0.0"
tags = ["bad--tag"]
"#
        .to_owned(),
        r#"
[package]
id = "neotales/leading-dash-tag"
version = "1.0.0"
tags = ["-bad"]
"#
        .to_owned(),
    ];
    for raw in invalid_cases {
        assert!(
            VaelManifest::parse(&raw, ManifestFormat::Toml).is_err(),
            "expected invalid manifest:\n{raw}"
        );
    }
}

#[test]
fn meta_target_preference_selects_native_or_ospm_for_shared_platform() {
    use vaelget_manifest::{MetaTargetPreference, parse_provider_preference};

    let toml = r#"
schema_version = 1
[package]
id = "acme/shared"
version = "1.0.0"
kind = "meta"

[[targets]]
os = "linux"
arch = "x86_64"
package = "acme/shared-native"

[[targets]]
os = "linux"
arch = "x86_64"
[targets.ospm]
provider = "apt"
package = "shared"

[[targets]]
os = "windows"
arch = "x86_64"
[targets.ospm]
provider = "winget"
package = "Acme.Shared"

[[targets]]
os = "macos"
arch = "aarch64"
package = "acme/shared-mac"

[[targets]]
os = "macos"
arch = "aarch64"
[targets.ospm]
provider = "brew"
package = "shared"
"#;
    let manifest = VaelManifest::parse(toml, ManifestFormat::Toml).unwrap();
    let linux = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let windows = TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, None).unwrap();

    // Default NativeFirst prefers the non-OSPM target instead of failing ambiguous.
    let native = manifest.resolve_meta_target(&linux).unwrap();
    assert_eq!(
        native.package.as_ref().unwrap().as_str(),
        "acme/shared-native"
    );
    assert!(native.ospm.is_none());

    // OspmFirst and explicit Provider select the OSPM entry.
    let ospm_first = manifest
        .resolve_meta_target_with_preference(&linux, &MetaTargetPreference::OspmFirst)
        .unwrap();
    assert_eq!(ospm_first.ospm.as_ref().unwrap().provider.as_str(), "apt");
    let provider = manifest
        .resolve_meta_target_with_preference(
            &windows,
            &MetaTargetPreference::Provider("winget".to_owned()),
        )
        .unwrap();
    assert_eq!(provider.ospm.as_ref().unwrap().package, "Acme.Shared");

    // NativeOnly rejects an OSPM-only platform.
    let err = manifest
        .resolve_meta_target_with_preference(&windows, &MetaTargetPreference::NativeOnly)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("no non-OSPM metapackage target available"),
        "{err}"
    );

    // NativeFirst falls back to OSPM when no non-OSPM target exists for that OS/arch.
    let fallback = manifest
        .resolve_meta_target_with_preference(&windows, &MetaTargetPreference::NativeFirst)
        .unwrap();
    assert_eq!(fallback.ospm.as_ref().unwrap().provider.as_str(), "winget");

    // Provider preference alias normalization.
    assert_eq!(
        parse_provider_preference("CHOCO").unwrap(),
        MetaTargetPreference::Provider("chocolatey".to_owned())
    );
    assert_eq!(
        parse_provider_preference("auto").unwrap(),
        MetaTargetPreference::NativeFirst
    );
    assert_eq!(
        parse_provider_preference("vpkg").unwrap(),
        MetaTargetPreference::NativeOnly
    );
    assert_eq!(
        parse_provider_preference("ospm").unwrap(),
        MetaTargetPreference::OspmFirst
    );
    assert_eq!(
        parse_provider_preference("freebsd-ports").unwrap(),
        MetaTargetPreference::Provider("ports".to_owned())
    );
    assert!(parse_provider_preference("bad provider!").is_err());
}
