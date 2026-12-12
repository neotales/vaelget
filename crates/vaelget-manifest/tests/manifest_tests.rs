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
        package_id: vaelget_core::PackageId::new("test").unwrap(),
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
    let base = "[package]\nid = 'test'\nversion = '1.0.0'\n";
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

#[test]
fn validates_script_modules_scheduled_tasks_and_kill_processes() {
    let valid_toml = r#"
[package]
id = "app-with-caps"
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
id = "bad"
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
id = "bad"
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
fn roundtrips_rich_manifests_across_toml_yaml_and_json() {
    let rich_toml = r#"
schema_version = 1

[package]
id = "rich-app"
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
id = "dep-core"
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
id = "ext-gh"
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
id = "evil-shadow"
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
        let m = format!("[package]\nid = \"gate\"\nversion = \"1.0.0\"\n{snippet}\n");
        assert!(VaelManifest::parse(&m, ManifestFormat::Toml).is_err());
    }

    // 3. Windows ACL granting Administrators/System in User scope is rejected.
    let bad_acl = r#"
[package]
id = "acl-scope"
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
id = "unowned-exec"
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
            value: "test".into(),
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
    let raw = "[package]\nid = \"reboot-test\"\nversion = \"1.0.0\"\n[install]\nreboot_required = true\nreboot_reason = \"Driver update\"\n";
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
id = "workstation"
[defaults]
scope = "machine"
[[packages]]
id = "editor"
depends_on = ["git"]
scope = "project"
[[packages]]
id = "git"
scope = "user"
[[packages]]
id = "other"
"#;
    let p = MachineProfile::parse(raw, ManifestFormat::Toml).unwrap();
    assert_eq!(p.machine.name, "workstation");
    assert_eq!(p.defaults.scope, InstallScope::Global);
    assert_eq!(
        p.ordered_packages_for_target(&TargetTriple::current())
            .unwrap()
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["git", "other", "editor"]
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
            &format!(r#"{{"machine":{{"id":"test"}},"packages":{packages}}}"#),
            ManifestFormat::Json,
        )
        .unwrap_err()
        .to_string()
    };
    assert!(parse(r#"[{"id":"a"},{"id":"a"}]"#).contains("duplicate"));
    assert!(parse(r#"[{"id":"a","depends_on":["b"]}]"#).contains("unknown"));
    assert!(
        parse(r#"[{"id":"a","depends_on":["b"]},{"id":"b","depends_on":["a"]}]"#).contains("cycle")
    );
    assert!(parse(r#"[{"id":"a","source":{"type":"vpkg","path":"../escape"}}]"#).contains("path"));
    assert!(parse(r#"[{"id":"a","version":"invalid"}]"#).contains("version"));
}

#[test]
fn machine_profile_rejects_ambiguous_sources() {
    use vaelget_manifest::{MachineProfile, ManifestFormat};
    for raw in [
        r#"{"machine":{"id":"test"},"registries":[{"name":"r","location":"x"},{"name":"r","location":"y"}]}"#,
        r#"{"machine":{"id":"test"},"registries":[{"name":"r","location":" "}]}"#,
        r#"{"machine":{"id":"test"},"packages":[{"id":"a","source":{"type":"vpkg","registry":"missing"}}]}"#,
        r#"{"machine":{"id":"test"},"registries":[{"name":"r","location":"x"}],"packages":[{"id":"a","source":{"type":"vpkg","path":"a","registry":"r"}}]}"#,
        r#"{"machine":{"id":"test"},"packages":[{"id":"a","source":{"type":"ospm","provider":"apt","package":" "}}]}"#,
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
            r#"{"id":"p0"}"#.to_string()
        } else {
            format!(r#"{{"id":"p{i}","depends_on":["p{}"]}}"#, i - 1)
        });
    }
    let raw = format!(
        r#"{{"machine":{{"id":"test"}},"packages":[{}]}}"#,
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
        r#"{"schema_version":2,"machine":{"id":"test"}}"#,
        r#"{"machine":{"id":"test","extra":true}}"#,
        r#"{"machine":{"id":"test"},"packages":[{"id":"a","source":{"type":"vpkg","path":"a\nb"}}]}"#,
    ];
    for raw in invalid {
        assert!(MachineProfile::parse(raw, ManifestFormat::Json).is_err());
    }
    let raw = r#"{"machine":{"id":"test"},"packages":[{"id":"first","os":["windows"]},{"id":"second","depends_on":["first"],"arch":["x86_64"]},{"id":"third","arch":["arm"]}]}"#;
    let profile = MachineProfile::parse(raw, ManifestFormat::Json).unwrap();
    let target = TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap();
    let ordered = profile.ordered_packages_for_target(&target).unwrap();
    assert_eq!(
        ordered.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["second"]
    );
    for policy in ["defer", "prompt", "auto", "never"] {
        assert_eq!(policy.parse::<RebootPolicy>().unwrap().to_string(), policy);
    }
}
