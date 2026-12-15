//! Integration tests for `vaelget-config` bundle/neoenv parsing and roots.

use std::path::Path;
use tempfile::tempdir;

use vaelget_config::{
    BinRootOverrides, BinRootPlatform, Format, PlatformEnvBases, PlatformRoots, VaelgetConfig,
    parse_bundle, parse_neoenv_tools, parse_vaelget_config, parse_xdg_user_dirs_desktop,
    resolve_bin_root,
};
use vaelget_core::{InstallScope, PackageId, SafeRoot, TargetOs};

#[test]
fn project_discovery_and_shared_roots_stay_under_vael_data_home() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("repo");
    let nested = project.join("src");
    std::fs::create_dir_all(nested.join(".vael")).unwrap();
    assert_eq!(
        vaelget_config::discover_project_root(&nested, None).unwrap(),
        nested
    );
    std::fs::write(project.join("vget.toml"), "").unwrap();
    assert_eq!(
        vaelget_config::discover_project_root(&project, None).unwrap(),
        project
    );
    let explicit = temp.path().join("explicit");
    assert_eq!(
        vaelget_config::discover_project_root(&project, Some(&explicit)).unwrap(),
        explicit
    );
    let fallback = temp.path().join("fallback");
    std::fs::create_dir_all(&fallback).unwrap();
    assert_eq!(
        vaelget_config::discover_project_root(&fallback, None).unwrap(),
        fallback
    );

    let package = PackageId::new("demo").unwrap();
    let roots = PlatformRoots::resolve_with_project(
        InstallScope::Project,
        TargetOs::Linux,
        &PlatformEnvBases {
            home: Some(project.clone()),
            ..Default::default()
        },
        &package,
        None,
        Some(&project),
    )
    .unwrap();
    for root in [
        SafeRoot::Bin,
        SafeRoot::App,
        SafeRoot::Data,
        SafeRoot::Config,
        SafeRoot::Cache,
        SafeRoot::Tmp,
        SafeRoot::Fonts,
        SafeRoot::Icons,
        SafeRoot::Desktop,
        SafeRoot::Menu,
        SafeRoot::Mime,
        SafeRoot::Completions,
        SafeRoot::Man,
        SafeRoot::Env,
        SafeRoot::Services,
        SafeRoot::Registry,
    ] {
        assert!(
            roots
                .get(root)
                .starts_with(project.join(".local/share/vael"))
        );
    }
    assert!(
        PlatformRoots::vaelget_state_db_path_with_project(
            InstallScope::Project,
            TargetOs::Linux,
            &PlatformEnvBases {
                home: Some(project.clone()),
                ..Default::default()
            },
            None,
            Some(&project)
        )
        .unwrap()
        .starts_with(project.join(".local/share/vael"))
    );
    assert!(
        PlatformRoots::vaelget_config_path_with_project(
            InstallScope::Project,
            TargetOs::Linux,
            &PlatformEnvBases::default(),
            None,
            Some(&project)
        )
        .unwrap()
        .starts_with(project.join(".vael/vget"))
    );
    let data_home = temp.path().join("data-home");
    let bases = PlatformEnvBases {
        vael_data_home: Some(data_home.clone()),
        ..Default::default()
    };
    for scope in [InstallScope::User, InstallScope::Project] {
        assert_eq!(
            PlatformRoots::installs_root_with_project(
                scope,
                TargetOs::Linux,
                &bases,
                None,
                Some(&project)
            )
            .unwrap(),
            data_home.join("installs/vpkg")
        );
    }
    assert_eq!(
        PlatformRoots::installs_root_with_project(
            InstallScope::Project,
            TargetOs::Linux,
            &bases,
            Some(&temp.path().join("sandbox")),
            Some(&project)
        )
        .unwrap(),
        temp.path().join("sandbox/vael/installs/vpkg")
    );
    assert_eq!(
        PlatformRoots::shims_dir_with_project(
            InstallScope::User,
            TargetOs::Linux,
            &PlatformEnvBases {
                home: Some(project.clone()),
                ..bases.clone()
            },
            None,
            Some(&project)
        )
        .unwrap(),
        project.join(".local/bin")
    );
    assert_eq!(
        PlatformRoots::shims_dir_with_project(
            InstallScope::Global,
            TargetOs::Linux,
            &bases,
            None,
            Some(&project)
        )
        .unwrap(),
        Path::new("/usr/local/bin")
    );
    assert_eq!(
        PlatformRoots::shims_dir_with_project(
            InstallScope::Project,
            TargetOs::Linux,
            &bases,
            None,
            Some(&project)
        )
        .unwrap(),
        data_home.join("shims")
    );
}

#[test]
fn project_storage_keys_are_absolute_and_stable_across_creation() {
    let temp = tempdir().unwrap();
    let missing = temp.path().join("nested/../project");
    let before = vaelget_config::project_storage_key(&missing).unwrap();
    std::fs::create_dir_all(temp.path().join("project")).unwrap();
    let after = vaelget_config::project_storage_key(&missing).unwrap();
    assert_eq!(before, after);
    assert!(vaelget_config::project_storage_key(Path::new("relative/project")).is_err());
}

#[test]
fn project_storage_key_missing_child_is_stable_before_and_after_creation() {
    let temp = tempdir().unwrap();

    // Missing nested path: nearest existing ancestor is canonicalized and
    // the non-existent tail re-joined, so the key is unchanged by creation.
    let missing_nested = temp.path().join("a/b/c/project");
    let before = vaelget_config::project_storage_key(&missing_nested).unwrap();
    std::fs::create_dir_all(&missing_nested).unwrap();
    let after = vaelget_config::project_storage_key(&missing_nested).unwrap();
    assert_eq!(before, after);

    #[cfg(unix)]
    {
        // Missing child under a symlinked parent must resolve through the
        // symlink before creation exactly as after creation.
        let real_parent = temp.path().join("real-parent");
        std::fs::create_dir_all(&real_parent).unwrap();
        let link_parent = temp.path().join("link-parent");
        std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
        let missing = link_parent.join("nested/project");
        let before = vaelget_config::project_storage_key(&missing).unwrap();
        std::fs::create_dir_all(&missing).unwrap();
        let after = vaelget_config::project_storage_key(&missing).unwrap();
        assert_eq!(before, after);
        assert_eq!(
            before,
            vaelget_config::project_storage_key(&real_parent.join("nested/project")).unwrap()
        );
    }
}

#[cfg(unix)]
#[test]
fn project_storage_keys_preserve_non_utf8_and_backslash_bytes() {
    use std::os::unix::ffi::OsStringExt;

    let temp = tempdir().unwrap();
    let first = temp
        .path()
        .join(std::ffi::OsString::from_vec(vec![b'p', 0x80]));
    let second = temp
        .path()
        .join(std::ffi::OsString::from_vec(vec![b'p', 0x81]));
    let backslash = temp.path().join(r"a\b");
    let slash = temp.path().join("a/b");
    assert_ne!(
        vaelget_config::project_storage_key(&first).unwrap(),
        vaelget_config::project_storage_key(&second).unwrap()
    );
    assert_ne!(
        vaelget_config::project_storage_key(&backslash).unwrap(),
        vaelget_config::project_storage_key(&slash).unwrap()
    );
    assert!(vaelget_config::project_storage_key(&temp.path().join("bad\nname")).is_err());
    assert!(vaelget_config::project_storage_key(&temp.path().join("bad\u{85}name")).is_err());
}

#[test]
fn vael_data_home_precedence_and_platform_fallbacks() {
    let temp = tempdir().unwrap();
    let home = temp.path().join("home");
    let xdg = temp.path().join("xdg");
    let explicit = temp.path().join("explicit");
    let bases = PlatformEnvBases {
        home: Some(home.clone()),
        xdg_data_home: Some(xdg.clone()),
        vael_data_home: Some(explicit.clone()),
        user_profile: Some(home.clone()),
        local_app_data: Some(temp.path().join("local")),
        ..Default::default()
    };
    assert_eq!(
        PlatformRoots::vael_data_home(TargetOs::Linux, &bases, None).unwrap(),
        explicit
    );
    let bases = PlatformEnvBases {
        home: Some(home.clone()),
        xdg_data_home: Some(xdg.clone()),
        ..Default::default()
    };
    assert_eq!(
        PlatformRoots::vael_data_home(TargetOs::Linux, &bases, None).unwrap(),
        xdg.join("vael")
    );
    let bases = PlatformEnvBases {
        home: Some(home.clone()),
        ..Default::default()
    };
    assert_eq!(
        PlatformRoots::vael_data_home(TargetOs::Linux, &bases, None).unwrap(),
        home.join(".local/share/vael")
    );
    let bases = PlatformEnvBases {
        user_profile: Some(home.clone()),
        ..Default::default()
    };
    assert_eq!(
        PlatformRoots::vael_data_home(TargetOs::Windows, &bases, None).unwrap(),
        home.join(".local/share/vael")
    );
    let local = temp.path().join("local");
    let bases = PlatformEnvBases {
        local_app_data: Some(local.clone()),
        ..Default::default()
    };
    assert_eq!(
        PlatformRoots::vael_data_home(TargetOs::Windows, &bases, None).unwrap(),
        local.join("vael")
    );
}

#[test]
fn parses_valid_bundle_toml_and_yaml() {
    let toml_cfg = r#"
version = 1

[bin]
user = "tools/bin"

[aliases]
rg = "ripgrep"

[tools.ripgrep]
provider = "github"
package = "BurntSushi/ripgrep"
version = "14.1.0"
aliases = ["grep-tool"]
rename = "rg-owned"

[tools.ripgrep.asset]
template = "ripgrep-{version}-{arch}-unknown-{os}-musl.tar.gz"

[tools.ripgrep.asset.member]
basename = "rg"

[sources.catalog]
provider = "aqua"
url = "https://example.org/catalog"

[pins]
ripgrep = "14.1.0"
"#;
    let b = parse_bundle(toml_cfg, Format::Toml).unwrap();
    assert_eq!(b.resolve_tool("rg").unwrap().0, "ripgrep");
    assert_eq!(b.resolve_tool("grep-tool").unwrap().0, "ripgrep");

    let yaml_cfg = r#"
version: 1
tools:
  jq:
    provider: apt
    package: jq
    version: "1.7"
pins:
  jq: "1.7"
"#;
    assert!(parse_bundle(yaml_cfg, Format::Yaml).is_ok());
}

#[test]
fn rejects_unknown_fields_pin_conflicts_and_null_yaml() {
    let conflict = r#"
version = 1
[tools.jq]
provider = "apt"
package = "jq"
version = "1.7"
[pins]
jq = "1.6"
"#;
    assert!(parse_bundle(conflict, Format::Toml).is_err());

    let yaml_null = "version: 1\ntools:\n  jq:\n    provider: apt\n    package: null\n";
    assert!(parse_bundle(yaml_null, Format::Yaml).is_err());
}

#[test]
fn parses_neoenv_tool_profile() {
    let toml = r#"
format_version = 1
[[tools]]
id = "demo"
version = "v1.2.3"
provider = "github-release"
binaries = ["demo"]
[tools.github_release]
repository = "owner/demo"
asset = "demo-{os}-{arch}.tar.gz"
"#;
    let tools = parse_neoenv_tools(toml, Format::Toml).unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].id, "demo");
}

#[test]
fn resolves_platform_roots_for_all_oses_and_sandbox() {
    let pkg = PackageId::new("hello-app").unwrap();
    let bases = PlatformEnvBases {
        home: Some("/home/alice".into()),
        local_app_data: Some("/win/local".into()),
        app_data: Some("/win/roaming".into()),
        program_data: Some("/win/progdata".into()),
        ..Default::default()
    };

    let linux_user =
        PlatformRoots::resolve(InstallScope::User, TargetOs::Linux, &bases, &pkg, None).unwrap();
    assert_eq!(
        linux_user.get(SafeRoot::Fonts),
        Path::new("/home/alice/.local/share/fonts")
    );
    assert_eq!(
        linux_user.get(SafeRoot::Menu),
        Path::new("/home/alice/.local/share/applications")
    );

    let mac_user =
        PlatformRoots::resolve(InstallScope::User, TargetOs::Macos, &bases, &pkg, None).unwrap();
    assert_eq!(
        mac_user.get(SafeRoot::Fonts),
        Path::new("/home/alice/Library/Fonts")
    );

    let win_user =
        PlatformRoots::resolve(InstallScope::User, TargetOs::Windows, &bases, &pkg, None).unwrap();
    assert_eq!(
        win_user.get(SafeRoot::Menu),
        Path::new("/win/roaming/Microsoft/Windows/Start Menu/Programs")
    );

    let sandbox = PlatformRoots::resolve(
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        &pkg,
        Some(Path::new("/tmp/vg-sandbox")),
    )
    .unwrap();
    assert_eq!(
        sandbox.get(SafeRoot::Bin),
        Path::new("/tmp/vg-sandbox/user/bin")
    );
    assert_eq!(
        sandbox.get(SafeRoot::Mime),
        Path::new("/tmp/vg-sandbox/user/mime")
    );

    let home = std::env::current_dir().unwrap().join("fixture-home");
    let bin = resolve_bin_root(
        InstallScope::User,
        BinRootOverrides::default(),
        BinRootPlatform::Unix { home: Some(&home) },
        &std::env::current_dir().unwrap().join("work"),
    )
    .unwrap();
    assert_eq!(bin.path(), home.join(".local/bin"));
}

#[test]
fn resolves_versioned_side_by_side_and_extended_roots() {
    let pkg = PackageId::new("ripgrep").unwrap();
    let bases = PlatformEnvBases {
        home: Some("/home/alice".into()),
        local_app_data: Some("/win/local".into()),
        program_data: Some("/win/progdata".into()),
        ..Default::default()
    };

    let linux_machine =
        PlatformRoots::resolve(InstallScope::Global, TargetOs::Linux, &bases, &pkg, None).unwrap();
    assert_eq!(
        linux_machine.get(SafeRoot::Completions),
        Path::new("/usr/local/share/vaelget/completions")
    );
    assert_eq!(
        linux_machine.get(SafeRoot::Man),
        Path::new("/usr/local/share/man")
    );
    assert_eq!(
        linux_machine.get(SafeRoot::Env),
        Path::new("/etc/profile.d")
    );

    let sbs_v1 = PlatformRoots::resolve_versioned(
        InstallScope::User,
        TargetOs::Linux,
        &bases,
        &pkg,
        "14.1.0",
        Some(Path::new("/tmp/sbs")),
    )
    .unwrap();
    assert_eq!(
        sbs_v1.get(SafeRoot::Bin),
        Path::new("/tmp/sbs/vael/installs/vpkg/ripgrep/14.1.0/bin")
    );
    assert_eq!(
        sbs_v1.get(SafeRoot::Data),
        Path::new("/tmp/sbs/vael/installs/vpkg/ripgrep/14.1.0/data")
    );
    assert_eq!(
        sbs_v1.get(SafeRoot::Env),
        Path::new("/tmp/sbs/vael/installs/vpkg/ripgrep/14.1.0/env")
    );
    assert_eq!(
        sbs_v1.install_dir(),
        Path::new("/tmp/sbs/vael/installs/vpkg/ripgrep/14.1.0")
    );
    assert_eq!(
        linux_machine.install_dir(),
        linux_machine.get(SafeRoot::App)
    );

    let sbs_global = PlatformRoots::resolve_versioned(
        InstallScope::Global,
        TargetOs::Linux,
        &bases,
        &pkg,
        "14.1.0",
        Some(Path::new("/tmp/sbs")),
    )
    .unwrap();
    assert_eq!(
        sbs_global.install_dir(),
        Path::new("/tmp/sbs/global/installs/ripgrep/14.1.0")
    );
    assert_eq!(
        sbs_global.get(SafeRoot::Env),
        Path::new("/tmp/sbs/global/installs/ripgrep/14.1.0/env")
    );

    let sbs_project = PlatformRoots::resolve_versioned_with_project(
        InstallScope::Project,
        TargetOs::Linux,
        &bases,
        &pkg,
        "14.1.0",
        Some(Path::new("/tmp/sbs")),
        Some(Path::new("/tmp/proj")),
    )
    .unwrap();
    assert_eq!(
        sbs_project.install_dir(),
        Path::new("/tmp/sbs/vael/installs/vpkg/ripgrep/14.1.0")
    );
    assert_eq!(
        sbs_project.get(SafeRoot::Env),
        Path::new("/tmp/sbs/vael/installs/vpkg/ripgrep/14.1.0/env")
    );

    let win_ver = PlatformRoots::version_dir(
        InstallScope::Global,
        TargetOs::Windows,
        &bases,
        &pkg,
        "14.1.0",
        None,
    )
    .unwrap();
    assert_eq!(
        win_ver,
        Path::new("/win/progdata/Vaelget/installs/ripgrep/14.1.0")
    );

    assert!(
        PlatformRoots::version_dir(
            InstallScope::User,
            TargetOs::Linux,
            &bases,
            &pkg,
            "../escape",
            None,
        )
        .is_err()
    );
}

#[test]
fn xdg_paths_and_vaelget_policy_config_work() {
    let fixture = std::env::current_dir().unwrap().join("xdg-fixture");
    let home = fixture.join("home");
    let config = fixture.join("config");
    let state = fixture.join("state");
    let runtime = fixture.join("runtime");
    let custom_desktop = parse_xdg_user_dirs_desktop(
        "# comment\nXDG_DOWNLOAD_DIR=\"$HOME/Downloads\"\nXDG_DESKTOP_DIR=\"$HOME/MyDesktop\"\n",
        &home,
    )
    .unwrap();
    assert_eq!(custom_desktop, home.join("MyDesktop"));

    // Relative XDG_* paths are ignored per Freedesktop XDG Base Directory Specification.
    let bases = PlatformEnvBases {
        home: Some(home.to_path_buf()),
        xdg_data_home: Some("relative/data".into()),
        xdg_config_home: Some(config.clone()),
        xdg_state_home: Some(state.clone()),
        xdg_runtime_dir: Some(runtime.clone()),
        xdg_desktop_dir: Some(custom_desktop),
        ..Default::default()
    };
    let xdg = bases.xdg_paths().unwrap();
    assert_eq!(xdg.data_home, home.join(".local/share"));
    assert_eq!(xdg.config_home, config);
    assert_eq!(xdg.state_home, state);
    assert_eq!(xdg.runtime_dir.as_deref(), Some(runtime.as_path()));
    assert_eq!(xdg.desktop_dir, home.join("MyDesktop"));
    assert_eq!(xdg.applications_dir, home.join(".local/share/applications"));

    let cfg_path =
        PlatformRoots::vaelget_config_path(InstallScope::User, TargetOs::Linux, &bases, None)
            .unwrap();
    assert_eq!(cfg_path, config.join("vaelget/config.toml"));
    let db_path =
        PlatformRoots::vaelget_state_db_path(InstallScope::User, TargetOs::Linux, &bases, None)
            .unwrap();
    assert_eq!(db_path, state.join("vaelget/state.sqlite"));

    let default_cfg = parse_vaelget_config(&VaelgetConfig::to_default_toml()).unwrap();
    assert!(!default_cfg.demands.auto_accept_all);
    assert!(default_cfg.demands.auto_accept_low_risk);
    assert!(default_cfg.features.xdg_integration);

    let custom_cfg = parse_vaelget_config(
        r#"
version = 1
[demands]
auto_accept = ["scheduler", "kill_processes"]
auto_accept_script_modules = ["vael:fs"]
deny = ["win_registry"]
[features]
install_services = true
desktop_shortcuts = false
"#,
    )
    .unwrap();
    assert_eq!(
        custom_cfg.demands.auto_accept_script_modules,
        vec!["vael:fs"]
    );
    assert!(!custom_cfg.features.desktop_shortcuts);

    assert!(parse_vaelget_config("version = 1\n[demands]\nauto_accept = [\"made_up\"]\n").is_err());

    let net_cfg = parse_vaelget_config(
        "version = 1\n[network]\nallowed_external_hosts = [\"github.com\", \"objects.githubusercontent.com\"]\n",
    )
    .unwrap();
    assert_eq!(net_cfg.network.allowed_external_hosts.len(), 2);
    assert!(
        parse_vaelget_config(
            "version = 1\n[network]\nallowed_external_hosts = [\"https://github.com/bad\"]\n"
        )
        .is_err()
    );
}

#[cfg(feature = "signing")]
#[test]
fn trust_policy_scopes_and_reboot_category() {
    use vaelget_config::parse_vaelget_config;
    let key = vaelget_core::SigningKeyPair::generate()
        .unwrap()
        .public_key();
    let text = format!(
        r#"[demands]
auto_accept = ["reboot"]
[trust]
require_signatures = true
[[trust.trusted_keys]]
name = "release"
public_key = "{}"
packages = ["exact", "prefix-*"]
"#,
        key.to_encoded()
    );
    let cfg = parse_vaelget_config(&text).unwrap();
    assert!(cfg.trust.require_signatures);
    assert_eq!(
        cfg.trust.keys_for_package("exact").unwrap(),
        vec![key.clone()]
    );
    assert_eq!(cfg.trust.keys_for_package("prefix-app").unwrap(), vec![key]);
    assert!(cfg.trust.keys_for_package("other").unwrap().is_empty());
    assert!(parse_vaelget_config(&text.replace("vaelget-ed25519:", "invalid:")).is_err());
}

#[cfg(feature = "signing")]
#[test]
fn empty_trust_scope_is_unrestricted_but_patterns_are_scoped() {
    let key = vaelget_core::SigningKeyPair::generate()
        .unwrap()
        .public_key();
    for (scope, package, allowed) in [
        ("[]", "unrelated", true),
        ("[]", "my-org.tool", true),
        ("[\"my-org.*\"]", "my-org.tool", true),
        ("[\"my-org.*\"]", "unrelated", false),
    ] {
        let config = parse_vaelget_config(&format!(
            "[trust]\ntrusted_keys = [{{ name = \"test\", public_key = {:?}, packages = {scope} }}]",
            key.to_encoded()
        ))
        .unwrap();
        assert_eq!(
            !config.trust.keys_for_package(package).unwrap().is_empty(),
            allowed
        );
    }
}

#[cfg(not(feature = "signing"))]
#[test]
fn trusted_keys_fail_closed_without_signing_feature() {
    use vaelget_config::parse_vaelget_config;
    let text = r#"[trust]
[[trust.trusted_keys]]
name = "release"
public_key = "vaelget-ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
packages = ["exact"]
"#;
    let err = parse_vaelget_config(text).unwrap_err();
    assert_eq!(err.code(), "UNSUPPORTED");
}
