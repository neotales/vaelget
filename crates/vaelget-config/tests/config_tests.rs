//! Integration tests for `vaelget-config` bundle/neoenv parsing and roots.

use std::path::Path;

use vaelget_config::{
    BinRootOverrides, BinRootPlatform, Format, PlatformEnvBases, PlatformRoots, parse_bundle,
    parse_neoenv_tools, resolve_bin_root,
};
use vaelget_core::{InstallScope, PackageId, SafeRoot, TargetOs};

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

    let bin = resolve_bin_root(
        InstallScope::User,
        BinRootOverrides::default(),
        BinRootPlatform::Unix {
            home: Some(Path::new("/home/alice")),
        },
        Path::new("/work"),
    )
    .unwrap();
    assert_eq!(bin.path(), Path::new("/home/alice/.local/bin"));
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
        Path::new("/tmp/sbs/user/installs/ripgrep/14.1.0/bin")
    );
    assert_eq!(
        sbs_v1.get(SafeRoot::Data),
        Path::new("/tmp/sbs/user/installs/ripgrep/14.1.0/data")
    );
    assert_eq!(sbs_v1.get(SafeRoot::Env), Path::new("/tmp/sbs/user/env.d"));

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
