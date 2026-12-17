//! Integration tests for `vaelget-ospm` adapters, `SystemRunner`, and `vendor/rs-ospm` bindings.

use std::sync::{Arc, Mutex};

use neotales_ospm_core::{ActionOptions, Install, List, PackageName, QueryOptions, Search, Update};
use vaelget_core::{InstallScope, TargetOs};
use vaelget_ospm::{
    AdapterError, Apt, Aur, AurRpcTransport, Brew, CancellationToken, Cargo, Chocolatey,
    DEFAULT_WINGET_STORE, Dnf, DotnetTool, ExecutableProbe, Flatpak, FreeBsdPorts, Go, Invocation,
    MacPorts, Pacman, Pnpm, PortOrigin, ProcessError, ProcessEvent, ProcessRunner, ProviderContext,
    ProviderOp, Scoop, SystemRunner, Winget, Yum, aur_upstream, cabal_cli, chocolatey_cli,
    composer_cli, default_provider_for_os, dnf_cli, execute_operation, execute_operation_with_ctx,
    flatpak_cli, flatpak_native, gem_cli, jbang_cli, list_providers, luarocks_cli, mint_cli,
    mix_escript, plan_invocation_with_ctx, provider_supported_scopes, rpm_native, rv_tool,
    scoop_cli, uv_tool, validate_provider_scope, validate_winget_store, win_installer, winget_cli,
    winget_native, yum_cli,
};

#[test]
fn provider_scope_matrix_is_enforced() {
    for scope in [InstallScope::Project, InstallScope::User] {
        assert!(validate_provider_scope("apt", scope).is_err());
    }
    for scope in [InstallScope::Global, InstallScope::Project] {
        assert!(validate_provider_scope("scoop", scope).is_err());
    }
    for provider in ["winget", "flatpak", "brew"] {
        for scope in [InstallScope::User, InstallScope::Global] {
            assert!(validate_provider_scope(provider, scope).is_ok());
        }
        assert!(validate_provider_scope(provider, InstallScope::Project).is_err());
    }
    for provider in ["cargo", "uv", "pnpm"] {
        for scope in [
            InstallScope::Project,
            InstallScope::User,
            InstallScope::Global,
        ] {
            assert!(validate_provider_scope(provider, scope).is_ok());
            assert!(provider_supported_scopes(provider).contains(&scope));
        }
    }
}

#[derive(Debug)]
struct MockRunner {
    calls: Mutex<Vec<Invocation>>,
    stdout: String,
}

impl MockRunner {
    fn new(stdout: &str) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            stdout: stdout.to_owned(),
        }
    }

    fn take_calls(&self) -> Vec<Invocation> {
        self.calls.lock().unwrap().clone()
    }
}

impl ProcessRunner for MockRunner {
    fn run(
        &self,
        invocation: &Invocation,
        _cancellation: &CancellationToken,
        sink: &mut dyn FnMut(ProcessEvent),
    ) -> Result<i32, ProcessError> {
        self.calls.lock().unwrap().push(invocation.clone());
        if !self.stdout.is_empty() {
            sink(ProcessEvent::Stdout(self.stdout.clone()));
        }
        Ok(0)
    }
}

#[derive(Debug)]
struct MockAurRpc(String);
impl AurRpcTransport for MockAurRpc {
    fn get_json(&self, url: &str) -> Result<String, AdapterError> {
        assert!(url.starts_with("https://aur.archlinux.org/rpc/v5/search/"));
        Ok(self.0.clone())
    }
}

struct FakeProbe(&'static [&'static str]);
impl ExecutableProbe for FakeProbe {
    fn available(&self, executable: &str) -> bool {
        self.0.contains(&executable)
    }
}

#[test]
fn plans_and_executes_extended_ospm_providers() {
    let choco_plan =
        plan_invocation_with_ctx("choco", ProviderOp::List, None, &ProviderContext::default())
            .unwrap();
    assert_eq!(choco_plan.program, "choco");
    assert_eq!(choco_plan.args, vec!["list", "-r"]);
    assert!(!choco_plan.args.contains(&"--local-only".to_owned()));

    let choco_runner = Arc::new(MockRunner::new("ripgrep|14.1.0\ngit|2.45.0\n"));
    let choco_list = Chocolatey::with_runner("choco", choco_runner)
        .list("", &QueryOptions::default())
        .unwrap();
    assert_eq!(choco_list.len(), 2);
    assert_eq!(choco_list[0].name, "ripgrep");
    assert_eq!(choco_list[0].version, "14.1.0");

    let winget_runner = Arc::new(MockRunner::new(
        "Name Version\n---- -------\nripgrep 14.1.0\n",
    ));
    let winget =
        Winget::with_runner("winget", winget_runner.clone()).with_scope(Some(InstallScope::User));
    winget
        .install(&PackageName::new("BurntSushi.ripgrep.MSVC").unwrap())
        .unwrap();
    let w_calls = winget_runner.take_calls();
    assert!(w_calls[0].args.contains(&"--scope".to_owned()));
    assert!(w_calls[0].args.contains(&"user".to_owned()));

    for (prov, expected_bin) in [
        ("chocolatey", "choco"),
        ("dnf", "dnf"),
        ("yum", "yum"),
        ("scoop", "scoop"),
    ] {
        let runner = Arc::new(MockRunner::new("ripgrep 14.1.0\n"));
        let out =
            execute_operation(prov, ProviderOp::Install, Some("ripgrep"), runner.clone()).unwrap();
        assert_eq!(out.code, 0);
        assert_eq!(runner.take_calls()[0].program, expected_bin);
    }

    // Dnf & Yum reject leading-`-` queries and include `--` separator.
    let dnf_runner = Arc::new(MockRunner::new("ripgrep.x86_64 14.1.0\n"));
    let dnf = Dnf::with_runner("dnf", dnf_runner.clone());
    assert!(
        dnf.search("--exclude=bad", &QueryOptions::default())
            .is_err()
    );
    dnf.search("ripgrep", &QueryOptions::default()).unwrap();
    assert!(dnf_runner.take_calls()[0].args.contains(&"--".to_owned()));

    let yum_runner = Arc::new(MockRunner::new("ripgrep.x86_64 14.1.0\n"));
    let _ = Yum::with_runner("yum", yum_runner)
        .list("", &QueryOptions::default())
        .unwrap();

    // Scoop rejects cmd.exe metacharacters in queries and supports --global.
    let scoop_runner = Arc::new(MockRunner::new("ripgrep 14.1.0\n"));
    let scoop =
        Scoop::with_runner("scoop", scoop_runner.clone()).with_scope(Some(InstallScope::Global));
    assert!(
        scoop
            .search("foo & calc", &QueryOptions::default())
            .is_err()
    );
    scoop
        .install(&PackageName::new("ripgrep").unwrap())
        .unwrap();
    assert!(
        scoop_runner.take_calls()[0]
            .args
            .contains(&"--global".to_owned())
    );
}

#[test]
fn flatpak_and_aur_enforce_scope_and_safety_boundaries() {
    let flatpak_runner = Arc::new(MockRunner::new("org.mozilla.firefox\t132.0\n"));
    let fp = Flatpak::with_runner("flatpak", flatpak_runner.clone())
        .with_scope(Some(InstallScope::Global));
    fp.install(&PackageName::new("org.mozilla.firefox").unwrap())
        .unwrap();
    let calls = flatpak_runner.take_calls();
    assert!(calls[0].args.contains(&"--system".to_owned()));
    assert!(calls[0].args.contains(&"--noninteractive".to_owned()));
    assert!(
        fp.install(&PackageName::new("not-reverse-dns").unwrap())
            .is_err()
    );

    let listed = fp.list("", &QueryOptions::default()).unwrap();
    assert_eq!(listed[0].name, "org.mozilla.firefox");
    assert_eq!(listed[0].version, "132.0");

    // AUR: RPC v5 search + pacman -Qm list work; automated install fails closed!
    let aur_runner = Arc::new(MockRunner::new("yay-bin 12.4.2-1\n"));
    let aur_rpc = Arc::new(MockAurRpc(
        r#"{"results":[{"Name":"yay-bin","Version":"12.4.2-1","Description":"AUR helper"}]}"#
            .to_owned(),
    ));
    let aur = Aur::with_backends("pacman", aur_runner, aur_rpc);
    let hits = aur.search("yay", &QueryOptions::default()).unwrap();
    assert_eq!(hits[0].name, "yay-bin");
    let foreign = aur.list("", &QueryOptions::default()).unwrap();
    assert_eq!(foreign[0].name, "yay-bin");
    assert!(matches!(
        aur.install(&PackageName::new("yay-bin").unwrap()),
        Err(AdapterError::Unsupported(_))
    ));
}

#[test]
fn system_runner_handles_large_output_without_pipe_deadlock() {
    let runner = SystemRunner::default();
    // Both streams exceed typical pipe buffer sizes.
    #[cfg(not(windows))]
    let inv = Invocation {
        program: "python3".into(),
        args: vec![
            "-c".into(),
            "import sys; sys.stdout.write('x' * 300000); sys.stderr.write('y' * 300000)".into(),
        ],
    };
    #[cfg(windows)]
    let inv = Invocation {
        program: "powershell.exe".into(),
        args: vec![
            "-NoProfile".into(),
            "-Command".into(),
            "[Console]::Out.Write(('x' * 300000)); [Console]::Error.Write(('y' * 300000))".into(),
        ],
    };
    let out = runner.capture(&inv).unwrap();
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout.len(), 300_000);
    assert_eq!(out.stderr.len(), 300_000);
}

#[test]
fn lists_providers_with_applicability_and_availability() {
    let probe = FakeProbe(&["apt-get", "cargo", "flatpak", "uv"]);
    let providers = list_providers(TargetOs::Linux, &probe);
    assert_eq!(providers.len(), 26);
    assert!(
        providers
            .iter()
            .all(|p| p.origin == if p.id == "vget" { "vaelget" } else { "rs-ospm" })
    );
    let uv = providers.iter().find(|p| p.id == "uv").unwrap();
    assert!(uv.applies_to_host);
    assert!(uv.available);
    let mint = providers.iter().find(|p| p.id == "mint").unwrap();
    assert!(mint.applies_to_host);
    let apt = providers.iter().find(|p| p.id == "apt").unwrap();
    assert!(apt.applies_to_host);
    assert!(apt.available);
    assert_eq!(apt.origin, "rs-ospm");

    let dotnet = providers.iter().find(|p| p.id == "dotnet").unwrap();
    assert!(dotnet.applies_to_host);
    assert_eq!(dotnet.executable, "dotnet");

    let ports = providers.iter().find(|p| p.id == "ports").unwrap();
    assert!(!ports.applies_to_host);
    assert_eq!(ports.executable, "make");

    let flatpak = providers.iter().find(|p| p.id == "flatpak").unwrap();
    assert!(flatpak.applies_to_host);
    assert!(flatpak.available);

    let aur = providers.iter().find(|p| p.id == "aur").unwrap();
    assert!(aur.applies_to_host);

    let winget = providers.iter().find(|p| p.id == "winget").unwrap();
    assert!(!winget.applies_to_host);
    assert!(!winget.available);
}

#[test]
fn plans_dotnet_macports_and_freebsd_ports() {
    let dt_plan = plan_invocation_with_ctx(
        "dotnet-tool",
        ProviderOp::Install,
        Some("dotnetsay"),
        &ProviderContext {
            scope: None,
            exact_version: Some("2.1.7".to_owned()),
            source: None,
        },
    )
    .unwrap();
    assert_eq!(dt_plan.program, "dotnet");
    assert_eq!(
        dt_plan.args,
        vec![
            "tool",
            "install",
            "--global",
            "--version",
            "2.1.7",
            "dotnetsay"
        ]
    );

    let mp_plan = plan_invocation_with_ctx(
        "macports",
        ProviderOp::Search,
        Some("ripgrep"),
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(mp_plan.program, "port");
    assert_eq!(mp_plan.args, vec!["search", "--line", "--", "ripgrep"]);

    let ports_plan = plan_invocation_with_ctx(
        "freebsd-ports",
        ProviderOp::Install,
        Some("textproc/ripgrep"),
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(ports_plan.program, "make");
    assert_eq!(
        ports_plan.args,
        vec![
            "-C",
            "/usr/ports/textproc/ripgrep",
            "BATCH=yes",
            "install",
            "clean"
        ]
    );
    assert!(
        plan_invocation_with_ctx(
            "ports",
            ProviderOp::Install,
            Some("not-an-origin"),
            &ProviderContext::default()
        )
        .is_err()
    );
}

#[test]
fn rs_ospm_submodule_backends_instantiate_and_link() {
    let _ = Apt::new();
    let _ = Pacman::new();
    let _ = Cargo::new();
    let _ = Brew::new();
    let _ = Go::new();
    let _ = Pnpm::new();
    let _ = DotnetTool::new();
    let _ = FreeBsdPorts::new();
    let _ = MacPorts::new();
    let _ = PortOrigin::new("textproc/ripgrep").unwrap();
    let _ = dnf_cli::Dnf::new();
    let _ = yum_cli::Yum::new();
    let _ = aur_upstream::Aur::new();
    let _ = flatpak_cli::Flatpak::new();
    let _ = scoop_cli::Scoop::new();
    let _ = chocolatey_cli::Chocolatey::new();
    let _ = winget_cli::Winget::new();
    let _ = winget_native::provider_id();
    let _ = std::any::type_name::<rpm_native::Rpm>();
    let _ = std::any::type_name::<flatpak_native::Flatpak>();
    let _ = win_installer::WinInstaller::new().unwrap();
    let _ = uv_tool::UvTool::new();
    let _ = gem_cli::Gem::new();
    let _ = rv_tool::RvTool::new();
    let _ = mint_cli::Mint::new();
    let _ = composer_cli::Composer::new();
    let _ = jbang_cli::Jbang::new();
    let _ = mix_escript::MixEscript::new();
    let _ = cabal_cli::Cabal::new();
    let _ = luarocks_cli::LuaRocks::new();
}

#[test]
fn plans_language_tool_providers_and_aliases() {
    let uv_plan = plan_invocation_with_ctx(
        "uv-tool",
        ProviderOp::Install,
        Some("ruff"),
        &ProviderContext {
            scope: None,
            exact_version: Some("0.8.0".to_owned()),
            source: None,
        },
    )
    .unwrap();
    assert_eq!(uv_plan.program, "uv");
    assert_eq!(uv_plan.args, vec!["tool", "install", "ruff==0.8.0"]);

    let gem_plan = plan_invocation_with_ctx(
        "ruby",
        ProviderOp::Install,
        Some("kramdown"),
        &ProviderContext {
            scope: Some(InstallScope::User),
            exact_version: Some("2.6.1".to_owned()),
            source: None,
        },
    )
    .unwrap();
    assert_eq!(gem_plan.program, "gem");
    assert_eq!(
        gem_plan.args,
        vec![
            "install",
            "--user-install",
            "--no-document",
            "-v",
            "2.6.1",
            "kramdown"
        ]
    );

    let rv_plan = plan_invocation_with_ctx(
        "spinel",
        ProviderOp::List,
        None,
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(rv_plan.program, "rv");
    assert_eq!(rv_plan.args, vec!["tool", "list", "--format", "json"]);

    let mint_plan = plan_invocation_with_ctx(
        "swift",
        ProviderOp::Install,
        Some("yonaskolb/Mint"),
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(mint_plan.program, "mint");
    assert_eq!(mint_plan.args, vec!["install", "yonaskolb/Mint"]);

    let php_plan = plan_invocation_with_ctx(
        "php",
        ProviderOp::Install,
        Some("psy/psysh"),
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(php_plan.program, "composer");
    assert_eq!(
        php_plan.args,
        vec!["global", "require", "--no-interaction", "psy/psysh"]
    );

    let jbang_plan = plan_invocation_with_ctx(
        "jbang",
        ProviderOp::Install,
        Some("hello@jbangdev"),
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(jbang_plan.program, "jbang");
    assert_eq!(jbang_plan.args, vec!["app", "install", "hello@jbangdev"]);

    let mix_plan = plan_invocation_with_ctx(
        "elixir",
        ProviderOp::Install,
        Some("earmark"),
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(mix_plan.program, "mix");
    assert_eq!(
        mix_plan.args,
        vec!["escript.install", "hex", "earmark", "--force"]
    );

    let cabal_plan = plan_invocation_with_ctx(
        "haskell",
        ProviderOp::Refresh,
        None,
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(cabal_plan.program, "cabal");
    assert_eq!(cabal_plan.args, vec!["update"]);

    let lua_plan = plan_invocation_with_ctx(
        "lua",
        ProviderOp::List,
        None,
        &ProviderContext {
            scope: Some(InstallScope::User),
            exact_version: None,
            source: None,
        },
    )
    .unwrap();
    assert_eq!(lua_plan.program, "luarocks");
    assert_eq!(lua_plan.args, vec!["--local", "list", "--porcelain"]);
}

#[test]
fn adapters_forward_action_and_query_flags() {
    let runner = Arc::new(MockRunner::new("ripgrep.x86_64 14.1.0 @updates\n"));
    let dnf = Dnf::with_runner("dnf", runner.clone());
    let pkg = PackageName::new("ripgrep").unwrap();
    let opts = ActionOptions::new().with_flag("--enablerepo=crb");
    dnf.install_with_options(&pkg, &opts).unwrap();

    let query_opts = QueryOptions::new().with_flag("--showduplicates");
    let listed = dnf.list("ripgrep", &query_opts).unwrap();
    assert_eq!(listed.len(), 1);

    let calls = runner.take_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].args,
        vec!["install", "-y", "--enablerepo=crb", "--", "ripgrep"]
    );
    assert_eq!(
        calls[1].args,
        vec!["list", "--installed", "--showduplicates", "--", "ripgrep"]
    );
}

#[test]
fn vget_provider_normalizes_validates_scopes_and_plans_argv() {
    use vaelget_ospm::{
        ALL_PROVIDERS, normalize_provider_name, plan_invocation, plan_invocation_with_ctx,
        provider_applies, provider_supported_scopes,
    };

    assert_eq!(ALL_PROVIDERS.len(), 26);
    assert!(ALL_PROVIDERS.contains(&"vget"));
    assert_eq!(normalize_provider_name("vpkg"), "vget");
    for scope in [
        InstallScope::Project,
        InstallScope::User,
        InstallScope::Global,
    ] {
        assert!(provider_supported_scopes("vget").contains(&scope));
        assert!(validate_provider_scope("vget", scope).is_ok());
        assert!(validate_provider_scope("vpkg", scope).is_ok());
    }
    for os in [
        TargetOs::Linux,
        TargetOs::Macos,
        TargetOs::Windows,
        TargetOs::Any,
    ] {
        assert!(provider_applies("vget", os));
        assert!(provider_applies("vpkg", os));
    }

    let install = plan_invocation_with_ctx(
        "vpkg",
        ProviderOp::Install,
        Some("acme/tool"),
        &ProviderContext {
            scope: Some(InstallScope::User),
            exact_version: Some("1.2.3".to_owned()),
            source: None,
        },
    )
    .unwrap();
    assert_eq!(install.program, "vget");
    assert_eq!(
        install.args,
        vec!["--scope", "user", "install", "acme/tool@1.2.3"]
    );

    let remove = plan_invocation_with_ctx(
        "vget",
        ProviderOp::Remove,
        Some("acme/tool"),
        &ProviderContext {
            scope: Some(InstallScope::Global),
            exact_version: None,
            source: None,
        },
    )
    .unwrap();
    assert_eq!(
        remove.args,
        vec!["--scope", "global", "uninstall", "acme/tool"]
    );

    let update = plan_invocation_with_ctx(
        "vget",
        ProviderOp::Update,
        Some("acme/tool"),
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(update.args, vec!["upgrade", "acme/tool"]);

    let update_all = plan_invocation_with_ctx(
        "vget",
        ProviderOp::Update,
        None,
        &ProviderContext::default(),
    )
    .unwrap();
    assert_eq!(update_all.args, vec!["upgrade", "--all"]);

    let list = plan_invocation("vget", ProviderOp::List, None).unwrap();
    assert_eq!(list.args, vec!["list"]);

    let search = plan_invocation("vget", ProviderOp::Search, Some("ripgrep")).unwrap();
    assert_eq!(search.args, vec!["sources", "search", "ripgrep"]);
    let search_all = plan_invocation("vget", ProviderOp::Search, None).unwrap();
    assert_eq!(search_all.args, vec!["sources", "search"]);

    assert!(matches!(
        plan_invocation("vget", ProviderOp::Refresh, None),
        Err(vaelget_core::CoreError::Unsupported(_))
    ));
    assert!(plan_invocation("vget", ProviderOp::Install, Some("")).is_err());
    assert!(plan_invocation("vget", ProviderOp::Install, Some("--evil")).is_err());
}

#[test]
fn default_provider_for_os_selects_per_platform_manager() {
    assert_eq!(
        default_provider_for_os(TargetOs::Windows, &FakeProbe(&[])),
        Some("winget")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Macos, &FakeProbe(&["brew"])),
        Some("brew")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Macos, &FakeProbe(&["port"])),
        Some("macports")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Macos, &FakeProbe(&[])),
        Some("brew")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&["apt-get"])),
        Some("apt")
    );
    // Linux preference order: apt before dnf when both are present.
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&["dnf", "apt-get"])),
        Some("apt")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&["dnf"])),
        Some("dnf")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&["pacman"])),
        Some("pacman")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&["yum"])),
        Some("yum")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&["brew"])),
        Some("brew")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&["flatpak"])),
        Some("flatpak")
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Linux, &FakeProbe(&[])),
        None
    );
    assert_eq!(
        default_provider_for_os(TargetOs::Any, &FakeProbe(&["apt-get"])),
        None
    );
}

#[test]
fn winget_source_defaults_to_winget_and_validates_overrides() {
    assert_eq!(DEFAULT_WINGET_STORE, "winget");
    assert_eq!(
        validate_winget_store("  msstore  ").unwrap(),
        Some("msstore".to_owned())
    );
    assert_eq!(validate_winget_store("*").unwrap(), None);
    assert_eq!(validate_winget_store("ALL").unwrap(), None);
    let too_long = "a".repeat(65);
    for bad in [
        "",
        "   ",
        "--bad",
        "a b",
        "wing\net",
        "winget;rm",
        "bad/store",
        too_long.as_str(),
    ] {
        assert!(validate_winget_store(bad).is_err(), "accepted {bad:?}");
        assert!(
            plan_invocation_with_ctx(
                "winget",
                ProviderOp::Install,
                Some("jqlang.jq"),
                &ProviderContext {
                    source: Some(bad.to_owned()),
                    ..Default::default()
                },
            )
            .is_err(),
            "planned with invalid store {bad:?}"
        );
    }

    for (op, target) in [
        (ProviderOp::Install, Some("jqlang.jq")),
        (ProviderOp::Update, Some("jqlang.jq")),
        (ProviderOp::Search, Some("jq")),
    ] {
        let plan =
            plan_invocation_with_ctx("winget", op, target, &ProviderContext::default()).unwrap();
        assert!(
            plan.args.windows(2).any(|w| w == ["--source", "winget"]),
            "{op:?}: {:?}",
            plan.args
        );
    }

    let msstore = plan_invocation_with_ctx(
        "winget",
        ProviderOp::Install,
        Some("jqlang.jq"),
        &ProviderContext {
            source: Some("msstore".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        msstore
            .args
            .windows(2)
            .any(|w| w == ["--source", "msstore"])
    );

    for wildcard in ["all", "*"] {
        let plan = plan_invocation_with_ctx(
            "winget",
            ProviderOp::Install,
            Some("jqlang.jq"),
            &ProviderContext {
                source: Some(wildcard.into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            !plan.args.iter().any(|a| a == "--source"),
            "{wildcard}: {:?}",
            plan.args
        );
    }

    for op in [ProviderOp::Remove, ProviderOp::List, ProviderOp::Refresh] {
        let target = match op {
            ProviderOp::Remove => Some("jqlang.jq"),
            _ => None,
        };
        let plan =
            plan_invocation_with_ctx("winget", op, target, &ProviderContext::default()).unwrap();
        assert!(!plan.args.iter().any(|a| a == "--source"), "{op:?}");
    }
}

#[test]
fn winget_adapter_applies_default_source_and_override() {
    let runner = Arc::new(MockRunner::new("Name Version\n---- -------\njq 1.7\n"));
    let winget = Winget::with_runner("winget", runner.clone());
    winget
        .install(&PackageName::new("jqlang.jq").unwrap())
        .unwrap();
    let calls = runner.take_calls();
    assert!(
        calls[0]
            .args
            .windows(2)
            .any(|w| w == ["--source", "winget"]),
        "{:?}",
        calls[0].args
    );

    let runner = Arc::new(MockRunner::new(""));
    let winget = Winget::with_runner("winget", runner.clone()).with_source(Some("msstore".into()));
    winget
        .install(&PackageName::new("jqlang.jq").unwrap())
        .unwrap();
    let calls = runner.take_calls();
    assert!(
        calls[0]
            .args
            .windows(2)
            .any(|w| w == ["--source", "msstore"]),
        "{:?}",
        calls[0].args
    );

    let runner = Arc::new(MockRunner::new(""));
    execute_operation_with_ctx(
        "winget",
        ProviderOp::Install,
        Some("jqlang.jq"),
        &ProviderContext::default(),
        runner.clone(),
    )
    .unwrap();
    let calls = runner.take_calls();
    assert!(
        calls[0]
            .args
            .windows(2)
            .any(|w| w == ["--source", "winget"]),
        "{:?}",
        calls[0].args
    );

    let runner = Arc::new(MockRunner::new(""));
    execute_operation_with_ctx(
        "winget",
        ProviderOp::Install,
        Some("jqlang.jq"),
        &ProviderContext {
            source: Some("msstore".into()),
            ..Default::default()
        },
        runner.clone(),
    )
    .unwrap();
    let calls = runner.take_calls();
    assert!(
        calls[0]
            .args
            .windows(2)
            .any(|w| w == ["--source", "msstore"]),
        "{:?}",
        calls[0].args
    );

    // Update and search through the adapter also carry the default source.
    let runner = Arc::new(MockRunner::new("Name Version\n---- -------\njq 1.7\n"));
    let winget = Winget::with_runner("winget", runner.clone());
    winget
        .update(&PackageName::new("jqlang.jq").unwrap())
        .unwrap();
    winget.search("jq", &QueryOptions::default()).unwrap();
    let calls = runner.take_calls();
    assert_eq!(calls.len(), 2);
    for call in &calls {
        assert!(
            call.args.windows(2).any(|w| w == ["--source", "winget"]),
            "{:?}",
            call.args
        );
    }

    // Invalid store fails closed before running any process.
    let runner = Arc::new(MockRunner::new(""));
    assert!(
        execute_operation_with_ctx(
            "winget",
            ProviderOp::Install,
            Some("jqlang.jq"),
            &ProviderContext {
                source: Some("--bad".into()),
                ..Default::default()
            },
            runner.clone(),
        )
        .is_err()
    );
    assert!(runner.take_calls().is_empty());

    let runner = Arc::new(MockRunner::new(""));
    let bad = Winget::with_runner("winget", runner.clone()).with_source(Some("a b".into()));
    assert!(
        bad.install(&PackageName::new("jqlang.jq").unwrap())
            .is_err()
    );
    assert!(runner.take_calls().is_empty());
}
