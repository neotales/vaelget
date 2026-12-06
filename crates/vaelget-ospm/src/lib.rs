//! Universal OS package manager integration layer powered by `vendor/rs-ospm`
//! and extended cross-platform adapters (`winget`, `chocolatey`, `dnf`, `yum`, `scoop`).
#![forbid(unsafe_code)]

pub mod adapters;
pub mod process;

use std::sync::Arc;

pub use neotales_ospm_apt_cli::Apt;
pub use neotales_ospm_aqua as aqua;
pub use neotales_ospm_archive as archive;
pub use neotales_ospm_brew_cli::Brew;
pub use neotales_ospm_cargo_cli::Cargo;
pub use neotales_ospm_core::{
    Install, InstallFile, IsInstalled, List, Package, PackageName, Pin, QueryOptions, Remove,
    Search, Sources, Update, UpdateSources,
};
pub use neotales_ospm_github as github;
pub use neotales_ospm_gitlab as gitlab;
pub use neotales_ospm_go_cli::Go;
pub use neotales_ospm_pacman_cli::Pacman;
pub use neotales_ospm_pnpm_cli::Pnpm;
pub use neotales_ospm_release as release;

pub use adapters::{AdapterError, Chocolatey, Dnf, Scoop, Winget, Yum};
pub use process::{
    CancellationToken, CommandOutput, ExecutableProbe, Invocation, PathExecutableProbe,
    ProcessError, ProcessErrorKind, ProcessEvent, ProcessRunner, SystemRunner,
};
use serde::{Deserialize, Serialize};
use vaelget_core::{CoreError, Outcome, TargetOs};

/// High-level package manager operations supported by the universal dispatch layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderOp {
    /// Install a package.
    Install,
    /// Remove a package.
    Remove,
    /// Upgrade a package.
    Update,
    /// List installed packages.
    List,
    /// Search available packages.
    Search,
    /// Refresh package source metadata.
    Refresh,
}

/// Metadata describing one registered OS or language-tool provider.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProviderInfo {
    /// Canonical provider ID (`apt`, `pacman`, `winget`, ...).
    pub id: String,
    /// Primary binary executable name.
    pub executable: String,
    /// Whether this provider applies to the queried host OS.
    pub applies_to_host: bool,
    /// Whether the executable was found by the probe.
    pub available: bool,
    /// Origin (`rs-ospm` vs `vaelget-ospm`).
    pub origin: String,
}

/// All provider IDs known to `vaelget-ospm`.
pub const ALL_PROVIDERS: &[&str] = &[
    "apt",
    "pacman",
    "dnf",
    "yum",
    "winget",
    "chocolatey",
    "scoop",
    "brew",
    "cargo",
    "go",
    "pnpm",
];

/// Returns descriptor entries for all known providers evaluated against `host` and `probe`.
pub fn list_providers(host: TargetOs, probe: &dyn ExecutableProbe) -> Vec<ProviderInfo> {
    ALL_PROVIDERS
        .iter()
        .map(|&id| {
            let (exe, origin) = match id {
                "apt" => ("apt-get", "rs-ospm"),
                "pacman" => ("pacman", "rs-ospm"),
                "dnf" => ("dnf", "vaelget-ospm"),
                "yum" => ("yum", "vaelget-ospm"),
                "winget" => ("winget", "vaelget-ospm"),
                "chocolatey" => ("choco", "vaelget-ospm"),
                "scoop" => ("scoop", "vaelget-ospm"),
                "brew" => ("brew", "rs-ospm"),
                "cargo" => ("cargo", "rs-ospm"),
                "go" => ("go", "rs-ospm"),
                "pnpm" => ("pnpm", "rs-ospm"),
                _ => (id, "vaelget-ospm"),
            };
            ProviderInfo {
                id: id.to_owned(),
                executable: exe.to_owned(),
                applies_to_host: provider_applies(id, host),
                available: probe.available(exe),
                origin: origin.to_owned(),
            }
        })
        .collect()
}

/// Returns true if `provider` is native/applicable on `host`.
pub fn provider_applies(provider: &str, host: TargetOs) -> bool {
    matches!(
        (provider, host),
        (_, TargetOs::Any)
            | ("apt" | "pacman" | "dnf" | "yum", TargetOs::Linux)
            | ("winget" | "chocolatey" | "scoop", TargetOs::Windows)
            | ("brew", TargetOs::Linux | TargetOs::Macos)
            | ("cargo" | "go" | "pnpm", _)
    )
}

/// Constructs an explicit, shell-free argv [`Invocation`] plan for `provider` + `op`.
pub fn plan_invocation(
    provider: &str,
    op: ProviderOp,
    target: Option<&str>,
) -> Outcome<Invocation> {
    let require_pkg = || -> Outcome<String> {
        let raw = target.ok_or_else(|| {
            CoreError::provider_failure("MISSING_TARGET", "operation requires a package target")
        })?;
        PackageName::new(raw)
            .map_err(|_| CoreError::InvalidIdentity("invalid ospm package name"))?;
        Ok(raw.to_owned())
    };

    match (provider, op) {
        ("apt", ProviderOp::Install) => Ok(inv("apt-get", &["install", "-y", &require_pkg()?])),
        ("apt", ProviderOp::Remove) => Ok(inv("apt-get", &["remove", "-y", &require_pkg()?])),
        ("apt", ProviderOp::Update) => Ok(inv(
            "apt-get",
            &["install", "--only-upgrade", "-y", &require_pkg()?],
        )),
        ("apt", ProviderOp::List) => Ok(inv("dpkg-query", &["-W", "-f=${Package}\t${Version}\n"])),
        ("apt", ProviderOp::Search) => Ok(inv("apt-cache", &["search", target.unwrap_or("")])),
        ("apt", ProviderOp::Refresh) => Ok(inv("apt-get", &["update"])),

        ("pacman", ProviderOp::Install) => {
            Ok(inv("pacman", &["-S", "--noconfirm", &require_pkg()?]))
        }
        ("pacman", ProviderOp::Remove) => {
            Ok(inv("pacman", &["-R", "--noconfirm", &require_pkg()?]))
        }
        ("pacman", ProviderOp::Update) => {
            Ok(inv("pacman", &["-S", "--noconfirm", &require_pkg()?]))
        }
        ("pacman", ProviderOp::List) => Ok(inv("pacman", &["-Q"])),
        ("pacman", ProviderOp::Search) => Ok(inv("pacman", &["-Ss", target.unwrap_or("")])),
        ("pacman", ProviderOp::Refresh) => Ok(inv("pacman", &["-Sy"])),

        ("dnf", ProviderOp::Install) => Ok(inv("dnf", &["install", "-y", &require_pkg()?])),
        ("dnf", ProviderOp::Remove) => Ok(inv("dnf", &["remove", "-y", &require_pkg()?])),
        ("dnf", ProviderOp::Update) => Ok(inv("dnf", &["upgrade", "-y", &require_pkg()?])),
        ("dnf", ProviderOp::List) => Ok(inv("dnf", &["list", "--installed"])),
        ("dnf", ProviderOp::Search) => Ok(inv("dnf", &["search", target.unwrap_or("")])),
        ("dnf", ProviderOp::Refresh) => Ok(inv("dnf", &["makecache"])),

        ("yum", ProviderOp::Install) => Ok(inv("yum", &["install", "-y", &require_pkg()?])),
        ("yum", ProviderOp::Remove) => Ok(inv("yum", &["remove", "-y", &require_pkg()?])),
        ("yum", ProviderOp::Update) => Ok(inv("yum", &["update", "-y", &require_pkg()?])),
        ("yum", ProviderOp::List) => Ok(inv("yum", &["list", "installed"])),
        ("yum", ProviderOp::Search) => Ok(inv("yum", &["search", target.unwrap_or("")])),
        ("yum", ProviderOp::Refresh) => Ok(inv("yum", &["makecache"])),

        ("winget", ProviderOp::Install) => Ok(inv(
            "winget",
            &[
                "install",
                "--exact",
                "--id",
                &require_pkg()?,
                "--accept-package-agreements",
                "--accept-source-agreements",
            ],
        )),
        ("winget", ProviderOp::Remove) => Ok(inv(
            "winget",
            &["uninstall", "--exact", "--id", &require_pkg()?],
        )),
        ("winget", ProviderOp::Update) => Ok(inv(
            "winget",
            &[
                "upgrade",
                "--exact",
                "--id",
                &require_pkg()?,
                "--accept-package-agreements",
                "--accept-source-agreements",
            ],
        )),
        ("winget", ProviderOp::List) => Ok(inv("winget", &["list"])),
        ("winget", ProviderOp::Search) => Ok(inv("winget", &["search", target.unwrap_or("")])),
        ("winget", ProviderOp::Refresh) => Ok(inv("winget", &["source", "update"])),

        ("chocolatey", ProviderOp::Install) => {
            Ok(inv("choco", &["install", &require_pkg()?, "-y"]))
        }
        ("chocolatey", ProviderOp::Remove) => {
            Ok(inv("choco", &["uninstall", &require_pkg()?, "-y"]))
        }
        ("chocolatey", ProviderOp::Update) => Ok(inv("choco", &["upgrade", &require_pkg()?, "-y"])),
        // Chocolatey v2+ removed `--local-only`.
        ("chocolatey", ProviderOp::List) => Ok(inv("choco", &["list"])),
        ("chocolatey", ProviderOp::Search) => Ok(inv("choco", &["search", target.unwrap_or("")])),
        ("chocolatey", ProviderOp::Refresh) => {
            Err(CoreError::Unsupported("chocolatey source refresh"))
        }

        ("scoop", ProviderOp::Install) => Ok(inv("scoop", &["install", &require_pkg()?])),
        ("scoop", ProviderOp::Remove) => Ok(inv("scoop", &["uninstall", &require_pkg()?])),
        ("scoop", ProviderOp::Update) => Ok(inv("scoop", &["update", &require_pkg()?])),
        ("scoop", ProviderOp::List) => Ok(inv("scoop", &["list"])),
        ("scoop", ProviderOp::Search) => Ok(inv("scoop", &["search", target.unwrap_or("")])),
        ("scoop", ProviderOp::Refresh) => Ok(inv("scoop", &["update"])),

        ("brew", ProviderOp::Install) => Ok(inv("brew", &["install", &require_pkg()?])),
        ("brew", ProviderOp::Remove) => Ok(inv("brew", &["uninstall", &require_pkg()?])),
        ("brew", ProviderOp::Update) => Ok(inv("brew", &["upgrade", &require_pkg()?])),
        ("brew", ProviderOp::List) => Ok(inv("brew", &["info", "--json=v2", "--installed"])),
        ("brew", ProviderOp::Search) => Ok(inv("brew", &["search", target.unwrap_or("")])),
        ("brew", ProviderOp::Refresh) => Ok(inv("brew", &["update"])),

        ("cargo", ProviderOp::Install) => Ok(inv("cargo", &["install", &require_pkg()?])),
        ("cargo", ProviderOp::Remove) => Ok(inv("cargo", &["uninstall", &require_pkg()?])),
        ("cargo", ProviderOp::Update) => Ok(inv("cargo", &["install", &require_pkg()?])),
        ("cargo", ProviderOp::List) => Ok(inv("cargo", &["install", "--list"])),
        ("cargo", ProviderOp::Search) => Ok(inv("cargo", &["search", target.unwrap_or("")])),
        ("cargo", ProviderOp::Refresh) => Err(CoreError::Unsupported("cargo source refresh")),

        ("go", ProviderOp::Install) => {
            let pkg = target.ok_or_else(|| {
                CoreError::provider_failure("MISSING_TARGET", "go install requires module@version")
            })?;
            Ok(inv("go", &["install", pkg]))
        }
        ("go", _) => Err(CoreError::Unsupported("go supports install only")),

        ("pnpm", ProviderOp::Install) => Ok(inv("pnpm", &["add", "-g", &require_pkg()?])),
        ("pnpm", ProviderOp::Remove) => Ok(inv("pnpm", &["remove", "-g", &require_pkg()?])),
        ("pnpm", ProviderOp::Update) => Ok(inv("pnpm", &["update", "-g", &require_pkg()?])),
        ("pnpm", ProviderOp::List) => Ok(inv("pnpm", &["list", "-g", "--json"])),
        ("pnpm", _) => Err(CoreError::Unsupported("pnpm operation unsupported")),

        _ => Err(CoreError::provider_failure(
            "UNKNOWN_PROVIDER",
            format!("unknown provider: {provider}"),
        )),
    }
}

/// Executes a provider operation using `vendor/rs-ospm` native backends where
/// available (for real execution) or `runner` for extended adapters.
pub fn execute_operation(
    provider: &str,
    op: ProviderOp,
    target: Option<&str>,
    runner: Arc<dyn ProcessRunner>,
) -> Outcome<CommandOutput> {
    match provider {
        "winget" | "chocolatey" | "dnf" | "yum" | "scoop" => {
            execute_extended_adapter(provider, op, target, runner)
        }
        _ => {
            let invocation = plan_invocation(provider, op, target)?;
            let out = runner.capture(&invocation).map_err(|e| {
                CoreError::provider_failure_with_source("PROVIDER_EXEC", e.message.clone(), e)
            })?;
            if out.code != 0 {
                return Err(CoreError::provider_failure(
                    "PROVIDER_EXIT",
                    format!("{provider} exited with {}: {}", out.code, out.stderr),
                ));
            }
            Ok(out)
        }
    }
}

fn execute_extended_adapter(
    provider: &str,
    op: ProviderOp,
    target: Option<&str>,
    runner: Arc<dyn ProcessRunner>,
) -> Outcome<CommandOutput> {
    let inv = plan_invocation(provider, op, target)?;
    match provider {
        "winget" => {
            let adapter = Winget::with_runner("winget", runner.clone());
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
                &inv,
                runner,
            )
        }
        "chocolatey" => {
            let adapter = Chocolatey::with_runner("choco", runner.clone());
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                None::<&Winget>,
                op,
                target,
                &inv,
                runner,
            )
        }
        "dnf" => {
            let adapter = Dnf::with_runner("dnf", runner.clone());
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
                &inv,
                runner,
            )
        }
        "yum" => {
            let adapter = Yum::with_runner("yum", runner.clone());
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
                &inv,
                runner,
            )
        }
        "scoop" => {
            let adapter = Scoop::with_runner("scoop", runner.clone());
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
                &inv,
                runner,
            )
        }
        _ => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_via_trait<I, R, U, L, S, F>(
    inst: &I,
    rem: &R,
    upd: &U,
    list: &L,
    search: &S,
    refresh: Option<&F>,
    op: ProviderOp,
    target: Option<&str>,
    _inv: &Invocation,
    _runner: Arc<dyn ProcessRunner>,
) -> Outcome<CommandOutput>
where
    I: Install<Error = AdapterError>,
    R: Remove<Error = AdapterError>,
    U: Update<Error = AdapterError>,
    L: List<Error = AdapterError>,
    S: Search<Error = AdapterError>,
    F: UpdateSources<Error = AdapterError>,
{
    let map_err = |e: AdapterError| {
        CoreError::provider_failure_with_source("PROVIDER_EXEC", e.to_string(), e)
    };
    let make_pkg = |t: Option<&str>| -> Outcome<PackageName> {
        let name = t.ok_or_else(|| {
            CoreError::provider_failure("MISSING_TARGET", "operation requires a package target")
        })?;
        PackageName::new(name).map_err(|_| CoreError::InvalidIdentity("invalid ospm package name"))
    };

    match op {
        ProviderOp::Install => {
            let pkg = make_pkg(target)?;
            inst.install(&pkg).map_err(map_err)?;
            Ok(CommandOutput {
                code: 0,
                stdout: format!("installed {}", pkg.as_str()),
                stderr: String::new(),
            })
        }
        ProviderOp::Remove => {
            let pkg = make_pkg(target)?;
            rem.remove(&pkg).map_err(map_err)?;
            Ok(CommandOutput {
                code: 0,
                stdout: format!("removed {}", pkg.as_str()),
                stderr: String::new(),
            })
        }
        ProviderOp::Update => {
            let pkg = make_pkg(target)?;
            upd.update(&pkg).map_err(map_err)?;
            Ok(CommandOutput {
                code: 0,
                stdout: format!("updated {}", pkg.as_str()),
                stderr: String::new(),
            })
        }
        ProviderOp::List => {
            let pkgs = list
                .list(target.unwrap_or(""), &QueryOptions::default())
                .map_err(map_err)?;
            let lines = pkgs
                .into_iter()
                .map(|p| format!("{}\t{}", p.name, p.version))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(CommandOutput {
                code: 0,
                stdout: lines,
                stderr: String::new(),
            })
        }
        ProviderOp::Search => {
            let pkgs = search
                .search(target.unwrap_or(""), &QueryOptions::default())
                .map_err(map_err)?;
            let lines = pkgs
                .into_iter()
                .map(|p| format!("{}\t{}", p.name, p.version))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(CommandOutput {
                code: 0,
                stdout: lines,
                stderr: String::new(),
            })
        }
        ProviderOp::Refresh => {
            let rf = refresh.ok_or(CoreError::Unsupported("refresh not supported"))?;
            rf.update_sources().map_err(map_err)?;
            Ok(CommandOutput {
                code: 0,
                stdout: "sources refreshed".to_owned(),
                stderr: String::new(),
            })
        }
    }
}

fn inv(program: &str, args: &[&str]) -> Invocation {
    Invocation {
        program: program.to_owned(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
    }
}
