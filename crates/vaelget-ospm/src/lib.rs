//! Universal OS package manager integration layer powered by `vendor/rs-ospm`
//! and extended cross-platform adapters (`winget`, `chocolatey`, `dnf`, `yum`,
//! `scoop`, `flatpak`, `aur`).
#![forbid(unsafe_code)]

pub mod adapters;
pub mod process;

use std::sync::Arc;

pub use neotales_ospm::archives::{aqua, archive, github, gitlab, release};
pub use neotales_ospm::lang_tools::cargo::Cargo;
pub use neotales_ospm::lang_tools::dotnet::{DotnetError, DotnetTool, DotnetToolScope};
pub use neotales_ospm::lang_tools::go::Go;
pub use neotales_ospm::lang_tools::pnpm::Pnpm;
pub use neotales_ospm::lang_tools::{
    bun as bun_tool, cabal as cabal_cli, cargo as cargo_tool, composer as composer_cli,
    deno as deno_tool, dotnet as dotnet_tool, gem as gem_cli, go as go_tool, jbang as jbang_cli,
    luarocks as luarocks_cli, mint as mint_cli, mix as mix_escript, npm as npm_tool,
    pnpm as pnpm_tool, rv as rv_tool, uv as uv_tool,
};
pub use neotales_ospm::linux::apt_cli::Apt;
pub use neotales_ospm::linux::pacman_cli::Pacman;
pub use neotales_ospm::linux::{
    apt as apt_native, aur as aur_upstream, dnf_cli, flatpak as flatpak_native, flatpak_cli,
    pacman as pacman_native, rpm as rpm_native, yum_cli,
};
pub use neotales_ospm::unix::brew::Brew;
pub use neotales_ospm::unix::freebsd_ports::{FreeBsdPorts, PortOrigin, PortsError};
pub use neotales_ospm::unix::macports_cli::{MacPorts, MacPortsError};
pub use neotales_ospm::windows::{
    chocolatey_cli, scoop_cli, win_installer, winget as winget_native, winget_cli,
};
pub use neotales_ospm_core::{
    ActionOptions, Install, InstallFile, IsInstalled, List, Package, PackageName, Pin,
    QueryOptions, Remove, Search, Sources, Update, UpdateSources,
};

pub use adapters::{
    AdapterError, Aur, AurRpcTransport, Chocolatey, Dnf, Flatpak, Scoop, UreqAurTransport, Winget,
    Yum, validate_flatpak_app_id, validate_safe_query,
};
pub use process::{
    CancellationToken, CommandOutput, ExecutableProbe, Invocation, PathExecutableProbe,
    ProcessError, ProcessErrorKind, ProcessEvent, ProcessRunner, SystemRunner,
};
use serde::{Deserialize, Serialize};
use vaelget_core::{CoreError, InstallScope, Outcome, TargetOs};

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

/// Default `winget` source/store filter when no explicit store is configured.
pub const DEFAULT_WINGET_STORE: &str = "winget";

/// Additional execution context propagated from CLI (`scope`, `exact_version`, `source`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProviderContext {
    /// Optional user vs global/system scope.
    pub scope: Option<InstallScope>,
    /// Optional exact requested version.
    pub exact_version: Option<String>,
    /// Optional provider source/store filter (for `winget`, the `--source` value).
    /// For `winget`, `None` defaults to [`DEFAULT_WINGET_STORE`], `"*"`/`"all"` omits `--source`.
    pub source: Option<String>,
}

/// Validates a provider store/source filter (such as a `winget` source name).
///
/// Trims surrounding whitespace and rejects empty, over-long (`> 64`), leading `-`,
/// control/whitespace, or out-of-charset values. Returns `Ok(None)` for `"*"` or
/// ASCII case-insensitive `"all"` (meaning explicitly omit `--source`), otherwise
/// the normalized `Some(store)` name.
pub fn validate_winget_store(store: &str) -> Outcome<Option<String>> {
    let trimmed = store.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*'))
    {
        return Err(CoreError::InvalidIdentity("invalid winget store name"));
    }
    if trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

/// Returns the default package-manager provider ID for `host`, using `probe`
/// to detect installed executables where multiple managers are possible.
pub fn default_provider_for_os(
    host: TargetOs,
    probe: &dyn ExecutableProbe,
) -> Option<&'static str> {
    match host {
        TargetOs::Windows => Some("winget"),
        TargetOs::Macos => {
            if probe.available("brew") {
                Some("brew")
            } else if probe.available("port") {
                Some("macports")
            } else {
                Some("brew")
            }
        }
        TargetOs::Linux => [
            ("apt", "apt-get"),
            ("dnf", "dnf"),
            ("pacman", "pacman"),
            ("yum", "yum"),
            ("brew", "brew"),
            ("flatpak", "flatpak"),
        ]
        .into_iter()
        .find(|(_, executable)| probe.available(executable))
        .map(|(provider, _)| provider),
        TargetOs::Any => None,
    }
}

fn effective_winget_store(ctx: &ProviderContext) -> Outcome<Option<String>> {
    match ctx.source.as_deref() {
        Some(raw) => validate_winget_store(raw),
        None => Ok(Some(DEFAULT_WINGET_STORE.to_owned())),
    }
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

/// All 26 provider IDs known to `vaelget-ospm` (25 backed by upstream `vendor/rs-ospm` crates plus `vget`).
pub const ALL_PROVIDERS: &[&str] = &[
    "apt",
    "pacman",
    "dnf",
    "yum",
    "aur",
    "flatpak",
    "winget",
    "chocolatey",
    "scoop",
    "brew",
    "macports",
    "ports",
    "cargo",
    "go",
    "dotnet",
    "pnpm",
    "uv",
    "gem",
    "rv",
    "mint",
    "composer",
    "jbang",
    "mix",
    "cabal",
    "luarocks",
    "vget",
];

/// Normalizes provider aliases (`choco` -> `chocolatey`, `freebsd-ports` -> `ports`,
/// `dotnet-tool` -> `dotnet`, `uv-tool` -> `uv`, `ruby` -> `gem`, `spinel` -> `rv`,
/// `swift` -> `mint`, `php` -> `composer`, `elixir`/`mix-escript` -> `mix`,
/// `haskell` -> `cabal`, `lua` -> `luarocks`).
pub fn normalize_provider_name(provider: &str) -> &str {
    match provider {
        "choco" => "chocolatey",
        "freebsd-ports" => "ports",
        "dotnet-tool" => "dotnet",
        "uv-tool" => "uv",
        "ruby" => "gem",
        "spinel" => "rv",
        "swift" => "mint",
        "php" => "composer",
        "elixir" | "mix-escript" => "mix",
        "haskell" => "cabal",
        "lua" => "luarocks",
        "vpkg" => "vget",
        other => other,
    }
}

/// Returns the install scopes supported by a provider, in preference order.
pub fn provider_supported_scopes(provider: &str) -> &'static [InstallScope] {
    use InstallScope::{Global, Project, User};
    match normalize_provider_name(provider) {
        "apt" | "pacman" | "dnf" | "yum" | "aur" | "chocolatey" | "macports" | "ports" => &[Global],
        "scoop" => &[User],
        "winget" | "flatpak" | "brew" => &[User, Global],
        "cargo" | "go" | "dotnet" | "pnpm" | "uv" | "gem" | "rv" | "mint" | "composer"
        | "jbang" | "mix" | "cabal" | "luarocks" | "vget" => &[Project, User, Global],
        _ => &[],
    }
}

/// Checks whether `provider` supports the requested install `scope`.
pub fn validate_provider_scope(provider: &str, scope: InstallScope) -> Outcome<()> {
    if provider_supported_scopes(provider).contains(&scope) {
        Ok(())
    } else {
        Err(CoreError::Unsupported(
            "provider does not support the requested install scope",
        ))
    }
}

/// Returns descriptor entries for all known providers evaluated against `host` and `probe`.
pub fn list_providers(host: TargetOs, probe: &dyn ExecutableProbe) -> Vec<ProviderInfo> {
    ALL_PROVIDERS
        .iter()
        .map(|&id| {
            let (exe, origin) = match id {
                "apt" => ("apt-get", "rs-ospm"),
                "pacman" => ("pacman", "rs-ospm"),
                "dnf" => ("dnf", "rs-ospm"),
                "yum" => ("yum", "rs-ospm"),
                "aur" => ("pacman", "rs-ospm"),
                "flatpak" => ("flatpak", "rs-ospm"),
                "winget" => ("winget", "rs-ospm"),
                "chocolatey" => ("choco", "rs-ospm"),
                "scoop" => ("scoop", "rs-ospm"),
                "brew" => ("brew", "rs-ospm"),
                "macports" => ("port", "rs-ospm"),
                "ports" => ("make", "rs-ospm"),
                "cargo" => ("cargo", "rs-ospm"),
                "go" => ("go", "rs-ospm"),
                "dotnet" => ("dotnet", "rs-ospm"),
                "pnpm" => ("pnpm", "rs-ospm"),
                "uv" => ("uv", "rs-ospm"),
                "gem" => ("gem", "rs-ospm"),
                "rv" => ("rv", "rs-ospm"),
                "mint" => ("mint", "rs-ospm"),
                "composer" => ("composer", "rs-ospm"),
                "jbang" => ("jbang", "rs-ospm"),
                "mix" => ("mix", "rs-ospm"),
                "cabal" => ("cabal", "rs-ospm"),
                "luarocks" => ("luarocks", "rs-ospm"),
                "vget" => ("vget", "vaelget"),
                _ => (id, "rs-ospm"),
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
    let provider = normalize_provider_name(provider);
    matches!(
        (provider, host),
        (_, TargetOs::Any)
            | (
                "apt" | "pacman" | "dnf" | "yum" | "aur" | "flatpak",
                TargetOs::Linux
            )
            | ("winget" | "chocolatey" | "scoop", TargetOs::Windows)
            | ("brew", TargetOs::Linux | TargetOs::Macos)
            | ("macports", TargetOs::Macos)
            | ("mint", TargetOs::Macos | TargetOs::Linux)
            | (
                "cargo"
                    | "go"
                    | "dotnet"
                    | "pnpm"
                    | "uv"
                    | "gem"
                    | "rv"
                    | "composer"
                    | "jbang"
                    | "mix"
                    | "cabal"
                    | "luarocks"
                    | "vget",
                _,
            )
    )
}

/// Constructs an explicit, shell-free argv [`Invocation`] plan with default context.
pub fn plan_invocation(
    provider: &str,
    op: ProviderOp,
    target: Option<&str>,
) -> Outcome<Invocation> {
    plan_invocation_with_ctx(provider, op, target, &ProviderContext::default())
}

/// Constructs an explicit, shell-free argv [`Invocation`] plan for `provider`, `op`, and `ctx`.
pub fn plan_invocation_with_ctx(
    provider: &str,
    op: ProviderOp,
    target: Option<&str>,
    ctx: &ProviderContext,
) -> Outcome<Invocation> {
    let provider = normalize_provider_name(provider);
    if matches!(
        op,
        ProviderOp::Install | ProviderOp::Remove | ProviderOp::Update
    ) && let Some(scope) = ctx.scope
    {
        validate_provider_scope(provider, scope)?;
    }
    let require_pkg = || -> Outcome<String> {
        let raw = target.ok_or_else(|| {
            CoreError::provider_failure("MISSING_TARGET", "operation requires a package target")
        })?;
        PackageName::new(raw)
            .map_err(|_| CoreError::InvalidIdentity("invalid ospm package name"))?;
        Ok(raw.to_owned())
    };
    let require_query = || -> Outcome<String> {
        let q = target.unwrap_or("");
        validate_safe_query(q, false)
            .map_err(|_| CoreError::InvalidIdentity("invalid search query"))?;
        Ok(q.to_owned())
    };

    match (provider, op) {
        ("apt", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}={v}"),
                None => pkg,
            };
            Ok(inv("apt-get", &["install", "-y", "--", &spec]))
        }
        ("apt", ProviderOp::Remove) => Ok(inv("apt-get", &["remove", "-y", "--", &require_pkg()?])),
        ("apt", ProviderOp::Update) => Ok(inv(
            "apt-get",
            &["install", "--only-upgrade", "-y", "--", &require_pkg()?],
        )),
        ("apt", ProviderOp::List) => Ok(inv("dpkg-query", &["-W", "-f=${Package}\t${Version}\n"])),
        ("apt", ProviderOp::Search) => Ok(inv("apt-cache", &["search", "--", &require_query()?])),
        ("apt", ProviderOp::Refresh) => Ok(inv("apt-get", &["update"])),

        ("pacman", ProviderOp::Install) => {
            Ok(inv("pacman", &["-S", "--noconfirm", "--", &require_pkg()?]))
        }
        ("pacman", ProviderOp::Remove) => {
            Ok(inv("pacman", &["-R", "--noconfirm", "--", &require_pkg()?]))
        }
        ("pacman", ProviderOp::Update) => {
            Ok(inv("pacman", &["-S", "--noconfirm", "--", &require_pkg()?]))
        }
        ("pacman", ProviderOp::List) => Ok(inv("pacman", &["-Q"])),
        ("pacman", ProviderOp::Search) => Ok(inv("pacman", &["-Ss", "--", &require_query()?])),
        ("pacman", ProviderOp::Refresh) => Ok(inv("pacman", &["-Sy"])),

        ("dnf", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}-{v}"),
                None => pkg,
            };
            Ok(inv("dnf", &["install", "-y", &spec]))
        }
        ("dnf", ProviderOp::Remove) => Ok(inv("dnf", &["remove", "-y", &require_pkg()?])),
        ("dnf", ProviderOp::Update) => Ok(inv("dnf", &["upgrade", "-y", &require_pkg()?])),
        ("dnf", ProviderOp::List) => Ok(inv("dnf", &["list", "--installed"])),
        ("dnf", ProviderOp::Search) => Ok(inv("dnf", &["search", &require_query()?])),
        ("dnf", ProviderOp::Refresh) => Ok(inv("dnf", &["makecache"])),

        ("yum", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}-{v}"),
                None => pkg,
            };
            Ok(inv("yum", &["install", "-y", &spec]))
        }
        ("yum", ProviderOp::Remove) => Ok(inv("yum", &["remove", "-y", &require_pkg()?])),
        ("yum", ProviderOp::Update) => Ok(inv("yum", &["update", "-y", &require_pkg()?])),
        ("yum", ProviderOp::List) => Ok(inv("yum", &["list", "installed"])),
        ("yum", ProviderOp::Search) => Ok(inv("yum", &["search", &require_query()?])),
        ("yum", ProviderOp::Refresh) => Ok(inv("yum", &["makecache"])),

        ("aur", ProviderOp::Install | ProviderOp::Update) => Err(CoreError::Unsupported(
            "AUR automated install/update disabled: PKGBUILDs are unreviewed scripts",
        )),
        ("aur", ProviderOp::Remove) => {
            Ok(inv("pacman", &["-R", "--noconfirm", "--", &require_pkg()?]))
        }
        ("aur", ProviderOp::List) => Ok(inv("pacman", &["-Qm"])),
        ("aur", ProviderOp::Search) => {
            let _ = require_query()?;
            Err(CoreError::Unsupported(
                "aur search uses HTTPS RPC v5 directly (not an argv command)",
            ))
        }
        ("aur", ProviderOp::Refresh) => Err(CoreError::Unsupported("aur has no local refresh")),

        ("flatpak", ProviderOp::Install) => {
            let app = require_pkg()?;
            validate_flatpak_app_id(&app)
                .map_err(|_| CoreError::InvalidIdentity("invalid reverse-DNS flatpak app id"))?;
            let scope_flag = match ctx.scope {
                Some(InstallScope::Global) => "--system",
                Some(InstallScope::User) | None => "--user",
                Some(InstallScope::Project) => {
                    return Err(CoreError::Unsupported(
                        "provider does not support project scope",
                    ));
                }
            };
            Ok(inv(
                "flatpak",
                &["install", scope_flag, "--noninteractive", "--", &app],
            ))
        }
        ("flatpak", ProviderOp::Remove) => {
            let app = require_pkg()?;
            validate_flatpak_app_id(&app)
                .map_err(|_| CoreError::InvalidIdentity("invalid reverse-DNS flatpak app id"))?;
            let scope_flag = match ctx.scope {
                Some(InstallScope::Global) => "--system",
                Some(InstallScope::User) | None => "--user",
                Some(InstallScope::Project) => {
                    return Err(CoreError::Unsupported(
                        "provider does not support project scope",
                    ));
                }
            };
            Ok(inv(
                "flatpak",
                &["uninstall", scope_flag, "--noninteractive", "--", &app],
            ))
        }
        ("flatpak", ProviderOp::Update) => {
            let app = require_pkg()?;
            validate_flatpak_app_id(&app)
                .map_err(|_| CoreError::InvalidIdentity("invalid reverse-DNS flatpak app id"))?;
            let scope_flag = match ctx.scope {
                Some(InstallScope::Global) => "--system",
                Some(InstallScope::User) | None => "--user",
                Some(InstallScope::Project) => {
                    return Err(CoreError::Unsupported(
                        "provider does not support project scope",
                    ));
                }
            };
            Ok(inv(
                "flatpak",
                &["update", scope_flag, "--noninteractive", "--", &app],
            ))
        }
        ("flatpak", ProviderOp::List) => {
            let scope_flag = match ctx.scope {
                Some(InstallScope::Global) => "--system",
                Some(InstallScope::User) | None => "--user",
                Some(InstallScope::Project) => {
                    return Err(CoreError::Unsupported(
                        "provider does not support project scope",
                    ));
                }
            };
            Ok(inv(
                "flatpak",
                &["list", scope_flag, "--app", "--columns=application,version"],
            ))
        }
        ("flatpak", ProviderOp::Search) => Ok(inv(
            "flatpak",
            &[
                "search",
                "--columns=application,version",
                "--",
                &require_query()?,
            ],
        )),
        ("flatpak", ProviderOp::Refresh) => {
            let scope_flag = match ctx.scope {
                Some(InstallScope::Global) => "--system",
                Some(InstallScope::User) | None => "--user",
                Some(InstallScope::Project) => {
                    return Err(CoreError::Unsupported(
                        "provider does not support project scope",
                    ));
                }
            };
            Ok(inv(
                "flatpak",
                &["update", scope_flag, "--appstream", "--noninteractive"],
            ))
        }

        ("winget", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = vec![
                "install".to_owned(),
                "--exact".to_owned(),
                "--id".to_owned(),
                pkg,
                "--accept-package-agreements".to_owned(),
                "--accept-source-agreements".to_owned(),
                "--disable-interactivity".to_owned(),
            ];
            if let Some(sc) = ctx.scope {
                args.push("--scope".to_owned());
                args.push(match sc {
                    InstallScope::User => "user".to_owned(),
                    InstallScope::Global => "machine".to_owned(),
                    InstallScope::Project => {
                        return Err(CoreError::Unsupported(
                            "winget does not support project scope",
                        ));
                    }
                });
            }
            if let Some(ref v) = ctx.exact_version {
                args.push("--version".to_owned());
                args.push(v.clone());
            }
            if let Some(store) = effective_winget_store(ctx)? {
                args.push("--source".to_owned());
                args.push(store);
            }
            Ok(Invocation {
                program: "winget".to_owned(),
                args,
            })
        }
        ("winget", ProviderOp::Remove) => Ok(inv(
            "winget",
            &[
                "uninstall",
                "--exact",
                "--id",
                &require_pkg()?,
                "--disable-interactivity",
            ],
        )),
        ("winget", ProviderOp::Update) => {
            let pkg = require_pkg()?;
            let mut args = vec![
                "upgrade".to_owned(),
                "--exact".to_owned(),
                "--id".to_owned(),
                pkg,
                "--accept-package-agreements".to_owned(),
                "--accept-source-agreements".to_owned(),
                "--disable-interactivity".to_owned(),
            ];
            if let Some(store) = effective_winget_store(ctx)? {
                args.push("--source".to_owned());
                args.push(store);
            }
            Ok(Invocation {
                program: "winget".to_owned(),
                args,
            })
        }
        ("winget", ProviderOp::List) => Ok(inv("winget", &["list", "--accept-source-agreements"])),
        ("winget", ProviderOp::Search) => {
            let query = require_query()?;
            let mut args = vec![
                "search".to_owned(),
                query,
                "--accept-source-agreements".to_owned(),
            ];
            if let Some(store) = effective_winget_store(ctx)? {
                args.push("--source".to_owned());
                args.push(store);
            }
            Ok(Invocation {
                program: "winget".to_owned(),
                args,
            })
        }
        ("winget", ProviderOp::Refresh) => Ok(inv("winget", &["source", "update"])),

        ("chocolatey", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = vec!["install".to_owned(), pkg, "-y".to_owned()];
            if let Some(ref v) = ctx.exact_version {
                args.push("--version".to_owned());
                args.push(v.clone());
            }
            Ok(Invocation {
                program: "choco".to_owned(),
                args,
            })
        }
        ("chocolatey", ProviderOp::Remove) => {
            Ok(inv("choco", &["uninstall", &require_pkg()?, "-y"]))
        }
        ("chocolatey", ProviderOp::Update) => Ok(inv("choco", &["upgrade", &require_pkg()?, "-y"])),
        // Chocolatey v2+ removed `--local-only`; `-r` produces `name|version`.
        ("chocolatey", ProviderOp::List) => Ok(inv("choco", &["list", "-r"])),
        ("chocolatey", ProviderOp::Search) => {
            Ok(inv("choco", &["search", "-r", &require_query()?]))
        }
        ("chocolatey", ProviderOp::Refresh) => {
            Err(CoreError::Unsupported("chocolatey source refresh"))
        }

        ("scoop", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = vec!["install".to_owned()];
            if ctx.scope == Some(InstallScope::Global) {
                args.push("--global".to_owned());
            }
            args.push(pkg);
            Ok(Invocation {
                program: "scoop".to_owned(),
                args,
            })
        }
        ("scoop", ProviderOp::Remove) => {
            let pkg = require_pkg()?;
            let mut args = vec!["uninstall".to_owned()];
            if ctx.scope == Some(InstallScope::Global) {
                args.push("--global".to_owned());
            }
            args.push(pkg);
            Ok(Invocation {
                program: "scoop".to_owned(),
                args,
            })
        }
        ("scoop", ProviderOp::Update) => {
            let pkg = require_pkg()?;
            let mut args = vec!["update".to_owned()];
            if ctx.scope == Some(InstallScope::Global) {
                args.push("--global".to_owned());
            }
            args.push(pkg);
            Ok(Invocation {
                program: "scoop".to_owned(),
                args,
            })
        }
        ("scoop", ProviderOp::List) => Ok(inv("scoop", &["list"])),
        ("scoop", ProviderOp::Search) => Ok(inv("scoop", &["search", &require_query()?])),
        ("scoop", ProviderOp::Refresh) => Ok(inv("scoop", &["update"])),

        ("brew", ProviderOp::Install) => Ok(inv("brew", &["install", "--", &require_pkg()?])),
        ("brew", ProviderOp::Remove) => Ok(inv("brew", &["uninstall", "--", &require_pkg()?])),
        ("brew", ProviderOp::Update) => Ok(inv("brew", &["upgrade", "--", &require_pkg()?])),
        ("brew", ProviderOp::List) => Ok(inv("brew", &["info", "--json=v2", "--installed"])),
        ("brew", ProviderOp::Search) => Ok(inv("brew", &["search", "--", &require_query()?])),
        ("brew", ProviderOp::Refresh) => Ok(inv("brew", &["update"])),

        ("macports", ProviderOp::Install) => Ok(inv("port", &["install", "--", &require_pkg()?])),
        ("macports", ProviderOp::Remove) => Ok(inv("port", &["uninstall", "--", &require_pkg()?])),
        ("macports", ProviderOp::Update) => Ok(inv("port", &["upgrade", "--", &require_pkg()?])),
        ("macports", ProviderOp::List) => Ok(inv("port", &["installed"])),
        ("macports", ProviderOp::Search) => {
            Ok(inv("port", &["search", "--line", "--", &require_query()?]))
        }
        ("macports", ProviderOp::Refresh) => Ok(inv("port", &["selfupdate"])),

        ("ports", ProviderOp::Install) => {
            let origin = require_port_origin(target)?;
            let port_dir = format!("/usr/ports/{origin}");
            Ok(inv(
                "make",
                &["-C", &port_dir, "BATCH=yes", "install", "clean"],
            ))
        }
        ("ports", ProviderOp::Remove) => {
            let origin = require_port_origin(target)?;
            let port_dir = format!("/usr/ports/{origin}");
            Ok(inv("make", &["-C", &port_dir, "deinstall"]))
        }
        ("ports", ProviderOp::Update) => Err(CoreError::Unsupported(
            "freebsd ports upgrades require explicit port rebuild",
        )),
        ("ports", ProviderOp::List) => Ok(inv("pkg", &["info", "-ao"])),
        ("ports", ProviderOp::Search) => {
            let q = require_query()?;
            let key_arg = format!("key={q}");
            Ok(inv("make", &["-C", "/usr/ports", "quicksearch", &key_arg]))
        }
        ("ports", ProviderOp::Refresh) => Err(CoreError::Unsupported(
            "freebsd ports tree sync is managed explicitly (e.g. git pull /usr/ports)",
        )),

        ("dotnet", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = vec![
                "tool".to_owned(),
                "install".to_owned(),
                "--global".to_owned(),
            ];
            if let Some(ref v) = ctx.exact_version {
                args.push("--version".to_owned());
                args.push(v.clone());
            }
            args.push(pkg);
            Ok(Invocation {
                program: "dotnet".to_owned(),
                args,
            })
        }
        ("dotnet", ProviderOp::Remove) => Ok(inv(
            "dotnet",
            &["tool", "uninstall", "--global", &require_pkg()?],
        )),
        ("dotnet", ProviderOp::Update) => Ok(inv(
            "dotnet",
            &["tool", "update", "--global", &require_pkg()?],
        )),
        ("dotnet", ProviderOp::List) => Ok(inv("dotnet", &["tool", "list", "--global"])),
        ("dotnet", ProviderOp::Search) => Ok(inv("dotnet", &["tool", "search", &require_query()?])),
        ("dotnet", ProviderOp::Refresh) => {
            Err(CoreError::Unsupported("dotnet tool has no local refresh"))
        }

        ("cargo", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = vec!["install".to_owned()];
            if let Some(ref v) = ctx.exact_version {
                args.push("--version".to_owned());
                args.push(v.clone());
            }
            args.push("--".to_owned());
            args.push(pkg);
            Ok(Invocation {
                program: "cargo".to_owned(),
                args,
            })
        }
        ("cargo", ProviderOp::Remove) => Ok(inv("cargo", &["uninstall", "--", &require_pkg()?])),
        ("cargo", ProviderOp::Update) => Ok(inv("cargo", &["install", "--", &require_pkg()?])),
        ("cargo", ProviderOp::List) => Ok(inv("cargo", &["install", "--list"])),
        ("cargo", ProviderOp::Search) => Ok(inv("cargo", &["search", "--", &require_query()?])),
        ("cargo", ProviderOp::Refresh) => Err(CoreError::Unsupported("cargo source refresh")),

        ("go", ProviderOp::Install) => {
            let pkg = target.ok_or_else(|| {
                CoreError::provider_failure("MISSING_TARGET", "go install requires module@version")
            })?;
            validate_go_module_target(pkg)?;
            let spec = match &ctx.exact_version {
                Some(v) if !pkg.contains('@') => format!("{pkg}@{v}"),
                _ => pkg.to_owned(),
            };
            Ok(inv("go", &["install", &spec]))
        }
        ("go", _) => Err(CoreError::Unsupported("go supports install only")),

        ("pnpm", ProviderOp::Install) => {
            let pkg = require_pnpm_pkg(target)?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}@{v}"),
                None => pkg,
            };
            Ok(inv("pnpm", &["add", "-g", &spec]))
        }
        ("pnpm", ProviderOp::Remove) => {
            Ok(inv("pnpm", &["remove", "-g", &require_pnpm_pkg(target)?]))
        }
        ("pnpm", ProviderOp::Update) => {
            Ok(inv("pnpm", &["update", "-g", &require_pnpm_pkg(target)?]))
        }
        ("pnpm", ProviderOp::List) => Ok(inv("pnpm", &["list", "-g", "--json"])),
        ("pnpm", _) => Err(CoreError::Unsupported("pnpm operation unsupported")),

        ("uv", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}=={v}"),
                None => pkg,
            };
            Ok(inv("uv", &["tool", "install", &spec]))
        }
        ("uv", ProviderOp::Remove) => Ok(inv("uv", &["tool", "uninstall", &require_pkg()?])),
        ("uv", ProviderOp::Update) => Ok(inv("uv", &["tool", "upgrade", &require_pkg()?])),
        ("uv", ProviderOp::List) => Ok(inv("uv", &["tool", "list"])),
        ("uv", _) => Err(CoreError::Unsupported(
            "uv tool does not support search/refresh",
        )),

        ("gem", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = vec!["install".to_owned()];
            if ctx.scope == Some(InstallScope::User) {
                args.push("--user-install".to_owned());
            }
            args.push("--no-document".to_owned());
            if let Some(ref v) = ctx.exact_version {
                args.push("-v".to_owned());
                args.push(v.clone());
            }
            args.push(pkg);
            Ok(Invocation {
                program: "gem".to_owned(),
                args,
            })
        }
        ("gem", ProviderOp::Remove) => Ok(inv(
            "gem",
            &["uninstall", "--all", "--executables", &require_pkg()?],
        )),
        ("gem", ProviderOp::Update) => {
            let pkg = require_pkg()?;
            let mut args = vec!["update".to_owned()];
            if ctx.scope == Some(InstallScope::User) {
                args.push("--user-install".to_owned());
            }
            args.push("--no-document".to_owned());
            args.push(pkg);
            Ok(Invocation {
                program: "gem".to_owned(),
                args,
            })
        }
        ("gem", ProviderOp::List) => Ok(inv("gem", &["list", "--local"])),
        ("gem", ProviderOp::Search) => Ok(inv("gem", &["search", "--remote", &require_query()?])),
        ("gem", ProviderOp::Refresh) => Err(CoreError::Unsupported("gem has no local refresh")),

        ("rv", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}@{v}"),
                None => pkg,
            };
            Ok(inv("rv", &["tool", "install", &spec]))
        }
        ("rv", ProviderOp::Remove) => Ok(inv("rv", &["tool", "uninstall", &require_pkg()?])),
        ("rv", ProviderOp::List) => Ok(inv("rv", &["tool", "list", "--format", "json"])),
        ("rv", _) => Err(CoreError::Unsupported(
            "rv tool supports install, remove, list",
        )),

        ("mint", ProviderOp::Install) => {
            let raw = target.ok_or_else(|| {
                CoreError::provider_failure(
                    "MISSING_TARGET",
                    "mint install requires owner/repo[@ver]",
                )
            })?;
            let spec = match &ctx.exact_version {
                Some(v) if !raw.contains('@') => {
                    let candidate = format!("{raw}@{v}");
                    mint_cli::MintPackage::new(&candidate)
                        .map_err(|_| {
                            CoreError::InvalidIdentity("invalid Mint package (`owner/repo[@ver]`)")
                        })?
                        .as_str()
                        .to_owned()
                }
                _ => mint_cli::MintPackage::new(raw)
                    .map_err(|_| {
                        CoreError::InvalidIdentity("invalid Mint package (`owner/repo[@ver]`)")
                    })?
                    .as_str()
                    .to_owned(),
            };
            Ok(inv("mint", &["install", &spec]))
        }
        ("mint", ProviderOp::Remove) => Ok(inv("mint", &["uninstall", &require_pkg()?])),
        ("mint", ProviderOp::List) => Ok(inv("mint", &["list"])),
        ("mint", _) => Err(CoreError::Unsupported(
            "mint supports install, remove, list",
        )),

        ("composer", ProviderOp::Install) => {
            let parsed = require_composer_pkg(target)?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{}:{v}", parsed.name()),
                None => parsed.spec(),
            };
            Ok(inv(
                "composer",
                &["global", "require", "--no-interaction", &spec],
            ))
        }
        ("composer", ProviderOp::Remove) => {
            let parsed = require_composer_pkg(target)?;
            Ok(inv(
                "composer",
                &["global", "remove", "--no-interaction", parsed.name()],
            ))
        }
        ("composer", ProviderOp::Update) => {
            let parsed = require_composer_pkg(target)?;
            Ok(inv(
                "composer",
                &["global", "update", "--no-interaction", parsed.name()],
            ))
        }
        ("composer", ProviderOp::List) => Ok(inv(
            "composer",
            &["global", "show", "--format=json", "--no-interaction"],
        )),
        ("composer", ProviderOp::Search) => Ok(inv(
            "composer",
            &["search", "--no-interaction", &require_query()?],
        )),
        ("composer", ProviderOp::Refresh) => Err(CoreError::Unsupported(
            "composer global has no separate source refresh",
        )),

        ("jbang", ProviderOp::Install) => {
            let raw = target.ok_or_else(|| {
                CoreError::provider_failure(
                    "MISSING_TARGET",
                    "jbang requires an app script/GAV ref",
                )
            })?;
            let parsed = jbang_cli::JbangAppRef::new(raw)
                .map_err(|_| CoreError::InvalidIdentity("invalid JBang app reference"))?;
            Ok(inv("jbang", &["app", "install", parsed.as_str()]))
        }
        ("jbang", ProviderOp::Remove) => Ok(inv("jbang", &["app", "uninstall", &require_pkg()?])),
        ("jbang", ProviderOp::List) => Ok(inv("jbang", &["app", "list"])),
        ("jbang", _) => Err(CoreError::Unsupported(
            "jbang supports install, remove, list",
        )),

        ("mix", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = vec!["escript.install".to_owned(), "hex".to_owned(), pkg];
            if let Some(ref v) = ctx.exact_version {
                args.push(v.clone());
            }
            args.push("--force".to_owned());
            Ok(Invocation {
                program: "mix".to_owned(),
                args,
            })
        }
        ("mix", ProviderOp::Remove) => Ok(inv("mix", &["escript.uninstall", &require_pkg()?])),
        ("mix", ProviderOp::List) => Ok(inv("mix", &["escript"])),
        ("mix", _) => Err(CoreError::Unsupported(
            "mix escript supports install, remove, list",
        )),

        ("cabal", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}-{v}"),
                None => pkg,
            };
            Ok(inv("cabal", &["install", &spec]))
        }
        ("cabal", ProviderOp::List) => {
            Ok(inv("cabal", &["list", "--installed", "--simple-output"]))
        }
        ("cabal", ProviderOp::Search) => Ok(inv(
            "cabal",
            &["list", "--simple-output", &require_query()?],
        )),
        ("cabal", ProviderOp::Refresh) => Ok(inv("cabal", &["update"])),
        ("cabal", _) => Err(CoreError::Unsupported(
            "cabal does not manage binary uninstall/update",
        )),

        ("luarocks", ProviderOp::Install) => {
            let pkg = require_pkg()?;
            let mut args = Vec::new();
            if ctx.scope == Some(InstallScope::User) {
                args.push("--local".to_owned());
            }
            args.push("install".to_owned());
            args.push(pkg);
            if let Some(ref v) = ctx.exact_version {
                args.push(v.clone());
            }
            Ok(Invocation {
                program: "luarocks".to_owned(),
                args,
            })
        }
        ("luarocks", ProviderOp::Remove) => {
            let pkg = require_pkg()?;
            let args = if ctx.scope == Some(InstallScope::User) {
                vec!["--local", "remove", &pkg]
            } else {
                vec!["remove", &pkg]
            };
            Ok(inv("luarocks", &args))
        }
        ("luarocks", ProviderOp::List) => {
            let args = if ctx.scope == Some(InstallScope::User) {
                vec!["--local", "list", "--porcelain"]
            } else {
                vec!["list", "--porcelain"]
            };
            Ok(inv("luarocks", &args))
        }
        ("luarocks", ProviderOp::Search) => Ok(inv(
            "luarocks",
            &["search", "--porcelain", &require_query()?],
        )),
        ("luarocks", _) => Err(CoreError::Unsupported(
            "luarocks does not support update/refresh",
        )),

        ("vget", ProviderOp::Install) => {
            let pkg = require_vget_target(target)?;
            let mut args = Vec::new();
            if let Some(sc) = ctx.scope {
                args.push("--scope".to_owned());
                args.push(sc.as_str().to_owned());
            }
            let spec = match &ctx.exact_version {
                Some(v) => format!("{pkg}@{v}"),
                None => pkg,
            };
            args.push("install".to_owned());
            args.push(spec);
            Ok(Invocation {
                program: "vget".to_owned(),
                args,
            })
        }
        ("vget", ProviderOp::Remove) => {
            let pkg = require_vget_target(target)?;
            let mut args = Vec::new();
            if let Some(sc) = ctx.scope {
                args.push("--scope".to_owned());
                args.push(sc.as_str().to_owned());
            }
            args.push("uninstall".to_owned());
            args.push(pkg);
            Ok(Invocation {
                program: "vget".to_owned(),
                args,
            })
        }
        ("vget", ProviderOp::Update) => {
            let mut args = Vec::new();
            if let Some(sc) = ctx.scope {
                args.push("--scope".to_owned());
                args.push(sc.as_str().to_owned());
            }
            args.push("upgrade".to_owned());
            match target {
                Some(t) => args.push(require_vget_target(Some(t))?),
                None => args.push("--all".to_owned()),
            }
            Ok(Invocation {
                program: "vget".to_owned(),
                args,
            })
        }
        ("vget", ProviderOp::List) => {
            let mut args = Vec::new();
            if let Some(sc) = ctx.scope {
                args.push("--scope".to_owned());
                args.push(sc.as_str().to_owned());
            }
            args.push("list".to_owned());
            Ok(Invocation {
                program: "vget".to_owned(),
                args,
            })
        }
        ("vget", ProviderOp::Search) => {
            let mut args = Vec::new();
            if let Some(sc) = ctx.scope {
                args.push("--scope".to_owned());
                args.push(sc.as_str().to_owned());
            }
            args.push("sources".to_owned());
            args.push("search".to_owned());
            if let Some(query) = target {
                validate_safe_query(query, false)
                    .map_err(|_| CoreError::InvalidIdentity("invalid search query"))?;
                args.push(query.to_owned());
            }
            Ok(Invocation {
                program: "vget".to_owned(),
                args,
            })
        }
        ("vget", ProviderOp::Refresh) => Err(CoreError::Unsupported(
            "vget refreshes sources automatically on demand",
        )),

        _ => Err(CoreError::provider_failure(
            "UNKNOWN_PROVIDER",
            format!("unknown provider: {provider}"),
        )),
    }
}

/// Executes a provider operation using default context.
pub fn execute_operation(
    provider: &str,
    op: ProviderOp,
    target: Option<&str>,
    runner: Arc<dyn ProcessRunner>,
) -> Outcome<CommandOutput> {
    execute_operation_with_ctx(provider, op, target, &ProviderContext::default(), runner)
}

/// Executes a provider operation with explicit [`ProviderContext`].
pub fn execute_operation_with_ctx(
    provider: &str,
    op: ProviderOp,
    target: Option<&str>,
    ctx: &ProviderContext,
    runner: Arc<dyn ProcessRunner>,
) -> Outcome<CommandOutput> {
    let provider = normalize_provider_name(provider);
    if matches!(
        op,
        ProviderOp::Install | ProviderOp::Remove | ProviderOp::Update
    ) && let Some(scope) = ctx.scope
    {
        validate_provider_scope(provider, scope)?;
    }

    if provider == "aur" && op == ProviderOp::Search {
        let query = target.unwrap_or("");
        let aur = Aur::with_backends("pacman", runner, Arc::new(adapters::UreqAurTransport));
        let pkgs = aur.search(query, &QueryOptions::default()).map_err(|e| {
            CoreError::provider_failure_with_source("PROVIDER_EXEC", e.to_string(), e)
        })?;
        let lines = pkgs
            .into_iter()
            .map(|p| format!("{}\t{}", p.name, p.version))
            .collect::<Vec<_>>()
            .join("\n");
        return Ok(CommandOutput {
            code: 0,
            stdout: lines,
            stderr: String::new(),
        });
    }

    match provider {
        "winget" | "chocolatey" | "dnf" | "yum" | "scoop" | "flatpak" | "aur"
            if ctx.exact_version.is_none() =>
        {
            execute_extended_adapter(provider, op, target, ctx, runner)
        }
        _ => {
            let invocation = plan_invocation_with_ctx(provider, op, target, ctx)?;
            let out = runner.capture(&invocation).map_err(|e| {
                CoreError::provider_failure_with_source("PROVIDER_EXEC", e.message.clone(), e)
            })?;
            if !matches!(out.code, 0 | 3010) {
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
    ctx: &ProviderContext,
    runner: Arc<dyn ProcessRunner>,
) -> Outcome<CommandOutput> {
    match provider {
        "winget" => {
            let adapter = Winget::with_runner("winget", runner)
                .with_scope(ctx.scope)
                .with_source(ctx.source.clone());
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
            )
        }
        "chocolatey" => {
            let adapter = Chocolatey::with_runner("choco", runner).with_scope(ctx.scope);
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                None::<&Winget>,
                op,
                target,
            )
        }
        "dnf" => {
            let adapter = Dnf::with_runner("dnf", runner).with_scope(ctx.scope);
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
            )
        }
        "yum" => {
            let adapter = Yum::with_runner("yum", runner).with_scope(ctx.scope);
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
            )
        }
        "scoop" => {
            let adapter = Scoop::with_runner("scoop", runner).with_scope(ctx.scope);
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
            )
        }
        "flatpak" => {
            let adapter = Flatpak::with_runner("flatpak", runner).with_scope(ctx.scope);
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                Some(&adapter),
                op,
                target,
            )
        }
        "aur" => {
            let adapter =
                Aur::with_backends("pacman", runner, Arc::new(adapters::UreqAurTransport));
            run_via_trait(
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                &adapter,
                None::<&Winget>,
                op,
                target,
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
) -> Outcome<CommandOutput>
where
    I: Install<Error = AdapterError>,
    R: Remove<Error = AdapterError>,
    U: Update<Error = AdapterError>,
    L: List<Error = AdapterError>,
    S: Search<Error = AdapterError>,
    F: UpdateSources<Error = AdapterError>,
{
    let map_err = |e: AdapterError| match e {
        AdapterError::Unsupported(msg) => CoreError::Unsupported(msg),
        other => CoreError::provider_failure_with_source("PROVIDER_EXEC", other.to_string(), other),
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

fn require_port_origin(target: Option<&str>) -> Outcome<PortOrigin> {
    let raw = target.ok_or_else(|| {
        CoreError::provider_failure(
            "MISSING_TARGET",
            "ports operation requires `<category>/<port>`",
        )
    })?;
    PortOrigin::new(raw).map_err(|_| {
        CoreError::InvalidIdentity("invalid FreeBSD port origin (expected `<category>/<port>`)")
    })
}

fn require_vget_target(target: Option<&str>) -> Outcome<String> {
    let raw = target.ok_or_else(|| {
        CoreError::provider_failure("MISSING_TARGET", "operation requires a package target")
    })?;
    if raw.trim().is_empty()
        || raw.len() > 512
        || raw.starts_with('-')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CoreError::InvalidIdentity("invalid vget package target"));
    }
    Ok(raw.to_owned())
}

fn require_composer_pkg(target: Option<&str>) -> Outcome<composer_cli::ComposerPackage> {
    let raw = target.ok_or_else(|| {
        CoreError::provider_failure("MISSING_TARGET", "composer requires vendor/package")
    })?;
    composer_cli::ComposerPackage::new(raw)
        .map_err(|_| CoreError::InvalidIdentity("invalid Composer package (`vendor/package`)"))
}

fn validate_go_module_target(raw: &str) -> Outcome<()> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.starts_with('-')
        || raw.contains("..")
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || !raw.contains('/')
    {
        return Err(CoreError::InvalidIdentity("invalid Go module target"));
    }
    Ok(())
}

fn require_pnpm_pkg(target: Option<&str>) -> Outcome<String> {
    let raw = target.ok_or_else(|| {
        CoreError::provider_failure("MISSING_TARGET", "pnpm operation requires a package name")
    })?;
    if raw.is_empty()
        || raw.len() > 214
        || raw.starts_with('-')
        || raw.contains("..")
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CoreError::InvalidIdentity("invalid pnpm package name"));
    }
    if let Some(rest) = raw.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return Err(CoreError::InvalidIdentity(
                "invalid scoped npm package name",
            ));
        };
        if scope.is_empty() || name.is_empty() || name.contains('/') {
            return Err(CoreError::InvalidIdentity(
                "invalid scoped npm package name",
            ));
        }
    }
    Ok(raw.to_owned())
}

fn inv(program: &str, args: &[&str]) -> Invocation {
    Invocation {
        program: program.to_owned(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
    }
}
