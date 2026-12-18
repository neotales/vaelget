//! `vpm` — Universal OS package manager CLI powered by `vendor/rs-ospm`,
//! extended adapters (`winget`, `chocolatey`, `dnf`, `yum`, `scoop`, `flatpak`,
//! `aur`), and ported Neoget configuration validation + SQLite state persistence.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use vaelget_config::{
    Format, PlatformEnvBases, PlatformRoots, VaelgetConfig, load_vaelget_config, parse_bundle,
    parse_neoenv_tools, parse_vaelget_config,
};
use vaelget_core::{
    CoreError, DELEGATION_CHAIN_ENV, InstallScope, Outcome, PackageIdentity, PackageTarget,
    ProviderId, TargetArch, TargetOs, next_delegation_chain,
};
use vaelget_installer::self_update::{
    ReleaseTarget, SelfUpdateComparison, SelfUpdateOptions, SelfUpdatePlan, SelfUpdateReport,
    SelfUpdateStatus, check_self_update, perform_self_update_with_plan,
    resolve_self_update_install_dir_with_source,
};
use vaelget_ospm::{
    ExecutableProbe, PathExecutableProbe, ProviderContext, ProviderOp, SystemRunner,
    default_provider_for_os, execute_operation_with_ctx, list_providers, normalize_provider_name,
    plan_invocation_with_ctx, validate_winget_store,
};
use vaelget_state::{Source, StateStore};

#[derive(Parser)]
#[command(
    name = "vpm",
    version,
    about = "Universal OS package manager CLI (rs-ospm + Neoget foundations)"
)]
struct Cli {
    /// Select a provider driver (`apt`, `pacman`, `dnf`, `yum`, `aur`, `flatpak`, `winget`, `chocolatey`, `scoop`, `brew`, `macports`, `ports`, `cargo`, `go`, `dotnet`, `pnpm`, `uv`, `gem`, `rv`, `mint`, `composer`, `jbang`, `mix`, `cabal`, `luarocks`, `vget`), never a directory. Optional: falls back to `VPM_DRIVER`, `[vpm].default_driver` in `config.toml`, then the per-OS default (`winget` on Windows, `brew` on macOS, detected native manager on Linux).
    #[arg(short = 'D', long = "driver", global = true)]
    driver: Option<String>,

    /// Select the VPM configuration/state root directory.
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    /// Target scope (`user` or `global`) for scope-aware providers (e.g., `flatpak`, `winget`, `scoop`).
    #[arg(long, global = true)]
    scope: Option<ScopeArg>,

    /// Select an explicit bundle configuration file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Preview the exact command invocation without executing it.
    #[arg(long, global = true)]
    dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Accept approvals without prompting (forwarded to `vget` when delegating).
    #[arg(short = 'y', long, global = true)]
    yes: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ScopeArg {
    Project,
    User,
    #[value(alias = "machine", alias = "system", alias = "host")]
    Global,
}

impl From<ScopeArg> for InstallScope {
    fn from(value: ScopeArg) -> Self {
        match value {
            ScopeArg::Project => Self::Project,
            ScopeArg::User => Self::User,
            ScopeArg::Global => Self::Global,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
    #[value(alias = "pwsh")]
    Powershell,
    Nushell,
}

#[derive(Subcommand)]
enum ShellCmd {
    /// Print shell completion script.
    #[command(hide = true, alias = "completions")]
    Completion {
        /// Target shell.
        shell: ShellArg,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum PlanActionArg {
    Search,
    Show,
    Install,
    List,
    Outdated,
    Upgrade,
    Uninstall,
    Refresh,
}

#[derive(Subcommand)]
enum Commands {
    /// List configured OS & language-tool providers and their host availability.
    Providers,
    /// Search package catalogs via a provider driver.
    #[command(visible_alias = "find")]
    Search {
        /// `[provider:]query`
        query: String,
    },
    /// Show package target details.
    #[command(visible_alias = "info")]
    Show {
        /// `[provider:]package[@exact-version]`
        target: String,
    },
    /// Install a package via the selected provider driver.
    #[command(visible_aliases = ["i", "add"])]
    Install {
        /// `[provider:]package[@exact-version]`
        target: String,
    },
    /// Uninstall a package via the selected provider driver.
    #[command(visible_aliases = ["rm", "remove"])]
    Uninstall {
        /// `[provider:]package`
        target: String,
    },
    /// Upgrade a package explicitly via the selected provider driver.
    #[command(visible_alias = "up")]
    Upgrade {
        /// `[provider:]package`
        target: String,
    },
    /// List installed packages reported by a provider driver.
    #[command(visible_alias = "ls")]
    List {
        /// Optional filter query.
        query: Option<String>,
    },
    /// Refresh provider metadata only.
    Refresh,
    /// Create a non-executing provider plan (and persist bundle intents when applicable).
    Plan {
        /// Planned operation.
        action: PlanActionArg,
        /// Optional `[provider:]package[@exact-version]`.
        target: Option<String>,
    },
    /// Apply a previously persisted bundle plan digest.
    Apply {
        /// SHA-256 plan digest.
        digest: String,
    },
    /// Manage persisted package sources in the SQLite state store.
    Sources {
        #[command(subcommand)]
        action: SourcesCmd,
    },
    /// Manage exact observed-version pins in the SQLite state store.
    Pins {
        #[command(subcommand)]
        action: PinsCmd,
    },
    /// Strict configuration validation (ported from Neoget).
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Diagnose OS package-manager setup, default driver, winget store, and vget integration.
    #[command(visible_alias = "dr")]
    Doctor,
    /// Hidden shell completion namespace.
    #[command(hide = true)]
    Shell {
        #[command(subcommand)]
        action: ShellCmd,
    },
    /// Manage this vget/vpm installation (info, check, update)
    #[command(name = "self")]
    SelfCommand {
        #[command(subcommand)]
        action: SelfCmd,
    },
    /// Print shell completion script.
    #[command(hide = true)]
    Completion {
        /// Target shell.
        shell: ShellArg,
    },
}

#[derive(Subcommand)]
enum SelfCmd {
    /// Show version, executable path, release target, and install directory.
    Info {
        /// Directory receiving `vget`/`vpm` (hidden override; also `VAELGET_INSTALL_DIR`).
        #[arg(long, hide = true, value_name = "DIR")]
        install_dir: Option<PathBuf>,
        /// Release download base URL (hidden override; also `VAELGET_RELEASE_BASE`).
        #[arg(long, hide = true, value_name = "URL")]
        release_base: Option<String>,
        /// `latest.txt` URL (hidden override; also `VAELGET_LATEST_URL`).
        #[arg(long, hide = true, value_name = "URL")]
        latest_url: Option<String>,
    },
    /// Check whether a newer vaelget release is available.
    Check {
        /// Release tag/version to compare against (defaults to the latest release).
        #[arg(long = "version", value_name = "TAG")]
        version: Option<String>,
        /// Directory receiving `vget`/`vpm` (hidden override; also `VAELGET_INSTALL_DIR`).
        #[arg(long, hide = true, value_name = "DIR")]
        install_dir: Option<PathBuf>,
        /// Release download base URL (hidden override; also `VAELGET_RELEASE_BASE`).
        #[arg(long, hide = true, value_name = "URL")]
        release_base: Option<String>,
        /// `latest.txt` URL (hidden override; also `VAELGET_LATEST_URL`).
        #[arg(long, hide = true, value_name = "URL")]
        latest_url: Option<String>,
        /// Allow `file://` release URLs (hidden; HTTPS-only otherwise).
        #[arg(long, hide = true)]
        allow_file_urls: bool,
    },
    /// Update both `vget` and `vpm` to the target release.
    #[command(visible_alias = "upgrade")]
    Update {
        /// Release tag/version to install (defaults to the latest release).
        #[arg(long = "version", value_name = "TAG")]
        version: Option<String>,
        /// Allow reinstalling the same version and downgrading.
        #[arg(long)]
        force: bool,
        /// Directory receiving `vget`/`vpm` (hidden override; also `VAELGET_INSTALL_DIR`).
        #[arg(long, hide = true, value_name = "DIR")]
        install_dir: Option<PathBuf>,
        /// Release download base URL (hidden override; also `VAELGET_RELEASE_BASE`).
        #[arg(long, hide = true, value_name = "URL")]
        release_base: Option<String>,
        /// `latest.txt` URL (hidden override; also `VAELGET_LATEST_URL`).
        #[arg(long, hide = true, value_name = "URL")]
        latest_url: Option<String>,
        /// Allow `file://` release URLs (hidden; HTTPS-only otherwise).
        #[arg(long, hide = true)]
        allow_file_urls: bool,
    },
}

#[derive(Subcommand)]
enum SourcesCmd {
    /// List persisted sources.
    List,
    /// Add or update a source entry.
    Add {
        /// Provider driver ID.
        driver: String,
        /// Source name.
        name: String,
        /// Source URL/location.
        url: String,
    },
    /// Remove a persisted source entry.
    Remove {
        /// Provider driver ID.
        driver: String,
        /// Source name.
        name: String,
    },
}

#[derive(Subcommand)]
enum PinsCmd {
    /// List persisted exact version pins.
    List,
    /// Pin a package to an exact observed version.
    Add {
        /// `[provider:]package`
        target: String,
        /// Exact observed version.
        version: String,
    },
    /// Remove a package pin.
    Remove {
        /// `[provider:]package`
        target: String,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate a Bundle v1 TOML/YAML file without side effects.
    Check {
        /// Path to bundle file.
        file: PathBuf,
    },
    /// Validate a native tool-only Neoenv TOML/YAML file without side effects.
    CheckNeoenv {
        /// Path to Neoenv file.
        file: PathBuf,
    },
}

const MAX_HELP_WIDTH: usize = 100;
const NARROW_HELP_THRESHOLD: usize = 76;
const MIN_HELP_WIDTH: usize = 32;

fn detect_help_width() -> Option<usize> {
    if let Ok(columns) = std::env::var("COLUMNS")
        && let Ok(width) = columns.trim().parse::<usize>()
        && width > 0
    {
        return Some(width);
    }
    terminal_size::terminal_size().map(|(width, _)| usize::from(width.0))
}

fn configure_help_layout(mut cmd: clap::Command, detected_width: Option<usize>) -> clap::Command {
    cmd = cmd.max_term_width(MAX_HELP_WIDTH);
    if let Some(width) = detected_width {
        let effective = width.clamp(MIN_HELP_WIDTH, MAX_HELP_WIDTH);
        cmd = cmd.term_width(effective);
        if effective < NARROW_HELP_THRESHOLD {
            cmd = cmd.next_line_help(true);
        }
    }
    cmd.mut_subcommands(|sub| configure_help_layout(sub, detected_width))
}

fn parse_cli() -> Cli {
    let mut matches = configure_help_layout(Cli::command(), detect_help_width()).get_matches();
    Cli::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| error.exit())
}

fn is_terminal_unsafe(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
        )
}

/// Escapes terminal control and bidi-override characters in untrusted text.
fn sanitize_terminal_text(input: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_terminal_unsafe(ch) {
            let code = u32::from(ch);
            if code <= 0xFF {
                let _ = write!(out, "\\x{code:02x}");
            } else {
                let _ = write!(out, "\\u{{{code:04x}}}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escapes terminal control characters per line while preserving line breaks.
fn sanitize_multiline_terminal_text(input: &str) -> String {
    input
        .split('\n')
        .map(sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n")
}

fn main() -> ExitCode {
    let cli = parse_cli();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", sanitize_terminal_text(&err.to_string()));
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Outcome<ExitCode> {
    if let Commands::SelfCommand { action } = &cli.command {
        return handle_self(&cli, action).map(|()| ExitCode::SUCCESS);
    }
    if matches!(&cli.command, Commands::Doctor) {
        return run_doctor(&cli);
    }
    run_command(cli)?;
    Ok(ExitCode::SUCCESS)
}

fn run_command(cli: Cli) -> Outcome<()> {
    if let Some(ref drv) = cli.driver {
        // `-D` selects a provider ID and never a filesystem path or flag.
        validate_driver_id(drv)?;
    }

    if let Some(ref cfg) = cli.config {
        let fmt = format_from_path(cfg)?;
        let raw = fs::read_to_string(cfg)?;
        parse_bundle(&raw, fmt)?;
    }

    let scope: Option<InstallScope> = cli.scope.map(Into::into);
    let vaelget_cfg = load_vpm_config(scope, cli.root.as_deref())?;
    let winget_store = resolve_winget_store(&vaelget_cfg)?;
    let runner = Arc::new(SystemRunner::default());

    match &cli.command {
        Commands::Providers => {
            let probe = PathExecutableProbe;
            let list = list_providers(TargetOs::current(), &probe);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list)
                        .map_err(|e| CoreError::provider_failure("JSON", e.to_string()))?
                );
            } else {
                for p in list {
                    println!(
                        "{:<12} exe={:<10} host={:<5} available={:<5} ({})",
                        p.id, p.executable, p.applies_to_host, p.available, p.origin
                    );
                }
            }
            Ok(())
        }
        Commands::Config { action } => match action {
            ConfigCmd::Check { file } => {
                let fmt = format_from_path(file)?;
                let raw = fs::read_to_string(file)?;
                let bundle = parse_bundle(&raw, fmt)?;
                println!(
                    "valid bundle v{}: {} tools, {} aliases, {} sources, {} pins",
                    bundle.version,
                    bundle.tools.len(),
                    bundle.aliases.len(),
                    bundle.sources.len(),
                    bundle.pins.len()
                );
                Ok(())
            }
            ConfigCmd::CheckNeoenv { file } => {
                let fmt = format_from_path(file)?;
                let raw = fs::read_to_string(file)?;
                let tools = parse_neoenv_tools(&raw, fmt)?;
                println!("valid Neoenv tool profile: {} tools", tools.len());
                Ok(())
            }
        },
        Commands::Sources { action } => {
            let db_path = resolve_db_path(cli.root.as_deref())?;
            if let Some(parent) = db_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut store = StateStore::open(&db_path)?;
            match action {
                SourcesCmd::List => {
                    let sources = store.sources()?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&sources)
                                .map_err(|e| CoreError::provider_failure("JSON", e.to_string()))?
                        );
                    } else {
                        for s in sources {
                            println!("{}:{} [{}] -> {}", s.driver, s.name, s.scope, s.location);
                        }
                    }
                    Ok(())
                }
                SourcesCmd::Add { driver, name, url } => {
                    let sc = scope.unwrap_or(InstallScope::User).as_str().to_owned();
                    store.import_sources(&[Source {
                        driver: driver.clone(),
                        scope: sc,
                        name: name.clone(),
                        location: url.clone(),
                    }])?;
                    println!("saved source {driver}:{name}");
                    Ok(())
                }
                SourcesCmd::Remove { driver, name } => {
                    let sc = scope.unwrap_or(InstallScope::User).as_str();
                    store.remove_source(driver, sc, name)?;
                    println!("removed source {driver}:{name}");
                    Ok(())
                }
            }
        }
        Commands::Pins { action } => {
            let db_path = resolve_db_path(cli.root.as_deref())?;
            if let Some(parent) = db_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let store = StateStore::open(&db_path)?;
            match action {
                PinsCmd::List => {
                    let pins = store.pins()?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&pins)
                                .map_err(|e| CoreError::provider_failure("JSON", e.to_string()))?
                        );
                    } else {
                        for p in pins {
                            println!("{}:{} = {}", p.driver, p.name, p.version);
                        }
                    }
                    Ok(())
                }
                PinsCmd::Add { target, version } => {
                    let parsed = PackageTarget::parse(target)?;
                    let driver = choose_driver(
                        cli.driver.as_deref(),
                        parsed.provider.as_ref(),
                        &vaelget_cfg,
                    )?;
                    let identity = PackageIdentity::new(
                        ProviderId::new(driver)?,
                        parsed.name,
                        parsed.exact_version,
                    )?;
                    store.pin(&identity, version)?;
                    println!(
                        "pinned {}:{} = {version}",
                        identity.provider(),
                        identity.name()
                    );
                    Ok(())
                }
                PinsCmd::Remove { target } => {
                    let parsed = PackageTarget::parse(target)?;
                    let driver = choose_driver(
                        cli.driver.as_deref(),
                        parsed.provider.as_ref(),
                        &vaelget_cfg,
                    )?;
                    store.unpin(&driver, &parsed.name)?;
                    println!("unpinned {driver}:{}", parsed.name);
                    Ok(())
                }
            }
        }
        Commands::Plan { action, target } => {
            let op = match action {
                PlanActionArg::Search => ProviderOp::Search,
                PlanActionArg::Install => ProviderOp::Install,
                PlanActionArg::List => ProviderOp::List,
                PlanActionArg::Upgrade => ProviderOp::Update,
                PlanActionArg::Uninstall => ProviderOp::Remove,
                PlanActionArg::Refresh => ProviderOp::Refresh,
                PlanActionArg::Show | PlanActionArg::Outdated => {
                    return Err(CoreError::Unsupported("plan for show/outdated"));
                }
            };
            let (driver, pkg_name, exact_ver) = match target {
                Some(raw) => {
                    let parsed = PackageTarget::parse(raw)?;
                    let drv = choose_driver(
                        cli.driver.as_deref(),
                        parsed.provider.as_ref(),
                        &vaelget_cfg,
                    )?;
                    (drv, Some(parsed.name), parsed.exact_version)
                }
                None => {
                    let drv = choose_driver(cli.driver.as_deref(), None, &vaelget_cfg)?;
                    (drv, None, None)
                }
            };
            let ctx = ProviderContext {
                scope,
                exact_version: exact_ver.clone(),
                source: winget_store.clone(),
            };
            let inv = plan_invocation_with_ctx(&driver, op, pkg_name.as_deref(), &ctx)?;
            if let Some(ref name) = pkg_name
                && matches!(op, ProviderOp::Install | ProviderOp::Update)
            {
                let db_path = resolve_db_path(cli.root.as_deref())?;
                if let Some(parent) = db_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let store = StateStore::open(&db_path)?;
                let id = PackageIdentity::new(ProviderId::new(&driver)?, name, exact_ver)?;
                let saved = store.save_bundle_plan(&[id])?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({ "digest": saved.digest, "invocation": inv })
                    );
                } else {
                    println!("plan digest: {}", saved.digest);
                    println!("invocation: {} {}", inv.program, inv.args.join(" "));
                }
                return Ok(());
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&inv)
                        .map_err(|e| CoreError::provider_failure("JSON", e.to_string()))?
                );
            } else {
                println!("invocation: {} {}", inv.program, inv.args.join(" "));
            }
            Ok(())
        }
        Commands::Apply { digest } => {
            let db_path = resolve_db_path(cli.root.as_deref())?;
            let store = StateStore::open(&db_path)?;
            let plan = store.load_bundle_plan(digest)?.ok_or_else(|| {
                CoreError::provider_failure("PLAN_NOT_FOUND", "no plan with that digest")
            })?;
            for intent in &plan.intents {
                let ctx = ProviderContext {
                    scope,
                    exact_version: intent.exact_version().map(str::to_owned),
                    source: winget_store.clone(),
                };
                let driver = normalize_provider_name(intent.provider().as_str());
                let inv = plan_invocation_with_ctx(
                    driver,
                    ProviderOp::Install,
                    Some(intent.name()),
                    &ctx,
                )?;
                if driver == "vget" {
                    let (forwarded, next_chain) = prepare_vget_delegation(
                        ProviderOp::Install,
                        Some(intent.name()),
                        &inv.args,
                        cli.root.as_deref(),
                        cli.yes,
                        cli.json,
                    )?;
                    if cli.dry_run {
                        println!("[dry-run] vget {}", forwarded.join(" "));
                    } else {
                        let vget_bin = resolve_vget_executable()?;
                        let output = Command::new(&vget_bin)
                            .args(&forwarded)
                            .env(DELEGATION_CHAIN_ENV, &next_chain)
                            .output()
                            .map_err(map_vget_spawn_error)?;
                        if !output.status.success() {
                            return Err(CoreError::provider_failure(
                                "PROVIDER_EXIT",
                                format!(
                                    "vget exited with status {}: {}",
                                    output.status.code().unwrap_or(1),
                                    sanitize_terminal_text(
                                        String::from_utf8_lossy(&output.stderr).trim()
                                    )
                                ),
                            ));
                        }
                        print!(
                            "{}",
                            sanitize_multiline_terminal_text(&String::from_utf8_lossy(
                                &output.stdout
                            ))
                        );
                    }
                    continue;
                }
                if cli.dry_run {
                    println!("[dry-run] {} {}", inv.program, inv.args.join(" "));
                } else {
                    let out = execute_operation_with_ctx(
                        driver,
                        ProviderOp::Install,
                        Some(intent.name()),
                        &ctx,
                        runner.clone(),
                    )?;
                    print!("{}", out.stdout);
                }
            }
            Ok(())
        }
        Commands::Show { target } => {
            let parsed = PackageTarget::parse(target)?;
            let driver = choose_driver(
                cli.driver.as_deref(),
                parsed.provider.as_ref(),
                &vaelget_cfg,
            )?;
            println!(
                "provider: {driver}\npackage: {}\nexact_version: {}",
                parsed.name,
                parsed.exact_version.as_deref().unwrap_or("<latest>")
            );
            Ok(())
        }
        Commands::Search { query } => run_provider_target(
            cli.driver.as_deref(),
            Some(query),
            ProviderOp::Search,
            scope,
            cli.dry_run,
            cli.json,
            cli.root.as_deref(),
            cli.yes,
            &vaelget_cfg,
            winget_store.as_deref(),
            runner,
        ),
        Commands::Install { target } => run_provider_target(
            cli.driver.as_deref(),
            Some(target),
            ProviderOp::Install,
            scope,
            cli.dry_run,
            cli.json,
            cli.root.as_deref(),
            cli.yes,
            &vaelget_cfg,
            winget_store.as_deref(),
            runner,
        ),
        Commands::Uninstall { target } => run_provider_target(
            cli.driver.as_deref(),
            Some(target),
            ProviderOp::Remove,
            scope,
            cli.dry_run,
            cli.json,
            cli.root.as_deref(),
            cli.yes,
            &vaelget_cfg,
            winget_store.as_deref(),
            runner,
        ),
        Commands::Upgrade { target } => run_provider_target(
            cli.driver.as_deref(),
            Some(target),
            ProviderOp::Update,
            scope,
            cli.dry_run,
            cli.json,
            cli.root.as_deref(),
            cli.yes,
            &vaelget_cfg,
            winget_store.as_deref(),
            runner,
        ),
        Commands::List { query } => run_provider_target(
            cli.driver.as_deref(),
            query.as_deref(),
            ProviderOp::List,
            scope,
            cli.dry_run,
            cli.json,
            cli.root.as_deref(),
            cli.yes,
            &vaelget_cfg,
            winget_store.as_deref(),
            runner,
        ),
        Commands::Refresh => run_provider_target(
            cli.driver.as_deref(),
            None,
            ProviderOp::Refresh,
            scope,
            cli.dry_run,
            cli.json,
            cli.root.as_deref(),
            cli.yes,
            &vaelget_cfg,
            winget_store.as_deref(),
            runner,
        ),
        Commands::Doctor => unreachable!("doctor is handled in run"),
        Commands::SelfCommand { .. } => unreachable!("self is handled in run"),
        Commands::Shell { action } => match action {
            ShellCmd::Completion { shell } => {
                println!("{}", completion_text(*shell));
                Ok(())
            }
        },
        Commands::Completion { shell } => {
            println!("{}", completion_text(*shell));
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_provider_target(
    cli_driver: Option<&str>,
    raw_target: Option<&str>,
    op: ProviderOp,
    scope: Option<InstallScope>,
    dry_run: bool,
    json: bool,
    root: Option<&Path>,
    yes: bool,
    cfg: &VaelgetConfig,
    winget_store: Option<&str>,
    runner: Arc<SystemRunner>,
) -> Outcome<()> {
    let (driver, pkg_name, exact_ver) = match raw_target {
        Some(raw) => {
            if op == ProviderOp::Search {
                if let Some((drv, q)) = raw.split_once(':') {
                    let drv = choose_driver(cli_driver, Some(&ProviderId::new(drv)?), cfg)?;
                    (drv, Some(q.to_owned()), None)
                } else {
                    (
                        choose_driver(cli_driver, None, cfg)?,
                        Some(raw.to_owned()),
                        None,
                    )
                }
            } else {
                let parsed = PackageTarget::parse(raw)?;
                let drv = choose_driver(cli_driver, parsed.provider.as_ref(), cfg)?;
                (drv, Some(parsed.name), parsed.exact_version)
            }
        }
        None => (choose_driver(cli_driver, None, cfg)?, None, None),
    };

    let ctx = ProviderContext {
        scope,
        exact_version: exact_ver,
        source: winget_store.map(str::to_owned),
    };
    let inv = plan_invocation_with_ctx(&driver, op, pkg_name.as_deref(), &ctx)?;
    if driver == "vget" {
        let (forwarded, next_chain) =
            prepare_vget_delegation(op, pkg_name.as_deref(), &inv.args, root, yes, json)?;
        if dry_run {
            let planned = vaelget_ospm::Invocation {
                program: "vget".to_owned(),
                args: forwarded,
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&planned)
                        .map_err(|e| CoreError::provider_failure("JSON", e.to_string()))?
                );
            } else {
                println!("[dry-run] {} {}", planned.program, planned.args.join(" "));
            }
            return Ok(());
        }
        let vget_bin = resolve_vget_executable()?;
        if json {
            let output = Command::new(&vget_bin)
                .args(&forwarded)
                .env(DELEGATION_CHAIN_ENV, &next_chain)
                .output()
                .map_err(map_vget_spawn_error)?;
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if !output.status.success() {
                return Err(CoreError::provider_failure(
                    "PROVIDER_EXIT",
                    format!(
                        "vget exited with status {}: {}",
                        output.status.code().unwrap_or(1),
                        sanitize_terminal_text(stderr.trim())
                    ),
                ));
            }
            println!(
                "{}",
                serde_json::json!({
                    "provider": driver,
                    "code": output.status.code().unwrap_or(0),
                    "stdout": String::from_utf8_lossy(&output.stdout),
                    "stderr": stderr,
                })
            );
        } else {
            let status = Command::new(&vget_bin)
                .args(&forwarded)
                .env(DELEGATION_CHAIN_ENV, &next_chain)
                .status()
                .map_err(map_vget_spawn_error)?;
            if !status.success() {
                return Err(CoreError::provider_failure(
                    "PROVIDER_EXIT",
                    format!("vget exited with status {}", status.code().unwrap_or(1)),
                ));
            }
        }
        return Ok(());
    }
    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&inv)
                    .map_err(|e| CoreError::provider_failure("JSON", e.to_string()))?
            );
        } else {
            println!("[dry-run] {} {}", inv.program, inv.args.join(" "));
        }
        return Ok(());
    }

    let out = execute_operation_with_ctx(&driver, op, pkg_name.as_deref(), &ctx, runner)?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "provider": driver,
                "code": out.code,
                "stdout": out.stdout,
                "stderr": out.stderr,
            })
        );
    } else if !out.stdout.is_empty() {
        print!("{}", out.stdout);
        if !out.stdout.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct DoctorReport {
    os: String,
    arch: String,
    healthy: bool,
    issues: Vec<String>,
    config: DoctorConfig,
    state_db: DoctorStateDb,
    driver: DoctorDriver,
    #[serde(skip_serializing_if = "Option::is_none")]
    winget: Option<DoctorWinget>,
    vget: DoctorVget,
    providers: DoctorProviders,
}

#[derive(Serialize)]
struct DoctorConfig {
    path: String,
    exists: bool,
    valid: bool,
    error: Option<String>,
    default_driver: Option<String>,
    winget_store: Option<String>,
}

#[derive(Serialize)]
struct DoctorStateDb {
    path: String,
    exists: bool,
    readable: bool,
    error: Option<String>,
}

#[derive(Serialize)]
struct DoctorDriver {
    resolved: Option<String>,
    source: String,
    executable: Option<String>,
    available: bool,
    hint: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct DoctorWinget {
    store: String,
    source: String,
}

#[derive(Serialize)]
struct DoctorVget {
    resolved: String,
    source: String,
    available: bool,
}

#[derive(Serialize)]
struct DoctorProviders {
    os: DoctorProviderSplit,
    language_tools: DoctorProviderSplit,
}

#[derive(Serialize, Default)]
struct DoctorProviderSplit {
    available: Vec<DoctorProviderEntry>,
    missing: Vec<DoctorProviderEntry>,
}

#[derive(Serialize)]
struct DoctorProviderEntry {
    id: String,
    executable: String,
}

fn doctor_driver_hint(host: TargetOs, driver: Option<&str>) -> String {
    match host {
        TargetOs::Windows => {
            "install App Installer (winget), or set VPM_DRIVER=scoop or VPM_DRIVER=choco".to_owned()
        }
        TargetOs::Macos => {
            "install Homebrew from https://brew.sh, or set VPM_DRIVER=macports".to_owned()
        }
        TargetOs::Linux => match driver {
            Some(driver) => format!(
                "install the distribution package manager for '{driver}' or set VPM_DRIVER to an available provider"
            ),
            None => "install your distribution package manager or set VPM_DRIVER".to_owned(),
        },
        TargetOs::Any => "set VPM_DRIVER to an available provider".to_owned(),
    }
}

fn is_os_provider(id: &str) -> bool {
    matches!(
        id,
        "apt"
            | "pacman"
            | "dnf"
            | "yum"
            | "aur"
            | "flatpak"
            | "winget"
            | "chocolatey"
            | "scoop"
            | "brew"
            | "macports"
            | "ports"
    )
}

fn run_doctor(cli: &Cli) -> Outcome<ExitCode> {
    let host = TargetOs::current();
    let arch = TargetArch::current();
    let bases = PlatformEnvBases::from_env();
    let probe = PathExecutableProbe;
    let scope = cli.scope.map(Into::into).unwrap_or(InstallScope::User);
    let mut issues: Vec<String> = Vec::new();

    let config_path_result =
        PlatformRoots::vaelget_config_path(scope, host, &bases, cli.root.as_deref());
    let mut cfg = VaelgetConfig::default();
    let (config_path, config_exists, config_valid, config_error) = match config_path_result {
        Ok(path) => {
            let exists = path.is_file();
            let mut valid = true;
            let mut error = None;
            if exists {
                match fs::read_to_string(&path)
                    .map_err(CoreError::from)
                    .and_then(|raw| parse_vaelget_config(&raw))
                {
                    Ok(parsed) => cfg = parsed,
                    Err(err) => {
                        valid = false;
                        let message = sanitize_terminal_text(&err.to_string());
                        issues.push(format!("invalid config.toml: {message}"));
                        error = Some(message);
                    }
                }
            }
            (path.to_string_lossy().into_owned(), exists, valid, error)
        }
        Err(err) => {
            let message = sanitize_terminal_text(&err.to_string());
            issues.push(format!("cannot resolve config path: {message}"));
            (String::new(), false, false, Some(message))
        }
    };

    let (db_path, db_exists, db_readable, db_error) = match resolve_db_path(cli.root.as_deref()) {
        Ok(path) => {
            let exists = path.is_file();
            let mut readable = false;
            let mut error = None;
            if exists {
                match StateStore::open_read_only(&path) {
                    Ok(_) => readable = true,
                    Err(err) => {
                        let message = sanitize_terminal_text(&err.to_string());
                        issues.push(format!("state database unreadable: {message}"));
                        error = Some(message);
                    }
                }
            }
            (path.to_string_lossy().into_owned(), exists, readable, error)
        }
        Err(err) => {
            let message = sanitize_terminal_text(&err.to_string());
            issues.push(format!("cannot resolve state database path: {message}"));
            (String::new(), false, false, Some(message))
        }
    };

    let mut driver_resolved: Option<String> = None;
    let mut driver_source = "none".to_owned();
    let mut driver_error: Option<String> = None;
    if let Some(ref raw) = cli.driver {
        driver_source = "cli".to_owned();
        match validate_driver_id(raw).and_then(|()| normalize_driver(raw)) {
            Ok(driver) => driver_resolved = Some(driver),
            Err(err) => {
                let message = sanitize_terminal_text(&err.to_string());
                issues.push(format!("invalid -D/--driver: {message}"));
                driver_error = Some(message);
            }
        }
    } else {
        match env_driver() {
            Ok(Some(driver)) => {
                driver_source = "env:VPM_DRIVER".to_owned();
                driver_resolved = Some(driver);
            }
            Ok(None) => {}
            Err(err) => {
                driver_source = "env:VPM_DRIVER".to_owned();
                let message = sanitize_terminal_text(&err.to_string());
                issues.push(format!("invalid VPM_DRIVER: {message}"));
                driver_error = Some(message);
            }
        }
        if driver_resolved.is_none() && driver_error.is_none() {
            if let Some(ref configured) = cfg.vpm.default_driver {
                driver_source = "config".to_owned();
                match normalize_driver(configured) {
                    Ok(driver) => driver_resolved = Some(driver),
                    Err(err) => {
                        let message = sanitize_terminal_text(&err.to_string());
                        issues.push(format!("invalid [vpm].default_driver: {message}"));
                        driver_error = Some(message);
                    }
                }
            } else if let Some(driver) = default_provider_for_os(host, &probe) {
                driver_source = "os-default".to_owned();
                driver_resolved = Some(driver.to_owned());
            } else {
                issues.push("no default OS package-manager driver resolved".to_owned());
            }
        }
    }

    let provider_list = list_providers(host, &probe);
    let mut driver_executable: Option<String> = None;
    let mut driver_available = false;
    let mut driver_hint: Option<String> = None;
    if let Some(ref driver) = driver_resolved {
        let executable = provider_list
            .iter()
            .find(|p| p.id == *driver)
            .map(|p| p.executable.clone())
            .unwrap_or_else(|| driver.clone());
        driver_available = probe.available(&executable);
        if !driver_available {
            issues.push(format!(
                "default driver '{driver}' executable '{executable}' is not available on PATH"
            ));
            driver_hint = Some(doctor_driver_hint(host, Some(driver)));
        }
        driver_executable = Some(executable);
    } else {
        driver_hint = Some(doctor_driver_hint(host, None));
    }

    let winget = if host == TargetOs::Windows || driver_resolved.as_deref() == Some("winget") {
        let mut store = "winget".to_owned();
        let mut source = "default".to_owned();
        match std::env::var("VPM_WINGET_STORE") {
            Ok(raw) if !raw.trim().is_empty() => {
                source = "env:VPM_WINGET_STORE".to_owned();
                match validate_winget_store(&raw) {
                    Ok(Some(store_name)) => store = store_name,
                    Ok(None) => store = "*".to_owned(),
                    Err(err) => {
                        issues.push(format!(
                            "invalid VPM_WINGET_STORE: {}",
                            sanitize_terminal_text(&err.to_string())
                        ));
                        store = raw.trim().to_owned();
                    }
                }
            }
            Ok(_) | Err(std::env::VarError::NotPresent) => {
                if let Some(ref configured) = cfg.vpm.winget_store {
                    source = "config".to_owned();
                    match validate_winget_store(configured) {
                        Ok(Some(store_name)) => store = store_name,
                        Ok(None) => store = "*".to_owned(),
                        Err(err) => {
                            issues.push(format!(
                                "invalid [vpm].winget_store: {}",
                                sanitize_terminal_text(&err.to_string())
                            ));
                            store = configured.clone();
                        }
                    }
                }
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                source = "env:VPM_WINGET_STORE".to_owned();
                issues.push("invalid VPM_WINGET_STORE".to_owned());
            }
        }
        Some(DoctorWinget { store, source })
    } else {
        None
    };

    let vget = if let Some(raw) = std::env::var_os("VAELGET_VGET_BIN") {
        let raw = raw.to_string_lossy().into_owned();
        let valid = !raw.trim().is_empty() && !raw.chars().any(char::is_control);
        let available = valid && is_executable_file(&PathBuf::from(&raw));
        DoctorVget {
            resolved: raw,
            source: "env:VAELGET_VGET_BIN".to_owned(),
            available,
        }
    } else {
        let sibling = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .and_then(|parent| {
                let candidates: &[&str] = if cfg!(windows) {
                    &["vget.exe", "vget.cmd", "vget"]
                } else {
                    &["vget"]
                };
                candidates
                    .iter()
                    .map(|name| parent.join(name))
                    .find(|candidate| is_executable_file(candidate))
            });
        if let Some(path) = sibling {
            DoctorVget {
                resolved: path.to_string_lossy().into_owned(),
                source: "sibling".to_owned(),
                available: true,
            }
        } else {
            DoctorVget {
                resolved: "vget".to_owned(),
                source: "path".to_owned(),
                available: probe.available("vget"),
            }
        }
    };

    let mut providers = DoctorProviders {
        os: DoctorProviderSplit::default(),
        language_tools: DoctorProviderSplit::default(),
    };
    for provider in provider_list.into_iter().filter(|p| p.applies_to_host) {
        let entry = DoctorProviderEntry {
            id: provider.id.clone(),
            executable: provider.executable.clone(),
        };
        if is_os_provider(&provider.id) {
            if provider.available {
                providers.os.available.push(entry);
            } else {
                providers.os.missing.push(entry);
            }
        } else if provider.available {
            providers.language_tools.available.push(entry);
        } else {
            providers.language_tools.missing.push(entry);
        }
    }

    let healthy = issues.is_empty();
    let report = DoctorReport {
        os: host.as_str().to_owned(),
        arch: arch.as_str().to_owned(),
        healthy,
        issues,
        config: DoctorConfig {
            path: config_path,
            exists: config_exists,
            valid: config_valid,
            error: config_error,
            default_driver: cfg.vpm.default_driver.clone(),
            winget_store: cfg.vpm.winget_store.clone(),
        },
        state_db: DoctorStateDb {
            path: db_path,
            exists: db_exists,
            readable: db_readable,
            error: db_error,
        },
        driver: DoctorDriver {
            resolved: driver_resolved,
            source: driver_source,
            executable: driver_executable,
            available: driver_available,
            hint: driver_hint,
            error: driver_error,
        },
        winget,
        vget,
        providers,
    };

    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| CoreError::provider_failure("JSON", e.to_string()))?
        );
    } else {
        print_doctor_human(&report);
    }
    Ok(if report.healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print_doctor_human(report: &DoctorReport) {
    let safe = sanitize_terminal_text;
    println!("host: {} {}", safe(&report.os), safe(&report.arch));
    println!(
        "config: {} ({}{}){}",
        safe(&report.config.path),
        if report.config.exists {
            "exists"
        } else {
            "absent"
        },
        if report.config.exists {
            if report.config.valid {
                ", valid"
            } else {
                ", invalid"
            }
        } else {
            ""
        },
        report
            .config
            .error
            .as_deref()
            .map(|e| format!(": {e}"))
            .unwrap_or_default()
    );
    println!(
        "state db: {} ({}{}){}",
        safe(&report.state_db.path),
        if report.state_db.exists {
            "exists"
        } else {
            "absent"
        },
        if report.state_db.exists {
            if report.state_db.readable {
                ", readable"
            } else {
                ", unreadable"
            }
        } else {
            ""
        },
        report
            .state_db
            .error
            .as_deref()
            .map(|e| format!(": {e}"))
            .unwrap_or_default()
    );
    println!(
        "driver: {} (source: {}), executable: {}, available: {}{}",
        report
            .driver
            .resolved
            .as_deref()
            .map(safe)
            .unwrap_or_else(|| "none".to_owned()),
        safe(&report.driver.source),
        report
            .driver
            .executable
            .as_deref()
            .map(safe)
            .unwrap_or_else(|| "none".to_owned()),
        report.driver.available,
        report
            .driver
            .hint
            .as_deref()
            .map(|hint| format!("; hint: {}", safe(hint)))
            .unwrap_or_default()
    );
    if let Some(ref winget) = report.winget {
        println!(
            "winget store: {} (source: {})",
            safe(&winget.store),
            safe(&winget.source)
        );
    }
    println!(
        "vget: {} (source: {}), available: {}",
        safe(&report.vget.resolved),
        safe(&report.vget.source),
        report.vget.available
    );
    for (label, split) in [
        ("OS providers", &report.providers.os),
        ("language-tool providers", &report.providers.language_tools),
    ] {
        println!(
            "{label} available: {}",
            if split.available.is_empty() {
                "none".to_owned()
            } else {
                split
                    .available
                    .iter()
                    .map(|entry| format!("{}({})", safe(&entry.id), safe(&entry.executable)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        println!(
            "{label} missing: {}",
            if split.missing.is_empty() {
                "none".to_owned()
            } else {
                split
                    .missing
                    .iter()
                    .map(|entry| format!("{}({})", safe(&entry.id), safe(&entry.executable)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
    }
    if report.healthy {
        println!("status: healthy");
    } else {
        println!("status: unhealthy");
        for issue in &report.issues {
            println!("issue: {}", safe(issue));
        }
    }
}

fn load_vpm_config(scope: Option<InstallScope>, root: Option<&Path>) -> Outcome<VaelgetConfig> {
    let path = PlatformRoots::vaelget_config_path(
        scope.unwrap_or(InstallScope::User),
        TargetOs::current(),
        &PlatformEnvBases::from_env(),
        root,
    )?;
    load_vaelget_config(&path)
}

fn validate_driver_id(raw: &str) -> Outcome<()> {
    if raw.is_empty() || raw.starts_with('-') || raw.contains('/') || raw.contains('\\') {
        return Err(CoreError::InvalidIdentity(
            "driver selects a provider ID, never a directory or flag",
        ));
    }
    ProviderId::new(raw)?;
    Ok(())
}

fn normalize_driver(raw: &str) -> Outcome<String> {
    let trimmed = raw.trim();
    validate_driver_id(trimmed)?;
    Ok(normalize_provider_name(trimmed).to_owned())
}

fn env_driver() -> Outcome<Option<String>> {
    match std::env::var("VPM_DRIVER") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(normalize_driver(trimmed)?))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(CoreError::InvalidIdentity("invalid VPM_DRIVER"))
        }
    }
}

fn resolve_winget_store(cfg: &VaelgetConfig) -> Outcome<Option<String>> {
    match std::env::var("VPM_WINGET_STORE") {
        Ok(raw) if !raw.is_empty() => {
            validate_winget_store(&raw)?;
            Ok(Some(raw.trim().to_owned()))
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => {
            if let Some(ref store) = cfg.vpm.winget_store {
                validate_winget_store(store)?;
                Ok(Some(store.clone()))
            } else {
                Ok(None)
            }
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(CoreError::InvalidIdentity("invalid VPM_WINGET_STORE"))
        }
    }
}

fn choose_driver(
    cli_driver: Option<&str>,
    target_provider: Option<&ProviderId>,
    cfg: &VaelgetConfig,
) -> Outcome<String> {
    match (cli_driver, target_provider) {
        (Some(d), Some(p)) if normalize_provider_name(d) != normalize_provider_name(p.as_str()) => {
            Err(CoreError::InvalidIdentity(
                "conflicting -D/--driver and target provider prefix",
            ))
        }
        (Some(d), _) => Ok(normalize_provider_name(d).to_owned()),
        (None, Some(p)) => Ok(normalize_provider_name(p.as_str()).to_owned()),
        (None, None) => {
            if let Some(driver) = env_driver()? {
                return Ok(driver);
            }
            if let Some(ref driver) = cfg.vpm.default_driver {
                return normalize_driver(driver);
            }
            if let Some(driver) = default_provider_for_os(TargetOs::current(), &PathExecutableProbe)
            {
                return Ok(driver.to_owned());
            }
            Err(CoreError::provider_failure(
                "MISSING_DRIVER",
                "no driver resolved: pass -D <driver>, use <driver>:<package>, set VPM_DRIVER, or configure [vpm].default_driver in config.toml",
            ))
        }
    }
}

fn format_from_path(path: &Path) -> Outcome<Format> {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("toml") => Ok(Format::Toml),
        Some("yaml" | "yml") => Ok(Format::Yaml),
        _ => Err(CoreError::Config {
            code: "CONFIG_FORMAT",
            message: "expected .toml, .yaml, or .yml configuration file".to_owned(),
        }),
    }
}

fn resolve_db_path(explicit_root: Option<&Path>) -> Outcome<PathBuf> {
    if let Some(root) = explicit_root {
        return Ok(root.join("vpm-state.sqlite"));
    }
    if let Some(env_root) =
        std::env::var_os("VAELGET_ROOT").or_else(|| std::env::var_os("NEOGET_ROOT"))
    {
        return Ok(PathBuf::from(env_root).join("vpm-state.sqlite"));
    }
    let data_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_DATA_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .ok_or_else(|| {
            CoreError::provider_failure(
                "ROOT_UNAVAILABLE",
                "cannot resolve default root; pass --root",
            )
        })?;
    Ok(data_dir.join("vaelget").join("vpm-state.sqlite"))
}

fn op_name(op: ProviderOp) -> &'static str {
    match op {
        ProviderOp::Install => "install",
        ProviderOp::Remove => "remove",
        ProviderOp::Update => "update",
        ProviderOp::List => "list",
        ProviderOp::Search => "search",
        ProviderOp::Refresh => "refresh",
    }
}

fn prepare_vget_delegation(
    op: ProviderOp,
    pkg_name: Option<&str>,
    inv_args: &[String],
    root: Option<&Path>,
    yes: bool,
    json: bool,
) -> Outcome<(Vec<String>, String)> {
    let hop = format!("vpm:vget:{}:{}", op_name(op), pkg_name.unwrap_or("*"));
    let next_chain =
        next_delegation_chain(std::env::var(DELEGATION_CHAIN_ENV).ok().as_deref(), &hop)?;
    let mut args = Vec::new();
    if let Some(root) = root {
        args.push("--root".to_owned());
        args.push(root.to_string_lossy().into_owned());
    }
    if yes {
        args.push("-y".to_owned());
    }
    if json {
        args.push("--json".to_owned());
    }
    args.extend(inv_args.iter().cloned());
    Ok((args, next_chain))
}

fn missing_vget_error() -> CoreError {
    CoreError::provider_failure(
        "VGET_NOT_FOUND",
        "vget not found on PATH: `vget` is required to manage vget/vpkg packages (install vget alongside vpm or ensure vget is on PATH)",
    )
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.is_file()
            && path
                .metadata()
                .map(|meta| meta.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn resolve_vget_executable() -> Outcome<PathBuf> {
    if let Some(raw) = std::env::var_os("VAELGET_VGET_BIN") {
        let Some(raw) = raw.to_str() else {
            return Err(CoreError::InvalidIdentity("invalid VAELGET_VGET_BIN"));
        };
        if raw.trim().is_empty() || raw.chars().any(char::is_control) {
            return Err(CoreError::InvalidIdentity("invalid VAELGET_VGET_BIN"));
        }
        let path = PathBuf::from(raw);
        if !is_executable_file(&path) {
            return Err(missing_vget_error());
        }
        return Ok(path);
    }
    if let Ok(current) = std::env::current_exe()
        && let Some(parent) = current.parent()
    {
        let candidates: &[&str] = if cfg!(windows) {
            &["vget.exe", "vget.cmd", "vget"]
        } else {
            &["vget"]
        };
        for name in candidates {
            let candidate = parent.join(name);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    Ok(PathBuf::from("vget"))
}

fn map_vget_spawn_error(error: std::io::Error) -> CoreError {
    if error.kind() == std::io::ErrorKind::NotFound {
        missing_vget_error()
    } else {
        CoreError::provider_failure_with_source(
            "VGET_EXEC",
            format!("failed to execute vget: {}", error.kind()),
            error,
        )
    }
}

/// Returns a non-empty trimmed environment variable, treating blank as unset.
fn self_env_nonempty(key: &str) -> Outcome<Option<String>> {
    match std::env::var(key) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value.trim().to_owned())),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(CoreError::Installer(format!(
            "invalid {key} environment variable"
        ))),
    }
}

/// Builds [`SelfUpdateOptions`] from CLI flags, environment overrides, and `--root`.
#[allow(clippy::too_many_arguments)]
fn build_self_update_options(
    root: Option<&Path>,
    install_dir_flag: Option<&Path>,
    release_base_flag: Option<&str>,
    latest_url_flag: Option<&str>,
    requested_version: Option<String>,
    force: bool,
    dry_run: bool,
    allow_file_urls: bool,
) -> Outcome<SelfUpdateOptions> {
    let libc = self_env_nonempty("VAELGET_LIBC")?;
    let target = ReleaseTarget::current(libc.as_deref())?;
    let env_install_dir = self_env_nonempty("VAELGET_INSTALL_DIR")?;
    let current_exe = std::env::current_exe().ok();
    let (install_dir, install_dir_source) = resolve_self_update_install_dir_with_source(
        install_dir_flag,
        env_install_dir.as_deref().map(Path::new),
        current_exe.as_deref(),
        TargetOs::current(),
        &PlatformEnvBases::from_env(),
        root,
    )?;
    let release_base = match release_base_flag {
        Some(value) => value.to_owned(),
        None => self_env_nonempty("VAELGET_RELEASE_BASE")?
            .unwrap_or_else(|| vaelget_installer::self_update::DEFAULT_RELEASE_BASE.to_owned()),
    };
    let latest_url = match latest_url_flag {
        Some(value) => value.to_owned(),
        None => self_env_nonempty("VAELGET_LATEST_URL")?
            .unwrap_or_else(|| vaelget_installer::self_update::DEFAULT_LATEST_URL.to_owned()),
    };
    Ok(SelfUpdateOptions {
        current_version: env!("CARGO_PKG_VERSION").to_owned(),
        requested_version,
        install_dir,
        release_base,
        latest_url,
        target,
        force,
        dry_run,
        sandboxed: root.is_some(),
        allow_file_urls,
        sandbox_root: root.map(Path::to_path_buf),
        install_dir_source,
    })
}

/// Renders the plain, terminal-sanitized lines describing a self-update plan.
fn self_plan_lines(plan: &SelfUpdatePlan) -> Vec<String> {
    let safe = sanitize_terminal_text;
    let mut lines = vec![
        format!(
            "version: {} -> {}",
            safe(&plan.current_version),
            safe(&plan.target_version)
        ),
        format!("target: {}", safe(&plan.target_slug)),
        format!(
            "install dir: {} (via {})",
            safe(&plan.install_dir.display().to_string()),
            plan.install_dir_source.label()
        ),
        format!("release origin: {}", safe(&plan.release_origin_label())),
    ];
    for binary in &plan.binaries {
        lines.push(format!("  {}", safe(&binary.display().to_string())));
    }
    lines
}

/// Prints a self-update JSON document.
fn print_self_json(value: &serde_json::Value) -> Outcome<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value)
            .map_err(|error| CoreError::Installer(error.to_string()))?
    );
    Ok(())
}

/// Converts a check plan into the `--json` document for `self check`.
fn self_check_json_value(plan: &SelfUpdatePlan, sandboxed: bool) -> Outcome<serde_json::Value> {
    let mut value =
        serde_json::to_value(plan).map_err(|error| CoreError::Installer(error.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "update_available".to_owned(),
            serde_json::Value::Bool(plan.comparison == SelfUpdateComparison::UpdateAvailable),
        );
        object.insert("sandboxed".to_owned(), serde_json::Value::Bool(sandboxed));
    }
    Ok(value)
}

/// Converts an update report into the `--json` document for `self update`.
fn self_report_json_value(
    report: &SelfUpdateReport,
    sandboxed: bool,
) -> Outcome<serde_json::Value> {
    let mut value = serde_json::to_value(&report.plan)
        .map_err(|error| CoreError::Installer(error.to_string()))?;
    let status = serde_json::to_value(report.status)
        .map_err(|error| CoreError::Installer(error.to_string()))?;
    let updated = serde_json::to_value(&report.updated_binaries)
        .map_err(|error| CoreError::Installer(error.to_string()))?;
    let windows_path_status = match report.windows_path_status {
        Some(vaelget_installer::WindowsPathStatus::Added) => serde_json::json!("Added"),
        Some(vaelget_installer::WindowsPathStatus::AlreadyPresent) => {
            serde_json::json!("AlreadyPresent")
        }
        Some(vaelget_installer::WindowsPathStatus::Skipped) => serde_json::json!("Skipped"),
        None => serde_json::Value::Null,
    };
    if let Some(object) = value.as_object_mut() {
        object.insert("status".to_owned(), status);
        object.insert(
            "archive_sha256".to_owned(),
            serde_json::to_value(&report.archive_sha256)
                .map_err(|error| CoreError::Installer(error.to_string()))?,
        );
        object.insert("updated_binaries".to_owned(), updated);
        object.insert("windows_path_status".to_owned(), windows_path_status);
        object.insert(
            "windows_path_warning".to_owned(),
            serde_json::to_value(&report.windows_path_warning)
                .map_err(|error| CoreError::Installer(error.to_string()))?,
        );
        object.insert(
            "update_available".to_owned(),
            serde_json::Value::Bool(
                report.plan.comparison == SelfUpdateComparison::UpdateAvailable,
            ),
        );
        object.insert("sandboxed".to_owned(), serde_json::Value::Bool(sandboxed));
    }
    Ok(value)
}

/// Asks for confirmation before mutating, failing closed without `-y` off a TTY.
fn confirm_self_update(cli: &Cli, plan: &SelfUpdatePlan) -> Outcome<()> {
    if cli.yes || cli.dry_run {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(CoreError::Installer(
            "self-update requires confirmation; pass -y to update vget and vpm without prompting"
                .to_owned(),
        ));
    }
    if cli.json {
        for line in self_plan_lines(plan) {
            eprintln!("{line}");
        }
    } else {
        for line in self_plan_lines(plan) {
            println!("{line}");
        }
    }
    eprint!("Update vget and vpm? [y/N]: ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(CoreError::Installer(
            "self-update declined by user".to_owned(),
        ))
    }
}

/// Handles `vpm self info|check|update`.
fn handle_self(cli: &Cli, action: &SelfCmd) -> Outcome<()> {
    let safe = sanitize_terminal_text;
    match action {
        SelfCmd::Info {
            install_dir,
            release_base,
            latest_url,
        } => {
            let opts = build_self_update_options(
                cli.root.as_deref(),
                install_dir.as_deref(),
                release_base.as_deref(),
                latest_url.as_deref(),
                None,
                false,
                false,
                false,
            )?;
            let current_exe = std::env::current_exe().ok();
            if cli.json {
                let binaries: Vec<String> = vaelget_installer::self_update::MANAGED_SELF_BINARIES
                    .iter()
                    .map(|name| {
                        opts.install_dir
                            .join(format!("{name}{}", opts.target.bin_suffix))
                            .display()
                            .to_string()
                    })
                    .collect();
                print_self_json(&serde_json::json!({
                    "version": opts.current_version,
                    "current_version": opts.current_version,
                    "current_exe": current_exe.as_ref().map(|p| p.display().to_string()),
                    "exe": current_exe.as_ref().map(|p| p.display().to_string()),
                    "target_slug": opts.target.slug,
                    "slug": opts.target.slug,
                    "install_dir": opts.install_dir.display().to_string(),
                    "install_dir_source": opts.install_dir_source.label(),
                    "release_base": opts.release_base,
                    "latest_url": opts.latest_url,
                    "non_default_origin": opts.release_base.trim_end_matches('/')
                        != vaelget_installer::self_update::DEFAULT_RELEASE_BASE
                        || opts.latest_url != vaelget_installer::self_update::DEFAULT_LATEST_URL,
                    "sandboxed": opts.sandboxed,
                    "binaries": binaries,
                }))?;
            } else {
                println!("version: {}", safe(&opts.current_version));
                println!(
                    "exe: {}",
                    safe(
                        &current_exe
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    )
                );
                println!("target: {}", safe(&opts.target.slug));
                println!(
                    "install dir: {} (via {})",
                    safe(&opts.install_dir.display().to_string()),
                    opts.install_dir_source.label()
                );
                let non_default = opts.release_base.trim_end_matches('/')
                    != vaelget_installer::self_update::DEFAULT_RELEASE_BASE
                    || opts.latest_url != vaelget_installer::self_update::DEFAULT_LATEST_URL;
                println!(
                    "release origin: {}{}",
                    safe(&opts.latest_url),
                    if non_default {
                        " (non-default mirror)"
                    } else {
                        ""
                    }
                );
                println!("release base: {}", safe(&opts.release_base));
            }
            Ok(())
        }
        SelfCmd::Check {
            version,
            install_dir,
            release_base,
            latest_url,
            allow_file_urls,
        } => {
            let opts = build_self_update_options(
                cli.root.as_deref(),
                install_dir.as_deref(),
                release_base.as_deref(),
                latest_url.as_deref(),
                version.clone(),
                false,
                false,
                *allow_file_urls,
            )?;
            let plan = check_self_update(&opts)?;
            if cli.json {
                print_self_json(&self_check_json_value(&plan, opts.sandboxed)?)?;
            } else {
                match plan.comparison {
                    SelfUpdateComparison::UpdateAvailable => {
                        println!(
                            "update available: {} -> {} ({})",
                            safe(&plan.current_version),
                            safe(&plan.target_version),
                            safe(&plan.target_slug)
                        );
                    }
                    SelfUpdateComparison::UpToDate => {
                        println!(
                            "vget and vpm are up to date ({})",
                            safe(&plan.current_version)
                        );
                    }
                    SelfUpdateComparison::Downgrade => {
                        println!(
                            "downgrade available: {} -> {} ({})",
                            safe(&plan.current_version),
                            safe(&plan.target_version),
                            safe(&plan.target_slug)
                        );
                    }
                }
                println!(
                    "install dir: {} (via {})",
                    safe(&plan.install_dir.display().to_string()),
                    plan.install_dir_source.label()
                );
                println!("release origin: {}", safe(&plan.release_origin_label()));
            }
            Ok(())
        }
        SelfCmd::Update {
            version,
            force,
            install_dir,
            release_base,
            latest_url,
            allow_file_urls,
        } => {
            let opts = build_self_update_options(
                cli.root.as_deref(),
                install_dir.as_deref(),
                release_base.as_deref(),
                latest_url.as_deref(),
                version.clone(),
                *force,
                cli.dry_run,
                *allow_file_urls,
            )?;
            // Check once, confirm that exact plan, then perform that plan:
            // the pinned tag is never re-resolved from latest.txt.
            let plan = check_self_update(&opts)?;
            let needs_prompt = !opts.dry_run
                && (plan.comparison == SelfUpdateComparison::UpdateAvailable || opts.force);
            if needs_prompt {
                confirm_self_update(cli, &plan)?;
            }
            let report = perform_self_update_with_plan(&opts, &plan)?;
            if cli.json {
                print_self_json(&self_report_json_value(&report, opts.sandboxed)?)?;
            } else {
                if let Some(warning) = &report.windows_path_warning {
                    eprintln!("warning: {}", safe(warning));
                }
                match report.status {
                    SelfUpdateStatus::Updated => {
                        for binary in &report.updated_binaries {
                            println!(
                                "updated {}: {} ({})",
                                safe(&binary.name),
                                safe(&binary.path.display().to_string()),
                                safe(&report.plan.target_version)
                            );
                        }
                        if let Some(pending) = report
                            .updated_binaries
                            .iter()
                            .find_map(|binary| binary.pending_old_cleanup.as_ref())
                        {
                            println!(
                                "note: old file will be removed on next run: {}",
                                safe(&pending.display().to_string())
                            );
                        }
                    }
                    SelfUpdateStatus::UpToDate => {
                        println!(
                            "vget and vpm are up to date ({})",
                            safe(&report.plan.current_version)
                        );
                    }
                    SelfUpdateStatus::DryRun => {
                        for line in self_plan_lines(&report.plan) {
                            println!("{line}");
                        }
                        println!("dry run: no changes made");
                    }
                }
            }
            Ok(())
        }
    }
}

fn completion_text(shell: ShellArg) -> &'static str {
    match shell {
        ShellArg::Bash => {
            "complete -W \"providers doctor dr search show install uninstall upgrade list refresh plan apply sources pins config completion self\" vpm"
        }
        ShellArg::Zsh => {
            "#compdef vpm\n_arguments '1:command:(providers doctor dr search show install uninstall upgrade list refresh plan apply sources pins config completion self)'"
        }
        ShellArg::Fish => {
            "complete -c vpm -f -a 'providers doctor dr search show install uninstall upgrade list refresh plan apply sources pins config completion self'"
        }
        ShellArg::Powershell => {
            "Register-ArgumentCompleter -Native -CommandName vpm -ScriptBlock { param($w) 'providers','doctor','dr','search','show','install','uninstall','upgrade','list','refresh','plan','apply','sources','pins','config','completion','self' }"
        }
        ShellArg::Nushell => "export extern \"vpm\" [ command: string ]",
    }
}
