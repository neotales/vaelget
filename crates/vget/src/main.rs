//! `vget` — Native Vaelget `.vpkg`, cross-platform manifest, metapackage,
//! registry, and constrained `vaeljs-lite` installer CLI.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tempfile::tempdir;
use vaelget_config::{
    DemandsPolicy, FeatureFlags, PlatformEnvBases, PlatformRoots, VaelgetConfig,
    load_vaelget_config,
};
use vaelget_core::{
    CoreError, InstallScope, Outcome, PackageId, TargetOs, TargetTriple, validate_filename,
};
use vaelget_installer::download::{
    download_to_path_with_hosts, fetch_and_extract_external_with_hosts,
};
use vaelget_installer::{
    BinaryInstall, CompiledPackage, PackageSource, PrepareOptions, activate_version,
    commit_compiled_side_by_side, compile_actions, execute_plan, inspect_source_manifest,
    install_binary, install_binary_side_by_side, prepare_package, uninstall_package,
    uninstall_version, verify_package,
};
use vaelget_manifest::{
    DemandCategory, DemandRisk, InstallPlan, ManifestFormat, PackageKind, VaelManifest,
    privileged_script_modules, validate_script_module,
};
use vaelget_registry::{
    RegistryClient, ResolvedArtifact, init_registry, publish_manifest, publish_manifest_value,
    publish_vpkg,
};
use vaelget_script::{
    CONFIG_TYPES_DTS, ScriptOptions, eval_config_file, find_config_script_in_dir,
    is_config_script_path,
};
use vaelget_state::StateStore;
use vaelget_vpkg::{VpkgBuilder, VpkgMetadata, inspect, pack, pack_binary};

#[derive(Parser)]
#[command(
    name = "vget",
    version,
    about = "Cross-platform .vpkg package manager and application installer"
)]
struct Cli {
    /// Isolated installation & state root directory (for sandboxing or tests).
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    /// Installation scope (`user`, `global`, or `machine`).
    #[arg(long, global = true, default_value = "user")]
    scope: ScopeArg,

    /// Override target OS (`linux`, `macos`, `windows`).
    #[arg(long, global = true)]
    os: Option<String>,

    /// Override target architecture (`x86_64`, `aarch64`, ...).
    #[arg(long, global = true)]
    arch: Option<String>,

    /// Registry path or HTTPS base URL.
    #[arg(long, global = true)]
    registry: Option<String>,

    /// Preview plan without making filesystem changes.
    #[arg(long, global = true)]
    dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Allow `file://` URLs for external software downloads.
    #[arg(long, global = true)]
    allow_file_urls: bool,

    /// Overwrite existing files during install.
    #[arg(long, global = true)]
    force: bool,

    /// Path to Vaelget policy configuration file (defaults to XDG config path).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Accept all package capability demands (including privileged script modules) for this run.
    #[arg(short = 'y', long, alias = "accept-demands", global = true)]
    yes: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ScopeArg {
    User,
    #[value(alias = "machine", alias = "system")]
    Global,
}

impl From<ScopeArg> for InstallScope {
    fn from(value: ScopeArg) -> Self {
        match value {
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
    Powershell,
    Nushell,
}

#[derive(Clone, Copy, ValueEnum)]
enum InitKindArg {
    Package,
    Meta,
    External,
}

#[derive(Clone, Copy, ValueEnum)]
enum InitFormatArg {
    Ts,
    Vts,
    Toml,
    Yaml,
}

#[derive(Clone, Copy, ValueEnum)]
enum RenderFormatArg {
    Toml,
    Yaml,
    Json,
}

impl From<RenderFormatArg> for ManifestFormat {
    fn from(value: RenderFormatArg) -> Self {
        match value {
            RenderFormatArg::Toml => Self::Toml,
            RenderFormatArg::Yaml => Self::Yaml,
            RenderFormatArg::Json => Self::Json,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new package config (`vpkg.ts`, `vpkg.vts`, `vpkg.toml`, or `vpkg.yaml`).
    Init {
        /// Target package directory (defaults to current directory).
        dir: Option<PathBuf>,
        /// Package identifier (defaults to sanitized directory name).
        #[arg(long)]
        id: Option<String>,
        /// Initial SemVer version.
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Package kind (`package`, `meta`, or `external`).
        #[arg(long, default_value = "package")]
        kind: InitKindArg,
        /// Manifest author format (`ts`, `vts`, `toml`, or `yaml`).
        #[arg(long, default_value = "ts")]
        format: InitFormatArg,
        /// Do not write `vaelget.d.ts` next to `vpkg.ts` / `vpkg.vts`.
        #[arg(long)]
        no_types: bool,
    },
    /// Evaluate `vpkg.ts` / `vpkg.vts` (`defineConfig`) and transform it into TOML, YAML, or JSON.
    #[command(visible_alias = "gen", alias = "generate")]
    Render {
        /// Config file path or directory containing `vpkg.vts` / `vpkg.ts` (defaults to `.`).
        source: Option<PathBuf>,
        /// Output format (`toml`, `yaml`, or `json`; inferred from `--output` when omitted).
        #[arg(long)]
        format: Option<RenderFormatArg>,
        /// Output file path (prints to stdout when omitted unless `--write` is passed).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Write sibling `vpkg.<ext>` next to the config script.
        #[arg(short, long)]
        write: bool,
        /// Verify an existing output file matches rendered output (non-zero exit on drift).
        #[arg(long)]
        check: bool,
        /// Variable passed to `(ctx) => defineConfig(...)` as `ctx.vars` (`--var KEY=VALUE`).
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
    },
    /// Print or write `vaelget.d.ts` TypeScript declarations for `vpkg.ts` and `scripts/install.ts`.
    Types {
        /// Write declarations to this path (prints to stdout when omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Pack a source directory (`vpkg.toml` or `vpkg.ts`/`vpkg.vts`, `bin/`, `files/`, `scripts/`) into a `.vpkg` archive.
    Pack {
        /// Source package directory.
        source: PathBuf,
        /// Output `.vpkg` file path (defaults to `<id>-<version>.vpkg` in cwd).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Pack a single standalone executable into a `.vpkg` without writing a manifest file.
    PackBin {
        /// Path to the binary executable.
        binary: PathBuf,
        /// Validated Vaelget package identifier.
        #[arg(long)]
        id: String,
        /// SemVer package version.
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Optional published executable filename (defaults to source filename).
        #[arg(long)]
        name: Option<String>,
        /// Output `.vpkg` file path (defaults to `<id>-<version>.vpkg` in cwd).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Directly install a single binary executable without a manifest (optionally side-by-side).
    InstallBin {
        /// Path to the binary executable.
        binary: PathBuf,
        /// Package identifier (defaults to sanitized filename).
        #[arg(long)]
        id: Option<String>,
        /// SemVer version tag (used for journaling and side-by-side layout).
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Optional published binary filename inside `SafeRoot::Bin`.
        #[arg(long)]
        name: Option<String>,
        /// Install into isolated `<installs>/<id>/<version>/` and project a shim.
        #[arg(long, alias = "sbs")]
        side_by_side: bool,
        /// When using `--side-by-side`, keep existing active shims unchanged.
        #[arg(long)]
        no_activate: bool,
    },
    /// Review the capability demands report for a `.vpkg`, manifest, or registry package.
    Demands {
        /// `.vpkg` path, manifest path, or registry package ID.
        target: String,
    },
    /// Inspect a `.vpkg` archive without extracting it to disk.
    Inspect {
        /// Path to `.vpkg` file.
        file: PathBuf,
    },
    /// Validate a standalone Vaelget manifest (`.toml`, `.yaml`, `.yml`, `.json`).
    Validate {
        /// Manifest file path.
        manifest: PathBuf,
    },
    /// Compile and preview the installation plan for a `.vpkg`, manifest, or registry package.
    Plan {
        /// `.vpkg` path, manifest path, or registry package ID.
        target: String,
    },
    /// Install a `.vpkg`, manifest, or registry package (including metapackages).
    Install {
        /// `.vpkg` path, manifest path, or registry package ID.
        target: String,
        /// Install isolated under `<installs>/<id>/<version>/` (`mise`/`vaelhearth` layout).
        #[arg(long, alias = "sbs")]
        side_by_side: bool,
        /// With `--side-by-side`, do not switch shared shims to this version.
        #[arg(long)]
        no_activate: bool,
        /// Refuse packages declaring JS/TS install or uninstall scripts.
        #[arg(long)]
        deny_scripts: bool,
        /// Refuse packages declaring OS background services.
        #[arg(long)]
        deny_services: bool,
        /// Refuse packages declaring OS scheduled tasks.
        #[arg(long)]
        deny_scheduled_tasks: bool,
        /// Refuse packages declaring process termination (`kill_processes`).
        #[arg(long)]
        deny_kill_processes: bool,
        /// Explicitly accept a privileged `vael:*` script module (e.g. `vael:fs`).
        #[arg(long = "accept-script-module")]
        accept_script_modules: Vec<String>,
        /// Disable desktop shortcut creation for this install.
        #[arg(long)]
        no_desktop: bool,
        /// Disable OS menu entry creation for this install.
        #[arg(long)]
        no_menu: bool,
        /// Disable file extension / MIME registration for this install.
        #[arg(long)]
        no_file_extensions: bool,
        /// Disable Freedesktop XDG database/cache refreshes for this install.
        #[arg(long)]
        no_xdg: bool,
        /// Force prompting on stdin for unaccepted demands even when stdin is piped.
        #[arg(long)]
        interactive: bool,
    },
    /// Inspect or initialize Vaelget configuration (`config.toml` auto-accept demands & feature flags).
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Switch active shared shims to a specific installed side-by-side version (`id@version`).
    Use {
        /// Package ID or `id@version`.
        target: String,
        /// Exact version (if not passed as `id@version`).
        version: Option<String>,
    },
    /// List installed side-by-side package versions (`*` marks active shims).
    Versions {
        /// Optional package ID filter.
        package_id: Option<String>,
    },
    /// Uninstall an installed package (or a single side-by-side `--version`) cleanly.
    Uninstall {
        /// Installed package ID.
        package_id: String,
        /// Uninstall only this specific side-by-side version.
        #[arg(long)]
        version: Option<String>,
    },
    /// List installed Vaelget packages.
    List,
    /// Verify integrity of an installed package against recorded SHA-256 digests.
    Verify {
        /// Installed package ID.
        package_id: String,
    },
    /// Manage or query a Vaelget `.vpkg` / manifest registry.
    Registry {
        #[command(subcommand)]
        action: RegistryCmd,
    },
    /// Print shell completion script.
    Completion {
        /// Target shell.
        shell: ShellArg,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print the active configuration file path.
    Path,
    /// Show the effective configuration.
    Show,
    /// Write a default documented `config.toml` at the active configuration path.
    Init {
        /// Overwrite an existing configuration file.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum RegistryCmd {
    /// Initialize a local static registry directory.
    Init {
        /// Destination directory.
        dir: PathBuf,
        /// Registry display name.
        #[arg(long, default_value = "vaelget-local")]
        name: String,
        /// Optional public base URL.
        #[arg(long)]
        base_url: Option<String>,
    },
    /// Publish a `.vpkg` archive or `meta`/`external` manifest into a local registry.
    Publish {
        /// Local registry directory.
        dir: PathBuf,
        /// Path to `.vpkg` archive or manifest file.
        artifact: PathBuf,
        /// Allow overwriting an existing published version.
        #[arg(long)]
        force: bool,
    },
    /// Search packages in `--registry`.
    Search {
        /// Optional substring query.
        #[arg(default_value = "")]
        query: String,
    },
    /// Show detailed version & target index for a package in `--registry`.
    Show {
        /// Package identifier.
        package_id: String,
    },
    /// Resolve a package (including metapackages) for the active OS/arch target.
    Resolve {
        /// Package identifier.
        package_id: String,
        /// Optional SemVer requirement.
        #[arg(long)]
        version: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Outcome<()> {
    let scope: InstallScope = cli.scope.into();
    let target = resolve_target(cli.os.as_deref(), cli.arch.as_deref())?;

    match &cli.command {
        Commands::Init {
            dir,
            id,
            version,
            kind,
            format,
            no_types,
        } => {
            let target_dir = dir.clone().unwrap_or_else(|| PathBuf::from("."));
            fs::create_dir_all(&target_dir)?;
            let raw_id = match id {
                Some(explicit) => explicit.clone(),
                None => derive_dir_package_id(&target_dir)?,
            };
            let pkg_id = PackageId::new(raw_id)?;
            semver::Version::parse(version).map_err(|e| {
                CoreError::Manifest(format!("invalid SemVer --version {version:?}: {e}"))
            })?;

            let filename = match format {
                InitFormatArg::Ts => "vpkg.ts",
                InitFormatArg::Vts => "vpkg.vts",
                InitFormatArg::Toml => "vpkg.toml",
                InitFormatArg::Yaml => "vpkg.yaml",
            };
            let manifest_path = target_dir.join(filename);
            if manifest_path.exists() && !cli.force {
                return Err(CoreError::Manifest(format!(
                    "{} already exists; pass `--force` to overwrite",
                    manifest_path.display()
                )));
            }
            let content = render_init_template(pkg_id.as_str(), version, *kind, *format)?;
            fs::write(&manifest_path, content)?;

            let mut written_types: Option<PathBuf> = None;
            if matches!(format, InitFormatArg::Ts | InitFormatArg::Vts) && !*no_types {
                let dts_path = target_dir.join("vaelget.d.ts");
                if !dts_path.exists() || cli.force {
                    fs::write(&dts_path, CONFIG_TYPES_DTS)?;
                    written_types = Some(dts_path);
                }
            }

            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "package_id": pkg_id.as_str(),
                        "version": version,
                        "manifest": manifest_path.to_string_lossy(),
                        "types": written_types.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    })
                );
            } else {
                println!(
                    "initialized {} {} at {}",
                    pkg_id,
                    version,
                    manifest_path.display()
                );
                if let Some(dts) = written_types {
                    println!("wrote TypeScript declarations at {}", dts.display());
                }
            }
            Ok(())
        }
        Commands::Render {
            source,
            format,
            output,
            write,
            check,
            vars,
        } => {
            if output.is_some() && *write {
                return Err(CoreError::Manifest(
                    "pass either `--output <path>` or `--write`, not both".to_owned(),
                ));
            }
            let cfg_path = resolve_config_entry(source.as_deref())?;
            let var_map = parse_var_pairs(vars)?;
            let eval = eval_config_file(&cfg_path, var_map, &ScriptOptions::default())?;
            let out_fmt = match format {
                Some(explicit) => (*explicit).into(),
                None => match output {
                    Some(out) => ManifestFormat::from_path(out)?,
                    None => ManifestFormat::Toml,
                },
            };
            let rendered = eval.manifest.to_format_string(out_fmt)?;
            let dest_path = if let Some(out) = output {
                Some(out.clone())
            } else if *write || *check {
                let ext = match out_fmt {
                    ManifestFormat::Toml => "toml",
                    ManifestFormat::Yaml => "yaml",
                    ManifestFormat::Json => "json",
                };
                Some(
                    cfg_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(format!("vpkg.{ext}")),
                )
            } else {
                None
            };

            if *check {
                let path = dest_path.as_ref().expect("check sets dest_path");
                let existing = fs::read_to_string(path).map_err(|e| {
                    CoreError::Manifest(format!(
                        "cannot check {} (run `vget render --write` first): {e}",
                        path.display()
                    ))
                })?;
                if existing != rendered {
                    return Err(CoreError::Manifest(format!(
                        "{} is out of date with {} (re-run `vget render --write`)",
                        path.display(),
                        cfg_path.display()
                    )));
                }
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "up_to_date",
                            "source": cfg_path.to_string_lossy(),
                            "target": path.to_string_lossy(),
                        })
                    );
                } else {
                    println!("up-to-date: {}", path.display());
                }
                return Ok(());
            }

            if let Some(path) = dest_path {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, rendered.as_bytes())?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "source": cfg_path.to_string_lossy(),
                            "output": path.to_string_lossy(),
                            "package_id": eval.manifest.package.id.as_str(),
                            "version": eval.manifest.package.version,
                        })
                    );
                } else {
                    println!(
                        "rendered {} {} -> {}",
                        eval.manifest.package.id,
                        eval.manifest.package.version,
                        path.display()
                    );
                }
            } else if cli.json {
                println!("{}", eval.manifest.to_json_string()?);
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        Commands::Types { output } => {
            if let Some(path) = output {
                if path.exists() && !cli.force {
                    return Err(CoreError::Manifest(format!(
                        "{} already exists; pass `--force` to overwrite",
                        path.display()
                    )));
                }
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(path, CONFIG_TYPES_DTS)?;
                if cli.json {
                    println!("{}", serde_json::json!({ "types": path.to_string_lossy() }));
                } else {
                    println!("wrote {}", path.display());
                }
            } else {
                print!("{CONFIG_TYPES_DTS}");
            }
            Ok(())
        }
        Commands::Pack { source, output } => {
            let (id, version, out_path, meta) = pack_from_source(source, output.as_deref())?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta)
                        .map_err(|e| CoreError::Archive(e.to_string()))?
                );
            } else {
                println!(
                    "packed {} {} -> {} (sha256: {})",
                    id,
                    version,
                    out_path.display(),
                    meta.sha256
                );
            }
            Ok(())
        }
        Commands::PackBin {
            binary,
            id,
            version,
            name,
            output,
        } => {
            let pkg_id = PackageId::new(id)?;
            let out_path = output
                .clone()
                .unwrap_or_else(|| PathBuf::from(format!("{}-{version}.vpkg", pkg_id)));
            let meta = pack_binary(binary, pkg_id, version, name.as_deref(), &out_path)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta)
                        .map_err(|e| CoreError::Archive(e.to_string()))?
                );
            } else {
                println!(
                    "packed binary {} {} -> {} (sha256: {})",
                    meta.id,
                    meta.version,
                    out_path.display(),
                    meta.sha256
                );
            }
            Ok(())
        }
        Commands::InstallBin {
            binary,
            id,
            version,
            name,
            side_by_side,
            no_activate,
        } => {
            if cli.root.is_none() && target.os != TargetOs::current() && !cli.dry_run {
                return Err(CoreError::Installer(format!(
                    "refusing cross-OS install for {} on host {} without `--root <sandbox>`",
                    target.os,
                    TargetOs::current()
                )));
            }
            let raw_id = match id {
                Some(explicit) => explicit.clone(),
                None => {
                    let fname = binary
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| CoreError::InvalidIdentity("invalid binary filename"))?;
                    fname.to_ascii_lowercase().replace('_', "-")
                }
            };
            let pkg_id = PackageId::new(raw_id)?;
            let prep_opts = PrepareOptions {
                scope,
                target: target.clone(),
                allow_file_urls: cli.allow_file_urls,
                ..Default::default()
            };
            if cli.dry_run {
                println!(
                    "[dry-run] would install binary {} ({}) version {} in {} scope{}",
                    pkg_id,
                    binary.display(),
                    version,
                    scope.display_label(),
                    if *side_by_side { " (side-by-side)" } else { "" }
                );
                return Ok(());
            }
            let bases = PlatformEnvBases::from_env();
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            if let Some(parent) = db_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut store = StateStore::open(&db_path)?;
            let bin_spec = BinaryInstall {
                path: binary,
                id: pkg_id.clone(),
                version,
                bin_name: name.as_deref(),
            };
            if *side_by_side {
                let rep = install_binary_side_by_side(
                    &bin_spec,
                    &bases,
                    cli.root.as_deref(),
                    &mut store,
                    &prep_opts,
                    !*no_activate,
                    cli.force,
                )?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep)
                            .map_err(|e| CoreError::Installer(e.to_string()))?
                    );
                } else {
                    println!(
                        "installed {} {} side-by-side at {} (active={})",
                        rep.version.id,
                        rep.version.version,
                        rep.version.install_dir,
                        rep.version.active
                    );
                }
            } else {
                let roots =
                    PlatformRoots::resolve(scope, target.os, &bases, &pkg_id, cli.root.as_deref())?;
                let (_, rep) = install_binary(
                    &bin_spec,
                    &roots,
                    &mut store,
                    &prep_opts,
                    cli.force,
                    cli.root.is_some(),
                )?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep)
                            .map_err(|e| CoreError::Installer(e.to_string()))?
                    );
                } else {
                    println!(
                        "installed {} {} ({} artifacts)",
                        rep.package_id,
                        rep.version,
                        rep.artifacts.len()
                    );
                }
            }
            Ok(())
        }
        Commands::Demands { target: tgt } => {
            let manifest = inspect_target_manifest(
                tgt,
                scope,
                &target,
                cli.registry.as_deref(),
                cli.allow_file_urls,
            )?
            .ok_or_else(|| {
                CoreError::Registry(format!(
                    "target {tgt:?} resolves to a remote .vpkg URL whose manifest is not indexed locally"
                ))
            })?;
            let report = manifest.demands_report(scope, &target);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| CoreError::Manifest(e.to_string()))?
                );
            } else {
                print!("{}", report.format_human());
            }
            Ok(())
        }
        Commands::Inspect { file } => {
            let info = inspect(file)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info)
                        .map_err(|e| CoreError::Archive(e.to_string()))?
                );
            } else {
                let demands_report = info.manifest.demands_report(scope, &target);
                println!(
                    "{} {} ({:?})\narchive sha256: {}\ndemands: tmp={}, services={}, env={}, machine={}, folders={}, win_registry={}\nentries ({}):",
                    info.manifest.package.id,
                    info.manifest.package.version,
                    info.manifest.package.kind,
                    info.archive_sha256,
                    info.manifest.demands.tmp,
                    info.manifest.demands.services,
                    info.manifest.demands.env,
                    info.manifest.demands.machine,
                    info.manifest.demands.folders.len(),
                    info.manifest.demands.win_registry.len(),
                    info.entries.len()
                );
                for e in &info.entries {
                    println!("  {e}");
                }
                print!("{}", demands_report.format_human());
            }
            Ok(())
        }
        Commands::Validate { manifest } => {
            let parsed = load_manifest_from_path(manifest)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&parsed)
                        .map_err(|e| CoreError::Manifest(e.to_string()))?
                );
            } else {
                println!(
                    "valid {} manifest: {} {}",
                    parsed.package.kind.as_str(),
                    parsed.package.id,
                    parsed.package.version
                );
            }
            Ok(())
        }
        Commands::Plan { target: tgt } => {
            let staging = tempdir()?;
            let compiled = prepare_target(
                tgt,
                scope,
                &target,
                cli.registry.as_deref(),
                cli.allow_file_urls,
                &PrepareOptions::default(),
                staging.path(),
            )?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&compiled.plan)
                        .map_err(|e| CoreError::Manifest(e.to_string()))?
                );
            } else {
                let demands_report = compiled.manifest.demands_report(scope, &target);
                println!(
                    "plan for {} {} ({}): {} actions (scope: {})",
                    compiled.plan.package_id,
                    compiled.plan.version,
                    compiled.plan.target,
                    compiled.plan.actions.len(),
                    scope.display_label(),
                );
                for (i, act) in compiled.plan.actions.iter().enumerate() {
                    println!("  {}. {:?}", i + 1, act);
                }
                print!("{}", demands_report.format_human());
            }
            Ok(())
        }
        Commands::Install {
            target: tgt,
            side_by_side,
            no_activate,
            deny_scripts,
            deny_services,
            deny_scheduled_tasks,
            deny_kill_processes,
            accept_script_modules,
            no_desktop,
            no_menu,
            no_file_extensions,
            no_xdg,
            interactive,
        } => {
            if cli.root.is_none() && target.os != TargetOs::current() && !cli.dry_run {
                return Err(CoreError::Installer(format!(
                    "refusing cross-OS install for {} on host {} without `--root <sandbox>`",
                    target.os,
                    TargetOs::current()
                )));
            }
            let bases = PlatformEnvBases::from_env();
            let cfg_path = match &cli.config {
                Some(p) => p.clone(),
                None => PlatformRoots::vaelget_config_path(
                    scope,
                    TargetOs::current(),
                    &bases,
                    cli.root.as_deref(),
                )?,
            };
            let mut cfg = load_vaelget_config(&cfg_path)?;
            if *no_desktop {
                cfg.features.desktop_shortcuts = false;
            }
            if *no_menu {
                cfg.features.menu_entries = false;
            }
            if *no_file_extensions {
                cfg.features.register_file_extensions = false;
            }
            if *no_xdg {
                cfg.features.xdg_integration = false;
            }

            let mut prep_opts = PrepareOptions {
                scope,
                target: target.clone(),
                allow_file_urls: cli.allow_file_urls,
                expected_sha256: None,
                deny_scripts: *deny_scripts,
                deny_services: *deny_services,
                deny_scheduled_tasks: *deny_scheduled_tasks,
                deny_kill_processes: *deny_kill_processes,
                accepted_script_modules: BTreeSet::new(),
                features: cfg.features.clone(),
                allowed_external_hosts: cfg.network.allowed_external_hosts.clone(),
            };

            let inspected_manifest = inspect_target_manifest(
                tgt,
                scope,
                &target,
                cli.registry.as_deref(),
                cli.allow_file_urls,
            )?;

            if let Some(ref manifest) = inspected_manifest {
                prep_opts.accepted_script_modules = evaluate_and_confirm_demands(
                    manifest,
                    scope,
                    &target,
                    cli.root.is_some(),
                    cli.dry_run,
                    cli.yes,
                    accept_script_modules,
                    *interactive,
                    &cfg.demands,
                    &cfg.features,
                    cli.json,
                )?;
            }

            let staging = tempdir()?;
            let compiled = prepare_target(
                tgt,
                scope,
                &target,
                cli.registry.as_deref(),
                cli.allow_file_urls,
                &prep_opts,
                staging.path(),
            )?;
            if inspected_manifest.is_none() {
                let _ = evaluate_and_confirm_demands(
                    &compiled.manifest,
                    scope,
                    &target,
                    cli.root.is_some(),
                    cli.dry_run,
                    cli.yes,
                    accept_script_modules,
                    *interactive,
                    &cfg.demands,
                    &cfg.features,
                    cli.json,
                )?;
            }

            if cli.dry_run {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&compiled.plan)
                            .map_err(|e| CoreError::Manifest(e.to_string()))?
                    );
                } else {
                    println!(
                        "[dry-run] would install {} {} ({} actions, scope={})",
                        compiled.plan.package_id,
                        compiled.plan.version,
                        compiled.plan.actions.len(),
                        scope.display_label(),
                    );
                    print!(
                        "{}",
                        compiled
                            .manifest
                            .demands_report(scope, &target)
                            .format_human()
                    );
                }
                return Ok(());
            }

            if !cli.json && inspected_manifest.is_none() {
                print!(
                    "{}",
                    compiled
                        .manifest
                        .demands_report(scope, &target)
                        .format_human()
                );
            }

            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            if let Some(parent) = db_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut store = StateStore::open(&db_path)?;

            if *side_by_side {
                let sbs = commit_compiled_side_by_side(
                    compiled,
                    staging.path(),
                    &bases,
                    cli.root.as_deref(),
                    &mut store,
                    !*no_activate,
                    cli.force,
                )?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&sbs)
                            .map_err(|e| CoreError::Installer(e.to_string()))?
                    );
                } else {
                    println!(
                        "installed {} {} side-by-side at {} (active={})",
                        sbs.version.id,
                        sbs.version.version,
                        sbs.version.install_dir,
                        sbs.version.active
                    );
                }
            } else {
                let roots = PlatformRoots::resolve(
                    scope,
                    target.os,
                    &bases,
                    &compiled.plan.package_id,
                    cli.root.as_deref(),
                )?;
                let install_opts = compiled.install_options_with_features(
                    cli.force,
                    cli.root.is_some(),
                    cfg.features,
                );
                let report = execute_plan(
                    &compiled.plan,
                    staging.path(),
                    &roots,
                    &mut store,
                    &install_opts,
                )?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .map_err(|e| CoreError::Installer(e.to_string()))?
                    );
                } else {
                    println!(
                        "installed {} {} ({} artifacts)",
                        report.package_id,
                        report.version,
                        report.artifacts.len()
                    );
                }
            }
            Ok(())
        }
        Commands::Config { action } => {
            let bases = PlatformEnvBases::from_env();
            let cfg_path = match &cli.config {
                Some(p) => p.clone(),
                None => PlatformRoots::vaelget_config_path(
                    scope,
                    TargetOs::current(),
                    &bases,
                    cli.root.as_deref(),
                )?,
            };
            match action {
                ConfigCmd::Path => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({ "path": cfg_path.to_string_lossy() })
                        );
                    } else {
                        println!("{}", cfg_path.display());
                    }
                    Ok(())
                }
                ConfigCmd::Show => {
                    let cfg = load_vaelget_config(&cfg_path)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&cfg).map_err(|e| CoreError::Config {
                                code: "CONFIG_SERIALIZE",
                                message: e.to_string()
                            })?
                        );
                    } else {
                        println!("# {}", cfg_path.display());
                        if cfg_path.is_file() {
                            print!("{}", fs::read_to_string(&cfg_path)?);
                        } else {
                            print!("{}", VaelgetConfig::to_default_toml());
                        }
                    }
                    Ok(())
                }
                ConfigCmd::Init { force } => {
                    if cfg_path.exists() && !*force {
                        return Err(CoreError::Config {
                            code: "CONFIG_EXISTS",
                            message: format!(
                                "{} already exists; pass `--force` to overwrite",
                                cfg_path.display()
                            ),
                        });
                    }
                    if let Some(parent) = cfg_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&cfg_path, VaelgetConfig::to_default_toml())?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({ "initialized": cfg_path.to_string_lossy() })
                        );
                    } else {
                        println!("wrote default configuration to {}", cfg_path.display());
                    }
                    Ok(())
                }
            }
        }
        Commands::Use {
            target: spec,
            version,
        } => {
            let (id_str, ver) = match version {
                Some(v) => (spec.as_str(), v.as_str()),
                None => spec.split_once('@').ok_or_else(|| {
                    CoreError::InvalidIdentity("pass `<id>@<version>` or `vget use <id> <version>`")
                })?,
            };
            let id = PackageId::new(id_str)?;
            validate_filename(ver)?;
            let bases = PlatformEnvBases::from_env();
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            let mut store = StateStore::open(&db_path)?;
            let active = activate_version(
                &id,
                ver,
                scope,
                target.os,
                &bases,
                cli.root.as_deref(),
                &mut store,
            )?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&active)
                        .map_err(|e| CoreError::Installer(e.to_string()))?
                );
            } else {
                println!(
                    "activated {} {} ({}, bins: {})",
                    active.id,
                    active.version,
                    active.scope.display_label(),
                    active.bins.join(", ")
                );
            }
            Ok(())
        }
        Commands::Versions { package_id } => {
            let filter_id = package_id.as_deref().map(PackageId::new).transpose()?;
            let bases = PlatformEnvBases::from_env();
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            if !db_path.is_file() {
                if cli.json {
                    println!("[]");
                } else {
                    println!("no side-by-side versions installed");
                }
                return Ok(());
            }
            let store = StateStore::open(&db_path)?;
            let versions = store.list_versions(filter_id.as_ref(), Some(scope))?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&versions)
                        .map_err(|e| CoreError::Installer(e.to_string()))?
                );
            } else if versions.is_empty() {
                println!("no side-by-side versions installed");
            } else {
                for v in &versions {
                    let marker = if v.active { "*" } else { " " };
                    println!(
                        "{marker} {} {} ({}) -> {}",
                        v.id,
                        v.version,
                        v.scope.display_label(),
                        v.install_dir
                    );
                }
            }
            Ok(())
        }
        Commands::Uninstall {
            package_id,
            version,
        } => {
            let id = PackageId::new(package_id)?;
            let bases = PlatformEnvBases::from_env();
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            let mut store = StateStore::open(&db_path)?;
            let removed = match version {
                Some(ver) => uninstall_version(
                    &id,
                    ver,
                    scope,
                    target.os,
                    &bases,
                    cli.root.as_deref(),
                    &mut store,
                )?,
                None => uninstall_package(&id, scope, &mut store)?,
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({ "package_id": id.as_str(), "version": version, "removed_artifacts": removed })
                );
            } else if let Some(ver) = version {
                println!("uninstalled {} {} ({removed} artifacts removed)", id, ver);
            } else {
                println!("uninstalled {} ({removed} artifacts removed)", id);
            }
            Ok(())
        }
        Commands::List => {
            let bases = PlatformEnvBases::from_env();
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            if !db_path.is_file() {
                if cli.json {
                    println!("[]");
                } else {
                    println!("no installed packages");
                }
                return Ok(());
            }
            let store = StateStore::open(&db_path)?;
            let list = store.list_installed(Some(scope))?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list)
                        .map_err(|e| CoreError::Installer(e.to_string()))?
                );
            } else if list.is_empty() {
                println!("no installed packages");
            } else {
                for item in &list {
                    println!("{} {} ({})", item.id, item.version, item.scope);
                }
            }
            Ok(())
        }
        Commands::Verify { package_id } => {
            let id = PackageId::new(package_id)?;
            let bases = PlatformEnvBases::from_env();
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            let store = StateStore::open(&db_path)?;
            let report = verify_package(&id, scope, &store)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| CoreError::Installer(e.to_string()))?
                );
            } else if report.is_ok() {
                println!(
                    "verified {} ({} files intact)",
                    report.package_id, report.checked_files
                );
            } else {
                println!(
                    "verification failed for {}: missing={}, mismatched={}",
                    report.package_id,
                    report.missing.len(),
                    report.mismatched.len()
                );
            }
            if !report.is_ok() {
                return Err(CoreError::Installer(format!(
                    "integrity verification failed for {}",
                    id
                )));
            }
            Ok(())
        }
        Commands::Registry { action } => match action {
            RegistryCmd::Init {
                dir,
                name,
                base_url,
            } => {
                init_registry(dir, name, base_url.as_deref())?;
                println!("initialized registry at {}", dir.display());
                Ok(())
            }
            RegistryCmd::Publish {
                dir,
                artifact,
                force,
            } => {
                let overwrite = cli.force || *force;
                let is_vpkg = artifact
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
                let pub_ver = if is_vpkg {
                    publish_vpkg(dir, artifact, overwrite)?
                } else if is_config_script_path(artifact) {
                    let eval =
                        eval_config_file(artifact, BTreeMap::new(), &ScriptOptions::default())?;
                    publish_manifest_value(dir, &eval.manifest, overwrite)?
                } else {
                    publish_manifest(dir, artifact, overwrite)?
                };
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&pub_ver)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    println!(
                        "published {} ({:?}, sha256: {})",
                        pub_ver.artifact, pub_ver.kind, pub_ver.sha256
                    );
                }
                Ok(())
            }
            RegistryCmd::Search { query } => {
                let reg_loc = cli.registry.as_deref().ok_or_else(|| {
                    CoreError::Registry("--registry <path|url> is required".to_owned())
                })?;
                let client = RegistryClient::open(reg_loc)?;
                let hits = client.search(query)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&hits)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    for hit in hits {
                        println!(
                            "{} {} ({}) — {}",
                            hit.id,
                            hit.latest_version,
                            hit.kind.as_str(),
                            hit.description.unwrap_or_default()
                        );
                    }
                }
                Ok(())
            }
            RegistryCmd::Show { package_id } => {
                let reg_loc = cli.registry.as_deref().ok_or_else(|| {
                    CoreError::Registry("--registry <path|url> is required".to_owned())
                })?;
                let client = RegistryClient::open(reg_loc)?;
                let idx = client.show(&PackageId::new(package_id)?)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&idx)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    println!("{} ({})", idx.id, idx.name);
                    for v in &idx.versions {
                        println!("  {} [{:?}] {}", v.version, v.kind, v.sha256);
                    }
                }
                Ok(())
            }
            RegistryCmd::Resolve {
                package_id,
                version,
            } => {
                let reg_loc = cli.registry.as_deref().ok_or_else(|| {
                    CoreError::Registry("--registry <path|url> is required".to_owned())
                })?;
                let client = RegistryClient::open(reg_loc)?;
                let resolved =
                    client.resolve(&PackageId::new(package_id)?, version.as_deref(), &target)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resolved)
                        .map_err(|e| CoreError::Registry(e.to_string()))?
                );
                Ok(())
            }
        },
        Commands::Completion { shell } => {
            println!("{}", completion_text(*shell));
            Ok(())
        }
    }
}

fn inspect_target_manifest(
    target_arg: &str,
    _scope: InstallScope,
    target: &TargetTriple,
    registry: Option<&str>,
    _allow_file_urls: bool,
) -> Outcome<Option<VaelManifest>> {
    let as_path = Path::new(target_arg);
    if as_path.is_file() {
        let is_vpkg = as_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
        if is_vpkg {
            return Ok(Some(inspect_source_manifest(
                PackageSource::VpkgFile(as_path),
                &PrepareOptions::default(),
            )?));
        }
        return Ok(Some(load_manifest_from_path(as_path)?));
    }

    let reg_loc = registry.ok_or_else(|| {
        CoreError::Registry(format!(
            "{target_arg:?} is not a local file and --registry was not supplied"
        ))
    })?;
    let client = RegistryClient::open(reg_loc)?;
    let pkg_id = PackageId::new(target_arg)?;
    match client.resolve(&pkg_id, None, target)? {
        ResolvedArtifact::Vpkg { manifest, .. } | ResolvedArtifact::External { manifest, .. } => {
            Ok(Some(manifest))
        }
        ResolvedArtifact::VpkgUrl { .. } => Ok(None),
        ResolvedArtifact::Ospm { ospm, .. } => Err(CoreError::Registry(format!(
            "package {} resolves to OS package manager {}:{} — run `vpm install {}:{}`",
            pkg_id, ospm.provider, ospm.package, ospm.provider, ospm.package
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_and_confirm_demands(
    manifest: &VaelManifest,
    scope: InstallScope,
    target: &TargetTriple,
    sandboxed: bool,
    dry_run: bool,
    cli_yes: bool,
    cli_accept_modules: &[String],
    interactive: bool,
    policy: &DemandsPolicy,
    features: &FeatureFlags,
    json_mode: bool,
) -> Outcome<BTreeSet<String>> {
    let report = manifest.demands_report(scope, target);
    if !dry_run && !json_mode {
        print!("{}", report.format_human());
    }

    let mut cli_mod_set = BTreeSet::new();
    for raw in cli_accept_modules {
        if raw.trim() == "*" {
            cli_mod_set.insert("*".to_owned());
        } else {
            cli_mod_set.insert(validate_script_module(raw)?.to_owned());
        }
    }

    if !features.install_services
        && (manifest.demands.services || !manifest.install.services.is_empty())
    {
        return Err(CoreError::Installer(
            "OS service installation is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !features.install_scheduled_tasks
        && (manifest.demands.scheduled_tasks || !manifest.install.scheduled_tasks.is_empty())
    {
        return Err(CoreError::Installer(
            "scheduled task installation is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !features.kill_processes
        && (!manifest.demands.kill_processes.is_empty()
            || !manifest.install.kill_processes.is_empty())
    {
        return Err(CoreError::Installer(
            "process termination is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !features.register_file_extensions && !manifest.install.file_extensions.is_empty() {
        return Err(CoreError::Installer(
            "file extension registration is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !features.desktop_shortcuts && !manifest.install.desktop_icons.is_empty() {
        return Err(CoreError::Installer(
            "desktop shortcuts are disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !features.menu_entries && !manifest.install.menu_entries.is_empty() {
        return Err(CoreError::Installer(
            "menu entries are disabled in configuration/CLI flags".to_owned(),
        ));
    }

    for item in &report.items {
        let is_passive_user_scope =
            item.category == DemandCategory::Scope && item.risk == DemandRisk::Low;
        if !is_passive_user_scope
            && policy
                .deny
                .iter()
                .any(|d| d == "*" || d == item.category.label())
        {
            return Err(CoreError::Installer(format!(
                "demand category `{}` is denied by configuration policy",
                item.category.label()
            )));
        }
    }

    let demanded_privileged = privileged_script_modules(&manifest.demands.script_modules);
    for raw_mod in &manifest.demands.script_modules {
        let canonical = validate_script_module(raw_mod)?;
        if policy
            .deny_script_modules
            .iter()
            .any(|d| d == "*" || validate_script_module(d).ok() == Some(canonical))
        {
            return Err(CoreError::Installer(format!(
                "script module `{canonical}` is denied by configuration policy"
            )));
        }
    }

    let mod_accepted = |m: &str| -> bool {
        cli_yes
            || policy.auto_accept_all
            || cli_mod_set.contains("*")
            || cli_mod_set.contains(m)
            || policy
                .auto_accept_script_modules
                .iter()
                .any(|p| p == "*" || validate_script_module(p).ok() == Some(m))
    };

    let mut unaccepted_modules: Vec<String> = Vec::new();
    let mut granted_modules = BTreeSet::new();
    for m in &demanded_privileged {
        if mod_accepted(m) {
            granted_modules.insert(m.clone());
        } else {
            unaccepted_modules.push(m.clone());
        }
    }

    let mut unaccepted_categories: Vec<String> = Vec::new();
    for item in &report.items {
        if item.category == DemandCategory::ScriptModules {
            continue;
        }
        if item.category == DemandCategory::Scope && item.risk == DemandRisk::Low {
            continue;
        }
        let explicit_auto = cli_yes
            || policy.auto_accept_all
            || policy
                .auto_accept
                .iter()
                .any(|c| c == "*" || c == item.category.label());
        if explicit_auto {
            continue;
        }
        if item.risk == DemandRisk::Low && policy.auto_accept_low_risk {
            continue;
        }
        // Preserve ergonomics for standard sandboxed installs unless prompt_in_sandbox = true,
        // while always gating process termination (`kill_processes`) on explicit acceptance.
        if sandboxed && !policy.prompt_in_sandbox && item.category != DemandCategory::ProcessControl
        {
            continue;
        }
        unaccepted_categories.push(format!("{}: {}", item.category.label(), item.summary));
    }

    if dry_run || (unaccepted_modules.is_empty() && unaccepted_categories.is_empty()) {
        return Ok(granted_modules);
    }

    let stdin = io::stdin();
    if stdin.is_terminal() || interactive {
        let mut msg = String::from("Acceptance required for package demands:\n");
        for m in &unaccepted_modules {
            msg.push_str(&format!("  * privileged script module: {m}\n"));
        }
        if !unaccepted_modules.is_empty() {
            msg.push_str(
                "  [WARNING] Privileged vael:* modules run with host access outside SafeRoot and are not tracked or rolled back by vaelget-state.\n",
            );
        }
        for c in &unaccepted_categories {
            msg.push_str(&format!("  * {c}\n"));
        }
        if json_mode {
            eprint!("{msg}Accept these demands and continue? [y/N]: ");
            let _ = io::stderr().flush();
        } else {
            print!("{msg}Accept these demands and continue? [y/N]: ");
            let _ = io::stdout().flush();
        }
        let mut line = String::new();
        stdin.lock().read_line(&mut line).map_err(CoreError::Io)?;
        let ans = line.trim();
        if ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
            for m in demanded_privileged {
                granted_modules.insert(m);
            }
            return Ok(granted_modules);
        }
        return Err(CoreError::Installer(
            "installation declined by user".to_owned(),
        ));
    }

    let mut reasons = unaccepted_modules;
    reasons.extend(unaccepted_categories);
    Err(CoreError::Installer(format!(
        "package requires demand acceptance ({}) — pass `--yes`, `--accept-script-module <mod>`, `--interactive`, or configure auto-accept in `vget config init`",
        reasons.join("; ")
    )))
}

fn prepare_target(
    target_arg: &str,
    scope: InstallScope,
    target: &TargetTriple,
    registry: Option<&str>,
    allow_file_urls: bool,
    prep_opts: &PrepareOptions,
    staging_dir: &Path,
) -> Outcome<CompiledPackage> {
    let as_path = Path::new(target_arg);
    if as_path.is_file() {
        let is_vpkg = as_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
        if is_vpkg {
            return prepare_package(PackageSource::VpkgFile(as_path), staging_dir, prep_opts);
        }
        if is_config_script_path(as_path) {
            let eval = eval_config_file(as_path, BTreeMap::new(), &ScriptOptions::default())?;
            let base_dir = as_path.parent().unwrap_or_else(|| Path::new("."));
            let bin_dir = base_dir.join("bin");
            let files_dir = base_dir.join("files");
            let scripts_dir = base_dir.join("scripts");
            let source = PackageSource::Manifest {
                manifest: Box::new(eval.manifest),
                bin_dir: if bin_dir.is_dir() {
                    Some(bin_dir.as_path())
                } else {
                    None
                },
                files_dir: if files_dir.is_dir() {
                    Some(files_dir.as_path())
                } else {
                    None
                },
                scripts_dir: if scripts_dir.is_dir() {
                    Some(scripts_dir.as_path())
                } else {
                    None
                },
                source_label: format!("config:{}", as_path.display()),
            };
            return prepare_package(source, staging_dir, prep_opts);
        }
        return prepare_package(PackageSource::ManifestFile(as_path), staging_dir, prep_opts);
    }

    let reg_loc = registry.ok_or_else(|| {
        CoreError::Registry(format!(
            "{target_arg:?} is not a local file and --registry was not supplied"
        ))
    })?;
    let client = RegistryClient::open(reg_loc)?;
    let pkg_id = PackageId::new(target_arg)?;
    let resolved = client.resolve(&pkg_id, None, target)?;
    match resolved {
        ResolvedArtifact::Vpkg {
            location, sha256, ..
        } => {
            let mut vpkg_opts = prep_opts.clone();
            vpkg_opts.expected_sha256 = Some(sha256);
            if location.starts_with("https://") || location.starts_with("file://") {
                let downloaded = staging_dir.join(".downloaded.vpkg");
                download_to_path_with_hosts(
                    &location,
                    &downloaded,
                    allow_file_urls,
                    &prep_opts.allowed_external_hosts,
                )?;
                prepare_package(
                    PackageSource::VpkgFile(&downloaded),
                    staging_dir,
                    &vpkg_opts,
                )
            } else {
                prepare_package(
                    PackageSource::VpkgFile(Path::new(&location)),
                    staging_dir,
                    &vpkg_opts,
                )
            }
        }
        ResolvedArtifact::VpkgUrl { url, sha256, .. } => {
            let downloaded = staging_dir.join(".downloaded.vpkg");
            download_to_path_with_hosts(
                &url,
                &downloaded,
                allow_file_urls,
                &prep_opts.allowed_external_hosts,
            )?;
            let mut vpkg_opts = prep_opts.clone();
            vpkg_opts.expected_sha256 = Some(sha256);
            prepare_package(
                PackageSource::VpkgFile(&downloaded),
                staging_dir,
                &vpkg_opts,
            )
        }
        ResolvedArtifact::External {
            manifest, source, ..
        } => {
            let archive_sha = fetch_and_extract_external_with_hosts(
                &source,
                staging_dir,
                allow_file_urls,
                &prep_opts.allowed_external_hosts,
            )?;
            let actions = compile_actions(&manifest, None, &BTreeMap::new(), &[], scope, target)?;
            Ok(CompiledPackage {
                plan: InstallPlan {
                    package_id: manifest.package.id.clone(),
                    version: manifest.package.version.clone(),
                    target: target.clone(),
                    scope,
                    demands: manifest.demands.clone(),
                    actions,
                },
                manifest,
                source_label: format!("registry-external:{reg_loc}"),
                manifest_sha256: archive_sha,
            })
        }
        ResolvedArtifact::Ospm { ospm, .. } => Err(CoreError::Registry(format!(
            "package {} resolves to OS package manager {}:{} — run `vpm install {}:{}`",
            pkg_id, ospm.provider, ospm.package, ospm.provider, ospm.package
        ))),
    }
}

fn resolve_target(os: Option<&str>, arch: Option<&str>) -> Outcome<TargetTriple> {
    let mut triple = TargetTriple::current();
    if let Some(o) = os {
        triple.os = o.parse()?;
    }
    if let Some(a) = arch {
        triple.arch = a.parse()?;
    }
    Ok(triple)
}

fn resolve_state_db_path(
    scope: InstallScope,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
) -> Outcome<PathBuf> {
    PlatformRoots::vaelget_state_db_path(scope, TargetOs::current(), bases, sandbox_root)
}

fn load_manifest_from_path(path: &Path) -> Outcome<VaelManifest> {
    if is_config_script_path(path) {
        Ok(eval_config_file(path, BTreeMap::new(), &ScriptOptions::default())?.manifest)
    } else {
        VaelManifest::from_file(path)
    }
}

fn resolve_config_entry(source: Option<&Path>) -> Outcome<PathBuf> {
    let target = source.unwrap_or_else(|| Path::new("."));
    if target.is_dir() {
        find_config_script_in_dir(target).ok_or_else(|| {
            CoreError::Manifest(format!(
                "no vpkg.vts, vpkg.ts, vpkg.mts, vpkg.js, or vpkg.mjs found in {}",
                target.display()
            ))
        })
    } else if target.is_file() {
        if is_config_script_path(target) {
            Ok(target.to_path_buf())
        } else {
            Err(CoreError::Manifest(format!(
                "{} is not a TypeScript/JavaScript config file (.vts/.ts/.mts/.js/.mjs)",
                target.display()
            )))
        }
    } else {
        Err(CoreError::Manifest(format!(
            "config source does not exist: {}",
            target.display()
        )))
    }
}

fn parse_var_pairs(raw_vars: &[String]) -> Outcome<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in raw_vars {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(CoreError::Manifest(format!(
                "invalid --var {entry:?}: expected KEY=VALUE"
            )));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(CoreError::Manifest(
                "invalid --var: key cannot be empty".to_owned(),
            ));
        }
        map.insert(key.to_owned(), v.to_owned());
    }
    Ok(map)
}

fn pack_from_source(
    source: &Path,
    output: Option<&Path>,
) -> Outcome<(String, String, PathBuf, VpkgMetadata)> {
    if source.is_file() {
        if !is_config_script_path(source) {
            return Err(CoreError::Archive(format!(
                "pack expects a package directory or vpkg.ts/vpkg.vts config file (got {})",
                source.display()
            )));
        }
        let base_dir = source.parent().unwrap_or_else(|| Path::new("."));
        return pack_from_config_script(source, base_dir, output);
    }

    if !source.is_dir() {
        return Err(CoreError::Archive(format!(
            "package source does not exist: {}",
            source.display()
        )));
    }

    let toml_path = source.join("vpkg.toml");
    if toml_path.is_file() {
        let manifest = VaelManifest::from_file(&toml_path)?;
        let out_path = output.map(Path::to_path_buf).unwrap_or_else(|| {
            PathBuf::from(format!(
                "{}-{}.vpkg",
                manifest.package.id, manifest.package.version
            ))
        });
        let meta = pack(source, &out_path)?;
        return Ok((
            manifest.package.id.as_str().to_owned(),
            manifest.package.version,
            out_path,
            meta,
        ));
    }

    if let Some(cfg_path) = find_config_script_in_dir(source) {
        return pack_from_config_script(&cfg_path, source, output);
    }

    Err(CoreError::Archive(format!(
        "missing vpkg.toml or vpkg.ts/vpkg.vts in {}",
        source.display()
    )))
}

fn pack_from_config_script(
    config_path: &Path,
    base_dir: &Path,
    output: Option<&Path>,
) -> Outcome<(String, String, PathBuf, VpkgMetadata)> {
    let eval = eval_config_file(config_path, BTreeMap::new(), &ScriptOptions::default())?;
    let manifest_toml = eval.manifest.to_toml_string()?;
    let mut builder = VpkgBuilder::from_toml(manifest_toml)?;

    let bin_dir = base_dir.join("bin");
    if bin_dir.exists() {
        builder.add_bins_dir(&bin_dir)?;
    }
    let files_dir = base_dir.join("files");
    if files_dir.exists() {
        builder.add_dir(&files_dir)?;
    }
    let scripts_dir = base_dir.join("scripts");
    if scripts_dir.exists() {
        builder.add_scripts_dir(&scripts_dir)?;
    }

    let id = eval.manifest.package.id.as_str().to_owned();
    let version = eval.manifest.package.version.clone();
    let out_path = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(format!("{id}-{version}.vpkg")));
    let meta = builder.write_file(&out_path)?;
    Ok((id, version, out_path, meta))
}

fn derive_dir_package_id(dir: &Path) -> Outcome<String> {
    let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let stem = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("my-package");
    let mut out = String::new();
    for ch in stem.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '-' | '_' | '.')
        {
            out.push(lower);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() {
        Ok("my-package".to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn render_init_template(
    id: &str,
    version: &str,
    kind: InitKindArg,
    format: InitFormatArg,
) -> Outcome<String> {
    match format {
        InitFormatArg::Ts | InitFormatArg::Vts => Ok(match kind {
            InitKindArg::Package => format!(
                r#"import {{ defineConfig }} from "vaelget:config";

// Declarative config evaluated hermetically by Vaelget and transformed into vpkg.toml.
// Only add `install.script` (`scripts/install.ts`) when execution order or runtime scripting is needed.
export default defineConfig((ctx) => ({{
  schemaVersion: 1,
  package: {{
    id: "{id}",
    version: ctx.vars.version ?? "{version}",
    kind: "package",
  }},
  install: {{
    bins: ["bin/{id}"],
  }},
}}));
"#
            ),
            InitKindArg::Meta => format!(
                r#"import {{ defineConfig }} from "vaelget:config";

const targets = [];
for (const os of ["linux", "macos", "windows"] as const) {{
  for (const arch of ["x86_64", "aarch64"] as const) {{
    targets.push({{
      os,
      arch,
      package: `{id}-${{os}}-${{arch}}`,
    }});
  }}
}}

export default defineConfig({{
  schemaVersion: 1,
  package: {{
    id: "{id}",
    version: "{version}",
    kind: "meta",
  }},
  targets,
}});
"#
            ),
            InitKindArg::External => format!(
                r#"import {{ defineConfig }} from "vaelget:config";

const checksums: Array<{{ os: "linux" | "macos" | "windows"; arch: "x86_64" | "aarch64"; sha256: string }}> = [
  {{
    os: "linux",
    arch: "x86_64",
    sha256: "{sha}",
  }},
  {{
    os: "macos",
    arch: "aarch64",
    sha256: "{sha}",
  }},
];

const sources = [];
for (const item of checksums) {{
  sources.push({{
    os: item.os,
    arch: item.arch,
    url: `https://example.com/{id}-v{version}-${{item.os}}-${{item.arch}}.tar.gz`,
    sha256: item.sha256,
    format: "tar.gz" as const,
    stripComponents: 1,
    verifyBin: "{id}",
  }});
}}

export default defineConfig({{
  schemaVersion: 1,
  package: {{
    id: "{id}",
    version: "{version}",
    kind: "external",
  }},
  demands: {{
    network: true,
  }},
  sources,
  install: {{
    bin: "{id}",
  }},
}});
"#,
                sha = "0".repeat(64)
            ),
        }),
        InitFormatArg::Toml | InitFormatArg::Yaml => {
            let pkg_kind = match kind {
                InitKindArg::Package => PackageKind::Package,
                InitKindArg::Meta => PackageKind::Meta,
                InitKindArg::External => PackageKind::External,
            };
            let starter_ts = render_init_template(id, version, kind, InitFormatArg::Ts)?;
            let eval = vaelget_script::eval_config_source(
                "vpkg.ts",
                starter_ts.as_bytes(),
                &BTreeMap::new(),
                &vaelget_script::ConfigEvalContext::default(),
                &ScriptOptions::default(),
            )?;
            let _ = pkg_kind;
            match format {
                InitFormatArg::Toml => eval.manifest.to_toml_string(),
                InitFormatArg::Yaml => eval.manifest.to_yaml_string(),
                InitFormatArg::Ts | InitFormatArg::Vts => unreachable!(),
            }
        }
    }
}

fn completion_text(shell: ShellArg) -> &'static str {
    match shell {
        ShellArg::Bash => {
            "complete -W \"init render types pack pack-bin install-bin demands inspect validate plan install use versions uninstall list verify registry config completion\" vget"
        }
        ShellArg::Zsh => {
            "#compdef vget\n_arguments '1:command:(init render types pack pack-bin install-bin demands inspect validate plan install use versions uninstall list verify registry config completion)'"
        }
        ShellArg::Fish => {
            "complete -c vget -f -a 'init render types pack pack-bin install-bin demands inspect validate plan install use versions uninstall list verify registry config completion'"
        }
        ShellArg::Powershell => {
            "Register-ArgumentCompleter -Native -CommandName vget -ScriptBlock { param($w) 'init','render','types','pack','pack-bin','install-bin','demands','inspect','validate','plan','install','use','versions','uninstall','list','verify','registry','config','completion' }"
        }
        ShellArg::Nushell => "export extern \"vget\" [ command: string ]",
    }
}
