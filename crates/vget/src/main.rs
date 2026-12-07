//! `vget` — Native Vaelget `.vpkg`, cross-platform manifest, metapackage,
//! registry, and constrained `vaeljs-lite` installer CLI.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tempfile::tempdir;
use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    CoreError, InstallScope, Outcome, PackageId, TargetOs, TargetTriple, validate_filename,
};
use vaelget_installer::download::{download_to_path, fetch_and_extract_external};
use vaelget_installer::{
    BinaryInstall, CompiledPackage, PackageSource, PrepareOptions, activate_version,
    commit_compiled_side_by_side, compile_actions, execute_plan, install_binary,
    install_binary_side_by_side, prepare_package, uninstall_package, uninstall_version,
    verify_package,
};
use vaelget_manifest::{InstallPlan, VaelManifest};
use vaelget_registry::{
    RegistryClient, ResolvedArtifact, init_registry, publish_manifest, publish_vpkg,
};
use vaelget_state::StateStore;
use vaelget_vpkg::{inspect, pack, pack_binary};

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

#[derive(Subcommand)]
enum Commands {
    /// Pack a source directory (`vpkg.toml`, `bin/`, `files/`, `scripts/`) into a deterministic `.vpkg` archive.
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
        /// Refuse packages declaring OS services or scheduled tasks.
        #[arg(long)]
        deny_services: bool,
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
        Commands::Pack { source, output } => {
            let manifest = VaelManifest::from_file(&source.join("vpkg.toml"))?;
            let out_path = output.clone().unwrap_or_else(|| {
                PathBuf::from(format!(
                    "{}-{}.vpkg",
                    manifest.package.id, manifest.package.version
                ))
            });
            let meta = pack(source, &out_path)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta)
                        .map_err(|e| CoreError::Archive(e.to_string()))?
                );
            } else {
                println!(
                    "packed {} {} -> {} (sha256: {})",
                    meta.id,
                    meta.version,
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
            let as_path = Path::new(tgt);
            let manifest = if as_path.is_file() {
                let is_vpkg = as_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
                if is_vpkg {
                    inspect(as_path)?.manifest
                } else {
                    VaelManifest::from_file(as_path)?
                }
            } else {
                let staging = tempdir()?;
                prepare_target(
                    tgt,
                    scope,
                    &target,
                    cli.registry.as_deref(),
                    cli.allow_file_urls,
                    false,
                    false,
                    staging.path(),
                )?
                .manifest
            };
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
            let parsed = VaelManifest::from_file(manifest)?;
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
                false,
                false,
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
        } => {
            if cli.root.is_none() && target.os != TargetOs::current() && !cli.dry_run {
                return Err(CoreError::Installer(format!(
                    "refusing cross-OS install for {} on host {} without `--root <sandbox>`",
                    target.os,
                    TargetOs::current()
                )));
            }
            let staging = tempdir()?;
            let compiled = prepare_target(
                tgt,
                scope,
                &target,
                cli.registry.as_deref(),
                cli.allow_file_urls,
                *deny_scripts,
                *deny_services,
                staging.path(),
            )?;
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

            if !cli.json {
                print!(
                    "{}",
                    compiled
                        .manifest
                        .demands_report(scope, &target)
                        .format_human()
                );
            }

            let bases = PlatformEnvBases::from_env();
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
                let install_opts = compiled.install_options(cli.force, cli.root.is_some());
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
                let is_vpkg = artifact
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
                let pub_ver = if is_vpkg {
                    publish_vpkg(dir, artifact, *force)?
                } else {
                    publish_manifest(dir, artifact, *force)?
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

#[allow(clippy::too_many_arguments)]
fn prepare_target(
    target_arg: &str,
    scope: InstallScope,
    target: &TargetTriple,
    registry: Option<&str>,
    allow_file_urls: bool,
    deny_scripts: bool,
    deny_services: bool,
    staging_dir: &Path,
) -> Outcome<CompiledPackage> {
    let prep_opts = PrepareOptions {
        scope,
        target: target.clone(),
        allow_file_urls,
        expected_sha256: None,
        deny_scripts,
        deny_services,
    };
    let as_path = Path::new(target_arg);
    if as_path.is_file() {
        let is_vpkg = as_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
        let source = if is_vpkg {
            PackageSource::VpkgFile(as_path)
        } else {
            PackageSource::ManifestFile(as_path)
        };
        return prepare_package(source, staging_dir, &prep_opts);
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
            let vpkg_opts = PrepareOptions {
                expected_sha256: Some(sha256),
                ..prep_opts
            };
            if location.starts_with("https://") || location.starts_with("file://") {
                let downloaded = staging_dir.join(".downloaded.vpkg");
                download_to_path(&location, &downloaded, allow_file_urls)?;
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
            download_to_path(&url, &downloaded, allow_file_urls)?;
            let vpkg_opts = PrepareOptions {
                expected_sha256: Some(sha256),
                ..prep_opts
            };
            prepare_package(
                PackageSource::VpkgFile(&downloaded),
                staging_dir,
                &vpkg_opts,
            )
        }
        ResolvedArtifact::External {
            manifest, source, ..
        } => {
            let archive_sha = fetch_and_extract_external(&source, staging_dir, allow_file_urls)?;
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
    if let Some(root) = sandbox_root {
        return Ok(root.join(scope.as_str()).join("state.sqlite"));
    }
    match (TargetOs::current(), scope) {
        (TargetOs::Linux | TargetOs::Any, InstallScope::Global) => {
            Ok(PathBuf::from("/var/lib/vaelget/state.sqlite"))
        }
        (TargetOs::Macos, InstallScope::Global) => Ok(PathBuf::from(
            "/Library/Application Support/vaelget/state.sqlite",
        )),
        (TargetOs::Windows, InstallScope::Global) => {
            let prog = bases.program_data.as_ref().ok_or_else(|| {
                CoreError::Installer(
                    "PROGRAMDATA missing for global state db; pass --root <dir>".to_owned(),
                )
            })?;
            Ok(prog.join("Vaelget/state.sqlite"))
        }
        (TargetOs::Windows, InstallScope::User) => {
            let local = bases.local_app_data.as_ref().ok_or_else(|| {
                CoreError::Installer(
                    "LOCALAPPDATA missing for user state db; pass --root <dir>".to_owned(),
                )
            })?;
            Ok(local.join("Vaelget/user/state.sqlite"))
        }
        (_, InstallScope::User) => {
            let base = bases
                .xdg_data_home
                .clone()
                .or_else(|| bases.home.as_ref().map(|h| h.join(".local/share")))
                .ok_or_else(|| {
                    CoreError::Installer(
                        "cannot determine user state directory; pass --root <dir>".to_owned(),
                    )
                })?;
            Ok(base.join("vaelget/user/state.sqlite"))
        }
    }
}

fn completion_text(shell: ShellArg) -> &'static str {
    match shell {
        ShellArg::Bash => {
            "complete -W \"pack pack-bin install-bin demands inspect validate plan install use versions uninstall list verify registry completion\" vget"
        }
        ShellArg::Zsh => {
            "#compdef vget\n_arguments '1:command:(pack pack-bin install-bin demands inspect validate plan install use versions uninstall list verify registry completion)'"
        }
        ShellArg::Fish => {
            "complete -c vget -f -a 'pack pack-bin install-bin demands inspect validate plan install use versions uninstall list verify registry completion'"
        }
        ShellArg::Powershell => {
            "Register-ArgumentCompleter -Native -CommandName vget -ScriptBlock { param($w) 'pack','pack-bin','install-bin','demands','inspect','validate','plan','install','use','versions','uninstall','list','verify','registry','completion' }"
        }
        ShellArg::Nushell => "export extern \"vget\" [ command: string ]",
    }
}
