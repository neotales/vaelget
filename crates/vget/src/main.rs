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
    CoreError, InstallScope, Outcome, PackageId, TargetOs, TargetTriple, sha256_hex,
};
use vaelget_installer::download::{download_to_path, fetch_and_extract_external};
use vaelget_installer::{InstallOptions, execute_plan, uninstall_package, verify_package};
use vaelget_manifest::{
    InstallAction, InstallPlan, PackageKind, VaelManifest, compile_declarative_actions,
    validate_action_with_demands,
};
use vaelget_registry::{
    RegistryClient, ResolvedArtifact, init_registry, publish_manifest, publish_vpkg,
};
use vaelget_script::{ScriptContext, ScriptOptions, run_install_script_with_demands};
use vaelget_state::StateStore;
use vaelget_vpkg::{inspect, pack, verify_and_extract};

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

    /// Installation scope (`user` or `global`).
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
    /// Pack a source directory (`vpkg.toml`, `files/`, `scripts/`) into a deterministic `.vpkg` archive.
    Pack {
        /// Source package directory.
        source: PathBuf,
        /// Output `.vpkg` file path (defaults to `<id>-<version>.vpkg` in cwd).
        #[arg(short, long)]
        output: Option<PathBuf>,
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
    },
    /// Uninstall an installed package cleanly using its recorded artifact journal.
    Uninstall {
        /// Installed package ID.
        package_id: String,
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
        Commands::Inspect { file } => {
            let info = inspect(file)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info)
                        .map_err(|e| CoreError::Archive(e.to_string()))?
                );
            } else {
                println!(
                    "{} {} ({:?})\narchive sha256: {}\ndemands: tmp={}, services={}, folders={}, win_registry={}\nentries ({}):",
                    info.manifest.package.id,
                    info.manifest.package.version,
                    info.manifest.package.kind,
                    info.archive_sha256,
                    info.manifest.demands.tmp,
                    info.manifest.demands.services,
                    info.manifest.demands.folders.len(),
                    info.manifest.demands.win_registry.len(),
                    info.entries.len()
                );
                for e in &info.entries {
                    println!("  {e}");
                }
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
                staging.path(),
            )?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&compiled.plan)
                        .map_err(|e| CoreError::Manifest(e.to_string()))?
                );
            } else {
                println!(
                    "plan for {} {} ({}): {} actions (demands: tmp={}, services={}, folders={}, win_registry={})",
                    compiled.plan.package_id,
                    compiled.plan.version,
                    compiled.plan.target,
                    compiled.plan.actions.len(),
                    compiled.plan.demands.tmp,
                    compiled.plan.demands.services,
                    compiled.plan.demands.folders.len(),
                    compiled.plan.demands.win_registry.len(),
                );
                for (i, act) in compiled.plan.actions.iter().enumerate() {
                    println!("  {}. {:?}", i + 1, act);
                }
            }
            Ok(())
        }
        Commands::Install { target: tgt } => {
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
                        "[dry-run] would install {} {} ({} actions)",
                        compiled.plan.package_id,
                        compiled.plan.version,
                        compiled.plan.actions.len()
                    );
                }
                return Ok(());
            }

            let bases = PlatformEnvBases::from_env();
            let roots = PlatformRoots::resolve(
                scope,
                target.os,
                &bases,
                &compiled.plan.package_id,
                cli.root.as_deref(),
            )?;
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            if let Some(parent) = db_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut store = StateStore::open(&db_path)?;
            let report = execute_plan(
                &compiled.plan,
                staging.path(),
                &roots,
                &mut store,
                &InstallOptions {
                    scope,
                    target_os: target.os,
                    package_kind: compiled.package_kind,
                    source_label: compiled.source_label,
                    manifest_sha256: compiled.manifest_sha256,
                    force_overwrite: cli.force,
                    sandboxed: cli.root.is_some(),
                    demands: compiled.plan.demands.clone(),
                },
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
            Ok(())
        }
        Commands::Uninstall { package_id } => {
            let id = PackageId::new(package_id)?;
            let bases = PlatformEnvBases::from_env();
            let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref())?;
            let mut store = StateStore::open(&db_path)?;
            let removed = uninstall_package(&id, scope, &mut store)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({ "package_id": id.as_str(), "removed_artifacts": removed })
                );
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

struct CompiledInstall {
    plan: InstallPlan,
    package_kind: String,
    source_label: String,
    manifest_sha256: String,
}

fn prepare_target(
    target_arg: &str,
    scope: InstallScope,
    target: &TargetTriple,
    registry: Option<&str>,
    allow_file_urls: bool,
    staging_dir: &Path,
) -> Outcome<CompiledInstall> {
    let as_path = Path::new(target_arg);
    if as_path.is_file() {
        let is_vpkg = as_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
        if is_vpkg {
            return compile_from_vpkg(as_path, None, scope, target, staging_dir);
        }
        let manifest = VaelManifest::from_file(as_path)?;
        return compile_from_manifest(
            &manifest,
            as_path.parent().unwrap_or_else(|| Path::new(".")),
            scope,
            target,
            allow_file_urls,
            staging_dir,
            format!("file:{}", as_path.display()),
        );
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
            if location.starts_with("https://") || location.starts_with("file://") {
                let downloaded = staging_dir.join(".downloaded.vpkg");
                download_to_path(&location, &downloaded, allow_file_urls)?;
                compile_from_vpkg(&downloaded, Some(&sha256), scope, target, staging_dir)
            } else {
                compile_from_vpkg(
                    Path::new(&location),
                    Some(&sha256),
                    scope,
                    target,
                    staging_dir,
                )
            }
        }
        ResolvedArtifact::VpkgUrl { url, sha256, .. } => {
            let downloaded = staging_dir.join(".downloaded.vpkg");
            download_to_path(&url, &downloaded, allow_file_urls)?;
            compile_from_vpkg(&downloaded, Some(&sha256), scope, target, staging_dir)
        }
        ResolvedArtifact::External {
            manifest, source, ..
        } => {
            let archive_sha = fetch_and_extract_external(&source, staging_dir, allow_file_urls)?;
            let actions = compile_actions(&manifest, None, &BTreeMap::new(), &[], scope, target)?;
            Ok(CompiledInstall {
                plan: InstallPlan {
                    package_id: manifest.package.id,
                    version: manifest.package.version,
                    target: target.clone(),
                    scope,
                    demands: manifest.demands,
                    actions,
                },
                package_kind: "external".to_owned(),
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

fn compile_from_vpkg(
    vpkg_path: &Path,
    expected_sha: Option<&str>,
    scope: InstallScope,
    target: &TargetTriple,
    staging_dir: &Path,
) -> Outcome<CompiledInstall> {
    let unpacked = verify_and_extract(vpkg_path, expected_sha, staging_dir)?;
    let actions = compile_actions(
        &unpacked.manifest,
        unpacked.install_script.as_ref(),
        &unpacked.script_modules,
        &unpacked.staging_files,
        scope,
        target,
    )?;
    Ok(CompiledInstall {
        plan: InstallPlan {
            package_id: unpacked.manifest.package.id,
            version: unpacked.manifest.package.version,
            target: target.clone(),
            scope,
            demands: unpacked.manifest.demands,
            actions,
        },
        package_kind: "package".to_owned(),
        source_label: format!("vpkg:{}", vpkg_path.display()),
        manifest_sha256: unpacked.archive_sha256,
    })
}

fn compile_from_manifest(
    manifest: &VaelManifest,
    manifest_dir: &Path,
    scope: InstallScope,
    target: &TargetTriple,
    allow_file_urls: bool,
    staging_dir: &Path,
    source_label: String,
) -> Outcome<CompiledInstall> {
    let raw_manifest = toml::to_string_pretty(manifest).unwrap_or_default();
    let mut manifest_sha = sha256_hex(raw_manifest.as_bytes());
    let mut staging_files = Vec::new();

    if manifest.package.kind == PackageKind::External {
        let source = manifest.resolve_external_source(target)?;
        manifest_sha = fetch_and_extract_external(source, staging_dir, allow_file_urls)?;
    } else if manifest.package.kind == PackageKind::Meta {
        return Err(CoreError::Manifest(
            "standalone metapackage requires --registry to resolve target packages".to_owned(),
        ));
    } else {
        // Local source directory with `files/` sibling to manifest.
        let files_dir = manifest_dir.join("files");
        if files_dir.is_dir() {
            copy_dir_into_staging(&files_dir, staging_dir, Path::new(""), &mut staging_files)?;
        }
    }

    let script_pair = match &manifest.install.script {
        Some(rel) => {
            let p1 = manifest_dir.join(rel);
            let p2 = manifest_dir.join("scripts").join(rel);
            let chosen = if p1.is_file() { p1 } else { p2 };
            let norm_rel = rel
                .strip_prefix("scripts/")
                .unwrap_or(rel.as_str())
                .to_owned();
            Some((norm_rel, fs::read(chosen)?))
        }
        None => None,
    };

    let actions = compile_actions(
        manifest,
        script_pair.as_ref(),
        &BTreeMap::new(),
        &staging_files,
        scope,
        target,
    )?;

    Ok(CompiledInstall {
        plan: InstallPlan {
            package_id: manifest.package.id.clone(),
            version: manifest.package.version.clone(),
            target: target.clone(),
            scope,
            demands: manifest.demands.clone(),
            actions,
        },
        package_kind: manifest.package.kind.as_str().to_owned(),
        source_label,
        manifest_sha256: manifest_sha,
    })
}

fn compile_actions(
    manifest: &VaelManifest,
    install_script: Option<&(String, Vec<u8>)>,
    script_modules: &BTreeMap<String, Vec<u8>>,
    staging_files: &[String],
    scope: InstallScope,
    target: &TargetTriple,
) -> Outcome<Vec<InstallAction>> {
    let mut vars = BTreeMap::new();
    vars.insert(
        "package_id".to_owned(),
        manifest.package.id.as_str().to_owned(),
    );
    vars.insert("version".to_owned(), manifest.package.version.clone());
    vars.insert("os".to_owned(), target.os.as_str().to_owned());
    vars.insert("arch".to_owned(), target.arch.as_str().to_owned());
    vars.insert("scope".to_owned(), scope.as_str().to_owned());

    let mut actions = compile_declarative_actions(&manifest.install, &vars)?;

    if let Some((script_rel, script_bytes)) = install_script {
        let ctx = ScriptContext {
            package_id: manifest.package.id.as_str().to_owned(),
            version: manifest.package.version.clone(),
            name: manifest.package.name.clone(),
            os: target.os.as_str().to_owned(),
            arch: target.arch.as_str().to_owned(),
            scope: scope.as_str().to_owned(),
            staging_files: staging_files.to_vec(),
            vars,
        };
        let out = run_install_script_with_demands(
            script_rel,
            script_bytes,
            script_modules,
            &ctx,
            &ScriptOptions::default(),
            scope,
            &manifest.demands,
        )?;
        actions.extend(out.actions);
    }

    for action in &actions {
        validate_action_with_demands(action, scope, &manifest.demands)?;
    }

    Ok(actions)
}

fn copy_dir_into_staging(
    src_root: &Path,
    dst_root: &Path,
    rel: &Path,
    recorded: &mut Vec<String>,
) -> Outcome<()> {
    for entry in fs::read_dir(src_root.join(rel))? {
        let entry = entry?;
        let next_rel = rel.join(entry.file_name());
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.is_dir() {
            fs::create_dir_all(dst_root.join(&next_rel))?;
            copy_dir_into_staging(src_root, dst_root, &next_rel, recorded)?;
        } else if meta.is_file() {
            if let Some(p) = dst_root.join(&next_rel).parent() {
                fs::create_dir_all(p)?;
            }
            fs::copy(entry.path(), dst_root.join(&next_rel))?;
            recorded.push(next_rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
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
            "complete -W \"pack inspect validate plan install uninstall list verify registry completion\" vget"
        }
        ShellArg::Zsh => {
            "#compdef vget\n_arguments '1:command:(pack inspect validate plan install uninstall list verify registry completion)'"
        }
        ShellArg::Fish => {
            "complete -c vget -f -a 'pack inspect validate plan install uninstall list verify registry completion'"
        }
        ShellArg::Powershell => {
            "Register-ArgumentCompleter -Native -CommandName vget -ScriptBlock { param($w) 'pack','inspect','validate','plan','install','uninstall','list','verify','registry','completion' }"
        }
        ShellArg::Nushell => "export extern \"vget\" [ command: string ]",
    }
}
