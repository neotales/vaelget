//! `vget` — Native Vaelget `.vpkg`, cross-platform manifest, metapackage,
//! registry, and constrained `vaeljs-lite` installer CLI.
#![forbid(unsafe_code)]

mod dsc;
mod registry_index;
mod ui;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use tempfile::tempdir;
use ui::{ColorLevel, ColorMode, Role};
use vaelget_config::{
    DemandsPolicy, FeatureFlags, FeedConfig, OFFICIAL_DEFAULT_FEED_NAME,
    OFFICIAL_DEFAULT_FEED_PUBKEY, OFFICIAL_DEFAULT_FEED_URL, PlatformEnvBases, PlatformRoots,
    ResolvedFeed, VaelgetConfig, canonical_legacy_policy_module, is_legacy_vael_env_module,
    load_vaelget_config, warn_legacy_vael_env_once,
};
use vaelget_core::{
    CoreError, DELEGATION_CHAIN_ENV, EnvVarOp, InstallJournal, InstallScope, InstalledDependency,
    Outcome, PackageAlias, PackageId, PackageTag, SafeRoot, SigningKeyPair, TargetOs, TargetTriple,
    VerifyingKey, next_delegation_chain, sha256_hex, validate_filename, validate_relative_path,
};
use vaelget_installer::download::download_to_path_with_hosts;
use vaelget_installer::self_update::{
    ReleaseTarget, SelfUpdateComparison, SelfUpdateOptions, SelfUpdatePlan, SelfUpdateReport,
    SelfUpdateStatus, check_self_update, perform_self_update_with_plan,
    resolve_self_update_install_dir_with_source,
};
use vaelget_installer::{
    BinaryInstall, CompiledPackage, PackageSource, PrepareOptions, UninstallOptions,
    activate_version_with_project, commit_compiled_side_by_side_with_project,
    execute_compiled_install_with_metadata, inspect_source_manifest, install_binary,
    install_binary_side_by_side_with_project, prepare_package, resolve_scope_env,
    uninstall_package_with_options, uninstall_version_with_project, upgrade_package_with_metadata,
    verify_package,
};
use vaelget_manifest::{
    DemandCategory, DemandRisk, MachineParseOptions, MachineProfile, ManifestFormat,
    MetaTargetPreference, OspmTarget, PackageKind, VaelManifest, diff_demands,
    parse_provider_preference, privileged_script_modules, validate_script_module,
};
use vaelget_ospm::{ProviderOp, normalize_provider_name};
use vaelget_registry::{
    RegistryClient, ResolvedArtifact, approve_alias, init_registry, parse_duration_spec,
    publish_manifest, publish_manifest_value, publish_vpkg, revoke_alias, set_package_latest,
    sign_feed,
};
use vaelget_script::{
    BundlePackageEntry, CONFIG_TYPES_DTS, ConfigOutputKind, EvaluatedBundle, ScriptOptions,
    eval_config_output_file, eval_machine_section_file, find_config_script_in_dir,
    is_config_script_path,
};
use vaelget_state::StateStore;
use vaelget_vpkg::{
    VpkgBuilder, VpkgMetadata, discover_declarative_manifest, inspect, pack, pack_binary,
    pack_manifest_json,
};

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

    /// Installation scope (`project`, `user`, `global`, or `machine`).
    #[arg(long, global = true)]
    scope: Option<ScopeArg>,

    /// Project directory for project-scoped installs.
    #[arg(long, global = true)]
    project: Option<PathBuf>,

    /// Override target OS (`linux`, `macos`, `windows`).
    #[arg(long, global = true)]
    os: Option<String>,

    /// Override target architecture (`x86_64`, `aarch64`, ...).
    #[arg(long, global = true)]
    arch: Option<String>,

    /// Override target ABI (`gnu`, `musl`, `msvc`).
    #[arg(long, global = true)]
    abi: Option<String>,

    /// Source path, configured source name, or HTTPS base URL.
    #[arg(
        long = "source",
        alias = "registry",
        global = true,
        value_name = "SOURCE"
    )]
    registry: Option<String>,

    /// Disable the built-in official default source for this invocation.
    #[arg(long = "no-default-source", alias = "no-default-feed", global = true)]
    no_default_source: bool,

    /// Public key (`vaelget-ed25519:...` or `.pub` file) trusted to verify signed package sources.
    #[arg(long = "source-pubkey", alias = "feed-pubkey", global = true)]
    source_pubkeys: Vec<String>,

    /// Preview plan without making filesystem changes.
    #[arg(long, global = true)]
    dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Control ANSI color output (`auto`, `always`, `never`).
    #[arg(long, global = true, value_enum, default_value = "auto")]
    color: ColorMode,

    /// Allow `file://` URLs for external software downloads.
    #[arg(long, global = true)]
    allow_file_urls: bool,

    /// Overwrite existing files during install; for `self update`, allow
    /// reinstalling the same version and downgrading.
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
    /// Emit a shell directory-change hook.
    Hook {
        /// Target shell (`bash`, `zsh`, `fish`, `powershell`, `nushell`).
        shell: String,
        /// Prepend the managed shims directory to `PATH` in the hook.
        #[arg(long)]
        shims: bool,
    },
    /// Emit the environment activation diff for a project.
    Activate {
        /// Target shell.
        shell: String,
        /// Project directory (defaults to `--project`, discovered `vaelenv.*`, or project root).
        path: Option<PathBuf>,
        /// Emit deactivation statements instead of activation statements.
        #[arg(long)]
        deactivate: bool,
        /// Optimize output for directory-hook invocation.
        #[arg(long)]
        hook: bool,
    },
    /// Emit the environment deactivation statements for a project.
    Deactivate {
        /// Target shell.
        shell: String,
        /// Project directory.
        path: Option<PathBuf>,
    },
    /// Print shell completion script.
    #[command(hide = true, alias = "completions")]
    Completion {
        /// Target shell.
        shell: ShellArg,
    },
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
    Js,
    Vjs,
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
    /// Apply a desired machine profile.
    Apply {
        profile: Option<PathBuf>,
        #[arg(long)]
        diff: bool,
        #[arg(long, value_parser = ["defer", "prompt", "auto", "never"])]
        reboot_policy: Option<String>,
        #[arg(long, num_args = 0..=1)]
        resume: Option<Option<String>>,
        #[arg(long)]
        resume_on_boot: bool,
        /// Resume even if this machine has not rebooted since the checkpoint.
        #[arg(long, requires = "resume")]
        ignore_reboot_barrier: bool,
        #[arg(long, num_args = 0..=1)]
        status: Option<Option<String>>,
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
        #[arg(long)]
        deny_scripts: bool,
        #[arg(long = "accept-script-module")]
        accept_script_modules: Vec<String>,
        #[arg(long)]
        verify_sig: bool,
        #[arg(long)]
        pub_key: Option<PathBuf>,
        /// Dot-separated section path to extract from a host document (e.g. `packages`, `vaelget`, `deploy.packages`).
        #[arg(long)]
        section: Option<String>,
    },
    /// Generate a signing key pair.
    Keygen {
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long)]
        pub_out: Option<PathBuf>,
    },
    /// Sign an artifact.
    Sign {
        artifact: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Verify a detached artifact signature.
    VerifySig {
        artifact: PathBuf,
        #[arg(long)]
        sig: Option<PathBuf>,
        #[arg(long)]
        pubkey: Vec<String>,
    },
    /// Initialize a new package config (`vpkg.ts`, `vpkg.vts`, `vpkg.js`, `vpkg.vjs`, `vpkg.toml`, or `vpkg.yaml`).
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
        /// Manifest author format (`ts`, `vts`, `js`, `vjs`, `toml`, or `yaml`).
        #[arg(long, default_value = "ts")]
        format: InitFormatArg,
        /// Do not write `vaelget.d.ts` next to `vpkg.ts` / `vpkg.vts` / `vpkg.js` / `vpkg.vjs`.
        #[arg(long)]
        no_types: bool,
    },
    /// Evaluate `vpkg.ts` / `vpkg.vts` (`defineConfig`, `defineBundle`, `defineTargetMatrix`) and transform it into TOML, YAML, or JSON.
    #[command(visible_alias = "gen", alias = "generate")]
    Render {
        /// Config file path or directory containing `vpkg.vts` / `vpkg.ts` (defaults to `.`).
        source: Option<PathBuf>,
        /// Output format (`toml`, `yaml`, or `json`; inferred from `--output` when omitted).
        #[arg(long)]
        format: Option<RenderFormatArg>,
        /// Output file path for a single manifest (prints to stdout when omitted unless `--write` or `--out-dir` is passed).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Output directory (writes `<id>-<version>.<ext>` files; required when rendering multi-package bundles to disk).
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Write sibling manifest(s) (`vpkg.<ext>` for single manifests, `<id>-<version>.<ext>` for bundles) next to the config script.
        #[arg(short, long)]
        write: bool,
        /// Verify an existing output file (or files in `--out-dir`/`--write`) matches rendered output (non-zero exit on drift).
        #[arg(long)]
        check: bool,
        /// Variable passed to factory configs as `ctx.vars` (`--var KEY=VALUE`).
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
        /// Dot-separated section path to extract a machine/packages profile from a host document.
        #[arg(long)]
        section: Option<String>,
    },
    /// Print or write `vaelget.d.ts` TypeScript declarations for `vpkg.ts` and `scripts/install.ts`.
    Types {
        /// Write declarations to this path (prints to stdout when omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Pack a source directory (`vpkg.toml` or `vpkg.ts`/`vpkg.vts`) or config script into `.vpkg` archive(s).
    Pack {
        /// Source package directory or `vpkg.ts`/`vpkg.vts` config file.
        source: PathBuf,
        /// Output `.vpkg` file path for a single package (defaults to `<id>-<version>.vpkg` in cwd).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Output directory for packed `.vpkg` archive(s) and optional `meta` `.toml` (required when writing bundles into a directory).
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Variable passed to factory configs as `ctx.vars` (`--var KEY=VALUE`).
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
        #[arg(long)]
        sign_key: Option<PathBuf>,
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
    /// Review the capability demands report for a `.vpkg`, manifest, or source package.
    Demands {
        /// `.vpkg` path, manifest path, or source package ID.
        target: String,
    },
    /// Inspect a `.vpkg` archive without extracting it to disk.
    Inspect {
        /// Path to `.vpkg` file.
        file: PathBuf,
    },
    /// Validate a standalone manifest (`.toml`, `.yaml`, `.yml`, `.json`) or `vpkg.ts`/`vpkg.vts` config.
    Validate {
        /// Manifest or config file path (or directory containing `vpkg.vts`/`vpkg.ts`).
        manifest: PathBuf,
        /// Dot-separated section path to validate as a desired packages profile.
        #[arg(long)]
        section: Option<String>,
    },
    /// Compile and preview the installation plan for a `.vpkg`, manifest, or source package.
    Plan {
        /// `.vpkg` path, manifest path, or source package ID.
        target: String,
        /// Target provider preference (`auto`, `vpkg`, `native`, `ospm`, or an OSPM provider such as `winget`, `brew`, `apt`; defaults to `VAELGET_PROVIDER` or non-OSPM first).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        #[arg(long)]
        verify_sig: bool,
        #[arg(long)]
        pubkey: Vec<String>,
    },
    /// Install a `.vpkg`, manifest, or source package (including metapackages).
    #[command(
        long_about = "Install a `.vpkg`, manifest, or source package (including metapackages).\n\nOne or more targets are processed sequentially in order (duplicates are deduplicated, preserving first-seen order). Fail-fast semantics: on error, stderr reports completed, failed, and not-attempted targets and no `--json` document is printed to stdout. With `--json`, a single JSON object is printed for one target, or a JSON array of per-target objects is printed when multiple targets are supplied."
    )]
    Install {
        /// One or more `.vpkg` paths, manifest paths, or source package IDs.
        #[arg(required = true, num_args = 1..)]
        targets: Vec<String>,
        /// Target provider preference (`auto`, `vpkg`, `native`, `ospm`, or an OSPM provider such as `winget`, `brew`, `apt`; defaults to `VAELGET_PROVIDER` or non-OSPM first).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        #[arg(long)]
        verify_sig: bool,
        #[arg(long)]
        pubkey: Vec<String>,
        /// Install isolated under `<installs>/<id>/<version>/` (`mise`/`vaelhearth` layout).
        #[arg(long, alias = "sbs")]
        side_by_side: bool,
        /// Install only the requested package.
        #[arg(long)]
        no_deps: bool,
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
        /// Pin the installed package so `vget upgrade` skips it (singleton installs only).
        #[arg(long, conflicts_with = "side_by_side")]
        pin: bool,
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
    /// Uninstall an installed package (or a single side-by-side `--version` or `--all-versions`) cleanly.
    #[command(
        long_about = "Uninstall an installed package (or a single side-by-side `--version` or `--all-versions`) cleanly.\n\nOne or more targets are processed sequentially in order (duplicates are deduplicated, preserving first-seen order). Target IDs, installed presence, and side-by-side `--version` / `--all-versions` requirements are pre-validated before anything is removed, while dependency-blocker and uninstall-script checks run per target. Fail-fast semantics: on error, stderr reports completed, failed, and not-attempted targets and no `--json` document is printed to stdout. Targets already removed via `--cascade` by an earlier target in the batch are skipped. With `--json`, a single JSON object is printed for one target, or a JSON array of per-target objects is printed when multiple targets are supplied."
    )]
    Uninstall {
        /// One or more installed package IDs.
        #[arg(required = true, num_args = 1..)]
        package_ids: Vec<String>,
        /// Uninstall only this specific side-by-side version.
        #[arg(long, conflicts_with = "all_versions")]
        version: Option<String>,
        /// Uninstall all installed side-by-side versions of this package.
        #[arg(short = 'a', long, visible_alias = "all", conflicts_with = "version")]
        all_versions: bool,
        #[arg(long)]
        cascade: bool,
        #[arg(long)]
        deny_scripts: bool,
        #[arg(long = "accept-script-module")]
        accept_script_modules: Vec<String>,
    },
    /// Remove automatically installed packages no longer needed by explicit packages.
    Autoremove {
        #[arg(long)]
        deny_scripts: bool,
        #[arg(long = "accept-script-module")]
        accept_script_modules: Vec<String>,
    },
    /// List installed packages with newer compatible versions.
    Outdated {
        #[arg(long)]
        allow_major: bool,
    },
    /// Upgrade an installed package or all outdated packages.
    #[command(visible_alias = "update")]
    Upgrade {
        #[arg(conflicts_with = "all", required_unless_present = "all")]
        package_id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        allow_major: bool,
        #[arg(long)]
        deny_scripts: bool,
        #[arg(long = "accept-script-module")]
        accept_script_modules: Vec<String>,
        #[arg(long)]
        verify_sig: bool,
        #[arg(long)]
        pub_key: Option<PathBuf>,
        #[arg(long)]
        no_deps: bool,
        /// Bypass update pins for this invocation (including pinned dependencies).
        #[arg(long)]
        ignore_pin: bool,
    },
    /// List installed Vaelget packages.
    #[command(visible_alias = "ls")]
    List {
        /// Compact pipe-delimited output (`id|version|scope|pinned`).
        #[arg(short = 'z', long)]
        compact: bool,
    },
    /// Pin one or more installed packages so `vget upgrade` skips them.
    Pin {
        /// One or more installed package IDs or approved aliases.
        #[arg(required = true, num_args = 1..)]
        packages: Vec<String>,
    },
    /// Unpin one or more installed packages so `vget upgrade` can upgrade them.
    Unpin {
        /// One or more installed package IDs or approved aliases.
        #[arg(required = true, num_args = 1..)]
        packages: Vec<String>,
    },
    /// Verify integrity of an installed package against recorded SHA-256 digests.
    Verify {
        /// Installed package ID.
        package_id: String,
    },
    /// Locate an installed binary.
    Which { binary: String },
    /// Run an installed binary.
    #[command(visible_alias = "x")]
    Exec {
        binary: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Print environment settings for the selected scope.
    Env {
        #[arg(long)]
        shell: Option<ShellArg>,
    },
    /// Manage or query Vaelget package sources (feeds / `.vpkg` / manifest sources).
    #[command(visible_alias = "source", alias = "registry")]
    Sources {
        #[command(subcommand)]
        action: SourcesCmd,
    },
    /// Emit shell environment activation scripts and directory hooks.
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
        /// Allow `file://` release URLs (hidden; HTTPS-only otherwise). The
        /// global `--allow-file-urls` flag is also honored.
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
        /// Allow `file://` release URLs (hidden; HTTPS-only otherwise). The
        /// global `--allow-file-urls` flag is also honored.
        #[arg(long, hide = true)]
        allow_file_urls: bool,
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
enum SourcesCmd {
    /// Initialize a local static source directory.
    Init {
        /// Destination directory.
        dir: PathBuf,
        /// Source display name.
        #[arg(long, default_value = "vaelget-local")]
        name: String,
        /// Optional public base URL.
        #[arg(long)]
        base_url: Option<String>,
    },
    /// Publish a `.vpkg` archive, manifest, or `vpkg.ts`/`vpkg.vts` package/bundle into a local source.
    Publish {
        /// Local source directory.
        dir: PathBuf,
        /// Path to `.vpkg` archive, manifest file, `vpkg.ts`/`vpkg.vts`, or package directory.
        artifact: PathBuf,
        /// Allow overwriting an existing published version.
        #[arg(long)]
        force: bool,
        /// Variable passed to factory configs as `ctx.vars` (`--var KEY=VALUE`).
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
    },
    /// Search packages in the active feed.
    Search {
        /// Optional substring query.
        #[arg(default_value = "")]
        query: String,
        /// Require every provided tag (AND semantics).
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// List tags and package counts from the active feed.
    Tags,
    /// List approved aliases (`alias -> scope/name`) from the active feed.
    Aliases,
    /// Approve a package alias in a local flat feed.
    ApproveAlias {
        /// Local flat-feed directory containing `feed.json`.
        dir: PathBuf,
        /// Alias to approve.
        alias: String,
        /// Target scoped package identifier (`<scope>/<name>`).
        package_id: String,
        /// Reassign the alias if it already points to a different package.
        #[arg(long)]
        force: bool,
    },
    /// Revoke an approved package alias from a local flat feed.
    RevokeAlias {
        /// Local flat-feed directory containing `feed.json`.
        dir: PathBuf,
        /// Alias to revoke.
        alias: String,
    },
    /// Show detailed version & target index for a package in the active feed.
    Show {
        /// Package identifier or approved alias.
        package_id: String,
    },
    /// Resolve a package (including metapackages) for the active OS/arch target.
    Resolve {
        /// Package identifier or approved alias.
        package_id: String,
        /// Optional SemVer requirement.
        #[arg(long)]
        version: Option<String>,
        /// Target provider preference (`auto`, `vpkg`, `native`, `ospm`, or an OSPM provider such as `winget`, `brew`, `apt`; defaults to `VAELGET_PROVIDER` or non-OSPM first).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
    },
    /// Recursively crawl a source tree (`vpkg.vts`/`vpkg.ts`/`vpkg.toml`/`vpkg.yaml`/`vpkg.json`/`.vpkg`)
    /// into a v2 canonical-JSON flat feed (`feed.json` + `catalog.ndjson.zst` + Cargo-sharded `index/`).
    #[command(visible_alias = "build", alias = "crawl")]
    Index {
        /// Curated source directory containing package folders, manifests, or `.vpkg` archives.
        source: PathBuf,
        /// Destination flat-feed directory (initialized automatically if empty/missing).
        #[arg(short, long)]
        out: PathBuf,
        /// Source display name when initializing a new feed.
        #[arg(long, default_value = "vaelget-local")]
        name: String,
        /// Optional public HTTPS base URL recorded in `feed.json`.
        #[arg(long)]
        base_url: Option<String>,
        /// Allow overwriting existing `(id, version)` entries whose SHA-256 changed.
        #[arg(long)]
        force: bool,
        /// Variable passed to factory configs as `ctx.vars` (`--var KEY=VALUE`).
        #[arg(long = "var", value_name = "KEY=VALUE")]
        vars: Vec<String>,
        /// Sign `feed.json` (`feed.json.sig`) using this Ed25519 private key.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// When `--sign-key` is given, also sign newly packed `.vpkg` artifacts.
        #[arg(long)]
        sign_packages: bool,
        /// Snapshot expiration window recorded in `feed.json` (e.g. `14d`, `24h`).
        #[arg(long)]
        expires_in: Option<String>,
        /// Approved alias map (`.toml` or `.json`) applied after crawling and before signing.
        #[arg(long)]
        aliases: Option<PathBuf>,
    },
    /// Explicitly set or pin the catalog `latest` version for a package in a v2 flat feed.
    SetLatest {
        /// Local flat-feed directory containing `feed.json` and `catalog.ndjson.zst`.
        dir: PathBuf,
        /// Package identifier.
        package_id: String,
        /// Non-yanked version present in the package shard to mark as `latest`.
        version: String,
    },
    /// Sign `feed.json` at `dir` with an Ed25519 private key, writing `feed.json.sig`.
    Sign {
        /// Local flat-feed directory containing `feed.json`.
        dir: PathBuf,
        /// Ed25519 private key file.
        #[arg(long)]
        key: PathBuf,
        /// Optional snapshot expiration window (e.g. `14d`, `24h`).
        #[arg(long)]
        expires_in: Option<String>,
    },
    /// Verify `feed.json`, optional `feed.json.sig`, `catalog.ndjson.zst`, and every shard `index_sha256`.
    Verify {
        /// Feed path, `file://` URI, or `https://` URL (defaults to `--source`).
        feed: Option<String>,
        /// Trusted feed public key(s) (`vaelget-ed25519:...` or `.pub` file).
        #[arg(long)]
        pubkey: Vec<String>,
        /// Fail closed unless a valid `feed.json.sig` is present and verified.
        #[arg(long)]
        require_sig: bool,
    },
    /// List configured feeds and the built-in default feed when active.
    #[command(visible_alias = "ls")]
    List,
    /// Persist a named feed to the active `config.toml`.
    Add {
        /// Feed name (validated as a package alias).
        name: String,
        /// Feed location: `https://`/`file://` URL or local path.
        location: String,
        /// Mark this feed as the default.
        #[arg(long)]
        default: bool,
        /// Feed-specific verification public key (`vaelget-ed25519:...` or `.pub` file).
        #[arg(long = "pubkey")]
        pubkeys: Vec<String>,
        /// Require signed feed snapshots for this feed.
        #[arg(long)]
        require_signed: bool,
    },
    /// Remove a named feed from the active `config.toml`.
    Remove {
        /// Configured feed name.
        name: String,
    },
    /// Set the default feed name in the active `config.toml`.
    SetDefault {
        /// Configured feed name or `vaelget` for the built-in official feed.
        name: String,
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

fn main() -> ExitCode {
    let cli = parse_cli();
    let error_color = ui::stderr_color(cli.color);
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{}", ui::style_error(&err.to_string(), error_color));
            ExitCode::FAILURE
        }
    }
}

/// Removes duplicate targets, preserving first-seen order.
fn dedup_preserve_order(values: &[String]) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        if seen.insert(value.clone()) {
            out.push(value.clone());
        }
    }
    out
}

/// Formats a multi-target failure as [`CoreError::Installer`], formatting
/// the underlying error message into it alongside `completed`/`failed`/
/// `not attempted` target lists so they are observable on stderr.
fn batch_failure(
    completed: &[String],
    failed: &str,
    not_attempted: &[String],
    err: CoreError,
) -> CoreError {
    CoreError::Installer(format!(
        "multi-target operation failed: completed: [{}], failed: {}, not attempted: [{}]: {err}",
        completed.join(", "),
        failed,
        not_attempted.join(", ")
    ))
}

/// Emits one JSON result value directly: pretty-printed for a single
/// target, or collected into a single JSON array when multiple targets
/// were passed with `--json`.
fn emit_json_result<T: serde::Serialize>(
    collect: bool,
    results: &mut Vec<serde_json::Value>,
    value: &T,
) -> Outcome<()> {
    if collect {
        results.push(serde_json::to_value(value).map_err(|e| CoreError::Installer(e.to_string()))?);
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(value).map_err(|e| CoreError::Installer(e.to_string()))?
        );
    }
    Ok(())
}

/// Prints collected per-target JSON results as one JSON array.
fn print_collected_json(results: &[serde_json::Value]) -> Outcome<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(results).map_err(|e| CoreError::Installer(e.to_string()))?
    );
    Ok(())
}

/// Sanitizes each line of untrusted multiline terminal output while preserving line breaks.
fn sanitize_multiline_terminal_text(input: &str) -> String {
    input
        .split('\n')
        .map(ui::sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Resolves the effective metapackage target preference from CLI and environment.
pub(crate) fn effective_meta_preference(
    cli_provider: Option<&str>,
) -> Outcome<MetaTargetPreference> {
    if let Some(raw) = cli_provider {
        return parse_provider_preference(raw);
    }
    match std::env::var_os("VAELGET_PROVIDER") {
        Some(raw) => {
            let Some(raw) = raw.to_str() else {
                return Err(CoreError::InvalidIdentity("invalid VAELGET_PROVIDER"));
            };
            parse_provider_preference(raw)
        }
        None => Ok(MetaTargetPreference::NativeFirst),
    }
}

fn provider_op_verb(op: ProviderOp) -> &'static str {
    match op {
        ProviderOp::Install => "install",
        ProviderOp::Update => "upgrade",
        ProviderOp::Remove => "uninstall",
        ProviderOp::List => "list",
        ProviderOp::Search => "search",
        ProviderOp::Refresh => "refresh",
    }
}

/// Planned `vpm` delegation invocation for a metapackage OSPM target.
pub(crate) struct VpmDelegationPlan {
    pub(crate) pkg_id: PackageId,
    pub(crate) provider: String,
    pub(crate) package: String,
    pub(crate) exact_version: Option<String>,
    pub(crate) op: ProviderOp,
    pub(crate) scope: InstallScope,
    pub(crate) json: bool,
    pub(crate) next_chain: String,
    pub(crate) args: Vec<String>,
}

/// Output of a spawned `vpm` delegation.
pub(crate) struct VpmDelegationResult {
    pub(crate) plan: VpmDelegationPlan,
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) raw_json: Option<serde_json::Value>,
}

/// Validates delegation guards and builds the `vpm` argv for an OSPM target.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_vpm_delegation(
    pkg_id: &PackageId,
    provider: &str,
    package: &str,
    exact_version: Option<&str>,
    op: ProviderOp,
    scope: InstallScope,
    dry_run: bool,
    json: bool,
) -> Outcome<VpmDelegationPlan> {
    if normalize_provider_name(provider) == "vget" {
        return Err(CoreError::Installer(
            "delegation loop detected: metapackage OSPM target cannot delegate back to vget/vpkg"
                .to_owned(),
        ));
    }
    let hop = format!("vget:{pkg_id}->{provider}:{package}");
    let next_chain =
        next_delegation_chain(std::env::var(DELEGATION_CHAIN_ENV).ok().as_deref(), &hop)?;
    let mut args = vec!["--scope".to_owned(), scope.as_str().to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    if json {
        args.push("--json".to_owned());
    }
    args.push(provider_op_verb(op).to_owned());
    let spec = match exact_version {
        Some(version) if !version.trim().is_empty() => {
            format!("{provider}:{package}@{version}")
        }
        _ => format!("{provider}:{package}"),
    };
    args.push(spec);
    Ok(VpmDelegationPlan {
        pkg_id: pkg_id.clone(),
        provider: provider.to_owned(),
        package: package.to_owned(),
        exact_version: exact_version.map(str::to_owned),
        op,
        scope,
        json,
        next_chain,
        args,
    })
}

fn missing_vpm_error(plan: &VpmDelegationPlan) -> CoreError {
    let verb = provider_op_verb(plan.op);
    CoreError::Installer(format!(
        "vpm not found on PATH: `vpm` is required to {verb} {} via {}:{} (install vpm alongside vget or ensure vpm is on PATH)",
        plan.pkg_id, plan.provider, plan.package
    ))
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

fn resolve_vpm_executable() -> Outcome<Option<PathBuf>> {
    if let Some(raw) = std::env::var_os("VAELGET_VPM_BIN") {
        let Some(raw) = raw.to_str() else {
            return Err(CoreError::InvalidIdentity("invalid VAELGET_VPM_BIN"));
        };
        if raw.trim().is_empty() || raw.chars().any(char::is_control) {
            return Err(CoreError::InvalidIdentity("invalid VAELGET_VPM_BIN"));
        }
        let path = PathBuf::from(raw);
        if !is_executable_file(&path) {
            return Ok(None);
        }
        return Ok(Some(path));
    }
    if let Ok(current) = std::env::current_exe()
        && let Some(parent) = current.parent()
    {
        let candidates: &[&str] = if cfg!(windows) {
            &["vpm.exe", "vpm.cmd", "vpm"]
        } else {
            &["vpm"]
        };
        for name in candidates {
            let candidate = parent.join(name);
            if is_executable_file(&candidate) {
                return Ok(Some(candidate));
            }
        }
    }
    Ok(Some(PathBuf::from("vpm")))
}

/// Spawns `vpm` for an already planned delegation and captures its result.
pub(crate) fn delegate_to_vpm(plan: VpmDelegationPlan) -> Outcome<VpmDelegationResult> {
    let Some(executable) = resolve_vpm_executable()? else {
        return Err(missing_vpm_error(&plan));
    };
    let output = match Command::new(&executable)
        .args(&plan.args)
        .env(DELEGATION_CHAIN_ENV, &plan.next_chain)
        .output()
    {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(missing_vpm_error(&plan));
        }
        Err(err) => {
            return Err(CoreError::Installer(format!(
                "failed to execute vpm: {}",
                err.kind()
            )));
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(CoreError::Installer(format!(
            "vpm exited with status {}: {}",
            output.status.code().unwrap_or(1),
            ui::sanitize_terminal_text(stderr.trim())
        )));
    }
    let mut code = output.status.code().unwrap_or(0);
    let mut parsed_stdout = stdout.clone();
    let mut parsed_stderr = stderr.clone();
    let raw_json = if plan.json {
        match serde_json::from_str::<serde_json::Value>(stdout.trim()) {
            Ok(value) => {
                if let Some(field) = value.get("code").and_then(serde_json::Value::as_i64) {
                    code = field as i32;
                }
                if let Some(field) = value.get("stdout").and_then(serde_json::Value::as_str) {
                    parsed_stdout = field.to_owned();
                } else {
                    parsed_stdout = String::new();
                }
                if let Some(field) = value.get("stderr").and_then(serde_json::Value::as_str) {
                    parsed_stderr = field.to_owned();
                } else {
                    parsed_stderr = String::new();
                }
                Some(value)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    Ok(VpmDelegationResult {
        plan,
        code,
        stdout: parsed_stdout,
        stderr: parsed_stderr,
        raw_json,
    })
}

/// Prints a planned `vpm` delegation for `vget plan`.
fn print_vpm_delegation_plan(
    cli: &Cli,
    scope: InstallScope,
    pkg_id: &PackageId,
    ospm: &OspmTarget,
    op: ProviderOp,
) -> Outcome<()> {
    if cli.root.is_some() {
        return Err(CoreError::Installer(format!(
            "cannot delegate OS package manager {}:{} to vpm with --root: it would modify the host OS",
            ospm.provider, ospm.package
        )));
    }
    let plan = plan_vpm_delegation(
        pkg_id,
        ospm.provider.as_str(),
        &ospm.package,
        ospm.version.as_deref(),
        op,
        scope,
        cli.dry_run,
        cli.json,
    )?;
    if cli.json {
        let value = serde_json::json!({
            "id": pkg_id.as_str(),
            "version": ospm.version,
            "delegated_to": "vpm",
            "provider": plan.provider,
            "package": plan.package,
            "scope": plan.scope.as_str(),
            "operation": provider_op_verb(op),
            "command": { "program": "vpm", "args": plan.args },
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| CoreError::Manifest(e.to_string()))?
        );
    } else {
        println!(
            "plan: delegate {} to vpm: vpm {}",
            ui::sanitize_terminal_text(pkg_id.as_str()),
            plan.args
                .iter()
                .map(|arg| ui::sanitize_terminal_text(arg))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn guard_ospm_install(
    cli: &Cli,
    scope: InstallScope,
    target: &TargetTriple,
    _pkg_id: &PackageId,
    ospm: &OspmTarget,
    interactive: bool,
) -> Outcome<()> {
    if cli.root.is_some() {
        return Err(CoreError::Installer(format!(
            "cannot delegate OS package manager {}:{} to vpm with --root: it would modify the host OS",
            ospm.provider, ospm.package
        )));
    }
    if target.os != TargetOs::current() && !cli.dry_run {
        return Err(CoreError::Installer(format!(
            "refusing cross-OS delegation to OS package manager {}:{} for target {} on host {}",
            ospm.provider,
            ospm.package,
            target.os,
            TargetOs::current()
        )));
    }
    if !cli.dry_run && !cli.yes {
        if cli.json || !(io::stdin().is_terminal() || interactive) {
            return Err(CoreError::Installer(format!(
                "delegating OS package manager {}:{} to vpm requires approval; pass `--yes` or `--interactive`",
                ospm.provider, ospm.package
            )));
        }
        let prompt = format!(
            "Allow vpm to install {}:{} in {} scope? [y/N]: ",
            ospm.provider, ospm.package, scope
        );
        eprint!("{}", ui::sanitize_terminal_text(&prompt));
        io::stderr().flush()?;
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(CoreError::Installer(
                "delegation to vpm declined by user".to_owned(),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_ospm_install(
    cli: &Cli,
    scope: InstallScope,
    target: &TargetTriple,
    pkg_id: &PackageId,
    ospm: &OspmTarget,
    interactive: bool,
    collect_json: bool,
    json_results: &mut Vec<serde_json::Value>,
) -> Outcome<()> {
    guard_ospm_install(cli, scope, target, pkg_id, ospm, interactive)?;
    complete_ospm_install(cli, scope, pkg_id, ospm, collect_json, json_results)
}

fn complete_ospm_install(
    cli: &Cli,
    scope: InstallScope,
    pkg_id: &PackageId,
    ospm: &OspmTarget,
    collect_json: bool,
    json_results: &mut Vec<serde_json::Value>,
) -> Outcome<()> {
    let plan = plan_vpm_delegation(
        pkg_id,
        ospm.provider.as_str(),
        &ospm.package,
        ospm.version.as_deref(),
        ProviderOp::Install,
        scope,
        cli.dry_run,
        cli.json,
    )?;
    let result = delegate_to_vpm(plan)?;
    if !matches!(result.code, 0 | 3010) {
        return Err(CoreError::Installer(format!(
            "vpm delegation exited with status {}: {}",
            result.code,
            ui::sanitize_terminal_text(result.stderr.trim())
        )));
    }
    if cli.json {
        let mut value = serde_json::json!({
            "delegated_to": "vpm",
            "id": pkg_id.as_str(),
            "provider": result.plan.provider,
            "package": result.plan.package,
            "version": result.plan.exact_version,
            "scope": scope.as_str(),
            "dry_run": cli.dry_run,
            "code": result.code,
            "stdout": result.stdout,
            "stderr": result.stderr,
        });
        if let Some(raw) = &result.raw_json {
            value["vpm_output"] = raw.clone();
        }
        emit_json_result(collect_json, json_results, &value)?;
    } else {
        if !result.stderr.is_empty() {
            eprint!("{}", sanitize_multiline_terminal_text(&result.stderr));
            if !result.stderr.ends_with('\n') {
                eprintln!();
            }
        }
        if !result.stdout.is_empty() {
            print!("{}", sanitize_multiline_terminal_text(&result.stdout));
            if !result.stdout.ends_with('\n') {
                println!();
            }
        }
    }
    Ok(())
}

fn staging_dir(
    scope: InstallScope,
    project_root: Option<&Path>,
    sandbox_root: Option<&Path>,
    os: TargetOs,
) -> Outcome<tempfile::TempDir> {
    if scope != InstallScope::Project {
        return Ok(tempdir()?);
    }
    let roots = PlatformRoots::resolve_with_project(
        scope,
        os,
        &PlatformEnvBases::from_env(),
        &PackageId::new("vaelget/vget")?,
        sandbox_root,
        project_root,
    )?;
    let root = roots
        .get(SafeRoot::Tmp)
        .parent()
        .ok_or_else(|| CoreError::Installer("project temporary root has no parent".to_owned()))?;
    fs::create_dir_all(root)?;
    Ok(tempfile::Builder::new()
        .prefix("staging-")
        .tempdir_in(root)?)
}

struct WindowsUserPathCapture {
    bin_dir: PathBuf,
    before_absent: bool,
}

fn prepare_windows_user_path_notice(
    cli: &Cli,
    scope: InstallScope,
    target_os: TargetOs,
    bases: &PlatformEnvBases,
    project_root: Option<&Path>,
) -> Option<WindowsUserPathCapture> {
    if cli.json
        || cli.root.is_some()
        || cli.dry_run
        || scope != InstallScope::User
        || target_os != TargetOs::Windows
        || vaelget_installer::should_skip_modify_path(|key| std::env::var(key).ok())
    {
        return None;
    }
    let bin_dir =
        PlatformRoots::shims_dir_with_project(scope, target_os, bases, None, project_root).ok()?;
    let before_absent = matches!(
        vaelget_installer::windows_user_path_contains(&bin_dir),
        Ok(false)
    );
    Some(WindowsUserPathCapture {
        bin_dir,
        before_absent,
    })
}

fn report_windows_user_path_notice(capture: Option<WindowsUserPathCapture>, cli: &Cli) {
    let Some(capture) = capture else {
        return;
    };
    if !capture.before_absent {
        return;
    }
    let display = ui::sanitize_terminal_text(&capture.bin_dir.to_string_lossy());
    let print_added = |cli: &Cli| {
        let level = ui::stdout_color(cli.color);
        println!(
            "{} {display} to user PATH (open a new terminal to pick it up)",
            ui::paint(level, Role::Success, "added", true)
        );
    };
    if matches!(
        vaelget_installer::windows_user_path_contains(&capture.bin_dir),
        Ok(true)
    ) {
        print_added(cli);
    } else {
        match vaelget_installer::ensure_windows_user_path(&capture.bin_dir) {
            Ok(vaelget_installer::WindowsPathStatus::Added) => print_added(cli),
            Ok(_) => {}
            Err(error) => {
                let level = ui::stderr_color(cli.color);
                let message = ui::sanitize_terminal_text(&error.to_string());
                eprintln!(
                    "{}: could not add {display} to user PATH: {message}",
                    ui::paint(level, Role::Warning, "warning", true)
                );
            }
        }
    }
}

fn run(cli: Cli) -> Outcome<ExitCode> {
    if let Commands::SelfCommand { action } = &cli.command {
        return handle_self(&cli, action).map(|()| ExitCode::SUCCESS);
    }
    let scope: InstallScope = cli.scope.map(Into::into).unwrap_or_else(|| {
        if cli.project.is_some() {
            InstallScope::Project
        } else {
            InstallScope::User
        }
    });
    let project_root = if scope == InstallScope::Project
        || cli.project.is_some()
        || (cli.scope.is_none()
            && matches!(
                cli.command,
                Commands::Which { .. } | Commands::Exec { .. } | Commands::Env { .. }
            )) {
        Some(vaelget_config::discover_project_root(
            &std::env::current_dir()?,
            cli.project.as_deref(),
        )?)
    } else {
        None
    };
    let target = resolve_target(cli.os.as_deref(), cli.arch.as_deref(), cli.abi.as_deref())?;

    match &cli.command {
        Commands::Apply {
            status: Some(run_id),
            ..
        } => dsc::show_status(&cli, scope, project_root.as_deref(), run_id.as_deref())
            .map(|()| ExitCode::SUCCESS),
        Commands::Apply { .. } => dsc::handle_apply(&cli, scope, project_root.as_deref(), &target),
        _ => run_inner(cli, scope, project_root, target).map(|()| ExitCode::SUCCESS),
    }
}

fn run_inner(
    cli: Cli,
    scope: InstallScope,
    project_root: Option<PathBuf>,
    target: TargetTriple,
) -> Outcome<()> {
    match &cli.command {
        Commands::Apply { .. } => unreachable!("apply is handled by run"),
        Commands::Keygen { out, pub_out } => {
            let public_path = pub_out.clone().unwrap_or_else(|| {
                let mut name = out.as_os_str().to_os_string();
                name.push(".pub");
                PathBuf::from(name)
            });
            if *out == public_path {
                return Err(CoreError::Archive("key paths must differ".into()));
            }
            for path in [out, &public_path] {
                if fs::symlink_metadata(path).is_ok() && !cli.force {
                    return Err(CoreError::Archive(format!(
                        "{} exists; use --force",
                        path.display()
                    )));
                }
            }
            if cli.force && fs::symlink_metadata(out).is_ok() {
                fs::remove_file(out)?;
            }
            let key = SigningKeyPair::generate()?;
            key.write_private_key_file(out)?;
            let public = key.public_key();
            if let Some(parent) = public_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let text = format!("{}\n", public.to_encoded());
            if cli.force {
                let parent = public_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let mut temp = tempfile::NamedTempFile::new_in(parent)?;
                temp.write_all(text.as_bytes())?;
                temp.persist(&public_path).map_err(|e| e.error)?;
            } else {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&public_path)?
                    .write_all(text.as_bytes())?;
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({"key_id": public.key_id(), "public_key": public.to_encoded(), "private_key_path": out, "public_key_path": public_path})
                );
            } else {
                println!(
                    "generated key {}: {} and {}",
                    public.key_id(),
                    out.display(),
                    public_path.display()
                );
            }
            Ok(())
        }
        Commands::Sign {
            artifact,
            key,
            output,
        } => {
            let key = SigningKeyPair::read_private_key_file(key)?;
            let (path, envelope) =
                vaelget_vpkg::sign_artifact_file(artifact, &key, output.as_deref())?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({"artifact": artifact, "signature_path": path, "key_id": envelope.key_id, "sha256": envelope.sha256})
                );
            } else {
                println!(
                    "signed {} -> {} (key {}, sha256 {})",
                    artifact.display(),
                    path.display(),
                    envelope.key_id,
                    envelope.sha256
                );
            }
            Ok(())
        }
        Commands::VerifySig {
            artifact,
            sig,
            pubkey,
        } => {
            let mut keys = parse_public_keys(pubkey)?;
            if pubkey.is_empty() {
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                if is_package_artifact(artifact) {
                    let cfg = active_config(&cli, scope, project_root.as_deref())?;
                    let manifest = inspect_target_manifest(
                        &artifact.to_string_lossy(),
                        scope,
                        &target,
                        None,
                        false,
                        &cli.source_pubkeys,
                        &cfg,
                    )?
                    .ok_or_else(|| CoreError::Archive("manifest unavailable".into()))?;
                    keys.extend(cfg.trust.keys_for_package(manifest.package.id.as_str())?);
                } else {
                    for entry in cfg.trust.trusted_keys {
                        if entry.packages.is_empty() || entry.packages.iter().any(|p| p == "*") {
                            keys.push(VerifyingKey::parse(&entry.public_key)?);
                        }
                    }
                }
            }
            let key = vaelget_vpkg::verify_artifact_signature(artifact, sig.as_deref(), &keys)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({"artifact": artifact, "verified": true, "key_id": key.key_id(), "public_key": key.to_encoded()})
                );
            } else {
                println!(
                    "verified {} {} with key {}",
                    if is_package_artifact(artifact) {
                        "(package artifact)"
                    } else {
                        "(unscoped file)"
                    },
                    artifact.display(),
                    key.key_id()
                );
            }
            Ok(())
        }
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
                InitFormatArg::Js => "vpkg.js",
                InitFormatArg::Vjs => "vpkg.vjs",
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
            if matches!(
                format,
                InitFormatArg::Ts | InitFormatArg::Vts | InitFormatArg::Js | InitFormatArg::Vjs
            ) && !*no_types
            {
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
            out_dir,
            write,
            check,
            vars,
            section,
        } => handle_render(
            source.as_deref(),
            *format,
            output.as_deref(),
            out_dir.as_deref(),
            *write,
            *check,
            vars,
            cli.json,
            section.as_deref(),
            scope,
        ),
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
        Commands::Pack {
            source,
            output,
            out_dir,
            vars,
            sign_key,
        } => handle_pack(
            source,
            output.as_deref(),
            out_dir.as_deref(),
            vars,
            sign_key.as_deref(),
            cli.json,
        ),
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
                .unwrap_or_else(|| PathBuf::from(format!("{}-{version}.vpkg", pkg_id.file_slug())));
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
            if active_config(&cli, scope, project_root.as_deref())?
                .trust
                .require_signatures
            {
                return Err(CoreError::Installer(
                    "install-bin installs an unsigned raw binary and is forbidden when [trust].require_signatures = true; pack and sign a .vpkg instead".into(),
                ));
            }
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
                    format!("local/{}", sanitize_identity_segment(fname))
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
            let mut windows_path_capture = prepare_windows_user_path_notice(
                &cli,
                scope,
                target.os,
                &bases,
                project_root.as_deref(),
            );
            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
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
                let rep = install_binary_side_by_side_with_project(
                    &bin_spec,
                    &bases,
                    cli.root.as_deref(),
                    project_root.as_deref(),
                    &mut store,
                    &prep_opts,
                    !*no_activate,
                    cli.force,
                )?;
                let wrote_shared_bin = rep.version.active && !rep.version.bins.is_empty();
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep)
                            .map_err(|e| CoreError::Installer(e.to_string()))?
                    );
                } else {
                    let level = ui::stdout_color(cli.color);
                    let pkg_id = ui::sanitize_terminal_text(&rep.version.id.to_string());
                    let pkg_version = ui::sanitize_terminal_text(&rep.version.version.to_string());
                    let install_dir = ui::sanitize_terminal_text(&rep.version.install_dir);
                    println!(
                        "{} {} {} side-by-side at {} (active={})",
                        ui::paint(level, Role::Success, "installed", true),
                        ui::paint(level, Role::Brand, &pkg_id, true),
                        ui::paint(level, Role::Version, &pkg_version, false),
                        install_dir,
                        rep.version.active
                    );
                }
                if wrote_shared_bin {
                    report_windows_user_path_notice(windows_path_capture.take(), &cli);
                }
            } else {
                let rep = if scope == InstallScope::Project {
                    let staging = tempfile::tempdir()?;
                    let compiled =
                        vaelget_installer::prepare_binary(&bin_spec, staging.path(), &prep_opts)?;
                    let version_dir = PlatformRoots::version_dir_with_project(
                        scope,
                        target.os,
                        &bases,
                        &pkg_id,
                        version,
                        cli.root.as_deref(),
                        project_root.as_deref(),
                    )?;
                    let roots = PlatformRoots::resolve_versioned_with_project(
                        scope,
                        target.os,
                        &bases,
                        &pkg_id,
                        version,
                        cli.root.as_deref(),
                        project_root.as_deref(),
                    )?;
                    let mut opts = compiled.install_options(cli.force, cli.root.is_some());
                    opts.allow_identical_existing = true;
                    opts.shared_slot_dir = Some(version_dir);
                    opts.shared_slot_owner = Some(vaelget_installer::slot_owner_key(
                        scope,
                        project_root.as_deref(),
                    )?);
                    execute_compiled_install_with_metadata(
                        &compiled,
                        staging.path(),
                        &roots,
                        &mut store,
                        &opts,
                        &[],
                        true,
                    )?
                } else {
                    let roots = PlatformRoots::resolve_with_project(
                        scope,
                        target.os,
                        &bases,
                        &pkg_id,
                        cli.root.as_deref(),
                        project_root.as_deref(),
                    )?;
                    install_binary(
                        &bin_spec,
                        &roots,
                        &mut store,
                        &prep_opts,
                        cli.force,
                        cli.root.is_some(),
                    )?
                    .1
                };
                let wrote_shared_bin = windows_path_capture.as_ref().is_some_and(|capture| {
                    rep.artifacts.iter().any(|artifact| {
                        artifact.kind == "bin"
                            && Path::new(&artifact.path).parent() == Some(capture.bin_dir.as_path())
                    })
                });
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep)
                            .map_err(|e| CoreError::Installer(e.to_string()))?
                    );
                } else {
                    let level = ui::stdout_color(cli.color);
                    let pkg_id = ui::sanitize_terminal_text(&rep.package_id.to_string());
                    let pkg_version = ui::sanitize_terminal_text(&rep.version);
                    println!(
                        "{} {} {} ({} artifacts)",
                        ui::paint(level, Role::Success, "installed", true),
                        ui::paint(level, Role::Brand, &pkg_id, true),
                        ui::paint(level, Role::Version, &pkg_version, false),
                        rep.artifacts.len()
                    );
                }
                if wrote_shared_bin {
                    report_windows_user_path_notice(windows_path_capture.take(), &cli);
                }
            }
            Ok(())
        }
        Commands::Demands { target: tgt } => {
            let cfg = active_config(&cli, scope, project_root.as_deref())?;
            let feed = resolve_feed_optional(&cli, &cfg, None)?;
            let manifest = inspect_target_manifest(
                tgt,
                scope,
                &target,
                feed.as_ref(),
                cli.allow_file_urls,
                &cli.source_pubkeys,
                &cfg,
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
                print!(
                    "{}",
                    ui::render_demands_report(
                        &report,
                        &BTreeSet::new(),
                        ui::stdout_color(cli.color)
                    )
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
                let demands_report = info.manifest.demands_report(scope, &target);
                println!(
                    "{} {} ({:?})\narchive sha256: {}\ndemands: tmp={}, services={}, env={}, machine={}, folders={}, win_registry={}\nentries ({}):",
                    ui::sanitize_terminal_text(info.manifest.package.id.as_str()),
                    ui::sanitize_terminal_text(&info.manifest.package.version),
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
                    println!("  {}", ui::sanitize_terminal_text(e));
                }
                print!(
                    "{}",
                    ui::render_demands_report(
                        &demands_report,
                        &BTreeSet::new(),
                        ui::stdout_color(cli.color)
                    )
                );
            }
            Ok(())
        }
        Commands::Validate { manifest, section } => {
            handle_validate(manifest, cli.json, scope, section.as_deref())
        }
        Commands::Plan {
            target: tgt,
            provider,
            verify_sig,
            pubkey,
        } => {
            let meta_pref = effective_meta_preference(provider.as_deref())?;
            let cfg = active_config(&cli, scope, project_root.as_deref())?;
            let feed = resolve_feed_optional(&cli, &cfg, None)?;
            let staging = staging_dir(
                scope,
                project_root.as_deref(),
                cli.root.as_deref(),
                target.os,
            )?;
            let verify = *verify_sig || !pubkey.is_empty() || cfg.trust.require_signatures;
            let mut input = prepare_input(
                tgt,
                &target,
                feed.as_ref(),
                cli.allow_file_urls,
                staging.path(),
                &cfg,
                verify,
                pubkey,
                &cli.source_pubkeys,
                &meta_pref,
            )?;
            input = expand_local_meta_input(
                input,
                &target,
                &meta_pref,
                feed.as_ref(),
                cli.allow_file_urls,
                staging.path(),
                &cfg,
                verify,
                pubkey,
                &cli.source_pubkeys,
                0,
            )?;
            if let PreparedInput::Ospm { id, ospm, .. } = &input {
                print_vpm_delegation_plan(&cli, scope, id, ospm, ProviderOp::Install)?;
                return Ok(());
            }
            let compiled = input.prepare(
                staging.path(),
                &PrepareOptions {
                    scope,
                    target: target.clone(),
                    allow_file_urls: cli.allow_file_urls,
                    allowed_external_hosts: cfg.network.allowed_external_hosts.clone(),
                    ..PrepareOptions::default()
                },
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
                    ui::sanitize_terminal_text(&compiled.plan.package_id.to_string()),
                    ui::sanitize_terminal_text(&compiled.plan.version),
                    ui::sanitize_terminal_text(&compiled.plan.target.to_string()),
                    compiled.plan.actions.len(),
                    scope.display_label(),
                );
                for (i, act) in compiled.plan.actions.iter().enumerate() {
                    println!(
                        "  {}. {}",
                        i + 1,
                        ui::sanitize_terminal_text(&format!("{act:?}"))
                    );
                }
                print!(
                    "{}",
                    ui::render_demands_report(
                        &demands_report,
                        &BTreeSet::new(),
                        ui::stdout_color(cli.color)
                    )
                );
            }
            Ok(())
        }
        Commands::Install {
            targets,
            provider,
            verify_sig,
            pubkey,
            side_by_side,
            no_deps,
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
            pin,
        } => {
            if cli.root.is_none() && target.os != TargetOs::current() && !cli.dry_run {
                return Err(CoreError::Installer(format!(
                    "refusing cross-OS install for {} on host {} without `--root <sandbox>`",
                    target.os,
                    TargetOs::current()
                )));
            }
            let meta_pref = effective_meta_preference(provider.as_deref())?;
            let bases = PlatformEnvBases::from_env();
            let cfg_path = match &cli.config {
                Some(p) => p.clone(),
                None => PlatformRoots::vaelget_config_path_with_project(
                    scope,
                    TargetOs::current(),
                    &bases,
                    cli.root.as_deref(),
                    project_root.as_deref(),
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
            let active_feed = resolve_feed_optional(&cli, &cfg, None)?;

            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
            if !cli.dry_run
                && let Some(parent) = db_path.parent()
            {
                fs::create_dir_all(parent)?;
            }
            let mut store = if cli.dry_run && !db_path.is_file() {
                StateStore::open(":memory:")?
            } else {
                StateStore::open(&db_path)?
            };
            let targets = dedup_preserve_order(targets);
            let multi_target = targets.len() > 1;
            let mut json_results: Vec<serde_json::Value> = Vec::new();
            let collect_json = cli.json && multi_target;
            let mut completed: Vec<String> = Vec::new();
            for (idx, tgt) in targets.iter().enumerate() {
                let mut run_one = || -> Outcome<()> {
                    let staging = staging_dir(
                        scope,
                        project_root.as_deref(),
                        cli.root.as_deref(),
                        target.os,
                    )?;
                    let installed: BTreeMap<PackageId, String> = store
                        .list_installed_packages(Some(scope))?
                        .into_iter()
                        .map(|p| Ok((PackageId::new(&p.id)?, p.version)))
                        .collect::<Outcome<_>>()?;
                    let verify = *verify_sig || !pubkey.is_empty() || cfg.trust.require_signatures;
                    let local = Path::new(tgt).is_file() || Path::new(tgt).is_dir();
                    let (target_ref, target_version) = split_package_ref(tgt);
                    let target_req = version_req_from_spec(target_version.as_deref())?;
                    let mut root_input =
                        if local || *no_deps || *side_by_side || active_feed.is_none() {
                            Some(prepare_input(
                                tgt,
                                &target,
                                active_feed.as_ref(),
                                cli.allow_file_urls,
                                staging.path(),
                                &cfg,
                                verify,
                                pubkey,
                                &cli.source_pubkeys,
                                &meta_pref,
                            )?)
                        } else {
                            None
                        };
                    if let Some(input) = root_input.take() {
                        let expanded = expand_local_meta_input(
                            input,
                            &target,
                            &meta_pref,
                            active_feed.as_ref(),
                            cli.allow_file_urls,
                            staging.path(),
                            &cfg,
                            verify,
                            pubkey,
                            &cli.source_pubkeys,
                            0,
                        )?;
                        root_input = Some(expanded);
                    }
                    if let Some(input) = root_input.take() {
                        if let PreparedInput::Ospm { id, ospm } = input {
                            return handle_ospm_install(
                                &cli,
                                scope,
                                &target,
                                &id,
                                &ospm,
                                *interactive,
                                collect_json,
                                &mut json_results,
                            );
                        }
                        root_input = Some(input);
                    }
                    let mut prepared_dependencies = Vec::new();
                    if !*no_deps && !*side_by_side {
                        let local_manifest_needs_feed = match &root_input {
                            Some(input) => {
                                let manifest = input.manifest()?;
                                manifest
                                    .active_dependencies(&target)
                                    .into_iter()
                                    .filter(|dep| !dep.optional)
                                    .any(|dep| {
                                        let req = semver::VersionReq::parse(
                                            dep.version_req.as_deref().unwrap_or("*"),
                                        );
                                        match (installed.get(&dep.id), req) {
                                            (Some(version), Ok(req)) => {
                                                !semver::Version::parse(version)
                                                    .is_ok_and(|v| req.matches(&v))
                                            }
                                            _ => true,
                                        }
                                    })
                            }
                            None => true,
                        };
                        let resolution = if local_manifest_needs_feed
                            && let Some(feed) = active_feed.as_ref()
                        {
                            let client = open_resolved_feed(feed, &cli.source_pubkeys, &cfg)?;
                            Some(if let Some(input) = &root_input {
                                client.resolve_manifest_dependencies_with_preference(
                                    &input.manifest()?,
                                    &target,
                                    &installed,
                                    &meta_pref,
                                )?
                            } else {
                                let root_id = client.resolve_ref(&target_ref)?;
                                client.resolve_dependency_graph_with_preference(
                                    &root_id,
                                    target_req.as_deref(),
                                    &target,
                                    &installed,
                                    &meta_pref,
                                )?
                            })
                        } else if !local_manifest_needs_feed {
                            None
                        } else {
                            let manifest = root_input.as_ref().expect("local input").manifest()?;
                            for dep in manifest
                                .active_dependencies(&target)
                                .into_iter()
                                .filter(|dep| !dep.optional)
                            {
                                let req = semver::VersionReq::parse(
                                    dep.version_req.as_deref().unwrap_or("*"),
                                )
                                .map_err(|e| CoreError::Manifest(e.to_string()))?;
                                if !installed
                                    .get(&dep.id)
                                    .and_then(|v| semver::Version::parse(v).ok())
                                    .is_some_and(|v| req.matches(&v))
                                {
                                    return Err(CoreError::Installer(format!(
                                        "required dependency {} is not satisfied; select a feed with --source to install dependencies",
                                        dep.id
                                    )));
                                }
                            }
                            None
                        };
                        if let Some(resolution) = resolution {
                            let reg = active_feed
                                .as_ref()
                                .map(|feed| feed.location.as_str())
                                .expect("resolution requires feed");
                            for node in resolution.install_order {
                                if !node.is_root && node.already_installed_version.is_some() {
                                    continue;
                                }
                                let dep_staging = staging_dir(
                                    scope,
                                    project_root.as_deref(),
                                    cli.root.as_deref(),
                                    target.os,
                                )?;
                                if let ResolvedArtifact::Ospm { id, ospm, .. } = &node.artifact {
                                    if !node.is_root {
                                        return Err(CoreError::Registry(format!(
                                            "dependency {id} resolves to OS package manager {}:{}; OSPM delegation is only supported for root metapackages",
                                            ospm.provider, ospm.package
                                        )));
                                    }
                                    root_input = Some(PreparedInput::Ospm {
                                        id: id.clone(),
                                        ospm: ospm.clone(),
                                    });
                                    continue;
                                }
                                let input = prepare_registry_artifact(
                                    node.artifact,
                                    &node.id,
                                    reg,
                                    cli.allow_file_urls,
                                    dep_staging.path(),
                                    &cfg,
                                    verify,
                                    pubkey,
                                )?;
                                let manifest = input.manifest()?;
                                let meta_root = node.is_root
                                    && node.manifest.as_ref().is_some_and(|expected| {
                                        expected.package.kind == PackageKind::Meta
                                    });
                                if !meta_root
                                    && (manifest.package.id != node.id
                                        || manifest.package.version != node.version
                                        || node
                                            .manifest
                                            .as_ref()
                                            .is_some_and(|expected| expected != &manifest))
                                {
                                    return Err(CoreError::Registry(
                                    "resolved manifest does not match embedded archive manifest"
                                        .into(),
                                ));
                                }
                                if node.is_root {
                                    root_input = Some(input);
                                    continue;
                                }
                                let was_explicit = installed.contains_key(&node.id)
                                    && store.is_package_explicit(&node.id, scope)?;
                                prep_opts.accepted_script_modules = evaluate_and_confirm_demands(
                                    &manifest,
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
                                    cli.color,
                                )?;
                                let compiled = input.prepare(dep_staging.path(), &prep_opts)?;
                                prepared_dependencies.push((dep_staging, compiled, was_explicit));
                            }
                        }
                    }
                    if let Some(input) = root_input.take() {
                        if let PreparedInput::Ospm { id, ospm } = input {
                            guard_ospm_install(&cli, scope, &target, &id, &ospm, *interactive)?;
                            if !cli.dry_run {
                                install_prepared_dependencies(
                                    &cli,
                                    scope,
                                    &target,
                                    &bases,
                                    &cfg,
                                    project_root.as_deref(),
                                    &mut store,
                                    prepared_dependencies,
                                )?;
                            }
                            return complete_ospm_install(
                                &cli,
                                scope,
                                &id,
                                &ospm,
                                collect_json,
                                &mut json_results,
                            );
                        }
                        root_input = Some(input);
                    }
                    let input = root_input.ok_or_else(|| {
                        CoreError::Registry("dependency resolution omitted root package".into())
                    })?;
                    let manifest = input.manifest()?;
                    prep_opts.accepted_script_modules = evaluate_and_confirm_demands(
                        &manifest,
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
                        cli.color,
                    )?;
                    let compiled = input.prepare(staging.path(), &prep_opts)?;

                    if cli.dry_run {
                        if cli.json {
                            emit_json_result(collect_json, &mut json_results, &compiled.plan)?;
                        } else {
                            println!(
                                "[dry-run] would install {} {} ({} actions, scope={})",
                                ui::sanitize_terminal_text(&compiled.plan.package_id.to_string()),
                                ui::sanitize_terminal_text(&compiled.plan.version),
                                compiled.plan.actions.len(),
                                scope.display_label(),
                            );
                            let demands_report = compiled.manifest.demands_report(scope, &target);
                            print!(
                                "{}",
                                ui::render_demands_report(
                                    &demands_report,
                                    &BTreeSet::new(),
                                    ui::stdout_color(cli.color)
                                )
                            );
                        }
                        return Ok(());
                    }

                    let mut windows_path_capture = prepare_windows_user_path_notice(
                        &cli,
                        scope,
                        target.os,
                        &bases,
                        project_root.as_deref(),
                    );

                    install_prepared_dependencies(
                        &cli,
                        scope,
                        &target,
                        &bases,
                        &cfg,
                        project_root.as_deref(),
                        &mut store,
                        prepared_dependencies,
                    )?;
                    if *side_by_side {
                        let sbs = commit_compiled_side_by_side_with_project(
                            compiled,
                            staging.path(),
                            &bases,
                            cli.root.as_deref(),
                            project_root.as_deref(),
                            &mut store,
                            !*no_activate,
                            cli.force,
                        )?;
                        if cli.json {
                            emit_json_result(collect_json, &mut json_results, &sbs)?;
                        } else {
                            let level = ui::stdout_color(cli.color);
                            let pkg_id = ui::sanitize_terminal_text(&sbs.version.id.to_string());
                            let pkg_version =
                                ui::sanitize_terminal_text(&sbs.version.version.to_string());
                            let install_dir = ui::sanitize_terminal_text(&sbs.version.install_dir);
                            println!(
                                "{} {} {} side-by-side at {} (active={})",
                                ui::paint(level, Role::Success, "installed", true),
                                ui::paint(level, Role::Brand, &pkg_id, true),
                                ui::paint(level, Role::Version, &pkg_version, false),
                                install_dir,
                                sbs.version.active
                            );
                        }
                        let wrote_shared_bin = sbs.version.active && !sbs.version.bins.is_empty();
                        if wrote_shared_bin {
                            report_windows_user_path_notice(windows_path_capture.take(), &cli);
                        }
                    } else {
                        let roots = if scope == InstallScope::Project {
                            PlatformRoots::resolve_versioned_with_project(
                                scope,
                                target.os,
                                &bases,
                                &compiled.plan.package_id,
                                &compiled.plan.version,
                                cli.root.as_deref(),
                                project_root.as_deref(),
                            )?
                        } else {
                            PlatformRoots::resolve_with_project(
                                scope,
                                target.os,
                                &bases,
                                &compiled.plan.package_id,
                                cli.root.as_deref(),
                                project_root.as_deref(),
                            )?
                        };
                        let mut install_opts = compiled.install_options_with_features(
                            cli.force,
                            cli.root.is_some(),
                            cfg.features.clone(),
                        );
                        if scope == InstallScope::Project {
                            install_opts.allow_identical_existing = true;
                            install_opts.shared_slot_dir =
                                Some(PlatformRoots::version_dir_with_project(
                                    scope,
                                    target.os,
                                    &bases,
                                    &compiled.plan.package_id,
                                    &compiled.plan.version,
                                    cli.root.as_deref(),
                                    project_root.as_deref(),
                                )?);
                            install_opts.shared_slot_owner = Some(
                                vaelget_installer::slot_owner_key(scope, project_root.as_deref())?,
                            );
                        }
                        let deps =
                            install_dependencies(&store, &compiled.manifest, scope, &target)?;
                        let report = execute_compiled_install_with_metadata(
                            &compiled,
                            staging.path(),
                            &roots,
                            &mut store,
                            &install_opts,
                            &deps,
                            true,
                        )?;
                        if *pin {
                            store.set_package_pinned(&compiled.plan.package_id, scope, true)?;
                        }
                        if cli.json {
                            emit_json_result(collect_json, &mut json_results, &report)?;
                        } else {
                            let level = ui::stdout_color(cli.color);
                            let pkg_id = ui::sanitize_terminal_text(&report.package_id.to_string());
                            let pkg_version = ui::sanitize_terminal_text(&report.version);
                            println!(
                                "{} {} {} ({} artifacts)",
                                ui::paint(level, Role::Success, "installed", true),
                                ui::paint(level, Role::Brand, &pkg_id, true),
                                ui::paint(level, Role::Version, &pkg_version, false),
                                report.artifacts.len()
                            );
                        }
                        let wrote_shared_bin =
                            windows_path_capture.as_ref().is_some_and(|capture| {
                                report.artifacts.iter().any(|artifact| {
                                    artifact.kind == "bin"
                                        && Path::new(&artifact.path).parent()
                                            == Some(capture.bin_dir.as_path())
                                })
                            });
                        if wrote_shared_bin {
                            report_windows_user_path_notice(windows_path_capture.take(), &cli);
                        }
                    }
                    Ok(())
                };
                match run_one() {
                    Ok(()) => completed.push(tgt.clone()),
                    Err(err) => {
                        if multi_target {
                            return Err(batch_failure(&completed, tgt, &targets[idx + 1..], err));
                        }
                        return Err(err);
                    }
                }
            } // for tgt in targets
            if collect_json {
                print_collected_json(&json_results)?;
            }
            Ok(())
        }
        Commands::Config { action } => {
            let bases = PlatformEnvBases::from_env();
            let cfg_path = match &cli.config {
                Some(p) => p.clone(),
                None => PlatformRoots::vaelget_config_path_with_project(
                    scope,
                    TargetOs::current(),
                    &bases,
                    cli.root.as_deref(),
                    project_root.as_deref(),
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
                Some(v) => (spec.clone(), v.clone()),
                None => {
                    let (base, ver) = split_package_ref(spec);
                    let ver = ver.ok_or_else(|| {
                        CoreError::InvalidIdentity(
                            "pass `<id>@<version>` or `vget use <id> <version>`",
                        )
                    })?;
                    (base, ver)
                }
            };
            validate_filename(&ver)?;
            let bases = PlatformEnvBases::from_env();
            let mut windows_path_capture = prepare_windows_user_path_notice(
                &cli,
                scope,
                target.os,
                &bases,
                project_root.as_deref(),
            );
            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
            let mut store = StateStore::open(&db_path)?;
            let cfg = active_config(&cli, scope, project_root.as_deref())?;
            let id = resolve_local_package_id(&cli, &cfg, &store, scope, &id_str)?;
            let active = activate_version_with_project(
                &id,
                &ver,
                scope,
                target.os,
                &bases,
                cli.root.as_deref(),
                project_root.as_deref(),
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
            if windows_path_capture.is_some() && !active.bins.is_empty() {
                report_windows_user_path_notice(windows_path_capture.take(), &cli);
            }
            Ok(())
        }
        Commands::Versions { package_id } => {
            let bases = PlatformEnvBases::from_env();
            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
            let filter_id = match package_id.as_deref() {
                Some(spec) => {
                    let store = if db_path.is_file() {
                        StateStore::open(&db_path)?
                    } else {
                        StateStore::open(":memory:")?
                    };
                    let cfg = active_config(&cli, scope, project_root.as_deref())?;
                    Some(resolve_local_package_id(&cli, &cfg, &store, scope, spec)?)
                }
                None => None,
            };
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
            package_ids,
            version,
            all_versions,
            cascade,
            deny_scripts,
            accept_script_modules,
        } => {
            let bases = PlatformEnvBases::from_env();
            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
            let mut store = StateStore::open(&db_path)?;
            let cfg = active_config(&cli, scope, project_root.as_deref())?;
            // Resolve every operand first, then deduplicate by canonical PackageId
            // preserving first-seen order before validation and execution. This
            // keeps alias + scoped duplicates such as `tool acme/tool` to one target.
            let mut resolved_ids: Vec<(String, PackageId)> = Vec::with_capacity(package_ids.len());
            let mut seen_ids: BTreeSet<PackageId> = BTreeSet::new();
            for package_id in package_ids {
                if package_id.contains('@') {
                    return Err(CoreError::Installer(format!(
                        "uninstall does not accept inline `@version` in `{package_id}`; pass `--version <VER>` or `--all-versions`"
                    )));
                }
                let id = resolve_local_package_id(&cli, &cfg, &store, scope, package_id)?;
                if seen_ids.insert(id.clone()) {
                    resolved_ids.push((package_id.clone(), id));
                }
            }
            if version.is_some() && resolved_ids.len() > 1 {
                return Err(CoreError::Installer(
                    "--version may only be used when uninstalling a single package".into(),
                ));
            }
            // Pre-validate target IDs, installed presence, and side-by-side
            // `--version` / `--all-versions` requirements for every target
            // before removing anything, so a missing/invalid later target
            // cannot leave earlier ones removed. Dependency-blocker and
            // uninstall-script checks run per target below (with fail-fast
            // `completed`/`failed`/`not attempted` reporting on stderr).
            for (_, id) in &resolved_ids {
                let id = id.clone();
                if *all_versions {
                    if store.list_versions(Some(&id), Some(scope))?.is_empty() {
                        return Err(CoreError::Installer(format!(
                            "no side-by-side versions installed for {id} ({scope})"
                        )));
                    }
                } else if let Some(ver) = version {
                    if store.get_version(&id, ver, scope)?.is_none() {
                        return Err(CoreError::Installer(format!(
                            "version {} {} ({}) is not installed",
                            id, ver, scope
                        )));
                    }
                } else if store.get_installed(&id, scope)?.is_none() {
                    let sbs = store.list_versions(Some(&id), Some(scope))?;
                    if !sbs.is_empty() {
                        let vers: Vec<&str> = sbs.iter().map(|v| v.version.as_str()).collect();
                        return Err(CoreError::Installer(format!(
                            "package {id} is installed side-by-side ([{}]); pass `--version <ver>` or `--all-versions`",
                            vers.join(", ")
                        )));
                    }
                    return Err(CoreError::Installer(format!(
                        "package {} ({}) is not installed",
                        id, scope
                    )));
                }
            }
            let multi_target = resolved_ids.len() > 1;
            let mut json_results: Vec<serde_json::Value> = Vec::new();
            let collect_json = cli.json && multi_target;
            let mut completed: Vec<String> = Vec::new();
            let mut cascade_removed: BTreeSet<String> = BTreeSet::new();
            for (idx, (package_id, id)) in resolved_ids.iter().enumerate() {
                let id = id.clone();
                let mut run_one = || -> Outcome<()> {
                    // A previous `--cascade` target may already have removed
                    // this one; skip it cleanly instead of failing.
                    if *cascade && !cli.dry_run && cascade_removed.contains(id.as_str()) {
                        return Ok(());
                    }
                    if *all_versions {
                        let mut versions = store.list_versions(Some(&id), Some(scope))?;
                        if versions.is_empty() {
                            return Err(CoreError::Installer(format!(
                                "no side-by-side versions installed for {id} ({scope})"
                            )));
                        }
                        versions.sort_by(|a, b| {
                            a.active
                                .cmp(&b.active)
                                .then_with(|| a.version.cmp(&b.version))
                        });
                        if cli.dry_run {
                            let mut total_artifacts = 0usize;
                            let mut planned = Vec::with_capacity(versions.len());
                            for entry in &versions {
                                let count = store
                                    .get_version_artifacts(&id, &entry.version, scope)?
                                    .len();
                                total_artifacts += count;
                                planned.push(serde_json::json!({
                                    "version": entry.version,
                                    "active": entry.active,
                                    "planned_artifacts": count,
                                }));
                            }
                            if cli.json {
                                emit_json_result(
                                    collect_json,
                                    &mut json_results,
                                    &serde_json::json!({
                                        "dry_run": true,
                                        "package_id": id.as_str(),
                                        "versions": planned,
                                        "planned_artifacts": total_artifacts,
                                    }),
                                )?;
                            } else {
                                let labels: Vec<&str> =
                                    versions.iter().map(|v| v.version.as_str()).collect();
                                println!(
                                    "[dry-run] would uninstall {} versions [{}] ({total_artifacts} artifacts)",
                                    id,
                                    labels.join(", ")
                                );
                            }
                            return Ok(());
                        }
                        let mut removed = 0usize;
                        for entry in &versions {
                            removed += uninstall_version_with_project(
                                &id,
                                &entry.version,
                                scope,
                                target.os,
                                &bases,
                                cli.root.as_deref(),
                                project_root.as_deref(),
                                &mut store,
                            )?;
                        }
                        if cli.json {
                            emit_json_result(
                                collect_json,
                                &mut json_results,
                                &serde_json::json!({
                                    "package_id": id.as_str(),
                                    "removed_versions": versions.len(),
                                    "removed_artifacts": removed,
                                }),
                            )?;
                        } else {
                            let level = ui::stdout_color(cli.color);
                            let id_text = ui::sanitize_terminal_text(id.as_str());
                            println!(
                                "{} {} ({} versions, {removed} artifacts removed)",
                                ui::paint(level, Role::Success, "uninstalled", true),
                                ui::paint(level, Role::Brand, &id_text, true),
                                versions.len()
                            );
                        }
                        return Ok(());
                    }

                    if let Some(ver) = version {
                        if store.get_version(&id, ver, scope)?.is_none() {
                            return Err(CoreError::Installer(format!(
                                "version {} {} ({}) is not installed",
                                id, ver, scope
                            )));
                        }
                        if cli.dry_run {
                            let planned = store.get_version_artifacts(&id, ver, scope)?.len();
                            if cli.json {
                                emit_json_result(
                                    collect_json,
                                    &mut json_results,
                                    &serde_json::json!({
                                        "dry_run": true,
                                        "package_id": id.as_str(),
                                        "version": ver,
                                        "planned_artifacts": planned,
                                    }),
                                )?;
                            } else {
                                println!(
                                    "[dry-run] would uninstall {} {} ({planned} artifacts)",
                                    id, ver
                                );
                            }
                            return Ok(());
                        }
                        let removed = uninstall_version_with_project(
                            &id,
                            ver,
                            scope,
                            target.os,
                            &bases,
                            cli.root.as_deref(),
                            project_root.as_deref(),
                            &mut store,
                        )?;
                        if cli.json {
                            emit_json_result(
                                collect_json,
                                &mut json_results,
                                &serde_json::json!({ "package_id": id.as_str(), "version": version, "removed_artifacts": removed }),
                            )?;
                        } else {
                            let level = ui::stdout_color(cli.color);
                            let id_text = ui::sanitize_terminal_text(id.as_str());
                            let version_text = ui::sanitize_terminal_text(ver);
                            println!(
                                "{} {} {} ({removed} artifacts removed)",
                                ui::paint(level, Role::Success, "uninstalled", true),
                                ui::paint(level, Role::Brand, &id_text, true),
                                ui::paint(level, Role::Version, &version_text, false)
                            );
                        }
                        return Ok(());
                    }

                    if store.get_installed(&id, scope)?.is_none() {
                        let sbs = store.list_versions(Some(&id), Some(scope))?;
                        if !sbs.is_empty() {
                            let vers: Vec<&str> = sbs.iter().map(|v| v.version.as_str()).collect();
                            return Err(CoreError::Installer(format!(
                                "package {id} is installed side-by-side ([{}]); pass `--version <ver>` or `--all-versions`",
                                vers.join(", ")
                            )));
                        }
                        return Err(CoreError::Installer(format!(
                            "package {} ({}) is not installed",
                            id, scope
                        )));
                    }

                    let dependents = store.get_dependents(&id, scope)?;
                    if !dependents.is_empty() && !cli.force && !cascade {
                        return Err(CoreError::Installer(format!(
                            "cannot uninstall {id}: required by [{}]; pass --cascade to remove dependents or --force to override",
                            dependents
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        )));
                    }
                    let mut order = Vec::new();
                    if *cascade {
                        collect_dependents(
                            &store,
                            &id,
                            scope,
                            &mut BTreeSet::new(),
                            &mut BTreeSet::new(),
                            &mut order,
                        )?;
                    } else {
                        order.push(id.clone());
                    }
                    if *cascade && !cli.dry_run {
                        for package in &order {
                            cascade_removed.insert(package.as_str().to_owned());
                        }
                    }

                    if cli.dry_run {
                        let mut total = 0usize;
                        let mut planned = Vec::with_capacity(order.len());
                        for package in &order {
                            let count = store.get_artifacts(package, scope)?.len();
                            let has_script = store.get_uninstall_script(package, scope)?.is_some();
                            total += count;
                            planned.push(serde_json::json!({
                                "package_id": package.as_str(),
                                "planned_artifacts": count,
                                "uninstall_script": has_script,
                            }));
                        }
                        if cli.json {
                            emit_json_result(
                                collect_json,
                                &mut json_results,
                                &serde_json::json!({
                                    "dry_run": true,
                                    "package_id": id.as_str(),
                                    "packages": planned,
                                    "planned_artifacts": total,
                                }),
                            )?;
                        } else {
                            for package in &order {
                                let count = store.get_artifacts(package, scope)?.len();
                                let note = if store.get_uninstall_script(package, scope)?.is_some()
                                {
                                    ", has uninstall script"
                                } else {
                                    ""
                                };
                                println!(
                                    "[dry-run] would uninstall {package} ({count} artifacts{note})"
                                );
                            }
                        }
                        return Ok(());
                    }

                    let mut removed = 0;
                    for package in order {
                        let opts = uninstall_options(
                            &cli,
                            scope,
                            &target,
                            project_root.as_deref(),
                            &package,
                            &store,
                            &cfg,
                            *deny_scripts,
                            accept_script_modules,
                        )?;
                        removed +=
                            uninstall_package_with_options(&package, scope, &mut store, &opts)?;
                    }
                    if cli.json {
                        emit_json_result(
                            collect_json,
                            &mut json_results,
                            &serde_json::json!({ "package_id": id.as_str(), "version": version, "removed_artifacts": removed }),
                        )?;
                    } else {
                        let level = ui::stdout_color(cli.color);
                        let id_text = ui::sanitize_terminal_text(id.as_str());
                        println!(
                            "{} {} ({removed} artifacts removed)",
                            ui::paint(level, Role::Success, "uninstalled", true),
                            ui::paint(level, Role::Brand, &id_text, true)
                        );
                    }
                    Ok(())
                };
                match run_one() {
                    Ok(()) => completed.push(package_id.clone()),
                    Err(err) => {
                        if multi_target {
                            let remaining: Vec<String> = resolved_ids[idx + 1..]
                                .iter()
                                .map(|(raw, _)| raw.clone())
                                .collect();
                            return Err(batch_failure(&completed, package_id, &remaining, err));
                        }
                        return Err(err);
                    }
                }
            } // for (package_id, id) in resolved_ids
            if collect_json {
                print_collected_json(&json_results)?;
            }
            Ok(())
        }
        Commands::Autoremove {
            deny_scripts,
            accept_script_modules,
        } => {
            let bases = PlatformEnvBases::from_env();
            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
            if !db_path.is_file() {
                if cli.json {
                    println!("[]");
                } else {
                    println!("no orphaned packages");
                }
                return Ok(());
            }
            let mut store = StateStore::open(&db_path)?;
            let orphans = store.find_orphaned_packages(scope)?;
            if !cli.dry_run && !orphans.is_empty() {
                if !cli.yes {
                    if !io::stdin().is_terminal() {
                        return Err(CoreError::Installer(
                            "autoremove requires --yes in non-interactive mode".into(),
                        ));
                    }
                    eprint!(
                        "Remove {}? [y/N] ",
                        orphans
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    io::stderr().flush()?;
                    let mut answer = String::new();
                    io::stdin().read_line(&mut answer)?;
                    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                        return Err(CoreError::Installer("autoremove declined".into()));
                    }
                }
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                for id in &orphans {
                    let opts = uninstall_options(
                        &cli,
                        scope,
                        &target,
                        project_root.as_deref(),
                        id,
                        &store,
                        &cfg,
                        *deny_scripts,
                        accept_script_modules,
                    )?;
                    uninstall_package_with_options(id, scope, &mut store, &opts)?;
                }
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string(&orphans)
                        .map_err(|e| CoreError::Installer(e.to_string()))?
                );
            } else if orphans.is_empty() {
                println!("no orphaned packages");
            } else {
                for id in &orphans {
                    println!("{id}");
                }
            }
            Ok(())
        }
        Commands::Outdated { allow_major } => {
            handle_outdated(&cli, scope, project_root.as_deref(), &target, *allow_major)
        }
        Commands::Upgrade {
            package_id,
            all: _,
            allow_major,
            deny_scripts,
            accept_script_modules,
            verify_sig,
            pub_key,
            no_deps,
            ignore_pin,
        } => handle_upgrade(
            &cli,
            scope,
            project_root.as_deref(),
            &target,
            package_id.as_deref(),
            *allow_major,
            *deny_scripts,
            accept_script_modules,
            *verify_sig,
            pub_key.as_deref(),
            *no_deps,
            *ignore_pin,
        ),
        Commands::List { compact } => {
            let bases = PlatformEnvBases::from_env();
            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
            if !db_path.is_file() {
                if cli.json {
                    println!("[]");
                } else if !*compact {
                    println!("no installed packages");
                }
                return Ok(());
            }
            let store = StateStore::open(&db_path)?;
            let list = store.list_installed(Some(scope))?;
            if cli.json {
                let mut rows = Vec::with_capacity(list.len());
                for item in &list {
                    let id = PackageId::new(&item.id)?;
                    let pinned = store.is_package_pinned(&id, scope)?;
                    let mut value = serde_json::to_value(item)
                        .map_err(|e| CoreError::Installer(e.to_string()))?;
                    value["pinned"] = serde_json::Value::Bool(pinned);
                    rows.push(value);
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows)
                        .map_err(|e| CoreError::Installer(e.to_string()))?
                );
            } else if *compact {
                for item in &list {
                    let id = PackageId::new(&item.id)?;
                    let pinned = store.is_package_pinned(&id, scope)?;
                    println!(
                        "{}",
                        ui::render_compact_package_row(
                            &item.id,
                            &item.version,
                            &item.scope.to_string(),
                            pinned
                        )
                    );
                }
            } else if list.is_empty() {
                println!("no installed packages");
            } else {
                let level = ui::stdout_color(cli.color);
                for item in &list {
                    let id = PackageId::new(&item.id)?;
                    let pinned = store.is_package_pinned(&id, scope)?;
                    println!(
                        "{}",
                        ui::render_package_status_with_pin(
                            &item.id,
                            &item.version,
                            &item.scope.to_string(),
                            pinned,
                            level
                        )
                    );
                }
            }
            Ok(())
        }
        Commands::Pin { packages } => {
            handle_pin(&cli, scope, project_root.as_deref(), packages, true)
        }
        Commands::Unpin { packages } => {
            handle_pin(&cli, scope, project_root.as_deref(), packages, false)
        }
        Commands::Verify { package_id } => {
            let bases = PlatformEnvBases::from_env();
            let db_path =
                resolve_state_db_path(scope, &bases, cli.root.as_deref(), project_root.as_deref())?;
            let store = StateStore::open(&db_path)?;
            let cfg = active_config(&cli, scope, project_root.as_deref())?;
            let id = resolve_local_package_id(&cli, &cfg, &store, scope, package_id)?;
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
                    ui::sanitize_terminal_text(&report.package_id.to_string()),
                    report.checked_files
                );
            } else {
                println!(
                    "verification failed for {}: missing={}, mismatched={}",
                    ui::sanitize_terminal_text(&report.package_id.to_string()),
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
        Commands::Which { binary } | Commands::Exec { binary, .. } => {
            let bases = PlatformEnvBases::from_env();
            let (path, found_scope, bin_dirs, shims) = find_binary(
                binary,
                scope,
                cli.scope.is_some(),
                target.os,
                &bases,
                cli.root.as_deref(),
                project_root.as_deref(),
            )?;
            if let Commands::Exec { args, .. } = &cli.command {
                let store = if found_scope == InstallScope::Project {
                    let db_path = resolve_state_db_path(
                        found_scope,
                        &bases,
                        cli.root.as_deref(),
                        project_root.as_deref(),
                    )?;
                    if db_path.is_file() {
                        Some(StateStore::open(db_path)?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let resolved_env = resolve_scope_env(
                    found_scope,
                    store.as_ref().map(|s| s as &dyn InstallJournal),
                    target.os,
                    &bases,
                    cli.root.as_deref(),
                    project_root.as_deref(),
                )?;
                let base_env: BTreeMap<String, String> = std::env::vars().collect();
                let overrides = resolved_env.apply_to_env(&base_env, target.os);

                let current = std::env::var("PATH").unwrap_or_default();
                let stripped = vaelget_installer::strip_dir_from_path(&current, &shims);
                let mut prefix_paths = Vec::new();
                for entry in resolved_env.path_entries.into_iter().chain(bin_dirs) {
                    if !prefix_paths.contains(&entry) {
                        prefix_paths.push(entry);
                    }
                }
                let paths = prefix_paths
                    .into_iter()
                    .chain(std::env::split_paths(&stripped));
                let child_path = std::env::join_paths(paths)
                    .map_err(|e| CoreError::Installer(format!("invalid PATH: {e}")))?;
                let mut cmd = std::process::Command::new(&path);
                cmd.args(args).env("PATH", child_path);
                for (key, value) in overrides {
                    if !key.eq_ignore_ascii_case("PATH") {
                        cmd.env(key, value);
                    }
                }
                let status = cmd.status()?;
                if !status.success() {
                    std::process::exit(status.code().unwrap_or(1));
                }
            } else if cli.json {
                println!(
                    "{}",
                    serde_json::json!({"binary": binary, "path": path, "scope": found_scope.display_label()})
                );
            } else {
                println!("{}", path.display());
            }
            Ok(())
        }
        Commands::Env { shell } => {
            let bases = PlatformEnvBases::from_env();
            let roots = PlatformRoots::resolve_with_project(
                scope,
                target.os,
                &bases,
                &PackageId::new("vaelget/vget")?,
                cli.root.as_deref(),
                project_root.as_deref(),
            )?;
            let bin = roots.get(SafeRoot::Bin);
            let shims = PlatformRoots::shims_dir_with_project(
                scope,
                target.os,
                &bases,
                cli.root.as_deref(),
                project_root.as_deref(),
            )?;
            let store = if scope == InstallScope::Project {
                let db_path = resolve_state_db_path(
                    scope,
                    &bases,
                    cli.root.as_deref(),
                    project_root.as_deref(),
                )?;
                if db_path.is_file() {
                    Some(StateStore::open(db_path)?)
                } else {
                    None
                }
            } else {
                None
            };
            let resolved = resolve_scope_env(
                scope,
                store.as_ref().map(|s| s as &dyn InstallJournal),
                target.os,
                &bases,
                cli.root.as_deref(),
                project_root.as_deref(),
            )?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "scope": scope.display_label(),
                        "bin_dir": bin,
                        "shims_dir": shims,
                        "path_entries": resolved.path_entries,
                        "env": resolved.env,
                        "env_ops": resolved.env_ops,
                    })
                );
            } else {
                let shell = shell.unwrap_or(if target.os == TargetOs::Windows {
                    ShellArg::Powershell
                } else {
                    ShellArg::Bash
                });
                let sep = if target.os == TargetOs::Windows {
                    ";"
                } else {
                    ":"
                };
                for entry in resolved.path_entries.iter().rev() {
                    let raw = entry.to_string_lossy();
                    let quoted = quote_shell(shell, &raw);
                    match shell {
                        ShellArg::Bash | ShellArg::Zsh => {
                            println!("export PATH={quoted}:\"$PATH\"")
                        }
                        ShellArg::Fish => println!("fish_add_path --prepend {quoted}"),
                        ShellArg::Powershell => println!(
                            "$env:PATH = if ([string]::IsNullOrEmpty($env:PATH)) {{ {quoted} }} else {{ {quoted} + '{sep}' + $env:PATH }}"
                        ),
                        ShellArg::Nushell => println!("$env.PATH = ($env.PATH | prepend {quoted})"),
                    }
                }
                for op in &resolved.env_ops {
                    if matches!(op.op, EnvVarOp::PrependPath | EnvVarOp::AppendPath)
                        && op.value.trim().is_empty()
                    {
                        continue;
                    }
                    let key = &op.key;
                    let quoted = quote_shell(shell, &op.value);
                    match op.op {
                        EnvVarOp::Set => match shell {
                            ShellArg::Bash | ShellArg::Zsh => println!("export {key}={quoted}"),
                            ShellArg::Fish => println!("set -gx {key} {quoted}"),
                            ShellArg::Powershell => println!("$env:{key} = {quoted}"),
                            ShellArg::Nushell => println!("$env.{key} = {quoted}"),
                        },
                        EnvVarOp::Default => match shell {
                            ShellArg::Bash | ShellArg::Zsh => {
                                println!(
                                    "if [ -z \"${{{key}:-}}\" ]; then export {key}={quoted}; fi"
                                )
                            }
                            ShellArg::Fish => {
                                println!(
                                    "if not set -q {key}; or test -z \"${key}\"; set -gx {key} {quoted}; end"
                                )
                            }
                            ShellArg::Powershell => {
                                println!(
                                    "if ([string]::IsNullOrEmpty($env:{key})) {{ $env:{key} = {quoted} }}"
                                )
                            }
                            ShellArg::Nushell => {
                                println!(
                                    "if ($env.{key}? | default '' | is-empty) {{ $env.{key} = {quoted} }}"
                                )
                            }
                        },
                        EnvVarOp::PrependPath => match shell {
                            ShellArg::Bash | ShellArg::Zsh => {
                                println!("export {key}={quoted}\"${{{key}:+{sep}${{{key}}}}}\"")
                            }
                            ShellArg::Fish => {
                                println!(
                                    "if set -q {key}; and test -n \"${key}\"; set -gx {key} {quoted}'{sep}'\"${key}\"; else; set -gx {key} {quoted}; end"
                                )
                            }
                            ShellArg::Powershell => {
                                println!(
                                    "$env:{key} = if ([string]::IsNullOrEmpty($env:{key})) {{ {quoted} }} else {{ {quoted} + '{sep}' + $env:{key} }}"
                                )
                            }
                            ShellArg::Nushell => {
                                println!(
                                    "if ($env.{key}? | default '' | is-empty) {{ $env.{key} = {quoted} }} else {{ $env.{key} = ({quoted} + '{sep}' + $env.{key}) }}"
                                )
                            }
                        },
                        EnvVarOp::AppendPath => match shell {
                            ShellArg::Bash | ShellArg::Zsh => {
                                println!("export {key}=\"${{{key}:+${{{key}}}{sep}}}\"{quoted}")
                            }
                            ShellArg::Fish => {
                                println!(
                                    "if set -q {key}; and test -n \"${key}\"; set -gx {key} \"${key}\"'{sep}'{quoted}; else; set -gx {key} {quoted}; end"
                                )
                            }
                            ShellArg::Powershell => {
                                println!(
                                    "$env:{key} = if ([string]::IsNullOrEmpty($env:{key})) {{ {quoted} }} else {{ $env:{key} + '{sep}' + {quoted} }}"
                                )
                            }
                            ShellArg::Nushell => {
                                println!(
                                    "if ($env.{key}? | default '' | is-empty) {{ $env.{key} = {quoted} }} else {{ $env.{key} = ($env.{key} + '{sep}' + {quoted}) }}"
                                )
                            }
                        },
                    }
                }
            }
            Ok(())
        }
        Commands::Sources { action } => match action {
            SourcesCmd::Init {
                dir,
                name,
                base_url,
            } => {
                init_registry(dir, name, base_url.as_deref())?;
                println!("initialized source at {}", dir.display());
                Ok(())
            }
            SourcesCmd::Publish {
                dir,
                artifact,
                force,
                vars,
            } => handle_registry_publish(dir, artifact, cli.force || *force, vars, cli.json),
            SourcesCmd::Search { query, tags } => {
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                let client = open_selected_feed(&cli, &cfg, None)?;
                let parsed_tags: Vec<PackageTag> = tags
                    .iter()
                    .map(|tag| PackageTag::new(tag.clone()))
                    .collect::<Outcome<_>>()?;
                let hits = client.search_with_tags(query, &parsed_tags)?;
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
                            ui::sanitize_terminal_text(hit.id.as_str()),
                            ui::sanitize_terminal_text(&hit.latest_version),
                            hit.kind.as_str(),
                            ui::sanitize_terminal_text(&hit.description.unwrap_or_default())
                        );
                    }
                }
                Ok(())
            }
            SourcesCmd::Tags => {
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                let client = open_selected_feed(&cli, &cfg, None)?;
                let tags = client.tags()?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&tags)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else if tags.is_empty() {
                    println!("no tags");
                } else {
                    for entry in tags {
                        println!("{} ({})", entry.tag, entry.packages.len());
                    }
                }
                Ok(())
            }
            SourcesCmd::Aliases => {
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                let client = open_selected_feed(&cli, &cfg, None)?;
                let aliases = client.aliases()?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&aliases)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else if aliases.is_empty() {
                    println!("no approved aliases");
                } else {
                    for entry in aliases {
                        println!("{} -> {}", entry.alias, entry.id);
                    }
                }
                Ok(())
            }
            SourcesCmd::ApproveAlias {
                dir,
                alias,
                package_id,
                force,
            } => {
                let alias = PackageAlias::new(alias.clone())?;
                let package_id = PackageId::new(package_id.clone())?;
                let changed = approve_alias(dir, &alias, &package_id, *force)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "alias": alias.as_str(),
                            "package_id": package_id.as_str(),
                            "changed": changed,
                        }))
                        .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else if changed {
                    println!("approved alias {} -> {}", alias, package_id);
                } else {
                    println!("alias {} already approved for {}", alias, package_id);
                }
                Ok(())
            }
            SourcesCmd::RevokeAlias { dir, alias } => {
                let alias = PackageAlias::new(alias.clone())?;
                let changed = revoke_alias(dir, &alias)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "alias": alias.as_str(),
                            "revoked": changed,
                        }))
                        .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else if changed {
                    println!("revoked alias {}", alias);
                } else {
                    println!("alias {} was not approved", alias);
                }
                Ok(())
            }
            SourcesCmd::Show { package_id } => {
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                let client = open_selected_feed(&cli, &cfg, None)?;
                let (base, _) = split_package_ref(package_id);
                let id = client.resolve_ref(&base)?;
                let idx = client.show(&id)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&idx)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    println!(
                        "{} ({})",
                        ui::sanitize_terminal_text(idx.id.as_str()),
                        ui::sanitize_terminal_text(&idx.name)
                    );
                    for v in &idx.versions {
                        println!(
                            "  {} [{:?}] {}",
                            ui::sanitize_terminal_text(&v.version),
                            v.kind,
                            ui::sanitize_terminal_text(&v.sha256)
                        );
                    }
                }
                Ok(())
            }
            SourcesCmd::Resolve {
                package_id,
                version,
                provider,
            } => {
                let meta_pref = effective_meta_preference(provider.as_deref())?;
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                let client = open_selected_feed(&cli, &cfg, None)?;
                let (base, inline_version) = split_package_ref(package_id);
                let id = client.resolve_ref(&base)?;
                let version = version.as_deref().or(inline_version.as_deref());
                let resolved = client.resolve_with_preference(&id, version, &target, &meta_pref)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resolved)
                        .map_err(|e| CoreError::Registry(e.to_string()))?
                );
                Ok(())
            }
            SourcesCmd::Index {
                source,
                out,
                name,
                base_url,
                force,
                vars,
                sign_key,
                sign_packages,
                expires_in,
                aliases,
            } => {
                let var_map = parse_var_pairs(vars)?;
                let key_pair = sign_key
                    .as_deref()
                    .map(SigningKeyPair::read_private_key_file)
                    .transpose()?;
                let ttl = expires_in.as_deref().map(parse_duration_spec).transpose()?;
                let report = registry_index::index_directory_into_feed(
                    &registry_index::RegistryIndexOptions {
                        source,
                        out,
                        name,
                        base_url: base_url.as_deref(),
                        force: cli.force || *force,
                        vars: var_map,
                        sign_key: key_pair.as_ref(),
                        sign_packages: *sign_packages,
                        expires_in_secs: ttl,
                        aliases_file: aliases.as_deref(),
                    },
                )?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    println!(
                        "indexed {} package(s), {} unchanged, {} skipped -> {} (snapshot v{}, catalog {})",
                        report.indexed.len(),
                        report.unchanged.len(),
                        report.skipped.len(),
                        report.feed,
                        report.snapshot_version,
                        &report.catalog_sha256[..report.catalog_sha256.len().min(12)],
                    );
                    if !report.latest_updated.is_empty() {
                        println!(
                            "updated latest for {} package(s):",
                            report.latest_updated.len()
                        );
                        for update in &report.latest_updated {
                            println!("  {} -> {}", update.id, update.latest);
                        }
                    }
                    if report.aliases_updated {
                        println!("updated approved alias index in {}", report.feed);
                    }
                    if report.signed {
                        println!("signed feed.json -> {}/feed.json.sig", report.feed);
                    }
                }
                Ok(())
            }
            SourcesCmd::SetLatest {
                dir,
                package_id,
                version,
            } => {
                let pkg_id = PackageId::new(package_id)?;
                let changed = set_package_latest(dir, &pkg_id, version)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "package_id": pkg_id.as_str(),
                            "latest": version,
                            "changed": changed,
                        }))
                        .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else if changed {
                    println!("set latest {} = {}", pkg_id, version);
                } else {
                    println!("latest {} already {}", pkg_id, version);
                }
                Ok(())
            }
            SourcesCmd::Sign {
                dir,
                key,
                expires_in,
            } => {
                let kp = SigningKeyPair::read_private_key_file(key)?;
                let ttl = expires_in.as_deref().map(parse_duration_spec).transpose()?;
                let desc = sign_feed(dir, &kp, ttl)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&desc)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    println!(
                        "signed feed {} (snapshot v{}) with key {}",
                        desc.name,
                        desc.snapshot_version,
                        kp.public_key().key_id()
                    );
                }
                Ok(())
            }
            SourcesCmd::Verify {
                feed,
                pubkey,
                require_sig,
            } => {
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                let resolved_feed = resolve_active_feed(&cli, &cfg, feed.as_deref())?;
                let client = RegistryClient::open(&resolved_feed.location)?;
                let feed_name = client.feed_descriptor_optional()?.map(|f| f.name);
                let mut keys = cfg.trust.keys_for_feed(
                    &resolved_feed.location,
                    resolved_feed.name.as_deref().or(feed_name.as_deref()),
                )?;
                keys.extend(parse_public_keys(&resolved_feed.public_keys)?);
                keys.extend(parse_public_keys(&cli.source_pubkeys)?);
                keys.extend(parse_public_keys(pubkey)?);
                let must_sign = *require_sig || resolved_feed.require_signed || !keys.is_empty();
                let report = client.verify_feed(&keys, must_sign)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    println!(
                        "verified feed {} v{} (snapshot v{}, {} package(s), {} alias(es), {} tag(s), signature={})",
                        ui::sanitize_terminal_text(&report.name),
                        report.schema_version,
                        report.snapshot_version,
                        report.package_count,
                        report.alias_count,
                        report.tag_count,
                        if report.signature_verified {
                            ui::sanitize_terminal_text(
                                report.verified_key_id.as_deref().unwrap_or("verified"),
                            )
                        } else {
                            "unsigned".to_owned()
                        }
                    );
                }
                Ok(())
            }
            SourcesCmd::List => {
                let cfg = active_config(&cli, scope, project_root.as_deref())?;
                let resolved_default = cfg
                    .resolve_feed(None, allow_builtin_default(&cli))
                    .ok()
                    .flatten();
                let builtin_enabled = allow_builtin_default(&cli) && !cfg.disable_default_feed;
                let mut rows: Vec<serde_json::Value> = Vec::new();
                for feed in &cfg.feeds {
                    let is_default = resolved_default.as_ref().is_some_and(|resolved| {
                        !resolved.is_builtin_default
                            && resolved.name.as_deref() == Some(feed.name.as_str())
                    });
                    rows.push(serde_json::json!({
                        "name": feed.name,
                        "location": feed.location,
                        "default": is_default,
                        "builtin": false,
                        "require_signed": feed.require_signed,
                        "public_keys": feed.public_keys,
                    }));
                }
                if builtin_enabled {
                    let is_default = resolved_default
                        .as_ref()
                        .is_some_and(|resolved| resolved.is_builtin_default);
                    rows.push(serde_json::json!({
                        "name": OFFICIAL_DEFAULT_FEED_NAME,
                        "location": OFFICIAL_DEFAULT_FEED_URL,
                        "default": is_default,
                        "builtin": true,
                        "require_signed": true,
                        "public_keys": [OFFICIAL_DEFAULT_FEED_PUBKEY],
                    }));
                }
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rows)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    let level = ui::stdout_color(cli.color);
                    for row in &rows {
                        println!(
                            "{}",
                            ui::render_registry_row(
                                row["name"].as_str().unwrap_or_default(),
                                row["location"].as_str().unwrap_or_default(),
                                row["default"] == true,
                                level
                            )
                        );
                    }
                }
                Ok(())
            }
            SourcesCmd::Add {
                name,
                location,
                default,
                pubkeys,
                require_signed,
            } => {
                let cfg_path = active_config_path(&cli, scope, project_root.as_deref())?;
                let mut cfg = load_vaelget_config(&cfg_path)?;
                if cfg.feeds.iter().any(|feed| feed.name == *name) {
                    return Err(CoreError::Config {
                        code: "CONFIG_INVALID",
                        message: format!("duplicate feed name `{name}`"),
                    });
                }
                if *default {
                    for feed in &mut cfg.feeds {
                        feed.default = false;
                    }
                    cfg.default_feed = None;
                }
                cfg.feeds.push(FeedConfig {
                    name: name.clone(),
                    location: location.clone(),
                    default: *default,
                    require_signed: require_signed.then_some(true),
                    public_keys: pubkeys.clone(),
                });
                persist_config(&cfg_path, &cfg)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "name": name,
                            "location": location,
                            "default": default,
                            "config": cfg_path.to_string_lossy(),
                        }))
                        .map_err(|e| CoreError::Config {
                            code: "CONFIG_SERIALIZE",
                            message: e.to_string(),
                        })?
                    );
                } else {
                    println!(
                        "added feed {} -> {}{}",
                        ui::sanitize_terminal_text(name),
                        ui::sanitize_terminal_text(location),
                        if *default { " (default)" } else { "" }
                    );
                }
                Ok(())
            }
            SourcesCmd::Remove { name } => {
                let cfg_path = active_config_path(&cli, scope, project_root.as_deref())?;
                let mut cfg = load_vaelget_config(&cfg_path)?;
                let Some(pos) = cfg.feeds.iter().position(|feed| feed.name == *name) else {
                    return Err(CoreError::Config {
                        code: "CONFIG_INVALID",
                        message: format!("unknown feed `{name}`"),
                    });
                };
                cfg.feeds.remove(pos);
                if cfg.default_feed.as_deref() == Some(name.as_str()) {
                    cfg.default_feed = None;
                }
                persist_config(&cfg_path, &cfg)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "removed": name,
                            "config": cfg_path.to_string_lossy(),
                        }))
                        .map_err(|e| CoreError::Config {
                            code: "CONFIG_SERIALIZE",
                            message: e.to_string(),
                        })?
                    );
                } else {
                    println!("removed feed {}", ui::sanitize_terminal_text(name));
                }
                Ok(())
            }
            SourcesCmd::SetDefault { name } => {
                let cfg_path = active_config_path(&cli, scope, project_root.as_deref())?;
                let mut cfg = load_vaelget_config(&cfg_path)?;
                for feed in &mut cfg.feeds {
                    feed.default = false;
                }
                cfg.default_feed = Some(name.clone());
                persist_config(&cfg_path, &cfg)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "default_feed": name,
                            "config": cfg_path.to_string_lossy(),
                        }))
                        .map_err(|e| CoreError::Config {
                            code: "CONFIG_SERIALIZE",
                            message: e.to_string(),
                        })?
                    );
                } else {
                    println!("default feed set to {}", ui::sanitize_terminal_text(name));
                }
                Ok(())
            }
        },
        Commands::Shell { action } => handle_shell(&cli, &target, action),
        Commands::SelfCommand { .. } => unreachable!("self is handled by run"),
        Commands::Completion { shell } => {
            println!("{}", completion_text(*shell));
            Ok(())
        }
    }
}

fn resolve_shell_project_root(
    cli_project: Option<&Path>,
    path: Option<&Path>,
    cwd: &Path,
) -> Outcome<PathBuf> {
    if let Some(explicit) = path.or(cli_project) {
        let abs = std::path::absolute(explicit)?;
        if abs.is_file() {
            return Ok(abs
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_path_buf());
        }
        return Ok(abs);
    }
    if let Some(env_file) = vaelget_config::discover_vaelenv_file(cwd)
        && let Some(parent) = env_file.parent()
    {
        return Ok(parent.to_path_buf());
    }
    vaelget_config::discover_project_root(cwd, None)
}

fn handle_shell(cli: &Cli, target: &TargetTriple, action: &ShellCmd) -> Outcome<()> {
    match action {
        ShellCmd::Completion { shell } => {
            println!("{}", completion_text(*shell));
            Ok(())
        }
        ShellCmd::Hook { shell, shims } => {
            let shell = vaelget_env::ShellKind::parse(shell)?;
            let shims_dir = if *shims {
                let bases = PlatformEnvBases::from_env();
                let scope: InstallScope = cli.scope.map(Into::into).unwrap_or_else(|| {
                    if cli.project.is_some() {
                        InstallScope::Project
                    } else {
                        InstallScope::User
                    }
                });
                let project = match cli.project.as_deref() {
                    Some(path) => Some(vaelget_config::discover_project_root(
                        &std::env::current_dir()?,
                        Some(path),
                    )?),
                    None => None,
                };
                Some(PlatformRoots::shims_dir_with_project(
                    scope,
                    target.os,
                    &bases,
                    cli.root.as_deref(),
                    project.as_deref(),
                )?)
            } else {
                None
            };
            print!(
                "{}",
                vaelget_env::render_shell_hook("vget", "_vget", shell, shims_dir.as_deref())?
            );
            Ok(())
        }
        ShellCmd::Activate {
            shell,
            path,
            deactivate,
            hook: _,
        } => handle_shell_activate(cli, target, shell, path.as_deref(), *deactivate),
        ShellCmd::Deactivate { shell, path } => {
            handle_shell_activate(cli, target, shell, path.as_deref(), true)
        }
    }
}

fn handle_shell_activate(
    cli: &Cli,
    target: &TargetTriple,
    shell_raw: &str,
    path: Option<&Path>,
    deactivate: bool,
) -> Outcome<()> {
    let shell = vaelget_env::ShellKind::parse(shell_raw)?;
    let current_env: BTreeMap<String, String> = std::env::vars().collect();
    let resolved = if deactivate {
        None
    } else {
        let cwd = std::env::current_dir()?;
        let project_root = resolve_shell_project_root(cli.project.as_deref(), path, &cwd)?;
        let bases = PlatformEnvBases::from_env();
        let db_path = PlatformRoots::vaelget_state_db_path_with_project(
            InstallScope::Project,
            target.os,
            &bases,
            cli.root.as_deref(),
            Some(&project_root),
        )?;
        let anchor = match cli.root.as_deref() {
            Some(root) => root.to_path_buf(),
            None => PlatformRoots::vael_data_home(target.os, &bases, None)?,
        };
        vaelget_env::verify_no_symlinks_from_anchor(&anchor, &db_path)?;
        if db_path.is_file() {
            let store = StateStore::open_read_only(&db_path)?;
            Some(vaelget_env::resolve_project_env_with_env(
                &store,
                target.os,
                &bases,
                cli.root.as_deref(),
                Some(&project_root),
                &current_env,
            )?)
        } else {
            None
        }
    };
    let diff = vaelget_env::compute_shell_activation_diff(
        &current_env,
        resolved.as_ref(),
        target.os,
        &vaelget_env::HookStateVars::vget(),
        deactivate,
    )?;
    if shell == vaelget_env::ShellKind::Nushell && cli.json {
        print!("{}", diff.to_nushell_json(target.os)?);
    } else {
        print!("{}", diff.render(shell));
    }
    Ok(())
}

fn quote_shell(shell: ShellArg, value: &str) -> String {
    match shell {
        ShellArg::Bash | ShellArg::Zsh => format!("'{}'", value.replace('\'', "'\\''")),
        ShellArg::Fish => format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'")),
        ShellArg::Powershell => {
            let mut escaped = String::with_capacity(value.len() + 2);
            escaped.push('\'');
            for ch in value.chars() {
                if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
                    escaped.push(ch);
                }
                escaped.push(ch);
            }
            escaped.push('\'');
            escaped
        }
        ShellArg::Nushell => {
            serde_json::to_string(value).expect("string serialization cannot fail")
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn find_binary(
    binary: &str,
    scope: InstallScope,
    explicit_scope: bool,
    os: TargetOs,
    bases: &PlatformEnvBases,
    root: Option<&Path>,
    project: Option<&Path>,
) -> Outcome<(PathBuf, InstallScope, Vec<PathBuf>, PathBuf)> {
    validate_filename(binary)?;
    let scopes = if explicit_scope {
        vec![scope]
    } else {
        let mut scopes = Vec::new();
        if project.is_some() {
            scopes.push(InstallScope::Project);
        }
        scopes.extend([InstallScope::User, InstallScope::Global]);
        scopes
    };
    for candidate_scope in scopes {
        let roots = PlatformRoots::resolve_with_project(
            candidate_scope,
            os,
            bases,
            &PackageId::new("vaelget/vget")?,
            root,
            project,
        )?;
        let mut bin_dirs = Vec::new();
        if candidate_scope == InstallScope::Project {
            let db_path = resolve_state_db_path(candidate_scope, bases, root, project)?;
            if db_path.is_file() {
                let store = StateStore::open(&db_path)?;
                // Active side-by-side versions precede regular project installs,
                // matching `env`; inactive versions must never satisfy lookup.
                let mut installed = store
                    .list_versions(None, Some(candidate_scope))?
                    .into_iter()
                    .filter(|version| version.active)
                    .map(|pkg| (pkg.id, pkg.version))
                    .collect::<Vec<_>>();
                installed.extend(
                    store
                        .list_installed(Some(candidate_scope))?
                        .into_iter()
                        .map(|pkg| (pkg.id, pkg.version)),
                );
                for (package_id, version) in installed {
                    let id = PackageId::new(&package_id)?;
                    let versioned = PlatformRoots::resolve_versioned_with_project(
                        candidate_scope,
                        os,
                        bases,
                        &id,
                        &version,
                        root,
                        project,
                    )?;
                    let bin = versioned.get(SafeRoot::Bin).to_path_buf();
                    if !bin_dirs.contains(&bin) {
                        bin_dirs.push(bin);
                    }
                }
            }
        }
        if candidate_scope != InstallScope::Project || root.is_some() {
            let bin = roots.get(SafeRoot::Bin).to_path_buf();
            if !bin_dirs.contains(&bin) {
                bin_dirs.push(bin);
            }
        }
        // Project scope does not own shims; they belong to vaelhearth.
        let shims = if candidate_scope == InstallScope::Project {
            PathBuf::new()
        } else {
            PlatformRoots::shims_dir_with_project(candidate_scope, os, bases, root, project)?
        };
        let mut names = vec![binary.to_owned()];
        if os == TargetOs::Windows {
            let lower = binary.to_ascii_lowercase();
            if !(lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat")) {
                names.extend([
                    format!("{binary}.exe"),
                    format!("{binary}.cmd"),
                    format!("{binary}.bat"),
                ]);
            }
        }
        let mut search_dirs = Vec::new();
        if !shims.as_os_str().is_empty() {
            search_dirs.push(shims.as_path());
        }
        search_dirs.extend(bin_dirs.iter().map(PathBuf::as_path));
        for dir in search_dirs {
            for name in &names {
                let path = dir.join(name);
                if path.is_file() {
                    let path = if path.is_absolute() {
                        path
                    } else {
                        std::env::current_dir()?.join(path)
                    };
                    return Ok((path, candidate_scope, bin_dirs, shims.clone()));
                }
            }
        }
    }
    Err(CoreError::Installer(format!(
        "binary {binary:?} not found in selected scopes"
    )))
}

pub(crate) fn active_config_path(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
) -> Outcome<PathBuf> {
    match &cli.config {
        Some(path) => Ok(path.clone()),
        None => PlatformRoots::vaelget_config_path_with_project(
            scope,
            TargetOs::current(),
            &PlatformEnvBases::from_env(),
            cli.root.as_deref(),
            project,
        ),
    }
}

pub(crate) fn active_config(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
) -> Outcome<VaelgetConfig> {
    let path = active_config_path(cli, scope, project)?;
    load_vaelget_config(&path)
}

fn env_disables_default_feed() -> bool {
    std::env::var("VAELGET_DISABLE_DEFAULT_FEED")
        .ok()
        .is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

fn allow_builtin_default(cli: &Cli) -> bool {
    !cli.no_default_source && !env_disables_default_feed()
}

pub(crate) fn resolve_feed_optional(
    cli: &Cli,
    cfg: &VaelgetConfig,
    explicit: Option<&str>,
) -> Outcome<Option<ResolvedFeed>> {
    let spec = explicit.or(cli.registry.as_deref());
    cfg.resolve_feed(spec, allow_builtin_default(cli))
}

pub(crate) fn resolve_active_feed(
    cli: &Cli,
    cfg: &VaelgetConfig,
    explicit: Option<&str>,
) -> Outcome<ResolvedFeed> {
    resolve_feed_optional(cli, cfg, explicit)?.ok_or_else(|| {
        CoreError::Registry(
            "no package feed selected: pass --source <path|name|url> or configure a default source"
                .to_owned(),
        )
    })
}

pub(crate) fn open_resolved_feed(
    feed: &ResolvedFeed,
    cli_feed_pubkeys: &[String],
    cfg: &VaelgetConfig,
) -> Outcome<RegistryClient> {
    let client = RegistryClient::open(&feed.location)?;
    let mut trusted = cfg
        .trust
        .keys_for_feed(&feed.location, feed.name.as_deref())?;
    trusted.extend(parse_public_keys(&feed.public_keys)?);
    trusted.extend(parse_public_keys(cli_feed_pubkeys)?);
    let require_sig = feed.require_signed || !trusted.is_empty();
    client.verify_client_trust(&trusted, require_sig)?;
    Ok(client)
}

pub(crate) fn open_selected_feed(
    cli: &Cli,
    cfg: &VaelgetConfig,
    explicit: Option<&str>,
) -> Outcome<RegistryClient> {
    let feed = resolve_active_feed(cli, cfg, explicit)?;
    open_resolved_feed(&feed, &cli.source_pubkeys, cfg)
}

fn persist_config(path: &Path, cfg: &VaelgetConfig) -> Outcome<()> {
    cfg.validate()?;
    let raw = toml::to_string_pretty(cfg).map_err(|e| CoreError::Config {
        code: "CONFIG_SERIALIZE",
        message: e.to_string(),
    })?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(raw.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn split_package_ref(spec: &str) -> (String, Option<String>) {
    if let Some((base, version)) = spec.rsplit_once('@')
        && !base.is_empty()
        && !version.is_empty()
    {
        return (base.to_owned(), Some(version.to_owned()));
    }
    (spec.to_owned(), None)
}

fn version_req_from_spec(version: Option<&str>) -> Outcome<Option<String>> {
    let Some(version) = version else {
        return Ok(None);
    };
    let trimmed = version.trim();
    if trimmed.is_empty() || trimmed == "latest" || trimmed == "*" {
        return Ok(None);
    }
    if semver::Version::parse(trimmed).is_ok() {
        return Ok(Some(format!("={trimmed}")));
    }
    if semver::VersionReq::parse(trimmed).is_ok() {
        return Ok(Some(trimmed.to_owned()));
    }
    Err(CoreError::Manifest(format!(
        "invalid version requirement {version:?}"
    )))
}

fn installed_package_ids(store: &StateStore, scope: InstallScope) -> Outcome<BTreeSet<PackageId>> {
    let mut ids = BTreeSet::new();
    for package in store.list_installed(Some(scope))? {
        ids.insert(PackageId::new(&package.id)?);
    }
    for version in store.list_versions(None, Some(scope))? {
        ids.insert(PackageId::new(&version.id)?);
    }
    Ok(ids)
}

fn maybe_local_feed_client(cli: &Cli, cfg: &VaelgetConfig) -> Outcome<Option<RegistryClient>> {
    let configured = !cfg.feeds.is_empty()
        || cfg
            .default_feed
            .as_deref()
            .is_some_and(|name| name != OFFICIAL_DEFAULT_FEED_NAME);
    if cli.registry.is_none() && !configured {
        return Ok(None);
    }
    // Only consult the feed when it is explicitly selected or configured; never
    // force the built-in network feed merely to resolve a local-state name.
    let explicit = cli.registry.is_some();
    let spec = cli.registry.as_deref();
    let Some(feed) = cfg.resolve_feed(spec, allow_builtin_default(cli))? else {
        return Ok(None);
    };
    if feed.is_builtin_default && !explicit {
        return Ok(None);
    }
    open_resolved_feed(&feed, &cli.source_pubkeys, cfg).map(Some)
}

pub(crate) fn resolve_local_package_id(
    cli: &Cli,
    cfg: &VaelgetConfig,
    store: &StateStore,
    scope: InstallScope,
    spec: &str,
) -> Outcome<PackageId> {
    if spec.contains('@') {
        return Err(CoreError::Installer(format!(
            "inline `@version` is not supported for this command (`{spec}`); pass the package id without `@`"
        )));
    }
    let base = spec.to_owned();
    if base.contains('/') {
        return PackageId::new(base);
    }
    let alias = PackageAlias::new(base.clone())?;
    let installed = installed_package_ids(store, scope)?;
    let name_matches: Vec<PackageId> = installed
        .iter()
        .filter(|id| id.name() == alias.as_str())
        .cloned()
        .collect();
    if let Some(client) = maybe_local_feed_client(cli, cfg)?
        && let Some(target) = client.resolve_alias(&alias)?
    {
        if installed.contains(&target) {
            return Ok(target);
        }
        let hint = if name_matches.is_empty() {
            String::new()
        } else {
            format!(
                "; installed package(s) with that name: {} (pass the scoped `<scope>/<name>` explicitly to select one)",
                name_matches
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        return Err(CoreError::Installer(format!(
            "approved alias `{base}` resolves to `{target}` in the active feed, but `{target}` is not installed{hint}"
        )));
    }
    if name_matches.len() == 1 {
        return Ok(name_matches[0].clone());
    }
    match name_matches.len() {
        0 => Err(CoreError::Registry(format!(
            "package `{base}` is neither installed nor an approved alias in the active feed; use `<scope>/<name>`"
        ))),
        _ => Err(CoreError::Installer(format!(
            "multiple installed packages match `{base}`: {}; use a scoped `<scope>/<name>` id",
            name_matches
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn parse_public_keys(values: &[String]) -> Outcome<Vec<VerifyingKey>> {
    values
        .iter()
        .map(|value| {
            if value.starts_with("vaelget-ed25519:") {
                VerifyingKey::parse(value)
            } else {
                let path = Path::new(value);
                let meta = fs::symlink_metadata(path)?;
                if path.extension().is_none_or(|ext| ext != "pub")
                    || !meta.is_file()
                    || meta.file_type().is_symlink()
                    || meta.len() > 16384
                {
                    return Err(CoreError::Archive(
                        "public key must be a regular non-symlink .pub file".into(),
                    ));
                }
                VerifyingKey::parse(fs::read_to_string(path)?.trim())
            }
        })
        .collect()
}

fn is_package_artifact(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            ["vpkg", "toml", "yaml", "yml", "json"]
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e))
        })
}

#[allow(clippy::too_many_arguments)]
fn inspect_target_manifest(
    target_arg: &str,
    _scope: InstallScope,
    target: &TargetTriple,
    feed: Option<&ResolvedFeed>,
    _allow_file_urls: bool,
    feed_pubkeys: &[String],
    cfg: &VaelgetConfig,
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

    let feed = feed.ok_or_else(|| {
        CoreError::Registry(format!(
            "{target_arg:?} is not a local file and no package feed is selected"
        ))
    })?;
    let client = open_resolved_feed(feed, feed_pubkeys, cfg)?;
    let (base, version) = split_package_ref(target_arg);
    let pkg_id = client.resolve_ref(&base)?;
    let version_req = version_req_from_spec(version.as_deref())?;
    match client.resolve(&pkg_id, version_req.as_deref(), target)? {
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

/// Returns `true` when `canonical` is denied by policy. A legacy
/// `vael:env` deny entry maps to `vael:os/env` so it keeps denying after
/// the host-environment module rename. (Legacy `vael:env` in
/// `auto_accept_script_modules` is deliberately *not* mapped: it must
/// never silently grant, and config validation rejects it.)
fn script_module_denied_by_policy(deny: &[String], canonical: &str) -> bool {
    deny.iter().any(|d| {
        d == "*"
            || validate_script_module(canonical_legacy_policy_module(d)).ok() == Some(canonical)
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_and_confirm_demands(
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
    color: ColorMode,
) -> Outcome<BTreeSet<String>> {
    if scope == InstallScope::Project
        && (manifest.demands.machine
            || manifest.demands.services
            || manifest.demands.scheduled_tasks
            || !manifest.demands.kill_processes.is_empty()
            || !manifest.demands.win_registry.is_empty()
            || manifest.demands.desktop_shortcuts
            || manifest.demands.menu_entries
            || manifest.demands.file_extensions
            || !manifest.install.services.is_empty()
            || !manifest.install.scheduled_tasks.is_empty()
            || !manifest.install.kill_processes.is_empty()
            || !manifest.install.win_registry.is_empty()
            || !manifest.install.desktop_icons.is_empty()
            || !manifest.install.menu_entries.is_empty()
            || !manifest.install.file_extensions.is_empty())
    {
        return Err(CoreError::Installer(
            "project scope forbids host-wide services, tasks, registry, process and desktop integration".to_owned(),
        ));
    }
    let report = manifest.demands_report(scope, target);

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

    if policy
        .deny_script_modules
        .iter()
        .any(|d| is_legacy_vael_env_module(d))
    {
        warn_legacy_vael_env_once();
    }
    let demanded_privileged = privileged_script_modules(&manifest.demands.script_modules);
    for raw_mod in &manifest.demands.script_modules {
        let canonical = validate_script_module(raw_mod)?;
        if script_module_denied_by_policy(&policy.deny_script_modules, canonical) {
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
    let mut unaccepted_item_indices: BTreeSet<usize> = BTreeSet::new();
    for (index, item) in report.items.iter().enumerate() {
        if item.category == DemandCategory::ScriptModules {
            if !unaccepted_modules.is_empty() {
                unaccepted_item_indices.insert(index);
            }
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
        unaccepted_item_indices.insert(index);
        unaccepted_categories.push(format!("{}: {}", item.category.label(), item.summary));
    }

    if !dry_run && !json_mode {
        let stdout_level = ui::stdout_color(color);
        print!(
            "{}",
            ui::render_demands_report(&report, &unaccepted_item_indices, stdout_level)
        );
        if !unaccepted_modules.is_empty() {
            print!(
                "{}",
                ui::render_demands_warning(&unaccepted_modules, stdout_level)
            );
        }
    }

    if dry_run || (unaccepted_modules.is_empty() && unaccepted_categories.is_empty()) {
        return Ok(granted_modules);
    }

    let stdin = io::stdin();
    if stdin.is_terminal() || interactive {
        if json_mode {
            let stderr_level = ui::stderr_color(color);
            let msg = ui::render_approval_prompt(
                &unaccepted_modules,
                &unaccepted_categories,
                stderr_level,
            );
            eprint!("{msg}{}", ui::bold(stderr_level, ui::DEMAND_PROMPT));
            let _ = io::stderr().flush();
        } else {
            let stdout_level = ui::stdout_color(color);
            print!("\n{}", ui::bold(stdout_level, ui::DEMAND_PROMPT));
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

fn installed_manifest(
    store: &StateStore,
    id: &PackageId,
    version: &str,
    scope: InstallScope,
) -> Outcome<Option<VaelManifest>> {
    let Some(text) = store.get_installed_manifest(id, scope)? else {
        return Ok(None);
    };
    let manifest = VaelManifest::parse(&text.manifest_toml, ManifestFormat::Toml)?;
    if manifest.package.id != *id || manifest.package.version != version {
        return Err(CoreError::Registry(format!(
            "installed manifest identity mismatch for {id} {version}"
        )));
    }
    Ok(Some(manifest))
}

fn demand_changes(diff: &vaelget_manifest::DemandsDiff) -> Vec<String> {
    diff.added
        .iter()
        .map(|item| format!("NEW {}: {}", item.category.label(), item.summary))
        .chain(diff.escalated.iter().map(|item| {
            format!(
                "ESCALATED {}: {}",
                item.current.category.label(),
                item.current.summary
            )
        }))
        .collect()
}

fn approve_demand_changes(
    cli: &Cli,
    diff: &vaelget_manifest::DemandsDiff,
    manifest: &VaelManifest,
    modules: &[String],
    policy: &DemandsPolicy,
) -> Outcome<bool> {
    if cli.yes || !diff.requires_reapproval() {
        return Ok(cli.yes);
    }
    let stderr_level = ui::stderr_color(cli.color);
    for change in demand_changes(diff) {
        eprintln!("{}", ui::style_demand_change(&change, stderr_level));
    }
    let accepted = policy.auto_accept_all
        || diff
            .added
            .iter()
            .chain(diff.escalated.iter().map(|e| &e.current))
            .all(|item| {
                if item.category == DemandCategory::ScriptModules {
                    privileged_script_modules(&manifest.demands.script_modules)
                        .iter()
                        .all(|module| {
                            modules
                                .iter()
                                .chain(&policy.auto_accept_script_modules)
                                .any(|allowed| {
                                    allowed == "*"
                                        || validate_script_module(allowed).ok()
                                            == Some(module.as_str())
                                })
                        })
                } else {
                    policy
                        .auto_accept
                        .iter()
                        .any(|c| c == "*" || c == item.category.label())
                        || (item.risk == DemandRisk::Low && policy.auto_accept_low_risk)
                }
            });
    if accepted || cli.dry_run {
        return Ok(false);
    }
    if !io::stdin().is_terminal() {
        return Err(CoreError::Installer(
            "new or escalated demands require approval; pass --yes".into(),
        ));
    }
    eprint!("Accept these changes? [y/N]: ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(CoreError::Installer("upgrade declined".into()));
    }
    Ok(true)
}

fn check_upgrade_dependents(
    store: &StateStore,
    id: &PackageId,
    scope: InstallScope,
    version: &semver::Version,
    exclude_dependent: Option<&PackageId>,
) -> Outcome<()> {
    for dependent in store.get_dependents(id, scope)? {
        if exclude_dependent.is_some_and(|excluded| excluded == &dependent) {
            continue;
        }
        for dep in store.get_dependencies(&dependent, scope)? {
            if dep.dep_id == id.as_str() {
                let requirement = dep.version_req.as_deref().unwrap_or("*");
                let req = semver::VersionReq::parse(requirement)
                    .map_err(|e| CoreError::Registry(e.to_string()))?;
                if !req.matches(version) {
                    return Err(CoreError::Installer(format!(
                        "cannot upgrade {id} to {version}: dependent {dependent} requires {requirement}",
                    )));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn open_command_store(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
) -> Outcome<StateStore> {
    let path = resolve_state_db_path(
        scope,
        &PlatformEnvBases::from_env(),
        cli.root.as_deref(),
        project,
    )?;
    if !path.exists() {
        return StateStore::open(":memory:");
    }
    StateStore::open(&path)
}

#[inline(never)]
fn handle_pin(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
    packages: &[String],
    pinned: bool,
) -> Outcome<()> {
    let bases = PlatformEnvBases::from_env();
    let db_path = resolve_state_db_path(scope, &bases, cli.root.as_deref(), project)?;
    let mut store = if db_path.is_file() {
        StateStore::open(&db_path)?
    } else {
        StateStore::open(":memory:")?
    };
    let cfg = active_config(cli, scope, project)?;
    let mut resolved: Vec<(PackageId, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for spec in packages {
        let id = resolve_local_package_id(cli, &cfg, &store, scope, spec)?;
        if !seen.insert(id.clone()) {
            continue;
        }
        let version = if let Some(pkg) = store.get_installed(&id, scope)? {
            pkg.version
        } else {
            let versions = store.list_versions(Some(&id), Some(scope))?;
            if versions.is_empty() {
                return Err(CoreError::Installer(format!(
                    "package {id} ({scope}) is not installed"
                )));
            }
            versions
                .iter()
                .find(|v| v.active)
                .or_else(|| versions.first())
                .map(|v| v.version.clone())
                .expect("non-empty versions")
        };
        resolved.push((id, version));
    }
    for (id, _) in &resolved {
        store.set_package_pinned(id, scope, pinned)?;
    }
    let multi_target = resolved.len() > 1;
    let mut json_results: Vec<serde_json::Value> = Vec::new();
    let collect_json = cli.json && multi_target;
    for (id, version) in &resolved {
        let value = serde_json::json!({
            "id": id.as_str(),
            "version": version,
            "scope": scope.as_str(),
            "pinned": pinned,
        });
        if cli.json {
            emit_json_result(collect_json, &mut json_results, &value)?;
        } else {
            let level = ui::stdout_color(cli.color);
            let verb = if pinned { "pinned" } else { "unpinned" };
            let role = if pinned { Role::Success } else { Role::Warning };
            let id_text = ui::sanitize_terminal_text(id.as_str());
            let version_text = ui::sanitize_terminal_text(version);
            println!(
                "{} {} {}",
                ui::paint(level, role, verb, true),
                ui::paint(level, Role::Brand, &id_text, true),
                ui::paint(level, Role::Version, &version_text, false)
            );
        }
    }
    if collect_json {
        print_collected_json(&json_results)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn install_prepared_dependencies(
    cli: &Cli,
    scope: InstallScope,
    target: &TargetTriple,
    bases: &PlatformEnvBases,
    cfg: &VaelgetConfig,
    project_root: Option<&Path>,
    store: &mut StateStore,
    prepared_dependencies: Vec<(tempfile::TempDir, CompiledPackage, bool)>,
) -> Outcome<()> {
    for (dep_staging, dep_compiled, was_explicit) in prepared_dependencies {
        let version = &dep_compiled.plan.version;
        let roots = if scope == InstallScope::Project {
            PlatformRoots::resolve_versioned_with_project(
                scope,
                target.os,
                bases,
                &dep_compiled.plan.package_id,
                version,
                cli.root.as_deref(),
                project_root,
            )?
        } else {
            PlatformRoots::resolve_with_project(
                scope,
                target.os,
                bases,
                &dep_compiled.plan.package_id,
                cli.root.as_deref(),
                project_root,
            )?
        };
        let mut opts = dep_compiled.install_options_with_features(
            cli.force,
            cli.root.is_some(),
            cfg.features.clone(),
        );
        if scope == InstallScope::Project {
            opts.allow_identical_existing = true;
            opts.shared_slot_dir = Some(PlatformRoots::version_dir_with_project(
                scope,
                target.os,
                bases,
                &dep_compiled.plan.package_id,
                version,
                cli.root.as_deref(),
                project_root,
            )?);
            opts.shared_slot_owner = Some(vaelget_installer::slot_owner_key(scope, project_root)?);
        }
        let deps = install_dependencies(store, &dep_compiled.manifest, scope, target)?;
        execute_compiled_install_with_metadata(
            &dep_compiled,
            dep_staging.path(),
            &roots,
            store,
            &opts,
            &deps,
            was_explicit,
        )?;
    }
    Ok(())
}

#[inline(never)]
fn handle_outdated(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
    target: &TargetTriple,
    allow_major: bool,
) -> Outcome<()> {
    let cfg = active_config(cli, scope, project)?;
    let feed = resolve_active_feed(cli, &cfg, None)?;
    let client = open_resolved_feed(&feed, &cli.source_pubkeys, &cfg)?;
    let store = open_command_store(cli, scope, project)?;
    let mut results = Vec::new();
    for pkg in store.list_installed_packages(Some(scope))? {
        let id = PackageId::new(&pkg.id)?;
        let Some(candidate) =
            client.latest_compatible_version_optional(&id, &pkg.version, allow_major)?
        else {
            continue;
        };
        let new = VaelManifest::parse(&candidate.manifest_toml, ManifestFormat::Toml)?;
        let old = match installed_manifest(&store, &id, &pkg.version, scope)? {
            Some(old) => old,
            None if cli.yes => {
                eprintln!(
                    "warning: no persisted baseline exists for {id}; demands cannot be compared"
                );
                new.clone()
            }
            None => {
                return Err(CoreError::Installer(format!(
                    "no persisted baseline exists for {id}; pass --yes to proceed"
                )));
            }
        };
        if new.package.id != id || new.package.version != candidate.version {
            return Err(CoreError::Registry(format!(
                "candidate manifest identity mismatch for {id}"
            )));
        }
        let diff = diff_demands(
            &old.demands_report(scope, target),
            &new.demands_report(scope, target),
        );
        let current =
            semver::Version::parse(&pkg.version).map_err(|e| CoreError::Registry(e.to_string()))?;
        let available = semver::Version::parse(&candidate.version)
            .map_err(|e| CoreError::Registry(e.to_string()))?;
        let pinned = store.is_package_pinned(&id, scope)?;
        results.push(
            serde_json::json!({"id": pkg.id, "installed_version": pkg.version,
            "available_version": candidate.version, "is_major": available.major != current.major,
            "new_demands": demand_changes(&diff), "reboot_required": new.install.reboot_required,
            "pinned": pinned}),
        );
    }
    if cli.json {
        println!("{}", serde_json::Value::Array(results));
    } else if results.is_empty() {
        println!("all packages up to date");
    } else {
        for item in results {
            let mut line = format!(
                "{} {} -> {}{}",
                ui::sanitize_terminal_text(item["id"].as_str().unwrap_or_default()),
                ui::sanitize_terminal_text(item["installed_version"].as_str().unwrap_or_default()),
                ui::sanitize_terminal_text(item["available_version"].as_str().unwrap_or_default()),
                if item["reboot_required"] == true {
                    " (reboot required)"
                } else {
                    ""
                }
            );
            if item["pinned"] == true {
                let level = ui::stdout_color(cli.color);
                line.push(' ');
                line.push_str(&ui::paint(level, Role::Warning, "[pinned]", true));
            }
            println!("{line}");
            for demand in item["new_demands"].as_array().into_iter().flatten() {
                println!(
                    "  {}",
                    ui::sanitize_terminal_text(demand.as_str().unwrap_or_default())
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn handle_upgrade(
    cli: &Cli,
    scope: InstallScope,
    project: Option<&Path>,
    target: &TargetTriple,
    requested: Option<&str>,
    allow_major: bool,
    deny_scripts: bool,
    modules: &[String],
    verify_sig: bool,
    pub_key: Option<&Path>,
    no_deps: bool,
    ignore_pin: bool,
) -> Outcome<()> {
    if cli.root.is_none() && target.os != TargetOs::current() && !cli.dry_run {
        return Err(CoreError::Installer(
            "refusing cross-OS upgrade without --root <sandbox>".into(),
        ));
    }
    let cfg = active_config(cli, scope, project)?;
    let feed = resolve_active_feed(cli, &cfg, None)?;
    let client = open_resolved_feed(&feed, &cli.source_pubkeys, &cfg)?;
    let registry = feed.location.as_str();
    let bases = PlatformEnvBases::from_env();
    let mut store = open_command_store(cli, scope, project)?;
    let packages = store.list_installed_packages(Some(scope))?;
    let resolved_requested = match requested {
        Some(spec) => {
            let (base, _) = split_package_ref(spec);
            if base.contains('/') {
                Some(PackageId::new(base)?)
            } else {
                let alias = PackageAlias::new(base.clone())?;
                let matches: Vec<&vaelget_core::InstalledPackage> = packages
                    .iter()
                    .filter(|pkg| {
                        PackageId::new(&pkg.id).is_ok_and(|id| id.name() == alias.as_str())
                    })
                    .collect();
                if let Some(target) = client.resolve_alias(&alias)? {
                    if packages.iter().any(|pkg| pkg.id == target.as_str()) {
                        Some(target)
                    } else {
                        let hint = if matches.is_empty() {
                            String::new()
                        } else {
                            format!(
                                "; installed package(s) with that name: {} (pass the scoped `<scope>/<name>` explicitly to select one)",
                                matches
                                    .iter()
                                    .map(|pkg| pkg.id.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        };
                        return Err(CoreError::Installer(format!(
                            "approved alias `{base}` resolves to `{target}` in the active feed, but `{target}` is not installed{hint}"
                        )));
                    }
                } else {
                    match matches.len() {
                        1 => Some(PackageId::new(&matches[0].id)?),
                        0 => {
                            return Err(CoreError::Registry(format!(
                                "package `{base}` is neither installed nor an approved alias in the active feed; use `<scope>/<name>`"
                            )));
                        }
                        _ => {
                            return Err(CoreError::Installer(format!(
                                "multiple installed packages match `{base}`: {}; use a scoped `<scope>/<name>` id",
                                matches
                                    .iter()
                                    .map(|pkg| pkg.id.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )));
                        }
                    }
                }
            }
        }
        None => None,
    };
    if let Some(id) = &resolved_requested
        && !packages.iter().any(|p| p.id == id.as_str())
    {
        return Err(CoreError::Installer(format!(
            "package {id} is not installed"
        )));
    }
    let ordered_packages = if let Some(id) = &resolved_requested {
        packages
            .into_iter()
            .filter(|p| p.id == id.as_str())
            .collect::<Vec<_>>()
    } else {
        sort_packages_dependencies_first(&store, scope, packages)?
    };
    let keys: Vec<String> = pub_key
        .map(|p| p.to_string_lossy().into_owned())
        .into_iter()
        .collect();
    let verify = verify_sig || !keys.is_empty() || cfg.trust.require_signatures;
    let mut results = Vec::new();
    let mut skipped_pinned: Vec<(PackageId, String)> = Vec::new();
    let mut visiting = BTreeSet::new();
    for pkg in ordered_packages {
        let id = PackageId::new(&pkg.id)?;
        let Some(current_pkg) = store.get_installed(&id, scope)? else {
            continue;
        };
        let pinned = store.is_package_pinned(&id, scope)?;
        if resolved_requested.is_some() {
            if pinned && !ignore_pin {
                return Err(CoreError::Installer(format!(
                    "package {id} is pinned at {}; run `vget unpin {id}` first or pass `--ignore-pin`",
                    current_pkg.version
                )));
            }
        } else if pinned && !ignore_pin {
            skipped_pinned.push((id.clone(), current_pkg.version.clone()));
            continue;
        }
        let candidate = if resolved_requested.is_some() {
            client.latest_compatible_version(&id, &current_pkg.version, allow_major)?
        } else {
            client.latest_compatible_version_optional(&id, &current_pkg.version, allow_major)?
        };
        let Some(candidate) = candidate else {
            continue;
        };
        upgrade_to_candidate(
            cli,
            &client,
            registry,
            &cfg,
            &bases,
            &mut store,
            scope,
            project,
            target,
            &id,
            &current_pkg.version,
            &candidate.version,
            &candidate.manifest_toml,
            allow_major,
            deny_scripts,
            modules,
            verify,
            &keys,
            no_deps,
            ignore_pin,
            None,
            &mut visiting,
            &mut results,
        )?;
    }
    if cli.json {
        println!("{}", serde_json::Value::Array(results));
    } else {
        let level = ui::stdout_color(cli.color);
        for (id, version) in &skipped_pinned {
            println!(
                "{} {} {}",
                ui::paint(level, Role::Warning, "skipped pinned", true),
                ui::paint(
                    level,
                    Role::Brand,
                    &ui::sanitize_terminal_text(id.as_str()),
                    true
                ),
                ui::paint(
                    level,
                    Role::Version,
                    &ui::sanitize_terminal_text(version),
                    false
                )
            );
        }
        if results.is_empty() {
            if skipped_pinned.is_empty() {
                println!("all packages up to date");
            } else {
                println!(
                    "all unpinned packages up to date ({} pinned)",
                    skipped_pinned.len()
                );
            }
        } else {
            for item in results {
                let id = item["id"].as_str().unwrap_or_default();
                let installed_version = item["installed_version"].as_str().unwrap_or_default();
                let available_version = item["available_version"].as_str().unwrap_or_default();
                if cli.dry_run || level == ColorLevel::None {
                    let prefix = if cli.dry_run {
                        "[dry-run] would upgrade "
                    } else {
                        ""
                    };
                    println!(
                        "{prefix}{} {} -> {}",
                        ui::sanitize_terminal_text(id),
                        ui::sanitize_terminal_text(installed_version),
                        ui::sanitize_terminal_text(available_version)
                    );
                } else {
                    let id = ui::sanitize_terminal_text(id);
                    let installed_version = ui::sanitize_terminal_text(installed_version);
                    let available_version = ui::sanitize_terminal_text(available_version);
                    println!(
                        "{} {} {} -> {}",
                        ui::paint(level, Role::Success, "upgraded", true),
                        ui::paint(level, Role::Brand, &id, true),
                        ui::paint(level, Role::Version, &installed_version, false),
                        ui::paint(level, Role::Version, &available_version, false)
                    );
                }
            }
        }
    }
    Ok(())
}

fn sort_packages_dependencies_first(
    store: &StateStore,
    scope: InstallScope,
    packages: Vec<vaelget_core::InstalledPackage>,
) -> Outcome<Vec<vaelget_core::InstalledPackage>> {
    let mut by_id: BTreeMap<String, vaelget_core::InstalledPackage> =
        packages.into_iter().map(|p| (p.id.clone(), p)).collect();
    let mut deps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for id_str in by_id.keys() {
        let id = PackageId::new(id_str)?;
        let mut set = BTreeSet::new();
        for dep in store.get_dependencies(&id, scope)? {
            if by_id.contains_key(&dep.dep_id) && dep.dep_id != *id_str {
                set.insert(dep.dep_id);
            }
        }
        deps_map.insert(id_str.clone(), set);
    }

    let mut ordered = Vec::with_capacity(by_id.len());
    while !deps_map.is_empty() {
        let next = deps_map
            .iter()
            .find(|(_, deps)| deps.is_empty())
            .or_else(|| deps_map.iter().next())
            .map(|(id, _)| id.clone())
            .expect("non-empty map has key");
        deps_map.remove(&next);
        for deps in deps_map.values_mut() {
            deps.remove(&next);
        }
        if let Some(pkg) = by_id.remove(&next) {
            ordered.push(pkg);
        }
    }
    Ok(ordered)
}

#[allow(clippy::too_many_arguments)]
fn upgrade_to_candidate(
    cli: &Cli,
    client: &RegistryClient,
    registry: &str,
    cfg: &VaelgetConfig,
    bases: &PlatformEnvBases,
    store: &mut StateStore,
    scope: InstallScope,
    project: Option<&Path>,
    target: &TargetTriple,
    id: &PackageId,
    current_version: &str,
    target_version: &str,
    expected_toml: &str,
    allow_major: bool,
    deny_scripts: bool,
    modules: &[String],
    verify: bool,
    keys: &[String],
    no_deps: bool,
    ignore_pin: bool,
    exclude_dependent: Option<&PackageId>,
    visiting: &mut BTreeSet<PackageId>,
    results: &mut Vec<serde_json::Value>,
) -> Outcome<()> {
    if !visiting.insert(id.clone()) {
        return Err(CoreError::Registry(format!(
            "dependency cycle involving {id}"
        )));
    }
    let res = (|| -> Outcome<()> {
        let expected = VaelManifest::parse(expected_toml, ManifestFormat::Toml)?;
        if expected.package.id != *id || expected.package.version != target_version {
            return Err(CoreError::Registry(format!(
                "candidate manifest identity mismatch for {id}"
            )));
        }
        let old = match installed_manifest(store, id, current_version, scope)? {
            Some(old) => old,
            None if cli.yes => {
                eprintln!(
                    "warning: no persisted baseline exists for {id}; demands cannot be compared"
                );
                expected.clone()
            }
            None => {
                return Err(CoreError::Installer(format!(
                    "no persisted baseline exists for {id}; pass --yes to proceed"
                )));
            }
        };
        let candidate_version = semver::Version::parse(target_version)
            .map_err(|e| CoreError::Registry(e.to_string()))?;
        check_upgrade_dependents(store, id, scope, &candidate_version, exclude_dependent)?;
        let staging = staging_dir(scope, project, cli.root.as_deref(), target.os)?;
        let artifact = client.resolve(id, Some(&format!("={target_version}")), target)?;
        let input = prepare_registry_artifact(
            artifact,
            id,
            registry,
            cli.allow_file_urls,
            staging.path(),
            cfg,
            verify,
            keys,
        )?;
        let manifest = input.manifest()?;
        if manifest != expected {
            return Err(CoreError::Registry(
                "candidate manifest does not match embedded archive manifest".into(),
            ));
        }
        let diff = diff_demands(
            &old.demands_report(scope, target),
            &manifest.demands_report(scope, target),
        );
        let changes = demand_changes(&diff);
        let approved = approve_demand_changes(cli, &diff, &manifest, modules, &cfg.demands)?;
        let mut opts = PrepareOptions {
            scope,
            target: target.clone(),
            allow_file_urls: cli.allow_file_urls,
            deny_scripts,
            features: cfg.features.clone(),
            allowed_external_hosts: cfg.network.allowed_external_hosts.clone(),
            ..Default::default()
        };
        opts.accepted_script_modules = evaluate_and_confirm_demands(
            &manifest,
            scope,
            target,
            cli.root.is_some(),
            cli.dry_run,
            approved,
            modules,
            false,
            &cfg.demands,
            &cfg.features,
            true,
            cli.color,
        )?;
        let compiled = input.prepare(staging.path(), &opts)?;
        if !no_deps {
            let installed: BTreeMap<PackageId, String> = store
                .list_installed_packages(Some(scope))?
                .into_iter()
                .map(|p| Ok((PackageId::new(&p.id)?, p.version)))
                .collect::<Outcome<_>>()?;
            let resolution = client.resolve_manifest_dependencies(&manifest, target, &installed)?;
            for node in resolution.install_order {
                if node.is_root || node.already_installed_version.is_some() {
                    continue;
                }
                if let Some(installed_dep_ver) = installed.get(&node.id) {
                    if store.is_package_pinned(&node.id, scope)? && !ignore_pin {
                        return Err(CoreError::Installer(format!(
                            "dependency {} is pinned at {}; run `vget unpin {}` first or pass `--ignore-pin`",
                            node.id, installed_dep_ver, node.id
                        )));
                    }
                    let cur_v = semver::Version::parse(installed_dep_ver)
                        .map_err(|e| CoreError::Registry(e.to_string()))?;
                    let new_v = semver::Version::parse(&node.version)
                        .map_err(|e| CoreError::Registry(e.to_string()))?;
                    if !allow_major
                        && (new_v.major != cur_v.major
                            || (cur_v.major == 0 && new_v.minor != cur_v.minor))
                    {
                        return Err(CoreError::Installer(format!(
                            "upgrading dependency {} from {} to {} is a major change; pass --allow-major",
                            node.id, cur_v, new_v
                        )));
                    }
                    let dep_idx = client.show(&node.id)?;
                    let dep_pub = dep_idx
                        .versions
                        .into_iter()
                        .find(|v| v.version == node.version && !v.yanked)
                        .ok_or_else(|| {
                            CoreError::Registry(format!(
                                "missing published version {} {} for dependency upgrade",
                                node.id, node.version
                            ))
                        })?;
                    upgrade_to_candidate(
                        cli,
                        client,
                        registry,
                        cfg,
                        bases,
                        store,
                        scope,
                        project,
                        target,
                        &node.id,
                        installed_dep_ver,
                        &node.version,
                        &dep_pub.manifest_toml,
                        allow_major,
                        deny_scripts,
                        modules,
                        verify,
                        keys,
                        no_deps,
                        ignore_pin,
                        Some(id),
                        visiting,
                        results,
                    )?;
                    continue;
                }
                let dep_staging = staging_dir(scope, project, cli.root.as_deref(), target.os)?;
                let dep_input = prepare_registry_artifact(
                    node.artifact,
                    &node.id,
                    registry,
                    cli.allow_file_urls,
                    dep_staging.path(),
                    cfg,
                    verify,
                    keys,
                )?;
                let dep = dep_input.manifest()?;
                if dep.package.id != node.id
                    || dep.package.version != node.version
                    || node.manifest.as_ref().is_some_and(|m| m != &dep)
                {
                    return Err(CoreError::Registry("dependency manifest mismatch".into()));
                }
                opts.accepted_script_modules = evaluate_and_confirm_demands(
                    &dep,
                    scope,
                    target,
                    cli.root.is_some(),
                    cli.dry_run,
                    cli.yes,
                    modules,
                    false,
                    &cfg.demands,
                    &cfg.features,
                    true,
                    cli.color,
                )?;
                let dep_compiled = dep_input.prepare(dep_staging.path(), &opts)?;
                if !cli.dry_run {
                    let roots = if scope == InstallScope::Project {
                        PlatformRoots::resolve_versioned_with_project(
                            scope,
                            target.os,
                            bases,
                            &node.id,
                            &node.version,
                            cli.root.as_deref(),
                            project,
                        )?
                    } else {
                        PlatformRoots::resolve_with_project(
                            scope,
                            target.os,
                            bases,
                            &node.id,
                            cli.root.as_deref(),
                            project,
                        )?
                    };
                    let mut install_opts = dep_compiled.install_options_with_features(
                        cli.force,
                        cli.root.is_some(),
                        cfg.features.clone(),
                    );
                    if scope == InstallScope::Project {
                        install_opts.allow_identical_existing = true;
                        install_opts.shared_slot_dir =
                            Some(PlatformRoots::version_dir_with_project(
                                scope,
                                target.os,
                                bases,
                                &node.id,
                                &node.version,
                                cli.root.as_deref(),
                                project,
                            )?);
                        install_opts.shared_slot_owner =
                            Some(vaelget_installer::slot_owner_key(scope, project)?.to_owned());
                    }
                    let deps = install_dependencies(store, &dep, scope, target)?;
                    execute_compiled_install_with_metadata(
                        &dep_compiled,
                        dep_staging.path(),
                        &roots,
                        store,
                        &install_opts,
                        &deps,
                        false,
                    )?;
                }
            }
        }
        if !cli.dry_run {
            let explicit = store.is_package_explicit(id, scope)?;
            let roots = if scope == InstallScope::Project {
                PlatformRoots::resolve_versioned_with_project(
                    scope,
                    target.os,
                    bases,
                    id,
                    target_version,
                    cli.root.as_deref(),
                    project,
                )?
            } else {
                PlatformRoots::resolve_with_project(
                    scope,
                    target.os,
                    bases,
                    id,
                    cli.root.as_deref(),
                    project,
                )?
            };
            let mut install_opts = compiled.install_options_with_features(
                cli.force,
                cli.root.is_some(),
                cfg.features.clone(),
            );
            if scope == InstallScope::Project {
                install_opts.allow_identical_existing = true;
                install_opts.shared_slot_dir = Some(PlatformRoots::version_dir_with_project(
                    scope,
                    target.os,
                    bases,
                    id,
                    target_version,
                    cli.root.as_deref(),
                    project,
                )?);
                install_opts.shared_slot_owner =
                    Some(vaelget_installer::slot_owner_key(scope, project)?.to_owned());
            }
            let deps = install_dependencies(store, &manifest, scope, target)?;
            upgrade_package_with_metadata(
                &compiled,
                staging.path(),
                &roots,
                store,
                &install_opts,
                &deps,
                explicit,
            )?;
        }
        results.push(serde_json::json!({
            "id": id.as_str(),
            "installed_version": current_version,
            "available_version": target_version,
            "new_demands": changes,
            "dry_run": cli.dry_run,
        }));
        Ok(())
    })();
    visiting.remove(id);
    res
}

enum PreparedInput {
    VpkgBytes {
        bytes: Vec<u8>,
        expected_sha256: Option<String>,
        label: String,
    },
    Manifest {
        manifest: Box<VaelManifest>,
        base: Option<PathBuf>,
        label: String,
    },
    Ospm {
        id: PackageId,
        ospm: OspmTarget,
    },
}

fn install_dependencies(
    store: &StateStore,
    manifest: &VaelManifest,
    scope: InstallScope,
    target: &TargetTriple,
) -> Outcome<Vec<InstalledDependency>> {
    let id = &manifest.package.id;
    let installed: BTreeSet<_> = store
        .list_installed_packages(Some(scope))?
        .into_iter()
        .map(|p| p.id)
        .collect();
    let deps: Vec<_> = manifest
        .active_dependencies(target)
        .into_iter()
        .filter(|dep| !dep.optional || installed.contains(dep.id.as_str()))
        .map(|dep| InstalledDependency {
            package_id: id.to_string(),
            scope,
            dep_id: dep.id.to_string(),
            version_req: dep.version_req.clone(),
            optional: dep.optional,
        })
        .collect();
    Ok(deps)
}

impl PreparedInput {
    fn source(&self) -> PackageSource<'_> {
        match self {
            Self::VpkgBytes {
                bytes,
                expected_sha256,
                label,
            } => PackageSource::VpkgBytes {
                bytes,
                expected_sha256: expected_sha256.as_deref(),
                label,
            },
            Self::Manifest {
                manifest,
                base,
                label,
            } => {
                // Keep directory paths alive in self; the base itself is the fallback script root.
                PackageSource::Manifest {
                    manifest: manifest.clone(),
                    bin_dir: base.as_deref(),
                    files_dir: base.as_deref(),
                    scripts_dir: base.as_deref(),
                    source_label: label.clone(),
                }
            }
            Self::Ospm { id, ospm, .. } => {
                unreachable!(
                    "OSPM delegation target {id} ({}:{}) cannot be prepared as a native package",
                    ospm.provider, ospm.package
                )
            }
        }
    }

    fn manifest(&self) -> Outcome<VaelManifest> {
        match self {
            Self::Ospm { id, ospm, .. } => Err(CoreError::Registry(format!(
                "package {id} resolves to OS package manager {}:{}",
                ospm.provider, ospm.package
            ))),
            _ => inspect_source_manifest(self.source(), &PrepareOptions::default()),
        }
    }

    fn prepare(&self, staging: &Path, options: &PrepareOptions) -> Outcome<CompiledPackage> {
        match self {
            Self::Manifest {
                manifest,
                base: Some(base),
                label,
            } => {
                let bin = base.join("bin");
                let files = base.join("files");
                let scripts = base.join("scripts");
                prepare_package(
                    PackageSource::Manifest {
                        manifest: manifest.clone(),
                        bin_dir: bin.is_dir().then_some(bin.as_path()),
                        files_dir: files.is_dir().then_some(files.as_path()),
                        scripts_dir: Some(if scripts.is_dir() { &scripts } else { base }),
                        source_label: label.clone(),
                    },
                    staging,
                    options,
                )
            }
            Self::Ospm { id, ospm, .. } => Err(CoreError::Registry(format!(
                "package {id} resolves to OS package manager {}:{}",
                ospm.provider, ospm.package
            ))),
            _ => prepare_package(self.source(), staging, options),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_local_meta_input(
    input: PreparedInput,
    target: &TargetTriple,
    meta_pref: &MetaTargetPreference,
    feed: Option<&ResolvedFeed>,
    allow_file_urls: bool,
    staging: &Path,
    cfg: &VaelgetConfig,
    verify: bool,
    pubkey: &[String],
    feed_pubkeys: &[String],
    depth: usize,
) -> Outcome<PreparedInput> {
    if depth >= 8 {
        return Err(CoreError::Manifest(
            "metapackage expansion exceeded maximum depth".to_owned(),
        ));
    }
    let PreparedInput::Manifest { manifest, .. } = &input else {
        return Ok(input);
    };
    if manifest.package.kind != PackageKind::Meta {
        return Ok(input);
    }
    let meta_target = manifest.resolve_meta_target_with_preference(target, meta_pref)?;
    if let Some(ospm) = &meta_target.ospm {
        return Ok(PreparedInput::Ospm {
            id: manifest.package.id.clone(),
            ospm: ospm.clone(),
        });
    }
    if let Some(child_id) = &meta_target.package {
        let feed = feed.ok_or_else(|| {
            CoreError::Registry(format!(
                "metapackage {} targets {} but no package feed is selected",
                manifest.package.id, child_id
            ))
        })?;
        let spec = match &meta_target.version {
            Some(version) => format!("{child_id}@{version}"),
            None => child_id.to_string(),
        };
        let child = prepare_input(
            &spec,
            target,
            Some(feed),
            allow_file_urls,
            staging,
            cfg,
            verify,
            pubkey,
            feed_pubkeys,
            meta_pref,
        )?;
        return expand_local_meta_input(
            child,
            target,
            meta_pref,
            Some(feed),
            allow_file_urls,
            staging,
            cfg,
            verify,
            pubkey,
            feed_pubkeys,
            depth + 1,
        );
    }
    if let Some(url) = &meta_target.url {
        let sha = meta_target.sha256.clone().ok_or_else(|| {
            CoreError::Manifest("metapackage URL target missing sha256".to_owned())
        })?;
        let downloaded = staging.join(".downloaded-meta.vpkg");
        download_to_path_with_hosts(
            url,
            &downloaded,
            allow_file_urls,
            &cfg.network.allowed_external_hosts,
        )?;
        let bytes = fs::read(&downloaded)?;
        vaelget_core::Checksum::sha256(&sha)?.verify_bytes(&bytes)?;
        let embedded = vaelget_vpkg::inspect_bytes(&bytes)?.manifest;
        if verify {
            verify_input_signature(&bytes, &downloaded, &embedded, cfg, pubkey)?;
        }
        return Ok(PreparedInput::VpkgBytes {
            bytes,
            expected_sha256: Some(sha),
            label: url.clone(),
        });
    }
    Err(CoreError::Manifest(
        "metapackage target had no destination".to_owned(),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_input(
    target_arg: &str,
    target: &TargetTriple,
    feed: Option<&ResolvedFeed>,
    allow_file_urls: bool,
    staging: &Path,
    cfg: &VaelgetConfig,
    verify: bool,
    pubkey: &[String],
    feed_pubkeys: &[String],
    meta_pref: &MetaTargetPreference,
) -> Outcome<PreparedInput> {
    let path = Path::new(target_arg);
    if path.is_dir() {
        let manifest = find_config_script_in_dir(path)
            .or_else(|| discover_declarative_manifest(path))
            .ok_or_else(|| {
                CoreError::Manifest(format!("no package manifest in {}", path.display()))
            })?;
        return prepare_input(
            &manifest.to_string_lossy(),
            target,
            feed,
            allow_file_urls,
            staging,
            cfg,
            verify,
            pubkey,
            feed_pubkeys,
            meta_pref,
        );
    }
    if path.is_file() {
        if is_config_script_path(path) {
            if verify {
                return Err(CoreError::Archive("signature verification cannot authenticate config scripts; pack and sign a .vpkg archive instead".into()));
            }
            let manifest = load_manifest_from_path(path)?;
            return Ok(PreparedInput::Manifest {
                manifest: Box::new(manifest),
                base: Some(
                    path.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf(),
                ),
                label: format!("config:{}", path.display()),
            });
        }
        let bytes = fs::read(path)?;
        let vpkg = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));
        let manifest = if vpkg {
            vaelget_vpkg::inspect_bytes(&bytes)?.manifest
        } else {
            let text =
                std::str::from_utf8(&bytes).map_err(|e| CoreError::Manifest(e.to_string()))?;
            let format = ManifestFormat::from_path(path)?;
            if MachineProfile::parse(text, format).is_ok() {
                return Err(CoreError::Manifest(
                    "machine profiles require `vget apply`".into(),
                ));
            }
            VaelManifest::parse(text, format)?
        };
        if verify {
            if !vpkg
                && (manifest.package.kind != PackageKind::External
                    || manifest.install.script.is_some()
                    || manifest.install.uninstall_script.is_some())
            {
                return Err(CoreError::Archive("standalone manifests cannot authenticate local payloads; pack and sign a .vpkg archive instead".into()));
            }
            verify_input_signature(&bytes, path, &manifest, cfg, pubkey)?;
        }
        return Ok(if vpkg {
            PreparedInput::VpkgBytes {
                bytes,
                expected_sha256: None,
                label: format!("file:{}", path.display()),
            }
        } else {
            PreparedInput::Manifest {
                manifest: Box::new(manifest),
                base: (!verify).then(|| {
                    path.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf()
                }),
                label: format!("file:{}", path.display()),
            }
        });
    }
    let feed = feed.ok_or_else(|| {
        CoreError::Registry(format!(
            "{target_arg:?} is not a local file and no package feed is selected"
        ))
    })?;
    let (base_spec, version) = split_package_ref(target_arg);
    let version_req = version_req_from_spec(version.as_deref())?;
    let client = open_resolved_feed(feed, feed_pubkeys, cfg)?;
    let pkg_id = client.resolve_ref(&base_spec)?;
    let resolved =
        client.resolve_with_preference(&pkg_id, version_req.as_deref(), target, meta_pref)?;
    prepare_registry_artifact(
        resolved,
        &pkg_id,
        &feed.location,
        allow_file_urls,
        staging,
        cfg,
        verify,
        pubkey,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_registry_artifact(
    resolved: ResolvedArtifact,
    _pkg_id: &PackageId,
    reg: &str,
    allow_file_urls: bool,
    staging: &Path,
    cfg: &VaelgetConfig,
    verify: bool,
    pubkey: &[String],
) -> Outcome<PreparedInput> {
    let (location, sha256, indexed) = match resolved {
        ResolvedArtifact::Vpkg {
            location,
            sha256,
            id,
            version,
            manifest,
        } => (location, sha256, Some((id, version, manifest))),
        ResolvedArtifact::VpkgUrl { url, sha256, .. } => (url, sha256, None),
        ResolvedArtifact::External { manifest, .. } => {
            if verify {
                return Err(CoreError::Archive(
                    "signature verification requires a local source archive and sidecar".into(),
                ));
            }
            return Ok(PreparedInput::Manifest {
                manifest: Box::new(manifest),
                base: None,
                label: format!("registry-external:{reg}"),
            });
        }
        ResolvedArtifact::Ospm { id, ospm, .. } => {
            return Ok(PreparedInput::Ospm { id, ospm });
        }
    };
    let remote = location.contains("://");
    if verify && remote {
        return Err(CoreError::Archive(
            "signature verification requires a local source archive and sidecar".into(),
        ));
    }
    let artifact = if remote {
        let downloaded = staging.join(".downloaded.vpkg");
        download_to_path_with_hosts(
            &location,
            &downloaded,
            allow_file_urls,
            &cfg.network.allowed_external_hosts,
        )?;
        downloaded
    } else {
        PathBuf::from(&location)
    };
    let bytes = fs::read(&artifact)?;
    vaelget_core::Checksum::sha256(&sha256)?.verify_bytes(&bytes)?;
    let embedded = vaelget_vpkg::inspect_bytes(&bytes)?.manifest;
    if let Some((id, version, manifest)) = indexed
        && (embedded.package.id != id
            || embedded.package.version != version
            || embedded != manifest)
    {
        return Err(CoreError::Registry(
            "registry index manifest does not match embedded archive manifest".into(),
        ));
    }
    if verify {
        verify_input_signature(&bytes, &artifact, &embedded, cfg, pubkey)?;
    }
    Ok(PreparedInput::VpkgBytes {
        bytes,
        expected_sha256: Some(sha256),
        label: location,
    })
}

fn verify_input_signature(
    bytes: &[u8],
    path: &Path,
    manifest: &VaelManifest,
    cfg: &VaelgetConfig,
    pubkey: &[String],
) -> Outcome<()> {
    let mut keys = parse_public_keys(pubkey)?;
    keys.extend(cfg.trust.keys_for_package(manifest.package.id.as_str())?);
    vaelget_vpkg::verify_bytes_signature(bytes, &vaelget_vpkg::signature_path_for(path), &keys)
        .map_err(|e| {
            CoreError::Archive(format!(
                "signature verification failed for {}: {e}",
                path.display()
            ))
        })?;
    Ok(())
}

fn resolve_target(
    os: Option<&str>,
    arch: Option<&str>,
    abi: Option<&str>,
) -> Outcome<TargetTriple> {
    let mut triple = TargetTriple::current();
    if let Some(o) = os {
        let parsed_os: TargetOs = o.parse()?;
        if parsed_os != TargetOs::current() {
            triple.abi = None;
        }
        triple.os = parsed_os;
    }
    if let Some(a) = arch {
        triple.arch = a.parse()?;
    }
    if let Some(raw_abi) = abi {
        triple = TargetTriple::new(triple.os, triple.arch, Some(raw_abi.to_owned()))?;
    }
    Ok(triple)
}

fn resolve_state_db_path(
    scope: InstallScope,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
) -> Outcome<PathBuf> {
    PlatformRoots::vaelget_state_db_path_with_project(
        scope,
        TargetOs::current(),
        bases,
        sandbox_root,
        project_root,
    )
}

fn load_manifest_from_path(path: &Path) -> Outcome<VaelManifest> {
    if is_config_script_path(path) {
        match eval_config_output_file(path, BTreeMap::new(), &ScriptOptions::default())?.kind {
            ConfigOutputKind::Single(manifest) => Ok(*manifest),
            ConfigOutputKind::MachineProfile(_) => Err(CoreError::Manifest(
                "machine profiles require `vget apply`".into(),
            )),
            ConfigOutputKind::Bundle(_) => Err(CoreError::Manifest(
                "expected a single package, found a bundle".into(),
            )),
        }
    } else {
        let raw = fs::read_to_string(path)?;
        if MachineProfile::parse(&raw, ManifestFormat::from_path(path)?).is_ok() {
            return Err(CoreError::Manifest(
                "machine profiles require `vget apply`".into(),
            ));
        }
        VaelManifest::from_file(path)
    }
}

fn format_ext(fmt: ManifestFormat) -> &'static str {
    match fmt {
        ManifestFormat::Toml => "toml",
        ManifestFormat::Yaml => "yaml",
        ManifestFormat::Json => "json",
    }
}

/// Renders a machine profile to the requested format/output destination.
#[allow(clippy::too_many_arguments)]
fn render_machine_profile(
    profile: &MachineProfile,
    out_fmt: ManifestFormat,
    output: Option<&Path>,
    out_dir: Option<&Path>,
    write: bool,
    check: bool,
    json_mode: bool,
    cfg_path: &Path,
) -> Outcome<()> {
    let ext = format_ext(out_fmt);
    let base_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
    let rendered = match out_fmt {
        ManifestFormat::Toml => profile.to_toml_string()?,
        ManifestFormat::Yaml => profile.to_yaml_string()?,
        ManifestFormat::Json => profile.to_json_string()?,
    };
    let dest = output
        .map(Path::to_path_buf)
        .or_else(|| out_dir.map(|dir| dir.join(format!("machine.{ext}"))))
        .or_else(|| (write || check).then(|| base_dir.join(format!("machine.{ext}"))));
    if check {
        let path = dest.as_ref().expect("check sets destination");
        check_rendered_file(path, &rendered, cfg_path)?;
        if json_mode {
            println!(
                "{}",
                serde_json::json!({"status": "up_to_date", "target": path})
            );
        } else {
            println!("up-to-date: {}", path.display());
        }
    } else if let Some(path) = dest {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, rendered)?;
        if json_mode {
            println!(
                "{}",
                serde_json::json!({"output": path, "profile_id": profile.machine.id})
            );
        } else {
            println!(
                "rendered machine profile {} -> {}",
                profile.machine.id,
                path.display()
            );
        }
    } else if json_mode {
        println!("{}", profile.to_json_string()?);
    } else {
        print!("{rendered}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_render(
    source: Option<&Path>,
    format: Option<RenderFormatArg>,
    output: Option<&Path>,
    out_dir: Option<&Path>,
    write: bool,
    check: bool,
    vars: &[String],
    json_mode: bool,
    section: Option<&str>,
    scope: InstallScope,
) -> Outcome<()> {
    if output.is_some() && (write || out_dir.is_some()) {
        return Err(CoreError::Manifest(
            "`--output` cannot be combined with `--write` or `--out-dir`".to_owned(),
        ));
    }
    if write && out_dir.is_some() {
        return Err(CoreError::Manifest(
            "pass either `--write` or `--out-dir <dir>`, not both".to_owned(),
        ));
    }
    // Machine-profile rendering: either an explicit `--section`, or a static
    // host file that parses as a concise machine profile.
    if section.is_some() || source.is_some_and(|src| src.is_file() && !is_config_script_path(src)) {
        if let Some(src) = source.filter(|src| src.is_file()) {
            let mut parse_options = MachineParseOptions::default().with_default_scope(scope);
            if let Some(sec) = section {
                parse_options = parse_options.with_section(sec.to_owned());
            }
            if let Some(stem) = src.file_stem().and_then(|s| s.to_str()) {
                parse_options = parse_options.with_fallback_id(stem.to_owned());
            }
            let profile = if section.is_some() {
                if is_config_script_path(src) {
                    eval_machine_section_file(
                        src,
                        parse_var_pairs(vars)?,
                        &parse_options,
                        &ScriptOptions::default(),
                    )?
                } else {
                    MachineProfile::parse_section(
                        &fs::read_to_string(src)?,
                        ManifestFormat::from_path(src)?,
                        &parse_options,
                    )?
                }
            } else {
                match MachineProfile::parse_section(
                    &fs::read_to_string(src)?,
                    ManifestFormat::from_path(src)?,
                    &parse_options,
                ) {
                    Ok(profile) => profile,
                    Err(_) => {
                        // Preserve the existing "not a config script" error below.
                        let cfg_path = resolve_config_entry(source)?;
                        let _ = cfg_path;
                        return Err(CoreError::Manifest(format!(
                            "{} is not a TypeScript/JavaScript config file (.vts/.ts/.mts/.vjs/.js/.mjs)",
                            src.display()
                        )));
                    }
                }
            };
            let out_fmt = match format {
                Some(explicit) => explicit.into(),
                None => match output {
                    Some(out) => ManifestFormat::from_path(out)?,
                    None => ManifestFormat::Toml,
                },
            };
            return render_machine_profile(
                &profile, out_fmt, output, out_dir, write, check, json_mode, src,
            );
        }
        if section.is_some() {
            // Directory (or default ".") source with `--section`: resolve the script inside.
            let cfg_path = resolve_config_entry(source)?;
            let mut parse_options = MachineParseOptions::default().with_default_scope(scope);
            if let Some(sec) = section {
                parse_options = parse_options.with_section(sec.to_owned());
            }
            if let Some(stem) = cfg_path.file_stem().and_then(|s| s.to_str()) {
                parse_options = parse_options.with_fallback_id(stem.to_owned());
            }
            let profile = eval_machine_section_file(
                &cfg_path,
                parse_var_pairs(vars)?,
                &parse_options,
                &ScriptOptions::default(),
            )?;
            let out_fmt = match format {
                Some(explicit) => explicit.into(),
                None => match output {
                    Some(out) => ManifestFormat::from_path(out)?,
                    None => ManifestFormat::Toml,
                },
            };
            return render_machine_profile(
                &profile, out_fmt, output, out_dir, write, check, json_mode, &cfg_path,
            );
        }
    }
    let cfg_path = resolve_config_entry(source)?;
    let var_map = parse_var_pairs(vars)?;
    let eval = eval_config_output_file(&cfg_path, var_map, &ScriptOptions::default())?;

    let out_fmt = match format {
        Some(explicit) => explicit.into(),
        None => match output {
            Some(out) => ManifestFormat::from_path(out)?,
            None => ManifestFormat::Toml,
        },
    };
    let ext = format_ext(out_fmt);
    let base_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));

    match eval.kind {
        ConfigOutputKind::MachineProfile(profile) => render_machine_profile(
            &profile, out_fmt, output, out_dir, write, check, json_mode, &cfg_path,
        ),
        ConfigOutputKind::Single(manifest) => {
            let rendered = manifest.to_format_string(out_fmt)?;
            let dest_path = if let Some(out) = output {
                Some(out.to_path_buf())
            } else if let Some(dir) = out_dir {
                Some(dir.join(format!(
                    "{}-{}.{ext}",
                    manifest.package.id.file_slug(),
                    manifest.package.version
                )))
            } else if write || check {
                Some(base_dir.join(format!("vpkg.{ext}")))
            } else {
                None
            };

            if check {
                let path = dest_path.as_ref().expect("check sets dest_path");
                check_rendered_file(path, &rendered, &cfg_path)?;
                if json_mode {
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
                if json_mode {
                    println!(
                        "{}",
                        serde_json::json!({
                            "source": cfg_path.to_string_lossy(),
                            "output": path.to_string_lossy(),
                            "package_id": manifest.package.id.as_str(),
                            "version": manifest.package.version,
                        })
                    );
                } else {
                    println!(
                        "rendered {} {} -> {}",
                        manifest.package.id,
                        manifest.package.version,
                        path.display()
                    );
                }
            } else if json_mode {
                println!("{}", manifest.to_json_string()?);
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        ConfigOutputKind::Bundle(bundle) => {
            if output.is_some() {
                return Err(CoreError::Manifest(
                    "`--output <file>` cannot be used for a multi-package bundle; use `--out-dir <dir>` or `--write`"
                        .to_owned(),
                ));
            }
            let target_dir = if let Some(dir) = out_dir {
                Some(dir)
            } else if write || check {
                Some(base_dir)
            } else {
                None
            };

            let mut entries: Vec<(String, &VaelManifest)> =
                Vec::with_capacity(bundle.packages.len() + 1);
            for pkg in &bundle.packages {
                entries.push((
                    format!(
                        "{}-{}.{ext}",
                        pkg.manifest.package.id.file_slug(),
                        pkg.manifest.package.version
                    ),
                    &pkg.manifest,
                ));
            }
            if let Some(ref meta) = bundle.meta {
                entries.push((
                    format!(
                        "{}-{}.{ext}",
                        meta.package.id.file_slug(),
                        meta.package.version
                    ),
                    meta,
                ));
            }

            if check {
                let dir = target_dir.expect("check sets target_dir");
                let mut checked_paths = Vec::with_capacity(entries.len());
                for (filename, manifest) in &entries {
                    let path = dir.join(filename);
                    let rendered = manifest.to_format_string(out_fmt)?;
                    check_rendered_file(&path, &rendered, &cfg_path)?;
                    checked_paths.push(path.to_string_lossy().into_owned());
                }
                if json_mode {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "up_to_date",
                            "source": cfg_path.to_string_lossy(),
                            "targets": checked_paths,
                        })
                    );
                } else {
                    println!("up-to-date: {} manifest(s)", checked_paths.len());
                }
                return Ok(());
            }

            if let Some(dir) = target_dir {
                fs::create_dir_all(dir)?;
                let mut written = Vec::with_capacity(entries.len());
                for (filename, manifest) in &entries {
                    let path = dir.join(filename);
                    let rendered = manifest.to_format_string(out_fmt)?;
                    fs::write(&path, rendered.as_bytes())?;
                    written.push((manifest, path));
                }
                if json_mode {
                    let json_items: Vec<_> = written
                        .iter()
                        .map(|(m, p)| {
                            serde_json::json!({
                                "package_id": m.package.id.as_str(),
                                "version": m.package.version,
                                "kind": m.package.kind.as_str(),
                                "output": p.to_string_lossy(),
                            })
                        })
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "source": cfg_path.to_string_lossy(),
                            "outputs": json_items,
                        }))
                        .map_err(|e| CoreError::Manifest(e.to_string()))?
                    );
                } else {
                    for (manifest, path) in &written {
                        println!(
                            "rendered {} {} ({}) -> {}",
                            manifest.package.id,
                            manifest.package.version,
                            manifest.package.kind.as_str(),
                            path.display()
                        );
                    }
                }
            } else if json_mode {
                let pkg_vals: Vec<_> = bundle
                    .packages
                    .iter()
                    .map(|p| serde_json::to_value(&p.manifest))
                    .collect::<Result<_, _>>()
                    .map_err(|e| CoreError::Manifest(e.to_string()))?;
                let meta_val = bundle
                    .meta
                    .as_ref()
                    .map(serde_json::to_value)
                    .transpose()
                    .map_err(|e| CoreError::Manifest(e.to_string()))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "packages": pkg_vals,
                        "meta": meta_val,
                    }))
                    .map_err(|e| CoreError::Manifest(e.to_string()))?
                );
            } else {
                for (idx, (filename, manifest)) in entries.iter().enumerate() {
                    if idx > 0 {
                        println!();
                    }
                    println!("# --- {filename} ---");
                    print!("{}", manifest.to_format_string(out_fmt)?);
                }
            }
            Ok(())
        }
    }
}

fn check_rendered_file(path: &Path, expected: &str, cfg_path: &Path) -> Outcome<()> {
    let existing = fs::read_to_string(path).map_err(|e| {
        CoreError::Manifest(format!(
            "cannot check {} (run `vget render --write` or `--out-dir` first): {e}",
            path.display()
        ))
    })?;
    if existing != expected {
        return Err(CoreError::Manifest(format!(
            "{} is out of date with {} (re-run `vget render`)",
            path.display(),
            cfg_path.display()
        )));
    }
    Ok(())
}

fn handle_validate(
    target_path: &Path,
    json_mode: bool,
    scope: InstallScope,
    section: Option<&str>,
) -> Outcome<()> {
    let default_vaelenv_section = (section.is_none()
        && vaelget_config::is_vaelenv_filename(target_path))
    .then_some("packages");
    let section = section.or(default_vaelenv_section);
    if let Some(sec) = section {
        let mut parse_options = MachineParseOptions::default().with_default_scope(scope);
        parse_options = parse_options.with_section(sec.to_owned());
        if let Some(stem) = target_path.file_stem().and_then(|s| s.to_str()) {
            parse_options = parse_options.with_fallback_id(stem.to_owned());
        }
        let profile = if target_path.is_dir() {
            match find_config_script_in_dir(target_path) {
                Some(cfg) => eval_machine_section_file(
                    &cfg,
                    BTreeMap::new(),
                    &parse_options,
                    &ScriptOptions::default(),
                )?,
                None => {
                    let manifest_path = target_path.join("vpkg.toml");
                    MachineProfile::parse_section(
                        &fs::read_to_string(&manifest_path)?,
                        ManifestFormat::from_path(&manifest_path)?,
                        &parse_options,
                    )?
                }
            }
        } else if is_config_script_path(target_path) {
            eval_machine_section_file(
                target_path,
                BTreeMap::new(),
                &parse_options,
                &ScriptOptions::default(),
            )?
        } else {
            MachineProfile::parse_section(
                &fs::read_to_string(target_path)?,
                ManifestFormat::from_path(target_path)?,
                &parse_options,
            )?
        };
        return print_valid_machine(&profile, json_mode);
    }
    let config_script = if target_path.is_dir() {
        let toml_path = target_path.join("vpkg.toml");
        if toml_path.is_file() {
            None
        } else {
            find_config_script_in_dir(target_path)
        }
    } else if is_config_script_path(target_path) {
        Some(target_path.to_path_buf())
    } else {
        None
    };

    if let Some(cfg_path) = config_script {
        let eval = eval_config_output_file(&cfg_path, BTreeMap::new(), &ScriptOptions::default())?;
        match eval.kind {
            ConfigOutputKind::MachineProfile(profile) => print_valid_machine(&profile, json_mode)?,
            ConfigOutputKind::Single(parsed) => {
                print_valid_single(&parsed, json_mode)?;
            }
            ConfigOutputKind::Bundle(bundle) => {
                print_valid_bundle(&bundle, json_mode)?;
            }
        }
        return Ok(());
    }

    let manifest_path = if target_path.is_dir() {
        target_path.join("vpkg.toml")
    } else {
        target_path.to_path_buf()
    };
    let raw = fs::read_to_string(&manifest_path)?;
    let format = ManifestFormat::from_path(&manifest_path)?;
    {
        let mut parse_options = MachineParseOptions::default().with_default_scope(scope);
        if let Some(stem) = manifest_path.file_stem().and_then(|s| s.to_str()) {
            parse_options = parse_options.with_fallback_id(stem.to_owned());
        }
        if let Ok(profile) = MachineProfile::parse_section(&raw, format, &parse_options) {
            return print_valid_machine(&profile, json_mode);
        }
    }
    let parsed = load_manifest_from_path(&manifest_path)?;
    print_valid_single(&parsed, json_mode)
}

fn print_valid_machine(profile: &MachineProfile, json_mode: bool) -> Outcome<()> {
    if json_mode {
        println!("{}", profile.to_json_string()?);
    } else {
        println!(
            "valid machine profile {} ({} packages)",
            profile.machine.id,
            profile.packages.len()
        );
    }
    Ok(())
}

fn print_valid_bundle(bundle: &EvaluatedBundle, json_mode: bool) -> Outcome<()> {
    for entry in &bundle.packages {
        entry.manifest.validate()?;
    }
    if let Some(ref meta) = bundle.meta {
        meta.validate()?;
    }
    let mut ids = BTreeSet::new();
    for entry in &bundle.packages {
        ids.insert(entry.manifest.package.id.as_str());
    }
    if let Some(ref latest) = bundle.latest {
        if ids.len() != 1 {
            return Err(CoreError::Manifest(format!(
                "bundle with explicit `latest` must contain a single package id (found: {})",
                ids.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        if !bundle
            .packages
            .iter()
            .any(|entry| entry.manifest.package.version == *latest)
        {
            return Err(CoreError::Manifest(format!(
                "bundle `latest` {latest:?} does not match any package version in bundle.packages"
            )));
        }
    }
    let single_id = if ids.len() == 1 {
        ids.iter().next().copied()
    } else {
        None
    };
    let all_external = !bundle.packages.is_empty()
        && bundle
            .packages
            .iter()
            .all(|entry| entry.manifest.package.kind == PackageKind::External);
    let is_external_releases = all_external && single_id.is_some();

    if json_mode {
        let pkg_vals: Vec<_> = bundle
            .packages
            .iter()
            .map(|p| serde_json::to_value(&p.manifest))
            .collect::<Result<_, _>>()
            .map_err(|e| CoreError::Manifest(e.to_string()))?;
        let meta_val = bundle
            .meta
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| CoreError::Manifest(e.to_string()))?;
        let mut obj = serde_json::json!({
            "kind": if is_external_releases { "external_releases" } else { "bundle" },
            "packages": pkg_vals,
            "meta": meta_val,
            "latest": bundle.latest,
        });
        if is_external_releases {
            obj["package_id"] = serde_json::json!(single_id);
            obj["version_count"] = serde_json::json!(bundle.packages.len());
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&obj).map_err(|e| CoreError::Manifest(e.to_string()))?
        );
        return Ok(());
    }

    if let (true, Some(id)) = (is_external_releases, single_id) {
        let latest = match bundle.latest.clone() {
            Some(ver) => ver,
            None => bundle
                .packages
                .iter()
                .filter_map(|entry| {
                    semver::Version::parse(&entry.manifest.package.version)
                        .ok()
                        .map(|ver| (ver, entry.manifest.package.version.clone()))
                })
                .max_by(|a, b| a.0.cmp(&b.0))
                .map(|(_, ver)| ver)
                .unwrap_or_else(|| bundle.packages[0].manifest.package.version.clone()),
        };
        println!(
            "valid external releases: {} ({} version(s), latest={})",
            id,
            bundle.packages.len(),
            latest
        );
        return Ok(());
    }

    let package_ids: Vec<&str> = bundle
        .packages
        .iter()
        .map(|p| p.manifest.package.id.as_str())
        .collect();
    if let Some(ref meta) = bundle.meta {
        println!(
            "valid bundle: {} package(s) ({}), meta {} {}",
            bundle.packages.len(),
            package_ids.join(", "),
            meta.package.id,
            meta.package.version
        );
    } else if let Some(ref latest) = bundle.latest {
        println!(
            "valid bundle: {} package(s) ({}, latest={})",
            bundle.packages.len(),
            package_ids.join(", "),
            latest
        );
    } else {
        println!(
            "valid bundle: {} package(s) ({})",
            bundle.packages.len(),
            package_ids.join(", ")
        );
    }
    Ok(())
}

fn print_valid_single(parsed: &VaelManifest, json_mode: bool) -> Outcome<()> {
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(parsed).map_err(|e| CoreError::Manifest(e.to_string()))?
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

fn handle_pack(
    source: &Path,
    output: Option<&Path>,
    out_dir: Option<&Path>,
    vars: &[String],
    sign_key: Option<&Path>,
    json_mode: bool,
) -> Outcome<()> {
    let key = sign_key
        .map(SigningKeyPair::read_private_key_file)
        .transpose()?;
    if output.is_some() && out_dir.is_some() {
        return Err(CoreError::Archive(
            "pass either `--output <path>` or `--out-dir <dir>`, not both".to_owned(),
        ));
    }
    let var_map = parse_var_pairs(vars)?;

    if source.is_file() {
        if !is_config_script_path(source) {
            return Err(CoreError::Archive(format!(
                "pack expects a package directory or vpkg.ts/vpkg.vts config file (got {})",
                source.display()
            )));
        }
        let base_dir = source.parent().unwrap_or_else(|| Path::new("."));
        return pack_from_config_script(
            source,
            base_dir,
            output,
            out_dir,
            var_map,
            key.as_ref(),
            json_mode,
        );
    }

    if !source.is_dir() {
        return Err(CoreError::Archive(format!(
            "package source does not exist: {}",
            source.display()
        )));
    }

    if let Some(cfg_path) = find_config_script_in_dir(source) {
        return pack_from_config_script(
            &cfg_path,
            source,
            output,
            out_dir,
            var_map,
            key.as_ref(),
            json_mode,
        );
    }

    if let Some(manifest_path) = discover_declarative_manifest(source) {
        let manifest = VaelManifest::from_file(&manifest_path)?;
        let out_path = resolve_single_pack_output(
            &manifest.package.id,
            &manifest.package.version,
            output,
            out_dir,
        )?;
        let meta = pack(source, &out_path)?;
        print_single_pack_result(&out_path, &meta, key.as_ref(), json_mode)?;
        return Ok(());
    }

    Err(CoreError::Archive(format!(
        "missing vpkg.vts/vpkg.ts/vpkg.json/vpkg.toml/vpkg.yaml in {}",
        source.display()
    )))
}

fn resolve_single_pack_output(
    id: &PackageId,
    version: &str,
    output: Option<&Path>,
    out_dir: Option<&Path>,
) -> Outcome<PathBuf> {
    if let Some(out) = output {
        return Ok(out.to_path_buf());
    }
    let filename = format!("{}-{version}.vpkg", id.file_slug());
    match out_dir {
        Some(dir) => {
            fs::create_dir_all(dir)?;
            Ok(dir.join(filename))
        }
        None => Ok(PathBuf::from(filename)),
    }
}

fn print_single_pack_result(
    out_path: &Path,
    meta: &VpkgMetadata,
    key: Option<&SigningKeyPair>,
    json_mode: bool,
) -> Outcome<()> {
    let signature = key
        .map(|key| vaelget_vpkg::sign_artifact_file(out_path, key, None).map(|v| v.0))
        .transpose()?;
    if json_mode {
        let mut value =
            serde_json::to_value(meta).map_err(|e| CoreError::Archive(e.to_string()))?;
        if let Some(path) = &signature {
            value["signature"] = serde_json::json!(path);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| CoreError::Archive(e.to_string()))?
        );
    } else {
        println!(
            "packed {} {} -> {} (sha256: {})",
            meta.id,
            meta.version,
            out_path.display(),
            meta.sha256
        );
        if let Some(path) = signature {
            println!("signature: {}", path.display());
        }
    }
    Ok(())
}

fn pack_from_config_script(
    config_path: &Path,
    base_dir: &Path,
    output: Option<&Path>,
    out_dir: Option<&Path>,
    vars: BTreeMap<String, String>,
    key: Option<&SigningKeyPair>,
    json_mode: bool,
) -> Outcome<()> {
    let eval = eval_config_output_file(config_path, vars, &ScriptOptions::default())?;
    match eval.kind {
        ConfigOutputKind::MachineProfile(_) => Err(CoreError::Manifest(
            "machine profiles cannot be packed; use `vget apply`".into(),
        )),
        ConfigOutputKind::Single(manifest) => {
            let mut builder = VpkgBuilder::from_manifest_json(manifest.as_ref().clone())?;
            attach_default_dirs(&mut builder, base_dir)?;
            let out_path = resolve_single_pack_output(
                &manifest.package.id,
                &manifest.package.version,
                output,
                out_dir,
            )?;
            let meta = builder.write_file(&out_path)?;
            print_single_pack_result(&out_path, &meta, key, json_mode)
        }
        ConfigOutputKind::Bundle(bundle) => {
            if output.is_some() {
                return Err(CoreError::Archive(
                    "`--output <file>` cannot be used with a multi-package bundle; use `--out-dir <dir>`"
                        .to_owned(),
                ));
            }
            let dir = out_dir.unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(dir)?;

            let mut packed_records = Vec::with_capacity(bundle.packages.len());
            for entry in &bundle.packages {
                let filename = format!(
                    "{}-{}.vpkg",
                    entry.manifest.package.id.file_slug(),
                    entry.manifest.package.version
                );
                let out_path = dir.join(&filename);
                let vpkg_meta = build_bundle_vpkg(base_dir, entry, &out_path)?;
                packed_records.push((out_path, vpkg_meta));
            }

            let meta_record = if let Some(ref meta_manifest) = bundle.meta {
                let rendered = meta_manifest.to_toml_string()?;
                let sha = sha256_hex(rendered.as_bytes());
                let meta_path = dir.join(format!(
                    "{}-{}.toml",
                    meta_manifest.package.id.file_slug(),
                    meta_manifest.package.version
                ));
                fs::write(&meta_path, rendered.as_bytes())?;
                Some((meta_manifest, meta_path, sha))
            } else {
                None
            };
            let mut signatures = BTreeMap::new();
            if let Some(key) = key {
                for path in packed_records
                    .iter()
                    .map(|(path, _)| path)
                    .chain(meta_record.iter().map(|(_, path, _)| path))
                {
                    let (signature, _) = vaelget_vpkg::sign_artifact_file(path, key, None)?;
                    signatures.insert(path.clone(), signature);
                }
            }

            if json_mode {
                let pkgs_json: Vec<_> = packed_records
                    .iter()
                    .map(|(path, meta)| {
                        serde_json::json!({
                            "id": meta.id,
                            "version": meta.version,
                            "path": path.to_string_lossy(),
                            "sha256": meta.sha256,
                            "archive_bytes": meta.archive_bytes,
                            "file_count": meta.file_count,
                            "signature_path": signatures.get(path),
                        })
                    })
                    .collect();
                let meta_json = meta_record.as_ref().map(|(m, p, sha)| {
                    serde_json::json!({
                        "id": m.package.id,
                        "version": m.package.version,
                        "path": p.to_string_lossy(),
                        "sha256": sha,
                        "signature_path": signatures.get(p),
                    })
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "packages": pkgs_json,
                        "meta": meta_json,
                    }))
                    .map_err(|e| CoreError::Archive(e.to_string()))?
                );
            } else {
                for (path, meta) in &packed_records {
                    println!(
                        "packed {} {} -> {} (sha256: {})",
                        meta.id,
                        meta.version,
                        path.display(),
                        meta.sha256
                    );
                }
                if let Some((m, p, sha)) = meta_record {
                    println!(
                        "wrote meta {} {} -> {} (sha256: {})",
                        m.package.id,
                        m.package.version,
                        p.display(),
                        sha
                    );
                }
                for path in signatures.values() {
                    println!("signature: {}", path.display());
                }
            }
            Ok(())
        }
    }
}

pub(crate) fn attach_default_dirs(builder: &mut VpkgBuilder, base_dir: &Path) -> Outcome<()> {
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
    Ok(())
}

fn resolve_safe_bundle_path(base_dir: &Path, rel: &str, expect_dir: bool) -> Outcome<PathBuf> {
    let safe_rel = validate_relative_path(rel)?;
    let mut cur = base_dir.to_path_buf();
    for component in safe_rel.components() {
        cur.push(component);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            CoreError::Archive(format!(
                "bundle path {} cannot be accessed: {e}",
                cur.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Archive(format!(
                "refusing symlink in bundle path: {}",
                cur.display()
            )));
        }
    }
    let leaf_meta = fs::symlink_metadata(&cur)?;
    if expect_dir && !leaf_meta.is_dir() {
        return Err(CoreError::Archive(format!(
            "expected directory for bundle path {}",
            cur.display()
        )));
    }
    if !expect_dir && !leaf_meta.is_file() {
        return Err(CoreError::Archive(format!(
            "expected regular file for bundle path {}",
            cur.display()
        )));
    }
    Ok(cur)
}

pub(crate) fn build_bundle_vpkg(
    base_dir: &Path,
    entry: &BundlePackageEntry,
    out_path: &Path,
) -> Outcome<VpkgMetadata> {
    let mut builder = VpkgBuilder::from_manifest_json(entry.manifest.clone())?;

    if let Some(ref dir_rel) = entry.bin_dir {
        let resolved = resolve_safe_bundle_path(base_dir, dir_rel, true)?;
        builder.add_bins_dir(&resolved)?;
    }
    if let Some(ref dir_rel) = entry.files_dir {
        let resolved = resolve_safe_bundle_path(base_dir, dir_rel, true)?;
        builder.add_dir(&resolved)?;
    }
    if let Some(ref dir_rel) = entry.scripts_dir {
        let resolved = resolve_safe_bundle_path(base_dir, dir_rel, true)?;
        builder.add_scripts_dir(&resolved)?;
    }

    for mapping in &entry.bins {
        let src_path = resolve_safe_bundle_path(base_dir, &mapping.src, false)?;
        let dest_rel = match &mapping.dest {
            Some(d) => d.clone(),
            None => Path::new(&mapping.src)
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    CoreError::Archive(format!("invalid binary filename {:?}", mapping.src))
                })?
                .to_owned(),
        };
        builder.add_bin(&dest_rel, fs::read(&src_path)?)?;
    }

    for mapping in &entry.files {
        let src_path = resolve_safe_bundle_path(base_dir, &mapping.src, false)?;
        let dest_rel = match &mapping.dest {
            Some(d) => d.clone(),
            None => mapping
                .src
                .strip_prefix("files/")
                .unwrap_or(&mapping.src)
                .to_owned(),
        };
        builder.add_file(&dest_rel, fs::read(&src_path)?, mapping.executable)?;
    }

    for mapping in &entry.scripts {
        let src_path = resolve_safe_bundle_path(base_dir, &mapping.src, false)?;
        let dest_rel = match &mapping.dest {
            Some(d) => d.clone(),
            None => Path::new(&mapping.src)
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    CoreError::Archive(format!("invalid script filename {:?}", mapping.src))
                })?
                .to_owned(),
        };
        builder.add_script(&dest_rel, fs::read(&src_path)?)?;
    }

    builder.write_file(out_path)
}

fn handle_registry_publish(
    reg_dir: &Path,
    artifact: &Path,
    overwrite: bool,
    vars: &[String],
    json_mode: bool,
) -> Outcome<()> {
    let is_vpkg = artifact
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"));

    if is_vpkg {
        let pub_ver = publish_vpkg(reg_dir, artifact, overwrite)?;
        return print_published_single(&pub_ver, json_mode);
    }

    let config_script = if artifact.is_dir() {
        find_config_script_in_dir(artifact)
    } else if is_config_script_path(artifact) {
        Some(artifact.to_path_buf())
    } else {
        None
    };

    if let Some(cfg_path) = config_script {
        let var_map = parse_var_pairs(vars)?;
        let base_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
        let eval = eval_config_output_file(&cfg_path, var_map, &ScriptOptions::default())?;
        match eval.kind {
            ConfigOutputKind::MachineProfile(_) => {
                return Err(CoreError::Manifest(
                    "machine profiles cannot be published; use `vget apply`".into(),
                ));
            }
            ConfigOutputKind::Single(manifest) => {
                let pub_ver = if manifest.package.kind == PackageKind::Package {
                    let stage = tempdir()?;
                    let vpkg_path = stage.path().join(format!(
                        "{}-{}.vpkg",
                        manifest.package.id.file_slug(),
                        manifest.package.version
                    ));
                    pack_manifest_json(*manifest, base_dir, &vpkg_path)?;
                    publish_vpkg(reg_dir, &vpkg_path, overwrite)?
                } else {
                    publish_manifest_value(reg_dir, &manifest, overwrite)?
                };
                return print_published_single(&pub_ver, json_mode);
            }
            ConfigOutputKind::Bundle(bundle) => {
                let latest_package_id = if let Some(ref _latest_ver) = bundle.latest {
                    let mut ids = BTreeSet::new();
                    for entry in &bundle.packages {
                        ids.insert(entry.manifest.package.id.as_str().to_owned());
                    }
                    if ids.len() != 1 {
                        return Err(CoreError::Manifest(format!(
                            "bundle with explicit `latest` must contain a single package id (found: {})",
                            ids.into_iter().collect::<Vec<_>>().join(", ")
                        )));
                    }
                    let id_str = ids.into_iter().next().expect("single id exists");
                    Some(PackageId::new(&id_str)?)
                } else {
                    None
                };
                let stage = tempdir()?;
                let mut published = Vec::with_capacity(bundle.packages.len() + 1);
                for entry in &bundle.packages {
                    if entry.manifest.package.kind == PackageKind::Package {
                        let vpkg_path = stage.path().join(format!(
                            "{}-{}.vpkg",
                            entry.manifest.package.id.file_slug(),
                            entry.manifest.package.version
                        ));
                        build_bundle_vpkg(base_dir, entry, &vpkg_path)?;
                        published.push(publish_vpkg(reg_dir, &vpkg_path, overwrite)?);
                    } else {
                        published.push(publish_manifest_value(
                            reg_dir,
                            &entry.manifest,
                            overwrite,
                        )?);
                    }
                }
                if let (Some(pkg_id), Some(latest_ver)) =
                    (latest_package_id.as_ref(), bundle.latest.as_ref())
                {
                    set_package_latest(reg_dir, pkg_id, latest_ver)?;
                }
                if let Some(ref meta) = bundle.meta {
                    published.push(publish_manifest_value(reg_dir, meta, overwrite)?);
                }
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&published)
                            .map_err(|e| CoreError::Registry(e.to_string()))?
                    );
                } else {
                    for pub_ver in &published {
                        println!(
                            "published {} ({:?}, sha256: {})",
                            pub_ver.artifact, pub_ver.kind, pub_ver.sha256
                        );
                    }
                }
                return Ok(());
            }
        }
    }

    let manifest_path = if artifact.is_dir() {
        let decl = discover_declarative_manifest(artifact).ok_or_else(|| {
            CoreError::Registry(format!(
                "missing vpkg.vts/vpkg.ts/vpkg.json/vpkg.toml/vpkg.yaml in {}",
                artifact.display()
            ))
        })?;
        let manifest = VaelManifest::from_file(&decl)?;
        if manifest.package.kind == PackageKind::Package {
            let stage = tempdir()?;
            let vpkg_path = stage.path().join(format!(
                "{}-{}.vpkg",
                manifest.package.id.file_slug(),
                manifest.package.version
            ));
            pack(artifact, &vpkg_path)?;
            let pub_ver = publish_vpkg(reg_dir, &vpkg_path, overwrite)?;
            return print_published_single(&pub_ver, json_mode);
        }
        decl
    } else {
        artifact.to_path_buf()
    };

    let pub_ver = publish_manifest(reg_dir, &manifest_path, overwrite)?;
    print_published_single(&pub_ver, json_mode)
}

fn print_published_single(
    pub_ver: &vaelget_registry::PublishedVersion,
    json_mode: bool,
) -> Outcome<()> {
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(pub_ver)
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

fn resolve_config_entry(source: Option<&Path>) -> Outcome<PathBuf> {
    let target = source.unwrap_or_else(|| Path::new("."));
    if target.is_dir() {
        find_config_script_in_dir(target).ok_or_else(|| {
            CoreError::Manifest(format!(
                "no vpkg.vts, vpkg.ts, vpkg.mts, vpkg.vjs, vpkg.js, or vpkg.mjs found in {}",
                target.display()
            ))
        })
    } else if target.is_file() {
        if is_config_script_path(target) {
            Ok(target.to_path_buf())
        } else {
            Err(CoreError::Manifest(format!(
                "{} is not a TypeScript/JavaScript config file (.vts/.ts/.mts/.vjs/.js/.mjs)",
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

fn sanitize_identity_segment(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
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
        "my-package".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn derive_dir_package_id(dir: &Path) -> Outcome<String> {
    let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let stem = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("my-package");
    Ok(format!("local/{}", sanitize_identity_segment(stem)))
}

fn render_init_template(
    id: &str,
    version: &str,
    kind: InitKindArg,
    format: InitFormatArg,
) -> Outcome<String> {
    let pkg_name = id.rsplit('/').next().unwrap_or(id);
    match format {
        InitFormatArg::Js | InitFormatArg::Vjs => Ok(match kind {
            InitKindArg::Package => format!(
                r#"import {{ defineConfig }} from "vaelget:config";

// Declarative JavaScript config evaluated hermetically by Vaelget and consolidated into JSON.
// Only add `install.script` (`scripts/install.vjs` / `.js`) when execution order or scripting is needed.
export default defineConfig((ctx) => ({{
  schemaVersion: 1,
  package: {{
    id: "{id}",
    version: ctx.vars.version ?? "{version}",
    kind: "package",
  }},
  install: {{
    bins: ["bin/{pkg_name}"],
  }},
}}));
"#
            ),
            InitKindArg::Meta => format!(
                r#"import {{ defineConfig }} from "vaelget:config";

const targets = [];
for (const os of ["linux", "macos", "windows"]) {{
  for (const arch of ["x86_64", "aarch64"]) {{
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

const checksums = [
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
    url: `https://example.com/{pkg_name}-v{version}-${{item.os}}-${{item.arch}}.tar.gz`,
    sha256: item.sha256,
    format: "tar.gz",
    stripComponents: 1,
    verifyBin: "{pkg_name}",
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
    bin: "{pkg_name}",
  }},
}});
"#,
                sha = "0".repeat(64)
            ),
        }),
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
    bins: ["bin/{pkg_name}"],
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
    url: `https://example.com/{pkg_name}-v{version}-${{item.os}}-${{item.arch}}.tar.gz`,
    sha256: item.sha256,
    format: "tar.gz" as const,
    stripComponents: 1,
    verifyBin: "{pkg_name}",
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
    bin: "{pkg_name}",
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
                InitFormatArg::Ts | InitFormatArg::Vts | InitFormatArg::Js | InitFormatArg::Vjs => {
                    unreachable!()
                }
            }
        }
    }
}

fn collect_dependents(
    store: &StateStore,
    id: &PackageId,
    scope: InstallScope,
    visiting: &mut BTreeSet<PackageId>,
    visited: &mut BTreeSet<PackageId>,
    order: &mut Vec<PackageId>,
) -> Outcome<()> {
    if visited.contains(id) {
        return Ok(());
    }
    if !visiting.insert(id.clone()) {
        return Err(CoreError::Installer("cyclic dependent graph".into()));
    }
    for dependent in store.get_dependents(id, scope)? {
        collect_dependents(store, &dependent, scope, visiting, visited, order)?;
    }
    visiting.remove(id);
    visited.insert(id.clone());
    order.push(id.clone());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn uninstall_options(
    cli: &Cli,
    scope: InstallScope,
    target: &TargetTriple,
    project: Option<&Path>,
    id: &PackageId,
    store: &StateStore,
    cfg: &VaelgetConfig,
    deny_scripts: bool,
    accepted: &[String],
) -> Outcome<UninstallOptions> {
    let modules = if let Some(script) = store.get_uninstall_script(id, scope)? {
        let manifest = VaelManifest::parse(&script.manifest_toml, ManifestFormat::Toml)?;
        evaluate_and_confirm_demands(
            &manifest,
            scope,
            target,
            cli.root.is_some(),
            cli.dry_run,
            cli.yes,
            accepted,
            false,
            &cfg.demands,
            &cfg.features,
            cli.json,
            cli.color,
        )?
    } else {
        BTreeSet::new()
    };
    Ok(UninstallOptions {
        roots: Some(if scope == InstallScope::Project {
            let version = store
                .get_installed(id, scope)?
                .ok_or_else(|| CoreError::Installer(format!("package {id} is not installed")))?
                .version;
            PlatformRoots::resolve_versioned_with_project(
                scope,
                target.os,
                &PlatformEnvBases::from_env(),
                id,
                &version,
                cli.root.as_deref(),
                project,
            )?
        } else {
            PlatformRoots::resolve_with_project(
                scope,
                target.os,
                &PlatformEnvBases::from_env(),
                id,
                cli.root.as_deref(),
                project,
            )?
        }),
        deny_scripts,
        accepted_script_modules: modules,
        features: cfg.features.clone(),
        sandboxed: cli.root.is_some(),
        target_os: target.os,
        target_arch: target.arch,
        shared_slot_owner: (scope == InstallScope::Project)
            .then(|| vaelget_installer::slot_owner_key(scope, project))
            .transpose()?,
    })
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
    let safe = ui::sanitize_terminal_text;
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
    if !io::stdin().is_terminal() {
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
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(CoreError::Installer(
            "self-update declined by user".to_owned(),
        ))
    }
}

/// Handles `vget self info|check|update`.
fn handle_self(cli: &Cli, action: &SelfCmd) -> Outcome<()> {
    if cli.os.is_some() || cli.arch.is_some() || cli.abi.is_some() {
        return Err(CoreError::Installer(
            "--os/--arch/--abi overrides are not supported with `self` commands; \
             self-update always targets the host platform"
                .to_owned(),
        ));
    }
    let safe = ui::sanitize_terminal_text;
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
                cli.allow_file_urls,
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
                let level = ui::stdout_color(cli.color);
                println!(
                    "version: {}",
                    ui::paint(level, Role::Version, &safe(&opts.current_version), false)
                );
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
                cli.allow_file_urls || *allow_file_urls,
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
                cli.force || *force,
                cli.dry_run,
                cli.allow_file_urls || *allow_file_urls,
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
                let level = ui::stdout_color(cli.color);
                match report.status {
                    SelfUpdateStatus::Updated => {
                        for binary in &report.updated_binaries {
                            println!(
                                "{} {}: {} ({})",
                                ui::paint(level, Role::Success, "updated", true),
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
            "complete -W \"init render types keygen sign verify-sig pack pack-bin install-bin demands inspect validate plan install apply use versions uninstall autoremove outdated upgrade update list ls pin unpin verify which exec x env shell sources source config self\" vget"
        }
        ShellArg::Zsh => {
            "#compdef vget\n_arguments '1:command:(init render types keygen sign verify-sig pack pack-bin install-bin demands inspect validate plan install apply use versions uninstall autoremove outdated upgrade update list ls pin unpin verify which exec x env shell sources source config self)'"
        }
        ShellArg::Fish => {
            "complete -c vget -f -a 'init render types keygen sign verify-sig pack pack-bin install-bin demands inspect validate plan install apply use versions uninstall autoremove outdated upgrade update list ls pin unpin verify which exec x env shell sources source config self'"
        }
        ShellArg::Powershell => {
            "Register-ArgumentCompleter -Native -CommandName vget -ScriptBlock { param($w) 'init','render','types','keygen','sign','verify-sig','pack','pack-bin','install-bin','demands','inspect','validate','plan','install','apply','use','versions','uninstall','autoremove','outdated','upgrade','update','list','ls','pin','unpin','verify','which','exec','x','env','shell','sources','source','config','self' }"
        }
        ShellArg::Nushell => "export extern \"vget\" [ command: string ]",
    }
}

#[cfg(test)]
mod tests {
    use super::script_module_denied_by_policy;

    #[test]
    fn legacy_vael_env_deny_entry_still_denies_vael_os_env() {
        let deny = vec!["vael:env".to_owned()];
        assert!(script_module_denied_by_policy(&deny, "vael:os/env"));
        assert!(!script_module_denied_by_policy(&deny, "vael:fs"));
        assert!(script_module_denied_by_policy(&["*".to_owned()], "vael:fs"));
        assert!(!script_module_denied_by_policy(
            &["vael:fs".to_owned()],
            "vael:os/env"
        ));
    }
}
