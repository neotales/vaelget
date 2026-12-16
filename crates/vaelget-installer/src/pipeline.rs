//! Unified end-to-end package preparation, planning, and installation pipeline.
//!
//! Accepts embedded `.vpkg` archives (file path or raw bytes), manifest-only
//! `.vpkg` containers, standalone manifest files, or in-memory [`VaelManifest`]
//! definitions—making `vaelget-installer` directly usable by standalone embedders
//! such as `vaelhearth` without `vget`, SQLite, or registry crates.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tempfile::tempdir;
use vaelget_config::{FeatureFlags, PlatformRoots};
use vaelget_core::{
    Checksum, CoreError, InstallJournal, InstallScope, Outcome, PackageId, StoredUninstallScript,
    TargetTriple, sha256_hex, validate_filename, validate_relative_path,
};
use vaelget_manifest::{
    BinEntry, InstallAction, InstallPlan, InstallSpec, ManifestDemands, ManifestFormat,
    PackageKind, PackageMetadata, VaelManifest, compile_declarative_actions_for_target,
    validate_action_with_demands,
};
#[cfg(feature = "script")]
use vaelget_script::{
    ScriptCapabilities, ScriptContext, ScriptOptions, run_install_script_with_capabilities,
};

use crate::download::fetch_and_extract_external_with_hosts;
use crate::{
    InstallOptions, InstallReport, execute_plan, execute_plan_with_commit, now_epoch_string,
};

/// Source package input accepted by [`prepare_package`], [`plan_package`],
/// and [`install_package`].
#[derive(Clone, Debug)]
pub enum PackageSource<'a> {
    /// Local `.vpkg` archive on disk (requires the `vpkg` feature).
    #[cfg(feature = "vpkg")]
    VpkgFile(&'a Path),
    /// In-memory `.vpkg` archive bytes (embedded payload or manifest-only; requires `vpkg`).
    #[cfg(feature = "vpkg")]
    VpkgBytes {
        /// Raw `.vpkg` archive bytes.
        bytes: &'a [u8],
        /// Optional archive SHA-256 hex digest overriding [`PrepareOptions::expected_sha256`].
        expected_sha256: Option<&'a str>,
        /// Human-readable origin label recorded in the [`InstallJournal`].
        label: &'a str,
    },
    /// Standalone manifest file (`.toml`, `.yaml`, `.yml`, or `.json`) with optional
    /// sibling `bin/`, `files/`, and `scripts/` directories.
    ManifestFile(&'a Path),
    /// In-memory [`VaelManifest`] with optional local binary/payload/script directories.
    Manifest {
        /// Parsed or programmatically constructed manifest.
        manifest: Box<VaelManifest>,
        /// Optional local executable binaries directory (for `kind = "package"`).
        bin_dir: Option<&'a Path>,
        /// Optional local payload files directory (for `kind = "package"`).
        files_dir: Option<&'a Path>,
        /// Optional scripts directory containing `install.script` and helper modules.
        scripts_dir: Option<&'a Path>,
        /// Human-readable origin label recorded in the [`InstallJournal`].
        source_label: String,
    },
}

struct ManifestDirs<'a> {
    bin_dir: Option<&'a Path>,
    files_dir: Option<&'a Path>,
    scripts_dir: Option<&'a Path>,
    manifest_base_dir: Option<&'a Path>,
}

/// Standalone executable specification for [`prepare_binary`], [`install_binary`],
/// and [`crate::install_binary_side_by_side`].
#[derive(Clone, Debug)]
pub struct BinaryInstall<'a> {
    /// Path to the executable binary file on disk.
    pub path: &'a Path,
    /// Validated package identifier.
    pub id: PackageId,
    /// SemVer package version string.
    pub version: &'a str,
    /// Optional target filename inside `SafeRoot::Bin` (defaults to `path` filename).
    pub bin_name: Option<&'a str>,
}

/// Options controlling package preparation and compilation into an [`InstallPlan`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrepareOptions {
    /// Target install scope (`user` or `global`).
    pub scope: InstallScope,
    /// Target OS / architecture triple used for external source selection and script context.
    pub target: TargetTriple,
    /// Whether `file://` URLs are permitted for `kind = "external"` sources.
    pub allow_file_urls: bool,
    /// Optional SHA-256 hex verification digest (for `.vpkg` or standalone manifest inputs).
    pub expected_sha256: Option<String>,
    /// Refuse manifests or `.vpkg` archives that declare an install/uninstall script.
    pub deny_scripts: bool,
    /// Refuse manifests that declare OS background services.
    pub deny_services: bool,
    /// Refuse manifests that declare scheduled tasks.
    pub deny_scheduled_tasks: bool,
    /// Refuse manifests that declare process termination (`kill_processes`).
    pub deny_kill_processes: bool,
    /// Explicit privileged `vael:*` script module grants (empty by default).
    pub accepted_script_modules: BTreeSet<String>,
    /// Feature enablement toggles (`config.features` / CLI flags).
    pub features: FeatureFlags,
    /// Optional hostname allowlist for external downloads (`config.network.allowed_external_hosts`).
    pub allowed_external_hosts: Vec<String>,
}

impl Default for PrepareOptions {
    fn default() -> Self {
        Self {
            scope: InstallScope::User,
            target: TargetTriple::current(),
            allow_file_urls: false,
            expected_sha256: None,
            deny_scripts: false,
            deny_services: false,
            deny_scheduled_tasks: false,
            deny_kill_processes: false,
            accepted_script_modules: BTreeSet::new(),
            features: FeatureFlags::default(),
            allowed_external_hosts: Vec::new(),
        }
    }
}

/// Prepared package metadata, validated [`InstallPlan`], and origin provenance
/// ready for previewing or committing via [`execute_plan`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompiledPackage {
    /// Parsed & validated manifest.
    pub manifest: VaelManifest,
    /// Compiled, `[demands]`-validated action plan.
    pub plan: InstallPlan,
    /// Origin descriptor saved in the [`InstallJournal`].
    pub source_label: String,
    /// SHA-256 hex digest representing the `.vpkg` archive, downloaded external artifact, or manifest.
    pub manifest_sha256: String,
    /// Stored uninstall script and its helper modules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_script: Option<StoredUninstallScript>,
}

impl CompiledPackage {
    /// Returns the package kind (`package`, `external`, or `meta`).
    pub fn package_kind(&self) -> PackageKind {
        self.manifest.package.kind
    }

    /// Builds [`InstallOptions`] matching this compiled package for [`execute_plan`].
    pub fn install_options(&self, force_overwrite: bool, sandboxed: bool) -> InstallOptions {
        self.install_options_with_features(force_overwrite, sandboxed, FeatureFlags::default())
    }

    /// Builds [`InstallOptions`] with explicit [`FeatureFlags`] for [`execute_plan`].
    pub fn install_options_with_features(
        &self,
        force_overwrite: bool,
        sandboxed: bool,
        features: FeatureFlags,
    ) -> InstallOptions {
        InstallOptions {
            scope: self.plan.scope,
            target_os: self.plan.target.os,
            package_kind: self.manifest.package.kind.as_str().to_owned(),
            source_label: self.source_label.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            force_overwrite,
            sandboxed,
            demands: self.plan.demands.clone(),
            features,
            allow_identical_existing: false,
            shared_slot_dir: None,
            shared_slot_owner: None,
        }
    }
}

/// Inspects a [`PackageSource`]'s [`VaelManifest`] without executing scripts or modifying roots.
pub fn inspect_source_manifest(
    source: PackageSource<'_>,
    options: &PrepareOptions,
) -> Outcome<VaelManifest> {
    match source {
        #[cfg(feature = "vpkg")]
        PackageSource::VpkgFile(vpkg_path) => {
            if let Some(ref expected) = options.expected_sha256 {
                Checksum::sha256(expected)?.verify_file(vpkg_path)?;
            }
            let info = vaelget_vpkg::inspect(vpkg_path)?;
            Ok(info.manifest)
        }
        #[cfg(feature = "vpkg")]
        PackageSource::VpkgBytes {
            bytes,
            expected_sha256,
            ..
        } => {
            if let Some(expected) = expected_sha256.or(options.expected_sha256.as_deref()) {
                Checksum::sha256(expected)?.verify_bytes(bytes)?;
            }
            Ok(vaelget_vpkg::inspect_bytes(bytes)?.manifest)
        }
        PackageSource::ManifestFile(path) => {
            let raw_bytes = fs::read(path)?;
            if let Some(ref expected) = options.expected_sha256 {
                Checksum::sha256(expected)?.verify_bytes(&raw_bytes)?;
            }
            let raw_str = std::str::from_utf8(&raw_bytes).map_err(|_| {
                CoreError::Manifest(format!("manifest {} is not valid UTF-8", path.display()))
            })?;
            let format = ManifestFormat::from_path(path)?;
            VaelManifest::parse(raw_str, format)
        }
        PackageSource::Manifest { manifest, .. } => {
            manifest.validate()?;
            Ok(*manifest)
        }
    }
}

/// Unpacks/fetches `source` into `staging_dir`, evaluates declarative and optional
/// script actions against `[demands]`, and returns a validated [`CompiledPackage`].
pub fn prepare_package(
    source: PackageSource<'_>,
    staging_dir: &Path,
    options: &PrepareOptions,
) -> Outcome<CompiledPackage> {
    fs::create_dir_all(staging_dir)?;

    match source {
        #[cfg(feature = "vpkg")]
        PackageSource::VpkgFile(vpkg_path) => {
            let unpacked = vaelget_vpkg::verify_and_extract(
                vpkg_path,
                options.expected_sha256.as_deref(),
                staging_dir,
            )?;
            compile_unpacked_vpkg(
                unpacked,
                staging_dir,
                options,
                format!("vpkg:{}", vpkg_path.display()),
            )
        }
        #[cfg(feature = "vpkg")]
        PackageSource::VpkgBytes {
            bytes,
            expected_sha256,
            label,
        } => {
            let expected = expected_sha256.or(options.expected_sha256.as_deref());
            let unpacked = vaelget_vpkg::verify_and_extract_bytes(bytes, expected, staging_dir)?;
            compile_unpacked_vpkg(unpacked, staging_dir, options, label.to_owned())
        }
        PackageSource::ManifestFile(path) => {
            let raw_bytes = fs::read(path)?;
            if let Some(ref expected) = options.expected_sha256 {
                Checksum::sha256(expected)?.verify_bytes(&raw_bytes)?;
            }
            let manifest_sha256 = sha256_hex(&raw_bytes);
            let raw_str = std::str::from_utf8(&raw_bytes).map_err(|_| {
                CoreError::Manifest(format!("manifest {} is not valid UTF-8", path.display()))
            })?;
            let format = ManifestFormat::from_path(path)?;
            let manifest = VaelManifest::parse(raw_str, format)?;
            let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
            let bin_dir = base_dir.join("bin");
            let files_dir = base_dir.join("files");
            let scripts_dir = base_dir.join("scripts");
            compile_from_manifest(
                manifest,
                manifest_sha256,
                ManifestDirs {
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
                        Some(base_dir)
                    },
                    manifest_base_dir: Some(base_dir),
                },
                format!("file:{}", path.display()),
                staging_dir,
                options,
            )
        }
        PackageSource::Manifest {
            manifest,
            bin_dir,
            files_dir,
            scripts_dir,
            source_label,
        } => {
            manifest.validate()?;
            let raw_toml = manifest.to_toml_string()?;
            let manifest_sha256 = sha256_hex(raw_toml.as_bytes());
            if let Some(ref expected) = options.expected_sha256 {
                Checksum::sha256(expected)?.verify_bytes(raw_toml.as_bytes())?;
            }
            compile_from_manifest(
                *manifest,
                manifest_sha256,
                ManifestDirs {
                    bin_dir,
                    files_dir,
                    scripts_dir,
                    manifest_base_dir: None,
                },
                source_label,
                staging_dir,
                options,
            )
        }
    }
}

/// Compiles a dry-run [`CompiledPackage`] inside an ephemeral staging directory without installing.
pub fn plan_package(
    source: PackageSource<'_>,
    options: &PrepareOptions,
) -> Outcome<CompiledPackage> {
    let staging = tempdir()?;
    prepare_package(source, staging.path(), options)
}

/// Compiles a standalone single binary file directly into a [`CompiledPackage`] without
/// requiring a manifest file or `.vpkg` container, staging it under `staging_dir`.
pub fn prepare_binary(
    bin: &BinaryInstall<'_>,
    staging_dir: &Path,
    options: &PrepareOptions,
) -> Outcome<CompiledPackage> {
    let meta = fs::symlink_metadata(bin.path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoreError::Installer(format!(
            "binary source {} must be a real regular file",
            bin.path.display()
        )));
    }
    let resolved_name = match bin.bin_name {
        Some(n) => validate_filename(n)?,
        None => {
            let base = bin
                .path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| CoreError::Installer("invalid binary filename".to_owned()))?;
            validate_filename(base)?
        }
    };

    fs::create_dir_all(staging_dir)?;
    let bytes = fs::read(bin.path)?;
    let bin_sha = sha256_hex(&bytes);
    fs::write(staging_dir.join(&resolved_name), &bytes)?;

    let pkg_name = bin.id.as_str().to_owned();
    let manifest = VaelManifest {
        schema_version: 1,
        package: PackageMetadata {
            id: bin.id.clone(),
            name: pkg_name,
            version: bin.version.to_owned(),
            kind: PackageKind::Package,
            description: None,
            homepage: None,
            license: None,
            authors: Vec::new(),
            aliases: Vec::new(),
            tags: Vec::new(),
        },
        demands: ManifestDemands::default(),
        dependencies: Vec::new(),
        targets: Vec::new(),
        sources: Vec::new(),
        install: InstallSpec {
            bin: Some(BinEntry::Path(resolved_name)),
            ..Default::default()
        },
    };
    manifest.validate()?;
    let actions = compile_actions(
        &manifest,
        None,
        &BTreeMap::new(),
        &[],
        options.scope,
        &options.target,
    )?;

    Ok(CompiledPackage {
        plan: InstallPlan {
            package_id: bin.id.clone(),
            version: bin.version.to_owned(),
            target: options.target.clone(),
            scope: options.scope,
            demands: ManifestDemands::default(),
            actions,
        },
        manifest,
        source_label: format!("bin:{}", bin.path.display()),
        manifest_sha256: bin_sha,
        uninstall_script: None,
    })
}

/// Installs a standalone binary file transactionally against `roots` and `journal`.
pub fn install_binary<J: InstallJournal>(
    bin: &BinaryInstall<'_>,
    roots: &PlatformRoots,
    journal: &mut J,
    options: &PrepareOptions,
    force_overwrite: bool,
    sandboxed: bool,
) -> Outcome<(CompiledPackage, InstallReport)> {
    let staging = tempdir()?;
    let compiled = prepare_binary(bin, staging.path(), options)?;
    let install_opts = compiled.install_options(force_overwrite, sandboxed);
    let report = execute_plan(
        &compiled.plan,
        staging.path(),
        roots,
        journal,
        &install_opts,
    )?;
    Ok((compiled, report))
}

/// Prepares `source` into an ephemeral staging directory and executes it transactionally
/// against `roots` and `journal`.
pub fn install_package<J: InstallJournal>(
    source: PackageSource<'_>,
    roots: &PlatformRoots,
    journal: &mut J,
    options: &PrepareOptions,
    force_overwrite: bool,
    sandboxed: bool,
) -> Outcome<(CompiledPackage, InstallReport)> {
    let staging = tempdir()?;
    let compiled = prepare_package(source, staging.path(), options)?;
    let report = execute_compiled_install(
        &compiled,
        staging.path(),
        roots,
        journal,
        &compiled.install_options(force_overwrite, sandboxed),
    )?;
    Ok((compiled, report))
}

/// Executes an already-compiled package and atomically records its install and uninstall data.
pub fn execute_compiled_install<J: InstallJournal>(
    compiled: &CompiledPackage,
    staging_dir: &Path,
    roots: &PlatformRoots,
    store: &mut J,
    opts: &InstallOptions,
) -> Outcome<InstallReport> {
    execute_compiled_install_with_metadata(compiled, staging_dir, roots, store, opts, &[], true)
}

/// Executes a compiled package and atomically records its manifest and dependency metadata.
pub fn execute_compiled_install_with_metadata<J: InstallJournal>(
    compiled: &CompiledPackage,
    staging_dir: &Path,
    roots: &PlatformRoots,
    store: &mut J,
    opts: &InstallOptions,
    deps: &[vaelget_core::InstalledDependency],
    explicit: bool,
) -> Outcome<InstallReport> {
    let manifest_toml = compiled.manifest.to_toml_string()?;
    let existing = if opts.force_overwrite {
        store.get_artifacts(&compiled.plan.package_id, opts.scope)?
    } else {
        Vec::new()
    };
    execute_plan_with_commit(
        &compiled.plan,
        staging_dir,
        roots,
        opts,
        &existing,
        |artifacts| {
            let pkg_record = vaelget_core::InstalledPackage {
                id: compiled.plan.package_id.as_str().to_owned(),
                scope: opts.scope,
                version: compiled.plan.version.clone(),
                kind: opts.package_kind.clone(),
                source: opts.source_label.clone(),
                manifest_sha256: opts.manifest_sha256.clone(),
                installed_at: now_epoch_string(),
            };
            store.record_install_bundle(&vaelget_core::InstallBundleCommit {
                package: pkg_record,
                artifacts: artifacts.to_vec(),
                manifest_toml: Some(manifest_toml.clone()),
                dependencies: deps.to_vec(),
                explicit,
                uninstall_script: compiled.uninstall_script.clone(),
            })
        },
    )
}

fn enforce_prepare_policy(manifest: &VaelManifest, options: &PrepareOptions) -> Outcome<()> {
    if options.deny_scripts
        && (manifest.demands.script
            || manifest.install.script.is_some()
            || manifest.install.uninstall_script.is_some())
    {
        return Err(CoreError::Installer(
            "manifest declares an install/uninstall script, which is blocked by --deny-scripts"
                .to_owned(),
        ));
    }
    if options.deny_services && (manifest.demands.services || !manifest.install.services.is_empty())
    {
        return Err(CoreError::Installer(
            "manifest declares OS service entries, which are blocked by --deny-services".to_owned(),
        ));
    }
    if options.deny_scheduled_tasks
        && (manifest.demands.scheduled_tasks || !manifest.install.scheduled_tasks.is_empty())
    {
        return Err(CoreError::Installer(
            "manifest declares scheduled tasks, which are blocked by --deny-scheduled-tasks"
                .to_owned(),
        ));
    }
    if options.deny_kill_processes
        && (!manifest.demands.kill_processes.is_empty()
            || !manifest.install.kill_processes.is_empty())
    {
        return Err(CoreError::Installer(
            "manifest declares process termination, which is blocked by --deny-kill-processes"
                .to_owned(),
        ));
    }
    if !options.features.install_services
        && (manifest.demands.services || !manifest.install.services.is_empty())
    {
        return Err(CoreError::Installer(
            "OS service installation is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !options.features.install_scheduled_tasks
        && (manifest.demands.scheduled_tasks || !manifest.install.scheduled_tasks.is_empty())
    {
        return Err(CoreError::Installer(
            "scheduled task installation is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !options.features.kill_processes
        && (!manifest.demands.kill_processes.is_empty()
            || !manifest.install.kill_processes.is_empty())
    {
        return Err(CoreError::Installer(
            "process termination is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !options.features.register_file_extensions && !manifest.install.file_extensions.is_empty() {
        return Err(CoreError::Installer(
            "file extension registration is disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !options.features.desktop_shortcuts && !manifest.install.desktop_icons.is_empty() {
        return Err(CoreError::Installer(
            "desktop shortcuts are disabled in configuration/CLI flags".to_owned(),
        ));
    }
    if !options.features.menu_entries && !manifest.install.menu_entries.is_empty() {
        return Err(CoreError::Installer(
            "menu entries are disabled in configuration/CLI flags".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(feature = "vpkg")]
fn compile_unpacked_vpkg(
    unpacked: vaelget_vpkg::UnpackedVpkg,
    staging_dir: &Path,
    options: &PrepareOptions,
    source_label: String,
) -> Outcome<CompiledPackage> {
    enforce_prepare_policy(&unpacked.manifest, options)?;
    match unpacked.manifest.package.kind {
        PackageKind::Meta => {
            return Err(CoreError::Manifest(
                "metapackage .vpkg requires a registry resolver to expand [[targets]]".to_owned(),
            ));
        }
        PackageKind::External => {
            let ext_source = unpacked.manifest.resolve_external_source(&options.target)?;
            fetch_and_extract_external_with_hosts(
                ext_source,
                staging_dir,
                options.allow_file_urls,
                &options.allowed_external_hosts,
            )?;
        }
        PackageKind::Package => {}
    }

    let actions = compile_actions_with_capabilities(
        &unpacked.manifest,
        unpacked.install_script.as_ref(),
        &unpacked.script_modules,
        &unpacked.staging_files,
        options.scope,
        &options.target,
        &options.accepted_script_modules,
    )?;

    let uninstall_script =
        capture_uninstall(&unpacked.manifest, options.scope, &unpacked.script_modules)?;
    Ok(CompiledPackage {
        plan: InstallPlan {
            package_id: unpacked.manifest.package.id.clone(),
            version: unpacked.manifest.package.version.clone(),
            target: options.target.clone(),
            scope: options.scope,
            demands: unpacked.manifest.demands.clone(),
            actions,
        },
        manifest: unpacked.manifest,
        source_label,
        manifest_sha256: unpacked.archive_sha256,
        uninstall_script,
    })
}

fn compile_from_manifest(
    manifest: VaelManifest,
    mut manifest_sha256: String,
    dirs: ManifestDirs<'_>,
    source_label: String,
    staging_dir: &Path,
    options: &PrepareOptions,
) -> Outcome<CompiledPackage> {
    enforce_prepare_policy(&manifest, options)?;
    let mut staging_files = Vec::new();
    match manifest.package.kind {
        PackageKind::Meta => {
            return Err(CoreError::Manifest(
                "standalone metapackage requires --registry to resolve target packages".to_owned(),
            ));
        }
        PackageKind::External => {
            let ext = manifest.resolve_external_source(&options.target)?;
            manifest_sha256 = fetch_and_extract_external_with_hosts(
                ext,
                staging_dir,
                options.allow_file_urls,
                &options.allowed_external_hosts,
            )?;
        }
        PackageKind::Package => {
            if let Some(bdir) = dirs.bin_dir {
                let meta = fs::symlink_metadata(bdir)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CoreError::Archive(format!(
                        "{} must be a real directory",
                        bdir.display()
                    )));
                }
                let bin_dst = staging_dir.join("bin");
                fs::create_dir_all(&bin_dst)?;
                let mut rel_bins = Vec::new();
                copy_dir_into_staging(bdir, &bin_dst, Path::new(""), &mut rel_bins)?;
                for rel in rel_bins {
                    staging_files.push(format!("bin/{rel}"));
                }
            }
            if let Some(dir) = dirs.files_dir {
                let meta = fs::symlink_metadata(dir)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CoreError::Archive(format!(
                        "{} must be a real directory",
                        dir.display()
                    )));
                }
                copy_dir_into_staging(dir, staging_dir, Path::new(""), &mut staging_files)?;
            }
        }
    }

    let mut script_modules = BTreeMap::new();
    if let Some(sdir) = dirs.scripts_dir
        && sdir.is_dir()
        && dirs.manifest_base_dir != Some(sdir)
    {
        collect_script_modules(sdir, sdir, &mut script_modules)?;
    }

    let script_pair = match &manifest.install.script {
        Some(rel) => Some(load_manifest_script(
            rel,
            dirs.scripts_dir,
            dirs.manifest_base_dir,
            &mut script_modules,
        )?),
        None => None,
    };
    if let Some(rel) = &manifest.install.uninstall_script {
        load_manifest_script(
            rel,
            dirs.scripts_dir,
            dirs.manifest_base_dir,
            &mut script_modules,
        )?;
    }
    let uninstall_script = capture_uninstall(&manifest, options.scope, &script_modules)?;

    let actions = compile_actions_with_capabilities(
        &manifest,
        script_pair.as_ref(),
        &script_modules,
        &staging_files,
        options.scope,
        &options.target,
        &options.accepted_script_modules,
    )?;

    Ok(CompiledPackage {
        plan: InstallPlan {
            package_id: manifest.package.id.clone(),
            version: manifest.package.version.clone(),
            target: options.target.clone(),
            scope: options.scope,
            demands: manifest.demands.clone(),
            actions,
        },
        manifest,
        source_label,
        manifest_sha256,
        uninstall_script,
    })
}

fn capture_uninstall(
    manifest: &VaelManifest,
    scope: InstallScope,
    modules: &BTreeMap<String, Vec<u8>>,
) -> Outcome<Option<StoredUninstallScript>> {
    let Some(rel) = &manifest.install.uninstall_script else {
        return Ok(None);
    };
    validate_relative_path(rel)?;
    let normalized = rel.strip_prefix("scripts/").unwrap_or(rel);
    let bytes = modules
        .get(&format!("scripts/{normalized}"))
        .ok_or_else(|| CoreError::Installer(format!("uninstall script {rel:?} was not found")))?
        .clone();
    let helper_files_json =
        serde_json::to_string(modules).map_err(|e| CoreError::Installer(e.to_string()))?;
    let manifest_toml = manifest.to_toml_string()?;
    let script_sha256 = vaelget_core::uninstall_bundle_sha256(
        normalized,
        &bytes,
        &helper_files_json,
        &manifest_toml,
    );
    Ok(Some(StoredUninstallScript {
        package_id: manifest.package.id.as_str().to_owned(),
        scope,
        script_rel_path: normalized.to_owned(),
        script_sha256,
        script_bytes: bytes,
        helper_files_json,
        manifest_toml,
    }))
}

fn load_manifest_script(
    rel: &str,
    scripts_dir: Option<&Path>,
    manifest_base_dir: Option<&Path>,
    script_modules: &mut BTreeMap<String, Vec<u8>>,
) -> Outcome<(String, Vec<u8>)> {
    validate_relative_path(rel)?;
    let norm_rel = rel.strip_prefix("scripts/").unwrap_or(rel).to_owned();

    let mut candidates = Vec::new();
    if let Some(base) = manifest_base_dir {
        candidates.push(base.join(rel));
        candidates.push(base.join("scripts").join(&norm_rel));
    }
    if let Some(sdir) = scripts_dir {
        candidates.push(sdir.join(&norm_rel));
        candidates.push(sdir.join(rel));
    }

    for candidate in candidates {
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CoreError::Installer(format!(
                    "refusing symlink script {}",
                    candidate.display()
                )));
            }
            Ok(meta) if meta.is_file() => {
                crate::safety::verify_no_symlinks_path(None, &candidate)?;
                let bytes = fs::read(&candidate)?;
                script_modules
                    .entry(format!("scripts/{norm_rel}"))
                    .or_insert_with(|| bytes.clone());
                return Ok((norm_rel, bytes));
            }
            _ => {}
        }
    }

    Err(CoreError::Installer(format!(
        "declared install.script {rel:?} was not found"
    )))
}

/// Compiles declarative actions and optional install script into a `[demands]`-validated plan.
pub fn compile_actions(
    manifest: &VaelManifest,
    install_script: Option<&(String, Vec<u8>)>,
    script_modules: &BTreeMap<String, Vec<u8>>,
    staging_files: &[String],
    scope: InstallScope,
    target: &TargetTriple,
) -> Outcome<Vec<InstallAction>> {
    compile_actions_with_capabilities(
        manifest,
        install_script,
        script_modules,
        staging_files,
        scope,
        target,
        &BTreeSet::new(),
    )
}

/// Compiles declarative actions and optional install script with explicit privileged script
/// module grants (`accepted_script_modules`).
pub fn compile_actions_with_capabilities(
    manifest: &VaelManifest,
    install_script: Option<&(String, Vec<u8>)>,
    script_modules: &BTreeMap<String, Vec<u8>>,
    staging_files: &[String],
    scope: InstallScope,
    target: &TargetTriple,
    accepted_script_modules: &BTreeSet<String>,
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

    #[cfg_attr(not(feature = "script"), allow(unused_mut))]
    let mut actions = compile_declarative_actions_for_target(&manifest.install, target, &vars)?;

    if let Some((script_rel, script_bytes)) = install_script {
        #[cfg(feature = "script")]
        {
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
            let caps = ScriptCapabilities {
                accepted_modules: accepted_script_modules.clone(),
            };
            let out = run_install_script_with_capabilities(
                script_rel,
                script_bytes,
                script_modules,
                &ctx,
                &ScriptOptions::default(),
                scope,
                &manifest.demands,
                &caps,
            )?;
            actions.extend(out.actions);
        }
        #[cfg(not(feature = "script"))]
        {
            let _ = (
                script_rel,
                script_bytes,
                script_modules,
                staging_files,
                vars,
                accepted_script_modules,
            );
            return Err(CoreError::Unsupported(
                "manifest declares install.script, but `vaelget-installer` was built without the `script` feature",
            ));
        }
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
        if meta.file_type().is_symlink() {
            return Err(CoreError::Archive(format!(
                "refusing symlink in package files dir: {}",
                entry.path().display()
            )));
        }
        if meta.is_dir() {
            fs::create_dir_all(dst_root.join(&next_rel))?;
            copy_dir_into_staging(src_root, dst_root, &next_rel, recorded)?;
        } else if meta.is_file() {
            let dst = dst_root.join(&next_rel);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            fs::copy(entry.path(), &dst)?;
            recorded.push(next_rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn collect_script_modules(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Outcome<()> {
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(CoreError::Archive(format!(
            "refusing non-directory/symlink in scripts dir: {}",
            dir.display()
        )));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Archive(format!(
                "refusing symlink in scripts dir: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_script_modules(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| CoreError::Installer("failed to strip scripts root".to_owned()))?
                .to_string_lossy()
                .replace('\\', "/");
            validate_relative_path(&rel)?;
            out.insert(format!("scripts/{rel}"), fs::read(&path)?);
        }
    }
    Ok(())
}
