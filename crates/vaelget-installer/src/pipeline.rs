//! Unified end-to-end package preparation, planning, and installation pipeline.
//!
//! Accepts embedded `.vpkg` archives (file path or raw bytes), manifest-only
//! `.vpkg` containers, standalone manifest files, or in-memory [`VaelManifest`]
//! definitions—making `vaelget-installer` directly usable by standalone embedders
//! such as `vaelhearth` without `vget`, SQLite, or registry crates.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tempfile::tempdir;
use vaelget_config::PlatformRoots;
use vaelget_core::{
    Checksum, CoreError, InstallJournal, InstallScope, Outcome, TargetTriple, sha256_hex,
    validate_relative_path,
};
use vaelget_manifest::{
    InstallAction, InstallPlan, ManifestFormat, PackageKind, VaelManifest,
    compile_declarative_actions, validate_action_with_demands,
};
#[cfg(feature = "script")]
use vaelget_script::{ScriptContext, ScriptOptions, run_install_script_with_demands};

use crate::download::fetch_and_extract_external;
use crate::{InstallOptions, InstallReport, execute_plan};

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
    /// sibling `files/` and `scripts/` directories.
    ManifestFile(&'a Path),
    /// In-memory [`VaelManifest`] with optional local payload/script directories.
    Manifest {
        /// Parsed or programmatically constructed manifest.
        manifest: Box<VaelManifest>,
        /// Optional local payload files directory (for `kind = "package"`).
        files_dir: Option<&'a Path>,
        /// Optional scripts directory containing `install.script` and helper modules.
        scripts_dir: Option<&'a Path>,
        /// Human-readable origin label recorded in the [`InstallJournal`].
        source_label: String,
    },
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
}

impl Default for PrepareOptions {
    fn default() -> Self {
        Self {
            scope: InstallScope::User,
            target: TargetTriple::current(),
            allow_file_urls: false,
            expected_sha256: None,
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
}

impl CompiledPackage {
    /// Returns the package kind (`package`, `external`, or `meta`).
    pub fn package_kind(&self) -> PackageKind {
        self.manifest.package.kind
    }

    /// Builds [`InstallOptions`] matching this compiled package for [`execute_plan`].
    pub fn install_options(&self, force_overwrite: bool, sandboxed: bool) -> InstallOptions {
        InstallOptions {
            scope: self.plan.scope,
            target_os: self.plan.target.os,
            package_kind: self.manifest.package.kind.as_str().to_owned(),
            source_label: self.source_label.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            force_overwrite,
            sandboxed,
            demands: self.plan.demands.clone(),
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
            let files_dir = base_dir.join("files");
            let scripts_dir = base_dir.join("scripts");
            compile_from_manifest(
                manifest,
                manifest_sha256,
                if files_dir.is_dir() {
                    Some(files_dir.as_path())
                } else {
                    None
                },
                if scripts_dir.is_dir() {
                    Some(scripts_dir.as_path())
                } else {
                    Some(base_dir)
                },
                Some(base_dir),
                format!("file:{}", path.display()),
                staging_dir,
                options,
            )
        }
        PackageSource::Manifest {
            manifest,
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
                files_dir,
                scripts_dir,
                None,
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

#[cfg(feature = "vpkg")]
fn compile_unpacked_vpkg(
    unpacked: vaelget_vpkg::UnpackedVpkg,
    staging_dir: &Path,
    options: &PrepareOptions,
    source_label: String,
) -> Outcome<CompiledPackage> {
    match unpacked.manifest.package.kind {
        PackageKind::Meta => {
            return Err(CoreError::Manifest(
                "metapackage .vpkg requires a registry resolver to expand [[targets]]".to_owned(),
            ));
        }
        PackageKind::External => {
            let ext_source = unpacked.manifest.resolve_external_source(&options.target)?;
            fetch_and_extract_external(ext_source, staging_dir, options.allow_file_urls)?;
        }
        PackageKind::Package => {}
    }

    let actions = compile_actions(
        &unpacked.manifest,
        unpacked.install_script.as_ref(),
        &unpacked.script_modules,
        &unpacked.staging_files,
        options.scope,
        &options.target,
    )?;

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
    })
}

#[allow(clippy::too_many_arguments)]
fn compile_from_manifest(
    manifest: VaelManifest,
    mut manifest_sha256: String,
    files_dir: Option<&Path>,
    scripts_dir: Option<&Path>,
    manifest_base_dir: Option<&Path>,
    source_label: String,
    staging_dir: &Path,
    options: &PrepareOptions,
) -> Outcome<CompiledPackage> {
    let mut staging_files = Vec::new();
    match manifest.package.kind {
        PackageKind::Meta => {
            return Err(CoreError::Manifest(
                "standalone metapackage requires --registry to resolve target packages".to_owned(),
            ));
        }
        PackageKind::External => {
            let ext = manifest.resolve_external_source(&options.target)?;
            manifest_sha256 =
                fetch_and_extract_external(ext, staging_dir, options.allow_file_urls)?;
        }
        PackageKind::Package => {
            if let Some(dir) = files_dir {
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
    if let Some(sdir) = scripts_dir
        && sdir.is_dir()
        && manifest_base_dir != Some(sdir)
    {
        collect_script_modules(sdir, sdir, &mut script_modules)?;
    }

    let script_pair = match &manifest.install.script {
        Some(rel) => Some(load_manifest_script(
            rel,
            scripts_dir,
            manifest_base_dir,
            &mut script_modules,
        )?),
        None => None,
    };

    let actions = compile_actions(
        &manifest,
        script_pair.as_ref(),
        &script_modules,
        &staging_files,
        options.scope,
        &options.target,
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
    })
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
    let mut actions = compile_declarative_actions(&manifest.install, &vars)?;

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
        #[cfg(not(feature = "script"))]
        {
            let _ = (
                script_rel,
                script_bytes,
                script_modules,
                staging_files,
                vars,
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
