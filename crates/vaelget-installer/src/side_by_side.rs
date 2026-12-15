//! Side-by-side multi-version package installation and shim switching
//! (similar to `mise` / `vaelhearth`).
//!
//! Each version installs isolated under `<installs>/<package-id>/<version>/`,
//! with active binary shims projected into the scope's shared `SafeRoot::Bin`
//! (`~/.local/bin`, `/usr/local/bin`, `%LOCALAPPDATA%\Vaelget\bin`, etc.).
#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};
use tempfile::tempdir;
use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    CoreError, InstallJournal, InstallScope, InstalledVersion, Outcome, PackageId, SafeRoot,
    TargetOs, now_epoch_string, validate_filename,
};

use crate::env::MAX_MANAGED_ENV_FILE_BYTES;
use crate::pipeline::{
    BinaryInstall, CompiledPackage, PackageSource, PrepareOptions, prepare_binary, prepare_package,
};
use crate::safety::{
    atomic_write_bytes, ensure_removable_permissions, is_symlink_or_reparse,
    read_regular_file_confined_from_anchor, remove_regular_file_confined_from_anchor,
    resolve_contained_file, verify_no_symlinks_from_anchor, verify_no_symlinks_path,
};
use crate::{
    InstallReport, deregister_slot_owner_locked, execute_plan_with_commit,
    remove_empty_directory_tree, remove_package_dir_nonrecursive, revert_artifact, slot_owner_key,
};

/// Result returned by [`install_side_by_side`] and [`install_binary_side_by_side`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SideBySideInstallReport {
    /// Stored version record (including `install_dir`, `bins`, and `active` state).
    pub version: InstalledVersion,
    /// Underlying transactional install report for the versioned slot.
    pub report: InstallReport,
}

/// Resolved binary and managed environment directories for a project scope.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProjectEnvPaths {
    /// Ordered `<vael_data_home>/installs/vpkg/<id>/<version>/bin` directories to prepend to `PATH`.
    pub bin_dirs: Vec<PathBuf>,
    /// Managed environment directories (`<version_dir>/env`) for active project packages.
    pub env_dirs: Vec<PathBuf>,
}

/// Lexically normalizes a path (resolving `.`/`..` components) without
/// touching the filesystem or following symlinks.
fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn reject_symlink_component(path: &Path) -> Outcome<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(CoreError::Installer(format!(
            "refusing symlinked project environment directory {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CoreError::Io(e)),
    }
}

/// Resolves active versioned `bin` and `env` directories for `InstallScope::Project`
/// from a journal (such as `vaelget_state::StateStore`), matching Vaelget's shared
/// `$VAEL_DATA_HOME` / `~/.local/share/vael/installs/vpkg/<id>/<version>/` store layout.
///
/// Ordering is deterministic (journal order) and deduplicated. The result never
/// includes `~/.local/bin` or host shims.
/// Returned paths are validated at resolution time, but directories are not
/// pinned for later PATH activation or subsequent shell process lifetimes.
pub fn resolve_project_env_paths(
    journal: &(impl InstallJournal + ?Sized),
    os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
) -> Outcome<ProjectEnvPaths> {
    let scope = InstallScope::Project;
    let mut bin_dirs: Vec<PathBuf> = Vec::new();
    let mut env_dirs: Vec<PathBuf> = Vec::new();
    let push_unique = |list: &mut Vec<PathBuf>, item: PathBuf| {
        if !list.contains(&item) {
            list.push(item);
        }
    };

    // Trusted anchor for the full-ancestor walk: the sandbox root itself, or
    // (outside a sandbox) the resolved vael data home. Every component from
    // the anchor down through `vael`/`installs`/`vpkg`/<id>/<version>/`bin`|
    // `env` must not be a symlink; checking only the slot, its parent, or the
    // final `bin`/`env` would let an intermediate symlink escape the store.
    let anchor = match sandbox_root {
        Some(root) => {
            reject_symlink_component(root)?;
            root.to_path_buf()
        }
        None => {
            let vael_data_home = PlatformRoots::vael_data_home(os, bases, None)?;
            reject_symlink_component(&vael_data_home)?;
            vael_data_home
        }
    };

    for version in journal.list_versions(None, Some(scope))? {
        if version.active {
            let id = PackageId::new(&version.id)?;
            let expected = PlatformRoots::version_dir_with_project(
                scope,
                os,
                bases,
                &id,
                &version.version,
                sandbox_root,
                project_root,
            )?;
            // Also derive via resolve_versioned_with_project so the canonical
            // slot is checked against the full versioned roots layout.
            let versioned = PlatformRoots::resolve_versioned_with_project(
                scope,
                os,
                bases,
                &id,
                &version.version,
                sandbox_root,
                project_root,
            )?;
            let expected_bin = versioned.get(SafeRoot::Bin).to_path_buf();
            let install_dir = PathBuf::from(&version.install_dir);
            if normalize_lexical(&install_dir) != normalize_lexical(&expected)
                || install_dir.join("bin") != expected_bin
                    && normalize_lexical(&install_dir.join("bin"))
                        != normalize_lexical(&expected_bin)
            {
                return Err(CoreError::Installer(format!(
                    "journal install_dir for {}@{} does not match canonical project slot",
                    id, version.version
                )));
            }
            verify_no_symlinks_from_anchor(&anchor, &install_dir)?;
            verify_no_symlinks_from_anchor(&anchor, &install_dir.join("bin"))?;
            verify_no_symlinks_from_anchor(&anchor, &install_dir.join("env"))?;
            push_unique(&mut bin_dirs, install_dir.join("bin"));
            push_unique(&mut env_dirs, install_dir.join("env"));
        }
    }
    for package in journal.list_installed_packages(Some(scope))? {
        let id = PackageId::new(&package.id)?;
        let versioned = PlatformRoots::resolve_versioned_with_project(
            scope,
            os,
            bases,
            &id,
            &package.version,
            sandbox_root,
            project_root,
        )?;
        let bin_dir = versioned.get(SafeRoot::Bin).to_path_buf();
        let env_dir = versioned.get(SafeRoot::Env).to_path_buf();
        // Same full-ancestor walk as the journal loop above: the fallback
        // must reject symlinks at every component, not only final bin/env.
        verify_no_symlinks_from_anchor(&anchor, &bin_dir)?;
        verify_no_symlinks_from_anchor(&anchor, &env_dir)?;
        push_unique(&mut bin_dirs, bin_dir);
        push_unique(&mut env_dirs, env_dir);
    }

    Ok(ProjectEnvPaths { bin_dirs, env_dirs })
}

/// Removes every `PATH` entry naming `dir`, comparing canonical paths when available.
pub fn strip_dir_from_path(path_env: &str, dir: &Path) -> String {
    let canonical = fs::canonicalize(dir).ok();
    let kept = std::env::split_paths(std::ffi::OsStr::new(path_env)).filter(|entry| {
        let same = canonical
            .as_ref()
            .and_then(|wanted| fs::canonicalize(entry).ok().map(|got| got == *wanted))
            .unwrap_or_else(|| entry == dir);
        !same
    });
    std::env::join_paths(kept)
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Installs `source` into an isolated side-by-side directory `<installs>/<id>/<version>/`
/// for `options.scope` and records it in `journal`. When `activate` is `true`, updates the
/// shared `SafeRoot::Bin` shims to point to this version.
pub fn install_side_by_side<J: InstallJournal>(
    source: PackageSource<'_>,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    journal: &mut J,
    options: &PrepareOptions,
    activate: bool,
    force_overwrite: bool,
) -> Outcome<SideBySideInstallReport> {
    let staging = tempdir()?;
    let compiled = prepare_package(source, staging.path(), options)?;
    commit_compiled_side_by_side(
        compiled,
        staging.path(),
        bases,
        sandbox_root,
        journal,
        activate,
        force_overwrite,
    )
}

/// Installs a single standalone binary side-by-side (`<installs>/<id>/<version>/bin/<bin_name>`)
/// for `options.scope` without needing any manifest file or `.vpkg` archive.
pub fn install_binary_side_by_side<J: InstallJournal>(
    bin: &BinaryInstall<'_>,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    journal: &mut J,
    options: &PrepareOptions,
    activate: bool,
    force_overwrite: bool,
) -> Outcome<SideBySideInstallReport> {
    install_binary_side_by_side_with_project(
        bin,
        bases,
        sandbox_root,
        None,
        journal,
        options,
        activate,
        force_overwrite,
    )
}

/// Installs a standalone binary side-by-side within the requested project or host scope.
#[allow(clippy::too_many_arguments)]
pub fn install_binary_side_by_side_with_project<J: InstallJournal>(
    bin: &BinaryInstall<'_>,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
    journal: &mut J,
    options: &PrepareOptions,
    activate: bool,
    force_overwrite: bool,
) -> Outcome<SideBySideInstallReport> {
    let staging = tempdir()?;
    let compiled = prepare_binary(bin, staging.path(), options)?;
    commit_compiled_side_by_side_with_project(
        compiled,
        staging.path(),
        bases,
        sandbox_root,
        project_root,
        journal,
        activate,
        force_overwrite,
    )
}

/// Commits an already-prepared [`CompiledPackage`] into an isolated side-by-side slot
/// `<installs>/<id>/<version>/` and optionally activates its shims in `SafeRoot::Bin`.
pub fn commit_compiled_side_by_side<J: InstallJournal>(
    compiled: CompiledPackage,
    staging_dir: &Path,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    journal: &mut J,
    activate: bool,
    force_overwrite: bool,
) -> Outcome<SideBySideInstallReport> {
    commit_compiled_side_by_side_with_project(
        compiled,
        staging_dir,
        bases,
        sandbox_root,
        None,
        journal,
        activate,
        force_overwrite,
    )
}

/// Commits a side-by-side package into the selected project or host scope.
#[allow(clippy::too_many_arguments)]
pub fn commit_compiled_side_by_side_with_project<J: InstallJournal>(
    compiled: CompiledPackage,
    staging_dir: &Path,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
    journal: &mut J,
    activate: bool,
    force_overwrite: bool,
) -> Outcome<SideBySideInstallReport> {
    let id = &compiled.manifest.package.id;
    let version = &compiled.manifest.package.version;
    let scope = compiled.plan.scope;
    let os = compiled.plan.target.os;
    let version_dir = PlatformRoots::version_dir_with_project(
        scope,
        os,
        bases,
        id,
        version,
        sandbox_root,
        project_root,
    )?;
    let versioned_roots = PlatformRoots::resolve_versioned_with_project(
        scope,
        os,
        bases,
        id,
        version,
        sandbox_root,
        project_root,
    )?;

    let mut install_opts = compiled.install_options(force_overwrite, sandbox_root.is_some());
    if matches!(scope, InstallScope::Project | InstallScope::User) {
        install_opts.allow_identical_existing = true;
        install_opts.shared_slot_dir = Some(version_dir.clone());
        install_opts.shared_slot_owner = Some(slot_owner_key(scope, project_root)?.to_owned());
    }
    let plan = compiled.plan.clone();

    let existing = if force_overwrite {
        journal.get_version_artifacts(id, version, scope)?
    } else {
        Vec::new()
    };

    let version_bin_dir = versioned_roots.get(SafeRoot::Bin).to_path_buf();
    let prev_active = journal
        .get_version(id, version, scope)?
        .is_some_and(|v| v.active);

    let report = execute_plan_with_commit(
        &plan,
        staging_dir,
        &versioned_roots,
        &install_opts,
        &existing,
        |artifacts| {
            let mut bins = Vec::new();
            for art in artifacts {
                // Generated Windows launchers are artifacts, not independent binaries.
                if art.kind == "bin"
                    && !serde_json::from_str::<serde_json::Value>(&art.metadata_json)
                        .ok()
                        .and_then(|metadata| metadata.get("shim").and_then(|value| value.as_bool()))
                        .unwrap_or(false)
                {
                    let p = Path::new(&art.path);
                    if p.parent() == Some(version_bin_dir.as_path())
                        && let Some(fname) = p.file_name().and_then(|s| s.to_str())
                        && !bins.contains(&fname.to_owned())
                    {
                        bins.push(fname.to_owned());
                    }
                }
            }
            let record = InstalledVersion {
                id: id.as_str().to_owned(),
                version: version.clone(),
                scope,
                kind: install_opts.package_kind.clone(),
                source: install_opts.source_label.clone(),
                manifest_sha256: install_opts.manifest_sha256.clone(),
                install_dir: version_dir.to_string_lossy().into_owned(),
                bins,
                active: prev_active,
                installed_at: now_epoch_string(),
            };
            journal.record_version(&record, artifacts)
        },
    )?;

    let version_record = if activate {
        activate_version_with_project(
            id,
            version,
            scope,
            os,
            bases,
            sandbox_root,
            project_root,
            journal,
        )?
    } else {
        journal
            .get_version(id, version, scope)?
            .ok_or_else(|| CoreError::Installer("installed version record vanished".to_owned()))?
    };

    Ok(SideBySideInstallReport {
        version: version_record,
        report,
    })
}

/// Switches the active shims in `SafeRoot::Bin` for `(id, scope)` to point to `version`,
/// removing stale shims left behind by a previously active version.
pub fn activate_version<J: InstallJournal>(
    id: &PackageId,
    version: &str,
    scope: InstallScope,
    target_os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    journal: &mut J,
) -> Outcome<InstalledVersion> {
    activate_version_with_project(
        id,
        version,
        scope,
        target_os,
        bases,
        sandbox_root,
        None,
        journal,
    )
}

/// Activates a side-by-side version using project-confined roots when requested.
#[allow(clippy::too_many_arguments)]
pub fn activate_version_with_project<J: InstallJournal>(
    id: &PackageId,
    version: &str,
    scope: InstallScope,
    target_os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
    journal: &mut J,
) -> Outcome<InstalledVersion> {
    let target = journal.get_version(id, version, scope)?.ok_or_else(|| {
        CoreError::Installer(format!(
            "version {} {} ({}) is not installed",
            id, version, scope
        ))
    })?;

    if scope == InstallScope::Project {
        journal.set_active_version(id, version, scope)?;
        return journal
            .get_version(id, version, scope)?
            .ok_or_else(|| CoreError::Installer("activated version record vanished".to_owned()));
    }

    let expected_install_dir = PlatformRoots::version_dir_with_project(
        scope,
        target_os,
        bases,
        id,
        version,
        sandbox_root,
        project_root,
    )?;
    if normalize_lexical(Path::new(&target.install_dir)) != normalize_lexical(&expected_install_dir)
    {
        return Err(CoreError::Installer(format!(
            "journal install_dir for {}@{} does not match canonical slot",
            id, version
        )));
    }
    let anchor = match sandbox_root {
        Some(root) => {
            reject_symlink_component(root)?;
            root.to_path_buf()
        }
        None if scope == InstallScope::User => {
            let data_home = PlatformRoots::vael_data_home(target_os, bases, None)?;
            reject_symlink_component(&data_home)?;
            data_home
        }
        None => {
            let installs = PlatformRoots::installs_root_with_project(
                scope,
                target_os,
                bases,
                None,
                project_root,
            )?;
            reject_symlink_component(&installs)?;
            installs
        }
    };

    let all_versions = journal.list_versions(Some(id), Some(scope))?;
    let shim_dir =
        PlatformRoots::shims_dir_with_project(scope, target_os, bases, sandbox_root, project_root)?;

    // Collect binary names from previously active version(s) that are no longer provided by target.
    let target_bins: BTreeSet<&str> = target.bins.iter().map(String::as_str).collect();
    for old in &all_versions {
        if old.active && old.version != version {
            for old_bin in &old.bins {
                if !target_bins.contains(old_bin.as_str()) {
                    remove_shim_file(&shim_dir, old_bin, target_os)?;
                }
            }
        }
    }

    let mut created_dirs = Vec::new();
    let version_bin_dir = Path::new(&target.install_dir).join("bin");
    verify_no_symlinks_from_anchor(&anchor, &version_bin_dir)?;
    for bin_name in &target.bins {
        let safe_bin = validate_filename(bin_name)?;
        let target_exe = version_bin_dir.join(&safe_bin);
        write_version_shim(
            &shim_dir,
            &safe_bin,
            &target_exe,
            target_os,
            &mut created_dirs,
        )?;
    }

    let shared_env_dir = PlatformRoots::resolve_with_project(
        scope,
        target_os,
        bases,
        id,
        sandbox_root,
        project_root,
    )?
    .get(SafeRoot::Env)
    .to_path_buf();
    let shared_env_anchor = sandbox_root.unwrap_or(&shared_env_dir);
    let version_env_dir = Path::new(&target.install_dir).join("env");
    verify_no_symlinks_from_anchor(shared_env_anchor, &shared_env_dir)?;
    for fname in managed_env_filenames(id) {
        if let Some(bytes) = read_regular_file_confined_from_anchor(
            &anchor,
            &version_env_dir,
            &fname,
            MAX_MANAGED_ENV_FILE_BYTES,
        )? {
            let dest =
                resolve_contained_file(&shared_env_dir, Path::new(&fname), &mut created_dirs)?;
            let _ = atomic_write_bytes(&dest, &bytes, false, true)?;
        } else {
            remove_env_file(shared_env_anchor, &shared_env_dir, &fname)?;
        }
    }

    journal.set_active_version(id, version, scope)?;
    journal
        .get_version(id, version, scope)?
        .ok_or_else(|| CoreError::Installer("activated version record vanished".to_owned()))
}

/// Uninstalls a single side-by-side version `(id, version, scope)` cleanly.
///
/// If the removed version was currently active, removes its shared shims and
/// automatically switches active shims to the highest remaining installed SemVer version.
pub fn uninstall_version<J: InstallJournal>(
    id: &PackageId,
    version: &str,
    scope: InstallScope,
    target_os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    journal: &mut J,
) -> Outcome<usize> {
    uninstall_version_with_project(
        id,
        version,
        scope,
        target_os,
        bases,
        sandbox_root,
        None,
        journal,
    )
}

/// Removes a side-by-side version and its project-confined activation shim.
#[allow(clippy::too_many_arguments)]
pub fn uninstall_version_with_project<J: InstallJournal>(
    id: &PackageId,
    version: &str,
    scope: InstallScope,
    target_os: TargetOs,
    bases: &PlatformEnvBases,
    sandbox_root: Option<&Path>,
    project_root: Option<&Path>,
    journal: &mut J,
) -> Outcome<usize> {
    let target = journal.get_version(id, version, scope)?.ok_or_else(|| {
        CoreError::Installer(format!(
            "version {} {} ({}) is not installed",
            id, version, scope
        ))
    })?;

    let artifacts = journal.get_version_artifacts(id, version, scope)?;
    let ver_dir = Path::new(&target.install_dir);
    let shared = matches!(scope, InstallScope::Project | InstallScope::User);
    let _lock = if shared {
        Some(crate::SlotLockGuard::acquire(ver_dir)?)
    } else {
        None
    };
    let owner = if shared {
        Some(slot_owner_key(scope, project_root)?)
    } else {
        None
    };
    let last_owner = if let Some(owner) = owner.as_deref() {
        deregister_slot_owner_locked(ver_dir, owner, _lock.as_ref().expect("shared lock"))?
    } else {
        true
    };
    let mut removed = 0usize;
    let cleanup = (|| -> Outcome<()> {
        for art in artifacts.iter().rev() {
            if let Some(lock) = &_lock {
                lock.verify_anchored()?;
            }
            if !last_owner && Path::new(&art.path).starts_with(ver_dir) {
                continue;
            }
            let mut final_owner_artifact = art.clone();
            if serde_json::from_str::<serde_json::Value>(&art.metadata_json)
                .ok()
                .and_then(|metadata| metadata.get("shared").and_then(|value| value.as_bool()))
                .unwrap_or(false)
            {
                final_owner_artifact.metadata_json = "{}".to_owned();
            }
            if revert_artifact(&final_owner_artifact)? {
                removed += 1;
            }
        }

        // Remove the empty version root directory (<installs>/<id>/<version>) if leftover.
        if let Some(lock) = &_lock {
            lock.verify_anchored()?;
        }
        if last_owner {
            remove_empty_directory_tree(ver_dir, 0)?;
        }
        if last_owner
            && matches!(scope, InstallScope::Project | InstallScope::User)
            && let Some(package_dir) = ver_dir.parent()
        {
            remove_package_dir_nonrecursive(package_dir);
        }

        journal.remove_version(id, version, scope)?;
        Ok(())
    })();
    if let Err(error) = cleanup {
        if let Some(owner) = owner.as_deref() {
            crate::register_slot_owner_locked(
                ver_dir,
                owner,
                _lock.as_ref().expect("shared lock"),
            )?;
        }
        return Err(error);
    }

    if target.active {
        if scope != InstallScope::Project {
            let shim_dir = PlatformRoots::shims_dir_with_project(
                scope,
                target_os,
                bases,
                sandbox_root,
                project_root,
            )?;
            for bin_name in &target.bins {
                remove_shim_file(&shim_dir, bin_name, target_os)?;
            }
        }

        let mut remaining = journal.list_versions(Some(id), Some(scope))?;
        remaining.sort_by(|a, b| compare_versions(&b.version, &a.version));
        if let Some(next_best) = remaining.first() {
            let _ = activate_version_with_project(
                id,
                &next_best.version,
                scope,
                target_os,
                bases,
                sandbox_root,
                project_root,
                journal,
            )?;
        } else if scope != InstallScope::Project {
            let shared_env_dir = PlatformRoots::resolve_with_project(
                scope,
                target_os,
                bases,
                id,
                sandbox_root,
                project_root,
            )?
            .get(SafeRoot::Env)
            .to_path_buf();
            let shared_env_anchor = sandbox_root.unwrap_or(&shared_env_dir);
            for fname in managed_env_filenames(id) {
                remove_env_file(shared_env_anchor, &shared_env_dir, &fname)?;
            }
        }
    }

    Ok(removed)
}

fn windows_bin_stem(bin_name: &str) -> &str {
    let lower = bin_name.to_ascii_lowercase();
    if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
        &bin_name[..bin_name.len() - 4]
    } else {
        bin_name
    }
}

fn write_version_shim(
    shim_dir: &Path,
    bin_name: &str,
    target_exe: &Path,
    target_os: TargetOs,
    created_dirs: &mut Vec<PathBuf>,
) -> Outcome<()> {
    let target_str = target_exe.to_string_lossy();
    if target_str.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::Installer(
            "versioned binary path contains control characters".to_owned(),
        ));
    }

    if target_os == TargetOs::Windows {
        if target_str.contains('"') {
            return Err(CoreError::Installer(
                "versioned binary path contains quotes".to_owned(),
            ));
        }
        let stem = windows_bin_stem(bin_name);
        let shim_name = validate_filename(&format!("{stem}.cmd"))?;
        let shim_path = resolve_contained_file(shim_dir, Path::new(&shim_name), created_dirs)?;
        let escaped = target_str.replace('%', "%%");
        let body = format!("@echo off\r\n\"{escaped}\" %*\r\n");
        let _ = atomic_write_bytes(&shim_path, body.as_bytes(), false, true)?;
    } else {
        let shim_path = resolve_contained_file(shim_dir, Path::new(bin_name), created_dirs)?;
        let escaped = target_str.replace('\'', "'\"'\"'");
        let body = format!("#!/bin/sh\nexec '{escaped}' \"$@\"\n");
        let _ = atomic_write_bytes(&shim_path, body.as_bytes(), true, true)?;
    }
    Ok(())
}

fn remove_shim_file(shim_dir: &Path, bin_name: &str, target_os: TargetOs) -> Outcome<()> {
    let filename = if target_os == TargetOs::Windows {
        let stem = windows_bin_stem(bin_name);
        validate_filename(&format!("{stem}.cmd"))?
    } else {
        validate_filename(bin_name)?
    };
    let path = shim_dir.join(filename);
    verify_no_symlinks_path(Some(shim_dir), shim_dir)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            return Err(CoreError::Installer(format!(
                "refusing symlink shim removal at {}",
                path.display()
            )));
        }
        Ok(_) => {
            ensure_removable_permissions(&path)?;
            fs::remove_file(&path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CoreError::Io(e)),
    }
    Ok(())
}

fn managed_env_filenames(id: &PackageId) -> [String; 3] {
    [
        format!("vaelget-{}.json", id.as_str()),
        format!("vaelget-{}.sh", id.as_str()),
        format!("vaelget-{}.ps1", id.as_str()),
    ]
}

fn remove_env_file(anchor: &Path, env_dir: &Path, filename: &str) -> Outcome<()> {
    let valid = validate_filename(filename)?;
    remove_regular_file_confined_from_anchor(anchor, env_dir, &valid)
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    match (Version::parse(a), Version::parse(b)) {
        (Ok(va), Ok(vb)) => va.cmp(&vb),
        _ => a.cmp(b),
    }
}
