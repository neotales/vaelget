//! Project environment path resolution for the shared Vaelget store.

use std::fs;
use std::path::{Path, PathBuf};

use vaelget_config::{PlatformEnvBases, PlatformRoots};
use vaelget_core::{
    CoreError, InstallJournal, InstallScope, Outcome, PackageId, SafeRoot, TargetOs,
};

use crate::fs::{is_symlink_or_reparse, verify_no_symlinks_from_anchor};

/// Resolved binary and managed environment directories for a project scope.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProjectEnvPaths {
    /// Ordered `<vael_data_home>/installs/vpkg/<scope>/<name>/<version>/bin` directories to prepend to `PATH`.
    pub bin_dirs: Vec<PathBuf>,
    /// Managed environment directories (`<version_dir>/env`) for active project packages.
    pub env_dirs: Vec<PathBuf>,
}

/// Lexically normalizes a path (resolving `.`/`..` components) without
/// touching the filesystem or following symlinks.
pub fn normalize_lexical(path: &Path) -> PathBuf {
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

/// Rejects `path` when it exists and is a symlink or reparse point.
pub fn reject_symlink_component(path: &Path) -> Outcome<()> {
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
/// `$VAEL_DATA_HOME` / `~/.local/share/vael/installs/vpkg/<scope>/<name>/<version>/` store layout.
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
    // the anchor down through `vael`/`installs`/`vpkg`/<scope>/<name>/<version>/`bin`|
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
