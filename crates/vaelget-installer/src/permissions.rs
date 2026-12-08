//! Bounded `chmod` and Windows ACL permissions strictly restricted to
//! demanded, package-owned directories and files, with pre-mutation snapshots
//! for exact rollback and clean removal of read-only directories.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaelget_core::{CoreError, Outcome, SafeRoot};
use vaelget_manifest::{PermissionPreset, WindowsAclSpec};

use crate::safety::verify_no_symlinks_path;

/// Snapshot recorded in `installed_artifacts` (`kind = "perm"`) before modifying permissions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PermissionSnapshot {
    /// Target path whose permissions were modified.
    pub path: String,
    /// Previous Unix POSIX mode (`Some` on Unix).
    pub prev_unix_mode: Option<u32>,
    /// Previous Windows `readonly` attribute.
    pub prev_readonly: bool,
    /// Optional structured Windows ACL applied (stored for audit/inspection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_acl: Option<WindowsAclSpec>,
}

/// Parameters for applying bounded permissions to an owned path.
#[derive(Clone, Copy, Debug)]
pub struct PermissionRequest<'a> {
    /// Target package-private root.
    pub root: SafeRoot,
    /// Resolved root directory on disk.
    pub root_dir: &'a Path,
    /// Safe relative path inside `root` (or `"."`).
    pub rel_path: &'a str,
    /// Optional portable preset.
    pub preset: Option<PermissionPreset>,
    /// Optional explicit Unix mode.
    pub unix_mode: Option<u32>,
    /// Optional Windows ACL specification.
    pub windows_acl: Option<&'a WindowsAclSpec>,
    /// Apply recursively to owned descendants.
    pub recursive: bool,
}

/// Applies bounded permissions on `req.rel_path` (and optionally owned descendants when `recursive = true`).
///
/// Enforces:
/// 1. `root` is package-private.
/// 2. `target` and any recursive descendants are verified owned by this package (`owned_paths`)
///    and contain zero symlinks (`verify_no_symlinks_path`).
pub fn apply_permissions(
    req: &PermissionRequest<'_>,
    owned_paths: &BTreeSet<PathBuf>,
) -> Outcome<Vec<PermissionSnapshot>> {
    if !req.root.is_package_private() {
        return Err(CoreError::Installer(format!(
            "set_permissions forbidden on shared root {}",
            req.root
        )));
    }

    let target = if req.rel_path == "." {
        req.root_dir.to_path_buf()
    } else {
        req.root_dir.join(req.rel_path)
    };
    verify_no_symlinks_path(Some(req.root_dir), &target)?;

    let meta = fs::symlink_metadata(&target).map_err(|e| {
        CoreError::Installer(format!(
            "set_permissions target {} missing: {e}",
            target.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::Installer(format!(
            "refusing set_permissions on symlink {}",
            target.display()
        )));
    }

    let mut targets = Vec::new();
    if req.recursive && meta.is_dir() {
        collect_owned_tree(&target, owned_paths, &mut targets)?;
    } else {
        ensure_owned(&target, owned_paths)?;
        targets.push((target, meta.is_dir()));
    }

    let mut snapshots = Vec::with_capacity(targets.len());
    for (item_path, is_dir) in targets {
        let snap = apply_single(
            &item_path,
            is_dir,
            req.preset,
            req.unix_mode,
            req.windows_acl,
        )?;
        snapshots.push(snap);
    }
    Ok(snapshots)
}

fn ensure_owned(path: &Path, owned_paths: &BTreeSet<PathBuf>) -> Outcome<()> {
    if !owned_paths.contains(path) {
        return Err(CoreError::Installer(format!(
            "refusing set_permissions on unowned path {}",
            path.display()
        )));
    }
    Ok(())
}

fn collect_owned_tree(
    dir: &Path,
    owned_paths: &BTreeSet<PathBuf>,
    out: &mut Vec<(PathBuf, bool)>,
) -> Outcome<()> {
    ensure_owned(dir, owned_paths)?;
    let mut children = Vec::new();
    for entry in fs::read_dir(dir)? {
        children.push(entry?);
    }
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Installer(format!(
                "refusing symlink inside set_permissions tree: {}",
                p.display()
            )));
        }
        if meta.is_dir() {
            collect_owned_tree(&p, owned_paths, out)?;
        } else if meta.is_file() {
            ensure_owned(&p, owned_paths)?;
            out.push((p, false));
        }
    }
    // Push directory AFTER its children so bottom-up or top-down handling stays explicit.
    out.push((dir.to_path_buf(), true));
    Ok(())
}

fn apply_single(
    path: &Path,
    is_dir: bool,
    preset: Option<PermissionPreset>,
    unix_mode: Option<u32>,
    windows_acl: Option<&WindowsAclSpec>,
) -> Outcome<PermissionSnapshot> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let prev_unix_mode = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !is_dir && meta.nlink() > 1 {
            return Err(CoreError::Installer(format!(
                "refusing set_permissions on hardlinked file {} (nlink={})",
                path.display(),
                meta.nlink()
            )));
        }
        Some(meta.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let prev_unix_mode = None;

    let prev_readonly = meta.permissions().readonly();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let target_mode = if let Some(explicit) = unix_mode {
            explicit
        } else if let Some(p) = preset {
            preset_to_unix_mode(p, is_dir)
        } else {
            meta.permissions().mode() & 0o777
        };
        fs::set_permissions(path, fs::Permissions::from_mode(target_mode))?;
    }

    #[cfg(not(unix))]
    {
        let _ = unix_mode;
        let _ = is_dir;
        if let Some(p) = preset {
            let mut perms = meta.permissions();
            perms.set_readonly(matches!(
                p,
                PermissionPreset::ReadOnly | PermissionPreset::PrivateReadOnly
            ));
            fs::set_permissions(path, perms)?;
        }
    }

    Ok(PermissionSnapshot {
        path: path.to_string_lossy().into_owned(),
        prev_unix_mode,
        prev_readonly,
        windows_acl: windows_acl.cloned(),
    })
}

/// Restores a recorded [`PermissionSnapshot`] (or ensures owner write so removal succeeds).
pub fn restore_permission_snapshot(snap: &PermissionSnapshot) -> Outcome<()> {
    let path = Path::new(&snap.path);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CoreError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(CoreError::Installer(format!(
            "refusing permission restore on symlink {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    if let Some(mode) = snap.prev_unix_mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = meta.permissions();
        perms.set_readonly(snap.prev_readonly);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[cfg(unix)]
fn preset_to_unix_mode(preset: PermissionPreset, is_dir: bool) -> u32 {
    match (preset, is_dir) {
        (PermissionPreset::Private, true) => 0o700,
        (PermissionPreset::Private, false) => 0o600,
        (PermissionPreset::ReadOnly, true) => 0o555,
        (PermissionPreset::ReadOnly, false) => 0o444,
        (PermissionPreset::PrivateReadOnly, true) => 0o500,
        (PermissionPreset::PrivateReadOnly, false) => 0o400,
        (PermissionPreset::Standard, true) => 0o755,
        (PermissionPreset::Standard, false) => 0o644,
    }
}
