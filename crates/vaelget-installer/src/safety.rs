//! Containment, no-symlink traversal, and atomic file write helpers.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;
use vaelget_core::{CoreError, Outcome, sha256_hex, validate_relative_path};

/// Ensures `root` exists (without crossing symlinks at leaf) and walks `rel`
/// component-by-component, creating missing directories and appending newly
/// created directories to `created_dirs` in creation order.
pub fn ensure_contained_dir(
    root: &Path,
    rel: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> Outcome<PathBuf> {
    ensure_root_dir(root, created_dirs)?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(CoreError::Installer(format!(
                "unsafe path component in {}",
                rel.display()
            )));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::Installer(format!(
                        "refusing to traverse symlink at {}",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(CoreError::Installer(format!(
                        "expected directory at {}, found file",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                created_dirs.push(cur.clone());
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    Ok(cur)
}

/// Ensures `root` itself exists without traversing symlinks in created leaves.
pub fn ensure_root_dir(root: &Path, created_dirs: &mut Vec<PathBuf>) -> Outcome<()> {
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::Installer(format!(
                "refusing symlink root {}",
                root.display()
            )));
        }
        if !meta.is_dir() {
            return Err(CoreError::Installer(format!(
                "root {} exists and is not a directory",
                root.display()
            )));
        }
        return Ok(());
    }

    // Create missing ancestor chain cleanly and record only directories we created.
    let mut missing = Vec::new();
    let mut cur = root;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    for dir in missing.into_iter().rev() {
        fs::create_dir(&dir)?;
        created_dirs.push(dir);
    }
    Ok(())
}

/// Resolves `root / rel`, safely creating parent directories inside `root` and
/// verifying that an existing target is not a symlink.
pub fn resolve_contained_file(
    root: &Path,
    rel: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> Outcome<PathBuf> {
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let parent_abs = if parent.as_os_str().is_empty() {
        ensure_root_dir(root, created_dirs)?;
        root.to_path_buf()
    } else {
        ensure_contained_dir(root, parent, created_dirs)?
    };
    let file_name = rel
        .file_name()
        .ok_or_else(|| CoreError::Installer("missing file name".to_owned()))?;
    let dest = parent_abs.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::Installer(format!(
            "refusing to write through symlink {}",
            dest.display()
        )));
    }
    Ok(dest)
}

/// Atomically writes `bytes` to `dest`, returning the SHA-256 hex digest.
pub fn atomic_write_bytes(
    dest: &Path,
    bytes: &[u8],
    executable: bool,
    overwrite: bool,
) -> Outcome<String> {
    if dest.exists() && !overwrite {
        return Err(CoreError::Installer(format!(
            "destination already exists and overwrite=false: {}",
            dest.display()
        )));
    }
    let parent = dest
        .parent()
        .ok_or_else(|| CoreError::Installer("destination has no parent".to_owned()))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    set_permissions(tmp.as_file(), executable)?;
    tmp.persist(dest).map_err(|e| {
        CoreError::Installer(format!("failed to persist {}: {}", dest.display(), e.error))
    })?;
    Ok(sha256_hex(bytes))
}

#[cfg(unix)]
fn set_permissions(file: &File, executable: bool) -> Outcome<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_permissions(_file: &File, _executable: bool) -> Outcome<()> {
    let _ = executable;
    Ok(())
}

/// Reads a regular file from `staging_dir / rel_src`, verifying containment and no symlinks.
pub fn read_staging_file(staging_dir: &Path, rel_src: &str) -> Outcome<Vec<u8>> {
    let rel = validate_relative_path(rel_src)?;
    let mut cur = staging_dir.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(CoreError::Installer("invalid staging path".to_owned()));
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            CoreError::Installer(format!("missing staging entry {}: {e}", rel.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Installer(format!(
                "refusing symlink in staging: {}",
                cur.display()
            )));
        }
    }
    let meta = fs::symlink_metadata(&cur)?;
    if !meta.is_file() {
        return Err(CoreError::Installer(format!(
            "staging path {} is not a regular file",
            rel.display()
        )));
    }
    Ok(fs::read(&cur)?)
}

/// Enumerates all regular files beneath `staging_dir / rel_dir` as `(rel_from_dir, bytes)`.
pub fn collect_staging_dir(staging_dir: &Path, rel_dir: &str) -> Outcome<Vec<(PathBuf, Vec<u8>)>> {
    let rel = validate_relative_path(rel_dir)?;
    let root = staging_dir.join(&rel);
    let meta = fs::symlink_metadata(&root)
        .map_err(|e| CoreError::Installer(format!("missing staging dir {}: {e}", rel.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::Installer(format!(
            "staging {} is not a real directory",
            rel.display()
        )));
    }
    let mut out = Vec::new();
    walk_staging(&root, Path::new(""), &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk_staging(
    abs_dir: &Path,
    rel_prefix: &Path,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) -> Outcome<()> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(abs_dir)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Installer(format!(
                "refusing symlink inside staging directory: {}",
                path.display()
            )));
        }
        let next_rel = rel_prefix.join(entry.file_name());
        if meta.is_dir() {
            walk_staging(&path, &next_rel, out)?;
        } else if meta.is_file() {
            out.push((next_rel, fs::read(&path)?));
        }
    }
    Ok(())
}
