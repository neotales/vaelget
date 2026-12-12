//! Containment, no-symlink traversal, backup snapshots, and atomic file write helpers.

#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;
use vaelget_core::{CoreError, Outcome, SourceRef, sha256_hex, validate_relative_path};

/// Ensures the parent directory exists, then opens the lock relative to its pinned descriptor.
/// Unlike path-based `ensure_root_dir`, the descriptor walk also prevents an ancestor
/// replacement from redirecting creation through a symlink.
#[cfg(unix)]
pub(crate) fn open_lock_file_nofollow(parent: &Path, name: &std::ffi::OsStr) -> Outcome<File> {
    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = open(
        if parent.is_absolute() { "/" } else { "." },
        flags,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    for component in parent.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(CoreError::Installer("unsafe lock path".into())),
        };
        match mkdirat(&dir, name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(std::io::Error::from(error).into()),
        }
        dir = openat(&dir, name, flags, Mode::empty()).map_err(std::io::Error::from)?;
    }
    let file = openat(
        &dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(std::io::Error::from)?;
    Ok(File::from(file))
}

/// Opens a regular file without following a final symlink, or returns `None` if absent.
#[cfg(unix)]
pub(crate) fn open_regular_nofollow(root: Option<&Path>, path: &Path) -> Outcome<Option<File>> {
    use rustix::fs::{Mode, OFlags, open, openat};

    if let Some(root) = root {
        path.strip_prefix(root)
            .map_err(|_| CoreError::Installer("path escapes root".into()))?;
    }
    let mut components = path.components().peekable();
    let absolute = path.is_absolute();
    let mut dir = open(
        if absolute { "/" } else { "." },
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    while let Some(component) = components.next() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(CoreError::Installer("unsafe path component".into())),
        };
        let final_component = components.peek().is_none();
        let flags = OFlags::RDONLY
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | if final_component {
                OFlags::NONBLOCK
            } else {
                OFlags::DIRECTORY
            };
        match openat(&dir, name, flags, Mode::empty()) {
            Ok(next) if final_component => {
                let file = File::from(next);
                if !file.metadata()?.is_file() {
                    return Err(CoreError::Installer("refusing non-regular file".into()));
                }
                return Ok(Some(file));
            }
            Ok(next) => dir = next,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(std::io::Error::from(error).into()),
        }
    }
    Err(CoreError::Installer("missing file name".into()))
}

#[cfg(not(unix))]
pub(crate) fn open_regular_nofollow(root: Option<&Path>, path: &Path) -> Outcome<Option<File>> {
    verify_no_symlinks_path(root, path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(CoreError::Installer("refusing symlink".into()));
        }
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    let symlink = meta.file_type().is_symlink();
    #[cfg(windows)]
    let symlink = {
        use std::os::windows::fs::MetadataExt;
        symlink || meta.file_attributes() & 0x0400 != 0
    };
    if symlink {
        return Err(CoreError::Installer("refusing symlink".into()));
    }
    if !meta.is_file() {
        return Err(CoreError::Installer("refusing non-regular file".into()));
    }
    Ok(Some(file))
}

#[cfg(all(test, unix))]
mod nofollow_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    // Private helper: this checks the final-component no-follow boundary directly.
    #[test]
    fn refuses_symlink_instead_of_opening_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"data").unwrap();
        let link = dir.path().join("link");
        symlink(target, &link).unwrap();
        assert!(open_regular_nofollow(Some(dir.path()), &link).is_err());
    }

    #[test]
    fn refuses_intermediate_symlink_for_read_and_lock() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("owners"), b"data").unwrap();
        let link = dir.path().join("link");
        symlink(outside.path(), &link).unwrap();
        assert!(open_regular_nofollow(Some(dir.path()), &link.join("owners")).is_err());
        assert!(open_lock_file_nofollow(&link, std::ffi::OsStr::new("lock")).is_err());
        assert!(!outside.path().join("lock").exists());
    }

    #[test]
    fn lock_file_creates_missing_parents() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("missing").join("nested");
        open_lock_file_nofollow(&parent, std::ffi::OsStr::new("lock")).unwrap();
        assert!(parent.join("lock").is_file());
    }
}

/// Snapshot of a pre-existing file replaced during an overwrite so rollback can restore it.
#[derive(Clone, Debug)]
pub struct OverwrittenFileBackup {
    /// Absolute destination path.
    pub path: PathBuf,
    /// Original file bytes.
    pub bytes: Vec<u8>,
    /// Original executable bit on Unix.
    pub executable: bool,
}

/// Ensures `root` exists (without crossing symlinks) and walks `rel`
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

/// Ensures `root` itself exists without traversing symlinks in created or existing segments.
pub fn ensure_root_dir(root: &Path, created_dirs: &mut Vec<PathBuf>) -> Outcome<()> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CoreError::Io(e)),
    }

    let mut missing = Vec::new();
    let mut cur = root;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::Installer(format!(
                        "refusing to traverse symlink ancestor {}",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(CoreError::Installer(format!(
                        "ancestor {} is not a directory",
                        cur.display()
                    )));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                cur = parent;
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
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

/// Verifies that `target` has no symlink at the leaf or in any ancestor directory
/// beneath `root` (or on `target` itself when `root` is `None`).
pub fn verify_no_symlinks_path(root: Option<&Path>, target: &Path) -> Outcome<()> {
    if let Some(base) = root {
        let Ok(rel) = target.strip_prefix(base) else {
            return Err(CoreError::Installer(format!(
                "path {} escapes root {}",
                target.display(),
                base.display()
            )));
        };
        let mut cur = base.to_path_buf();
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(CoreError::Installer(format!(
                "refusing symlink root {}",
                cur.display()
            )));
        }
        for comp in rel.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CoreError::Installer(format!(
                            "refusing to traverse symlink at {}",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(CoreError::Io(e)),
            }
        }
        return Ok(());
    }

    if let Ok(meta) = fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::Installer(format!(
            "refusing symlink target {}",
            target.display()
        )));
    }
    Ok(())
}

/// Atomically writes `bytes` to `dest`, returning `(sha256_hex, optional_backup)`.
pub fn atomic_write_bytes(
    dest: &Path,
    bytes: &[u8],
    executable: bool,
    overwrite: bool,
) -> Outcome<(String, Option<OverwrittenFileBackup>)> {
    let mut backup = None;
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Installer(format!(
                    "refusing to overwrite symlink {}",
                    dest.display()
                )));
            }
            if !overwrite {
                return Err(CoreError::Installer(format!(
                    "destination already exists and overwrite=false: {}",
                    dest.display()
                )));
            }
            if meta.is_file() {
                backup = Some(OverwrittenFileBackup {
                    path: dest.to_path_buf(),
                    bytes: fs::read(dest)?,
                    executable: meta_is_executable(&meta),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CoreError::Io(e)),
    }

    let parent = dest
        .parent()
        .ok_or_else(|| CoreError::Installer("destination has no parent".to_owned()))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    set_file_permissions(tmp.as_file(), executable)?;
    tmp.persist(dest).map_err(|e| {
        CoreError::Installer(format!("failed to persist {}: {}", dest.display(), e.error))
    })?;
    Ok((sha256_hex(bytes), backup))
}

/// Restores owner read/write/exec on a directory or file (if non-symlink) so removal can proceed.
pub fn ensure_removable_permissions(path: &Path) -> Outcome<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CoreError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(CoreError::Installer(format!(
            "refusing permission change on symlink {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let current = meta.permissions().mode();
        let needed = if meta.is_dir() { 0o700 } else { 0o600 };
        if (current & needed) != needed {
            fs::set_permissions(path, fs::Permissions::from_mode(current | needed))?;
        }
    }
    #[cfg(not(unix))]
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            // Clearing Windows' read-only attribute does not make files world-writable.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_file_permissions(file: &File, executable: bool) -> Outcome<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_file_permissions(_file: &File, _executable: bool) -> Outcome<()> {
    let _ = _executable;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn meta_is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
pub(crate) fn meta_is_executable(_meta: &fs::Metadata) -> bool {
    false
}

/// Resolves a [`SourceRef`] against `staging_dir` or `tmp_dir` and reads the regular file.
pub fn read_source_file(
    staging_dir: &Path,
    tmp_dir: Option<&Path>,
    raw_src: &str,
) -> Outcome<Vec<u8>> {
    let (base, rel) = resolve_source_base(staging_dir, tmp_dir, raw_src)?;
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(CoreError::Installer("invalid source path".to_owned()));
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            CoreError::Installer(format!("missing source entry {}: {e}", rel.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::Installer(format!(
                "refusing symlink in source: {}",
                cur.display()
            )));
        }
    }
    let meta = fs::symlink_metadata(&cur)?;
    if !meta.is_file() {
        return Err(CoreError::Installer(format!(
            "source path {} is not a regular file",
            rel.display()
        )));
    }
    Ok(fs::read(&cur)?)
}

/// Resolves a [`SourceRef`] directory and returns `(rel_path, bytes, executable)` tuples.
pub fn collect_source_dir(
    staging_dir: &Path,
    tmp_dir: Option<&Path>,
    raw_dir: &str,
) -> Outcome<Vec<(PathBuf, Vec<u8>, bool)>> {
    let (base, rel) = resolve_source_base(staging_dir, tmp_dir, raw_dir)?;
    let root = base.join(&rel);
    verify_no_symlinks_path(Some(base), &root)?;
    let meta = fs::symlink_metadata(&root)
        .map_err(|e| CoreError::Installer(format!("missing source dir {}: {e}", rel.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::Installer(format!(
            "source {} is not a real directory",
            rel.display()
        )));
    }
    let mut out = Vec::new();
    walk_staging(&root, Path::new(""), &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn resolve_source_base<'a>(
    staging_dir: &'a Path,
    tmp_dir: Option<&'a Path>,
    raw_src: &str,
) -> Outcome<(&'a Path, PathBuf)> {
    match SourceRef::parse(raw_src)? {
        SourceRef::Staging(rel) => Ok((staging_dir, rel)),
        SourceRef::Tmp(rel) => {
            let tmp = tmp_dir.ok_or_else(|| {
                CoreError::Installer("`tmp:` source used without active SafeRoot::Tmp".to_owned())
            })?;
            Ok((tmp, rel))
        }
    }
}

/// Validates a regular path under `root / rel` (without crossing symlinks) for `staging` reads.
pub fn resolve_source_path(
    staging_dir: &Path,
    tmp_dir: Option<&Path>,
    raw_src: &str,
) -> Outcome<PathBuf> {
    let (base, rel) = resolve_source_base(staging_dir, tmp_dir, raw_src)?;
    let candidate = base.join(&rel);
    verify_no_symlinks_path(Some(base), &candidate)?;
    let _ = validate_relative_path(&rel.to_string_lossy().replace('\\', "/"))?;
    Ok(candidate)
}

fn walk_staging(
    abs_dir: &Path,
    rel_prefix: &Path,
    out: &mut Vec<(PathBuf, Vec<u8>, bool)>,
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
                "refusing symlink inside source directory: {}",
                path.display()
            )));
        }
        let next_rel = rel_prefix.join(entry.file_name());
        if meta.is_dir() {
            walk_staging(&path, &next_rel, out)?;
        } else if meta.is_file() {
            out.push((next_rel, fs::read(&path)?, meta_is_executable(&meta)));
        }
    }
    Ok(())
}
