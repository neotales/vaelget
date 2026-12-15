//! Containment, no-symlink traversal, backup snapshots, and atomic file write helpers.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Confined-filesystem helpers now maintained by `vaelget-env`; re-exported
/// here so existing `vaelget_installer::safety::*` callers keep compiling.
pub use vaelget_env::fs::{
    ensure_removable_permissions, list_dir_filenames_confined,
    list_dir_filenames_confined_from_anchor, read_regular_file_confined,
    read_regular_file_confined_from_anchor, verify_no_symlinks_from_anchor,
    verify_no_symlinks_path,
};
pub(crate) use vaelget_env::fs::{
    is_symlink_or_reparse, open_regular_nofollow, remove_regular_file_confined_from_anchor,
};
#[cfg(unix)]
pub(crate) use vaelget_env::fs::{normalize_unix_system_root, open_directory_nofollow};

use tempfile::NamedTempFile;
use vaelget_core::{CoreError, Outcome, SourceRef, sha256_hex, validate_relative_path};

/// Ensures the parent exists and opens the lock through pinned directory descriptors.
#[cfg(unix)]
#[cfg(test)]
pub(crate) fn open_lock_file_nofollow(
    parent: &Path,
    name: &std::ffi::OsStr,
) -> Outcome<(File, std::os::fd::OwnedFd)> {
    use rustix::fs::{Mode, OFlags, openat};

    if !matches!(
        Path::new(name).components().collect::<Vec<_>>().as_slice(),
        [Component::Normal(_)]
    ) {
        return Err(CoreError::Installer("unsafe lock name".into()));
    }
    let dir = open_directory_nofollow(&normalize_unix_system_root(parent), true)?
        .ok_or_else(|| CoreError::Installer("missing lock directory".into()))?;
    let file = openat(
        &dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(std::io::Error::from)?;
    let file = File::from(file);
    if !file.metadata()?.is_file() {
        return Err(CoreError::Installer("refusing non-regular file".into()));
    }
    Ok((file, dir))
}

#[cfg(unix)]
/// Opens a lock relative to the already-pinned parent descriptor, never by path.
pub(crate) fn open_slot_lock(dir: &std::os::fd::OwnedFd, name: &std::ffi::OsStr) -> Outcome<File> {
    use rustix::fs::{Mode, OFlags, openat};

    if !matches!(
        Path::new(name).components().collect::<Vec<_>>().as_slice(),
        [Component::Normal(_)]
    ) {
        return Err(CoreError::Installer("unsafe lock name".into()));
    }
    let file = openat(
        dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(std::io::Error::from)?;
    let file = File::from(file);
    if !file.metadata()?.is_file() {
        return Err(CoreError::Installer("refusing non-regular file".into()));
    }
    Ok(file)
}

#[cfg(all(test, unix))]
mod nofollow_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn refuses_symlinked_ancestor_and_symlinks_beneath() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        fs::write(real.join("sub/file"), b"data").unwrap();
        let ancestor = dir.path().join("ancestor");
        symlink(&real, &ancestor).unwrap();
        let base = ancestor.join("sub");
        assert!(open_lock_file_nofollow(&base, std::ffi::OsStr::new("lock")).is_err());
        assert!(open_regular_nofollow(Some(&base), &base.join("file")).is_err());
        assert!(!real.join("sub/lock").exists());
        let base = real.join("sub");
        let base_link = dir.path().join("base_link");
        symlink(&base, &base_link).unwrap();
        assert!(open_regular_nofollow(Some(&base_link), &base_link.join("file")).is_err());
        assert!(open_lock_file_nofollow(&base_link, std::ffi::OsStr::new("lock")).is_err());
        symlink(&base, base.join("inside")).unwrap();
        assert!(open_regular_nofollow(Some(&base), &base.join("inside/file")).is_err());
        symlink(base.join("file"), base.join("leaf")).unwrap();
        assert!(open_regular_nofollow(Some(&base), &base.join("leaf")).is_err());
        symlink(base.join("file"), base.join("lock_link")).unwrap();
        assert!(open_lock_file_nofollow(&base, std::ffi::OsStr::new("lock_link")).is_err());
    }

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

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_system_prefixes_and_missing_descendants() {
        for (alias, actual) in [
            ("/var/example", "/private/var/example"),
            ("/tmp/example", "/private/tmp/example"),
            ("/etc/example", "/private/etc/example"),
            ("/variable/example", "/variable/example"),
        ] {
            assert_eq!(
                normalize_unix_system_root(Path::new(alias)),
                PathBuf::from(actual)
            );
        }
        let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        let parent = dir.path().join("missing/nested");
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

/// Resolves `root / rel` for symlink creation, safely creating missing parent
/// directories inside `root` without crossing symlinks, while allowing the caller
/// to decide how to handle an existing leaf symlink.
#[cfg(unix)]
pub(crate) fn resolve_contained_symlink_dest(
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
        .ok_or_else(|| CoreError::Installer("missing symlink name".to_owned()))?;
    Ok(parent_abs.join(file_name))
}

/// Validates a relative file symlink target (`link_target`) anchored at `rel_dest`
/// inside a contained root, returning the normalized relative path of the target
/// within that root.
pub fn validate_and_resolve_symlink_target(rel_dest: &Path, link_target: &str) -> Outcome<PathBuf> {
    if link_target.is_empty() || link_target.len() > 512 {
        return Err(CoreError::Archive(format!(
            "invalid symlink target length: {link_target:?}"
        )));
    }
    if link_target.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::Archive(
            "symlink target contains control character".to_owned(),
        ));
    }
    if link_target.starts_with('/')
        || link_target.starts_with('\\')
        || link_target.ends_with('/')
        || link_target.contains('\\')
        || link_target.contains(':')
    {
        return Err(CoreError::Archive(format!(
            "symlink target must be a relative POSIX file path: {link_target:?}"
        )));
    }

    let dest_name = rel_dest
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| CoreError::Archive("non-UTF8 or missing symlink path".to_owned()))?;
    if dest_name.is_empty() || dest_name == "." || dest_name == ".." {
        return Err(CoreError::Archive(
            "invalid symlink destination name".to_owned(),
        ));
    }

    let mut stack: Vec<String> = Vec::new();
    if let Some(parent) = rel_dest.parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                let text = seg
                    .to_str()
                    .ok_or_else(|| CoreError::Archive("non-UTF8 archive path".to_owned()))?;
                stack.push(text.to_owned());
            }
        }
    }

    for seg in link_target.split('/') {
        if seg.is_empty() {
            return Err(CoreError::Archive(format!(
                "symlink target contains empty path segment: {link_target:?}"
            )));
        }
        match seg {
            "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(CoreError::Archive(format!(
                        "symlink target escapes root: {link_target:?}"
                    )));
                }
            }
            _ => stack.push(seg.to_owned()),
        }
    }

    if stack.is_empty() {
        return Err(CoreError::Archive(format!(
            "symlink target resolves to root directory: {link_target:?}"
        )));
    }

    let resolved_str = stack.join("/");
    validate_relative_path(&resolved_str)
}

/// Writes a validated relative symlink into an ephemeral directory (`staging` or `tmp`).
pub(crate) fn write_ephemeral_symlink(
    root: &Path,
    rel: &Path,
    target: &str,
    overwrite: bool,
) -> Outcome<()> {
    #[cfg(not(unix))]
    {
        let _ = (root, rel, target, overwrite);
        Err(CoreError::Archive(
            "relative symlinks in archives are only supported on Unix targets".to_owned(),
        ))
    }
    #[cfg(unix)]
    {
        let mut created = Vec::new();
        let abs = resolve_contained_symlink_dest(root, rel, &mut created)?;
        match fs::symlink_metadata(&abs) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    return Err(CoreError::Installer(format!(
                        "cannot replace directory with symlink: {}",
                        abs.display()
                    )));
                }
                if !overwrite {
                    return Err(CoreError::Installer(format!(
                        "destination already exists and overwrite=false: {}",
                        abs.display()
                    )));
                }
                fs::remove_file(&abs)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Io(e)),
        }
        std::os::unix::fs::symlink(target, &abs)?;
        Ok(())
    }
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

/// Collected entries from a source directory (`staging:` or `tmp:`).
#[derive(Clone, Debug, Default)]
pub struct CollectedSourceDir {
    /// Regular files: `(rel_path, bytes, executable)`.
    pub files: Vec<(PathBuf, Vec<u8>, bool)>,
    /// Validated relative file symlinks: `(rel_path, link_target)`.
    pub symlinks: Vec<(PathBuf, String)>,
}

/// Resolves a [`SourceRef`] directory and returns `(rel_path, bytes, executable)` tuples,
/// rejecting any symlinks.
pub fn collect_source_dir(
    staging_dir: &Path,
    tmp_dir: Option<&Path>,
    raw_dir: &str,
) -> Outcome<Vec<(PathBuf, Vec<u8>, bool)>> {
    Ok(collect_source_dir_with_symlinks(staging_dir, tmp_dir, raw_dir, false)?.files)
}

/// Resolves a source directory (`<rel>`, `"."`, `tmp:<rel>`, or `"tmp:."`) and collects
/// regular files and (when `allow_relative_symlinks` is `true`) validated relative file symlinks.
pub fn collect_source_dir_with_symlinks(
    staging_dir: &Path,
    tmp_dir: Option<&Path>,
    raw_dir: &str,
    allow_relative_symlinks: bool,
) -> Outcome<CollectedSourceDir> {
    let (base, rel) = resolve_source_dir_base(staging_dir, tmp_dir, raw_dir)?;
    let root = if rel.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(&rel)
    };
    verify_no_symlinks_path(Some(base), &root)?;
    let meta = fs::symlink_metadata(&root)
        .map_err(|e| CoreError::Installer(format!("missing source dir {}: {e}", raw_dir)))?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(CoreError::Installer(format!(
            "source {} is not a real directory",
            raw_dir
        )));
    }
    let mut files = Vec::new();
    let mut regular_files = BTreeSet::new();
    let mut pending_symlinks = Vec::new();
    walk_staging(
        &root,
        Path::new(""),
        allow_relative_symlinks,
        &mut files,
        &mut regular_files,
        &mut pending_symlinks,
    )?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut symlinks = Vec::with_capacity(pending_symlinks.len());
    for (rel_path, link_target, resolved) in pending_symlinks {
        if !regular_files.contains(&resolved) {
            return Err(CoreError::Installer(format!(
                "source symlink {} -> {} target {:?} is missing, a directory, or another symlink",
                rel_path.display(),
                link_target,
                resolved.display()
            )));
        }
        symlinks.push((rel_path, link_target));
    }
    symlinks.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(CollectedSourceDir { files, symlinks })
}

fn resolve_source_dir_base<'a>(
    staging_dir: &'a Path,
    tmp_dir: Option<&'a Path>,
    raw_dir: &str,
) -> Outcome<(&'a Path, PathBuf)> {
    if raw_dir == "." {
        return Ok((staging_dir, PathBuf::new()));
    }
    if raw_dir == "tmp:." {
        let tmp = tmp_dir.ok_or_else(|| {
            CoreError::Installer("`tmp:` source used without active SafeRoot::Tmp".to_owned())
        })?;
        return Ok((tmp, PathBuf::new()));
    }
    resolve_source_base(staging_dir, tmp_dir, raw_dir)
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

#[cfg_attr(not(unix), allow(clippy::only_used_in_recursion))]
fn walk_staging(
    abs_dir: &Path,
    rel_prefix: &Path,
    allow_relative_symlinks: bool,
    files: &mut Vec<(PathBuf, Vec<u8>, bool)>,
    regular_files: &mut BTreeSet<PathBuf>,
    pending_symlinks: &mut Vec<(PathBuf, String, PathBuf)>,
) -> Outcome<()> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(abs_dir)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let name = entry.file_name();
        if name.to_str().is_none() {
            return Err(CoreError::Installer(format!(
                "non-UTF8 filename in source directory: {}",
                path.display()
            )));
        }
        let next_rel = rel_prefix.join(name);
        if meta.file_type().is_symlink() {
            if !allow_relative_symlinks {
                return Err(CoreError::Installer(format!(
                    "refusing symlink inside source directory: {}",
                    path.display()
                )));
            }
            #[cfg(not(unix))]
            {
                let _ = next_rel;
                return Err(CoreError::Installer(
                    "relative symlinks in copy_dir are only supported on Unix targets".to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                let raw_target = fs::read_link(&path)?;
                let link_target = raw_target
                    .to_str()
                    .ok_or_else(|| {
                        CoreError::Installer(format!(
                            "non-UTF8 symlink target at {}",
                            path.display()
                        ))
                    })?
                    .to_owned();
                let resolved = validate_and_resolve_symlink_target(&next_rel, &link_target)?;
                pending_symlinks.push((next_rel, link_target, resolved));
                continue;
            }
        }
        if is_symlink_or_reparse(&meta) {
            return Err(CoreError::Installer(format!(
                "refusing reparse point inside source directory: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            walk_staging(
                &path,
                &next_rel,
                allow_relative_symlinks,
                files,
                regular_files,
                pending_symlinks,
            )?;
        } else if meta.is_file() {
            regular_files.insert(next_rel.clone());
            files.push((next_rel, fs::read(&path)?, meta_is_executable(&meta)));
        }
    }
    Ok(())
}
