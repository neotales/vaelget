//! Containment, no-symlink traversal, backup snapshots, and atomic file write helpers.

use std::collections::BTreeSet;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
#[cfg(any(unix, windows))]
use std::io::Read;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;
use vaelget_core::{CoreError, Outcome, SourceRef, sha256_hex, validate_relative_path};

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400 != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Normalize only macOS's root-volume system aliases, including missing descendants.
#[cfg(unix)]
pub(crate) fn normalize_unix_system_root(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    for (alias, actual) in [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias) {
            return Path::new(actual).join(rest);
        }
    }
    path.to_path_buf()
}

/// Walk from the filesystem root (or cwd) with pinned directory descriptors.
#[cfg(unix)]
pub(crate) fn open_directory_nofollow(
    path: &Path,
    create: bool,
) -> Outcome<Option<std::os::fd::OwnedFd>> {
    use rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};
    use rustix::io::Errno;

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = openat(
        CWD,
        if path.is_absolute() { "/" } else { "." },
        flags,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(CoreError::Installer("unsafe path component".into())),
        };
        let mut opened = openat(&dir, name, flags, Mode::empty());
        if create && matches!(opened, Err(Errno::NOENT)) {
            match mkdirat(&dir, name, Mode::from_raw_mode(0o755)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(std::io::Error::from(error).into()),
            }
            opened = openat(&dir, name, flags, Mode::empty());
        }
        dir = match opened {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(CoreError::Installer(
                    "refusing symlink in slot lock path".into(),
                ));
            }
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
    }
    Ok(Some(dir))
}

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

/// Opens a regular file without following a final symlink, or returns `None` if absent.
#[cfg(unix)]
pub(crate) fn open_regular_nofollow(root: Option<&Path>, path: &Path) -> Outcome<Option<File>> {
    use rustix::fs::{Mode, OFlags, openat};

    let path = normalize_unix_system_root(path);
    if let Some(root) = root {
        path.strip_prefix(normalize_unix_system_root(root))
            .map_err(|_| CoreError::Installer("path escapes root".into()))?;
    }
    let leaf = path
        .file_name()
        .ok_or_else(|| CoreError::Installer("missing file name".into()))?;
    let Some(dir) = open_directory_nofollow(path.parent().unwrap_or(Path::new("")), false)? else {
        return Ok(None);
    };
    match openat(
        &dir,
        leaf,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            if !file.metadata()?.is_file() {
                return Err(CoreError::Installer("refusing non-regular file".into()));
            }
            Ok(Some(file))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(std::io::Error::from(error).into()),
    }
}

#[cfg(not(unix))]
pub(crate) fn open_regular_nofollow(root: Option<&Path>, path: &Path) -> Outcome<Option<File>> {
    verify_no_symlinks_path(root, path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) {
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

/// Verifies every existing component of `target` from the trusted `anchor`
/// down to `target` is not a symlink or Windows reparse point (including
/// `anchor` itself when it exists).
///
/// `anchor` must be trusted by the caller: a sandbox root, or the resolved
/// `vael_data_home` outside a sandbox. Components above `anchor` are the
/// caller's trust domain and are intentionally not walked. Missing trailing
/// components stop the walk (nothing below a missing component can exist).
pub fn verify_no_symlinks_from_anchor(anchor: &Path, target: &Path) -> Outcome<()> {
    verify_no_symlinks_path(Some(anchor), target)
}

fn check_confined_dir(anchor: &Path, dir: &Path) -> Outcome<()> {
    let relative = dir
        .strip_prefix(anchor)
        .map_err(|_| CoreError::Installer("directory escapes the trusted anchor".into()))?;
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(CoreError::Installer(
            "unsafe confined directory component".into(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[cfg(windows)]
fn windows_confined_dir(dir: &Path) -> Outcome<PathBuf> {
    use std::path::Prefix;

    if dir.components().any(|c| c == Component::ParentDir) {
        return Err(CoreError::Installer(
            "unsafe Windows directory component".into(),
        ));
    }
    // Resolve a plain relative path once. A drive-relative or root-relative
    // path has an implicit drive or working directory and is not supported.
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        if dir.has_root() || matches!(dir.components().next(), Some(Component::Prefix(_))) {
            return Err(CoreError::Installer(
                "ambiguous Windows directory path".into(),
            ));
        }
        std::env::current_dir()?.join(dir)
    };
    let mut components = absolute.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(CoreError::Installer(
            "missing Windows directory prefix".into(),
        ));
    };
    if !matches!(
        prefix.kind(),
        Prefix::Disk(_) | Prefix::VerbatimDisk(_) | Prefix::UNC(..) | Prefix::VerbatimUNC(..)
    ) || components.next() != Some(Component::RootDir)
    {
        return Err(CoreError::Installer(
            "unsupported Windows directory prefix".into(),
        ));
    }
    let mut path = PathBuf::from(prefix.as_os_str());
    path.push(std::path::MAIN_SEPARATOR_STR);
    for component in components {
        let Component::Normal(name) = component else {
            return Err(CoreError::Installer(
                "unsafe Windows directory component".into(),
            ));
        };
        // Reject spellings Windows can reinterpret (e.g. trailing dots and
        // spaces, alternate streams, or an embedded verbatim separator).
        validate_windows_confined_name(name)?;
        path.push(name);
    }
    Ok(path)
}

#[cfg(windows)]
fn validate_windows_confined_name(name: &std::ffi::OsStr) -> Outcome<()> {
    if name.to_str().is_none_or(|name| {
        name.ends_with(['.', ' '])
            || name.contains(['/', '\\', ':', '\0'])
            || vaelget_core::path_safety::is_windows_reserved_device(
                name.split('.').next().unwrap_or(name).trim_end_matches(' '),
            )
    }) {
        return Err(CoreError::Installer("unsafe Windows path component".into()));
    }
    Ok(())
}

/// Pins each directory below the drive/share root, including any directories
/// above a caller's anchor. A pathname-only check above the anchor would
/// leave those ancestors replaceable while opening the descendants.
#[cfg(windows)]
fn pin_directory_chain_from_root_windows(dir: &Path) -> Outcome<Option<Vec<File>>> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;

    let mut pinned = Vec::new();
    for component in dir
        .ancestors()
        .filter(|path| path.parent().is_some())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let file = match OpenOptions::new()
            .read(true)
            // Omit FILE_SHARE_DELETE so checked directories cannot be renamed
            // or replaced while resolving paths through them.
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(component)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let meta = file.metadata()?;
        if !meta.is_dir() || is_symlink_or_reparse(&meta) {
            return Err(CoreError::Installer(
                "refusing non-directory, symlink, or reparse point in confined directory path"
                    .into(),
            ));
        }
        pinned.push(file);
    }
    Ok(Some(pinned))
}

#[cfg(all(test, windows))]
#[test]
fn confined_directory_pins_block_renaming_an_ancestor_until_released() {
    use std::os::windows::fs::OpenOptionsExt;

    const DELETE: u32 = 0x0001_0000;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    let temp = tempfile::tempdir().unwrap();
    let ancestor = temp.path().join("ancestor");
    let dir = ancestor.join("anchor").join("env");
    let replacement = temp.path().join("renamed");
    fs::create_dir_all(&dir).unwrap();
    let pinned = pin_directory_chain_from_root_windows(&windows_confined_dir(&dir).unwrap())
        .unwrap()
        .unwrap();
    // Check that the ancestor itself denies DELETE access, not just that
    // open handles to its descendants happen to interfere with renaming it.
    let open_for_delete = || {
        OpenOptions::new()
            .access_mode(DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&ancestor)
    };
    assert_eq!(
        open_for_delete().unwrap_err().raw_os_error(),
        Some(ERROR_SHARING_VIOLATION)
    );
    assert!(fs::rename(&ancestor, &replacement).is_err());
    drop(pinned);
    drop(open_for_delete().unwrap());
    fs::rename(ancestor, &replacement).unwrap();
    assert!(replacement.join("anchor").join("env").is_dir());
}

/// Like [`read_regular_file_confined`], but also requires `dir` to be
/// lexically at or beneath `anchor` without parent traversal.
pub fn read_regular_file_confined_from_anchor(
    anchor: &Path,
    dir: &Path,
    filename: &str,
    max_bytes: usize,
) -> Outcome<Option<Vec<u8>>> {
    check_confined_dir(anchor, dir)?;
    read_regular_file_confined(dir, filename, max_bytes)
}

/// Removes a regular file `filename` directly inside `dir` (confined at or beneath
/// `anchor`) without traversing symlinks or Windows reparse points, returning `Ok(())`
/// if `dir` or the file does not exist.
pub(crate) fn remove_regular_file_confined_from_anchor(
    anchor: &Path,
    dir: &Path,
    filename: &str,
) -> Outcome<()> {
    check_confined_dir(anchor, dir)?;
    verify_no_symlinks_from_anchor(anchor, dir)?;
    #[cfg(any(unix, windows))]
    validate_single_filename(filename)?;
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};

        let dir_path = normalize_unix_system_root(dir);
        let Some(dir_fd) = open_directory_nofollow(&dir_path, false)? else {
            return Ok(());
        };
        let file = match openat(
            &dir_fd,
            filename,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Err(CoreError::Installer(format!(
                    "refusing symlink env file removal at {}",
                    dir.join(filename).display()
                )));
            }
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        if !file.metadata()?.is_file() {
            return Err(CoreError::Installer(format!(
                "refusing non-regular file removal at {}",
                dir.join(filename).display()
            )));
        }
        drop(file);
        match unlinkat(&dir_fd, filename, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(std::io::Error::from(error).into()),
        }
    }
    #[cfg(windows)]
    {
        let dir_win = windows_confined_dir(dir)?;
        let Some(_pinned) = pin_directory_chain_from_root_windows(&dir_win)? else {
            return Ok(());
        };
        let path = dir_win.join(filename);
        match fs::symlink_metadata(&path) {
            Ok(meta) if is_symlink_or_reparse(&meta) => Err(CoreError::Installer(format!(
                "refusing symlink env file removal at {}",
                path.display()
            ))),
            Ok(meta) if !meta.is_file() => Err(CoreError::Installer(format!(
                "refusing non-regular file removal at {}",
                path.display()
            ))),
            Ok(_) => {
                ensure_removable_permissions(&path)?;
                fs::remove_file(&path)?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CoreError::Io(e)),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, filename);
        Err(CoreError::Installer(
            "confined no-follow file removals are unsupported on this platform".into(),
        ))
    }
}

/// Reads at most `max_bytes` from the regular file `filename` directly inside
/// `dir`, without following symlinks, or returns `None` if `dir` or the file
/// does not exist.
///
/// Unix walks the directory chain with `openat(O_DIRECTORY | O_NOFOLLOW)`
/// and opens the file relative to the pinned directory descriptor.
/// Windows opens each directory below the drive/share root with
/// `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`, rejecting
/// reparse points (including junctions) on the opened handles. It holds
/// those handles without `FILE_SHARE_DELETE` through the no-reparse file
/// open and bounded read. Other platforms return an unsupported error.
///
/// `filename` must be a single normal component. Non-regular files and
/// content larger than `max_bytes` are rejected.
pub fn read_regular_file_confined(
    dir: &Path,
    filename: &str,
    max_bytes: usize,
) -> Outcome<Option<Vec<u8>>> {
    #[cfg(any(unix, windows))]
    validate_single_filename(filename)?;
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat};

        let dir_path = normalize_unix_system_root(dir);
        let Some(dir_fd) = open_directory_nofollow(&dir_path, false)? else {
            return Ok(None);
        };
        let file = match openat(
            &dir_fd,
            filename,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Err(CoreError::Installer(
                    "refusing symlink in confined file read".into(),
                ));
            }
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        if !file.metadata()?.is_file() {
            return Err(CoreError::Installer("refusing non-regular file".into()));
        }
        read_bounded(file, max_bytes).map(Some)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = windows_confined_dir(dir)?;
        let Some(_pinned) = pin_directory_chain_from_root_windows(&dir)? else {
            return Ok(None);
        };
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir.join(filename))
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || is_symlink_or_reparse(&meta) {
            return Err(CoreError::Installer(
                "refusing non-regular file, symlink, or reparse point in confined file read".into(),
            ));
        }
        read_bounded(file, max_bytes).map(Some)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, filename, max_bytes);
        Err(CoreError::Installer(
            "confined no-follow file reads are unsupported on this platform".into(),
        ))
    }
}

/// Like [`list_dir_filenames_confined`], but also requires `dir` to be
/// lexically at or beneath `anchor` without parent traversal.
pub fn list_dir_filenames_confined_from_anchor(
    anchor: &Path,
    dir: &Path,
) -> Outcome<Option<Vec<String>>> {
    check_confined_dir(anchor, dir)?;
    list_dir_filenames_confined(dir)
}

/// Lists the entry names directly inside `dir` without following symlinks, or
/// returns `None` if `dir` does not exist.
///
/// Unix walks the directory chain with `openat(O_DIRECTORY | O_NOFOLLOW)`
/// and lists through the pinned directory descriptor. Windows opens each
/// directory below the drive/share root with `FILE_FLAG_BACKUP_SEMANTICS |
/// FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse points (including
/// junctions), and holds the handles without `FILE_SHARE_DELETE` throughout
/// `read_dir` and iteration. Other platforms return an unsupported error.
///
/// The result contains names only; use [`read_regular_file_confined`] to
/// validate and read a named file.
pub fn list_dir_filenames_confined(dir: &Path) -> Outcome<Option<Vec<String>>> {
    #[cfg(unix)]
    {
        use rustix::fs::Dir;

        let dir_path = normalize_unix_system_root(dir);
        let Some(dir_fd) = open_directory_nofollow(&dir_path, false)? else {
            return Ok(None);
        };
        let mut names = Vec::new();
        for entry in Dir::read_from(&dir_fd).map_err(std::io::Error::from)? {
            let entry = entry.map_err(std::io::Error::from)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != "." && name != ".." {
                names.push(name);
            }
        }
        Ok(Some(names))
    }
    #[cfg(windows)]
    {
        let dir = windows_confined_dir(dir)?;
        let Some(_pinned) = pin_directory_chain_from_root_windows(&dir)? else {
            return Ok(None);
        };
        match fs::read_dir(dir) {
            Ok(entries) => {
                let mut names = Vec::new();
                for entry in entries {
                    names.push(entry?.file_name().to_string_lossy().into_owned());
                }
                Ok(Some(names))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CoreError::Io(e)),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Err(CoreError::Installer(
            "confined no-follow directory listing is unsupported on this platform".into(),
        ))
    }
}

#[cfg(any(unix, windows))]
fn validate_single_filename(filename: &str) -> Outcome<()> {
    let name = std::ffi::OsStr::new(filename);
    let mut parts = Path::new(name).components();
    if parts.next() != Some(Component::Normal(name)) || parts.next().is_some() {
        return Err(CoreError::Installer("refusing unsafe file name".into()));
    }
    #[cfg(windows)]
    validate_windows_confined_name(name)?;
    Ok(())
}

#[cfg(any(unix, windows))]
fn read_bounded(mut file: File, max_bytes: usize) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(CoreError::Installer(format!(
            "confined file exceeds {max_bytes} bytes"
        )));
    }
    Ok(bytes)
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

/// Checks for symlinks and Windows reparse points at `target` and its ancestors
/// through `root` (or only at `target` when `root` is `None`).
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
            && is_symlink_or_reparse(&meta)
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
                    if is_symlink_or_reparse(&meta) {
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
        && is_symlink_or_reparse(&meta)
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
    if is_symlink_or_reparse(&meta) {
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
