//! Minimal confined-filesystem helpers for managed environment resolution.
//!
//! Reads and directory listings are confined to a trusted anchor, reject
//! symlinks and Windows reparse points, and never follow a final symlink.

#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
#[cfg(any(unix, windows))]
use std::io::Read;
#[cfg(any(unix, windows))]
use std::path::PathBuf;
use std::path::{Component, Path};

use vaelget_core::{CoreError, Outcome};

/// Returns `true` when `meta` describes a symlink or a Windows reparse point.
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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
pub fn normalize_unix_system_root(path: &Path) -> PathBuf {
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
pub fn open_directory_nofollow(path: &Path, create: bool) -> Outcome<Option<std::os::fd::OwnedFd>> {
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

/// Opens a regular file without following a final symlink, or returns `None` if absent.
#[cfg(unix)]
pub fn open_regular_nofollow(root: Option<&Path>, path: &Path) -> Outcome<Option<File>> {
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

/// Opens a regular file without following a final symlink, or returns `None` if absent.
#[cfg(not(unix))]
pub fn open_regular_nofollow(root: Option<&Path>, path: &Path) -> Outcome<Option<File>> {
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
pub fn remove_regular_file_confined_from_anchor(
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
