//! Transactional cross-platform installer, hardened archive extractor,
//! verifier, and reverse-journal uninstaller.
#![forbid(unsafe_code)]

pub mod archive;
pub mod desktop;
pub mod download;
pub mod dsc;
/// Managed environment resolution, now maintained by `vaelget-env` and
/// re-exported here so existing `vaelget_installer::env::*` callers keep compiling.
pub mod env {
    pub use vaelget_env::env::{
        ResolvedEnv, ResolvedEnvOp, resolve_project_env, resolve_project_env_with_env,
        resolve_scope_env, resolve_scope_env_with_env,
    };
}
pub mod permissions;
pub mod pipeline;
pub mod process_kill;
pub mod registry;
pub mod safety;
pub mod self_update;
pub mod service;
pub mod side_by_side;
pub mod user_path;
pub mod xdg;

use std::collections::BTreeSet;
use std::fs;
use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use vaelget_config::{FeatureFlags, PlatformRoots};
use vaelget_core::{
    Checksum, CoreError, EnvPathRoot, EnvVarOp, InstallScope, Outcome, PackageId, SafeRoot,
    SourceRef, TargetArch, TargetOs, is_safe_env_root, validate_env_key,
    validate_env_root_var_name, validate_extension, validate_filename, validate_relative_path,
};
pub use vaelget_core::{
    InstallJournal, InstalledArtifact, InstalledPackage, InstalledVersion, MemoryJournal,
    now_epoch_string,
};
use vaelget_manifest::{
    InstallAction, InstallPlan, ManifestDemands, RegistryHive, RegistryValueData,
    validate_action_with_demands,
};

pub use crate::download::{download_to_bytes_bounded, download_to_path_bounded};
pub use crate::dsc::*;
pub use crate::pipeline::{
    BinaryInstall, CompiledPackage, PackageSource, PrepareOptions, compile_actions,
    compile_actions_with_capabilities, execute_compiled_install,
    execute_compiled_install_with_metadata, inspect_source_manifest, install_binary,
    install_package, plan_package, prepare_binary, prepare_package,
};
pub use crate::self_update::{
    BinaryUpdateResult, DEFAULT_LATEST_URL, DEFAULT_RELEASE_BASE, InstallDirSource,
    MANAGED_SELF_BINARIES, MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ENTRIES, MAX_LATEST_BYTES,
    MAX_SUMS_BYTES, MAX_TAG_LEN, ReleaseTarget, SELF_UPDATE_JOURNAL_NAME, SELF_UPDATE_LOCK_NAME,
    SelfUpdateComparison, SelfUpdateOptions, SelfUpdatePlan, SelfUpdateReport, SelfUpdateStatus,
    absolutize_install_path, check_self_update, ensure_sandbox_install_dir, parse_sha256sums,
    perform_self_update, perform_self_update_with_plan, resolve_self_update_install_dir,
    resolve_self_update_install_dir_with_source, validate_release_tag, validate_release_target,
};
pub use crate::side_by_side::{
    SideBySideInstallReport, activate_version, activate_version_with_project,
    commit_compiled_side_by_side, commit_compiled_side_by_side_with_project,
    install_binary_side_by_side, install_binary_side_by_side_with_project, install_side_by_side,
    strip_dir_from_path, uninstall_version, uninstall_version_with_project,
};
pub use crate::user_path::{
    WindowsPathStatus, ensure_windows_user_path, merge_windows_path_entry,
    merge_windows_path_entry_with_env, should_skip_modify_path, windows_user_path_contains,
};
pub use vaelget_env::{ProjectEnvPaths, resolve_project_env_paths};
pub use vaelget_env::{
    ResolvedEnv, ResolvedEnvOp, resolve_project_env, resolve_project_env_with_env,
    resolve_scope_env, resolve_scope_env_with_env,
};

/// Returns the stable ownership identity used to reference-count a shared install slot.
/// Project identities use the canonical or normalized absolute project root; `None` uses
/// a default project identity. Other scopes have one owner each. Supply the same identity
/// when installing, upgrading, and uninstalling a slot.
///
/// Slot lifecycle operations serialize ownership changes with a cross-process slot lock.
/// The standalone registration functions are idempotent, but deregistration releases its
/// lock before returning: its `true` result is only a snapshot, not permission to clean up
/// the slot concurrently. Prefer the install/upgrade/uninstall lifecycle operations, which
/// hold the lock across owner changes and associated file/journal work.
///
/// ```no_run
/// use vaelget_core::InstallScope;
/// use vaelget_installer::{slot_owner_key, register_slot_owner, deregister_slot_owner};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let project = std::env::current_dir()?;
/// let slot = project
///     .join(".vael")
///     .join("store")
///     .join("neotales")
///     .join("tool")
///     .join("1.0");
/// let owner = slot_owner_key(InstallScope::Project, Some(&project))?;
/// let newly_added = register_slot_owner(&slot, &owner)?;
/// let still_registered = register_slot_owner(&slot, &owner)?;
/// assert_eq!(newly_added, !still_registered);
/// // Standalone deregistration only reports whether the slot was empty at that instant.
/// // Do not use this result to race another lifecycle operation during cleanup.
/// let empty_at_return = deregister_slot_owner(&slot, &owner)?;
/// # let _ = empty_at_return;
/// # Ok(())
/// # }
/// ```
pub fn slot_owner_key(scope: InstallScope, project_root: Option<&Path>) -> Outcome<String> {
    match scope {
        InstallScope::User => Ok("user".to_owned()),
        InstallScope::Global => Ok("global".to_owned()),
        InstallScope::Project => match project_root {
            Some(path) => Ok(format!(
                "project:{}",
                vaelget_config::project_storage_key(path)?
            )),
            None => Ok("project:default".to_owned()),
        },
    }
}

use crate::archive::{
    EphemeralDirSink, ExtractedFileRecord, ExtractedSymlinkRecord, ExtractionBudget,
    PersistentRootSink, extract_archive_file_with_options,
};
use crate::desktop::{
    FileExtensionEntry, LauncherEntry, create_windows_lnk_shortcut, register_macos_launch_services,
    render_file_extension_with_scope, render_launcher_files_with_exec, render_mime_handler_desktop,
    resolve_launcher_exec,
};
use crate::permissions::{
    PermissionRequest, PermissionSnapshot, apply_permissions, restore_permission_snapshot,
};
use crate::process_kill::kill_matching_processes;
use crate::registry::{
    RegKeyRecord, RegValueRecord, apply_registry_value, revert_registry_key, revert_registry_value,
};
use crate::safety::{
    OverwrittenFileBackup, atomic_write_bytes, collect_source_dir_with_symlinks,
    ensure_contained_dir, ensure_removable_permissions, open_regular_nofollow, read_source_file,
    resolve_contained_file, resolve_source_path, verify_no_symlinks_path, write_ephemeral_symlink,
};
#[cfg(unix)]
use crate::safety::{meta_is_executable, resolve_contained_symlink_dest};
use crate::service::{
    ServiceInstallRequest, ServiceMode, ServiceUnitRecord, deactivate_service, install_service,
};
use crate::xdg::{
    XdgRefreshRecord, mark_desktop_shortcut_trusted, refresh_desktop_database, refresh_font_cache,
    refresh_icon_cache, refresh_mime_database, register_xdg_mime_default, replay_xdg_refresh,
};
use vaelget_env::{ManagedEnvRecord, join_target_os_path};

const OWNERS_FILE: &str = ".vaelget-owners.json";

struct SlotLockGuard {
    _file: File,
    #[cfg(unix)]
    _parent: std::os::fd::OwnedFd,
    #[cfg(unix)]
    lock_dir_fd: std::os::fd::OwnedFd,
    lock_dir: PathBuf,
    #[cfg(unix)]
    slot_name: std::ffi::OsString,
    slot_dir: PathBuf,
    lock_name: std::ffi::OsString,
    #[cfg(windows)]
    parent_identity: (u64, u64),
}

impl SlotLockGuard {
    fn acquire(slot: &Path) -> Outcome<Self> {
        let parent = slot
            .parent()
            .ok_or_else(|| CoreError::Installer("shared slot has no parent".into()))?;
        let name = slot
            .file_name()
            .ok_or_else(|| CoreError::Installer("shared slot has no name".into()))?;
        let parent_name = parent
            .file_name()
            .ok_or_else(|| CoreError::Installer("shared slot parent has no name".into()))?;
        let mut key = parent_name.as_encoded_bytes().to_vec();
        key.push(0);
        key.extend_from_slice(name.as_encoded_bytes());
        let hash = vaelget_core::sha256_hex(&key);
        let lock_name = std::ffi::OsString::from(format!("{}.lock", &hash[..24]));
        // Slots are `<installs_root>/<scope>/<name>/<version>`; `.locks` stays at
        // `<installs_root>/.locks` (the version's parent is `<installs>/<scope>/<name>`).
        let installs_root = parent
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| parent.parent().unwrap_or(parent));
        let lock_dir = installs_root.join(".locks");
        #[cfg(unix)]
        let lock_dir_fd =
            safety::open_directory_nofollow(&safety::normalize_unix_system_root(&lock_dir), true)?
                .ok_or_else(|| CoreError::Installer("missing lock directory".into()))?;
        #[cfg(unix)]
        let file = safety::open_slot_lock(&lock_dir_fd, &lock_name)?;
        #[cfg(not(unix))]
        let file = {
            verify_no_symlink_ancestors(&lock_dir)?;
            safety::ensure_root_dir(&lock_dir, &mut Vec::new())?;
            verify_no_symlink_ancestors(&lock_dir)?;
            let path = lock_dir.join(&lock_name);
            verify_no_symlinks_path(Some(&lock_dir), &path)?;
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                options.custom_flags(0x0020_0000);
            }
            options.open(&path).map_err(CoreError::Io)?
        };
        let meta = file.metadata()?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x0400 != 0 {
                return Err(CoreError::Installer("refusing symlink".into()));
            }
        }
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(CoreError::Installer(
                "refusing non-regular lock file".into(),
            ));
        }
        file.lock()?;
        #[cfg(windows)]
        let parent_identity = {
            verify_no_symlink_ancestors(parent)?;
            safety::ensure_root_dir(parent, &mut Vec::new())?;
            verify_no_symlink_ancestors(parent)?;
            windows_directory_identity(parent)?
        };
        #[cfg(unix)]
        let parent_fd =
            safety::open_directory_nofollow(&safety::normalize_unix_system_root(parent), true)?
                .ok_or_else(|| CoreError::Installer("missing lock directory".into()))?;
        let guard = Self {
            _file: file,
            #[cfg(unix)]
            _parent: parent_fd,
            #[cfg(unix)]
            lock_dir_fd,
            lock_dir,
            #[cfg(unix)]
            slot_name: name.to_owned(),
            slot_dir: slot.to_path_buf(),
            lock_name,
            #[cfg(windows)]
            parent_identity,
        };
        guard.verify_anchored()?;
        Ok(guard)
    }

    #[cfg(unix)]
    fn verify_anchored(&self) -> Outcome<()> {
        use rustix::fs::{AtFlags, FileType, fstat, statat};

        let parent = self
            .slot_dir
            .parent()
            .ok_or_else(|| CoreError::Installer("shared slot has no parent".into()))?;
        let live_parent =
            safety::open_directory_nofollow(&safety::normalize_unix_system_root(parent), false)?
                .ok_or_else(|| CoreError::Installer("shared slot parent was replaced".into()))?;
        let anchored_parent_identity = fstat(&self._parent).map_err(std::io::Error::from)?;
        let live_parent_identity = fstat(&live_parent).map_err(std::io::Error::from)?;
        if anchored_parent_identity.st_dev != live_parent_identity.st_dev
            || anchored_parent_identity.st_ino != live_parent_identity.st_ino
        {
            return Err(CoreError::Installer(
                "shared slot parent was replaced while locked".into(),
            ));
        }

        let live_lock_dir = safety::open_directory_nofollow(
            &safety::normalize_unix_system_root(&self.lock_dir),
            false,
        )?
        .ok_or_else(|| CoreError::Installer("shared lock directory was replaced".into()))?;
        let pinned = fstat(&self.lock_dir_fd).map_err(std::io::Error::from)?;
        let live = fstat(&live_lock_dir).map_err(std::io::Error::from)?;
        if pinned.st_dev != live.st_dev || pinned.st_ino != live.st_ino {
            return Err(CoreError::Installer(
                "shared lock directory was replaced".into(),
            ));
        }
        let entry = statat(
            &self.lock_dir_fd,
            &self.lock_name,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(std::io::Error::from)?;
        let opened = fstat(&self._file).map_err(std::io::Error::from)?;
        if !FileType::from_raw_mode(entry.st_mode).is_file()
            || entry.st_dev != opened.st_dev
            || entry.st_ino != opened.st_ino
        {
            return Err(CoreError::Installer(
                "shared slot lock entry was replaced".into(),
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn verify_anchored(&self) -> Outcome<()> {
        let parent = self
            .slot_dir
            .parent()
            .ok_or_else(|| CoreError::Installer("shared slot has no parent".into()))?;
        verify_no_symlink_ancestors(parent)?;
        let parent_meta = fs::symlink_metadata(parent)?;
        if !parent_meta.is_dir() || parent_meta.file_type().is_symlink() {
            return Err(CoreError::Installer(
                "shared slot parent is missing, replaced, or a reparse point".into(),
            ));
        }
        #[cfg(windows)]
        {
            if windows_directory_identity(parent)? != self.parent_identity {
                return Err(CoreError::Installer(
                    "shared slot parent was replaced or is a reparse point".into(),
                ));
            }
        }

        verify_no_symlink_ancestors(&self.lock_dir)?;
        #[cfg(windows)]
        windows_directory_identity(&self.lock_dir)?;
        let lock_path = self.lock_dir.join(&self.lock_name);
        verify_no_symlinks_path(Some(&self.lock_dir), &lock_path)?;
        let lock_meta = fs::symlink_metadata(&lock_path)?;
        if !lock_meta.is_file() || lock_meta.file_type().is_symlink() {
            return Err(CoreError::Installer(
                "shared slot lock entry was replaced".into(),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            let live_lock = OpenOptions::new()
                .read(true)
                .custom_flags(0x0020_0000)
                .open(&lock_path)?;
            let live_meta = live_lock.metadata()?;
            if !live_meta.is_file()
                || live_meta.file_attributes() & 0x0400 != 0
                || windows_file_identity(&live_lock)? != windows_file_identity(&self._file)?
            {
                return Err(CoreError::Installer(
                    "shared slot lock entry was replaced or is a reparse point".into(),
                ));
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn read_owners(&self) -> Outcome<BTreeSet<String>> {
        use rustix::fs::{Mode, OFlags, openat};
        self.verify_anchored()?;
        let dir = match self.open_slot_dir(false) {
            Ok(dir) => dir,
            Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BTreeSet::new());
            }
            Err(error) => return Err(error),
        };
        let file = match openat(
            &dir,
            OWNERS_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(BTreeSet::new()),
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        if !file.metadata()?.is_file() {
            return Err(CoreError::Installer(
                "shared slot owners file is not regular".into(),
            ));
        }
        let mut bytes = Vec::new();
        let mut file = file;
        file.read_to_end(&mut bytes)?;
        serde_json::from_slice::<SlotOwners>(&bytes)
            .map(|record| record.owners)
            .map_err(|error| CoreError::Installer(format!("invalid shared slot owners: {error}")))
    }

    #[cfg(unix)]
    fn write_owners(&self, owners: &BTreeSet<String>) -> Outcome<()> {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
        use std::io::Write;
        self.verify_anchored()?;
        let dir = self.open_slot_dir(true)?;
        let bytes = serde_json::to_vec(&SlotOwners {
            owners: owners.clone(),
        })
        .map_err(|error| CoreError::Installer(error.to_string()))?;
        let temp_name = format!(".vaelget-owners-{}.tmp", std::process::id());
        let fd = openat(
            &dir,
            temp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )
        .map_err(std::io::Error::from)?;
        let mut file = File::from(fd);
        if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            let _ = unlinkat(&dir, temp_name.as_str(), AtFlags::empty());
            return Err(error.into());
        }
        if let Err(error) = renameat(&dir, temp_name.as_str(), &dir, OWNERS_FILE) {
            let _ = unlinkat(&dir, temp_name.as_str(), AtFlags::empty());
            return Err(std::io::Error::from(error).into());
        }
        Ok(())
    }

    #[cfg(unix)]
    fn remove_owners(&self) -> Outcome<()> {
        use rustix::fs::{AtFlags, unlinkat};
        self.verify_anchored()?;
        let dir = self.open_slot_dir(false)?;
        match unlinkat(&dir, OWNERS_FILE, AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(std::io::Error::from(error).into()),
        }
    }

    #[cfg(unix)]
    fn open_slot_dir(&self, create: bool) -> Outcome<std::os::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        let open = || {
            openat(
                &self._parent,
                &self.slot_name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
        };
        match open() {
            Ok(dir) => Ok(dir),
            Err(rustix::io::Errno::NOENT) if create => {
                match mkdirat(&self._parent, &self.slot_name, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(error) => return Err(std::io::Error::from(error).into()),
                }
                open()
                    .map_err(std::io::Error::from)
                    .map_err(CoreError::from)
            }
            Err(error) => Err(std::io::Error::from(error).into()),
        }
    }
}

#[cfg(windows)]
fn windows_file_identity(file: &File) -> Outcome<(u64, u64)> {
    let info = winapi_util::file::information(file)?;
    Ok((info.volume_serial_number(), info.file_index()))
}

#[cfg(windows)]
fn windows_directory_identity(path: &Path) -> Outcome<(u64, u64)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let handle = OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2 | 0x4)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?;
    let metadata = handle.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & 0x0400 != 0 {
        return Err(CoreError::Installer(
            "shared directory is missing, replaced, or a reparse point".into(),
        ));
    }
    windows_file_identity(&handle)
}

#[cfg(not(unix))]
fn verify_no_symlink_ancestors(path: &Path) -> Outcome<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(CoreError::Installer(
                    "refusing symlink in slot lock path".into(),
                ));
            }
            #[cfg(windows)]
            Ok(metadata)
                if {
                    use std::os::windows::fs::MetadataExt;
                    metadata.file_attributes() & 0x0400 != 0
                } =>
            {
                return Err(CoreError::Installer(
                    "refusing reparse point in slot lock path".into(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn validate_shared_options(opts: &InstallOptions) -> Outcome<()> {
    if opts.shared_slot_dir.is_some() != opts.shared_slot_owner.is_some()
        || opts.shared_slot_owner.as_deref().is_some_and(str::is_empty)
    {
        return Err(CoreError::Installer(
            "shared_slot_dir and shared_slot_owner must be set together".into(),
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct SlotOwners {
    owners: BTreeSet<String>,
}

fn slot_owners_path(slot_dir: &Path) -> PathBuf {
    slot_dir.join(OWNERS_FILE)
}

fn read_slot_owners(slot_dir: &Path, lock: &SlotLockGuard) -> Outcome<BTreeSet<String>> {
    lock.verify_anchored()?;
    #[cfg(unix)]
    {
        let _ = slot_dir;
        lock.read_owners()
    }
    #[cfg(not(unix))]
    {
        let path = slot_owners_path(slot_dir);
        match open_regular_nofollow(Some(slot_dir), &path)? {
            Some(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                serde_json::from_slice::<SlotOwners>(&bytes)
                    .map(|record| record.owners)
                    .map_err(|error| {
                        CoreError::Installer(format!("invalid shared slot owners: {error}"))
                    })
            }
            None => Ok(BTreeSet::new()),
        }
    }
}

/// Registers an owner in the shared slot and returns whether it was newly added.
///
/// This function acquires the cross-process slot lock itself and is idempotent.
/// The owner must be the same stable identifier used for later deregistration.
/// A caller coordinating a larger transaction must not acquire this lock separately.
pub fn register_slot_owner(slot_dir: &Path, owner: &str) -> Outcome<bool> {
    let lock = SlotLockGuard::acquire(slot_dir)?;
    register_slot_owner_locked(slot_dir, owner, &lock)
}

pub(crate) fn register_slot_owner_locked(
    slot_dir: &Path,
    owner: &str,
    lock: &SlotLockGuard,
) -> Outcome<bool> {
    lock.verify_anchored()?;
    if let Some(parent) = slot_dir.parent() {
        verify_no_symlinks_path(None, parent)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(slot_dir)?;
    if let Some(parent) = slot_dir.parent() {
        verify_no_symlinks_path(Some(parent), slot_dir)?;
    }
    #[cfg(unix)]
    let mut owners = lock.read_owners()?;
    #[cfg(not(unix))]
    let mut owners = read_slot_owners(slot_dir, lock)?;
    let inserted = owners.insert(owner.to_owned());
    if inserted {
        #[cfg(unix)]
        lock.write_owners(&owners)?;
        #[cfg(not(unix))]
        {
            let bytes = serde_json::to_vec(&SlotOwners { owners })
                .map_err(|error| CoreError::Installer(error.to_string()))?;
            atomic_write_bytes(&slot_owners_path(slot_dir), &bytes, false, true)?;
        }
    }
    Ok(inserted)
}

/// Removes an owner and returns true when the slot has no remaining owners.
///
/// This function acquires the cross-process slot lock itself. A missing owner is
/// harmless; `true` also covers an already-empty slot. The lock is released before
/// returning, so callers must not use this result for unprotected concurrent cleanup;
/// use [`uninstall_package_with_options`], [`uninstall_version_with_project`], or
/// [`upgrade_package_with_metadata`] for lock-held cleanup.
pub fn deregister_slot_owner(slot_dir: &Path, owner: &str) -> Outcome<bool> {
    let lock = SlotLockGuard::acquire(slot_dir)?;
    deregister_slot_owner_locked(slot_dir, owner, &lock)
}

pub(crate) fn deregister_slot_owner_locked(
    slot_dir: &Path,
    owner: &str,
    lock: &SlotLockGuard,
) -> Outcome<bool> {
    lock.verify_anchored()?;
    let path = slot_owners_path(slot_dir);
    verify_no_symlinks_path(Some(slot_dir), &path)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(CoreError::Installer(
                "shared slot owners file is not a regular file".to_owned(),
            ));
        }
        Ok(_) => {}
    }
    #[cfg(unix)]
    let mut owners = lock.read_owners()?;
    #[cfg(not(unix))]
    let mut owners = read_slot_owners(slot_dir, lock)?;
    owners.remove(owner);
    if owners.is_empty() {
        #[cfg(unix)]
        lock.remove_owners()?;
        #[cfg(not(unix))]
        fs::remove_file(&path)?;
        Ok(true)
    } else {
        #[cfg(unix)]
        lock.write_owners(&owners)?;
        #[cfg(not(unix))]
        {
            let bytes = serde_json::to_vec(&SlotOwners { owners })
                .map_err(|error| CoreError::Installer(error.to_string()))?;
            atomic_write_bytes(&path, &bytes, false, true)?;
        }
        Ok(false)
    }
}

/// Finds a likely shared slot by bounded ancestor search over non-metadata artifacts.
pub fn find_slot_dir_from_artifacts(artifacts: &[InstalledArtifact]) -> Option<PathBuf> {
    for artifact in artifacts
        .iter()
        .filter(|artifact| artifact.sha256.is_some())
    {
        let mut ancestor = Path::new(&artifact.path).parent();
        for _ in 0..16 {
            let Some(path) = ancestor else {
                break;
            };
            let owners_path = slot_owners_path(path);
            if verify_no_symlinks_path(Some(path), &owners_path).is_ok()
                && fs::symlink_metadata(&owners_path)
                    .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
            {
                return Some(path.to_path_buf());
            }
            ancestor = path.parent();
        }
    }
    None
}

pub(crate) fn write_install_bytes(
    path: &Path,
    root: &Path,
    bytes: &[u8],
    executable: bool,
    overwrite: bool,
    allow_identical: bool,
    protected_slot: Option<&Path>,
) -> Outcome<(String, Option<OverwrittenFileBackup>, bool)> {
    let protected = protected_slot.is_some_and(|slot| path.starts_with(slot));
    if (protected || (allow_identical && !overwrite))
        && let Some(mut file) = open_regular_nofollow(Some(root), path)?
    {
        let mut current = Vec::new();
        file.read_to_end(&mut current)?;
        let sha = vaelget_core::sha256_hex(bytes);
        if vaelget_core::sha256_hex(&current) != sha {
            return Err(CoreError::Installer(
                "refusing different content in shared install slot".into(),
            ));
        }
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = file.metadata()?.permissions();
            permissions.set_mode(permissions.mode() | 0o111);
            file.set_permissions(permissions)?;
        }
        return Ok((sha, None, true));
    }
    let (sha, backup) = atomic_write_bytes(path, bytes, executable, overwrite)?;
    Ok((sha, backup, false))
}

pub(crate) struct SymlinkWriteResult {
    pub abs_path: PathBuf,
    pub file_backup: Option<OverwrittenFileBackup>,
    pub symlink_backup: Option<(PathBuf, String)>,
    pub shared: bool,
}

pub(crate) fn write_install_symlink(
    root: &Path,
    rel: &Path,
    target: &str,
    overwrite: bool,
    allow_identical: bool,
    protected_slot: Option<&Path>,
    created_dirs: &mut Vec<PathBuf>,
) -> Outcome<SymlinkWriteResult> {
    #[cfg(not(unix))]
    {
        let _ = (
            root,
            rel,
            target,
            overwrite,
            allow_identical,
            protected_slot,
            created_dirs,
        );
        Err(CoreError::Archive(
            "relative symlinks in archives are only supported on Unix targets".to_owned(),
        ))
    }
    #[cfg(unix)]
    {
        let abs = resolve_contained_symlink_dest(root, rel, created_dirs)?;
        let protected = protected_slot.is_some_and(|slot| abs.starts_with(slot));
        let mut file_backup = None;
        let mut symlink_backup = None;

        match fs::symlink_metadata(&abs) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    return Err(CoreError::Installer(format!(
                        "cannot replace directory with symlink: {}",
                        abs.display()
                    )));
                }
                if protected || (allow_identical && !overwrite) {
                    if meta.file_type().is_symlink() {
                        let existing = fs::read_link(&abs)?;
                        if existing == Path::new(target) {
                            return Ok(SymlinkWriteResult {
                                abs_path: abs,
                                file_backup: None,
                                symlink_backup: None,
                                shared: true,
                            });
                        }
                        return Err(CoreError::Installer(
                            "refusing different symlink in shared install slot".into(),
                        ));
                    }
                    return Err(CoreError::Installer(
                        "refusing symlink over regular file in shared install slot".into(),
                    ));
                }
                if !overwrite {
                    return Err(CoreError::Installer(format!(
                        "destination already exists and overwrite=false: {}",
                        abs.display()
                    )));
                }
                if meta.file_type().is_symlink() {
                    let prev_target = fs::read_link(&abs)?.to_string_lossy().into_owned();
                    fs::remove_file(&abs)?;
                    symlink_backup = Some((abs.clone(), prev_target));
                } else if meta.is_file() {
                    let mut file = open_regular_nofollow(Some(root), &abs)?.ok_or_else(|| {
                        CoreError::Installer(format!(
                            "regular file disappeared before symlink replacement: {}",
                            abs.display()
                        ))
                    })?;
                    let file_meta = file.metadata()?;
                    let mut bytes = Vec::new();
                    file.read_to_end(&mut bytes)?;
                    file_backup = Some(OverwrittenFileBackup {
                        path: abs.clone(),
                        bytes,
                        executable: meta_is_executable(&file_meta),
                    });
                    fs::remove_file(&abs)?;
                } else {
                    return Err(CoreError::Installer(format!(
                        "cannot replace non-regular entry with symlink: {}",
                        abs.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Io(e)),
        }

        std::os::unix::fs::symlink(target, &abs)?;
        Ok(SymlinkWriteResult {
            abs_path: abs,
            file_backup,
            symlink_backup,
            shared: false,
        })
    }
}

pub(crate) fn is_shared_metadata(metadata: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(metadata)
        .ok()
        .and_then(|value| value.get("shared").and_then(|shared| shared.as_bool()))
        .unwrap_or(false)
}

fn mark_shared_metadata(metadata: &str, shared: bool) -> String {
    if !shared {
        return metadata.to_owned();
    }
    let mut value = serde_json::from_str::<serde_json::Value>(metadata)
        .unwrap_or_else(|_| serde_json::json!({}));
    if let Some(object) = value.as_object_mut() {
        object.insert("shared".to_owned(), serde_json::Value::Bool(true));
    }
    value.to_string()
}

/// Options controlling package installation.
///
/// For a shared slot, set both shared fields and use the same stable owner across
/// lifecycle operations. The installer holds the slot lock through writes, owner
/// registration and journal commit. Existing bytes in a slot with another owner
/// cannot be replaced with different bytes, even with `force_overwrite`.
///
/// If an install fails before journal commit, the installer attempts to roll back its
/// writes and deregisters an owner it newly added. Cleanup is best-effort; a cleanup
/// failure may leave partial state, but does not replace the original install error.
/// Reused shared files are not removed by rollback. Retrying with
/// the same owner is safe because registration is
/// idempotent. A retry does not guarantee removal of leftovers from an interrupted or
/// partially failed rollback.
///
/// For a shared install, resolve the package roots, choose a version directory, and pair
/// it with a stable owner. Use the same owner when uninstalling:
///
/// ```no_run
/// use std::path::Path;
/// use vaelget_config::{FeatureFlags, PlatformEnvBases, PlatformRoots};
/// use vaelget_core::{InstallScope, MemoryJournal, TargetOs};
/// use vaelget_installer::{
///     InstallOptions, UninstallOptions, execute_compiled_install_with_metadata,
///     slot_owner_key, uninstall_package_with_options,
/// };
///
/// # fn lifecycle(
/// #     compiled: &vaelget_installer::CompiledPackage,
/// #     staging_dir: &Path,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// let package_id = &compiled.plan.package_id;
/// let bases = PlatformEnvBases {
///     vael_data_home: Some(std::env::temp_dir().join("vaelget-example")),
///     ..PlatformEnvBases::default()
/// };
/// let version = &compiled.plan.version;
/// let version_dir = PlatformRoots::version_dir_with_project(
///     InstallScope::User, TargetOs::current(), &bases, package_id, version, None, None,
/// )?;
/// let roots = PlatformRoots::resolve_versioned_with_project(
///     InstallScope::User, TargetOs::current(), &bases, package_id, version, None, None,
/// )?;
/// let owner = slot_owner_key(InstallScope::User, None)?;
/// let options = InstallOptions {
///     scope: InstallScope::User,
///     target_os: TargetOs::current(),
///     package_kind: "package".into(),
///     source_label: "example".into(),
///     manifest_sha256: compiled.manifest_sha256.clone(),
///     force_overwrite: false,
///     sandboxed: false,
///     demands: compiled.plan.demands.clone(),
///     features: FeatureFlags::default(),
///     allow_identical_existing: true,
///     shared_slot_dir: Some(version_dir),
///     shared_slot_owner: Some(owner.clone()),
/// };
/// let mut journal = MemoryJournal::default();
/// execute_compiled_install_with_metadata(
///     compiled, staging_dir, &roots, &mut journal, &options, &[], true,
/// )?;
/// uninstall_package_with_options(
///     package_id,
///     InstallScope::User,
///     &mut journal,
///     &UninstallOptions {
///         shared_slot_owner: Some(owner),
///         ..UninstallOptions::default()
///     },
/// )?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct InstallOptions {
    /// Target installation scope.
    pub scope: InstallScope,
    /// Target OS formatting (for desktop/menu/MIME/service/registry artifacts).
    pub target_os: TargetOs,
    /// Package kind label (`package` or `external`).
    pub package_kind: String,
    /// Origin label saved into the [`InstallJournal`].
    pub source_label: String,
    /// SHA-256 hex digest of the manifest or `.vpkg` archive.
    pub manifest_sha256: String,
    /// Allow overwriting existing files (e.g., during upgrades or explicit `--force`).
    pub force_overwrite: bool,
    /// Whether this installation is running inside an isolated `--root` sandbox.
    pub sandboxed: bool,
    /// Explicit `[demands]` capability policy enforced during execution.
    pub demands: ManifestDemands,
    /// Feature enablement toggles (`config.features` / CLI flags).
    pub features: FeatureFlags,
    /// Reuse byte-identical unmanaged files; differing content is a conflict unless overwriting.
    /// Reused files are not removed on transaction rollback.
    pub allow_identical_existing: bool,
    /// Shared version directory whose owners are tracked under a cross-process lifecycle lock.
    /// Must be provided together with a nonempty `shared_slot_owner`.
    pub shared_slot_dir: Option<PathBuf>,
    /// Owner identifier registered in the shared version directory, paired with `shared_slot_dir`.
    /// A newly registered owner is deregistered if commit fails.
    pub shared_slot_owner: Option<String>,
}

/// Policy and execution context for uninstall scripts and shared-slot ownership.
///
/// Set `shared_slot_owner` to the same identifier used for installation. Uninstall
/// locates the slot from recorded artifacts and holds its lock through owner removal,
/// artifact cleanup and journal update. Other owners retain their shared slot. If
/// artifact cleanup or journal removal fails, uninstall attempts to restore this owner
/// before returning. If that compensation also fails, the returned error includes both
/// the original cleanup error and the compensation error. The journal record remains until cleanup finishes.
/// This compensation is not a full rollback of cleanup already performed. Retrying is
/// safe for ownership bookkeeping, but inspect/reconcile filesystem state after failure.
#[derive(Clone, Debug)]
pub struct UninstallOptions {
    /// Optional roots for applying script actions.
    pub roots: Option<PlatformRoots>,
    /// Refuse to execute scripts.
    pub deny_scripts: bool,
    /// Approved privileged modules.
    pub accepted_script_modules: BTreeSet<String>,
    /// Enabled installer features.
    pub features: FeatureFlags,
    /// Whether host integrations are sandboxed.
    pub sandboxed: bool,
    /// Execution target operating system.
    pub target_os: TargetOs,
    /// Execution target architecture.
    pub target_arch: TargetArch,
    /// Owner identifier to deregister under the cross-process slot lock. Files in a slot
    /// remain while another owner exists; this scope's other artifacts are still removed.
    pub shared_slot_owner: Option<String>,
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self {
            roots: None,
            deny_scripts: false,
            accepted_script_modules: BTreeSet::new(),
            features: FeatureFlags::default(),
            sandboxed: false,
            target_os: TargetOs::current(),
            target_arch: TargetArch::current(),
            shared_slot_owner: None,
        }
    }
}

/// Summary returned after an install transaction commits.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstallReport {
    /// Installed package identifier.
    pub package_id: String,
    /// Installed package version.
    pub version: String,
    /// Recorded artifacts in execution order.
    pub artifacts: Vec<InstalledArtifact>,
}

/// Result of an in-place upgrade.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpgradeReport {
    /// Package identifier.
    pub package_id: String,
    /// Previously installed version.
    pub previous_version: String,
    /// Newly installed version.
    pub new_version: String,
    /// Number of removed stale artifacts.
    pub removed_stale_artifacts: usize,
    /// New install report.
    pub report: InstallReport,
}

/// Upgrade an installed package, restoring its files and journal on failure.
pub fn upgrade_package<J: InstallJournal>(
    compiled: &CompiledPackage,
    staging_dir: &Path,
    roots: &PlatformRoots,
    store: &mut J,
    opts: &InstallOptions,
) -> Outcome<UpgradeReport> {
    validate_shared_options(opts)?;
    let deps = store.get_dependencies(&compiled.plan.package_id, opts.scope)?;
    let explicit = store.is_package_explicit(&compiled.plan.package_id, opts.scope)?;
    upgrade_package_with_metadata(compiled, staging_dir, roots, store, opts, &deps, explicit)
}

/// Upgrade while atomically replacing dependency and explicit-install metadata.
pub fn upgrade_package_with_metadata<J: InstallJournal>(
    compiled: &CompiledPackage,
    staging_dir: &Path,
    roots: &PlatformRoots,
    store: &mut J,
    opts: &InstallOptions,
    deps: &[vaelget_core::InstalledDependency],
    explicit: bool,
) -> Outcome<UpgradeReport> {
    validate_shared_options(opts)?;
    let id = &compiled.plan.package_id;
    if compiled.plan.scope != opts.scope {
        return Err(CoreError::Installer(
            "upgrade scope does not match plan".into(),
        ));
    }
    let old = store
        .get_installed(id, opts.scope)?
        .ok_or_else(|| CoreError::Installer(format!("package {id} is not installed")))?;
    let artifacts = store.get_artifacts(id, opts.scope)?;
    let old_slot = find_slot_dir_from_artifacts(&artifacts);
    let mut slots: Vec<_> = old_slot.iter().chain(opts.shared_slot_dir.iter()).collect();
    slots.sort();
    slots.dedup();
    let _locks: Vec<_> = slots
        .into_iter()
        .map(|slot| SlotLockGuard::acquire(slot))
        .collect::<Outcome<_>>()?;
    let preserve_old_slot = match old_slot.as_ref() {
        Some(slot) if opts.shared_slot_dir.as_ref() != Some(slot) => read_slot_owners(
            slot,
            _locks
                .iter()
                .find(|lock| lock.slot_dir == *slot)
                .ok_or_else(|| CoreError::Installer("missing shared slot lock".into()))?,
        )?
        .iter()
        .any(|owner| Some(owner.as_str()) != opts.shared_slot_owner.as_deref()),
        _ => false,
    };
    let manifest_toml = compiled.manifest.to_toml_string()?;
    let mut backups = Vec::new();
    let mut dirs = Vec::new();
    for art in &artifacts {
        if art.kind == "dir" {
            let path = PathBuf::from(&art.path);
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
            {
                dirs.push((path, meta.permissions()));
            }
        }
        if art.sha256.is_none() {
            continue;
        }
        let path = PathBuf::from(&art.path);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CoreError::Installer(format!(
                    "refusing symlink {}",
                    path.display()
                )));
            }
            Ok(meta) if meta.is_file() => {
                verify_no_symlinks_path(None, &path)?;
                backups.push((path.clone(), fs::read(&path)?, meta.permissions()));
            }
            Ok(_) => {
                return Err(CoreError::Installer(format!(
                    "not a regular file: {}",
                    path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut upgrade_opts = opts.clone();
    upgrade_opts.force_overwrite = true;
    let mut removed = 0;
    let mut integrations = Vec::new();
    let new_lock = opts
        .shared_slot_dir
        .as_ref()
        .and_then(|slot| _locks.iter().find(|lock| lock.slot_dir == *slot));
    let result = execute_plan_with_commit_locked(
        &compiled.plan,
        staging_dir,
        roots,
        &upgrade_opts,
        &artifacts,
        new_lock,
        |new_artifacts| {
            let paths: BTreeSet<_> = new_artifacts
                .iter()
                .map(|a| (a.kind.as_str(), a.path.as_str()))
                .collect();
            let mut merged = new_artifacts.to_vec();
            for art in &artifacts {
                if art.kind == "dir"
                    && new_artifacts
                        .iter()
                        .any(|a| Path::new(&a.path).starts_with(&art.path))
                    && !paths.contains(&(art.kind.as_str(), art.path.as_str()))
                {
                    merged.insert(0, art.clone());
                }
            }
            for (index, art) in merged.iter_mut().enumerate() {
                art.seq = index as i64 + 1;
            }
            for art in artifacts.iter().rev() {
                if preserve_old_slot
                    && old_slot
                        .as_ref()
                        .is_some_and(|slot| Path::new(&art.path).starts_with(slot))
                {
                    continue;
                }
                if art.kind == "dir"
                    && old_slot.as_ref().is_some_and(|slot| {
                        opts.shared_slot_dir.as_ref() != Some(slot)
                            && Path::new(&art.path) == slot.as_path()
                    })
                {
                    continue;
                }
                if paths.contains(&(art.kind.as_str(), art.path.as_str()))
                    || (art.kind == "dir"
                        && new_artifacts
                            .iter()
                            .any(|a| Path::new(&a.path).starts_with(&art.path)))
                {
                    continue;
                }
                if matches!(
                    art.kind.as_str(),
                    "service_unit" | "reg_key" | "reg_value" | "perm" | "xdg_refresh"
                ) {
                    integrations.push(art.clone());
                    continue;
                }
                if revert_artifact(art).map_err(|e| {
                    CoreError::Installer(format!("stale cleanup of {} failed: {e}", art.path))
                })? {
                    removed += 1;
                } else if art.kind == "dir" && Path::new(&art.path).exists() {
                    return Err(CoreError::Installer(format!(
                        "stale directory cleanup failed: {}",
                        art.path
                    )));
                }
            }
            let new_pkg = InstalledPackage {
                id: id.as_str().to_owned(),
                scope: opts.scope,
                version: compiled.plan.version.clone(),
                kind: opts.package_kind.clone(),
                source: opts.source_label.clone(),
                manifest_sha256: opts.manifest_sha256.clone(),
                installed_at: now_epoch_string(),
            };
            store.record_install_bundle(&vaelget_core::InstallBundleCommit {
                package: new_pkg,
                artifacts: merged,
                manifest_toml: Some(manifest_toml.clone()),
                dependencies: deps.to_vec(),
                explicit,
                uninstall_script: compiled.uninstall_script.clone(),
            })
        },
    );
    let result = match result {
        Ok(report) => report,
        Err(err) => {
            for (path, permissions) in &dirs {
                fs::create_dir_all(path)?;
                fs::set_permissions(path, permissions.clone())?;
            }
            for (path, bytes, permissions) in &backups {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                atomic_write_bytes(path, bytes, false, true)?;
                fs::set_permissions(path, permissions.clone())?;
            }
            return Err(err);
        }
    };
    if let (Some(old_slot), Some(owner)) = (old_slot, opts.shared_slot_owner.as_deref())
        && opts.shared_slot_dir.as_ref() != Some(&old_slot)
    {
        let lock = _locks
            .iter()
            .find(|lock| lock.slot_dir == old_slot)
            .ok_or_else(|| CoreError::Installer("missing shared slot lock".into()))?;
        let last_owner = deregister_slot_owner_locked(&old_slot, owner, lock)?;
        if last_owner {
            lock.verify_anchored()?;
            remove_empty_directory_tree(&old_slot, 0)?;
            if let Some(package_dir) = old_slot.parent() {
                remove_package_dir_nonrecursive(package_dir);
            }
        }
    }
    for art in &integrations {
        if revert_artifact(art).map_err(|e| {
            CoreError::Installer(format!(
                "upgrade committed but stale integration cleanup of {} failed: {e}",
                art.path
            ))
        })? {
            removed += 1;
        }
    }
    Ok(UpgradeReport {
        package_id: id.as_str().to_owned(),
        previous_version: old.version,
        new_version: compiled.plan.version.clone(),
        removed_stale_artifacts: removed,
        report: result,
    })
}

/// Integrity verification summary for an installed package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Verified package identifier.
    pub package_id: String,
    /// Total file artifacts checked.
    pub checked_files: usize,
    /// Missing artifact paths.
    pub missing: Vec<String>,
    /// Checksum-mismatched artifact paths.
    pub mismatched: Vec<String>,
}

impl VerifyReport {
    /// Returns true if all recorded artifacts exist and match their SHA-256 digests.
    pub fn is_ok(&self) -> bool {
        self.missing.is_empty() && self.mismatched.is_empty()
    }
}

struct PendingJournal {
    created_dirs: Vec<PathBuf>,
    owned_paths: BTreeSet<PathBuf>,
    backups: Vec<OverwrittenFileBackup>,
    #[cfg_attr(not(unix), allow(dead_code))]
    symlink_backups: Vec<(PathBuf, String)>,
    artifacts: Vec<InstalledArtifact>,
    seq: i64,
}

impl PendingJournal {
    fn new() -> Self {
        Self {
            created_dirs: Vec::new(),
            owned_paths: BTreeSet::new(),
            backups: Vec::new(),
            symlink_backups: Vec::new(),
            artifacts: Vec::new(),
            seq: 0,
        }
    }

    fn flush_new_dirs(&mut self) {
        let dirs = std::mem::take(&mut self.created_dirs);
        for d in dirs {
            self.owned_paths.insert(d.clone());
            self.seq += 1;
            self.artifacts.push(InstalledArtifact {
                seq: self.seq,
                kind: "dir".to_owned(),
                path: d.to_string_lossy().into_owned(),
                sha256: None,
                metadata_json: r#"{"created":true}"#.to_owned(),
            });
        }
    }

    fn record_file(
        &mut self,
        kind: &str,
        path: PathBuf,
        sha256: String,
        meta: &str,
        backup: Option<OverwrittenFileBackup>,
    ) {
        self.flush_new_dirs();
        let shared = is_shared_metadata(meta);
        if !shared {
            self.owned_paths.insert(path.clone());
        }
        if let Some(b) = backup {
            self.backups.push(b);
        }
        self.seq += 1;
        self.artifacts.push(InstalledArtifact {
            seq: self.seq,
            kind: kind.to_owned(),
            path: path.to_string_lossy().into_owned(),
            sha256: Some(sha256),
            metadata_json: meta.to_owned(),
        });
    }

    fn record_symlink(
        &mut self,
        path: PathBuf,
        target: &str,
        file_backup: Option<OverwrittenFileBackup>,
        symlink_backup: Option<(PathBuf, String)>,
        shared: bool,
    ) {
        self.flush_new_dirs();
        let meta =
            mark_shared_metadata(&serde_json::json!({ "target": target }).to_string(), shared);
        if !shared {
            self.owned_paths.insert(path.clone());
        }
        if let Some(b) = file_backup {
            self.backups.push(b);
        }
        if let Some(sb) = symlink_backup {
            self.symlink_backups.push(sb);
        }
        self.seq += 1;
        self.artifacts.push(InstalledArtifact {
            seq: self.seq,
            kind: "symlink".to_owned(),
            path: path.to_string_lossy().into_owned(),
            sha256: None,
            metadata_json: meta,
        });
    }

    fn record_meta_artifact(&mut self, kind: &str, path: String, meta_json: String) {
        self.flush_new_dirs();
        self.seq += 1;
        self.artifacts.push(InstalledArtifact {
            seq: self.seq,
            kind: kind.to_owned(),
            path,
            sha256: None,
            metadata_json: meta_json,
        });
    }

    fn rollback(&self) {
        let mut restored_backups: BTreeSet<PathBuf> = BTreeSet::new();
        for art in self.artifacts.iter().rev() {
            if is_shared_metadata(&art.metadata_json) {
                continue;
            }
            let _ = revert_artifact(art);
        }
        for backup in self.backups.iter() {
            if restored_backups.insert(backup.path.clone()) {
                let _ = atomic_write_bytes(&backup.path, &backup.bytes, backup.executable, true);
            }
        }
        #[cfg(unix)]
        {
            let mut restored_symlinks: BTreeSet<PathBuf> = BTreeSet::new();
            for (path, target) in self.symlink_backups.iter() {
                if !restored_backups.contains(path) && restored_symlinks.insert(path.clone()) {
                    let _ = fs::remove_file(path);
                    let _ = std::os::unix::fs::symlink(target, path);
                }
            }
        }
        for d in self.created_dirs.iter().rev() {
            let _ = ensure_removable_permissions(d);
            let _ = fs::remove_dir(d);
        }
    }
}

/// Executes `plan` transactionally against `roots` and persists the artifact journal in `store`.
///
/// Any failure mid-install automatically rolls back written files, restored backups,
/// permissions, services, registry mutations, newly created directories, and ephemeral `SafeRoot::Tmp`.
pub fn execute_plan<J: InstallJournal>(
    plan: &InstallPlan,
    staging_dir: &Path,
    roots: &PlatformRoots,
    store: &mut J,
    opts: &InstallOptions,
) -> Outcome<InstallReport> {
    let existing = if opts.force_overwrite {
        store.get_artifacts(&plan.package_id, opts.scope)?
    } else {
        Vec::new()
    };

    execute_plan_with_commit(plan, staging_dir, roots, opts, &existing, |artifacts| {
        let pkg_record = InstalledPackage {
            id: plan.package_id.as_str().to_owned(),
            scope: opts.scope,
            version: plan.version.clone(),
            kind: opts.package_kind.clone(),
            source: opts.source_label.clone(),
            manifest_sha256: opts.manifest_sha256.clone(),
            installed_at: now_epoch_string(),
        };
        store.record_install(&pkg_record, artifacts)
    })
}

pub(crate) fn execute_plan_with_commit<F>(
    plan: &InstallPlan,
    staging_dir: &Path,
    roots: &PlatformRoots,
    opts: &InstallOptions,
    existing_artifacts: &[InstalledArtifact],
    commit: F,
) -> Outcome<InstallReport>
where
    F: FnOnce(&[InstalledArtifact]) -> Outcome<()>,
{
    validate_shared_options(opts)?;
    let _lock = opts
        .shared_slot_dir
        .as_deref()
        .map(SlotLockGuard::acquire)
        .transpose()?;
    execute_plan_with_commit_locked(
        plan,
        staging_dir,
        roots,
        opts,
        existing_artifacts,
        _lock.as_ref(),
        commit,
    )
}

fn execute_plan_with_commit_locked<F>(
    plan: &InstallPlan,
    staging_dir: &Path,
    roots: &PlatformRoots,
    opts: &InstallOptions,
    existing_artifacts: &[InstalledArtifact],
    lock: Option<&SlotLockGuard>,
    commit: F,
) -> Outcome<InstallReport>
where
    F: FnOnce(&[InstalledArtifact]) -> Outcome<()>,
{
    if opts.demands.machine && opts.scope != InstallScope::Global {
        return Err(CoreError::Installer(
            "package demands machine (global) scope; rerun with `--scope machine`".to_owned(),
        ));
    }

    for action in &plan.actions {
        validate_action_with_demands(action, opts.scope, &opts.demands)?;
        if opts.scope == InstallScope::Project
            && matches!(
                action,
                InstallAction::InstallDesktopIcon { .. }
                    | InstallAction::InstallMenuEntry { .. }
                    | InstallAction::RegisterFileExtension { .. }
                    | InstallAction::InstallService { .. }
                    | InstallAction::InstallScheduledTask { .. }
            )
        {
            return Err(CoreError::Installer(
                "project scope confinement forbids host desktop, MIME, and service registrations"
                    .to_owned(),
            ));
        }
    }

    // Create an ephemeral `0o700` TempDir for `SafeRoot::Tmp` if needed (RAII cleans it on return).
    let tmp_holder: Option<TempDir> = if opts.demands.tmp {
        let mut builder = tempfile::Builder::new();
        builder.prefix("vaelget-tmp-");
        let td = if opts.scope == InstallScope::Project {
            fs::create_dir_all(roots.get(SafeRoot::Tmp))?;
            builder.tempdir_in(roots.get(SafeRoot::Tmp))?
        } else {
            builder.tempdir()?
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(td.path(), fs::Permissions::from_mode(0o700))?;
        }
        Some(td)
    } else {
        None
    };

    let tmp_path = tmp_holder.as_ref().map(|d| d.path().to_path_buf());
    let effective_roots = match &tmp_path {
        Some(p) => roots.with_override(SafeRoot::Tmp, p.clone()),
        None => roots.clone(),
    };

    // Seed owned_paths with any pre-existing artifacts of this package if upgrading with --force.
    let mut journal = PendingJournal::new();
    for a in existing_artifacts {
        journal.owned_paths.insert(PathBuf::from(&a.path));
    }

    let result = apply_actions(
        plan,
        staging_dir,
        tmp_path.as_deref(),
        &effective_roots,
        opts,
        &mut journal,
        lock,
    );
    if let Err(err) = result {
        journal.rollback();
        return Err(err);
    }

    let newly_registered = match (&opts.shared_slot_dir, &opts.shared_slot_owner) {
        (Some(slot_dir), Some(owner)) => match register_slot_owner_locked(
            slot_dir,
            owner,
            lock.ok_or_else(|| CoreError::Installer("missing shared slot lock".into()))?,
        ) {
            Ok(added) => added,
            Err(err) => {
                journal.rollback();
                return Err(err);
            }
        },
        _ => false,
    };
    if let Err(err) = commit(&journal.artifacts) {
        if newly_registered
            && let (Some(slot_dir), Some(owner)) = (&opts.shared_slot_dir, &opts.shared_slot_owner)
        {
            let _ = deregister_slot_owner_locked(slot_dir, owner, lock.unwrap());
        }
        journal.rollback();
        return Err(err);
    }

    if opts.scope == InstallScope::User
        && !opts.sandboxed
        && opts.target_os == TargetOs::Windows
        && opts.shared_slot_dir.is_none()
        && !roots.is_versioned()
        && journal.artifacts.iter().any(|artifact| {
            artifact.kind == "bin"
                && Path::new(&artifact.path).parent() == Some(roots.get(SafeRoot::Bin))
        })
    {
        let _ = crate::user_path::ensure_windows_user_path(roots.get(SafeRoot::Bin));
    }

    Ok(InstallReport {
        package_id: plan.package_id.as_str().to_owned(),
        version: plan.version.clone(),
        artifacts: journal.artifacts,
    })
}

fn apply_actions(
    plan: &InstallPlan,
    staging_dir: &Path,
    tmp_dir: Option<&Path>,
    roots: &PlatformRoots,
    opts: &InstallOptions,
    journal: &mut PendingJournal,
    lock: Option<&SlotLockGuard>,
) -> Outcome<()> {
    let mut extract_budget = ExtractionBudget::default();
    let mut env_lines: Vec<String> = Vec::new();
    let mut env_metadata: Vec<ManagedEnvRecord> = Vec::new();
    let package_slug = plan.package_id.file_slug();
    let protected_slot = match (&opts.shared_slot_dir, &opts.shared_slot_owner) {
        (Some(slot), Some(owner))
            if read_slot_owners(
                slot,
                lock.ok_or_else(|| CoreError::Installer("missing shared slot lock".into()))?,
            )?
            .iter()
            .any(|other| other != owner) =>
        {
            Some(slot.as_path())
        }
        _ => None,
    };

    for action in &plan.actions {
        match action {
            InstallAction::CreateDir { root, path } => {
                let rel = validate_relative_path(path)?;
                if *root == SafeRoot::Tmp {
                    let mut tmp_dirs = Vec::new();
                    ensure_contained_dir(roots.get(SafeRoot::Tmp), &rel, &mut tmp_dirs)?;
                } else {
                    ensure_contained_dir(roots.get(*root), &rel, &mut journal.created_dirs)?;
                    journal.flush_new_dirs();
                }
            }
            InstallAction::CopyFile {
                src,
                root,
                dest,
                executable,
                overwrite,
            } => {
                let bytes = read_source_file(staging_dir, tmp_dir, src)?;
                let rel_dest = validate_relative_path(dest)?;
                if *root == SafeRoot::Tmp {
                    let mut tmp_dirs = Vec::new();
                    let abs =
                        resolve_contained_file(roots.get(SafeRoot::Tmp), &rel_dest, &mut tmp_dirs)?;
                    let _ = atomic_write_bytes(
                        &abs,
                        &bytes,
                        *executable,
                        *overwrite || opts.force_overwrite,
                    )?;
                } else {
                    let abs_dest = resolve_contained_file(
                        roots.get(*root),
                        &rel_dest,
                        &mut journal.created_dirs,
                    )?;
                    let (sha, backup, reused) = write_install_bytes(
                        &abs_dest,
                        roots.get(*root),
                        &bytes,
                        *executable,
                        *overwrite || opts.force_overwrite,
                        opts.allow_identical_existing,
                        protected_slot,
                    )?;
                    journal.record_file(
                        "file",
                        abs_dest,
                        sha,
                        if reused { r#"{"shared":true}"# } else { "{}" },
                        backup,
                    );
                }
            }
            InstallAction::CopyDir {
                src,
                root,
                dest,
                overwrite,
                allow_relative_symlinks,
            } => {
                let collected = collect_source_dir_with_symlinks(
                    staging_dir,
                    tmp_dir,
                    src,
                    *allow_relative_symlinks,
                )?;
                let rel_dest_root = if dest == "." {
                    PathBuf::new()
                } else {
                    validate_relative_path(dest)?
                };
                let combine = |sub_rel: &Path| {
                    if rel_dest_root.as_os_str().is_empty() {
                        sub_rel.to_path_buf()
                    } else {
                        rel_dest_root.join(sub_rel)
                    }
                };
                for (sub_rel, bytes, executable) in collected.files {
                    let combined = combine(&sub_rel);
                    if *root == SafeRoot::Tmp {
                        let mut tmp_dirs = Vec::new();
                        let abs = resolve_contained_file(
                            roots.get(SafeRoot::Tmp),
                            &combined,
                            &mut tmp_dirs,
                        )?;
                        let _ = atomic_write_bytes(
                            &abs,
                            &bytes,
                            executable,
                            *overwrite || opts.force_overwrite,
                        )?;
                    } else {
                        let abs_dest = resolve_contained_file(
                            roots.get(*root),
                            &combined,
                            &mut journal.created_dirs,
                        )?;
                        let (sha, backup, reused) = write_install_bytes(
                            &abs_dest,
                            roots.get(*root),
                            &bytes,
                            executable,
                            *overwrite || opts.force_overwrite,
                            opts.allow_identical_existing,
                            protected_slot,
                        )?;
                        journal.record_file(
                            "file",
                            abs_dest,
                            sha,
                            if reused { r#"{"shared":true}"# } else { "{}" },
                            backup,
                        );
                    }
                }
                for (sub_rel, target) in collected.symlinks {
                    let combined = combine(&sub_rel);
                    if *root == SafeRoot::Tmp {
                        write_ephemeral_symlink(
                            roots.get(SafeRoot::Tmp),
                            &combined,
                            &target,
                            *overwrite || opts.force_overwrite,
                        )?;
                    } else {
                        let res = write_install_symlink(
                            roots.get(*root),
                            &combined,
                            &target,
                            *overwrite || opts.force_overwrite,
                            opts.allow_identical_existing,
                            protected_slot,
                            &mut journal.created_dirs,
                        )?;
                        journal.record_symlink(
                            res.abs_path,
                            &target,
                            res.file_backup,
                            res.symlink_backup,
                            res.shared,
                        );
                    }
                }
            }
            InstallAction::WriteFile {
                root,
                dest,
                content,
                executable,
                overwrite,
            } => {
                let rel_dest = validate_relative_path(dest)?;
                if *root == SafeRoot::Tmp {
                    let mut tmp_dirs = Vec::new();
                    let abs =
                        resolve_contained_file(roots.get(SafeRoot::Tmp), &rel_dest, &mut tmp_dirs)?;
                    let _ = atomic_write_bytes(
                        &abs,
                        content.as_bytes(),
                        *executable,
                        *overwrite || opts.force_overwrite,
                    )?;
                } else {
                    let abs_dest = resolve_contained_file(
                        roots.get(*root),
                        &rel_dest,
                        &mut journal.created_dirs,
                    )?;
                    let (sha, backup, reused) = write_install_bytes(
                        &abs_dest,
                        roots.get(*root),
                        content.as_bytes(),
                        *executable,
                        *overwrite || opts.force_overwrite,
                        opts.allow_identical_existing,
                        protected_slot,
                    )?;
                    journal.record_file(
                        "file",
                        abs_dest,
                        sha,
                        if reused { r#"{"shared":true}"# } else { "{}" },
                        backup,
                    );
                }
            }
            InstallAction::InstallBin { src, name } => {
                if let Some(app_rel) = src.strip_prefix("app:") {
                    install_app_trampoline_bin(
                        app_rel,
                        name.as_deref(),
                        roots,
                        opts,
                        protected_slot,
                        journal,
                    )?;
                    continue;
                }
                let (effective_src, bytes) =
                    resolve_bin_source(staging_dir, tmp_dir, src, opts.target_os)?;
                let parsed = SourceRef::parse(&effective_src)?;
                let fallback_src = match parsed {
                    SourceRef::Staging(p) | SourceRef::Tmp(p) => p,
                };
                let mut bin_name = match name {
                    Some(n) => validate_filename(n)?,
                    None => {
                        let base = fallback_src
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| {
                                CoreError::Installer("invalid binary basename".into())
                            })?;
                        validate_filename(base)?
                    }
                };
                if opts.target_os == TargetOs::Windows
                    && let Some(ext) = windows_exec_ext(&effective_src)
                    && windows_exec_ext(&bin_name).is_none()
                {
                    bin_name = validate_filename(&format!("{bin_name}{ext}"))?;
                }
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Bin),
                    Path::new(&bin_name),
                    &mut journal.created_dirs,
                )?;
                let (sha, backup, reused) = write_install_bytes(
                    &abs_dest,
                    roots.get(SafeRoot::Bin),
                    &bytes,
                    true,
                    opts.force_overwrite,
                    opts.allow_identical_existing,
                    protected_slot,
                )?;
                journal.record_file(
                    "bin",
                    abs_dest.clone(),
                    sha,
                    if reused { r#"{"shared":true}"# } else { "{}" },
                    backup,
                );

                if opts.target_os == TargetOs::Windows && windows_exec_ext(&bin_name).is_none() {
                    let shim_name = format!("{bin_name}.cmd");
                    let shim_path = resolve_contained_file(
                        roots.get(SafeRoot::Bin),
                        Path::new(&shim_name),
                        &mut journal.created_dirs,
                    )?;
                    let shim_body = format!("@echo off\r\n\"%~dp0\\{bin_name}\" %*\r\n");
                    let (shim_sha, shim_backup, shim_reused) = write_install_bytes(
                        &shim_path,
                        roots.get(SafeRoot::Bin),
                        shim_body.as_bytes(),
                        false,
                        opts.force_overwrite,
                        opts.allow_identical_existing,
                        protected_slot,
                    )?;
                    journal.record_file(
                        "bin",
                        shim_path,
                        shim_sha,
                        &mark_shared_metadata(r#"{"shim":true}"#, shim_reused),
                        shim_backup,
                    );
                }
            }
            InstallAction::InstallFont { src, name } => {
                let bytes = read_source_file(staging_dir, tmp_dir, src)?;
                let parsed = SourceRef::parse(src)?;
                let fallback_src = match parsed {
                    SourceRef::Staging(p) | SourceRef::Tmp(p) => p,
                };
                let font_name = match name {
                    Some(n) => validate_filename(n)?,
                    None => {
                        let base = fallback_src
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| CoreError::Installer("invalid font basename".into()))?;
                        validate_filename(base)?
                    }
                };
                let fonts_root = roots.get(SafeRoot::Fonts);
                let abs_dest = resolve_contained_file(
                    fonts_root,
                    Path::new(&font_name),
                    &mut journal.created_dirs,
                )?;
                let (sha, backup, reused) = write_install_bytes(
                    &abs_dest,
                    fonts_root,
                    &bytes,
                    false,
                    opts.force_overwrite,
                    opts.allow_identical_existing,
                    protected_slot,
                )?;
                journal.record_file(
                    "font",
                    abs_dest,
                    sha,
                    &mark_shared_metadata("{}", reused),
                    backup,
                );
                if refresh_font_cache(
                    fonts_root,
                    opts.target_os,
                    opts.sandboxed,
                    opts.features.xdg_integration,
                ) {
                    let meta = serde_json::to_string(&XdgRefreshRecord {
                        kind: "fonts".to_owned(),
                        path: fonts_root.to_string_lossy().into_owned(),
                    })
                    .map_err(|e| CoreError::Installer(e.to_string()))?;
                    journal.record_meta_artifact(
                        "xdg_refresh",
                        fonts_root.to_string_lossy().into_owned(),
                        meta,
                    );
                }
            }
            InstallAction::InstallIcon { src, name, size } => {
                let bytes = read_source_file(staging_dir, tmp_dir, src)?;
                let icon_name = validate_filename(name)?;
                let rel = match size {
                    Some(sz) => PathBuf::from(validate_filename(sz)?).join(icon_name),
                    None => PathBuf::from(icon_name),
                };
                let icons_root = roots.get(SafeRoot::Icons);
                let abs_dest = resolve_contained_file(icons_root, &rel, &mut journal.created_dirs)?;
                let (sha, backup, reused) = write_install_bytes(
                    &abs_dest,
                    icons_root,
                    &bytes,
                    false,
                    opts.force_overwrite,
                    opts.allow_identical_existing,
                    protected_slot,
                )?;
                journal.record_file(
                    "icon",
                    abs_dest,
                    sha,
                    &mark_shared_metadata("{}", reused),
                    backup,
                );
                if refresh_icon_cache(
                    icons_root,
                    opts.target_os,
                    opts.sandboxed,
                    opts.features.xdg_integration,
                ) {
                    let meta = serde_json::to_string(&XdgRefreshRecord {
                        kind: "icons".to_owned(),
                        path: icons_root.to_string_lossy().into_owned(),
                    })
                    .map_err(|e| CoreError::Installer(e.to_string()))?;
                    journal.record_meta_artifact(
                        "xdg_refresh",
                        icons_root.to_string_lossy().into_owned(),
                        meta,
                    );
                }
            }
            InstallAction::InstallDesktopIcon {
                name,
                exec,
                icon,
                comment,
                categories,
                terminal,
            } => {
                if !opts.features.desktop_shortcuts {
                    return Err(CoreError::Installer(
                        "desktop shortcut installation is disabled by configuration/CLI flag"
                            .to_owned(),
                    ));
                }
                let resolved_exec = resolve_launcher_exec(roots, exec, opts.target_os);
                let files = render_launcher_files_with_exec(
                    &LauncherEntry {
                        os: opts.target_os,
                        package_id: &package_slug,
                        name,
                        exec,
                        icon: icon.as_deref(),
                        comment: comment.as_deref(),
                        categories,
                        terminal: *terminal,
                        mime_types: &[],
                    },
                    &resolved_exec,
                    true,
                );
                let desktop_root = roots.get(SafeRoot::Desktop);
                for (rel_name, body, executable) in files {
                    let rel = validate_relative_path(&rel_name)?;
                    let abs_dest =
                        resolve_contained_file(desktop_root, &rel, &mut journal.created_dirs)?;
                    let (sha, backup, reused) = write_install_bytes(
                        &abs_dest,
                        desktop_root,
                        &body,
                        executable,
                        opts.force_overwrite,
                        opts.allow_identical_existing,
                        protected_slot,
                    )?;
                    if abs_dest
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("desktop"))
                    {
                        let _ = mark_desktop_shortcut_trusted(
                            &abs_dest,
                            opts.target_os,
                            opts.sandboxed,
                            opts.features.xdg_integration,
                        );
                    }
                    if opts.target_os == TargetOs::Macos {
                        let _ = register_macos_launch_services(&abs_dest, opts.sandboxed);
                    }
                    journal.record_file(
                        "desktop",
                        abs_dest,
                        sha,
                        &mark_shared_metadata("{}", reused),
                        backup,
                    );
                }
                if opts.target_os == TargetOs::Windows
                    && let Some(lnk_path) = create_windows_lnk_shortcut(
                        desktop_root,
                        &package_slug,
                        name,
                        &resolved_exec,
                        icon.as_deref(),
                        comment.as_deref(),
                        opts.sandboxed,
                    )
                    && let Ok(lnk_bytes) = fs::read(&lnk_path)
                {
                    let sha = vaelget_core::sha256_hex(&lnk_bytes);
                    journal.record_file("desktop", lnk_path, sha, r#"{"format":"lnk"}"#, None);
                }
            }
            InstallAction::InstallMenuEntry {
                name,
                exec,
                icon,
                comment,
                categories,
                terminal,
                mime_types,
            } => {
                if !opts.features.menu_entries {
                    return Err(CoreError::Installer(
                        "OS menu entry installation is disabled by configuration/CLI flag"
                            .to_owned(),
                    ));
                }
                let resolved_exec = resolve_launcher_exec(roots, exec, opts.target_os);
                let files = render_launcher_files_with_exec(
                    &LauncherEntry {
                        os: opts.target_os,
                        package_id: &package_slug,
                        name,
                        exec,
                        icon: icon.as_deref(),
                        comment: comment.as_deref(),
                        categories,
                        terminal: *terminal,
                        mime_types,
                    },
                    &resolved_exec,
                    false,
                );
                let menu_root = roots.get(SafeRoot::Menu);
                for (rel_name, body, executable) in files {
                    let rel = validate_relative_path(&rel_name)?;
                    let abs_dest =
                        resolve_contained_file(menu_root, &rel, &mut journal.created_dirs)?;
                    let (sha, backup, reused) = write_install_bytes(
                        &abs_dest,
                        menu_root,
                        &body,
                        executable,
                        opts.force_overwrite,
                        opts.allow_identical_existing,
                        protected_slot,
                    )?;
                    if opts.target_os == TargetOs::Macos {
                        let _ = register_macos_launch_services(&abs_dest, opts.sandboxed);
                    }
                    journal.record_file(
                        "menu",
                        abs_dest,
                        sha,
                        &mark_shared_metadata("{}", reused),
                        backup,
                    );
                }
                if opts.target_os == TargetOs::Windows
                    && let Some(lnk_path) = create_windows_lnk_shortcut(
                        menu_root,
                        &package_slug,
                        name,
                        &resolved_exec,
                        icon.as_deref(),
                        comment.as_deref(),
                        opts.sandboxed,
                    )
                    && let Ok(lnk_bytes) = fs::read(&lnk_path)
                {
                    let sha = vaelget_core::sha256_hex(&lnk_bytes);
                    journal.record_file("menu", lnk_path, sha, r#"{"format":"lnk"}"#, None);
                }
                if refresh_desktop_database(
                    menu_root,
                    opts.target_os,
                    opts.sandboxed,
                    opts.features.xdg_integration,
                ) {
                    let meta = serde_json::to_string(&XdgRefreshRecord {
                        kind: "desktop_db".to_owned(),
                        path: menu_root.to_string_lossy().into_owned(),
                    })
                    .map_err(|e| CoreError::Installer(e.to_string()))?;
                    journal.record_meta_artifact(
                        "xdg_refresh",
                        menu_root.to_string_lossy().into_owned(),
                        meta,
                    );
                }
            }
            InstallAction::RegisterFileExtension {
                extension,
                mime_type,
                app_name,
                exec,
                icon,
                description,
            } => {
                if !opts.features.register_file_extensions {
                    return Err(CoreError::Installer(
                        "file extension registration is disabled by configuration/CLI flag"
                            .to_owned(),
                    ));
                }
                let norm_ext = validate_extension(extension)?;
                let resolved_exec = resolve_launcher_exec(roots, exec, opts.target_os);
                let ext_entry = FileExtensionEntry {
                    os: opts.target_os,
                    package_id: &package_slug,
                    extension: &norm_ext,
                    mime_type,
                    app_name,
                    exec,
                    icon: icon.as_deref(),
                    description: description.as_deref(),
                };
                let (rel_name, body) =
                    render_file_extension_with_scope(&ext_entry, opts.scope, &resolved_exec);
                let rel = validate_relative_path(&rel_name)?;
                let mime_root = roots.get(SafeRoot::Mime);
                let abs_dest = resolve_contained_file(mime_root, &rel, &mut journal.created_dirs)?;
                let meta = serde_json::json!({
                    "extension": norm_ext,
                    "mime_type": mime_type,
                })
                .to_string();
                let (sha, backup, reused) = write_install_bytes(
                    &abs_dest,
                    mime_root,
                    &body,
                    false,
                    opts.force_overwrite,
                    opts.allow_identical_existing,
                    protected_slot,
                )?;
                journal.record_file(
                    "mime",
                    abs_dest,
                    sha,
                    &mark_shared_metadata(&meta, reused),
                    backup,
                );

                if matches!(opts.target_os, TargetOs::Linux | TargetOs::Any) {
                    let (handler_rel, handler_body) =
                        render_mime_handler_desktop(&ext_entry, &resolved_exec);
                    let menu_root = roots.get(SafeRoot::Menu);
                    let handler_path = resolve_contained_file(
                        menu_root,
                        Path::new(&handler_rel),
                        &mut journal.created_dirs,
                    )?;
                    let (h_sha, h_backup, h_reused) = write_install_bytes(
                        &handler_path,
                        menu_root,
                        &handler_body,
                        false,
                        opts.force_overwrite,
                        opts.allow_identical_existing,
                        protected_slot,
                    )?;
                    journal.record_file(
                        "menu",
                        handler_path,
                        h_sha,
                        &mark_shared_metadata(&meta, h_reused),
                        h_backup,
                    );

                    if refresh_mime_database(
                        mime_root,
                        opts.target_os,
                        opts.sandboxed,
                        opts.features.xdg_integration,
                    ) {
                        let x_meta = serde_json::to_string(&XdgRefreshRecord {
                            kind: "mime_db".to_owned(),
                            path: mime_root.to_string_lossy().into_owned(),
                        })
                        .map_err(|e| CoreError::Installer(e.to_string()))?;
                        journal.record_meta_artifact(
                            "xdg_refresh",
                            mime_root.to_string_lossy().into_owned(),
                            x_meta,
                        );
                    }
                    if refresh_desktop_database(
                        menu_root,
                        opts.target_os,
                        opts.sandboxed,
                        opts.features.xdg_integration,
                    ) {
                        let d_meta = serde_json::to_string(&XdgRefreshRecord {
                            kind: "desktop_db".to_owned(),
                            path: menu_root.to_string_lossy().into_owned(),
                        })
                        .map_err(|e| CoreError::Installer(e.to_string()))?;
                        journal.record_meta_artifact(
                            "xdg_refresh",
                            menu_root.to_string_lossy().into_owned(),
                            d_meta,
                        );
                    }
                    let _ = register_xdg_mime_default(
                        &handler_rel,
                        mime_type,
                        opts.target_os,
                        opts.sandboxed,
                        opts.features.xdg_integration,
                    );
                } else if cfg!(windows) && !opts.sandboxed && opts.target_os == TargetOs::Windows {
                    let ext_no_dot = norm_ext.strip_prefix('.').unwrap_or(&norm_ext);
                    let hive = match opts.scope {
                        InstallScope::Project => RegistryHive::Hkcu,
                        InstallScope::User => RegistryHive::Hkcu,
                        InstallScope::Global => RegistryHive::Hklm,
                    };
                    let prog_id = format!("Vaelget.{}.{ext_no_dot}", package_slug);
                    let desc = description.as_deref().unwrap_or(app_name);
                    let reg_dir = roots.get(SafeRoot::Registry);
                    let reg_writes = [
                        (
                            format!(r"Software\Classes\.{ext_no_dot}"),
                            String::new(),
                            RegistryValueData::String(prog_id.clone()),
                        ),
                        (
                            format!(r"Software\Classes\.{ext_no_dot}"),
                            "Content Type".to_owned(),
                            RegistryValueData::String(mime_type.clone()),
                        ),
                        (
                            format!(r"Software\Classes\{prog_id}"),
                            String::new(),
                            RegistryValueData::String(desc.to_owned()),
                        ),
                        (
                            format!(r"Software\Classes\{prog_id}\shell\open\command"),
                            String::new(),
                            RegistryValueData::String(format!("\"{}\" \"%1\"", resolved_exec)),
                        ),
                    ];
                    for (subkey, val_name, val_data) in reg_writes {
                        let applied = apply_registry_value(
                            hive,
                            &subkey,
                            &val_name,
                            &val_data,
                            opts.force_overwrite,
                            reg_dir,
                            true,
                        )?;
                        for k in applied.created_keys {
                            let k_meta = serde_json::to_string(&k)
                                .map_err(|e| CoreError::Installer(e.to_string()))?;
                            journal.record_meta_artifact(
                                "reg_key",
                                format!("{}\\{}", k.hive.as_str(), k.subkey),
                                k_meta,
                            );
                        }
                        let v_meta = serde_json::to_string(&applied.value_record)
                            .map_err(|e| CoreError::Installer(e.to_string()))?;
                        journal.record_meta_artifact(
                            "reg_value",
                            format!(
                                "{}\\{}\\{}",
                                applied.value_record.hive.as_str(),
                                applied.value_record.subkey,
                                applied.value_record.name
                            ),
                            v_meta,
                        );
                    }
                }
            }
            InstallAction::ExtractArchive {
                src,
                format,
                root,
                dest,
                strip_components,
                members,
                sha256,
                overwrite,
                allow_relative_symlinks,
            } => {
                let archive_path = resolve_source_path(staging_dir, tmp_dir, src)?;
                if let Some(expected) = sha256 {
                    Checksum::sha256(expected)?.verify_file(&archive_path)?;
                }
                if *root == SafeRoot::Tmp {
                    let tmp_root = roots.get(SafeRoot::Tmp);
                    let target_dir = if dest == "." {
                        tmp_root.to_path_buf()
                    } else {
                        let mut dummy = Vec::new();
                        ensure_contained_dir(tmp_root, &validate_relative_path(dest)?, &mut dummy)?
                    };
                    let mut sink = EphemeralDirSink {
                        root: target_dir,
                        overwrite: *overwrite || opts.force_overwrite,
                    };
                    extract_archive_file_with_options(
                        &archive_path,
                        *format,
                        *strip_components,
                        members,
                        *allow_relative_symlinks,
                        &mut extract_budget,
                        &mut sink,
                    )?;
                } else {
                    let dest_prefix = if dest == "." {
                        PathBuf::new()
                    } else {
                        validate_relative_path(dest)?
                    };
                    let mut extracted: Vec<ExtractedFileRecord> = Vec::new();
                    let mut extracted_symlinks: Vec<ExtractedSymlinkRecord> = Vec::new();
                    let extract_res = {
                        let mut sink = PersistentRootSink {
                            root: roots.get(*root),
                            dest_prefix: &dest_prefix,
                            overwrite: *overwrite || opts.force_overwrite,
                            allow_identical: opts.allow_identical_existing,
                            protected_slot,
                            created_dirs: &mut journal.created_dirs,
                            extracted_files: &mut extracted,
                            extracted_symlinks: &mut extracted_symlinks,
                        };
                        extract_archive_file_with_options(
                            &archive_path,
                            *format,
                            *strip_components,
                            members,
                            *allow_relative_symlinks,
                            &mut extract_budget,
                            &mut sink,
                        )
                    };
                    journal.flush_new_dirs();
                    for rec in extracted {
                        journal.record_file(
                            "file",
                            rec.abs_path,
                            rec.sha256,
                            &mark_shared_metadata("{}", rec.shared),
                            rec.backup,
                        );
                    }
                    for rec in extracted_symlinks {
                        journal.record_symlink(
                            rec.abs_path,
                            &rec.target,
                            rec.file_backup,
                            rec.symlink_backup,
                            rec.shared,
                        );
                    }
                    extract_res?;
                }
            }
            InstallAction::SetPermissions {
                root,
                path,
                preset,
                unix_mode,
                windows_acl,
                recursive,
            } => {
                journal.flush_new_dirs();
                let snaps = apply_permissions(
                    &PermissionRequest {
                        root: *root,
                        root_dir: roots.get(*root),
                        rel_path: path,
                        preset: *preset,
                        unix_mode: *unix_mode,
                        windows_acl: windows_acl.as_ref(),
                        recursive: *recursive,
                    },
                    &journal.owned_paths,
                )?;
                for snap in snaps {
                    let meta = serde_json::to_string(&snap)
                        .map_err(|e| CoreError::Installer(e.to_string()))?;
                    journal.record_meta_artifact("perm", snap.path, meta);
                }
            }
            InstallAction::InstallService(spec) => {
                if !opts.features.install_services {
                    return Err(CoreError::Installer(
                        "OS service installation is disabled by configuration/CLI flag".to_owned(),
                    ));
                }
                let rendered = install_service(
                    &ServiceInstallRequest {
                        package_id: &package_slug,
                        spec,
                        target_os: opts.target_os,
                        scope: opts.scope,
                        mode: ServiceMode::Service,
                        roots,
                        sandboxed: opts.sandboxed,
                        force_overwrite: opts.force_overwrite,
                    },
                    &mut journal.created_dirs,
                )?;
                for (abs_path, sha, backup) in rendered.files {
                    journal.record_file("service_file", abs_path, sha, "{}", backup);
                }
                let unit_meta = serde_json::to_string(&rendered.unit_record)
                    .map_err(|e| CoreError::Installer(e.to_string()))?;
                journal.record_meta_artifact(
                    "service_unit",
                    rendered.unit_record.unit_id,
                    unit_meta,
                );
            }
            InstallAction::InstallScheduledTask(spec) => {
                if !opts.features.install_scheduled_tasks {
                    return Err(CoreError::Installer(
                        "scheduled task installation is disabled by configuration/CLI flag"
                            .to_owned(),
                    ));
                }
                let rendered = install_service(
                    &ServiceInstallRequest {
                        package_id: &package_slug,
                        spec,
                        target_os: opts.target_os,
                        scope: opts.scope,
                        mode: ServiceMode::ScheduledTask,
                        roots,
                        sandboxed: opts.sandboxed,
                        force_overwrite: opts.force_overwrite,
                    },
                    &mut journal.created_dirs,
                )?;
                for (abs_path, sha, backup) in rendered.files {
                    journal.record_file("service_file", abs_path, sha, "{}", backup);
                }
                let unit_meta = serde_json::to_string(&rendered.unit_record)
                    .map_err(|e| CoreError::Installer(e.to_string()))?;
                journal.record_meta_artifact(
                    "service_unit",
                    rendered.unit_record.unit_id,
                    unit_meta,
                );
            }
            InstallAction::KillProcess {
                name,
                graceful_timeout_ms,
                force,
            } => {
                if !opts.features.kill_processes {
                    return Err(CoreError::Installer(
                        "process termination is disabled by configuration/CLI flag".to_owned(),
                    ));
                }
                let record = kill_matching_processes(
                    name,
                    *graceful_timeout_ms,
                    *force,
                    opts.target_os,
                    opts.sandboxed,
                )?;
                let meta = serde_json::to_string(&record)
                    .map_err(|e| CoreError::Installer(e.to_string()))?;
                journal.record_meta_artifact("process_kill", record.name, meta);
            }
            InstallAction::SetRegistryValue {
                hive,
                subkey,
                name,
                value,
                overwrite,
            } => {
                let use_live =
                    cfg!(windows) && !opts.sandboxed && opts.target_os == TargetOs::Windows;
                let applied = apply_registry_value(
                    *hive,
                    subkey,
                    name,
                    value,
                    *overwrite || opts.force_overwrite,
                    roots.get(SafeRoot::Registry),
                    use_live,
                )?;
                for k in applied.created_keys {
                    let meta = serde_json::to_string(&k)
                        .map_err(|e| CoreError::Installer(e.to_string()))?;
                    journal.record_meta_artifact(
                        "reg_key",
                        format!("{}\\{}", k.hive.as_str(), k.subkey),
                        meta,
                    );
                }
                let v_meta = serde_json::to_string(&applied.value_record)
                    .map_err(|e| CoreError::Installer(e.to_string()))?;
                journal.record_meta_artifact(
                    "reg_value",
                    format!(
                        "{}\\{}\\{}",
                        applied.value_record.hive.as_str(),
                        applied.value_record.subkey,
                        applied.value_record.name
                    ),
                    v_meta,
                );
            }
            InstallAction::InstallCompletion { src, shell, name } => {
                let bytes = read_source_file(staging_dir, tmp_dir, src)?;
                let parsed = SourceRef::parse(src)?;
                let fallback_src = match parsed {
                    SourceRef::Staging(p) | SourceRef::Tmp(p) => p,
                };
                let comp_name = match name {
                    Some(n) => validate_filename(n)?,
                    None => {
                        let base = fallback_src
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| {
                                CoreError::Installer("invalid completion basename".into())
                            })?;
                        validate_filename(base)?
                    }
                };
                let rel = PathBuf::from(shell.as_str()).join(comp_name);
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Completions),
                    &rel,
                    &mut journal.created_dirs,
                )?;
                let meta = serde_json::json!({ "shell": shell.as_str() }).to_string();
                let completion_root = roots.get(SafeRoot::Completions);
                let (sha, backup, reused) = write_install_bytes(
                    &abs_dest,
                    completion_root,
                    &bytes,
                    false,
                    opts.force_overwrite,
                    opts.allow_identical_existing,
                    protected_slot,
                )?;
                journal.record_file(
                    "completion",
                    abs_dest,
                    sha,
                    &mark_shared_metadata(&meta, reused),
                    backup,
                );
            }
            InstallAction::InstallManPage { src, section, name } => {
                if opts.target_os == TargetOs::Windows {
                    continue;
                }
                let bytes = read_source_file(staging_dir, tmp_dir, src)?;
                let parsed = SourceRef::parse(src)?;
                let fallback_src = match parsed {
                    SourceRef::Staging(p) | SourceRef::Tmp(p) => p,
                };
                let man_name = match name {
                    Some(n) => validate_filename(n)?,
                    None => {
                        let base = fallback_src
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| {
                                CoreError::Installer("invalid man page basename".into())
                            })?;
                        validate_filename(base)?
                    }
                };
                let rel = PathBuf::from(format!("man{section}")).join(man_name);
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Man),
                    &rel,
                    &mut journal.created_dirs,
                )?;
                let meta = serde_json::json!({ "section": section }).to_string();
                let man_root = roots.get(SafeRoot::Man);
                let (sha, backup, reused) = write_install_bytes(
                    &abs_dest,
                    man_root,
                    &bytes,
                    false,
                    opts.force_overwrite,
                    opts.allow_identical_existing,
                    protected_slot,
                )?;
                journal.record_file(
                    "man",
                    abs_dest,
                    sha,
                    &mark_shared_metadata(&meta, reused),
                    backup,
                );
            }
            InstallAction::SetEnv {
                key,
                value,
                root,
                rel_path,
                op,
            } => {
                validate_env_key(key)?;
                match (value, root, rel_path) {
                    (Some(raw), None, None) => {
                        let expanded = expand_env_install_tokens(raw, roots);
                        if expanded.len() > 4096
                            || expanded.chars().any(|c| c == '\0' || c.is_control())
                        {
                            return Err(CoreError::Installer(format!(
                                "environment value for {key} is oversized or contains control characters"
                            )));
                        }
                        if matches!(op, EnvVarOp::PrependPath | EnvVarOp::AppendPath)
                            && expanded.trim().is_empty()
                        {
                            return Err(CoreError::Installer(format!(
                                "env entry for {key} with {op:?} must not have an empty value"
                            )));
                        }
                        env_metadata.push(ManagedEnvRecord {
                            key: Some(key.clone()),
                            value: Some(expanded.clone()),
                            op: *op,
                            ..Default::default()
                        });
                        if !expanded.contains("{{project_dir}}") {
                            emit_static_env_line(
                                &mut env_lines,
                                key,
                                &expanded,
                                *op,
                                opts.target_os,
                            );
                        }
                    }
                    (None, Some(EnvPathRoot::Safe(safe_root)), rel) => {
                        if !is_safe_env_root(*safe_root) {
                            return Err(CoreError::Installer(format!(
                                "forbidden safe root {safe_root} for env {key}"
                            )));
                        }
                        let mut dir = roots.get(*safe_root).to_path_buf();
                        if let Some(rel_str) = rel {
                            dir = dir.join(validate_relative_path(rel_str)?);
                        }
                        let raw_dir = dir.to_string_lossy().into_owned();
                        if raw_dir.len() > 4096
                            || raw_dir.chars().any(|c| c == '\0' || c.is_control())
                        {
                            return Err(CoreError::Installer(format!(
                                "environment path for {key} is oversized or contains control characters"
                            )));
                        }
                        env_metadata.push(ManagedEnvRecord {
                            key: Some(key.clone()),
                            value: Some(raw_dir.clone()),
                            op: *op,
                            ..Default::default()
                        });
                        emit_static_env_line(&mut env_lines, key, &raw_dir, *op, opts.target_os);
                    }
                    (None, Some(EnvPathRoot::SystemRoot), rel) | (None, None, rel @ Some(_)) => {
                        if let Some(rel_str) = rel {
                            validate_relative_path(rel_str)?;
                        }
                        env_metadata.push(ManagedEnvRecord {
                            key: Some(key.clone()),
                            root_system: true,
                            rel_path: rel.clone(),
                            op: *op,
                            ..Default::default()
                        });
                        if opts.target_os != TargetOs::Windows {
                            let resolved =
                                join_target_os_path("/", rel.as_deref(), opts.target_os)?;
                            emit_static_env_line(
                                &mut env_lines,
                                key,
                                &resolved,
                                *op,
                                opts.target_os,
                            );
                        }
                    }
                    (None, Some(EnvPathRoot::EnvVar(var_name)), rel) => {
                        validate_env_root_var_name(var_name)?;
                        if let Some(rel_str) = rel {
                            validate_relative_path(rel_str)?;
                        }
                        env_metadata.push(ManagedEnvRecord {
                            key: Some(key.clone()),
                            root_env: Some(var_name.clone()),
                            rel_path: rel.clone(),
                            op: *op,
                            ..Default::default()
                        });
                    }
                    _ => {
                        return Err(CoreError::Installer(format!(
                            "invalid SetEnv action for {key}: must specify exactly one of value or root/path"
                        )));
                    }
                }
            }
            InstallAction::AddToPath { root, rel_path } => {
                let mut dir = roots.get(*root).to_path_buf();
                if let Some(rel) = rel_path {
                    dir = dir.join(validate_relative_path(rel)?);
                }
                let raw_dir = dir.to_string_lossy().into_owned();
                if raw_dir.chars().any(|c| c == '\0' || c.is_control()) {
                    return Err(CoreError::Installer(
                        "PATH entry contains control characters".to_owned(),
                    ));
                }
                env_metadata.push(ManagedEnvRecord {
                    path: Some(raw_dir.clone()),
                    ..Default::default()
                });
                if opts.target_os == TargetOs::Windows {
                    env_lines.push(format!(
                        "$env:PATH = '{};' + $env:PATH",
                        escape_ps_single(&raw_dir)
                    ));
                } else {
                    env_lines.push(format!(
                        "export PATH='{}':\"$PATH\"",
                        escape_posix_single(&raw_dir)
                    ));
                }
            }
        }
    }

    let env_root = roots.get(SafeRoot::Env);
    if !env_lines.is_empty() {
        let ext = if opts.target_os == TargetOs::Windows {
            "ps1"
        } else {
            "sh"
        };
        let header = if opts.target_os == TargetOs::Windows {
            "# Managed by vaelget; do not edit manually.\r\n"
        } else {
            "# Managed by vaelget; do not edit manually.\n"
        };
        let sep = if opts.target_os == TargetOs::Windows {
            "\r\n"
        } else {
            "\n"
        };
        let body = format!("{header}{}{sep}", env_lines.join(sep));
        let filename = format!("vaelget-{}.{ext}", plan.package_id.file_slug());
        let env_path =
            resolve_contained_file(env_root, Path::new(&filename), &mut journal.created_dirs)?;
        let (sha, backup, reused) = write_install_bytes(
            &env_path,
            env_root,
            body.as_bytes(),
            false,
            opts.force_overwrite,
            opts.allow_identical_existing,
            protected_slot,
        )?;
        journal.record_file(
            "env",
            env_path,
            sha,
            &mark_shared_metadata("{}", reused),
            backup,
        );
    }
    if !env_metadata.is_empty() {
        let metadata_path = resolve_contained_file(
            env_root,
            Path::new(&format!("vaelget-{}.json", plan.package_id.file_slug())),
            &mut journal.created_dirs,
        )?;
        let metadata =
            serde_json::to_vec(&env_metadata).map_err(|e| CoreError::Installer(e.to_string()))?;
        let (sha, backup, reused) = write_install_bytes(
            &metadata_path,
            env_root,
            &metadata,
            false,
            opts.force_overwrite,
            opts.allow_identical_existing,
            protected_slot,
        )?;
        journal.record_file(
            "env",
            metadata_path,
            sha,
            &mark_shared_metadata("{}", reused),
            backup,
        );
    }

    Ok(())
}

fn expand_env_install_tokens(raw: &str, roots: &PlatformRoots) -> String {
    let mut out = raw.to_owned();
    for (token, value) in [
        (
            "{{install_dir}}",
            roots.install_dir().to_string_lossy().into_owned(),
        ),
        (
            "{{bin_dir}}",
            roots.get(SafeRoot::Bin).to_string_lossy().into_owned(),
        ),
        (
            "{{app_dir}}",
            roots.get(SafeRoot::App).to_string_lossy().into_owned(),
        ),
        (
            "{{data_dir}}",
            roots.get(SafeRoot::Data).to_string_lossy().into_owned(),
        ),
        (
            "{{config_dir}}",
            roots.get(SafeRoot::Config).to_string_lossy().into_owned(),
        ),
        (
            "{{cache_dir}}",
            roots.get(SafeRoot::Cache).to_string_lossy().into_owned(),
        ),
    ] {
        out = out.replace(token, &value);
    }
    out
}

fn emit_static_env_line(
    env_lines: &mut Vec<String>,
    key: &str,
    val: &str,
    op: EnvVarOp,
    target_os: TargetOs,
) {
    if matches!(op, EnvVarOp::PrependPath | EnvVarOp::AppendPath) && val.trim().is_empty() {
        return;
    }
    if target_os == TargetOs::Windows {
        let escaped = escape_ps_single(val);
        let line = match op {
            EnvVarOp::Set => format!("$env:{key} = '{escaped}'"),
            EnvVarOp::Default => {
                format!("if ([string]::IsNullOrEmpty($env:{key})) {{ $env:{key} = '{escaped}' }}")
            }
            EnvVarOp::PrependPath => format!(
                "$env:{key} = if ([string]::IsNullOrEmpty($env:{key})) {{ '{escaped}' }} else {{ '{escaped};' + $env:{key} }}"
            ),
            EnvVarOp::AppendPath => format!(
                "$env:{key} = if ([string]::IsNullOrEmpty($env:{key})) {{ '{escaped}' }} else {{ $env:{key} + ';{escaped}' }}"
            ),
        };
        env_lines.push(line);
    } else {
        let escaped = escape_posix_single(val);
        let line = match op {
            EnvVarOp::Set => format!("export {key}='{escaped}'"),
            EnvVarOp::Default => {
                format!("if [ -z \"${{{key}:-}}\" ]; then export {key}='{escaped}'; fi")
            }
            EnvVarOp::PrependPath => {
                format!("export {key}='{escaped}'\"${{{key}:+:${{{key}}}}}\"")
            }
            EnvVarOp::AppendPath => {
                format!("export {key}=\"${{{key}:+${{{key}}}:}}\"'{escaped}'")
            }
        };
        env_lines.push(line);
    }
}

fn escape_posix_single(s: &str) -> String {
    s.replace('\'', "'\"'\"'")
}

fn escape_ps_single(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
        }
        out.push(ch);
    }
    out
}

pub(crate) fn windows_bin_stem(bin_name: &str) -> &str {
    let lower = bin_name.to_ascii_lowercase();
    if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
        &bin_name[..bin_name.len() - 4]
    } else {
        bin_name
    }
}

fn windows_exec_ext(s: &str) -> Option<&'static str> {
    let lower = s.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        Some(".exe")
    } else if lower.ends_with(".cmd") {
        Some(".cmd")
    } else if lower.ends_with(".bat") {
        Some(".bat")
    } else {
        None
    }
}

fn install_app_trampoline_bin(
    app_rel: &str,
    name: Option<&str>,
    roots: &PlatformRoots,
    opts: &InstallOptions,
    protected_slot: Option<&Path>,
    journal: &mut PendingJournal,
) -> Outcome<()> {
    let rel_path = validate_relative_path(app_rel)?;
    let app_root = roots.get(SafeRoot::App);
    let app_meta = fs::symlink_metadata(app_root).map_err(|e| {
        CoreError::Installer(format!(
            "missing app root {} for app:{app_rel}: {e}",
            app_root.display()
        ))
    })?;
    if safety::is_symlink_or_reparse(&app_meta) || !app_meta.is_dir() {
        return Err(CoreError::Installer(format!(
            "app root {} is not a real directory",
            app_root.display()
        )));
    }
    let canon_app_root = fs::canonicalize(app_root).map_err(|e| {
        CoreError::Installer(format!(
            "failed to canonicalize app root {}: {e}",
            app_root.display()
        ))
    })?;

    let mut probes = Vec::new();
    if opts.target_os == TargetOs::Windows && windows_exec_ext(app_rel).is_none() {
        for ext in [".exe", ".cmd", ".bat"] {
            probes.push(validate_relative_path(&format!("{app_rel}{ext}"))?);
        }
    }
    probes.push(rel_path.clone());

    let mut target_exe: Option<PathBuf> = None;
    for probe_rel in probes {
        let candidate = app_root.join(&probe_rel);
        if let Some(parent) = candidate.parent()
            && parent != app_root
        {
            verify_no_symlinks_path(Some(app_root), parent)?;
        }
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let link_target = fs::read_link(&candidate)?;
                    if !link_target.is_relative() {
                        return Err(CoreError::Installer(format!(
                            "refusing non-relative app binary symlink {}",
                            candidate.display()
                        )));
                    }
                    let canon_target = fs::canonicalize(&candidate).map_err(|e| {
                        CoreError::Installer(format!(
                            "broken app binary symlink {}: {e}",
                            candidate.display()
                        ))
                    })?;
                    if !canon_target.starts_with(&canon_app_root) || canon_target == canon_app_root
                    {
                        return Err(CoreError::Installer(format!(
                            "refusing escaping app binary symlink {}",
                            candidate.display()
                        )));
                    }
                    let target_meta = fs::symlink_metadata(&canon_target)?;
                    if !target_meta.is_file() {
                        return Err(CoreError::Installer(format!(
                            "app binary symlink {} does not resolve to a regular file",
                            candidate.display()
                        )));
                    }
                    target_exe = Some(candidate);
                    break;
                }
                if safety::is_symlink_or_reparse(&meta) {
                    return Err(CoreError::Installer(format!(
                        "refusing reparse point at app binary {}",
                        candidate.display()
                    )));
                }
                if !meta.is_file() {
                    return Err(CoreError::Installer(format!(
                        "app binary {} is not a regular file",
                        candidate.display()
                    )));
                }
                let canon_target = fs::canonicalize(&candidate)?;
                if !canon_target.starts_with(&canon_app_root) {
                    return Err(CoreError::Installer(format!(
                        "app binary {} escapes app root",
                        candidate.display()
                    )));
                }
                target_exe = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(CoreError::Io(e)),
        }
    }

    let target_exe = target_exe
        .ok_or_else(|| CoreError::Installer(format!("missing app binary target app:{app_rel}")))?;
    let target_str = target_exe.to_string_lossy();
    if target_str.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::Installer(
            "app binary path contains control characters".to_owned(),
        ));
    }
    if opts.target_os == TargetOs::Windows && target_str.contains('"') {
        return Err(CoreError::Installer(
            "app binary path contains quotes".to_owned(),
        ));
    }

    let bin_name = match name {
        Some(n) => validate_filename(n)?,
        None => {
            let base = rel_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| CoreError::Installer("invalid app binary basename".into()))?;
            validate_filename(base)?
        }
    };

    let (launcher_name, launcher_body, executable) = if opts.target_os == TargetOs::Windows {
        let stem = windows_bin_stem(&bin_name);
        let fname = validate_filename(&format!("{stem}.cmd"))?;
        let escaped = target_str.replace('%', "%%");
        let body = format!("@echo off\r\n\"{escaped}\" %*\r\n");
        (fname, body, false)
    } else {
        let escaped = escape_posix_single(&target_str);
        let body = format!("#!/bin/sh\nexec '{escaped}' \"$@\"\n");
        (bin_name, body, true)
    };

    let abs_dest = resolve_contained_file(
        roots.get(SafeRoot::Bin),
        Path::new(&launcher_name),
        &mut journal.created_dirs,
    )?;
    let (sha, backup, reused) = write_install_bytes(
        &abs_dest,
        roots.get(SafeRoot::Bin),
        launcher_body.as_bytes(),
        executable,
        opts.force_overwrite,
        opts.allow_identical_existing,
        protected_slot,
    )?;
    journal.record_file(
        "bin",
        abs_dest,
        sha,
        if reused { r#"{"shared":true}"# } else { "{}" },
        backup,
    );
    Ok(())
}

fn resolve_bin_source(
    staging_dir: &Path,
    tmp_dir: Option<&Path>,
    src: &str,
    target_os: TargetOs,
) -> Outcome<(String, Vec<u8>)> {
    let mut candidates = vec![src.to_owned()];
    if !src.starts_with("tmp:") && !src.starts_with("bin/") {
        candidates.push(format!("bin/{src}"));
    }
    if target_os == TargetOs::Windows && windows_exec_ext(src).is_none() {
        for ext in [".exe", ".cmd", ".bat"] {
            candidates.push(format!("{src}{ext}"));
            if !src.starts_with("tmp:") && !src.starts_with("bin/") {
                candidates.push(format!("bin/{src}{ext}"));
            }
        }
    }

    let mut last_err = None;
    for cand in candidates {
        match read_source_file(staging_dir, tmp_dir, &cand) {
            Ok(bytes) => return Ok((cand, bytes)),
            Err(err) => {
                if last_err.is_none() {
                    last_err = Some(err);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| CoreError::Installer(format!("missing binary source {src:?}"))))
}

/// Verifies every file artifact recorded for `(id, scope)` against its stored SHA-256 digest.
pub fn verify_package<J: InstallJournal>(
    id: &PackageId,
    scope: InstallScope,
    store: &J,
) -> Outcome<VerifyReport> {
    if store.get_installed(id, scope)?.is_none() {
        return Err(CoreError::Installer(format!(
            "package {} ({}) is not installed",
            id, scope
        )));
    }
    let artifacts = store.get_artifacts(id, scope)?;
    let mut report = VerifyReport {
        package_id: id.as_str().to_owned(),
        checked_files: 0,
        missing: Vec::new(),
        mismatched: Vec::new(),
    };
    for art in artifacts {
        if matches!(
            art.kind.as_str(),
            "dir"
                | "perm"
                | "service_unit"
                | "reg_key"
                | "reg_value"
                | "process_kill"
                | "xdg_refresh"
        ) {
            continue;
        }
        report.checked_files += 1;
        let path = Path::new(&art.path);
        if art.kind == "symlink" {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {}
                _ => {
                    report.missing.push(art.path);
                    continue;
                }
            }
            let expected_target = serde_json::from_str::<serde_json::Value>(&art.metadata_json)
                .ok()
                .and_then(|v| v.get("target").and_then(|t| t.as_str()).map(str::to_owned));
            let matches_target = expected_target
                .as_deref()
                .is_some_and(|exp| fs::read_link(path).is_ok_and(|got| got == Path::new(exp)));
            if !matches_target {
                report.mismatched.push(art.path);
            }
            continue;
        }
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => {}
            _ => {
                report.missing.push(art.path);
                continue;
            }
        }
        if let Some(expected) = art.sha256 {
            let csum = Checksum::sha256(expected)?;
            if csum.verify_file(path).is_err() {
                report.mismatched.push(art.path);
            }
        }
    }
    Ok(report)
}

/// Uninstalls `(id, scope)` by replaying its recorded artifacts in exact reverse order
/// (deactivating services, reverting registry values/keys, restoring permissions,
/// removing files without following symlinks, and removing empty created directories).
/// Script actions requiring roots are rejected; use [`uninstall_package_with_options`]
/// to provide execution context. Bundle hashes detect corruption, not a writer able
/// to replace both the bundle and its digest.
pub fn uninstall_package<J: InstallJournal>(
    id: &PackageId,
    scope: InstallScope,
    store: &mut J,
) -> Outcome<usize> {
    uninstall_package_with_options(id, scope, store, &UninstallOptions::default())
}

/// Uninstalls a package after validating and executing its stored uninstall script.
pub fn uninstall_package_with_options<J: InstallJournal>(
    id: &PackageId,
    scope: InstallScope,
    store: &mut J,
    opts: &UninstallOptions,
) -> Outcome<usize> {
    if store.get_installed(id, scope)?.is_none() {
        return Err(CoreError::Installer(format!(
            "package {} ({}) is not installed",
            id, scope
        )));
    }
    if let Some(rec) = store.get_uninstall_script(id, scope)? {
        let actual = vaelget_core::uninstall_bundle_sha256(
            &rec.script_rel_path,
            &rec.script_bytes,
            &rec.helper_files_json,
            &rec.manifest_toml,
        );
        if actual != rec.script_sha256 {
            return Err(CoreError::ChecksumMismatch {
                expected: rec.script_sha256,
                actual,
            });
        }
        if let Some(installed) = store.get_installed_manifest(id, scope)?
            && installed.manifest_toml != rec.manifest_toml
        {
            return Err(CoreError::ChecksumMismatch {
                expected: vaelget_core::sha256_hex(installed.manifest_toml.as_bytes()),
                actual: vaelget_core::sha256_hex(rec.manifest_toml.as_bytes()),
            });
        }
        if opts.deny_scripts {
            return Err(CoreError::Installer(
                "uninstall script is blocked by policy".into(),
            ));
        }
        let manifest = vaelget_manifest::VaelManifest::parse(
            &rec.manifest_toml,
            vaelget_manifest::ManifestFormat::Toml,
        )?;
        if opts.sandboxed
            && !vaelget_manifest::privileged_script_modules(&manifest.demands.script_modules)
                .is_empty()
        {
            return Err(CoreError::Installer(
                "privileged host script modules are forbidden in sandbox mode".into(),
            ));
        }
        #[cfg(feature = "script")]
        {
            use std::collections::BTreeMap;
            use vaelget_script::{
                ScriptCapabilities, ScriptContext, ScriptOptions,
                run_uninstall_script_with_capabilities,
            };
            let modules: BTreeMap<String, Vec<u8>> = serde_json::from_str(&rec.helper_files_json)
                .map_err(|e| {
                CoreError::Installer(format!("invalid uninstall script helpers: {e}"))
            })?;
            let context = ScriptContext {
                package_id: id.as_str().to_owned(),
                version: manifest.package.version.clone(),
                name: manifest.package.name.clone(),
                os: opts.target_os.as_str().to_owned(),
                arch: opts.target_arch.as_str().to_owned(),
                scope: scope.as_str().to_owned(),
                staging_files: Vec::new(),
                vars: BTreeMap::new(),
            };
            let output = run_uninstall_script_with_capabilities(
                &rec.script_rel_path,
                &rec.script_bytes,
                &modules,
                &context,
                &ScriptOptions::default(),
                scope,
                &manifest.demands,
                &ScriptCapabilities {
                    accepted_modules: opts.accepted_script_modules.clone(),
                },
            )?;
            for action in output.actions {
                match action {
                    InstallAction::KillProcess {
                        name,
                        graceful_timeout_ms,
                        force,
                    } if opts.features.kill_processes => {
                        kill_matching_processes(
                            &name,
                            graceful_timeout_ms,
                            force,
                            opts.target_os,
                            opts.sandboxed,
                        )?;
                    }
                    _ => {
                        return Err(CoreError::Installer(
                            "unsupported uninstall script action".into(),
                        ));
                    }
                }
            }
        }
        #[cfg(not(feature = "script"))]
        {
            let _ = manifest;
            return Err(CoreError::Installer(
                "stored uninstall script requires the `script` feature".into(),
            ));
        }
    }
    let artifacts = store.get_artifacts(id, scope)?;
    let slot_dir = if opts.shared_slot_owner.is_some() {
        find_slot_dir_from_artifacts(&artifacts).or_else(|| {
            opts.roots
                .as_ref()
                .and_then(|roots| roots.get(SafeRoot::Bin).parent().map(Path::to_path_buf))
                .filter(|path| {
                    let owners = slot_owners_path(path);
                    verify_no_symlinks_path(Some(path), &owners).is_ok()
                        && fs::symlink_metadata(owners).is_ok_and(|metadata| {
                            metadata.is_file() && !metadata.file_type().is_symlink()
                        })
                })
        })
    } else {
        None
    };
    let lock = slot_dir
        .as_deref()
        .map(SlotLockGuard::acquire)
        .transpose()?;
    let last_owner = match (&slot_dir, opts.shared_slot_owner.as_deref()) {
        (Some(slot), Some(owner)) => {
            deregister_slot_owner_locked(slot, owner, lock.as_ref().expect("slot lock"))?
        }
        _ => true,
    };
    let mut removed = 0usize;
    let result = (|| -> Outcome<()> {
        for art in artifacts.iter().rev() {
            if let Some(lock) = &lock {
                lock.verify_anchored()?;
            }
            if !last_owner
                && slot_dir
                    .as_ref()
                    .is_some_and(|slot| Path::new(&art.path).starts_with(slot))
            {
                continue;
            }
            let mut final_owner_artifact = art.clone();
            if is_shared_metadata(&art.metadata_json) {
                final_owner_artifact.metadata_json = "{}".to_owned();
            }
            if revert_artifact(&final_owner_artifact)? {
                removed += 1;
            }
        }
        if let Some(slot_dir) = slot_dir.as_ref().filter(|_| last_owner) {
            if let Some(lock) = &lock {
                lock.verify_anchored()?;
            }
            remove_empty_directory_tree(slot_dir, 0)?;
            if let Some(package_dir) = slot_dir.parent() {
                remove_package_dir_nonrecursive(package_dir);
            }
        }
        store.remove_installed(id, scope)?;
        Ok(())
    })();
    if let Err(error) = result {
        if let (Some(slot), Some(owner)) = (&slot_dir, opts.shared_slot_owner.as_deref())
            && let Err(comp_err) =
                register_slot_owner_locked(slot, owner, lock.as_ref().expect("slot lock"))
        {
            return Err(CoreError::CompensationFailed {
                source: Box::new(error),
                compensation: Box::new(comp_err),
            });
        }
        return Err(error);
    }
    Ok(removed)
}

/// Non-recursively removes a package directory (`<installs>/<id>`) only when
/// empty, so sibling version slots under it are never traversed or modified.
pub(crate) fn remove_package_dir_nonrecursive(path: &Path) {
    match fs::remove_dir(path) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(_) => {
            // Some platforms report a non-empty directory as `Other`.
            // Removal is best-effort cleanup only; never traverse children.
        }
    }
}

pub(crate) fn remove_empty_directory_tree(path: &Path, depth: usize) -> Outcome<()> {
    if depth > 64 {
        return Ok(());
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if safety::is_symlink_or_reparse(&metadata) || !metadata.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        let child_metadata = fs::symlink_metadata(&child)?;
        if child_metadata.is_dir() && !safety::is_symlink_or_reparse(&child_metadata) {
            remove_empty_directory_tree(&child, depth + 1)?;
        }
    }
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(all(test, unix))]
mod slot_lock_anchor_tests {
    use super::{CoreError, SlotLockGuard, register_slot_owner_locked};
    use std::fs;

    #[test]
    fn replacement_parent_does_not_split_lock() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        };
        use std::time::Duration;
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("installs").join("scope").join("id");
        let slot = parent.join("version");
        let guard = SlotLockGuard::acquire(&slot).unwrap();
        fs::rename(&parent, temp.path().join("moved")).unwrap();
        fs::create_dir(&parent).unwrap();
        let acquired = Arc::new(AtomicBool::new(false));
        let flag = acquired.clone();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            tx.send(()).unwrap();
            let _guard = SlotLockGuard::acquire(&slot).unwrap();
            flag.store(true, Ordering::SeqCst);
        });
        rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let blocked = !acquired.load(Ordering::SeqCst);
        assert!(guard.verify_anchored().is_err());
        drop(guard);
        thread.join().unwrap();
        assert!(blocked, "replacement parent split the lock");
        assert!(acquired.load(Ordering::SeqCst));
    }

    #[test]
    fn owner_registration_stays_in_the_locked_parent_after_path_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("installs").join("scope").join("parent");
        fs::create_dir_all(&parent).unwrap();
        let slot = parent.join("slot");
        fs::create_dir(&slot).unwrap();

        let lock = SlotLockGuard::acquire(&slot).unwrap();
        let moved_parent = temp.path().join("moved-parent");
        fs::rename(&parent, &moved_parent).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::create_dir(parent.join("slot")).unwrap();

        assert!(matches!(
            lock.verify_anchored(),
            Err(CoreError::Installer(message)) if message.contains("parent was replaced")
        ));
        assert!(register_slot_owner_locked(&slot, "anchored-owner", &lock).is_err());
        assert!(!moved_parent.join("slot").join(super::OWNERS_FILE).exists());
        assert!(!parent.join("slot").join(super::OWNERS_FILE).exists());
    }

    #[test]
    fn lock_entry_replacement_fails_anchored_verification_and_owner_update() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("installs").join("scope").join("parent");
        fs::create_dir_all(&parent).unwrap();
        let slot = parent.join("slot");
        fs::create_dir(&slot).unwrap();
        let lock = SlotLockGuard::acquire(&slot).unwrap();

        let lock_path = lock.lock_dir.join(&lock.lock_name);
        fs::remove_file(&lock_path).unwrap();
        fs::write(&lock_path, b"replacement").unwrap();

        assert!(matches!(
            lock.verify_anchored(),
            Err(CoreError::Installer(message)) if message.contains("lock entry was replaced")
        ));
        assert!(register_slot_owner_locked(&slot, "owner", &lock).is_err());
        assert!(!slot.join(super::OWNERS_FILE).exists());
    }
}

pub(crate) fn revert_artifact(art: &InstalledArtifact) -> Outcome<bool> {
    match art.kind.as_str() {
        "process_kill" => Ok(true),
        "xdg_refresh" => {
            let rec: XdgRefreshRecord = serde_json::from_str(&art.metadata_json)
                .map_err(|e| CoreError::Installer(format!("invalid xdg_refresh metadata: {e}")))?;
            replay_xdg_refresh(&rec);
            Ok(true)
        }
        "service_unit" => {
            let rec: ServiceUnitRecord = serde_json::from_str(&art.metadata_json)
                .map_err(|e| CoreError::Installer(format!("invalid service_unit metadata: {e}")))?;
            deactivate_service(&rec)?;
            Ok(true)
        }
        "reg_value" => {
            let rec: RegValueRecord = serde_json::from_str(&art.metadata_json)
                .map_err(|e| CoreError::Installer(format!("invalid reg_value metadata: {e}")))?;
            revert_registry_value(&rec)?;
            Ok(true)
        }
        "reg_key" => {
            let rec: RegKeyRecord = serde_json::from_str(&art.metadata_json)
                .map_err(|e| CoreError::Installer(format!("invalid reg_key metadata: {e}")))?;
            revert_registry_key(&rec)?;
            Ok(true)
        }
        "perm" => {
            let snap: PermissionSnapshot = serde_json::from_str(&art.metadata_json)
                .map_err(|e| CoreError::Installer(format!("invalid perm metadata: {e}")))?;
            restore_permission_snapshot(&snap)?;
            Ok(true)
        }
        "dir" => {
            let path = Path::new(&art.path);
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(CoreError::Io(e)),
            };
            if meta.file_type().is_symlink() {
                return Err(CoreError::Installer(format!(
                    "refusing symlink directory removal at {}",
                    path.display()
                )));
            }
            if meta.is_dir() {
                let _ = ensure_removable_permissions(path);
                if fs::remove_dir(path).is_ok() {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        "symlink" => {
            let path = Path::new(&art.path);
            if let Some(parent) = path.parent() {
                verify_no_symlinks_path(None, parent)?;
                let _ = ensure_removable_permissions(parent);
            }
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(CoreError::Io(e)),
            };
            if !meta.file_type().is_symlink() {
                return Err(CoreError::Installer(format!(
                    "refusing non-symlink removal for symlink artifact at {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
            Ok(true)
        }
        _ => {
            let path = Path::new(&art.path);
            if let Some(parent) = path.parent() {
                verify_no_symlinks_path(None, parent)?;
                let _ = ensure_removable_permissions(parent);
            }
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(CoreError::Io(e)),
            };
            if meta.file_type().is_symlink() {
                return Err(CoreError::Installer(format!(
                    "refusing symlink file removal at {}",
                    path.display()
                )));
            }
            ensure_removable_permissions(path)?;
            fs::remove_file(path)?;
            Ok(true)
        }
    }
}
