//! Transactional cross-platform installer, verifier, and journaled uninstaller.
#![forbid(unsafe_code)]

pub mod desktop;
pub mod download;
pub mod safety;

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaelget_config::PlatformRoots;
use vaelget_core::{
    Checksum, CoreError, InstallScope, Outcome, PackageId, SafeRoot, TargetOs, validate_extension,
    validate_filename, validate_relative_path,
};
use vaelget_manifest::{InstallAction, InstallPlan, validate_action};
use vaelget_state::{InstalledArtifact, InstalledPackage, StateStore, now_epoch_string};

use crate::desktop::{
    FileExtensionEntry, LauncherEntry, render_file_extension, render_launcher_entry,
};
use crate::safety::{
    atomic_write_bytes, collect_staging_dir, ensure_contained_dir, read_staging_file,
    resolve_contained_file,
};

/// Options controlling package installation.
#[derive(Clone, Debug)]
pub struct InstallOptions {
    /// Target installation scope.
    pub scope: InstallScope,
    /// Target OS formatting (for desktop/menu/MIME artifacts).
    pub target_os: TargetOs,
    /// Package kind label (`package` or `external`).
    pub package_kind: String,
    /// Origin label saved into [`StateStore`].
    pub source_label: String,
    /// SHA-256 hex digest of the manifest or `.vpkg` archive.
    pub manifest_sha256: String,
    /// Allow overwriting existing files (e.g., during upgrades or explicit `--force`).
    pub force_overwrite: bool,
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
    artifacts: Vec<InstalledArtifact>,
    seq: i64,
}

impl PendingJournal {
    fn new() -> Self {
        Self {
            created_dirs: Vec::new(),
            artifacts: Vec::new(),
            seq: 0,
        }
    }

    fn flush_new_dirs(&mut self) {
        let dirs = std::mem::take(&mut self.created_dirs);
        for d in dirs {
            self.seq += 1;
            self.artifacts.push(InstalledArtifact {
                seq: self.seq,
                kind: "dir".to_owned(),
                path: d.to_string_lossy().into_owned(),
                sha256: None,
                metadata_json: r#"{"created":true}"#.to_owned(),
            });
            // Track in created_dirs rollback list by retaining in artifacts.
        }
    }

    fn record_file(&mut self, kind: &str, path: PathBuf, sha256: String, meta: &str) {
        self.flush_new_dirs();
        self.seq += 1;
        self.artifacts.push(InstalledArtifact {
            seq: self.seq,
            kind: kind.to_owned(),
            path: path.to_string_lossy().into_owned(),
            sha256: Some(sha256),
            metadata_json: meta.to_owned(),
        });
    }

    fn rollback(&self) {
        for art in self.artifacts.iter().rev() {
            let p = Path::new(&art.path);
            if art.kind == "dir" {
                let _ = fs::remove_dir(p);
            } else {
                let _ = fs::remove_file(p);
            }
        }
        for d in self.created_dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

/// Executes `plan` transactionally against `roots` and persists the artifact journal in `store`.
///
/// Any failure mid-install automatically rolls back written files and newly created directories.
pub fn execute_plan(
    plan: &InstallPlan,
    staging_dir: &Path,
    roots: &PlatformRoots,
    store: &mut StateStore,
    opts: &InstallOptions,
) -> Outcome<InstallReport> {
    for action in &plan.actions {
        validate_action(action)?;
    }

    let mut journal = PendingJournal::new();
    let result = apply_actions(plan, staging_dir, roots, opts, &mut journal);
    if let Err(err) = result {
        journal.rollback();
        return Err(err);
    }

    let pkg_record = InstalledPackage {
        id: plan.package_id.as_str().to_owned(),
        scope: opts.scope,
        version: plan.version.clone(),
        kind: opts.package_kind.clone(),
        source: opts.source_label.clone(),
        manifest_sha256: opts.manifest_sha256.clone(),
        installed_at: now_epoch_string(),
    };

    if let Err(err) = store.record_install(&pkg_record, &journal.artifacts) {
        journal.rollback();
        return Err(err);
    }

    Ok(InstallReport {
        package_id: pkg_record.id,
        version: pkg_record.version,
        artifacts: journal.artifacts,
    })
}

fn apply_actions(
    plan: &InstallPlan,
    staging_dir: &Path,
    roots: &PlatformRoots,
    opts: &InstallOptions,
    journal: &mut PendingJournal,
) -> Outcome<()> {
    for action in &plan.actions {
        match action {
            InstallAction::CreateDir { root, path } => {
                let rel = validate_relative_path(path)?;
                ensure_contained_dir(roots.get(*root), &rel, &mut journal.created_dirs)?;
                journal.flush_new_dirs();
            }
            InstallAction::CopyFile {
                src,
                root,
                dest,
                executable,
                overwrite,
            } => {
                let bytes = read_staging_file(staging_dir, src)?;
                let rel_dest = validate_relative_path(dest)?;
                let abs_dest =
                    resolve_contained_file(roots.get(*root), &rel_dest, &mut journal.created_dirs)?;
                let sha = atomic_write_bytes(
                    &abs_dest,
                    &bytes,
                    *executable,
                    *overwrite || opts.force_overwrite,
                )?;
                journal.record_file("file", abs_dest, sha, "{}");
            }
            InstallAction::CopyDir {
                src,
                root,
                dest,
                overwrite,
            } => {
                let files = collect_staging_dir(staging_dir, src)?;
                let rel_dest_root = validate_relative_path(dest)?;
                for (sub_rel, bytes) in files {
                    let combined = rel_dest_root.join(&sub_rel);
                    let abs_dest = resolve_contained_file(
                        roots.get(*root),
                        &combined,
                        &mut journal.created_dirs,
                    )?;
                    let sha = atomic_write_bytes(
                        &abs_dest,
                        &bytes,
                        false,
                        *overwrite || opts.force_overwrite,
                    )?;
                    journal.record_file("file", abs_dest, sha, "{}");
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
                let abs_dest =
                    resolve_contained_file(roots.get(*root), &rel_dest, &mut journal.created_dirs)?;
                let sha = atomic_write_bytes(
                    &abs_dest,
                    content.as_bytes(),
                    *executable,
                    *overwrite || opts.force_overwrite,
                )?;
                journal.record_file("file", abs_dest, sha, "{}");
            }
            InstallAction::InstallBin { src, name } => {
                let bytes = read_staging_file(staging_dir, src)?;
                let bin_name = match name {
                    Some(n) => validate_filename(n)?,
                    None => {
                        let base = Path::new(src)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| {
                                CoreError::Installer("invalid binary basename".into())
                            })?;
                        validate_filename(base)?
                    }
                };
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Bin),
                    Path::new(&bin_name),
                    &mut journal.created_dirs,
                )?;
                let sha = atomic_write_bytes(&abs_dest, &bytes, true, opts.force_overwrite)?;
                journal.record_file("bin", abs_dest.clone(), sha, "{}");

                if opts.target_os == TargetOs::Windows
                    && !bin_name.to_ascii_lowercase().ends_with(".exe")
                {
                    let shim_name = format!("{bin_name}.cmd");
                    let shim_path = resolve_contained_file(
                        roots.get(SafeRoot::Bin),
                        Path::new(&shim_name),
                        &mut journal.created_dirs,
                    )?;
                    let shim_body = format!("@echo off\r\n\"%~dp0\\{bin_name}\" %*\r\n");
                    let shim_sha = atomic_write_bytes(
                        &shim_path,
                        shim_body.as_bytes(),
                        false,
                        opts.force_overwrite,
                    )?;
                    journal.record_file("bin", shim_path, shim_sha, r#"{"shim":true}"#);
                }
            }
            InstallAction::InstallFont { src, name } => {
                let bytes = read_staging_file(staging_dir, src)?;
                let font_name = match name {
                    Some(n) => validate_filename(n)?,
                    None => {
                        let base = Path::new(src)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| CoreError::Installer("invalid font basename".into()))?;
                        validate_filename(base)?
                    }
                };
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Fonts),
                    Path::new(&font_name),
                    &mut journal.created_dirs,
                )?;
                let sha = atomic_write_bytes(&abs_dest, &bytes, false, opts.force_overwrite)?;
                journal.record_file("font", abs_dest, sha, "{}");
            }
            InstallAction::InstallIcon { src, name, size } => {
                let bytes = read_staging_file(staging_dir, src)?;
                let icon_name = validate_filename(name)?;
                let rel = match size {
                    Some(sz) => PathBuf::from(validate_filename(sz)?).join(icon_name),
                    None => PathBuf::from(icon_name),
                };
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Icons),
                    &rel,
                    &mut journal.created_dirs,
                )?;
                let sha = atomic_write_bytes(&abs_dest, &bytes, false, opts.force_overwrite)?;
                journal.record_file("icon", abs_dest, sha, "{}");
            }
            InstallAction::InstallDesktopIcon {
                name,
                exec,
                icon,
                comment,
                categories,
                terminal,
            } => {
                let (rel_name, body, executable) = render_launcher_entry(&LauncherEntry {
                    os: opts.target_os,
                    package_id: plan.package_id.as_str(),
                    name,
                    exec,
                    icon: icon.as_deref(),
                    comment: comment.as_deref(),
                    categories,
                    terminal: *terminal,
                    mime_types: &[],
                });
                let rel = validate_relative_path(&rel_name)?;
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Desktop),
                    &rel,
                    &mut journal.created_dirs,
                )?;
                let sha = atomic_write_bytes(&abs_dest, &body, executable, opts.force_overwrite)?;
                journal.record_file("desktop", abs_dest, sha, "{}");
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
                let (rel_name, body, executable) = render_launcher_entry(&LauncherEntry {
                    os: opts.target_os,
                    package_id: plan.package_id.as_str(),
                    name,
                    exec,
                    icon: icon.as_deref(),
                    comment: comment.as_deref(),
                    categories,
                    terminal: *terminal,
                    mime_types,
                });
                let rel = validate_relative_path(&rel_name)?;
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Menu),
                    &rel,
                    &mut journal.created_dirs,
                )?;
                let sha = atomic_write_bytes(&abs_dest, &body, executable, opts.force_overwrite)?;
                journal.record_file("menu", abs_dest, sha, "{}");
            }
            InstallAction::RegisterFileExtension {
                extension,
                mime_type,
                app_name,
                exec,
                icon,
                description,
            } => {
                let norm_ext = validate_extension(extension)?;
                let (rel_name, body) = render_file_extension(&FileExtensionEntry {
                    os: opts.target_os,
                    package_id: plan.package_id.as_str(),
                    extension: &norm_ext,
                    mime_type,
                    app_name,
                    exec,
                    icon: icon.as_deref(),
                    description: description.as_deref(),
                });
                let rel = validate_relative_path(&rel_name)?;
                let abs_dest = resolve_contained_file(
                    roots.get(SafeRoot::Mime),
                    &rel,
                    &mut journal.created_dirs,
                )?;
                let sha = atomic_write_bytes(&abs_dest, &body, false, opts.force_overwrite)?;
                let meta = serde_json::json!({
                    "extension": norm_ext,
                    "mime_type": mime_type,
                })
                .to_string();
                journal.record_file("mime", abs_dest, sha, &meta);
            }
        }
    }
    Ok(())
}

/// Verifies every file artifact recorded for `(id, scope)` against its stored SHA-256 digest.
pub fn verify_package(
    id: &PackageId,
    scope: InstallScope,
    store: &StateStore,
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
        if art.kind == "dir" {
            continue;
        }
        report.checked_files += 1;
        let path = Path::new(&art.path);
        if !path.is_file() {
            report.missing.push(art.path);
            continue;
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

/// Uninstalls `(id, scope)` by replaying its recorded artifacts in reverse order
/// and removing the package from `store`. Returns the number of artifacts removed.
pub fn uninstall_package(
    id: &PackageId,
    scope: InstallScope,
    store: &mut StateStore,
) -> Outcome<usize> {
    if store.get_installed(id, scope)?.is_none() {
        return Err(CoreError::Installer(format!(
            "package {} ({}) is not installed",
            id, scope
        )));
    }
    let artifacts = store.get_artifacts(id, scope)?;
    let mut removed = 0usize;
    for art in artifacts.iter().rev() {
        let path = Path::new(&art.path);
        if art.kind == "dir" {
            if path.is_dir() && fs::remove_dir(path).is_ok() {
                removed += 1;
            }
        } else if path.exists() {
            fs::remove_file(path)?;
            removed += 1;
        }
    }
    store.remove_installed(id, scope)?;
    Ok(removed)
}
