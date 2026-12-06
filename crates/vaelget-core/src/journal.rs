//! Installation journal contract, shared artifact records, and in-memory implementation.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{InstallScope, Outcome, PackageId};

/// An installed Vaelget package record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledPackage {
    /// Validated package identifier.
    pub id: String,
    /// Install scope (`user` or `global`).
    pub scope: InstallScope,
    /// Installed version.
    pub version: String,
    /// Package kind (`package`, `meta`, `external`).
    pub kind: String,
    /// Origin descriptor (e.g., local `.vpkg`, registry, external URL).
    pub source: String,
    /// SHA-256 hex digest of the manifest or archive.
    pub manifest_sha256: String,
    /// Unix epoch timestamp string when installed.
    pub installed_at: String,
}

/// A single recorded filesystem or OS artifact created during package installation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledArtifact {
    /// Monotonic per-package sequence order (used for reverse rollback/uninstall).
    pub seq: i64,
    /// Artifact kind (`dir`, `file`, `bin`, `font`, `icon`, `desktop`, `menu`, `mime`, etc.).
    pub kind: String,
    /// Absolute path or logical key on the target root where the artifact was written.
    pub path: String,
    /// SHA-256 hex digest for regular file artifacts (`None` for directories or metadata-only items).
    pub sha256: Option<String>,
    /// Optional structured JSON metadata (e.g., created-by-us flag, previous permissions, or registry undo info).
    pub metadata_json: String,
}

/// Persistence contract used by `vaelget-installer` to record, verify, and
/// roll back or uninstall package artifacts without binding to SQLite.
pub trait InstallJournal {
    /// Returns the installed package record for `(id, scope)` if present.
    fn get_installed(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledPackage>>;

    /// Returns recorded artifacts for `(id, scope)` ordered by `seq ASC`.
    fn get_artifacts(&self, id: &PackageId, scope: InstallScope)
    -> Outcome<Vec<InstalledArtifact>>;

    /// Atomically records or replaces an installed package and its ordered artifact journal.
    fn record_install(
        &mut self,
        package: &InstalledPackage,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()>;

    /// Atomically removes the package and artifact records for `(id, scope)`.
    fn remove_installed(&mut self, id: &PackageId, scope: InstallScope) -> Outcome<()>;
}

/// Ephemeral in-memory [`InstallJournal`] for standalone runtimes such as `vaelhearth`
/// or unit tests that do not need a SQLite state database.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryJournal {
    entries: BTreeMap<(PackageId, InstallScope), (InstalledPackage, Vec<InstalledArtifact>)>,
}

impl MemoryJournal {
    /// Creates an empty in-memory installation journal.
    pub fn new() -> Self {
        Self::default()
    }

    /// Lists all recorded installed packages ordered by `(id, scope)`.
    pub fn list_installed(&self, scope: Option<InstallScope>) -> Vec<InstalledPackage> {
        self.entries
            .iter()
            .filter(|((_, sc), _)| scope.is_none_or(|wanted| *sc == wanted))
            .map(|(_, (pkg, _))| pkg.clone())
            .collect()
    }
}

impl InstallJournal for MemoryJournal {
    fn get_installed(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledPackage>> {
        Ok(self
            .entries
            .get(&(id.clone(), scope))
            .map(|(pkg, _)| pkg.clone()))
    }

    fn get_artifacts(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledArtifact>> {
        let mut artifacts = self
            .entries
            .get(&(id.clone(), scope))
            .map(|(_, list)| list.clone())
            .unwrap_or_default();
        artifacts.sort_by_key(|a| a.seq);
        Ok(artifacts)
    }

    fn record_install(
        &mut self,
        package: &InstalledPackage,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()> {
        let id = PackageId::new(&package.id)?;
        let mut sorted = artifacts.to_vec();
        sorted.sort_by_key(|a| a.seq);
        self.entries
            .insert((id, package.scope), (package.clone(), sorted));
        Ok(())
    }

    fn remove_installed(&mut self, id: &PackageId, scope: InstallScope) -> Outcome<()> {
        self.entries.remove(&(id.clone(), scope));
        Ok(())
    }
}

/// Returns current UNIX epoch seconds as a decimal string.
pub fn now_epoch_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string()
}
