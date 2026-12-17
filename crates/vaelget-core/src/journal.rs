//! Installation journal contract, shared artifact records, side-by-side
//! multi-version records, and in-memory implementation.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{CoreError, InstallScope, Outcome, PackageId};

/// The exact installed manifest and the SHA-256 of its UTF-8 bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredManifest {
    /// Owning package identifier.
    pub package_id: String,
    /// Installation scope.
    pub scope: InstallScope,
    /// Exact manifest text.
    pub manifest_toml: String,
    /// SHA-256 of the manifest text.
    pub manifest_sha256: String,
}

/// Hashes the complete uninstall bundle using a versioned domain and four
/// unsigned 64-bit big-endian length-prefixed byte strings in argument order.
///
/// A digest stored in the same mutable local database detects corruption, not
/// an attacker able to modify both content and digest. Authenticity requires
/// an independently protected, authenticated installation record.
pub fn uninstall_bundle_sha256(
    script_rel_path: &str,
    script_bytes: &[u8],
    helper_files_json: &str,
    manifest_toml: &str,
) -> String {
    let mut hash = crate::Sha256Hasher::new();
    hash.update(b"vaelget.uninstall-bundle.v1\0");
    for bytes in [
        script_rel_path.as_bytes(),
        script_bytes,
        helper_files_json.as_bytes(),
        manifest_toml.as_bytes(),
    ] {
        hash.update(&(bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    hash.finalize_hex()
}

/// A dependency edge recorded for an installed package.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledDependency {
    /// Owning package identifier.
    pub package_id: String,
    /// Installation scope.
    pub scope: InstallScope,
    /// Dependency identifier.
    pub dep_id: String,
    /// Optional version constraint.
    pub version_req: Option<String>,
    /// Whether the dependency is optional.
    pub optional: bool,
}

/// Persisted uninstall script and its original execution context.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredUninstallScript {
    /// Owning package identifier.
    pub package_id: String,
    /// Installation scope.
    pub scope: InstallScope,
    /// Relative script path.
    pub script_rel_path: String,
    /// SHA-256 digest of the script.
    pub script_sha256: String,
    /// Script contents.
    pub script_bytes: Vec<u8>,
    /// Serialized helper files.
    pub helper_files_json: String,
    /// Original manifest.
    pub manifest_toml: String,
}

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

/// A versioned side-by-side package slot (similar to `mise` / `vaelhearth`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledVersion {
    /// Validated package identifier.
    pub id: String,
    /// Exact installed version stored in its isolated version directory.
    pub version: String,
    /// Install scope (`user` or `global`).
    pub scope: InstallScope,
    /// Package kind (`package` or `external`).
    pub kind: String,
    /// Origin descriptor.
    pub source: String,
    /// SHA-256 hex digest of the manifest or archive.
    pub manifest_sha256: String,
    /// Absolute directory owning this installed version (`<installs>/<id>/<version>`).
    pub install_dir: String,
    /// Executable filenames installed inside `<install_dir>/bin` eligible for active shimming.
    #[serde(default)]
    pub bins: Vec<String>,
    /// Whether this version currently holds the active shims in `SafeRoot::Bin`.
    pub active: bool,
    /// Unix epoch timestamp string when installed.
    pub installed_at: String,
}

/// A single recorded filesystem or OS artifact created during package installation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledArtifact {
    /// Monotonic per-package sequence order (used for reverse rollback/uninstall).
    pub seq: i64,
    /// Artifact kind (`dir`, `file`, `bin`, `font`, `icon`, `desktop`, `menu`, `mime`, `completion`, `man`, `env`, etc.).
    pub kind: String,
    /// Absolute path or logical key on the target root where the artifact was written.
    pub path: String,
    /// SHA-256 hex digest for regular file artifacts (`None` for directories or metadata-only items).
    pub sha256: Option<String>,
    /// Optional structured JSON metadata (e.g., created-by-us flag, previous permissions, or registry undo info).
    pub metadata_json: String,
}

/// Complete replacement of one installation's journal metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstallBundleCommit {
    /// Package record.
    pub package: InstalledPackage,
    /// Ordered installation artifacts.
    pub artifacts: Vec<InstalledArtifact>,
    /// Exact manifest, or none if unavailable.
    pub manifest_toml: Option<String>,
    /// Dependency edges owned by this package.
    pub dependencies: Vec<InstalledDependency>,
    /// Whether the installation was explicitly requested.
    pub explicit: bool,
    /// Uninstall script, if any.
    pub uninstall_script: Option<StoredUninstallScript>,
}

/// Persistence contract used by `vaelget-installer` to record, verify, activate,
/// and roll back or uninstall both singleton and side-by-side package installs
/// without binding to SQLite.
pub trait InstallJournal {
    /// Returns the installed manifest, if available.
    fn get_installed_manifest(
        &self,
        _id: &PackageId,
        _scope: InstallScope,
    ) -> Outcome<Option<StoredManifest>> {
        Ok(None)
    }
    /// Atomically replaces all installation metadata, or fails if unsupported.
    fn record_install_bundle(&mut self, _bundle: &InstallBundleCommit) -> Outcome<()> {
        Err(CoreError::Unsupported("atomic install bundle commit"))
    }
    /// Lists installed singleton packages.
    fn list_installed_packages(
        &self,
        _scope: Option<InstallScope>,
    ) -> Outcome<Vec<InstalledPackage>> {
        Ok(Vec::new())
    }
    /// Replaces dependency edges for a package.
    fn record_dependencies(
        &mut self,
        _package_id: &PackageId,
        _scope: InstallScope,
        _deps: &[InstalledDependency],
    ) -> Outcome<()> {
        Ok(())
    }
    /// Lists dependency edges for a package.
    fn get_dependencies(
        &self,
        _package_id: &PackageId,
        _scope: InstallScope,
    ) -> Outcome<Vec<InstalledDependency>> {
        Ok(Vec::new())
    }
    /// Lists packages directly depending on a package.
    fn get_dependents(&self, _dep_id: &PackageId, _scope: InstallScope) -> Outcome<Vec<PackageId>> {
        Ok(Vec::new())
    }
    /// Sets whether a package was explicitly installed.
    fn set_package_explicit(
        &mut self,
        _id: &PackageId,
        _scope: InstallScope,
        _explicit: bool,
    ) -> Outcome<()> {
        Ok(())
    }
    /// Defaults old packages to explicitly installed.
    fn is_package_explicit(&self, _id: &PackageId, _scope: InstallScope) -> Outcome<bool> {
        Ok(true)
    }
    /// Marks a package as update-pinned or unpinned for a scope.
    fn set_package_pinned(
        &mut self,
        _id: &PackageId,
        _scope: InstallScope,
        _pinned: bool,
    ) -> Outcome<()> {
        Ok(())
    }
    /// Returns whether a package is update-pinned for a scope.
    fn is_package_pinned(&self, _id: &PackageId, _scope: InstallScope) -> Outcome<bool> {
        Ok(false)
    }
    /// Lists update-pinned packages, optionally filtered by scope.
    fn list_pinned_packages(
        &self,
        _scope: Option<InstallScope>,
    ) -> Outcome<Vec<(PackageId, InstallScope)>> {
        Ok(Vec::new())
    }
    /// Stores an uninstall script.
    fn record_uninstall_script(&mut self, _record: &StoredUninstallScript) -> Outcome<()> {
        Ok(())
    }
    /// Retrieves an uninstall script.
    fn get_uninstall_script(
        &self,
        _id: &PackageId,
        _scope: InstallScope,
    ) -> Outcome<Option<StoredUninstallScript>> {
        Ok(None)
    }
    /// Removes an uninstall script.
    fn remove_uninstall_script(&mut self, _id: &PackageId, _scope: InstallScope) -> Outcome<()> {
        Ok(())
    }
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

    /// Atomically records or replaces a side-by-side `(id, version, scope)` installation.
    fn record_version(
        &mut self,
        version: &InstalledVersion,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()>;

    /// Returns a specific side-by-side `(id, version, scope)` record if present.
    fn get_version(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledVersion>>;

    /// Lists recorded side-by-side versions filtered optionally by `id` and/or `scope`.
    fn list_versions(
        &self,
        id: Option<&PackageId>,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<InstalledVersion>>;

    /// Returns recorded artifacts for side-by-side `(id, version, scope)` ordered by `seq ASC`.
    fn get_version_artifacts(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledArtifact>>;

    /// Marks `(id, version, scope)` as active while deactivating sibling versions for `(id, scope)`.
    fn set_active_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<()>;

    /// Atomically removes side-by-side records for `(id, version, scope)`.
    fn remove_version(&mut self, id: &PackageId, version: &str, scope: InstallScope)
    -> Outcome<()>;
}

/// Ephemeral in-memory [`InstallJournal`] for standalone runtimes such as `vaelhearth`
/// or unit tests that do not need a SQLite state database.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryJournal {
    entries: BTreeMap<(PackageId, InstallScope), (InstalledPackage, Vec<InstalledArtifact>)>,
    versions:
        BTreeMap<(PackageId, String, InstallScope), (InstalledVersion, Vec<InstalledArtifact>)>,
    #[serde(default)]
    dependencies: BTreeMap<(PackageId, InstallScope), Vec<InstalledDependency>>,
    #[serde(default)]
    explicit: BTreeMap<(PackageId, InstallScope), bool>,
    #[serde(default)]
    uninstall_scripts: BTreeMap<(PackageId, InstallScope), StoredUninstallScript>,
    #[serde(default)]
    manifests: BTreeMap<(PackageId, InstallScope), StoredManifest>,
    #[serde(default)]
    pinned: BTreeSet<(PackageId, InstallScope)>,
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
    fn get_installed_manifest(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<StoredManifest>> {
        Ok(self.manifests.get(&(id.clone(), scope)).cloned())
    }
    fn record_install_bundle(&mut self, bundle: &InstallBundleCommit) -> Outcome<()> {
        let id = PackageId::new(&bundle.package.id)?;
        let scope = bundle.package.scope;
        if bundle
            .uninstall_script
            .as_ref()
            .is_some_and(|s| s.package_id != bundle.package.id || s.scope != scope)
        {
            return Err(CoreError::InvalidIdentity(
                "uninstall script owner mismatch",
            ));
        }
        let mut next = self.clone();
        next.record_install(&bundle.package, &bundle.artifacts)?;
        next.record_dependencies(&id, scope, &bundle.dependencies)?;
        next.set_package_explicit(&id, scope, bundle.explicit)?;
        let key = (id.clone(), scope);
        next.manifests.remove(&key);
        if let Some(manifest) = &bundle.manifest_toml {
            next.manifests.insert(
                key,
                StoredManifest {
                    package_id: id.to_string(),
                    scope,
                    manifest_toml: manifest.clone(),
                    manifest_sha256: crate::sha256_hex(manifest.as_bytes()),
                },
            );
        }
        next.remove_uninstall_script(&id, scope)?;
        if let Some(script) = &bundle.uninstall_script {
            next.record_uninstall_script(script)?;
        }
        *self = next;
        Ok(())
    }
    fn list_installed_packages(
        &self,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<InstalledPackage>> {
        Ok(self.list_installed(scope))
    }
    fn record_dependencies(
        &mut self,
        id: &PackageId,
        scope: InstallScope,
        deps: &[InstalledDependency],
    ) -> Outcome<()> {
        let mut sorted = BTreeMap::new();
        for dep in deps {
            if dep.package_id != id.as_str() || dep.scope != scope {
                return Err(CoreError::InvalidIdentity("dependency owner mismatch"));
            }
            let dep_id = PackageId::new(&dep.dep_id)?;
            if sorted.insert(dep_id, dep.clone()).is_some() {
                return Err(CoreError::InvalidIdentity("duplicate dependency"));
            }
        }
        self.dependencies
            .insert((id.clone(), scope), sorted.into_values().collect());
        Ok(())
    }
    fn get_dependencies(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledDependency>> {
        Ok(self
            .dependencies
            .get(&(id.clone(), scope))
            .cloned()
            .unwrap_or_default())
    }
    fn get_dependents(&self, dep_id: &PackageId, scope: InstallScope) -> Outcome<Vec<PackageId>> {
        Ok(self
            .dependencies
            .iter()
            .filter(|((_, sc), deps)| {
                *sc == scope && deps.iter().any(|d| d.dep_id == dep_id.as_str())
            })
            .map(|((id, _), _)| id.clone())
            .collect())
    }
    fn set_package_explicit(
        &mut self,
        id: &PackageId,
        scope: InstallScope,
        explicit: bool,
    ) -> Outcome<()> {
        self.explicit.insert((id.clone(), scope), explicit);
        Ok(())
    }
    fn is_package_explicit(&self, id: &PackageId, scope: InstallScope) -> Outcome<bool> {
        Ok(*self.explicit.get(&(id.clone(), scope)).unwrap_or(&true))
    }
    fn set_package_pinned(
        &mut self,
        id: &PackageId,
        scope: InstallScope,
        pinned: bool,
    ) -> Outcome<()> {
        let key = (id.clone(), scope);
        if pinned {
            self.pinned.insert(key);
        } else {
            self.pinned.remove(&key);
        }
        Ok(())
    }
    fn is_package_pinned(&self, id: &PackageId, scope: InstallScope) -> Outcome<bool> {
        Ok(self.pinned.contains(&(id.clone(), scope)))
    }
    fn list_pinned_packages(
        &self,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<(PackageId, InstallScope)>> {
        Ok(self
            .pinned
            .iter()
            .filter(|(_, sc)| scope.is_none_or(|wanted| *sc == wanted))
            .cloned()
            .collect())
    }
    fn record_uninstall_script(&mut self, record: &StoredUninstallScript) -> Outcome<()> {
        self.uninstall_scripts.insert(
            (PackageId::new(&record.package_id)?, record.scope),
            record.clone(),
        );
        Ok(())
    }
    fn get_uninstall_script(
        &self,
        id: &PackageId,
        scope: InstallScope,
    ) -> Outcome<Option<StoredUninstallScript>> {
        Ok(self.uninstall_scripts.get(&(id.clone(), scope)).cloned())
    }
    fn remove_uninstall_script(&mut self, id: &PackageId, scope: InstallScope) -> Outcome<()> {
        self.uninstall_scripts.remove(&(id.clone(), scope));
        Ok(())
    }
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
        self.dependencies.remove(&(id.clone(), scope));
        self.explicit.remove(&(id.clone(), scope));
        self.uninstall_scripts.remove(&(id.clone(), scope));
        self.manifests.remove(&(id.clone(), scope));
        self.pinned.remove(&(id.clone(), scope));
        Ok(())
    }

    fn record_version(
        &mut self,
        version: &InstalledVersion,
        artifacts: &[InstalledArtifact],
    ) -> Outcome<()> {
        let id = PackageId::new(&version.id)?;
        let mut sorted = artifacts.to_vec();
        sorted.sort_by_key(|a| a.seq);
        self.versions.insert(
            (id, version.version.clone(), version.scope),
            (version.clone(), sorted),
        );
        Ok(())
    }

    fn get_version(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Option<InstalledVersion>> {
        Ok(self
            .versions
            .get(&(id.clone(), version.to_owned(), scope))
            .map(|(v, _)| v.clone()))
    }

    fn list_versions(
        &self,
        id: Option<&PackageId>,
        scope: Option<InstallScope>,
    ) -> Outcome<Vec<InstalledVersion>> {
        Ok(self
            .versions
            .iter()
            .filter(|((pkg_id, _, sc), _)| {
                id.is_none_or(|wanted| pkg_id == wanted)
                    && scope.is_none_or(|wanted_sc| *sc == wanted_sc)
            })
            .map(|(_, (ver, _))| ver.clone())
            .collect())
    }

    fn get_version_artifacts(
        &self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<Vec<InstalledArtifact>> {
        let mut artifacts = self
            .versions
            .get(&(id.clone(), version.to_owned(), scope))
            .map(|(_, list)| list.clone())
            .unwrap_or_default();
        artifacts.sort_by_key(|a| a.seq);
        Ok(artifacts)
    }

    fn set_active_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<()> {
        let key = (id.clone(), version.to_owned(), scope);
        if !self.versions.contains_key(&key) {
            return Err(CoreError::Installer(format!(
                "version {} {} ({}) is not installed",
                id, version, scope
            )));
        }
        for ((pkg_id, ver, sc), (rec, _)) in &mut self.versions {
            if pkg_id == id && *sc == scope {
                rec.active = ver == version;
            }
        }
        Ok(())
    }

    fn remove_version(
        &mut self,
        id: &PackageId,
        version: &str,
        scope: InstallScope,
    ) -> Outcome<()> {
        self.versions
            .remove(&(id.clone(), version.to_owned(), scope));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_digest_binds_each_field_and_boundaries() {
        let hash = uninstall_bundle_sha256("ab", b"c", "{}", "manifest");
        assert_ne!(hash, uninstall_bundle_sha256("a", b"bc", "{}", "manifest"));
        assert_ne!(hash, uninstall_bundle_sha256("ab", b"d", "{}", "manifest"));
        assert_ne!(
            hash,
            uninstall_bundle_sha256("ab", b"c", "{\"helper\":\"changed\"}", "manifest")
        );
        assert_ne!(hash, uninstall_bundle_sha256("ab", b"c", "{}", "changed"));
    }

    #[test]
    fn memory_bundle_rollback_and_manifest_cleanup() {
        let id = PackageId::new("neotales/app").unwrap();
        let scope = InstallScope::User;
        let mut journal = MemoryJournal::new();
        let mut bundle = InstallBundleCommit {
            package: InstalledPackage {
                id: "neotales/app".into(),
                scope,
                version: "1".into(),
                kind: "package".into(),
                source: "local".into(),
                manifest_sha256: "archive".into(),
                installed_at: "1".into(),
            },
            artifacts: vec![],
            manifest_toml: Some("manifest".into()),
            dependencies: vec![],
            explicit: false,
            uninstall_script: None,
        };
        journal.record_install_bundle(&bundle).unwrap();
        let original = journal.clone();
        bundle.package.version = "2".into();
        bundle.dependencies.push(InstalledDependency {
            package_id: "neotales/other".into(),
            scope,
            dep_id: "neotales/dep".into(),
            version_req: None,
            optional: false,
        });
        assert!(journal.record_install_bundle(&bundle).is_err());
        assert_eq!(journal, original);
        assert_eq!(
            journal
                .get_installed_manifest(&id, scope)
                .unwrap()
                .unwrap()
                .manifest_sha256,
            crate::sha256_hex(b"manifest")
        );
        journal.remove_installed(&id, scope).unwrap();
        assert!(
            journal
                .get_installed_manifest(&id, scope)
                .unwrap()
                .is_none()
        );
    }
}
