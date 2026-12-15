//! Static-hostable `.vpkg` and cross-platform manifest registry supporting
//! both the v2 two-protocol (`api` + `flat`) JSON-canonical layout and legacy v1 TOML reads.
//!
//! v2 `flat` layout:
//! - `feed.json` (+ optional `feed.json.sig`) — root discovery descriptor & snapshot metadata
//! - `catalog.ndjson.zst` — Tier-1 zstd-compressed NDJSON search catalog with `index_sha256`
//! - `index/<shard>/<pkg-id>.ndjson` — Tier-2 Cargo-sharded per-package version index
//! - `packages/<shard>/<pkg-id>/vpkg.<version>.json` (+ `<pkg-id>-<version>.vpkg` & optional
//!   `.vpkg.sig`) — Tier-3 payloads, sharded into 27 buckets (`a`..`z` by leading lowercase ASCII
//!   letter, else `0`)
//!
//! HTTPS registry fetches are behind the off-by-default `network` feature
//! (which pulls in `ureq`); local and `file://` registries, feed indexing,
//! signing, verification, publishing, and dependency resolution work fully
//! offline. Enable `network` (as `vget` does) for remote HTTPS registries.
#![forbid(unsafe_code)]

pub mod feed;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "network")]
use std::time::Duration;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, FeedSignatureFile, InstallScope, Outcome, PackageId, SignatureEnvelope, TargetArch,
    TargetOs, TargetTriple, VerifyingKey, sha256_hex, validate_relative_path,
    verify_feed_signatures,
};
use vaelget_manifest::{
    DemandRisk, DependencySpec, ExternalSource, ManifestFormat, OspmTarget, PackageKind,
    VaelManifest,
};
use vaelget_vpkg::inspect;

pub use feed::{
    ApiProtocolSpec, CatalogEntry, FeedDescriptor, FeedVerifyReport, FlatIndexVersion,
    FlatProtocolSpec, PublishStatus, index_shard_rel_path, package_manifest_rel_path,
    package_shard, package_sig_rel_path, package_vpkg_rel_path, parse_duration_spec, sign_feed,
    update_feed_expiry,
};

use feed::{
    collect_manifest_targets, decode_catalog_zst, decode_ndjson_versions, encode_catalog_zst,
    encode_ndjson_versions, now_epoch_secs, now_rfc3339_utc, parse_rfc3339_utc,
};

const MAX_META_DEPTH: usize = 8;
#[cfg(feature = "network")]
const MAX_FETCH_BYTES: u64 = 16 * 1024 * 1024;

/// Top-level `registry.toml` metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryMetadata {
    /// Registry schema version (`1`).
    pub schema_version: u32,
    /// Registry display name.
    pub name: String,
    /// Optional public HTTPS base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Catalog entries for fast offline/HTTP search.
    #[serde(default)]
    pub packages: Vec<RegistrySummary>,
}

/// Summary entry stored inside `registry.toml` for search/listing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySummary {
    /// Package identifier.
    pub id: PackageId,
    /// Human-readable name.
    pub name: String,
    /// Package kind.
    pub kind: PackageKind,
    /// Latest published SemVer version.
    pub latest_version: String,
    /// Short description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Search tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Per-package index stored at `index/<prefix>/<id>.toml`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageIndex {
    /// Package identifier.
    pub id: PackageId,
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Published versions in ascending SemVer order.
    #[serde(default)]
    pub versions: Vec<PublishedVersion>,
}

/// One published version entry inside [`PackageIndex`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedVersion {
    /// SemVer version string.
    pub version: String,
    /// Package kind (`package`, `meta`, or `external`).
    pub kind: PackageKind,
    /// Mandatory SHA-256 hex digest of the stored artifact.
    pub sha256: String,
    /// Relative path inside the registry (v2 sharded `packages/<shard>/<id>/...`; legacy v1
    /// `packages/<id>/<version>/...`).
    pub artifact: String,
    /// Raw `vpkg.toml` manifest text (allows instant metapackage/external resolution).
    pub manifest_toml: String,
    /// Supported target triples (for display/inspection).
    #[serde(default)]
    pub targets: Vec<TargetTriple>,
    /// Whether this version is yanked.
    #[serde(default)]
    pub yanked: bool,
}

/// Result of resolving a package (including recursive metapackage resolution) for a target triple.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "resolved_kind", rename_all = "snake_case")]
pub enum ResolvedArtifact {
    /// Concrete `.vpkg` artifact inside the registry.
    Vpkg {
        /// Concrete resolved package ID.
        id: PackageId,
        /// Resolved SemVer version.
        version: String,
        /// Local filesystem path or HTTPS URL to the `.vpkg` file.
        location: String,
        /// Verified expected SHA-256 digest from registry index.
        sha256: String,
        /// Parsed manifest.
        manifest: VaelManifest,
    },
    /// Direct `.vpkg` URL pointed to by a metapackage target.
    VpkgUrl {
        /// Metapackage ID.
        id: PackageId,
        /// Metapackage version.
        version: String,
        /// HTTPS or file:// URL.
        url: String,
        /// Mandatory expected SHA-256 digest.
        sha256: String,
    },
    /// External software manifest with resolved target source & checksum.
    External {
        /// Package ID.
        id: PackageId,
        /// Version.
        version: String,
        /// Parsed manifest.
        manifest: VaelManifest,
        /// Resolved external download source for the target triple.
        source: ExternalSource,
    },
    /// OS package manager fallback target from a metapackage.
    Ospm {
        /// Metapackage ID.
        id: PackageId,
        /// Metapackage version.
        version: String,
        /// OS package manager coordinates (`provider`, `package`, `version`).
        ospm: OspmTarget,
    },
}

/// A selected package and its active dependency declarations.
#[derive(Clone, Debug)]
pub struct ResolvedGraphNode {
    /// Registry package identifier.
    pub id: PackageId,
    /// Concrete artifact identity (which may differ from the requested ID).
    pub resolved_id: PackageId,
    /// Selected registry version.
    pub version: String,
    /// Target-specific artifact.
    pub artifact: ResolvedArtifact,
    /// Selected package manifest.
    pub manifest: Option<VaelManifest>,
    /// Concrete manifest when the artifact exposes one.
    pub concrete_manifest: Option<VaelManifest>,
    /// Dependency declarations active for the target.
    pub dependencies: Vec<DependencySpec>,
    /// Whether this is the requested registry root.
    pub is_root: bool,
    /// Compatible installed version, if any, for a non-root package.
    pub already_installed_version: Option<String>,
}

/// Packages in deterministic dependency-first installation order.
#[derive(Clone, Debug)]
pub struct DependencyResolution {
    /// Dependency-first order, with package ID as the tie-breaker.
    pub install_order: Vec<ResolvedGraphNode>,
}

const MAX_SOLVER_STEPS: usize = 10_000;

#[derive(Clone)]
struct PendingDependency {
    id: PackageId,
    requirement: String,
    optional: bool,
    path: Vec<PackageId>,
}

#[derive(Clone, Default)]
struct SolverState {
    requirements: BTreeMap<PackageId, Vec<String>>,
    nodes: BTreeMap<PackageId, ResolvedGraphNode>,
    pending: Vec<PendingDependency>,
}

struct GraphSolver<'a> {
    client: &'a RegistryClient,
    target: &'a TargetTriple,
    installed: &'a BTreeMap<PackageId, String>,
    index_cache: BTreeMap<PackageId, Option<PackageIndex>>,
    root: Option<PackageId>,
    root_version_unspecified: bool,
    root_catalog_latest: Option<String>,
    local_root: Option<PackageId>,
    steps: usize,
}

impl GraphSolver<'_> {
    fn solve(&mut self, mut state: SolverState) -> Outcome<SolverState> {
        self.steps += 1;
        if self.steps > MAX_SOLVER_STEPS {
            return Err(CoreError::Registry(
                "dependency resolution exceeded search limit".to_owned(),
            ));
        }
        let Some(item) = state.pending.pop() else {
            return Ok(state);
        };
        let req = VersionReq::parse(&item.requirement).map_err(|e| {
            CoreError::Registry(format!("invalid version req {:?}: {e}", item.requirement))
        })?;
        if let Some(pos) = item.path.iter().position(|id| id == &item.id) {
            let mut cycle: Vec<_> = item.path[pos..].iter().map(ToString::to_string).collect();
            cycle.push(item.id.to_string());
            return Err(CoreError::Registry(format!(
                "dependency cycle: {}",
                cycle.join(" -> ")
            )));
        }
        let requirements = state.requirements.entry(item.id.clone()).or_default();
        requirements.push(item.requirement.clone());
        if let Some(node) = state.nodes.get(&item.id) {
            if Version::parse(&node.version).is_ok_and(|v| req.matches(&v)) {
                return self.solve(state);
            }
            return Err(CoreError::Registry(format!(
                "version conflict for {}: {}",
                item.id,
                requirements.join(", ")
            )));
        }
        let cached_index = if let Some(entry) = self.index_cache.get(&item.id) {
            entry.clone()
        } else {
            let loaded = self.client.show_optional(&item.id)?;
            self.index_cache.insert(item.id.clone(), loaded.clone());
            loaded
        };
        let Some(index) = cached_index else {
            if item.optional && self.local_root.as_ref() != Some(&item.id) {
                return self.solve(state);
            }
            return Err(CoreError::Registry(format!(
                "missing package {} in registry",
                item.id
            )));
        };
        if index.id != item.id {
            return Err(CoreError::Registry(format!(
                "index id mismatch for {}",
                item.id
            )));
        }
        let mut candidates: Vec<_> = index
            .versions
            .iter()
            .filter(|v| !v.yanked)
            .filter_map(|v| Version::parse(&v.version).ok().map(|ver| (ver, v)))
            .filter(|(v, _)| req.matches(v))
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0));
        if self.root_version_unspecified
            && self.root.as_ref() == Some(&item.id)
            && let Some(latest) = self.root_catalog_latest.as_deref()
        {
            let Some(latest_entry) = index.versions.iter().find(|v| v.version == latest) else {
                return Err(CoreError::Registry(format!(
                    "catalog latest version {latest} for {} is missing from package index",
                    item.id
                )));
            };
            if latest_entry.yanked {
                return Err(CoreError::Registry(format!(
                    "catalog latest version {latest} for {} is yanked",
                    item.id
                )));
            }
            if let Err(error) = Version::parse(&latest_entry.version) {
                return Err(CoreError::Registry(format!(
                    "catalog latest version {latest} for {} is not valid SemVer: {error}",
                    item.id
                )));
            }
            if let Some(pos) = candidates
                .iter()
                .position(|(_, entry)| entry.version == latest)
            {
                let candidate = candidates.remove(pos);
                candidates.insert(0, candidate);
            }
        }
        if self.root.as_ref() != Some(&item.id)
            && let Some(installed) = self.installed.get(&item.id)
            && let Some(pos) = candidates
                .iter()
                .position(|(_, entry)| &entry.version == installed)
        {
            let candidate = candidates.remove(pos);
            candidates.insert(0, candidate);
        }
        let mut failure = None;
        for (_, selected) in candidates {
            let manifest = VaelManifest::parse(&selected.manifest_toml, ManifestFormat::Toml)?;
            if manifest.package.id != item.id || manifest.package.version != selected.version {
                return Err(CoreError::Registry(format!(
                    "manifest identity mismatch for {}",
                    item.id
                )));
            }
            let artifact = match self.client.resolve(
                &item.id,
                Some(&format!("={}", selected.version)),
                self.target,
            ) {
                Ok(artifact) => artifact,
                Err(error) => {
                    failure = Some(error);
                    continue;
                }
            };
            let mut dependencies: Vec<_> = manifest
                .active_dependencies(self.target)
                .into_iter()
                .cloned()
                .collect();
            let (resolved_id, concrete_manifest) = match &artifact {
                ResolvedArtifact::Vpkg {
                    id,
                    manifest: concrete,
                    ..
                }
                | ResolvedArtifact::External {
                    id,
                    manifest: concrete,
                    ..
                } => {
                    if id != &item.id {
                        dependencies.extend(
                            concrete
                                .active_dependencies(self.target)
                                .into_iter()
                                .cloned(),
                        );
                    }
                    (id.clone(), Some(concrete.clone()))
                }
                ResolvedArtifact::VpkgUrl { id, .. } | ResolvedArtifact::Ospm { id, .. } => {
                    (id.clone(), None)
                }
            };
            let mut next = state.clone();
            let mut path = item.path.clone();
            path.push(item.id.clone());
            for dep in dependencies.iter().rev() {
                next.pending.push(PendingDependency {
                    id: dep.id.clone(),
                    requirement: dep.version_req.clone().unwrap_or_else(|| "*".to_owned()),
                    optional: dep.optional,
                    path: path.clone(),
                });
            }
            let is_root = self.root.as_ref() == Some(&item.id);
            let already_installed_version = (!is_root
                && self.installed.get(&item.id) == Some(&selected.version))
            .then(|| selected.version.clone());
            next.nodes.insert(
                item.id.clone(),
                ResolvedGraphNode {
                    id: item.id.clone(),
                    resolved_id,
                    version: selected.version.clone(),
                    artifact,
                    manifest: Some(manifest),
                    concrete_manifest,
                    dependencies,
                    is_root,
                    already_installed_version,
                },
            );
            match self.solve(next) {
                Ok(solution) => return Ok(solution),
                Err(error) => {
                    if self.steps > MAX_SOLVER_STEPS {
                        return Err(error);
                    }
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
        }
        Err(failure.unwrap_or_else(|| {
            CoreError::Registry(format!(
                "version conflict for {}: {}",
                item.id,
                state.requirements[&item.id].join(", ")
            ))
        }))
    }
}

/// Initializes a new local v2 static flat-feed registry directory at `root`.
pub fn init_registry(root: &Path, name: &str, base_url: Option<&str>) -> Outcome<()> {
    if name.trim().is_empty() {
        return Err(CoreError::Registry(
            "registry name cannot be empty".to_owned(),
        ));
    }
    fs::create_dir_all(root.join("index"))?;
    fs::create_dir_all(root.join("packages"))?;

    let catalog_bytes = encode_catalog_zst(&[])?;
    let catalog_sha256 = sha256_hex(&catalog_bytes);
    fs::write(root.join("catalog.ndjson.zst"), catalog_bytes)?;

    let feed = FeedDescriptor {
        schema_version: 2,
        name: name.trim().to_owned(),
        base_url: base_url.map(|s| s.trim_end_matches('/').to_owned()),
        snapshot_version: 1,
        generated_at: now_rfc3339_utc(),
        expires_at: None,
        api: None,
        flat: Some(FlatProtocolSpec {
            catalog: "catalog.ndjson.zst".to_owned(),
            catalog_sha256,
            index_template: "index/{shard}/{id}.ndjson".to_owned(),
            shard_scheme: "cargo-2level".to_owned(),
            manifest_format: "json".to_owned(),
        }),
    };
    write_json(&root.join("feed.json"), &feed)
}

struct PreparedPublish {
    manifest: VaelManifest,
    manifest_json: String,
    manifest_toml: String,
    manifest_sha256: String,
    vpkg_bytes: Option<Vec<u8>>,
    sig_bytes: Option<Vec<u8>>,
    artifact_sha256: String,
    targets: Vec<TargetTriple>,
}

fn prepare_vpkg_publish(vpkg_path: &Path) -> Outcome<PreparedPublish> {
    let info = inspect(vpkg_path)?;
    if info.manifest.package.kind != PackageKind::Package {
        return Err(CoreError::Registry(
            "publish_vpkg expects a kind = \"package\" archive".to_owned(),
        ));
    }
    let bytes = fs::read(vpkg_path)?;
    let artifact_sha256 = sha256_hex(&bytes);
    let sig_path = PathBuf::from(format!("{}.sig", vpkg_path.display()));
    let sig_bytes = if fs::symlink_metadata(&sig_path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
    {
        let raw_sig = fs::read(&sig_path)?;
        serde_json::from_slice::<SignatureEnvelope>(&raw_sig).map_err(|e| {
            CoreError::Registry(format!(
                "invalid sibling signature {}: {e}",
                sig_path.display()
            ))
        })?;
        Some(raw_sig)
    } else {
        None
    };

    let manifest_json = info.manifest.to_json_string()?;
    let manifest_toml = info.manifest.to_toml_string()?;
    let manifest_sha256 = sha256_hex(manifest_json.as_bytes());
    let targets = collect_manifest_targets(&info.manifest);
    Ok(PreparedPublish {
        manifest: info.manifest,
        manifest_json,
        manifest_toml,
        manifest_sha256,
        vpkg_bytes: Some(bytes),
        sig_bytes,
        artifact_sha256,
        targets,
    })
}

fn prepare_manifest_publish(manifest: &VaelManifest) -> Outcome<PreparedPublish> {
    manifest.validate()?;
    if manifest.package.kind == PackageKind::Package {
        return Err(CoreError::Registry(
            "kind = \"package\" must be packed into .vpkg and published with publish_vpkg"
                .to_owned(),
        ));
    }
    let manifest_json = manifest.to_json_string()?;
    let manifest_toml = manifest.to_toml_string()?;
    let manifest_sha256 = sha256_hex(manifest_json.as_bytes());
    let targets = collect_manifest_targets(manifest);
    Ok(PreparedPublish {
        manifest: manifest.clone(),
        manifest_json,
        manifest_toml,
        manifest_sha256: manifest_sha256.clone(),
        vpkg_bytes: None,
        sig_bytes: None,
        artifact_sha256: manifest_sha256,
        targets,
    })
}

/// Publishes a `.vpkg` archive into a local registry directory, rejecting existing versions unless `force` is set.
pub fn publish_vpkg(root: &Path, vpkg_path: &Path, force: bool) -> Outcome<PublishedVersion> {
    let prepared = prepare_vpkg_publish(vpkg_path)?;
    upsert_registry(root, prepared, force, false).map(PublishStatus::into_version)
}

/// Idempotently publishes a `.vpkg` archive for cron/crawler indexing.
///
/// Skips rewriting existing `(id, version)` entries whose SHA-256 and canonical manifest JSON
/// digest already match, and fails closed if content changed without `force`.
pub fn publish_vpkg_idempotent(
    root: &Path,
    vpkg_path: &Path,
    force: bool,
) -> Outcome<PublishStatus> {
    let prepared = prepare_vpkg_publish(vpkg_path)?;
    upsert_registry(root, prepared, force, true)
}

/// Publishes a standalone `kind = "meta"` or `kind = "external"` manifest into a local registry.
pub fn publish_manifest(
    root: &Path,
    manifest_path: &Path,
    force: bool,
) -> Outcome<PublishedVersion> {
    let raw = fs::read_to_string(manifest_path)?;
    let format = ManifestFormat::from_path(manifest_path)?;
    let manifest = VaelManifest::parse(&raw, format)?;
    publish_manifest_value(root, &manifest, force)
}

/// Publishes a validated in-memory `kind = "meta"` or `kind = "external"` [`VaelManifest`]
/// into a local registry directory.
pub fn publish_manifest_value(
    root: &Path,
    manifest: &VaelManifest,
    force: bool,
) -> Outcome<PublishedVersion> {
    let prepared = prepare_manifest_publish(manifest)?;
    upsert_registry(root, prepared, force, false).map(PublishStatus::into_version)
}

/// Idempotently publishes an in-memory `kind = "meta"` or `kind = "external"` [`VaelManifest`]
/// into a local registry directory for cron/crawler indexing.
pub fn publish_manifest_value_idempotent(
    root: &Path,
    manifest: &VaelManifest,
    force: bool,
) -> Outcome<PublishStatus> {
    let prepared = prepare_manifest_publish(manifest)?;
    upsert_registry(root, prepared, force, true)
}

/// Explicitly sets or pins the catalog `latest` version for `id` in a v2 flat feed.
///
/// Verifies that `root` is a v2 flat-feed registry (`feed.json` + `catalog.ndjson.zst` +
/// `index/<shard>/<id>.ndjson`), that `version` exists in the package's shard index, and that
/// `version` is not yanked. If the catalog `latest` (and a legacy `registry.toml` summary when
/// present) already equals `version`, returns `Ok(false)` without bumping `snapshot_version`.
/// Otherwise rewrites `catalog.ndjson.zst`, updates `feed.json` (`catalog_sha256`,
/// `snapshot_version += 1`, `generated_at`), updates any matching legacy `registry.toml`
/// summary's `latest_version`, and returns `Ok(true)`.
///
/// Plain `publish_*` operations continue to advance `latest` to the highest non-yanked SemVer
/// version by default; call `set_package_latest` after publishing (and before feed signing) to
/// pin an explicit `latest` version.
pub fn set_package_latest(root: &Path, id: &PackageId, version: &str) -> Outcome<bool> {
    let root_fs = RegistryFs::open(root)?;
    let feed_rel = Path::new("feed.json");
    let Some(feed_bytes) = root_fs.read_optional(feed_rel, "feed.json")? else {
        return Err(CoreError::Registry(format!(
            "not a v2 flat feed (missing feed.json): {}",
            root.display()
        )));
    };
    let mut feed: FeedDescriptor = serde_json::from_slice(&feed_bytes)
        .map_err(|e| CoreError::Registry(format!("failed to parse feed.json: {e}")))?;
    if feed.schema_version != 2 {
        return Err(CoreError::Registry(
            "unsupported feed schema_version".to_owned(),
        ));
    }
    let flat_catalog = {
        let flat = feed
            .flat
            .as_ref()
            .ok_or_else(|| CoreError::Registry("feed.json missing [flat] section".to_owned()))?;
        validate_relative_path(&flat.catalog)?;
        flat.catalog.clone()
    };

    let shard_rel = index_shard_rel_path(id);
    let Some(shard_bytes) = root_fs.read_optional(Path::new(&shard_rel), "package shard")? else {
        return Err(CoreError::Registry(format!(
            "missing package shard {shard_rel} for {}",
            id.as_str()
        )));
    };
    let shard_raw = std::str::from_utf8(&shard_bytes).map_err(|_| {
        CoreError::Registry(format!("package shard {shard_rel} is not valid UTF-8"))
    })?;
    let versions = decode_ndjson_versions(shard_raw)?;
    let Some(version_entry) = versions.iter().find(|entry| entry.version == version) else {
        return Err(CoreError::Registry(format!(
            "version {version} of {} is not present in {shard_rel}",
            id.as_str()
        )));
    };
    if version_entry.yanked {
        return Err(CoreError::Registry(format!(
            "version {version} of {} is yanked and cannot be selected as latest",
            id.as_str()
        )));
    }

    let catalog_rel = Path::new(&flat_catalog);
    let Some(catalog_bytes) = root_fs.read_optional(catalog_rel, "catalog")? else {
        return Err(CoreError::Registry(format!(
            "missing catalog {flat_catalog}"
        )));
    };
    let flat_sha = feed
        .flat
        .as_ref()
        .map(|flat| flat.catalog_sha256.clone())
        .unwrap_or_default();
    let actual_catalog_sha = sha256_hex(&catalog_bytes);
    if actual_catalog_sha != flat_sha {
        return Err(CoreError::Registry(format!(
            "catalog sha256 mismatch: expected {flat_sha}, got {actual_catalog_sha}"
        )));
    }
    let mut catalog_entries = decode_catalog_zst(&catalog_bytes)?;
    let catalog_entry = catalog_entries
        .iter_mut()
        .find(|entry| entry.id == *id)
        .ok_or_else(|| {
            CoreError::Registry(format!(
                "missing catalog entry for {} in {flat_catalog}",
                id.as_str()
            ))
        })?;

    let legacy_rel = Path::new("registry.toml");
    let legacy_original = root_fs.read_optional(legacy_rel, "registry.toml")?;
    let mut new_legacy_bytes = None;
    if let Some(legacy_bytes) = legacy_original.as_ref() {
        let legacy_raw = std::str::from_utf8(legacy_bytes)
            .map_err(|_| CoreError::Registry("registry.toml is not valid UTF-8".to_owned()))?;
        let mut legacy: RegistryMetadata = toml::from_str(legacy_raw)
            .map_err(|e| CoreError::Registry(format!("failed to parse registry.toml: {e}")))?;
        if let Some(summary) = legacy.packages.iter_mut().find(|summary| summary.id == *id)
            && summary.latest_version != version
        {
            summary.latest_version = version.to_owned();
            let legacy_toml = toml::to_string_pretty(&legacy)
                .map_err(|e| CoreError::Registry(format!("failed to serialize TOML: {e}")))?;
            new_legacy_bytes = Some(legacy_toml.into_bytes());
        }
    }
    let legacy_needs_update = new_legacy_bytes.is_some();

    if catalog_entry.latest == version && !legacy_needs_update {
        return Ok(false);
    }

    catalog_entry.latest = version.to_owned();
    let new_catalog_bytes = encode_catalog_zst(&catalog_entries)?;
    let new_catalog_sha = sha256_hex(&new_catalog_bytes);

    if let Some(flat) = feed.flat.as_mut() {
        flat.catalog_sha256 = new_catalog_sha;
    }
    feed.snapshot_version = feed.snapshot_version.saturating_add(1);
    feed.generated_at = now_rfc3339_utc();
    let feed_json = serde_json::to_vec_pretty(&feed)
        .map_err(|e| CoreError::Registry(format!("failed to serialize feed.json: {e}")))?;

    root_fs.write_atomic(catalog_rel, "catalog", &new_catalog_bytes)?;
    if let Err(error) = root_fs.write_atomic(feed_rel, "feed.json", &feed_json) {
        let rollback = root_fs.write_atomic(catalog_rel, "catalog", &catalog_bytes);
        return Err(with_rollback_failures(error, [("catalog", rollback)]));
    }
    if let Some(legacy_bytes) = new_legacy_bytes
        && let Err(error) = root_fs.write_atomic(legacy_rel, "registry.toml", &legacy_bytes)
    {
        let feed_rollback = root_fs.write_atomic(feed_rel, "feed.json", &feed_bytes);
        let catalog_rollback = root_fs.write_atomic(catalog_rel, "catalog", &catalog_bytes);
        return Err(with_rollback_failures(
            error,
            [("feed.json", feed_rollback), ("catalog", catalog_rollback)],
        ));
    }
    Ok(true)
}

static NEXT_TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn relative_path_components(rel: &Path, label: &str) -> Outcome<Vec<std::ffi::OsString>> {
    let components: Vec<_> = rel.components().collect();
    if components.is_empty() {
        return Err(CoreError::Registry(format!(
            "{label} path must not be empty"
        )));
    }
    let mut parts = Vec::with_capacity(components.len());
    for component in components {
        let std::path::Component::Normal(part) = component else {
            return Err(CoreError::Registry(format!(
                "{label} path must be a normalized relative path"
            )));
        };
        parts.push(part.to_os_string());
    }
    Ok(parts)
}

fn with_rollback_failures<const N: usize>(
    primary: CoreError,
    rollbacks: [(&str, Outcome<()>); N],
) -> CoreError {
    let failures: Vec<String> = rollbacks
        .into_iter()
        .filter_map(|(label, result)| result.err().map(|error| format!("{label}: {error}")))
        .collect();
    if failures.is_empty() {
        primary
    } else {
        CoreError::Registry(format!(
            "{primary}; rollback failed for {}",
            failures.join("; ")
        ))
    }
}

struct RegistryFs {
    #[cfg(unix)]
    root: std::os::fd::OwnedFd,
    #[cfg(not(unix))]
    root: PathBuf,
}

#[cfg(unix)]
fn normalize_unix_system_root(path: &Path) -> PathBuf {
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

#[cfg(unix)]
fn root_open_error(error: rustix::io::Errno, symlink_message: &str) -> CoreError {
    match error {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            CoreError::Registry(symlink_message.to_owned())
        }
        _ => CoreError::Registry(format!(
            "cannot inspect registry root: {}",
            std::io::Error::from(error).kind()
        )),
    }
}

#[cfg(unix)]
impl RegistryFs {
    fn open(root: &Path) -> Outcome<Self> {
        use rustix::fs::{CWD, Mode, OFlags, openat};

        let path = normalize_unix_system_root(root);
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir = openat(
            CWD,
            if path.is_absolute() { "/" } else { "." },
            flags,
            Mode::empty(),
        )
        .map_err(|error| root_open_error(error, "refusing symlink in registry root path"))?;
        for component in path.components() {
            let name = match component {
                std::path::Component::RootDir | std::path::Component::CurDir => continue,
                std::path::Component::Normal(name) => name,
                _ => {
                    return Err(CoreError::Registry(
                        "registry root contains an unsafe path component".to_owned(),
                    ));
                }
            };
            dir = openat(&dir, name, flags, Mode::empty()).map_err(|error| {
                root_open_error(
                    error,
                    "refusing symlink or non-directory in registry root path",
                )
            })?;
        }
        Ok(Self { root: dir })
    }

    fn open_relative_dir(
        root: &std::os::fd::OwnedFd,
        parts: &[std::ffi::OsString],
        label: &str,
    ) -> Outcome<Option<std::os::fd::OwnedFd>> {
        use rustix::fs::{Mode, OFlags, openat};

        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut current = root.try_clone().map_err(|error| {
            CoreError::Registry(format!("cannot pin registry root: {}", error.kind()))
        })?;
        for part in parts {
            match openat(&current, part.as_os_str(), flags, Mode::empty()) {
                Ok(next) => current = next,
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(rustix::io::Errno::LOOP) => {
                    return Err(CoreError::Registry(format!(
                        "refusing to follow symlink at {label}"
                    )));
                }
                Err(rustix::io::Errno::NOTDIR) => {
                    return Err(CoreError::Registry(format!(
                        "{label} parent is not a directory"
                    )));
                }
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect {label}: {}",
                        std::io::Error::from(error).kind()
                    )));
                }
            }
        }
        Ok(Some(current))
    }

    fn read_optional(&self, rel: &Path, label: &str) -> Outcome<Option<Vec<u8>>> {
        use rustix::fs::{Mode, OFlags, openat};

        let parts = relative_path_components(rel, label)?;
        let (dirs, leaf) = parts.split_at(parts.len() - 1);
        let Some(parent) = Self::open_relative_dir(&self.root, dirs, label)? else {
            return Ok(None);
        };
        let fd = match openat(
            &parent,
            leaf[0].as_os_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Err(CoreError::Registry(format!(
                    "refusing to follow symlink at {label}"
                )));
            }
            Err(error) => {
                return Err(CoreError::Registry(format!(
                    "cannot inspect {label}: {}",
                    std::io::Error::from(error).kind()
                )));
            }
        };
        let mut file = std::fs::File::from(fd);
        let meta = file.metadata().map_err(|error| {
            CoreError::Registry(format!("cannot inspect {label}: {}", error.kind()))
        })?;
        if !meta.is_file() {
            return Err(CoreError::Registry(format!(
                "{label} is not a regular file"
            )));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|error| {
            CoreError::Registry(format!("failed to read {label}: {}", error.kind()))
        })?;
        Ok(Some(bytes))
    }

    fn write_atomic(&self, rel: &Path, label: &str, bytes: &[u8]) -> Outcome<()> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, renameat, statat, unlinkat};

        let parts = relative_path_components(rel, label)?;
        let (dirs, leaf_parts) = parts.split_at(parts.len() - 1);
        let leaf = &leaf_parts[0];
        let Some(parent) = Self::open_relative_dir(&self.root, dirs, label)? else {
            return Err(CoreError::Registry(format!(
                "missing parent directory for {label}"
            )));
        };
        match statat(&parent, leaf.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => {}
                FileType::Symlink => {
                    return Err(CoreError::Registry(format!(
                        "refusing to follow symlink at {label}"
                    )));
                }
                _ => {
                    return Err(CoreError::Registry(format!(
                        "{label} is not a regular file"
                    )));
                }
            },
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(CoreError::Registry(format!(
                    "cannot inspect {label}: {}",
                    std::io::Error::from(error).kind()
                )));
            }
        }

        let file_name = leaf.to_string_lossy();
        let mut temp_name = None;
        let mut temp_fd = None;
        for _ in 0..128 {
            let counter = NEXT_TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = format!(".{file_name}.tmp-{}-{counter}", std::process::id());
            match openat(
                &parent,
                candidate.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o644),
            ) {
                Ok(fd) => {
                    temp_name = Some(candidate);
                    temp_fd = Some(fd);
                    break;
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "failed to create temp file for {label}: {}",
                        std::io::Error::from(error).kind()
                    )));
                }
            }
        }
        let Some(temp_name) = temp_name else {
            return Err(CoreError::Registry(format!(
                "failed to allocate unique temp file for {label}"
            )));
        };
        let mut temp_file =
            std::fs::File::from(temp_fd.expect("temp path and file are created together"));
        let write_result = (|| -> std::io::Result<()> {
            temp_file.write_all(bytes)?;
            temp_file.sync_all()?;
            Ok(())
        })();
        drop(temp_file);
        if let Err(error) = write_result {
            let _ = unlinkat(&parent, temp_name.as_str(), AtFlags::empty());
            return Err(CoreError::Registry(format!(
                "failed to write temp file for {label}: {error}"
            )));
        }
        if let Err(error) = renameat(&parent, temp_name.as_str(), &parent, leaf.as_os_str()) {
            let _ = unlinkat(&parent, temp_name.as_str(), AtFlags::empty());
            return Err(CoreError::Registry(format!(
                "failed to replace {label}: {}",
                std::io::Error::from(error).kind()
            )));
        }
        Ok(())
    }
}

#[cfg(not(unix))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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

#[cfg(not(unix))]
impl RegistryFs {
    fn open(root: &Path) -> Outcome<Self> {
        for ancestor in root.ancestors() {
            match fs::symlink_metadata(ancestor) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(CoreError::Registry(
                            "refusing to use symlinked registry root".to_owned(),
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect registry root: {}",
                        error.kind()
                    )));
                }
            }
        }
        let root_meta = fs::symlink_metadata(root).map_err(|error| {
            CoreError::Registry(format!("cannot inspect registry root: {}", error.kind()))
        })?;
        if is_symlink_or_reparse(&root_meta) {
            return Err(CoreError::Registry(
                "refusing to use symlinked registry root".to_owned(),
            ));
        }
        if !root_meta.is_dir() {
            return Err(CoreError::Registry(
                "registry root is not a directory".to_owned(),
            ));
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn read_optional(&self, rel: &Path, label: &str) -> Outcome<Option<Vec<u8>>> {
        let parts = relative_path_components(rel, label)?;
        let mut current = self.root.clone();
        for (index, part) in parts.iter().enumerate() {
            current.push(part);
            let is_final = index + 1 == parts.len();
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(CoreError::Registry(format!(
                            "refusing to follow symlink at {label}"
                        )));
                    }
                    if is_final {
                        if !meta.is_file() {
                            return Err(CoreError::Registry(format!(
                                "{label} is not a regular file"
                            )));
                        }
                    } else if !meta.is_dir() {
                        return Err(CoreError::Registry(format!(
                            "{label} parent is not a directory"
                        )));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect {label}: {}",
                        error.kind()
                    )));
                }
            }
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000);
        }
        let mut file = match options.open(&current) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(CoreError::Registry(format!(
                    "failed to read {label}: {}",
                    error.kind()
                )));
            }
        };
        let meta = file.metadata().map_err(|error| {
            CoreError::Registry(format!("cannot inspect {label}: {}", error.kind()))
        })?;
        if is_symlink_or_reparse(&meta) {
            return Err(CoreError::Registry(format!(
                "refusing to follow symlink at {label}"
            )));
        }
        if !meta.is_file() {
            return Err(CoreError::Registry(format!(
                "{label} is not a regular file"
            )));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|error| {
            CoreError::Registry(format!("failed to read {label}: {}", error.kind()))
        })?;
        Ok(Some(bytes))
    }

    fn write_atomic(&self, rel: &Path, label: &str, bytes: &[u8]) -> Outcome<()> {
        let parts = relative_path_components(rel, label)?;
        let (dirs, leaf_parts) = parts.split_at(parts.len() - 1);
        let leaf = &leaf_parts[0];
        let mut parent = self.root.clone();
        for part in dirs {
            parent.push(part);
            match fs::symlink_metadata(&parent) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(CoreError::Registry(format!(
                            "refusing to follow symlink at {label}"
                        )));
                    }
                    if !meta.is_dir() {
                        return Err(CoreError::Registry(format!(
                            "{label} parent is not a directory"
                        )));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(CoreError::Registry(format!(
                        "missing parent directory for {label}"
                    )));
                }
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect {label}: {}",
                        error.kind()
                    )));
                }
            }
        }
        let final_path = parent.join(leaf);
        match fs::symlink_metadata(&final_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(CoreError::Registry(format!(
                        "refusing to follow symlink at {label}"
                    )));
                }
                if !meta.is_file() {
                    return Err(CoreError::Registry(format!(
                        "{label} is not a regular file"
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(CoreError::Registry(format!(
                    "cannot inspect {label}: {}",
                    error.kind()
                )));
            }
        }
        let file_name = leaf.to_string_lossy();
        let mut temp_path = None;
        let mut temp_file = None;
        for _ in 0..128 {
            let counter = NEXT_TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate =
                parent.join(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => {
                    temp_path = Some(candidate);
                    temp_file = Some(file);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "failed to create temp file for {label}: {}",
                        error.kind()
                    )));
                }
            }
        }
        let Some(temp_path) = temp_path else {
            return Err(CoreError::Registry(format!(
                "failed to allocate unique temp file for {label}"
            )));
        };
        let mut temp_file = temp_file.expect("temp path and file are created together");
        let write_result = (|| -> std::io::Result<()> {
            temp_file.write_all(bytes)?;
            temp_file.sync_all()?;
            Ok(())
        })();
        drop(temp_file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(CoreError::Registry(format!(
                "failed to write temp file for {label}: {error}"
            )));
        }
        if let Ok(meta) = fs::symlink_metadata(&final_path)
            && is_symlink_or_reparse(&meta)
        {
            let _ = fs::remove_file(&temp_path);
            return Err(CoreError::Registry(format!(
                "refusing to follow symlink at {label}"
            )));
        }
        if let Err(error) = fs::rename(&temp_path, &final_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(CoreError::Registry(format!(
                "failed to replace {label}: {error}"
            )));
        }
        Ok(())
    }
}

fn upsert_registry(
    root: &Path,
    prepared: PreparedPublish,
    force: bool,
    idempotent: bool,
) -> Outcome<PublishStatus> {
    if root.join("feed.json").is_file() {
        upsert_v2_feed(root, prepared, force, idempotent)
    } else if root.join("registry.toml").is_file() {
        upsert_v1_registry(root, prepared, force, idempotent)
    } else {
        Err(CoreError::Registry(format!(
            "not a vaelget registry (missing feed.json): {}",
            root.display()
        )))
    }
}

fn upsert_v2_feed(
    root: &Path,
    prepared: PreparedPublish,
    force: bool,
    idempotent: bool,
) -> Outcome<PublishStatus> {
    let feed_path = root.join("feed.json");
    let mut feed: FeedDescriptor = read_json(&feed_path)?;
    if feed.schema_version != 2 {
        return Err(CoreError::Registry(
            "unsupported feed schema_version".to_owned(),
        ));
    }
    let flat = feed
        .flat
        .as_mut()
        .ok_or_else(|| CoreError::Registry("feed.json missing [flat] section".to_owned()))?;
    validate_relative_path(&flat.catalog)?;

    let id = &prepared.manifest.package.id;
    let ver = &prepared.manifest.package.version;
    let shard_rel = index_shard_rel_path(id);
    let shard_path = root.join(&shard_rel);

    let mut versions = if shard_path.is_file() {
        let raw = fs::read_to_string(&shard_path)?;
        decode_ndjson_versions(&raw)?
    } else {
        Vec::new()
    };

    let rel_manifest = package_manifest_rel_path(id, ver)?;
    let (rel_artifact, rel_sig) = if prepared.vpkg_bytes.is_some() {
        let vpkg_rel = package_vpkg_rel_path(id, ver)?;
        let sig_rel = if prepared.sig_bytes.is_some() {
            Some(package_sig_rel_path(id, ver)?)
        } else {
            None
        };
        (vpkg_rel, sig_rel)
    } else {
        (rel_manifest.clone(), None)
    };

    let published_entry = PublishedVersion {
        version: ver.clone(),
        kind: prepared.manifest.package.kind,
        sha256: prepared.artifact_sha256.clone(),
        artifact: rel_artifact.clone(),
        manifest_toml: prepared.manifest_toml.clone(),
        targets: prepared.targets.clone(),
        yanked: false,
    };

    if let Some(pos) = versions.iter().position(|v| v.version == *ver) {
        let existing = &versions[pos];
        let sig_matches = match prepared.sig_bytes.as_ref() {
            None => true,
            Some(new_sig_bytes) => match existing.sig.as_deref() {
                None => false,
                Some(existing_sig_rel) => {
                    validate_relative_path(existing_sig_rel)?;
                    let fs_root = RegistryFs::open(root)?;
                    match fs_root.read_optional(Path::new(existing_sig_rel), "signature")? {
                        Some(bytes) => bytes == *new_sig_bytes,
                        None => false,
                    }
                }
            },
        };
        let same_content = existing.sha256 == prepared.artifact_sha256
            && existing.manifest_sha256 == prepared.manifest_sha256
            && sig_matches;
        if !force {
            if idempotent && same_content {
                return Ok(PublishStatus::Unchanged(PublishedVersion {
                    artifact: existing.artifact.clone(),
                    yanked: existing.yanked,
                    ..published_entry
                }));
            }
            if idempotent {
                return Err(CoreError::Registry(format!(
                    "version {ver} of {id} already exists with different sha256 (pass --force to overwrite)"
                )));
            }
            return Err(CoreError::Registry(format!(
                "version {ver} of {id} is already published"
            )));
        }
        versions.remove(pos);
    }

    let manifest_dest = root.join(&rel_manifest);
    let artifact_dest = root.join(&rel_artifact);
    if !force && (manifest_dest.exists() || artifact_dest.exists()) {
        return Err(CoreError::Registry(format!(
            "artifact {rel_artifact} already exists (pass --force to overwrite)"
        )));
    }
    if let Some(parent) = manifest_dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&manifest_dest, prepared.manifest_json.as_bytes())?;
    if let Some(ref bytes) = prepared.vpkg_bytes {
        fs::write(&artifact_dest, bytes)?;
        if let (Some(sig_rel), Some(sig_bytes)) = (&rel_sig, &prepared.sig_bytes) {
            fs::write(root.join(sig_rel), sig_bytes)?;
        }
    }

    let highest_risk = compute_highest_risk(&prepared.manifest);
    let flat_entry = FlatIndexVersion {
        version: ver.clone(),
        kind: prepared.manifest.package.kind,
        sha256: prepared.artifact_sha256,
        artifact: rel_artifact,
        manifest: rel_manifest,
        manifest_sha256: prepared.manifest_sha256,
        sig: rel_sig,
        targets: prepared.targets.clone(),
        highest_risk: highest_risk.clone(),
        yanked: false,
    };
    versions.push(flat_entry);
    versions.sort_by(|a, b| {
        let va = Version::parse(&a.version).ok();
        let vb = Version::parse(&b.version).ok();
        va.cmp(&vb)
    });

    if let Some(parent) = shard_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let ndjson_bytes = encode_ndjson_versions(&versions)?;
    fs::write(&shard_path, &ndjson_bytes)?;
    let index_sha256 = sha256_hex(&ndjson_bytes);

    let catalog_path = root.join(&flat.catalog);
    let mut catalog_entries = if catalog_path.is_file() {
        let cat_bytes = fs::read(&catalog_path)?;
        if sha256_hex(&cat_bytes) != flat.catalog_sha256 {
            return Err(CoreError::Registry(
                "existing catalog.ndjson.zst does not match catalog_sha256 in feed.json".to_owned(),
            ));
        }
        decode_catalog_zst(&cat_bytes)?
    } else {
        Vec::new()
    };

    let latest_ver = versions
        .iter()
        .rev()
        .find(|v| !v.yanked)
        .or_else(|| versions.last())
        .map(|v| v.version.clone())
        .unwrap_or_else(|| ver.clone());
    let summary_targets: Vec<TargetTriple> = {
        let mut set = BTreeSet::new();
        for v in &versions {
            for t in &v.targets {
                set.insert(t.clone());
            }
        }
        set.into_iter().collect()
    };
    let catalog_entry = CatalogEntry {
        id: id.clone(),
        name: prepared.manifest.package.name.clone(),
        kind: prepared.manifest.package.kind,
        latest: latest_ver,
        targets: summary_targets,
        summary: prepared.manifest.package.description.clone(),
        tags: prepared.manifest.package.tags.clone(),
        highest_risk,
        index_sha256,
    };
    if let Some(existing) = catalog_entries
        .iter_mut()
        .find(|e| e.id == catalog_entry.id)
    {
        *existing = catalog_entry;
    } else {
        catalog_entries.push(catalog_entry);
        catalog_entries.sort_by(|a, b| a.id.cmp(&b.id));
    }

    let new_catalog_bytes = encode_catalog_zst(&catalog_entries)?;
    let new_catalog_sha256 = sha256_hex(&new_catalog_bytes);
    fs::write(&catalog_path, new_catalog_bytes)?;

    flat.catalog_sha256 = new_catalog_sha256;
    feed.snapshot_version = feed.snapshot_version.saturating_add(1);
    feed.generated_at = now_rfc3339_utc();
    write_json(&feed_path, &feed)?;

    Ok(PublishStatus::Published(published_entry))
}

fn upsert_v1_registry(
    root: &Path,
    prepared: PreparedPublish,
    force: bool,
    idempotent: bool,
) -> Outcome<PublishStatus> {
    let reg_path = root.join("registry.toml");
    let mut reg: RegistryMetadata = read_toml(&reg_path)?;
    if reg.schema_version != 1 {
        return Err(CoreError::Registry(
            "unsupported registry schema_version".to_owned(),
        ));
    }
    let id = &prepared.manifest.package.id;
    let ver = &prepared.manifest.package.version;
    let (rel_artifact, body_bytes, effective_sha) = if let Some(ref bytes) = prepared.vpkg_bytes {
        (
            format!("packages/{id}/{ver}/{id}-{ver}.vpkg"),
            bytes.as_slice(),
            prepared.artifact_sha256.clone(),
        )
    } else {
        let toml_sha = sha256_hex(prepared.manifest_toml.as_bytes());
        (
            format!("packages/{id}/{ver}/{id}-{ver}.toml"),
            prepared.manifest_toml.as_bytes(),
            toml_sha,
        )
    };

    let idx_path = root.join(legacy_index_rel_path(id));
    let mut pkg_idx = if idx_path.is_file() {
        read_toml(&idx_path)?
    } else {
        PackageIndex {
            id: id.clone(),
            name: prepared.manifest.package.name.clone(),
            description: prepared.manifest.package.description.clone(),
            tags: prepared.manifest.package.tags.clone(),
            versions: Vec::new(),
        }
    };

    let entry = PublishedVersion {
        version: ver.clone(),
        kind: prepared.manifest.package.kind,
        sha256: effective_sha.clone(),
        artifact: rel_artifact.clone(),
        manifest_toml: prepared.manifest_toml.clone(),
        targets: prepared.targets,
        yanked: false,
    };

    if let Some(pos) = pkg_idx.versions.iter().position(|v| v.version == *ver) {
        let same_content = pkg_idx.versions[pos].sha256 == effective_sha;
        if !force {
            if idempotent && same_content {
                return Ok(PublishStatus::Unchanged(entry));
            }
            if idempotent {
                return Err(CoreError::Registry(format!(
                    "version {ver} of {id} already exists with different sha256 (pass --force to overwrite)"
                )));
            }
            return Err(CoreError::Registry(format!(
                "version {ver} of {id} is already published"
            )));
        }
        pkg_idx.versions[pos] = entry.clone();
    } else {
        pkg_idx.versions.push(entry.clone());
    }

    let dest = root.join(&rel_artifact);
    if dest.exists() && !force {
        return Err(CoreError::Registry(format!(
            "artifact {rel_artifact} already exists (pass --force to overwrite)"
        )));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dest, body_bytes)?;

    pkg_idx.versions.sort_by(|a, b| {
        let va = Version::parse(&a.version).ok();
        let vb = Version::parse(&b.version).ok();
        va.cmp(&vb)
    });
    pkg_idx.name = prepared.manifest.package.name.clone();
    pkg_idx.description = prepared.manifest.package.description.clone();
    pkg_idx.tags = prepared.manifest.package.tags.clone();

    if let Some(parent) = idx_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_toml(&idx_path, &pkg_idx)?;

    let latest = pkg_idx
        .versions
        .iter()
        .rev()
        .find(|v| !v.yanked)
        .or_else(|| pkg_idx.versions.last())
        .map(|v| v.version.clone())
        .unwrap_or_else(|| ver.clone());

    let summary = RegistrySummary {
        id: id.clone(),
        name: prepared.manifest.package.name.clone(),
        kind: prepared.manifest.package.kind,
        latest_version: latest,
        description: prepared.manifest.package.description.clone(),
        tags: prepared.manifest.package.tags.clone(),
    };
    if let Some(existing) = reg.packages.iter_mut().find(|p| p.id == summary.id) {
        *existing = summary;
    } else {
        reg.packages.push(summary);
        reg.packages.sort_by(|a, b| a.id.cmp(&b.id));
    }
    write_toml(&reg_path, &reg)?;
    Ok(PublishStatus::Published(entry))
}

/// Client for querying and resolving packages from a local directory or HTTPS registry.
#[derive(Clone, Debug)]
pub enum RegistryClient {
    /// Local filesystem registry root.
    Local(PathBuf),
    /// Remote static HTTPS registry base URL.
    Https(String),
}

impl RegistryClient {
    /// Resolves a registry package and its transitive dependencies.
    pub fn resolve_dependency_graph(
        &self,
        root_id: &PackageId,
        version_req: Option<&str>,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
    ) -> Outcome<DependencyResolution> {
        self.solve_graph(Some((root_id, version_req)), None, target, installed)
    }

    /// Resolves the dependencies of a local manifest, excluding the local root.
    pub fn resolve_manifest_dependencies(
        &self,
        root_manifest: &VaelManifest,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
    ) -> Outcome<DependencyResolution> {
        self.solve_graph(None, Some(root_manifest), target, installed)
    }

    fn solve_graph(
        &self,
        root: Option<(&PackageId, Option<&str>)>,
        local: Option<&VaelManifest>,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
    ) -> Outcome<DependencyResolution> {
        let mut state = SolverState::default();
        let root_version_unspecified = matches!(root, Some((_, None)));
        let root_catalog_latest = match root {
            Some((id, None)) => self.catalog_entry_latest_optional(id)?,
            _ => None,
        };
        if let Some((id, req)) = root {
            state.pending.push(PendingDependency {
                id: id.clone(),
                requirement: req.unwrap_or("*").to_owned(),
                optional: false,
                path: Vec::new(),
            });
        }
        if let Some(manifest) = local {
            for dep in manifest.active_dependencies(target).into_iter().rev() {
                state.pending.push(PendingDependency {
                    id: dep.id.clone(),
                    requirement: dep.version_req.clone().unwrap_or_else(|| "*".to_owned()),
                    optional: dep.optional,
                    path: vec![manifest.package.id.clone()],
                });
            }
        }
        let mut solver = GraphSolver {
            client: self,
            target,
            installed,
            index_cache: BTreeMap::new(),
            root: root.map(|(id, _)| id.clone()),
            root_version_unspecified,
            root_catalog_latest,
            local_root: local.map(|m| m.package.id.clone()),
            steps: 0,
        };
        let mut nodes = solver.solve(state)?.nodes;
        let mut ordered = Vec::new();
        while !nodes.is_empty() {
            let id = nodes
                .iter()
                .find(|(_, node)| {
                    node.dependencies
                        .iter()
                        .all(|dep| !nodes.contains_key(&dep.id))
                })
                .map(|(id, _)| id.clone())
                .ok_or_else(|| CoreError::Registry("dependency cycle".to_owned()))?;
            ordered.push(nodes.remove(&id).expect("selected node exists"));
        }
        Ok(DependencyResolution {
            install_order: ordered,
        })
    }

    /// Opens a registry from a local path, `file://...` URI, or `https://...` URL.
    pub fn open(location: &str) -> Outcome<Self> {
        if let Some(path) = location.strip_prefix("file://") {
            let p = PathBuf::from(path);
            if !p.join("feed.json").is_file() && !p.join("registry.toml").is_file() {
                return Err(CoreError::Registry(format!(
                    "not a vaelget registry (missing feed.json or registry.toml): {}",
                    p.display()
                )));
            }
            return Ok(Self::Local(p));
        }
        if location.starts_with("https://") {
            return Ok(Self::Https(location.trim_end_matches('/').to_owned()));
        }
        let p = PathBuf::from(location);
        if !p.join("feed.json").is_file() && !p.join("registry.toml").is_file() {
            return Err(CoreError::Registry(format!(
                "not a vaelget registry (missing feed.json or registry.toml): {}",
                p.display()
            )));
        }
        Ok(Self::Local(p))
    }

    /// Fetches and parses the optional v2 `feed.json` discovery descriptor.
    pub fn feed_descriptor_optional(&self) -> Outcome<Option<FeedDescriptor>> {
        let Some(bytes) = self.fetch_bytes_optional("feed.json")? else {
            return Ok(None);
        };
        let feed: FeedDescriptor = serde_json::from_slice(&bytes)
            .map_err(|e| CoreError::Registry(format!("invalid feed.json: {e}")))?;
        if feed.schema_version != 2 {
            return Err(CoreError::Registry(
                "unsupported feed schema_version".to_owned(),
            ));
        }
        Ok(Some(feed))
    }

    /// Performs lightweight client trust verification on `feed.json` (`feed.json.sig`, `expires_at`,
    /// and `catalog_sha256` when a flat section is present).
    pub fn verify_client_trust(
        &self,
        trusted_keys: &[VerifyingKey],
        require_signature: bool,
    ) -> Outcome<()> {
        if !require_signature && trusted_keys.is_empty() {
            return Ok(());
        }
        let feed_bytes = self.fetch_bytes_optional("feed.json")?.ok_or_else(|| {
            CoreError::Registry("signed feed required, but registry has no v2 feed.json".to_owned())
        })?;
        let feed: FeedDescriptor = serde_json::from_slice(&feed_bytes)
            .map_err(|e| CoreError::Registry(format!("invalid feed.json: {e}")))?;
        if feed.schema_version != 2 {
            return Err(CoreError::Registry(
                "unsupported feed schema_version".to_owned(),
            ));
        }
        check_feed_expiry(&feed)?;
        if trusted_keys.is_empty() {
            return Err(CoreError::Registry(
                "signed feed verification requires at least one trusted public key".to_owned(),
            ));
        }
        let sig_bytes = self
            .fetch_bytes_optional("feed.json.sig")?
            .ok_or_else(|| CoreError::Registry("missing required feed.json.sig".to_owned()))?;
        let sig_file: FeedSignatureFile = serde_json::from_slice(&sig_bytes)
            .map_err(|e| CoreError::Registry(format!("invalid feed.json.sig: {e}")))?;
        verify_feed_signatures(&feed_bytes, &sig_file, trusted_keys)?;

        if let Some(ref flat) = feed.flat {
            validate_relative_path(&flat.catalog)?;
            let cat_bytes = self.fetch_bytes_optional(&flat.catalog)?.ok_or_else(|| {
                CoreError::Registry(format!(
                    "missing catalog {} referenced by feed.json",
                    flat.catalog
                ))
            })?;
            if sha256_hex(&cat_bytes) != flat.catalog_sha256 {
                return Err(CoreError::Registry(
                    "catalog.ndjson.zst sha256 mismatch against signed feed.json".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Performs full cryptographic and Merkle verification across `feed.json`, `feed.json.sig`,
    /// `catalog.ndjson.zst`, and every package shard's `index_sha256`.
    pub fn verify_feed(
        &self,
        trusted_keys: &[VerifyingKey],
        require_signature: bool,
    ) -> Outcome<FeedVerifyReport> {
        let feed_bytes = self
            .fetch_bytes_optional("feed.json")?
            .ok_or_else(|| CoreError::Registry("missing feed.json".to_owned()))?;
        let feed: FeedDescriptor = serde_json::from_slice(&feed_bytes)
            .map_err(|e| CoreError::Registry(format!("invalid feed.json: {e}")))?;
        if feed.schema_version != 2 {
            return Err(CoreError::Registry(
                "unsupported feed schema_version".to_owned(),
            ));
        }
        check_feed_expiry(&feed)?;

        let (signature_verified, verified_key_id) =
            match self.fetch_bytes_optional("feed.json.sig")? {
                Some(sig_bytes) => {
                    let sig_file: FeedSignatureFile = serde_json::from_slice(&sig_bytes)
                        .map_err(|e| CoreError::Registry(format!("invalid feed.json.sig: {e}")))?;
                    if !trusted_keys.is_empty() {
                        let key = verify_feed_signatures(&feed_bytes, &sig_file, trusted_keys)?;
                        (true, Some(key.key_id()))
                    } else if require_signature {
                        return Err(CoreError::Registry(
                            "cannot verify feed.json.sig without a trusted public key".to_owned(),
                        ));
                    } else {
                        (false, None)
                    }
                }
                None => {
                    if require_signature || !trusted_keys.is_empty() {
                        return Err(CoreError::Registry(
                            "missing required feed.json.sig".to_owned(),
                        ));
                    }
                    (false, None)
                }
            };

        let flat = feed
            .flat
            .as_ref()
            .ok_or_else(|| CoreError::Registry("feed.json has no [flat] section".to_owned()))?;
        validate_relative_path(&flat.catalog)?;
        let cat_bytes = self
            .fetch_bytes_optional(&flat.catalog)?
            .ok_or_else(|| CoreError::Registry(format!("missing catalog {}", flat.catalog)))?;
        let actual_cat_sha = sha256_hex(&cat_bytes);
        if actual_cat_sha != flat.catalog_sha256 {
            return Err(CoreError::Registry(format!(
                "catalog sha256 mismatch: expected {}, got {actual_cat_sha}",
                flat.catalog_sha256
            )));
        }
        let entries = decode_catalog_zst(&cat_bytes)?;
        for entry in &entries {
            let shard_rel = index_shard_rel_path(&entry.id);
            let shard_bytes = self
                .fetch_bytes_optional(&shard_rel)?
                .ok_or_else(|| CoreError::Registry(format!("missing package shard {shard_rel}")))?;
            let actual_shard_sha = sha256_hex(&shard_bytes);
            if actual_shard_sha != entry.index_sha256 {
                return Err(CoreError::Registry(format!(
                    "shard {shard_rel} index_sha256 mismatch: expected {}, got {actual_shard_sha}",
                    entry.index_sha256
                )));
            }
            let shard_text = std::str::from_utf8(&shard_bytes).map_err(|_| {
                CoreError::Registry(format!("shard {shard_rel} is not valid UTF-8"))
            })?;
            let shard_versions = decode_ndjson_versions(shard_text)?;
            for ver in &shard_versions {
                validate_relative_path(&ver.artifact)?;
                validate_relative_path(&ver.manifest)?;
            }
            let latest_entry = shard_versions
                .iter()
                .find(|ver| ver.version == entry.latest);
            match latest_entry {
                None => {
                    return Err(CoreError::Registry(format!(
                        "catalog latest version {} for {} is missing from shard {shard_rel}",
                        entry.latest, entry.id
                    )));
                }
                Some(ver) if ver.yanked => {
                    return Err(CoreError::Registry(format!(
                        "catalog latest version {} for {} is yanked in shard {shard_rel}",
                        entry.latest, entry.id
                    )));
                }
                Some(_) => {}
            }
        }

        Ok(FeedVerifyReport {
            name: feed.name,
            schema_version: feed.schema_version,
            snapshot_version: feed.snapshot_version,
            generated_at: feed.generated_at,
            expires_at: feed.expires_at,
            signature_verified,
            verified_key_id,
            package_count: entries.len(),
            catalog_sha256: actual_cat_sha,
        })
    }

    /// Reads registry catalog metadata (`feed.json` + `catalog.ndjson.zst` on v2, or legacy `registry.toml`).
    pub fn metadata(&self) -> Outcome<RegistryMetadata> {
        if let Some(feed) = self.feed_descriptor_optional()? {
            check_feed_expiry(&feed)?;
            let flat = feed.flat.as_ref().ok_or_else(|| {
                CoreError::Registry("feed.json missing [flat] catalog".to_owned())
            })?;
            validate_relative_path(&flat.catalog)?;
            let cat_bytes = self
                .fetch_bytes_optional(&flat.catalog)?
                .ok_or_else(|| CoreError::Registry(format!("missing catalog {}", flat.catalog)))?;
            if sha256_hex(&cat_bytes) != flat.catalog_sha256 {
                return Err(CoreError::Registry(
                    "catalog.ndjson.zst sha256 mismatch against feed.json".to_owned(),
                ));
            }
            let packages = decode_catalog_zst(&cat_bytes)?
                .into_iter()
                .map(|entry| RegistrySummary {
                    id: entry.id,
                    name: entry.name,
                    kind: entry.kind,
                    latest_version: entry.latest,
                    description: entry.summary,
                    tags: entry.tags,
                })
                .collect();
            return Ok(RegistryMetadata {
                schema_version: feed.schema_version,
                name: feed.name,
                base_url: feed.base_url,
                packages,
            });
        }

        let text = self.fetch_text("registry.toml")?;
        let meta: RegistryMetadata = toml::from_str(&text)
            .map_err(|e| CoreError::Registry(format!("invalid registry.toml: {e}")))?;
        if meta.schema_version != 1 {
            return Err(CoreError::Registry(
                "unsupported registry schema_version".to_owned(),
            ));
        }
        Ok(meta)
    }

    /// Searches packages in the registry catalog (empty query returns all).
    pub fn search(&self, query: &str) -> Outcome<Vec<RegistrySummary>> {
        #[cfg(feature = "network")]
        if let Self::Https(base) = self
            && let Some(feed) = self.feed_descriptor_optional()?
            && let Some(ref api) = feed.api
            && let Some(api_hits) = try_https_api_search(base, api, query)?
        {
            return Ok(api_hits);
        }
        let meta = self.metadata()?;
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return Ok(meta.packages);
        }
        Ok(meta
            .packages
            .into_iter()
            .filter(|p| {
                p.id.as_str().contains(&q)
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.description
                        .as_ref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
                    || p.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            })
            .collect())
    }

    /// Reads the full version index for `id`.
    pub fn show(&self, id: &PackageId) -> Outcome<PackageIndex> {
        self.show_optional(id)?.ok_or_else(|| {
            CoreError::Registry(format!("missing package index for {}", id.as_str()))
        })
    }

    /// Reads the full version index for `id`, returning `Ok(None)` when absent from the registry.
    pub fn show_optional(&self, id: &PackageId) -> Outcome<Option<PackageIndex>> {
        let shard_rel = index_shard_rel_path(id);
        if let Some(raw_ndjson) = self.fetch_text_optional(&shard_rel)? {
            let entries = decode_ndjson_versions(&raw_ndjson)?;
            let mut versions = Vec::with_capacity(entries.len());
            let mut latest_manifest: Option<VaelManifest> = None;
            for entry in entries {
                let published = self.hydrate_flat_version(&entry)?;
                if latest_manifest.is_none() || !entry.yanked {
                    latest_manifest = Some(VaelManifest::parse(
                        &published.manifest_toml,
                        ManifestFormat::Toml,
                    )?);
                }
                versions.push(published);
            }
            let (name, description, tags) = match latest_manifest {
                Some(m) => (m.package.name, m.package.description, m.package.tags),
                None => (id.as_str().to_owned(), None, Vec::new()),
            };
            return Ok(Some(PackageIndex {
                id: id.clone(),
                name,
                description,
                tags,
                versions,
            }));
        }

        let rel = legacy_index_rel_path(id);
        let Some(text) = self.fetch_text_optional(&rel)? else {
            return Ok(None);
        };
        let idx: PackageIndex = toml::from_str(&text)
            .map_err(|e| CoreError::Registry(format!("invalid package index {rel}: {e}")))?;
        Ok(Some(idx))
    }

    fn hydrate_flat_version(&self, entry: &FlatIndexVersion) -> Outcome<PublishedVersion> {
        validate_relative_path(&entry.artifact)?;
        validate_relative_path(&entry.manifest)?;
        let raw_manifest = self.fetch_text(&entry.manifest)?;
        let actual_sha = sha256_hex(raw_manifest.as_bytes());
        if actual_sha != entry.manifest_sha256 {
            return Err(CoreError::Registry(format!(
                "manifest sha256 mismatch for {} {}",
                entry.manifest, entry.version
            )));
        }
        let manifest = VaelManifest::parse(&raw_manifest, ManifestFormat::Json)?;
        let manifest_toml = manifest.to_toml_string()?;
        Ok(PublishedVersion {
            version: entry.version.clone(),
            kind: entry.kind,
            sha256: entry.sha256.clone(),
            artifact: entry.artifact.clone(),
            manifest_toml,
            targets: entry.targets.clone(),
            yanked: entry.yanked,
        })
    }

    /// Returns the newest newer, non-yanked version permitted by the upgrade policy.
    pub fn latest_compatible_version(
        &self,
        id: &PackageId,
        current_version: &str,
        allow_major: bool,
    ) -> Outcome<Option<PublishedVersion>> {
        match self.latest_compatible_version_optional(id, current_version, allow_major)? {
            Some(ver) => Ok(Some(ver)),
            None if self.show_optional(id)?.is_some() => Ok(None),
            None => Err(CoreError::Registry(format!(
                "missing package index for {}",
                id.as_str()
            ))),
        }
    }

    /// Returns the newest newer, non-yanked version if `id` exists in this registry (`Ok(None)` if absent).
    pub fn latest_compatible_version_optional(
        &self,
        id: &PackageId,
        current_version: &str,
        allow_major: bool,
    ) -> Outcome<Option<PublishedVersion>> {
        let current = Version::parse(current_version).map_err(|e| {
            CoreError::Registry(format!("invalid current version {current_version:?}: {e}"))
        })?;
        let shard_rel = index_shard_rel_path(id);
        if let Some(raw_ndjson) = self.fetch_text_optional(&shard_rel)? {
            let entries = decode_ndjson_versions(&raw_ndjson)?;
            let selected = entries
                .into_iter()
                .filter(|entry| !entry.yanked)
                .filter_map(|entry| Version::parse(&entry.version).ok().map(|v| (v, entry)))
                .filter(|(version, _)| is_compatible_upgrade(version, &current, allow_major))
                .max_by(|a, b| a.0.cmp(&b.0))
                .map(|(_, entry)| entry);
            return selected
                .map(|entry| self.hydrate_flat_version(&entry))
                .transpose();
        }

        let rel = legacy_index_rel_path(id);
        let Some(text) = self.fetch_text_optional(&rel)? else {
            return Ok(None);
        };
        let index: PackageIndex = toml::from_str(&text)
            .map_err(|e| CoreError::Registry(format!("invalid package index {rel}: {e}")))?;
        select_latest_compatible(index, id, current_version, allow_major)
    }

    /// Resolves `id` (optionally constrained by `version_req`) for `target`,
    /// recursively following `meta` packages with cycle protection.
    pub fn resolve(
        &self,
        id: &PackageId,
        version_req: Option<&str>,
        target: &TargetTriple,
    ) -> Outcome<ResolvedArtifact> {
        let mut visited = BTreeSet::new();
        self.resolve_inner(id, version_req, target, &mut visited, 0)
    }

    fn catalog_entry_latest_optional(&self, id: &PackageId) -> Outcome<Option<String>> {
        let Some(feed) = self.feed_descriptor_optional()? else {
            return Ok(None);
        };
        let Some(flat) = feed.flat.as_ref() else {
            return Ok(None);
        };
        validate_relative_path(&flat.catalog)?;
        let Some(catalog_bytes) = self.fetch_bytes_optional(&flat.catalog)? else {
            return Err(CoreError::Registry(format!(
                "missing catalog {}",
                flat.catalog
            )));
        };
        let actual = sha256_hex(&catalog_bytes);
        if actual != flat.catalog_sha256 {
            return Err(CoreError::Registry(format!(
                "catalog sha256 mismatch: expected {}, got {actual}",
                flat.catalog_sha256
            )));
        }
        let entries = decode_catalog_zst(&catalog_bytes)?;
        let entry = entries
            .into_iter()
            .find(|entry| entry.id == *id)
            .ok_or_else(|| {
                CoreError::Registry(format!(
                    "missing catalog entry for {} in {}",
                    id.as_str(),
                    flat.catalog
                ))
            })?;
        Ok(Some(entry.latest))
    }

    fn resolve_inner(
        &self,
        id: &PackageId,
        version_req: Option<&str>,
        target: &TargetTriple,
        visited: &mut BTreeSet<String>,
        depth: usize,
    ) -> Outcome<ResolvedArtifact> {
        if depth >= MAX_META_DEPTH {
            return Err(CoreError::Registry(
                "metapackage resolution exceeded maximum depth".to_owned(),
            ));
        }
        if !visited.insert(id.as_str().to_owned()) {
            return Err(CoreError::Registry(format!(
                "cycle detected while resolving metapackage {}",
                id
            )));
        }

        let idx = self.show(id)?;
        if idx.id != *id {
            return Err(CoreError::Registry(format!(
                "index id mismatch: expected {}, got {}",
                id, idx.id
            )));
        }
        let req = match version_req {
            Some(r) => Some(
                VersionReq::parse(r)
                    .map_err(|e| CoreError::Registry(format!("invalid version req {r:?}: {e}")))?,
            ),
            None => None,
        };

        let catalog_latest = if req.is_none() {
            self.catalog_entry_latest_optional(id)?
        } else {
            None
        };
        let selected = match catalog_latest.as_deref() {
            Some(latest) => {
                let Some(entry) = idx.versions.iter().find(|v| v.version == latest) else {
                    return Err(CoreError::Registry(format!(
                        "catalog latest version {latest} for {id} is missing from package index"
                    )));
                };
                if entry.yanked {
                    return Err(CoreError::Registry(format!(
                        "catalog latest version {latest} for {id} is yanked"
                    )));
                }
                if let Err(error) = Version::parse(&entry.version) {
                    return Err(CoreError::Registry(format!(
                        "catalog latest version {latest} for {id} is not valid SemVer: {error}"
                    )));
                }
                entry
            }
            None => idx
                .versions
                .iter()
                .rev()
                .find(|v| {
                    if v.yanked {
                        return false;
                    }
                    let Ok(ver) = Version::parse(&v.version) else {
                        return false;
                    };
                    req.as_ref().is_none_or(|r| r.matches(&ver))
                })
                .ok_or_else(|| {
                    CoreError::Registry(format!(
                        "no matching non-yanked version found for {} ({})",
                        id,
                        version_req.unwrap_or("*")
                    ))
                })?,
        };

        validate_relative_path(&selected.artifact)?;
        let manifest = VaelManifest::parse(&selected.manifest_toml, ManifestFormat::Toml)?;
        if manifest.package.id != *id || manifest.package.version != selected.version {
            return Err(CoreError::Registry(format!(
                "manifest identity mismatch in registry index for {}",
                id
            )));
        }
        if matches!(
            manifest.package.kind,
            PackageKind::Meta | PackageKind::External
        ) {
            let valid_sha = if selected.artifact.ends_with(".json") {
                self.fetch_bytes_optional(&selected.artifact)?
                    .is_some_and(|bytes| sha256_hex(&bytes) == selected.sha256)
            } else {
                sha256_hex(selected.manifest_toml.as_bytes()) == selected.sha256
            };
            if !valid_sha {
                return Err(CoreError::Registry(format!(
                    "manifest sha256 mismatch in registry index for {} {}",
                    id, selected.version
                )));
            }
        }

        match manifest.package.kind {
            PackageKind::Package => Ok(ResolvedArtifact::Vpkg {
                id: manifest.package.id.clone(),
                version: selected.version.clone(),
                location: self.artifact_location(&selected.artifact),
                sha256: selected.sha256.clone(),
                manifest,
            }),
            PackageKind::External => {
                let source = manifest.resolve_external_source(target)?.clone();
                Ok(ResolvedArtifact::External {
                    id: manifest.package.id.clone(),
                    version: selected.version.clone(),
                    manifest,
                    source,
                })
            }
            PackageKind::Meta => {
                let meta_target = manifest.resolve_meta_target(target)?;
                if let Some(ref child_id) = meta_target.package {
                    self.resolve_inner(
                        child_id,
                        meta_target.version.as_deref(),
                        target,
                        visited,
                        depth + 1,
                    )
                } else if let Some(ref url) = meta_target.url {
                    let sha256 = meta_target.sha256.clone().ok_or_else(|| {
                        CoreError::Registry("metapackage URL target missing sha256".to_owned())
                    })?;
                    Ok(ResolvedArtifact::VpkgUrl {
                        id: manifest.package.id.clone(),
                        version: selected.version.clone(),
                        url: url.clone(),
                        sha256,
                    })
                } else if let Some(ref ospm) = meta_target.ospm {
                    Ok(ResolvedArtifact::Ospm {
                        id: manifest.package.id.clone(),
                        version: selected.version.clone(),
                        ospm: ospm.clone(),
                    })
                } else {
                    Err(CoreError::Registry(
                        "metapackage target had no destination".to_owned(),
                    ))
                }
            }
        }
    }

    fn artifact_location(&self, rel: &str) -> String {
        match self {
            Self::Local(root) => root.join(rel).to_string_lossy().into_owned(),
            Self::Https(base) => format!("{base}/{}", rel.trim_start_matches('/')),
        }
    }

    fn fetch_text(&self, rel: &str) -> Outcome<String> {
        match self.fetch_text_optional(rel)? {
            Some(text) => Ok(text),
            None => Err(CoreError::Registry(match self {
                Self::Local(root) => format!("missing registry path {}", root.join(rel).display()),
                Self::Https(base) => {
                    format!(
                        "missing registry URL {base}/{}",
                        rel.trim_start_matches('/')
                    )
                }
            })),
        }
    }

    fn fetch_bytes_optional(&self, rel: &str) -> Outcome<Option<Vec<u8>>> {
        match self {
            Self::Local(root) => {
                let path = root.join(rel);
                if !path.is_file() {
                    return Ok(None);
                }
                Ok(Some(fs::read(path)?))
            }
            Self::Https(base) => {
                fetch_https_bytes_optional(&format!("{base}/{}", rel.trim_start_matches('/')))
            }
        }
    }

    fn fetch_text_optional(&self, rel: &str) -> Outcome<Option<String>> {
        let Some(bytes) = self.fetch_bytes_optional(rel)? else {
            return Ok(None);
        };
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| CoreError::Registry("registry document is not UTF-8".to_owned()))
    }
}

#[cfg(not(feature = "network"))]
fn fetch_https_bytes_optional(_url: &str) -> Outcome<Option<Vec<u8>>> {
    Err(CoreError::Unsupported(
        "HTTPS registry access requires the `network` feature on `vaelget-registry`",
    ))
}

/// Returns the `ring` crypto provider for `rustls`.
///
/// Intentionally uses the deprecated `rustls::crypto::ring::default_provider()`:
/// this keeps `vaelget-registry` (and `vaelget-installer`) free of
/// `aws-lc-sys`/CMake/NASM build dependencies for lightweight embedders,
/// accepting the lack of PQ TLS key exchange until a non-`aws-lc-sys` PQ
/// provider is available.
#[cfg(feature = "network")]
#[allow(deprecated)]
fn ring_crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

#[cfg(feature = "network")]
fn fetch_https_bytes_optional(url: &str) -> Outcome<Option<Vec<u8>>> {
    let mut current = url.to_owned();
    // Granular timeouts: connect/response fail fast so feed metadata stays
    // snappy. `timeout_per_read` is the per-read stall guard: it restarts
    // on every successful transport read, so a stalled peer is caught
    // within 30s mid-body. `timeout_global` is the tighter total per-hop
    // budget for metadata fetches (capped at 16 MiB). A total body budget
    // would be redundant with `timeout_global` and would not detect stalls.
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(ring_crypto_provider())
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .timeout_per_read(Some(Duration::from_secs(30)))
        .timeout_global(Some(Duration::from_secs(90)))
        .max_redirects(0)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    for hop in 0..=5 {
        if !current.starts_with("https://") {
            return Err(CoreError::Registry(format!(
                "refusing non-HTTPS registry URL: {current}"
            )));
        }
        let resp = match agent.get(&current).call() {
            Ok(resp) => resp,
            Err(ureq::Error::StatusCode(404)) => return Ok(None),
            Err(e) => {
                return Err(CoreError::Registry(format!(
                    "HTTPS fetch failed for {current}: {e}"
                )));
            }
        };
        if resp.status().is_redirection() {
            if hop == 5 {
                return Err(CoreError::Registry(
                    "too many HTTPS redirects from registry".to_owned(),
                ));
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    CoreError::Registry("redirect missing Location header".to_owned())
                })?;
            if !loc.starts_with("https://") {
                return Err(CoreError::Registry(format!(
                    "refusing registry redirect away from HTTPS: {loc}"
                )));
            }
            current = loc.to_owned();
            continue;
        }
        let mut buf = Vec::new();
        resp.into_body()
            .into_reader()
            .take(MAX_FETCH_BYTES + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_FETCH_BYTES {
            return Err(CoreError::Registry(
                "registry index exceeds size limit".to_owned(),
            ));
        }
        return Ok(Some(buf));
    }
    Err(CoreError::Registry(
        "registry HTTPS redirect loop exceeded".to_owned(),
    ))
}

#[cfg(feature = "network")]
#[derive(Deserialize)]
#[serde(untagged)]
enum ApiSearchResponse {
    Wrapped { packages: Vec<ApiSearchItem> },
    List(Vec<ApiSearchItem>),
}

#[cfg(feature = "network")]
#[derive(Deserialize)]
struct ApiSearchItem {
    id: PackageId,
    name: String,
    kind: PackageKind,
    #[serde(alias = "latest_version")]
    latest: String,
    #[serde(default, alias = "description")]
    summary: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[cfg(feature = "network")]
fn try_https_api_search(
    feed_base: &str,
    api: &ApiProtocolSpec,
    query: &str,
) -> Outcome<Option<Vec<RegistrySummary>>> {
    let api_base = if api.base_url.starts_with("https://") {
        api.base_url.trim_end_matches('/').to_owned()
    } else if api.base_url.trim().is_empty() || api.base_url.trim() == "." {
        feed_base.to_owned()
    } else {
        format!(
            "{}/{}",
            feed_base.trim_end_matches('/'),
            api.base_url.trim_start_matches('/').trim_end_matches('/')
        )
    };
    let search_path = api.search.trim_start_matches('/');
    let url = format!(
        "{api_base}/{search_path}?q={}",
        encode_query_component(query.trim())
    );
    let Some(bytes) = fetch_https_bytes_optional(&url)? else {
        return Ok(None);
    };
    let parsed: ApiSearchResponse = serde_json::from_slice(&bytes)
        .map_err(|e| CoreError::Registry(format!("invalid API search response: {e}")))?;
    let items = match parsed {
        ApiSearchResponse::Wrapped { packages } | ApiSearchResponse::List(packages) => packages,
    };
    Ok(Some(
        items
            .into_iter()
            .map(|item| RegistrySummary {
                id: item.id,
                name: item.name,
                kind: item.kind,
                latest_version: item.latest,
                description: item.summary,
                tags: item.tags,
            })
            .collect(),
    ))
}

#[cfg(feature = "network")]
fn encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn check_feed_expiry(feed: &FeedDescriptor) -> Outcome<()> {
    if let Some(ref expires_at) = feed.expires_at {
        let exp_epoch = parse_rfc3339_utc(expires_at)?;
        if now_epoch_secs() > exp_epoch {
            return Err(CoreError::Registry(format!(
                "feed snapshot expired at {expires_at}"
            )));
        }
    }
    Ok(())
}

fn compute_highest_risk(manifest: &VaelManifest) -> String {
    let probes = [
        (TargetOs::Linux, TargetArch::X86_64),
        (TargetOs::Macos, TargetArch::Aarch64),
        (TargetOs::Windows, TargetArch::X86_64),
    ];
    let mut highest = DemandRisk::Low;
    for (os, arch) in probes {
        if let Ok(triple) = TargetTriple::new(os, arch, None) {
            let risk = manifest
                .demands_report(InstallScope::User, &triple)
                .highest_risk;
            if risk > highest {
                highest = risk;
            }
        }
    }
    highest.as_str().to_owned()
}

fn is_compatible_upgrade(candidate: &Version, current: &Version, allow_major: bool) -> bool {
    candidate > current
        && (allow_major
            || (candidate.major == current.major
                && (current.major != 0 || candidate.minor == current.minor)))
}

fn select_latest_compatible(
    index: PackageIndex,
    id: &PackageId,
    current_version: &str,
    allow_major: bool,
) -> Outcome<Option<PublishedVersion>> {
    let current = Version::parse(current_version).map_err(|e| {
        CoreError::Registry(format!("invalid current version {current_version:?}: {e}"))
    })?;
    if index.id != *id {
        return Err(CoreError::Registry(format!(
            "index id mismatch: expected {}, got {}",
            id, index.id
        )));
    }
    Ok(index
        .versions
        .into_iter()
        .filter(|entry| !entry.yanked)
        .filter_map(|entry| Version::parse(&entry.version).ok().map(|v| (v, entry)))
        .filter(|(version, _)| is_compatible_upgrade(version, &current, allow_major))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, entry)| entry))
}

fn legacy_index_rel_path(id: &PackageId) -> String {
    let prefix = id.as_str().chars().next().unwrap_or('_');
    format!("index/{prefix}/{}.toml", id.as_str())
}

fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Outcome<T> {
    let raw = fs::read_to_string(path)?;
    toml::from_str(&raw)
        .map_err(|e| CoreError::Registry(format!("failed to parse {}: {e}", path.display())))
}

fn write_toml<T: Serialize>(path: &Path, value: &T) -> Outcome<()> {
    let raw = toml::to_string_pretty(value)
        .map_err(|e| CoreError::Registry(format!("failed to serialize TOML: {e}")))?;
    fs::write(path, raw)?;
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Outcome<T> {
    let raw = fs::read(path)?;
    serde_json::from_slice(&raw)
        .map_err(|e| CoreError::Registry(format!("failed to parse {}: {e}", path.display())))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Outcome<()> {
    let raw = serde_json::to_vec_pretty(value)
        .map_err(|e| CoreError::Registry(format!("failed to serialize JSON: {e}")))?;
    fs::write(path, raw)?;
    Ok(())
}
