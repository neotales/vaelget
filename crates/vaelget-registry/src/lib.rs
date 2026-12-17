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
use std::sync::{Arc, RwLock};
#[cfg(feature = "network")]
use std::time::Duration;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, FeedSignatureFile, InstallScope, Outcome, PackageAlias, PackageId, PackageTag,
    SignatureEnvelope, TargetArch, TargetOs, TargetTriple, VerifyingKey, sha256_hex,
    validate_relative_path, verify_feed_signatures,
};
use vaelget_manifest::{
    DemandRisk, DependencySpec, ExternalSource, ManifestFormat, MetaTargetPreference, OspmTarget,
    PackageKind, VaelManifest,
};
use vaelget_vpkg::inspect;

pub use feed::{
    ApiProtocolSpec, ApprovedAliasEntry, CatalogEntry, FeedDescriptor, FeedVerifyReport,
    FlatIndexVersion, FlatProtocolSpec, PublishStatus, TagIndexEntry, build_tag_index,
    decode_aliases_zst, decode_tags_zst, encode_aliases_zst, encode_tags_zst, index_shard_rel_path,
    package_manifest_rel_path, package_shard, package_sig_rel_path, package_vpkg_rel_path,
    parse_duration_spec, sign_feed, update_feed_expiry,
};

use feed::{
    collect_manifest_targets, decode_catalog_zst, decode_ndjson_versions, encode_catalog_zst,
    encode_ndjson_versions, now_epoch_secs, now_rfc3339_utc, parse_rfc3339_utc,
};

const MAX_META_DEPTH: usize = 8;
#[cfg(feature = "network")]
const MAX_FETCH_BYTES: u64 = 16 * 1024 * 1024;
const FEED_LOCK_REL: &str = ".vaelget-feed.lock";
const FEED_TXN_REL: &str = ".vaelget-feed.txn";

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
    pub tags: Vec<PackageTag>,
    /// Approved short aliases targeting this package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<PackageAlias>,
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
    pub tags: Vec<PackageTag>,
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
    preference: &'a MetaTargetPreference,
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
            let artifact = match self.client.resolve_with_preference(
                &item.id,
                Some(&format!("={}", selected.version)),
                self.target,
                self.preference,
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
///
/// Creates `root` and its `index/` and `packages/` subdirectories when absent. Rejects a
/// symlink anywhere in the root path, in those subdirectories, or at any target file
/// (`catalog.ndjson.zst`, `aliases.ndjson.zst`, `tags.ndjson.zst`, `feed.json`), and writes
/// every target through the anchored no-follow write-ahead commit protocol.
pub fn init_registry(root: &Path, name: &str, base_url: Option<&str>) -> Outcome<()> {
    if name.trim().is_empty() {
        return Err(CoreError::Registry(
            "registry name cannot be empty".to_owned(),
        ));
    }
    let root_fs = RegistryFs::open_or_create_root(root)?;
    root_fs.ensure_dir(Path::new("index"), "index directory")?;
    root_fs.ensure_dir(Path::new("packages"), "packages directory")?;
    let _lock = root_fs.lock_exclusive()?;
    recover_feed_txn(&root_fs)?;

    let catalog_bytes = encode_catalog_zst(&[])?;
    let catalog_sha256 = sha256_hex(&catalog_bytes);

    let aliases_bytes = encode_aliases_zst(&[])?;
    let aliases_sha256 = sha256_hex(&aliases_bytes);

    let tags_bytes = encode_tags_zst(&[])?;
    let tags_sha256 = sha256_hex(&tags_bytes);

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
            index_template: "index/{shard}/{scope}/{name}.ndjson".to_owned(),
            shard_scheme: "scope-27bucket".to_owned(),
            manifest_format: "json".to_owned(),
            aliases: Some("aliases.ndjson.zst".to_owned()),
            aliases_sha256: Some(aliases_sha256),
            tags: Some("tags.ndjson.zst".to_owned()),
            tags_sha256: Some(tags_sha256),
        }),
    };
    let feed_json = serde_json::to_vec_pretty(&feed)
        .map_err(|e| CoreError::Registry(format!("failed to serialize feed.json: {e}")))?;
    let writes = vec![
        FeedWrite {
            rel: PathBuf::from("catalog.ndjson.zst"),
            label: "catalog",
            bytes: catalog_bytes,
        },
        FeedWrite {
            rel: PathBuf::from("aliases.ndjson.zst"),
            label: "aliases",
            bytes: aliases_bytes,
        },
        FeedWrite {
            rel: PathBuf::from("tags.ndjson.zst"),
            label: "tags",
            bytes: tags_bytes,
        },
        FeedWrite {
            rel: PathBuf::from("feed.json"),
            label: "feed.json",
            bytes: feed_json,
        },
    ];
    commit_feed_files_wal(&root_fs, &writes)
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
/// Otherwise, while holding the exclusive `.vaelget-feed.lock` advisory lock and after
/// recovering any interrupted `.vaelget-feed.txn` transaction, rewrites `catalog.ndjson.zst`,
/// updates `feed.json` (`catalog_sha256`, `snapshot_version += 1`, `generated_at`), and updates
/// any matching legacy `registry.toml` summary's `latest_version` through the staged write-ahead
/// log commit protocol, then returns `Ok(true)`.
///
/// Plain `publish_*` operations continue to advance `latest` to the highest non-yanked SemVer
/// version by default; call `set_package_latest` after publishing (and before feed signing) to
/// pin an explicit `latest` version.
pub fn set_package_latest(root: &Path, id: &PackageId, version: &str) -> Outcome<bool> {
    let root_fs = RegistryFs::open(root)?;
    let _lock = root_fs.lock_exclusive()?;
    recover_feed_txn(&root_fs)?;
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

    let mut writes = vec![
        FeedWrite {
            rel: PathBuf::from(&flat_catalog),
            label: "catalog",
            bytes: new_catalog_bytes,
        },
        FeedWrite {
            rel: feed_rel.to_path_buf(),
            label: "feed.json",
            bytes: feed_json,
        },
    ];
    if let Some(legacy_bytes) = new_legacy_bytes {
        writes.push(FeedWrite {
            rel: legacy_rel.to_path_buf(),
            label: "registry.toml",
            bytes: legacy_bytes,
        });
    }
    commit_feed_files_wal(&root_fs, &writes)?;
    Ok(true)
}

const DEFAULT_ALIASES_REL: &str = "aliases.ndjson.zst";

fn read_approved_alias_map(
    root_fs: &RegistryFs,
    root: &Path,
) -> Outcome<BTreeMap<PackageAlias, PackageId>> {
    let Some(feed_bytes) = root_fs.read_optional(Path::new("feed.json"), "feed.json")? else {
        return Err(CoreError::Registry(format!(
            "not a v2 flat feed (missing feed.json): {}",
            root.display()
        )));
    };
    let feed: FeedDescriptor = serde_json::from_slice(&feed_bytes)
        .map_err(|e| CoreError::Registry(format!("failed to parse feed.json: {e}")))?;
    if feed.schema_version != 2 {
        return Err(CoreError::Registry(
            "unsupported feed schema_version".to_owned(),
        ));
    }
    let (aliases_rel, aliases_sha256) = match feed.flat.as_ref() {
        Some(flat) => (flat.aliases.clone(), flat.aliases_sha256.clone()),
        None => (None, None),
    };
    match (aliases_rel, aliases_sha256) {
        (None, None) => Ok(BTreeMap::new()),
        (Some(rel), Some(expected_sha)) => {
            validate_relative_path(&rel)?;
            let bytes = root_fs
                .read_optional(Path::new(&rel), "aliases")?
                .ok_or_else(|| {
                    CoreError::Registry(format!(
                        "missing approved alias index {rel} referenced by feed.json"
                    ))
                })?;
            let actual = sha256_hex(&bytes);
            if actual != expected_sha {
                return Err(CoreError::Registry(format!(
                    "alias index sha256 mismatch: expected {expected_sha}, got {actual}"
                )));
            }
            let entries = decode_aliases_zst(&bytes)?;
            Ok(entries
                .into_iter()
                .map(|entry| (entry.alias, entry.id))
                .collect())
        }
        _ => Err(CoreError::Registry(
            "feed.json has incomplete alias index configuration".to_owned(),
        )),
    }
}

/// Replaces the approved alias index for a v2 flat feed.
///
/// Every target package ID must exist in `catalog.ndjson.zst` or the operation fails closed.
/// When both the alias index bytes (including `feed.flat.aliases` and
/// `feed.flat.aliases_sha256`) and `catalog.ndjson.zst` are already identical, returns
/// `Ok(false)` without bumping `snapshot_version`. Otherwise serializes writers with the
/// exclusive `.vaelget-feed.lock` advisory lock, recovers any interrupted `.vaelget-feed.txn`
/// write-ahead transaction, and commits the alias index, catalog, and `feed.json` through staged,
/// fsynced files whose ordered rename plan is recorded atomically in `.vaelget-feed.txn`.
pub fn set_approved_aliases(
    root: &Path,
    aliases: &BTreeMap<PackageAlias, PackageId>,
) -> Outcome<bool> {
    let root_fs = RegistryFs::open(root)?;
    let _lock = root_fs.lock_exclusive()?;
    recover_feed_txn(&root_fs)?;
    set_approved_aliases_locked(&root_fs, root, aliases)
}

fn set_approved_aliases_locked(
    root_fs: &RegistryFs,
    root: &Path,
    aliases: &BTreeMap<PackageAlias, PackageId>,
) -> Outcome<bool> {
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
    let (catalog_rel, aliases_rel) = {
        let flat = feed
            .flat
            .as_ref()
            .ok_or_else(|| CoreError::Registry("feed.json missing [flat] section".to_owned()))?;
        validate_relative_path(&flat.catalog)?;
        let aliases_rel = match &flat.aliases {
            Some(rel) => {
                validate_relative_path(rel)?;
                rel.clone()
            }
            None => DEFAULT_ALIASES_REL.to_owned(),
        };
        (flat.catalog.clone(), aliases_rel)
    };

    let catalog_bytes = root_fs
        .read_optional(Path::new(&catalog_rel), "catalog")?
        .ok_or_else(|| CoreError::Registry(format!("missing catalog {catalog_rel}")))?;
    let expected_catalog_sha = feed
        .flat
        .as_ref()
        .map(|flat| flat.catalog_sha256.clone())
        .unwrap_or_default();
    let actual_catalog_sha = sha256_hex(&catalog_bytes);
    if actual_catalog_sha != expected_catalog_sha {
        return Err(CoreError::Registry(format!(
            "catalog sha256 mismatch: expected {expected_catalog_sha}, got {actual_catalog_sha}"
        )));
    }
    let mut catalog_entries = decode_catalog_zst(&catalog_bytes)?;
    for (alias, id) in aliases {
        if !catalog_entries.iter().any(|entry| &entry.id == id) {
            return Err(CoreError::Registry(format!(
                "alias `{alias}` targets package `{id}` missing from catalog"
            )));
        }
    }

    let mut entries: Vec<ApprovedAliasEntry> = aliases
        .iter()
        .map(|(alias, id)| ApprovedAliasEntry {
            alias: alias.clone(),
            id: id.clone(),
        })
        .collect();
    entries.sort_by(|a, b| a.alias.cmp(&b.alias));
    for entry in &mut catalog_entries {
        entry.aliases.clear();
    }
    for item in &entries {
        if let Some(entry) = catalog_entries.iter_mut().find(|e| e.id == item.id) {
            entry.aliases.push(item.alias.clone());
        }
    }

    let new_aliases_bytes = encode_aliases_zst(&entries)?;
    let new_aliases_sha = sha256_hex(&new_aliases_bytes);
    let new_catalog_bytes = encode_catalog_zst(&catalog_entries)?;
    let new_catalog_sha = sha256_hex(&new_catalog_bytes);
    let existing_alias_bytes = root_fs.read_optional(Path::new(&aliases_rel), "aliases")?;
    let feed_aliases_match = feed.flat.as_ref().is_some_and(|flat| {
        flat.aliases.as_deref() == Some(aliases_rel.as_str())
            && flat.aliases_sha256.as_deref() == Some(new_aliases_sha.as_str())
    });
    let aliases_unchanged =
        existing_alias_bytes.as_deref() == Some(new_aliases_bytes.as_slice()) && feed_aliases_match;
    let catalog_unchanged = new_catalog_bytes == catalog_bytes;
    if aliases_unchanged && catalog_unchanged {
        return Ok(false);
    }

    {
        let flat = feed
            .flat
            .as_mut()
            .ok_or_else(|| CoreError::Registry("feed.json missing [flat] section".to_owned()))?;
        flat.aliases = Some(aliases_rel.clone());
        flat.aliases_sha256 = Some(new_aliases_sha);
        flat.catalog_sha256 = new_catalog_sha;
    }
    feed.snapshot_version = feed.snapshot_version.saturating_add(1);
    feed.generated_at = now_rfc3339_utc();
    let feed_json = serde_json::to_vec_pretty(&feed)
        .map_err(|e| CoreError::Registry(format!("failed to serialize feed.json: {e}")))?;

    let writes = vec![
        FeedWrite {
            rel: PathBuf::from(&aliases_rel),
            label: "aliases",
            bytes: new_aliases_bytes,
        },
        FeedWrite {
            rel: PathBuf::from(&catalog_rel),
            label: "catalog",
            bytes: new_catalog_bytes,
        },
        FeedWrite {
            rel: feed_rel.to_path_buf(),
            label: "feed.json",
            bytes: feed_json,
        },
    ];
    commit_feed_files_wal(root_fs, &writes)?;
    Ok(true)
}

/// Approves `alias` for `id`, failing closed if the alias already targets a
/// different package and `force` is false.
pub fn approve_alias(
    root: &Path,
    alias: &PackageAlias,
    id: &PackageId,
    force: bool,
) -> Outcome<bool> {
    let root_fs = RegistryFs::open(root)?;
    let _lock = root_fs.lock_exclusive()?;
    recover_feed_txn(&root_fs)?;
    let mut aliases = read_approved_alias_map(&root_fs, root)?;
    if let Some(existing) = aliases.get(alias)
        && existing != id
        && !force
    {
        return Err(CoreError::Registry(format!(
            "alias `{alias}` is already approved for `{existing}` (pass --force to reassign)"
        )));
    }
    aliases.insert(alias.clone(), id.clone());
    set_approved_aliases_locked(&root_fs, root, &aliases)
}

/// Revokes an approved alias, returning `Ok(false)` when it was not present.
pub fn revoke_alias(root: &Path, alias: &PackageAlias) -> Outcome<bool> {
    let root_fs = RegistryFs::open(root)?;
    let _lock = root_fs.lock_exclusive()?;
    recover_feed_txn(&root_fs)?;
    let mut aliases = read_approved_alias_map(&root_fs, root)?;
    if aliases.remove(alias).is_none() {
        return Ok(false);
    }
    set_approved_aliases_locked(&root_fs, root, &aliases)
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

struct FeedLock {
    _file: fs::File,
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

    fn open_or_create_root(root: &Path) -> Outcome<Self> {
        use rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};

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
            let next = match openat(&dir, name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => {
                    match mkdirat(&dir, name, Mode::from_raw_mode(0o755)) {
                        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                        Err(error) => {
                            return Err(CoreError::Registry(format!(
                                "cannot create registry root: {}",
                                std::io::Error::from(error).kind()
                            )));
                        }
                    }
                    openat(&dir, name, flags, Mode::empty()).map_err(|error| {
                        root_open_error(
                            error,
                            "refusing symlink or non-directory in registry root path",
                        )
                    })?
                }
                Err(error) => {
                    return Err(root_open_error(
                        error,
                        "refusing symlink or non-directory in registry root path",
                    ));
                }
            };
            dir = next;
        }
        Ok(Self { root: dir })
    }

    fn ensure_dir(&self, rel: &Path, label: &str) -> Outcome<()> {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};

        let parts = relative_path_components(rel, label)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut current = self.root.try_clone().map_err(|error| {
            CoreError::Registry(format!("cannot pin registry root: {}", error.kind()))
        })?;
        for part in parts {
            let next = match openat(&current, part.as_os_str(), flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => {
                    match mkdirat(&current, part.as_os_str(), Mode::from_raw_mode(0o755)) {
                        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                        Err(error) => {
                            return Err(CoreError::Registry(format!(
                                "cannot create {label}: {}",
                                std::io::Error::from(error).kind()
                            )));
                        }
                    }
                    match openat(&current, part.as_os_str(), flags, Mode::empty()) {
                        Ok(fd) => fd,
                        Err(rustix::io::Errno::LOOP) => {
                            return Err(CoreError::Registry(format!(
                                "refusing to follow symlink at {label}"
                            )));
                        }
                        Err(rustix::io::Errno::NOTDIR) => {
                            return Err(CoreError::Registry(format!("{label} is not a directory")));
                        }
                        Err(error) => {
                            return Err(CoreError::Registry(format!(
                                "cannot inspect {label}: {}",
                                std::io::Error::from(error).kind()
                            )));
                        }
                    }
                }
                Err(rustix::io::Errno::LOOP) => {
                    return Err(CoreError::Registry(format!(
                        "refusing to follow symlink at {label}"
                    )));
                }
                Err(rustix::io::Errno::NOTDIR) => {
                    return Err(CoreError::Registry(format!("{label} is not a directory")));
                }
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect {label}: {}",
                        std::io::Error::from(error).kind()
                    )));
                }
            };
            current = next;
        }
        Ok(())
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

    fn remove_optional(&self, rel: &Path, label: &str) -> Outcome<()> {
        use rustix::fs::{AtFlags, unlinkat};

        let parts = relative_path_components(rel, label)?;
        let (dirs, leaf_parts) = parts.split_at(parts.len() - 1);
        let leaf = &leaf_parts[0];
        let Some(parent) = Self::open_relative_dir(&self.root, dirs, label)? else {
            return Ok(());
        };
        match unlinkat(&parent, leaf.as_os_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(CoreError::Registry(format!(
                "failed to remove {label}: {}",
                std::io::Error::from(error).kind()
            ))),
        }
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

    fn check_writable_target(&self, rel: &Path, label: &str) -> Outcome<()> {
        use rustix::fs::{AtFlags, FileType, statat};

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
                FileType::RegularFile => Ok(()),
                FileType::Symlink => Err(CoreError::Registry(format!(
                    "refusing to follow symlink at {label}"
                ))),
                _ => Err(CoreError::Registry(format!(
                    "{label} is not a regular file"
                ))),
            },
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(CoreError::Registry(format!(
                "cannot inspect {label}: {}",
                std::io::Error::from(error).kind()
            ))),
        }
    }

    fn write_stage(&self, target_rel: &Path, label: &str, bytes: &[u8]) -> Outcome<PathBuf> {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};

        let parts = relative_path_components(target_rel, label)?;
        let (dirs, leaf_parts) = parts.split_at(parts.len() - 1);
        let leaf = &leaf_parts[0];
        let Some(parent) = Self::open_relative_dir(&self.root, dirs, label)? else {
            return Err(CoreError::Registry(format!(
                "missing parent directory for {label}"
            )));
        };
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
        let mut stage_rel = PathBuf::new();
        for dir in dirs {
            stage_rel.push(dir);
        }
        stage_rel.push(temp_name);
        Ok(stage_rel)
    }

    fn rename_staged(&self, stage_rel: &Path, target_rel: &Path, label: &str) -> Outcome<bool> {
        use rustix::fs::{AtFlags, FileType, renameat, statat};

        let stage_parts = relative_path_components(stage_rel, label)?;
        let target_parts = relative_path_components(target_rel, label)?;
        let (stage_dirs, stage_leaf_parts) = stage_parts.split_at(stage_parts.len() - 1);
        let (target_dirs, target_leaf_parts) = target_parts.split_at(target_parts.len() - 1);
        let stage_leaf = &stage_leaf_parts[0];
        let target_leaf = &target_leaf_parts[0];
        let Some(stage_parent) = Self::open_relative_dir(&self.root, stage_dirs, label)? else {
            return Ok(false);
        };
        match statat(
            &stage_parent,
            stage_leaf.as_os_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => {}
                FileType::Symlink => {
                    return Err(CoreError::Registry(format!(
                        "refusing to follow symlink at staged {label}"
                    )));
                }
                _ => {
                    return Err(CoreError::Registry(format!(
                        "staged {label} is not a regular file"
                    )));
                }
            },
            Err(rustix::io::Errno::NOENT) => return Ok(false),
            Err(error) => {
                return Err(CoreError::Registry(format!(
                    "cannot inspect staged {label}: {}",
                    std::io::Error::from(error).kind()
                )));
            }
        }
        let Some(target_parent) = Self::open_relative_dir(&self.root, target_dirs, label)? else {
            return Err(CoreError::Registry(format!(
                "missing parent directory for {label}"
            )));
        };
        match statat(
            &target_parent,
            target_leaf.as_os_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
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
        if let Err(error) = renameat(
            &stage_parent,
            stage_leaf.as_os_str(),
            &target_parent,
            target_leaf.as_os_str(),
        ) {
            return Err(CoreError::Registry(format!(
                "failed to commit {label}: {}",
                std::io::Error::from(error).kind()
            )));
        }
        Ok(true)
    }

    fn regular_file_exists(&self, rel: &Path, label: &str) -> Outcome<bool> {
        use rustix::fs::{AtFlags, FileType, statat};

        let parts = relative_path_components(rel, label)?;
        let (dirs, leaf_parts) = parts.split_at(parts.len() - 1);
        let leaf = &leaf_parts[0];
        let Some(parent) = Self::open_relative_dir(&self.root, dirs, label)? else {
            return Ok(false);
        };
        match statat(&parent, leaf.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => Ok(true),
                FileType::Symlink => Err(CoreError::Registry(format!(
                    "refusing to follow symlink at {label}"
                ))),
                _ => Err(CoreError::Registry(format!(
                    "{label} is not a regular file"
                ))),
            },
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(CoreError::Registry(format!(
                "cannot inspect {label}: {}",
                std::io::Error::from(error).kind()
            ))),
        }
    }

    fn lock_exclusive(&self) -> Outcome<FeedLock> {
        use rustix::fs::{Mode, OFlags, openat};

        let fd = openat(
            &self.root,
            FEED_LOCK_REL,
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map_err(|error| {
            CoreError::Registry(format!(
                "cannot open feed lock: {}",
                std::io::Error::from(error).kind()
            ))
        })?;
        let file = std::fs::File::from(fd);
        let meta = file.metadata().map_err(|error| {
            CoreError::Registry(format!("cannot inspect feed lock: {}", error.kind()))
        })?;
        if !meta.is_file() {
            return Err(CoreError::Registry(
                "feed lock is not a regular file".to_owned(),
            ));
        }
        file.lock()
            .map_err(|error| CoreError::Registry(format!("cannot lock feed: {}", error.kind())))?;
        Ok(FeedLock { _file: file })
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

    fn open_or_create_root(root: &Path) -> Outcome<Self> {
        let mut current = PathBuf::new();
        for component in root.components() {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(CoreError::Registry(
                            "refusing to use symlinked registry root".to_owned(),
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(CoreError::Registry(
                            "registry root path component is not a directory".to_owned(),
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&current).map_err(|error| {
                        CoreError::Registry(format!(
                            "cannot create registry root: {}",
                            error.kind()
                        ))
                    })?;
                    let meta = fs::symlink_metadata(&current).map_err(|error| {
                        CoreError::Registry(format!(
                            "cannot inspect registry root: {}",
                            error.kind()
                        ))
                    })?;
                    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                        return Err(CoreError::Registry(
                            "refusing to use symlinked or non-directory registry root".to_owned(),
                        ));
                    }
                }
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect registry root: {}",
                        error.kind()
                    )));
                }
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn ensure_dir(&self, rel: &Path, label: &str) -> Outcome<()> {
        let parts = relative_path_components(rel, label)?;
        let mut current = self.root.clone();
        for part in parts {
            current.push(part);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(CoreError::Registry(format!(
                            "refusing to follow symlink at {label}"
                        )));
                    }
                    if !meta.is_dir() {
                        return Err(CoreError::Registry(format!("{label} is not a directory")));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&current).map_err(|error| {
                        CoreError::Registry(format!("cannot create {label}: {}", error.kind()))
                    })?;
                    let meta = fs::symlink_metadata(&current).map_err(|error| {
                        CoreError::Registry(format!("cannot inspect {label}: {}", error.kind()))
                    })?;
                    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                        return Err(CoreError::Registry(format!(
                            "refusing to use symlinked or non-directory {label}"
                        )));
                    }
                }
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect {label}: {}",
                        error.kind()
                    )));
                }
            }
        }
        Ok(())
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

    fn remove_optional(&self, rel: &Path, label: &str) -> Outcome<()> {
        let parts = relative_path_components(rel, label)?;
        let (dirs, leaf_parts) = parts.split_at(parts.len() - 1);
        let leaf = &leaf_parts[0];
        let mut parent = self.root.clone();
        for part in dirs {
            parent.push(part);
            match fs::symlink_metadata(&parent) {
                Ok(meta) if is_symlink_or_reparse(&meta) => {
                    return Err(CoreError::Registry(format!(
                        "refusing to follow symlink at {label}"
                    )));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect {label}: {}",
                        error.kind()
                    )));
                }
            }
        }
        let target = parent.join(leaf);
        match fs::symlink_metadata(&target) {
            Ok(meta) if is_symlink_or_reparse(&meta) => Err(CoreError::Registry(format!(
                "refusing to follow symlink at {label}"
            ))),
            Ok(_) => match fs::remove_file(&target) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(CoreError::Registry(format!(
                    "failed to remove {label}: {error}"
                ))),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(CoreError::Registry(format!(
                "cannot inspect {label}: {}",
                error.kind()
            ))),
        }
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

    fn parent_path_nofollow(
        &self,
        rel: &Path,
        label: &str,
    ) -> Outcome<(PathBuf, std::ffi::OsString)> {
        let parts = relative_path_components(rel, label)?;
        let (dirs, leaf_parts) = parts.split_at(parts.len() - 1);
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
        Ok((parent, leaf_parts[0].clone()))
    }

    fn check_writable_target(&self, rel: &Path, label: &str) -> Outcome<()> {
        let (parent, leaf) = self.parent_path_nofollow(rel, label)?;
        let target = parent.join(&leaf);
        match fs::symlink_metadata(&target) {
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
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(CoreError::Registry(format!(
                "cannot inspect {label}: {}",
                error.kind()
            ))),
        }
    }

    fn write_stage(&self, target_rel: &Path, label: &str, bytes: &[u8]) -> Outcome<PathBuf> {
        let (parent, leaf) = self.parent_path_nofollow(target_rel, label)?;
        let file_name = leaf.to_string_lossy();
        let mut temp_rel = None;
        let mut temp_file = None;
        for _ in 0..128 {
            let counter = NEXT_TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = format!(".{file_name}.tmp-{}-{counter}", std::process::id());
            let mut stage_rel = PathBuf::new();
            if let Some(parent_rel) = target_rel.parent()
                && parent_rel != Path::new("")
            {
                stage_rel.push(parent_rel);
            }
            stage_rel.push(&candidate);
            let full_path = parent.join(&candidate);
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&full_path)
            {
                Ok(file) => {
                    temp_rel = Some(stage_rel);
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
        let Some(temp_rel) = temp_rel else {
            return Err(CoreError::Registry(format!(
                "failed to allocate unique temp file for {label}"
            )));
        };
        let mut temp_file = temp_file.expect("temp path and file are created together");
        let full_path = self.root.join(&temp_rel);
        let write_result = (|| -> std::io::Result<()> {
            temp_file.write_all(bytes)?;
            temp_file.sync_all()?;
            Ok(())
        })();
        drop(temp_file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&full_path);
            return Err(CoreError::Registry(format!(
                "failed to write temp file for {label}: {error}"
            )));
        }
        Ok(temp_rel)
    }

    fn rename_staged(&self, stage_rel: &Path, target_rel: &Path, label: &str) -> Outcome<bool> {
        let (stage_parent, stage_leaf) = self.parent_path_nofollow(stage_rel, label)?;
        let stage_path = stage_parent.join(&stage_leaf);
        match fs::symlink_metadata(&stage_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(CoreError::Registry(format!(
                        "refusing to follow symlink at staged {label}"
                    )));
                }
                if !meta.is_file() {
                    return Err(CoreError::Registry(format!(
                        "staged {label} is not a regular file"
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(CoreError::Registry(format!(
                    "cannot inspect staged {label}: {}",
                    error.kind()
                )));
            }
        }
        let (target_parent, target_leaf) = self.parent_path_nofollow(target_rel, label)?;
        let target_path = target_parent.join(&target_leaf);
        if let Ok(meta) = fs::symlink_metadata(&target_path) {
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
        if let Err(error) = fs::rename(&stage_path, &target_path) {
            return Err(CoreError::Registry(format!(
                "failed to commit {label}: {error}"
            )));
        }
        Ok(true)
    }

    fn regular_file_exists(&self, rel: &Path, label: &str) -> Outcome<bool> {
        let (parent, leaf) = match self.parent_path_nofollow(rel, label) {
            Ok(value) => value,
            Err(error) if error.to_string().contains("missing parent directory") => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let path = parent.join(&leaf);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    Err(CoreError::Registry(format!(
                        "refusing to follow symlink at {label}"
                    )))
                } else if !meta.is_file() {
                    Err(CoreError::Registry(format!(
                        "{label} is not a regular file"
                    )))
                } else {
                    Ok(true)
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(CoreError::Registry(format!(
                "cannot inspect {label}: {}",
                error.kind()
            ))),
        }
    }

    fn lock_exclusive(&self) -> Outcome<FeedLock> {
        let lock_path = self.root.join(FEED_LOCK_REL);
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_file() {
                    return Err(CoreError::Registry(
                        "feed lock is not a regular non-symlink file".to_owned(),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(CoreError::Registry(format!(
                    "cannot inspect feed lock: {}",
                    error.kind()
                )));
            }
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000);
        }
        let file = options.open(&lock_path).map_err(|error| {
            CoreError::Registry(format!("cannot open feed lock: {}", error.kind()))
        })?;
        let meta = file.metadata().map_err(|error| {
            CoreError::Registry(format!("cannot inspect feed lock: {}", error.kind()))
        })?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(CoreError::Registry(
                "feed lock is not a regular non-symlink file".to_owned(),
            ));
        }
        file.lock()
            .map_err(|error| CoreError::Registry(format!("cannot lock feed: {}", error.kind())))?;
        Ok(FeedLock { _file: file })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedTxn {
    entries: Vec<FeedTxnEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedTxnEntry {
    stage_rel: String,
    target_rel: String,
}

struct FeedWrite {
    rel: PathBuf,
    label: &'static str,
    bytes: Vec<u8>,
}

/// Replays any interrupted multi-file feed transaction recorded in `.vaelget-feed.txn`.
///
/// Callers must hold the exclusive feed lock. Staged files still present are renamed onto their
/// targets in recorded order; a missing stage is treated as an already-applied rename and the
/// target must still exist. The transaction marker is removed once every entry is applied.
fn recover_feed_txn(root_fs: &RegistryFs) -> Outcome<()> {
    let Some(bytes) = root_fs.read_optional(Path::new(FEED_TXN_REL), "feed transaction")? else {
        return Ok(());
    };
    let txn: FeedTxn = serde_json::from_slice(&bytes).map_err(|error| {
        CoreError::Registry(format!(
            "cannot parse interrupted feed transaction marker: {error}"
        ))
    })?;
    for entry in &txn.entries {
        validate_relative_path(&entry.stage_rel)?;
        validate_relative_path(&entry.target_rel)?;
        let stage_rel = Path::new(&entry.stage_rel);
        let target_rel = Path::new(&entry.target_rel);
        let applied = root_fs.rename_staged(stage_rel, target_rel, "feed transaction entry")?;
        if !applied && !root_fs.regular_file_exists(target_rel, "feed transaction target")? {
            return Err(CoreError::Registry(
                "interrupted feed transaction is missing both staged and target files".to_owned(),
            ));
        }
    }
    root_fs.remove_optional(Path::new(FEED_TXN_REL), "feed transaction")?;
    Ok(())
}

/// Commits a set of feed files under the caller's exclusive feed lock using a recoverable WAL.
///
/// Every target is validated as a non-symlink path first. Each updated file is then written to a
/// unique `O_EXCL`/`O_NOFOLLOW` staged file in the same parent directory and `sync_all`ed, the
/// ordered `{stage_rel, target_rel}` list is atomically written and synced to
/// `.vaelget-feed.txn`, and each staged file is renamed onto its target. Any crash after the
/// transaction marker is durable is completed by [`recover_feed_txn`] on the next writer.
fn commit_feed_files_wal(root_fs: &RegistryFs, files: &[FeedWrite]) -> Outcome<()> {
    for file in files {
        root_fs.check_writable_target(&file.rel, file.label)?;
    }
    let mut entries = Vec::with_capacity(files.len());
    for file in files {
        match root_fs.write_stage(&file.rel, file.label, &file.bytes) {
            Ok(stage_rel) => entries.push(FeedTxnEntry {
                stage_rel: stage_rel.to_string_lossy().into_owned(),
                target_rel: file.rel.to_string_lossy().into_owned(),
            }),
            Err(error) => {
                for entry in &entries {
                    let _ =
                        root_fs.remove_optional(Path::new(&entry.stage_rel), "staged feed file");
                }
                return Err(error);
            }
        }
    }
    let txn = FeedTxn { entries };
    let txn_bytes = serde_json::to_vec_pretty(&txn).map_err(|error| {
        CoreError::Registry(format!("failed to serialize feed transaction: {error}"))
    })?;
    if let Err(error) =
        root_fs.write_atomic(Path::new(FEED_TXN_REL), "feed transaction", &txn_bytes)
    {
        for entry in &txn.entries {
            let _ = root_fs.remove_optional(Path::new(&entry.stage_rel), "staged feed file");
        }
        return Err(error);
    }
    for entry in &txn.entries {
        let stage_rel = Path::new(&entry.stage_rel);
        let target_rel = Path::new(&entry.target_rel);
        let applied = root_fs.rename_staged(stage_rel, target_rel, "feed update")?;
        if !applied {
            return Err(CoreError::Registry(
                "staged feed update disappeared before commit".to_owned(),
            ));
        }
    }
    root_fs.remove_optional(Path::new(FEED_TXN_REL), "feed transaction")?;
    Ok(())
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
    let root_fs = RegistryFs::open(root)?;
    let _lock = root_fs.lock_exclusive()?;
    recover_feed_txn(&root_fs)?;
    let feed_bytes = root_fs
        .read_optional(Path::new("feed.json"), "feed.json")?
        .ok_or_else(|| {
            CoreError::Registry(format!(
                "not a v2 flat feed (missing feed.json): {}",
                root.display()
            ))
        })?;
    let mut feed: FeedDescriptor = serde_json::from_slice(&feed_bytes)
        .map_err(|e| CoreError::Registry(format!("failed to parse feed.json: {e}")))?;
    if feed.schema_version != 2 {
        return Err(CoreError::Registry(
            "unsupported feed schema_version".to_owned(),
        ));
    }
    let (catalog_rel, tags_rel) = {
        let flat = feed
            .flat
            .as_ref()
            .ok_or_else(|| CoreError::Registry("feed.json missing [flat] section".to_owned()))?;
        validate_relative_path(&flat.catalog)?;
        let tags_rel = match &flat.tags {
            Some(rel) => {
                validate_relative_path(rel)?;
                rel.clone()
            }
            None => "tags.ndjson.zst".to_owned(),
        };
        (flat.catalog.clone(), tags_rel)
    };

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
                    match root_fs.read_optional(Path::new(existing_sig_rel), "signature")? {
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

    let mut catalog_entries = if let Some(cat_bytes) =
        root_fs.read_optional(Path::new(&catalog_rel), "catalog")?
    {
        let expected_catalog_sha = feed
            .flat
            .as_ref()
            .map(|flat| flat.catalog_sha256.clone())
            .unwrap_or_default();
        if sha256_hex(&cat_bytes) != expected_catalog_sha {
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
    // Security invariant: publishing must never auto-approve aliases declared in
    // `manifest.package.aliases`. Only aliases already present in the approved
    // alias index (mirrored on the existing catalog entry) survive.
    let preserved_aliases = catalog_entries
        .iter()
        .find(|e| e.id == *id)
        .map(|e| e.aliases.clone())
        .unwrap_or_default();
    let catalog_entry = CatalogEntry {
        id: id.clone(),
        name: prepared.manifest.package.name.clone(),
        kind: prepared.manifest.package.kind,
        latest: latest_ver,
        targets: summary_targets,
        summary: prepared.manifest.package.description.clone(),
        tags: prepared.manifest.package.tags.clone(),
        aliases: preserved_aliases,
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

    let tag_index = build_tag_index(&catalog_entries);
    let tags_bytes = encode_tags_zst(&tag_index)?;
    let new_tags_sha256 = sha256_hex(&tags_bytes);

    {
        let flat = feed
            .flat
            .as_mut()
            .ok_or_else(|| CoreError::Registry("feed.json missing [flat] section".to_owned()))?;
        flat.catalog_sha256 = new_catalog_sha256;
        flat.tags = Some(tags_rel.clone());
        flat.tags_sha256 = Some(new_tags_sha256);
    }
    feed.snapshot_version = feed.snapshot_version.saturating_add(1);
    feed.generated_at = now_rfc3339_utc();
    let feed_json = serde_json::to_vec_pretty(&feed)
        .map_err(|e| CoreError::Registry(format!("failed to serialize feed.json: {e}")))?;

    let writes = vec![
        FeedWrite {
            rel: PathBuf::from(&catalog_rel),
            label: "catalog",
            bytes: new_catalog_bytes,
        },
        FeedWrite {
            rel: PathBuf::from(&tags_rel),
            label: "tags",
            bytes: tags_bytes,
        },
        FeedWrite {
            rel: PathBuf::from("feed.json"),
            label: "feed.json",
            bytes: feed_json,
        },
    ];
    commit_feed_files_wal(&root_fs, &writes)?;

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
        aliases: Vec::new(),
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
///
/// When constructed via [`RegistryClient::open`], the client starts without a pinned descriptor.
/// After [`RegistryClient::verify_client_trust`] successfully verifies `feed.json` (signature and
/// expiry when required) and its referenced index digests, that exact [`FeedDescriptor`] is pinned
/// on the client so every later lookup (`aliases`, `resolve_alias`, `resolve_ref`, `tags`,
/// `search_with_tags`, `resolve`, `show`, ...) uses the verified descriptor and its authenticated
/// SHA-256 digests instead of re-fetching an unverified `feed.json`.
#[derive(Debug)]
pub struct RegistryClient {
    source: RegistrySource,
    pinned_feed: Arc<RwLock<Option<FeedDescriptor>>>,
}

impl Clone for RegistryClient {
    fn clone(&self) -> Self {
        Self {
            source: self.source.clone(),
            pinned_feed: Arc::clone(&self.pinned_feed),
        }
    }
}

#[derive(Clone, Debug)]
enum RegistrySource {
    Local(PathBuf),
    Https(String),
}

impl RegistryClient {
    /// Resolves a registry package and its transitive dependencies.
    ///
    /// Uses [`MetaTargetPreference::NativeFirst`] for metapackage target selection.
    pub fn resolve_dependency_graph(
        &self,
        root_id: &PackageId,
        version_req: Option<&str>,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
    ) -> Outcome<DependencyResolution> {
        self.resolve_dependency_graph_with_preference(
            root_id,
            version_req,
            target,
            installed,
            &MetaTargetPreference::NativeFirst,
        )
    }

    /// Resolves a registry package and its transitive dependencies using `preference`.
    pub fn resolve_dependency_graph_with_preference(
        &self,
        root_id: &PackageId,
        version_req: Option<&str>,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
        preference: &MetaTargetPreference,
    ) -> Outcome<DependencyResolution> {
        self.solve_graph(
            Some((root_id, version_req)),
            None,
            target,
            installed,
            preference,
        )
    }

    /// Resolves the dependencies of a local manifest, excluding the local root.
    ///
    /// Uses [`MetaTargetPreference::NativeFirst`] for metapackage target selection.
    pub fn resolve_manifest_dependencies(
        &self,
        root_manifest: &VaelManifest,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
    ) -> Outcome<DependencyResolution> {
        self.resolve_manifest_dependencies_with_preference(
            root_manifest,
            target,
            installed,
            &MetaTargetPreference::NativeFirst,
        )
    }

    /// Resolves the dependencies of a local manifest using `preference`.
    pub fn resolve_manifest_dependencies_with_preference(
        &self,
        root_manifest: &VaelManifest,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
        preference: &MetaTargetPreference,
    ) -> Outcome<DependencyResolution> {
        self.solve_graph(None, Some(root_manifest), target, installed, preference)
    }

    fn solve_graph(
        &self,
        root: Option<(&PackageId, Option<&str>)>,
        local: Option<&VaelManifest>,
        target: &TargetTriple,
        installed: &BTreeMap<PackageId, String>,
        preference: &MetaTargetPreference,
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
            preference,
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
            return Ok(Self {
                source: RegistrySource::Local(p),
                pinned_feed: Arc::new(RwLock::new(None)),
            });
        }
        if location.starts_with("https://") {
            return Ok(Self {
                source: RegistrySource::Https(location.trim_end_matches('/').to_owned()),
                pinned_feed: Arc::new(RwLock::new(None)),
            });
        }
        let p = PathBuf::from(location);
        if !p.join("feed.json").is_file() && !p.join("registry.toml").is_file() {
            return Err(CoreError::Registry(format!(
                "not a vaelget registry (missing feed.json or registry.toml): {}",
                p.display()
            )));
        }
        Ok(Self {
            source: RegistrySource::Local(p),
            pinned_feed: Arc::new(RwLock::new(None)),
        })
    }

    /// Pins an already-verified [`FeedDescriptor`] for all subsequent index lookups.
    ///
    /// This consumes and returns the client so callers can chain it onto construction;
    /// [`RegistryClient::verify_client_trust`] pins automatically on success.
    pub fn with_pinned_feed(self, feed: FeedDescriptor) -> Self {
        self.pin_verified_feed(feed);
        self
    }

    /// Pins an already-verified [`FeedDescriptor`] for all subsequent index lookups.
    ///
    /// A later successful verification replaces the pinned descriptor with the newly verified one.
    pub fn pin_verified_feed(&self, feed: FeedDescriptor) {
        if let Ok(mut guard) = self.pinned_feed.write() {
            *guard = Some(feed);
        }
    }

    /// Fetches and parses the optional v2 `feed.json` discovery descriptor.
    ///
    /// When a verified descriptor has been pinned (see [`RegistryClient::verify_client_trust`]),
    /// the pinned descriptor is returned without re-fetching `feed.json`.
    pub fn feed_descriptor_optional(&self) -> Outcome<Option<FeedDescriptor>> {
        if let Ok(guard) = self.pinned_feed.read()
            && let Some(feed) = guard.as_ref()
        {
            return Ok(Some(feed.clone()));
        }
        self.fetch_feed_descriptor_optional()
    }

    fn fetch_feed_descriptor_optional(&self) -> Outcome<Option<FeedDescriptor>> {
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
    /// and catalog/alias/tag digests when a flat section is present) and pins the verified
    /// [`FeedDescriptor`] on this client for all subsequent index lookups.
    pub fn verify_client_trust(
        &self,
        trusted_keys: &[VerifyingKey],
        require_signature: bool,
    ) -> Outcome<()> {
        if !require_signature && trusted_keys.is_empty() {
            if let Some(feed) = self.fetch_feed_descriptor_optional()? {
                check_feed_expiry(&feed)?;
                self.pin_verified_feed(feed);
            }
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
            if flat.aliases.is_some() != flat.aliases_sha256.is_some() {
                return Err(CoreError::Registry(
                    "feed.json has incomplete alias index configuration".to_owned(),
                ));
            }
            if flat.tags.is_some() != flat.tags_sha256.is_some() {
                return Err(CoreError::Registry(
                    "feed.json has incomplete tag index configuration".to_owned(),
                ));
            }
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
            for (rel, expected_sha, label) in [
                (
                    flat.aliases.as_deref(),
                    flat.aliases_sha256.as_deref(),
                    "alias index",
                ),
                (
                    flat.tags.as_deref(),
                    flat.tags_sha256.as_deref(),
                    "tag index",
                ),
            ] {
                if let (Some(rel), Some(expected_sha)) = (rel, expected_sha) {
                    validate_relative_path(rel)?;
                    let bytes = self.fetch_bytes_optional(rel)?.ok_or_else(|| {
                        CoreError::Registry(format!(
                            "missing {label} {rel} referenced by feed.json"
                        ))
                    })?;
                    if sha256_hex(&bytes) != expected_sha {
                        return Err(CoreError::Registry(format!(
                            "{label} sha256 mismatch against signed feed.json"
                        )));
                    }
                }
            }
        }
        self.pin_verified_feed(feed);
        Ok(())
    }

    /// Performs full cryptographic and Merkle verification across `feed.json`, `feed.json.sig`,
    /// `catalog.ndjson.zst`, and every package shard's `index_sha256`.
    ///
    /// Local feeds fail closed when an interrupted uncommitted `.vaelget-feed.txn` marker is
    /// present; run any feed mutation to recover the pending transaction first.
    pub fn verify_feed(
        &self,
        trusted_keys: &[VerifyingKey],
        require_signature: bool,
    ) -> Outcome<FeedVerifyReport> {
        if let RegistrySource::Local(root) = &self.source {
            match fs::symlink_metadata(root.join(FEED_TXN_REL)) {
                Ok(_) => {
                    return Err(CoreError::Registry(
                        "interrupted uncommitted feed transaction (.vaelget-feed.txn); run a feed mutation to recover before verifying"
                            .to_owned(),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(CoreError::Registry(format!(
                        "cannot inspect feed transaction marker: {}",
                        error.kind()
                    )));
                }
            }
        }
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
        if flat.aliases.is_some() != flat.aliases_sha256.is_some() {
            return Err(CoreError::Registry(
                "feed.json has incomplete alias index configuration".to_owned(),
            ));
        }
        if flat.tags.is_some() != flat.tags_sha256.is_some() {
            return Err(CoreError::Registry(
                "feed.json has incomplete tag index configuration".to_owned(),
            ));
        }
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

        let mut alias_count = 0usize;
        if let (Some(alias_rel), Some(alias_sha)) = (&flat.aliases, &flat.aliases_sha256) {
            validate_relative_path(alias_rel)?;
            let alias_bytes = self.fetch_bytes_optional(alias_rel)?.ok_or_else(|| {
                CoreError::Registry(format!(
                    "missing approved alias index {alias_rel} referenced by feed.json"
                ))
            })?;
            let actual_alias_sha = sha256_hex(&alias_bytes);
            if actual_alias_sha != *alias_sha {
                return Err(CoreError::Registry(format!(
                    "alias index sha256 mismatch: expected {alias_sha}, got {actual_alias_sha}"
                )));
            }
            let alias_entries = decode_aliases_zst(&alias_bytes)?;
            for pair in alias_entries.windows(2) {
                if pair[0].alias >= pair[1].alias {
                    return Err(CoreError::Registry(
                        "aliases.ndjson.zst entries must be unique and sorted by alias".to_owned(),
                    ));
                }
            }
            let mut alias_map: BTreeMap<PackageAlias, PackageId> = BTreeMap::new();
            for item in &alias_entries {
                if !entries.iter().any(|entry| entry.id == item.id) {
                    return Err(CoreError::Registry(format!(
                        "approved alias `{}` targets package `{}` missing from catalog",
                        item.alias, item.id
                    )));
                }
                alias_map.insert(item.alias.clone(), item.id.clone());
            }
            for entry in &entries {
                let expected: Vec<PackageAlias> = alias_map
                    .iter()
                    .filter(|(_, target)| **target == entry.id)
                    .map(|(alias, _)| alias.clone())
                    .collect();
                if entry.aliases != expected {
                    return Err(CoreError::Registry(format!(
                        "catalog aliases for `{}` do not match approved alias index",
                        entry.id
                    )));
                }
            }
            alias_count = alias_entries.len();
        } else if entries.iter().any(|entry| !entry.aliases.is_empty()) {
            return Err(CoreError::Registry(
                "catalog declares approved aliases but feed.json has no alias index".to_owned(),
            ));
        }

        let mut tag_count = 0usize;
        if let (Some(tags_rel), Some(tags_sha)) = (&flat.tags, &flat.tags_sha256) {
            validate_relative_path(tags_rel)?;
            let tag_bytes = self.fetch_bytes_optional(tags_rel)?.ok_or_else(|| {
                CoreError::Registry(format!(
                    "missing tag index {tags_rel} referenced by feed.json"
                ))
            })?;
            let actual_tag_sha = sha256_hex(&tag_bytes);
            if actual_tag_sha != *tags_sha {
                return Err(CoreError::Registry(format!(
                    "tag index sha256 mismatch: expected {tags_sha}, got {actual_tag_sha}"
                )));
            }
            let tag_entries = decode_tags_zst(&tag_bytes)?;
            for pair in tag_entries.windows(2) {
                if pair[0].tag >= pair[1].tag {
                    return Err(CoreError::Registry(
                        "tags.ndjson.zst entries must be unique and sorted by tag".to_owned(),
                    ));
                }
            }
            for item in &tag_entries {
                for pair in item.packages.windows(2) {
                    if pair[0] >= pair[1] {
                        return Err(CoreError::Registry(format!(
                            "tags.ndjson.zst packages for `{}` must be unique and sorted",
                            item.tag
                        )));
                    }
                }
            }
            let expected = build_tag_index(&entries);
            if tag_entries != expected {
                return Err(CoreError::Registry(
                    "tags.ndjson.zst does not match catalog tag index".to_owned(),
                ));
            }
            tag_count = tag_entries.len();
        }

        self.pin_verified_feed(feed.clone());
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
            alias_count,
            tag_count,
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
                    aliases: entry.aliases,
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

    fn flat_catalog_entries(&self, flat: &FlatProtocolSpec) -> Outcome<Vec<CatalogEntry>> {
        validate_relative_path(&flat.catalog)?;
        let cat_bytes = self
            .fetch_bytes_optional(&flat.catalog)?
            .ok_or_else(|| CoreError::Registry(format!("missing catalog {}", flat.catalog)))?;
        let actual = sha256_hex(&cat_bytes);
        if actual != flat.catalog_sha256 {
            return Err(CoreError::Registry(format!(
                "catalog sha256 mismatch: expected {}, got {actual}",
                flat.catalog_sha256
            )));
        }
        decode_catalog_zst(&cat_bytes)
    }

    /// Returns the verified approved alias index from `aliases.ndjson.zst`.
    pub fn aliases(&self) -> Outcome<Vec<ApprovedAliasEntry>> {
        let Some(feed) = self.feed_descriptor_optional()? else {
            return Ok(Vec::new());
        };
        let Some(flat) = feed.flat.as_ref() else {
            return Ok(Vec::new());
        };
        match (&flat.aliases, &flat.aliases_sha256) {
            (None, None) => Ok(Vec::new()),
            (Some(rel), Some(expected_sha)) => {
                validate_relative_path(rel)?;
                let bytes = self.fetch_bytes_optional(rel)?.ok_or_else(|| {
                    CoreError::Registry(format!(
                        "missing approved alias index {rel} referenced by feed.json"
                    ))
                })?;
                let actual = sha256_hex(&bytes);
                if actual != *expected_sha {
                    return Err(CoreError::Registry(format!(
                        "alias index sha256 mismatch: expected {expected_sha}, got {actual}"
                    )));
                }
                decode_aliases_zst(&bytes)
            }
            _ => Err(CoreError::Registry(
                "feed.json has incomplete alias index configuration".to_owned(),
            )),
        }
    }

    /// Resolves an approved package alias to its package ID.
    pub fn resolve_alias(&self, alias: &PackageAlias) -> Outcome<Option<PackageId>> {
        Ok(self
            .aliases()?
            .into_iter()
            .find(|entry| &entry.alias == alias)
            .map(|entry| entry.id))
    }

    /// Resolves a package reference: scoped `<scope>/<name>` IDs pass through
    /// directly; bare names must match an approved alias in this feed.
    pub fn resolve_ref(&self, spec: &str) -> Outcome<PackageId> {
        if spec.contains('/') {
            return PackageId::new(spec.to_owned());
        }
        let alias = PackageAlias::new(spec.to_owned())?;
        match self.resolve_alias(&alias)? {
            Some(id) => Ok(id),
            None => Err(CoreError::Registry(format!(
                "package alias `{spec}` is not approved in this feed; use `<scope>/<name>` or approve the alias"
            ))),
        }
    }

    /// Returns the verified tag index from `tags.ndjson.zst`, deriving it from
    /// the verified catalog only on legacy feeds without tag index fields.
    pub fn tags(&self) -> Outcome<Vec<TagIndexEntry>> {
        let Some(feed) = self.feed_descriptor_optional()? else {
            let meta = self.metadata()?;
            return Ok(build_tag_index_from_summaries(&meta.packages));
        };
        check_feed_expiry(&feed)?;
        let Some(flat) = feed.flat.as_ref() else {
            let meta = self.metadata()?;
            return Ok(build_tag_index_from_summaries(&meta.packages));
        };
        match (&flat.tags, &flat.tags_sha256) {
            (None, None) => {
                let entries = self.flat_catalog_entries(flat)?;
                Ok(build_tag_index(&entries))
            }
            (Some(rel), Some(expected_sha)) => {
                validate_relative_path(rel)?;
                let bytes = self.fetch_bytes_optional(rel)?.ok_or_else(|| {
                    CoreError::Registry(format!("missing tag index {rel} referenced by feed.json"))
                })?;
                let actual = sha256_hex(&bytes);
                if actual != *expected_sha {
                    return Err(CoreError::Registry(format!(
                        "tag index sha256 mismatch: expected {expected_sha}, got {actual}"
                    )));
                }
                decode_tags_zst(&bytes)
            }
            _ => Err(CoreError::Registry(
                "feed.json has incomplete tag index configuration".to_owned(),
            )),
        }
    }

    /// Searches packages in the registry catalog (empty query returns all).
    pub fn search(&self, query: &str) -> Outcome<Vec<RegistrySummary>> {
        self.search_with_tags(query, &[])
    }

    /// Searches packages in the registry, requiring every requested tag (AND)
    /// and matching `query` against IDs, names, summaries, tags, and approved
    /// aliases.
    pub fn search_with_tags(
        &self,
        query: &str,
        tags: &[PackageTag],
    ) -> Outcome<Vec<RegistrySummary>> {
        #[cfg(feature = "network")]
        if let RegistrySource::Https(base) = &self.source
            && let Some(feed) = self.feed_descriptor_optional()?
            && let Some(ref api) = feed.api
            && let Some(api_hits) = try_https_api_search(base, api, query, tags)?
        {
            return Ok(api_hits);
        }
        let meta = self.metadata()?;
        let mut aliases_by_id: BTreeMap<PackageId, Vec<PackageAlias>> = BTreeMap::new();
        for entry in self.aliases()? {
            aliases_by_id.entry(entry.id).or_default().push(entry.alias);
        }
        let q = query.trim().to_ascii_lowercase();
        Ok(meta
            .packages
            .into_iter()
            .filter(|p| {
                if !tags.iter().all(|tag| p.tags.contains(tag)) {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                if p.id.as_str().contains(&q)
                    || p.name.to_ascii_lowercase().contains(&q)
                    || p.description
                        .as_ref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
                    || p.tags.iter().any(|t| t.as_str().contains(&q))
                {
                    return true;
                }
                aliases_by_id
                    .get(&p.id)
                    .is_some_and(|aliases| aliases.iter().any(|a| a.as_str().contains(&q)))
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
    ///
    /// Uses [`MetaTargetPreference::NativeFirst`] for metapackage target selection.
    pub fn resolve(
        &self,
        id: &PackageId,
        version_req: Option<&str>,
        target: &TargetTriple,
    ) -> Outcome<ResolvedArtifact> {
        self.resolve_with_preference(id, version_req, target, &MetaTargetPreference::NativeFirst)
    }

    /// Resolves `id` (optionally constrained by `version_req`) for `target`,
    /// recursively following `meta` packages with `preference` target selection
    /// and cycle protection.
    pub fn resolve_with_preference(
        &self,
        id: &PackageId,
        version_req: Option<&str>,
        target: &TargetTriple,
        preference: &MetaTargetPreference,
    ) -> Outcome<ResolvedArtifact> {
        let mut visited = BTreeSet::new();
        self.resolve_inner(id, version_req, target, &mut visited, 0, preference)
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
        preference: &MetaTargetPreference,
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
                let meta_target =
                    manifest.resolve_meta_target_with_preference(target, preference)?;
                if let Some(ref child_id) = meta_target.package {
                    self.resolve_inner(
                        child_id,
                        meta_target.version.as_deref(),
                        target,
                        visited,
                        depth + 1,
                        preference,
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
        match &self.source {
            RegistrySource::Local(root) => root.join(rel).to_string_lossy().into_owned(),
            RegistrySource::Https(base) => format!("{base}/{}", rel.trim_start_matches('/')),
        }
    }

    fn fetch_text(&self, rel: &str) -> Outcome<String> {
        match self.fetch_text_optional(rel)? {
            Some(text) => Ok(text),
            None => Err(CoreError::Registry(match &self.source {
                RegistrySource::Local(root) => {
                    format!("missing registry path {}", root.join(rel).display())
                }
                RegistrySource::Https(base) => {
                    format!(
                        "missing registry URL {base}/{}",
                        rel.trim_start_matches('/')
                    )
                }
            })),
        }
    }

    fn fetch_bytes_optional(&self, rel: &str) -> Outcome<Option<Vec<u8>>> {
        match &self.source {
            RegistrySource::Local(root) => {
                let path = root.join(rel);
                if !path.is_file() {
                    return Ok(None);
                }
                Ok(Some(fs::read(path)?))
            }
            RegistrySource::Https(base) => {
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
    tags: Vec<PackageTag>,
    #[serde(default)]
    aliases: Vec<PackageAlias>,
}

#[cfg(feature = "network")]
fn try_https_api_search(
    feed_base: &str,
    api: &ApiProtocolSpec,
    query: &str,
    tags: &[PackageTag],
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
    let mut url = format!(
        "{api_base}/{search_path}?q={}",
        encode_query_component(query.trim())
    );
    for tag in tags {
        url.push_str("&tag=");
        url.push_str(&encode_query_component(tag.as_str()));
    }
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
                aliases: item.aliases,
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

fn build_tag_index_from_summaries(packages: &[RegistrySummary]) -> Vec<TagIndexEntry> {
    let mut by_tag: BTreeMap<PackageTag, BTreeSet<PackageId>> = BTreeMap::new();
    for package in packages {
        for tag in &package.tags {
            by_tag
                .entry(tag.clone())
                .or_default()
                .insert(package.id.clone());
        }
    }
    by_tag
        .into_iter()
        .map(|(tag, packages)| TagIndexEntry {
            tag,
            packages: packages.into_iter().collect(),
        })
        .collect()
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
