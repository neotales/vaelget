//! Two-protocol (`api` + `flat`) v2 registry feed models, Cargo-style sharding,
//! zstd-compressed NDJSON catalog helpers, RFC-3339 expiry checks, and feed signing.

use std::io::{Cursor, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, FeedSignatureFile, Outcome, PackageAlias, PackageId, PackageTag, SigningKeyPair,
    TargetTriple, sha256_hex, validate_relative_path,
};
use vaelget_manifest::{PackageKind, VaelManifest};

use crate::PublishedVersion;

const MAX_CATALOG_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const FEED_ZSTD_LEVEL: i32 = 3;

/// Top-level `feed.json` discovery descriptor (`schema_version = 2`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedDescriptor {
    /// Registry feed schema version (`2`).
    pub schema_version: u32,
    /// Registry display name.
    pub name: String,
    /// Optional public HTTPS base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Monotonically increasing snapshot version (used for rollback detection).
    pub snapshot_version: u64,
    /// RFC-3339 UTC timestamp when this feed snapshot was generated.
    pub generated_at: String,
    /// Optional RFC-3339 UTC expiration timestamp (freeze-attack protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Optional server API protocol endpoints (for dynamic registries such as Vaelhoard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<ApiProtocolSpec>,
    /// Optional static flat-feed layout specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flat: Option<FlatProtocolSpec>,
}

/// Server-assisted `api` protocol endpoints advertised by `feed.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiProtocolSpec {
    /// Base URL for API calls (absolute HTTPS or relative to the feed URL).
    pub base_url: String,
    /// Search endpoint template relative to `base_url` (e.g. `api/search`).
    pub search: String,
    /// Per-package metadata endpoint template relative to `base_url` (e.g. `api/packages/{id}`).
    pub package: String,
    /// Optional advertised auth scheme (`bearer`, `oidc`, `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// Optional relative path to the approved alias index (`aliases.ndjson.zst`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliases: Option<String>,
    /// Optional relative path to the tag index (`tags.ndjson.zst`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<String>,
}

/// Static 3-tier `flat` protocol specification advertised by `feed.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlatProtocolSpec {
    /// Relative path to the Tier-1 zstd-compressed NDJSON catalog (`catalog.ndjson.zst`).
    pub catalog: String,
    /// Lowercase hex SHA-256 digest of the exact `catalog.ndjson.zst` bytes.
    pub catalog_sha256: String,
    /// Relative URL template for Tier-2 sharded package version indexes.
    pub index_template: String,
    /// Sharding scheme identifier (`cargo-2level`).
    pub shard_scheme: String,
    /// Canonical Tier-3 manifest format (`json`).
    pub manifest_format: String,
    /// Optional relative path to the approved alias index (`aliases.ndjson.zst`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliases: Option<String>,
    /// Lowercase hex SHA-256 digest of the exact `aliases.ndjson.zst` bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliases_sha256: Option<String>,
    /// Optional relative path to the tag index (`tags.ndjson.zst`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<String>,
    /// Lowercase hex SHA-256 digest of the exact `tags.ndjson.zst` bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags_sha256: Option<String>,
}

/// Tier-1 compact search catalog entry serialized as one line in `catalog.ndjson.zst`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntry {
    /// Validated package identifier.
    pub id: PackageId,
    /// Human-readable display name.
    pub name: String,
    /// Package kind (`package`, `meta`, or `external`).
    pub kind: PackageKind,
    /// Latest non-yanked SemVer version string.
    pub latest: String,
    /// Known target triples supported by the package.
    #[serde(default)]
    pub targets: Vec<TargetTriple>,
    /// Optional one-line description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Search tags.
    #[serde(default)]
    pub tags: Vec<PackageTag>,
    /// Approved short aliases targeting this package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<PackageAlias>,
    /// Highest capability demand risk across this package's latest version (`low`, `medium`, `high`).
    pub highest_risk: String,
    /// Lowercase hex SHA-256 digest of `index/<shard>/<id>.ndjson` (Merkle binding).
    pub index_sha256: String,
}

/// Tier-2 per-version line inside `index/<shard>/<id>.ndjson`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlatIndexVersion {
    /// SemVer version string.
    pub version: String,
    /// Package kind (`package`, `meta`, or `external`).
    pub kind: PackageKind,
    /// SHA-256 digest of the `.vpkg` archive (or canonical manifest JSON for `meta`/`external`).
    pub sha256: String,
    /// Relative artifact path inside the registry (for example `packages/<shard>/<id>/<id>-<ver>.vpkg`).
    pub artifact: String,
    /// Relative path to the canonical Tier-3 manifest (`packages/<shard>/<id>/vpkg.<version>.json`).
    pub manifest: String,
    /// Lowercase hex SHA-256 digest of the Tier-3 manifest JSON.
    pub manifest_sha256: String,
    /// Optional relative path to the detached `.vpkg.sig` file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// Supported target triples for this version.
    #[serde(default)]
    pub targets: Vec<TargetTriple>,
    /// Highest capability demand risk (`low`, `medium`, `high`).
    pub highest_risk: String,
    /// Whether this version is yanked.
    #[serde(default)]
    pub yanked: bool,
}

/// Result of an idempotent publish/crawl operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", content = "version", rename_all = "snake_case")]
pub enum PublishStatus {
    /// Package version was newly written or overwritten into the feed.
    Published(PublishedVersion),
    /// Identical `(id, version, sha256, manifest_sha256)` already existed; feed snapshot left untouched.
    Unchanged(PublishedVersion),
}

impl PublishStatus {
    /// Consumes the status and returns the underlying [`PublishedVersion`].
    pub fn into_version(self) -> PublishedVersion {
        match self {
            Self::Published(v) | Self::Unchanged(v) => v,
        }
    }

    /// Returns `true` when this publish changed feed contents.
    pub fn was_published(&self) -> bool {
        matches!(self, Self::Published(_))
    }
}

/// Full verification report produced by `RegistryClient::verify_feed`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeedVerifyReport {
    /// Registry display name from `feed.json`.
    pub name: String,
    /// Feed schema version (`2`).
    pub schema_version: u32,
    /// Snapshot counter recorded in `feed.json`.
    pub snapshot_version: u64,
    /// Snapshot generation timestamp.
    pub generated_at: String,
    /// Optional snapshot expiration timestamp.
    pub expires_at: Option<String>,
    /// Whether a detached `feed.json.sig` was verified against a trusted key.
    pub signature_verified: bool,
    /// Key ID of the verifying public key when `signature_verified == true`.
    pub verified_key_id: Option<String>,
    /// Number of packages verified in `catalog.ndjson.zst` and sharded `index/` files.
    pub package_count: usize,
    /// Verified SHA-256 digest of `catalog.ndjson.zst`.
    pub catalog_sha256: String,
    /// Number of approved aliases verified in `aliases.ndjson.zst`.
    pub alias_count: usize,
    /// Number of tags verified in `tags.ndjson.zst`.
    pub tag_count: usize,
}

/// One line in `aliases.ndjson.zst`: an approved alias bound to a package ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedAliasEntry {
    /// Approved short alias.
    pub alias: PackageAlias,
    /// Target package identifier.
    pub id: PackageId,
}

/// One line in `tags.ndjson.zst`: a tag and all package IDs carrying it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagIndexEntry {
    /// Search tag.
    pub tag: PackageTag,
    /// Sorted, deduplicated package IDs carrying this tag.
    pub packages: Vec<PackageId>,
}

/// Computes the scope-sharded Tier-2 path for `id`
/// (`index/<shard>/<scope>/<name>.ndjson`).
pub fn index_shard_rel_path(id: &PackageId) -> String {
    format!(
        "index/{}/{}/{}.ndjson",
        package_shard(id),
        id.scope(),
        id.name()
    )
}

/// Computes the 27-bucket `<scope>` shard (`"a"`..=`"z"`, or `"0"` for digits and other leading
/// bytes) for `id`.
pub fn package_shard(id: &PackageId) -> String {
    match id.scope().as_bytes().first() {
        Some(byte) if byte.is_ascii_lowercase() => char::from(*byte).to_string(),
        _ => "0".to_owned(),
    }
}

fn validate_version_for_path(version: &str) -> Outcome<()> {
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains('\0')
        || version.split('/').any(|segment| segment == "..")
        || Version::parse(version).is_err()
    {
        return Err(CoreError::Registry(format!(
            "invalid package version for registry path: {version:?}"
        )));
    }
    Ok(())
}

fn validated_package_path(rel: String, label: &str) -> Outcome<String> {
    validate_relative_path(&rel)
        .map_err(|error| CoreError::Registry(format!("invalid Tier-3 {label} path: {error}")))?;
    Ok(rel)
}

/// Computes the Tier-3 canonical manifest path for `id` and `version`
/// (`packages/<shard>/<id>/vpkg.<version>.json`).
///
/// Returns `Err(CoreError::Registry(_))` if `version` is not a valid SemVer
/// string or would produce an unsafe relative path.
pub fn package_manifest_rel_path(id: &PackageId, version: &str) -> Outcome<String> {
    validate_version_for_path(version)?;
    validated_package_path(
        format!(
            "packages/{}/{}/{}/vpkg.{version}.json",
            package_shard(id),
            id.scope(),
            id.name()
        ),
        "manifest",
    )
}

/// Computes the Tier-3 `.vpkg` archive path for `id` and `version`
/// (`packages/<shard>/<id>/<id>-<version>.vpkg`).
///
/// Returns `Err(CoreError::Registry(_))` if `version` is not a valid SemVer
/// string or would produce an unsafe relative path.
pub fn package_vpkg_rel_path(id: &PackageId, version: &str) -> Outcome<String> {
    validate_version_for_path(version)?;
    validated_package_path(
        format!(
            "packages/{}/{}/{}/{}-{version}.vpkg",
            package_shard(id),
            id.scope(),
            id.name(),
            id.name()
        ),
        "archive",
    )
}

/// Computes the Tier-3 detached `.vpkg.sig` path for `id` and `version`
/// (`packages/<shard>/<id>/<id>-<version>.vpkg.sig`).
///
/// Returns `Err(CoreError::Registry(_))` if `version` is not a valid SemVer
/// string or would produce an unsafe relative path.
pub fn package_sig_rel_path(id: &PackageId, version: &str) -> Outcome<String> {
    validate_version_for_path(version)?;
    validated_package_path(
        format!(
            "packages/{}/{}/{}/{}-{version}.vpkg.sig",
            package_shard(id),
            id.scope(),
            id.name(),
            id.name()
        ),
        "signature",
    )
}

/// Collects sorted target triples explicitly declared in a [`VaelManifest`].
pub fn collect_manifest_targets(manifest: &VaelManifest) -> Vec<TargetTriple> {
    let mut set = std::collections::BTreeSet::new();
    match manifest.package.kind {
        PackageKind::Meta => {
            for target in &manifest.targets {
                if let Ok(triple) = TargetTriple::new(target.os, target.arch, target.abi.clone()) {
                    set.insert(triple);
                }
            }
        }
        PackageKind::External => {
            for source in &manifest.sources {
                if let Ok(triple) = TargetTriple::new(source.os, source.arch, source.abi.clone()) {
                    set.insert(triple);
                }
            }
        }
        PackageKind::Package => {}
    }
    set.into_iter().collect()
}

/// Encodes sorted catalog entries into zstd-compressed NDJSON bytes.
pub fn encode_catalog_zst(entries: &[CatalogEntry]) -> Outcome<Vec<u8>> {
    let mut ndjson = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| CoreError::Registry(format!("failed to serialize catalog entry: {e}")))?;
        ndjson.push_str(&line);
        ndjson.push('\n');
    }
    zstd::stream::encode_all(Cursor::new(ndjson.as_bytes()), FEED_ZSTD_LEVEL)
        .map_err(|e| CoreError::Registry(format!("failed to zstd-compress catalog: {e}")))
}

/// Decompresses and parses `catalog.ndjson.zst`, enforcing an uncompressed byte cap.
pub fn decode_catalog_zst(bytes: &[u8]) -> Outcome<Vec<CatalogEntry>> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(bytes))
        .map_err(|e| CoreError::Registry(format!("invalid catalog.ndjson.zst stream: {e}")))?;
    let mut raw = Vec::new();
    decoder
        .take(MAX_CATALOG_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_CATALOG_DECOMPRESSED_BYTES {
        return Err(CoreError::Registry(
            "catalog.ndjson.zst exceeds decompressed size limit".to_owned(),
        ));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| CoreError::Registry("catalog.ndjson.zst is not valid UTF-8".to_owned()))?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: CatalogEntry = serde_json::from_str(trimmed)
            .map_err(|e| CoreError::Registry(format!("invalid catalog NDJSON line: {e}")))?;
        entries.push(entry);
    }
    Ok(entries)
}

fn decode_zst_lines<T: serde::de::DeserializeOwned>(bytes: &[u8], label: &str) -> Outcome<Vec<T>> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(bytes))
        .map_err(|e| CoreError::Registry(format!("invalid {label} stream: {e}")))?;
    let mut raw = Vec::new();
    decoder
        .take(MAX_CATALOG_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_CATALOG_DECOMPRESSED_BYTES {
        return Err(CoreError::Registry(format!(
            "{label} exceeds decompressed size limit"
        )));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| CoreError::Registry(format!("{label} is not valid UTF-8")))?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: T = serde_json::from_str(trimmed)
            .map_err(|e| CoreError::Registry(format!("invalid {label} NDJSON line: {e}")))?;
        entries.push(entry);
    }
    Ok(entries)
}

fn encode_zst_lines<T: Serialize>(entries: &[T], label: &str) -> Outcome<Vec<u8>> {
    let mut ndjson = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| CoreError::Registry(format!("failed to serialize {label}: {e}")))?;
        ndjson.push_str(&line);
        ndjson.push('\n');
    }
    zstd::stream::encode_all(Cursor::new(ndjson.as_bytes()), FEED_ZSTD_LEVEL)
        .map_err(|e| CoreError::Registry(format!("failed to zstd-compress {label}: {e}")))
}

/// Encodes approved aliases into zstd-compressed NDJSON bytes, rejecting duplicates.
pub fn encode_aliases_zst(entries: &[ApprovedAliasEntry]) -> Outcome<Vec<u8>> {
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        if !seen.insert(entry.alias.as_str()) {
            return Err(CoreError::Registry(format!(
                "duplicate approved alias `{}`",
                entry.alias
            )));
        }
    }
    encode_zst_lines(entries, "aliases.ndjson.zst")
}

/// Decompresses and parses `aliases.ndjson.zst`, rejecting duplicate aliases.
pub fn decode_aliases_zst(bytes: &[u8]) -> Outcome<Vec<ApprovedAliasEntry>> {
    let entries: Vec<ApprovedAliasEntry> = decode_zst_lines(bytes, "aliases.ndjson.zst")?;
    let mut seen = std::collections::BTreeSet::new();
    for entry in &entries {
        if !seen.insert(entry.alias.as_str()) {
            return Err(CoreError::Registry(format!(
                "duplicate approved alias `{}`",
                entry.alias
            )));
        }
    }
    Ok(entries)
}

/// Encodes tag index entries into zstd-compressed NDJSON bytes, rejecting duplicates.
pub fn encode_tags_zst(entries: &[TagIndexEntry]) -> Outcome<Vec<u8>> {
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        if !seen.insert(entry.tag.as_str()) {
            return Err(CoreError::Registry(format!(
                "duplicate tag index entry `{}`",
                entry.tag
            )));
        }
    }
    encode_zst_lines(entries, "tags.ndjson.zst")
}

/// Decompresses and parses `tags.ndjson.zst`, rejecting duplicate tags.
pub fn decode_tags_zst(bytes: &[u8]) -> Outcome<Vec<TagIndexEntry>> {
    let entries: Vec<TagIndexEntry> = decode_zst_lines(bytes, "tags.ndjson.zst")?;
    let mut seen = std::collections::BTreeSet::new();
    for entry in &entries {
        if !seen.insert(entry.tag.as_str()) {
            return Err(CoreError::Registry(format!(
                "duplicate tag index entry `{}`",
                entry.tag
            )));
        }
    }
    Ok(entries)
}

/// Builds the deterministic tag index from catalog entries.
///
/// Entries are sorted by tag, and each entry's package IDs are deduplicated
/// and sorted by [`PackageId`].
pub fn build_tag_index(catalog: &[CatalogEntry]) -> Vec<TagIndexEntry> {
    let mut by_tag: std::collections::BTreeMap<PackageTag, std::collections::BTreeSet<PackageId>> =
        std::collections::BTreeMap::new();
    for entry in catalog {
        for tag in &entry.tags {
            by_tag
                .entry(tag.clone())
                .or_default()
                .insert(entry.id.clone());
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

/// Encodes sharded [`FlatIndexVersion`] lines into deterministic NDJSON bytes.
pub fn encode_ndjson_versions(versions: &[FlatIndexVersion]) -> Outcome<Vec<u8>> {
    let mut ndjson = String::new();
    for ver in versions {
        let line = serde_json::to_string(ver)
            .map_err(|e| CoreError::Registry(format!("failed to serialize index line: {e}")))?;
        ndjson.push_str(&line);
        ndjson.push('\n');
    }
    Ok(ndjson.into_bytes())
}

/// Parses sharded [`FlatIndexVersion`] lines from NDJSON text.
pub fn decode_ndjson_versions(raw: &str) -> Outcome<Vec<FlatIndexVersion>> {
    let mut versions = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: FlatIndexVersion = serde_json::from_str(trimmed)
            .map_err(|e| CoreError::Registry(format!("invalid package index NDJSON line: {e}")))?;
        versions.push(entry);
    }
    Ok(versions)
}

/// Signs `feed.json` at `root` with `key` (optionally updating `expires_at` first) and writes
/// a multi-signature-capable `feed.json.sig`.
///
/// Both files are committed through the anchored no-follow write-ahead protocol under the
/// exclusive `.vaelget-feed.lock`, and the signature covers the exact serialized
/// `feed.json` bytes written in the same transaction.
pub fn sign_feed(
    root: &Path,
    key: &SigningKeyPair,
    expires_in_secs: Option<u64>,
) -> Outcome<FeedDescriptor> {
    let root_fs = crate::RegistryFs::open(root)?;
    let _lock = root_fs.lock_exclusive()?;
    crate::recover_feed_txn(&root_fs)?;
    let feed_rel = Path::new("feed.json");
    let original_bytes = root_fs
        .read_optional(feed_rel, "feed.json")?
        .ok_or_else(|| CoreError::Registry(format!("missing feed.json: {}", root.display())))?;
    let mut desc: FeedDescriptor = serde_json::from_slice(&original_bytes)
        .map_err(|e| CoreError::Registry(format!("invalid feed.json: {e}")))?;
    if desc.schema_version != 2 {
        return Err(CoreError::Registry(
            "only schema_version = 2 feed.json can be signed".to_owned(),
        ));
    }
    let mut writes = Vec::new();
    let feed_bytes = if let Some(ttl) = expires_in_secs {
        let now = now_epoch_secs();
        desc.snapshot_version = desc.snapshot_version.saturating_add(1);
        desc.generated_at = format_epoch_rfc3339(now);
        desc.expires_at = Some(format_epoch_rfc3339(now.saturating_add(ttl)));
        let encoded = serde_json::to_vec_pretty(&desc)
            .map_err(|e| CoreError::Registry(format!("failed to encode feed.json: {e}")))?;
        writes.push(crate::FeedWrite {
            rel: feed_rel.to_path_buf(),
            label: "feed.json",
            bytes: encoded.clone(),
        });
        encoded
    } else {
        original_bytes
    };
    let env = key.sign_feed_bytes(&feed_bytes)?;
    let sig_file = FeedSignatureFile::from_bundle(vec![env]);
    let sig_json = serde_json::to_string_pretty(&sig_file)
        .map_err(|e| CoreError::Registry(format!("failed to serialize feed.json.sig: {e}")))?;
    writes.push(crate::FeedWrite {
        rel: Path::new("feed.json.sig").to_path_buf(),
        label: "feed.json.sig",
        bytes: sig_json.into_bytes(),
    });
    crate::commit_feed_files_wal(&root_fs, &writes)?;
    Ok(desc)
}

/// Updates `expires_at` (and bumps `snapshot_version` + `generated_at`) on an unsigned `feed.json`.
///
/// Runs under the exclusive `.vaelget-feed.lock` and commits through the anchored no-follow
/// write-ahead protocol.
pub fn update_feed_expiry(root: &Path, expires_in_secs: u64) -> Outcome<FeedDescriptor> {
    let root_fs = crate::RegistryFs::open(root)?;
    let _lock = root_fs.lock_exclusive()?;
    crate::recover_feed_txn(&root_fs)?;
    let feed_rel = Path::new("feed.json");
    let raw = root_fs
        .read_optional(feed_rel, "feed.json")?
        .ok_or_else(|| CoreError::Registry(format!("missing feed.json: {}", root.display())))?;
    let mut desc: FeedDescriptor = serde_json::from_slice(&raw)
        .map_err(|e| CoreError::Registry(format!("invalid feed.json: {e}")))?;
    if desc.schema_version != 2 {
        return Err(CoreError::Registry(
            "unsupported feed schema_version".to_owned(),
        ));
    }
    let now = now_epoch_secs();
    desc.snapshot_version = desc.snapshot_version.saturating_add(1);
    desc.generated_at = format_epoch_rfc3339(now);
    desc.expires_at = Some(format_epoch_rfc3339(now.saturating_add(expires_in_secs)));
    let encoded = serde_json::to_vec_pretty(&desc)
        .map_err(|e| CoreError::Registry(format!("failed to serialize feed.json: {e}")))?;
    let writes = vec![crate::FeedWrite {
        rel: feed_rel.to_path_buf(),
        label: "feed.json",
        bytes: encoded,
    }];
    crate::commit_feed_files_wal(&root_fs, &writes)?;
    Ok(desc)
}

/// Parses a human-friendly TTL duration like `30s`, `15m`, `24h`, `14d`, `2w` (or bare seconds).
pub fn parse_duration_spec(spec: &str) -> Outcome<u64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Registry("duration cannot be empty".to_owned()));
    }
    let (digits, mult) = if let Some(n) = trimmed.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = trimmed.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = trimmed.strip_suffix('h') {
        (n, 3600u64)
    } else if let Some(n) = trimmed.strip_suffix('d') {
        (n, 86_400u64)
    } else if let Some(n) = trimmed.strip_suffix('w') {
        (n, 7 * 86_400u64)
    } else {
        (trimmed, 1u64)
    };
    let count: u64 = digits
        .parse()
        .map_err(|_| CoreError::Registry(format!("invalid duration {spec:?}")))?;
    if count == 0 {
        return Err(CoreError::Registry(
            "duration must be greater than zero".to_owned(),
        ));
    }
    count
        .checked_mul(mult)
        .ok_or_else(|| CoreError::Registry("duration overflows u64".to_owned()))
}

/// Returns current UNIX epoch seconds.
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Returns the current UTC timestamp formatted as RFC-3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_rfc3339_utc() -> String {
    format_epoch_rfc3339(now_epoch_secs())
}

/// Formats UNIX epoch seconds as RFC-3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_epoch_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Parses an RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `+00:00`) into UNIX epoch seconds.
pub fn parse_rfc3339_utc(raw: &str) -> Outcome<u64> {
    let s = raw
        .trim()
        .strip_suffix('Z')
        .or_else(|| raw.trim().strip_suffix("+00:00"))
        .ok_or_else(|| {
            CoreError::Registry(format!("expected UTC RFC-3339 timestamp, got {raw:?}"))
        })?;
    let (date_part, time_part) = s
        .split_once('T')
        .ok_or_else(|| CoreError::Registry(format!("invalid RFC-3339 timestamp {raw:?}")))?;
    let time_no_frac = time_part.split('.').next().unwrap_or(time_part);
    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts
        .next()
        .and_then(|p| (p.len() == 4).then(|| p.parse().ok()).flatten())
        .ok_or_else(|| CoreError::Registry(format!("invalid date in timestamp {raw:?}")))?;
    let month: u32 = d_parts
        .next()
        .and_then(|p| (p.len() == 2).then(|| p.parse().ok()).flatten())
        .ok_or_else(|| CoreError::Registry(format!("invalid month in timestamp {raw:?}")))?;
    let day: u32 = d_parts
        .next()
        .and_then(|p| (p.len() == 2).then(|| p.parse().ok()).flatten())
        .ok_or_else(|| CoreError::Registry(format!("invalid day in timestamp {raw:?}")))?;
    if d_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(CoreError::Registry(format!(
            "invalid calendar date in timestamp {raw:?}"
        )));
    }
    let mut t_parts = time_no_frac.split(':');
    let hour: u64 = t_parts
        .next()
        .and_then(|p| (p.len() == 2).then(|| p.parse().ok()).flatten())
        .ok_or_else(|| CoreError::Registry(format!("invalid hour in timestamp {raw:?}")))?;
    let min: u64 = t_parts
        .next()
        .and_then(|p| (p.len() == 2).then(|| p.parse().ok()).flatten())
        .ok_or_else(|| CoreError::Registry(format!("invalid minute in timestamp {raw:?}")))?;
    let sec: u64 = t_parts
        .next()
        .and_then(|p| (p.len() == 2).then(|| p.parse().ok()).flatten())
        .ok_or_else(|| CoreError::Registry(format!("invalid second in timestamp {raw:?}")))?;
    if t_parts.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return Err(CoreError::Registry(format!(
            "invalid time in timestamp {raw:?}"
        )));
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(CoreError::Registry(format!(
            "pre-epoch timestamp is unsupported: {raw:?}"
        )));
    }
    Ok((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Computes canonical SHA-256 for an arbitrary byte slice in feed utilities.
pub fn bytes_sha256_hex(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}
