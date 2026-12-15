//! Recursive, symlink-safe directory crawler and cron-friendly flat-feed indexer
//! for `vget registry index`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use tempfile::tempdir;
use vaelget_core::{CoreError, Outcome, PackageId, SigningKeyPair};
use vaelget_manifest::{ManifestFormat, PackageKind, VaelManifest};
use vaelget_registry::{
    FeedDescriptor, PublishStatus, PublishedVersion, init_registry,
    publish_manifest_value_idempotent, publish_vpkg_idempotent, set_package_latest, sign_feed,
    update_feed_expiry,
};
use vaelget_script::{
    ConfigOutputKind, ScriptOptions, eval_config_output_file, find_config_script_in_dir,
};
use vaelget_vpkg::{VpkgBuilder, discover_declarative_manifest, sign_artifact_file};

use crate::{attach_default_dirs, build_bundle_vpkg};

const MAX_CRAWL_DEPTH: usize = 16;

/// Configuration options for `vget registry index`.
pub struct RegistryIndexOptions<'a> {
    /// Curated package source tree or release directory.
    pub source: &'a Path,
    /// Destination flat-feed directory (initialized automatically when empty/missing).
    pub out: &'a Path,
    /// Registry display name when initializing a new feed.
    pub name: &'a str,
    /// Optional public HTTPS base URL recorded when initializing a new feed.
    pub base_url: Option<&'a str>,
    /// Allow overwriting an existing `(id, version)` when content changed.
    pub force: bool,
    /// `ctx.vars` values forwarded to evaluated `vpkg.ts` / `vpkg.vts` configs.
    pub vars: BTreeMap<String, String>,
    /// Optional Ed25519 signing key for `feed.json.sig` (and `.vpkg.sig` when `sign_packages` is true).
    pub sign_key: Option<&'a SigningKeyPair>,
    /// When `true` alongside `sign_key`, also sign newly packed `.vpkg` archives.
    pub sign_packages: bool,
    /// Optional snapshot validity TTL in seconds for `feed.json` (`expires_at`).
    pub expires_in_secs: Option<u64>,
}

/// Summary of one package version processed by the crawler.
#[derive(Clone, Debug, Serialize)]
pub struct IndexedPackageRecord {
    /// Package identifier.
    pub id: String,
    /// SemVer version.
    pub version: String,
    /// Package kind (`package`, `meta`, or `external`).
    pub kind: PackageKind,
    /// Relative artifact path inside the feed.
    pub artifact: String,
    /// SHA-256 digest of the indexed artifact/manifest.
    pub sha256: String,
    /// Path inside the crawled source tree that produced this item.
    pub source: String,
}

/// Record of a package whose catalog `latest` version was updated in this run.
#[derive(Clone, Debug, Serialize)]
pub struct LatestUpdateRecord {
    /// Package identifier.
    pub id: String,
    /// New catalog `latest` version.
    pub latest: String,
}

/// Summary of a file or directory intentionally skipped during crawling.
#[derive(Clone, Debug, Serialize)]
pub struct SkippedCrawlEntry {
    /// Source path skipped.
    pub path: String,
    /// Short explanation.
    pub reason: String,
}

/// Complete report emitted by `vget registry index`.
#[derive(Clone, Debug, Serialize)]
pub struct RegistryIndexReport {
    /// Path to the resulting feed root.
    pub feed: String,
    /// Newly indexed or overwritten package versions.
    pub indexed: Vec<IndexedPackageRecord>,
    /// Identical package versions skipped for cron idempotency.
    pub unchanged: Vec<IndexedPackageRecord>,
    /// Packages whose explicit catalog `latest` was changed in this run.
    pub latest_updated: Vec<LatestUpdateRecord>,
    /// Non-package entries cleanly ignored during traversal.
    pub skipped: Vec<SkippedCrawlEntry>,
    /// Final feed snapshot version counter.
    pub snapshot_version: u64,
    /// Final SHA-256 digest of `catalog.ndjson.zst`.
    pub catalog_sha256: String,
    /// Whether `feed.json.sig` was written in this run.
    pub signed: bool,
    /// Snapshot expiration timestamp if set.
    pub expires_at: Option<String>,
}

/// Crawls `opts.source` deterministically and indexes all discovered packages, configs, and
/// manifests into the v2 canonical-JSON flat feed at `opts.out`.
pub fn index_directory_into_feed(opts: &RegistryIndexOptions<'_>) -> Outcome<RegistryIndexReport> {
    let src_meta = fs::symlink_metadata(opts.source).map_err(|e| {
        CoreError::Registry(format!(
            "cannot inspect source directory {}: {e}",
            opts.source.display()
        ))
    })?;
    if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
        return Err(CoreError::Registry(format!(
            "index source {} must be a real non-symlink directory",
            opts.source.display()
        )));
    }

    if !opts.out.join("feed.json").is_file() && !opts.out.join("registry.toml").is_file() {
        init_registry(opts.out, opts.name, opts.base_url)?;
    }

    let excluded_out = canonical_or_normalized(opts.out);
    let mut ctx = CrawlContext {
        opts,
        excluded_out,
        indexed: Vec::new(),
        unchanged: Vec::new(),
        latest_updated: Vec::new(),
        skipped: Vec::new(),
    };
    ctx.walk_dir(opts.source, 0)?;

    let signed = if let Some(key) = opts.sign_key {
        sign_feed(opts.out, key, opts.expires_in_secs)?;
        true
    } else if let Some(ttl) = opts.expires_in_secs {
        update_feed_expiry(opts.out, ttl)?;
        false
    } else {
        false
    };

    let feed_path = opts.out.join("feed.json");
    let (snapshot_version, catalog_sha256, expires_at) = if feed_path.is_file() {
        let raw = fs::read(&feed_path)?;
        let desc: FeedDescriptor = serde_json::from_slice(&raw)
            .map_err(|e| CoreError::Registry(format!("invalid feed.json: {e}")))?;
        let cat_sha = desc
            .flat
            .as_ref()
            .map(|f| f.catalog_sha256.clone())
            .unwrap_or_default();
        (desc.snapshot_version, cat_sha, desc.expires_at)
    } else {
        (0, String::new(), None)
    };

    Ok(RegistryIndexReport {
        feed: opts.out.to_string_lossy().into_owned(),
        indexed: ctx.indexed,
        unchanged: ctx.unchanged,
        latest_updated: ctx.latest_updated,
        skipped: ctx.skipped,
        snapshot_version,
        catalog_sha256,
        signed,
        expires_at,
    })
}

struct CrawlContext<'a> {
    opts: &'a RegistryIndexOptions<'a>,
    excluded_out: PathBuf,
    indexed: Vec<IndexedPackageRecord>,
    unchanged: Vec<IndexedPackageRecord>,
    latest_updated: Vec<LatestUpdateRecord>,
    skipped: Vec<SkippedCrawlEntry>,
}

impl CrawlContext<'_> {
    fn walk_dir(&mut self, dir: &Path, depth: usize) -> Outcome<()> {
        if depth > MAX_CRAWL_DEPTH {
            self.skipped.push(SkippedCrawlEntry {
                path: dir.to_string_lossy().into_owned(),
                reason: "maximum crawl depth reached".to_owned(),
            });
            return Ok(());
        }
        if canonical_or_normalized(dir) == self.excluded_out {
            return Ok(());
        }

        // Canonical entrypoint precedence:
        //   1. Config script (`vpkg.vts` > `vpkg.ts`/`mts` > `vpkg.js`/`mjs`)
        //   2. Declarative manifest (`vpkg.json` > `vpkg.toml` > `vpkg.yaml`/`yml`)
        //   3. Standalone `.vpkg` archives and standalone `meta`/`external` manifests
        if let Some(cfg_path) = find_config_script_in_dir(dir) {
            self.index_config_script(dir, &cfg_path)?;
            self.index_dir_vpkg_files(dir)?;
            self.recurse_subdirs(dir, depth, true)?;
            return Ok(());
        }

        if let Some(manifest_path) = discover_declarative_manifest(dir) {
            self.index_declarative_package(dir, &manifest_path)?;
            self.index_dir_vpkg_files(dir)?;
            self.recurse_subdirs(dir, depth, true)?;
            return Ok(());
        }

        self.index_dir_vpkg_files(dir)?;
        self.index_standalone_manifests(dir)?;
        self.recurse_subdirs(dir, depth, false)
    }

    fn index_config_script(&mut self, dir: &Path, cfg_path: &Path) -> Outcome<()> {
        let eval =
            eval_config_output_file(cfg_path, self.opts.vars.clone(), &ScriptOptions::default())?;
        match eval.kind {
            ConfigOutputKind::MachineProfile(_) => {
                self.skipped.push(SkippedCrawlEntry {
                    path: cfg_path.to_string_lossy().into_owned(),
                    reason: "machine DSC profile".to_owned(),
                });
            }
            ConfigOutputKind::Single(manifest) => {
                self.publish_evaluated_manifest(dir, cfg_path, *manifest)?;
            }
            ConfigOutputKind::Bundle(bundle) => {
                let latest_package_id = if let Some(ref _latest_ver) = bundle.latest {
                    let mut ids = BTreeSet::new();
                    for entry in &bundle.packages {
                        ids.insert(entry.manifest.package.id.as_str().to_owned());
                    }
                    if ids.len() != 1 {
                        return Err(CoreError::Manifest(format!(
                            "bundle with explicit `latest` must contain a single package id (found: {})",
                            ids.into_iter().collect::<Vec<_>>().join(", ")
                        )));
                    }
                    let id_str = ids.into_iter().next().expect("single id exists");
                    Some(PackageId::new(&id_str)?)
                } else {
                    None
                };
                let stage = tempdir()?;
                for entry in &bundle.packages {
                    match entry.manifest.package.kind {
                        PackageKind::Package => {
                            let vpkg_path = stage.path().join(format!(
                                "{}-{}.vpkg",
                                entry.manifest.package.id, entry.manifest.package.version
                            ));
                            build_bundle_vpkg(dir, entry, &vpkg_path)?;
                            if self.opts.sign_packages
                                && let Some(key) = self.opts.sign_key
                            {
                                sign_artifact_file(&vpkg_path, key, None)?;
                            }
                            let status = publish_vpkg_idempotent(
                                self.opts.out,
                                &vpkg_path,
                                self.opts.force,
                            )?;
                            self.record_status(
                                entry.manifest.package.id.as_str(),
                                status,
                                cfg_path,
                            );
                        }
                        PackageKind::External | PackageKind::Meta => {
                            let status = publish_manifest_value_idempotent(
                                self.opts.out,
                                &entry.manifest,
                                self.opts.force,
                            )?;
                            self.record_status(
                                entry.manifest.package.id.as_str(),
                                status,
                                cfg_path,
                            );
                        }
                    }
                }
                if let (Some(pkg_id), Some(latest_ver)) =
                    (latest_package_id.as_ref(), bundle.latest.as_ref())
                    && set_package_latest(self.opts.out, pkg_id, latest_ver)?
                {
                    self.latest_updated.push(LatestUpdateRecord {
                        id: pkg_id.as_str().to_owned(),
                        latest: latest_ver.clone(),
                    });
                }
                if let Some(ref meta) = bundle.meta {
                    let status =
                        publish_manifest_value_idempotent(self.opts.out, meta, self.opts.force)?;
                    self.record_status(meta.package.id.as_str(), status, cfg_path);
                }
            }
        }
        Ok(())
    }

    fn index_declarative_package(&mut self, dir: &Path, manifest_path: &Path) -> Outcome<()> {
        let raw = fs::read_to_string(manifest_path)?;
        let format = ManifestFormat::from_path(manifest_path)?;
        let manifest = VaelManifest::parse(&raw, format)?;
        self.publish_evaluated_manifest(dir, manifest_path, manifest)
    }

    fn publish_evaluated_manifest(
        &mut self,
        dir: &Path,
        source_path: &Path,
        manifest: VaelManifest,
    ) -> Outcome<()> {
        let pkg_id = manifest.package.id.as_str().to_owned();
        if manifest.package.kind == PackageKind::Package {
            let stage = tempdir()?;
            let mut builder = VpkgBuilder::from_manifest_json(manifest.clone())?;
            attach_default_dirs(&mut builder, dir)?;
            let vpkg_path = stage.path().join(format!(
                "{}-{}.vpkg",
                manifest.package.id, manifest.package.version
            ));
            builder.write_file(&vpkg_path)?;
            if self.opts.sign_packages
                && let Some(key) = self.opts.sign_key
            {
                sign_artifact_file(&vpkg_path, key, None)?;
            }
            let status = publish_vpkg_idempotent(self.opts.out, &vpkg_path, self.opts.force)?;
            self.record_status(&pkg_id, status, source_path);
        } else {
            let status =
                publish_manifest_value_idempotent(self.opts.out, &manifest, self.opts.force)?;
            self.record_status(&pkg_id, status, source_path);
        }
        Ok(())
    }

    fn index_dir_vpkg_files(&mut self, dir: &Path) -> Outcome<()> {
        for path in sorted_regular_files(dir)? {
            if path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("vpkg"))
            {
                let id = vaelget_vpkg::inspect(&path)?.manifest.package.id;
                let status = publish_vpkg_idempotent(self.opts.out, &path, self.opts.force)?;
                self.record_status(id.as_str(), status, &path);
            }
        }
        Ok(())
    }

    fn index_standalone_manifests(&mut self, dir: &Path) -> Outcome<()> {
        for path in sorted_regular_files(dir)? {
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if is_non_package_filename(name) {
                if name.to_ascii_lowercase().starts_with("machine.") {
                    self.skipped.push(SkippedCrawlEntry {
                        path: path.to_string_lossy().into_owned(),
                        reason: "machine DSC profile".to_owned(),
                    });
                }
                continue;
            }
            let Ok(format) = ManifestFormat::from_path(&path) else {
                continue;
            };
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            match VaelManifest::parse(&raw, format) {
                Ok(manifest) if manifest.package.kind != PackageKind::Package => {
                    let pkg_id = manifest.package.id.as_str().to_owned();
                    let status = publish_manifest_value_idempotent(
                        self.opts.out,
                        &manifest,
                        self.opts.force,
                    )?;
                    self.record_status(&pkg_id, status, &path);
                }
                Ok(_) => {
                    self.skipped.push(SkippedCrawlEntry {
                        path: path.to_string_lossy().into_owned(),
                        reason: "standalone package manifest requires vpkg.* entrypoint".to_owned(),
                    });
                }
                Err(_) => {
                    self.skipped.push(SkippedCrawlEntry {
                        path: path.to_string_lossy().into_owned(),
                        reason: "not a VaelManifest document".to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    fn recurse_subdirs(
        &mut self,
        dir: &Path,
        depth: usize,
        has_package_entrypoint: bool,
    ) -> Outcome<()> {
        let mut children = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if should_skip_dir_name(name, has_package_entrypoint) {
                continue;
            }
            children.push(path);
        }
        children.sort();
        for child in children {
            self.walk_dir(&child, depth + 1)?;
        }
        Ok(())
    }

    fn record_status(&mut self, id: &str, status: PublishStatus, source: &Path) {
        let (published, ver) = match status {
            PublishStatus::Published(v) => (true, v),
            PublishStatus::Unchanged(v) => (false, v),
        };
        let record = to_indexed_record(id, ver, source);
        if published {
            self.indexed.push(record);
        } else {
            self.unchanged.push(record);
        }
    }
}

fn to_indexed_record(id: &str, ver: PublishedVersion, source: &Path) -> IndexedPackageRecord {
    IndexedPackageRecord {
        id: id.to_owned(),
        version: ver.version,
        kind: ver.kind,
        artifact: ver.artifact,
        sha256: ver.sha256,
        source: source.to_string_lossy().into_owned(),
    }
}

fn sorted_regular_files(dir: &Path) -> Outcome<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        files.push(path);
    }
    files.sort();
    Ok(files)
}

fn should_skip_dir_name(name: &str, has_package_entrypoint: bool) -> bool {
    if name.starts_with('.') || matches!(name, "node_modules" | "target" | "__pycache__") {
        return true;
    }
    has_package_entrypoint && matches!(name, "bin" | "files" | "scripts" | "dist" | "targets")
}

fn is_non_package_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with('.')
        || lower.starts_with("machine.")
        || BTreeSet::from([
            "feed.json",
            "registry.toml",
            "cargo.toml",
            "package.json",
            "tsconfig.json",
            "deno.json",
            "vael.json",
            "vael.jsonc",
        ])
        .contains(lower.as_str())
}

fn canonical_or_normalized(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    })
}
