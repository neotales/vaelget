//! Static-hostable `.vpkg` and cross-platform manifest registry.
//!
//! Layout:
//! - `registry.toml` — registry metadata and index catalog
//! - `index/<prefix>/<pkg-id>.toml` — per-package version & target index
//! - `packages/<pkg-id>/<version>/<artifact>` — `.vpkg` archive or manifest
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, Outcome, PackageId, TargetTriple, sha256_hex, validate_relative_path,
};
use vaelget_manifest::{
    DependencySpec, ExternalSource, ManifestFormat, OspmTarget, PackageKind, VaelManifest,
};
use vaelget_vpkg::inspect;

const MAX_META_DEPTH: usize = 8;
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
    /// Relative path inside the registry (`packages/<id>/<version>/...`).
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
    /// Selected registry version.
    pub version: String,
    /// Target-specific artifact.
    pub artifact: ResolvedArtifact,
    /// Selected package manifest.
    pub manifest: Option<VaelManifest>,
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

type Requirements = BTreeMap<PackageId, Vec<String>>;

struct GraphPass<'a> {
    client: &'a RegistryClient,
    target: &'a TargetTriple,
    available: BTreeSet<PackageId>,
    selected: &'a BTreeMap<PackageId, String>,
    requirements: Requirements,
    nodes: BTreeMap<PackageId, ResolvedGraphNode>,
    path: Vec<PackageId>,
    local_root: Option<PackageId>,
    cycle: Option<String>,
}

impl GraphPass<'_> {
    fn visit(&mut self, id: &PackageId, requirement: Option<&str>, optional: bool) -> Outcome<()> {
        if optional && self.local_root.as_ref() != Some(id) && !self.available.contains(id) {
            return Ok(());
        }
        let req = requirement.unwrap_or("*");
        let parsed_req = VersionReq::parse(req)
            .map_err(|e| CoreError::Registry(format!("invalid version req {req:?}: {e}")))?;
        if self.local_root.as_ref() != Some(id) {
            self.requirements
                .entry(id.clone())
                .or_default()
                .push(req.to_owned());
        }
        if let Some(pos) = self.path.iter().position(|item| item == id) {
            let mut cycle: Vec<_> = self.path[pos..].iter().map(ToString::to_string).collect();
            cycle.push(id.to_string());
            self.cycle.get_or_insert_with(|| cycle.join(" -> "));
            return Ok(());
        }
        if self.nodes.contains_key(id) {
            return Ok(());
        }
        let index = self.client.show(id)?;
        if index.id != *id {
            return Err(CoreError::Registry(format!("index id mismatch for {id}")));
        }
        let selected = self
            .selected
            .get(id)
            .and_then(|version| {
                index
                    .versions
                    .iter()
                    .find(|v| !v.yanked && &v.version == version)
            })
            .or_else(|| {
                index
                    .versions
                    .iter()
                    .filter(|v| !v.yanked)
                    .filter_map(|v| Version::parse(&v.version).ok().map(|ver| (ver, v)))
                    .filter(|(version, _)| parsed_req.matches(version))
                    .max_by(|a, b| a.0.cmp(&b.0))
                    .map(|(_, v)| v)
            })
            .ok_or_else(|| {
                CoreError::Registry(format!("no non-yanked version for {id} matching {req}"))
            })?;
        let manifest = VaelManifest::parse(&selected.manifest_toml, ManifestFormat::Toml)?;
        if manifest.package.id != *id || manifest.package.version != selected.version {
            return Err(CoreError::Registry(format!(
                "manifest identity mismatch for {id}"
            )));
        }
        let artifact =
            self.client
                .resolve(id, Some(&format!("={}", selected.version)), self.target)?;
        let dependencies: Vec<_> = manifest
            .active_dependencies(self.target)
            .into_iter()
            .cloned()
            .collect();
        self.path.push(id.clone());
        for dep in &dependencies {
            self.visit(&dep.id, dep.version_req.as_deref(), dep.optional)?;
        }
        self.path.pop();
        self.nodes.insert(
            id.clone(),
            ResolvedGraphNode {
                id: id.clone(),
                version: selected.version.clone(),
                artifact,
                manifest: Some(manifest),
                dependencies,
                is_root: false,
                already_installed_version: None,
            },
        );
        Ok(())
    }
}

/// Initializes a new local static registry directory at `root`.
pub fn init_registry(root: &Path, name: &str, base_url: Option<&str>) -> Outcome<()> {
    if name.trim().is_empty() {
        return Err(CoreError::Registry(
            "registry name cannot be empty".to_owned(),
        ));
    }
    fs::create_dir_all(root.join("index"))?;
    fs::create_dir_all(root.join("packages"))?;
    let meta = RegistryMetadata {
        schema_version: 1,
        name: name.trim().to_owned(),
        base_url: base_url.map(|s| s.trim_end_matches('/').to_owned()),
        packages: Vec::new(),
    };
    write_toml(&root.join("registry.toml"), &meta)
}

/// Publishes a `.vpkg` archive into a local registry directory.
pub fn publish_vpkg(root: &Path, vpkg_path: &Path, force: bool) -> Outcome<PublishedVersion> {
    let info = inspect(vpkg_path)?;
    if info.manifest.package.kind != PackageKind::Package {
        return Err(CoreError::Registry(
            "publish_vpkg expects a kind = \"package\" archive".to_owned(),
        ));
    }
    let bytes = fs::read(vpkg_path)?;
    let sha256 = sha256_hex(&bytes);
    let id = &info.manifest.package.id;
    let ver = &info.manifest.package.version;
    let rel_artifact = format!("packages/{}/{}/{}-{}.vpkg", id, ver, id, ver);
    let dest = root.join(&rel_artifact);
    if dest.exists() && !force {
        return Err(CoreError::Registry(format!(
            "artifact {rel_artifact} already exists (pass --force to overwrite)"
        )));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dest, &bytes)?;

    let manifest_toml = toml::to_string_pretty(&info.manifest)
        .map_err(|e| CoreError::Registry(format!("failed to serialize manifest: {e}")))?;

    let entry = PublishedVersion {
        version: ver.clone(),
        kind: PackageKind::Package,
        sha256,
        artifact: rel_artifact,
        manifest_toml,
        targets: Vec::new(),
        yanked: false,
    };
    upsert_index(root, &info.manifest, entry.clone(), force)?;
    Ok(entry)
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
    manifest.validate()?;
    if manifest.package.kind == PackageKind::Package {
        return Err(CoreError::Registry(
            "kind = \"package\" must be packed into .vpkg and published with publish_vpkg"
                .to_owned(),
        ));
    }
    let manifest_toml = toml::to_string_pretty(manifest)
        .map_err(|e| CoreError::Registry(format!("failed to serialize manifest: {e}")))?;
    let sha256 = sha256_hex(manifest_toml.as_bytes());
    let id = &manifest.package.id;
    let ver = &manifest.package.version;
    let rel_artifact = format!("packages/{}/{}/{}-{}.toml", id, ver, id, ver);
    let dest = root.join(&rel_artifact);
    if dest.exists() && !force {
        return Err(CoreError::Registry(format!(
            "manifest {rel_artifact} already exists (pass --force to overwrite)"
        )));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dest, manifest_toml.as_bytes())?;

    let targets: Vec<TargetTriple> = match manifest.package.kind {
        PackageKind::Meta => manifest
            .targets
            .iter()
            .filter_map(|t| TargetTriple::new(t.os, t.arch, t.abi.clone()).ok())
            .collect(),
        PackageKind::External => manifest
            .sources
            .iter()
            .filter_map(|s| TargetTriple::new(s.os, s.arch, s.abi.clone()).ok())
            .collect(),
        PackageKind::Package => Vec::new(),
    };

    let entry = PublishedVersion {
        version: ver.clone(),
        kind: manifest.package.kind,
        sha256,
        artifact: rel_artifact,
        manifest_toml,
        targets,
        yanked: false,
    };
    upsert_index(root, manifest, entry.clone(), force)?;
    Ok(entry)
}

fn upsert_index(
    root: &Path,
    manifest: &VaelManifest,
    entry: PublishedVersion,
    force: bool,
) -> Outcome<()> {
    let reg_path = root.join("registry.toml");
    let mut reg: RegistryMetadata = read_toml(&reg_path)?;
    if reg.schema_version != 1 {
        return Err(CoreError::Registry(
            "unsupported registry schema_version".to_owned(),
        ));
    }

    let idx_path = root.join(index_rel_path(&manifest.package.id));
    let mut pkg_idx = if idx_path.is_file() {
        read_toml(&idx_path)?
    } else {
        PackageIndex {
            id: manifest.package.id.clone(),
            name: manifest.package.name.clone(),
            description: manifest.package.description.clone(),
            tags: manifest.package.tags.clone(),
            versions: Vec::new(),
        }
    };

    if let Some(pos) = pkg_idx
        .versions
        .iter()
        .position(|v| v.version == entry.version)
    {
        if !force {
            return Err(CoreError::Registry(format!(
                "version {} of {} is already published",
                entry.version, manifest.package.id
            )));
        }
        pkg_idx.versions[pos] = entry;
    } else {
        pkg_idx.versions.push(entry);
    }

    pkg_idx.versions.sort_by(|a, b| {
        let va = Version::parse(&a.version).ok();
        let vb = Version::parse(&b.version).ok();
        va.cmp(&vb)
    });
    pkg_idx.name = manifest.package.name.clone();
    pkg_idx.description = manifest.package.description.clone();
    pkg_idx.tags = manifest.package.tags.clone();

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
        .unwrap_or_else(|| manifest.package.version.clone());

    let summary = RegistrySummary {
        id: manifest.package.id.clone(),
        name: manifest.package.name.clone(),
        kind: manifest.package.kind,
        latest_version: latest,
        description: manifest.package.description.clone(),
        tags: manifest.package.tags.clone(),
    };
    if let Some(existing) = reg.packages.iter_mut().find(|p| p.id == summary.id) {
        *existing = summary;
    } else {
        reg.packages.push(summary);
        reg.packages.sort_by(|a, b| a.id.cmp(&b.id));
    }
    write_toml(&reg_path, &reg)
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
        let available: BTreeSet<_> = self
            .metadata()?
            .packages
            .into_iter()
            .map(|p| p.id)
            .collect();
        let mut selected = BTreeMap::new();
        for _ in 0..256 {
            let mut pass = GraphPass {
                client: self,
                target,
                available: available.clone(),
                selected: &selected,
                requirements: BTreeMap::new(),
                nodes: BTreeMap::new(),
                path: Vec::new(),
                local_root: local.map(|manifest| manifest.package.id.clone()),
                cycle: None,
            };
            if let Some((id, req)) = root {
                pass.visit(id, req, false)?;
            }
            if let Some(manifest) = local {
                pass.path.push(manifest.package.id.clone());
                for dep in manifest.active_dependencies(target) {
                    pass.visit(&dep.id, dep.version_req.as_deref(), dep.optional)?;
                }
            }
            let mut next = BTreeMap::new();
            let mut conflict = None;
            for (id, requirements) in &pass.requirements {
                let parsed: Vec<_> = requirements
                    .iter()
                    .map(|r| VersionReq::parse(r).expect("validated requirement"))
                    .collect();
                let index = self.show(id)?;
                let best = index
                    .versions
                    .iter()
                    .filter(|v| !v.yanked)
                    .filter_map(|v| Version::parse(&v.version).ok().map(|ver| (ver, v)))
                    .filter(|(ver, _)| parsed.iter().all(|req| req.matches(ver)))
                    .max_by(|a, b| a.0.cmp(&b.0));
                if let Some((_, entry)) = best {
                    next.insert(id.clone(), entry.version.clone());
                } else {
                    conflict = Some(format!(
                        "version conflict for {id}: {}",
                        requirements.join(", ")
                    ));
                    if let Some(node) = pass.nodes.get(id) {
                        next.insert(id.clone(), node.version.clone());
                    }
                }
            }
            let stable = pass
                .nodes
                .iter()
                .all(|(id, node)| next.get(id) == Some(&node.version));
            if stable {
                if let Some(message) = conflict {
                    return Err(CoreError::Registry(message));
                }
                if let Some(cycle) = pass.cycle {
                    return Err(CoreError::Registry(format!("dependency cycle: {cycle}")));
                }
                let mut ordered = Vec::new();
                let mut nodes = pass.nodes;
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
                    let mut node = nodes.remove(&id).expect("selected node exists");
                    node.is_root = root.is_some_and(|(root_id, _)| root_id == &id);
                    if !node.is_root {
                        node.already_installed_version = installed
                            .get(&id)
                            .filter(|v| {
                                Version::parse(v).is_ok_and(|version| {
                                    pass.requirements[&id].iter().all(|r| {
                                        VersionReq::parse(r)
                                            .expect("validated requirement")
                                            .matches(&version)
                                    })
                                })
                            })
                            .cloned();
                    }
                    ordered.push(node);
                }
                return Ok(DependencyResolution {
                    install_order: ordered,
                });
            }
            selected = next;
        }
        Err(CoreError::Registry(
            "dependency resolution exceeded iteration limit".to_owned(),
        ))
    }

    /// Opens a registry from a local path, `file://...` URI, or `https://...` URL.
    pub fn open(location: &str) -> Outcome<Self> {
        if let Some(path) = location.strip_prefix("file://") {
            let p = PathBuf::from(path);
            if !p.join("registry.toml").is_file() {
                return Err(CoreError::Registry(format!(
                    "not a vaelget registry (missing registry.toml): {}",
                    p.display()
                )));
            }
            return Ok(Self::Local(p));
        }
        if location.starts_with("https://") {
            return Ok(Self::Https(location.trim_end_matches('/').to_owned()));
        }
        let p = PathBuf::from(location);
        if !p.join("registry.toml").is_file() {
            return Err(CoreError::Registry(format!(
                "not a vaelget registry (missing registry.toml): {}",
                p.display()
            )));
        }
        Ok(Self::Local(p))
    }

    /// Reads `registry.toml`.
    pub fn metadata(&self) -> Outcome<RegistryMetadata> {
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
        let rel = index_rel_path(id);
        let text = self.fetch_text(&rel)?;
        let idx: PackageIndex = toml::from_str(&text)
            .map_err(|e| CoreError::Registry(format!("invalid package index {rel}: {e}")))?;
        Ok(idx)
    }

    /// Returns the newest newer, non-yanked version permitted by the upgrade policy.
    pub fn latest_compatible_version(
        &self,
        id: &PackageId,
        current_version: &str,
        allow_major: bool,
    ) -> Outcome<Option<PublishedVersion>> {
        let current = Version::parse(current_version).map_err(|e| {
            CoreError::Registry(format!("invalid current version {current_version:?}: {e}"))
        })?;
        let index = self.show(id)?;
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
            .filter(|(version, _)| {
                version > &current
                    && (allow_major
                        || (version.major == current.major
                            && (current.major != 0 || version.minor == current.minor)))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, entry)| entry))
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

        let selected = idx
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
            })?;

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
        ) && sha256_hex(selected.manifest_toml.as_bytes()) != selected.sha256
        {
            return Err(CoreError::Registry(format!(
                "manifest sha256 mismatch in registry index for {} {}",
                id, selected.version
            )));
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
        match self {
            Self::Local(root) => {
                let path = root.join(rel);
                if !path.is_file() {
                    return Err(CoreError::Registry(format!(
                        "missing registry path {}",
                        path.display()
                    )));
                }
                Ok(fs::read_to_string(path)?)
            }
            Self::Https(base) => {
                let mut current = format!("{base}/{}", rel.trim_start_matches('/'));
                let config = ureq::Agent::config_builder()
                    .timeout_global(Some(Duration::from_secs(30)))
                    .max_redirects(0)
                    .build();
                let agent = ureq::Agent::new_with_config(config);
                for hop in 0..=5 {
                    if !current.starts_with("https://") {
                        return Err(CoreError::Registry(format!(
                            "refusing non-HTTPS registry URL: {current}"
                        )));
                    }
                    let resp = agent.get(&current).call().map_err(|e| {
                        CoreError::Registry(format!("HTTPS fetch failed for {current}: {e}"))
                    })?;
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
                    return String::from_utf8(buf).map_err(|_| {
                        CoreError::Registry("registry document is not UTF-8".to_owned())
                    });
                }
                Err(CoreError::Registry(
                    "registry HTTPS redirect loop exceeded".to_owned(),
                ))
            }
        }
    }
}

fn index_rel_path(id: &PackageId) -> String {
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
