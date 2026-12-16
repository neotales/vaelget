//! Desired machine state profiles.
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, InstallScope, Outcome, PackageId, ProviderId, TargetArch, TargetOs, TargetTriple,
    validate_relative_path,
};

use crate::ManifestFormat;

fn schema_version() -> u32 {
    1
}
fn user_scope() -> InstallScope {
    InstallScope::User
}

/// Maximum bytes accepted for a raw machine profile document.
pub const MAX_MACHINE_PROFILE_BYTES: usize = 1024 * 1024;
/// Maximum nesting depth accepted in a bounded machine profile value.
pub const MAX_VALUE_DEPTH: usize = 64;
/// Maximum number of nodes accepted in a bounded machine profile value.
pub const MAX_VALUE_NODES: usize = 65_536;

/// Options controlling concise and section-bounded machine profile parsing.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MachineParseOptions {
    /// Default scope applied when the document omits `defaults.scope`
    /// (e.g., `Some(InstallScope::Project)` for Vaelhearth or `vget --project`,
    /// `None` defaults to `InstallScope::User`).
    pub default_scope: Option<InstallScope>,
    /// Optional dot-separated section path to extract from a host document
    /// (e.g., `"vaelget"`, `"packages"`, `"tools"`, `"deploy.packages"`).
    pub section: Option<String>,
    /// Fallback `machine.id` when the input omits `[machine]` metadata.
    pub fallback_id: Option<String>,
}

impl MachineParseOptions {
    /// Sets the default scope used when a document omits `defaults.scope`.
    pub fn with_default_scope(mut self, scope: InstallScope) -> Self {
        self.default_scope = Some(scope);
        self
    }

    /// Sets the dot-separated section path to extract from a host document.
    pub fn with_section(mut self, section: impl Into<String>) -> Self {
        self.section = Some(section.into());
        self
    }

    /// Sets the fallback `machine.id` used when `[machine]` metadata is omitted.
    pub fn with_fallback_id(mut self, fallback_id: impl Into<String>) -> Self {
        self.fallback_id = Some(fallback_id.into());
        self
    }
}

/// Scope support reported for an OSPM provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OspmScopeSupport {
    /// Intrinsic default scope for the provider when the caller supplies no
    /// usable default of its own.
    pub default_scope: InstallScope,
    /// Scopes the provider accepts explicitly.
    pub supported_scopes: &'static [InstallScope],
}

impl OspmScopeSupport {
    /// Returns the scope support for `provider`.
    pub fn for_provider(provider: &str) -> Self {
        let (default_scope, supported_scopes) = ospm_provider_scopes(provider);
        Self {
            default_scope,
            supported_scopes,
        }
    }

    /// Resolves an explicit scope against the caller's default scope.
    pub fn resolve_scope(
        &self,
        provider: &str,
        explicit: Option<InstallScope>,
        default_scope: InstallScope,
    ) -> Outcome<InstallScope> {
        resolve_provider_scope(
            provider,
            self.default_scope,
            self.supported_scopes,
            explicit,
            default_scope,
        )
    }
}

/// Providers that genuinely support project, user, and global scopes.
const PROJECT_USER_GLOBAL_PROVIDERS: &[&str] = &[
    "vpkg",
    "cargo",
    "go",
    "golang",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "deno",
    "uv",
    "pipx",
    "dotnet",
    "dotnet-tool",
    "gem",
    "rubygems",
    "composer",
    "cabal",
    "jbang",
    "luarocks",
    "mint",
    "mix",
    "mix-escript",
    "rv",
    "aqua",
    "github",
    "gh",
    "gitlab",
    "gl",
    "archive",
    "builtin",
];
/// System package managers that only support the global scope.
const MACHINE_ONLY_PROVIDERS: &[&str] = &[
    "apt",
    "apt-get",
    "dnf",
    "dnf5",
    "yum",
    "pacman",
    "apk",
    "zypper",
    "choco",
    "chocolatey",
    "pkgin",
    "macports",
    "port",
    "freebsd-ports",
    "pkg",
    "aur",
];
/// Providers that support only user scope.
const USER_ONLY_PROVIDERS: &[&str] = &["scoop"];
// Providers that support user or global scope, but never project scope
// (`winget`, `brew`, `homebrew`, `flatpak`, `win-installer`) intentionally
// fall through to the same conservative default as unrecognized providers.

/// Project/user/global scopes.
pub const SCOPES_PROJECT_USER_GLOBAL: &[InstallScope] = &[
    InstallScope::Project,
    InstallScope::User,
    InstallScope::Global,
];
/// Global-only scope.
pub const SCOPES_GLOBAL_ONLY: &[InstallScope] = &[InstallScope::Global];
/// User-only scope.
pub const SCOPES_USER_ONLY: &[InstallScope] = &[InstallScope::User];
/// User/global scopes.
pub const SCOPES_USER_GLOBAL: &[InstallScope] = &[InstallScope::User, InstallScope::Global];

/// Returns `(default_scope, supported_scopes)` for an OSPM provider name.
///
/// Unknown providers conservatively support only `User` and `Global`.
pub fn ospm_provider_scopes(provider: &str) -> (InstallScope, &'static [InstallScope]) {
    if PROJECT_USER_GLOBAL_PROVIDERS.contains(&provider) {
        (InstallScope::User, SCOPES_PROJECT_USER_GLOBAL)
    } else if MACHINE_ONLY_PROVIDERS.contains(&provider) {
        (InstallScope::Global, SCOPES_GLOBAL_ONLY)
    } else if USER_ONLY_PROVIDERS.contains(&provider) {
        (InstallScope::User, SCOPES_USER_ONLY)
    } else {
        // Known user/global providers and any unrecognized provider share
        // this conservative scope set.
        (InstallScope::User, SCOPES_USER_GLOBAL)
    }
}

fn resolve_provider_scope(
    provider: &str,
    intrinsic_default: InstallScope,
    supported: &'static [InstallScope],
    explicit: Option<InstallScope>,
    default_scope: InstallScope,
) -> Outcome<InstallScope> {
    if let Some(scope) = explicit {
        if supported.contains(&scope) {
            return Ok(scope);
        }
        let allowed = supported
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(CoreError::Manifest(format!(
            "provider '{provider}' does not support scope '{scope}' (allowed scopes: {allowed})"
        )));
    }
    if PROJECT_USER_GLOBAL_PROVIDERS.contains(&provider) {
        return Ok(default_scope);
    }
    if supported == SCOPES_GLOBAL_ONLY {
        return Ok(InstallScope::Global);
    }
    if supported == SCOPES_USER_ONLY {
        return Ok(InstallScope::User);
    }
    // User/global providers (known or unknown): preserve a usable caller
    // default, otherwise fall back to the user's scope rather than project.
    let _ = intrinsic_default;
    Ok(if default_scope == InstallScope::Project {
        InstallScope::User
    } else {
        default_scope
    })
}

/// A desired machine configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineProfile {
    /// Profile schema version.
    #[serde(default = "schema_version", alias = "schemaVersion")]
    pub schema_version: u32,
    /// Machine identity.
    pub machine: MachineMetadata,
    /// Default installation settings.
    #[serde(default)]
    pub defaults: MachineDefaults,
    /// Configured registries.
    #[serde(default)]
    pub registries: Vec<MachineRegistryEntry>,
    /// Desired package steps.
    #[serde(default)]
    pub packages: Vec<DesiredPackageSpec>,
}

/// Machine identity and display metadata.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineMetadata {
    /// Canonical profile identifier.
    pub id: PackageId,
    /// Display name; defaults to the identifier during parsing.
    #[serde(default)]
    pub name: String,
    /// Optional profile version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Defaults applied to package steps.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineDefaults {
    /// Default install scope.
    #[serde(default = "user_scope")]
    pub scope: InstallScope,
    /// Checkpoint policy.
    #[serde(default, alias = "rebootPolicy")]
    pub reboot_policy: RebootPolicy,
    /// Whether major upgrades are allowed.
    #[serde(default, alias = "allowMajorUpgrades")]
    pub allow_major_upgrades: bool,
}
impl Default for MachineDefaults {
    fn default() -> Self {
        Self {
            scope: InstallScope::User,
            reboot_policy: RebootPolicy::Defer,
            allow_major_upgrades: false,
        }
    }
}

/// Named package registry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineRegistryEntry {
    /// Registry name.
    pub name: String,
    /// Registry location.
    pub location: String,
}

/// Source for a desired package.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum DesiredPackageSource {
    /// Native package, registry or local path.
    Vpkg {
        /// Package identifier, defaulting to the step identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        package: Option<PackageId>,
        /// Local relative package or manifest path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Registry name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registry: Option<String>,
    },
    /// OS package manager package.
    Ospm {
        /// Provider identifier.
        provider: ProviderId,
        /// Provider-native package name.
        package: String,
    },
}
impl Default for DesiredPackageSource {
    fn default() -> Self {
        Self::Vpkg {
            package: None,
            path: None,
            registry: None,
        }
    }
}

impl DesiredPackageSource {
    /// Provider name for this source (`"vpkg"` for native packages).
    pub fn provider(&self) -> &str {
        match self {
            Self::Vpkg { .. } => "vpkg",
            Self::Ospm { provider, .. } => provider.as_str(),
        }
    }

    /// Returns `(default_scope, supported_scopes)` for this source's provider.
    pub fn provider_scopes(&self) -> (InstallScope, &'static [InstallScope]) {
        ospm_provider_scopes(self.provider())
    }

    /// Resolves `explicit` against `default_scope` for this source's provider.
    ///
    /// Fails closed with [`CoreError::Manifest`] when an explicit scope is not
    /// supported by the provider.
    pub fn resolve_scope(
        &self,
        explicit: Option<InstallScope>,
        default_scope: InstallScope,
    ) -> Outcome<InstallScope> {
        match self {
            Self::Vpkg { .. } => Ok(explicit.unwrap_or(default_scope)),
            Self::Ospm { provider, .. } => {
                let (intrinsic, supported) = ospm_provider_scopes(provider.as_str());
                resolve_provider_scope(
                    provider.as_str(),
                    intrinsic,
                    supported,
                    explicit,
                    default_scope,
                )
            }
        }
    }
}

/// An ordered desired package step.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredPackageSpec {
    /// Unique step identifier.
    pub id: PackageId,
    /// Package source.
    #[serde(default)]
    pub source: DesiredPackageSource,
    /// Scope override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<InstallScope>,
    /// Native version requirement or OS package exact version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Desired presence.
    #[serde(default)]
    pub ensure: EnsureState,
    /// Operating system selectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Architecture selectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
    /// Prerequisite step identifiers.
    #[serde(default)]
    pub depends_on: Vec<PackageId>,
    /// Reboot behavior.
    #[serde(default)]
    pub reboot: RebootBehavior,
    /// Optional reboot explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_reason: Option<String>,
    /// Explicitly accepted demands.
    #[serde(default)]
    pub accept_demands: Vec<String>,
    /// Permit side-by-side installations.
    #[serde(default)]
    pub side_by_side: bool,
}

impl DesiredPackageSpec {
    /// Scope this step effectively installs at given the caller's default.
    ///
    /// Fails closed when an explicit `(provider, scope)` pair is invalid.
    pub fn effective_scope(&self, default_scope: InstallScope) -> Outcome<InstallScope> {
        self.source.resolve_scope(self.scope, default_scope)
    }
}

/// Desired package presence.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnsureState {
    /// Ensure installed.
    #[default]
    Present,
    /// Ensure removed.
    Absent,
    /// Ensure latest matching version.
    Latest,
}

/// Policy for reboot checkpoints.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RebootPolicy {
    /// Defer the reboot.
    #[default]
    Defer,
    /// Ask the user.
    Prompt,
    /// Reboot automatically.
    Auto,
    /// Never reboot automatically.
    Never,
}
impl fmt::Display for RebootPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Defer => "defer",
            Self::Prompt => "prompt",
            Self::Auto => "auto",
            Self::Never => "never",
        })
    }
}
impl FromStr for RebootPolicy {
    type Err = CoreError;
    fn from_str(s: &str) -> Outcome<Self> {
        match s {
            "defer" => Ok(Self::Defer),
            "prompt" => Ok(Self::Prompt),
            "auto" => Ok(Self::Auto),
            "never" => Ok(Self::Never),
            _ => Err(CoreError::Manifest(format!("invalid reboot policy: {s}"))),
        }
    }
}

/// Reboot requested by a step.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebootBehavior {
    /// No explicit reboot request.
    #[default]
    None,
    /// Reboot when the OS reports it necessary.
    IfRequired,
    /// Always require a reboot.
    Required,
}

// ----- Bounded, concise parsing helpers (private) -----

type JsonMap = serde_json::Map<String, serde_json::Value>;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    /// Single selector value.
    One(T),
    /// Multiple selector values.
    Many(Vec<T>),
}
impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(v) => vec![v],
            Self::Many(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    #[serde(default)]
    scope: Option<InstallScope>,
    #[serde(default, alias = "rebootPolicy")]
    reboot_policy: RebootPolicy,
    #[serde(default, alias = "allowMajorUpgrades")]
    allow_major_upgrades: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMachineMetadata {
    #[serde(default)]
    id: Option<PackageId>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackageEntry {
    #[serde(default)]
    source: Option<DesiredPackageSource>,
    #[serde(default)]
    id: Option<PackageId>,
    #[serde(default)]
    provider: Option<ProviderId>,
    #[serde(default)]
    package: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    registry: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default, alias = "target")]
    scope: Option<InstallScope>,
    #[serde(default)]
    ensure: EnsureState,
    #[serde(default)]
    os: Option<OneOrMany<TargetOs>>,
    #[serde(default)]
    arch: Option<OneOrMany<TargetArch>>,
    #[serde(default, alias = "dependsOn")]
    depends_on: Vec<PackageId>,
    #[serde(default)]
    reboot: RebootBehavior,
    #[serde(default, alias = "rebootReason")]
    reboot_reason: Option<String>,
    #[serde(default, alias = "acceptDemands")]
    accept_demands: Vec<String>,
    #[serde(default, alias = "sideBySide")]
    side_by_side: bool,
}

fn manifest_err(message: impl Into<String>) -> CoreError {
    CoreError::Manifest(message.into())
}

/// Reject simultaneous snake_case/camelCase (or synonym) alias keys so a
/// second value is never silently discarded.
fn check_conflicting_aliases(
    map: &serde_json::Map<String, serde_json::Value>,
    pairs: &[(&str, &str)],
    context: &str,
) -> Outcome<()> {
    for (a, b) in pairs {
        if map.contains_key(*a) && map.contains_key(*b) {
            return Err(manifest_err(format!(
                "conflicting alias keys '{a}' and '{b}' in {context}"
            )));
        }
    }
    Ok(())
}

const PACKAGE_ALIAS_PAIRS: &[(&str, &str)] = &[
    ("scope", "target"),
    ("depends_on", "dependsOn"),
    ("reboot_reason", "rebootReason"),
    ("accept_demands", "acceptDemands"),
    ("side_by_side", "sideBySide"),
];

const DEFAULTS_ALIAS_PAIRS: &[(&str, &str)] = &[
    ("reboot_policy", "rebootPolicy"),
    ("allow_major_upgrades", "allowMajorUpgrades"),
];

fn check_bounds(root: &serde_json::Value) -> Outcome<()> {
    let mut nodes: usize = 0;
    let mut stack: Vec<(&serde_json::Value, usize)> = vec![(root, 1)];
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_VALUE_DEPTH {
            return Err(manifest_err(
                "machine profile exceeds maximum nesting depth",
            ));
        }
        nodes += 1;
        if nodes > MAX_VALUE_NODES {
            return Err(manifest_err("machine profile exceeds maximum node count"));
        }
        match value {
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            serde_json::Value::Object(map) => {
                for item in map.values() {
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn sanitize_segment(raw: &str) -> String {
    let transformed: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else if matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    transformed
        .trim_start_matches(['-', '_', '.'])
        .trim_end_matches(['-', '_', '.'])
        .to_owned()
}

fn sanitize_scoped_identifier(scope: &str, raw: &str) -> Outcome<PackageId> {
    let scope = sanitize_segment(scope);
    let name = sanitize_segment(raw);
    PackageId::from_parts(scope, name)
        .map_err(|_| manifest_err("cannot derive a valid package id from package name"))
}

fn file_stem_id(path: &str) -> Outcome<PackageId> {
    let file = path.rsplit('/').next().unwrap_or(path);
    let lower = file.to_ascii_lowercase();
    let mut stem = file;
    for ext in [".vpkg", ".toml", ".yaml", ".yml", ".json"] {
        if lower.ends_with(ext) {
            stem = &file[..file.len() - ext.len()];
            break;
        }
    }
    sanitize_scoped_identifier("local", stem)
}

fn normalize_package_path(raw: &str) -> Outcome<String> {
    let mut stripped = raw;
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    // `validate_relative_path` rejects `..`, absolute paths, controls, etc.
    validate_relative_path(stripped)
        .map_err(|e| manifest_err(format!("invalid package path: {e}")))?;
    Ok(stripped.to_owned())
}

fn split_version(input: &str) -> Outcome<(&str, Option<String>)> {
    match input.rfind('@').filter(|i| *i > 0) {
        Some(index) => {
            let version = &input[index + 1..];
            if version.is_empty() || version.contains('@') {
                return Err(manifest_err("invalid version in package shorthand"));
            }
            Ok((&input[..index], Some(version.to_owned())))
        }
        None => Ok((input, None)),
    }
}

fn apply_version(version: Option<String>) -> (Option<String>, EnsureState) {
    match version.as_deref() {
        Some("latest") => (None, EnsureState::Latest),
        _ => (version, EnsureState::Present),
    }
}

fn provider_prefix(input: &str) -> Option<(&str, &str)> {
    let (prefix, rest) = input.split_once(':')?;
    if prefix.is_empty() || prefix.starts_with('.') || prefix.starts_with('/') {
        return None;
    }
    ProviderId::new(prefix.to_owned()).ok()?;
    Some((prefix, rest))
}

fn is_path_shorthand(input: &str) -> bool {
    if provider_prefix(input).is_some() {
        return false;
    }
    if input.starts_with("./")
        || input.starts_with('/')
        || input.starts_with('\\')
        || input.contains('\\')
    {
        return true;
    }
    let lower = input.to_ascii_lowercase();
    if [".vpkg", ".toml", ".yaml", ".yml", ".json"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        return true;
    }
    if input.contains('/') {
        let (name, _) = split_version(input).unwrap_or((input, None));
        return PackageId::new(name.to_owned()).is_err();
    }
    false
}

fn base_spec(
    id: PackageId,
    source: DesiredPackageSource,
    version: Option<String>,
    ensure: EnsureState,
) -> DesiredPackageSpec {
    DesiredPackageSpec {
        id,
        source,
        scope: None,
        version,
        ensure,
        os: None,
        arch: None,
        depends_on: Vec::new(),
        reboot: RebootBehavior::None,
        reboot_reason: None,
        accept_demands: Vec::new(),
        side_by_side: false,
    }
}

fn parse_provider_shorthand(
    provider: &str,
    rest: &str,
    override_id: Option<PackageId>,
) -> Outcome<DesiredPackageSpec> {
    if rest.is_empty() {
        return Err(manifest_err("empty package in provider shorthand"));
    }
    let (pkg, version) = split_version(rest)?;
    if pkg.is_empty() {
        return Err(manifest_err("empty package in provider shorthand"));
    }
    let (version, ensure) = apply_version(version);
    if provider == "vpkg" {
        let pkg_id = PackageId::new(pkg.to_owned())?;
        let id = override_id.unwrap_or_else(|| pkg_id.clone());
        return Ok(base_spec(
            id,
            DesiredPackageSource::Vpkg {
                package: Some(pkg_id),
                path: None,
                registry: None,
            },
            version,
            ensure,
        ));
    }
    let provider_id = ProviderId::new(provider.to_owned())?;
    let id = match override_id {
        Some(id) => id,
        None => sanitize_scoped_identifier(provider_id.as_str(), pkg)?,
    };
    Ok(base_spec(
        id,
        DesiredPackageSource::Ospm {
            provider: provider_id,
            package: pkg.to_owned(),
        },
        version,
        ensure,
    ))
}

fn string_shorthand(input: &str) -> Outcome<DesiredPackageSpec> {
    if input.trim().is_empty() {
        return Err(manifest_err("empty package entry"));
    }
    if let Some((provider, rest)) = provider_prefix(input) {
        return parse_provider_shorthand(provider, rest, None);
    }
    if is_path_shorthand(input) {
        let path = normalize_package_path(input)?;
        let id = file_stem_id(&path)?;
        return Ok(base_spec(
            id,
            DesiredPackageSource::Vpkg {
                package: None,
                path: Some(path),
                registry: None,
            },
            None,
            EnsureState::Present,
        ));
    }
    let (name, version) = split_version(input)?;
    if name.is_empty() {
        return Err(manifest_err("empty package entry"));
    }
    let id = PackageId::new(name.to_owned())?;
    let (version, ensure) = apply_version(version);
    Ok(base_spec(
        id,
        DesiredPackageSource::Vpkg {
            package: None,
            path: None,
            registry: None,
        },
        version,
        ensure,
    ))
}

struct MapKeyContext {
    id: PackageId,
    default_package: Option<String>,
    provider: Option<String>,
}

fn map_key_context(key: &str) -> Outcome<MapKeyContext> {
    if let Some((provider, rest)) = provider_prefix(key) {
        let (pkg, _) = split_version(rest)?;
        if pkg.is_empty() {
            return Err(manifest_err("empty package in map key"));
        }
        let id = if provider == "vpkg" {
            PackageId::new(pkg.to_owned())
                .map_err(|_| manifest_err("invalid vpkg package id in map key"))?
        } else {
            sanitize_scoped_identifier(provider, pkg)?
        };
        return Ok(MapKeyContext {
            id,
            default_package: Some(pkg.to_owned()),
            provider: Some(provider.to_owned()),
        });
    }
    let id = PackageId::new(key.to_owned())?;
    Ok(MapKeyContext {
        id: id.clone(),
        default_package: Some(id.to_string()),
        provider: None,
    })
}

fn source_for_provider(provider: &str, pkg: &str) -> Outcome<DesiredPackageSource> {
    if provider == "vpkg" {
        Ok(DesiredPackageSource::Vpkg {
            package: Some(PackageId::new(pkg.to_owned())?),
            path: None,
            registry: None,
        })
    } else {
        Ok(DesiredPackageSource::Ospm {
            provider: ProviderId::new(provider.to_owned())?,
            package: pkg.to_owned(),
        })
    }
}

fn map_string_spec(key: &str, value: &str) -> Outcome<DesiredPackageSpec> {
    let ctx = map_key_context(key)?;
    if let Some(key_provider) = &ctx.provider {
        let pkg = ctx
            .default_package
            .clone()
            .ok_or_else(|| manifest_err("empty package in map key"))?;
        // A provider-qualified value must agree with the key provider.
        if let Some((value_provider, rest)) = provider_prefix(value) {
            let (value_pkg, _) = split_version(rest)?;
            if value_provider != key_provider.as_str() || value_pkg != pkg {
                return Err(manifest_err(format!(
                    "package value '{value}' conflicts with provider-qualified map key '{key}'"
                )));
            }
            return parse_provider_shorthand(value_provider, rest, Some(ctx.id.clone()));
        }
        let source = source_for_provider(key_provider, &pkg)?;
        return Ok(match value {
            "" | "*" => base_spec(ctx.id, source, None, EnsureState::Present),
            "latest" => base_spec(ctx.id, source, None, EnsureState::Latest),
            "absent" => base_spec(ctx.id, source, None, EnsureState::Absent),
            _ => base_spec(ctx.id, source, Some(value.to_owned()), EnsureState::Present),
        });
    }
    match value {
        "" | "*" => Ok(base_spec(
            ctx.id,
            DesiredPackageSource::default(),
            None,
            EnsureState::Present,
        )),
        "latest" => Ok(base_spec(
            ctx.id,
            DesiredPackageSource::default(),
            None,
            EnsureState::Latest,
        )),
        "absent" => Ok(base_spec(
            ctx.id,
            DesiredPackageSource::default(),
            None,
            EnsureState::Absent,
        )),
        _ => {
            if let Some((provider, rest)) = provider_prefix(value) {
                parse_provider_shorthand(provider, rest, Some(ctx.id))
            } else {
                Ok(base_spec(
                    ctx.id,
                    DesiredPackageSource::default(),
                    Some(value.to_owned()),
                    EnsureState::Present,
                ))
            }
        }
    }
}

fn detailed_spec(raw: RawPackageEntry, map_key: Option<&str>) -> Outcome<DesiredPackageSpec> {
    let RawPackageEntry {
        source,
        id: explicit_id,
        provider,
        package,
        path,
        registry,
        version,
        scope,
        ensure,
        os,
        arch,
        depends_on,
        reboot,
        reboot_reason,
        accept_demands,
        side_by_side,
    } = raw;

    let flat_set = provider.is_some() || package.is_some() || path.is_some() || registry.is_some();
    if source.is_some() && flat_set {
        return Err(manifest_err(
            "package entry specifies both 'source' and flat provider/package/path/registry fields",
        ));
    }

    let ctx = match map_key {
        Some(key) => Some(map_key_context(key)?),
        None => None,
    };
    if let (Some(ctx_id), Some(explicit)) = (&ctx, &explicit_id)
        && explicit != &ctx_id.id
    {
        return Err(manifest_err(format!(
            "package id '{explicit}' conflicts with map key '{}'",
            ctx_id.id
        )));
    }

    // Provider-qualified map keys carry their provider/package; any
    // conflicting source specification in the object fails closed.
    if let Some(ctx_ref) = ctx.as_ref()
        && let Some(key_provider) = &ctx_ref.provider
    {
        let key_pkg = ctx_ref.default_package.as_deref().unwrap_or("");
        if let Some(pkg_field) = &package
            && pkg_field != key_pkg
        {
            return Err(manifest_err(format!(
                "package '{pkg_field}' conflicts with provider-qualified map key package '{key_pkg}'"
            )));
        }
        if let Some(provider_field) = &provider
            && provider_field.as_str() != key_provider.as_str()
        {
            return Err(manifest_err(format!(
                "provider '{provider_field}' conflicts with provider-qualified map key provider '{key_provider}'"
            )));
        }
        if path.is_some() || registry.is_some() {
            return Err(manifest_err(
                "provider-qualified map key conflicts with 'path'/'registry' source fields",
            ));
        }
        if let Some(src) = &source {
            let matches_key = match src {
                DesiredPackageSource::Ospm {
                    provider: p,
                    package: pkg,
                } => p.as_str() == key_provider.as_str() && pkg == key_pkg,
                DesiredPackageSource::Vpkg {
                    package: pkg,
                    path: None,
                    registry: None,
                } => key_provider == "vpkg" && pkg.as_ref().is_some_and(|p| p.as_str() == key_pkg),
                _ => false,
            };
            if !matches_key {
                return Err(manifest_err(
                    "nested 'source' conflicts with provider-qualified map key",
                ));
            }
        }
    }

    // Normalize any local path (strip leading `./`) so canonical validation passes.
    let normalized_path = |p: String| -> Outcome<String> { normalize_package_path(&p) };

    let resolved_source: DesiredPackageSource = if let Some(src) = source {
        match src {
            DesiredPackageSource::Vpkg {
                package: pkg,
                path: p,
                registry: reg,
            } => DesiredPackageSource::Vpkg {
                package: pkg,
                path: match p {
                    Some(p) => Some(normalized_path(p)?),
                    None => None,
                },
                registry: reg,
            },
            other => other,
        }
    } else if let Some(provider_id) = provider {
        if provider_id.as_str() == "vpkg" {
            DesiredPackageSource::Vpkg {
                package: match package {
                    Some(p) => Some(PackageId::new(p)?),
                    None => ctx
                        .as_ref()
                        .and_then(|c| c.default_package.clone())
                        .map(PackageId::new)
                        .transpose()?,
                },
                path: match path {
                    Some(p) => Some(normalized_path(p)?),
                    None => None,
                },
                registry,
            }
        } else {
            if path.is_some() || registry.is_some() {
                return Err(manifest_err(
                    "OSPM package entry must not specify 'path' or 'registry'",
                ));
            }
            let pkg = package
                .or_else(|| ctx.as_ref().and_then(|c| c.default_package.clone()))
                .or_else(|| explicit_id.as_ref().map(|i| i.to_string()))
                .ok_or_else(|| manifest_err("OSPM package entry is missing 'package'"))?;
            DesiredPackageSource::Ospm {
                provider: provider_id,
                package: pkg,
            }
        }
    } else if let Some(key_provider) = ctx.as_ref().and_then(|c| c.provider.clone()) {
        let pkg = ctx
            .as_ref()
            .and_then(|c| c.default_package.clone())
            .ok_or_else(|| manifest_err("empty package in map key"))?;
        source_for_provider(&key_provider, &pkg)?
    } else {
        DesiredPackageSource::Vpkg {
            package: package.map(PackageId::new).transpose()?,
            path: match path {
                Some(p) => Some(normalized_path(p)?),
                None => None,
            },
            registry,
        }
    };

    let id = if let Some(id) = explicit_id {
        id
    } else if let Some(ctx) = ctx {
        ctx.id
    } else {
        match &resolved_source {
            DesiredPackageSource::Vpkg {
                package: Some(pkg), ..
            } => pkg.clone(),
            DesiredPackageSource::Vpkg { path: Some(p), .. } => file_stem_id(p)?,
            DesiredPackageSource::Vpkg { .. } => {
                return Err(manifest_err("package entry is missing 'id'"));
            }
            DesiredPackageSource::Ospm { provider, package } => {
                sanitize_scoped_identifier(provider.as_str(), package)?
            }
        }
    };

    Ok(DesiredPackageSpec {
        id,
        source: resolved_source,
        scope,
        version,
        ensure,
        os: os.map(OneOrMany::into_vec),
        arch: arch.map(OneOrMany::into_vec),
        depends_on,
        reboot,
        reboot_reason,
        accept_demands,
        side_by_side,
    })
}

fn packages_from_value(value: &serde_json::Value) -> Outcome<Vec<DesiredPackageSpec>> {
    match value {
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_json::Value::String(s) => out.push(string_shorthand(s)?),
                    serde_json::Value::Object(obj) => {
                        check_conflicting_aliases(obj, PACKAGE_ALIAS_PAIRS, "package entry")?;
                        let raw: RawPackageEntry = serde_json::from_value(item.clone())
                            .map_err(|e| manifest_err(format!("invalid package entry: {e}")))?;
                        out.push(detailed_spec(raw, None)?);
                    }
                    _ => return Err(manifest_err("package entry must be a string or object")),
                }
            }
            Ok(out)
        }
        serde_json::Value::Object(map) => {
            // Sorted deterministically by key.
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut seen: HashSet<String> = HashSet::new();
            let mut out = Vec::with_capacity(entries.len());
            for (key, val) in entries {
                let spec = match val {
                    serde_json::Value::String(s) => map_string_spec(key, s)?,
                    serde_json::Value::Object(obj) => {
                        check_conflicting_aliases(obj, PACKAGE_ALIAS_PAIRS, "package entry")?;
                        let raw: RawPackageEntry = serde_json::from_value(val.clone())
                            .map_err(|e| manifest_err(format!("invalid package entry: {e}")))?;
                        detailed_spec(raw, Some(key))?
                    }
                    _ => {
                        return Err(manifest_err("package map value must be a string or object"));
                    }
                };
                if !seen.insert(spec.id.to_string()) {
                    return Err(manifest_err(format!("duplicate package id {}", spec.id)));
                }
                out.push(spec);
            }
            Ok(out)
        }
        _ => Err(manifest_err("packages must be a list or a map")),
    }
}

fn registries_from_value(value: &serde_json::Value) -> Outcome<Vec<MachineRegistryEntry>> {
    match value {
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let entry: MachineRegistryEntry = serde_json::from_value(item.clone())
                    .map_err(|e| manifest_err(format!("invalid registry entry: {e}")))?;
                out.push(entry);
            }
            Ok(out)
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = Vec::with_capacity(entries.len());
            for (name, loc) in entries {
                let location = loc.as_str().ok_or_else(|| {
                    manifest_err(format!("registry '{name}' location must be a string"))
                })?;
                out.push(MachineRegistryEntry {
                    name: name.clone(),
                    location: location.to_owned(),
                });
            }
            Ok(out)
        }
        _ => Err(manifest_err("registries must be a list or a map")),
    }
}

fn fallback_machine(options: &MachineParseOptions) -> MachineMetadata {
    let id = options
        .fallback_id
        .as_deref()
        .and_then(|raw| sanitize_scoped_identifier("machine", raw).ok())
        .unwrap_or_else(|| {
            PackageId::from_parts("machine", "profile")
                .expect("machine/profile is a valid package id")
        });
    MachineMetadata {
        id,
        name: String::new(),
        version: None,
        description: None,
    }
}

fn default_scope_for(options: &MachineParseOptions) -> InstallScope {
    options.default_scope.unwrap_or(InstallScope::User)
}

fn finish_profile(mut profile: MachineProfile) -> Outcome<MachineProfile> {
    if profile.machine.name.trim().is_empty() {
        profile.machine.name = profile.machine.id.to_string();
    }
    profile.validate()?;
    Ok(profile)
}

fn packages_only_profile(
    value: &serde_json::Value,
    options: &MachineParseOptions,
) -> Outcome<MachineProfile> {
    let packages = packages_from_value(value)?;
    finish_profile(MachineProfile {
        schema_version: 1,
        machine: fallback_machine(options),
        defaults: MachineDefaults {
            scope: default_scope_for(options),
            ..MachineDefaults::default()
        },
        registries: Vec::new(),
        packages,
    })
}

const ENVELOPE_KEYS: &[&str] = &[
    "schema_version",
    "schemaVersion",
    "machine",
    "defaults",
    "registries",
    "packages",
    "tools",
];

fn envelope_to_profile(map: &JsonMap, options: &MachineParseOptions) -> Outcome<MachineProfile> {
    check_conflicting_aliases(
        map,
        &[("schema_version", "schemaVersion"), ("packages", "tools")],
        "machine profile",
    )?;
    for key in map.keys() {
        if !ENVELOPE_KEYS.contains(&key.as_str()) {
            return Err(manifest_err(format!(
                "unknown field '{key}' in machine profile"
            )));
        }
    }
    let schema_version: u32 = match map
        .get("schema_version")
        .or_else(|| map.get("schemaVersion"))
    {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| manifest_err(format!("invalid schema_version: {e}")))?,
        None => 1,
    };
    let machine: MachineMetadata = match map.get("machine") {
        Some(v) => {
            let raw: RawMachineMetadata = serde_json::from_value(v.clone())
                .map_err(|e| manifest_err(format!("invalid machine metadata: {e}")))?;
            let fallback = fallback_machine(options);
            MachineMetadata {
                id: raw.id.unwrap_or(fallback.id),
                name: raw.name,
                version: raw.version,
                description: raw.description,
            }
        }
        None => fallback_machine(options),
    };
    let defaults: MachineDefaults = match map.get("defaults") {
        Some(v) => {
            if let Some(obj) = v.as_object() {
                check_conflicting_aliases(obj, DEFAULTS_ALIAS_PAIRS, "defaults")?;
            }
            let raw: RawDefaults = serde_json::from_value(v.clone())
                .map_err(|e| manifest_err(format!("invalid defaults: {e}")))?;
            MachineDefaults {
                scope: raw.scope.unwrap_or_else(|| default_scope_for(options)),
                reboot_policy: raw.reboot_policy,
                allow_major_upgrades: raw.allow_major_upgrades,
            }
        }
        None => MachineDefaults {
            scope: default_scope_for(options),
            ..MachineDefaults::default()
        },
    };
    let registries: Vec<MachineRegistryEntry> = match map.get("registries") {
        Some(v) => registries_from_value(v)?,
        None => Vec::new(),
    };
    let packages: Vec<DesiredPackageSpec> = match map.get("packages").or_else(|| map.get("tools")) {
        Some(v) => packages_from_value(v)?,
        None => Vec::new(),
    };
    finish_profile(MachineProfile {
        schema_version,
        machine,
        defaults,
        registries,
        packages,
    })
}

fn profile_from_root(
    root: &serde_json::Value,
    options: &MachineParseOptions,
) -> Outcome<MachineProfile> {
    if let Some(path) = &options.section {
        if path.is_empty() {
            return Err(manifest_err("section path must not be empty"));
        }
        let segments: Vec<&str> = path.split('.').collect();
        if segments.iter().any(|s| s.is_empty()) {
            return Err(manifest_err("section path contains an empty segment"));
        }
        let mut current: &serde_json::Value = root;
        for segment in &segments {
            match current {
                serde_json::Value::Object(map) => {
                    current = map
                        .get(*segment)
                        .ok_or_else(|| manifest_err(format!("section '{path}' not found")))?;
                }
                _ => {
                    return Err(manifest_err(format!(
                        "section '{path}' traverses a non-object value"
                    )));
                }
            }
        }
        let final_segment = segments[segments.len() - 1];
        return match current {
            serde_json::Value::Array(_) => packages_only_profile(current, options),
            serde_json::Value::Object(map) => {
                let looks_like_envelope = [
                    "machine",
                    "defaults",
                    "registries",
                    "schema_version",
                    "schemaVersion",
                ]
                .iter()
                .any(|k| map.contains_key(*k));
                if (final_segment == "packages" || final_segment == "tools")
                    && !looks_like_envelope
                    && !map.contains_key("packages")
                {
                    packages_only_profile(current, options)
                } else {
                    envelope_to_profile(map, options)
                }
            }
            _ => Err(manifest_err(format!(
                "section '{path}' must be an object or array"
            ))),
        };
    }

    let map = match root {
        serde_json::Value::Object(map) => map,
        _ => return Err(manifest_err("machine profile must be an object")),
    };
    if map.contains_key("package") && !map.contains_key("vaelget") {
        return Err(manifest_err(
            "input is a package manifest, not a desired packages profile",
        ));
    }
    if let Some(vaelget) = map.get("vaelget") {
        return match vaelget {
            serde_json::Value::Object(inner) => envelope_to_profile(inner, options),
            _ => Err(manifest_err("'vaelget' section must be an object")),
        };
    }
    // A standalone machine-envelope key makes the whole root an envelope:
    // parse it strictly (unknown keys and unsupported schema fail closed)
    // rather than silently extracting only `packages`/`tools`.
    const STANDALONE_ENVELOPE_KEYS: &[&str] = &[
        "machine",
        "defaults",
        "registries",
        "schema_version",
        "schemaVersion",
    ];
    if STANDALONE_ENVELOPE_KEYS
        .iter()
        .any(|k| map.contains_key(*k))
    {
        return envelope_to_profile(map, options);
    }
    if map.contains_key("packages") && map.contains_key("tools") {
        return Err(manifest_err(
            "conflicting alias keys 'packages' and 'tools' in machine profile",
        ));
    }
    if map.contains_key("packages") {
        return packages_only_profile(&map["packages"], options);
    }
    if map.contains_key("tools") {
        return packages_only_profile(&map["tools"], options);
    }
    Err(manifest_err(
        "machine profile must contain 'machine' or 'packages'",
    ))
}

impl MachineProfile {
    /// Parse and validate a profile using default [`MachineParseOptions`].
    pub fn parse(raw: &str, format: ManifestFormat) -> Outcome<Self> {
        Self::parse_section(raw, format, &MachineParseOptions::default())
    }

    /// Parse and validate a profile, optionally extracting a bounded section.
    pub fn parse_section(
        raw: &str,
        format: ManifestFormat,
        options: &MachineParseOptions,
    ) -> Outcome<Self> {
        if raw.len() > MAX_MACHINE_PROFILE_BYTES {
            return Err(manifest_err("machine profile exceeds 1 MiB"));
        }
        let root: serde_json::Value = match format {
            ManifestFormat::Toml => toml::from_str(raw)
                .map_err(|e| manifest_err(format!("invalid TOML machine profile: {e}")))?,
            ManifestFormat::Yaml => serde_yaml_ng::from_str(raw)
                .map_err(|e| manifest_err(format!("invalid YAML machine profile: {e}")))?,
            ManifestFormat::Json => serde_json::from_str(raw)
                .map_err(|e| manifest_err(format!("invalid JSON machine profile: {e}")))?,
        };
        check_bounds(&root)?;
        Self::from_json_value(&root, options)
    }

    /// Build a profile from an already-parsed JSON value.
    pub fn from_json_value(
        value: &serde_json::Value,
        options: &MachineParseOptions,
    ) -> Outcome<Self> {
        check_bounds(value)?;
        profile_from_root(value, options)
    }
    /// Serialize as TOML.
    pub fn to_toml_string(&self) -> Outcome<String> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|e| CoreError::Manifest(format!("cannot serialize machine profile: {e}")))
    }
    /// Serialize as YAML.
    pub fn to_yaml_string(&self) -> Outcome<String> {
        self.validate()?;
        serde_yaml_ng::to_string(self)
            .map_err(|e| CoreError::Manifest(format!("cannot serialize machine profile: {e}")))
    }
    /// Serialize as JSON.
    pub fn to_json_string(&self) -> Outcome<String> {
        self.validate()?;
        serde_json::to_string_pretty(self)
            .map_err(|e| CoreError::Manifest(format!("cannot serialize machine profile: {e}")))
    }
    /// Validate all steps and their dependency graph.
    pub fn validate(&self) -> Outcome<()> {
        if self.schema_version != 1 {
            return Err(CoreError::Manifest(format!(
                "unsupported machine schema_version {}",
                self.schema_version
            )));
        }
        let mut registries = HashSet::new();
        for registry in &self.registries {
            if registry.name.trim().is_empty() || registry.location.trim().is_empty() {
                return Err(CoreError::Manifest(
                    "registry name and location must not be empty".into(),
                ));
            }
            if !registries.insert(&registry.name) {
                return Err(CoreError::Manifest(format!(
                    "duplicate registry name {}",
                    registry.name
                )));
            }
        }
        let mut indexes = HashMap::new();
        for (i, p) in self.packages.iter().enumerate() {
            if indexes.insert(&p.id, i).is_some() {
                return Err(CoreError::Manifest(format!(
                    "duplicate package id {}",
                    p.id
                )));
            }
            if p.scope.is_some() {
                p.effective_scope(self.defaults.scope)?;
            }
            if let DesiredPackageSource::Vpkg { path, registry, .. } = &p.source {
                if path.is_some() && registry.is_some() {
                    return Err(CoreError::Manifest(format!(
                        "{} specifies both path and registry",
                        p.id
                    )));
                }
                if registry
                    .as_ref()
                    .is_some_and(|name| !registries.contains(name))
                {
                    return Err(CoreError::Manifest(format!(
                        "unknown registry for {}",
                        p.id
                    )));
                }
                if let Some(path) = path {
                    validate_relative_path(path)?;
                }
                if let Some(version) = &p.version {
                    semver::VersionReq::parse(version).map_err(|e| {
                        CoreError::Manifest(format!(
                            "invalid version requirement for {}: {e}",
                            p.id
                        ))
                    })?;
                }
            } else if let DesiredPackageSource::Ospm { package, .. } = &p.source
                && package.trim().is_empty()
            {
                return Err(CoreError::Manifest(format!(
                    "empty OS package name for {}",
                    p.id
                )));
            }
        }
        for p in &self.packages {
            for dep in &p.depends_on {
                if !indexes.contains_key(dep) {
                    return Err(CoreError::Manifest(format!(
                        "unknown depends_on {dep} for {}",
                        p.id
                    )));
                }
            }
        }
        self.topological_order(&indexes)?;
        Ok(())
    }
    fn topological_order(&self, indexes: &HashMap<&PackageId, usize>) -> Outcome<Vec<usize>> {
        let mut incoming = vec![0usize; self.packages.len()];
        let mut outgoing = vec![Vec::new(); self.packages.len()];
        for (i, package) in self.packages.iter().enumerate() {
            for dependency in &package.depends_on {
                let Some(&parent) = indexes.get(dependency) else {
                    return Err(CoreError::Manifest(format!(
                        "unknown depends_on {dependency} for {}",
                        package.id
                    )));
                };
                incoming[i] += 1;
                outgoing[parent].push(i);
            }
        }
        let mut ready: VecDeque<_> = (0..incoming.len()).filter(|&i| incoming[i] == 0).collect();
        let mut order = Vec::with_capacity(incoming.len());
        while let Some(i) = ready.pop_front() {
            order.push(i);
            for &child in &outgoing[i] {
                incoming[child] -= 1;
                if incoming[child] == 0 {
                    ready.push_back(child);
                }
            }
        }
        if order.len() != self.packages.len() {
            return Err(CoreError::Manifest("depends_on cycle".into()));
        }
        Ok(order)
    }
    /// Return all packages in dependency order, including target-mismatched entries.
    pub fn ordered_packages(&self) -> Outcome<Vec<&DesiredPackageSpec>> {
        self.validate()?;
        let indexes = self
            .packages
            .iter()
            .enumerate()
            .map(|(i, p)| (&p.id, i))
            .collect();
        Ok(self
            .topological_order(&indexes)?
            .into_iter()
            .map(|i| &self.packages[i])
            .collect())
    }
    /// Stable topological order, filtering entries not matching the target.
    pub fn ordered_packages_for_target(
        &self,
        target: &TargetTriple,
    ) -> Outcome<Vec<&DesiredPackageSpec>> {
        let mut result = Vec::new();
        for p in self.ordered_packages()? {
            if p.os
                .as_ref()
                .is_none_or(|os| os.iter().any(|x| x.matches(target.os)))
                && p.arch
                    .as_ref()
                    .is_none_or(|arch| arch.iter().any(|x| x.matches(target.arch)))
            {
                result.push(p);
            }
        }
        Ok(result)
    }
}
