//! Vaelget installation policy, demands auto-accept configuration, and feature flags.
//!
//! Loaded optionally from `$XDG_CONFIG_HOME/vaelget/config.toml` (or an explicit `--config` path).

use std::path::Path;

use serde::{Deserialize, Serialize};
#[cfg(feature = "signing")]
use vaelget_core::VerifyingKey;
use vaelget_core::{CoreError, Outcome, PackageAlias, PackageId, ProviderId, validate_safe_label};

use super::invalid;

/// Name of the built-in official Vaelget feed.
pub const OFFICIAL_DEFAULT_FEED_NAME: &str = "vaelget";
/// Location of the built-in official Vaelget feed.
pub const OFFICIAL_DEFAULT_FEED_URL: &str =
    "https://raw.githubusercontent.com/vaelworks/vaelget-feed/dev/feed";
/// Verification public key for the built-in official Vaelget feed.
pub const OFFICIAL_DEFAULT_FEED_PUBKEY: &str =
    "vaelget-ed25519:82W3q2unD2L8tZpy7PZJRL5zIb3GyCMfxifLOqQnlxo=";

const fn default_version() -> u32 {
    1
}

const fn default_true() -> bool {
    true
}

/// Legacy host-environment script module name, renamed to `vael:os/env`.
pub const LEGACY_VAEL_ENV_MODULE: &str = "vael:env";
/// Canonical privileged host-environment script module name.
pub const HOST_ENV_MODULE: &str = "vael:os/env";

static LEGACY_VAEL_ENV_WARNING: std::sync::Once = std::sync::Once::new();

/// Returns `true` for the deprecated `vael:env` name (ASCII case-insensitive).
pub fn is_legacy_vael_env_module(entry: &str) -> bool {
    entry.trim().eq_ignore_ascii_case(LEGACY_VAEL_ENV_MODULE)
}

/// Maps a legacy `vael:env` policy entry to `vael:os/env`; returns every
/// other entry unchanged. Used so a legacy deny entry keeps denying.
pub fn canonical_legacy_policy_module(entry: &str) -> &str {
    if is_legacy_vael_env_module(entry) {
        HOST_ENV_MODULE
    } else {
        entry
    }
}

/// Warns once (per process) on stderr that `vael:env` policy entries are
/// deprecated in favour of `vael:os/env`.
pub fn warn_legacy_vael_env_once() {
    LEGACY_VAEL_ENV_WARNING.call_once(|| {
        eprintln!(
            "warning: legacy script module policy entry `vael:env` is deprecated; use `vael:os/env` instead"
        );
    });
}

const KNOWN_CATEGORIES: &[&str] = &[
    "*",
    "reboot",
    "scope",
    "service",
    "scheduler",
    "script",
    "script_modules",
    "kill_processes",
    "network",
    "win_registry",
    "folder_permissions",
    "nested_archive",
    "tmp",
    "env",
    "desktop_integration",
];

/// Persistent Vaelget CLI & installer configuration (`config.toml`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaelgetConfig {
    /// Configuration schema version (must be `1`).
    #[serde(default = "default_version")]
    pub version: u32,
    /// User demand acceptance and auto-accept / deny policy.
    #[serde(default)]
    pub demands: DemandsPolicy,
    /// Feature enablement toggles (all enabled by default).
    #[serde(default)]
    pub features: FeatureFlags,
    /// Network download policies for external upstream sources.
    #[serde(default)]
    pub network: NetworkPolicy,
    /// Signature requirements and trusted signing keys.
    #[serde(default)]
    pub trust: TrustPolicy,
    /// Named feed selected by default when none is passed explicitly.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "default_registry"
    )]
    pub default_feed: Option<String>,
    /// When `true`, the built-in official feed is disabled entirely.
    #[serde(default)]
    pub disable_default_feed: bool,
    /// Configured package feeds (legacy alias: `registries`).
    #[serde(default, alias = "registries")]
    pub feeds: Vec<FeedConfig>,
    /// Defaults for the `vpm` OS package-manager wrapper (`[vpm]`).
    #[serde(default)]
    pub vpm: VpmConfig,
}

impl Default for VaelgetConfig {
    fn default() -> Self {
        Self {
            version: 1,
            demands: DemandsPolicy::default(),
            features: FeatureFlags::default(),
            network: NetworkPolicy::default(),
            trust: TrustPolicy::default(),
            default_feed: None,
            disable_default_feed: false,
            feeds: Vec::new(),
            vpm: VpmConfig::default(),
        }
    }
}

/// Defaults for the `vpm` OS package-manager wrapper (`[vpm]` in `config.toml`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpmConfig {
    /// Provider driver used when neither `-D`, a `<driver>:` prefix, nor
    /// `VPM_DRIVER` selects one (for example `"winget"` or `"apt"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_driver: Option<String>,
    /// `winget` source filter passed as `--source` (defaults to `"winget"` when unset;
    /// `"*"` or `"all"` omits the filter). Must not start with `-`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget_store: Option<String>,
}

/// Declared package feed entry in `config.toml`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedConfig {
    /// Unique feed name (validated as a [`PackageAlias`]).
    pub name: String,
    /// Feed location: an `https://` or `file://` URL or a local path.
    pub location: String,
    /// Marks this feed as the default when `default_feed` is unset.
    #[serde(default)]
    pub default: bool,
    /// Overrides `trust.require_signed_feeds` for this feed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_signed: Option<bool>,
    /// Feed-specific verification public keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_keys: Vec<String>,
}

/// Fully resolved feed descriptor ready for opening a feed source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedFeed {
    /// Configured or built-in feed name, absent for direct locations.
    pub name: Option<String>,
    /// Feed URL or filesystem path.
    pub location: String,
    /// Whether feed signatures are required.
    pub require_signed: bool,
    /// Verification public keys bound to this feed.
    pub public_keys: Vec<String>,
    /// True when this is the built-in official feed.
    pub is_builtin_default: bool,
}

fn builtin_default_feed() -> ResolvedFeed {
    ResolvedFeed {
        name: Some(OFFICIAL_DEFAULT_FEED_NAME.to_owned()),
        location: OFFICIAL_DEFAULT_FEED_URL.to_owned(),
        require_signed: true,
        public_keys: vec![OFFICIAL_DEFAULT_FEED_PUBKEY.to_owned()],
        is_builtin_default: true,
    }
}

fn validate_feed_location(location: &str) -> Outcome<()> {
    if location.is_empty()
        || location.len() > 4096
        || location
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid(
            "feed location must be a non-empty path or URL without whitespace",
        ));
    }
    if location.contains("://")
        && !(location.starts_with("https://") || location.starts_with("file://"))
    {
        return Err(invalid("feed location must use https:// or file://"));
    }
    Ok(())
}

fn validate_feed_public_keys(keys: &[String]) -> Outcome<()> {
    #[cfg(feature = "signing")]
    {
        for key in keys {
            VerifyingKey::parse(key)?;
        }
        Ok(())
    }
    #[cfg(not(feature = "signing"))]
    {
        if keys.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Unsupported(
                "feed public key validation requires the `signing` feature on `vaelget-config`",
            ))
        }
    }
}

/// Package and feed signature trust policy.
///
/// When `signing` is disabled (`default-features = false`),
/// `TrustPolicy::keys_for_package` and `TrustPolicy::keys_for_feed` are
/// omitted, and any config with non-empty `trusted_keys` or
/// `trusted_feed_keys` fails closed with `CoreError::Unsupported`
/// (`code() == "UNSUPPORTED"`) during validation (see
/// [`VaelgetConfig::validate`] and [`parse_vaelget_config`]).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicy {
    /// Whether unsigned packages are forbidden.
    #[serde(default)]
    pub require_signatures: bool,
    /// Whether unsigned feeds are forbidden when opening registries.
    #[serde(default)]
    pub require_signed_feeds: bool,
    /// Trusted public keys and their package scopes.
    #[serde(default)]
    pub trusted_keys: Vec<TrustedKeyEntry>,
    /// Trusted public keys and their registry/feed scopes.
    #[serde(default)]
    pub trusted_feed_keys: Vec<TrustedFeedKeyEntry>,
}

/// Named public key with exact or trailing-wildcard package scopes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKeyEntry {
    /// Safe descriptive key name.
    pub name: String,
    /// Encoded Ed25519 public key.
    pub public_key: String,
    /// Exact package IDs or prefixes ending in `*`; empty trusts all packages.
    #[serde(default)]
    pub packages: Vec<String>,
}

/// Named public key with exact or trailing-wildcard registry/feed scopes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedFeedKeyEntry {
    /// Safe descriptive feed key name.
    pub name: String,
    /// Encoded Ed25519 public key.
    pub public_key: String,
    /// Exact feed URLs/paths/names or prefixes ending in `*`; empty trusts all feeds.
    #[serde(default)]
    pub feeds: Vec<String>,
}

impl TrustPolicy {
    /// Returns keys whose scopes match a valid package ID.
    #[cfg(feature = "signing")]
    pub fn keys_for_package(&self, package_id: &str) -> Outcome<Vec<VerifyingKey>> {
        PackageId::new(package_id)?;
        let mut keys = Vec::new();
        for entry in &self.trusted_keys {
            validate_trusted_key(entry)?;
            if entry.packages.is_empty()
                || entry
                    .packages
                    .iter()
                    .any(|pattern| match pattern.strip_suffix('*') {
                        Some(prefix) => package_id.starts_with(prefix),
                        None => package_id == pattern,
                    })
            {
                keys.push(VerifyingKey::parse(&entry.public_key)?);
            }
        }
        Ok(keys)
    }

    /// Returns feed verification keys whose scopes match `feed_location` or optional `feed_name`.
    #[cfg(feature = "signing")]
    pub fn keys_for_feed(
        &self,
        feed_location: &str,
        feed_name: Option<&str>,
    ) -> Outcome<Vec<VerifyingKey>> {
        let normalized_location = feed_location.trim_end_matches('/');
        let mut keys = Vec::new();
        for entry in &self.trusted_feed_keys {
            validate_trusted_feed_key(entry)?;
            if entry.feeds.is_empty()
                || entry.feeds.iter().any(|pattern| {
                    let pattern = pattern.trim_end_matches('/');
                    matches_scope_pattern(pattern, normalized_location)
                        || feed_name.is_some_and(|name| matches_scope_pattern(pattern, name))
                })
            {
                keys.push(VerifyingKey::parse(&entry.public_key)?);
            }
        }
        Ok(keys)
    }
}

#[cfg(feature = "signing")]
fn matches_scope_pattern(pattern: &str, candidate: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => candidate.starts_with(prefix),
        None => candidate == pattern,
    }
}

fn validate_trusted_key(entry: &TrustedKeyEntry) -> Outcome<()> {
    validate_safe_label(&entry.name, "trusted key name", 128)?;
    for pattern in &entry.packages {
        if let Some(prefix) = pattern.strip_suffix('*') {
            if !prefix.is_empty() {
                if prefix.contains('*') {
                    return Err(invalid("invalid trusted key package scope pattern"));
                }
                PackageId::new(format!("{prefix}x"))
                    .map_err(|_| invalid("invalid trusted key package scope pattern"))?;
            }
        } else {
            PackageId::new(pattern)
                .map_err(|_| invalid("invalid trusted key package scope pattern"))?;
        }
    }
    #[cfg(feature = "signing")]
    {
        VerifyingKey::parse(&entry.public_key)?;
        Ok(())
    }
    #[cfg(not(feature = "signing"))]
    Err(CoreError::Unsupported(
        "trusted key validation requires the `signing` feature on `vaelget-config`",
    ))
}

fn validate_trusted_feed_key(entry: &TrustedFeedKeyEntry) -> Outcome<()> {
    validate_safe_label(&entry.name, "trusted feed key name", 128)?;
    for pattern in &entry.feeds {
        let trimmed = pattern.trim();
        if trimmed.is_empty()
            || trimmed.len() > 512
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid("invalid trusted feed scope pattern"));
        }
    }
    #[cfg(feature = "signing")]
    {
        VerifyingKey::parse(&entry.public_key)?;
        Ok(())
    }
    #[cfg(not(feature = "signing"))]
    Err(CoreError::Unsupported(
        "trusted key validation requires the `signing` feature on `vaelget-config`",
    ))
}

/// Network security policies governing external software downloads.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    /// Optional hostname allowlist for `kind = "external"` downloads and redirects
    /// (matches exact host or subdomains, e.g. `["github.com", "objects.githubusercontent.com"]`).
    #[serde(default)]
    pub allowed_external_hosts: Vec<String>,
}

/// Policy controlling automatic acceptance or denial of package `[demands]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemandsPolicy {
    /// Automatically accept ALL demands (including privileged script modules and machine scope).
    #[serde(default)]
    pub auto_accept_all: bool,
    /// Automatically accept low-risk demands (`user` scope, desktop integration, `tmp`).
    #[serde(default = "default_true")]
    pub auto_accept_low_risk: bool,
    /// Demand category labels automatically accepted without interactive prompt
    /// (e.g. `["service", "scheduler", "kill_processes", "script", "env"]`).
    #[serde(default)]
    pub auto_accept: Vec<String>,
    /// Privileged `vael:*` script modules automatically accepted without prompt
    /// (e.g. `["vael:fs", "vael:os/env"]` or `["*"]`). Empty by default.
    #[serde(default)]
    pub auto_accept_script_modules: Vec<String>,
    /// Demand category labels unconditionally denied before script execution.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Specific `vael:*` script modules unconditionally denied.
    #[serde(default)]
    pub deny_script_modules: Vec<String>,
    /// When `true`, prompt for non-sandbox-elevated demands even under `--root`.
    #[serde(default)]
    pub prompt_in_sandbox: bool,
}

impl Default for DemandsPolicy {
    fn default() -> Self {
        Self {
            auto_accept_all: false,
            auto_accept_low_risk: true,
            auto_accept: Vec::new(),
            auto_accept_script_modules: Vec::new(),
            deny: Vec::new(),
            deny_script_modules: Vec::new(),
            prompt_in_sandbox: false,
        }
    }
}

/// Enablement flags for installer capabilities (all enabled by default).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureFlags {
    /// Allow installing OS services (`install.services`).
    #[serde(default = "default_true")]
    pub install_services: bool,
    /// Allow installing scheduled tasks (`install.scheduled_tasks`).
    #[serde(default = "default_true")]
    pub install_scheduled_tasks: bool,
    /// Allow terminating running processes declared in `demands.kill_processes`.
    #[serde(default = "default_true")]
    pub kill_processes: bool,
    /// Allow registering file extensions & MIME associations.
    #[serde(default = "default_true")]
    pub register_file_extensions: bool,
    /// Enable Freedesktop XDG integration hooks (`update-desktop-database`, `update-mime-database`, `xdg-mime`, `gio`).
    #[serde(default = "default_true")]
    pub xdg_integration: bool,
    /// Allow creating desktop shortcut entries.
    #[serde(default = "default_true")]
    pub desktop_shortcuts: bool,
    /// Allow creating OS application menu entries.
    #[serde(default = "default_true")]
    pub menu_entries: bool,
}

impl Default for FeatureFlags {
    fn default() -> Self {
        Self {
            install_services: true,
            install_scheduled_tasks: true,
            kill_processes: true,
            register_file_extensions: true,
            xdg_integration: true,
            desktop_shortcuts: true,
            menu_entries: true,
        }
    }
}

impl VaelgetConfig {
    /// Validates configuration version, category names, and script module entries.
    ///
    /// Fails closed when `signing` is disabled (`default-features = false`):
    /// if `trust.trusted_keys` or `trust.trusted_feed_keys` is non-empty, this
    /// returns `CoreError::Unsupported` (`code() == "UNSUPPORTED"`) rather
    /// than silently ignoring trusted keys that cannot be validated without
    /// the `signing` feature (which also omits `TrustPolicy::keys_for_package`
    /// and `TrustPolicy::keys_for_feed`).
    pub fn validate(&self) -> Outcome<()> {
        for entry in &self.trust.trusted_keys {
            validate_trusted_key(entry)?;
        }
        for entry in &self.trust.trusted_feed_keys {
            validate_trusted_feed_key(entry)?;
        }
        if self.version != 1 {
            return Err(invalid("vaelget config version must equal 1"));
        }
        for cat in self
            .demands
            .auto_accept
            .iter()
            .chain(self.demands.deny.iter())
        {
            if !KNOWN_CATEGORIES.contains(&cat.as_str()) {
                return Err(invalid("unknown category in demands policy"));
            }
        }
        for module in &self.demands.auto_accept_script_modules {
            if is_legacy_vael_env_module(module) {
                return Err(invalid(
                    "demands.auto_accept_script_modules entry `vael:env` is deprecated and rejected; it must never silently grant host environment access — use `vael:os/env` instead",
                ));
            }
        }
        for module in self
            .demands
            .auto_accept_script_modules
            .iter()
            .chain(self.demands.deny_script_modules.iter())
        {
            if module != "*"
                && (!module.to_ascii_lowercase().starts_with("vael:")
                    || module.chars().any(|c| c.is_control() || c.is_whitespace()))
            {
                return Err(invalid(
                    "script module policy entries must be `*` or `vael:<module>`",
                ));
            }
        }
        for host in &self.network.allowed_external_hosts {
            if !is_valid_host_pattern(host) {
                return Err(invalid(
                    "network.allowed_external_hosts entries must be plain hostnames without schemes, paths, or credentials",
                ));
            }
        }
        if let Some(ref drv) = self.vpm.default_driver {
            if drv.starts_with('-')
                || drv.contains('/')
                || drv.contains('\\')
                || drv.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(invalid(
                    "vpm.default_driver must be a plain provider identifier",
                ));
            }
            ProviderId::new(drv)?;
        }
        if let Some(ref store) = self.vpm.winget_store {
            validate_vpm_winget_store(store)?;
        }
        let mut feed_names = std::collections::BTreeSet::new();
        let mut default_feed_count = 0usize;
        for feed in &self.feeds {
            PackageAlias::new(&feed.name).map_err(|_| invalid("invalid feed name"))?;
            if !feed_names.insert(feed.name.as_str()) {
                return Err(invalid("duplicate feed name"));
            }
            validate_feed_location(&feed.location)?;
            if feed.default {
                default_feed_count += 1;
            }
            validate_feed_public_keys(&feed.public_keys)?;
        }
        if default_feed_count > 1 {
            return Err(invalid("at most one feed may set `default = true`"));
        }
        if let Some(name) = &self.default_feed {
            if default_feed_count > 0 {
                return Err(invalid(
                    "`default_feed` conflicts with a feed marked `default = true`",
                ));
            }
            let configured = feed_names.contains(name.as_str());
            let builtin = name == OFFICIAL_DEFAULT_FEED_NAME && !self.disable_default_feed;
            if !configured && !builtin {
                return Err(invalid(
                    "`default_feed` must name a configured feed or the built-in official feed",
                ));
            }
        }
        Ok(())
    }

    /// Resolves the feed to open from an optional explicit spec and the config.
    ///
    /// An explicit spec matches a configured feed name first, then falls back
    /// to the built-in official feed (when allowed), and otherwise is treated
    /// as a direct feed location inheriting `trust.require_signed_feeds`.
    pub fn resolve_feed(
        &self,
        explicit: Option<&str>,
        allow_builtin_default: bool,
    ) -> Outcome<Option<ResolvedFeed>> {
        let builtin_allowed = allow_builtin_default && !self.disable_default_feed;
        if let Some(spec) = explicit {
            if let Some(feed) = self.feeds.iter().find(|feed| feed.name == spec) {
                return Ok(Some(self.resolve_configured_feed(feed)));
            }
            if spec == OFFICIAL_DEFAULT_FEED_NAME && builtin_allowed {
                return Ok(Some(builtin_default_feed()));
            }
            validate_feed_location(spec)?;
            return Ok(Some(ResolvedFeed {
                name: None,
                location: spec.to_owned(),
                require_signed: self.trust.require_signed_feeds,
                public_keys: Vec::new(),
                is_builtin_default: false,
            }));
        }
        if let Some(default_feed) = &self.default_feed {
            if let Some(feed) = self.feeds.iter().find(|feed| feed.name == *default_feed) {
                return Ok(Some(self.resolve_configured_feed(feed)));
            }
            if default_feed == OFFICIAL_DEFAULT_FEED_NAME && builtin_allowed {
                return Ok(Some(builtin_default_feed()));
            }
            return Err(invalid(
                "`default_feed` must name a configured feed or the built-in official feed",
            ));
        }
        if let Some(feed) = self.feeds.iter().find(|feed| feed.default) {
            return Ok(Some(self.resolve_configured_feed(feed)));
        }
        if self.feeds.is_empty() {
            return Ok(builtin_allowed.then(builtin_default_feed));
        }
        if self.feeds.len() == 1 {
            return Ok(Some(self.resolve_configured_feed(&self.feeds[0])));
        }
        Err(CoreError::Config {
            code: "CONFIG_INVALID",
            message: "multiple feeds are configured without a default; set `default_feed` or pass `--registry`".to_owned(),
        })
    }

    fn resolve_configured_feed(&self, feed: &FeedConfig) -> ResolvedFeed {
        ResolvedFeed {
            name: Some(feed.name.clone()),
            location: feed.location.clone(),
            require_signed: feed
                .require_signed
                .unwrap_or(self.trust.require_signed_feeds),
            public_keys: feed.public_keys.clone(),
            is_builtin_default: false,
        }
    }

    /// Renders a clean commented TOML template representing default configuration.
    pub fn to_default_toml() -> String {
        r#"version = 1

# default_feed = "vaelget"
# disable_default_feed = false

# [[feeds]]
# name = "corp"
# location = "https://feeds.example.com/vaelget"
# default = true
# require_signed = true
# public_keys = []

[demands]
auto_accept_all = false
auto_accept_low_risk = true
# auto_accept = ["service", "scheduler", "kill_processes", "script", "env", "win_registry"]
auto_accept = []
# auto_accept_script_modules = ["vael:fs", "vael:os/env"]
auto_accept_script_modules = []
deny = []
deny_script_modules = []
prompt_in_sandbox = false

[features]
install_services = true
install_scheduled_tasks = true
kill_processes = true
register_file_extensions = true
xdg_integration = true
desktop_shortcuts = true
menu_entries = true

[network]
# allowed_external_hosts = ["github.com", "objects.githubusercontent.com"]
allowed_external_hosts = []

[vpm]
# default_driver = "winget"
# winget_store = "winget"

# [trust]
# require_signatures = false
# require_signed_feeds = false
# trusted_keys = []
# trusted_feed_keys = []
"#
        .to_owned()
    }
}

fn validate_vpm_winget_store(store: &str) -> Outcome<()> {
    if store.is_empty()
        || store.len() > 64
        || store.starts_with('-')
        || store.chars().any(|c| c.is_control() || c.is_whitespace())
        || !store
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'*'))
    {
        return Err(invalid(
            "vpm.winget_store must be a store name such as `winget`, `msstore`, `*`, or `all`",
        ));
    }
    Ok(())
}

fn is_valid_host_pattern(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 253
        && !trimmed.starts_with('.')
        && !trimmed.ends_with('.')
        && !trimmed.contains("..")
        && !trimmed.contains("://")
        && !trimmed.contains('/')
        && !trimmed.contains('@')
        && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

/// Parses and validates a [`VaelgetConfig`] from TOML text.
///
/// When `signing` is disabled (`default-features = false`), parsing a config
/// with non-empty `trusted_keys` or `trusted_feed_keys` fails closed with
/// `CoreError::Unsupported` (`code() == "UNSUPPORTED"`), via
/// [`VaelgetConfig::validate`]; `TrustPolicy::keys_for_package` and
/// `TrustPolicy::keys_for_feed` are omitted in that configuration.
pub fn parse_vaelget_config(input: &str) -> Outcome<VaelgetConfig> {
    let mut cfg: VaelgetConfig = super::parse(input, super::Format::Toml)?;
    // Legacy `vael:env` deny entries keep denying: map them to the canonical
    // `vael:os/env` host-module name (and warn once). A legacy auto-accept
    // entry is rejected by `validate` below instead of silently granting.
    if cfg
        .demands
        .deny_script_modules
        .iter()
        .any(|entry| is_legacy_vael_env_module(entry))
    {
        warn_legacy_vael_env_once();
        let mut mapped: Vec<String> = Vec::new();
        for entry in &cfg.demands.deny_script_modules {
            let canonical = canonical_legacy_policy_module(entry).to_owned();
            if !mapped.contains(&canonical) {
                mapped.push(canonical);
            }
        }
        cfg.demands.deny_script_modules = mapped;
    }
    cfg.validate()?;
    Ok(cfg)
}

/// Loads [`VaelgetConfig`] from `path`, returning [`VaelgetConfig::default()`] if `path` does not exist.
pub fn load_vaelget_config(path: &Path) -> Outcome<VaelgetConfig> {
    match std::fs::read_to_string(path) {
        Ok(raw) => parse_vaelget_config(&raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(VaelgetConfig::default()),
        Err(e) => Err(vaelget_core::CoreError::Io(e)),
    }
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;
    use vaelget_core::SigningKeyPair;

    #[test]
    fn feed_trust_policy_scopes_and_validates_keys() {
        let corp = SigningKeyPair::generate().unwrap().public_key();
        let mirror = SigningKeyPair::generate().unwrap().public_key();
        let toml_cfg = format!(
            r#"version = 1

[trust]
require_signed_feeds = true

[[trust.trusted_feed_keys]]
name = "corp"
public_key = "{}"
feeds = ["https://feeds.corp.example/*", "corp-main"]

[[trust.trusted_feed_keys]]
name = "mirror"
public_key = "{}"
"#,
            corp.to_encoded(),
            mirror.to_encoded(),
        );
        let cfg = parse_vaelget_config(&toml_cfg).unwrap();
        assert!(cfg.trust.require_signed_feeds);
        assert_eq!(
            cfg.trust
                .keys_for_feed("https://feeds.corp.example/vaelget/", None)
                .unwrap(),
            vec![corp.clone(), mirror.clone()]
        );
        assert_eq!(
            cfg.trust
                .keys_for_feed("https://other.example/feed", Some("corp-main"))
                .unwrap(),
            vec![corp, mirror.clone()]
        );
        assert_eq!(
            cfg.trust
                .keys_for_feed("https://other.example/feed", Some("other"))
                .unwrap(),
            vec![mirror]
        );
    }

    #[test]
    fn legacy_vael_env_deny_maps_to_vael_os_env() {
        let cfg = parse_vaelget_config(
            "version = 1\n[demands]\ndeny_script_modules = [\"vael:env\", \"VAEL:ENV\", \"vael:fs\"]\n",
        )
        .unwrap();
        assert_eq!(
            cfg.demands.deny_script_modules,
            vec!["vael:os/env".to_owned(), "vael:fs".to_owned()],
            "legacy vael:env deny must map to vael:os/env so it still denies"
        );
        assert_eq!(canonical_legacy_policy_module("vael:env"), "vael:os/env");
        assert!(is_legacy_vael_env_module("Vael:Env"));
    }

    #[test]
    fn legacy_vael_env_auto_accept_is_rejected() {
        let err = parse_vaelget_config(
            "version = 1\n[demands]\nauto_accept_script_modules = [\"vael:env\"]\n",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("vael:os/env"),
            "auto-accept legacy rejection must point to vael:os/env: {err}"
        );
        // Direct validation (programmatically built config) rejects it too.
        let mut cfg = VaelgetConfig::default();
        cfg.demands
            .auto_accept_script_modules
            .push("vael:env".to_owned());
        assert!(cfg.validate().is_err());
    }
}
