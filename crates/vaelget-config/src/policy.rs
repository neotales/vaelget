//! Vaelget installation policy, demands auto-accept configuration, and feature flags.
//!
//! Loaded optionally from `$XDG_CONFIG_HOME/vaelget/config.toml` (or an explicit `--config` path).

use std::path::Path;

use serde::{Deserialize, Serialize};
#[cfg(not(feature = "signing"))]
use vaelget_core::CoreError;
#[cfg(feature = "signing")]
use vaelget_core::VerifyingKey;
use vaelget_core::{Outcome, PackageId, validate_safe_label};

use super::invalid;

const fn default_version() -> u32 {
    1
}

const fn default_true() -> bool {
    true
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
}

impl Default for VaelgetConfig {
    fn default() -> Self {
        Self {
            version: 1,
            demands: DemandsPolicy::default(),
            features: FeatureFlags::default(),
            network: NetworkPolicy::default(),
            trust: TrustPolicy::default(),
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
                PackageId::new(format!("{prefix}x"))?;
            }
        } else {
            PackageId::new(pattern)?;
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
    /// (e.g. `["vael:fs", "vael:env"]` or `["*"]`). Empty by default.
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
        Ok(())
    }

    /// Renders a clean commented TOML template representing default configuration.
    pub fn to_default_toml() -> String {
        r#"version = 1

[demands]
auto_accept_all = false
auto_accept_low_risk = true
# auto_accept = ["service", "scheduler", "kill_processes", "script", "env", "win_registry"]
auto_accept = []
# auto_accept_script_modules = ["vael:fs", "vael:env"]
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

# [trust]
# require_signatures = false
# require_signed_feeds = false
# trusted_keys = []
# trusted_feed_keys = []
"#
        .to_owned()
    }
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
    let cfg: VaelgetConfig = super::parse(input, super::Format::Toml)?;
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
}
