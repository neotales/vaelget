//! Strict, side-effect-free configuration and pure platform root resolution.
//!
//! Ported from Neoget's `neoget-config` foundation and extended with Vaelget's
//! cross-platform [`PlatformRoots`] resolver.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::Deserialize;
use std::path::{Path, PathBuf};
use vaelget_core::{CoreError, Outcome, ProviderId, sha256_hex};

mod diagnostic;
mod neoenv;
mod policy;
mod roots;

pub use diagnostic::{ParseDiagnostic, parse_diagnostic};
pub use neoenv::*;
pub use policy::{
    DemandsPolicy, FeatureFlags, FeedConfig, HOST_ENV_MODULE, LEGACY_VAEL_ENV_MODULE,
    NetworkPolicy, OFFICIAL_DEFAULT_FEED_NAME, OFFICIAL_DEFAULT_FEED_PUBKEY,
    OFFICIAL_DEFAULT_FEED_URL, ResolvedFeed, TrustPolicy, TrustedFeedKeyEntry, TrustedKeyEntry,
    VaelgetConfig, VpmConfig, canonical_legacy_policy_module, is_legacy_vael_env_module,
    load_vaelget_config, parse_vaelget_config, warn_legacy_vael_env_once,
};
pub use roots::{
    BinDirectories, BinRootOverrides, BinRootPlatform, PlatformEnvBases, PlatformRoots,
    ResolvedBinRoot, VAELENV_FILENAMES, XdgPaths, discover_project_root, discover_vaelenv_file,
    is_vaelenv_filename, parse_xdg_user_dirs_desktop, resolve_bin_root,
};

/// Creates a stable key for project-scoped state without exposing the project path.
///
/// Absolute roots are canonicalized when they exist; for a missing root the
/// lexically normalized path's nearest existing ancestor is canonicalized and
/// the remaining tail re-joined, so the key remains stable before and after
/// creation even when an ancestor is a symlink (including Windows 8.3 short
/// paths and macOS `/var` -> `/private/var`). If no ancestor can be
/// canonicalized, the lexically normalized path is used. Other
/// canonicalization I/O failures are returned.
pub fn project_storage_key(project_root: &Path) -> Outcome<String> {
    if !project_root.is_absolute() {
        return Err(invalid("project root must be an absolute path"));
    }
    #[cfg(unix)]
    let has_control = {
        use std::os::unix::ffi::OsStrExt;
        project_root
            .as_os_str()
            .as_bytes()
            .iter()
            .any(|byte| *byte < 0x20 || *byte == 0x7f)
            || project_root.to_string_lossy().chars().any(char::is_control)
    };
    #[cfg(not(unix))]
    let has_control = project_root.to_string_lossy().chars().any(char::is_control);
    if project_root.as_os_str().is_empty() || has_control {
        return Err(invalid("invalid project root path"));
    }
    let path = match std::fs::canonicalize(project_root) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let normalized = lexical_normalize(project_root);
            let mut resolved = None;
            for ancestor in normalized.ancestors() {
                match std::fs::canonicalize(ancestor) {
                    Ok(canonical) => {
                        let tail = normalized.strip_prefix(ancestor).unwrap_or(Path::new(""));
                        resolved = Some(if tail.as_os_str().is_empty() {
                            canonical
                        } else {
                            canonical.join(tail)
                        });
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(CoreError::Io(error)),
                }
            }
            resolved.unwrap_or(normalized)
        }
        Err(error) => return Err(CoreError::Io(error)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        Ok(sha256_hex(&bytes[..end])[..16].to_owned())
    }
    #[cfg(not(unix))]
    {
        let mut normalized = path.to_string_lossy().into_owned();
        #[cfg(windows)]
        {
            if let Some(rest) = normalized.strip_prefix(r"\\?\UNC\") {
                normalized = format!(r"\\{rest}");
            } else if let Some(rest) = normalized.strip_prefix(r"\\?\") {
                normalized = rest.to_owned();
            }
        }
        normalized = normalized.replace('\\', "/");
        while normalized.len() > 1 && normalized.ends_with('/') && !is_windows_root(&normalized) {
            normalized.pop();
        }
        Ok(sha256_hex(normalized.as_bytes())[..16].to_owned())
    }
}

#[cfg(not(unix))]
fn is_windows_root(path: &str) -> bool {
    if !cfg!(windows) {
        return false;
    }
    (path.len() == 3 && path.as_bytes()[1] == b':')
        || (path.starts_with("//")
            && path[2..].split('/').filter(|part| !part.is_empty()).count() == 2)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if normalized.file_name().is_some() {
                    normalized.pop();
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn validate_root(path: &Path, _label: &str) -> Outcome<()> {
    if path.as_os_str().is_empty() || path.to_string_lossy().chars().any(char::is_control) {
        return Err(invalid("invalid root path"));
    }
    Ok(())
}

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 1024;

/// Explicit input format; no content sniffing or fallback on parse errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// TOML format.
    Toml,
    /// YAML format.
    Yaml,
}

/// Bundle v1 configuration (ported from Neoget). Unknown fields are rejected.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    /// Schema version (must equal `1`).
    pub version: u32,
    /// Optional binary root directory overrides.
    #[serde(default)]
    pub bin: BinDirectories,
    /// Configured tools keyed by canonical tool name.
    #[serde(default, deserialize_with = "unique_map")]
    pub tools: BTreeMap<String, Tool>,
    /// One-hop tool aliases.
    #[serde(default, deserialize_with = "unique_strings")]
    pub aliases: BTreeMap<String, String>,
    /// Named catalog sources.
    #[serde(default, deserialize_with = "unique_map")]
    pub sources: BTreeMap<String, Source>,
    /// Exact version pins keyed by canonical tool name.
    #[serde(default, deserialize_with = "unique_strings")]
    pub pins: BTreeMap<String, String>,
}

/// Provider-native tool identity. GitHub tools require an asset declaration.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    /// Provider identifier.
    #[serde(deserialize_with = "strict_string")]
    pub provider: String,
    /// Provider-native package name.
    #[serde(deserialize_with = "strict_string")]
    pub package: String,
    /// Optional exact version.
    #[serde(default, deserialize_with = "present_string")]
    pub version: Option<String>,
    /// Release asset selector (required for `github` tools).
    #[serde(default, deserialize_with = "present")]
    pub asset: Option<Asset>,
    /// Published executable basename, not a path.
    #[serde(default, deserialize_with = "present_string")]
    pub rename: Option<String>,
    /// Tool-level aliases.
    #[serde(default, deserialize_with = "string_list")]
    pub aliases: Vec<String>,
}

/// Catalog source declaration.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Provider identifier.
    #[serde(deserialize_with = "strict_string")]
    pub provider: String,
    /// HTTPS catalog URL.
    #[serde(deserialize_with = "strict_string")]
    pub url: String,
}

/// Exactly one of `exact` or `template` selects a release asset.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    /// Exact release asset filename.
    #[serde(default, deserialize_with = "present_string")]
    pub exact: Option<String>,
    /// Asset filename template accepting only `{version}`, `{os}`, `{arch}`.
    #[serde(default, deserialize_with = "present_string")]
    pub template: Option<String>,
    /// Optional archive member filter.
    #[serde(default, deserialize_with = "present")]
    pub member: Option<Member>,
}

/// Safe grep-like archive filter: exact relative path or literal basename.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Member {
    /// Exact relative archive member path.
    #[serde(default, deserialize_with = "present_string")]
    pub exact: Option<String>,
    /// Literal executable basename anywhere in the archive.
    #[serde(default, deserialize_with = "present_string")]
    pub basename: Option<String>,
}

struct StrictString(String);
impl<'de> Deserialize<'de> for StrictString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StringOnly;
        impl serde::de::Visitor<'_> for StringOnly {
            type Value = StrictString;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string, not a coerced scalar or null")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictString(value.to_owned()))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictString(value))
            }
        }
        deserializer.deserialize_any(StringOnly)
    }
}

fn strict_string<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    StrictString::deserialize(deserializer).map(|value| value.0)
}

fn present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    strict_string(deserializer).map(Some)
}

fn string_list<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Vec::<StrictString>::deserialize(deserializer)
        .map(|values| values.into_iter().map(|value| value.0).collect())
}

fn unique_strings<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    unique_map::<D, StrictString>(deserializer)
        .map(|map| map.into_iter().map(|(key, value)| (key, value.0)).collect())
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn unique_map<'de, D, T>(deserializer: D) -> Result<BTreeMap<String, T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Unique<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Unique<T> {
        type Value = BTreeMap<String, T>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded mapping with unique keys")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut access: M,
        ) -> Result<Self::Value, M::Error> {
            let mut map = BTreeMap::new();
            while let Some(StrictString(key)) = access.next_key::<StrictString>()? {
                if map.len() >= MAX_ENTRIES || map.contains_key(&key) {
                    return Err(serde::de::Error::custom(
                        "duplicate key or mapping exceeds 1024 entries",
                    ));
                }
                map.insert(key, access.next_value()?);
            }
            Ok(map)
        }
    }
    deserializer.deserialize_map(Unique(std::marker::PhantomData))
}

pub(crate) fn invalid(message: &'static str) -> CoreError {
    CoreError::Config {
        code: "CONFIG_INVALID",
        message: message.to_owned(),
    }
}

pub(crate) fn atom(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && value != "."
        && value != ".."
}

pub(crate) fn text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value.chars().any(char::is_control)
        && !value.chars().any(char::is_whitespace)
}

fn executable_name(value: &str) -> bool {
    vaelget_core::validate_filename(value).is_ok()
}

pub(crate) fn parse<T: serde::de::DeserializeOwned>(input: &str, format: Format) -> Outcome<T> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(invalid("configuration exceeds 1 MiB"));
    }
    match format {
        Format::Toml => toml::from_str(input).map_err(|cause| {
            let detail = parse_diagnostic(&cause, input)
                .map(|d| format!("line {}, col {}: {}", d.line, d.column, d.message))
                .unwrap_or_else(|| "invalid TOML syntax".to_owned());
            CoreError::Config {
                code: "CONFIG_SYNTAX",
                message: format!("invalid TOML configuration: {detail}"),
            }
        }),
        Format::Yaml => serde_yaml_ng::from_str(input).map_err(|cause| {
            let detail = parse_diagnostic(&cause, input)
                .map(|d| format!("line {}, col {}: {}", d.line, d.column, d.message))
                .unwrap_or_else(|| "invalid YAML syntax".to_owned());
            CoreError::Config {
                code: "CONFIG_SYNTAX",
                message: format!("invalid YAML configuration: {detail}"),
            }
        }),
    }
}

/// Parse and validate a bundle. Rejects unsupported versions without fallback.
pub fn parse_bundle(input: &str, format: Format) -> Outcome<Bundle> {
    let bundle: Bundle = parse(input, format)?;
    bundle.validate()?;
    Ok(bundle)
}

impl Bundle {
    /// Validate manually constructed bundles as well as parsed ones.
    pub fn validate(&self) -> Outcome<()> {
        if self.version != 1 {
            return Err(invalid("only bundle version 1 is supported"));
        }
        for path in [self.bin.user.as_deref(), self.bin.global.as_deref()]
            .into_iter()
            .flatten()
        {
            if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
                return Err(invalid(
                    "bin directory must be a nonempty bounded path without controls",
                ));
            }
        }
        if self.tools.len() + self.aliases.len() + self.sources.len() + self.pins.len()
            > MAX_ENTRIES
        {
            return Err(invalid("configuration exceeds 1024 entries"));
        }
        let mut aliases = self.aliases.clone();
        for (name, tool) in &self.tools {
            if !atom(name) {
                return Err(invalid("invalid tool name"));
            }
            ProviderId::new(&tool.provider)?;
            if !text(&tool.package) || tool.version.as_ref().is_some_and(|v| !text(v)) {
                return Err(invalid("invalid package or version"));
            }
            if tool.rename.as_ref().is_some_and(|v| !executable_name(v)) {
                return Err(invalid("rename must be a portable executable basename"));
            }
            if tool.provider == "github" {
                if tool.rename.is_none() && !executable_name(name) {
                    return Err(invalid(
                        "GitHub tool name requires a safe executable name or rename",
                    ));
                }
                let parts: Vec<_> = tool.package.split('/').collect();
                if parts.len() != 2 || !parts.iter().all(|v| atom(v)) {
                    return Err(invalid("GitHub package must be owner/repository"));
                }
                tool.asset
                    .as_ref()
                    .ok_or_else(|| invalid("GitHub tools require asset selection"))?
                    .validate()?;
            } else if tool.asset.is_some() || tool.rename.is_some() {
                return Err(invalid(
                    "asset and rename are only supported for owned GitHub binaries",
                ));
            }
            if tool.aliases.len() > 64 {
                return Err(invalid("too many tool aliases"));
            }
            for alias in &tool.aliases {
                if aliases.insert(alias.clone(), name.clone()).is_some() {
                    return Err(invalid("duplicate alias"));
                }
            }
        }
        for (alias, target) in &aliases {
            if !atom(alias) || self.tools.contains_key(alias) || !self.tools.contains_key(target) {
                return Err(invalid(
                    "alias must uniquely name an existing tool; alias chains are not allowed",
                ));
            }
        }
        for (name, source) in &self.sources {
            ProviderId::new(&source.provider)?;
            if !atom(name)
                || !text(&source.url)
                || !source.url.starts_with("https://")
                || source.url[8..].is_empty()
                || source.url[8..].contains('@')
            {
                return Err(invalid(
                    "source requires a name and credential-free HTTPS URL",
                ));
            }
        }
        for (name, version) in &self.pins {
            if !self.tools.contains_key(name) || !text(version) {
                return Err(invalid(
                    "pin requires an existing canonical tool and exact version",
                ));
            }
            if self.tools[name]
                .version
                .as_ref()
                .is_some_and(|v| v != version)
            {
                return Err(invalid("pin conflicts with declared tool version"));
            }
        }
        Ok(())
    }

    /// Resolve a canonical tool name or one-hop alias.
    pub fn resolve_tool(&self, name_or_alias: &str) -> Outcome<(&str, &Tool)> {
        if let Some((canonical, tool)) = self.tools.get_key_value(name_or_alias) {
            return Ok((canonical.as_str(), tool));
        }
        if let Some(canonical) = self.aliases.get(name_or_alias)
            && let Some(tool) = self.tools.get(canonical)
        {
            return Ok((canonical.as_str(), tool));
        }
        for (canonical, tool) in &self.tools {
            if tool.aliases.iter().any(|a| a == name_or_alias) {
                return Ok((canonical.as_str(), tool));
            }
        }
        Err(invalid("unknown tool or alias"))
    }
}

impl Asset {
    /// Validate asset selection rules (`exact` xor `template` + optional `member`).
    pub fn validate(&self) -> Outcome<()> {
        match (&self.exact, &self.template) {
            (Some(exact), None) => {
                if !executable_name(exact) || exact.len() > 128 {
                    return Err(invalid("invalid exact asset filename"));
                }
            }
            (None, Some(tmpl)) => {
                validate_asset_template(tmpl)?;
            }
            _ => {
                return Err(invalid(
                    "asset requires exactly one of `exact` or `template`",
                ));
            }
        }
        if let Some(member) = &self.member {
            member.validate()?;
        }
        Ok(())
    }
}

impl Member {
    /// Validate archive member selector (`exact` xor `basename`).
    pub fn validate(&self) -> Outcome<()> {
        match (&self.exact, &self.basename) {
            (Some(exact), None) => {
                vaelget_core::validate_relative_path(exact)
                    .map_err(|_| invalid("invalid exact archive member path"))?;
            }
            (None, Some(basename)) => {
                if !executable_name(basename) {
                    return Err(invalid("invalid archive member basename"));
                }
            }
            _ => {
                return Err(invalid(
                    "member requires exactly one of `exact` or `basename`",
                ));
            }
        }
        Ok(())
    }
}

fn validate_asset_template(tmpl: &str) -> Outcome<()> {
    if tmpl.is_empty()
        || tmpl.len() > 128
        || tmpl.contains('/')
        || tmpl.contains('\\')
        || tmpl.chars().any(char::is_control)
    {
        return Err(invalid("invalid asset template"));
    }
    let mut rest = tmpl;
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start + 1..].find('}') else {
            return Err(invalid("unclosed placeholder in asset template"));
        };
        let key = &rest[start + 1..start + 1 + end];
        if !matches!(key, "version" | "os" | "arch") {
            return Err(invalid(
                "asset template supports only {version}, {os}, and {arch}",
            ));
        }
        rest = &rest[start + 1 + end + 1..];
    }
    if rest.contains('}') {
        return Err(invalid("unmatched '}' in asset template"));
    }
    Ok(())
}
