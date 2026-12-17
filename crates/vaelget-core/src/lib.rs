//! Shared cross-platform contracts, identities, target triples, checksums,
//! safe root categories, and path validation for Vaelget.
#![forbid(unsafe_code)]

pub mod checksum;
pub mod delegation;
pub mod env;
pub mod journal;
pub mod path_safety;
#[cfg(feature = "signing")]
pub mod signing;
pub mod target;

use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Serialize};

pub use checksum::{Checksum, Sha256Hasher, blake3_hex, sha256_hex};
pub use delegation::{DELEGATION_CHAIN_ENV, MAX_DELEGATION_DEPTH, next_delegation_chain};
pub use env::{EnvPathRoot, EnvVarOp, is_safe_env_root, validate_env_root_var_name};
pub use journal::{
    InstallBundleCommit, InstallJournal, InstalledArtifact, InstalledDependency, InstalledPackage,
    InstalledVersion, MemoryJournal, StoredManifest, StoredUninstallScript, now_epoch_string,
    uninstall_bundle_sha256,
};
pub use path_safety::{
    is_dangerous_file_extension, is_reserved_system_binary, validate_env_key, validate_exec_ref,
    validate_extension, validate_filename, validate_mime_type, validate_process_name,
    validate_registry_subkey, validate_relative_path, validate_safe_label, validate_service_name,
};
#[cfg(feature = "signing")]
pub use signing::{
    FeedSignatureFile, SignatureBundle, SignatureEnvelope, SigningKeyPair, VerifyingKey,
    verify_envelope_against_keys, verify_feed_signatures,
};
pub use target::{TargetArch, TargetOs, TargetTriple};

/// Stable provider identifier, independent of a user's display label.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderId(String);

impl ProviderId {
    /// Creates an identifier containing lowercase ASCII letters, digits, `-`, or `_`.
    pub fn new(value: impl Into<String>) -> Outcome<Self> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte)
            })
        {
            return Err(CoreError::InvalidIdentity("invalid provider id"));
        }
        Ok(Self(value))
    }

    /// Returns the canonical provider identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProviderId {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ProviderId> for String {
    fn from(value: ProviderId) -> Self {
        value.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validates one scoped package identity segment (`scope`, `name`, or alias).
///
/// Accepts 1..=64 lowercase ASCII letters, digits, `-`, `_`, and `.`.
/// Rejects leading `-`/`.`, trailing `.`, `..`, and Windows reserved devices.
fn validate_identity_segment(segment: &str, error: &'static str) -> Outcome<()> {
    if segment.is_empty()
        || segment.len() > 64
        || segment.starts_with('-')
        || segment.starts_with('.')
        || segment.ends_with('.')
        || segment.contains("..")
        || !segment.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        || path_safety::is_windows_reserved_device(segment)
    {
        return Err(CoreError::InvalidIdentity(error));
    }
    Ok(())
}

/// Validated scoped Vaelget native package identifier (`<scope>/<name>`).
///
/// Both segments accept lowercase ASCII letters, digits, `-`, `_`, and `.` up
/// to 64 bytes each; must not start with `-` or `.`, end with `.`, contain
/// `..`, or match a Windows reserved device name. Exactly one `/` separates
/// scope and name.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageId(String);

impl PackageId {
    /// Validates and constructs a scoped Vaelget package identifier.
    pub fn new(value: impl Into<String>) -> Outcome<Self> {
        let value = value.into();
        let Some((scope, name)) = value.split_once('/') else {
            return Err(CoreError::InvalidIdentity("invalid vaelget package id"));
        };
        if name.contains('/') {
            return Err(CoreError::InvalidIdentity("invalid vaelget package id"));
        }
        validate_identity_segment(scope, "invalid vaelget package id")?;
        validate_identity_segment(name, "invalid vaelget package id")?;
        Ok(Self(value))
    }

    /// Constructs a scoped package identifier from validated scope and name parts.
    pub fn from_parts(scope: impl AsRef<str>, name: impl AsRef<str>) -> Outcome<Self> {
        let scope = scope.as_ref();
        let name = name.as_ref();
        validate_identity_segment(scope, "invalid vaelget package id")?;
        validate_identity_segment(name, "invalid vaelget package id")?;
        Ok(Self(format!("{scope}/{name}")))
    }

    /// Returns the validated package identifier string (`<scope>/<name>`).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the scope segment before the `/`.
    pub fn scope(&self) -> &str {
        self.0
            .split_once('/')
            .map(|(scope, _)| scope)
            .expect("validated package id always contains a scope")
    }

    /// Returns the name segment after the `/`.
    pub fn name(&self) -> &str {
        self.0
            .split_once('/')
            .map(|(_, name)| name)
            .expect("validated package id always contains a name")
    }

    /// Returns an injective single-segment filename-safe slug.
    ///
    /// The slug encodes both segments as `p<scope-len>-<scope>-<name>` (for
    /// example `jqlang/jq` becomes `p6-jqlang-jq`). Because validated
    /// [`PackageId`] segments are non-empty ASCII `[a-z0-9._-]` strings of at
    /// most 64 bytes, the encoding is bijective (distinct IDs never collide),
    /// uses only pure `[a-z0-9._-]`, is letter-prefixed, and is at most 133
    /// bytes long.
    pub fn file_slug(&self) -> String {
        format!("p{}-{}-{}", self.scope().len(), self.scope(), self.name())
    }

    /// Joins this package identity as nested `<base>/<scope>/<name>` directories.
    pub fn join_relative(&self, base: &Path) -> PathBuf {
        base.join(self.scope()).join(self.name())
    }
}

impl TryFrom<String> for PackageId {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PackageId> for String {
    fn from(value: PackageId) -> Self {
        value.0
    }
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Vaelget package alias (single safe segment, no `/`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageAlias(String);

impl PackageAlias {
    /// Validates and constructs a package alias segment.
    pub fn new(value: impl Into<String>) -> Outcome<Self> {
        let value = value.into();
        validate_identity_segment(&value, "invalid vaelget package alias")?;
        Ok(Self(value))
    }

    /// Returns the validated alias string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PackageAlias {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PackageAlias> for String {
    fn from(value: PackageAlias) -> Self {
        value.0
    }
}

impl fmt::Display for PackageAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PackageAlias {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Validated Vaelget package tag (`[a-z0-9]` with inner `-`, no `--`, max 32 bytes).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageTag(String);

impl PackageTag {
    /// Validates and constructs a package tag.
    pub fn new(value: impl Into<String>) -> Outcome<Self> {
        let value = value.into();
        let bytes = value.as_bytes();
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if value.is_empty()
            || value.len() > 32
            || !bytes.first().is_some_and(|b| is_alnum(*b))
            || !bytes.last().is_some_and(|b| is_alnum(*b))
            || value.contains("--")
            || !bytes.iter().all(|b| is_alnum(*b) || matches!(b, b'-'))
        {
            return Err(CoreError::InvalidIdentity("invalid vaelget package tag"));
        }
        Ok(Self(value))
    }

    /// Returns the validated tag string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PackageTag {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PackageTag> for String {
    fn from(value: PackageTag) -> Self {
        value.0
    }
}

impl fmt::Display for PackageTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PackageTag {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Validated provider-native package name and optional exact version.
///
/// Scoped names (for example `@scope/name`) are retained verbatim. Version text
/// is provider-native and is never normalized.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageIdentity {
    provider: ProviderId,
    name: String,
    exact_version: Option<String>,
}

impl PackageIdentity {
    /// Constructs an identity, rejecting an empty name or empty supplied version.
    pub fn new(
        provider: ProviderId,
        name: impl Into<String>,
        exact_version: Option<String>,
    ) -> Outcome<Self> {
        let name = name.into();
        if name.trim().is_empty() || name.chars().any(char::is_control) {
            return Err(CoreError::InvalidIdentity("invalid package name"));
        }
        if exact_version.as_ref().is_some_and(|version| {
            version.trim().is_empty() || version.chars().any(char::is_control)
        }) {
            return Err(CoreError::InvalidIdentity("invalid exact version"));
        }
        Ok(Self {
            provider,
            name,
            exact_version,
        })
    }

    /// Returns the provider that owns this exact package identity.
    pub fn provider(&self) -> &ProviderId {
        &self.provider
    }

    /// Returns the provider-native package name without normalization.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the provider-native exact version, if one was requested.
    pub fn exact_version(&self) -> Option<&str> {
        self.exact_version.as_deref()
    }
}

/// Parsed CLI target, preserving exact provider-native name and version text.
/// Provider omission remains explicit; parsing never resolves ambiguous names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageTarget {
    /// Optional explicit provider prefix.
    pub provider: Option<ProviderId>,
    /// Provider-native package name.
    pub name: String,
    /// Optional exact version constraint.
    pub exact_version: Option<String>,
}

impl PackageTarget {
    /// Parse `[provider:]package[@exact-version]`, including `@scope/name`.
    /// Rejects empty components, whitespace, controls, and option-like targets.
    pub fn parse(input: &str) -> Outcome<Self> {
        if input.is_empty()
            || input.len() > 1024
            || input.starts_with('-')
            || input.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CoreError::InvalidIdentity("invalid package target"));
        }
        let (provider, package) = match input.split_once(':') {
            Some((provider, package)) => (Some(ProviderId::new(provider)?), package),
            None => (None, input),
        };
        let (name, exact_version) = match package.rfind('@').filter(|index| *index > 0) {
            Some(index) => (&package[..index], Some(&package[index + 1..])),
            None => (package, None),
        };
        if name.is_empty()
            || name.starts_with('-')
            || name.contains(':')
            || exact_version.is_some_and(|version| version.is_empty() || version.contains('@'))
            || (name.contains('@')
                && (!name.starts_with('@') || !name.contains('/') || name[1..].contains('@')))
            || name == "@"
            || name.starts_with("@/")
            || name.ends_with('/')
        {
            return Err(CoreError::InvalidIdentity(
                "invalid package target components",
            ));
        }
        Ok(Self {
            provider,
            name: name.to_owned(),
            exact_version: exact_version.map(str::to_owned),
        })
    }
}

/// Installation privilege/target scope.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallScope {
    /// Installation confined to a project-local managed root.
    Project,
    /// User-local installation (e.g., `~/.local`, `%LOCALAPPDATA%`).
    User,
    /// Machine-wide / system installation (e.g., `/usr/local`, `%PROGRAMDATA%`).
    #[serde(alias = "machine", alias = "system", alias = "host")]
    Global,
}

impl InstallScope {
    /// Returns the lowercase canonical string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::User => "user",
            Self::Global => "global",
        }
    }

    /// Returns a human-friendly scope label.
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::User => "user",
            Self::Global => "machine (global)",
        }
    }
}

impl fmt::Display for InstallScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InstallScope {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "project" => Ok(Self::Project),
            "user" => Ok(Self::User),
            "global" | "machine" | "system" | "host" => Ok(Self::Global),
            _ => Err(CoreError::InvalidIdentity(
                "invalid install scope (expected project, user, global, machine, system, or host)",
            )),
        }
    }
}

/// Well-known safe installation root categories.
///
/// Packages may never target arbitrary filesystem paths outside these managed
/// cross-platform destination roots.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SafeRoot {
    /// Executable binaries and shims.
    Bin,
    /// Package-private application directory (`<apps>/<package-id>`).
    App,
    /// Shared data files (`<data>/<package-id>`).
    Data,
    /// Configuration files (`<config>/<package-id>`).
    Config,
    /// Cache files (`<cache>/<package-id>`).
    Cache,
    /// User or system font installation directory.
    Fonts,
    /// Application icons directory.
    Icons,
    /// Desktop shortcut directory.
    Desktop,
    /// OS application menu / Start Menu / Applications directory.
    Menu,
    /// MIME / file-extension registration directory.
    Mime,
    /// Managed shell completion scripts root (`bash`, `zsh`, `fish`, `powershell`, `nushell`).
    Completions,
    /// Managed manual pages root (`man1`..`man8`, Unix).
    Man,
    /// Managed shell/environment profile fragments root (`demands.env = true`).
    Env,
    /// Ephemeral per-install temporary scratch directory (`SafeRoot::Tmp`).
    Tmp,
    /// OS background service / scheduled task definition root (managed ONLY by `InstallService`).
    Services,
    /// Logical Windows Registry target (managed ONLY by `SetRegistryValue`).
    Registry,
}

impl SafeRoot {
    /// Returns the canonical lowercase name of this root.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bin => "bin",
            Self::App => "app",
            Self::Data => "data",
            Self::Config => "config",
            Self::Cache => "cache",
            Self::Fonts => "fonts",
            Self::Icons => "icons",
            Self::Desktop => "desktop",
            Self::Menu => "menu",
            Self::Mime => "mime",
            Self::Completions => "completions",
            Self::Man => "man",
            Self::Env => "env",
            Self::Tmp => "tmp",
            Self::Services => "services",
            Self::Registry => "registry",
        }
    }

    /// Returns true if this root is isolated to the owning package.
    pub const fn is_package_private(self) -> bool {
        matches!(self, Self::App | Self::Data | Self::Config | Self::Cache)
    }
}

/// Source path reference for installer actions (`<rel>` in staging or `tmp:<rel>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceRef {
    /// Relative path inside the unpacked package staging directory.
    Staging(std::path::PathBuf),
    /// Relative path inside the current transaction's ephemeral `SafeRoot::Tmp`.
    Tmp(std::path::PathBuf),
}

impl SourceRef {
    /// Parses `<rel>` or `tmp:<rel>` and validates the relative path.
    pub fn parse(raw: &str) -> Outcome<Self> {
        if let Some(rest) = raw.strip_prefix("tmp:") {
            Ok(Self::Tmp(validate_relative_path(rest)?))
        } else {
            Ok(Self::Staging(validate_relative_path(raw)?))
        }
    }

    /// Returns true if this reference targets `SafeRoot::Tmp`.
    pub const fn is_tmp(&self) -> bool {
        matches!(self, Self::Tmp(_))
    }
}

impl fmt::Display for SafeRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable failure categories across Vaelget crates.
#[derive(Debug)]
#[non_exhaustive]
pub enum CoreError {
    /// Invalid package, provider, or target identifier.
    InvalidIdentity(&'static str),
    /// Invalid or unsafe relative path, filename, or label.
    InvalidPath(String),
    /// Configuration parsing or validation failure.
    Config {
        /// Machine-readable error code.
        code: &'static str,
        /// Human-readable message.
        message: String,
    },
    /// Manifest schema or target resolution failure.
    Manifest(String),
    /// Archive packaging, inspection, or extraction failure.
    Archive(String),
    /// Cryptographic digest mismatch.
    ChecksumMismatch {
        /// Expected hex digest.
        expected: String,
        /// Observed hex digest.
        actual: String,
    },
    /// Constrained `vaeljs-lite` script execution failure.
    Script(String),
    /// Installer execution or rollback failure.
    Installer(String),
    /// Registry lookup, publishing, or resolution failure.
    Registry(String),
    /// SQLite state-store failure retaining its underlying cause.
    StateStore {
        /// Machine-readable error code.
        code: &'static str,
        /// Human-readable summary.
        message: &'static str,
        /// Underlying database error.
        source: Box<dyn Error + Send + Sync>,
    },
    /// Uninstall failed and restoring shared-slot ownership also failed.
    CompensationFailed {
        /// The operation that first failed.
        source: Box<dyn Error + Send + Sync>,
        /// The failed compensation.
        compensation: Box<dyn Error + Send + Sync>,
    },
    /// Provider execution or adapter failure.
    ProviderFailure {
        /// Machine-readable error code.
        code: &'static str,
        /// Human-readable message.
        message: String,
        /// Optional underlying cause.
        source: Option<Box<dyn Error + Send + Sync>>,
    },
    /// Requested capability or operation is unsupported.
    Unsupported(&'static str),
    /// Filesystem or I/O failure.
    Io(std::io::Error),
}

impl CoreError {
    /// Returns a stable machine-readable code for this error.
    ///
    /// Variants carrying their own `code` field return it verbatim; other
    /// variants return their canonical category code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidIdentity(_) => "INVALID_IDENTITY",
            Self::InvalidPath(_) => "INVALID_PATH",
            Self::Config { code, .. } => code,
            Self::Manifest(_) => "MANIFEST",
            Self::Archive(_) => "ARCHIVE",
            Self::ChecksumMismatch { .. } => "CHECKSUM_MISMATCH",
            Self::Script(_) => "SCRIPT",
            Self::Installer(_) => "INSTALLER",
            Self::Registry(_) => "REGISTRY",
            Self::StateStore { code, .. } => code,
            Self::CompensationFailed { .. } => "COMPENSATION_FAILED",
            Self::ProviderFailure { code, .. } => code,
            Self::Unsupported(_) => "UNSUPPORTED",
            Self::Io(_) => "IO",
        }
    }

    /// Creates a provider failure without an underlying cause.
    pub fn provider_failure(code: &'static str, message: impl Into<String>) -> Self {
        Self::ProviderFailure {
            code,
            message: message.into(),
            source: None,
        }
    }

    /// Creates a provider failure retaining its underlying cause.
    pub fn provider_failure_with_source(
        code: &'static str,
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self::ProviderFailure {
            code,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentity(msg) => write!(f, "invalid identity: {msg}"),
            Self::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            Self::Config { code, message } => write!(f, "{code}: {message}"),
            Self::Manifest(msg) => write!(f, "manifest error: {msg}"),
            Self::Archive(msg) => write!(f, "archive error: {msg}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "checksum mismatch: expected {expected}, got {actual}")
            }
            Self::Script(msg) => write!(f, "script error: {msg}"),
            Self::Installer(msg) => write!(f, "installer error: {msg}"),
            Self::Registry(msg) => write!(f, "registry error: {msg}"),
            Self::StateStore { code, message, .. } => write!(f, "{code}: {message}"),
            Self::CompensationFailed {
                source,
                compensation,
            } => {
                write!(
                    f,
                    "{source} (shared-slot compensation failed: {compensation})"
                )
            }
            Self::ProviderFailure { code, message, .. } => write!(f, "{code}: {message}"),
            Self::Unsupported(op) => write!(f, "unsupported operation: {op}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl Error for CoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StateStore { source, .. } => Some(source.as_ref()),
            Self::CompensationFailed { source, .. } => Some(source.as_ref()),
            Self::ProviderFailure {
                source: Some(source),
                ..
            } => Some(source.as_ref()),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// Result alias returned by Vaelget core and library operations.
pub type Outcome<T> = Result<T, CoreError>;

/// Convenient re-exports of the most commonly used core contracts.
pub mod prelude {
    pub use super::{
        CoreError, EnvPathRoot, EnvVarOp, InstallJournal, InstallScope, InstalledVersion,
        MemoryJournal, Outcome, PackageAlias, PackageId, PackageIdentity, PackageTag,
        PackageTarget, ProviderId, SafeRoot, TargetArch, TargetOs, TargetTriple,
    };
    #[cfg(feature = "signing")]
    pub use super::{
        FeedSignatureFile, SignatureBundle, SignatureEnvelope, SigningKeyPair, VerifyingKey,
        verify_envelope_against_keys, verify_feed_signatures,
    };
}

#[cfg(test)]
mod identity_tests {
    use super::{PackageAlias, PackageId, PackageTag};
    use std::path::Path;
    use std::str::FromStr;

    #[test]
    fn scoped_package_id_validates_segments() {
        for valid in [
            "neotales/vaelget",
            "a/b",
            "my-org_1/my.pkg-name_2",
            "scope/1234",
        ] {
            let id = PackageId::new(valid).unwrap();
            assert_eq!(id.as_str(), valid);
        }
        let id = PackageId::from_parts("neotales", "vget").unwrap();
        assert_eq!(id.as_str(), "neotales/vget");
        assert_eq!(id.scope(), "neotales");
        assert_eq!(id.name(), "vget");
        assert_eq!(id.file_slug(), "p8-neotales-vget");
        assert_eq!(
            id.join_relative(Path::new("/base")),
            Path::new("/base/neotales/vget")
        );

        for invalid in [
            "",
            "vaelget",
            "neotales/",
            "/name",
            "neotales/vaelget/extra",
            "Neotales/vaelget",
            "neotales/Vaelget",
            "-scope/name",
            "scope/-name",
            ".scope/name",
            "scope/.name",
            "scope/name.",
            "scope/./name",
            "scope/name..part",
            "con/name",
            "scope/con",
            "scope/name with space",
            "scope/name*x",
            "scope\\name",
            "scope/name;rm",
        ] {
            assert!(
                PackageId::new(invalid).is_err(),
                "expected invalid: {invalid:?}"
            );
        }
        assert!(PackageId::from_parts("scope/name", "x").is_err());
        assert!(PackageId::from_parts("scope", "name/x").is_err());
        assert!(PackageId::from_parts("a".repeat(65), "name").is_err());
        assert!(PackageId::from_parts("scope", "a".repeat(65)).is_err());
        assert!(PackageId::from_parts("scope", "a".repeat(64)).is_ok());
    }

    #[test]
    fn package_alias_validates_single_segment() {
        for valid in ["vget", "my-alias_1.x", "a"] {
            let alias = PackageAlias::new(valid).unwrap();
            assert_eq!(alias.as_str(), valid);
            assert_eq!(PackageAlias::from_str(valid).unwrap(), alias);
        }
        let long_valid = "a".repeat(64);
        assert_eq!(PackageAlias::new(&long_valid).unwrap().as_str(), long_valid);
        for invalid in [
            "",
            "neotales/vget",
            "-alias",
            ".alias",
            "alias.",
            "a..b",
            "Alias",
            "alias with space",
            "con",
        ] {
            assert!(
                PackageAlias::new(invalid).is_err(),
                "expected invalid: {invalid:?}"
            );
        }
        assert!(PackageAlias::new("a".repeat(65)).is_err());
    }

    #[test]
    fn file_slug_is_injective_and_well_formed() {
        assert_eq!(
            PackageId::new("jqlang/jq").unwrap().file_slug(),
            "p6-jqlang-jq"
        );
        assert_eq!(PackageId::new("a--b/c").unwrap().file_slug(), "p4-a--b-c");
        assert_eq!(PackageId::new("a/b--c").unwrap().file_slug(), "p1-a-b--c");
        for (left, right) in [("a--b/c", "a/b--c"), ("a-b/c", "a/b-c"), ("a_b/c", "a/b_c")] {
            let left = PackageId::new(left).unwrap();
            let right = PackageId::new(right).unwrap();
            assert_ne!(left.file_slug(), right.file_slug(), "{left} vs {right}");
        }
        for raw in [
            "neotales/vaelget",
            "jqlang/jq",
            "a/b",
            "my-org_1/my.pkg-name_2",
            "a--b/c",
            "a/b--c",
        ] {
            let slug = PackageId::new(raw).unwrap().file_slug();
            assert!(
                slug.len() <= 133
                    && slug.as_bytes()[0].is_ascii_lowercase()
                    && slug.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'_' | b'-')),
                "unexpected slug {slug:?} for {raw}"
            );
        }
    }

    #[test]
    fn package_tag_validates_syntax() {
        for valid in ["stable", "v1", "a-b-c", "1-2-3"] {
            let tag = PackageTag::new(valid).unwrap();
            assert_eq!(tag.as_str(), valid);
            assert_eq!(PackageTag::from_str(valid).unwrap(), tag);
        }
        let long_valid = "a".repeat(32);
        assert_eq!(PackageTag::new(&long_valid).unwrap().as_str(), long_valid);
        for invalid in [
            "", "-stable", "stable-", "sta--ble", "stable_1", "stable.1", "Stable", "stable 1",
            "stable/1",
        ] {
            assert!(
                PackageTag::new(invalid).is_err(),
                "expected invalid: {invalid:?}"
            );
        }
        assert!(PackageTag::new("a".repeat(33)).is_err());
        assert!(PackageTag::new("123").is_ok());
        assert!(PackageTag::new("--").is_err());
    }
}

#[cfg(test)]
mod error_tests {
    use super::CoreError;
    use std::error::Error;

    #[test]
    fn compensation_failure_preserves_both_error_sources() {
        let error = CoreError::CompensationFailed {
            source: Box::new(std::io::Error::other("cleanup failed")),
            compensation: Box::new(std::io::Error::other("restore failed")),
        };

        assert!(error.to_string().contains("cleanup failed"));
        assert!(error.to_string().contains("restore failed"));
        assert_eq!(
            error.source().map(ToString::to_string),
            Some("cleanup failed".to_owned())
        );
        assert!(matches!(
            &error,
            CoreError::CompensationFailed { compensation, .. }
                if compensation.to_string() == "restore failed"
        ));
    }

    #[test]
    fn error_code_is_stable_across_variants() {
        assert_eq!(CoreError::InvalidIdentity("x").code(), "INVALID_IDENTITY");
        assert_eq!(CoreError::InvalidPath("x".into()).code(), "INVALID_PATH");
        assert_eq!(
            CoreError::Config {
                code: "CONFIG_INVALID",
                message: "x".into(),
            }
            .code(),
            "CONFIG_INVALID"
        );
        assert_eq!(CoreError::Manifest("x".into()).code(), "MANIFEST");
        assert_eq!(CoreError::Archive("x".into()).code(), "ARCHIVE");
        assert_eq!(
            CoreError::ChecksumMismatch {
                expected: "a".into(),
                actual: "b".into(),
            }
            .code(),
            "CHECKSUM_MISMATCH"
        );
        assert_eq!(CoreError::Script("x".into()).code(), "SCRIPT");
        assert_eq!(CoreError::Installer("x".into()).code(), "INSTALLER");
        assert_eq!(CoreError::Registry("x".into()).code(), "REGISTRY");
        assert_eq!(
            CoreError::StateStore {
                code: "STATE_CORRUPT",
                message: "x",
                source: Box::new(std::io::Error::other("db")),
            }
            .code(),
            "STATE_CORRUPT"
        );
        assert_eq!(
            CoreError::CompensationFailed {
                source: Box::new(std::io::Error::other("a")),
                compensation: Box::new(std::io::Error::other("b")),
            }
            .code(),
            "COMPENSATION_FAILED"
        );
        assert_eq!(
            CoreError::provider_failure("PROVIDER_EXEC", "x").code(),
            "PROVIDER_EXEC"
        );
        assert_eq!(CoreError::Unsupported("x").code(), "UNSUPPORTED");
        assert_eq!(CoreError::Io(std::io::Error::other("x")).code(), "IO");
    }
}
