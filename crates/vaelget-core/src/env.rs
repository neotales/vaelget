//! Managed environment variable operators and base path root contracts.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{CoreError, Outcome, SafeRoot};

const MAX_ENV_ROOT_VAR_BYTES: usize = 128;

/// How a managed environment variable entry modifies the target shell environment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvVarOp {
    /// Set or overwrite the environment variable unconditionally (default).
    #[default]
    Set,
    /// Set the environment variable only when currently unset or empty.
    Default,
    /// Prepend to a path-list variable using the target OS path separator (`:` or `;`).
    PrependPath,
    /// Append to a path-list variable using the target OS path separator (`:` or `;`).
    AppendPath,
}

impl EnvVarOp {
    /// Returns the canonical `snake_case` name of this operator.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Default => "default",
            Self::PrependPath => "prepend_path",
            Self::AppendPath => "append_path",
        }
    }
}

impl fmt::Display for EnvVarOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EnvVarOp {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "set" => Ok(Self::Set),
            "default" => Ok(Self::Default),
            "prepend_path" => Ok(Self::PrependPath),
            "append_path" => Ok(Self::AppendPath),
            _ => Err(CoreError::InvalidIdentity(
                "invalid env var op (expected set, default, prepend_path, or append_path)",
            )),
        }
    }
}

/// Base anchor for a path-based managed environment variable (`[[install.env]]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnvPathRoot {
    /// Package-managed directory root (`app`, `bin`, `data`, `config`, `cache`).
    Safe(SafeRoot),
    /// Primary OS filesystem root (`/` on Unix, `%SystemDrive%\` e.g. `C:\` on Windows).
    /// Also the default when `path` is supplied without `root`.
    SystemRoot,
    /// Host environment variable reference such as `${ProgramFiles}` or `${Program Files}`
    /// or `${HOME}`. Stores the validated inner variable name (without `${` and `}`).
    EnvVar(String),
}

/// Returns true if `root` is an allowed safe root for `EnvPathRoot::Safe`.
pub const fn is_safe_env_root(root: SafeRoot) -> bool {
    matches!(
        root,
        SafeRoot::Bin | SafeRoot::App | SafeRoot::Data | SafeRoot::Config | SafeRoot::Cache
    )
}

/// Validates an environment variable name referenced inside `${...}` in an [`EnvPathRoot`].
///
/// Allows internal spaces (e.g. `Program Files`), parentheses (e.g. `ProgramFiles(x86)`),
/// and mixed case, while rejecting empty/oversized names, leading or trailing whitespace,
/// NUL/control characters, and shell/path metacharacters.
pub fn validate_env_root_var_name(raw: &str) -> Outcome<String> {
    if raw.is_empty() || raw.len() > MAX_ENV_ROOT_VAR_BYTES {
        return Err(CoreError::InvalidPath(format!(
            "env root variable name length out of bounds: {raw:?}"
        )));
    }
    if raw.trim() != raw || raw.trim().is_empty() {
        return Err(CoreError::InvalidPath(format!(
            "env root variable name must not have leading/trailing whitespace: {raw:?}"
        )));
    }
    if raw.chars().any(|c| {
        c == '\0'
            || c.is_control()
            || matches!(
                c,
                '$' | '{' | '}' | '/' | '\\' | '=' | ';' | '\'' | '"' | '`'
            )
    }) {
        return Err(CoreError::InvalidPath(format!(
            "env root variable name contains forbidden characters: {raw:?}"
        )));
    }
    Ok(raw.to_owned())
}

impl EnvPathRoot {
    /// Parses a string representation (`app`, `bin`, `data`, `config`, `cache`, `system`, `/`, or `${ENV_VAR}`).
    pub fn parse(raw: &str) -> Outcome<Self> {
        match raw {
            "app" => Ok(Self::Safe(SafeRoot::App)),
            "bin" => Ok(Self::Safe(SafeRoot::Bin)),
            "data" => Ok(Self::Safe(SafeRoot::Data)),
            "config" => Ok(Self::Safe(SafeRoot::Config)),
            "cache" => Ok(Self::Safe(SafeRoot::Cache)),
            "system" | "/" => Ok(Self::SystemRoot),
            _ => {
                if let Some(inner) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
                    Ok(Self::EnvVar(validate_env_root_var_name(inner)?))
                } else {
                    Err(CoreError::InvalidPath(format!(
                        "invalid env path root {raw:?}: expected app, bin, data, config, cache, system, /, or ${{ENV_VAR}}"
                    )))
                }
            }
        }
    }
}

impl FromStr for EnvPathRoot {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for EnvPathRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Safe(root) => f.write_str(root.as_str()),
            Self::SystemRoot => f.write_str("system"),
            Self::EnvVar(name) => write!(f, "${{{name}}}"),
        }
    }
}

impl Serialize for EnvPathRoot {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for EnvPathRoot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{EnvPathRoot, EnvVarOp};
    use crate::SafeRoot;

    #[test]
    fn env_var_op_and_path_root_round_trip_traits() {
        for (raw, op) in [
            ("set", EnvVarOp::Set),
            ("default", EnvVarOp::Default),
            ("prepend_path", EnvVarOp::PrependPath),
            ("append_path", EnvVarOp::AppendPath),
        ] {
            assert_eq!(op.as_str(), raw);
            assert_eq!(op.to_string(), raw);
            assert_eq!(raw.parse::<EnvVarOp>().unwrap(), op);
        }
        assert!("invalid".parse::<EnvVarOp>().is_err());

        assert_eq!(
            "app".parse::<EnvPathRoot>().unwrap(),
            EnvPathRoot::Safe(SafeRoot::App)
        );
        assert_eq!("/".parse::<EnvPathRoot>().unwrap(), EnvPathRoot::SystemRoot);
        assert_eq!(
            "${Program Files}".parse::<EnvPathRoot>().unwrap(),
            EnvPathRoot::EnvVar("Program Files".to_owned())
        );
        assert!("bogus".parse::<EnvPathRoot>().is_err());
    }
}
