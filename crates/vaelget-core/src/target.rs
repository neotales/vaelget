//! Cross-platform OS, architecture, and target triple matching.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{CoreError, Outcome};

/// Target operating system for packages, manifests, and metapackages.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    /// Linux (GNU/musl).
    Linux,
    /// Apple macOS (Darwin).
    Macos,
    /// Microsoft Windows.
    Windows,
    /// Matches any operating system.
    Any,
}

impl TargetOs {
    /// Returns the host operating system at compile time.
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Any
        }
    }

    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Any => "any",
        }
    }

    /// Returns true if `self` (a rule/target pattern) matches `host`.
    pub const fn matches(self, host: Self) -> bool {
        matches!((self, host), (Self::Any, _) | (_, Self::Any)) || (self as u8 == host as u8)
    }
}

impl fmt::Display for TargetOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetOs {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "macos" | "darwin" => Ok(Self::Macos),
            "windows" | "win" => Ok(Self::Windows),
            "any" | "*" => Ok(Self::Any),
            _ => Err(CoreError::InvalidIdentity("unknown target os")),
        }
    }
}

/// Target CPU architecture for packages, manifests, and metapackages.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetArch {
    /// 64-bit x86 (`amd64`).
    #[serde(alias = "amd64")]
    X86_64,
    /// 64-bit ARM (`arm64`).
    #[serde(alias = "arm64")]
    Aarch64,
    /// 32-bit x86.
    X86,
    /// 32-bit ARM.
    Arm,
    /// 64-bit RISC-V.
    Riscv64,
    /// Matches any CPU architecture.
    Any,
}

impl TargetArch {
    /// Returns the host CPU architecture at compile time.
    pub const fn current() -> Self {
        if cfg!(target_arch = "x86_64") {
            Self::X86_64
        } else if cfg!(target_arch = "aarch64") {
            Self::Aarch64
        } else if cfg!(target_arch = "x86") {
            Self::X86
        } else if cfg!(target_arch = "arm") {
            Self::Arm
        } else if cfg!(target_arch = "riscv64") {
            Self::Riscv64
        } else {
            Self::Any
        }
    }

    /// Returns the canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::X86 => "x86",
            Self::Arm => "arm",
            Self::Riscv64 => "riscv64",
            Self::Any => "any",
        }
    }

    /// Returns true if `self` (a rule/target pattern) matches `host`.
    pub const fn matches(self, host: Self) -> bool {
        matches!((self, host), (Self::Any, _) | (_, Self::Any)) || (self as u8 == host as u8)
    }
}

impl fmt::Display for TargetArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetArch {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86_64" | "amd64" | "x64" => Ok(Self::X86_64),
            "aarch64" | "arm64" => Ok(Self::Aarch64),
            "x86" | "i686" | "i386" => Ok(Self::X86),
            "arm" | "armv7" => Ok(Self::Arm),
            "riscv64" => Ok(Self::Riscv64),
            "any" | "*" => Ok(Self::Any),
            _ => Err(CoreError::InvalidIdentity("unknown target arch")),
        }
    }
}

/// Platform target triple (`os`, `arch`, optional `abi`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct TargetTriple {
    /// Operating system.
    pub os: TargetOs,
    /// CPU architecture.
    pub arch: TargetArch,
    /// Optional ABI qualifier (e.g. `"gnu"`, `"musl"`, `"msvc"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
}

impl TargetTriple {
    /// Constructs a new target triple.
    pub fn new(os: TargetOs, arch: TargetArch, abi: Option<String>) -> Outcome<Self> {
        if let Some(ref abi_val) = abi
            && (abi_val.is_empty()
                || abi_val.len() > 32
                || !abi_val
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        {
            return Err(CoreError::InvalidIdentity("invalid target abi"));
        }
        Ok(Self { os, arch, abi })
    }

    /// Returns the host target triple for the current build target.
    pub fn current() -> Self {
        let abi = if cfg!(target_env = "gnu") {
            Some("gnu".to_owned())
        } else if cfg!(target_env = "musl") {
            Some("musl".to_owned())
        } else if cfg!(target_env = "msvc") {
            Some("msvc".to_owned())
        } else {
            None
        };
        Self {
            os: TargetOs::current(),
            arch: TargetArch::current(),
            abi,
        }
    }

    /// Computes match specificity when `self` is a rule/selector evaluated against `host`.
    ///
    /// Returns `None` if incompatible; higher scores are more specific:
    /// - exact OS (+4) vs `Any` (+0)
    /// - exact arch (+2) vs `Any` (+0)
    /// - exact ABI (+1) vs `None` (+0)
    pub fn specificity(&self, host: &Self) -> Option<u8> {
        let os_score = if self.os == TargetOs::Any {
            0
        } else if self.os == host.os {
            4
        } else {
            return None;
        };

        let arch_score = if self.arch == TargetArch::Any {
            0
        } else if self.arch == host.arch {
            2
        } else {
            return None;
        };

        let abi_score = match (&self.abi, &host.abi) {
            (None, _) => 0,
            (Some(a), Some(b)) if a == b => 1,
            (Some(_), _) => return None,
        };

        Some(os_score + arch_score + abi_score)
    }

    /// Returns true if `self` matches `host`.
    pub fn matches(&self, host: &Self) -> bool {
        self.specificity(host).is_some()
    }
}

impl fmt::Display for TargetTriple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.abi {
            Some(abi) => write!(f, "{}-{}-{}", self.os, self.arch, abi),
            None => write!(f, "{}-{}", self.os, self.arch),
        }
    }
}
