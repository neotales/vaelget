//! Extended cross-platform `neotales_ospm_core` backends (`winget`, `chocolatey`,
//! `dnf`, `yum`, `scoop`) built with injectable [`ProcessRunner`] so both real
//! invocations and offline tests work cleanly without a shell.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use neotales_ospm_core::{
    Install, IsInstalled, List, Package, PackageName, QueryOptions, Remove, Search, Update,
    UpdateSources,
};

use crate::process::{Invocation, ProcessError, ProcessRunner, SystemRunner};

/// Failure returned by extended OSPM CLI adapters.
#[derive(Debug)]
pub enum AdapterError {
    /// Process startup, timeout, cancellation, or limit error.
    Process(ProcessError),
    /// Empty or invalid query input.
    InvalidQuery,
    /// Unsupported query option key.
    UnsupportedOption(String),
    /// Manager exited with non-zero status.
    CommandFailed {
        /// Exit code.
        code: i32,
        /// Captured stderr text.
        stderr: String,
    },
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process(e) => write!(f, "{e}"),
            Self::InvalidQuery => f.write_str("invalid empty or NUL-containing query"),
            Self::UnsupportedOption(k) => write!(f, "unsupported query option: {k}"),
            Self::CommandFailed { code, stderr } => {
                write!(f, "command exited with {code}: {stderr}")
            }
        }
    }
}

impl std::error::Error for AdapterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Process(e) => Some(e),
            _ => None,
        }
    }
}

fn ensure_clean_query(q: &str) -> Result<(), AdapterError> {
    if q.contains('\0') {
        return Err(AdapterError::InvalidQuery);
    }
    Ok(())
}

fn reject_unknown_options(options: &QueryOptions) -> Result<(), AdapterError> {
    if let Some(first) = options.extra.keys().next() {
        return Err(AdapterError::UnsupportedOption(first.clone()));
    }
    Ok(())
}

fn run_checked(runner: &dyn ProcessRunner, inv: &Invocation) -> Result<String, AdapterError> {
    let out = runner.capture(inv).map_err(AdapterError::Process)?;
    if out.code != 0 {
        return Err(AdapterError::CommandFailed {
            code: out.code,
            stderr: out.stderr,
        });
    }
    Ok(out.stdout)
}

fn parse_whitespace_table(
    stdout: &str,
    query: &str,
    skip_header_prefixes: &[&str],
) -> Vec<Package> {
    let q_lower = query.trim().to_ascii_lowercase();
    let mut pkgs = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .all(|c| c == '-' || c == '=' || c.is_whitespace())
            || skip_header_prefixes.iter().any(|p| trimmed.starts_with(p))
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let version = parts.next().unwrap_or("").to_owned();
        if !q_lower.is_empty() && !name.to_ascii_lowercase().contains(&q_lower) {
            continue;
        }
        pkgs.push(Package {
            name: name.to_owned(),
            version,
            metadata: BTreeMap::new(),
        });
    }
    pkgs
}

macro_rules! define_cli_adapter {
    ($struct_name:ident, $default_bin:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug)]
        pub struct $struct_name {
            executable: String,
            runner: Arc<dyn ProcessRunner>,
        }

        impl Default for $struct_name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $struct_name {
            /// Creates an adapter invoking the default executable from `PATH`.
            pub fn new() -> Self {
                Self {
                    executable: $default_bin.to_owned(),
                    runner: Arc::new(SystemRunner::default()),
                }
            }

            /// Creates an adapter with an explicit executable and process runner.
            pub fn with_runner(
                executable: impl Into<String>,
                runner: Arc<dyn ProcessRunner>,
            ) -> Self {
                Self {
                    executable: executable.into(),
                    runner,
                }
            }

            /// Returns the configured executable name/path.
            pub fn executable(&self) -> &str {
                &self.executable
            }
        }
    };
}

define_cli_adapter!(
    Winget,
    "winget",
    "Windows Package Manager (`winget`) CLI backend."
);
define_cli_adapter!(Chocolatey, "choco", "Chocolatey v2+ (`choco`) CLI backend.");
define_cli_adapter!(Dnf, "dnf", "Fedora/RHEL `dnf` CLI backend.");
define_cli_adapter!(Yum, "yum", "Enterprise Linux `yum` CLI backend.");
define_cli_adapter!(Scoop, "scoop", "Windows user-scoped `scoop` CLI backend.");

// --- Winget ---

impl Winget {
    /// Builds an install invocation for `package`.
    pub fn install_invocation(&self, package: &PackageName) -> Invocation {
        Invocation {
            program: self.executable.clone(),
            args: vec![
                "install".into(),
                "--exact".into(),
                "--id".into(),
                package.as_str().into(),
                "--accept-package-agreements".into(),
                "--accept-source-agreements".into(),
            ],
        }
    }
}

impl Install for Winget {
    type Error = AdapterError;
    fn install(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(self.runner.as_ref(), &self.install_invocation(package)).map(|_| ())
    }
}

impl Remove for Winget {
    type Error = AdapterError;
    fn remove(&self, package: &PackageName) -> Result<(), Self::Error> {
        let inv = Invocation {
            program: self.executable.clone(),
            args: vec![
                "uninstall".into(),
                "--exact".into(),
                "--id".into(),
                package.as_str().into(),
            ],
        };
        run_checked(self.runner.as_ref(), &inv).map(|_| ())
    }
}

impl Update for Winget {
    type Error = AdapterError;
    fn update(&self, package: &PackageName) -> Result<(), Self::Error> {
        let inv = Invocation {
            program: self.executable.clone(),
            args: vec![
                "upgrade".into(),
                "--exact".into(),
                "--id".into(),
                package.as_str().into(),
                "--accept-package-agreements".into(),
                "--accept-source-agreements".into(),
            ],
        };
        run_checked(self.runner.as_ref(), &inv).map(|_| ())
    }
}

impl List for Winget {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into()];
        if !query.is_empty() {
            args.push("--query".into());
            args.push(query.into());
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_whitespace_table(&stdout, query, &["Name "]))
    }
}

impl Search for Winget {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        if query.trim().is_empty() {
            return Err(AdapterError::InvalidQuery);
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["search".into(), query.into()],
            },
        )?;
        Ok(parse_whitespace_table(&stdout, query, &["Name "]))
    }
}

impl IsInstalled for Winget {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs.iter().any(|p| p.name == package.as_str()))
    }
}

impl UpdateSources for Winget {
    type Error = AdapterError;
    fn update_sources(&self) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["source".into(), "update".into()],
            },
        )
        .map(|_| ())
    }
}

// --- Chocolatey (v2+: `choco list` without `--local-only`) ---

impl Install for Chocolatey {
    type Error = AdapterError;
    fn install(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["install".into(), package.as_str().into(), "-y".into()],
            },
        )
        .map(|_| ())
    }
}

impl Remove for Chocolatey {
    type Error = AdapterError;
    fn remove(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["uninstall".into(), package.as_str().into(), "-y".into()],
            },
        )
        .map(|_| ())
    }
}

impl Update for Chocolatey {
    type Error = AdapterError;
    fn update(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["upgrade".into(), package.as_str().into(), "-y".into()],
            },
        )
        .map(|_| ())
    }
}

impl List for Chocolatey {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        // Chocolatey v2+ removed `--local-only`; `choco list` queries local packages directly.
        let mut args = vec!["list".into()];
        if !query.is_empty() {
            args.push(query.into());
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_whitespace_table(
            &stdout,
            query,
            &["Chocolatey v", "1 packages", "0 packages"],
        ))
    }
}

impl Search for Chocolatey {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        if query.trim().is_empty() {
            return Err(AdapterError::InvalidQuery);
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["search".into(), query.into()],
            },
        )?;
        Ok(parse_whitespace_table(&stdout, query, &["Chocolatey v"]))
    }
}

impl IsInstalled for Chocolatey {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs.iter().any(|p| p.name == package.as_str()))
    }
}

// --- DNF ---

impl Install for Dnf {
    type Error = AdapterError;
    fn install(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["install".into(), "-y".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl Remove for Dnf {
    type Error = AdapterError;
    fn remove(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["remove".into(), "-y".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl Update for Dnf {
    type Error = AdapterError;
    fn update(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["upgrade".into(), "-y".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl List for Dnf {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into(), "--installed".into()];
        if !query.is_empty() {
            args.push(query.into());
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_whitespace_table(
            &stdout,
            query,
            &["Installed Packages", "Updating"],
        ))
    }
}

impl Search for Dnf {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        if query.trim().is_empty() {
            return Err(AdapterError::InvalidQuery);
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["search".into(), query.into()],
            },
        )?;
        Ok(parse_whitespace_table(&stdout, query, &["===", "Updating"]))
    }
}

impl IsInstalled for Dnf {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs.iter().any(|p| {
            p.name == package.as_str() || p.name.starts_with(&format!("{}.", package.as_str()))
        }))
    }
}

impl UpdateSources for Dnf {
    type Error = AdapterError;
    fn update_sources(&self) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["makecache".into()],
            },
        )
        .map(|_| ())
    }
}

// --- YUM ---

impl Install for Yum {
    type Error = AdapterError;
    fn install(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["install".into(), "-y".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl Remove for Yum {
    type Error = AdapterError;
    fn remove(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["remove".into(), "-y".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl Update for Yum {
    type Error = AdapterError;
    fn update(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["update".into(), "-y".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl List for Yum {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into(), "installed".into()];
        if !query.is_empty() {
            args.push(query.into());
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_whitespace_table(
            &stdout,
            query,
            &["Installed Packages", "Loaded plugins"],
        ))
    }
}

impl Search for Yum {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        if query.trim().is_empty() {
            return Err(AdapterError::InvalidQuery);
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["search".into(), query.into()],
            },
        )?;
        Ok(parse_whitespace_table(
            &stdout,
            query,
            &["===", "Loaded plugins"],
        ))
    }
}

impl IsInstalled for Yum {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs.iter().any(|p| {
            p.name == package.as_str() || p.name.starts_with(&format!("{}.", package.as_str()))
        }))
    }
}

impl UpdateSources for Yum {
    type Error = AdapterError;
    fn update_sources(&self) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["makecache".into()],
            },
        )
        .map(|_| ())
    }
}

// --- Scoop ---

impl Install for Scoop {
    type Error = AdapterError;
    fn install(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["install".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl Remove for Scoop {
    type Error = AdapterError;
    fn remove(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["uninstall".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl Update for Scoop {
    type Error = AdapterError;
    fn update(&self, package: &PackageName) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["update".into(), package.as_str().into()],
            },
        )
        .map(|_| ())
    }
}

impl List for Scoop {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into()];
        if !query.is_empty() {
            args.push(query.into());
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_whitespace_table(
            &stdout,
            query,
            &["Installed apps:", "Name "],
        ))
    }
}

impl Search for Scoop {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        ensure_clean_query(query)?;
        reject_unknown_options(options)?;
        if query.trim().is_empty() {
            return Err(AdapterError::InvalidQuery);
        }
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["search".into(), query.into()],
            },
        )?;
        Ok(parse_whitespace_table(
            &stdout,
            query,
            &["Results from", "Name "],
        ))
    }
}

impl IsInstalled for Scoop {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs.iter().any(|p| p.name == package.as_str()))
    }
}

impl UpdateSources for Scoop {
    type Error = AdapterError;
    fn update_sources(&self) -> Result<(), Self::Error> {
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec!["update".into()],
            },
        )
        .map(|_| ())
    }
}
