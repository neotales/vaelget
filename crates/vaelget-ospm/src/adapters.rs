//! Extended cross-platform `neotales_ospm_core` backends (`winget`, `chocolatey`,
//! `dnf`, `yum`, `scoop`, `flatpak`, `aur`) built with injectable [`ProcessRunner`]
//! and HTTP fetcher so both real invocations and offline tests work cleanly without a shell.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use neotales_ospm_core::{
    ActionOptions, Install, IsInstalled, List, Package, PackageName, QueryOptions, Remove, Search,
    Update, UpdateSources,
};
use serde::Deserialize;
use vaelget_core::InstallScope;

use crate::process::{Invocation, ProcessError, ProcessRunner, SystemRunner};

const MAX_AUR_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Failure returned by extended OSPM CLI and RPC adapters.
#[derive(Debug)]
pub enum AdapterError {
    /// Process startup, timeout, cancellation, or limit error.
    Process(ProcessError),
    /// Empty, flag-like, or NUL/metacharacter-containing query input.
    InvalidQuery,
    /// Invalid provider store/source filter (fail-closed against flag injection).
    InvalidStore,
    /// Unsupported query option key.
    UnsupportedOption(String),
    /// Operation intentionally refused by safety policy (e.g., automated AUR PKGBUILD execution).
    Unsupported(&'static str),
    /// HTTP/RPC error (e.g. AUR RPC v5).
    Http(String),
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
            Self::InvalidQuery => f.write_str("invalid, empty, flag-like, or unsafe search query"),
            Self::InvalidStore => f.write_str("invalid winget store name"),
            Self::UnsupportedOption(k) => write!(f, "unsupported query option: {k}"),
            Self::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
            Self::Http(msg) => write!(f, "HTTP error: {msg}"),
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

/// Validates a non-empty search query (or optional filter) rejecting leading `-`,
/// NUL/control characters, and Windows `cmd.exe` metacharacters (`&`, `|`, `^`, `%`, `<`, `>`, `"`, `;`).
pub fn validate_safe_query(q: &str, allow_empty: bool) -> Result<(), AdapterError> {
    if q.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err(AdapterError::InvalidQuery)
        };
    }
    if q.len() > 256
        || q.starts_with('-')
        || q.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || matches!(c, '&' | '|' | '^' | '%' | '<' | '>' | '"' | ';' | '`' | '$')
        })
    {
        return Err(AdapterError::InvalidQuery);
    }
    Ok(())
}

/// Validates a reverse-DNS Flatpak application ID (e.g. `org.mozilla.firefox`).
pub fn validate_flatpak_app_id(id: &str) -> Result<(), AdapterError> {
    if id.is_empty()
        || id.len() > 255
        || id.starts_with('-')
        || !id.contains('.')
        || id.split('.').any(|seg| {
            seg.is_empty()
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
    {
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

fn reject_action_options(options: &ActionOptions) -> Result<(), AdapterError> {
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

fn parse_pipe_delimited(stdout: &str, query: &str) -> Vec<Package> {
    let q_lower = query.trim().to_ascii_lowercase();
    let mut pkgs = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, ver)) = trimmed.split_once('|') else {
            continue;
        };
        let name = name.trim();
        let ver = ver.trim();
        if !q_lower.is_empty() && !name.to_ascii_lowercase().contains(&q_lower) {
            continue;
        }
        pkgs.push(Package {
            name: name.to_owned(),
            version: ver.to_owned(),
            metadata: BTreeMap::new(),
        });
    }
    pkgs
}

fn parse_tab_delimited(stdout: &str, query: &str) -> Vec<Package> {
    let q_lower = query.trim().to_ascii_lowercase();
    let mut pkgs = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(name) = cols.next() else {
            continue;
        };
        let version = cols.next().unwrap_or("").trim().to_owned();
        if !q_lower.is_empty() && !name.to_ascii_lowercase().contains(&q_lower) {
            continue;
        }
        pkgs.push(Package {
            name: name.trim().to_owned(),
            version,
            metadata: BTreeMap::new(),
        });
    }
    pkgs
}

macro_rules! define_scoped_adapter {
    ($struct_name:ident, $default_bin:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug)]
        pub struct $struct_name {
            executable: String,
            scope: Option<InstallScope>,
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
                    scope: None,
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
                    scope: None,
                    runner,
                }
            }

            /// Sets the target installation scope (`user` vs `global`).
            pub fn with_scope(mut self, scope: Option<InstallScope>) -> Self {
                self.scope = scope;
                self
            }

            /// Returns the configured executable name/path.
            pub fn executable(&self) -> &str {
                &self.executable
            }
        }
    };
}

define_scoped_adapter!(Chocolatey, "choco", "Chocolatey v2+ (`choco`) CLI backend.");
define_scoped_adapter!(Dnf, "dnf", "Fedora/RHEL `dnf` CLI backend.");
define_scoped_adapter!(Yum, "yum", "Enterprise Linux `yum` CLI backend.");
define_scoped_adapter!(Scoop, "scoop", "Windows user-scoped `scoop` CLI backend.");
define_scoped_adapter!(
    Flatpak,
    "flatpak",
    "Linux `flatpak` CLI backend (user/system scoped)."
);

// --- Winget ---

/// Windows Package Manager (`winget`) CLI backend.
#[derive(Clone, Debug)]
pub struct Winget {
    executable: String,
    scope: Option<InstallScope>,
    source: Option<String>,
    runner: Arc<dyn ProcessRunner>,
}

impl Default for Winget {
    fn default() -> Self {
        Self::new()
    }
}

impl Winget {
    /// Creates an adapter invoking `winget` from `PATH`.
    pub fn new() -> Self {
        Self {
            executable: "winget".to_owned(),
            scope: None,
            source: None,
            runner: Arc::new(SystemRunner::default()),
        }
    }

    /// Creates an adapter with an explicit executable and process runner.
    pub fn with_runner(executable: impl Into<String>, runner: Arc<dyn ProcessRunner>) -> Self {
        Self {
            executable: executable.into(),
            scope: None,
            source: None,
            runner,
        }
    }

    /// Sets the target installation scope (`user` vs `global`).
    pub fn with_scope(mut self, scope: Option<InstallScope>) -> Self {
        self.scope = scope;
        self
    }

    /// Sets the `winget` source/store filter passed via `--source`.
    ///
    /// `None` defaults to [`crate::DEFAULT_WINGET_STORE`] (`winget`); `"*"` or
    /// ASCII case-insensitive `"all"` omits `--source`. Invalid values fail closed.
    pub fn with_source(mut self, source: Option<String>) -> Self {
        self.source = source;
        self
    }

    /// Returns the configured executable name/path.
    pub fn executable(&self) -> &str {
        &self.executable
    }

    fn effective_store(&self) -> Result<Option<String>, AdapterError> {
        match self.source.as_deref() {
            Some(raw) => crate::validate_winget_store(raw).map_err(|_| AdapterError::InvalidStore),
            None => Ok(Some(crate::DEFAULT_WINGET_STORE.to_owned())),
        }
    }

    /// Builds an install invocation for `package` (respecting scope, exact version, and source).
    pub fn install_invocation(
        &self,
        package: &PackageName,
        exact_version: Option<&str>,
    ) -> Result<Invocation, AdapterError> {
        let mut args = vec![
            "install".into(),
            "--exact".into(),
            "--id".into(),
            package.as_str().into(),
            "--accept-package-agreements".into(),
            "--accept-source-agreements".into(),
            "--disable-interactivity".into(),
        ];
        if let Some(scope) = self.scope {
            args.push("--scope".into());
            args.push(match scope {
                InstallScope::User => "user".into(),
                InstallScope::Global => "machine".into(),
                InstallScope::Project => "user".into(),
            });
        }
        if let Some(ver) = exact_version {
            args.push("--version".into());
            args.push(ver.into());
        }
        if let Some(store) = self.effective_store()? {
            args.push("--source".into());
            args.push(store);
        }
        Ok(Invocation {
            program: self.executable.clone(),
            args,
        })
    }
}

impl Install for Winget {
    type Error = AdapterError;
    fn install_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut inv = self.install_invocation(package, None)?;
        inv.args.extend(options.flags.iter().cloned());
        run_checked(self.runner.as_ref(), &inv).map(|_| ())
    }
}

impl Remove for Winget {
    type Error = AdapterError;
    fn remove_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec![
            "uninstall".into(),
            "--exact".into(),
            "--id".into(),
            package.as_str().into(),
            "--disable-interactivity".into(),
        ];
        args.extend(options.flags.iter().cloned());
        let inv = Invocation {
            program: self.executable.clone(),
            args,
        };
        run_checked(self.runner.as_ref(), &inv).map(|_| ())
    }
}

impl Update for Winget {
    type Error = AdapterError;
    fn update_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec![
            "upgrade".into(),
            "--exact".into(),
            "--id".into(),
            package.as_str().into(),
            "--accept-package-agreements".into(),
            "--accept-source-agreements".into(),
            "--disable-interactivity".into(),
        ];
        args.extend(options.flags.iter().cloned());
        if let Some(store) = self.effective_store()? {
            args.push("--source".into());
            args.push(store);
        }
        let inv = Invocation {
            program: self.executable.clone(),
            args,
        };
        run_checked(self.runner.as_ref(), &inv).map(|_| ())
    }
}

impl List for Winget {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, true)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into(), "--accept-source-agreements".into()];
        args.extend(options.flags.iter().cloned());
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
        validate_safe_query(query, false)?;
        reject_unknown_options(options)?;
        let mut args = vec!["search".into()];
        args.extend(options.flags.iter().cloned());
        args.push(query.into());
        args.push("--accept-source-agreements".into());
        if let Some(store) = self.effective_store()? {
            args.push("--source".into());
            args.push(store);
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

impl IsInstalled for Winget {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let out = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args: vec![
                    "list".into(),
                    "--exact".into(),
                    "--id".into(),
                    package.as_str().into(),
                    "--accept-source-agreements".into(),
                ],
            },
        )?;
        Ok(out.lines().any(|l| l.contains(package.as_str())))
    }
}

impl UpdateSources for Winget {
    type Error = AdapterError;
    fn update_sources_with_options(&self, options: &ActionOptions) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["source".into(), "update".into()];
        args.extend(options.flags.iter().cloned());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

// --- Chocolatey (v2+: `choco list -r` without `--local-only`) ---

impl Install for Chocolatey {
    type Error = AdapterError;
    fn install_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["install".into()];
        args.extend(options.flags.iter().cloned());
        args.push(package.as_str().into());
        args.push("-y".into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Remove for Chocolatey {
    type Error = AdapterError;
    fn remove_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["uninstall".into()];
        args.extend(options.flags.iter().cloned());
        args.push(package.as_str().into());
        args.push("-y".into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Update for Chocolatey {
    type Error = AdapterError;
    fn update_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["upgrade".into()];
        args.extend(options.flags.iter().cloned());
        args.push(package.as_str().into());
        args.push("-y".into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl List for Chocolatey {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, true)?;
        reject_unknown_options(options)?;
        // Chocolatey v2+ removed `--local-only`; `-r` emits machine-readable `name|version`.
        let mut args = vec!["list".into(), "-r".into()];
        args.extend(options.flags.iter().cloned());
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
        Ok(parse_pipe_delimited(&stdout, query))
    }
}

impl Search for Chocolatey {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, false)?;
        reject_unknown_options(options)?;
        let mut args = vec!["search".into(), "-r".into()];
        args.extend(options.flags.iter().cloned());
        args.push(query.into());
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_pipe_delimited(&stdout, query))
    }
}

impl IsInstalled for Chocolatey {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(package.as_str())))
    }
}

// --- DNF ---

impl Install for Dnf {
    type Error = AdapterError;
    fn install_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["install".into(), "-y".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Remove for Dnf {
    type Error = AdapterError;
    fn remove_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["remove".into(), "-y".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Update for Dnf {
    type Error = AdapterError;
    fn update_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["upgrade".into(), "-y".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl List for Dnf {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, true)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into(), "--installed".into()];
        args.extend(options.flags.iter().cloned());
        if !query.is_empty() {
            args.push("--".into());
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
            &["Installed Packages", "Installed packages", "Updating"],
        ))
    }
}

impl Search for Dnf {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, false)?;
        reject_unknown_options(options)?;
        let mut args = vec!["search".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(query.into());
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
            &["===", "Updating", "Matched"],
        ))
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
    fn update_sources_with_options(&self, options: &ActionOptions) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["makecache".into()];
        args.extend(options.flags.iter().cloned());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

// --- YUM ---

impl Install for Yum {
    type Error = AdapterError;
    fn install_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["install".into(), "-y".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Remove for Yum {
    type Error = AdapterError;
    fn remove_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["remove".into(), "-y".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Update for Yum {
    type Error = AdapterError;
    fn update_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["update".into(), "-y".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl List for Yum {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, true)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into(), "installed".into()];
        args.extend(options.flags.iter().cloned());
        if !query.is_empty() {
            args.push("--".into());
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
        validate_safe_query(query, false)?;
        reject_unknown_options(options)?;
        let mut args = vec!["search".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(query.into());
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
    fn update_sources_with_options(&self, options: &ActionOptions) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["makecache".into()];
        args.extend(options.flags.iter().cloned());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

// --- Scoop ---

impl Install for Scoop {
    type Error = AdapterError;
    fn install_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["install".into()];
        if self.scope == Some(InstallScope::Global) {
            args.push("--global".into());
        }
        args.extend(options.flags.iter().cloned());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Remove for Scoop {
    type Error = AdapterError;
    fn remove_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["uninstall".into()];
        if self.scope == Some(InstallScope::Global) {
            args.push("--global".into());
        }
        args.extend(options.flags.iter().cloned());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Update for Scoop {
    type Error = AdapterError;
    fn update_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["update".into()];
        if self.scope == Some(InstallScope::Global) {
            args.push("--global".into());
        }
        args.extend(options.flags.iter().cloned());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl List for Scoop {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, true)?;
        reject_unknown_options(options)?;
        let mut args = vec!["list".into()];
        args.extend(options.flags.iter().cloned());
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
        validate_safe_query(query, false)?;
        reject_unknown_options(options)?;
        let mut args = vec!["search".into()];
        args.extend(options.flags.iter().cloned());
        args.push(query.into());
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
            &["Results from", "Name "],
        ))
    }
}

impl IsInstalled for Scoop {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(package.as_str())))
    }
}

impl UpdateSources for Scoop {
    type Error = AdapterError;
    fn update_sources_with_options(&self, options: &ActionOptions) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["update".into()];
        args.extend(options.flags.iter().cloned());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

// --- Flatpak ---

impl Flatpak {
    fn scope_flag(&self) -> &'static str {
        match self.scope {
            Some(InstallScope::Global) => "--system",
            Some(InstallScope::User) | None => "--user",
            Some(InstallScope::Project) => "--user",
        }
    }
}

impl Install for Flatpak {
    type Error = AdapterError;
    fn install_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        validate_flatpak_app_id(package.as_str())?;
        let mut args = vec![
            "install".into(),
            self.scope_flag().into(),
            "--noninteractive".into(),
        ];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Remove for Flatpak {
    type Error = AdapterError;
    fn remove_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        validate_flatpak_app_id(package.as_str())?;
        let mut args = vec![
            "uninstall".into(),
            self.scope_flag().into(),
            "--noninteractive".into(),
        ];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl Update for Flatpak {
    type Error = AdapterError;
    fn update_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        validate_flatpak_app_id(package.as_str())?;
        let mut args = vec![
            "update".into(),
            self.scope_flag().into(),
            "--noninteractive".into(),
        ];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl List for Flatpak {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, true)?;
        reject_unknown_options(options)?;
        let mut args = vec![
            "list".into(),
            self.scope_flag().into(),
            "--app".into(),
            "--columns=application,version".into(),
        ];
        args.extend(options.flags.iter().cloned());
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_tab_delimited(&stdout, query))
    }
}

impl Search for Flatpak {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, false)?;
        reject_unknown_options(options)?;
        let mut args = vec!["search".into(), "--columns=application,version".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(query.into());
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )?;
        Ok(parse_tab_delimited(&stdout, query))
    }
}

impl IsInstalled for Flatpak {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        validate_flatpak_app_id(package.as_str())?;
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs.iter().any(|p| p.name == package.as_str()))
    }
}

impl UpdateSources for Flatpak {
    type Error = AdapterError;
    fn update_sources_with_options(&self, options: &ActionOptions) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec![
            "update".into(),
            self.scope_flag().into(),
            "--appstream".into(),
            "--noninteractive".into(),
        ];
        args.extend(options.flags.iter().cloned());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

// --- AUR (Read-only RPC v5 search + `pacman -Qm` list + explicit PKGBUILD-safety boundary) ---

/// Injectable HTTPS JSON fetcher for AUR RPC v5 (enables deterministic offline tests).
pub trait AurRpcTransport: Send + Sync + std::fmt::Debug {
    /// Performs an HTTPS GET and returns response body UTF-8 text.
    fn get_json(&self, url: &str) -> Result<String, AdapterError>;
}

/// Real `ureq` HTTPS client for `aur.archlinux.org`.
#[derive(Clone, Debug, Default)]
pub struct UreqAurTransport;

/// Returns the `ring` crypto provider for `rustls`.
///
/// Intentionally uses the deprecated `rustls::crypto::ring::default_provider()`:
/// this keeps `vaelget-ospm` (like `vaelget-registry` and `vaelget-installer`)
/// free of `aws-lc-sys`/CMake/NASM build dependencies for lightweight
/// embedders, accepting the lack of PQ TLS key exchange until a
/// non-`aws-lc-sys` PQ provider is available.
#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl AurRpcTransport for UreqAurTransport {
    fn get_json(&self, url: &str) -> Result<String, AdapterError> {
        if !url.starts_with("https://aur.archlinux.org/") {
            return Err(AdapterError::Http("refusing non-AUR HTTPS URL".to_owned()));
        }
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(ring_crypto_provider())
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(20)))
            .max_redirects(0)
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let resp = agent
            .get(url)
            .call()
            .map_err(|e| AdapterError::Http(format!("AUR RPC failed: {e}")))?;
        let mut buf = Vec::new();
        resp.into_body()
            .into_reader()
            .take(MAX_AUR_JSON_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| AdapterError::Http(format!("AUR RPC read failed: {e}")))?;
        if buf.len() as u64 > MAX_AUR_JSON_BYTES {
            return Err(AdapterError::Http(
                "AUR RPC response exceeded 4 MiB".to_owned(),
            ));
        }
        String::from_utf8(buf).map_err(|_| AdapterError::Http("AUR RPC non-UTF8 JSON".to_owned()))
    }
}

/// Arch User Repository (`aur`) read-only RPC v5 + `pacman -Qm` backend.
///
/// Automated `install` and `update` are intentionally disabled because AUR
/// `PKGBUILD` and `.install` files are unreviewed shell scripts.
#[derive(Clone, Debug)]
pub struct Aur {
    pacman_executable: String,
    runner: Arc<dyn ProcessRunner>,
    rpc: Arc<dyn AurRpcTransport>,
}

impl Default for Aur {
    fn default() -> Self {
        Self::new()
    }
}

impl Aur {
    /// Creates an AUR adapter using `pacman` from `PATH` and HTTPS RPC v5.
    pub fn new() -> Self {
        Self {
            pacman_executable: "pacman".to_owned(),
            runner: Arc::new(SystemRunner::default()),
            rpc: Arc::new(UreqAurTransport),
        }
    }

    /// Creates an AUR adapter with an injectable process runner and RPC transport.
    pub fn with_backends(
        pacman_executable: impl Into<String>,
        runner: Arc<dyn ProcessRunner>,
        rpc: Arc<dyn AurRpcTransport>,
    ) -> Self {
        Self {
            pacman_executable: pacman_executable.into(),
            runner,
            rpc,
        }
    }
}

#[derive(Deserialize)]
struct AurRpcResponse {
    #[serde(default)]
    results: Vec<AurRpcPackage>,
}

#[derive(Deserialize)]
struct AurRpcPackage {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Version")]
    version: String,
    #[serde(rename = "Description", default)]
    description: Option<String>,
}

impl Install for Aur {
    type Error = AdapterError;
    fn install_with_options(
        &self,
        _package: &PackageName,
        _options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        Err(AdapterError::Unsupported(
            "AUR automated install is disabled: PKGBUILDs are unreviewed scripts; inspect and build manually",
        ))
    }
}

impl Update for Aur {
    type Error = AdapterError;
    fn update_with_options(
        &self,
        _package: &PackageName,
        _options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        Err(AdapterError::Unsupported(
            "AUR automated upgrade is disabled: PKGBUILDs are unreviewed scripts; inspect and build manually",
        ))
    }
}

impl Remove for Aur {
    type Error = AdapterError;
    fn remove_with_options(
        &self,
        package: &PackageName,
        options: &ActionOptions,
    ) -> Result<(), Self::Error> {
        reject_action_options(options)?;
        let mut args = vec!["-R".into(), "--noconfirm".into()];
        args.extend(options.flags.iter().cloned());
        args.push("--".into());
        args.push(package.as_str().into());
        run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.pacman_executable.clone(),
                args,
            },
        )
        .map(|_| ())
    }
}

impl List for Aur {
    type Error = AdapterError;
    fn list(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, true)?;
        reject_unknown_options(options)?;
        let mut args = vec!["-Qm".into()];
        args.extend(options.flags.iter().cloned());
        let stdout = run_checked(
            self.runner.as_ref(),
            &Invocation {
                program: self.pacman_executable.clone(),
                args,
            },
        )?;
        Ok(parse_whitespace_table(&stdout, query, &[]))
    }
}

impl Search for Aur {
    type Error = AdapterError;
    fn search(&self, query: &str, options: &QueryOptions) -> Result<Vec<Package>, Self::Error> {
        validate_safe_query(query, false)?;
        reject_unknown_options(options)?;
        if let Some(flag) = options.flags.first() {
            return Err(AdapterError::UnsupportedOption(flag.clone()));
        }
        let encoded: String = query
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        let url = format!("https://aur.archlinux.org/rpc/v5/search/{encoded}");
        let body = self.rpc.get_json(&url)?;
        let parsed: AurRpcResponse = serde_json::from_str(&body)
            .map_err(|e| AdapterError::Http(format!("invalid AUR RPC JSON: {e}")))?;
        Ok(parsed
            .results
            .into_iter()
            .map(|p| {
                let mut metadata = BTreeMap::new();
                if let Some(desc) = p.description {
                    metadata.insert("description".to_owned(), desc);
                }
                Package {
                    name: p.name,
                    version: p.version,
                    metadata,
                }
            })
            .collect())
    }
}

impl IsInstalled for Aur {
    type Error = AdapterError;
    fn is_installed(&self, package: &PackageName) -> Result<bool, Self::Error> {
        let pkgs = self.list(package.as_str(), &QueryOptions::default())?;
        Ok(pkgs.iter().any(|p| p.name == package.as_str()))
    }
}
