//! Pure cross-platform root resolution, independent of process environment mutations.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use vaelenv::{EntryNames, probe_regular_file};
use vaelget_core::{InstallScope, Outcome, PackageId, SafeRoot, TargetOs, validate_filename};

use super::{invalid, present_string};

/// Optional bundle bin roots, scoped explicitly rather than merged.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BinDirectories {
    /// User-scoped binary directory override.
    #[serde(default, deserialize_with = "present_string")]
    pub user: Option<String>,
    /// Global-scoped binary directory override.
    #[serde(default, deserialize_with = "present_string")]
    pub global: Option<String>,
    /// Project-scoped binary directory override.
    #[serde(default, deserialize_with = "present_string")]
    pub project: Option<String>,
}

/// Precedence inputs for binary root resolution: explicit > environment > config.
#[derive(Default)]
pub struct BinRootOverrides<'a> {
    /// Explicit CLI flag override.
    pub explicit: Option<&'a Path>,
    /// Environment override (e.g., `VAELGET_BIN_DIR` / `NEOGET_BIN_DIR`).
    pub environment: Option<&'a Path>,
    /// Configured user-scope directory from bundle.
    pub user: Option<&'a Path>,
    /// Configured global-scope directory from bundle.
    pub global: Option<&'a Path>,
    /// Configured project-scope directory from bundle.
    pub project: Option<&'a Path>,
}

/// Injected platform bases for binary root resolution.
pub enum BinRootPlatform<'a> {
    /// Linux / macOS.
    Unix {
        /// `HOME` path.
        home: Option<&'a Path>,
    },
    /// Windows.
    Windows {
        /// `%LOCALAPPDATA%` path.
        local_app_data: Option<&'a Path>,
        /// `%PROGRAMDATA%` path.
        program_data: Option<&'a Path>,
    },
}

/// An absolute, lexically resolved bin root.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedBinRoot(PathBuf);

impl ResolvedBinRoot {
    /// Returns the resolved absolute root path.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// Resolve an owned-binary destination without filesystem access.
pub fn resolve_bin_root(
    scope: InstallScope,
    overrides: BinRootOverrides<'_>,
    platform: BinRootPlatform<'_>,
    cwd: &Path,
) -> Outcome<ResolvedBinRoot> {
    if !cwd.is_absolute() {
        return Err(invalid(
            "bin root resolution requires an absolute working directory",
        ));
    }
    let configured = match scope {
        InstallScope::User => overrides.user,
        InstallScope::Global => overrides.global,
        InstallScope::Project => overrides.project,
    };
    let selected = if let Some(path) = overrides.explicit.or(overrides.environment).or(configured) {
        path.to_owned()
    } else {
        match (scope, platform) {
            (InstallScope::Project, BinRootPlatform::Unix { home }) => {
                required_base(home)?.join(".local/share/vael/bin")
            }
            (InstallScope::Project, BinRootPlatform::Windows { local_app_data, .. }) => {
                required_base(local_app_data)?.join("vael/bin")
            }
            (InstallScope::User, BinRootPlatform::Unix { home }) => {
                required_base(home)?.join(".local/bin")
            }
            (InstallScope::Global, BinRootPlatform::Unix { .. }) => PathBuf::from("/usr/local/bin"),
            (InstallScope::User, BinRootPlatform::Windows { local_app_data, .. }) => {
                required_base(local_app_data)?.join("Programs").join("bin")
            }
            (InstallScope::Global, BinRootPlatform::Windows { program_data, .. }) => {
                required_base(program_data)?.join("Vaelget/bin")
            }
        }
    };
    if selected.as_os_str().is_empty()
        || selected.as_os_str().len() > 4096
        || selected.to_string_lossy().chars().any(char::is_control)
    {
        return Err(invalid("invalid bin root path"));
    }
    Ok(ResolvedBinRoot(if selected.is_absolute() {
        selected
    } else {
        cwd.join(selected)
    }))
}

/// Precedence-ordered `vaelenv.*` host environment filenames.
///
/// This is the Vaelget-owned mirror of the shared portable v1 table
/// (`vaelenv::EntryNames::PORTABLE_V1`); classification and discovery below
/// run through that shared table so the ten names and their order have a
/// single source of truth, and a unit test pins this list to it. The
/// constant itself stays for existing callers.
pub const VAELENV_FILENAMES: &[&str] = &[
    "vaelenv.vts",
    ".vaelenv.vts",
    "vaelenv.ts",
    ".vaelenv.ts",
    "vaelenv.toml",
    ".vaelenv.toml",
    "vaelenv.yaml",
    ".vaelenv.yaml",
    "vaelenv.yml",
    ".vaelenv.yml",
];

/// Returns `true` when `path`'s basename is one of [`VAELENV_FILENAMES`].
///
/// Matching is by exact basename through the shared portable table, never
/// by suffix: `other.toml` and `vaelenv.json` do not classify.
pub fn is_vaelenv_filename(path: &Path) -> bool {
    EntryNames::PORTABLE_V1.classify(path).is_some()
}

/// Probe for [`discover_vaelenv_file`]: a candidate is eligible only when
/// it is a non-symlink regular file (Vaelget's link policy).
///
/// Deliberately preserves Vaelget's legacy error handling: a failed probe
/// (missing file, permission error, ...) makes the candidate ineligible
/// and the search continues, instead of stopping with the shared crate's
/// `DiscoveryError`. Propagating probe errors is a release-noted cutover
/// decision (see the `vaelenv` host-adapter contract), not part of this
/// local adapter, so it is kept explicit here rather than silent.
fn probe_vaelenv_candidate(path: &Path) -> std::io::Result<bool> {
    Ok(probe_regular_file(path).unwrap_or(false))
}

/// Walks `start` and its ancestors, returning the first existing regular file
/// matching [`VAELENV_FILENAMES`] in precedence order: the nearest directory
/// wins, then table order within that directory.
///
/// Symlink leaves are skipped (see [`probe_vaelenv_candidate`]); symlinked
/// ancestor directories are traversed lexically as before. Discovery finds
/// a candidate only; loading still verifies the exact bytes read.
///
/// Absolute starts go through the shared crate's `find_up`. Relative
/// starts keep Vaelget's legacy lexical behaviour, which the shared
/// search cannot express (it requires absolute directories): lexical
/// ancestors of `start` are walked relative to the process working
/// directory, probing the shared portable table in order, and hits are
/// returned as relative paths exactly as joined (for example
/// `project/vaelenv.toml` from `project/subdir`, or `vaelenv.toml` from
/// the empty ancestor). Both branches share table order and probe.
pub fn discover_vaelenv_file(start: &Path) -> Option<PathBuf> {
    if start.is_absolute() {
        return EntryNames::PORTABLE_V1
            .find_up(start, probe_vaelenv_candidate)
            .ok()
            .flatten()
            .map(|entry| entry.path);
    }
    // Host-adapter relative search (see doc comment): same nearest-first
    // lexical ancestor walk and shared table/probe as the absolute path,
    // without canonicalizing or consulting anything beyond the relative
    // candidates themselves.
    for dir in start.ancestors() {
        for spec in EntryNames::PORTABLE_V1.entries() {
            let candidate = dir.join(spec.basename());
            if probe_vaelenv_candidate(&candidate).unwrap_or(false) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Finds a project root without consulting process-global state.
pub fn discover_project_root(cwd: &Path, explicit: Option<&Path>) -> Outcome<PathBuf> {
    if !cwd.is_absolute() {
        return Err(invalid(
            "project discovery requires an absolute working directory",
        ));
    }
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() || path.to_string_lossy().chars().any(char::is_control) {
            return Err(invalid("invalid project root path"));
        }
        return Ok(if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        });
    }
    for dir in cwd.ancestors() {
        // Marker presence uses `exists()` (any file type, links followed),
        // unlike `discover_vaelenv_file`'s regular-file probe; that
        // distinction is pre-existing project-discovery behaviour.
        let has_marker = [".vael", "vget.toml", ".git"]
            .iter()
            .any(|name| dir.join(name).exists())
            || VAELENV_FILENAMES.iter().any(|name| dir.join(name).exists());
        if has_marker {
            return Ok(dir.to_path_buf());
        }
    }
    Ok(cwd.to_path_buf())
}

fn required_base(base: Option<&Path>) -> Outcome<&Path> {
    base.filter(|base| !base.as_os_str().is_empty())
        .ok_or_else(|| invalid("bin root requires a platform base or explicit override"))
}

fn windows_local_app_data(bases: &PlatformEnvBases) -> Outcome<PathBuf> {
    if let Some(local) = bases
        .local_app_data
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        return Ok(local.to_path_buf());
    }
    if let Some(base) = bases
        .user_profile
        .as_deref()
        .or(bases.home.as_deref())
        .filter(|p| !p.as_os_str().is_empty())
    {
        return Ok(base.join("AppData").join("Local"));
    }
    Err(invalid(
        "bin root requires a platform base or explicit override",
    ))
}

/// Injected OS environment directories used to compute safe installation roots.
#[derive(Clone, Debug, Default)]
pub struct PlatformEnvBases {
    /// Explicit Vael shared data directory (`VAEL_DATA_HOME`).
    pub vael_data_home: Option<PathBuf>,
    /// `HOME` (Unix / macOS).
    pub home: Option<PathBuf>,
    /// `XDG_DATA_HOME` (Linux).
    pub xdg_data_home: Option<PathBuf>,
    /// `XDG_CONFIG_HOME` (Linux).
    pub xdg_config_home: Option<PathBuf>,
    /// `XDG_CACHE_HOME` (Linux).
    pub xdg_cache_home: Option<PathBuf>,
    /// `XDG_STATE_HOME` (Linux).
    pub xdg_state_home: Option<PathBuf>,
    /// XDG_BIN_HOME (Linux / macOS / Windows shared user bin override).
    pub xdg_bin_home: Option<PathBuf>,
    /// `XDG_RUNTIME_DIR` (Linux).
    pub xdg_runtime_dir: Option<PathBuf>,
    /// `XDG_DESKTOP_DIR` from env or `user-dirs.dirs` (Linux).
    pub xdg_desktop_dir: Option<PathBuf>,
    /// `XDG_DATA_DIRS` (Linux, ordered by priority).
    pub xdg_data_dirs: Option<Vec<PathBuf>>,
    /// `XDG_CONFIG_DIRS` (Linux, ordered by priority).
    pub xdg_config_dirs: Option<Vec<PathBuf>>,
    /// `LOCALAPPDATA` (Windows).
    pub local_app_data: Option<PathBuf>,
    /// `APPDATA` (Windows).
    pub app_data: Option<PathBuf>,
    /// `PROGRAMDATA` (Windows).
    pub program_data: Option<PathBuf>,
    /// `USERPROFILE` (Windows).
    pub user_profile: Option<PathBuf>,
    /// `WINDIR` / `SYSTEMROOT` (Windows).
    pub windir: Option<PathBuf>,
}

/// Resolved Freedesktop XDG Base Directories and standard user/app directories.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XdgPaths {
    /// `$XDG_DATA_HOME` (defaults to `$HOME/.local/share`).
    pub data_home: PathBuf,
    /// `$XDG_CONFIG_HOME` (defaults to `$HOME/.config`).
    pub config_home: PathBuf,
    /// `$XDG_CACHE_HOME` (defaults to `$HOME/.cache`).
    pub cache_home: PathBuf,
    /// `$XDG_STATE_HOME` (defaults to `$HOME/.local/state`).
    pub state_home: PathBuf,
    /// `$XDG_RUNTIME_DIR` when present and absolute.
    pub runtime_dir: Option<PathBuf>,
    /// Resolved `XDG_DESKTOP_DIR` (or `$HOME/Desktop`).
    pub desktop_dir: PathBuf,
    /// `$XDG_DATA_DIRS` (defaults to `/usr/local/share`, `/usr/share`).
    pub data_dirs: Vec<PathBuf>,
    /// `$XDG_CONFIG_DIRS` (defaults to `/etc/xdg`).
    pub config_dirs: Vec<PathBuf>,
    /// `$XDG_DATA_HOME/applications`.
    pub applications_dir: PathBuf,
    /// `$XDG_DATA_HOME/mime/packages`.
    pub mime_packages_dir: PathBuf,
    /// `$XDG_DATA_HOME/icons`.
    pub icons_dir: PathBuf,
    /// `$XDG_DATA_HOME/fonts`.
    pub fonts_dir: PathBuf,
    /// `$XDG_CONFIG_HOME/autostart`.
    pub autostart_dir: PathBuf,
}

fn abs_env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn abs_path_opt(p: &Option<PathBuf>) -> Option<PathBuf> {
    p.as_ref().filter(|p| p.is_absolute()).cloned()
}

fn abs_env_path_list(key: &str) -> Option<Vec<PathBuf>> {
    let raw = std::env::var_os(key)?;
    let list: Vec<PathBuf> = std::env::split_paths(&raw)
        .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
        .collect();
    if list.is_empty() { None } else { Some(list) }
}

/// Parses `XDG_DESKTOP_DIR` from an `xdg-user-dirs` configuration file (`~/.config/user-dirs.dirs`).
pub fn parse_xdg_user_dirs_desktop(content: &str, home: &Path) -> Option<PathBuf> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != "XDG_DESKTOP_DIR" {
            continue;
        }
        let val = v.trim();
        let unquoted = if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
            &val[1..val.len() - 1]
        } else {
            val
        };
        let expanded = if let Some(rest) = unquoted.strip_prefix("$HOME/") {
            home.join(rest)
        } else if unquoted == "$HOME" || unquoted == "${HOME}" {
            home.to_path_buf()
        } else if let Some(rest) = unquoted.strip_prefix("${HOME}/") {
            home.join(rest)
        } else {
            PathBuf::from(unquoted)
        };
        if expanded.is_absolute() && !expanded.to_string_lossy().chars().any(char::is_control) {
            return Some(expanded);
        }
    }
    None
}

impl PlatformEnvBases {
    /// Captures platform base directories from the current process environment,
    /// enforcing XDG Base Directory Specification rules (absolute paths only).
    pub fn from_env() -> Self {
        let home = abs_env_path("HOME").or_else(|| std::env::var_os("HOME").map(PathBuf::from));
        let xdg_data_home = abs_env_path("XDG_DATA_HOME");
        let xdg_config_home = abs_env_path("XDG_CONFIG_HOME");
        let xdg_cache_home = abs_env_path("XDG_CACHE_HOME");
        let xdg_state_home = abs_env_path("XDG_STATE_HOME");
        let xdg_bin_home = abs_env_path("XDG_BIN_HOME");
        let xdg_runtime_dir = abs_env_path("XDG_RUNTIME_DIR");
        let xdg_desktop_dir = abs_env_path("XDG_DESKTOP_DIR").or_else(|| {
            let h = home.as_deref()?;
            let cfg_home = xdg_config_home.clone().unwrap_or_else(|| h.join(".config"));
            let user_dirs = std::fs::read_to_string(cfg_home.join("user-dirs.dirs")).ok()?;
            parse_xdg_user_dirs_desktop(&user_dirs, h)
        });
        Self {
            vael_data_home: abs_env_path("VAEL_DATA_HOME"),
            home,
            xdg_data_home,
            xdg_config_home,
            xdg_cache_home,
            xdg_state_home,
            xdg_bin_home,
            xdg_runtime_dir,
            xdg_desktop_dir,
            xdg_data_dirs: abs_env_path_list("XDG_DATA_DIRS"),
            xdg_config_dirs: abs_env_path_list("XDG_CONFIG_DIRS"),
            local_app_data: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
            app_data: std::env::var_os("APPDATA").map(PathBuf::from),
            program_data: std::env::var_os("PROGRAMDATA").map(PathBuf::from),
            user_profile: std::env::var_os("USERPROFILE").map(PathBuf::from),
            windir: std::env::var_os("WINDIR")
                .or_else(|| std::env::var_os("SYSTEMROOT"))
                .map(PathBuf::from),
        }
    }

    /// Resolves full Freedesktop XDG directories using these environment bases.
    pub fn xdg_paths(&self) -> Outcome<XdgPaths> {
        let home = required_base(self.home.as_deref())?;
        let data_home =
            abs_path_opt(&self.xdg_data_home).unwrap_or_else(|| home.join(".local/share"));
        let config_home =
            abs_path_opt(&self.xdg_config_home).unwrap_or_else(|| home.join(".config"));
        let cache_home = abs_path_opt(&self.xdg_cache_home).unwrap_or_else(|| home.join(".cache"));
        let state_home =
            abs_path_opt(&self.xdg_state_home).unwrap_or_else(|| home.join(".local/state"));
        let runtime_dir = abs_path_opt(&self.xdg_runtime_dir);
        let desktop_dir =
            abs_path_opt(&self.xdg_desktop_dir).unwrap_or_else(|| home.join("Desktop"));
        let data_dirs = self.xdg_data_dirs.clone().unwrap_or_else(|| {
            vec![
                PathBuf::from("/usr/local/share"),
                PathBuf::from("/usr/share"),
            ]
        });
        let config_dirs = self
            .xdg_config_dirs
            .clone()
            .unwrap_or_else(|| vec![PathBuf::from("/etc/xdg")]);

        Ok(XdgPaths {
            applications_dir: data_home.join("applications"),
            mime_packages_dir: data_home.join("mime/packages"),
            icons_dir: data_home.join("icons"),
            fonts_dir: data_home.join("fonts"),
            autostart_dir: config_home.join("autostart"),
            data_home,
            config_home,
            cache_home,
            state_home,
            runtime_dir,
            desktop_dir,
            data_dirs,
            config_dirs,
        })
    }
}

/// Resolved concrete paths for every [`SafeRoot`] category.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformRoots {
    roots: BTreeMap<SafeRoot, PathBuf>,
    install_dir: Option<PathBuf>,
}

impl PlatformRoots {
    /// Resolves all [`SafeRoot`] locations for `package_id` under `scope` and `os`.
    ///
    /// When `sandbox_root` is `Some(dir)`, every root is placed cleanly beneath
    /// `dir` (ideal for isolated installs and hermetic tests).
    pub fn resolve(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        package_id: &PackageId,
        sandbox_root: Option<&Path>,
    ) -> Outcome<Self> {
        Self::resolve_with_project(scope, os, bases, package_id, sandbox_root, None)
    }

    /// Resolves all roots, including project-confined paths.
    pub fn resolve_with_project(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        package_id: &PackageId,
        sandbox_root: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Outcome<Self> {
        let pkg = package_id;
        let mut roots = BTreeMap::new();

        if scope == InstallScope::Project {
            if sandbox_root.is_none() && project_root.is_none() {
                return Err(invalid(
                    "project scope requires a project root or sandbox root",
                ));
            }
            if let Some(root) = project_root {
                super::validate_root(root, "project")?;
            }
            let base = Self::vael_data_home(os, bases, sandbox_root)?;
            for (key, path) in [
                (SafeRoot::Bin, base.join("bin")),
                (SafeRoot::App, pkg.join_relative(&base.join("app"))),
                (SafeRoot::Data, pkg.join_relative(&base.join("data"))),
                (SafeRoot::Config, pkg.join_relative(&base.join("config"))),
                (SafeRoot::Cache, pkg.join_relative(&base.join("cache"))),
                (SafeRoot::Fonts, base.join("fonts")),
                (SafeRoot::Icons, base.join("icons")),
                (SafeRoot::Desktop, base.join("desktop")),
                (SafeRoot::Menu, base.join("menu")),
                (SafeRoot::Mime, base.join("mime")),
                (SafeRoot::Completions, base.join("completions")),
                (SafeRoot::Man, base.join("man")),
                (SafeRoot::Env, base.join("env")),
                (SafeRoot::Tmp, pkg.join_relative(&base.join("tmp"))),
                (SafeRoot::Services, base.join("services")),
                (SafeRoot::Registry, base.join("registry")),
            ] {
                roots.insert(key, path);
            }
            return Ok(Self {
                roots,
                install_dir: None,
            });
        }
        if let Some(root) = sandbox_root {
            if root.as_os_str().is_empty() || root.to_string_lossy().chars().any(char::is_control) {
                return Err(invalid("invalid sandbox root path"));
            }
            let scope_dir = root.join(scope.as_str());
            roots.insert(SafeRoot::Bin, scope_dir.join("bin"));
            roots.insert(SafeRoot::App, pkg.join_relative(&scope_dir.join("apps")));
            roots.insert(SafeRoot::Data, pkg.join_relative(&scope_dir.join("data")));
            roots.insert(
                SafeRoot::Config,
                pkg.join_relative(&scope_dir.join("config")),
            );
            roots.insert(SafeRoot::Cache, pkg.join_relative(&scope_dir.join("cache")));
            roots.insert(SafeRoot::Fonts, scope_dir.join("fonts"));
            roots.insert(SafeRoot::Icons, scope_dir.join("icons"));
            roots.insert(SafeRoot::Desktop, scope_dir.join("desktop"));
            roots.insert(SafeRoot::Menu, scope_dir.join("menu"));
            roots.insert(SafeRoot::Mime, scope_dir.join("mime"));
            roots.insert(SafeRoot::Completions, scope_dir.join("completions"));
            roots.insert(SafeRoot::Man, scope_dir.join("man"));
            roots.insert(SafeRoot::Env, scope_dir.join("env.d"));
            roots.insert(SafeRoot::Tmp, scope_dir.join("tmp"));
            roots.insert(SafeRoot::Services, scope_dir.join("services"));
            roots.insert(SafeRoot::Registry, scope_dir.join("registry"));
            return Ok(Self {
                roots,
                install_dir: None,
            });
        }

        match (os, scope) {
            (_, InstallScope::Project) => unreachable!("handled above"),
            (TargetOs::Linux | TargetOs::Any, InstallScope::User) => {
                let xdg = bases.xdg_paths()?;
                let bin = match abs_path_opt(&bases.xdg_bin_home) {
                    Some(path) => path,
                    None => required_base(bases.home.as_deref())?
                        .join(".local")
                        .join("bin"),
                };
                roots.insert(SafeRoot::Bin, bin);
                roots.insert(
                    SafeRoot::App,
                    pkg.join_relative(&xdg.data_home.join("vaelget/apps")),
                );
                roots.insert(SafeRoot::Data, pkg.join_relative(&xdg.data_home));
                roots.insert(SafeRoot::Config, pkg.join_relative(&xdg.config_home));
                roots.insert(SafeRoot::Cache, pkg.join_relative(&xdg.cache_home));
                roots.insert(SafeRoot::Fonts, xdg.fonts_dir);
                roots.insert(SafeRoot::Icons, xdg.icons_dir);
                roots.insert(SafeRoot::Desktop, xdg.desktop_dir);
                roots.insert(SafeRoot::Menu, xdg.applications_dir);
                roots.insert(SafeRoot::Mime, xdg.mime_packages_dir);
                roots.insert(
                    SafeRoot::Completions,
                    xdg.data_home.join("vaelget/completions"),
                );
                roots.insert(SafeRoot::Man, xdg.data_home.join("man"));
                roots.insert(SafeRoot::Env, xdg.config_home.join("vaelget/env.d"));
                roots.insert(
                    SafeRoot::Tmp,
                    pkg.join_relative(&std::env::temp_dir().join("vaelget")),
                );
                roots.insert(SafeRoot::Services, xdg.config_home.join("systemd/user"));
                roots.insert(SafeRoot::Registry, xdg.data_home.join("vaelget/registry"));
            }
            (TargetOs::Linux | TargetOs::Any, InstallScope::Global) => {
                roots.insert(SafeRoot::Bin, PathBuf::from("/usr/local/bin"));
                roots.insert(SafeRoot::App, pkg.join_relative(Path::new("/opt/vaelget")));
                roots.insert(
                    SafeRoot::Data,
                    pkg.join_relative(Path::new("/usr/local/share")),
                );
                roots.insert(
                    SafeRoot::Config,
                    pkg.join_relative(Path::new("/etc/vaelget")),
                );
                roots.insert(
                    SafeRoot::Cache,
                    pkg.join_relative(Path::new("/var/cache/vaelget")),
                );
                roots.insert(SafeRoot::Fonts, PathBuf::from("/usr/local/share/fonts"));
                roots.insert(SafeRoot::Icons, PathBuf::from("/usr/local/share/icons"));
                roots.insert(
                    SafeRoot::Desktop,
                    PathBuf::from("/usr/local/share/vaelget/desktop"),
                );
                roots.insert(
                    SafeRoot::Menu,
                    PathBuf::from("/usr/local/share/applications"),
                );
                roots.insert(
                    SafeRoot::Mime,
                    PathBuf::from("/usr/local/share/mime/packages"),
                );
                roots.insert(
                    SafeRoot::Completions,
                    PathBuf::from("/usr/local/share/vaelget/completions"),
                );
                roots.insert(SafeRoot::Man, PathBuf::from("/usr/local/share/man"));
                roots.insert(SafeRoot::Env, PathBuf::from("/etc/profile.d"));
                roots.insert(
                    SafeRoot::Tmp,
                    pkg.join_relative(&std::env::temp_dir().join("vaelget-global")),
                );
                roots.insert(SafeRoot::Services, PathBuf::from("/etc/systemd/system"));
                roots.insert(
                    SafeRoot::Registry,
                    PathBuf::from("/var/lib/vaelget/registry"),
                );
            }
            (TargetOs::Macos, InstallScope::User) => {
                let home = required_base(bases.home.as_deref())?;
                let app_support = home.join("Library/Application Support");
                let bin = match abs_path_opt(&bases.xdg_bin_home) {
                    Some(path) => path,
                    None => home.join(".local").join("bin"),
                };
                roots.insert(SafeRoot::Bin, bin);
                roots.insert(
                    SafeRoot::App,
                    pkg.join_relative(&app_support.join("vaelget/apps")),
                );
                roots.insert(SafeRoot::Data, pkg.join_relative(&app_support));
                roots.insert(
                    SafeRoot::Config,
                    pkg.join_relative(&home.join("Library/Preferences")),
                );
                roots.insert(
                    SafeRoot::Cache,
                    pkg.join_relative(&home.join("Library/Caches")),
                );
                roots.insert(SafeRoot::Fonts, home.join("Library/Fonts"));
                roots.insert(SafeRoot::Icons, app_support.join("vaelget/icons"));
                roots.insert(SafeRoot::Desktop, home.join("Desktop"));
                roots.insert(SafeRoot::Menu, home.join("Applications"));
                roots.insert(SafeRoot::Mime, app_support.join("vaelget/mime"));
                roots.insert(
                    SafeRoot::Completions,
                    app_support.join("vaelget/completions"),
                );
                roots.insert(SafeRoot::Man, home.join(".local/share/man"));
                roots.insert(SafeRoot::Env, app_support.join("vaelget/env.d"));
                roots.insert(
                    SafeRoot::Tmp,
                    pkg.join_relative(&std::env::temp_dir().join("vaelget")),
                );
                roots.insert(SafeRoot::Services, home.join("Library/LaunchAgents"));
                roots.insert(SafeRoot::Registry, app_support.join("vaelget/registry"));
            }
            (TargetOs::Macos, InstallScope::Global) => {
                roots.insert(SafeRoot::Bin, PathBuf::from("/usr/local/bin"));
                roots.insert(
                    SafeRoot::App,
                    pkg.join_relative(Path::new("/Library/Application Support/vaelget/apps")),
                );
                roots.insert(
                    SafeRoot::Data,
                    pkg.join_relative(Path::new("/Library/Application Support")),
                );
                roots.insert(
                    SafeRoot::Config,
                    pkg.join_relative(Path::new("/Library/Preferences")),
                );
                roots.insert(
                    SafeRoot::Cache,
                    pkg.join_relative(Path::new("/Library/Caches")),
                );
                roots.insert(SafeRoot::Fonts, PathBuf::from("/Library/Fonts"));
                roots.insert(
                    SafeRoot::Icons,
                    PathBuf::from("/Library/Application Support/vaelget/icons"),
                );
                roots.insert(
                    SafeRoot::Desktop,
                    PathBuf::from("/Library/Application Support/vaelget/desktop"),
                );
                roots.insert(SafeRoot::Menu, PathBuf::from("/Applications"));
                roots.insert(
                    SafeRoot::Mime,
                    PathBuf::from("/Library/Application Support/vaelget/mime"),
                );
                roots.insert(
                    SafeRoot::Completions,
                    PathBuf::from("/Library/Application Support/vaelget/completions"),
                );
                roots.insert(SafeRoot::Man, PathBuf::from("/usr/local/share/man"));
                roots.insert(
                    SafeRoot::Env,
                    PathBuf::from("/Library/Application Support/vaelget/env.d"),
                );
                roots.insert(
                    SafeRoot::Tmp,
                    pkg.join_relative(&std::env::temp_dir().join("vaelget-global")),
                );
                roots.insert(SafeRoot::Services, PathBuf::from("/Library/LaunchDaemons"));
                roots.insert(
                    SafeRoot::Registry,
                    PathBuf::from("/Library/Application Support/vaelget/registry"),
                );
            }
            (TargetOs::Windows, InstallScope::User) => {
                let local = windows_local_app_data(bases)?;
                let roaming = bases.app_data.as_deref().unwrap_or(&local);
                let desktop = bases
                    .user_profile
                    .as_ref()
                    .map(|u| u.join("Desktop"))
                    .unwrap_or_else(|| local.join("Vaelget/desktop"));
                let bin = abs_path_opt(&bases.xdg_bin_home)
                    .unwrap_or_else(|| local.join("Programs").join("bin"));
                roots.insert(SafeRoot::Bin, bin);
                roots.insert(
                    SafeRoot::App,
                    pkg.join_relative(&local.join("Vaelget/apps")),
                );
                roots.insert(SafeRoot::Data, pkg.join_relative(&local));
                roots.insert(SafeRoot::Config, pkg.join_relative(roaming));
                roots.insert(
                    SafeRoot::Cache,
                    pkg.join_relative(&local.join("Vaelget/cache")),
                );
                roots.insert(SafeRoot::Fonts, local.join("Microsoft/Windows/Fonts"));
                roots.insert(SafeRoot::Icons, local.join("Vaelget/icons"));
                roots.insert(SafeRoot::Desktop, desktop);
                roots.insert(
                    SafeRoot::Menu,
                    roaming.join("Microsoft/Windows/Start Menu/Programs"),
                );
                roots.insert(SafeRoot::Mime, local.join("Vaelget/mime"));
                roots.insert(SafeRoot::Completions, local.join("Vaelget/completions"));
                roots.insert(SafeRoot::Man, local.join("Vaelget/man"));
                roots.insert(SafeRoot::Env, local.join("Vaelget/env.d"));
                roots.insert(
                    SafeRoot::Tmp,
                    pkg.join_relative(&std::env::temp_dir().join("vaelget")),
                );
                roots.insert(
                    SafeRoot::Services,
                    pkg.join_relative(&local.join("Vaelget/services")),
                );
                roots.insert(SafeRoot::Registry, local.join("Vaelget/registry"));
            }
            (TargetOs::Windows, InstallScope::Global) => {
                let prog = required_base(bases.program_data.as_deref())?;
                roots.insert(SafeRoot::Bin, prog.join("Vaelget/bin"));
                roots.insert(SafeRoot::App, pkg.join_relative(&prog.join("Vaelget/apps")));
                roots.insert(SafeRoot::Data, pkg.join_relative(prog));
                roots.insert(
                    SafeRoot::Config,
                    pkg.join_relative(&prog.join("Vaelget/config")),
                );
                roots.insert(
                    SafeRoot::Cache,
                    pkg.join_relative(&prog.join("Vaelget/cache")),
                );
                roots.insert(SafeRoot::Fonts, prog.join("Vaelget/fonts"));
                roots.insert(SafeRoot::Icons, prog.join("Vaelget/icons"));
                roots.insert(SafeRoot::Desktop, prog.join("Vaelget/desktop"));
                roots.insert(
                    SafeRoot::Menu,
                    prog.join("Microsoft/Windows/Start Menu/Programs"),
                );
                roots.insert(SafeRoot::Mime, prog.join("Vaelget/mime"));
                roots.insert(SafeRoot::Completions, prog.join("Vaelget/completions"));
                roots.insert(SafeRoot::Man, prog.join("Vaelget/man"));
                roots.insert(SafeRoot::Env, prog.join("Vaelget/env.d"));
                roots.insert(
                    SafeRoot::Tmp,
                    pkg.join_relative(&std::env::temp_dir().join("vaelget-global")),
                );
                roots.insert(
                    SafeRoot::Services,
                    pkg.join_relative(&prog.join("Vaelget/services")),
                );
                roots.insert(SafeRoot::Registry, prog.join("Vaelget/registry"));
            }
        }

        Ok(Self {
            roots,
            install_dir: None,
        })
    }

    /// Returns the resolved directory for `root`.
    pub fn get(&self, root: SafeRoot) -> &Path {
        &self.roots[&root]
    }

    /// Returns true when these roots describe a version-isolated installation.
    #[must_use]
    pub fn is_versioned(&self) -> bool {
        self.install_dir.is_some()
    }

    /// Returns the versioned installation root (`<installs>/<scope>/<name>/<version>`) when resolved
    /// for a versioned install, or falls back to `SafeRoot::App` for unversioned roots.
    pub fn install_dir(&self) -> &Path {
        self.install_dir
            .as_deref()
            .unwrap_or_else(|| self.get(SafeRoot::App))
    }

    /// Returns a cloned [`PlatformRoots`] with a specific `root` overridden (e.g., ephemeral `SafeRoot::Tmp`).
    pub fn with_override(&self, root: SafeRoot, path: PathBuf) -> Self {
        let mut next = self.clone();
        next.roots.insert(root, path);
        next
    }

    /// Returns the base directory holding side-by-side versioned installations (`<base>/installs`).
    pub fn installs_root(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        Self::installs_root_with_project(scope, os, bases, sandbox_root, None)
    }

    /// Resolves side-by-side install storage, optionally rooted in a project.
    pub fn installs_root_with_project(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        if scope == InstallScope::Project {
            if let Some(root) = project_root {
                super::validate_root(root, "project")?;
            }
            return Ok(Self::vael_data_home(os, bases, sandbox_root)?
                .join("installs")
                .join("vpkg"));
        }
        if let Some(root) = sandbox_root {
            if root.as_os_str().is_empty() || root.to_string_lossy().chars().any(char::is_control) {
                return Err(invalid("invalid sandbox root path"));
            }
            return Ok(if scope == InstallScope::Global {
                root.join("global").join("installs")
            } else {
                root.join("vael").join("installs").join("vpkg")
            });
        }
        match (os, scope) {
            (_, InstallScope::Project) => unreachable!("handled above"),
            (TargetOs::Linux | TargetOs::Any, InstallScope::User) => {
                Ok(Self::vael_data_home(os, bases, sandbox_root)?
                    .join("installs")
                    .join("vpkg"))
            }
            (TargetOs::Linux | TargetOs::Any, InstallScope::Global) => {
                Ok(PathBuf::from("/opt/vaelget/installs"))
            }
            (TargetOs::Macos, InstallScope::User) => {
                Ok(Self::vael_data_home(os, bases, sandbox_root)?
                    .join("installs")
                    .join("vpkg"))
            }
            (TargetOs::Macos, InstallScope::Global) => Ok(PathBuf::from(
                "/Library/Application Support/vaelget/installs",
            )),
            (TargetOs::Windows, InstallScope::User) => {
                Ok(Self::vael_data_home(os, bases, sandbox_root)?
                    .join("installs")
                    .join("vpkg"))
            }
            (TargetOs::Windows, InstallScope::Global) => {
                let prog = required_base(bases.program_data.as_deref())?;
                Ok(prog.join("Vaelget").join("installs"))
            }
        }
    }

    /// Resolves the shared Vael data home, or its isolated sandbox equivalent.
    ///
    /// Outside a sandbox, precedence is `VAEL_DATA_HOME`, then
    /// `XDG_DATA_HOME/vael`, then `~/.local/share/vael`. On Windows the final
    /// fallback is `%USERPROFILE%\.local\share\vael`, or `%LOCALAPPDATA%\vael`
    /// when no profile directory is available.
    pub fn vael_data_home(
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        if let Some(root) = sandbox_root {
            super::validate_root(root, "sandbox")?;
            return Ok(root.join("vael"));
        }
        if let Some(path) = abs_path_opt(&bases.vael_data_home) {
            return Ok(path);
        }
        if let Some(path) = abs_path_opt(&bases.xdg_data_home) {
            return Ok(path.join("vael"));
        }
        match os {
            TargetOs::Linux | TargetOs::Any | TargetOs::Macos => {
                Ok(required_base(bases.home.as_deref())?.join(".local/share/vael"))
            }
            TargetOs::Windows => {
                if let Some(home) = bases
                    .user_profile
                    .as_deref()
                    .or(bases.home.as_deref())
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    Ok(home.join(".local/share/vael"))
                } else if let Some(local) = bases
                    .local_app_data
                    .as_deref()
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    Ok(local.join("vael"))
                } else {
                    Err(invalid(
                        "bin root requires a platform base or explicit override",
                    ))
                }
            }
        }
    }

    /// Resolves the managed shim directory for an install scope.
    pub fn shims_dir_with_project(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        if scope == InstallScope::Project {
            if let Some(root) = project_root {
                super::validate_root(root, "project")?;
            }
            return Ok(Self::vael_data_home(os, bases, sandbox_root)?.join("shims"));
        }
        Ok(Self::resolve(
            scope,
            os,
            bases,
            &PackageId::new("neotales/vaelget")?,
            sandbox_root,
        )?
        .get(SafeRoot::Bin)
        .to_path_buf())
    }

    /// Resolves an isolated version directory, optionally identifying project ownership.
    pub fn version_dir_with_project(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        package_id: &PackageId,
        version: &str,
        sandbox_root: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        if let Some(root) = project_root {
            super::validate_root(root, "project")?;
        }
        let installs_root =
            Self::installs_root_with_project(scope, os, bases, sandbox_root, project_root)?;
        Ok(package_id
            .join_relative(&installs_root)
            .join(validate_filename(version)?))
    }

    /// Resolves roots for a version-isolated installation.
    pub fn resolve_versioned_with_project(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        package_id: &PackageId,
        version: &str,
        sandbox_root: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Outcome<Self> {
        let mut roots =
            Self::resolve_with_project(scope, os, bases, package_id, sandbox_root, project_root)?;
        let dir = Self::version_dir_with_project(
            scope,
            os,
            bases,
            package_id,
            version,
            sandbox_root,
            project_root,
        )?;
        for (root, child) in [
            (SafeRoot::Bin, "bin"),
            (SafeRoot::App, "app"),
            (SafeRoot::Data, "data"),
            (SafeRoot::Config, "config"),
            (SafeRoot::Cache, "cache"),
            (SafeRoot::Env, "env"),
        ] {
            roots.roots.insert(root, dir.join(child));
        }
        if scope == InstallScope::Project {
            for (root, child) in [
                (SafeRoot::Fonts, "fonts"),
                (SafeRoot::Icons, "icons"),
                (SafeRoot::Completions, "completions"),
                (SafeRoot::Man, "man"),
            ] {
                roots.roots.insert(root, dir.join(child));
            }
        }
        roots.install_dir = Some(dir);
        Ok(roots)
    }

    /// Returns the isolated side-by-side directory for `(package_id, version)` (`<installs>/<scope>/<name>/<version>`).
    pub fn version_dir(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        package_id: &PackageId,
        version: &str,
        sandbox_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        Self::version_dir_with_project(scope, os, bases, package_id, version, sandbox_root, None)
    }

    /// Resolves version-isolated roots so multiple versions of `package_id` can be installed
    /// side-by-side (`mise` / `vaelhearth` layout) while sharing global/user shim `SafeRoot::Bin`
    /// only upon activation.
    pub fn resolve_versioned(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        package_id: &PackageId,
        version: &str,
        sandbox_root: Option<&Path>,
    ) -> Outcome<Self> {
        Self::resolve_versioned_with_project(
            scope,
            os,
            bases,
            package_id,
            version,
            sandbox_root,
            None,
        )
    }

    /// Resolves the XDG / platform-appropriate path for Vaelget's own `config.toml`.
    pub fn vaelget_config_path(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        Self::vaelget_config_path_with_project(scope, os, bases, sandbox_root, None)
    }

    /// Resolves Vaelget config, optionally rooted in a project.
    pub fn vaelget_config_path_with_project(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        if scope == InstallScope::Project {
            let base = if let Some(root) = sandbox_root {
                root.join("project")
            } else {
                project_root
                    .ok_or_else(|| {
                        invalid("project scope requires a project root or sandbox root")
                    })?
                    .join(".vael/vget")
            };
            return Ok(base.join("config.toml"));
        }
        if let Some(root) = sandbox_root {
            return Ok(root.join(scope.as_str()).join("config.toml"));
        }
        match (os, scope) {
            (_, InstallScope::Project) => unreachable!("handled above"),
            (TargetOs::Linux | TargetOs::Any, InstallScope::User) => {
                Ok(bases.xdg_paths()?.config_home.join("vaelget/config.toml"))
            }
            (TargetOs::Linux | TargetOs::Any, InstallScope::Global) => {
                Ok(PathBuf::from("/etc/vaelget/config.toml"))
            }
            (TargetOs::Macos, InstallScope::User) => {
                let home = required_base(bases.home.as_deref())?;
                Ok(home.join("Library/Application Support/vaelget/config.toml"))
            }
            (TargetOs::Macos, InstallScope::Global) => Ok(PathBuf::from(
                "/Library/Application Support/vaelget/config.toml",
            )),
            (TargetOs::Windows, InstallScope::User) => {
                let base = bases
                    .app_data
                    .as_deref()
                    .or(bases.local_app_data.as_deref());
                Ok(required_base(base)?.join("Vaelget/config.toml"))
            }
            (TargetOs::Windows, InstallScope::Global) => {
                Ok(required_base(bases.program_data.as_deref())?.join("Vaelget/config.toml"))
            }
        }
    }

    /// Resolves the XDG / platform-appropriate SQLite state database path.
    ///
    /// On Linux user scope, prefers `$XDG_STATE_HOME/vaelget/state.sqlite` unless
    /// a pre-existing legacy `$XDG_DATA_HOME/vaelget/user/state.sqlite` exists and
    /// `XDG_STATE_HOME` was not explicitly set.
    pub fn vaelget_state_db_path(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        Self::vaelget_state_db_path_with_project(scope, os, bases, sandbox_root, None)
    }

    /// Resolves Vaelget state, optionally rooted in a project.
    ///
    /// Project state uses [`super::project_storage_key`] beneath the resolved
    /// Vael data home; that key is canonical for existing roots and lexically
    /// normalized for missing roots.
    pub fn vaelget_state_db_path_with_project(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        sandbox_root: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        if scope == InstallScope::Project {
            if let Some(p) = project_root {
                super::validate_root(p, "project")?;
                return Ok(Self::vael_data_home(os, bases, sandbox_root)?
                    .join("projects")
                    .join(super::project_storage_key(p)?)
                    .join("state.sqlite"));
            }
            if let Some(root) = sandbox_root {
                super::validate_root(root, "sandbox")?;
                return Ok(root.join("vael/projects/default/state.sqlite"));
            }
            return Err(invalid(
                "project scope requires a project root or sandbox root",
            ));
        }
        if let Some(root) = sandbox_root {
            return Ok(root.join(scope.as_str()).join("state.sqlite"));
        }
        match (os, scope) {
            (_, InstallScope::Project) => unreachable!("handled above"),
            (TargetOs::Linux | TargetOs::Any, InstallScope::Global) => {
                Ok(PathBuf::from("/var/lib/vaelget/state.sqlite"))
            }
            (TargetOs::Macos, InstallScope::Global) => Ok(PathBuf::from(
                "/Library/Application Support/vaelget/state.sqlite",
            )),
            (TargetOs::Windows, InstallScope::Global) => {
                Ok(required_base(bases.program_data.as_deref())?.join("Vaelget/state.sqlite"))
            }
            (TargetOs::Windows, InstallScope::User) => {
                Ok(required_base(bases.local_app_data.as_deref())?
                    .join("Vaelget/user/state.sqlite"))
            }
            (_, InstallScope::User) => {
                let xdg = bases.xdg_paths()?;
                let legacy = xdg.data_home.join("vaelget/user/state.sqlite");
                if bases.xdg_state_home.is_none() && legacy.is_file() {
                    Ok(legacy)
                } else {
                    Ok(xdg.state_home.join("vaelget/state.sqlite"))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vaelenv_filenames_mirror_shared_portable_v1_table() {
        let shared_basenames: Vec<&str> = EntryNames::PORTABLE_V1
            .entries()
            .iter()
            .map(vaelenv::EntrySpec::basename)
            .collect();
        assert_eq!(shared_basenames, VAELENV_FILENAMES);
        assert_eq!(EntryNames::PORTABLE_V1.len(), 10);
    }

    #[test]
    fn is_vaelenv_filename_matches_by_exact_basename_only() {
        for name in VAELENV_FILENAMES {
            assert!(
                is_vaelenv_filename(Path::new("/project").join(name).as_path()),
                "{name} must classify"
            );
            assert!(
                is_vaelenv_filename(Path::new(name)),
                "bare {name} must classify by basename"
            );
        }
        for non_match in [
            "other.toml",
            "vaelenv.json",
            "vaelenv.ts.bak",
            ".vaelenv",
            "xvaelenv.ts",
            "vaelenv.mts",
        ] {
            assert!(
                !is_vaelenv_filename(Path::new("/project").join(non_match).as_path()),
                "{non_match} must not classify"
            );
        }
    }

    /// Lexical relative path from `base` to `target` (both absolute),
    /// using `..` components for the non-common tail. Lets the relative
    /// discovery tests run against a temporary tree without mutating
    /// the process working directory.
    fn relative_from(base: &Path, target: &Path) -> PathBuf {
        use std::path::Component;

        let base_components: Vec<Component<'_>> = base.components().collect();
        let target_components: Vec<Component<'_>> = target.components().collect();
        let common = base_components
            .iter()
            .zip(&target_components)
            .take_while(|(left, right)| left == right)
            .count();
        let mut relative = PathBuf::new();
        for _ in common..base_components.len() {
            relative.push("..");
        }
        for component in &target_components[common..] {
            relative.push(component.as_os_str());
        }
        if relative.as_os_str().is_empty() {
            relative.push(".");
        }
        relative
    }

    #[test]
    fn discover_vaelenv_file_relative_hit_from_nested_start() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let subdir = project.join("subdir");
        std::fs::create_dir_all(&subdir).unwrap();
        std::fs::write(project.join("vaelenv.toml"), "").unwrap();

        // Legacy contract: a relative start finds the parent's file and
        // returns it as a relative path, exactly as joined.
        let cwd = std::env::current_dir().unwrap();
        let rel_subdir = relative_from(&cwd, &std::fs::canonicalize(&subdir).unwrap());
        let expected = rel_subdir.parent().unwrap().join("vaelenv.toml");
        assert_eq!(discover_vaelenv_file(&rel_subdir), Some(expected));
    }

    #[test]
    fn discover_vaelenv_file_relative_hit_in_start_dir_uses_table_order() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("vaelenv.yml"), "").unwrap();
        std::fs::write(project.join(".vaelenv.vts"), "").unwrap();

        let cwd = std::env::current_dir().unwrap();
        let rel_project = relative_from(&cwd, &std::fs::canonicalize(&project).unwrap());
        assert_eq!(
            discover_vaelenv_file(&rel_project),
            Some(rel_project.join(".vaelenv.vts"))
        );
    }

    #[test]
    fn discover_vaelenv_file_relative_miss_returns_none() {
        let temp = tempfile::tempdir().unwrap();
        let empty = temp.path().join("empty");
        let subdir = empty.join("subdir");
        std::fs::create_dir_all(&subdir).unwrap();

        let cwd = std::env::current_dir().unwrap();
        let rel_subdir = relative_from(&cwd, &std::fs::canonicalize(&subdir).unwrap());
        assert_eq!(discover_vaelenv_file(&rel_subdir), None);
        // A wholly missing relative start is also a miss, not an error.
        assert_eq!(
            discover_vaelenv_file(Path::new("definitely-missing/subdir")),
            None
        );
    }
}
