//! Pure cross-platform root resolution, independent of process environment mutations.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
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
    };
    let selected = if let Some(path) = overrides.explicit.or(overrides.environment).or(configured) {
        path.to_owned()
    } else {
        match (scope, platform) {
            (InstallScope::User, BinRootPlatform::Unix { home }) => {
                required_base(home)?.join(".local/bin")
            }
            (InstallScope::Global, BinRootPlatform::Unix { .. }) => PathBuf::from("/usr/local/bin"),
            (InstallScope::User, BinRootPlatform::Windows { local_app_data, .. }) => {
                required_base(local_app_data)?.join("Vaelget/bin")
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

fn required_base(base: Option<&Path>) -> Outcome<&Path> {
    base.filter(|base| !base.as_os_str().is_empty())
        .ok_or_else(|| invalid("bin root requires a platform base or explicit override"))
}

/// Injected OS environment directories used to compute safe installation roots.
#[derive(Clone, Debug, Default)]
pub struct PlatformEnvBases {
    /// `HOME` (Unix / macOS).
    pub home: Option<PathBuf>,
    /// `XDG_DATA_HOME` (Linux).
    pub xdg_data_home: Option<PathBuf>,
    /// `XDG_CONFIG_HOME` (Linux).
    pub xdg_config_home: Option<PathBuf>,
    /// `XDG_CACHE_HOME` (Linux).
    pub xdg_cache_home: Option<PathBuf>,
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

impl PlatformEnvBases {
    /// Captures platform base directories from the current process environment.
    pub fn from_env() -> Self {
        Self {
            home: std::env::var_os("HOME").map(PathBuf::from),
            xdg_data_home: std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
            xdg_config_home: std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
            xdg_cache_home: std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from),
            local_app_data: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
            app_data: std::env::var_os("APPDATA").map(PathBuf::from),
            program_data: std::env::var_os("PROGRAMDATA").map(PathBuf::from),
            user_profile: std::env::var_os("USERPROFILE").map(PathBuf::from),
            windir: std::env::var_os("WINDIR")
                .or_else(|| std::env::var_os("SYSTEMROOT"))
                .map(PathBuf::from),
        }
    }
}

/// Resolved concrete paths for every [`SafeRoot`] category.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformRoots {
    roots: BTreeMap<SafeRoot, PathBuf>,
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
        let pkg = package_id.as_str();
        let mut roots = BTreeMap::new();

        if let Some(root) = sandbox_root {
            if root.as_os_str().is_empty() || root.to_string_lossy().chars().any(char::is_control) {
                return Err(invalid("invalid sandbox root path"));
            }
            let scope_dir = root.join(scope.as_str());
            roots.insert(SafeRoot::Bin, scope_dir.join("bin"));
            roots.insert(SafeRoot::App, scope_dir.join("apps").join(pkg));
            roots.insert(SafeRoot::Data, scope_dir.join("data").join(pkg));
            roots.insert(SafeRoot::Config, scope_dir.join("config").join(pkg));
            roots.insert(SafeRoot::Cache, scope_dir.join("cache").join(pkg));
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
            return Ok(Self { roots });
        }

        match (os, scope) {
            (TargetOs::Linux | TargetOs::Any, InstallScope::User) => {
                let home = required_base(bases.home.as_deref())?;
                let data_home = bases
                    .xdg_data_home
                    .clone()
                    .unwrap_or_else(|| home.join(".local/share"));
                let config_home = bases
                    .xdg_config_home
                    .clone()
                    .unwrap_or_else(|| home.join(".config"));
                let cache_home = bases
                    .xdg_cache_home
                    .clone()
                    .unwrap_or_else(|| home.join(".cache"));
                roots.insert(SafeRoot::Bin, home.join(".local/bin"));
                roots.insert(SafeRoot::App, data_home.join("vaelget/apps").join(pkg));
                roots.insert(SafeRoot::Data, data_home.join(pkg));
                roots.insert(SafeRoot::Config, config_home.join(pkg));
                roots.insert(SafeRoot::Cache, cache_home.join(pkg));
                roots.insert(SafeRoot::Fonts, data_home.join("fonts"));
                roots.insert(SafeRoot::Icons, data_home.join("icons"));
                roots.insert(SafeRoot::Desktop, home.join("Desktop"));
                roots.insert(SafeRoot::Menu, data_home.join("applications"));
                roots.insert(SafeRoot::Mime, data_home.join("mime/packages"));
                roots.insert(SafeRoot::Completions, data_home.join("vaelget/completions"));
                roots.insert(SafeRoot::Man, data_home.join("man"));
                roots.insert(SafeRoot::Env, config_home.join("vaelget/env.d"));
                roots.insert(
                    SafeRoot::Tmp,
                    std::env::temp_dir().join("vaelget").join(pkg),
                );
                roots.insert(SafeRoot::Services, config_home.join("systemd/user"));
                roots.insert(SafeRoot::Registry, data_home.join("vaelget/registry"));
            }
            (TargetOs::Linux | TargetOs::Any, InstallScope::Global) => {
                roots.insert(SafeRoot::Bin, PathBuf::from("/usr/local/bin"));
                roots.insert(SafeRoot::App, PathBuf::from("/opt/vaelget").join(pkg));
                roots.insert(SafeRoot::Data, PathBuf::from("/usr/local/share").join(pkg));
                roots.insert(SafeRoot::Config, PathBuf::from("/etc/vaelget").join(pkg));
                roots.insert(
                    SafeRoot::Cache,
                    PathBuf::from("/var/cache/vaelget").join(pkg),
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
                    std::env::temp_dir().join("vaelget-global").join(pkg),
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
                roots.insert(SafeRoot::Bin, home.join(".local/bin"));
                roots.insert(SafeRoot::App, app_support.join("vaelget/apps").join(pkg));
                roots.insert(SafeRoot::Data, app_support.join(pkg));
                roots.insert(SafeRoot::Config, home.join("Library/Preferences").join(pkg));
                roots.insert(SafeRoot::Cache, home.join("Library/Caches").join(pkg));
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
                    std::env::temp_dir().join("vaelget").join(pkg),
                );
                roots.insert(SafeRoot::Services, home.join("Library/LaunchAgents"));
                roots.insert(SafeRoot::Registry, app_support.join("vaelget/registry"));
            }
            (TargetOs::Macos, InstallScope::Global) => {
                roots.insert(SafeRoot::Bin, PathBuf::from("/usr/local/bin"));
                roots.insert(
                    SafeRoot::App,
                    PathBuf::from("/Library/Application Support/vaelget/apps").join(pkg),
                );
                roots.insert(
                    SafeRoot::Data,
                    PathBuf::from("/Library/Application Support").join(pkg),
                );
                roots.insert(
                    SafeRoot::Config,
                    PathBuf::from("/Library/Preferences").join(pkg),
                );
                roots.insert(SafeRoot::Cache, PathBuf::from("/Library/Caches").join(pkg));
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
                    std::env::temp_dir().join("vaelget-global").join(pkg),
                );
                roots.insert(SafeRoot::Services, PathBuf::from("/Library/LaunchDaemons"));
                roots.insert(
                    SafeRoot::Registry,
                    PathBuf::from("/Library/Application Support/vaelget/registry"),
                );
            }
            (TargetOs::Windows, InstallScope::User) => {
                let local = required_base(bases.local_app_data.as_deref())?;
                let roaming = bases.app_data.as_deref().unwrap_or(local);
                let desktop = bases
                    .user_profile
                    .as_ref()
                    .map(|u| u.join("Desktop"))
                    .unwrap_or_else(|| local.join("Vaelget/desktop"));
                roots.insert(SafeRoot::Bin, local.join("Vaelget/bin"));
                roots.insert(SafeRoot::App, local.join("Vaelget/apps").join(pkg));
                roots.insert(SafeRoot::Data, local.join(pkg));
                roots.insert(SafeRoot::Config, roaming.join(pkg));
                roots.insert(SafeRoot::Cache, local.join("Vaelget/cache").join(pkg));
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
                    std::env::temp_dir().join("vaelget").join(pkg),
                );
                roots.insert(SafeRoot::Services, local.join("Vaelget/services").join(pkg));
                roots.insert(SafeRoot::Registry, local.join("Vaelget/registry"));
            }
            (TargetOs::Windows, InstallScope::Global) => {
                let prog = required_base(bases.program_data.as_deref())?;
                roots.insert(SafeRoot::Bin, prog.join("Vaelget/bin"));
                roots.insert(SafeRoot::App, prog.join("Vaelget/apps").join(pkg));
                roots.insert(SafeRoot::Data, prog.join(pkg));
                roots.insert(SafeRoot::Config, prog.join("Vaelget/config").join(pkg));
                roots.insert(SafeRoot::Cache, prog.join("Vaelget/cache").join(pkg));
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
                    std::env::temp_dir().join("vaelget-global").join(pkg),
                );
                roots.insert(SafeRoot::Services, prog.join("Vaelget/services").join(pkg));
                roots.insert(SafeRoot::Registry, prog.join("Vaelget/registry"));
            }
        }

        Ok(Self { roots })
    }

    /// Returns the resolved directory for `root`.
    pub fn get(&self, root: SafeRoot) -> &Path {
        &self.roots[&root]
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
        if let Some(root) = sandbox_root {
            if root.as_os_str().is_empty() || root.to_string_lossy().chars().any(char::is_control) {
                return Err(invalid("invalid sandbox root path"));
            }
            return Ok(root.join(scope.as_str()).join("installs"));
        }
        match (os, scope) {
            (TargetOs::Linux | TargetOs::Any, InstallScope::User) => {
                let home = required_base(bases.home.as_deref())?;
                let data_home = bases
                    .xdg_data_home
                    .clone()
                    .unwrap_or_else(|| home.join(".local/share"));
                Ok(data_home.join("vaelget/installs"))
            }
            (TargetOs::Linux | TargetOs::Any, InstallScope::Global) => {
                Ok(PathBuf::from("/opt/vaelget/installs"))
            }
            (TargetOs::Macos, InstallScope::User) => {
                let home = required_base(bases.home.as_deref())?;
                Ok(home.join("Library/Application Support/vaelget/installs"))
            }
            (TargetOs::Macos, InstallScope::Global) => Ok(PathBuf::from(
                "/Library/Application Support/vaelget/installs",
            )),
            (TargetOs::Windows, InstallScope::User) => {
                let local = required_base(bases.local_app_data.as_deref())?;
                Ok(local.join("Vaelget/installs"))
            }
            (TargetOs::Windows, InstallScope::Global) => {
                let prog = required_base(bases.program_data.as_deref())?;
                Ok(prog.join("Vaelget/installs"))
            }
        }
    }

    /// Returns the isolated side-by-side directory for `(package_id, version)` (`<installs>/<id>/<version>`).
    pub fn version_dir(
        scope: InstallScope,
        os: TargetOs,
        bases: &PlatformEnvBases,
        package_id: &PackageId,
        version: &str,
        sandbox_root: Option<&Path>,
    ) -> Outcome<PathBuf> {
        let safe_ver = validate_filename(version)?;
        Ok(Self::installs_root(scope, os, bases, sandbox_root)?
            .join(package_id.as_str())
            .join(safe_ver))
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
        let mut base = Self::resolve(scope, os, bases, package_id, sandbox_root)?;
        let ver_dir = Self::version_dir(scope, os, bases, package_id, version, sandbox_root)?;
        base.roots.insert(SafeRoot::Bin, ver_dir.join("bin"));
        base.roots.insert(SafeRoot::App, ver_dir.join("app"));
        base.roots.insert(SafeRoot::Data, ver_dir.join("data"));
        base.roots.insert(SafeRoot::Config, ver_dir.join("config"));
        base.roots.insert(SafeRoot::Cache, ver_dir.join("cache"));
        Ok(base)
    }
}
