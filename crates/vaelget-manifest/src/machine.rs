//! Desired machine state profiles.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, InstallScope, Outcome, PackageId, ProviderId, TargetArch, TargetOs, TargetTriple,
    validate_relative_path,
};

use crate::ManifestFormat;

fn schema_version() -> u32 {
    1
}
fn user_scope() -> InstallScope {
    InstallScope::User
}

/// A desired machine configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineProfile {
    /// Profile schema version.
    #[serde(default = "schema_version")]
    pub schema_version: u32,
    /// Machine identity.
    pub machine: MachineMetadata,
    /// Default installation settings.
    #[serde(default)]
    pub defaults: MachineDefaults,
    /// Configured registries.
    #[serde(default)]
    pub registries: Vec<MachineRegistryEntry>,
    /// Desired package steps.
    #[serde(default)]
    pub packages: Vec<DesiredPackageSpec>,
}

/// Machine identity and display metadata.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineMetadata {
    /// Canonical profile identifier.
    pub id: PackageId,
    /// Display name; defaults to the identifier during parsing.
    #[serde(default)]
    pub name: String,
    /// Optional profile version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Defaults applied to package steps.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineDefaults {
    /// Default install scope.
    #[serde(default = "user_scope")]
    pub scope: InstallScope,
    /// Checkpoint policy.
    #[serde(default)]
    pub reboot_policy: RebootPolicy,
    /// Whether major upgrades are allowed.
    #[serde(default)]
    pub allow_major_upgrades: bool,
}
impl Default for MachineDefaults {
    fn default() -> Self {
        Self {
            scope: InstallScope::User,
            reboot_policy: RebootPolicy::Defer,
            allow_major_upgrades: false,
        }
    }
}

/// Named package registry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineRegistryEntry {
    /// Registry name.
    pub name: String,
    /// Registry location.
    pub location: String,
}

/// Source for a desired package.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum DesiredPackageSource {
    /// Native package, registry or local path.
    Vpkg {
        /// Package identifier, defaulting to the step identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        package: Option<PackageId>,
        /// Local relative package or manifest path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Registry name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registry: Option<String>,
    },
    /// OS package manager package.
    Ospm {
        /// Provider identifier.
        provider: ProviderId,
        /// Provider-native package name.
        package: String,
    },
}
impl Default for DesiredPackageSource {
    fn default() -> Self {
        Self::Vpkg {
            package: None,
            path: None,
            registry: None,
        }
    }
}

/// An ordered desired package step.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredPackageSpec {
    /// Unique step identifier.
    pub id: PackageId,
    /// Package source.
    #[serde(default)]
    pub source: DesiredPackageSource,
    /// Scope override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<InstallScope>,
    /// Native version requirement or OS package exact version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Desired presence.
    #[serde(default)]
    pub ensure: EnsureState,
    /// Operating system selectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Vec<TargetOs>>,
    /// Architecture selectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Vec<TargetArch>>,
    /// Prerequisite step identifiers.
    #[serde(default)]
    pub depends_on: Vec<PackageId>,
    /// Reboot behavior.
    #[serde(default)]
    pub reboot: RebootBehavior,
    /// Optional reboot explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reboot_reason: Option<String>,
    /// Explicitly accepted demands.
    #[serde(default)]
    pub accept_demands: Vec<String>,
    /// Permit side-by-side installations.
    #[serde(default)]
    pub side_by_side: bool,
}

/// Desired package presence.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnsureState {
    /// Ensure installed.
    #[default]
    Present,
    /// Ensure removed.
    Absent,
    /// Ensure latest matching version.
    Latest,
}

/// Policy for reboot checkpoints.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RebootPolicy {
    /// Defer the reboot.
    #[default]
    Defer,
    /// Ask the user.
    Prompt,
    /// Reboot automatically.
    Auto,
    /// Never reboot automatically.
    Never,
}
impl fmt::Display for RebootPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Defer => "defer",
            Self::Prompt => "prompt",
            Self::Auto => "auto",
            Self::Never => "never",
        })
    }
}
impl FromStr for RebootPolicy {
    type Err = CoreError;
    fn from_str(s: &str) -> Outcome<Self> {
        match s {
            "defer" => Ok(Self::Defer),
            "prompt" => Ok(Self::Prompt),
            "auto" => Ok(Self::Auto),
            "never" => Ok(Self::Never),
            _ => Err(CoreError::Manifest(format!("invalid reboot policy: {s}"))),
        }
    }
}

/// Reboot requested by a step.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebootBehavior {
    /// No explicit reboot request.
    #[default]
    None,
    /// Reboot when the OS reports it necessary.
    IfRequired,
    /// Always require a reboot.
    Required,
}

impl MachineProfile {
    /// Parse and validate a profile.
    pub fn parse(raw: &str, format: ManifestFormat) -> Outcome<Self> {
        if raw.len() > 1024 * 1024 {
            return Err(CoreError::Manifest("machine profile exceeds 1 MiB".into()));
        }
        let mut profile: Self = match format {
            ManifestFormat::Toml => toml::from_str(raw)
                .map_err(|e| CoreError::Manifest(format!("invalid TOML machine profile: {e}")))?,
            ManifestFormat::Yaml => serde_yaml_ng::from_str(raw)
                .map_err(|e| CoreError::Manifest(format!("invalid YAML machine profile: {e}")))?,
            ManifestFormat::Json => serde_json::from_str(raw)
                .map_err(|e| CoreError::Manifest(format!("invalid JSON machine profile: {e}")))?,
        };
        if profile.machine.name.trim().is_empty() {
            profile.machine.name = profile.machine.id.to_string();
        }
        profile.validate()?;
        Ok(profile)
    }
    /// Serialize as TOML.
    pub fn to_toml_string(&self) -> Outcome<String> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|e| CoreError::Manifest(format!("cannot serialize machine profile: {e}")))
    }
    /// Serialize as YAML.
    pub fn to_yaml_string(&self) -> Outcome<String> {
        self.validate()?;
        serde_yaml_ng::to_string(self)
            .map_err(|e| CoreError::Manifest(format!("cannot serialize machine profile: {e}")))
    }
    /// Serialize as JSON.
    pub fn to_json_string(&self) -> Outcome<String> {
        self.validate()?;
        serde_json::to_string_pretty(self)
            .map_err(|e| CoreError::Manifest(format!("cannot serialize machine profile: {e}")))
    }
    /// Validate all steps and their dependency graph.
    pub fn validate(&self) -> Outcome<()> {
        if self.schema_version != 1 {
            return Err(CoreError::Manifest(format!(
                "unsupported machine schema_version {}",
                self.schema_version
            )));
        }
        let mut indexes = BTreeMap::new();
        for (i, p) in self.packages.iter().enumerate() {
            if indexes.insert(&p.id, i).is_some() {
                return Err(CoreError::Manifest(format!(
                    "duplicate package id {}",
                    p.id
                )));
            }
            if let DesiredPackageSource::Vpkg { path, .. } = &p.source {
                if let Some(path) = path {
                    validate_relative_path(path)?;
                }
                if let Some(version) = &p.version {
                    semver::VersionReq::parse(version).map_err(|e| {
                        CoreError::Manifest(format!(
                            "invalid version requirement for {}: {e}",
                            p.id
                        ))
                    })?;
                }
            }
        }
        for p in &self.packages {
            for dep in &p.depends_on {
                if !indexes.contains_key(dep) {
                    return Err(CoreError::Manifest(format!(
                        "unknown depends_on {dep} for {}",
                        p.id
                    )));
                }
            }
        }
        let mut states = vec![0u8; self.packages.len()];
        let mut stack = Vec::new();
        for i in 0..self.packages.len() {
            self.visit(i, &indexes, &mut states, &mut stack)?;
        }
        Ok(())
    }
    fn visit(
        &self,
        i: usize,
        indexes: &BTreeMap<&PackageId, usize>,
        states: &mut [u8],
        stack: &mut Vec<usize>,
    ) -> Outcome<()> {
        if states[i] == 2 {
            return Ok(());
        }
        if states[i] == 1 {
            let start = stack
                .iter()
                .position(|&x| x == i)
                .expect("visiting node in stack");
            let path = stack[start..]
                .iter()
                .chain(std::iter::once(&i))
                .map(|&n| self.packages[n].id.to_string())
                .collect::<Vec<_>>()
                .join(" -> ");
            return Err(CoreError::Manifest(format!("depends_on cycle: {path}")));
        }
        states[i] = 1;
        stack.push(i);
        for dep in &self.packages[i].depends_on {
            self.visit(indexes[dep], indexes, states, stack)?;
        }
        stack.pop();
        states[i] = 2;
        Ok(())
    }
    /// Stable topological order, filtering entries not matching the target.
    pub fn ordered_packages_for_target(
        &self,
        target: &TargetTriple,
    ) -> Outcome<Vec<&DesiredPackageSpec>> {
        self.validate()?;
        let mut done = BTreeSet::new();
        let mut result = Vec::new();
        while done.len() < self.packages.len() {
            let p = self
                .packages
                .iter()
                .find(|p| !done.contains(&p.id) && p.depends_on.iter().all(|d| done.contains(d)))
                .expect("validated acyclic graph");
            done.insert(p.id.clone());
            if p.os
                .as_ref()
                .is_none_or(|os| os.iter().any(|x| x.matches(target.os)))
                && p.arch
                    .as_ref()
                    .is_none_or(|arch| arch.iter().any(|x| x.matches(target.arch)))
            {
                result.push(p);
            }
        }
        Ok(result)
    }
}
