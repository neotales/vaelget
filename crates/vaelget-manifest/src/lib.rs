//! Cross-platform package manifests, `[demands]` capability gates, metapackage
//! resolution, external software sources, and unified installer action IR.
#![forbid(unsafe_code)]

pub mod action;
pub mod compiler;
pub mod demands;
pub mod machine;
pub mod resolve;
pub mod schema;
pub mod script_modules;

pub use action::{
    CompletionShell, InstallAction, InstallPlan, PermissionPreset, RegistryHive, RegistryValueData,
    ServiceSpec, ServiceTrigger, WindowsAclAccess, WindowsAclGrant, WindowsAclPrincipal,
    WindowsAclSpec, folder_covers, registry_prefix_matches, validate_action,
    validate_action_with_demands,
};
pub use compiler::{
    compile_declarative_actions, compile_declarative_actions_for_target, matches_target,
};
pub use demands::{
    DemandCategory, DemandItem, DemandRisk, DemandsDiff, DemandsReport, EscalatedDemand,
    diff_demands,
};
pub use machine::{
    DesiredPackageSource, DesiredPackageSpec, EnsureState, MAX_MACHINE_PROFILE_BYTES,
    MAX_VALUE_DEPTH, MAX_VALUE_NODES, MachineDefaults, MachineMetadata, MachineParseOptions,
    MachineProfile, MachineRegistryEntry, OspmScopeSupport, RebootBehavior, RebootPolicy,
    SCOPES_GLOBAL_ONLY, SCOPES_PROJECT_USER_GLOBAL, SCOPES_USER_GLOBAL, SCOPES_USER_ONLY,
    ospm_provider_scopes,
};
pub use resolve::{MetaTargetPreference, parse_provider_preference};
pub use schema::{
    ArchiveFormat, BinEntry, BinSpec, CompletionSpec, ConfigFileSpec, DependencySpec,
    DesktopEntrySpec, DirCopySpec, DirSpec, EnvVarSpec, ExternalSource, ExtractArchiveSpec,
    FileCopySpec, FileExtensionSpec, FolderDemand, FontSpec, GithubReleaseRef, IconSpec,
    InstallSpec, KillProcessSpec, ManPageSpec, ManifestDemands, ManifestFormat, MenuEntrySpec,
    MetaTarget, OspmTarget, PackageKind, PackageMetadata, PathEntrySpec, PermissionSpec,
    VaelManifest, WinRegistrySpec,
};
pub use script_modules::{
    PRIVILEGED_VAEL_MODULES, PURE_VAEL_MODULES, is_privileged_script_module,
    privileged_script_modules, validate_script_module,
};
pub use vaelget_core::{EnvPathRoot, EnvVarOp};
