//! Cross-platform package manifests, `[demands]` capability gates, metapackage
//! resolution, external software sources, and unified installer action IR.
#![forbid(unsafe_code)]

pub mod action;
pub mod compiler;
pub mod resolve;
pub mod schema;

pub use action::{
    InstallAction, InstallPlan, PermissionPreset, RegistryHive, RegistryValueData, ServiceSpec,
    ServiceTrigger, WindowsAclAccess, WindowsAclGrant, WindowsAclPrincipal, WindowsAclSpec,
    folder_covers, registry_prefix_matches, validate_action, validate_action_with_demands,
};
pub use compiler::compile_declarative_actions;
pub use schema::{
    ArchiveFormat, BinSpec, ConfigFileSpec, DependencySpec, DesktopEntrySpec, DirCopySpec, DirSpec,
    ExternalSource, ExtractArchiveSpec, FileCopySpec, FileExtensionSpec, FolderDemand, FontSpec,
    GithubReleaseRef, IconSpec, InstallSpec, ManifestDemands, ManifestFormat, MenuEntrySpec,
    MetaTarget, OspmTarget, PackageKind, PackageMetadata, PermissionSpec, VaelManifest,
    WinRegistrySpec,
};
