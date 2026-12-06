//! Cross-platform package manifests, metapackage resolution, external software
//! sources, and unified installer action IR.
#![forbid(unsafe_code)]

pub mod action;
pub mod compiler;
pub mod resolve;
pub mod schema;

pub use action::{InstallAction, InstallPlan, validate_action};
pub use compiler::compile_declarative_actions;
pub use schema::{
    ArchiveFormat, BinSpec, ConfigFileSpec, DependencySpec, DesktopEntrySpec, DirCopySpec, DirSpec,
    ExternalSource, FileCopySpec, FileExtensionSpec, FontSpec, GithubReleaseRef, IconSpec,
    InstallSpec, ManifestFormat, MenuEntrySpec, MetaTarget, OspmTarget, PackageKind,
    PackageMetadata, VaelManifest,
};
