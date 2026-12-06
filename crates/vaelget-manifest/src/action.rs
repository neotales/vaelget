//! Unified, validated installer action IR shared by declarative manifests and
//! constrained `vaeljs-lite` scripts.

use serde::{Deserialize, Serialize};
use vaelget_core::{
    CoreError, InstallScope, Outcome, PackageId, SafeRoot, TargetTriple, validate_extension,
    validate_filename, validate_mime_type, validate_relative_path, validate_safe_label,
};

/// A single cross-platform safe installer operation.
///
/// Every action emitted by a declarative manifest OR a `vaeljs-lite` script
/// passes through [`validate_action`] before any filesystem mutation occurs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InstallAction {
    /// Create a directory inside a [`SafeRoot`].
    CreateDir {
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative subdirectory path within `root`.
        path: String,
    },
    /// Copy a file from package staging into a [`SafeRoot`].
    CopyFile {
        /// Safe relative path in staging.
        src: String,
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative destination path within `root`.
        dest: String,
        /// Whether to set executable permissions on Unix.
        #[serde(default)]
        executable: bool,
        /// Whether overwriting an existing unmanaged file is allowed.
        #[serde(default)]
        overwrite: bool,
    },
    /// Recursively copy a directory from package staging into a [`SafeRoot`].
    CopyDir {
        /// Safe relative directory path in staging.
        src: String,
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative destination directory path within `root`.
        dest: String,
        /// Whether overwriting existing unmanaged files is allowed.
        #[serde(default)]
        overwrite: bool,
    },
    /// Write generated text content (e.g. rendered config) into a [`SafeRoot`].
    WriteFile {
        /// Destination safe root.
        root: SafeRoot,
        /// Safe relative destination path within `root`.
        dest: String,
        /// UTF-8 file contents (bounded to 1 MiB).
        content: String,
        /// Whether to set executable permissions on Unix.
        #[serde(default)]
        executable: bool,
        /// Whether overwriting existing unmanaged files is allowed.
        #[serde(default)]
        overwrite: bool,
    },
    /// Install an executable binary into `SafeRoot::Bin` (plus `.cmd` shim on Windows).
    InstallBin {
        /// Safe relative path in staging.
        src: String,
        /// Optional published binary filename (defaults to source basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Install a font file into `SafeRoot::Fonts`.
    InstallFont {
        /// Safe relative path in staging (`.ttf`, `.otf`, `.ttc`, `.woff`, `.woff2`).
        src: String,
        /// Optional target font filename (defaults to source basename).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Install an icon asset into `SafeRoot::Icons`.
    InstallIcon {
        /// Safe relative path in staging.
        src: String,
        /// Published icon filename (e.g. `hello-vpkg.svg` or `hello.png`).
        name: String,
        /// Optional icon size bucket (e.g. `"scalable"`, `"128x128"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<String>,
    },
    /// Install a desktop shortcut / launcher into `SafeRoot::Desktop`.
    InstallDesktopIcon {
        /// Display name of the shortcut.
        name: String,
        /// Command or binary name/relative exec target.
        exec: String,
        /// Optional icon name or filename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        /// Optional single-line description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        /// Optional application categories (e.g. `["Utility"]`).
        #[serde(default)]
        categories: Vec<String>,
        /// Whether the application runs inside a terminal.
        #[serde(default)]
        terminal: bool,
    },
    /// Install an OS application menu / Start Menu / Applications entry into `SafeRoot::Menu`.
    InstallMenuEntry {
        /// Display name in the OS menu.
        name: String,
        /// Command or binary name.
        exec: String,
        /// Optional icon name or filename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        /// Optional single-line description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        /// Optional application categories.
        #[serde(default)]
        categories: Vec<String>,
        /// Whether the application runs inside a terminal.
        #[serde(default)]
        terminal: bool,
        /// Optional associated MIME types.
        #[serde(default)]
        mime_types: Vec<String>,
    },
    /// Register a file extension + MIME association in `SafeRoot::Mime`.
    RegisterFileExtension {
        /// Extension with or without leading dot (e.g. `.vhello`).
        extension: String,
        /// MIME type (e.g. `application/x-vaelget-hello`).
        mime_type: String,
        /// Human-readable application name.
        app_name: String,
        /// Binary/command to launch.
        exec: String,
        /// Optional icon name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        /// Optional description for the file type.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
}

/// Complete resolved installation plan ready for preview (`--dry-run`) or execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstallPlan {
    /// Target package ID.
    pub package_id: PackageId,
    /// Package version.
    pub version: String,
    /// Target triple the plan was compiled for.
    pub target: TargetTriple,
    /// Target install scope.
    pub scope: InstallScope,
    /// Ordered, validated installer actions.
    pub actions: Vec<InstallAction>,
}

const MAX_WRITE_FILE_BYTES: usize = 1024 * 1024;

/// Validates a single [`InstallAction`] against path-safety, font-extension, and label rules.
pub fn validate_action(action: &InstallAction) -> Outcome<()> {
    match action {
        InstallAction::CreateDir { path, .. } => {
            validate_relative_path(path)?;
        }
        InstallAction::CopyFile { src, dest, .. } | InstallAction::CopyDir { src, dest, .. } => {
            validate_relative_path(src)?;
            validate_relative_path(dest)?;
        }
        InstallAction::WriteFile { dest, content, .. } => {
            validate_relative_path(dest)?;
            if content.len() > MAX_WRITE_FILE_BYTES {
                return Err(CoreError::Manifest(
                    "write_file content exceeds 1 MiB limit".to_owned(),
                ));
            }
        }
        InstallAction::InstallBin { src, name } => {
            validate_relative_path(src)?;
            if let Some(name) = name {
                validate_filename(name)?;
            }
        }
        InstallAction::InstallFont { src, name } => {
            validate_relative_path(src)?;
            let check_name = name.as_deref().unwrap_or(src.as_str());
            let lower = check_name.to_ascii_lowercase();
            if !(lower.ends_with(".ttf")
                || lower.ends_with(".otf")
                || lower.ends_with(".ttc")
                || lower.ends_with(".woff")
                || lower.ends_with(".woff2"))
            {
                return Err(CoreError::Manifest(format!(
                    "unsupported font extension in {check_name:?}; expected .ttf, .otf, .ttc, .woff, or .woff2"
                )));
            }
            if let Some(name) = name {
                validate_filename(name)?;
            }
        }
        InstallAction::InstallIcon { src, name, size } => {
            validate_relative_path(src)?;
            validate_filename(name)?;
            if let Some(size) = size {
                validate_filename(size)?;
            }
        }
        InstallAction::InstallDesktopIcon {
            name,
            exec,
            icon,
            comment,
            categories,
            ..
        } => {
            validate_desktop_fields(name, exec, icon.as_deref(), comment.as_deref(), categories)?;
        }
        InstallAction::InstallMenuEntry {
            name,
            exec,
            icon,
            comment,
            categories,
            mime_types,
            ..
        } => {
            validate_desktop_fields(name, exec, icon.as_deref(), comment.as_deref(), categories)?;
            for mime in mime_types {
                validate_mime_type(mime)?;
            }
        }
        InstallAction::RegisterFileExtension {
            extension,
            mime_type,
            app_name,
            exec,
            icon,
            description,
        } => {
            validate_extension(extension)?;
            validate_mime_type(mime_type)?;
            validate_safe_label(app_name, "app_name", 128)?;
            validate_safe_label(exec, "exec", 256)?;
            if let Some(icon) = icon {
                validate_safe_label(icon, "icon", 128)?;
            }
            if let Some(desc) = description {
                validate_safe_label(desc, "description", 256)?;
            }
        }
    }
    Ok(())
}

fn validate_desktop_fields(
    name: &str,
    exec: &str,
    icon: Option<&str>,
    comment: Option<&str>,
    categories: &[String],
) -> Outcome<()> {
    validate_safe_label(name, "name", 128)?;
    validate_safe_label(exec, "exec", 256)?;
    if let Some(icon) = icon {
        validate_safe_label(icon, "icon", 128)?;
    }
    if let Some(comment) = comment {
        validate_safe_label(comment, "comment", 256)?;
    }
    for cat in categories {
        validate_safe_label(cat, "category", 64)?;
        if cat.contains(';') {
            return Err(CoreError::Manifest(
                "desktop category must not contain ';'".to_owned(),
            ));
        }
    }
    Ok(())
}
