//! Cross-platform desktop shortcut, OS menu entry, and file-extension
//! registration renderers with strict escaping.

use vaelget_core::TargetOs;

/// Parameters for rendering a cross-platform desktop shortcut or OS menu entry.
#[derive(Clone, Copy, Debug)]
pub struct LauncherEntry<'a> {
    /// Target operating system format.
    pub os: TargetOs,
    /// Package identifier prefix.
    pub package_id: &'a str,
    /// Display name.
    pub name: &'a str,
    /// Validated executable reference (`<bin>`, `bin:<name>`, or `app:<rel>`).
    pub exec: &'a str,
    /// Optional icon name.
    pub icon: Option<&'a str>,
    /// Optional description comment.
    pub comment: Option<&'a str>,
    /// Desktop categories.
    pub categories: &'a [String],
    /// Whether the app runs inside a terminal.
    pub terminal: bool,
    /// Associated MIME types.
    pub mime_types: &'a [String],
}

/// Parameters for rendering a cross-platform file-extension / MIME registration.
#[derive(Clone, Copy, Debug)]
pub struct FileExtensionEntry<'a> {
    /// Target operating system format.
    pub os: TargetOs,
    /// Package identifier prefix.
    pub package_id: &'a str,
    /// Normalized extension (with leading dot).
    pub extension: &'a str,
    /// MIME type string.
    pub mime_type: &'a str,
    /// Human-readable application name.
    pub app_name: &'a str,
    /// Validated executable reference.
    pub exec: &'a str,
    /// Optional icon name.
    pub icon: Option<&'a str>,
    /// Optional description.
    pub description: Option<&'a str>,
}

/// Rendered launcher files `(relative_path, content_bytes, executable)`.
pub fn render_launcher_files(entry: &LauncherEntry<'_>) -> Vec<(String, Vec<u8>, bool)> {
    let slug = slugify(entry.name);
    let exec_target = entry
        .exec
        .strip_prefix("bin:")
        .or_else(|| entry.exec.strip_prefix("app:"))
        .unwrap_or(entry.exec);
    match entry.os {
        TargetOs::Linux | TargetOs::Any => {
            let mut out = String::new();
            out.push_str("[Desktop Entry]\n");
            out.push_str("Type=Application\n");
            out.push_str("Version=1.0\n");
            out.push_str(&format!("Name={}\n", entry.name));
            out.push_str(&format!("Exec={exec_target}\n"));
            if let Some(icon) = entry.icon {
                out.push_str(&format!("Icon={icon}\n"));
            }
            if let Some(comment) = entry.comment {
                out.push_str(&format!("Comment={comment}\n"));
            }
            out.push_str(&format!(
                "Terminal={}\n",
                if entry.terminal { "true" } else { "false" }
            ));
            if !entry.categories.is_empty() {
                out.push_str(&format!("Categories={};\n", entry.categories.join(";")));
            }
            if !entry.mime_types.is_empty() {
                out.push_str(&format!("MimeType={};\n", entry.mime_types.join(";")));
            }
            vec![(
                format!("{}-{slug}.desktop", entry.package_id),
                out.into_bytes(),
                false,
            )]
        }
        TargetOs::Macos => {
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>{name}</string>
  <key>CFBundleIdentifier</key>
  <string>org.vaelget.{package_id}.{slug}</string>
  <key>CFBundleExecutable</key>
  <string>{slug}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
</dict>
</plist>
"#,
                package_id = entry.package_id,
                name = xml_escape(entry.name),
            );
            let launcher = format!(
                "#!/bin/sh\nexec \"{}\" \"$@\"\n",
                exec_target.replace('"', "")
            );
            vec![
                (
                    format!("{}-{slug}.app/Contents/Info.plist", entry.package_id),
                    plist.into_bytes(),
                    false,
                ),
                (
                    format!("{}-{slug}.app/Contents/MacOS/{slug}", entry.package_id),
                    launcher.into_bytes(),
                    true,
                ),
            ]
        }
        TargetOs::Windows => {
            let escaped = escape_cmd_literal(exec_target);
            let cmd = format!("@echo off\r\nstart \"\" \"{escaped}\" %*\r\n");
            vec![(
                format!("{}-{slug}.cmd", entry.package_id),
                cmd.into_bytes(),
                false,
            )]
        }
    }
}

/// Renders a cross-platform file-extension / MIME registration artifact.
///
/// Returns `(relative_filename, content_bytes)`.
pub fn render_file_extension(entry: &FileExtensionEntry<'_>) -> (String, Vec<u8>) {
    let ext_no_dot = entry.extension.strip_prefix('.').unwrap_or(entry.extension);
    let desc = entry.description.unwrap_or(entry.app_name);
    let exec_target = entry
        .exec
        .strip_prefix("bin:")
        .or_else(|| entry.exec.strip_prefix("app:"))
        .unwrap_or(entry.exec);

    match entry.os {
        TargetOs::Linux | TargetOs::Any => {
            let icon_tag = entry
                .icon
                .map(|i| format!("    <icon name=\"{}\"/>\n", xml_escape(i)))
                .unwrap_or_default();
            let xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="{mime}">
    <comment>{desc}</comment>
{icon_tag}    <glob pattern="*.{ext}"/>
  </mime-type>
</mime-info>
"#,
                mime = xml_escape(entry.mime_type),
                desc = xml_escape(desc),
                ext = xml_escape(ext_no_dot),
            );
            (
                format!("{}-{ext_no_dot}.xml", entry.package_id),
                xml.into_bytes(),
            )
        }
        TargetOs::Macos => {
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>UTExportedTypeDeclarations</key>
  <array>
    <dict>
      <key>UTTypeIdentifier</key>
      <string>org.vaelget.{package_id}.{ext_no_dot}</string>
      <key>UTTypeDescription</key>
      <string>{desc}</string>
      <key>UTTypeTagSpecification</key>
      <dict>
        <key>public.filename-extension</key>
        <array><string>{ext_no_dot}</string></array>
        <key>public.mime-type</key>
        <string>{mime}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
"#,
                package_id = entry.package_id,
                desc = xml_escape(desc),
                mime = xml_escape(entry.mime_type),
            );
            (
                format!("{}-{ext_no_dot}.plist", entry.package_id),
                plist.into_bytes(),
            )
        }
        TargetOs::Windows => {
            let prog_id = format!("Vaelget.{}.{ext_no_dot}", entry.package_id);
            let reg = format!(
                "Windows Registry Editor Version 5.00\r\n\r\n\
                 [HKEY_CURRENT_USER\\Software\\Classes\\.{ext_no_dot}]\r\n\
                 @=\"{prog_id}\"\r\n\
                 \"Content Type\"=\"{mime_type}\"\r\n\r\n\
                 [HKEY_CURRENT_USER\\Software\\Classes\\{prog_id}]\r\n\
                 @=\"{desc_esc}\"\r\n\r\n\
                 [HKEY_CURRENT_USER\\Software\\Classes\\{prog_id}\\shell\\open\\command]\r\n\
                 @=\"\\\"{exec_esc}\\\" \\\"%1\\\"\"\r\n",
                mime_type = escape_reg_string(entry.mime_type),
                desc_esc = escape_reg_string(desc),
                exec_esc = escape_reg_string(exec_target),
            );
            (
                format!("{}-{ext_no_dot}.reg", entry.package_id),
                reg.into_bytes(),
            )
        }
    }
}

fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn escape_cmd_literal(input: &str) -> String {
    input.replace('%', "%%").replace('"', "")
}

fn escape_reg_string(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
