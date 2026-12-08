//! Freedesktop XDG database, icon/font cache, MIME default, and desktop shortcut
//! trust integration helpers for live Linux installations.

use std::path::Path;
use std::process::Stdio;

use neotales_exec::Command;
use serde::{Deserialize, Serialize};
use vaelget_core::TargetOs;

/// Recorded XDG cache/database refresh operation (`kind = "xdg_refresh"`) so uninstall
/// refreshes the corresponding database after owned files are removed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct XdgRefreshRecord {
    /// Cache category (`"desktop_db"`, `"mime_db"`, `"fonts"`, or `"icons"`).
    pub kind: String,
    /// Target directory path refreshed.
    pub path: String,
}

fn should_run_xdg(target_os: TargetOs, sandboxed: bool, xdg_enabled: bool) -> bool {
    xdg_enabled
        && !sandboxed
        && cfg!(target_os = "linux")
        && matches!(target_os, TargetOs::Linux | TargetOs::Any)
}

/// Refreshes the Freedesktop desktop entry database (`update-desktop-database`).
pub fn refresh_desktop_database(
    menu_dir: &Path,
    target_os: TargetOs,
    sandboxed: bool,
    xdg_enabled: bool,
) -> bool {
    if !should_run_xdg(target_os, sandboxed, xdg_enabled) {
        return false;
    }
    Command::new("update-desktop-database")
        .arg(menu_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Refreshes the Freedesktop shared-mime-info database (`update-mime-database`).
///
/// Expects `mime_packages_dir` (e.g. `$XDG_DATA_HOME/mime/packages`) and passes its
/// parent `mime/` directory to `update-mime-database`.
pub fn refresh_mime_database(
    mime_packages_dir: &Path,
    target_os: TargetOs,
    sandboxed: bool,
    xdg_enabled: bool,
) -> bool {
    if !should_run_xdg(target_os, sandboxed, xdg_enabled) {
        return false;
    }
    let mime_root = mime_packages_dir.parent().unwrap_or(mime_packages_dir);
    Command::new("update-mime-database")
        .arg(mime_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Registers a default handler `.desktop` filename for `mime_type` via `xdg-mime default`.
pub fn register_xdg_mime_default(
    desktop_filename: &str,
    mime_type: &str,
    target_os: TargetOs,
    sandboxed: bool,
    xdg_enabled: bool,
) -> bool {
    if !should_run_xdg(target_os, sandboxed, xdg_enabled) {
        return false;
    }
    Command::new("xdg-mime")
        .args(["default", desktop_filename, mime_type])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Marks a Linux desktop shortcut `.desktop` file trusted for GNOME/Nautilus via `gio set`.
pub fn mark_desktop_shortcut_trusted(
    desktop_file: &Path,
    target_os: TargetOs,
    sandboxed: bool,
    xdg_enabled: bool,
) -> bool {
    if !should_run_xdg(target_os, sandboxed, xdg_enabled) {
        return false;
    }
    Command::new("gio")
        .arg("set")
        .arg(desktop_file)
        .args(["metadata::trusted", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Refreshes GTK icon cache (`gtk-update-icon-cache -f -t`) on Linux.
pub fn refresh_icon_cache(
    icons_dir: &Path,
    target_os: TargetOs,
    sandboxed: bool,
    xdg_enabled: bool,
) -> bool {
    if !should_run_xdg(target_os, sandboxed, xdg_enabled) {
        return false;
    }
    Command::new("gtk-update-icon-cache")
        .args(["-f", "-t"])
        .arg(icons_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Refreshes Fontconfig cache (`fc-cache -f`) on Linux.
pub fn refresh_font_cache(
    fonts_dir: &Path,
    target_os: TargetOs,
    sandboxed: bool,
    xdg_enabled: bool,
) -> bool {
    if !should_run_xdg(target_os, sandboxed, xdg_enabled) {
        return false;
    }
    Command::new("fc-cache")
        .arg("-f")
        .arg(fonts_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Re-runs the XDG database/cache refresh recorded in `record` on uninstall.
pub fn replay_xdg_refresh(record: &XdgRefreshRecord) {
    if !cfg!(target_os = "linux") {
        return;
    }
    let path = Path::new(&record.path);
    match record.kind.as_str() {
        "desktop_db" => {
            let _ = refresh_desktop_database(path, TargetOs::Linux, false, true);
        }
        "mime_db" => {
            let _ = refresh_mime_database(path, TargetOs::Linux, false, true);
        }
        "icons" => {
            let _ = refresh_icon_cache(path, TargetOs::Linux, false, true);
        }
        "fonts" => {
            let _ = refresh_font_cache(path, TargetOs::Linux, false, true);
        }
        _ => {}
    }
}
