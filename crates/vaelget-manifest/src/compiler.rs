//! Compiles declarative `[install]` entries into validated [`InstallAction`] items.

use std::collections::BTreeMap;

use vaelget_core::{Outcome, SafeRoot};

use crate::action::{InstallAction, validate_action};
use crate::schema::InstallSpec;

/// Compiles declarative manifest `[install]` blocks into ordered, validated [`InstallAction`]s.
///
/// When `config.template` is true, safe `{{key}}` placeholders are replaced from `vars`.
pub fn compile_declarative_actions(
    spec: &InstallSpec,
    vars: &BTreeMap<String, String>,
) -> Outcome<Vec<InstallAction>> {
    let mut actions = Vec::new();

    for d in &spec.dirs {
        actions.push(InstallAction::CreateDir {
            root: d.root,
            path: d.path.clone(),
        });
    }
    for e in &spec.extract_archives {
        actions.push(InstallAction::ExtractArchive {
            src: e.src.clone(),
            format: e.format,
            root: e.root,
            dest: e.dest.clone(),
            strip_components: e.strip_components,
            members: e.members.clone(),
            sha256: e.sha256.clone(),
            overwrite: e.overwrite,
        });
    }
    for f in &spec.files {
        actions.push(InstallAction::CopyFile {
            src: f.src.clone(),
            root: f.root,
            dest: f.dest.clone(),
            executable: f.executable,
            overwrite: f.overwrite,
        });
    }
    for d in &spec.copy_dirs {
        actions.push(InstallAction::CopyDir {
            src: d.src.clone(),
            root: d.root,
            dest: d.dest.clone(),
            overwrite: d.overwrite,
        });
    }
    for b in &spec.bins {
        actions.push(InstallAction::InstallBin {
            src: b.src.clone(),
            name: b.name.clone(),
        });
    }
    for f in &spec.fonts {
        actions.push(InstallAction::InstallFont {
            src: f.src.clone(),
            name: f.name.clone(),
        });
    }
    for i in &spec.icons {
        actions.push(InstallAction::InstallIcon {
            src: i.src.clone(),
            name: i.name.clone(),
            size: i.size.clone(),
        });
    }
    for d in &spec.desktop_icons {
        actions.push(InstallAction::InstallDesktopIcon {
            name: d.name.clone(),
            exec: d.exec.clone(),
            icon: d.icon.clone(),
            comment: d.comment.clone(),
            categories: d.categories.clone(),
            terminal: d.terminal,
        });
    }
    for m in &spec.menu_entries {
        actions.push(InstallAction::InstallMenuEntry {
            name: m.name.clone(),
            exec: m.exec.clone(),
            icon: m.icon.clone(),
            comment: m.comment.clone(),
            categories: m.categories.clone(),
            terminal: m.terminal,
            mime_types: m.mime_types.clone(),
        });
    }
    for e in &spec.file_extensions {
        actions.push(InstallAction::RegisterFileExtension {
            extension: e.extension.clone(),
            mime_type: e.mime_type.clone(),
            app_name: e.app_name.clone(),
            exec: e.exec.clone(),
            icon: e.icon.clone(),
            description: e.description.clone(),
        });
    }
    for c in &spec.configs {
        let rendered = if c.template {
            render_placeholders(&c.content, vars)
        } else {
            c.content.clone()
        };
        actions.push(InstallAction::WriteFile {
            root: SafeRoot::Config,
            dest: c.path.clone(),
            content: rendered,
            executable: false,
            overwrite: c.overwrite,
        });
    }
    for p in &spec.permissions {
        actions.push(InstallAction::SetPermissions {
            root: p.root,
            path: p.path.clone(),
            preset: p.preset,
            unix_mode: p.unix_mode,
            windows_acl: p.windows_acl.clone(),
            recursive: p.recursive,
        });
    }
    for svc in &spec.services {
        actions.push(InstallAction::InstallService(svc.clone()));
    }
    for reg in &spec.win_registry {
        actions.push(InstallAction::SetRegistryValue {
            hive: reg.hive,
            subkey: reg.subkey.clone(),
            name: reg.name.clone(),
            value: reg.value.clone(),
            overwrite: reg.overwrite,
        });
    }

    for action in &actions {
        validate_action(action)?;
    }

    Ok(actions)
}

fn render_placeholders(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = template.to_owned();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}");
        out = out.replace(&needle, v);
    }
    out
}
