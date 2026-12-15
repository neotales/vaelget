//! Compiles declarative `[install]` entries into validated [`InstallAction`] items.

use std::collections::BTreeMap;

use vaelget_core::{EnvPathRoot, Outcome, SafeRoot, TargetArch, TargetOs, TargetTriple};

use crate::action::{InstallAction, validate_action};
use crate::schema::InstallSpec;

/// Compiles declarative manifest `[install]` blocks into ordered, validated [`InstallAction`]s
/// without filtering OS/arch selectors (`TargetOs::Any` / `TargetArch::Any`).
pub fn compile_declarative_actions(
    spec: &InstallSpec,
    vars: &BTreeMap<String, String>,
) -> Outcome<Vec<InstallAction>> {
    let any = TargetTriple::new(TargetOs::Any, TargetArch::Any, None)?;
    compile_declarative_actions_for_target(spec, &any, vars)
}

/// Compiles declarative manifest `[install]` blocks filtered to `target`, expanding
/// safe `{{key}}` template placeholders in generated configs and environment values.
pub fn compile_declarative_actions_for_target(
    spec: &InstallSpec,
    target: &TargetTriple,
    vars: &BTreeMap<String, String>,
) -> Outcome<Vec<InstallAction>> {
    let mut actions = Vec::new();

    for kp in &spec.kill_processes {
        if !matches_target(kp.os.as_deref(), kp.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::KillProcess {
            name: kp.name.clone(),
            graceful_timeout_ms: kp.graceful_timeout_ms,
            force: kp.force,
        });
    }
    for d in &spec.dirs {
        if !matches_target(d.os.as_deref(), d.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::CreateDir {
            root: d.root,
            path: d.path.clone(),
        });
    }
    for e in &spec.extract_archives {
        if !matches_target(e.os.as_deref(), e.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::ExtractArchive {
            src: e.src.clone(),
            format: e.format,
            root: e.root,
            dest: e.dest.clone(),
            strip_components: e.strip_components,
            members: e.members.clone(),
            sha256: e.sha256.clone(),
            overwrite: e.overwrite,
            allow_relative_symlinks: e.allow_relative_symlinks,
        });
    }
    for f in &spec.files {
        if !matches_target(f.os.as_deref(), f.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::CopyFile {
            src: f.src.clone(),
            root: f.root,
            dest: f.dest.clone(),
            executable: f.executable,
            overwrite: f.overwrite,
        });
    }
    for d in &spec.copy_dirs {
        if !matches_target(d.os.as_deref(), d.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::CopyDir {
            src: d.src.clone(),
            root: d.root,
            dest: d.dest.clone(),
            overwrite: d.overwrite,
            allow_relative_symlinks: d.allow_relative_symlinks,
        });
    }
    for entry in spec.bin.iter().chain(spec.bins.iter()) {
        let b = entry.to_spec();
        if !matches_target(b.os.as_deref(), b.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::InstallBin {
            src: b.src,
            name: b.name,
        });
    }
    for f in &spec.fonts {
        if !matches_target(f.os.as_deref(), f.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::InstallFont {
            src: f.src.clone(),
            name: f.name.clone(),
        });
    }
    for i in &spec.icons {
        if !matches_target(i.os.as_deref(), i.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::InstallIcon {
            src: i.src.clone(),
            name: i.name.clone(),
            size: i.size.clone(),
        });
    }
    for d in &spec.desktop_icons {
        if !matches_target(d.os.as_deref(), d.arch.as_deref(), target) {
            continue;
        }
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
        if !matches_target(m.os.as_deref(), m.arch.as_deref(), target) {
            continue;
        }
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
        if !matches_target(e.os.as_deref(), e.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::RegisterFileExtension {
            extension: e.extension.clone(),
            mime_type: e.mime_type.clone(),
            app_name: e.app_name.clone(),
            exec: e.exec.clone(),
            icon: e.icon.clone(),
            description: e.description.clone(),
        });
    }
    for c in &spec.completions {
        if !matches_target(c.os.as_deref(), c.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::InstallCompletion {
            src: c.src.clone(),
            shell: c.shell,
            name: c.name.clone(),
        });
    }
    for m in &spec.man_pages {
        if !matches_target(m.os.as_deref(), m.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::InstallManPage {
            src: m.src.clone(),
            section: m.section,
            name: m.name.clone(),
        });
    }
    for ev in &spec.env {
        if !matches_target(ev.os.as_deref(), ev.arch.as_deref(), target) {
            continue;
        }
        let action = if let (Some(v), None, None) = (&ev.value, &ev.root, &ev.path) {
            InstallAction::SetEnv {
                key: ev.key.clone(),
                value: Some(render_placeholders(v, vars)),
                root: None,
                rel_path: None,
                op: ev.op,
            }
        } else if ev.value.is_none() && (ev.root.is_some() || ev.path.is_some()) {
            let resolved_root = ev.root.clone().unwrap_or(EnvPathRoot::SystemRoot);
            InstallAction::SetEnv {
                key: ev.key.clone(),
                value: None,
                root: Some(resolved_root),
                rel_path: ev.path.clone(),
                op: ev.op,
            }
        } else {
            InstallAction::SetEnv {
                key: ev.key.clone(),
                value: ev.value.as_ref().map(|v| render_placeholders(v, vars)),
                root: ev.root.clone(),
                rel_path: ev.path.clone(),
                op: ev.op,
            }
        };
        actions.push(action);
    }
    for pe in &spec.add_to_path {
        if !matches_target(pe.os.as_deref(), pe.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::AddToPath {
            root: pe.root,
            rel_path: pe.path.clone(),
        });
    }
    for c in &spec.configs {
        if !matches_target(c.os.as_deref(), c.arch.as_deref(), target) {
            continue;
        }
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
        if !matches_target(p.os.as_deref(), p.arch.as_deref(), target) {
            continue;
        }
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
        if !matches_target(svc.os.as_deref(), svc.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::InstallService(svc.clone()));
    }
    for task in &spec.scheduled_tasks {
        if !matches_target(task.os.as_deref(), task.arch.as_deref(), target) {
            continue;
        }
        actions.push(InstallAction::InstallScheduledTask(task.clone()));
    }
    for reg in &spec.win_registry {
        if !matches_target(reg.os.as_deref(), reg.arch.as_deref(), target) {
            continue;
        }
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

/// Returns `true` when `target` satisfies optional OS and architecture allowlists.
pub fn matches_target(
    os_filter: Option<&[TargetOs]>,
    arch_filter: Option<&[TargetArch]>,
    target: &TargetTriple,
) -> bool {
    let os_ok = os_filter.is_none_or(|allowed| allowed.iter().any(|o| o.matches(target.os)));
    let arch_ok = arch_filter.is_none_or(|allowed| allowed.iter().any(|a| a.matches(target.arch)));
    os_ok && arch_ok
}

fn render_placeholders(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = template.to_owned();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}");
        out = out.replace(&needle, v);
    }
    out
}
