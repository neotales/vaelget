//! Structured capability demands analysis and user-facing audit report
//! so users and host tools (`vget`, `vaelhearth`) can review everything a
//! package asks to touch (services, scheduled tasks, registry, folder ACLs,
//! scripts, environment/PATH, network fetches, and user/machine scope)
//! before installing.

use std::collections::BTreeSet;
use std::fmt::Write;

use serde::{Deserialize, Serialize};
use vaelget_core::{InstallScope, PackageId, TargetOs, TargetTriple};

use crate::action::{RegistryHive, ServiceTrigger};
use crate::compiler::matches_target;
use crate::schema::{PackageKind, VaelManifest};
use crate::script_modules::{is_privileged_script_module, validate_script_module};

/// Returns `true` for characters that must never reach a terminal unescaped.
///
/// This covers C0/C1 control characters (including ESC, CR, LF, BEL, BS, TAB, DEL, and
/// 8-bit CSI), Unicode bidirectional overrides/isolates/embeddings/marks, and Unicode line
/// or paragraph separators.
fn is_terminal_unsafe(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
        )
}

/// Escapes terminal control and bidi-override characters in untrusted text.
///
/// Bytes `<= 0xFF` are rendered as `\xNN` (for example `\x1b`, `\x07`, `\x9b`); higher
/// code points are rendered as `\u{NNNN}` (for example `\u{202e}`). All normal printable
/// Unicode characters are preserved unchanged. The output is deterministic and fail-closed.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_terminal_unsafe(ch) {
            let code = u32::from(ch);
            if code <= 0xFF {
                let _ = write!(out, "\\x{code:02x}");
            } else {
                let _ = write!(out, "\\u{{{code:04x}}}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Relative privilege/impact level of a manifest demand item.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DemandRisk {
    /// Standard user-visible integration (desktop shortcuts, fonts, icons, completions, man pages).
    Low,
    /// Elevated or scriptable capability (network downloads, scripts, env/PATH, scheduled timers, HKCU, chmod/ACL).
    Medium,
    /// Persistent system/machine impact (machine scope, permanent background services, HKLM registry).
    High,
}

impl DemandRisk {
    /// Returns lowercase string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Logical category of a requested installer capability.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DemandCategory {
    /// Installation requires a system reboot.
    Reboot,
    /// Installation privilege scope (`user` vs `machine`).
    Scope,
    /// Persistent background OS daemon/service (`systemd`, `launchd`, Windows logon/boot task).
    Service,
    /// Periodic or calendar scheduled task (`systemd` timer, `launchd`, Windows Task Scheduler).
    Scheduler,
    /// Constrained JS/TS install or uninstall script (`vaeljs-lite`).
    Script,
    /// Script module capabilities (`vael:fs`, `vael:exec`, `vael:os/env`, ...).
    ScriptModules,
    /// Terminating running processes before file replacement (`kill_processes`).
    ProcessControl,
    /// External upstream binary/archive download (`kind = "external"` or `demands.network`).
    Network,
    /// Windows Registry modifications (`HKCU` / `HKLM`).
    WindowsRegistry,
    /// Bounded `chmod` / Windows DACL changes on demanded package-private folders.
    FolderPermissions,
    /// Nested archive extraction into demanded folders or `tmp:`.
    NestedArchive,
    /// Ephemeral per-install scratch storage (`SafeRoot::Tmp`).
    TempWorkspace,
    /// Managed environment variable or PATH additions (`SafeRoot::Env`).
    Environment,
    /// Desktop shortcuts, OS menu items, MIME associations, fonts, icons, completions, and man pages.
    DesktopIntegration,
}

impl DemandCategory {
    /// Returns human-readable category title.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::Scope => "scope",
            Self::Service => "service",
            Self::Scheduler => "scheduler",
            Self::Script => "script",
            Self::ScriptModules => "script_modules",
            Self::ProcessControl => "kill_processes",
            Self::Network => "network",
            Self::WindowsRegistry => "win_registry",
            Self::FolderPermissions => "folder_permissions",
            Self::NestedArchive => "nested_archive",
            Self::TempWorkspace => "tmp",
            Self::Environment => "env",
            Self::DesktopIntegration => "desktop_integration",
        }
    }
}

/// One human- and machine-readable capability item surfaced to users before installation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DemandItem {
    /// Capability category.
    pub category: DemandCategory,
    /// Impact / privilege level.
    pub risk: DemandRisk,
    /// Concise one-line description suitable for CLI/UI confirmation prompts.
    pub summary: String,
    /// Extended technical details (service triggers, backend engine, paths, prefixes, etc.).
    pub detail: String,
    /// `true` when explicitly declared in `[demands]`; `false` for inferred/advisory items.
    pub declared: bool,
}

/// Full upfront capability & demands audit report for a [`VaelManifest`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DemandsReport {
    /// Validated package identifier.
    pub package_id: PackageId,
    /// Package SemVer version.
    pub version: String,
    /// Evaluated install scope (`user` or `global`/machine).
    pub scope: InstallScope,
    /// Evaluated target platform/architecture.
    pub target: TargetTriple,
    /// Individual demanded capabilities ordered cleanly.
    pub items: Vec<DemandItem>,
    /// Maximum [`DemandRisk`] across `items`.
    pub highest_risk: DemandRisk,
}

/// Changes requiring review when updating a package.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DemandsDiff {
    /// Newly reported items.
    pub added: Vec<DemandItem>,
    /// Existing items whose risk increased.
    pub escalated: Vec<EscalatedDemand>,
    /// Number of matched items without a risk increase.
    pub unchanged_count: usize,
}

/// A demand whose risk has increased.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EscalatedDemand {
    /// Previously reviewed item.
    pub previous: DemandItem,
    /// Current item.
    pub current: DemandItem,
}

impl DemandsDiff {
    /// Whether new or escalated items need approval.
    pub fn requires_reapproval(&self) -> bool {
        !self.added.is_empty() || !self.escalated.is_empty()
    }
}

/// Compares demand items by category, summary, and detail.
pub fn diff_demands(previous: &DemandsReport, current: &DemandsReport) -> DemandsDiff {
    let mut diff = DemandsDiff::default();
    for item in &current.items {
        if let Some(old) = previous.items.iter().find(|old| {
            old.category == item.category
                && old.summary == item.summary
                && old.detail == item.detail
        }) {
            if old.risk < item.risk {
                diff.escalated.push(EscalatedDemand {
                    previous: old.clone(),
                    current: item.clone(),
                });
            } else {
                diff.unchanged_count += 1;
            }
        } else {
            diff.added.push(item.clone());
        }
    }
    diff
}

impl DemandsReport {
    /// Returns `true` if any demand item is rated [`DemandRisk::High`].
    pub fn has_high_risk(&self) -> bool {
        self.highest_risk == DemandRisk::High
    }

    /// Formats a clear multi-line plain-text report for terminal review (`vget demands`,
    /// `plan`, `install`). Uses aligned columns and emits no ANSI escape sequences.
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        let package_id = sanitize_terminal_text(self.package_id.as_str());
        let version = sanitize_terminal_text(&self.version);
        let target = sanitize_terminal_text(&self.target.to_string());
        let _ = writeln!(out, "Demands for {package_id} {version}");
        let _ = writeln!(
            out,
            "  {:<5}  {} · {}",
            "Scope",
            self.scope.display_label(),
            target
        );
        let _ = writeln!(
            out,
            "  {:<5}  {}",
            "Risk",
            self.highest_risk.as_str().to_uppercase()
        );
        out.push('\n');

        let cat_width = self
            .items
            .iter()
            .map(|item| item.category.label().len())
            .max()
            .unwrap_or(8)
            .clamp(8, 18);
        let detail_indent = 2 + 6 + 2 + cat_width + 2;
        for item in &self.items {
            let inferred = if item.declared { "" } else { " (inferred)" };
            let category = sanitize_terminal_text(item.category.label());
            let summary = sanitize_terminal_text(&item.summary);
            let detail = sanitize_terminal_text(&item.detail);
            let _ = writeln!(
                out,
                "  {:<6}  {:<width$}  {}{}",
                item.risk.as_str().to_uppercase(),
                category,
                summary,
                inferred,
                width = cat_width
            );
            if !item.detail.is_empty() && item.detail != item.summary {
                let _ = writeln!(out, "{:indent$}{}", "", detail, indent = detail_indent);
            }
        }
        out
    }
}

impl VaelManifest {
    /// Analyzes declared `[demands]`, package kind, scripts, services, scheduled tasks,
    /// registry keys, folder permissions, env changes, and target-filtered integration
    /// items into a reviewable [`DemandsReport`].
    pub fn demands_report(&self, scope: InstallScope, target: &TargetTriple) -> DemandsReport {
        let mut items = Vec::new();
        if self.install.reboot_required {
            items.push(DemandItem {
                category: DemandCategory::Reboot,
                risk: DemandRisk::Medium,
                summary: match &self.install.reboot_reason {
                    Some(reason) => format!("requires reboot: {reason}"),
                    None => "requires reboot".to_owned(),
                },
                detail: "restart required after installation".to_owned(),
                declared: true,
            });
        }

        // 1. Scope / Machine requirement
        let uses_hklm = self
            .install
            .win_registry
            .iter()
            .filter(|r| matches_target(r.os.as_deref(), r.arch.as_deref(), target))
            .any(|r| r.hive == RegistryHive::Hklm);
        let machine_required = self.demands.machine || uses_hklm;
        if scope == InstallScope::Project {
            items.push(DemandItem {
                category: DemandCategory::Scope,
                risk: if self.demands.machine {
                    DemandRisk::High
                } else {
                    DemandRisk::Low
                },
                summary: if self.demands.machine {
                    "demands.machine = true is incompatible with project scope".to_owned()
                } else {
                    "project-scoped installation".to_owned()
                },
                detail: "stored in shared ~/.local/share/vael/installs/vpkg/ store; no project-folder binaries or user ~/.local/bin shims"
                    .to_owned(),
                declared: self.demands.machine,
            });
        } else if scope == InstallScope::Global || machine_required {
            let summary = if machine_required && scope != InstallScope::Global {
                "requires machine (global) scope — current scope is user".to_owned()
            } else {
                "installs machine-wide (global/system scope)".to_owned()
            };
            items.push(DemandItem {
                category: DemandCategory::Scope,
                risk: DemandRisk::High,
                summary,
                detail: "writes to shared system paths and/or machine services/registry".to_owned(),
                declared: self.demands.machine,
            });
        } else {
            items.push(DemandItem {
                category: DemandCategory::Scope,
                risk: DemandRisk::Low,
                summary: "user-scoped installation".to_owned(),
                detail: "confined to current user directories and user services".to_owned(),
                declared: false,
            });
        }

        // 2. Network download (external upstream package)
        if self.demands.network || self.package.kind == PackageKind::External {
            items.push(DemandItem {
                category: DemandCategory::Network,
                risk: DemandRisk::Medium,
                summary: "downloads external upstream artifact(s) with SHA-256 verification"
                    .to_owned(),
                detail: format!("sources declared: {}", self.sources.len()),
                declared: self.demands.network,
            });
        }

        // 3. Install/Uninstall JS/TS Scripts
        if self.demands.script
            || self.install.script.is_some()
            || self.install.uninstall_script.is_some()
        {
            let detail = match (&self.install.script, &self.install.uninstall_script) {
                (Some(ins), Some(un)) => format!("install={ins}, uninstall={un}"),
                (Some(ins), None) => format!("install={ins}"),
                (None, Some(un)) => format!("uninstall={un}"),
                (None, None) => "declared script capability".to_owned(),
            };
            items.push(DemandItem {
                category: DemandCategory::Script,
                risk: DemandRisk::Medium,
                summary: if self.demands.script_modules.is_empty() {
                    "runs constrained QuickJS (VirtualFs) installer script".to_owned()
                } else {
                    "runs QuickJS installer script with declared module demands".to_owned()
                },
                detail,
                declared: self.demands.script,
            });
        }

        // 3b. Script module capabilities (`vael:*`)
        if !self.demands.script_modules.is_empty() {
            let normalized: Vec<String> = self
                .demands
                .script_modules
                .iter()
                .map(|m| validate_script_module(m).unwrap_or("invalid").to_owned())
                .collect();
            let has_priv = normalized.iter().any(|m| is_privileged_script_module(m));
            items.push(DemandItem {
                category: DemandCategory::ScriptModules,
                risk: if has_priv {
                    DemandRisk::High
                } else {
                    DemandRisk::Low
                },
                summary: if has_priv {
                    "requests host-capable vael:* script modules (requires acceptance)".to_owned()
                } else {
                    "requests pure VirtualFs vael:* script modules".to_owned()
                },
                detail: normalized.join(", "),
                declared: true,
            });
        }

        // 3c. Process termination (`kill_processes`)
        let matching_kills: Vec<_> = self
            .install
            .kill_processes
            .iter()
            .filter(|k| matches_target(k.os.as_deref(), k.arch.as_deref(), target))
            .collect();
        if !self.demands.kill_processes.is_empty() || !matching_kills.is_empty() {
            let names: Vec<String> = if !self.demands.kill_processes.is_empty() {
                self.demands.kill_processes.clone()
            } else {
                matching_kills.iter().map(|k| k.name.clone()).collect()
            };
            items.push(DemandItem {
                category: DemandCategory::ProcessControl,
                risk: DemandRisk::High,
                summary: format!("terminates running processes: {}", names.join(", ")),
                detail: format!("targets={}", matching_kills.len()),
                declared: !self.demands.kill_processes.is_empty(),
            });
        }

        // 4. OS Services & Scheduled Tasks (systemd / launchd / Windows Task Scheduler)
        let matching_services: Vec<_> = self
            .install
            .services
            .iter()
            .filter(|s| matches_target(s.os.as_deref(), s.arch.as_deref(), target))
            .collect();
        let matching_tasks: Vec<_> = self
            .install
            .scheduled_tasks
            .iter()
            .filter(|s| matches_target(s.os.as_deref(), s.arch.as_deref(), target))
            .collect();
        if self.demands.services || !matching_services.is_empty() {
            if matching_services.is_empty() {
                items.push(DemandItem {
                    category: DemandCategory::Service,
                    risk: DemandRisk::High,
                    summary: "grants OS service registration capability".to_owned(),
                    detail: format!("backend: {}", scheduler_backend_label(target.os)),
                    declared: true,
                });
            }
            for svc in matching_services {
                let (category, risk, schedule_desc) = describe_trigger(&svc.trigger);
                items.push(DemandItem {
                    category,
                    risk,
                    summary: format!("{} {:?} ({})", category.label(), svc.name, schedule_desc),
                    detail: format!(
                        "exec={}, backend={}",
                        svc.exec,
                        scheduler_backend_label(target.os)
                    ),
                    declared: self.demands.services,
                });
            }
        }
        if self.demands.scheduled_tasks || !matching_tasks.is_empty() {
            if matching_tasks.is_empty() {
                items.push(DemandItem {
                    category: DemandCategory::Scheduler,
                    risk: DemandRisk::Medium,
                    summary: "grants OS scheduled task registration capability".to_owned(),
                    detail: format!("backend: {}", scheduler_backend_label(target.os)),
                    declared: true,
                });
            }
            for task in matching_tasks {
                let (_, _, schedule_desc) = describe_trigger(&task.trigger);
                items.push(DemandItem {
                    category: DemandCategory::Scheduler,
                    risk: DemandRisk::Medium,
                    summary: format!("scheduled task {:?} ({})", task.name, schedule_desc),
                    detail: format!(
                        "exec={}, backend={}",
                        task.exec,
                        scheduler_backend_label(target.os)
                    ),
                    declared: self.demands.scheduled_tasks || self.demands.services,
                });
            }
        }

        // 5. Temp workspace
        if self.demands.tmp {
            items.push(DemandItem {
                category: DemandCategory::TempWorkspace,
                risk: DemandRisk::Low,
                summary: "uses ephemeral 0700 per-install temp workspace (`tmp:`)".to_owned(),
                detail: "auto-cleaned when transaction finishes".to_owned(),
                declared: true,
            });
        }

        // 6. Folder permissions & nested archive extraction
        for folder in &self.demands.folders {
            if folder.allow_chmod || folder.allow_acl {
                items.push(DemandItem {
                    category: DemandCategory::FolderPermissions,
                    risk: DemandRisk::Medium,
                    summary: format!("modifies permissions in {}/{}", folder.root, folder.path),
                    detail: format!(
                        "chmod={}, windows_acl={}",
                        folder.allow_chmod, folder.allow_acl
                    ),
                    declared: true,
                });
            }
            if folder.allow_extract {
                items.push(DemandItem {
                    category: DemandCategory::NestedArchive,
                    risk: DemandRisk::Medium,
                    summary: format!(
                        "extracts nested archives into {}/{}",
                        folder.root, folder.path
                    ),
                    detail: "bounded symlink-free archive extraction".to_owned(),
                    declared: true,
                });
            }
        }

        // 7. Windows Registry prefixes
        for prefix in &self.demands.win_registry {
            let risk = if uses_hklm {
                DemandRisk::High
            } else {
                DemandRisk::Medium
            };
            items.push(DemandItem {
                category: DemandCategory::WindowsRegistry,
                risk,
                summary: format!("writes Windows Registry keys under {prefix}"),
                detail: if uses_hklm {
                    "includes HKLM machine hive".to_owned()
                } else {
                    "scoped to Software\\<Vendor> allowlist".to_owned()
                },
                declared: true,
            });
        }

        // 8. Managed Environment variables & PATH fragments
        if self.demands.env || !self.install.env.is_empty() || !self.install.add_to_path.is_empty()
        {
            items.push(DemandItem {
                category: DemandCategory::Environment,
                risk: DemandRisk::Medium,
                summary: "writes managed environment / PATH fragment in `SafeRoot::Env`".to_owned(),
                detail: format!(
                    "env_vars={}, path_entries={}",
                    self.install.env.len(),
                    self.install.add_to_path.len()
                ),
                declared: self.demands.env,
            });
        }

        // 9. Desktop, Launcher, MIME, Completions, Man Pages integration
        let integration_counts = [
            ("desktop_icons", self.install.desktop_icons.len()),
            ("menu_entries", self.install.menu_entries.len()),
            ("file_extensions", self.install.file_extensions.len()),
            ("fonts", self.install.fonts.len()),
            ("icons", self.install.icons.len()),
            ("completions", self.install.completions.len()),
            ("man_pages", self.install.man_pages.len()),
        ];
        let active_integrations: Vec<String> = integration_counts
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .map(|(name, count)| format!("{name}={count}"))
            .collect();
        if !active_integrations.is_empty()
            || self.demands.desktop_shortcuts
            || self.demands.menu_entries
            || self.demands.file_extensions
        {
            items.push(DemandItem {
                category: DemandCategory::DesktopIntegration,
                risk: DemandRisk::Low,
                summary: "registers OS desktop, shell, or user-facing assets".to_owned(),
                detail: if active_integrations.is_empty() {
                    "declared desktop/menu/file-extension capability".to_owned()
                } else {
                    active_integrations.join(", ")
                },
                declared: self.demands.desktop_shortcuts
                    || self.demands.menu_entries
                    || self.demands.file_extensions,
            });
        }

        // 10. Warn if declarative launchers or services reference shared `bin:` executables not published by this package.
        if self.install.script.is_none() {
            let strip_win_ext = |lower: &str| -> String {
                lower
                    .strip_suffix(".exe")
                    .or_else(|| lower.strip_suffix(".cmd"))
                    .or_else(|| lower.strip_suffix(".bat"))
                    .unwrap_or(lower)
                    .to_owned()
            };
            let mut published_bins = BTreeSet::new();
            for entry in self.install.bin.iter().chain(self.install.bins.iter()) {
                let spec = entry.to_spec();
                if matches_target(spec.os.as_deref(), spec.arch.as_deref(), target) {
                    let bin_name = spec.name.as_deref().unwrap_or_else(|| {
                        let stripped = spec
                            .src
                            .strip_prefix("app:")
                            .or_else(|| spec.src.strip_prefix("tmp:"))
                            .unwrap_or(spec.src.as_str());
                        stripped.rsplit('/').next().unwrap_or(stripped)
                    });
                    let lower = bin_name.to_ascii_lowercase();
                    let stem = strip_win_ext(&lower);
                    published_bins.insert(lower);
                    published_bins.insert(stem);
                }
            }
            let is_owned_exec = |exec: &str| -> bool {
                if exec.starts_with("app:") {
                    return true;
                }
                let raw = exec.strip_prefix("bin:").unwrap_or(exec);
                let lower = raw.to_ascii_lowercase();
                let stem = strip_win_ext(&lower);
                published_bins.contains(&lower) || published_bins.contains(stem.as_str())
            };

            let mut unowned_service_refs = BTreeSet::new();
            for svc in self
                .install
                .services
                .iter()
                .chain(self.install.scheduled_tasks.iter())
                .filter(|s| matches_target(s.os.as_deref(), s.arch.as_deref(), target))
            {
                if !is_owned_exec(&svc.exec) {
                    unowned_service_refs.insert(svc.exec.clone());
                }
            }
            let mut unowned_launcher_refs = BTreeSet::new();
            for icon in &self.install.desktop_icons {
                if matches_target(icon.os.as_deref(), icon.arch.as_deref(), target)
                    && !is_owned_exec(&icon.exec)
                {
                    unowned_launcher_refs.insert(icon.exec.clone());
                }
            }
            for menu in &self.install.menu_entries {
                if matches_target(menu.os.as_deref(), menu.arch.as_deref(), target)
                    && !is_owned_exec(&menu.exec)
                {
                    unowned_launcher_refs.insert(menu.exec.clone());
                }
            }
            for ext in &self.install.file_extensions {
                if matches_target(ext.os.as_deref(), ext.arch.as_deref(), target)
                    && !is_owned_exec(&ext.exec)
                {
                    unowned_launcher_refs.insert(ext.exec.clone());
                }
            }

            let mut all_unowned = unowned_service_refs.clone();
            all_unowned.extend(unowned_launcher_refs);
            if !all_unowned.is_empty() {
                let category = if !unowned_service_refs.is_empty() {
                    DemandCategory::Service
                } else {
                    DemandCategory::DesktopIntegration
                };
                items.push(DemandItem {
                    category,
                    risk: DemandRisk::Medium,
                    summary:
                        "references executable(s) not published by this package's [install] bins"
                            .to_owned(),
                    detail: all_unowned.into_iter().collect::<Vec<_>>().join(", "),
                    declared: false,
                });
            }
        }

        let highest_risk = items
            .iter()
            .map(|i| i.risk)
            .max()
            .unwrap_or(DemandRisk::Low);

        DemandsReport {
            package_id: self.package.id.clone(),
            version: self.package.version.clone(),
            scope,
            target: target.clone(),
            items,
            highest_risk,
        }
    }
}

fn describe_trigger(trigger: &ServiceTrigger) -> (DemandCategory, DemandRisk, String) {
    match *trigger {
        ServiceTrigger::Always { keep_alive } => (
            DemandCategory::Service,
            DemandRisk::High,
            format!("continuous background service (keep_alive={keep_alive})"),
        ),
        ServiceTrigger::OnBoot => (
            DemandCategory::Service,
            DemandRisk::High,
            "startup task on system boot".to_owned(),
        ),
        ServiceTrigger::OnLogon => (
            DemandCategory::Service,
            DemandRisk::Medium,
            "startup task on user login".to_owned(),
        ),
        ServiceTrigger::Interval { seconds } => (
            DemandCategory::Scheduler,
            DemandRisk::Medium,
            format!("periodic scheduled task every {seconds}s"),
        ),
        ServiceTrigger::Daily { hour, minute } => (
            DemandCategory::Scheduler,
            DemandRisk::Medium,
            format!("daily scheduled task at {hour:02}:{minute:02}"),
        ),
        ServiceTrigger::Weekly {
            weekday,
            hour,
            minute,
        } => (
            DemandCategory::Scheduler,
            DemandRisk::Medium,
            format!(
                "weekly scheduled task on {} at {hour:02}:{minute:02}",
                weekday_label(weekday)
            ),
        ),
    }
}

fn scheduler_backend_label(os: TargetOs) -> &'static str {
    match os {
        TargetOs::Linux => "systemd unit/timer",
        TargetOs::Macos => "launchd plist",
        TargetOs::Windows => "Windows Task Scheduler XML",
        TargetOs::Any => "systemd / launchd / Windows Task Scheduler",
    }
}

fn weekday_label(weekday: u8) -> &'static str {
    match weekday {
        0 => "Sunday",
        1 => "Monday",
        2 => "Tuesday",
        3 => "Wednesday",
        4 => "Thursday",
        5 => "Friday",
        6 => "Saturday",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelget_core::{InstallScope, PackageId, TargetArch, TargetOs, TargetTriple};

    const HOSTILE_SUMMARY: &str =
        "safe \x1b[32mfake\x1b[0m \x1b]0;title\x07 \u{009B}2J\r\n  LOW  scope  safe \u{202E}evil";
    const HOSTILE_DETAIL: &str = "detail \x1b[31mred\x1b[0m\u{202E}";

    fn assert_no_raw_terminal_controls(output: &str) {
        for forbidden in [
            '\x1b', '\x07', '\u{009B}', '\r', '\u{202E}', '\u{2028}', '\u{2029}',
        ] {
            assert!(
                !output.contains(forbidden),
                "raw control U+{:04X} leaked into output:\n{output}",
                u32::from(forbidden)
            );
        }
    }

    fn hostile_report() -> DemandsReport {
        DemandsReport {
            package_id: PackageId::new("acme/tool").unwrap(),
            version: "1.0.0\x1b[2K\u{202E}".to_owned(),
            scope: InstallScope::User,
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            items: vec![DemandItem {
                category: DemandCategory::Network,
                risk: DemandRisk::Medium,
                summary: HOSTILE_SUMMARY.to_owned(),
                detail: HOSTILE_DETAIL.to_owned(),
                declared: true,
            }],
            highest_risk: DemandRisk::Medium,
        }
    }

    #[test]
    fn sanitize_terminal_text_escapes_controls_and_preserves_unicode() {
        let escaped = sanitize_terminal_text(
            "a\x1b[32mb\x07c\u{009B}2Jd\re\nf\tg\x7fh\u{202E}i\u{202D}j\u{2066}k\u{2028}l\u{2029}m",
        );
        assert_eq!(
            escaped,
            "a\\x1b[32mb\\x07c\\x9b2Jd\\x0de\\x0af\\x09g\\x7fh\\u{202e}i\\u{202d}j\\u{2066}k\\u{2028}l\\u{2029}m"
        );
        assert_eq!(
            sanitize_terminal_text("café · `code` Software\\NeoTales\\AdvancedVpkg"),
            "café · `code` Software\\NeoTales\\AdvancedVpkg"
        );
    }

    #[test]
    fn format_human_escapes_adversarial_manifest_fields() {
        let rendered = hostile_report().format_human();
        assert_no_raw_terminal_controls(&rendered);
        assert!(rendered.contains("\\x1b[2K\\u{202e}"), "{rendered}");
        assert!(
            rendered.contains("\\x1b[32mfake\\x1b[0m \\x1b]0;title\\x07 \\x9b2J\\x0d\\x0a  LOW  scope  safe \\u{202e}evil"),
            "{rendered}"
        );
        assert!(
            rendered.contains("detail \\x1b[31mred\\x1b[0m\\u{202e}"),
            "{rendered}"
        );
        assert!(
            !rendered
                .lines()
                .any(|line| line.trim_start().starts_with("LOW  scope  safe")),
            "forged line was injected:\n{rendered}"
        );
    }
}
