//! Structured capability demands analysis and user-facing audit report
//! so users and host tools (`vget`, `vaelhearth`) can review everything a
//! package asks to touch (services, scheduled tasks, registry, folder ACLs,
//! scripts, environment/PATH, network fetches, and user/machine scope)
//! before installing.

use std::fmt::Write;

use serde::{Deserialize, Serialize};
use vaelget_core::{InstallScope, PackageId, TargetOs, TargetTriple};

use crate::action::{RegistryHive, ServiceTrigger};
use crate::compiler::matches_target;
use crate::schema::{PackageKind, VaelManifest};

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
    /// Installation privilege scope (`user` vs `machine`).
    Scope,
    /// Persistent background OS daemon/service (`systemd`, `launchd`, Windows logon/boot task).
    Service,
    /// Periodic or calendar scheduled task (`systemd` timer, `launchd`, Windows Task Scheduler).
    Scheduler,
    /// Constrained JS/TS install or uninstall script (`vaeljs-lite`).
    Script,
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
            Self::Scope => "scope",
            Self::Service => "service",
            Self::Scheduler => "scheduler",
            Self::Script => "script",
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

impl DemandsReport {
    /// Returns `true` if any demand item is rated [`DemandRisk::High`].
    pub fn has_high_risk(&self) -> bool {
        self.highest_risk == DemandRisk::High
    }

    /// Formats a clear multi-line report for terminal review (`vget demands`, `plan`, `install`).
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Demands for {} {} [scope: {}, target: {}, max risk: {}]:",
            self.package_id,
            self.version,
            self.scope.display_label(),
            self.target,
            self.highest_risk.as_str()
        );
        for item in &self.items {
            let tag = if item.declared {
                "declared"
            } else {
                "inferred"
            };
            let _ = writeln!(
                out,
                "  - [{}] {}: {} ({}; {})",
                item.risk.as_str().to_uppercase(),
                item.category.label(),
                item.summary,
                item.detail,
                tag
            );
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

        // 1. Scope / Machine requirement
        let uses_hklm = self
            .install
            .win_registry
            .iter()
            .filter(|r| matches_target(r.os.as_deref(), r.arch.as_deref(), target))
            .any(|r| r.hive == RegistryHive::Hklm);
        let machine_required = self.demands.machine || uses_hklm;
        if scope == InstallScope::Global || machine_required {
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
                summary: "runs constrained QuickJS (VirtualFs) installer script".to_owned(),
                detail,
                declared: self.demands.script,
            });
        }

        // 4. OS Services & Scheduled Tasks (systemd / launchd / Windows Task Scheduler)
        let matching_services: Vec<_> = self
            .install
            .services
            .iter()
            .filter(|s| matches_target(s.os.as_deref(), s.arch.as_deref(), target))
            .collect();
        if self.demands.services || !matching_services.is_empty() {
            if matching_services.is_empty() {
                items.push(DemandItem {
                    category: DemandCategory::Service,
                    risk: DemandRisk::High,
                    summary: "grants OS service / scheduled task registration capability"
                        .to_owned(),
                    detail: format!("backend: {}", scheduler_backend_label(target.os)),
                    declared: true,
                });
            }
            for svc in matching_services {
                let (category, risk, schedule_desc) = match svc.trigger {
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
                };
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
        if !active_integrations.is_empty() {
            items.push(DemandItem {
                category: DemandCategory::DesktopIntegration,
                risk: DemandRisk::Low,
                summary: "registers OS desktop, shell, or user-facing assets".to_owned(),
                detail: active_integrations.join(", "),
                declared: false,
            });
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
