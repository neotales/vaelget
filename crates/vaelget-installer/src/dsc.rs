//! Machine profile planning and resumable convergence.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use vaelget_core::{CoreError, InstallScope, Outcome, PackageId, TargetTriple, sha256_hex};
use vaelget_manifest::{
    DesiredPackageSpec, EnsureState, MachineProfile, RebootBehavior, RebootPolicy,
};

/// Platform operations required at a reboot boundary.
pub trait RebootDriver {
    /// Returns whether the operating system has a reboot pending.
    fn os_reboot_pending(&self) -> bool;
    /// Arrange for the supplied command to resume a run after boot.
    fn schedule_resume_on_boot(
        &self,
        run_id: &str,
        resume_command: &[String],
        scope: InstallScope,
    ) -> Outcome<Option<String>>;
    /// Remove the resume-on-boot registration for a run.
    fn clear_resume_on_boot(&self, run_id: &str, scope: InstallScope) -> Outcome<()>;
    /// Request an operating-system reboot.
    fn trigger_reboot(&self, reason: &str) -> Outcome<()>;
}

/// Host reboot operations. Sandbox mode never invokes host integration.
pub struct PlatformRebootDriver {
    /// Prevents all host integration when true.
    pub sandboxed: bool,
    /// Optional directory for sandbox marker files.
    pub sandbox_dir: Option<PathBuf>,
}

/// Driver that never changes the host.
pub struct NoopRebootDriver;

impl RebootDriver for NoopRebootDriver {
    fn os_reboot_pending(&self) -> bool {
        false
    }
    fn schedule_resume_on_boot(
        &self,
        run_id: &str,
        _: &[String],
        _: InstallScope,
    ) -> Outcome<Option<String>> {
        Ok(Some(format!("sandbox:{run_id}")))
    }
    fn clear_resume_on_boot(&self, _: &str, _: InstallScope) -> Outcome<()> {
        Ok(())
    }
    fn trigger_reboot(&self, _: &str) -> Outcome<()> {
        Ok(())
    }
}

impl RebootDriver for PlatformRebootDriver {
    fn os_reboot_pending(&self) -> bool {
        if self.sandboxed {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            Path::new("/var/run/reboot-required").exists()
        }
        #[cfg(windows)]
        {
            use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            hklm.open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager")
                .is_ok_and(|key| key.get_raw_value("PendingFileRenameOperations").is_ok())
                || hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending").is_ok()
                || hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired").is_ok()
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            false
        }
    }
    fn schedule_resume_on_boot(
        &self,
        run_id: &str,
        resume_command: &[String],
        scope: InstallScope,
    ) -> Outcome<Option<String>> {
        if self.sandboxed {
            if let Some(dir) = &self.sandbox_dir {
                std::fs::create_dir_all(dir)?;
                let marker = dir.join(format!("resume-{}.json", safe_run_id(run_id)));
                std::fs::write(
                    marker,
                    serde_json::to_vec(resume_command)
                        .map_err(|e| CoreError::Installer(e.to_string()))?,
                )?;
            }
            return Ok(Some(format!("sandbox:{run_id}")));
        }
        let command = resume_command
            .iter()
            .map(|part| format!("'{}'", part.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
        #[cfg(target_os = "linux")]
        {
            let (base, suffix) = if scope == InstallScope::Global {
                (PathBuf::from("/etc/systemd/system"), "system")
            } else {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .ok_or_else(|| CoreError::Installer("HOME is not set".into()))?;
                (home.join(".config/systemd/user"), "user")
            };
            std::fs::create_dir_all(&base)?;
            let unit_name = format!("vaelget-resume-{}.service", safe_run_id(run_id));
            let path = base.join(&unit_name);
            std::fs::write(
                &path,
                format!(
                    "[Unit]\nDescription=Resume vaelget run {run_id}\n[Service]\nType=oneshot\nExecStart={command}\n[Install]\nWantedBy=default.target\n"
                ),
            )?;
            let wants = base.join("default.target.wants");
            std::fs::create_dir_all(&wants)?;
            let link = wants.join(unit_name);
            if !link.exists() {
                std::os::unix::fs::symlink(&path, link)?;
            }
            Ok(Some(format!("systemd:{suffix}:{}", path.display())))
        }
        #[cfg(target_os = "macos")]
        {
            let _ = scope;
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| CoreError::Installer("HOME is not set".into()))?;
            let dir = home.join("Library/LaunchAgents");
            std::fs::create_dir_all(&dir)?;
            let path = dir.join(format!("com.vaelget.resume.{}.plist", safe_run_id(run_id)));
            let args = resume_command
                .iter()
                .map(|s| format!("<string>{}</string>", xml_escape(s)))
                .collect::<String>();
            std::fs::write(
                &path,
                format!(
                    "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Label</key><string>com.vaelget.resume.{}</string><key>ProgramArguments</key><array>{args}</array><key>RunAtLoad</key><true/></dict></plist>",
                    safe_run_id(run_id)
                ),
            )?;
            Ok(Some(format!("launch-agent:{}", path.display())))
        }
        #[cfg(windows)]
        {
            use winreg::{
                RegKey,
                enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE},
            };
            let (root, key_path, label) = if scope == InstallScope::Global {
                (
                    RegKey::predef(HKEY_LOCAL_MACHINE),
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKLM",
                )
            } else {
                (
                    RegKey::predef(HKEY_CURRENT_USER),
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "HKCU",
                )
            };
            let (key, _) = root.create_subkey(key_path)?;
            let name = format!("VaelgetResume_{}", safe_run_id(run_id));
            key.set_value(&name, &command)?;
            Ok(Some(format!("runonce:{label}:{name}")))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (run_id, command, scope);
            Err(CoreError::Installer(
                "resume-on-boot is unsupported on this platform".into(),
            ))
        }
    }
    fn clear_resume_on_boot(&self, run_id: &str, scope: InstallScope) -> Outcome<()> {
        if self.sandboxed {
            if let Some(dir) = &self.sandbox_dir {
                match std::fs::remove_file(dir.join(format!("resume-{}.json", safe_run_id(run_id))))
                {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(())
        } else {
            #[cfg(target_os = "linux")]
            {
                let base = if scope == InstallScope::Global {
                    PathBuf::from("/etc/systemd/system")
                } else {
                    std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .ok_or_else(|| CoreError::Installer("HOME is not set".into()))?
                        .join(".config/systemd/user")
                };
                let unit = format!("vaelget-resume-{}.service", safe_run_id(run_id));
                remove_if_exists(&base.join("default.target.wants").join(&unit))?;
                remove_if_exists(&base.join(unit))
            }
            #[cfg(target_os = "macos")]
            {
                let path = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .ok_or_else(|| CoreError::Installer("HOME is not set".into()))?
                    .join("Library/LaunchAgents")
                    .join(format!("com.vaelget.resume.{}.plist", safe_run_id(run_id)));
                remove_if_exists(&path)
            }
            #[cfg(windows)]
            {
                use winreg::{
                    RegKey,
                    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE},
                };
                let root = RegKey::predef(if scope == InstallScope::Global {
                    HKEY_LOCAL_MACHINE
                } else {
                    HKEY_CURRENT_USER
                });
                let key = match root.open_subkey_with_flags(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    winreg::enums::KEY_WRITE,
                ) {
                    Ok(key) => key,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(e.into()),
                };
                match key.delete_value(format!("VaelgetResume_{}", safe_run_id(run_id))) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.into()),
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            {
                let _ = (run_id, scope);
                Err(CoreError::Installer(
                    "resume-on-boot is unsupported on this platform".into(),
                ))
            }
        }
    }
    fn trigger_reboot(&self, _: &str) -> Outcome<()> {
        if self.sandboxed {
            return Ok(());
        }
        #[cfg(windows)]
        let status = std::process::Command::new("shutdown")
            .args(["/r", "/t", "0"])
            .stdout(Stdio::from(std::io::stderr()))
            .status()?;
        #[cfg(not(windows))]
        let status = std::process::Command::new("shutdown")
            .args(["-r", "now"])
            .stdout(Stdio::from(std::io::stderr()))
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(CoreError::Installer(format!(
                "reboot command failed: {status}"
            )))
        }
    }
}

fn safe_run_id(run_id: &str) -> String {
    run_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn remove_if_exists(path: &Path) -> Outcome<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Action selected for a desired package step.
pub enum DscStepAction {
    /// Install a missing package.
    Install,
    /// Upgrade an installed package.
    Upgrade,
    /// Remove an installed package.
    Remove,
    /// No change is required.
    AlreadyConverged,
    /// The desired step does not match this target OS or architecture.
    SkipOsMismatch,
}

#[derive(Clone, Debug, PartialEq)]
/// One package operation in a machine convergence plan.
pub struct DscPlannedStep {
    /// Zero-based position in the ordered plan.
    pub seq: usize,
    /// Desired package identifier.
    pub id: PackageId,
    /// Resolved installation scope.
    pub scope: InstallScope,
    /// Desired presence state.
    pub ensure: EnsureState,
    /// Action selected during planning.
    pub action: DscStepAction,
    /// Installed version, if present.
    pub current_version: Option<String>,
    /// Requested version, if specified.
    pub target_version: Option<String>,
    /// Reboot handling requested by the package.
    pub reboot_behavior: RebootBehavior,
    /// Optional reboot explanation.
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
/// Validated, dependency-ordered machine plan.
pub struct DscPlan {
    /// Identifier of the source machine profile.
    pub profile_id: PackageId,
    /// SHA-256 digest of the serialized profile.
    pub profile_sha256: String,
    /// Dependency-ordered planned package steps.
    pub steps: Vec<DscPlannedStep>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
/// Result returned by a step executor.
pub struct DscStepResult {
    /// Optional executor-provided detail.
    pub detail: Option<String>,
    /// Whether this execution requires a reboot.
    pub reboot_required: bool,
    /// Optional explanation for the reboot.
    pub reboot_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Persisted status of an individual plan step.
pub enum DscStepStatus {
    /// Not yet executed.
    Pending,
    /// Successfully executed.
    Completed,
    /// Intentionally not executed.
    Skipped,
    /// Completed at a reboot boundary.
    RebootPending,
    /// Execution failed.
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Persisted status of a convergence run.
pub enum DscRunStatus {
    /// Currently converging.
    Running,
    /// Paused until a reboot.
    AwaitingReboot,
    /// All steps have been processed.
    Completed,
    /// The run failed.
    Failed,
}

/// Persistence implementations must commit each method before returning.
pub trait DscCheckpointStore {
    /// Persist a new run and its plan.
    fn create_run(&mut self, options: &DscExecuteOptions, plan: &DscPlan) -> Outcome<()>;
    /// Load a saved plan and per-step status.
    fn load_run(
        &self,
        run_id: &str,
    ) -> Outcome<Option<(DscPlan, BTreeMap<PackageId, DscStepStatus>)>>;
    /// Persist a step status and any reboot boundary.
    fn update_step(
        &mut self,
        run_id: &str,
        step: &DscPlannedStep,
        status: DscStepStatus,
        detail: Option<&str>,
        reboot_triggered: bool,
    ) -> Outcome<()>;
    /// Persist the overall run status.
    fn update_run_status(
        &mut self,
        run_id: &str,
        status: DscRunStatus,
        reason: Option<&str>,
    ) -> Outcome<()>;
}

/// Inspects and executes planned package steps.
pub trait DscStepExecutor {
    /// Inspect current state and choose the corresponding action.
    fn inspect_step(
        &self,
        spec: &DesiredPackageSpec,
        resolved_scope: InstallScope,
        target: &TargetTriple,
    ) -> Outcome<(DscStepAction, Option<String>, Option<String>)>;
    /// Execute a planned step.
    fn execute_step(
        &mut self,
        step: &DscPlannedStep,
        spec: &DesiredPackageSpec,
    ) -> Outcome<DscStepResult>;
}

#[derive(Clone, Debug)]
/// Controls run creation, reboot handling, and resume behavior.
pub struct DscExecuteOptions {
    /// Stable identifier for this convergence run.
    pub run_id: String,
    /// Optional source profile path.
    pub profile_path: Option<String>,
    /// Policy for handling required reboots.
    pub reboot_policy: RebootPolicy,
    /// Resume an existing checkpoint instead of creating a run.
    pub resume: bool,
    /// Register boot-time continuation at reboot boundaries.
    pub schedule_resume_on_boot: bool,
    /// Command used by the boot-time continuation.
    pub resume_command: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Result of executing or pausing a machine convergence plan.
pub enum DscExecutionOutcome {
    /// The plan completed without stopping for a reboot.
    Converged {
        /// Stable run identifier.
        run_id: String,
        /// Number of executed package steps.
        applied: usize,
        /// Number of skipped or previously completed steps.
        skipped: usize,
        /// Whether any step recommended a reboot.
        reboot_recommended: bool,
        /// Reasons supplied for recommended reboots.
        reboot_reasons: Vec<String>,
    },
    /// Execution paused at a reboot boundary.
    RebootRequired {
        /// Stable run identifier.
        run_id: String,
        /// Identifier of the step completed before pausing.
        completed_step_id: PackageId,
        /// Number of steps left in the plan.
        remaining_steps: usize,
        /// Explanation for the reboot.
        reason: String,
        /// Resume registration returned by the driver.
        resume_scheduled: Option<String>,
        /// Whether this run requested the reboot.
        reboot_triggered: bool,
    },
}

/// Validate and order the profile, including target-mismatched steps.
pub fn plan_machine_profile(
    profile: &MachineProfile,
    target: &TargetTriple,
    executor: &impl DscStepExecutor,
) -> Outcome<DscPlan> {
    profile.validate()?;
    let mut done = BTreeSet::new();
    let mut steps = Vec::new();
    while done.len() < profile.packages.len() {
        let spec = profile
            .packages
            .iter()
            .find(|p| !done.contains(&p.id) && p.depends_on.iter().all(|d| done.contains(d)))
            .expect("validated graph");
        done.insert(spec.id.clone());
        let scope = spec.scope.unwrap_or(profile.defaults.scope);
        let matches = spec
            .os
            .as_ref()
            .is_none_or(|v| v.iter().any(|x| x.matches(target.os)))
            && spec
                .arch
                .as_ref()
                .is_none_or(|v| v.iter().any(|x| x.matches(target.arch)));
        let (action, current_version, target_version) = if matches {
            executor.inspect_step(spec, scope, target)?
        } else {
            (DscStepAction::SkipOsMismatch, None, None)
        };
        steps.push(DscPlannedStep {
            seq: steps.len(),
            id: spec.id.clone(),
            scope,
            ensure: spec.ensure,
            action,
            current_version,
            target_version,
            reboot_behavior: spec.reboot,
            reason: spec.reboot_reason.clone(),
        });
    }
    let serialized =
        serde_json::to_vec(profile).map_err(|e| CoreError::Installer(e.to_string()))?;
    Ok(DscPlan {
        profile_id: profile.machine.id.clone(),
        profile_sha256: sha256_hex(&serialized),
        steps,
    })
}

/// Execute a plan, persisting the reboot boundary before invoking the driver.
pub fn execute_machine_profile(
    profile: &MachineProfile,
    plan: &DscPlan,
    options: &DscExecuteOptions,
    store: &mut impl DscCheckpointStore,
    executor: &mut impl DscStepExecutor,
    driver: &impl RebootDriver,
) -> Outcome<DscExecutionOutcome> {
    let serialized =
        serde_json::to_vec(profile).map_err(|e| CoreError::Installer(e.to_string()))?;
    if plan.profile_id != profile.machine.id || plan.profile_sha256 != sha256_hex(&serialized) {
        return Err(CoreError::Installer("profile does not match plan".into()));
    }
    let statuses = if options.resume {
        let (saved, statuses) = store
            .load_run(&options.run_id)?
            .ok_or_else(|| CoreError::Installer("DSC run not found".into()))?;
        if saved.profile_id != plan.profile_id
            || saved.profile_sha256 != plan.profile_sha256
            || saved.steps.len() != plan.steps.len()
            || saved.steps.iter().zip(&plan.steps).any(|(saved, planned)| {
                (saved.seq, &saved.id, saved.scope, saved.ensure)
                    != (planned.seq, &planned.id, planned.scope, planned.ensure)
            })
        {
            return Err(CoreError::Installer(
                "DSC checkpoint does not match plan".into(),
            ));
        }
        store.update_run_status(&options.run_id, DscRunStatus::Running, None)?;
        statuses
    } else {
        store.create_run(options, plan)?;
        BTreeMap::new()
    };
    let mut applied = 0;
    let mut skipped = 0;
    let mut reasons = Vec::new();
    for (index, step) in plan.steps.iter().enumerate() {
        if matches!(
            statuses.get(&step.id),
            Some(DscStepStatus::Completed | DscStepStatus::Skipped)
        ) {
            skipped += 1;
            continue;
        }
        let spec = profile
            .packages
            .iter()
            .find(|p| p.id == step.id)
            .ok_or_else(|| CoreError::Installer("plan step missing from profile".into()))?;
        if matches!(
            step.action,
            DscStepAction::AlreadyConverged | DscStepAction::SkipOsMismatch
        ) {
            store.update_step(&options.run_id, step, DscStepStatus::Skipped, None, false)?;
            skipped += 1;
            continue;
        }
        let result = match executor.execute_step(step, spec) {
            Ok(result) => result,
            Err(err) => {
                store.update_step(
                    &options.run_id,
                    step,
                    DscStepStatus::Failed,
                    Some(&err.to_string()),
                    false,
                )?;
                store.update_run_status(&options.run_id, DscRunStatus::Failed, None)?;
                return Err(err);
            }
        };
        applied += 1;
        let reboot = step.reboot_behavior == RebootBehavior::Required
            || result.reboot_required
            || (step.reboot_behavior == RebootBehavior::IfRequired && driver.os_reboot_pending());
        let reason = result
            .reboot_reason
            .or_else(|| step.reason.clone())
            .unwrap_or_else(|| format!("{} requires a reboot", step.id));
        let remaining = plan.steps.len() - index - 1;
        let stop = reboot
            && options.reboot_policy != RebootPolicy::Never
            && (remaining > 0 || step.reboot_behavior == RebootBehavior::Required);
        store.update_step(
            &options.run_id,
            step,
            DscStepStatus::Completed,
            result.detail.as_deref(),
            stop,
        )?;
        if reboot {
            reasons.push(reason.clone());
        }
        if stop {
            store.update_run_status(
                &options.run_id,
                DscRunStatus::AwaitingReboot,
                Some(&reason),
            )?;
            let scheduled = if options.schedule_resume_on_boot {
                driver.schedule_resume_on_boot(
                    &options.run_id,
                    &options.resume_command,
                    step.scope,
                )?
            } else {
                None
            };
            let triggered = options.reboot_policy == RebootPolicy::Auto;
            if triggered {
                driver.trigger_reboot(&reason)?;
            }
            return Ok(DscExecutionOutcome::RebootRequired {
                run_id: options.run_id.clone(),
                completed_step_id: step.id.clone(),
                remaining_steps: remaining,
                reason,
                resume_scheduled: scheduled,
                reboot_triggered: triggered,
            });
        }
    }
    if options.resume && options.schedule_resume_on_boot {
        for scope in [
            InstallScope::Project,
            InstallScope::User,
            InstallScope::Global,
        ] {
            if plan.steps.iter().any(|step| step.scope == scope) {
                driver.clear_resume_on_boot(&options.run_id, scope)?;
            }
        }
    }
    store.update_run_status(&options.run_id, DscRunStatus::Completed, None)?;
    Ok(DscExecutionOutcome::Converged {
        run_id: options.run_id.clone(),
        applied,
        skipped,
        reboot_recommended: !reasons.is_empty(),
        reboot_reasons: reasons,
    })
}
