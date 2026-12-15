//! Machine profile planning and resumable convergence.
use std::collections::BTreeMap;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::Path;
use std::path::PathBuf;
use std::process::Stdio;
use vaelget_core::{CoreError, InstallScope, Outcome, PackageId, TargetTriple, sha256_hex};
use vaelget_manifest::{
    DesiredPackageSpec, EnsureState, MachineProfile, RebootBehavior, RebootPolicy,
};

/// Platform operations required at a reboot boundary.
pub trait RebootDriver {
    /// Whether registration and reboot operations are isolated from the host.
    fn sandboxed(&self) -> bool {
        false
    }
    /// Returns a stable identifier for this boot if the platform exposes one.
    fn boot_id(&self) -> Option<String> {
        None
    }
    /// Ask whether to reboot now. Non-interactive drivers defer by default.
    fn prompt_reboot(&self, _reason: &str) -> Outcome<bool> {
        Ok(false)
    }
    /// Check whether unattended execution can preserve the requested scope.
    fn validate_resume_scope(&self, _scope: InstallScope) -> Outcome<()> {
        Ok(())
    }
    /// Returns whether the operating system has a reboot pending.
    fn os_reboot_pending(&self) -> bool;
    /// Arrange for the supplied command to resume a run after boot.
    fn schedule_resume_on_boot(
        &self,
        run_id: &str,
        resume_command: &[String],
        scope: InstallScope,
    ) -> Outcome<Option<String>>;
    /// Remove exactly the named registration, succeeding if it is already absent.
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
    fn sandboxed(&self) -> bool {
        true
    }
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
    fn sandboxed(&self) -> bool {
        self.sandboxed
    }

    fn boot_id(&self) -> Option<String> {
        #[cfg(target_os = "linux")]
        if !self.sandboxed {
            return std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .ok()
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty());
        }
        None
    }

    fn validate_resume_scope(&self, scope: InstallScope) -> Outcome<()> {
        if !self.sandboxed && !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            return Err(CoreError::Installer(
                "resume-on-boot is unsupported on this platform".into(),
            ));
        }
        if !self.sandboxed && scope == InstallScope::Global && !cfg!(target_os = "linux") {
            return Err(CoreError::Installer(
                "global resume-on-boot cannot preserve elevation on this platform".into(),
            ));
        }
        Ok(())
    }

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
        validate_resume_argument(run_id)?;
        for arg in resume_command {
            validate_resume_argument(arg)?;
        }
        if resume_command.is_empty() {
            return Err(CoreError::Installer("resume command is empty".into()));
        }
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
        self.validate_resume_scope(scope)?;
        #[cfg(target_os = "linux")]
        {
            let command = resume_command
                .iter()
                .map(|part| quote_systemd_argument(part))
                .collect::<Outcome<Vec<_>>>()?
                .join(" ");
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
                    "[Unit]\nDescription=Resume vaelget run {}\n[Service]\nType=oneshot\nExecStart={command}\n[Install]\nWantedBy=default.target\n",
                    safe_run_id(run_id)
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
            let command = resume_command
                .iter()
                .map(|part| quote_windows_argument(part))
                .collect::<Outcome<Vec<_>>>()?
                .join(" ");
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
            let _ = (run_id, resume_command, scope);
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
                let _ = scope;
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

fn validate_resume_argument(value: &str) -> Outcome<()> {
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(CoreError::Installer(
            "resume arguments must not contain CR, LF, or NUL".into(),
        ));
    }
    Ok(())
}

/// Encode one argument for a systemd ExecStart command, without invoking a shell.
pub fn quote_systemd_argument(value: &str) -> Outcome<String> {
    validate_resume_argument(value)?;
    Ok(format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "$$")
            .replace('%', "%%")
    ))
}

/// Encode one argument using Windows command-line parsing rules.
pub fn quote_windows_argument(value: &str) -> Outcome<String> {
    validate_resume_argument(value)?;
    let mut result = String::from("\"");
    let mut slashes = 0;
    for c in value.chars() {
        if c == '\\' {
            slashes += 1;
        } else {
            if c == '"' {
                result.push_str(&"\\".repeat(slashes * 2 + 1));
            } else {
                result.push_str(&"\\".repeat(slashes));
            }
            result.push(c);
            slashes = 0;
        }
    }
    result.push_str(&"\\".repeat(slashes * 2));
    result.push('"');
    Ok(result)
}

#[cfg(test)]
mod quoting_tests {
    use super::{quote_systemd_argument, quote_windows_argument};

    #[test]
    fn platform_argument_quoting_and_control_characters() {
        assert_eq!(
            quote_systemd_argument("a b\\\"%$").unwrap(),
            "\"a b\\\\\\\"%%$$\""
        );
        assert_eq!(
            quote_windows_argument("a b\\\"%$\\").unwrap(),
            "\"a b\\\\\\\"%$\\\\\""
        );
        for value in ["a\nb", "a\rb", "a\0b"] {
            assert!(quote_systemd_argument(value).is_err());
            assert!(quote_windows_argument(value).is_err());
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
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
    profile_id: PackageId,
    profile_sha256: String,
    target_triple: String,
    steps: Vec<DscPlannedStep>,
}

impl DscPlan {
    /// Identifier of the source machine profile.
    pub fn profile_id(&self) -> &PackageId {
        &self.profile_id
    }

    /// SHA-256 digest of the serialized profile.
    pub fn profile_sha256(&self) -> &str {
        &self.profile_sha256
    }

    /// Platform selected when planning.
    pub fn target_triple(&self) -> &str {
        &self.target_triple
    }

    /// Dependency-ordered planned package steps.
    pub fn steps(&self) -> &[DscPlannedStep] {
        &self.steps
    }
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
    /// The executor may have applied external changes.
    Running,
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

/// Saved run identity, original plan steps, and current execution state.
pub struct DscCheckpoint {
    /// Identifier of the original profile.
    pub profile_id: PackageId,
    /// Digest of the original profile.
    pub profile_sha256: String,
    /// Platform selected by the original plan.
    pub target_triple: String,
    /// Original steps in plan order, including their resolved versions.
    pub steps: Vec<DscPlannedStep>,
    /// Most recent status of each step.
    pub statuses: BTreeMap<PackageId, DscStepStatus>,
    /// Most recent status of the run.
    pub status: DscRunStatus,
    /// Boot identity recorded with the last reboot boundary, if available.
    pub boot_id: Option<String>,
    /// Exact scope of the outstanding registration, if any.
    pub resume_scope: Option<InstallScope>,
}

/// Durable metadata for an awaiting-reboot transition.
pub struct DscRebootBoundary<'a> {
    /// Explanation for pausing at this step.
    pub reason: &'a str,
    /// Boot identity before reboot, if available.
    pub boot_id: Option<&'a str>,
    /// Scope to retain for idempotent registration cleanup.
    pub resume_scope: Option<InstallScope>,
}

/// Persistence implementations must commit each method before returning.
pub trait DscCheckpointStore {
    /// Persist a new run and its plan.
    fn create_run(&mut self, options: &DscExecuteOptions, plan: &DscPlan) -> Outcome<()>;
    /// Load a saved plan and per-step status.
    fn load_run(&self, run_id: &str) -> Outcome<Option<DscCheckpoint>>;
    /// Persist a step status without changing its original planned identity.
    fn update_step(
        &mut self,
        run_id: &str,
        step: &DscPlannedStep,
        status: DscStepStatus,
        detail: Option<&str>,
        reboot_triggered: bool,
    ) -> Outcome<()>;
    /// Atomically commit step completion and the run's awaiting-reboot metadata.
    fn record_step_and_status(
        &mut self,
        run_id: &str,
        step: &DscPlannedStep,
        detail: Option<&str>,
        boundary: &DscRebootBoundary<'_>,
    ) -> Outcome<()>;
    /// Persist the overall run status. Keep the registration scope until completion.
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
    /// Check convergence of a previously completed or skipped step on resume.
    fn verify_completed_step(
        &self,
        original: &DscPlannedStep,
        current: &DscPlannedStep,
        _spec: &DesiredPackageSpec,
    ) -> bool {
        (current.action == DscStepAction::SkipOsMismatch && original.action == current.action)
            || (current.action == DscStepAction::AlreadyConverged
                && original
                    .target_version
                    .as_ref()
                    .is_none_or(|version| current.current_version.as_ref() == Some(version)))
    }
    /// Execute a planned step. An interrupted effect may be retried; implementations
    /// must inspect current state before repeating a non-idempotent effect.
    fn execute_step(
        &mut self,
        step: &DscPlannedStep,
        spec: &DesiredPackageSpec,
    ) -> Outcome<DscStepResult>;
}

#[derive(Clone, Debug, Default)]
/// Controls run creation, reboot handling, and resume behavior.
pub struct DscExecuteOptions {
    /// Stable identifier for this convergence run.
    pub run_id: String,
    /// Optional source profile path.
    pub profile_path: Option<String>,
    /// Optional profile section (`--section`) used for this run, persisted
    /// so manual resume can recover it.
    pub profile_section: Option<String>,
    /// Policy for handling required reboots.
    pub reboot_policy: RebootPolicy,
    /// Resume an existing checkpoint instead of creating a run.
    pub resume: bool,
    /// Allow resume on the same boot even if a reboot is still required.
    pub ignore_reboot_barrier: bool,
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

/// Reject an awaiting-reboot checkpoint from the current boot unless overridden.
pub fn verify_dsc_reboot_barrier(
    saved_boot: Option<&str>,
    ignore_reboot_barrier: bool,
    driver: &impl RebootDriver,
) -> Outcome<()> {
    if !ignore_reboot_barrier
        && let Some(saved_boot) = saved_boot
        && driver.boot_id().as_deref() == Some(saved_boot)
    {
        return Err(CoreError::Installer(
            "DSC run is awaiting a reboot; reboot first or pass --ignore-reboot-barrier".into(),
        ));
    }
    Ok(())
}

/// Validate and order the profile. Steps with filtered prerequisites are also skipped.
///
/// Delegates to [`plan_machine_profile_with_default_scope`] using
/// `profile.defaults.scope` as the default scope, so `profile_sha256` is
/// identical to planning with that scope explicitly.
pub fn plan_machine_profile(
    profile: &MachineProfile,
    target: &TargetTriple,
    executor: &impl DscStepExecutor,
) -> Outcome<DscPlan> {
    plan_machine_profile_with_default_scope(profile, target, profile.defaults.scope, executor)
}

/// Validate and order the profile using `default_scope` for packages that omit
/// an explicit scope. Provider-aware resolution may override `default_scope`
/// for providers that do not support it. Steps with filtered prerequisites
/// are also skipped.
pub fn plan_machine_profile_with_default_scope(
    profile: &MachineProfile,
    target: &TargetTriple,
    default_scope: InstallScope,
    executor: &impl DscStepExecutor,
) -> Outcome<DscPlan> {
    let mut steps = Vec::new();
    let mut filtered = std::collections::BTreeSet::new();
    for spec in profile.ordered_packages()? {
        let scope = spec.effective_scope(default_scope)?;
        let matches = spec
            .os
            .as_ref()
            .is_none_or(|v| v.iter().any(|x| x.matches(target.os)))
            && spec
                .arch
                .as_ref()
                .is_none_or(|v| v.iter().any(|x| x.matches(target.arch)));
        let (action, current_version, target_version) =
            if matches && !spec.depends_on.iter().any(|id| filtered.contains(id)) {
                executor.inspect_step(spec, scope, target)?
            } else {
                filtered.insert(spec.id.clone());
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
        target_triple: target.to_string(),
        steps,
    })
}

/// Execute a plan from [`plan_machine_profile`]. Resume verifies profile, target,
/// and step identity before applying remaining work. The reboot checkpoint is
/// committed before registration, prompt, or reboot; a resumed run removes its
/// saved registration before reporting completion. Callers must serialize
/// executions of the same run, including manual and unattended resumes.
///
/// Use the same run ID, profile, and target to resume. Replan so completed
/// steps can be checked against current state:
///
/// ```
/// use vaelget_core::{Outcome, TargetTriple};
/// use vaelget_installer::{
///     DscCheckpointStore, DscExecuteOptions, DscExecutionOutcome, DscStepExecutor,
///     RebootDriver, execute_machine_profile, plan_machine_profile,
/// };
/// use vaelget_manifest::MachineProfile;
///
/// fn converge(
///     profile: &MachineProfile,
///     options: &DscExecuteOptions,
///     store: &mut impl DscCheckpointStore,
///     executor: &mut impl DscStepExecutor,
///     driver: &impl RebootDriver,
/// ) -> Outcome<DscExecutionOutcome> {
///     let plan = plan_machine_profile(profile, &TargetTriple::current(), executor)?;
///     execute_machine_profile(profile, &plan, options, store, executor, driver)
/// }
/// ```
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
    let specs: BTreeMap<_, _> = profile
        .packages
        .iter()
        .map(|spec| (&spec.id, spec))
        .collect();
    let (statuses, resume_scope) = if options.resume {
        let saved = store
            .load_run(&options.run_id)?
            .ok_or_else(|| CoreError::Installer("DSC run not found".into()))?;
        if saved.profile_id != plan.profile_id
            || saved.profile_sha256 != plan.profile_sha256
            || saved.target_triple != plan.target_triple
            || saved.steps.len() != plan.steps.len()
            || saved.steps.iter().zip(&plan.steps).any(|(saved, planned)| {
                (saved.seq, &saved.id, saved.scope, saved.ensure)
                    != (planned.seq, &planned.id, planned.scope, planned.ensure)
            })
        {
            return Err(CoreError::Installer(
                "DSC checkpoint does not match plan or target triple".into(),
            ));
        }
        if saved.status == DscRunStatus::AwaitingReboot {
            verify_dsc_reboot_barrier(
                saved.boot_id.as_deref(),
                options.ignore_reboot_barrier,
                driver,
            )?;
        }
        for (original, step) in saved.steps.iter().zip(&plan.steps) {
            if matches!(
                saved.statuses.get(&step.id),
                Some(DscStepStatus::Completed | DscStepStatus::Skipped)
            ) {
                if !executor.verify_completed_step(original, step, specs[&step.id]) {
                    return Err(CoreError::Installer(format!(
                        "DSC completed step {} no longer matches the desired state",
                        step.id
                    )));
                }
            } else if (original.action, &original.target_version)
                != (step.action, &step.target_version)
                && !(step.action == DscStepAction::AlreadyConverged
                    && executor.verify_completed_step(original, step, specs[&step.id]))
            {
                return Err(CoreError::Installer(format!(
                    "DSC remaining step {} changed action or resolved version since checkpoint",
                    step.id
                )));
            }
        }
        store.update_run_status(&options.run_id, DscRunStatus::Running, None)?;
        (saved.statuses, saved.resume_scope)
    } else {
        store.create_run(options, plan)?;
        (BTreeMap::new(), None)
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
        let spec = specs
            .get(&step.id)
            .ok_or_else(|| CoreError::Installer("plan step missing from profile".into()))?;
        let recovered_effect = step.action == DscStepAction::AlreadyConverged
            && matches!(
                statuses.get(&step.id),
                Some(DscStepStatus::Running | DscStepStatus::Failed)
            );
        if !recovered_effect
            && matches!(
                step.action,
                DscStepAction::AlreadyConverged | DscStepAction::SkipOsMismatch
            )
        {
            store.update_step(&options.run_id, step, DscStepStatus::Skipped, None, false)?;
            skipped += 1;
            continue;
        }
        let result = if recovered_effect {
            DscStepResult {
                reboot_required: true,
                reboot_reason: Some(format!(
                    "{} converged during an interrupted operation; its reboot requirement is unknown",
                    step.id
                )),
                ..Default::default()
            }
        } else {
            store.update_step(&options.run_id, step, DscStepStatus::Running, None, false)?;
            match executor.execute_step(step, spec) {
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
        let stop = reboot && options.reboot_policy != RebootPolicy::Never;
        if reboot {
            reasons.push(reason.clone());
        }
        if stop {
            let registration_scope = resume_scope.unwrap_or(step.scope);
            let unsafe_registration = options.schedule_resume_on_boot
                && !driver.sandboxed()
                && plan.steps.iter().any(|planned| {
                    planned.action != DscStepAction::SkipOsMismatch
                        && planned.scope != registration_scope
                });
            let registration_check = if unsafe_registration {
                Err(CoreError::Installer(
                    "cannot schedule unattended resume across installation scopes".into(),
                ))
            } else if options.schedule_resume_on_boot {
                driver.validate_resume_scope(registration_scope)
            } else {
                Ok(())
            };
            let schedule = options.schedule_resume_on_boot && registration_check.is_ok();
            let boot_id = driver.boot_id();
            let mut boundary = DscRebootBoundary {
                reason: &reason,
                boot_id: boot_id.as_deref(),
                // Record the intended scope before creating the external registration.
                // Cleanup is idempotent if registration fails or is interrupted.
                resume_scope: resume_scope.or(schedule.then_some(registration_scope)),
            };
            store.record_step_and_status(
                &options.run_id,
                step,
                result.detail.as_deref(),
                &boundary,
            )?;
            if let Err(error) = registration_check {
                return Err(CoreError::Installer(format!(
                    "{error}; reboot and resume run {} manually",
                    options.run_id
                )));
            }
            let scheduled = if schedule {
                driver
                    .schedule_resume_on_boot(
                        &options.run_id,
                        &options.resume_command,
                        registration_scope,
                    )
                    .map_err(|error| CoreError::Installer(format!(
                        "resume-on-boot registration failed: {error}; reboot and resume run {} manually",
                        options.run_id
                    )))?
            } else {
                None
            };
            if schedule && scheduled.is_none() && resume_scope.is_none() {
                boundary.resume_scope = None;
                store.record_step_and_status(
                    &options.run_id,
                    step,
                    result.detail.as_deref(),
                    &boundary,
                )?;
            }
            let triggered = match options.reboot_policy {
                RebootPolicy::Auto => true,
                RebootPolicy::Prompt => driver.prompt_reboot(&reason)?,
                _ => false,
            };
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
        store.update_step(
            &options.run_id,
            step,
            DscStepStatus::Completed,
            result.detail.as_deref(),
            false,
        )?;
    }
    if let Some(scope) = resume_scope {
        driver.clear_resume_on_boot(&options.run_id, scope)?;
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
