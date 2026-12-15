//! Cross-platform OS service & scheduled task rendering, live-host activation,
//! and clean reversal on rollback/uninstall (systemd, launchd, Windows Task Scheduler).

use std::path::{Path, PathBuf};
use std::process::Stdio;

use neotales_exec::Command;

use serde::{Deserialize, Serialize};
use vaelget_config::PlatformRoots;
use vaelget_core::{CoreError, InstallScope, Outcome, SafeRoot, TargetOs};
use vaelget_manifest::{ServiceSpec, ServiceTrigger};

use crate::safety::{OverwrittenFileBackup, atomic_write_bytes, resolve_contained_file};

/// Distinction between persistent OS background services and scheduled tasks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceMode {
    /// Persistent OS daemon/service (`systemd`, `launchd`, `sc.exe` on global Windows / logon task on user Windows).
    #[default]
    Service,
    /// Scheduled task / timer (`systemd` timer/oneshot, `launchd`, Windows Task Scheduler XML).
    ScheduledTask,
}

/// Persisted metadata for `kind = "service_unit"` so uninstall deactivates cleanly before file deletion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceUnitRecord {
    /// Target OS (`linux`, `macos`, `windows`).
    pub os: TargetOs,
    /// Install scope.
    pub scope: InstallScope,
    /// Primary unit/label/task identifier (e.g. `vaelget-pkg-svc.service`, `org.vaelget.pkg.svc`, `\Vaelget\pkg\svc`).
    pub unit_id: String,
    /// Secondary timer unit ID on Linux when `trigger` is `Interval`, `Daily`, or `Weekly`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_unit_id: Option<String>,
    /// Backend used (`"systemd"`, `"systemd_timer"`, `"launchd"`, `"task_scheduler"`, `"windows_service"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Whether live OS registration/activation ran (`false` in `--root` sandbox or cross-OS).
    pub activated: bool,
}

/// Rendered service files returned by [`install_service`].
pub struct RenderedServiceFiles {
    /// Written file records `(abs_path, sha256, optional_backup)`.
    pub files: Vec<(PathBuf, String, Option<OverwrittenFileBackup>)>,
    /// Service activation record for `installed_artifacts`.
    pub unit_record: ServiceUnitRecord,
}

/// Parameters for rendering and optionally activating a service or scheduled task.
#[derive(Clone, Copy, Debug)]
pub struct ServiceInstallRequest<'a> {
    /// Owning package identifier.
    pub package_id: &'a str,
    /// Validated service or scheduled task specification.
    pub spec: &'a ServiceSpec,
    /// Target OS format.
    pub target_os: TargetOs,
    /// Install scope.
    pub scope: InstallScope,
    /// Service vs scheduled task execution mode.
    pub mode: ServiceMode,
    /// Resolved platform roots.
    pub roots: &'a PlatformRoots,
    /// True when running under `--root` sandbox (skips live systemctl/launchctl/schtasks/sc.exe).
    pub sandboxed: bool,
    /// Allow overwriting existing rendered files.
    pub force_overwrite: bool,
}

/// Renders and optionally activates a service inside `SafeRoot::Services`.
pub fn install_service(
    req: &ServiceInstallRequest<'_>,
    created_dirs: &mut Vec<PathBuf>,
) -> Outcome<RenderedServiceFiles> {
    let package_id = req.package_id;
    let spec = req.spec;
    let target_os = req.target_os;
    let scope = req.scope;
    let roots = req.roots;
    let sandboxed = req.sandboxed;
    let force_overwrite = req.force_overwrite;
    let exec_abs = resolve_service_exec(roots, &spec.exec, target_os)?;
    let work_dir = spec.working_dir.map(|r| roots.get(r).to_path_buf());
    let services_dir = roots.get(SafeRoot::Services);

    match target_os {
        TargetOs::Linux | TargetOs::Any => {
            let base_name = format!("vaelget-{package_id}-{}", spec.name);
            let service_filename = format!("{base_name}.service");
            let service_text = render_systemd_service(spec, &exec_abs, work_dir.as_deref(), scope);
            let service_path =
                resolve_contained_file(services_dir, Path::new(&service_filename), created_dirs)?;
            let (svc_sha, svc_backup) = atomic_write_bytes(
                &service_path,
                service_text.as_bytes(),
                false,
                force_overwrite,
            )?;
            let mut files = vec![(service_path, svc_sha, svc_backup)];
            let mut timer_unit_id = None;

            if let Some(timer_text) = render_systemd_timer(spec, &service_filename) {
                let timer_filename = format!("{base_name}.timer");
                let timer_path =
                    resolve_contained_file(services_dir, Path::new(&timer_filename), created_dirs)?;
                let (tmr_sha, tmr_backup) =
                    atomic_write_bytes(&timer_path, timer_text.as_bytes(), false, force_overwrite)?;
                files.push((timer_path, tmr_sha, tmr_backup));
                timer_unit_id = Some(timer_filename);
            }

            let mut activated = false;
            if !sandboxed && target_os == TargetOs::current() && (spec.enable || spec.start_now) {
                activate_systemd(
                    scope,
                    &service_filename,
                    timer_unit_id.as_deref(),
                    spec,
                    force_overwrite,
                )?;
                activated = true;
            }
            let backend = if timer_unit_id.is_some() {
                "systemd_timer"
            } else {
                "systemd"
            };

            Ok(RenderedServiceFiles {
                files,
                unit_record: ServiceUnitRecord {
                    os: TargetOs::Linux,
                    scope,
                    unit_id: service_filename,
                    timer_unit_id,
                    backend: Some(backend.to_owned()),
                    activated,
                },
            })
        }
        TargetOs::Macos => {
            let label = format!("org.vaelget.{package_id}.{}", spec.name);
            let plist_name = format!("{label}.plist");
            let log_dir = roots.get(SafeRoot::Cache);
            let plist_text =
                render_launchd_plist(&label, spec, &exec_abs, work_dir.as_deref(), log_dir);
            let plist_path =
                resolve_contained_file(services_dir, Path::new(&plist_name), created_dirs)?;
            let (sha, backup) =
                atomic_write_bytes(&plist_path, plist_text.as_bytes(), false, force_overwrite)?;
            let mut activated = false;
            if !sandboxed && target_os == TargetOs::current() && (spec.enable || spec.start_now) {
                activate_launchd(scope, &label, &plist_path, force_overwrite)?;
                activated = true;
            }
            Ok(RenderedServiceFiles {
                files: vec![(plist_path, sha, backup)],
                unit_record: ServiceUnitRecord {
                    os: TargetOs::Macos,
                    scope,
                    unit_id: label,
                    timer_unit_id: None,
                    backend: Some("launchd".to_owned()),
                    activated,
                },
            })
        }
        TargetOs::Windows => {
            if req.mode == ServiceMode::Service
                && scope == InstallScope::Global
                && matches!(spec.trigger, ServiceTrigger::Always { .. })
            {
                let svc_name = format!("vaelget-{package_id}-{}", spec.name);
                let descriptor_filename = format!("{svc_name}.service.json");
                let descriptor = serde_json::json!({
                    "service_name": svc_name,
                    "display_name": format!("{} ({})", spec.description, package_id),
                    "exec": exec_abs.to_string_lossy(),
                    "args": spec.args,
                    "enable": spec.enable,
                    "start_now": spec.start_now,
                })
                .to_string();
                let desc_path = resolve_contained_file(
                    services_dir,
                    Path::new(&descriptor_filename),
                    created_dirs,
                )?;
                let (sha, backup) =
                    atomic_write_bytes(&desc_path, descriptor.as_bytes(), false, force_overwrite)?;
                let mut activated = false;
                if !sandboxed && target_os == TargetOs::current() && (spec.enable || spec.start_now)
                {
                    activate_windows_service(&svc_name, &exec_abs, spec, force_overwrite)?;
                    activated = true;
                }
                return Ok(RenderedServiceFiles {
                    files: vec![(desc_path, sha, backup)],
                    unit_record: ServiceUnitRecord {
                        os: TargetOs::Windows,
                        scope,
                        unit_id: svc_name,
                        timer_unit_id: None,
                        backend: Some("windows_service".to_owned()),
                        activated,
                    },
                });
            }

            let task_name = format!(r"\Vaelget\{package_id}\{}", spec.name);
            let xml_filename = format!("vaelget-{package_id}-{}.xml", spec.name);
            let xml_text = render_windows_task_xml(spec, &exec_abs, work_dir.as_deref(), scope);
            let xml_path =
                resolve_contained_file(services_dir, Path::new(&xml_filename), created_dirs)?;
            let (sha, backup) =
                atomic_write_bytes(&xml_path, xml_text.as_bytes(), false, force_overwrite)?;
            let mut activated = false;
            if !sandboxed && target_os == TargetOs::current() && (spec.enable || spec.start_now) {
                activate_windows_task(&task_name, &xml_path, force_overwrite, spec.start_now)?;
                activated = true;
            }
            Ok(RenderedServiceFiles {
                files: vec![(xml_path, sha, backup)],
                unit_record: ServiceUnitRecord {
                    os: TargetOs::Windows,
                    scope,
                    unit_id: task_name,
                    timer_unit_id: None,
                    backend: Some("task_scheduler".to_owned()),
                    activated,
                },
            })
        }
    }
}

fn service_deactivation_command(program: &str) -> Command {
    // Keep native service diagnostics out of the CLI's machine-readable stdout.
    Command::new(program).stdout(Stdio::from(std::io::stderr()))
}

/// Deactivates a previously activated service unit/task during rollback or uninstall.
pub fn deactivate_service(record: &ServiceUnitRecord) -> Outcome<()> {
    if !record.activated {
        return Ok(());
    }
    match record.os {
        TargetOs::Linux | TargetOs::Any => {
            let mut base_args: Vec<&str> = Vec::new();
            if record.scope == InstallScope::User {
                base_args.push("--user");
            }
            if let Some(ref timer) = record.timer_unit_id {
                let mut args = base_args.clone();
                args.extend(["disable", "--now", timer]);
                let _ = service_deactivation_command("systemctl")
                    .args(&args)
                    .status();
            }
            let mut args = base_args.clone();
            args.extend(["disable", "--now", &record.unit_id]);
            let _ = service_deactivation_command("systemctl")
                .args(&args)
                .status();
            let mut reload = base_args;
            reload.push("daemon-reload");
            let _ = service_deactivation_command("systemctl")
                .args(&reload)
                .status();
        }
        TargetOs::Macos => {
            let domain = launchd_domain(record.scope);
            let target = format!("{domain}/{}", record.unit_id);
            let _ = service_deactivation_command("launchctl")
                .args(["bootout", &target])
                .status();
        }
        TargetOs::Windows => {
            if record.backend.as_deref() == Some("windows_service") {
                let _ = service_deactivation_command("sc.exe")
                    .args(["stop", &record.unit_id])
                    .stdin(Stdio::null())
                    .status();
                let status = service_deactivation_command("sc.exe")
                    .args(["delete", &record.unit_id])
                    .stdin(Stdio::null())
                    .status()
                    .map_err(|e| {
                        CoreError::Installer(format!(
                            "sc.exe delete failed for {}: {e}",
                            record.unit_id
                        ))
                    })?;
                if !status.success() {
                    return Err(CoreError::Installer(format!(
                        "sc.exe delete failed for {}",
                        record.unit_id
                    )));
                }
                return Ok(());
            }
            let _ = service_deactivation_command("schtasks")
                .args(["/End", "/TN", &record.unit_id])
                .status();
            let status = service_deactivation_command("schtasks")
                .args(["/Delete", "/TN", &record.unit_id, "/F"])
                .status()
                .map_err(|e| {
                    CoreError::Installer(format!(
                        "schtasks /Delete failed for {}: {e}",
                        record.unit_id
                    ))
                })?;
            if !status.success() {
                return Err(CoreError::Installer(format!(
                    "schtasks /Delete failed for {}",
                    record.unit_id
                )));
            }
        }
    }
    Ok(())
}

fn resolve_service_exec(
    roots: &PlatformRoots,
    exec_ref: &str,
    target_os: TargetOs,
) -> Outcome<PathBuf> {
    let (base_dir, rel) = if let Some(app_rel) = exec_ref.strip_prefix("app:") {
        (roots.get(SafeRoot::App), app_rel)
    } else {
        (
            roots.get(SafeRoot::Bin),
            exec_ref.strip_prefix("bin:").unwrap_or(exec_ref),
        )
    };
    let mut p = base_dir.join(rel);
    if target_os == TargetOs::Windows && !p.exists() {
        let lower = rel.to_ascii_lowercase();
        if !(lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat")) {
            for ext in [".exe", ".cmd", ".bat"] {
                let candidate = base_dir.join(format!("{rel}{ext}"));
                if candidate.exists() {
                    p = candidate;
                    break;
                }
            }
        }
    }
    Ok(p)
}

fn render_systemd_service(
    spec: &ServiceSpec,
    exec_abs: &Path,
    work_dir: Option<&Path>,
    scope: InstallScope,
) -> String {
    let mut exec_line = quote_systemd_arg(&exec_abs.to_string_lossy());
    for arg in &spec.args {
        exec_line.push(' ');
        exec_line.push_str(&quote_systemd_arg(arg));
    }

    let wanted_by = match scope {
        InstallScope::Project => "default.target",
        InstallScope::Global => "multi-user.target",
        InstallScope::User => "default.target",
    };

    let mut out = String::new();
    out.push_str("[Unit]\n");
    out.push_str(&format!("Description={}\n", spec.description));
    out.push_str("\n[Service]\n");
    match spec.trigger {
        ServiceTrigger::Always { keep_alive } => {
            out.push_str("Type=simple\n");
            out.push_str(&format!(
                "Restart={}\n",
                if keep_alive { "on-failure" } else { "no" }
            ));
        }
        ServiceTrigger::OnBoot | ServiceTrigger::OnLogon => {
            out.push_str("Type=oneshot\nRemainAfterExit=yes\n");
        }
        ServiceTrigger::Interval { .. }
        | ServiceTrigger::Daily { .. }
        | ServiceTrigger::Weekly { .. } => {
            out.push_str("Type=oneshot\n");
        }
    }
    out.push_str(&format!("ExecStart={exec_line}\n"));
    if let Some(wd) = work_dir {
        out.push_str(&format!("WorkingDirectory={}\n", wd.display()));
    }
    for (k, v) in &spec.env {
        out.push_str(&format!(
            "Environment={}\n",
            quote_systemd_arg(&format!("{k}={v}"))
        ));
    }
    if matches!(
        spec.trigger,
        ServiceTrigger::Always { .. } | ServiceTrigger::OnBoot | ServiceTrigger::OnLogon
    ) {
        out.push_str(&format!("\n[Install]\nWantedBy={wanted_by}\n"));
    }
    out
}

fn render_systemd_timer(spec: &ServiceSpec, service_unit: &str) -> Option<String> {
    let schedule = match spec.trigger {
        ServiceTrigger::Always { .. } | ServiceTrigger::OnBoot | ServiceTrigger::OnLogon => {
            return None;
        }
        ServiceTrigger::Interval { seconds } => {
            format!("OnBootSec={seconds}s\nOnUnitActiveSec={seconds}s\n")
        }
        ServiceTrigger::Daily { hour, minute } => {
            format!("OnCalendar=*-*-* {hour:02}:{minute:02}:00\nPersistent=true\n")
        }
        ServiceTrigger::Weekly {
            weekday,
            hour,
            minute,
        } => {
            let day = systemd_weekday(weekday);
            format!("OnCalendar={day} *-*-* {hour:02}:{minute:02}:00\nPersistent=true\n")
        }
    };
    Some(format!(
        "[Unit]\nDescription=Timer for {desc}\n\n[Timer]\n{schedule}Unit={service_unit}\n\n[Install]\nWantedBy=timers.target\n",
        desc = spec.description
    ))
}

fn systemd_weekday(weekday: u8) -> &'static str {
    match weekday {
        0 => "Sun",
        1 => "Mon",
        2 => "Tue",
        3 => "Wed",
        4 => "Thu",
        5 => "Fri",
        6 => "Sat",
        _ => "Sun",
    }
}

fn render_launchd_plist(
    label: &str,
    spec: &ServiceSpec,
    exec_abs: &Path,
    work_dir: Option<&Path>,
    log_dir: &Path,
) -> String {
    let mut args_xml = format!(
        "    <string>{}</string>\n",
        xml_escape(&exec_abs.to_string_lossy())
    );
    for arg in &spec.args {
        args_xml.push_str(&format!("    <string>{}</string>\n", xml_escape(arg)));
    }
    let trigger_xml = match spec.trigger {
        ServiceTrigger::Always { keep_alive } => format!(
            "  <key>RunAtLoad</key>\n  <true/>\n  <key>KeepAlive</key>\n  <{}/>\n",
            if keep_alive { "true" } else { "false" }
        ),
        ServiceTrigger::OnBoot | ServiceTrigger::OnLogon => {
            "  <key>RunAtLoad</key>\n  <true/>\n".to_owned()
        }
        ServiceTrigger::Interval { seconds } => {
            format!("  <key>StartInterval</key>\n  <integer>{seconds}</integer>\n")
        }
        ServiceTrigger::Daily { hour, minute } => format!(
            "  <key>StartCalendarInterval</key>\n  <dict>\n    <key>Hour</key>\n    <integer>{hour}</integer>\n    <key>Minute</key>\n    <integer>{minute}</integer>\n  </dict>\n"
        ),
        ServiceTrigger::Weekly {
            weekday,
            hour,
            minute,
        } => format!(
            "  <key>StartCalendarInterval</key>\n  <dict>\n    <key>Weekday</key>\n    <integer>{weekday}</integer>\n    <key>Hour</key>\n    <integer>{hour}</integer>\n    <key>Minute</key>\n    <integer>{minute}</integer>\n  </dict>\n"
        ),
    };
    let wd_xml = work_dir
        .map(|w| {
            format!(
                "  <key>WorkingDirectory</key>\n  <string>{}</string>\n",
                xml_escape(&w.to_string_lossy())
            )
        })
        .unwrap_or_default();
    let env_xml = if spec.env.is_empty() {
        String::new()
    } else {
        let mut s = String::from("  <key>EnvironmentVariables</key>\n  <dict>\n");
        for (k, v) in &spec.env {
            s.push_str(&format!(
                "    <key>{}</key>\n    <string>{}</string>\n",
                xml_escape(k),
                xml_escape(v)
            ));
        }
        s.push_str("  </dict>\n");
        s
    };
    let stdout_log = log_dir.join(format!("{}.stdout.log", spec.name));
    let stderr_log = log_dir.join(format!("{}.stderr.log", spec.name));

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}  </array>
{trigger_xml}{wd_xml}{env_xml}  <key>StandardOutPath</key>
  <string>{stdout}</string>
  <key>StandardErrorPath</key>
  <string>{stderr}</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        stdout = xml_escape(&stdout_log.to_string_lossy()),
        stderr = xml_escape(&stderr_log.to_string_lossy()),
    )
}

fn render_windows_task_xml(
    spec: &ServiceSpec,
    exec_abs: &Path,
    work_dir: Option<&Path>,
    scope: InstallScope,
) -> String {
    let trigger_xml = match spec.trigger {
        ServiceTrigger::Always { .. } => {
            if scope == InstallScope::Global {
                "    <BootTrigger><Enabled>true</Enabled></BootTrigger>\n".to_owned()
            } else {
                "    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>\n".to_owned()
            }
        }
        ServiceTrigger::OnBoot => {
            "    <BootTrigger><Enabled>true</Enabled></BootTrigger>\n".to_owned()
        }
        ServiceTrigger::OnLogon => {
            "    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>\n".to_owned()
        }
        ServiceTrigger::Interval { seconds } => {
            let mins = (seconds / 60).max(1);
            format!(
                "    <TimeTrigger>\n      <Repetition><Interval>PT{mins}M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>\n      <StartBoundary>2026-01-01T00:00:00</StartBoundary>\n      <Enabled>true</Enabled>\n    </TimeTrigger>\n"
            )
        }
        ServiceTrigger::Daily { hour, minute } => format!(
            "    <CalendarTrigger>\n      <StartBoundary>2026-01-01T{hour:02}:{minute:02}:00</StartBoundary>\n      <Enabled>true</Enabled>\n      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>\n    </CalendarTrigger>\n"
        ),
        ServiceTrigger::Weekly {
            weekday,
            hour,
            minute,
        } => {
            let day_tag = match weekday {
                0 => "Sunday",
                1 => "Monday",
                2 => "Tuesday",
                3 => "Wednesday",
                4 => "Thursday",
                5 => "Friday",
                6 => "Saturday",
                _ => "Sunday",
            };
            format!(
                "    <CalendarTrigger>\n      <StartBoundary>2026-01-01T{hour:02}:{minute:02}:00</StartBoundary>\n      <Enabled>true</Enabled>\n      <ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek><{day_tag}/></DaysOfWeek></ScheduleByWeek>\n    </CalendarTrigger>\n"
            )
        }
    };
    let principal_xml = match scope {
        InstallScope::Project => {
            "    <Principal id=\"Author\"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>\n"
        }
        InstallScope::User => {
            "    <Principal id=\"Author\"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>\n"
        }
        InstallScope::Global => {
            "    <Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>\n"
        }
    };
    let args_text = spec
        .args
        .iter()
        .map(|a| format!("\"{}\"", a.replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(" ");
    let args_tag = if args_text.is_empty() {
        String::new()
    } else {
        format!("      <Arguments>{}</Arguments>\n", xml_escape(&args_text))
    };
    let wd_tag = work_dir
        .map(|w| {
            format!(
                "      <WorkingDirectory>{}</WorkingDirectory>\n",
                xml_escape(&w.to_string_lossy())
            )
        })
        .unwrap_or_default();

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{desc}</Description>
  </RegistrationInfo>
  <Triggers>
{trigger_xml}  </Triggers>
  <Principals>
{principal_xml}  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
{args_tag}{wd_tag}    </Exec>
  </Actions>
</Task>
"#,
        desc = xml_escape(&spec.description),
        cmd = xml_escape(&exec_abs.to_string_lossy()),
    )
}

fn activate_systemd(
    scope: InstallScope,
    service_unit: &str,
    timer_unit: Option<&str>,
    spec: &ServiceSpec,
    force_overwrite: bool,
) -> Outcome<()> {
    let mut base: Vec<&str> = Vec::new();
    if scope == InstallScope::User {
        base.push("--user");
    }
    let mut reload = base.clone();
    reload.push("daemon-reload");
    run_cmd("systemctl", &reload)?;

    let target_unit = timer_unit.unwrap_or(service_unit);
    if spec.enable {
        let mut args = base.clone();
        if spec.start_now {
            args.extend(["enable", "--now", target_unit]);
        } else {
            args.extend(["enable", target_unit]);
        }
        run_cmd("systemctl", &args)?;
    }
    if spec.start_now && (!spec.enable || force_overwrite) {
        let mut restart = base;
        restart.extend(["restart", target_unit]);
        run_cmd("systemctl", &restart)?;
    }
    Ok(())
}

fn launchd_domain(scope: InstallScope) -> String {
    match scope {
        InstallScope::Project => "user".to_owned(),
        InstallScope::User => {
            let uid = Command::new("id")
                .arg("-u")
                .stdin(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .or_else(|| std::env::var("UID").ok())
                .unwrap_or_else(|| "501".to_owned());
            format!("gui/{uid}")
        }
        InstallScope::Global => "system".to_owned(),
    }
}

fn activate_launchd(
    scope: InstallScope,
    label: &str,
    plist_path: &Path,
    force_overwrite: bool,
) -> Outcome<()> {
    let domain = launchd_domain(scope);
    if force_overwrite {
        let target = format!("{domain}/{label}");
        let _ = Command::new("launchctl")
            .args(["bootout", &target])
            .stdin(Stdio::null())
            .status();
    }
    let p = plist_path.to_string_lossy().into_owned();
    run_cmd("launchctl", &["bootstrap", &domain, &p])
}

fn activate_windows_service(
    svc_name: &str,
    exec_abs: &Path,
    spec: &ServiceSpec,
    force_overwrite: bool,
) -> Outcome<()> {
    if force_overwrite {
        let _ = Command::new("sc.exe")
            .args(["stop", svc_name])
            .stdin(Stdio::null())
            .status();
        let _ = Command::new("sc.exe")
            .args(["delete", svc_name])
            .stdin(Stdio::null())
            .status();
    }
    let mut bin_path = format!("\"{}\"", exec_abs.to_string_lossy());
    for arg in &spec.args {
        bin_path.push(' ');
        if arg.chars().any(char::is_whitespace) {
            bin_path.push_str(&format!("\"{}\"", arg.replace('"', "\\\"")));
        } else {
            bin_path.push_str(arg);
        }
    }
    let start_mode = if spec.enable { "auto" } else { "demand" };
    run_cmd(
        "sc.exe",
        &[
            "create",
            svc_name,
            "binPath=",
            &bin_path,
            "start=",
            start_mode,
            "DisplayName=",
            &spec.description,
        ],
    )?;
    run_cmd("sc.exe", &["description", svc_name, &spec.description])?;
    if spec.start_now {
        run_cmd("sc.exe", &["start", svc_name])?;
    }
    Ok(())
}

fn activate_windows_task(
    task_name: &str,
    xml_path: &Path,
    force: bool,
    start_now: bool,
) -> Outcome<()> {
    let xml = xml_path.to_string_lossy().into_owned();
    let mut args = vec!["/Create", "/TN", task_name, "/XML", &xml];
    if force {
        args.push("/F");
    }
    run_cmd("schtasks", &args)?;
    if start_now {
        run_cmd("schtasks", &["/Run", "/TN", task_name])?;
    }
    Ok(())
}

fn run_cmd(program: &str, args: &[&str]) -> Outcome<()> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| CoreError::Installer(format!("{program} {} failed: {e}", args.join(" "))))?;
    if !out.status.success() {
        return Err(CoreError::Installer(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

fn quote_systemd_arg(arg: &str) -> String {
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
