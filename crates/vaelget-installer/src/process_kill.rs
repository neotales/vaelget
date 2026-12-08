//! Cross-platform bounded process matching and termination before package
//! upgrades, file replacement, or uninstallation.

use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use neotales_exec::Command;
use serde::{Deserialize, Serialize};
use vaelget_core::{Outcome, TargetOs, validate_process_name};

/// Persisted metadata for `kind = "process_kill"` journal artifacts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProcessKillRecord {
    /// Target OS evaluated for termination.
    pub os: TargetOs,
    /// Validated process image name.
    pub name: String,
    /// PIDs matched prior to termination.
    pub matched_pids: Vec<u32>,
    /// PIDs observed terminated.
    pub terminated_pids: Vec<u32>,
    /// Whether force kill (`SIGKILL` / `taskkill /F`) was requested if graceful wait elapsed.
    pub forced: bool,
    /// `true` when executed against the live host OS; `false` under sandbox or cross-OS.
    pub executed: bool,
}

/// Terminates running processes matching `raw_name` on the live host OS.
///
/// Always excludes the current process (`std::process::id()`). Returns immediately with
/// `executed = false` when `sandboxed` is `true` or `target_os != TargetOs::current()`.
pub fn kill_matching_processes(
    raw_name: &str,
    graceful_timeout_ms: u64,
    force: bool,
    target_os: TargetOs,
    sandboxed: bool,
) -> Outcome<ProcessKillRecord> {
    let name = validate_process_name(raw_name)?;
    if sandboxed || target_os != TargetOs::current() {
        return Ok(ProcessKillRecord {
            os: target_os,
            name,
            matched_pids: Vec::new(),
            terminated_pids: Vec::new(),
            forced: force,
            executed: false,
        });
    }

    let timeout = Duration::from_millis(graceful_timeout_ms.min(60_000));
    match target_os {
        TargetOs::Linux | TargetOs::Any => kill_linux(&name, timeout, force),
        TargetOs::Macos => kill_macos(&name, timeout, force),
        TargetOs::Windows => kill_windows(&name, timeout, force),
    }
}

fn find_linux_matching_pids(target_name: &str) -> Vec<u32> {
    let self_pid = std::process::id();
    let target_stem = target_name
        .strip_suffix(".exe")
        .unwrap_or(target_name)
        .to_ascii_lowercase();
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == self_pid {
            continue;
        }
        let proc_dir = entry.path();
        if is_linux_pid_alive(&proc_dir) && linux_proc_matches(&proc_dir, target_name, &target_stem)
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn linux_proc_matches(proc_dir: &Path, target_name: &str, target_stem: &str) -> bool {
    if let Ok(comm) = fs::read_to_string(proc_dir.join("comm")) {
        let trimmed = comm.trim();
        if trimmed == target_name || trimmed.eq_ignore_ascii_case(target_stem) {
            return true;
        }
    }
    if let Ok(exe_path) = fs::read_link(proc_dir.join("exe"))
        && let Some(base) = exe_path.file_name().and_then(|s| s.to_str())
        && (base == target_name || base.eq_ignore_ascii_case(target_stem))
    {
        return true;
    }
    if let Ok(raw_cmd) = fs::read(proc_dir.join("cmdline"))
        && let Some(first_arg) = raw_cmd.split(|&b| b == 0).next()
        && let Ok(arg0) = std::str::from_utf8(first_arg)
        && let Some(base) = Path::new(arg0).file_name().and_then(|s| s.to_str())
        && (base == target_name || base.eq_ignore_ascii_case(target_stem))
    {
        return true;
    }
    false
}

fn is_linux_pid_alive(proc_dir: &Path) -> bool {
    let Ok(stat) = fs::read_to_string(proc_dir.join("stat")) else {
        return false;
    };
    let Some(rparen) = stat.rfind(')') else {
        return false;
    };
    let state = stat[rparen + 1..].trim_start().as_bytes().first().copied();
    !matches!(state, Some(b'Z' | b'X'))
}

fn kill_linux(name: &str, timeout: Duration, force: bool) -> Outcome<ProcessKillRecord> {
    let matched = find_linux_matching_pids(name);
    if matched.is_empty() {
        return Ok(ProcessKillRecord {
            os: TargetOs::Linux,
            name: name.to_owned(),
            matched_pids: Vec::new(),
            terminated_pids: Vec::new(),
            forced: force,
            executed: true,
        });
    }

    for &pid in &matched {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    let deadline = Instant::now() + timeout;
    let mut alive: Vec<u32> = matched.clone();
    while !alive.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
        alive.retain(|&pid| is_linux_pid_alive(&Path::new("/proc").join(pid.to_string())));
    }

    if !alive.is_empty() && force {
        for &pid in &alive {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let kill_deadline = Instant::now() + Duration::from_millis(500);
        while !alive.is_empty() && Instant::now() < kill_deadline {
            std::thread::sleep(Duration::from_millis(25));
            alive.retain(|&pid| is_linux_pid_alive(&Path::new("/proc").join(pid.to_string())));
        }
    }

    let terminated: Vec<u32> = matched
        .iter()
        .copied()
        .filter(|pid| !alive.contains(pid))
        .collect();

    Ok(ProcessKillRecord {
        os: TargetOs::Linux,
        name: name.to_owned(),
        matched_pids: matched,
        terminated_pids: terminated,
        forced: force,
        executed: true,
    })
}

fn kill_macos(name: &str, timeout: Duration, force: bool) -> Outcome<ProcessKillRecord> {
    let self_pid = std::process::id();
    let out = Command::new("pgrep")
        .args(["-x", name])
        .stdin(Stdio::null())
        .output();
    let matched: Vec<u32> = match out {
        Ok(res) if res.status.success() => String::from_utf8_lossy(&res.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&pid| pid > 1 && pid != self_pid)
            .collect(),
        _ => Vec::new(),
    };
    if matched.is_empty() {
        return Ok(ProcessKillRecord {
            os: TargetOs::Macos,
            name: name.to_owned(),
            matched_pids: Vec::new(),
            terminated_pids: Vec::new(),
            forced: force,
            executed: true,
        });
    }

    for &pid in &matched {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .status();
    }

    let deadline = Instant::now() + timeout;
    let mut alive = matched.clone();
    let check_alive = |pid: u32| -> bool {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    while !alive.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
        alive.retain(|&pid| check_alive(pid));
    }
    if !alive.is_empty() && force {
        for &pid in &alive {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stdin(Stdio::null())
                .status();
        }
        std::thread::sleep(Duration::from_millis(50));
        alive.retain(|&pid| check_alive(pid));
    }

    let terminated = matched
        .iter()
        .copied()
        .filter(|pid| !alive.contains(pid))
        .collect();
    Ok(ProcessKillRecord {
        os: TargetOs::Macos,
        name: name.to_owned(),
        matched_pids: matched,
        terminated_pids: terminated,
        forced: force,
        executed: true,
    })
}

fn kill_windows(name: &str, timeout: Duration, force: bool) -> Outcome<ProcessKillRecord> {
    let image = if name.to_ascii_lowercase().ends_with(".exe") {
        name.to_owned()
    } else {
        format!("{name}.exe")
    };
    let _ = Command::new("taskkill")
        .args(["/IM", &image, "/T"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    if force {
        std::thread::sleep(timeout.min(Duration::from_millis(500)));
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", &image, "/T"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    Ok(ProcessKillRecord {
        os: TargetOs::Windows,
        name: name.to_owned(),
        matched_pids: Vec::new(),
        terminated_pids: Vec::new(),
        forced: force,
        executed: true,
    })
}
