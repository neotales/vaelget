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

fn parse_windows_tasklist_pids(csv_output: &str, image_name: &str, self_pid: u32) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in csv_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('"') {
            continue;
        }
        let fields = split_csv_row(trimmed);
        if fields.len() < 2 {
            continue;
        }
        if !fields[0].eq_ignore_ascii_case(image_name) {
            continue;
        }
        let Ok(pid) = fields[1].trim().parse::<u32>() else {
            continue;
        };
        if pid > 1 && pid != self_pid {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

fn find_windows_matching_pids(image: &str) -> Vec<u32> {
    let self_pid = std::process::id();
    let filter = format!("IMAGENAME eq {image}");
    let Ok(out) = Command::new("tasklist")
        .args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .stdin(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_windows_tasklist_pids(&String::from_utf8_lossy(&out.stdout), image, self_pid)
}

fn kill_windows(name: &str, timeout: Duration, force: bool) -> Outcome<ProcessKillRecord> {
    let image = if name.to_ascii_lowercase().ends_with(".exe") {
        name.to_owned()
    } else {
        format!("{name}.exe")
    };
    let matched = find_windows_matching_pids(&image);
    if matched.is_empty() {
        return Ok(ProcessKillRecord {
            os: TargetOs::Windows,
            name: name.to_owned(),
            matched_pids: Vec::new(),
            terminated_pids: Vec::new(),
            forced: force,
            executed: true,
        });
    }

    for &pid in &matched {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    let deadline = Instant::now() + timeout;
    let mut alive = matched.clone();
    while !alive.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
        let running = find_windows_matching_pids(&image);
        alive.retain(|pid| running.binary_search(pid).is_ok());
    }

    if !alive.is_empty() && force {
        for &pid in &alive {
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string(), "/T"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let kill_deadline = Instant::now() + Duration::from_millis(500);
        while !alive.is_empty() && Instant::now() < kill_deadline {
            std::thread::sleep(Duration::from_millis(25));
            let running = find_windows_matching_pids(&image);
            alive.retain(|pid| running.binary_search(pid).is_ok());
        }
    }

    let terminated = matched
        .iter()
        .copied()
        .filter(|pid| !alive.contains(pid))
        .collect();

    Ok(ProcessKillRecord {
        os: TargetOs::Windows,
        name: name.to_owned(),
        matched_pids: matched,
        terminated_pids: terminated,
        forced: force,
        executed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::parse_windows_tasklist_pids;

    #[test]
    fn parses_windows_tasklist_csv_and_excludes_self_and_non_matches() {
        let csv = "\
INFO: No tasks are running which match the specified criteria.\r\n\
\"mytool.exe\",\"4242\",\"Console\",\"1\",\"12,345 K\"\r\n\
\"MyTool.EXE\",\"1001\",\"Services\",\"0\",\"4,000 K\"\r\n\
\"mytool.exe\",\"999\",\"Console\",\"1\",\"8,000 K\"\r\n\
\"mytool.exe\",\"1\",\"Services\",\"0\",\"1,000 K\"\r\n\
\"other.exe\",\"5555\",\"Console\",\"1\",\"2,000 K\"\r\n\
\"mytool.exe\",\"4242\",\"Console\",\"1\",\"12,345 K\"\r\n";

        let pids = parse_windows_tasklist_pids(csv, "mytool.exe", 999);
        assert_eq!(pids, vec![1001, 4242]);
        assert!(
            parse_windows_tasklist_pids("INFO: No tasks running.\r\n", "mytool.exe", 999)
                .is_empty()
        );
    }
}
