//! Bounded process execution and executable probing (ported from Neoget).

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// An explicit program + argv invocation (never invoked through a shell).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Invocation {
    /// Executable program name or path.
    pub program: String,
    /// Literal arguments passed directly to `execve`.
    pub args: Vec<String>,
}

/// Cooperative cancellation token for streamed process execution.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Creates an uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals cancellation.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns true if cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Streamed stdout/stderr event emitted by [`ProcessRunner`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessEvent {
    /// Chunk from standard output.
    Stdout(String),
    /// Chunk from standard error.
    Stderr(String),
}

/// Categorized failure from bounded process execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessErrorKind {
    /// Process failed to spawn or read pipes.
    Io,
    /// Execution cancelled via [`CancellationToken`].
    Cancelled,
    /// Process exceeded configured timeout.
    TimedOut,
    /// Output exceeded configured byte limit.
    OutputLimitExceeded,
    /// Command returned non-zero status.
    NonZeroExit,
}

/// Error returned by [`ProcessRunner`].
#[derive(Debug)]
pub struct ProcessError {
    /// Error category.
    pub kind: ProcessErrorKind,
    /// Human-readable message.
    pub message: String,
}

impl ProcessError {
    /// Constructs a [`ProcessError`].
    pub fn new(kind: ProcessErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProcessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ProcessError {}

/// Captured result from running a command to completion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandOutput {
    /// Exit status code.
    pub code: i32,
    /// Captured UTF-8 stdout.
    pub stdout: String,
    /// Captured UTF-8 stderr.
    pub stderr: String,
}

/// Trait abstracting process execution so unit tests can mock CLI managers cleanly.
pub trait ProcessRunner: Send + Sync + std::fmt::Debug {
    /// Runs `invocation` with streaming events and returns its exit code.
    fn run(
        &self,
        invocation: &Invocation,
        cancellation: &CancellationToken,
        sink: &mut dyn FnMut(ProcessEvent),
    ) -> Result<i32, ProcessError>;

    /// Convenience helper collecting stdout and stderr into [`CommandOutput`].
    fn capture(&self, invocation: &Invocation) -> Result<CommandOutput, ProcessError> {
        let mut stdout = String::new();
        let mut stderr = String::new();
        let token = CancellationToken::new();
        let mut sink = |ev| match ev {
            ProcessEvent::Stdout(s) => stdout.push_str(&s),
            ProcessEvent::Stderr(s) => stderr.push_str(&s),
        };
        let code = self.run(invocation, &token, &mut sink)?;
        Ok(CommandOutput {
            code,
            stdout,
            stderr,
        })
    }
}

/// Real OS process runner with bounded output and optional timeout.
#[derive(Clone, Debug)]
pub struct SystemRunner {
    /// Maximum execution duration before terminating child.
    pub timeout: Duration,
    /// Maximum combined stdout + stderr bytes.
    pub max_output_bytes: usize,
}

impl Default for SystemRunner {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(300),
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

impl ProcessRunner for SystemRunner {
    fn run(
        &self,
        invocation: &Invocation,
        cancellation: &CancellationToken,
        sink: &mut dyn FnMut(ProcessEvent),
    ) -> Result<i32, ProcessError> {
        let mut child = Command::new(&invocation.program)
            .args(&invocation.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                ProcessError::new(
                    ProcessErrorKind::Io,
                    format!("spawn {}: {e}", invocation.program),
                )
            })?;

        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let start = Instant::now();
        let mut total_bytes = 0usize;

        let status = loop {
            if cancellation.is_cancelled() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProcessError::new(
                    ProcessErrorKind::Cancelled,
                    "process cancelled",
                ));
            }
            if start.elapsed() > self.timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProcessError::new(
                    ProcessErrorKind::TimedOut,
                    "process timed out",
                ));
            }
            if let Some(status) = child
                .try_wait()
                .map_err(|e| ProcessError::new(ProcessErrorKind::Io, format!("wait failed: {e}")))?
            {
                break status;
            }
            std::thread::sleep(Duration::from_millis(15));
        };

        if let Some(ref mut out) = stdout {
            total_bytes += drain_pipe(
                out,
                self.max_output_bytes.saturating_sub(total_bytes),
                |s| sink(ProcessEvent::Stdout(s)),
            )?;
        }
        if let Some(ref mut err) = stderr {
            let _ = drain_pipe(
                err,
                self.max_output_bytes.saturating_sub(total_bytes),
                |s| sink(ProcessEvent::Stderr(s)),
            )?;
        }

        Ok(status.code().unwrap_or(-1))
    }
}

fn drain_pipe<R: Read, F: FnMut(String)>(
    reader: &mut R,
    remaining_budget: usize,
    mut emit: F,
) -> Result<usize, ProcessError> {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| ProcessError::new(ProcessErrorKind::Io, format!("pipe read: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > remaining_budget {
            return Err(ProcessError::new(
                ProcessErrorKind::OutputLimitExceeded,
                "process output exceeded limit",
            ));
        }
        emit(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    Ok(total)
}

/// Injectable executable availability probe (avoids reading host PATH in tests).
pub trait ExecutableProbe {
    /// Returns true when `executable` can be resolved.
    fn available(&self, executable: &str) -> bool;
}

/// Host `PATH` executable probe.
#[derive(Clone, Copy, Debug, Default)]
pub struct PathExecutableProbe;

impl ExecutableProbe for PathExecutableProbe {
    fn available(&self, executable: &str) -> bool {
        let Some(paths) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&paths).any(|dir| {
            let candidate = dir.join(executable);
            is_exec_file(&candidate)
                || (cfg!(windows)
                    && candidate.extension().is_none()
                    && ["exe", "cmd", "bat"]
                        .iter()
                        .any(|ext| is_exec_file(&candidate.with_extension(ext))))
        })
    }
}

fn is_exec_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = io::ErrorKind::Other;
        true
    }
}
