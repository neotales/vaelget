//! Bounded process execution and executable probing (ported from Neoget).

use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use neotales_exec::Command;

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

/// Real OS process runner draining stdout & stderr concurrently with bounded output and timeout.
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

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let total_bytes = Arc::new(AtomicUsize::new(0));
        let limit_hit = Arc::new(AtomicBool::new(false));
        let max_bytes = self.max_output_bytes;

        let (tx, rx) = std::sync::mpsc::channel::<Result<ProcessEvent, ProcessError>>();

        let (status, pipe_err) = std::thread::scope(|scope| {
            if let Some(out) = stdout {
                let tx_out = tx.clone();
                let total_out = Arc::clone(&total_bytes);
                let limit_out = Arc::clone(&limit_hit);
                scope.spawn(move || {
                    read_pipe_thread(out, false, max_bytes, &total_out, &limit_out, &tx_out);
                });
            }
            if let Some(err) = stderr {
                let tx_err = tx.clone();
                let total_err = Arc::clone(&total_bytes);
                let limit_err = Arc::clone(&limit_hit);
                scope.spawn(move || {
                    read_pipe_thread(err, true, max_bytes, &total_err, &limit_err, &tx_err);
                });
            }
            drop(tx);

            let start = Instant::now();
            let mut pipe_failure: Option<ProcessError> = None;

            let exit_status = loop {
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        Ok(ev) => sink(ev),
                        Err(e) => {
                            if pipe_failure.is_none() {
                                pipe_failure = Some(e);
                            }
                            let _ = child.kill();
                        }
                    }
                }

                if cancellation.is_cancelled() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (
                        Err(ProcessError::new(
                            ProcessErrorKind::Cancelled,
                            "process cancelled",
                        )),
                        pipe_failure,
                    );
                }
                if start.elapsed() > self.timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (
                        Err(ProcessError::new(
                            ProcessErrorKind::TimedOut,
                            "process timed out",
                        )),
                        pipe_failure,
                    );
                }
                if limit_hit.load(Ordering::SeqCst) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (
                        Err(ProcessError::new(
                            ProcessErrorKind::OutputLimitExceeded,
                            "process output exceeded limit",
                        )),
                        pipe_failure,
                    );
                }

                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(ProcessError::new(
                            ProcessErrorKind::Io,
                            format!("wait failed: {e}"),
                        ));
                    }
                }
            };

            while let Ok(msg) = rx.recv() {
                match msg {
                    Ok(ev) => sink(ev),
                    Err(e) if pipe_failure.is_none() => pipe_failure = Some(e),
                    Err(_) => {}
                }
            }

            (exit_status, pipe_failure)
        });

        if let Some(err) = pipe_err {
            return Err(err);
        }
        let status = status?;
        Ok(status.code().unwrap_or(-1))
    }
}

fn read_pipe_thread<R: Read>(
    mut reader: R,
    is_stderr: bool,
    max_bytes: usize,
    total_bytes: &AtomicUsize,
    limit_hit: &AtomicBool,
    tx: &std::sync::mpsc::Sender<Result<ProcessEvent, ProcessError>>,
) {
    let mut buf = [0u8; 8192];
    loop {
        if limit_hit.load(Ordering::Relaxed) {
            break;
        }
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let prev = total_bytes.fetch_add(n, Ordering::SeqCst);
                if prev.saturating_add(n) > max_bytes {
                    limit_hit.store(true, Ordering::SeqCst);
                    let _ = tx.send(Err(ProcessError::new(
                        ProcessErrorKind::OutputLimitExceeded,
                        "process output exceeded limit",
                    )));
                    break;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let ev = if is_stderr {
                    ProcessEvent::Stderr(text)
                } else {
                    ProcessEvent::Stdout(text)
                };
                if tx.send(Ok(ev)).is_err() {
                    break;
                }
            }
            Err(e) => {
                let _ = tx.send(Err(ProcessError::new(
                    ProcessErrorKind::Io,
                    format!("pipe read: {e}"),
                )));
                break;
            }
        }
    }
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
        true
    }
}
