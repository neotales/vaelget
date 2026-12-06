//! Constrained QuickJS (`vaeljs-lite-core`) installer scripting runtime.
//!
//! Runs package install scripts strictly inside an in-memory `VirtualFs` with
//! bounded memory, stack, and CPU tick budgets. Host filesystem (`vael:fs` real),
//! shell/process execution (`vael:exec`), HTTP fetch (`vael:fetch`), archive I/O,
//! SSH, OS probes, and Node compat modules are compiled out at the Cargo feature level.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use vaelget_core::{CoreError, InstallScope, Outcome, validate_relative_path};
use vaelget_manifest::{InstallAction, ManifestDemands, validate_action_with_demands};
use vaeljs_lite_core::{Runtime, RuntimeOptions};

const SDK_JS: &str = include_str!("sdk.js");

/// Context passed into `/vaelget/context.json` for constrained install scripts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScriptContext {
    /// Package identifier.
    pub package_id: String,
    /// Package version.
    pub version: String,
    /// Display name.
    pub name: String,
    /// Target OS string (`linux`, `macos`, `windows`).
    pub os: String,
    /// Target CPU architecture (`x86_64`, `aarch64`, ...).
    pub arch: String,
    /// Install scope (`user` or `global`).
    pub scope: String,
    /// Relative paths of files available in staging.
    pub staging_files: Vec<String>,
    /// Key-value template/environment variables provided by the installer.
    pub vars: BTreeMap<String, String>,
}

/// Resource limits applied to each QuickJS script invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptOptions {
    /// Maximum QuickJS heap memory in bytes (default: 16 MiB).
    pub memory_limit_bytes: usize,
    /// Maximum QuickJS call stack in bytes (default: 1 MiB).
    pub max_stack_bytes: usize,
    /// Maximum QuickJS interrupt ticks before aborting (default: 500,000).
    pub interrupt_budget: u64,
}

impl Default for ScriptOptions {
    fn default() -> Self {
        Self {
            memory_limit_bytes: 16 * 1024 * 1024,
            max_stack_bytes: 1024 * 1024,
            interrupt_budget: 500_000,
        }
    }
}

/// Validated installer actions and captured console output from a script run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptOutput {
    /// Validated installer actions emitted by the script.
    pub actions: Vec<InstallAction>,
    /// Captured stdout text.
    pub stdout: String,
    /// Captured stderr text.
    pub stderr: String,
}

struct BoundedWriter(Vec<u8>);

impl BoundedWriter {
    fn into_arc() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self(Vec::new())))
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(buf.len()) <= 1024 * 1024 {
            self.0.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn read_buffer(buf: &Arc<Mutex<BoundedWriter>>) -> String {
    let guard = buf.lock().unwrap_or_else(|p| p.into_inner());
    String::from_utf8_lossy(&guard.0).into_owned()
}

/// Executes a constrained JS/TS install script with empty [`ManifestDemands`] (`User` scope).
pub fn run_install_script(
    script_rel_path: &str,
    script_source: &[u8],
    extra_pkg_files: &BTreeMap<String, Vec<u8>>,
    context: &ScriptContext,
    options: &ScriptOptions,
) -> Outcome<ScriptOutput> {
    let scope = match context.scope.as_str() {
        "global" => InstallScope::Global,
        _ => InstallScope::User,
    };
    run_install_script_with_demands(
        script_rel_path,
        script_source,
        extra_pkg_files,
        context,
        options,
        scope,
        &ManifestDemands::default(),
    )
}

/// Executes a constrained JS/TS install script inside an isolated QuickJS `VirtualFs`
/// and enforces `demands` + `scope` on every emitted [`InstallAction`].
pub fn run_install_script_with_demands(
    script_rel_path: &str,
    script_source: &[u8],
    extra_pkg_files: &BTreeMap<String, Vec<u8>>,
    context: &ScriptContext,
    options: &ScriptOptions,
    scope: InstallScope,
    demands: &ManifestDemands,
) -> Outcome<ScriptOutput> {
    let normalized_script = normalize_script_path(script_rel_path)?;
    let context_json = serde_json::to_vec_pretty(context)
        .map_err(|e| CoreError::Script(format!("failed to serialize script context: {e}")))?;

    let mut vfs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    vfs.insert("/vaelget/context.json".to_owned(), context_json);
    vfs.insert("/vaelget/sdk.js".to_owned(), SDK_JS.as_bytes().to_vec());

    for (rel, bytes) in extra_pkg_files {
        validate_relative_path(rel)?;
        vfs.insert(format!("/pkg/{rel}"), bytes.clone());
    }
    vfs.insert(format!("/pkg/{normalized_script}"), script_source.to_vec());

    let runner_js = format!(
        r#"import {{ writeTextFile }} from "vael:fs";
import sdk, {{ __serializeActions }} from "/vaelget/sdk.js";
import * as pkgMod from "/pkg/{normalized_script}";

const entry = typeof pkgMod.install === "function"
  ? pkgMod.install
  : (typeof pkgMod.default === "function" ? pkgMod.default : null);

if (!entry) {{
  throw new Error("install script must export an `install(vg)` function or default function");
}}

await entry(sdk);
writeTextFile("/vaelget/actions.json", __serializeActions());
"#
    );
    vfs.insert("/vaelget/runner.js".to_owned(), runner_js.into_bytes());

    let stdout_buf = BoundedWriter::into_arc();
    let stderr_buf = BoundedWriter::into_arc();

    let runtime_opts = RuntimeOptions::new()
        .with_memory_limit(options.memory_limit_bytes)
        .with_max_stack_size(options.max_stack_bytes)
        .with_interrupt_budget(options.interrupt_budget)
        .with_stdout(stdout_buf.clone())
        .with_stderr(stderr_buf.clone())
        .with_virtual_fs(vfs);

    let mut runtime = Runtime::with_options(runtime_opts)
        .map_err(|e| CoreError::Script(format!("failed to create QuickJS runtime: {e}")))?;

    if let Err(err) = runtime.run_virtual_file("/vaelget/runner.js") {
        let stderr = read_buffer(&stderr_buf);
        return Err(CoreError::Script(format!(
            "script execution failed: {err}{}",
            if stderr.is_empty() {
                String::new()
            } else {
                format!(" (stderr: {stderr})")
            }
        )));
    }

    let snapshot = runtime
        .virtual_fs_snapshot()
        .ok_or_else(|| CoreError::Script("virtual filesystem snapshot unavailable".to_owned()))?;
    let raw_actions = snapshot.get("/vaelget/actions.json").ok_or_else(|| {
        CoreError::Script("script did not produce /vaelget/actions.json".to_owned())
    })?;

    let actions: Vec<InstallAction> = serde_json::from_slice(raw_actions)
        .map_err(|e| CoreError::Script(format!("invalid actions emitted by script: {e}")))?;
    for action in &actions {
        validate_action_with_demands(action, scope, demands)?;
    }

    Ok(ScriptOutput {
        actions,
        stdout: read_buffer(&stdout_buf),
        stderr: read_buffer(&stderr_buf),
    })
}

fn normalize_script_path(raw: &str) -> Outcome<String> {
    validate_relative_path(raw)?;
    let lower = raw.to_ascii_lowercase();
    if !(lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".mts"))
    {
        return Err(CoreError::Script(format!(
            "unsupported script extension: {raw:?}"
        )));
    }
    Ok(raw.to_owned())
}
