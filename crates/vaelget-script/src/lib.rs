//! QuickJS (`vaeljs-lite-core`) installer scripting runtime for Vaelget.
//!
//! By default, package install scripts execute strictly inside an in-memory `VirtualFs`
//! with bounded memory, stack, and CPU tick budgets, isolating `vael:fs` and blocking all
//! host OS modules (`vael:exec`, `vael:fetch`, `vael:os/env`, `vael:archive`, etc.).
//!
//! When a manifest explicitly declares host-capable modules in `[demands] script_modules`
//! AND those exact modules are accepted by the user or configured auto-accept policy via
//! [`ScriptCapabilities`], ONLY those demanded modules are exposed while all other
//! privileged `vael:*` built-ins remain denied.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use vaelget_core::{CoreError, InstallScope, Outcome, validate_relative_path};
use vaelget_manifest::{
    InstallAction, ManifestDemands, PRIVILEGED_VAEL_MODULES, privileged_script_modules,
    validate_action_with_demands,
};
use vaeljs_lite_core::{HostError, HostModule, HostValue, Runtime, RuntimeOptions};

pub mod config;

pub use config::{
    BundleFileMapping, BundlePackageEntry, CONFIG_FILENAMES, CONFIG_TYPES_DTS, ConfigEvalContext,
    ConfigOutputKind, EvaluatedBundle, EvaluatedConfig, EvaluatedConfigOutput, eval_config_file,
    eval_config_output_file, eval_config_output_source, eval_config_source,
    eval_machine_config_file, eval_machine_config_source, eval_machine_section_file,
    eval_machine_section_source, find_config_script_in_dir, is_config_script_path,
};

const SDK_JS: &str = include_str!("sdk.js");

/// Context passed into `vaelget:internal` (and `/vaelget/context.json` in VirtualFs)
/// for installer scripts.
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

/// Explicit host-capability grants approved by the user or policy for a script run.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScriptCapabilities {
    /// Canonical `vael:*` privileged module specifiers (or `"*"` for all demanded modules)
    /// explicitly accepted by the user or auto-accept policy.
    pub accepted_modules: BTreeSet<String>,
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
/// and enforces `demands` + `scope` (with zero privileged host module grants).
pub fn run_install_script_with_demands(
    script_rel_path: &str,
    script_source: &[u8],
    extra_pkg_files: &BTreeMap<String, Vec<u8>>,
    context: &ScriptContext,
    options: &ScriptOptions,
    scope: InstallScope,
    demands: &ManifestDemands,
) -> Outcome<ScriptOutput> {
    run_install_script_with_capabilities(
        script_rel_path,
        script_source,
        extra_pkg_files,
        context,
        options,
        scope,
        demands,
        &ScriptCapabilities::default(),
    )
}

/// Executes an install script enforcing `[demands]`, `scope`, and approved [`ScriptCapabilities`].
///
/// - When `demands.script_modules` contains zero privileged modules, execution runs inside an
///   in-memory `VirtualFs` with no host filesystem/process/network authority.
/// - When `demands.script_modules` declares privileged `vael:*` modules, ALL of them must be
///   present in `capabilities.accepted_modules` (or `"*"`) or execution fails closed before
///   creating any runtime. Even when granted, every un-demanded privileged `vael:*` module is
///   explicitly overridden with a denying host module stub.
#[allow(clippy::too_many_arguments)]
pub fn run_install_script_with_capabilities(
    script_rel_path: &str,
    script_source: &[u8],
    extra_pkg_files: &BTreeMap<String, Vec<u8>>,
    context: &ScriptContext,
    options: &ScriptOptions,
    scope: InstallScope,
    demands: &ManifestDemands,
    capabilities: &ScriptCapabilities,
) -> Outcome<ScriptOutput> {
    run_lifecycle_script(
        script_rel_path,
        script_source,
        extra_pkg_files,
        context,
        options,
        scope,
        demands,
        capabilities,
        "install",
    )
}

/// Executes an uninstall script with no privileged module grants.
pub fn run_uninstall_script_with_demands(
    script_rel_path: &str,
    script_source: &[u8],
    extra_pkg_files: &BTreeMap<String, Vec<u8>>,
    context: &ScriptContext,
    options: &ScriptOptions,
    scope: InstallScope,
    demands: &ManifestDemands,
) -> Outcome<ScriptOutput> {
    run_uninstall_script_with_capabilities(
        script_rel_path,
        script_source,
        extra_pkg_files,
        context,
        options,
        scope,
        demands,
        &ScriptCapabilities::default(),
    )
}

/// Executes an uninstall script with explicitly approved capabilities.
#[allow(clippy::too_many_arguments)]
pub fn run_uninstall_script_with_capabilities(
    script_rel_path: &str,
    script_source: &[u8],
    extra_pkg_files: &BTreeMap<String, Vec<u8>>,
    context: &ScriptContext,
    options: &ScriptOptions,
    scope: InstallScope,
    demands: &ManifestDemands,
    capabilities: &ScriptCapabilities,
) -> Outcome<ScriptOutput> {
    run_lifecycle_script(
        script_rel_path,
        script_source,
        extra_pkg_files,
        context,
        options,
        scope,
        demands,
        capabilities,
        "uninstall",
    )
}

#[allow(clippy::too_many_arguments)]
fn run_lifecycle_script(
    script_rel_path: &str,
    script_source: &[u8],
    extra_pkg_files: &BTreeMap<String, Vec<u8>>,
    context: &ScriptContext,
    options: &ScriptOptions,
    scope: InstallScope,
    demands: &ManifestDemands,
    capabilities: &ScriptCapabilities,
    lifecycle: &str,
) -> Outcome<ScriptOutput> {
    let normalized_script = normalize_script_path(script_rel_path)?;
    let demanded_privileged: BTreeSet<String> = privileged_script_modules(&demands.script_modules)
        .into_iter()
        .collect();

    let accept_all = capabilities.accepted_modules.contains("*");
    if !accept_all {
        let missing: Vec<String> = demanded_privileged
            .iter()
            .filter(|m| !capabilities.accepted_modules.contains(*m))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(CoreError::Script(format!(
                "script demands privileged host modules [{}] which were not accepted; re-run with acceptance or configure [demands].auto_accept_script_modules",
                missing.join(", ")
            )));
        }
    }

    let context_json = serde_json::to_string_pretty(context)
        .map_err(|e| CoreError::Script(format!("failed to serialize script context: {e}")))?;

    let captured_actions: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let capture_slot = Arc::clone(&captured_actions);
    let internal_ctx = context_json.clone();
    let internal_module = HostModule::new("vaelget:internal")
        .with_sync_fn("getContextJson", move |_ctx, _args| {
            Ok(HostValue::String(internal_ctx.clone()))
        })
        .with_sync_fn("submitActionsJson", move |_ctx, args| {
            let Some(HostValue::String(payload)) = args.into_iter().next() else {
                return Err(HostError::type_error("submitActionsJson expects a string"));
            };
            if payload.len() > 4 * 1024 * 1024 {
                return Err(HostError::range_error(
                    "emitted actions payload exceeds 4 MiB",
                ));
            }
            let mut guard = capture_slot
                .lock()
                .map_err(|_| HostError::new("actions lock poisoned"))?;
            *guard = Some(payload);
            Ok(HostValue::Undefined)
        });

    let stdout_buf = BoundedWriter::into_arc();
    let stderr_buf = BoundedWriter::into_arc();

    let mut runtime_opts = RuntimeOptions::new()
        .with_memory_limit(options.memory_limit_bytes)
        .with_max_stack_size(options.max_stack_bytes)
        .with_interrupt_budget(options.interrupt_budget)
        .with_force_tty(false)
        .with_stdout(stdout_buf.clone())
        .with_stderr(stderr_buf.clone())
        .with_host_module(internal_module);

    let host_tempdir: Option<tempfile::TempDir>;
    let entry_specifier: String;

    if demanded_privileged.is_empty() {
        host_tempdir = None;
        let mut vfs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        vfs.insert(
            "/vaelget/context.json".to_owned(),
            context_json.into_bytes(),
        );
        vfs.insert("/vaelget/sdk.js".to_owned(), SDK_JS.as_bytes().to_vec());
        for (rel, bytes) in extra_pkg_files {
            validate_relative_path(rel)?;
            let mapped = map_script_extension_if_vael(rel);
            vfs.insert(
                format!("/pkg/{mapped}"),
                rewrite_vael_import_specifiers(bytes),
            );
        }
        vfs.insert(
            format!("/pkg/{normalized_script}"),
            rewrite_vael_import_specifiers(script_source),
        );
        let runner_js = render_runner_js(
            "/vaelget/sdk.js",
            &format!("/pkg/{normalized_script}"),
            lifecycle,
        );
        vfs.insert("/vaelget/runner.js".to_owned(), runner_js.into_bytes());
        // `vael:os/env` is VFS-active (empty in-memory store) in
        // `vaeljs-lite-core` 0.0.0-alpha.21, but Vaelget classifies it as
        // privileged: default scripts must not import it at all. Host env
        // access is only available in host mode via demands + acceptance.
        runtime_opts = runtime_opts
            .with_virtual_fs(vfs)
            .with_blocked_builtins(vec!["vael:os/env".to_owned()]);
        entry_specifier = "/vaelget/runner.js".to_owned();
    } else {
        // Host-capable mode: only expose privileged `vael:*` modules explicitly listed in
        // `[demands] script_modules`; override every other privileged module with a denying stub.
        for &spec in PRIVILEGED_VAEL_MODULES {
            if !demanded_privileged.contains(spec) {
                let denied_spec = spec.to_owned();
                let stub = HostModule::new(spec)
                    .allow_override_builtin(true)
                    .with_sync_fn("denied", move |_ctx, _args| {
                        Err(HostError::with_code(
                            "VAELGET_DEMAND_DENIED",
                            format!(
                                "module `{denied_spec}` is not declared in [demands] script_modules"
                            ),
                        ))
                    });
                runtime_opts = runtime_opts.with_host_module(stub);
            }
        }

        let td = tempfile::Builder::new()
            .prefix("vaelget-script-")
            .tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(td.path(), fs::Permissions::from_mode(0o700))?;
        }

        let internal_dir = td.path().join("vaelget_internal");
        let pkg_dir = td.path().join("pkg");
        fs::create_dir_all(&internal_dir)?;
        fs::create_dir_all(&pkg_dir)?;
        fs::write(internal_dir.join("sdk.js"), SDK_JS.as_bytes())?;

        for (rel, bytes) in extra_pkg_files {
            let safe_rel = validate_relative_path(&map_script_extension_if_vael(rel))?;
            let dst = pkg_dir.join(safe_rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(dst, rewrite_vael_import_specifiers(bytes))?;
        }
        let script_rel = validate_relative_path(&normalized_script)?;
        let script_dst = pkg_dir.join(script_rel);
        if let Some(parent) = script_dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(script_dst, rewrite_vael_import_specifiers(script_source))?;

        let runner_js = render_runner_js(
            "./sdk.js",
            &format!("../pkg/{normalized_script}"),
            lifecycle,
        );
        let runner_path = internal_dir.join("runner.js");
        fs::write(&runner_path, runner_js.as_bytes())?;
        entry_specifier = runner_path.to_string_lossy().into_owned();
        host_tempdir = Some(td);
    }

    let mut runtime = Runtime::with_options(runtime_opts)
        .map_err(|e| CoreError::Script(format!("failed to create QuickJS runtime: {e}")))?;

    let exec_result = if demanded_privileged.is_empty() {
        runtime.run_virtual_file(&entry_specifier)
    } else {
        runtime.run_file(&entry_specifier)
    };
    if let Err(err) = exec_result {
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
    drop(host_tempdir);

    let raw_actions = captured_actions
        .lock()
        .map_err(|_| CoreError::Script("actions capture lock poisoned".to_owned()))?
        .take()
        .ok_or_else(|| CoreError::Script("script did not submit actions payload".to_owned()))?;

    let actions: Vec<InstallAction> = serde_json::from_str(&raw_actions)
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

fn render_runner_js(sdk_specifier: &str, pkg_specifier: &str, lifecycle: &str) -> String {
    format!(
        r#"import {{ submitActionsJson }} from "vaelget:internal";
import sdk, {{ __serializeActions }} from "{sdk_specifier}";
import * as pkgMod from "{pkg_specifier}";

const entry = typeof pkgMod.{lifecycle} === "function"
  ? pkgMod.{lifecycle}
  : (typeof pkgMod.default?.{lifecycle} === "function" ? pkgMod.default.{lifecycle}
  : (typeof pkgMod.default === "function" ? pkgMod.default : null));

if (!entry) {{
  throw new Error("{lifecycle} script must export an `{lifecycle}(vg)` function or default function");
}}

await entry(sdk);
submitActionsJson(__serializeActions());
"#
    )
}

/// Rewrites relative `.vts`/`.vjs` module specifiers in static
/// `import`/`export ... from` and dynamic `import(...)` string literals to
/// the `.ts`/`.js` names under which helpers are mounted in the runtime
/// filesystem. Ordinary string data (not in an import context) is untouched.
pub(crate) fn rewrite_vael_import_specifiers(source: &[u8]) -> Vec<u8> {
    fn ends_with_keyword(s: &str, keyword: &str) -> bool {
        let Some(prefix) = s.strip_suffix(keyword) else {
            return false;
        };
        prefix
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
    }
    fn push_tail(tail: &mut String, c: char) {
        tail.push(c);
        if tail.chars().count() > 128 {
            tail.remove(0);
        }
    }

    let text = String::from_utf8_lossy(source).into_owned();
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut tail = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                out.push(chars[i]);
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            out.push(c);
            out.push(chars[i + 1]);
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                out.push(chars[i]);
                i += 1;
            }
            if i + 1 < chars.len() {
                out.push(chars[i]);
                out.push(chars[i + 1]);
                i += 2;
            }
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            let quote = c;
            i += 1;
            let mut content = String::new();
            let mut closed = false;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' {
                    content.push(ch);
                    if i + 1 < chars.len() {
                        content.push(chars[i + 1]);
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if ch == quote {
                    closed = true;
                    i += 1;
                    break;
                }
                content.push(ch);
                i += 1;
            }
            let trimmed = tail.trim_end();
            let is_import_context = ends_with_keyword(trimmed, "from")
                || ends_with_keyword(trimmed, "import")
                || (trimmed.ends_with('(')
                    && ends_with_keyword(trimmed[..trimmed.len() - 1].trim_end(), "import"));
            let rewritten = if is_import_context
                && closed
                && !content.contains('\\')
                && !content.contains("${")
                && (content.starts_with("./") || content.starts_with("../"))
            {
                let lower = content.to_ascii_lowercase();
                if lower.ends_with(".vts") {
                    format!("{}.ts", &content[..content.len() - 4])
                } else if lower.ends_with(".vjs") {
                    format!("{}.js", &content[..content.len() - 4])
                } else {
                    content.clone()
                }
            } else {
                content.clone()
            };
            out.push(quote);
            out.push_str(&rewritten);
            if closed {
                out.push(quote);
            }
            tail.clear();
            tail.push(' ');
            continue;
        }
        out.push(c);
        push_tail(&mut tail, c);
        i += 1;
    }
    out.into_bytes()
}

fn map_script_extension_if_vael(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.ends_with(".vts") {
        format!("{}.ts", &raw[..raw.len() - 4])
    } else if lower.ends_with(".vjs") {
        format!("{}.js", &raw[..raw.len() - 4])
    } else {
        raw.to_owned()
    }
}

fn normalize_script_path(raw: &str) -> Outcome<String> {
    validate_relative_path(raw)?;
    let lower = raw.to_ascii_lowercase();
    if !(lower.ends_with(".js")
        || lower.ends_with(".vjs")
        || lower.ends_with(".mjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".vts")
        || lower.ends_with(".mts"))
    {
        return Err(CoreError::Script(format!(
            "unsupported script extension: {raw:?} (expected .vts, .ts, .mts, .vjs, .js, or .mjs)"
        )));
    }
    Ok(map_script_extension_if_vael(raw))
}
