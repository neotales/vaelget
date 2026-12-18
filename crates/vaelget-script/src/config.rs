//! TypeScript/JavaScript `defineConfig` manifest configuration evaluator.
//!
//! Evaluates `vpkg.vts`, `vpkg.ts`, `vpkg.mts`, `vpkg.vjs`, `vpkg.js`, or `vpkg.mjs` strictly
//! inside an isolated `VirtualFs` QuickJS runtime (`vaeljs-lite-core`) with zero
//! host filesystem, network, process, or environment authority, returning a validated
//! [`VaelManifest`] ready for transformation into TOML, YAML, JSON, or direct packing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use vaelget_core::{CoreError, Outcome, validate_relative_path};
use vaelget_manifest::{
    MachineParseOptions, MachineProfile, ManifestFormat, PackageKind, VaelManifest,
};
use vaeljs_lite_core::{HostError, HostModule, HostValue, Runtime, RuntimeOptions};

use crate::{BoundedWriter, ScriptOptions, read_buffer, rewrite_vael_import_specifiers};

const CONFIG_SDK_JS: &str = include_str!("config_sdk.js");

/// Ambient TypeScript declarations (`vaelget.d.ts`) for `vpkg.ts`/`vpkg.vts` and `scripts/install.ts`.
pub const CONFIG_TYPES_DTS: &str = include_str!("vaelget.d.ts");

/// Precedence-ordered manifest configuration script filenames auto-discovered in a directory.
pub const CONFIG_FILENAMES: &[&str] = &[
    "vpkg.vts", "vpkg.ts", "vpkg.mts", "vpkg.vjs", "vpkg.js", "vpkg.mjs",
];

const MAX_CONFIG_SCRIPT_BYTES: usize = 1024 * 1024;
const MAX_CONFIG_HELPER_FILES: usize = 64;
const MAX_CONFIG_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_HELPER_WALK_DEPTH: usize = 4;
const MAX_DIR_FILES: usize = 1024;
const MAX_BUNDLE_PACKAGES: usize = 128;

/// Context passed into `(ctx) => defineConfig(...)` manifest configuration factories.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigEvalContext {
    /// Key-value variables passed from CLI `--var KEY=VALUE` or embedders.
    pub vars: BTreeMap<String, String>,
    /// Relative payload/script file paths discovered next to the config file (`bin/`, `files/`, `scripts/`, `dist/`, `targets/`).
    pub dir_files: Vec<String>,
}

/// File mapping for explicit per-target `bins`, `files`, or `scripts` entries in a bundle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFileMapping {
    /// Relative source path inside the package config's base directory.
    pub src: String,
    /// Optional relative destination path inside the archive bucket (`bin/`, `files/`, `scripts/`).
    #[serde(default)]
    pub dest: Option<String>,
    /// Marks a file under `files/` as executable when unpacked (`0o755`).
    #[serde(default)]
    pub executable: bool,
}

/// Concrete OS/arch package entry inside an evaluated multi-package bundle.
#[derive(Clone, Debug, PartialEq)]
pub struct BundlePackageEntry {
    /// Parsed and validated `kind = "package"` manifest.
    pub manifest: VaelManifest,
    /// Optional relative directory containing executables for `bin/`.
    pub bin_dir: Option<String>,
    /// Optional relative directory containing payload files for `files/`.
    pub files_dir: Option<String>,
    /// Optional relative directory containing install/uninstall scripts for `scripts/`.
    pub scripts_dir: Option<String>,
    /// Explicit binary file mappings to embed under `bin/`.
    pub bins: Vec<BundleFileMapping>,
    /// Explicit payload file mappings to embed under `files/`.
    pub files: Vec<BundleFileMapping>,
    /// Explicit script file mappings to embed under `scripts/`.
    pub scripts: Vec<BundleFileMapping>,
}

/// Multi-target package bundle produced by `defineBundle` or `defineTargetMatrix`.
#[derive(Clone, Debug, PartialEq)]
pub struct EvaluatedBundle {
    /// Emitted manifests (`package`, `external`, or `meta` entries).
    pub packages: Vec<BundlePackageEntry>,
    /// Optional `kind = "meta"` manifest referencing the concrete target packages.
    pub meta: Option<VaelManifest>,
    /// Optional explicit latest version pin for the bundle's package versions.
    pub latest: Option<String>,
}

/// Kind-tagged evaluation output from a `vpkg.ts` / `vpkg.vts` config script.
#[derive(Clone, Debug, PartialEq)]
pub enum ConfigOutputKind {
    /// A single manifest (`kind = "package"`, `"meta"`, or `"external"`).
    Single(Box<VaelManifest>),
    /// A multi-package bundle with optional top-level `kind = "meta"` manifest.
    Bundle(Box<EvaluatedBundle>),
    /// A desired machine profile.
    MachineProfile(Box<MachineProfile>),
}

/// Full evaluated configuration output including captured stdout/stderr.
#[derive(Clone, Debug, PartialEq)]
pub struct EvaluatedConfigOutput {
    /// Evaluated single manifest or multi-package bundle.
    pub kind: ConfigOutputKind,
    /// Captured stdout from evaluating the config script.
    pub stdout: String,
    /// Captured stderr from evaluating the config script.
    pub stderr: String,
}

/// Evaluated and validated manifest result produced by a single-manifest `vpkg.ts` / `vpkg.vts` config script.
#[derive(Clone, Debug, PartialEq)]
pub struct EvaluatedConfig {
    /// Parsed and strictly validated manifest.
    pub manifest: VaelManifest,
    /// Captured stdout from evaluating the config script.
    pub stdout: String,
    /// Captured stderr from evaluating the config script.
    pub stderr: String,
}

/// Returns `true` if `path` uses a Vaelget TypeScript/JavaScript config extension
/// (`.vts`, `.ts`, `.mts`, `.vjs`, `.js`, `.mjs`).
pub fn is_config_script_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|ext| matches!(ext.as_str(), "vts" | "ts" | "mts" | "vjs" | "js" | "mjs"))
}

/// Searches `dir` in [`CONFIG_FILENAMES`] order and returns the first real regular file found.
pub fn find_config_script_in_dir(dir: &Path) -> Option<PathBuf> {
    for name in CONFIG_FILENAMES {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            return Some(candidate);
        }
    }
    None
}

/// Evaluates a manifest config script file (`vpkg.vts`, `vpkg.ts`, `vpkg.mts`, `vpkg.vjs`, `vpkg.js`, `vpkg.mjs`)
/// inside a sandboxed `VirtualFs`, requiring a single manifest result (`defineConfig`).
pub fn eval_config_file(
    config_path: &Path,
    vars: BTreeMap<String, String>,
    options: &ScriptOptions,
) -> Outcome<EvaluatedConfig> {
    let out = eval_config_output_file(config_path, vars, options)?;
    into_single_evaluated_config(out)
}

/// Evaluates manifest config script bytes in a hermetic `VirtualFs` QuickJS runtime,
/// requiring a single manifest result (`defineConfig`).
pub fn eval_config_source(
    filename: &str,
    source: &[u8],
    helper_files: &BTreeMap<String, Vec<u8>>,
    context: &ConfigEvalContext,
    options: &ScriptOptions,
) -> Outcome<EvaluatedConfig> {
    let out = eval_config_output_source(filename, source, helper_files, context, options)?;
    into_single_evaluated_config(out)
}

fn into_single_evaluated_config(out: EvaluatedConfigOutput) -> Outcome<EvaluatedConfig> {
    match out.kind {
        ConfigOutputKind::Single(manifest) => Ok(EvaluatedConfig {
            manifest: *manifest,
            stdout: out.stdout,
            stderr: out.stderr,
        }),
        ConfigOutputKind::Bundle(_) => Err(CoreError::Manifest(
            "config script exports a multi-package bundle; use `vget pack --out-dir`, `vget render --out-dir`, `vget validate`, or `vget registry publish`".to_owned(),
        )),
        ConfigOutputKind::MachineProfile(_) => Err(CoreError::Manifest(
            "config script exports a machine profile; use `vget apply`, `vget render`, or `vget validate`".to_owned(),
        )),
    }
}

/// Evaluates a file and requires a machine profile.
pub fn eval_machine_config_file(
    config_path: &Path,
    vars: BTreeMap<String, String>,
    options: &ScriptOptions,
) -> Outcome<MachineProfile> {
    into_machine_profile(eval_config_output_file(config_path, vars, options)?)
}

/// Evaluates source and requires a machine profile.
pub fn eval_machine_config_source(
    filename: &str,
    source: &[u8],
    helper_files: &BTreeMap<String, Vec<u8>>,
    context: &ConfigEvalContext,
    options: &ScriptOptions,
) -> Outcome<MachineProfile> {
    into_machine_profile(eval_config_output_source(
        filename,
        source,
        helper_files,
        context,
        options,
    )?)
}

/// Evaluates a host-config script file and extracts a machine/packages section.
///
/// The script is evaluated hermetically in a `VirtualFs`. When
/// `parse_options.section` names a section, a matching named export is
/// preferred, otherwise the section is traversed inside the default/config
/// export. Without a section, the default/config export (or a named
/// `vaelget`/`packages`/`tools` export) is used. Factory exports are called
/// with the evaluation context (`ctx.vars`, `ctx.dirFiles`).
pub fn eval_machine_section_file(
    config_path: &Path,
    vars: BTreeMap<String, String>,
    parse_options: &MachineParseOptions,
    options: &ScriptOptions,
) -> Outcome<MachineProfile> {
    let loaded = load_config_script_file(config_path, vars)?;
    eval_machine_section_source(
        &loaded.filename,
        &loaded.source,
        &loaded.helpers,
        &loaded.context,
        parse_options,
        options,
    )
}

/// Evaluates host-config script bytes and extracts a machine/packages section.
///
/// See [`eval_machine_section_file`] for the export-resolution rules.
pub fn eval_machine_section_source(
    filename: &str,
    source: &[u8],
    helper_files: &BTreeMap<String, Vec<u8>>,
    context: &ConfigEvalContext,
    parse_options: &MachineParseOptions,
    options: &ScriptOptions,
) -> Outcome<MachineProfile> {
    let (raw_json, _stdout, _stderr) =
        eval_script_raw_json(filename, source, helper_files, context, options, |entry| {
            render_machine_section_runner_js(entry, parse_options.section.as_deref())
        })?;
    let mut root: Value = serde_json::from_str(&raw_json)
        .map_err(|e| CoreError::Manifest(format!("generated config is invalid JSON: {e}")))?;
    if let Some(obj) = root.as_object_mut() {
        obj.remove("__vaelgetKind");
        // Unwrap `definePackages(...)` assigned to a `packages` export:
        // `{ packages: { __vaelgetKind: "machine_profile", packages: inner } }`.
        let inner = obj
            .get("packages")
            .and_then(Value::as_object)
            .filter(|packages| {
                packages
                    .get("__vaelgetKind")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kind == "machine_profile")
                    && packages.contains_key("packages")
            })
            .and_then(|packages| packages.get("packages").cloned());
        if let Some(inner) = inner {
            obj.insert("packages".to_owned(), inner);
        }
    }
    // The JS runner has already traversed the requested section, so the
    // section path must not be applied a second time by the Rust parser.
    let mut inner_options = parse_options.clone();
    inner_options.section = None;
    MachineProfile::from_json_value(&root, &inner_options)
}

fn into_machine_profile(out: EvaluatedConfigOutput) -> Outcome<MachineProfile> {
    match out.kind {
        ConfigOutputKind::MachineProfile(profile) => Ok(*profile),
        _ => Err(CoreError::Manifest(
            "config script does not export a machine profile".to_owned(),
        )),
    }
}

/// Evaluates a manifest or multi-package bundle config script file inside a sandboxed `VirtualFs`,
/// loading safe sibling helper modules from the same directory.
pub fn eval_config_output_file(
    config_path: &Path,
    vars: BTreeMap<String, String>,
    options: &ScriptOptions,
) -> Outcome<EvaluatedConfigOutput> {
    let loaded = load_config_script_file(config_path, vars)?;
    eval_config_output_source(
        &loaded.filename,
        &loaded.source,
        &loaded.helpers,
        &loaded.context,
        options,
    )
}

/// A loaded config script plus sibling helpers and its evaluation context.
struct LoadedConfigScript {
    filename: String,
    source: Vec<u8>,
    helpers: BTreeMap<String, Vec<u8>>,
    context: ConfigEvalContext,
}

/// Loads a config script file plus sibling helpers and builds its evaluation context.
fn load_config_script_file(
    config_path: &Path,
    vars: BTreeMap<String, String>,
) -> Outcome<LoadedConfigScript> {
    let meta = fs::symlink_metadata(config_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoreError::Manifest(format!(
            "config script {} must be a real regular file",
            config_path.display()
        )));
    }
    if meta.len() as usize > MAX_CONFIG_SCRIPT_BYTES {
        return Err(CoreError::Manifest(format!(
            "config script {} exceeds 1 MiB size limit",
            config_path.display()
        )));
    }
    let source = fs::read(config_path)?;
    let filename = config_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| CoreError::Manifest("invalid config filename".to_owned()))?
        .to_owned();

    let mut helpers = BTreeMap::new();
    let mut dir_files = BTreeSet::new();
    if let Some(parent) = config_path.parent()
        && parent.is_dir()
    {
        collect_helper_scripts(parent, parent, &filename, 0, &mut helpers)?;
        for sub in ["bin", "files", "scripts", "dist", "targets"] {
            if dir_files.len() >= MAX_DIR_FILES {
                break;
            }
            let sub_dir = parent.join(sub);
            if let Ok(sub_meta) = fs::symlink_metadata(&sub_dir)
                && !sub_meta.file_type().is_symlink()
                && sub_meta.is_dir()
            {
                collect_dir_files(&sub_dir, sub, &mut dir_files)?;
            }
        }
    }

    let ctx = ConfigEvalContext {
        vars,
        dir_files: dir_files.into_iter().collect(),
    };
    Ok(LoadedConfigScript {
        filename,
        source,
        helpers,
        context: ctx,
    })
}

/// Evaluates manifest or multi-package bundle config script bytes in a hermetic `VirtualFs`
/// QuickJS runtime.
pub fn eval_config_output_source(
    filename: &str,
    source: &[u8],
    helper_files: &BTreeMap<String, Vec<u8>>,
    context: &ConfigEvalContext,
    options: &ScriptOptions,
) -> Outcome<EvaluatedConfigOutput> {
    let (raw_json, stdout, stderr) = eval_script_raw_json(
        filename,
        source,
        helper_files,
        context,
        options,
        render_config_runner_js,
    )?;
    let mut root: Value = serde_json::from_str(&raw_json)
        .map_err(|e| CoreError::Manifest(format!("generated config is invalid JSON: {e}")))?;

    let obj = root.as_object();
    let kind_tag = obj
        .and_then(|o| o.get("__vaelgetKind"))
        .and_then(Value::as_str);
    let is_bundle = kind_tag == Some("bundle")
        || obj.is_some_and(|o| {
            o.get("package").is_none()
                && o.get("packages")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_object)
                    .is_some_and(|first| first.contains_key("manifest"))
        });
    let is_machine = kind_tag == Some("machine_profile")
        || obj.is_some_and(|o| {
            o.get("package").is_none()
                && !is_bundle
                && (o.contains_key("vaelget")
                    || o.contains_key("machine")
                    || o.contains_key("packages")
                    || o.contains_key("tools"))
        });

    let kind = if is_machine {
        normalize_machine_json(&mut root)?;
        ConfigOutputKind::MachineProfile(Box::new(MachineProfile::from_json_value(
            &root,
            &MachineParseOptions::default(),
        )?))
    } else if is_bundle {
        ConfigOutputKind::Bundle(Box::new(parse_bundle_json(&mut root)?))
    } else {
        ConfigOutputKind::Single(Box::new(parse_manifest_value(root)?))
    };

    Ok(EvaluatedConfigOutput {
        kind,
        stdout,
        stderr,
    })
}

/// Runs a config script in the hermetic `VirtualFs` runtime and returns its submitted JSON,
/// captured stdout, and captured stderr. `make_runner` builds the runner JS for the entry path.
fn eval_script_raw_json<F>(
    filename: &str,
    source: &[u8],
    helper_files: &BTreeMap<String, Vec<u8>>,
    context: &ConfigEvalContext,
    options: &ScriptOptions,
    make_runner: F,
) -> Outcome<(String, String, String)>
where
    F: FnOnce(&str) -> String,
{
    if source.len() > MAX_CONFIG_SCRIPT_BYTES {
        return Err(CoreError::Manifest(
            "config script exceeds 1 MiB size limit".to_owned(),
        ));
    }

    let entry_vfs_rel = normalize_config_vfs_rel(filename)?;
    let ctx_json = serde_json::to_string_pretty(context)
        .map_err(|e| CoreError::Script(format!("failed to serialize config context: {e}")))?;

    let captured_json: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let capture_slot = Arc::clone(&captured_json);
    let internal_ctx = ctx_json.clone();

    let internal_module = HostModule::new("vaelget:config-internal")
        .with_sync_fn("getConfigContextJson", move |_ctx, _args| {
            Ok(HostValue::String(internal_ctx.clone()))
        })
        .with_sync_fn("submitConfigJson", move |_ctx, args| {
            let Some(HostValue::String(payload)) = args.into_iter().next() else {
                return Err(HostError::type_error("submitConfigJson expects a string"));
            };
            if payload.len() > MAX_CONFIG_OUTPUT_BYTES {
                return Err(HostError::range_error(
                    "generated manifest payload exceeds 4 MiB",
                ));
            }
            let mut guard = capture_slot
                .lock()
                .map_err(|_| HostError::new("config capture lock poisoned"))?;
            *guard = Some(payload);
            Ok(HostValue::Undefined)
        });

    let sdk_config = HostModule::new("vaelget:config").with_esm_wrapper(CONFIG_SDK_JS);
    let sdk_vpkg = HostModule::new("vaelget:vpkg").with_esm_wrapper(CONFIG_SDK_JS);
    // Canonical shared multi-tool `vaelenv.ts` config helper: the inert
    // identity shim from the shared `vaelenv` crate, served verbatim so a
    // portable file evaluates identically in every host. Loading it
    // registers nothing; the runners below extract the resulting plain
    // value under Vaelget's existing precedence (named export beats
    // default/config for the requested section) and only the selected
    // section is ingested.
    let sdk_env = HostModule::new(vaelenv::MODULE_SPECIFIER).with_esm_wrapper(vaelenv::MODULE_JS);
    // Temporary `vael:hearth` compatibility alias for the same portable
    // shim content until `vaelhearth` finishes cutting over (`vael:env`
    // itself is never aliased to Vaelhearth's registering module). In
    // Vaelget a file importing either specifier has loaded the portable
    // shim; no provenance is inferred from exported values.
    let sdk_hearth = HostModule::new("vael:hearth").with_esm_wrapper(vaelenv::MODULE_JS);

    let stdout_buf = BoundedWriter::into_arc();
    let stderr_buf = BoundedWriter::into_arc();

    let mut vfs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (rel, bytes) in helper_files {
        if let Ok(mapped) = normalize_config_vfs_rel(rel) {
            if bytes.len() > MAX_CONFIG_SCRIPT_BYTES {
                return Err(CoreError::Manifest(format!(
                    "config helper {rel} exceeds 1 MiB size limit"
                )));
            }
            vfs.insert(
                format!("/cfg/{mapped}"),
                rewrite_vael_import_specifiers(bytes),
            );
        }
    }
    let entry_specifier = format!("/cfg/{entry_vfs_rel}");
    vfs.insert(
        entry_specifier.clone(),
        rewrite_vael_import_specifiers(source),
    );

    let runner_js = make_runner(&entry_specifier);
    vfs.insert(
        "/vaelget/config_runner.js".to_owned(),
        runner_js.into_bytes(),
    );

    let runtime_opts = RuntimeOptions::new()
        .with_memory_limit(options.memory_limit_bytes)
        .with_max_stack_size(options.max_stack_bytes)
        .with_interrupt_budget(options.interrupt_budget)
        .with_force_tty(false)
        .with_stdout(stdout_buf.clone())
        .with_stderr(stderr_buf.clone())
        .with_host_module(internal_module)
        .with_host_module(sdk_config)
        .with_host_module(sdk_vpkg)
        .with_host_module(sdk_env)
        .with_host_module(sdk_hearth)
        // `vael:os/env` (privileged host env) is rejected during hermetic
        // config evaluation; `"vael:env"` above is the separate
        // zero-privilege declarative config shim.
        .with_blocked_builtins(vec!["vael:os/env".to_owned()])
        .with_virtual_fs(vfs);

    let mut runtime = Runtime::with_options(runtime_opts)
        .map_err(|e| CoreError::Script(format!("failed to create QuickJS config runtime: {e}")))?;

    if let Err(err) = runtime.run_virtual_file("/vaelget/config_runner.js") {
        let stderr = read_buffer(&stderr_buf);
        let err_text = err.to_string();
        let hint = foreign_module_hint(&err_text, source, helper_files);
        return Err(CoreError::Script(format!(
            "config evaluation failed: {err_text}{hint}{}",
            if stderr.is_empty() {
                String::new()
            } else {
                format!(" (stderr: {stderr})")
            }
        )));
    }

    let raw_json = captured_json
        .lock()
        .map_err(|_| CoreError::Script("config capture lock poisoned".to_owned()))?
        .take()
        .ok_or_else(|| {
            CoreError::Script("config script did not submit a configuration object".to_owned())
        })?;

    Ok((raw_json, read_buffer(&stdout_buf), read_buffer(&stderr_buf)))
}

/// Returns an actionable hint when a failure looks like an unresolved foreign
/// (host-only) module import outside `vaelget:*` and local helpers.
fn foreign_module_hint(
    err_text: &str,
    source: &[u8],
    helper_files: &BTreeMap<String, Vec<u8>>,
) -> String {
    let lower = err_text.to_ascii_lowercase();
    let looks_unresolved = lower.contains("vael:")
        || lower.contains("node:")
        || lower.contains("cannot find module")
        || lower.contains("failed to resolve")
        || lower.contains("unknown module")
        || lower.contains("module not found")
        || lower.contains("no such module")
        || lower.contains("could not resolve");
    let has_foreign_spec = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        text.contains("\"vael:")
            || text.contains("'vael:")
            || text.contains("\"node:")
            || text.contains("'node:")
    };
    let foreign_in_source =
        has_foreign_spec(source) || helper_files.values().any(|b| has_foreign_spec(b));
    if looks_unresolved && (foreign_in_source || lower.contains("vael:")) {
        " (host-specific modules are unavailable in standalone vget; pass evaluated JSON to MachineProfile::from_json_value or export pure config data)".to_owned()
    } else {
        String::new()
    }
}

fn normalize_machine_json(root: &mut Value) -> Outcome<()> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| CoreError::Manifest("machine profile must be an object".into()))?;
    obj.remove("__vaelgetKind");
    rename_aliases(obj, &[("schemaVersion", "schema_version")], "root")?;
    if let Some(defaults) = obj.get_mut("defaults").and_then(Value::as_object_mut) {
        rename_aliases(
            defaults,
            &[
                ("rebootPolicy", "reboot_policy"),
                ("allowMajorUpgrades", "allow_major_upgrades"),
            ],
            "defaults",
        )?;
    }
    if let Some(packages) = obj.get_mut("packages").and_then(Value::as_array_mut) {
        for (i, package) in packages.iter_mut().enumerate() {
            if let Some(package) = package.as_object_mut() {
                rename_aliases(
                    package,
                    &[
                        ("dependsOn", "depends_on"),
                        ("rebootReason", "reboot_reason"),
                        ("acceptDemands", "accept_demands"),
                        ("sideBySide", "side_by_side"),
                    ],
                    &format!("packages[{i}]"),
                )?;
            }
        }
    }
    Ok(())
}

fn parse_manifest_value(mut root: Value) -> Outcome<VaelManifest> {
    normalize_manifest_json(&mut root)?;
    let normalized_json = serde_json::to_string(&root)
        .map_err(|e| CoreError::Manifest(format!("failed to serialize normalized config: {e}")))?;
    VaelManifest::parse(&normalized_json, ManifestFormat::Json)
}

fn parse_bundle_json(root: &mut Value) -> Outcome<EvaluatedBundle> {
    let Some(obj) = root.as_object_mut() else {
        return Err(CoreError::Manifest(
            "bundle config root must evaluate to a JSON object".to_owned(),
        ));
    };
    obj.remove("__vaelgetKind");

    for key in obj.keys() {
        if !matches!(key.as_str(), "packages" | "meta" | "latest") {
            return Err(CoreError::Manifest(format!(
                "unknown field `{key}` in bundle config (expected `packages`, optional `meta`, and optional `latest`)"
            )));
        }
    }

    let latest = match obj.remove("latest") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            if raw.is_empty() {
                return Err(CoreError::Manifest(
                    "bundle `latest` must be a non-empty version string".to_owned(),
                ));
            }
            Some(raw)
        }
        Some(_) => {
            return Err(CoreError::Manifest(
                "bundle `latest` must be a version string".to_owned(),
            ));
        }
    };

    let packages_val = obj.remove("packages").ok_or_else(|| {
        CoreError::Manifest("bundle config requires a `packages` array".to_owned())
    })?;
    let Value::Array(raw_packages) = packages_val else {
        return Err(CoreError::Manifest(
            "bundle `packages` must be a non-empty array".to_owned(),
        ));
    };
    if raw_packages.is_empty() {
        return Err(CoreError::Manifest(
            "bundle `packages` must contain at least one package".to_owned(),
        ));
    }
    if raw_packages.len() > MAX_BUNDLE_PACKAGES {
        return Err(CoreError::Manifest(format!(
            "bundle exceeds {MAX_BUNDLE_PACKAGES} packages limit"
        )));
    }

    let mut seen_ids = BTreeSet::new();
    let mut packages = Vec::with_capacity(raw_packages.len());

    for (idx, mut item) in raw_packages.into_iter().enumerate() {
        let ctx = format!("bundle.packages[{idx}]");
        let Some(pobj) = item.as_object_mut() else {
            return Err(CoreError::Manifest(format!("{ctx} must be an object")));
        };
        rename_aliases(
            pobj,
            &[
                ("binDir", "bin_dir"),
                ("filesDir", "files_dir"),
                ("scriptsDir", "scripts_dir"),
            ],
            &ctx,
        )?;
        for key in pobj.keys() {
            if !matches!(
                key.as_str(),
                "manifest" | "bin_dir" | "files_dir" | "scripts_dir" | "bins" | "files" | "scripts"
            ) {
                return Err(CoreError::Manifest(format!(
                    "unknown field `{key}` in {ctx}"
                )));
            }
        }

        let manifest_val = pobj
            .remove("manifest")
            .ok_or_else(|| CoreError::Manifest(format!("{ctx} requires a `manifest` object")))?;
        let manifest = parse_manifest_value(manifest_val)?;
        let has_file_mapping = [
            "bin_dir",
            "files_dir",
            "scripts_dir",
            "bins",
            "files",
            "scripts",
        ]
        .iter()
        .any(|key| pobj.get(*key).is_some_and(|value| !value.is_null()));
        if manifest.package.kind != PackageKind::Package && has_file_mapping {
            return Err(CoreError::Manifest(format!(
                "{ctx} declares bundle file-mapping fields for kind {:?}; only kind \"package\" supports bin_dir/files_dir/scripts_dir/bins/files/scripts",
                manifest.package.kind
            )));
        }
        if !seen_ids.insert((
            manifest.package.id.as_str().to_owned(),
            manifest.package.version.clone(),
        )) {
            return Err(CoreError::Manifest(format!(
                "duplicate package ({}, {}) in bundle",
                manifest.package.id, manifest.package.version
            )));
        }

        let bin_dir = take_validated_rel_opt(pobj, "bin_dir", &ctx)?;
        let files_dir = take_validated_rel_opt(pobj, "files_dir", &ctx)?;
        let scripts_dir = take_validated_rel_opt(pobj, "scripts_dir", &ctx)?;
        let bins = take_bundle_mappings(pobj, "bins", &ctx)?;
        let files = take_bundle_mappings(pobj, "files", &ctx)?;
        let scripts = take_bundle_mappings(pobj, "scripts", &ctx)?;

        packages.push(BundlePackageEntry {
            manifest,
            bin_dir,
            files_dir,
            scripts_dir,
            bins,
            files,
            scripts,
        });
    }

    let meta = match obj.remove("meta") {
        None | Some(Value::Null) => None,
        Some(meta_val) => {
            let parsed_meta = parse_manifest_value(meta_val)?;
            if parsed_meta.package.kind != PackageKind::Meta {
                return Err(CoreError::Manifest(format!(
                    "bundle.meta.package.kind must be \"meta\" (got {:?})",
                    parsed_meta.package.kind
                )));
            }
            if !seen_ids.insert((
                parsed_meta.package.id.as_str().to_owned(),
                parsed_meta.package.version.clone(),
            )) {
                return Err(CoreError::Manifest(format!(
                    "duplicate package ({}, {}) between bundle.packages and bundle.meta",
                    parsed_meta.package.id, parsed_meta.package.version
                )));
            }
            Some(parsed_meta)
        }
    };

    if let Some(ref ver) = latest {
        let mut package_ids = BTreeSet::new();
        for entry in &packages {
            package_ids.insert(entry.manifest.package.id.as_str());
        }
        if package_ids.len() != 1 {
            return Err(CoreError::Manifest(format!(
                "bundle with explicit `latest` must contain a single package id (found: {})",
                package_ids.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        let matches_emitted = packages
            .iter()
            .any(|entry| entry.manifest.package.version == *ver);
        if !matches_emitted {
            return Err(CoreError::Manifest(format!(
                "bundle `latest` {ver:?} does not match any emitted manifest version in bundle.packages"
            )));
        }
    }

    Ok(EvaluatedBundle {
        packages,
        meta,
        latest,
    })
}

fn take_validated_rel_opt(
    obj: &mut Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Outcome<Option<String>> {
    match obj.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            validate_relative_path(&raw)?;
            Ok(Some(raw))
        }
        Some(_) => Err(CoreError::Manifest(format!("{ctx}.{key} must be a string"))),
    }
}

fn take_bundle_mappings(
    obj: &mut Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Outcome<Vec<BundleFileMapping>> {
    match obj.remove(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(val) => {
            let mappings: Vec<BundleFileMapping> = serde_json::from_value(val)
                .map_err(|e| CoreError::Manifest(format!("invalid {ctx}.{key}: {e}")))?;
            for m in &mappings {
                validate_relative_path(&m.src)?;
                if let Some(ref dest) = m.dest {
                    validate_relative_path(dest)?;
                }
            }
            Ok(mappings)
        }
    }
}

fn normalize_config_vfs_rel(raw: &str) -> Outcome<String> {
    let rel_buf = validate_relative_path(raw)?;
    let norm = rel_buf.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with(".vts") {
        let orig_len = norm.len();
        return Ok(format!("{}.ts", &norm[..orig_len - 4]));
    }
    if lower.ends_with(".vjs") {
        let orig_len = norm.len();
        return Ok(format!("{}.js", &norm[..orig_len - 4]));
    }
    if lower.ends_with(".ts")
        || lower.ends_with(".mts")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
    {
        return Ok(norm);
    }
    Err(CoreError::Manifest(format!(
        "unsupported config script extension: {raw:?} (expected .vts, .ts, .mts, .vjs, .js, or .mjs)"
    )))
}

fn collect_helper_scripts(
    root_dir: &Path,
    cur_dir: &Path,
    entry_filename: &str,
    depth: usize,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Outcome<()> {
    if depth > MAX_HELPER_WALK_DEPTH {
        return Ok(());
    }
    let mut children = Vec::new();
    for entry in fs::read_dir(cur_dir)? {
        children.push(entry?);
    }
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        if out.len() >= MAX_CONFIG_HELPER_FILES {
            break;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if meta.is_dir() {
            if matches!(
                name_str,
                "bin"
                    | "files"
                    | "scripts"
                    | "dist"
                    | "targets"
                    | "node_modules"
                    | ".git"
                    | "target"
            ) || name_str.starts_with('.')
            {
                continue;
            }
            collect_helper_scripts(root_dir, &path, entry_filename, depth + 1, out)?;
        } else if meta.is_file() {
            if depth == 0 && name_str == entry_filename {
                continue;
            }
            if !is_config_script_path(&path) || name_str.ends_with(".d.ts") {
                continue;
            }
            if meta.len() as usize > MAX_CONFIG_SCRIPT_BYTES {
                return Err(CoreError::Manifest(format!(
                    "config helper {} exceeds 1 MiB size limit",
                    path.display()
                )));
            }
            let rel = path
                .strip_prefix(root_dir)
                .map_err(|e| CoreError::Manifest(e.to_string()))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            out.insert(rel_str, fs::read(&path)?);
        }
    }
    Ok(())
}

fn collect_dir_files(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) -> Outcome<()> {
    if out.len() >= MAX_DIR_FILES {
        return Ok(());
    }
    let mut children = Vec::new();
    for entry in fs::read_dir(dir)? {
        children.push(entry?);
    }
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        if out.len() >= MAX_DIR_FILES {
            break;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let rel = format!("{prefix}/{name}");
        if meta.is_dir() {
            collect_dir_files(&path, &rel, out)?;
        } else if meta.is_file() {
            out.insert(rel);
        }
    }
    Ok(())
}

fn render_config_runner_js(entry_specifier: &str) -> String {
    let escaped = entry_specifier.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"import {{ getConfigContextJson, submitConfigJson }} from "vaelget:config-internal";
import {{ defineConfig, defineBundle, defineTargetMatrix, defineExternalReleases, sourceMatrix, defineMachineConfig, definePackages }} from "vaelget:config";

globalThis.defineConfig = defineConfig;
globalThis.defineBundle = defineBundle;
globalThis.defineTargetMatrix = defineTargetMatrix;
globalThis.defineExternalReleases = defineExternalReleases;
globalThis.sourceMatrix = sourceMatrix;
globalThis.defineMachineConfig = defineMachineConfig;
globalThis.definePackages = definePackages;

const ctx = JSON.parse(getConfigContextJson());
const pkgMod = await import("{escaped}");

let value = pkgMod.default !== undefined ? pkgMod.default : pkgMod.config;
if (typeof value === "function") {{
  value = await value(ctx);
}}

if (Array.isArray(value)) {{
  value = {{ packages: value }};
}}
if (value === null || typeof value !== "object" || Array.isArray(value)) {{
  throw new TypeError(
    "vpkg config must export default (or named `config`) as a manifest/bundle object or factory function"
  );
}}

submitConfigJson(JSON.stringify(value));
"#
    )
}

/// Renders the section-mode runner: resolves named/default exports (calling
/// factories with `ctx`), traverses the requested section if any, and submits
/// a root object suitable for `MachineProfile::from_json_value` with the
/// section already consumed.
fn render_machine_section_runner_js(entry_specifier: &str, section: Option<&str>) -> String {
    let escaped = entry_specifier.replace('\\', "\\\\").replace('"', "\\\"");
    let section_json = serde_json::to_string(&section).unwrap_or_else(|_| "null".to_owned());
    format!(
        r#"import {{ getConfigContextJson, submitConfigJson }} from "vaelget:config-internal";
import {{ defineConfig, defineBundle, defineTargetMatrix, defineExternalReleases, sourceMatrix, defineMachineConfig, definePackages }} from "vaelget:config";

globalThis.defineConfig = defineConfig;
globalThis.defineBundle = defineBundle;
globalThis.defineTargetMatrix = defineTargetMatrix;
globalThis.defineExternalReleases = defineExternalReleases;
globalThis.sourceMatrix = sourceMatrix;
globalThis.defineMachineConfig = defineMachineConfig;
globalThis.definePackages = definePackages;

const ctx = JSON.parse(getConfigContextJson());
const pkgMod = await import("{escaped}");
const sectionPath = {section_json};

async function resolveValue(v) {{
  return typeof v === "function" ? await v(ctx) : v;
}}

function stripKind(v) {{
  if (v !== null && typeof v === "object" && !Array.isArray(v) && "__vaelgetKind" in v) {{
    const {{ __vaelgetKind, ...rest }} = v;
    return rest;
  }}
  return v;
}}

function wrapFinal(key, v) {{
  const isMachinePackages = v !== null && typeof v === "object" && !Array.isArray(v)
    && v.__vaelgetKind === "machine_profile" && "packages" in v;
  v = stripKind(v);
  if ((key === "packages" || key === "tools") && isMachinePackages) {{
    v = v.packages;
  }}
  if (key === "packages" || key === "tools") {{
    return key === "packages" ? {{ packages: v }} : {{ tools: v }};
  }}
  if (key === "vaelget") return {{ vaelget: v }};
  if (Array.isArray(v)) return {{ packages: v }};
  return v;
}}

function traverse(value, segments) {{
  let cur = value;
  for (const seg of segments) {{
    if (cur === null || typeof cur !== "object" || !(seg in cur)) {{
      throw new Error("section not found: " + seg);
    }}
    cur = cur[seg];
  }}
  return cur;
}}

let root;
if (sectionPath !== null && sectionPath !== "") {{
  const segments = String(sectionPath).split(".");
  if (segments.some((seg) => seg === "")) throw new Error("section path contains an empty segment");
  const first = segments[0];
  const rest = segments.slice(1);
  if (first in pkgMod) {{
    const exported = await resolveValue(pkgMod[first]);
    const finalValue = traverse(exported, rest);
    root = wrapFinal(rest.length ? segments[segments.length - 1] : first, finalValue);
  }} else {{
    let base = pkgMod.default !== undefined ? pkgMod.default : pkgMod.config;
    if (base === undefined) throw new Error("section '" + sectionPath + "' not found: no default/config export");
    base = await resolveValue(base);
    const finalValue = traverse(base, segments);
    root = wrapFinal(segments[segments.length - 1], finalValue);
  }}
}} else {{
  let value = pkgMod.default !== undefined ? pkgMod.default : pkgMod.config;
  if (value !== undefined) {{
    value = await resolveValue(value);
    root = wrapFinal(null, value);
  }} else {{
    let found = false;
    for (const key of ["vaelget", "packages", "tools"]) {{
      if (key in pkgMod) {{
        const v = await resolveValue(pkgMod[key]);
        root = wrapFinal(key, v);
        found = true;
        break;
      }}
    }}
    if (!found) throw new Error("host config must export default/config or a named vaelget/packages/tools export");
  }}
}}

if (root === null || typeof root !== "object") {{
  throw new TypeError("host config section must evaluate to an object or packages array");
}}
submitConfigJson(JSON.stringify(stripKind(root)));
"#
    )
}

fn normalize_manifest_json(root: &mut Value) -> Outcome<()> {
    let Some(obj) = root.as_object_mut() else {
        return Err(CoreError::Manifest(
            "config root must evaluate to a JSON object".to_owned(),
        ));
    };

    rename_aliases(obj, &[("schemaVersion", "schema_version")], "root")?;

    if let Some(demands) = obj.get_mut("demands").and_then(Value::as_object_mut) {
        rename_aliases(
            demands,
            &[
                ("scheduledTasks", "scheduled_tasks"),
                ("killProcesses", "kill_processes"),
                ("winRegistry", "win_registry"),
                ("fileExtensions", "file_extensions"),
                ("desktopShortcuts", "desktop_shortcuts"),
                ("menuEntries", "menu_entries"),
                ("scriptModules", "script_modules"),
            ],
            "demands",
        )?;
        if let Some(folders) = demands.get_mut("folders").and_then(Value::as_array_mut) {
            for (i, item) in folders.iter_mut().enumerate() {
                if let Some(fobj) = item.as_object_mut() {
                    rename_aliases(
                        fobj,
                        &[
                            ("allowChmod", "allow_chmod"),
                            ("allowAcl", "allow_acl"),
                            ("allowExtract", "allow_extract"),
                        ],
                        &format!("demands.folders[{i}]"),
                    )?;
                }
            }
        }
    }

    if let Some(deps) = obj.get_mut("dependencies").and_then(Value::as_array_mut) {
        for (i, item) in deps.iter_mut().enumerate() {
            if let Some(dobj) = item.as_object_mut() {
                rename_aliases(
                    dobj,
                    &[("versionReq", "version_req")],
                    &format!("dependencies[{i}]"),
                )?;
            }
        }
    }

    if let Some(sources) = obj.get_mut("sources").and_then(Value::as_array_mut) {
        for (i, item) in sources.iter_mut().enumerate() {
            if let Some(sobj) = item.as_object_mut() {
                rename_aliases(
                    sobj,
                    &[
                        ("stripComponents", "strip_components"),
                        ("verifyBin", "verify_bin"),
                        ("allowRelativeSymlinks", "allow_relative_symlinks"),
                    ],
                    &format!("sources[{i}]"),
                )?;
            }
        }
    }

    if let Some(install) = obj.get_mut("install").and_then(Value::as_object_mut) {
        rename_aliases(
            install,
            &[
                ("uninstallScript", "uninstall_script"),
                ("rebootRequired", "reboot_required"),
                ("rebootReason", "reboot_reason"),
                ("copyDirs", "copy_dirs"),
                ("desktopIcons", "desktop_icons"),
                ("menuEntries", "menu_entries"),
                ("fileExtensions", "file_extensions"),
                ("manPages", "man_pages"),
                ("addToPath", "add_to_path"),
                ("extractArchives", "extract_archives"),
                ("scheduledTasks", "scheduled_tasks"),
                ("killProcesses", "kill_processes"),
                ("winRegistry", "win_registry"),
            ],
            "install",
        )?;

        if let Some(copy_dirs) = install.get_mut("copy_dirs").and_then(Value::as_array_mut) {
            for (i, item) in copy_dirs.iter_mut().enumerate() {
                if let Some(cobj) = item.as_object_mut() {
                    rename_aliases(
                        cobj,
                        &[("allowRelativeSymlinks", "allow_relative_symlinks")],
                        &format!("install.copy_dirs[{i}]"),
                    )?;
                }
            }
        }

        if let Some(entries) = install
            .get_mut("menu_entries")
            .and_then(Value::as_array_mut)
        {
            for (i, item) in entries.iter_mut().enumerate() {
                if let Some(mobj) = item.as_object_mut() {
                    rename_aliases(
                        mobj,
                        &[("mimeTypes", "mime_types")],
                        &format!("install.menu_entries[{i}]"),
                    )?;
                }
            }
        }

        if let Some(exts) = install
            .get_mut("file_extensions")
            .and_then(Value::as_array_mut)
        {
            for (i, item) in exts.iter_mut().enumerate() {
                if let Some(eobj) = item.as_object_mut() {
                    rename_aliases(
                        eobj,
                        &[("mimeType", "mime_type"), ("appName", "app_name")],
                        &format!("install.file_extensions[{i}]"),
                    )?;
                }
            }
        }

        if let Some(archives) = install
            .get_mut("extract_archives")
            .and_then(Value::as_array_mut)
        {
            for (i, item) in archives.iter_mut().enumerate() {
                if let Some(aobj) = item.as_object_mut() {
                    rename_aliases(
                        aobj,
                        &[
                            ("stripComponents", "strip_components"),
                            ("allowRelativeSymlinks", "allow_relative_symlinks"),
                        ],
                        &format!("install.extract_archives[{i}]"),
                    )?;
                }
            }
        }

        if let Some(perms) = install.get_mut("permissions").and_then(Value::as_array_mut) {
            for (i, item) in perms.iter_mut().enumerate() {
                if let Some(pobj) = item.as_object_mut() {
                    rename_aliases(
                        pobj,
                        &[("unixMode", "unix_mode"), ("windowsAcl", "windows_acl")],
                        &format!("install.permissions[{i}]"),
                    )?;
                }
            }
        }

        for section in ["services", "scheduled_tasks"] {
            if let Some(items) = install.get_mut(section).and_then(Value::as_array_mut) {
                for (i, item) in items.iter_mut().enumerate() {
                    if let Some(sobj) = item.as_object_mut() {
                        let ctx = format!("install.{section}[{i}]");
                        rename_aliases(
                            sobj,
                            &[("workingDir", "working_dir"), ("startNow", "start_now")],
                            &ctx,
                        )?;
                        if let Some(trigger) =
                            sobj.get_mut("trigger").and_then(Value::as_object_mut)
                        {
                            rename_aliases(
                                trigger,
                                &[("keepAlive", "keep_alive")],
                                &format!("{ctx}.trigger"),
                            )?;
                        }
                    }
                }
            }
        }

        if let Some(kills) = install
            .get_mut("kill_processes")
            .and_then(Value::as_array_mut)
        {
            for (i, item) in kills.iter_mut().enumerate() {
                if let Some(kobj) = item.as_object_mut() {
                    rename_aliases(
                        kobj,
                        &[("gracefulTimeoutMs", "graceful_timeout_ms")],
                        &format!("install.kill_processes[{i}]"),
                    )?;
                }
            }
        }
    }

    Ok(())
}

fn rename_aliases(
    obj: &mut Map<String, Value>,
    aliases: &[(&str, &str)],
    context: &str,
) -> Outcome<()> {
    for &(camel, snake) in aliases {
        if let Some(val) = obj.remove(camel) {
            if obj.contains_key(snake) {
                return Err(CoreError::Manifest(format!(
                    "conflicting fields `{camel}` and `{snake}` in {context}"
                )));
            }
            obj.insert(snake.to_owned(), val);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_shim_asset_is_the_inert_identity_module() {
        assert!(vaelenv::MODULE_JS.contains("const identity = (value) => value;"));
        assert!(vaelenv::MODULE_JS.contains("export default Object.freeze({"));
        for forbidden in ["globalThis", "process.", "require("] {
            assert!(
                !vaelenv::MODULE_JS.contains(forbidden),
                "shared shim must stay inert (no {forbidden})"
            );
        }
    }
}
