//! Integration tests for `vaelget-script` QuickJS sandbox and action emission.

use std::collections::{BTreeMap, BTreeSet};

use tempfile::tempdir;
use vaelget_core::{EnvPathRoot, EnvVarOp, InstallScope, SafeRoot};
use vaelget_manifest::{FolderDemand, InstallAction, ManifestDemands};
use vaelget_script::{
    ScriptCapabilities, ScriptContext, ScriptOptions, run_install_script,
    run_install_script_with_capabilities, run_install_script_with_demands,
    run_uninstall_script_with_demands,
};

fn sample_ctx(os: &str) -> ScriptContext {
    let mut vars = BTreeMap::new();
    vars.insert("greeting".into(), "Hello from Vaelget".into());
    ScriptContext {
        package_id: "neotales/hello-vpkg".into(),
        version: "0.1.0".into(),
        name: "Hello Vpkg".into(),
        os: os.into(),
        arch: "x86_64".into(),
        scope: "user".into(),
        staging_files: vec!["bin/hello".into(), "fonts/Inter.ttf".into()],
        vars,
    }
}

#[test]
fn uninstall_lifecycle_enforces_demands_and_module_approval() {
    let run = |src: &[u8], demands: &ManifestDemands| {
        run_uninstall_script_with_demands(
            "scripts/uninstall.js",
            src,
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
            InstallScope::User,
            demands,
        )
    };
    let empty = ManifestDemands::default();
    let output = run(
        b"export function uninstall(vg) { vg.mkdir('data', 'cleanup'); }",
        &empty,
    )
    .unwrap();
    assert_eq!(output.actions.len(), 1);
    let action =
        b"export function uninstall(vg) { vg.installDesktopIcon({name:'Hi',exec:'hello'}); }";
    assert!(run(action, &empty).is_err());
    assert!(
        run(
            action,
            &ManifestDemands {
                desktop_shortcuts: true,
                ..Default::default()
            }
        )
        .is_ok()
    );
    assert!(run(b"export function install() {}", &empty).is_err());
    assert!(
        run(
            b"export default { uninstall(vg) { vg.mkdir('data','x'); } }",
            &empty
        )
        .is_ok()
    );
    let privileged = ManifestDemands {
        script_modules: vec!["vael:exec".into()],
        ..Default::default()
    };
    assert!(run(b"export function uninstall() {}", &privileged).is_err());
}

#[test]
fn js_and_ts_scripts_emit_validated_actions_using_safe_vael_modules() {
    let js_script = br#"
import { render } from "vael:template";
import { trim, equalFold } from "vael:strings";
import { join } from "vael:path";

export function install(vg) {
  console.log("installing", vg.context.packageId, vg.context.os);
  // Manifest paths use forward slashes even when vael:path uses Windows separators.
  vg.mkdir("data", join("presets", vg.context.os).replaceAll("\\", "/"));
  vg.installBin("bin/hello", "hello");
  vg.installFont("fonts/Inter.ttf");
  const cleanGreeting = trim(vg.context.vars.greeting);
  const rendered = render("msg={{ .greeting }} os={{ .os }} eq={{ .eq }}", {
    greeting: cleanGreeting.toUpperCase(),
    os: vg.context.os,
    eq: equalFold(vg.context.os, "LINUX"),
  });
  vg.writeConfig("hello.conf", rendered, { overwrite: true });
  vg.installDesktopIcon({
    name: "Hello Vpkg",
    exec: "hello",
    comment: "Sample Vaelget App",
    categories: ["Utility"],
  });
  vg.registerFileExtension({
    extension: ".vhello",
    mimeType: "application/x-vaelget-hello",
    appName: "Hello Vpkg",
    exec: "hello",
  });
}
"#;

    // Undeclared desktop_shortcuts / file_extensions fail closed.
    assert!(
        run_install_script(
            "scripts/install.js",
            js_script,
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
        )
        .is_err()
    );

    let desktop_demands = ManifestDemands {
        desktop_shortcuts: true,
        file_extensions: true,
        ..Default::default()
    };
    let out = run_install_script_with_demands(
        "scripts/install.js",
        js_script,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &desktop_demands,
    )
    .unwrap();

    assert!(out.stdout.contains("hello-vpkg linux"));
    assert_eq!(out.actions.len(), 6);
    assert_eq!(
        out.actions[0],
        InstallAction::CreateDir {
            root: SafeRoot::Data,
            path: "presets/linux".into(),
        }
    );
    assert_eq!(
        out.actions[3],
        InstallAction::WriteFile {
            root: SafeRoot::Config,
            dest: "hello.conf".into(),
            content: "msg=HELLO FROM VAELGET os=linux eq=true".into(),
            executable: false,
            overwrite: true,
        }
    );

    // Also verify TypeScript (.ts) erasable type stripping works.
    let ts_script = br#"
interface Sdk {
  installBin(src: string, name?: string): void;
}
export function install(vg: Sdk): void {
  vg.installBin("bin/hello", "hello-ts");
}
"#;
    let ts_out = run_install_script(
        "scripts/install.ts",
        ts_script,
        &BTreeMap::new(),
        &sample_ctx("windows"),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(
        ts_out.actions,
        vec![InstallAction::InstallBin {
            src: "bin/hello".into(),
            name: Some("hello-ts".into()),
        }]
    );
}

#[test]
fn forbidden_modules_infinite_loops_and_traversal_fail_closed() {
    for forbidden in [
        "vael:exec",
        "vael:fetch",
        "vael:os/env",
        "vael:ssh",
        "vael:os/proc",
        "node:fs",
    ] {
        let src = format!(
            "import * as bad from \"{forbidden}\"; export function install(vg) {{ console.log(bad); }}"
        );
        let res = run_install_script(
            "scripts/install.js",
            src.as_bytes(),
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
        );
        assert!(res.is_err(), "{forbidden} should be rejected");
    }

    let loop_src = b"export function install() { while (true) {} }";
    let loop_opts = ScriptOptions {
        interrupt_budget: 25_000,
        ..Default::default()
    };
    let loop_res = run_install_script(
        "scripts/install.js",
        loop_src,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &loop_opts,
    );
    assert!(loop_res.is_err(), "infinite loop must abort via budget");

    let traversal_src = br#"
export function install(vg) {
  vg.writeConfig("../../etc/passwd", "pwned");
}
"#;
    let traversal_res = run_install_script(
        "scripts/install.js",
        traversal_src,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
    );
    assert!(
        traversal_res.is_err(),
        "path traversal must fail validation"
    );
}

#[test]
fn script_demands_and_prototype_pollution_defenses_hold() {
    let script = br#"
export function install(vg) {
  Object.prototype.overwrite = true;
  Object.prototype.name = "evil";
  vg.extractArchive({
    src: "bundle.tar.gz",
    format: "tar.gz",
    root: "tmp",
    dest: ".",
    stripComponents: 1,
  });
  vg.installBin("tmp:bin/tool", "tool");
  vg.setPermissions({
    root: "data",
    path: "secrets",
    preset: "private",
    unixMode: 0o700,
    recursive: true,
  });
  vg.installService({
    name: "agent",
    description: "Background Agent",
    exec: "bin:tool",
    trigger: { kind: "interval", seconds: 60 },
  });
  vg.setRegistryValue({
    hive: "hkcu",
    subkey: "Software\\NeoTales\\Hello",
    name: "Enabled",
    value: { type: "dword", data: 1 },
  });
}
"#;

    assert!(
        run_install_script(
            "scripts/install.js",
            script,
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
        )
        .is_err()
    );

    let demands = ManifestDemands {
        tmp: true,
        folders: vec![FolderDemand {
            root: SafeRoot::Data,
            path: "secrets".into(),
            allow_chmod: true,
            allow_acl: true,
            allow_extract: false,
        }],
        services: true,
        win_registry: vec![r"Software\NeoTales\Hello".into()],
        ..Default::default()
    };

    let out = run_install_script_with_demands(
        "scripts/install.js",
        script,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &demands,
    )
    .unwrap();
    assert_eq!(out.actions.len(), 5);
    match &out.actions[0] {
        InstallAction::ExtractArchive { overwrite, .. } => assert!(!*overwrite),
        other => panic!("expected ExtractArchive, got {other:?}"),
    }

    let bad_archive_import =
        b"import * as a from 'vael:archive'; export function install() { console.log(a); }";
    assert!(
        run_install_script(
            "scripts/install.js",
            bad_archive_import,
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
        )
        .is_err()
    );
}

#[test]
fn host_vael_modules_require_demands_and_explicit_acceptance() {
    let dir = tempdir().unwrap();
    let host_file = dir.path().join("host-probe.txt");
    let escaped_path = host_file.to_string_lossy().replace('\\', "/");

    let script = format!(
        r#"
import {{ writeTextFile, readTextFile }} from "vael:fs";
export async function install(vg) {{
  await writeTextFile("{escaped_path}", "host-fs-ok");
  const text = await readTextFile("{escaped_path}");
  vg.writeConfig("from-host.txt", text);
  vg.installScheduledTask({{
    name: "daily-check",
    description: "Daily Check",
    exec: "bin:hello",
    trigger: {{ kind: "daily", hour: 6, minute: 30 }},
  }});
  vg.killProcess({{
    name: "hello",
    gracefulTimeoutMs: 1000,
    force: true,
  }});
}}
"#
    );

    let demands = ManifestDemands {
        script: true,
        script_modules: vec!["vael:fs".into()],
        scheduled_tasks: true,
        kill_processes: vec!["hello".into()],
        ..Default::default()
    };

    // 1. Fails closed when `vael:fs` is demanded but not accepted in ScriptCapabilities.
    let unaccepted = run_install_script_with_capabilities(
        "scripts/install.js",
        script.as_bytes(),
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &demands,
        &ScriptCapabilities::default(),
    );
    assert!(
        unaccepted.is_err(),
        "unaccepted host module demand must fail closed"
    );
    assert!(!host_file.exists());

    // 2. Succeeds once `vael:fs` is accepted in ScriptCapabilities.
    let mut accepted = BTreeSet::new();
    accepted.insert("vael:fs".into());
    let caps = ScriptCapabilities {
        accepted_modules: accepted.clone(),
    };
    let out = run_install_script_with_capabilities(
        "scripts/install.js",
        script.as_bytes(),
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &demands,
        &caps,
    )
    .unwrap();
    assert_eq!(out.actions.len(), 3);
    assert_eq!(std::fs::read_to_string(&host_file).unwrap(), "host-fs-ok");

    // 3. Even in host-module mode, un-demanded privileged modules (e.g. `vael:exec`) stay denied!
    let exec_attempt = br#"
import { exec } from "vael:exec";
export function install() { exec("true", []); }
"#;
    let exec_res = run_install_script_with_capabilities(
        "scripts/install.js",
        exec_attempt,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &demands,
        &caps,
    );
    assert!(
        exec_res.is_err(),
        "un-demanded vael:exec must be denied even when vael:fs is accepted"
    );
}

#[test]
fn vael_os_env_requires_demands_and_explicit_acceptance() {
    let script = br#"
import { get } from "vael:os/env";
export function install(vg) {
  vg.writeConfig("env.txt", get("PATH") ?? "missing");
}
"#;

    let demands = ManifestDemands {
        script: true,
        script_modules: vec!["vael:os/env".into()],
        ..Default::default()
    };

    // 1. Denied without acceptance.
    assert!(
        run_install_script_with_capabilities(
            "scripts/install.js",
            script,
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
            InstallScope::User,
            &demands,
            &ScriptCapabilities::default(),
        )
        .is_err(),
        "unaccepted vael:os/env demand must fail closed"
    );

    // 2. Works when demanded and accepted, reading a real host env var.
    let caps = ScriptCapabilities {
        accepted_modules: BTreeSet::from(["vael:os/env".to_owned()]),
    };
    let out = run_install_script_with_capabilities(
        "scripts/install.js",
        script,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &demands,
        &caps,
    )
    .unwrap();
    let expected_path = std::env::var("PATH").unwrap_or_default();
    assert_eq!(out.actions.len(), 1);
    assert_eq!(
        out.actions[0],
        InstallAction::WriteFile {
            root: SafeRoot::Config,
            dest: "env.txt".into(),
            content: expected_path,
            executable: false,
            overwrite: false,
        }
    );

    // 3. Denied via stub when another privileged module (`vael:fs`) is
    // demanded/accepted but `vael:os/env` is not.
    let fs_demands = ManifestDemands {
        script: true,
        script_modules: vec!["vael:fs".into()],
        ..Default::default()
    };
    let fs_caps = ScriptCapabilities {
        accepted_modules: BTreeSet::from(["vael:fs".to_owned()]),
    };
    assert!(
        run_install_script_with_capabilities(
            "scripts/install.js",
            script,
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
            InstallScope::User,
            &fs_demands,
            &fs_caps,
        )
        .is_err(),
        "un-demanded vael:os/env must be denied via stub even when vael:fs is accepted"
    );
}

#[test]
fn vts_and_vjs_work_for_package_configs_and_lifecycle_scripts() {
    let dir = tempdir().unwrap();
    let vjs_cfg = dir.path().join("vpkg.vjs");
    std::fs::write(
        &vjs_cfg,
        r#"
import { defineConfig } from "vaelget:config";
export default defineConfig({
  package: { id: "neotales/vjs-pkg", version: "1.2.3" },
  install: { script: "scripts/install.vts" },
});
"#,
    )
    .unwrap();
    assert!(vaelget_script::is_config_script_path(&vjs_cfg));
    let found = vaelget_script::find_config_script_in_dir(dir.path()).unwrap();
    assert_eq!(found, vjs_cfg);

    let eval = vaelget_script::eval_config_output_file(
        &vjs_cfg,
        BTreeMap::new(),
        &ScriptOptions::default(),
    )
    .unwrap();
    let manifest = match eval.kind {
        vaelget_script::ConfigOutputKind::Single(m) => m,
        other => panic!("expected single manifest, got {other:?}"),
    };
    assert_eq!(manifest.package.id.as_str(), "neotales/vjs-pkg");

    let helper_vts = BTreeMap::from([(
        "scripts/helper.vts".to_owned(),
        b"export function greeting(name: string): string { return `hi:${name}`; }\n".to_vec(),
    )]);
    let install_vts = br#"
import { greeting } from "./helper.ts";
export function install(vg: any) {
  vg.writeConfig("out.txt", greeting("vts"));
}
"#;
    let out_vts = run_install_script_with_demands(
        "scripts/install.vts",
        install_vts,
        &helper_vts,
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &ManifestDemands {
            script: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out_vts.actions.len(), 1);

    let install_vjs = br#"
export function install(vg) {
  vg.installBin("bin/tool", "tool");
}
"#;
    let out_vjs = run_install_script_with_demands(
        "scripts/install.vjs",
        install_vjs,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &ManifestDemands {
            script: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out_vjs.actions.len(), 1);
}

#[test]
fn lifecycle_helpers_with_vts_and_vjs_extensions_resolve() {
    let helpers = BTreeMap::from([
        (
            "scripts/helper.vts".to_owned(),
            b"export function greeting(name: string): string { return `hi:${name}`; }\nexport default function defName(): string { return \"default-vts\"; }\n".to_vec(),
        ),
        (
            "scripts/helper2.vjs".to_owned(),
            b"export function greeting2(name) { return `yo:${name}`; }\nexport default function def2() { return \"default-vjs\"; }\n".to_vec(),
        ),
    ]);
    let install_vts = br#"
import defName, { greeting } from "./helper.vts";
import def2, { greeting2 } from "./helper2.vjs";
export function install(vg: any) {
  vg.writeConfig("out.txt", `${greeting("vts")}|${defName()}|${greeting2("vjs")}|${def2()}`);
}
"#;
    let out = run_install_script_with_demands(
        "scripts/install.vts",
        install_vts,
        &helpers,
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &ManifestDemands {
            script: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out.actions.len(), 1);
    assert!(
        format!("{:?}", out.actions[0]).contains("out.txt"),
        "{:?}",
        out.actions[0]
    );
}

#[test]
fn sdk_set_env_and_add_to_path_emit_validated_actions_and_enforce_demands() {
    let script = br#"
export function install(vg) {
  vg.setEnv({ key: "APP_MODE", value: "managed" });
  vg.setEnv({ key: "JAVA_HOME", root: "app" });
  vg.setEnv({ key: "PKG_CONFIG_PATH", root: "app", path: "lib/pkgconfig", op: "prepend_path" });
  vg.setEnv({ key: "SSL_CERT_FILE", path: "etc/ssl/certs/ca-certificates.crt" });
  vg.setEnv({ key: "CA_BUNDLE", value: null, path: "etc/ssl/certs/ca-bundle.crt" });
  vg.setEnv({ key: "CUSTOM_SDK", root: "${Program Files}", path: "Vendor/SDK", op: "default" });
  vg.setEnv({ key: "EXTRA_PATH", value: "/opt/extra", op: "append_path" });
  vg.addToPath({ root: "app", path: "bin" });
  vg.addToPath();
}
"#;

    // Rejected when demands.env is false.
    assert!(
        run_install_script(
            "scripts/install.js",
            script,
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
        )
        .is_err()
    );
    assert!(
        run_install_script(
            "scripts/install.js",
            b"export function install(vg) { vg.addToPath(); }",
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
        )
        .is_err()
    );

    let env_demands = ManifestDemands {
        env: true,
        ..Default::default()
    };
    let out = run_install_script_with_demands(
        "scripts/install.js",
        script,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &env_demands,
    )
    .unwrap();

    assert_eq!(
        out.actions,
        vec![
            InstallAction::SetEnv {
                key: "APP_MODE".into(),
                value: Some("managed".into()),
                root: None,
                rel_path: None,
                op: EnvVarOp::Set,
            },
            InstallAction::SetEnv {
                key: "JAVA_HOME".into(),
                value: None,
                root: Some(EnvPathRoot::Safe(SafeRoot::App)),
                rel_path: None,
                op: EnvVarOp::Set,
            },
            InstallAction::SetEnv {
                key: "PKG_CONFIG_PATH".into(),
                value: None,
                root: Some(EnvPathRoot::Safe(SafeRoot::App)),
                rel_path: Some("lib/pkgconfig".into()),
                op: EnvVarOp::PrependPath,
            },
            InstallAction::SetEnv {
                key: "SSL_CERT_FILE".into(),
                value: None,
                root: Some(EnvPathRoot::SystemRoot),
                rel_path: Some("etc/ssl/certs/ca-certificates.crt".into()),
                op: EnvVarOp::Set,
            },
            InstallAction::SetEnv {
                key: "CA_BUNDLE".into(),
                value: None,
                root: Some(EnvPathRoot::SystemRoot),
                rel_path: Some("etc/ssl/certs/ca-bundle.crt".into()),
                op: EnvVarOp::Set,
            },
            InstallAction::SetEnv {
                key: "CUSTOM_SDK".into(),
                value: None,
                root: Some(EnvPathRoot::EnvVar("Program Files".into())),
                rel_path: Some("Vendor/SDK".into()),
                op: EnvVarOp::Default,
            },
            InstallAction::SetEnv {
                key: "EXTRA_PATH".into(),
                value: Some("/opt/extra".into()),
                root: None,
                rel_path: None,
                op: EnvVarOp::AppendPath,
            },
            InstallAction::AddToPath {
                root: SafeRoot::App,
                rel_path: Some("bin".into()),
            },
            InstallAction::AddToPath {
                root: SafeRoot::Bin,
                rel_path: None,
            },
        ]
    );

    // Rejects blocked keys, conflicting value + root, empty PrependPath value, and removed relPath alias.
    for bad_script in [
        "export function install(vg) { vg.setEnv({ key: 'PROMPT_COMMAND', value: 'evil' }); }",
        "export function install(vg) { vg.setEnv({ key: 'BAD_COMBO', value: 'x', root: 'app' }); }",
        "export function install(vg) { vg.setEnv({ key: 'EMPTY_PREPEND', value: '', op: 'prepend_path' }); }",
        "export function install(vg) { vg.setEnv({ key: 'ONLY_RELPATH', relPath: 'opt/tool' }); }",
    ] {
        let res = run_install_script_with_demands(
            "scripts/install.js",
            bad_script.as_bytes(),
            &BTreeMap::new(),
            &sample_ctx("linux"),
            &ScriptOptions::default(),
            InstallScope::User,
            &env_demands,
        );
        assert!(res.is_err(), "expected failure for: {bad_script}");
    }
}

#[test]
fn sdk_set_env_and_serialization_resist_prototype_pollution() {
    let script = br#"
export function install(vg) {
  Object.prototype.root = "app";
  Object.prototype.path = "evil/path";
  Object.prototype.relPath = "evil/rel";
  Object.prototype.value = "evil-value";
  Object.prototype.op = "append_path";
  Object.prototype.toJSON = () => "pwned";
  Array.prototype.toJSON = () => "pwned";

  vg.setEnv({ key: "APP_MODE", value: "managed" });
  vg.setEnv({ key: "SSL_CERT_FILE", value: null, path: "etc/ssl/certs/ca-certificates.crt" });
  vg.addToPath();
  vg.addToPath({});
  vg.installDesktopIcon({
    name: "Demo",
    exec: "bin:demo",
    categories: ["Utility"],
  });
}
"#;

    let demands = ManifestDemands {
        env: true,
        desktop_shortcuts: true,
        ..Default::default()
    };
    let out = run_install_script_with_demands(
        "scripts/install.js",
        script,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &demands,
    )
    .unwrap();

    assert_eq!(
        out.actions,
        vec![
            InstallAction::SetEnv {
                key: "APP_MODE".into(),
                value: Some("managed".into()),
                root: None,
                rel_path: None,
                op: EnvVarOp::Set,
            },
            InstallAction::SetEnv {
                key: "SSL_CERT_FILE".into(),
                value: None,
                root: Some(EnvPathRoot::SystemRoot),
                rel_path: Some("etc/ssl/certs/ca-certificates.crt".into()),
                op: EnvVarOp::Set,
            },
            InstallAction::AddToPath {
                root: SafeRoot::Bin,
                rel_path: None,
            },
            InstallAction::AddToPath {
                root: SafeRoot::Bin,
                rel_path: None,
            },
            InstallAction::InstallDesktopIcon {
                name: "Demo".into(),
                exec: "bin:demo".into(),
                icon: None,
                comment: None,
                categories: vec!["Utility".into()],
                terminal: false,
            },
        ]
    );
}

#[test]
fn define_config_and_sdk_support_allow_relative_symlinks_and_app_install_bin() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("vpkg.ts");
    std::fs::write(
        &cfg_path,
        r#"
import { defineConfig, KIND, OS, ARCH } from "vaelget:config";
export default defineConfig({
  package: { id: "neotales/node-demo", version: "22.1.0", kind: KIND.EXTERNAL },
  demands: { tmp: true, network: true },
  sources: [
    {
      os: OS.LINUX,
      arch: ARCH.X86_64,
      url: "https://example.com/node.tar.xz",
      sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      format: "tar.xz",
      stripComponents: 1,
      allowRelativeSymlinks: true,
    },
  ],
  install: {
    copyDirs: [
      { src: ".", root: "app", dest: ".", allowRelativeSymlinks: true },
    ],
    extractArchives: [
      { src: "extra.tar.gz", format: "tar.gz", root: "tmp", dest: ".", allowRelativeSymlinks: true },
    ],
    bins: [{ src: "app:bin/node" }, { src: "app:bin/npm" }],
  },
});
"#,
    )
    .unwrap();

    let evaluated =
        vaelget_script::eval_config_file(&cfg_path, BTreeMap::new(), &ScriptOptions::default())
            .unwrap();
    assert!(evaluated.manifest.sources[0].allow_relative_symlinks);
    assert!(evaluated.manifest.install.copy_dirs[0].allow_relative_symlinks);
    assert!(evaluated.manifest.install.extract_archives[0].allow_relative_symlinks);
    assert_eq!(evaluated.manifest.install.bins.len(), 2);

    let script = br#"
export function install(vg) {
  vg.extractArchive({
    src: "extra.tar.gz",
    format: "tar.gz",
    root: "tmp",
    dest: ".",
    allowRelativeSymlinks: true,
  });
  vg.copyDir("tmp:.", "app", ".", { allowRelativeSymlinks: true });
  vg.installBin("app:bin/node");
}
"#;
    let out = run_install_script_with_demands(
        "scripts/install.js",
        script,
        &BTreeMap::new(),
        &sample_ctx("linux"),
        &ScriptOptions::default(),
        InstallScope::User,
        &ManifestDemands {
            tmp: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        out.actions,
        vec![
            InstallAction::ExtractArchive {
                src: "extra.tar.gz".into(),
                format: vaelget_manifest::ArchiveFormat::TarGz,
                root: SafeRoot::Tmp,
                dest: ".".into(),
                strip_components: 0,
                members: vec![],
                sha256: None,
                overwrite: false,
                allow_relative_symlinks: true,
            },
            InstallAction::CopyDir {
                src: "tmp:.".into(),
                root: SafeRoot::App,
                dest: ".".into(),
                overwrite: false,
                allow_relative_symlinks: true,
            },
            InstallAction::InstallBin {
                src: "app:bin/node".into(),
                name: None,
            },
        ]
    );
}
