//! Integration tests for `defineConfig` (`vpkg.ts` / `vpkg.vts`) configuration evaluation.

use std::collections::BTreeMap;
use std::fs;

use tempfile::tempdir;
use vaelget_core::{TargetArch, TargetOs, TargetTriple};
use vaelget_manifest::PackageKind;
use vaelget_script::{
    ConfigEvalContext, ScriptOptions, eval_config_file, eval_config_source,
    find_config_script_in_dir, is_config_script_path,
};

#[test]
fn evaluates_ts_and_vts_with_loops_matrix_and_camel_case_normalization() {
    let ts_src = br#"
import { defineConfig, matrix, OS, ARCH, KIND } from "vaelget:config";

interface AssetEntry {
  os: "linux" | "macos" | "windows";
  arch: "x86_64" | "aarch64";
  sha256: string;
}

const checksums: AssetEntry[] = [
  { os: OS.LINUX, arch: ARCH.X86_64, sha256: "a".repeat(64) },
  { os: OS.MACOS, arch: ARCH.AARCH64, sha256: "b".repeat(64) },
];

const sources = [];
for (const entry of checksums) {
  sources.push({
    os: entry.os,
    arch: entry.arch,
    url: `https://example.com/tool-${entry.os}-${entry.arch}.tar.gz`,
    sha256: entry.sha256,
    format: "tar.gz",
    stripComponents: 1,
    verifyBin: "tool",
  });
}

export default defineConfig({
  schemaVersion: 1,
  package: {
    id: "loop-tool",
    name: "Loop Tool",
    version: "1.4.0",
    kind: KIND.EXTERNAL,
    tags: ["cli", "matrix"],
  },
  demands: {
    network: true,
    scheduledTasks: true,
  },
  sources,
  install: {
    bin: "tool",
    scheduledTasks: [
      {
        name: "refresh",
        description: "Refresh cache",
        exec: "bin:tool",
        trigger: { kind: "daily", hour: 4, minute: 0 },
      },
    ],
  },
});
"#;

    let eval = eval_config_source(
        "vpkg.vts",
        ts_src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();

    assert_eq!(eval.manifest.package.id.as_str(), "loop-tool");
    assert_eq!(eval.manifest.package.kind, PackageKind::External);
    assert_eq!(eval.manifest.sources.len(), 2);
    assert_eq!(eval.manifest.sources[0].strip_components, 1);
    assert_eq!(eval.manifest.sources[0].verify_bin.as_deref(), Some("tool"));
    assert!(eval.manifest.demands.scheduled_tasks);
    assert_eq!(eval.manifest.install.scheduled_tasks.len(), 1);

    // Must serialize cleanly to TOML, YAML, and JSON.
    let toml_out = eval.manifest.to_toml_string().unwrap();
    let yaml_out = eval.manifest.to_yaml_string().unwrap();
    assert!(toml_out.contains("schema_version = 1"));
    assert!(yaml_out.contains("loop-tool"));

    // Also verify `matrix()` helper produces a clean metapackage target matrix.
    let meta_src = br#"
import { defineConfig, matrix } from "vaelget:vpkg";

export default defineConfig({
  package: {
    id: "meta-matrix",
    version: "2.0.0",
    kind: "meta",
  },
  targets: matrix(
    { os: ["linux", "macos"], arch: ["x86_64", "aarch64"] },
    ({ os, arch }) => ({
      os,
      arch,
      package: `meta-matrix-${os}-${arch}`,
    }),
  ),
});
"#;
    let meta_eval = eval_config_source(
        "vpkg.ts",
        meta_src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(meta_eval.manifest.targets.len(), 4);
    let mac_arm = TargetTriple::new(TargetOs::Macos, TargetArch::Aarch64, None).unwrap();
    assert_eq!(
        meta_eval
            .manifest
            .resolve_meta_target(&mac_arm)
            .unwrap()
            .package
            .as_ref()
            .unwrap()
            .as_str(),
        "meta-matrix-macos-aarch64"
    );
}

#[test]
fn supports_global_define_config_factory_context_and_sibling_helpers() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("bin")).unwrap();
    fs::write(dir.path().join("bin/demo"), b"elf-bin").unwrap();
    fs::write(
        dir.path().join("meta-helpers.ts"),
        br#"
export function buildBins(files: string[]) {
  return files.filter((f) => f.startsWith("bin/"));
}
"#,
    )
    .unwrap();
    let vpkg_vts = dir.path().join("vpkg.vts");
    fs::write(
        &vpkg_vts,
        br#"
import { buildBins } from "./meta-helpers.ts";

export default defineConfig((ctx) => ({
  package: {
    id: "auto-pkg",
    version: ctx.vars.version ?? "0.1.0",
  },
  install: {
    bins: buildBins(ctx.dirFiles),
  },
}));
"#,
    )
    .unwrap();

    assert!(is_config_script_path(&vpkg_vts));
    assert_eq!(find_config_script_in_dir(dir.path()).unwrap(), vpkg_vts);

    let mut vars = BTreeMap::new();
    vars.insert("version".into(), "3.1.4".into());
    let eval = eval_config_file(&vpkg_vts, vars, &ScriptOptions::default()).unwrap();
    assert_eq!(eval.manifest.package.version, "3.1.4");
    assert_eq!(eval.manifest.install.bins.len(), 1);
}

#[test]
fn rejects_conflicting_case_aliases_and_host_modules_in_config_eval() {
    let conflict = br#"
export default defineConfig({
  package: { id: "bad-conflict", version: "1.0.0" },
  demands: { script_modules: ["vael:path"], scriptModules: ["vael:path"] },
});
"#;
    assert!(
        eval_config_source(
            "vpkg.ts",
            conflict,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &ScriptOptions::default(),
        )
        .is_err()
    );

    for bad_mod in ["vael:fs", "vael:exec", "vael:fetch", "node:fs"] {
        let src = format!(
            r#"import * as x from "{bad_mod}"; export default defineConfig({{ package: {{ id: "bad", version: "1.0.0" }}, x }});"#
        );
        assert!(
            eval_config_source(
                "vpkg.ts",
                src.as_bytes(),
                &BTreeMap::new(),
                &ConfigEvalContext::default(),
                &ScriptOptions::default(),
            )
            .is_err(),
            "{bad_mod} must be blocked in defineConfig evaluation"
        );
    }

    let loop_src = b"export default defineConfig(() => { while (true) {} });";
    let res = eval_config_source(
        "vpkg.js",
        loop_src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions {
            interrupt_budget: 25_000,
            ..Default::default()
        },
    );
    assert!(res.is_err(), "infinite loop in config must abort");
}
