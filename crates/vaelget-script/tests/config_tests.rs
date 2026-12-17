//! Integration tests for `defineConfig` (`vpkg.ts` / `vpkg.vts`) configuration evaluation.

use std::collections::BTreeMap;
use std::fs;

use tempfile::tempdir;
use vaelget_core::{TargetArch, TargetOs, TargetTriple};
use vaelget_manifest::PackageKind;
use vaelget_script::{
    ConfigEvalContext, ConfigOutputKind, ScriptOptions, eval_config_file, eval_config_output_file,
    eval_config_output_source, eval_config_source, find_config_script_in_dir,
    is_config_script_path,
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
    id: "neotales/loop-tool",
    name: "Loop Tool",
    version: "1.4.0",
    kind: KIND.EXTERNAL,
    aliases: ["lt", "loop"],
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

    assert_eq!(eval.manifest.package.id.as_str(), "neotales/loop-tool");
    assert_eq!(
        eval.manifest
            .package
            .aliases
            .iter()
            .map(|a| a.as_str())
            .collect::<Vec<_>>(),
        vec!["lt", "loop"]
    );
    assert_eq!(
        eval.manifest
            .package
            .tags
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>(),
        vec!["cli", "matrix"]
    );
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
    id: "neotales/meta-matrix",
    version: "2.0.0",
    kind: "meta",
  },
  targets: matrix(
    { os: ["linux", "macos"], arch: ["x86_64", "aarch64"] },
    ({ os, arch }) => ({
      os,
      arch,
      package: `neotales/meta-matrix-${os}-${arch}`,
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
        "neotales/meta-matrix-macos-aarch64"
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
    id: "neotales/auto-pkg",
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
  package: { id: "neotales/bad-conflict", version: "1.0.0" },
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

    for bad_mod in [
        "vael:fs",
        "vael:exec",
        "vael:fetch",
        "vael:os/env",
        "node:fs",
    ] {
        let src = format!(
            r#"import * as x from "{bad_mod}"; export default defineConfig({{ package: {{ id: "neotales/bad", version: "1.0.0" }}, x }});"#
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

#[test]
fn evaluates_define_target_matrix_and_define_bundle_and_rejects_invalid_bundles() {
    // 1. defineTargetMatrix (factory + ctx.vars + ABI + per-target install + extraMetaTargets)
    let matrix_src = br#"
import { ARCH, OS, defineTargetMatrix } from "vaelget:config";

export default defineTargetMatrix((ctx) => ({
  package: {
    id: "neotales/demo-tool",
    name: "Demo Tool",
    aliases: ["dt"],
    tags: ["bundle"],
    version: ctx.vars.version ?? "1.0.0",
    license: "MIT",
  },
  filesDir: "files",
  install: (t) => ({
    bins: [t.os === OS.WINDOWS ? "bin/demo-tool.exe" : "bin/demo-tool"],
  }),
  targets: [
    { os: OS.LINUX, arch: ARCH.X86_64, binDir: "dist/linux-x86_64/bin" },
    { os: OS.LINUX, arch: ARCH.X86_64, abi: "musl", binDir: "dist/linux-x86_64-musl/bin" },
    { os: OS.WINDOWS, arch: ARCH.X86_64, binDir: "dist/windows-x86_64/bin" },
  ],
  extraMetaTargets: [
    {
      os: OS.WINDOWS,
      arch: ARCH.AARCH64,
      ospm: { provider: "winget", package: "Acme.DemoTool" },
    },
  ],
}));
"#;

    let mut vars = BTreeMap::new();
    vars.insert("version".to_owned(), "2.3.0".to_owned());
    let ctx = ConfigEvalContext {
        vars: vars.clone(),
        dir_files: Vec::new(),
    };
    let out = eval_config_output_source(
        "vpkg.ts",
        matrix_src,
        &BTreeMap::new(),
        &ctx,
        &ScriptOptions::default(),
    )
    .unwrap();

    // Calling single-manifest `eval_config_source` on a bundle must fail with a clear hint.
    let single_err = eval_config_source(
        "vpkg.ts",
        matrix_src,
        &BTreeMap::new(),
        &ctx,
        &ScriptOptions::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        single_err.contains("bundle"),
        "unexpected error: {single_err}"
    );

    let ConfigOutputKind::Bundle(bundle) = out.kind else {
        panic!("expected bundle output");
    };
    assert_eq!(bundle.packages.len(), 3);
    assert_eq!(
        bundle.packages[0].manifest.package.id.as_str(),
        "neotales/demo-tool-linux-x86_64"
    );
    assert_eq!(bundle.packages[0].manifest.package.version, "2.3.0");
    assert_eq!(
        bundle.packages[0].manifest.package.aliases[0].as_str(),
        "dt"
    );
    assert_eq!(
        bundle.packages[0].manifest.package.tags[0].as_str(),
        "bundle"
    );
    assert_eq!(
        bundle.packages[0].bin_dir.as_deref(),
        Some("dist/linux-x86_64/bin")
    );
    assert_eq!(bundle.packages[0].files_dir.as_deref(), Some("files"));
    assert_eq!(
        bundle.packages[1].manifest.package.id.as_str(),
        "neotales/demo-tool-linux-x86_64-musl"
    );
    assert_eq!(
        bundle.packages[2].manifest.package.id.as_str(),
        "neotales/demo-tool-windows-x86_64"
    );

    let meta = bundle.meta.expect("expected generated meta manifest");
    assert_eq!(meta.package.id.as_str(), "neotales/demo-tool");
    assert_eq!(meta.package.aliases[0].as_str(), "dt");
    assert_eq!(meta.package.tags[0].as_str(), "bundle");
    assert_eq!(meta.package.kind, PackageKind::Meta);
    assert_eq!(meta.targets.len(), 4);
    let linux_musl =
        TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, Some("musl".to_owned())).unwrap();
    assert_eq!(
        meta.resolve_meta_target(&linux_musl)
            .unwrap()
            .package
            .as_ref()
            .unwrap()
            .as_str(),
        "neotales/demo-tool-linux-x86_64-musl"
    );

    // 2. Manual for-loop with `defineBundle` + explicit `bins` mappings and dist dir_files discovery
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("dist")).unwrap();
    fs::write(dir.path().join("dist/app-linux-x86_64"), b"#!/bin/sh\n").unwrap();
    let bundle_ts = dir.path().join("vpkg.ts");
    fs::write(
        &bundle_ts,
        br#"
import { KIND, defineBundle } from "vaelget:vpkg";

export default defineBundle((ctx) => {
  const packages = [];
  for (const rel of ctx.dirFiles.filter((p) => p.startsWith("dist/"))) {
    packages.push({
      bins: [{ src: rel, dest: "app" }],
      manifest: {
        package: { id: "neotales/app-linux-x86_64", version: "0.9.0", kind: KIND.PACKAGE, aliases: ["app"], tags: ["bundle"] },
        install: { bins: ["bin/app"] },
      },
    });
  }
  return { packages };
});
"#,
    )
    .unwrap();
    let dir_out =
        eval_config_output_file(&bundle_ts, BTreeMap::new(), &ScriptOptions::default()).unwrap();
    let ConfigOutputKind::Bundle(dir_bundle) = dir_out.kind else {
        panic!("expected bundle");
    };
    assert_eq!(dir_bundle.packages.len(), 1);
    assert_eq!(
        dir_bundle.packages[0].manifest.package.aliases[0].as_str(),
        "app"
    );
    assert_eq!(
        dir_bundle.packages[0].manifest.package.tags[0].as_str(),
        "bundle"
    );
    assert_eq!(dir_bundle.packages[0].bins.len(), 1);
    assert_eq!(dir_bundle.packages[0].bins[0].src, "dist/app-linux-x86_64");
    assert!(dir_bundle.meta.is_none());

    // 3. Reject invalid bundles: path traversal, duplicate IDs, wrong kinds, empty packages
    let invalid_cases: &[(&str, &str)] = &[
        (
            "path traversal in binDir",
            r#"export default defineBundle({ packages: [{ binDir: "../escape", manifest: { package: { id: "neotales/a", version: "1.0.0" } } }] });"#,
        ),
        (
            "path traversal in bins.src",
            r#"export default defineBundle({ packages: [{ bins: [{ src: "../secret" }], manifest: { package: { id: "neotales/a", version: "1.0.0" } } }] });"#,
        ),
        (
            "duplicate package id+version",
            r#"export default defineBundle({ packages: [
                { manifest: { package: { id: "neotales/dup", version: "1.0.0" } } },
                { manifest: { package: { id: "neotales/dup", version: "1.0.0" } } }
            ] });"#,
        ),
        (
            "file mapping on meta manifest inside packages[]",
            r#"export default defineBundle({ packages: [
                { binDir: "bin", manifest: { package: { id: "neotales/m", version: "1.0.0", kind: "meta" }, targets: [{ os: "linux", arch: "x86_64", package: "neotales/x" }] } }
            ] });"#,
        ),
        (
            "file mapping on external manifest inside packages[]",
            r#"export default defineBundle({ packages: [
                { files: [{ src: "files/x" }], manifest: { package: { id: "neotales/e", version: "1.0.0", kind: "external" }, sources: [{ os: "linux", arch: "x86_64", url: "https://example.com/x", sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }] } }
            ] });"#,
        ),
        (
            "latest version not present in bundle",
            r#"export default defineBundle({
                packages: [{ manifest: { package: { id: "neotales/p", version: "1.0.0" } } }],
                latest: "9.9.9"
            });"#,
        ),
        (
            "package manifest inside bundle.meta",
            r#"export default defineBundle({
                packages: [{ manifest: { package: { id: "neotales/p", version: "1.0.0" } } }],
                meta: { package: { id: "neotales/m", version: "1.0.0", kind: "package" } }
            });"#,
        ),
        (
            "empty packages array",
            r#"export default defineBundle({ packages: [] });"#,
        ),
    ];

    for (label, code) in invalid_cases {
        let err = eval_config_output_source(
            "vpkg.ts",
            code.as_bytes(),
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &ScriptOptions::default(),
        );
        assert!(err.is_err(), "case `{label}` must be rejected");
    }
}

#[test]
fn source_matrix_supports_object_keys_omit_abi_callbacks_and_global() {
    let src = br#"
import { defineConfig, sourceMatrix } from "vaelget:config";

export default defineConfig({
  package: { id: "neotales/mux-tool", version: "1.0.0", kind: "external" },
  sources: sourceMatrix(
    {
      "linux-x86_64-gnu": { asset: "mux-linux-gnu.tar.gz", sha256: "a".repeat(64) },
      "linux-x86_64-musl": { asset: "mux-linux-musl.tar.gz", sha256: "b".repeat(64) },
      "windows-x86_64": { asset: "mux-windows.zip", sha256: "c".repeat(64) },
    },
    {
      github: (target) => ({ repo: "acme/mux", tag: `v1.0.0-${target.arch}` }),
      format: (target) => (target.os === "windows" ? "zip" : "tar.gz"),
      stripComponents: (target) => (target.os === "windows" ? 0 : 1),
      verifyBin: "mux",
      allowRelativeSymlinks: true,
      omitAbi: ["musl"],
    },
  ),
  install: { bin: "mux" },
});
"#;
    let eval = eval_config_source(
        "vpkg.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(eval.manifest.sources.len(), 3);
    let gnu = &eval.manifest.sources[0];
    assert_eq!(gnu.os, TargetOs::Linux);
    assert_eq!(gnu.arch, TargetArch::X86_64);
    assert_eq!(gnu.abi.as_deref(), Some("gnu"));
    assert_eq!(gnu.sha256, "a".repeat(64));
    assert_eq!(gnu.format, vaelget_manifest::ArchiveFormat::TarGz);
    assert_eq!(gnu.strip_components, 1);
    assert_eq!(gnu.verify_bin.as_deref(), Some("mux"));
    assert!(gnu.allow_relative_symlinks);
    let gh = gnu.github.as_ref().unwrap();
    assert_eq!(gh.repo, "acme/mux");
    assert_eq!(gh.tag, "v1.0.0-x86_64");
    assert_eq!(gh.asset, "mux-linux-gnu.tar.gz");

    let musl = &eval.manifest.sources[1];
    assert_eq!(musl.abi, None, "omitAbi must drop musl ABI fallback");
    assert_eq!(musl.github.as_ref().unwrap().asset, "mux-linux-musl.tar.gz");

    let win = &eval.manifest.sources[2];
    assert_eq!(win.os, TargetOs::Windows);
    assert_eq!(win.abi, None);
    assert_eq!(win.format, vaelget_manifest::ArchiveFormat::Zip);
    assert_eq!(win.strip_components, 0);

    // Hosts resolve gnu hosts to the gnu entry and musl hosts to the abi-less fallback.
    let gnu_host =
        TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, Some("gnu".to_owned())).unwrap();
    let musl_host =
        TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, Some("musl".to_owned())).unwrap();
    assert_eq!(
        eval.manifest
            .resolve_external_source(&gnu_host)
            .unwrap()
            .abi
            .as_deref(),
        Some("gnu")
    );
    assert_eq!(
        eval.manifest
            .resolve_external_source(&musl_host)
            .unwrap()
            .abi,
        None
    );

    // Array entries preserve order, entry overrides options, url wins over github, and the
    // helper is also attached to globalThis for plain `vpkg.vts` scripts.
    let arr_src = br#"
export default defineConfig({
  package: { id: "neotales/mux-arr", version: "1.0.0", kind: "external" },
  sources: globalThis.sourceMatrix(
    [
      { target: "macos-aarch64", asset: "mux-macos.tar.gz", sha256: "d".repeat(64), strip_components: 2 },
      { os: "linux", arch: "x86_64", url: "https://example.com/mux-linux.tar.gz", sha256: "e".repeat(64) },
    ],
    {
      github: { repo: "acme/mux", tag: "v1.0.0" },
      format: "tar.gz",
      stripComponents: 1,
      verifyBin: "mux-bin",
    },
  ),
  install: { bin: "mux" },
});
"#;
    let arr_eval = eval_config_source(
        "vpkg.vts",
        arr_src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(arr_eval.manifest.sources.len(), 2);
    let mac = &arr_eval.manifest.sources[0];
    assert_eq!(mac.os, TargetOs::Macos);
    assert_eq!(mac.arch, TargetArch::Aarch64);
    assert_eq!(mac.strip_components, 2);
    assert_eq!(mac.verify_bin.as_deref(), Some("mux-bin"));
    assert_eq!(mac.url, None);
    assert_eq!(mac.github.as_ref().unwrap().asset, "mux-macos.tar.gz");
    let linux = &arr_eval.manifest.sources[1];
    assert_eq!(linux.os, TargetOs::Linux);
    assert_eq!(linux.arch, TargetArch::X86_64);
    assert_eq!(linux.strip_components, 1);
    assert_eq!(
        linux.url.as_deref(),
        Some("https://example.com/mux-linux.tar.gz")
    );
    assert!(linux.github.is_none());

    // Missing format can be required explicitly with defaultArchiveFormat: false.
    let missing_format = br#"
export default defineConfig({
  package: { id: "neotales/mux-no-fmt", version: "1.0.0", kind: "external" },
  sources: sourceMatrix(
    { "linux-x86_64": { url: "https://example.com/x", sha256: "a".repeat(64) } },
    { defaultArchiveFormat: false },
  ),
});
"#;
    assert!(
        eval_config_source(
            "vpkg.vts",
            missing_format,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &ScriptOptions::default(),
        )
        .is_err()
    );
}

#[test]
fn define_external_releases_builds_multi_version_bundle_and_validates_latest() {
    let src = br#"
import { defineExternalReleases, sourceMatrix } from "vaelget:config";

export default defineExternalReleases({
  package: { id: "neotales/mux-tool", name: "Mux Tool", license: "MIT", aliases: ["mx"], tags: ["tool"] },
  latest: "1.0.0",
  demands: (rel, version) => ({ network: true }),
  releases: {
    "1.0.0": { base: "https://example.com/v1", sha: "a".repeat(64) },
    "2.0.0": { base: "https://example.com/v2", sha: "b".repeat(64) },
  },
  sources: (rel, version) => sourceMatrix(
    {
      "linux-x86_64": { url: `${rel.base}/mux-linux.tar.gz`, sha256: rel.sha },
      "windows-x86_64": { url: `${rel.base}/mux-win.zip`, sha256: rel.sha },
    },
    {
      format: (target) => (target.os === "windows" ? "zip" : "tar.gz"),
      stripComponents: 1,
      verifyBin: "mux",
    },
  ),
  install: (rel, version) => ({ bin: "mux" }),
});
"#;
    let out = eval_config_output_source(
        "vpkg.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    let ConfigOutputKind::Bundle(bundle) = out.kind else {
        panic!("expected bundle");
    };
    assert_eq!(bundle.latest.as_deref(), Some("1.0.0"));
    assert_eq!(bundle.packages.len(), 2);
    assert_eq!(bundle.packages[0].manifest.package.version, "1.0.0");
    assert_eq!(bundle.packages[1].manifest.package.version, "2.0.0");
    for entry in &bundle.packages {
        assert_eq!(entry.manifest.package.id.as_str(), "neotales/mux-tool");
        assert_eq!(entry.manifest.package.kind, PackageKind::External);
        assert_eq!(entry.manifest.package.aliases[0].as_str(), "mx");
        assert_eq!(entry.manifest.package.tags[0].as_str(), "tool");
        assert_eq!(entry.manifest.sources.len(), 2);
        assert!(entry.manifest.demands.network);
        assert!(entry.manifest.install.bin.is_some());
        assert!(entry.bin_dir.is_none() && entry.files_dir.is_none());
    }
    assert_eq!(
        bundle.packages[0].manifest.sources[0].url.as_deref(),
        Some("https://example.com/v1/mux-linux.tar.gz")
    );

    // Array form releases, factory context, and defineBundle latest pass-through.
    let arr_src = br#"
import { defineBundle, defineExternalReleases } from "vaelget:config";

export default defineExternalReleases((ctx) => ({
  package: { id: "neotales/arr-rel", name: "Arr Rel" },
  latest: ctx.vars.latest ?? "1.0.0",
  releases: [
    { version: "1.0.0", url: "https://example.com/1.0.0.tar.gz" },
    { version: "2.0.0", url: "https://example.com/2.0.0.tar.gz" },
  ],
  sources: (rel, version) => [
    {
      os: "linux",
      arch: "x86_64",
      url: rel.url,
      sha256: "c".repeat(64),
      format: "tar.gz",
    },
  ],
  install: { bin: "arr-rel" },
}));
"#;
    let mut vars = BTreeMap::new();
    vars.insert("latest".to_owned(), "2.0.0".to_owned());
    let out = eval_config_output_source(
        "vpkg.vts",
        arr_src,
        &BTreeMap::new(),
        &ConfigEvalContext {
            vars,
            dir_files: Vec::new(),
        },
        &ScriptOptions::default(),
    )
    .unwrap();
    let ConfigOutputKind::Bundle(bundle) = out.kind else {
        panic!("expected bundle");
    };
    assert_eq!(bundle.latest.as_deref(), Some("2.0.0"));
    assert_eq!(bundle.packages.len(), 2);

    let pass_bundle = br#"
import { defineBundle, defineExternalReleases } from "vaelget:config";

export default defineBundle({
  packages: [{ manifest: { package: { id: "neotales/p", version: "1.0.0", kind: "external" }, sources: [{ os: "linux", arch: "x86_64", url: "https://example.com/x", sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }] } }],
  latest: "1.0.0",
});
"#;
    let out = eval_config_output_source(
        "vpkg.ts",
        pass_bundle,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    let ConfigOutputKind::Bundle(bundle) = out.kind else {
        panic!("expected bundle");
    };
    assert_eq!(bundle.latest.as_deref(), Some("1.0.0"));

    // Invalid latest values fail closed.
    let bad_latest = br#"
import { defineExternalReleases } from "vaelget:config";
export default defineExternalReleases({
  package: { id: "neotales/bad-rel" },
  latest: "9.9.9",
  releases: { "1.0.0": {} },
  sources: () => [{ os: "linux", arch: "x86_64", url: "https://example.com/x", sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }],
});
"#;
    let err = eval_config_output_source(
        "vpkg.vts",
        bad_latest,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("latest"), "unexpected error: {err}");

    let empty_releases = br#"
import { defineExternalReleases } from "vaelget:config";
export default defineExternalReleases({
  package: { id: "neotales/empty-rel" },
  releases: {},
  sources: () => [],
});
"#;
    assert!(
        eval_config_output_source(
            "vpkg.vts",
            empty_releases,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &ScriptOptions::default(),
        )
        .is_err()
    );
}

#[test]
fn define_external_releases_rejects_duplicate_array_versions() {
    let src = br#"
import { defineExternalReleases } from "vaelget:config";
export default defineExternalReleases({
  package: { id: "neotales/dup-rel" },
  releases: [
    { version: "1.0.0", url: "https://example.com/1.tar.gz" },
    { version: "1.0.0", url: "https://example.com/1b.tar.gz" },
  ],
  sources: () => [{ os: "linux", arch: "x86_64", url: "https://example.com/x", sha256: "a".repeat(64), format: "tar.gz" }],
});
"#;
    let err = eval_config_output_source(
        "vpkg.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("duplicate version"), "unexpected error: {err}");
    assert!(err.contains("releases[1]"), "unexpected error: {err}");
}

#[test]
fn source_matrix_entry_fields_override_shared_options_and_callbacks() {
    let src = br#"
import { defineConfig, sourceMatrix } from "vaelget:config";

export default defineConfig({
  package: { id: "neotales/mux-override", version: "1.0.0", kind: "external" },
  sources: sourceMatrix(
    [
      {
        os: "linux",
        arch: "x86_64",
        url: "https://example.com/entry.tar.gz",
        sha256: "a".repeat(64),
        format: "tar.gz",
        strip_components: 2,
        verify_bin: "entry-bin",
        allow_relative_symlinks: true,
      },
      {
        os: "windows",
        arch: "x86_64",
        url: "https://example.com/entry.zip",
        sha256: "b".repeat(64),
        format: "zip",
      },
    ],
    {
      url: (target) => `https://example.com/shared-${target.os}.bin`,
      format: (target) => (target.os === "windows" ? "tar.gz" : "zip"),
      sha256: "c".repeat(64),
      stripComponents: 1,
      verifyBin: "shared-bin",
      allowRelativeSymlinks: false,
    },
  ),
});
"#;
    let eval = eval_config_source(
        "vpkg.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(eval.manifest.sources.len(), 2);
    let linux = &eval.manifest.sources[0];
    assert_eq!(
        linux.url.as_deref(),
        Some("https://example.com/entry.tar.gz")
    );
    assert_eq!(linux.format, vaelget_manifest::ArchiveFormat::TarGz);
    assert_eq!(linux.sha256, "a".repeat(64));
    assert_eq!(linux.strip_components, 2);
    assert_eq!(linux.verify_bin.as_deref(), Some("entry-bin"));
    assert!(linux.allow_relative_symlinks);
    let win = &eval.manifest.sources[1];
    assert_eq!(win.url.as_deref(), Some("https://example.com/entry.zip"));
    assert_eq!(win.format, vaelget_manifest::ArchiveFormat::Zip);
    assert_eq!(win.sha256, "b".repeat(64));
    assert_eq!(win.strip_components, 1);
    assert_eq!(win.verify_bin.as_deref(), Some("shared-bin"));
    assert!(!win.allow_relative_symlinks);
}

#[test]
fn bundle_with_latest_rejects_multiple_package_ids() {
    let src = br#"
import { defineBundle } from "vaelget:config";
export default defineBundle({
  packages: [
    { manifest: { package: { id: "neotales/one", version: "1.0.0", kind: "external" }, sources: [{ os: "linux", arch: "x86_64", url: "https://example.com/1", sha256: "a".repeat(64), format: "tar.gz" }] } },
    { manifest: { package: { id: "neotales/two", version: "1.0.0", kind: "external" }, sources: [{ os: "linux", arch: "x86_64", url: "https://example.com/2", sha256: "b".repeat(64), format: "tar.gz" }] } },
  ],
  latest: "1.0.0",
});
"#;
    let err = eval_config_output_source(
        "vpkg.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("single package id"), "unexpected error: {err}");
}

#[test]
fn config_script_supports_reboot_fields() {
    let src = br#"export default { package: { id: 'neotales/reboot-app', version: '1.0.0' }, install: { rebootRequired: true, rebootReason: 'Driver update' } };"#;
    let eval = eval_config_source(
        "vpkg.ts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert!(eval.manifest.install.reboot_required);
    assert_eq!(
        eval.manifest.install.reboot_reason.as_deref(),
        Some("Driver update")
    );
}
#[test]
fn machine_config_factory_and_constants() {
    use std::collections::BTreeMap;
    use vaelget_core::InstallScope;
    use vaelget_script::{
        ConfigEvalContext, ScriptOptions, eval_config_source, eval_machine_config_source,
    };
    let source = br#"
import { defineMachineConfig, ENSURE, REBOOT_POLICY, REBOOT } from "vaelget:config";
export default defineMachineConfig(ctx => {
  const packages = [];
  for (const id of ["neotales/git", "neotales/editor"]) {
    if (id === "neotales/editor" && ctx.vars.editor !== "yes") continue;
    packages.push({ id, ensure: ENSURE.PRESENT, reboot: REBOOT.NONE,
      dependsOn: id === "neotales/editor" ? ["neotales/git"] : [], sideBySide: true });
  }
  return { schemaVersion: 1, machine: { id: "neotales/desktop" },
    defaults: { scope: "project", rebootPolicy: REBOOT_POLICY.DEFER, allowMajorUpgrades: true }, packages };
});
"#;
    let ctx = ConfigEvalContext {
        vars: BTreeMap::from([("editor".into(), "yes".into())]),
        ..Default::default()
    };
    let profile = eval_machine_config_source(
        "machine.js",
        source,
        &BTreeMap::new(),
        &ctx,
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages.len(), 2);
    assert_eq!(profile.defaults.scope, InstallScope::Project);
    assert!(profile.defaults.allow_major_upgrades);
    assert_eq!(profile.packages[1].depends_on[0].as_str(), "neotales/git");
    assert!(
        eval_config_source(
            "machine.js",
            source,
            &BTreeMap::new(),
            &ctx,
            &ScriptOptions::default()
        )
        .unwrap_err()
        .to_string()
        .contains("vget apply")
    );
}

#[test]
fn machine_config_plain_object_and_file() {
    use std::collections::BTreeMap;
    use vaelget_script::{ScriptOptions, eval_config_file, eval_machine_config_file};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("machine.js");
    std::fs::write(&path, r#"export default defineMachineConfig({ machine: { id: "neotales/desktop" }, packages: [{ id: "neotales/git", source: { type: "ospm", provider: "winget", package: "Git.Git" } }] });"#).unwrap();
    let profile =
        eval_machine_config_file(&path, BTreeMap::new(), &ScriptOptions::default()).unwrap();
    assert_eq!(profile.packages.len(), 1);
    assert!(
        eval_config_file(&path, BTreeMap::new(), &ScriptOptions::default())
            .unwrap_err()
            .to_string()
            .contains("vget apply")
    );
}

#[test]
fn machine_section_source_extracts_default_and_named_exports() {
    use vaelget_core::InstallScope;
    use vaelget_manifest::{DesiredPackageSource, MachineParseOptions};
    use vaelget_script::{ConfigEvalContext, ScriptOptions, eval_machine_section_source};

    // Default export with sibling host fields + concise packages (.vts and .js).
    for name in ["workspace.vts", "workspace.js"] {
        let src = br#"
export default {
  name: "workspace",
  tasks: { bootstrap: "true" },
  env: { EDITOR: "nvim" },
  packages: ["neotales/ripgrep@14.1.0", "brew:jq"],
};
"#;
        let profile = eval_machine_section_source(
            name,
            src,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &MachineParseOptions::default().with_section("packages"),
            &ScriptOptions::default(),
        )
        .unwrap();
        assert_eq!(profile.packages.len(), 2, "{name}");
        assert_eq!(profile.packages[0].id.as_str(), "neotales/ripgrep");
        assert_eq!(profile.packages[0].version.as_deref(), Some("14.1.0"));
        assert!(matches!(
            &profile.packages[1].source,
            DesiredPackageSource::Ospm { provider, package }
            if provider.as_str() == "brew" && package == "jq"
        ));
    }

    // Named `packages` export, no section.
    let src = br#"export const packages = ["neotales/ripgrep@1.0.0"];"#;
    let profile = eval_machine_section_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &MachineParseOptions::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages.len(), 1);
    assert_eq!(profile.packages[0].id.as_str(), "neotales/ripgrep");

    // Named `vaelget` export, no section.
    let src = br#"export const vaelget = { packages: ["neotales/jq@1.0.0"] };"#;
    let profile = eval_machine_section_source(
        "workspace.js",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &MachineParseOptions::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages[0].id.as_str(), "neotales/jq");

    // `--section deploy.packages` via a named `deploy` export.
    let src = br#"export const deploy = { packages: ["neotales/ripgrep@2.0.0"] };"#;
    let profile = eval_machine_section_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &MachineParseOptions::default().with_section("deploy.packages"),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages[0].id.as_str(), "neotales/ripgrep");
    assert_eq!(profile.packages[0].version.as_deref(), Some("2.0.0"));

    // `--section deploy.packages` via default-export traversal.
    let src = br#"export default { deploy: { packages: ["neotales/jq"] } };"#;
    let profile = eval_machine_section_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &MachineParseOptions::default().with_section("deploy.packages"),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages[0].id.as_str(), "neotales/jq");

    // Factory export receives ctx.vars; default scope comes from parse options.
    let src = r#"export default (ctx) => ({ packages: [`${ctx.vars.tool}@1.0.0`] });"#;
    let ctx = ConfigEvalContext {
        vars: BTreeMap::from([("tool".to_owned(), "neotales/ripgrep".to_owned())]),
        ..Default::default()
    };
    let profile = eval_machine_section_source(
        "workspace.vts",
        src.as_bytes(),
        &BTreeMap::new(),
        &ctx,
        &MachineParseOptions::default().with_default_scope(InstallScope::Project),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages[0].id.as_str(), "neotales/ripgrep");
    assert_eq!(profile.defaults.scope, InstallScope::Project);
}

#[test]
fn machine_section_source_fails_closed_on_unknown_fields_and_foreign_modules() {
    use vaelget_manifest::MachineParseOptions;
    use vaelget_script::{ConfigEvalContext, ScriptOptions, eval_machine_section_source};

    // Unknown field inside the extracted packages subtree must fail closed.
    let src = br#"export const packages = [{ id: "neotales/ripgrep", bogusField: true }];"#;
    assert!(
        eval_machine_section_source(
            "workspace.vts",
            src,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &MachineParseOptions::default().with_section("packages"),
            &ScriptOptions::default(),
        )
        .is_err()
    );

    // Missing --section target must fail closed.
    let src = br#"export default { packages: ["neotales/ripgrep"] };"#;
    assert!(
        eval_machine_section_source(
            "workspace.vts",
            src,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &MachineParseOptions::default().with_section("deploy.packages"),
            &ScriptOptions::default(),
        )
        .is_err()
    );

    // Foreign host-only module import: fail closed with an actionable hint.
    let src = br#"
import { something } from "vael:hearth";
export default { packages: ["neotales/ripgrep"] };
"#;
    let err = eval_machine_section_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &MachineParseOptions::default().with_section("packages"),
        &ScriptOptions::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("host-specific modules are unavailable in standalone vget"),
        "unexpected error: {err}"
    );
}

#[test]
fn concise_default_profile_is_machine_via_eval_config_output() {
    use vaelget_script::{
        ConfigEvalContext, ConfigOutputKind, ScriptOptions, eval_config_output_source,
    };

    let src =
        br#"export default { name: "myapp", packages: ["neotales/ripgrep@14.1.0", "brew:jq"] };"#;
    let out = eval_config_output_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    let ConfigOutputKind::MachineProfile(profile) = out.kind else {
        panic!("expected machine profile");
    };
    assert_eq!(profile.packages.len(), 2);

    // Bundle detection must not be stolen by the concise-profile path.
    let bundle_src = br#"export default defineBundle({ packages: [{ manifest: { package: { id: "neotales/a", version: "1.0.0" } } }] });"#;
    let out = eval_config_output_source(
        "vpkg.ts",
        bundle_src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert!(matches!(out.kind, ConfigOutputKind::Bundle(_)));

    // definePackages identity helper works in section mode.
    let src = br#"
import { definePackages } from "vaelget:config";
export const packages = definePackages(["neotales/ripgrep@1.0.0"]);
"#;
    let profile = vaelget_script::eval_machine_section_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &vaelget_manifest::MachineParseOptions::default().with_section("packages"),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages[0].id.as_str(), "neotales/ripgrep");
}

#[test]
fn config_helpers_with_vts_and_vjs_extensions_resolve() {
    let helpers = BTreeMap::from([
        (
            "helper.vts".to_owned(),
            b"export const named: string = \"neotales/ripgrep\";\nexport default \"neotales/jq\";\n".to_vec(),
        ),
        (
            "helper2.vjs".to_owned(),
            b"export const named2 = \"neotales/fd\";\nexport default \"neotales/bat\";\n".to_vec(),
        ),
    ]);
    let src = br#"
import helperDefault, { named } from "./helper.vts";
import helper2Default, { named2 } from "./helper2.vjs";
export default {
  packages: [
    `${named}@1.0.0`,
    `${helperDefault}@1.7.0`,
    `${named2}@1.0.0`,
    `${helper2Default}@0.24.0`,
  ],
};
"#;
    let out = eval_config_output_source(
        "workspace.vts",
        src,
        &helpers,
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    let ConfigOutputKind::MachineProfile(profile) = out.kind else {
        panic!("expected machine profile");
    };
    let ids: Vec<&str> = profile.packages.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "neotales/ripgrep",
            "neotales/jq",
            "neotales/fd",
            "neotales/bat"
        ]
    );

    // Dynamic import with a .vts specifier also resolves.
    let src = br#"
const mod = await import("./helper.vts");
export default { packages: [`${mod.named}@2.0.0`, `${mod.default}@2.0.0`] };
"#;
    let out = eval_config_output_source(
        "workspace.vts",
        src,
        &helpers,
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    let ConfigOutputKind::MachineProfile(profile) = out.kind else {
        panic!("expected machine profile");
    };
    assert_eq!(profile.packages.len(), 2);
}

#[test]
fn define_packages_default_map_and_factory_classify_as_machine_profile() {
    use vaelget_manifest::DesiredPackageSource;

    // Default-exported map (the M9 regression).
    let src = br#"
import { definePackages } from "vaelget:config";
export default definePackages({ "neotales/ripgrep": "1.0.0", "neotales/jq": { provider: "brew" } });
"#;
    let out = eval_config_output_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();
    let ConfigOutputKind::MachineProfile(profile) = out.kind else {
        panic!("expected machine profile, got {:?}", out.kind);
    };
    assert_eq!(profile.packages.len(), 2);
    let ripgrep = profile
        .packages
        .iter()
        .find(|p| p.id.as_str() == "neotales/ripgrep")
        .unwrap();
    assert_eq!(ripgrep.version.as_deref(), Some("1.0.0"));
    let jq = profile
        .packages
        .iter()
        .find(|p| p.id.as_str() == "neotales/jq")
        .unwrap();
    assert!(
        matches!(&jq.source, DesiredPackageSource::Ospm { provider, .. } if provider.as_str() == "brew")
    );

    // Factory returning a map, and array form, both classify the same way.
    for src in [
        &br#"
import { definePackages } from "vaelget:config";
export default definePackages(() => ({ "neotales/ripgrep": "1.0.0" }));
"#[..],
        &br#"
import { definePackages } from "vaelget:config";
export default definePackages(["neotales/ripgrep@1.0.0"]);
"#[..],
        &br#"
import { definePackages } from "vaelget:config";
export default definePackages(async () => ["neotales/ripgrep@1.0.0"]);
"#[..],
    ] {
        let out = eval_config_output_source(
            "workspace.vts",
            src,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &ScriptOptions::default(),
        )
        .unwrap();
        assert!(
            matches!(out.kind, ConfigOutputKind::MachineProfile(_)),
            "expected machine profile for {src:?}"
        );
    }

    // `export const packages = definePackages(map)` unwraps in section mode.
    let src = br#"
import { definePackages } from "vaelget:config";
export const packages = definePackages({ "neotales/ripgrep": "1.0.0", "neotales/jq": "1.7.0" });
"#;
    let profile = vaelget_script::eval_machine_section_source(
        "workspace.vts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &vaelget_manifest::MachineParseOptions::default().with_section("packages"),
        &ScriptOptions::default(),
    )
    .unwrap();
    assert_eq!(profile.packages.len(), 2);
}

#[test]
fn define_config_emits_managed_env_entries_with_roots_paths_and_ops() {
    use vaelget_core::SafeRoot;
    use vaelget_manifest::{EnvPathRoot, EnvVarOp};

    let src = br#"
import { defineConfig } from "vaelget:config";

export default defineConfig({
  package: {
    id: "neotales/env-script-pkg",
    version: "1.0.0",
  },
  demands: {
    env: true,
  },
  install: {
    env: [
      {
        key: "PKG_CONFIG_PATH",
        root: "app",
        path: "lib/pkgconfig",
        op: "prepend_path",
      },
      {
        key: "JAVA_HOME",
        root: "${Program Files}",
        path: "Java/jdk-21",
        op: "default",
      },
      {
        key: "CUDA_HOME",
        path: "opt/cuda",
        op: "append_path",
      },
      {
        key: "APP_MODE",
        value: "managed",
      },
    ],
  },
});
"#;

    let eval = eval_config_source(
        "vpkg.ts",
        src,
        &BTreeMap::new(),
        &ConfigEvalContext::default(),
        &ScriptOptions::default(),
    )
    .unwrap();

    assert!(eval.manifest.demands.env);
    assert_eq!(eval.manifest.install.env.len(), 4);

    assert_eq!(eval.manifest.install.env[0].key, "PKG_CONFIG_PATH");
    assert_eq!(
        eval.manifest.install.env[0].root,
        Some(EnvPathRoot::Safe(SafeRoot::App))
    );
    assert_eq!(
        eval.manifest.install.env[0].path.as_deref(),
        Some("lib/pkgconfig")
    );
    assert_eq!(eval.manifest.install.env[0].op, EnvVarOp::PrependPath);

    assert_eq!(eval.manifest.install.env[1].key, "JAVA_HOME");
    assert_eq!(
        eval.manifest.install.env[1].root,
        Some(EnvPathRoot::EnvVar("Program Files".into()))
    );
    assert_eq!(
        eval.manifest.install.env[1].path.as_deref(),
        Some("Java/jdk-21")
    );
    assert_eq!(eval.manifest.install.env[1].op, EnvVarOp::Default);

    assert_eq!(eval.manifest.install.env[2].key, "CUDA_HOME");
    assert_eq!(eval.manifest.install.env[2].root, None);
    assert_eq!(
        eval.manifest.install.env[2].path.as_deref(),
        Some("opt/cuda")
    );
    assert_eq!(eval.manifest.install.env[2].op, EnvVarOp::AppendPath);

    assert_eq!(eval.manifest.install.env[3].key, "APP_MODE");
    assert_eq!(
        eval.manifest.install.env[3].value.as_deref(),
        Some("managed")
    );
    assert_eq!(eval.manifest.install.env[3].op, EnvVarOp::Set);
}

#[test]
fn vaelenv_env_module_extracts_packages_section_only_and_hearth_alias_still_works() {
    use vaelget_core::InstallScope;
    use vaelget_manifest::{DesiredPackageSource, MachineParseOptions};
    use vaelget_script::{ScriptOptions, eval_machine_section_file};

    // `"vael:env"` is the canonical declarative `vaelenv.ts` config shim;
    // `"vael:hearth"` remains a temporary compatibility alias.
    for specifier in ["vael:env", "vael:hearth"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vaelenv.ts");
        std::fs::write(
            &path,
            format!(
                r#"
import {{
  defineConfig,
  defineProject,
  definePackages,
  defineTask,
  defineJob,
  defineContext,
  defineEnv,
  defineVault,
}} from "{specifier}";

export default defineConfig({{
  project: defineProject({{ name: "demo" }}),
  env: defineEnv({{ EDITOR: "nvim", SECRET_TOKEN: "should-not-leak" }}),
  tasks: {{
    bootstrap: defineTask({{ command: "echo boot" }}),
    nightly: defineJob({{ schedule: "0 3 * * *" }}),
  }},
  context: defineContext({{ region: "local" }}),
  vault: defineVault({{ key: "value" }}),
  packages: definePackages([
    "acme/ripgrep@14.1.0",
    "brew:jq",
    {{ id: "acme/vpkg-app", path: "./dist/app.vpkg" }},
  ]),
}});
"#
            ),
        )
        .unwrap();

        let profile = eval_machine_section_file(
            &path,
            BTreeMap::new(),
            &MachineParseOptions::default()
                .with_section("packages")
                .with_default_scope(InstallScope::Project),
            &ScriptOptions::default(),
        )
        .unwrap();
        assert_eq!(profile.packages.len(), 3, "{specifier}");
        assert_eq!(profile.defaults.scope, InstallScope::Project);
        assert_eq!(profile.packages[0].id.as_str(), "acme/ripgrep");
        assert_eq!(profile.packages[0].version.as_deref(), Some("14.1.0"));
        assert!(matches!(
            &profile.packages[1].source,
            DesiredPackageSource::Ospm { provider, package }
                if provider.as_str() == "brew" && package == "jq"
        ));
        let json = profile.to_json_string().unwrap();
        assert!(!json.contains("SECRET_TOKEN"), "{specifier}: {json}");
        assert!(!json.contains("bootstrap"), "{specifier}: {json}");
        assert!(!json.contains("nightly"), "{specifier}: {json}");
    }
}

#[test]
fn vael_os_env_host_access_is_rejected_in_config_eval() {
    use vaelget_manifest::MachineParseOptions;
    use vaelget_script::eval_machine_section_source;

    // Host env access via `vael:os/env` is unavailable during hermetic
    // config evaluation: `get("PATH")` yields no host value, so a config
    // that tries to use it as a package entry fails closed.
    let leaking = br#"
import { get } from "vael:os/env";
export default { packages: [get("PATH")] };
"#;
    assert!(
        eval_machine_section_source(
            "vaelenv.ts",
            leaking,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &MachineParseOptions::default().with_section("packages"),
            &ScriptOptions::default(),
        )
        .is_err(),
        "vael:os/env host values must be rejected/unavailable in config evaluation"
    );

    // Even a config that would otherwise be valid is rejected when it
    // imports the privileged host-env module during config evaluation.
    let isolated = br#"
import { get } from "vael:os/env";
if (get("PATH") !== undefined) throw new Error("host PATH leaked into config eval");
export default { packages: ["neotales/ripgrep"] };
"#;
    assert!(
        eval_machine_section_source(
            "vaelenv.ts",
            isolated,
            &BTreeMap::new(),
            &ConfigEvalContext::default(),
            &MachineParseOptions::default().with_section("packages"),
            &ScriptOptions::default(),
        )
        .is_err(),
        "vael:os/env import must be rejected during config evaluation"
    );
}
