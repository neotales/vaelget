//! Synthetic-fixture tests for the local `vaelenv` adapter.
//!
//! Every fixture runs through the real hermetic config loader
//! (`eval_machine_section_source`, the `vget apply`/`validate` section
//! path): QuickJS `VirtualFs` evaluation with the shared inert
//! `vael:env` shim served from the `vaelenv` crate, `vael:hearth` kept
//! as a compatibility alias for the same shim content, and the
//! privileged `vael:os/env` host-environment module blocked.

use std::collections::BTreeMap;

use vaelget_core::InstallScope;
use vaelget_manifest::{MachineParseOptions, MachineProfile};
use vaelget_script::{ConfigEvalContext, ScriptOptions, eval_machine_section_source};

/// Evaluates `source` (entry `vaelenv.ts`) plus sibling `helpers` in the
/// `packages` section with project default scope, as `vget apply` does
/// for a discovered `vaelenv.*` file.
fn eval_packages(
    source: &[u8],
    helpers: &BTreeMap<String, Vec<u8>>,
) -> Result<MachineProfile, String> {
    eval_machine_section_source(
        "vaelenv.ts",
        source,
        helpers,
        &ConfigEvalContext::default(),
        &MachineParseOptions::default()
            .with_section("packages")
            .with_default_scope(InstallScope::Project),
        &ScriptOptions::default(),
    )
    .map_err(|err| err.to_string())
}

#[test]
fn portable_default_from_vael_env_extracts_packages_only() {
    let src = br#"
        import { defineConfig, defineProject, definePackages, defineEnv } from "vael:env";

        export default defineConfig({
          project: defineProject({ name: "demo" }),
          env: defineEnv({ EDITOR: "nvim", SECRET_TOKEN: "should-not-leak" }),
          packages: definePackages([
            "acme/runtime@1.2.3",
            { id: "acme/tool", version: "2.0.0", scope: "user" },
            { id: "acme/local", path: "./acme.vpkg" },
          ]),
        });
    "#;

    let profile =
        eval_packages(src, &BTreeMap::new()).expect("portable vael:env default evaluates");
    assert_eq!(profile.defaults.scope, InstallScope::Project);
    assert_eq!(profile.packages.len(), 3);

    // Order and exact version requests are preserved; the detailed
    // spec's explicit scope overrides the project default.
    assert_eq!(profile.packages[0].id.as_str(), "acme/runtime");
    assert_eq!(profile.packages[0].version.as_deref(), Some("1.2.3"));
    assert_eq!(profile.packages[0].scope, None);
    assert_eq!(profile.packages[1].id.as_str(), "acme/tool");
    assert_eq!(profile.packages[1].version.as_deref(), Some("2.0.0"));
    assert_eq!(profile.packages[1].scope, Some(InstallScope::User));
    assert_eq!(profile.packages[2].id.as_str(), "acme/local");

    // Package-only selection: sibling sections are never ingested.
    let json = profile.to_json_string().unwrap();
    assert!(!json.contains("SECRET_TOKEN"), "env leaked: {json}");
    assert!(!json.contains("should-not-leak"), "env leaked: {json}");
}

#[test]
fn vael_env_and_hearth_alias_serve_the_same_inert_identity_helpers() {
    for specifier in ["vael:env", "vael:hearth"] {
        let src = format!(
            r#"
            import shim, {{
              defineConfig,
              defineProject,
              definePackages,
              defineTask,
              defineJob,
              defineContext,
              defineEnv,
              defineVault,
            }} from "{specifier}";

            for (const helper of [
              defineConfig,
              defineProject,
              definePackages,
              defineTask,
              defineJob,
              defineContext,
              defineEnv,
              defineVault,
            ]) {{
              if (typeof helper !== "function") throw new Error("helper is not a function");
            }}
            if (shim.defineConfig !== defineConfig || shim.definePackages !== definePackages) {{
              throw new Error("default export must expose the same helper identities");
            }}
            if (!Object.isFrozen(shim)) throw new Error("default export must be frozen");
            const pkgs = ["neotales/ripgrep@14.1.0"];
            if (definePackages(pkgs) !== pkgs) {{
              throw new Error("definePackages must return its input unchanged");
            }}

            export default defineConfig({{ packages: definePackages(pkgs) }});
            "#
        );

        let profile = eval_packages(src.as_bytes(), &BTreeMap::new())
            .unwrap_or_else(|err| panic!("{specifier} shim fixture failed: {err}"));
        assert_eq!(profile.packages.len(), 1, "{specifier}");
        assert_eq!(
            profile.packages[0].id.as_str(),
            "neotales/ripgrep",
            "{specifier}"
        );
        assert_eq!(
            profile.packages[0].version.as_deref(),
            Some("14.1.0"),
            "{specifier}"
        );
    }
}

#[test]
fn importing_both_vael_env_and_hearth_alias_is_not_mixed_source() {
    // In Vaelget both specifiers serve the same inert identity shim, so
    // importing both registers nothing and must not be rejected: only
    // side-effectful registration would count as a second source, and
    // inert wrappers never register.
    let src = br#"
        import { defineConfig } from "vael:env";
        import { definePackages } from "vael:hearth";

        export default defineConfig({
          packages: definePackages(["acme/runtime@1.2.3"]),
        });
    "#;

    let profile = eval_packages(src, &BTreeMap::new())
        .expect("dual inert-specifier imports evaluate without rejection");
    assert_eq!(profile.packages.len(), 1);
    assert_eq!(profile.packages[0].id.as_str(), "acme/runtime");
    assert_eq!(profile.packages[0].version.as_deref(), Some("1.2.3"));
}

#[test]
fn portable_shim_loaded_transitively_through_a_helper_module() {
    let entry = br#"
        import { defineConfig, definePackages } from "./helpers.ts";

        export default defineConfig({
          packages: definePackages(["acme/runtime@1.2.3"]),
        });
    "#;
    let helpers = BTreeMap::from([(
        "helpers.ts".to_owned(),
        br#"export { defineConfig, definePackages } from "vael:env";"#.to_vec(),
    )]);

    let profile = eval_packages(entry, &helpers).expect("transitive vael:env load evaluates");
    assert_eq!(profile.packages.len(), 1);
    assert_eq!(profile.packages[0].id.as_str(), "acme/runtime");
    assert_eq!(profile.packages[0].version.as_deref(), Some("1.2.3"));
}

#[test]
fn plain_portable_default_without_shim_import_still_extracts() {
    let src = br#"export default { packages: ["acme/plain@1.0.0"] };"#;

    let profile = eval_packages(src, &BTreeMap::new()).expect("plain default evaluates");
    assert_eq!(profile.packages.len(), 1);
    assert_eq!(profile.packages[0].id.as_str(), "acme/plain");
    assert_eq!(profile.packages[0].version.as_deref(), Some("1.0.0"));
}

#[test]
fn named_packages_export_beats_default_for_the_section() {
    let src = br#"
        import { definePackages } from "vael:env";

        export const packages = definePackages(["acme/named@9.9.9"]);
        export default { packages: ["acme/default@0.0.1"] };
    "#;

    let profile = eval_packages(src, &BTreeMap::new()).expect("named export resolves");
    assert_eq!(profile.packages.len(), 1);
    assert_eq!(profile.packages[0].id.as_str(), "acme/named");
    assert_eq!(profile.packages[0].version.as_deref(), Some("9.9.9"));
}

#[test]
fn vael_os_env_is_blocked_directly_and_transitively() {
    // Direct host-environment read as a package entry: must fail closed.
    let leaking = br#"
        import { get } from "vael:os/env";
        export default { packages: [get("PATH")] };
    "#;
    assert!(
        eval_packages(leaking, &BTreeMap::new()).is_err(),
        "vael:os/env read must be blocked in portable evaluation"
    );

    // Even an otherwise-valid file is rejected when it imports the
    // privileged host-environment module (no silent fallback to empty).
    let reserved = br#"
        import { get } from "vael:os/env";
        void get;
        export default { packages: ["neotales/ripgrep"] };
    "#;
    assert!(
        eval_packages(reserved, &BTreeMap::new()).is_err(),
        "vael:os/env import must be blocked even when unused"
    );

    // A helper module pulling in `vael:os/env` poisons the evaluation too.
    let entry = br#"
        import { value } from "./helper.ts";
        export default { packages: [value] };
    "#;
    let helpers = BTreeMap::from([(
        "helper.ts".to_owned(),
        br#"import { get } from "vael:os/env"; export const value = get("PATH");"#.to_vec(),
    )]);
    assert!(
        eval_packages(entry, &helpers).is_err(),
        "transitive vael:os/env import must be blocked"
    );
}
