//! End-to-end CLI tests for `vget`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::Compression;
use flate2::write::GzEncoder;
use tempfile::tempdir;
use vaelget_core::sha256_hex;

fn vget_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vget"))
}

fn isolate_host_env(cmd: &mut Command, home: &std::path::Path, vael_data: &std::path::Path) {
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("VAEL_DATA_HOME", vael_data)
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("LOCALAPPDATA", home.join("AppData/Local"))
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
        .env_remove("XDG_RUNTIME_DIR");
}

struct DependencyFixture {
    tmp: tempfile::TempDir,
    root: PathBuf,
    registry: PathBuf,
}

impl DependencyFixture {
    fn new() -> Self {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("root");
        let registry = tmp.path().join("registry");
        let result = Self {
            tmp,
            root,
            registry,
        };
        result.ok(&["registry", "init", result.registry.to_str().unwrap()]);
        result
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        Command::new(vget_bin())
            .arg("--root")
            .arg(&self.root)
            .arg("--registry")
            .arg(&self.registry)
            .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn publish(&self, id: &str, version: &str, deps: &[(&str, &str)], extra: &str) {
        let pkg_id = if id.contains('/') {
            id.to_owned()
        } else {
            format!("acme/{id}")
        };
        let (scope, name) = pkg_id.split_once('/').expect("scoped package id");
        let slug = format!("p{}-{scope}-{name}", scope.len());
        let dir = self.tmp.path().join(format!("{slug}-{version}"));
        let bin_name = id.rsplit('/').next().unwrap_or(id);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("files")).unwrap();
        fs::write(dir.join("bin").join(bin_name), format!("{id}-{version}")).unwrap();
        fs::write(dir.join("files/old"), b"old file").unwrap();
        let mut text = format!("[package]\nid = \"{pkg_id}\"\nversion = \"{version}\"\n");
        for (dep, req) in deps {
            let dep_id = if dep.contains('/') {
                (*dep).to_owned()
            } else {
                format!("acme/{dep}")
            };
            text.push_str(&format!(
                "\n[[dependencies]]\nid = \"{dep_id}\"\nversion_req = \"{req}\"\n"
            ));
        }
        let second = if id == "tool" && version == "1.1.0" {
            fs::write(dir.join("bin/new-tool"), b"new").unwrap();
            ", { src = \"bin/new-tool\", name = \"new-tool\" }"
        } else if id == "tool" && version == "1.2.0" {
            fs::write(dir.join("bin/blocked"), b"blocked").unwrap();
            ", { src = \"bin/blocked\", name = \"blocked\" }"
        } else {
            ""
        };
        text.push_str(&format!(
            "\n[install]\nbins = [{{ src = \"bin/{bin_name}\", name = \"{bin_name}\" }}{second}]\n{extra}\n"
        ));
        fs::write(dir.join("vpkg.toml"), text).unwrap();
        let archive = self.tmp.path().join(format!("{slug}-{version}.vpkg"));
        self.ok(&[
            "pack",
            dir.to_str().unwrap(),
            "-o",
            archive.to_str().unwrap(),
        ]);
        self.ok(&[
            "registry",
            "publish",
            self.registry.to_str().unwrap(),
            archive.to_str().unwrap(),
        ]);
    }

    fn dag(&self) {
        self.publish("base", "1.0.0", &[], "");
        self.publish("mid", "1.0.0", &[("base", "^1.0")], "");
        self.publish("app", "1.0.0", &[("mid", "^1.0")], "");
        self.ok(&["-y", "install", "acme/app"]);
    }
}

fn dsc_json(output: std::process::Output, code: i32) -> serde_json::Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn dsc_profile(f: &DependencyFixture, text: &str) -> PathBuf {
    let path = f.tmp.path().join("machine.toml");
    fs::write(&path, text).unwrap();
    path
}

const REBOOT_PROFILE: &str = r#"
[machine]
id = "machine/reboot-test"
[[packages]]
id = "acme/post-reboot-app"
depends_on = ["acme/driver-pkg"]
[[packages]]
id = "acme/driver-pkg"
reboot = "required"
"#;

#[test]
fn dsc_diff_converges_and_upgrades_latest() {
    let f = DependencyFixture::new();
    for id in ["base", "app", "bloat"] {
        f.publish(id, "1.0.0", &[], "");
    }
    f.ok(&["-y", "install", "acme/bloat"]);
    let profile = dsc_profile(
        &f,
        r#"
[machine]
id = "machine/workstation"
[[packages]]
id = "acme/app"
ensure = "latest"
depends_on = ["acme/base"]
[[packages]]
id = "acme/base"
ensure = "present"
[[packages]]
id = "acme/bloat"
ensure = "absent"
[[packages]]
id = "acme/other-os"
os = ["windows"]
"#,
    );
    let p = profile.to_str().unwrap();
    let plan = dsc_json(f.run(&["--os", "linux", "--json", "apply", p, "--diff"]), 0);
    let steps = plan["steps"].as_array().unwrap();
    let step = |id: &str| steps.iter().find(|s| s["id"] == id).unwrap();
    assert_eq!(step("acme/base")["action"], "install");
    assert_eq!(step("acme/app")["action"], "install");
    assert_eq!(step("acme/bloat")["action"], "remove");
    assert_eq!(step("acme/other-os")["action"], "skip_os_mismatch");
    assert!(step("acme/base")["seq"].as_u64() < step("acme/app")["seq"].as_u64());
    assert!(!f.root.join("user/bin/base").exists());
    assert!(f.root.join("user/bin/bloat").exists());
    let result = dsc_json(f.run(&["--os", "linux", "--json", "apply", p, "--yes"]), 0);
    assert_eq!(result["applied"], 3);
    assert!(f.root.join("user/bin/base").is_file());
    assert!(f.root.join("user/bin/app").is_file());
    assert!(!f.root.join("user/bin/bloat").exists());
    assert!(!f.root.join("user/bin/other-os").exists());
    let again = dsc_json(f.run(&["--os", "linux", "--json", "apply", p, "--yes"]), 0);
    assert_eq!(again["applied"], 0);
    f.publish("app", "1.1.0", &[], "");
    let upgrade = dsc_json(f.run(&["--os", "linux", "--json", "apply", p, "--yes"]), 0);
    assert_eq!(upgrade["applied"], 1);
    assert_eq!(
        fs::read_to_string(f.root.join("user/bin/app")).unwrap(),
        "app-1.1.0"
    );
    f.ok(&["verify", "acme/app"]);
}

#[test]
fn dsc_reboot_checkpoint_status_resume_and_changed_profile() {
    let f = DependencyFixture::new();
    for id in ["driver-pkg", "post-reboot-app"] {
        f.publish(id, "1.0.0", &[], "");
    }
    let profile = dsc_profile(&f, REBOOT_PROFILE);
    let p = profile.to_str().unwrap();
    let result = dsc_json(
        f.run(&[
            "--json",
            "apply",
            p,
            "--reboot-policy",
            "defer",
            "--resume-on-boot",
            "--yes",
        ]),
        3,
    );
    assert_eq!(result["status"], "reboot_required");
    assert_eq!(result["remaining_steps"], 1);
    let id = result["run_id"].as_str().unwrap();
    assert!(!id.is_empty());
    assert!(f.root.join("user/bin/driver-pkg").is_file());
    assert!(!f.root.join("user/bin/post-reboot-app").exists());
    let status = dsc_json(f.run(&["--json", "apply", "--status", id]), 0);
    assert_eq!(status["status"], "awaiting_reboot");
    assert_eq!(status["resume_scope"], "user");
    let marker = f.root.join("dsc-resume").join(format!("resume-{id}.json"));
    assert!(marker.is_file());
    assert_eq!(status["steps"][0]["status"], "completed");
    assert_eq!(status["steps"][1]["status"], "pending");
    fs::write(
        &profile,
        REBOOT_PROFILE.replace("machine/reboot-test", "machine/changed-test"),
    )
    .unwrap();
    assert!(
        !f.run(&["--json", "apply", "--resume", id, "--yes"])
            .status
            .success()
    );
    assert!(!f.root.join("user/bin/post-reboot-app").exists());
    fs::write(&profile, REBOOT_PROFILE).unwrap();
    let resumed = dsc_json(f.run(&["--json", "apply", "--resume", id, "--yes"]), 0);
    assert_eq!(resumed["status"], "converged");
    assert!(!marker.exists());
    assert!(f.root.join("user/bin/post-reboot-app").is_file());
    f.ok(&["verify", "acme/post-reboot-app"]);
    let status = dsc_json(f.run(&["--json", "apply", "--status", id]), 0);
    assert_eq!(status["status"], "completed");
}

#[test]
fn dsc_final_step_reboot_prints_a_reusable_resume_command() {
    let f = DependencyFixture::new();
    f.publish("driver-pkg", "1.0.0", &[], "reboot_required = true");
    let project = f.tmp.path().join("project space");
    fs::create_dir(&project).unwrap();
    let script = project.join("machine.ts");
    fs::write(
        &script,
        r#"
export default defineMachineConfig(ctx => ({
  machine: { id: "machine/final-reboot" },
  defaults: { scope: "project" },
  packages: ctx.vars.mode === "name with 'quotes' and $values" ? [{ id: "acme/driver-pkg" }] : []
}));
"#,
    )
    .unwrap();
    let result = dsc_json(
        f.run(&[
            "--json",
            "--scope",
            "project",
            "--project",
            project.to_str().unwrap(),
            "apply",
            script.to_str().unwrap(),
            "--var",
            "mode=name with 'quotes' and $values",
            "--resume-on-boot",
            "--reboot-policy",
            "prompt",
            "--yes",
        ]),
        3,
    );
    assert_eq!(result["status"], "reboot_required");
    assert_eq!(result["remaining_steps"], 0);
    assert_eq!(result["reboot_triggered"], false);
    let command = result["resume_command"].as_str().unwrap();
    for flag in ["--root", "--scope", "--project", "--var=mode="] {
        assert!(command.contains(flag), "{command}");
    }
    #[cfg(unix)]
    let output = Command::new("sh").args(["-c", command]).output().unwrap();
    #[cfg(not(unix))]
    let output = {
        let id = result["run_id"].as_str().unwrap();
        let marker = f.root.join("dsc-resume").join(format!("resume-{id}.json"));
        let args: Vec<String> = serde_json::from_slice(&fs::read(marker).unwrap()).unwrap();
        Command::new(&args[0]).args(&args[1..]).output().unwrap()
    };
    assert_eq!(dsc_json(output, 0)["status"], "converged");
}

#[test]
fn dsc_applies_side_by_side_and_removes_only_the_requested_version() {
    let f = DependencyFixture::new();
    let profile_text = r#"
[machine]
id = "machine/side-by-side-test"
[[packages]]
id = "acme/side-tool"
side_by_side = true
ensure = "latest"
"#;
    let profile = dsc_profile(&f, profile_text);
    let p = profile.to_str().unwrap();
    let apply = || dsc_json(f.run(&["--json", "apply", p, "--yes"]), 0);
    f.publish("side-tool", "1.0.0", &[], "");
    assert_eq!(apply()["applied"], 1);
    f.publish("side-tool", "1.1.0", &[], "");
    assert_eq!(apply()["applied"], 1);
    assert_eq!(apply()["applied"], 0);
    let versions = || dsc_json(f.run(&["--json", "versions", "acme/side-tool"]), 0);
    assert_eq!(versions().as_array().unwrap().len(), 2);
    fs::write(&profile, profile_text.replace("\"latest\"", "\"absent\"")).unwrap();
    let rejected = f.run(&["apply", p, "--yes"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("requires an exact version"));
    fs::write(
        &profile,
        profile_text.replace(
            "ensure = \"latest\"",
            "ensure = \"absent\"\nversion = \"=1.0.0\"",
        ),
    )
    .unwrap();
    assert_eq!(apply()["applied"], 1);
    assert_eq!(apply()["applied"], 0);
    assert_eq!(versions()[0]["version"], "1.1.0");
}

#[test]
fn dsc_resume_rejects_target_and_pending_version_changes() {
    let f = DependencyFixture::new();
    for id in ["driver-pkg", "post-reboot-app"] {
        f.publish(id, "1.0.0", &[], "");
    }
    let profile = dsc_profile(&f, REBOOT_PROFILE);
    let outcome = dsc_json(
        f.run(&[
            "--arch",
            "x86_64",
            "--json",
            "apply",
            profile.to_str().unwrap(),
            "--yes",
        ]),
        3,
    );
    let id = outcome["run_id"].as_str().unwrap();
    let target_mismatch = f.run(&["--arch", "aarch64", "apply", "--resume", id, "--yes"]);
    assert!(!target_mismatch.status.success());
    assert!(String::from_utf8_lossy(&target_mismatch.stderr).contains("checkpoint target triple"));
    f.publish("post-reboot-app", "1.1.0", &[], "");
    let version_mismatch = f.run(&["--arch", "x86_64", "apply", "--resume", id, "--yes"]);
    assert!(!version_mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&version_mismatch.stderr)
            .contains("changed action or resolved version")
    );
    assert!(!f.root.join("user/bin/post-reboot-app").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn dsc_ospm_checks_presence_trust_and_approval_before_changes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    for (name, script) in [
        (
            "dpkg-query",
            "#!/bin/sh\n\
             if [ -f \"$FAKE_INSTALLED\" ]; then printf 'test-pkg\\t1.0\\tinstalled\\n'; \
             else printf 'test-pkg\\t1.0\\tconfig-files\\n'; fi\n",
        ),
        (
            "apt-get",
            "#!/bin/sh\n\
             [ \"$1\" = install ] && [ \"$4\" = test-pkg ] || exit 1\n\
             printf 'installed' > \"$FAKE_INSTALLED\"\n",
        ),
        (
            "vpm",
            "#!/bin/sh\n\
             seen_install=0; target=''\n\
             while [ $# -gt 0 ]; do\n\
               case \"$1\" in\n\
                 install) seen_install=1 ;;\n\
                 apt:test-pkg) target='apt:test-pkg' ;;\n\
               esac\n\
               shift\n\
             done\n\
             [ \"$seen_install\" = 1 ] && [ \"$target\" = 'apt:test-pkg' ] || exit 1\n\
             printf 'installed' > \"$FAKE_INSTALLED\"\n\
             printf '{\"provider\":\"apt\",\"code\":0,\"stdout\":\"\",\"stderr\":\"\"}\n'\n",
        ),
    ] {
        let path = bin.join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let installed = dir.path().join("installed");
    let profile = dir.path().join("machine.toml");
    let profile_text = r#"
[machine]
id = "machine/ospm-test"
[[packages]]
id = "acme/test-pkg"
source = { type = "ospm", provider = "apt", package = "test-pkg" }
scope = "global"
ensure = "present"
reboot = "required"
"#;
    fs::write(&profile, profile_text).unwrap();
    let config = dir.path().join("vget.toml");
    let run = |args: &[&str]| {
        Command::new(vget_bin())
            .env("PATH", &bin)
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_DATA_HOME", dir.path().join("data"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("FAKE_INSTALLED", &installed)
            .env("VAELGET_VPM_BIN", bin.join("vpm"))
            .env_remove("VAELGET_DELEGATION_CHAIN")
            .arg("--config")
            .arg(&config)
            .args(["--json", "apply"])
            .args(args)
            .output()
            .unwrap()
    };
    let p = profile.to_str().unwrap();
    for (required, args, message) in [
        (
            true,
            vec![p, "--yes"],
            "cannot meet DSC signature verification policy",
        ),
        (false, vec![p], "requires explicit approval"),
    ] {
        fs::write(
            &config,
            format!("[trust]\nrequire_signatures = {required}\n"),
        )
        .unwrap();
        let rejected = run(&args);
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains(message));
        assert!(!installed.exists());
    }
    let result = dsc_json(run(&[p, "--yes"]), 3);
    assert!(installed.is_file());
    let id = result["run_id"].as_str().unwrap();
    let barrier = run(&["--resume", id]);
    assert!(!barrier.status.success());
    assert!(
        String::from_utf8_lossy(&barrier.stderr)
            .contains("reboot first or pass --ignore-reboot-barrier")
    );
    assert_eq!(
        dsc_json(run(&["--resume", id, "--ignore-reboot-barrier"]), 0)["applied"],
        0
    );
    assert_eq!(dsc_json(run(&[p]), 0)["applied"], 0);
    fs::remove_file(&installed).unwrap();
    fs::write(&profile, profile_text.replace("\"present\"", "\"absent\"")).unwrap();
    assert_eq!(dsc_json(run(&[p]), 0)["applied"], 0);
}

#[test]
fn dsc_reboot_policy_never_continues() {
    let f = DependencyFixture::new();
    for id in ["driver-pkg", "post-reboot-app"] {
        f.publish(id, "1.0.0", &[], "");
    }
    let profile = dsc_profile(&f, REBOOT_PROFILE);
    let result = dsc_json(
        f.run(&[
            "--json",
            "apply",
            profile.to_str().unwrap(),
            "--reboot-policy",
            "never",
            "--yes",
        ]),
        0,
    );
    assert_eq!(result["status"], "converged");
    assert_eq!(result["reboot_recommended"], true);
    for id in ["driver-pkg", "post-reboot-app"] {
        assert!(f.root.join("user/bin").join(id).is_file());
    }
}

#[test]
fn dsc_typescript_examples_and_variable_apply() {
    let f = DependencyFixture::new();
    let examples = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/machine-dsc");
    for name in ["machine.ts", "machine.toml"] {
        f.ok(&["validate", examples.join(name).to_str().unwrap()]);
    }
    let rendered = f.ok(&[
        "render",
        examples.join("machine.ts").to_str().unwrap(),
        "--format",
        "toml",
    ]);
    vaelget_manifest::MachineProfile::parse(&rendered, vaelget_manifest::ManifestFormat::Toml)
        .unwrap();
    f.publish("selected", "1.0.0", &[], "");
    let script = f.tmp.path().join("machine.ts");
    fs::write(
        &script,
        r#"
export default defineMachineConfig(ctx => ({
  machine: { id: "machine/variable-test" },
  packages: ctx.vars.profile === "dev" ? [{ id: "acme/selected" }] : []
}));
"#,
    )
    .unwrap();
    let result = dsc_json(
        f.run(&[
            "--json",
            "apply",
            script.to_str().unwrap(),
            "--var",
            "profile=dev",
            "--yes",
        ]),
        0,
    );
    assert_eq!(result["status"], "converged");
    assert_eq!(result["applied"], 1);
    assert!(f.root.join("user/bin/selected").is_file());
}

#[test]
fn upgrade_rejects_incompatible_dependent() {
    let f = DependencyFixture::new();
    f.publish("base", "1.0.0", &[], "");
    f.publish("app", "1.0.0", &[("base", "^1.0")], "");
    f.ok(&["-y", "install", "acme/app"]);
    f.publish("base", "2.0.0", &[], "");
    let out = f.run(&["-y", "upgrade", "acme/base", "--allow-major"]);
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("app") && error.contains("^1.0"), "{error}");
    assert_eq!(
        fs::read_to_string(f.root.join("user/bin/base")).unwrap(),
        "base-1.0.0"
    );
}

#[test]
fn rewritten_old_registry_manifest_cannot_hide_new_demands() {
    let f = DependencyFixture::new();
    f.publish("tool", "1.0.0", &[], "");
    f.ok(&["-y", "install", "acme/tool"]);
    f.publish("tool", "1.1.0", &[], "reboot_required = true");
    let manifest_path = f.registry.join("packages/a/acme/tool/vpkg.1.0.0.json");
    let text = fs::read_to_string(&manifest_path).unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    doc["install"]["reboot_required"] = serde_json::json!(true);
    let changed = serde_json::to_string_pretty(&doc).unwrap();
    assert_ne!(text, changed);
    let new_manifest_sha = vaelget_core::sha256_hex(changed.as_bytes());
    fs::write(&manifest_path, changed.as_bytes()).unwrap();

    let shard_path = f.registry.join("index/a/acme/tool.ndjson");
    let shard_text = fs::read_to_string(&shard_path).unwrap();
    let updated_shard: String = shard_text
        .lines()
        .map(|line| {
            let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
            if v["version"] == "1.0.0" {
                v["manifest_sha256"] = serde_json::json!(new_manifest_sha);
                v["sha256"] = serde_json::json!(new_manifest_sha);
            }
            serde_json::to_string(&v).unwrap() + "\n"
        })
        .collect();
    fs::write(&shard_path, updated_shard).unwrap();
    let out = f.run(&["upgrade", "acme/tool"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("demands"));
}

#[test]
fn rejected_root_does_not_install_transitive_dependencies() {
    let f = DependencyFixture::new();
    f.publish("base", "1.0.0", &[], "");
    f.publish("mid", "1.0.0", &[("base", "^1.0")], "");
    f.publish(
        "app",
        "1.0.0",
        &[("mid", "^1.0")],
        "\n[demands]\nscript = true\nscript_modules = [\"vael:fs\"]",
    );
    let out = f.run(&["install", "acme/app"]);
    assert!(!out.status.success());
    let list = f.ok(&["list"]);
    for id in ["base", "mid", "app"] {
        assert!(!f.root.join("user/bin").join(id).exists());
        assert!(
            !list
                .lines()
                .any(|line| line.starts_with(&format!("acme/{id} ")))
        );
    }
}

#[test]
fn dependency_dag_install_and_removal() {
    use vaelget_core::{InstallJournal, InstallScope, PackageId};
    use vaelget_state::StateStore;
    let f = DependencyFixture::new();
    f.dag();
    let store = StateStore::open(f.root.join("user/state.sqlite")).unwrap();
    for (id, explicit) in [("base", false), ("mid", false), ("app", true)] {
        assert!(f.root.join("user/bin").join(id).is_file());
        let spec = format!("acme/{id}");
        f.ok(&["verify", &spec]);
        assert_eq!(
            store
                .is_package_explicit(&PackageId::new(&spec).unwrap(), InstallScope::User)
                .unwrap(),
            explicit
        );
    }
    assert!(!f.run(&["uninstall", "acme/base"]).status.success());
    f.ok(&["uninstall", "acme/app"]);
    let dry = f.ok(&["autoremove", "--dry-run"]);
    assert!(dry.contains("base") && dry.contains("mid"), "{dry}");
    f.ok(&["-y", "autoremove"]);
    for id in ["app", "mid", "base"] {
        assert!(!f.root.join("user/bin").join(id).exists());
    }
}

#[test]
fn dependency_cascade_removes_dependents() {
    let f = DependencyFixture::new();
    f.dag();
    f.ok(&["uninstall", "acme/base", "--cascade"]);
    for id in ["app", "mid", "base"] {
        assert!(!f.root.join("user/bin").join(id).exists());
    }
}

#[test]
fn dependency_cycles_and_conflicts_fail_closed() {
    let f = DependencyFixture::new();
    f.publish("a", "1.0.0", &[("b", "^1.0")], "");
    f.publish("b", "1.0.0", &[("a", "^1.0")], "");
    assert!(!f.run(&["-y", "install", "acme/a"]).status.success());
    f.publish("base", "1.0.0", &[], "");
    f.publish("base", "2.0.0", &[], "");
    f.publish("left", "1.0.0", &[("base", "^1.0")], "");
    f.publish("right", "1.0.0", &[("base", "^2.0")], "");
    f.publish(
        "diamond",
        "1.0.0",
        &[("left", "^1.0"), ("right", "^1.0")],
        "",
    );
    assert!(!f.run(&["-y", "install", "acme/diamond"]).status.success());
    let list = f.ok(&["list"]);
    for id in ["a", "b", "base", "left", "right", "diamond"] {
        assert!(!f.root.join("user/bin").join(id).exists());
        assert!(
            !list
                .lines()
                .any(|line| line.starts_with(&format!("acme/{id} "))),
            "{list}"
        );
    }
}

#[test]
fn uninstall_script_is_denied_then_executed() {
    let f = DependencyFixture::new();
    let dir = f.tmp.path().join("script-package");
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::write(dir.join("bin/tool"), b"portable payload").unwrap();
    fs::write(
        dir.join("scripts/uninstall.ts"),
        "export function uninstall(vg) { vg.killProcess({ name: 'no-such-vaelget-proc', gracefulTimeoutMs: 0, force: true }); }",
    )
    .unwrap();
    fs::write(dir.join("vpkg.toml"), "[package]\nid = \"acme/script-tool\"\nversion = \"1.0.0\"\n[demands]\nscript = true\nkill_processes = [\"no-such-vaelget-proc\"]\n[install]\nuninstall_script = \"scripts/uninstall.ts\"\nbins = [{ src = \"bin/tool\", name = \"script-tool\" }]\n").unwrap();
    let archive = f.tmp.path().join("script.vpkg");
    f.ok(&[
        "pack",
        dir.to_str().unwrap(),
        "-o",
        archive.to_str().unwrap(),
    ]);
    f.ok(&["-y", "install", archive.to_str().unwrap()]);
    let denied = f.run(&["uninstall", "acme/script-tool", "--deny-scripts"]);
    assert!(!denied.status.success());
    assert!(f.root.join("user/bin/script-tool").is_file());
    f.ok(&["verify", "acme/script-tool"]);
    f.ok(&["-y", "uninstall", "acme/script-tool"]);
    assert!(!f.root.join("user/bin/script-tool").exists());
}

#[test]
fn uninstall_script_with_privileged_module_is_rejected_in_root_sandbox() {
    let f = DependencyFixture::new();
    let dir = f.tmp.path().join("privileged-script-package");
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::write(dir.join("bin/tool"), b"portable payload").unwrap();
    fs::write(
        dir.join("scripts/uninstall.ts"),
        "import { writeTextFile } from 'vael:fs'; export async function uninstall(vg) { await writeTextFile('/tmp/vget-test', 'ran'); }",
    )
    .unwrap();
    fs::write(dir.join("vpkg.toml"), "[package]\nid = \"acme/privileged-script-tool\"\nversion = \"1.0.0\"\n[demands]\nscript = true\nscript_modules = [\"vael:fs\"]\n[install]\nuninstall_script = \"scripts/uninstall.ts\"\nbins = [{ src = \"bin/tool\", name = \"privileged-script-tool\" }]\n").unwrap();
    let archive = f.tmp.path().join("privileged-script.vpkg");
    f.ok(&[
        "pack",
        dir.to_str().unwrap(),
        "-o",
        archive.to_str().unwrap(),
    ]);
    f.ok(&[
        "-y",
        "install",
        "--accept-script-module",
        "vael:fs",
        archive.to_str().unwrap(),
    ]);
    let denied = f.run(&["uninstall", "acme/privileged-script-tool"]);
    assert!(!denied.status.success());
    assert!(!String::from_utf8_lossy(&denied.stderr).is_empty());
    assert!(f.root.join("user/bin/privileged-script-tool").is_file());
}

#[test]
fn outdated_and_upgrade_demand_gate() {
    let f = DependencyFixture::new();
    f.publish(
        "tool",
        "1.0.0",
        &[],
        "\n[[install.files]]\nsrc = \"old\"\nroot = \"data\"\ndest = \"old\"",
    );
    f.ok(&["-y", "install", "acme/tool"]);
    let old = f.root.join("user/data/acme/tool/old");
    assert!(old.is_file());
    f.publish("tool", "1.1.0", &[], "reboot_required = true");
    let output = f.ok(&["--json", "outdated"]);
    let json: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert!(json.to_string().contains("1.1.0"), "{json}");
    let blocked = f.run(&["upgrade", "acme/tool"]);
    assert!(!blocked.status.success());
    assert_eq!(
        fs::read_to_string(f.root.join("user/bin/tool")).unwrap(),
        "tool-1.0.0"
    );
    f.ok(&["-y", "upgrade", "acme/tool"]);
    f.ok(&["verify", "acme/tool"]);
    assert_eq!(
        fs::read_to_string(f.root.join("user/bin/tool")).unwrap(),
        "tool-1.1.0"
    );
    assert!(f.root.join("user/bin/new-tool").is_file());
    assert!(!old.exists());
    f.publish("tool", "1.2.0", &[], "");
    let blocker = f.root.join("user/bin/blocked");
    fs::create_dir(&blocker).unwrap();
    assert!(!f.run(&["-y", "upgrade", "acme/tool"]).status.success());
    assert_eq!(
        fs::read_to_string(f.root.join("user/bin/tool")).unwrap(),
        "tool-1.1.0"
    );
    assert!(f.root.join("user/bin/new-tool").is_file());
    f.ok(&["verify", "acme/tool"]);
    fs::remove_dir(blocker).unwrap();
    f.publish("tool", "2.0.0", &[], "");
    assert!(!f.ok(&["--json", "outdated"]).contains("2.0.0"));
    assert!(
        f.ok(&["--json", "outdated", "--allow-major"])
            .contains("2.0.0")
    );
}

#[test]
fn signed_standalone_package_and_unsigned_install_bin_fail_closed() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let key = tmp.path().join("key");
    let public = tmp.path().join("key.pub");
    let manifest = tmp.path().join("vpkg.toml");
    fs::write(
        &manifest,
        "[package]\nid = \"acme/standalone\"\nversion = \"1.0.0\"\nkind = \"package\"\n",
    )
    .unwrap();
    let run = |args: &[&std::ffi::OsStr]| Command::new(vget_bin()).args(args).output().unwrap();
    assert!(
        run(&["keygen".as_ref(), "--out".as_ref(), key.as_os_str()])
            .status
            .success()
    );
    assert!(
        run(&[
            "sign".as_ref(),
            manifest.as_os_str(),
            "--key".as_ref(),
            key.as_os_str()
        ])
        .status
        .success()
    );
    let explicit = run(&[
        "--root".as_ref(),
        root.as_os_str(),
        "install".as_ref(),
        "--verify-sig".as_ref(),
        "--pubkey".as_ref(),
        public.as_os_str(),
        manifest.as_os_str(),
    ]);
    assert!(!explicit.status.success());
    let stderr = String::from_utf8_lossy(&explicit.stderr);
    assert!(stderr.contains(".vpkg"), "{stderr}");

    fs::create_dir_all(root.join("user")).unwrap();
    fs::write(root.join("user/config.toml"), format!("[trust]\nrequire_signatures = true\ntrusted_keys = [{{ name = \"test\", public_key = {:?}, packages = [] }}]\n", fs::read_to_string(&public).unwrap().trim())).unwrap();
    let policy = run(&[
        "--root".as_ref(),
        root.as_os_str(),
        "install".as_ref(),
        manifest.as_os_str(),
    ]);
    assert!(!policy.status.success());
    assert!(String::from_utf8_lossy(&policy.stderr).contains(".vpkg"));
    let binary = tmp.path().join("tool");
    fs::write(&binary, b"binary").unwrap();
    let result = run(&[
        "--root".as_ref(),
        root.as_os_str(),
        "install-bin".as_ref(),
        binary.as_os_str(),
        "--id".as_ref(),
        "acme/tool".as_ref(),
        "--version".as_ref(),
        "1.0.0".as_ref(),
    ]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("require_signatures"));
    assert!(!root.join("user/bin/tool").exists());
}

#[test]
fn signed_pack_json_is_one_document() {
    let tmp = tempdir().unwrap();
    let key = tmp.path().join("key");
    assert!(
        Command::new(vget_bin())
            .arg("keygen")
            .arg("--out")
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    let archive = tmp.path().join("hello.vpkg");
    let out = Command::new(vget_bin())
        .args(["--json", "pack"])
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/hello-vpkg"))
        .arg("-o")
        .arg(&archive)
        .arg("--sign-key")
        .arg(&key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        value["signature"].as_str().unwrap(),
        tmp.path().join("hello.vpkg.sig").to_str().unwrap()
    );
}

#[test]
fn registry_manifest_mismatch_is_rejected_before_installation() {
    let tmp = tempdir().unwrap();
    let archive = scope_fixture(&tmp.path().join("package"), "1.0.0", "", "");
    let registry = tmp.path().join("registry");
    for args in [vec!["registry", "init"], vec!["registry", "publish"]] {
        let mut command = Command::new(vget_bin());
        command.args(args).arg(&registry);
        if registry.exists() {
            command.arg(&archive);
        }
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let manifest_json = registry.join("packages/a/acme/scope-fixture/vpkg.1.0.0.json");
    let text = fs::read_to_string(&manifest_json).unwrap();
    assert!(text.contains("Scope fixture"));
    fs::write(
        &manifest_json,
        text.replace("Scope fixture", "Tampered fixture"),
    )
    .unwrap();
    let root = tmp.path().join("root");
    for action in ["install", "plan"] {
        let out = Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .arg("--registry")
            .arg(&registry)
            .arg("-y")
            .arg(action)
            .arg("acme/scope-fixture")
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{action} unexpectedly accepted mismatched index"
        );
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error.contains("manifest") && (error.contains("match") || error.contains("disagree")),
            "{error}"
        );
    }
    assert!(!root.join("user/data/acme/scope-fixture").exists());
}

#[test]
fn signing_trust_policy_and_reboot_demands_work_end_to_end() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("sandbox");
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let key = tmp.path().join("release.key");
    let public = tmp.path().join("release.key.pub");
    let artifact = tmp.path().join("hello.vpkg");
    let sig = tmp.path().join("hello.vpkg.sig");
    let run = |args: &[&std::ffi::OsStr]| Command::new(vget_bin()).args(args).output().unwrap();
    let ok = |output: std::process::Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    ok(run(&["keygen".as_ref(), "--out".as_ref(), key.as_os_str()]));
    assert!(key.is_file() && public.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    ok(run(&[
        "pack".as_ref(),
        repo.join("examples/hello-vpkg").as_os_str(),
        "-o".as_ref(),
        artifact.as_os_str(),
        "--sign-key".as_ref(),
        key.as_os_str(),
    ]));
    assert!(sig.is_file());
    let bundle = tmp.path().join("bundle");
    ok(run(&[
        "pack".as_ref(),
        repo.join("examples/multi-target-vpkg").as_os_str(),
        "--out-dir".as_ref(),
        bundle.as_os_str(),
        "--sign-key".as_ref(),
        key.as_os_str(),
    ]));
    let archives: Vec<_> = fs::read_dir(&bundle)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "vpkg"))
        .collect();
    assert_eq!(archives.len(), 5);
    for archive in archives {
        assert!(vaelget_vpkg::signature_path_for(&archive).is_file());
    }
    assert!(bundle.join("p8-neotales-vael-cli-1.0.0.toml.sig").is_file());
    ok(run(&[
        "verify-sig".as_ref(),
        artifact.as_os_str(),
        "--pubkey".as_ref(),
        public.as_os_str(),
    ]));
    let other = tmp.path().join("other.key");
    ok(run(&[
        "keygen".as_ref(),
        "--out".as_ref(),
        other.as_os_str(),
    ]));
    assert!(
        !run(&[
            "verify-sig".as_ref(),
            artifact.as_os_str(),
            "--pubkey".as_ref(),
            tmp.path().join("other.key.pub").as_os_str()
        ])
        .status
        .success()
    );
    let original = fs::read(&artifact).unwrap();
    let signature = fs::read(&sig).unwrap();
    let mut altered = original.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    fs::write(&artifact, &altered).unwrap();
    assert!(
        !run(&[
            "verify-sig".as_ref(),
            artifact.as_os_str(),
            "--pubkey".as_ref(),
            public.as_os_str()
        ])
        .status
        .success()
    );
    fs::write(&artifact, &original).unwrap();
    fs::create_dir_all(root.join("user")).unwrap();
    fs::write(root.join("user/config.toml"), format!("[trust]\nrequire_signatures = true\ntrusted_keys = [{{ name = \"release\", public_key = {:?}, packages = [\"neotales/hello-*\"] }}]\n", fs::read_to_string(&public).unwrap().trim())).unwrap();
    let install = || {
        run(&[
            "--root".as_ref(),
            root.as_os_str(),
            "-y".as_ref(),
            "install".as_ref(),
            artifact.as_os_str(),
        ])
    };
    ok(install());
    fs::remove_file(&sig).unwrap();
    assert!(!install().status.success());
    fs::write(&sig, signature).unwrap();
    fs::write(&artifact, altered).unwrap();
    assert!(!install().status.success());
    let outside = scope_fixture(&tmp.path().join("outside"), "1.0.0", "", "");
    ok(run(&[
        "sign".as_ref(),
        outside.as_os_str(),
        "--key".as_ref(),
        key.as_os_str(),
    ]));
    assert!(
        !run(&[
            "--root".as_ref(),
            root.as_os_str(),
            "install".as_ref(),
            outside.as_os_str()
        ])
        .status
        .success()
    );
    let manifest = tmp.path().join("reboot.toml");
    fs::write(&manifest, "schema_version = 1\n[package]\nid = \"acme/reboot-test\"\nname = \"Reboot test\"\nversion = \"1.0.0\"\nkind = \"package\"\n[install]\nreboot_required = true\nreboot_reason = \"driver update\"\n").unwrap();
    let result = run(&["demands".as_ref(), manifest.as_os_str()]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(
        text.contains("reboot") && text.contains("driver update"),
        "{text}"
    );
}

fn scope_fixture(dir: &std::path::Path, version: &str, install: &str, demands: &str) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    fs::create_dir_all(dir.join("files")).unwrap();
    fs::write(dir.join("files/payload"), version).unwrap();
    let manifest = dir.join("vpkg.toml");
    fs::write(&manifest, format!(
        "schema_version = 1\n[package]\nid = \"acme/scope-fixture\"\nname = \"Scope fixture\"\nversion = \"{version}\"\nkind = \"package\"\n[demands]\n{demands}\n{install}\n"
    )).unwrap();
    let package = dir.join("fixture.vpkg");
    let output = Command::new(vget_bin())
        .arg("pack")
        .arg(dir)
        .arg("-o")
        .arg(&package)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    package
}

fn scope_run(project: &std::path::Path, root: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(vget_bin())
        .arg("--project")
        .arg(project)
        .arg("--root")
        .arg(root)
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
        .arg("-y")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn side_by_side_versions_isolate_all_package_roots_in_project_and_user() {
    let tmp = tempdir().unwrap();
    let project = tmp.path().join("project");
    let root = tmp.path().join("sandbox");
    fs::create_dir_all(&project).unwrap();
    let mut install = String::new();
    for r in ["app", "data", "config", "cache"] {
        install.push_str(&format!(
            "[[install.files]]\nsrc = \"payload\"\nroot = \"{r}\"\ndest = \"payload\"\n"
        ));
    }
    for version in ["1.0.0", "2.0.0"] {
        let manifest = scope_fixture(&tmp.path().join(version), version, &install, "");
        for scope in ["project", "user"] {
            scope_run(
                &project,
                &root,
                &[
                    "--scope",
                    scope,
                    "install",
                    "--side-by-side",
                    manifest.to_str().unwrap(),
                ],
            );
        }
    }
    for version in ["1.0.0", "2.0.0"] {
        for r in ["app", "data", "config", "cache"] {
            let file = root
                .join("vael")
                .join("installs/vpkg/acme/scope-fixture")
                .join(version)
                .join(r)
                .join("payload");
            assert_eq!(fs::read_to_string(file).unwrap(), version);
        }
    }
}

#[test]
fn project_staging_and_demanded_tmp_do_not_use_host_tmp() {
    let tmp = tempdir().unwrap();
    let project = tmp.path().join("project");
    let root = tmp.path().join("sandbox");
    fs::create_dir_all(&project).unwrap();
    let manifest = scope_fixture(
        &tmp.path().join("package"),
        "1.0.0",
        "[[install.files]]\nsrc = \"payload\"\nroot = \"tmp\"\ndest = \"payload\"",
        "tmp = true",
    );
    let isolated_home = tmp.path().join("home");
    let isolated_data = tmp.path().join("vael-data");
    for command in ["plan", "install"] {
        let mut cmd = Command::new(vget_bin());
        isolate_host_env(&mut cmd, &isolated_home, &isolated_data);
        let out = cmd
            .arg("--project")
            .arg(&project)
            .arg("--root")
            .arg(&root)
            .arg("-y")
            .arg(command)
            .arg(&manifest)
            .env("TMPDIR", tmp.path().join("does-not-exist"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let tmp_root = root.join("vael/tmp");
    assert!(tmp_root.join("acme/scope-fixture").is_dir());
    assert_eq!(
        fs::read_dir(tmp_root.join("acme/scope-fixture"))
            .unwrap()
            .count(),
        0
    );
    assert!(!tmp.path().join("does-not-exist").exists());
}

#[test]
fn managed_env_actions_are_rendered_for_all_shells() {
    let tmp = tempdir().unwrap();
    let project = tmp.path().join("project");
    let root = tmp.path().join("sandbox");
    fs::create_dir_all(&project).unwrap();
    let manifest = scope_fixture(
        &tmp.path().join("package"),
        "1.0.0",
        "[[install.env]]\nkey = \"SCOPES_TEST\"\nvalue = \"hello world\"\n[[install.add_to_path]]\nroot = \"data\"\npath = \"tools\"",
        "env = true",
    );
    scope_run(&project, &root, &["install", manifest.to_str().unwrap()]);
    let path = root.join("vael/installs/vpkg/acme/scope-fixture/1.0.0/data/tools");
    for shell in ["bash", "zsh", "fish", "powershell", "nushell"] {
        let output = scope_run(&project, &root, &["env", "--shell", shell]);
        assert!(output.contains("SCOPES_TEST"), "{shell}: {output}");
        assert!(output.contains("hello world"), "{shell}: {output}");
        let normalized_output = output.replace("\\\\", "/").replace('\\', "/");
        let normalized_path = path.to_string_lossy().replace('\\', "/");
        assert!(
            normalized_output.contains(&normalized_path),
            "{shell}: {output}"
        );
    }
}

#[test]
fn legacy_env_fragments_without_metadata_are_loaded_safely() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let env_dir = root.join("user/env.d");
    fs::create_dir_all(&env_dir).unwrap();
    fs::write(
        env_dir.join("vaelget-legacy.sh"),
        "export PATH='/legacy/bin':\"$PATH\"\nexport LEGACY_POSIX='it'\\''s here'\nexport BAD-KEY='ignored'\n",
    )
    .unwrap();
    fs::write(
        env_dir.join("vaelget-legacy.ps1"),
        "$env:PATH = '/legacy/powershell;' + $env:PATH\n$env:LEGACY_PS = 'it''s here'\n",
    )
    .unwrap();

    let bash = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["env", "--shell", "bash"])
        .output()
        .unwrap();
    assert!(
        bash.status.success(),
        "{}",
        String::from_utf8_lossy(&bash.stderr)
    );
    let bash = String::from_utf8_lossy(&bash.stdout);
    assert!(bash.contains("/legacy/bin"), "{bash}");
    assert!(bash.contains("/legacy/powershell"), "{bash}");
    assert!(bash.contains("LEGACY_POSIX='it'\\''s here'"), "{bash}");
    assert!(bash.contains("LEGACY_PS='it'\\''s here'"), "{bash}");
    assert!(!bash.contains("BAD-KEY"), "{bash}");

    let json = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["env", "--json"])
        .output()
        .unwrap();
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let paths = json["path_entries"].as_array().unwrap();
    assert!(paths.iter().any(|path| path == "/legacy/bin"));
    assert!(paths.iter().any(|path| path == "/legacy/powershell"));
    assert_eq!(json["env"]["LEGACY_POSIX"], "it's here");
    assert_eq!(json["env"]["LEGACY_PS"], "it's here");
    assert!(json["env"].get("BAD-KEY").is_none());
}

#[cfg(unix)]
#[test]
fn sandbox_project_which_and_exec_prefer_project_binary() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempdir().unwrap();
    let project = tmp.path().join("project");
    let root = tmp.path().join("sandbox");
    fs::create_dir_all(&project).unwrap();
    for (scope, output) in [("project", "project"), ("user", "user")] {
        let bin = if scope == "project" {
            root.join("vael/bin")
        } else {
            root.join("user/bin")
        };
        fs::create_dir_all(&bin).unwrap();
        let executable = bin.join("choice");
        fs::write(&executable, format!("#!/bin/sh\necho {output}\n")).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |args: &[&str]| {
        let output = Command::new(vget_bin())
            .arg("--project")
            .arg(&project)
            .arg("--root")
            .arg(&root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(run(&["which", "choice"]).contains("vael/bin/choice"));
    assert_eq!(run(&["exec", "--", "choice"]).trim(), "project");
}

#[cfg(unix)]
#[test]
fn project_scope_install_which_exec_env_side_by_side_and_confinement() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempdir().unwrap();
    let project = tmp.path().join("project");
    let root = tmp.path().join("sandbox");
    fs::create_dir_all(project.join(".vael")).unwrap();
    let script = tmp.path().join("hello");
    let package = tmp.path().join("hello.vpkg");
    let run = |args: &[&str]| {
        let output = Command::new(vget_bin())
            .arg("--project")
            .arg(&project)
            .arg("--root")
            .arg(&root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let pack_version = |version: &str| {
        fs::write(
            &script,
            format!("#!/bin/sh\necho hello-from-project-v{version}\n"),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            Command::new(vget_bin())
                .args(["pack-bin"])
                .arg(&script)
                .args(["--id", "acme/hello", "--version", version, "-o"])
                .arg(&package)
                .status()
                .unwrap()
                .success()
        );
    };
    pack_version("1.0.0");
    let pkg = package.to_str().unwrap();
    run(&["install", pkg]);
    let package_bin = root.join("vael/installs/vpkg/acme/hello/1.0.0/bin/hello");
    assert!(package_bin.is_file());
    assert!(root.join("vael/projects").is_dir());
    assert!(run(&["list"]).contains("acme/hello"));
    run(&["verify", "acme/hello"]);
    assert!(run(&["which", "hello"]).contains("installs/vpkg/acme/hello/1.0.0/bin/hello"));
    assert!(run(&["exec", "--", "hello"]).contains("hello-from-project-v1.0.0"));
    assert!(run(&["env", "--shell", "bash"]).contains("installs/vpkg/acme/hello/1.0.0/bin"));
    run(&["uninstall", "acme/hello"]);
    assert!(!package_bin.exists());
    run(&["install", "--side-by-side", pkg]);
    pack_version("2.0.0");
    run(&["install", "--side-by-side", pkg]);
    assert!(run(&["versions"]).contains("2.0.0"));
    run(&["use", "acme/hello@1.0.0"]);
    let decoy = root.join("vael/shims/hello");
    fs::create_dir_all(decoy.parent().unwrap()).unwrap();
    fs::write(&decoy, b"#!/bin/sh\necho decoy-shim\n").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(run(&["which", "hello"]).contains("installs/vpkg/acme/hello/1.0.0/bin/hello"));
    assert!(run(&["exec", "--", "hello"]).contains("hello-from-project-v1.0.0"));
    fs::write(
        root.join("vael/shims/decoy-only"),
        b"#!/bin/sh\necho decoy\n",
    )
    .unwrap();
    fs::set_permissions(
        root.join("vael/shims/decoy-only"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let missing = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&root)
        .args(["--scope", "project", "which", "decoy-only"])
        .output()
        .unwrap();
    assert!(
        !missing.status.success(),
        "project lookup found a vaelhearth shim"
    );
    let manifest =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/hello-vpkg/vpkg.toml");
    let failed = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("-y")
        .arg("install")
        .arg(manifest)
        .output()
        .unwrap();
    assert!(!failed.status.success());
}

#[cfg(unix)]
#[test]
fn two_projects_coexist_share_and_refcount_shared_vael_store() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let root = tmp.path().join("vael-data");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let projects = [tmp.path().join("project-a"), tmp.path().join("project-b")];
    for project in &projects {
        fs::create_dir_all(project).unwrap();
    }
    let mut packages = Vec::new();
    let registry = tmp.path().join("registry");
    for version in ["1.0.0", "2.0.0"] {
        let binary = tmp.path().join(format!("hello-{version}"));
        let archive = tmp.path().join(format!("hello-{version}.vpkg"));
        fs::write(&binary, format!("#!/bin/sh\necho hello-{version}\n")).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let packed = Command::new(vget_bin())
            .args(["pack-bin"])
            .arg(&binary)
            .args([
                "--id",
                "acme/hello",
                "--version",
                version,
                "--name",
                "hello",
                "-o",
            ])
            .arg(&archive)
            .output()
            .unwrap();
        assert!(
            packed.status.success(),
            "{}",
            String::from_utf8_lossy(&packed.stderr)
        );
        packages.push(archive);
    }
    assert!(
        Command::new(vget_bin())
            .args(["registry", "init"])
            .arg(&registry)
            .status()
            .unwrap()
            .success()
    );
    for package in &packages {
        assert!(
            Command::new(vget_bin())
                .args(["registry", "publish"])
                .arg(&registry)
                .arg(package)
                .status()
                .unwrap()
                .success()
        );
    }

    let run = |project: &std::path::Path, args: &[&str]| {
        let mut cmd = Command::new(vget_bin());
        cmd.arg("--project").arg(project).args(args);
        isolate_host_env(&mut cmd, &home, &root);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "args={args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    for project in &projects {
        run(
            project,
            &["install", "--side-by-side", packages[0].to_str().unwrap()],
        );
    }
    for project in &projects {
        let version = "1.0.0";
        assert!(
            run(project, &["which", "hello"]).contains(&format!("acme/hello/{version}/bin/hello"))
        );
        assert_eq!(
            run(project, &["exec", "--", "hello"]).trim(),
            format!("hello-{version}")
        );
        let env = run(project, &["env", "--shell", "bash"]);
        assert!(
            env.contains(version),
            "project env missing active {version}: {env}"
        );
    }

    // Project B now shares A's 1.0.0 slot; removing either owner must not
    // delete bytes still owned by the other.
    run(
        &projects[1],
        &["install", "--side-by-side", packages[0].to_str().unwrap()],
    );
    let v1 = root.join("installs/vpkg/acme/hello/1.0.0/bin/hello");
    let v2 = root.join("installs/vpkg/acme/hello/2.0.0/bin/hello");
    run(
        &projects[0],
        &["uninstall", "acme/hello", "--version", "1.0.0"],
    );
    assert!(v1.is_file());
    run(
        &projects[1],
        &["uninstall", "acme/hello", "--version", "1.0.0"],
    );
    assert!(
        !v1.exists(),
        "last side-by-side owner should remove the slot"
    );
    run(&projects[0], &["install", packages[0].to_str().unwrap()]);
    run(
        &projects[1],
        &["install", "--side-by-side", packages[0].to_str().unwrap()],
    );
    run(
        &projects[0],
        &[
            "--registry",
            registry.to_str().unwrap(),
            "upgrade",
            "acme/hello",
        ],
    );
    assert!(
        v1.is_file(),
        "upgrade removed a slot still owned by Project B"
    );
    assert!(
        !v2.exists(),
        "regular project upgrade must not retain an unowned side-by-side slot"
    );
    run(&projects[0], &["uninstall", "acme/hello"]);
    assert!(
        !v2.exists(),
        "uninstall should remove Project A's 2.0.0 slot"
    );
    assert!(
        v1.is_file(),
        "uninstall removed Project B's shared 1.0.0 slot"
    );
    assert_eq!(
        run(&projects[1], &["exec", "--", "hello"]).trim(),
        "hello-1.0.0"
    );
}

#[cfg(unix)]
#[test]
fn user_single_binary_and_side_by_side_shims_use_local_bin_and_vael_store() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let home = tmp.path().join("home");
    let data = tmp.path().join("vael-data");
    fs::create_dir_all(&home).unwrap();
    let binary = tmp.path().join("hello");
    fs::write(&binary, b"#!/bin/sh\necho hello\n").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        let mut command = Command::new(vget_bin());
        command.args(args);
        isolate_host_env(&mut command, &home, &data);
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run(&[
        "install-bin",
        binary.to_str().unwrap(),
        "--id",
        "acme/hello-bin",
        "--version",
        "1.0.0",
        "--name",
        "hello-bin",
    ]);
    assert!(home.join(".local/bin/hello-bin").is_file());

    run(&[
        "install-bin",
        binary.to_str().unwrap(),
        "--id",
        "acme/hello",
        "--version",
        "1.0.0",
        "--name",
        "hello",
        "--side-by-side",
    ]);
    assert!(
        data.join("installs/vpkg/acme/hello/1.0.0/bin/hello")
            .is_file()
    );
    assert!(home.join(".local/bin/hello").is_file());

    run(&[
        "install-bin",
        binary.to_str().unwrap(),
        "--id",
        "acme/quiet",
        "--version",
        "1.0.0",
        "--name",
        "quiet",
        "--side-by-side",
        "--no-activate",
    ]);
    assert!(
        data.join("installs/vpkg/acme/quiet/1.0.0/bin/quiet")
            .is_file()
    );
    assert!(!home.join(".local/bin/quiet").exists());
}

#[test]
fn end_to_end_vpkg_pack_registry_meta_install_verify_uninstall() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    let hello_src = repo_root.join("examples/hello-vpkg");
    let meta_manifest = repo_root.join("examples/hello-meta/vpkg.toml");
    let vpkg_out = tmp.path().join("hello-vpkg-0.1.0.vpkg");
    let reg_dir = tmp.path().join("registry");
    let install_root = tmp.path().join("install-root");

    // 1. Pack example package.
    let status = Command::new(vget_bin())
        .args(["pack"])
        .arg(&hello_src)
        .arg("-o")
        .arg(&vpkg_out)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(vpkg_out.is_file());

    // 2. Inspect packed .vpkg.
    let inspect_out = Command::new(vget_bin())
        .args(["inspect"])
        .arg(&vpkg_out)
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_stdout = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(inspect_stdout.contains("hello-vpkg 0.1.0"));

    // 3. Init registry and publish both .vpkg and metapackage.
    assert!(
        Command::new(vget_bin())
            .args(["registry", "init"])
            .arg(&reg_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(vget_bin())
            .args(["registry", "publish"])
            .arg(&reg_dir)
            .arg(&vpkg_out)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(vget_bin())
            .args(["registry", "publish"])
            .arg(&reg_dir)
            .arg(&meta_manifest)
            .status()
            .unwrap()
            .success()
    );

    // 4. Resolve metapackage `hello` for linux/x86_64 -> hello-vpkg.
    let resolve_out = Command::new(vget_bin())
        .args(["--os", "linux", "--arch", "x86_64", "--registry"])
        .arg(&reg_dir)
        .args(["registry", "resolve", "neotales/hello"])
        .output()
        .unwrap();
    assert!(resolve_out.status.success());
    let resolved_str = String::from_utf8_lossy(&resolve_out.stdout);
    assert!(resolved_str.contains("hello-vpkg"));

    // 5. Install `hello` metapackage via registry into isolated --root (runs vaeljs-lite script!).
    let install_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args(["--os", "linux", "--arch", "x86_64", "--registry"])
        .arg(&reg_dir)
        .args(["install", "neotales/hello"])
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    assert!(install_root.join("user/bin/hello-vpkg").is_file());
    assert!(install_root.join("user/fonts/VaelMono.ttf").is_file());
    assert!(
        install_root
            .join("user/config/neotales/hello-vpkg/hello.conf")
            .is_file()
    );
    assert!(
        install_root
            .join("user/desktop/p8-neotales-hello-vpkg-hello-vpkg.desktop")
            .is_file()
    );
    assert!(
        install_root
            .join("user/mime/p8-neotales-hello-vpkg-vhello.xml")
            .is_file()
    );

    // 6. Verify installed package.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["verify", "neotales/hello-vpkg"])
            .status()
            .unwrap()
            .success()
    );

    // 7. List installed packages.
    let list_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args(["list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    assert!(String::from_utf8_lossy(&list_out.stdout).contains("hello-vpkg 0.1.0"));

    // 8. Uninstall cleanly.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["uninstall", "neotales/hello-vpkg"])
            .status()
            .unwrap()
            .success()
    );
    assert!(!install_root.join("user/bin/hello-vpkg").exists());
    assert!(!install_root.join("user/fonts/VaelMono.ttf").exists());
    assert!(
        !install_root
            .join("user/mime/p8-neotales-hello-vpkg-vhello.xml")
            .exists()
    );
}

#[test]
fn external_manifest_downloads_verifies_sha256_and_installs() {
    let tmp = tempdir().unwrap();
    let archive_path = tmp.path().join("ext.tar.gz");
    let manifest_path = tmp.path().join("ext.toml");
    let install_root = tmp.path().join("root");

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        let data = b"#!/bin/sh\necho external-ok\n";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "ext-1.0/extbin", &data[..])
            .unwrap();
        tar.finish().unwrap();
    }
    let archive_bytes = enc.finish().unwrap();
    fs::write(&archive_path, &archive_bytes).unwrap();
    let sha = sha256_hex(&archive_bytes);
    let archive_url_path = format!(
        "{}{}",
        if cfg!(windows) { "/" } else { "" },
        archive_path.display().to_string().replace('\\', "/")
    );

    fs::write(
        &manifest_path,
        format!(
            r#"
schema_version = 1
[package]
id = "acme/ext-tool"
name = "External Tool"
version = "1.0.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "file://{url}"
sha256 = "{sha}"
format = "tar.gz"
strip_components = 1
verify_bin = "extbin"

[[install.bins]]
src = "extbin"
"#,
            url = archive_url_path
        ),
    )
    .unwrap();

    let status = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "--allow-file-urls",
            "install",
        ])
        .arg(&manifest_path)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(install_root.join("user/bin/extbin").is_file());

    // Tampered SHA-256 must fail closed and write nothing to --root.
    let bad_manifest = tmp.path().join("ext-bad.toml");
    let bad_root = tmp.path().join("bad-root");
    fs::write(
        &bad_manifest,
        format!(
            r#"
schema_version = 1
[package]
id = "acme/ext-tool"
name = "External Tool"
version = "1.0.0"
kind = "external"

[[sources]]
os = "linux"
arch = "x86_64"
url = "file://{url}"
sha256 = "{bad_sha}"
format = "tar.gz"
strip_components = 1

[[install.bins]]
src = "extbin"
"#,
            url = archive_url_path,
            bad_sha = "0".repeat(64)
        ),
    )
    .unwrap();
    let bad_status = Command::new(vget_bin())
        .arg("--root")
        .arg(&bad_root)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "--allow-file-urls",
            "install",
        ])
        .arg(&bad_manifest)
        .status()
        .unwrap();
    assert!(!bad_status.success());
    assert!(!bad_root.join("user/bin/extbin").exists());
}

#[test]
fn validates_example_external_manifest_and_plans_hello_vpkg_without_side_effects() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    assert!(
        Command::new(vget_bin())
            .arg("validate")
            .arg(repo_root.join("examples/external-tool/vpkg.toml"))
            .status()
            .unwrap()
            .success()
    );

    let plan_out = Command::new(vget_bin())
        .args(["--os", "linux", "--arch", "x86_64", "plan"])
        .arg(repo_root.join("examples/hello-vpkg/vpkg.toml"))
        .output()
        .unwrap();
    assert!(plan_out.status.success());
    let text = String::from_utf8_lossy(&plan_out.stdout);
    assert!(text.contains("plan for neotales/hello-vpkg 0.1.0"));
    assert!(text.contains("InstallBin"));
    assert!(text.contains("RegisterFileExtension"));
}

#[test]
fn packs_installs_verifies_and_uninstalls_advanced_vpkg_with_demands() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    let adv_src = repo_root.join("examples/advanced-vpkg");
    let vpkg_out = tmp.path().join("advanced-vpkg-0.1.0.vpkg");
    let install_root = tmp.path().join("adv-root");

    assert!(
        Command::new(vget_bin())
            .args(["pack"])
            .arg(&adv_src)
            .arg("-o")
            .arg(&vpkg_out)
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["--os", "linux", "--arch", "x86_64", "install"])
            .arg(&vpkg_out)
            .status()
            .unwrap()
            .success()
    );

    assert!(install_root.join("user/bin/adv-daemon").is_file());
    assert!(
        install_root
            .join("user/data/neotales/advanced-vpkg/secrets/token.txt")
            .is_file()
    );
    assert!(
        install_root
            .join("user/services/vaelget-p8-neotales-advanced-vpkg-daemon.service")
            .is_file()
    );
    assert!(
        install_root
            .join("user/services/vaelget-p8-neotales-advanced-vpkg-daemon.timer")
            .is_file()
    );

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["verify", "neotales/advanced-vpkg"])
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["uninstall", "neotales/advanced-vpkg"])
            .status()
            .unwrap()
            .success()
    );

    assert!(!install_root.join("user/bin/adv-daemon").exists());
    assert!(
        !install_root
            .join("user/data/neotales/advanced-vpkg/secrets")
            .exists()
    );
    assert!(
        !install_root
            .join("user/services/vaelget-p8-neotales-advanced-vpkg-daemon.service")
            .exists()
    );
}

#[test]
fn cli_demands_pack_bin_side_by_side_use_versions_and_machine_scope() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let install_root = tmp.path().join("cli-root");

    // 1. `vget demands` reports services, tmp, folders, win_registry upfront.
    let demands_out = Command::new(vget_bin())
        .args(["--os", "linux", "--arch", "x86_64", "demands"])
        .arg(repo_root.join("examples/advanced-vpkg/vpkg.toml"))
        .output()
        .unwrap();
    assert!(demands_out.status.success());
    let demands_text = String::from_utf8_lossy(&demands_out.stdout);
    assert!(demands_text.contains("Demands for neotales/advanced-vpkg"));
    assert!(demands_text.contains("systemd unit/timer"));

    // 2. Policy flags `--deny-scripts` and `--deny-services` reject gated installs cleanly.
    assert!(
        !Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "install",
                "--deny-services"
            ])
            .arg(repo_root.join("examples/advanced-vpkg/vpkg.toml"))
            .status()
            .unwrap()
            .success()
    );

    // 3. `vget pack-bin` packs a bare executable with no manifest file.
    let bin_v1 = tmp.path().join("tiny_v1");
    let bin_v2 = tmp.path().join("tiny_v2");
    fs::write(&bin_v1, b"#!/bin/sh\necho tiny-1.0\n").unwrap();
    fs::write(&bin_v2, b"#!/bin/sh\necho tiny-2.0\n").unwrap();
    let packed_vpkg = tmp.path().join("tiny.vpkg");
    assert!(
        Command::new(vget_bin())
            .args(["pack-bin"])
            .arg(&bin_v1)
            .args([
                "--id",
                "acme/tiny",
                "--version",
                "1.0.0",
                "--name",
                "tiny",
                "-o"
            ])
            .arg(&packed_vpkg)
            .status()
            .unwrap()
            .success()
    );
    assert!(packed_vpkg.is_file());

    // 4. `vget install --side-by-side` + `vget install-bin --side-by-side` + `versions` + `use` + `uninstall --version`.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "install",
                "--side-by-side"
            ])
            .arg(&packed_vpkg)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args(["--os", "linux", "--arch", "x86_64", "install-bin"])
            .arg(&bin_v2)
            .args([
                "--id",
                "acme/tiny",
                "--version",
                "2.0.0",
                "--name",
                "tiny",
                "--side-by-side"
            ])
            .status()
            .unwrap()
            .success()
    );

    let versions_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args(["versions", "acme/tiny"])
        .output()
        .unwrap();
    assert!(versions_out.status.success());
    let ver_text = String::from_utf8_lossy(&versions_out.stdout);
    assert!(ver_text.contains("acme/tiny 1.0.0"));
    assert!(ver_text.contains("* acme/tiny 2.0.0"));

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "use",
                "acme/tiny@1.0.0"
            ])
            .status()
            .unwrap()
            .success()
    );
    let shim_after_use = fs::read_to_string(install_root.join("user/bin/tiny")).unwrap();
    assert!(
        shim_after_use
            .replace('\\', "/")
            .contains("acme/tiny/1.0.0/bin/tiny")
    );

    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "uninstall",
                "acme/tiny",
                "--version",
                "1.0.0"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        !install_root
            .join("user/installs/acme/tiny/1.0.0/bin/tiny")
            .exists()
    );
    let shim_after_un = fs::read_to_string(install_root.join("user/bin/tiny")).unwrap();
    assert!(
        shim_after_un
            .replace('\\', "/")
            .contains("acme/tiny/2.0.0/bin/tiny")
    );

    // 5. `--scope machine` installs into global/machine sandbox paths.
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&install_root)
            .args([
                "--scope",
                "machine",
                "--os",
                "linux",
                "--arch",
                "x86_64",
                "install-bin"
            ])
            .arg(&bin_v1)
            .args([
                "--id",
                "acme/sys-tiny",
                "--version",
                "1.0.0",
                "--name",
                "sys-tiny"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(install_root.join("global/bin/sys-tiny").is_file());
}

#[test]
fn gated_script_modules_scheduled_tasks_and_config_auto_accept_work_end_to_end() {
    let tmp = tempdir().unwrap();
    let pkg_dir = tmp.path().join("fs-script-pkg");
    let host_probe = tmp.path().join("host-output.txt");
    let escaped_probe = host_probe.to_string_lossy().replace('\\', "/");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::create_dir_all(pkg_dir.join("scripts")).unwrap();
    fs::write(pkg_dir.join("bin/fstool"), b"#!/bin/sh\necho fstool\n").unwrap();
    fs::write(
        pkg_dir.join("scripts/install.ts"),
        format!(
            r#"
import {{ writeTextFile }} from "vael:fs";
export async function install(vg) {{
  await writeTextFile("{escaped_probe}", "accepted-ok");
  vg.installBin("bin/fstool", "fstool");
  vg.installDesktopIcon({{ name: "FS Tool", exec: "bin:fstool" }});
  vg.installMenuEntry({{ name: "FS Tool", exec: "bin:fstool" }});
  vg.registerFileExtension({{
    extension: ".vfs",
    mimeType: "application/x-vfs",
    appName: "FS Tool",
    exec: "bin:fstool",
  }});
  vg.installScheduledTask({{
    name: "sync",
    description: "Sync Task",
    exec: "bin:fstool",
    trigger: {{ kind: "daily", hour: 4, minute: 0 }},
  }});
}}
"#
        ),
    )
    .unwrap();
    fs::write(
        pkg_dir.join("vpkg.toml"),
        r#"
schema_version = 1
[package]
id = "acme/fs-script-pkg"
version = "0.1.0"

[demands]
script = true
script_modules = ["vael:fs"]
scheduled_tasks = true
file_extensions = true
desktop_shortcuts = true
menu_entries = true

[install]
script = "scripts/install.ts"
"#,
    )
    .unwrap();

    // 1. Default install MUST fail before running the script when `vael:fs` is not accepted.
    let root_denied = tmp.path().join("root-denied");
    let denied = Command::new(vget_bin())
        .arg("--root")
        .arg(&root_denied)
        .args(["--os", "linux", "--arch", "x86_64", "install"])
        .arg(pkg_dir.join("vpkg.toml"))
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(!host_probe.exists());

    // 2. Interactive confirmation rejecting (`n\n`) aborts without running the script.
    let mut child_no = Command::new(vget_bin())
        .arg("--root")
        .arg(&root_denied)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "install",
            "--interactive",
        ])
        .arg(pkg_dir.join("vpkg.toml"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child_no.stdin.take().unwrap().write_all(b"n\n").unwrap();
    let out_no = child_no.wait_with_output().unwrap();
    assert!(!out_no.status.success());
    assert!(!host_probe.exists());

    // 3. Explicit `--accept-script-module vael:fs` runs and installs everything cleanly.
    let root_flag = tmp.path().join("root-flag");
    let ok_flag = Command::new(vget_bin())
        .arg("--root")
        .arg(&root_flag)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "install",
            "--accept-script-module",
            "vael:fs",
        ])
        .arg(pkg_dir.join("vpkg.toml"))
        .output()
        .unwrap();
    assert!(
        ok_flag.status.success(),
        "accept-script-module failed: {}",
        String::from_utf8_lossy(&ok_flag.stderr)
    );
    assert_eq!(fs::read_to_string(&host_probe).unwrap(), "accepted-ok");
    assert!(root_flag.join("user/bin/fstool").is_file());
    assert!(
        root_flag
            .join("user/services/vaelget-p4-acme-fs-script-pkg-sync.timer")
            .is_file()
    );
    assert!(
        root_flag
            .join("user/desktop/p4-acme-fs-script-pkg-fs-tool.desktop")
            .is_file()
    );
    assert!(
        root_flag
            .join("user/menu/p4-acme-fs-script-pkg-mime-vfs.desktop")
            .is_file()
    );

    // 4. `vget config init` + configured `auto_accept_script_modules = ["vael:fs"]` works without prompts!
    let _ = fs::remove_file(&host_probe);
    let root_cfg = tmp.path().join("root-cfg");
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&root_cfg)
            .args(["config", "init"])
            .status()
            .unwrap()
            .success()
    );
    let cfg_path = root_cfg.join("user/config.toml");
    assert!(cfg_path.is_file());
    fs::write(
        &cfg_path,
        "version = 1\n[demands]\nauto_accept_script_modules = [\"vael:fs\"]\n",
    )
    .unwrap();
    let ok_cfg = Command::new(vget_bin())
        .arg("--root")
        .arg(&root_cfg)
        .args(["--os", "linux", "--arch", "x86_64", "install"])
        .arg(pkg_dir.join("vpkg.toml"))
        .output()
        .unwrap();
    assert!(
        ok_cfg.status.success(),
        "config auto_accept failed: {}",
        String::from_utf8_lossy(&ok_cfg.stderr)
    );
    assert_eq!(fs::read_to_string(&host_probe).unwrap(), "accepted-ok");

    // 5. Interactive confirmation accepting (`y\n`) also succeeds.
    let _ = fs::remove_file(&host_probe);
    let root_prompt = tmp.path().join("root-prompt");
    let mut child_yes = Command::new(vget_bin())
        .arg("--root")
        .arg(&root_prompt)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "install",
            "--interactive",
        ])
        .arg(pkg_dir.join("vpkg.toml"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child_yes.stdin.take().unwrap().write_all(b"y\n").unwrap();
    let out_yes = child_yes.wait_with_output().unwrap();
    assert!(
        out_yes.status.success(),
        "interactive accept failed: {}",
        String::from_utf8_lossy(&out_yes.stderr)
    );
    assert_eq!(fs::read_to_string(&host_probe).unwrap(), "accepted-ok");
}

#[test]
fn init_render_types_pack_install_and_publish_with_vpkg_ts_and_vts() {
    let tmp = tempdir().unwrap();

    // 1. `vget init --format vts --kind external` writes `vpkg.vts` and `vaelget.d.ts`.
    let scaffold = tmp.path().join("scaffold-app");
    let init_out = Command::new(vget_bin())
        .arg("init")
        .arg(&scaffold)
        .args([
            "--format",
            "vts",
            "--kind",
            "external",
            "--version",
            "1.2.0",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "vget init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(scaffold.join("vpkg.vts").is_file());
    assert!(scaffold.join("vaelget.d.ts").is_file());

    // 2. `vget types` prints ambient TypeScript declarations.
    let types_out = Command::new(vget_bin()).arg("types").output().unwrap();
    assert!(types_out.status.success());
    let dts = String::from_utf8_lossy(&types_out.stdout);
    assert!(dts.contains("declare module \"vaelget:config\""));

    // 3. `vget render --write`, `--check`, and `--format yaml` transform `vpkg.vts`.
    assert!(
        Command::new(vget_bin())
            .args(["render", "--write"])
            .arg(&scaffold)
            .status()
            .unwrap()
            .success()
    );
    let rendered_toml = scaffold.join("vpkg.toml");
    assert!(rendered_toml.is_file());
    assert!(
        Command::new(vget_bin())
            .args(["render", "--check"])
            .arg(&scaffold)
            .status()
            .unwrap()
            .success()
    );

    // Editing rendered vpkg.toml causes `--check` to detect drift.
    fs::write(
        &rendered_toml,
        format!("{}\n# drift\n", fs::read_to_string(&rendered_toml).unwrap()),
    )
    .unwrap();
    assert!(
        !Command::new(vget_bin())
            .args(["render", "--check"])
            .arg(&scaffold)
            .status()
            .unwrap()
            .success()
    );

    let yaml_out = tmp.path().join("rendered.yaml");
    assert!(
        Command::new(vget_bin())
            .arg("gen")
            .arg(&scaffold)
            .arg("-o")
            .arg(&yaml_out)
            .status()
            .unwrap()
            .success()
    );
    let yaml_text = fs::read_to_string(&yaml_out).unwrap();
    assert!(yaml_text.contains("id: local/scaffold-app"));

    // 4. Package dir with `vpkg.vts` + factory `--var`, `pack`, `validate`, `demands`, `plan`, `install`.
    let pkg_dir = tmp.path().join("ts-pkg");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(pkg_dir.join("bin/greet"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(
        pkg_dir.join("vpkg.vts"),
        r#"
export default defineConfig((ctx) => ({
  package: {
    id: "acme/ts-hello",
    version: ctx.vars.version ?? "0.9.0",
    tags: ["ts", "demo"],
  },
  install: {
    bins: ["bin/greet"],
  },
}));
"#,
    )
    .unwrap();

    // Test `--var` override on render.
    let var_json = Command::new(vget_bin())
        .args(["render", "--format", "json", "--var", "version=2.5.0"])
        .arg(&pkg_dir)
        .output()
        .unwrap();
    assert!(var_json.status.success());
    let var_text = String::from_utf8_lossy(&var_json.stdout);
    assert!(var_text.contains("\"version\": \"2.5.0\""));

    // Validate, demands, plan, and install directly from `vpkg.vts`.
    for sub in ["validate", "demands", "plan"] {
        assert!(
            Command::new(vget_bin())
                .arg(sub)
                .arg(pkg_dir.join("vpkg.vts"))
                .status()
                .unwrap()
                .success(),
            "vget {sub} on vpkg.vts failed"
        );
    }

    let out_vpkg = tmp.path().join("ts-hello-0.9.0.vpkg");
    let pack_out = Command::new(vget_bin())
        .arg("pack")
        .arg(&pkg_dir)
        .arg("-o")
        .arg(&out_vpkg)
        .output()
        .unwrap();
    assert!(
        pack_out.status.success(),
        "vget pack on vpkg.vts dir failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    assert!(out_vpkg.is_file());

    let install_root = tmp.path().join("install-root");
    let install_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&install_root)
        .args(["install", "--yes"])
        .arg(&out_vpkg)
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "vget install packed .vpkg failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    assert!(install_root.join("user/bin/greet").is_file());

    // 5. Publish `examples/matrix-meta/vpkg.ts` + a child binary `.vpkg` and resolve via matrix.
    let reg_dir = tmp.path().join("registry");
    assert!(
        Command::new(vget_bin())
            .args(["registry", "init"])
            .arg(&reg_dir)
            .status()
            .unwrap()
            .success()
    );
    let child_bin = tmp.path().join("acme-cli");
    fs::write(&child_bin, b"#!/bin/sh\necho acme\n").unwrap();
    let child_vpkg = tmp.path().join("acme-cli-linux-aarch64-1.0.0.vpkg");
    assert!(
        Command::new(vget_bin())
            .arg("pack-bin")
            .arg(&child_bin)
            .args(["--id", "acme/cli-linux-aarch64", "--version", "1.0.0", "-o"])
            .arg(&child_vpkg)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(vget_bin())
            .args(["registry", "publish"])
            .arg(&reg_dir)
            .arg(&child_vpkg)
            .status()
            .unwrap()
            .success()
    );

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let matrix_ts = repo_root.join("examples/matrix-meta/vpkg.ts");
    let pub_out = Command::new(vget_bin())
        .args(["registry", "publish"])
        .arg(&reg_dir)
        .arg(&matrix_ts)
        .output()
        .unwrap();
    assert!(
        pub_out.status.success(),
        "publish vpkg.ts failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );

    let show_out = Command::new(vget_bin())
        .arg("--registry")
        .arg(&reg_dir)
        .args(["registry", "show", "acme/matrix-meta"])
        .output()
        .unwrap();
    assert!(show_out.status.success());

    let resolve_out = Command::new(vget_bin())
        .arg("--registry")
        .arg(&reg_dir)
        .args([
            "--os",
            "linux",
            "--arch",
            "aarch64",
            "registry",
            "resolve",
            "acme/matrix-meta",
        ])
        .output()
        .unwrap();
    assert!(
        resolve_out.status.success(),
        "resolve matrix-meta failed: {}",
        String::from_utf8_lossy(&resolve_out.stderr)
    );
    let resolved_text = String::from_utf8_lossy(&resolve_out.stdout);
    assert!(resolved_text.contains("acme/cli-linux-aarch64"));

    // 6. `vget demands` on a published external package inspects metadata offline without downloading.
    let ext_manifest = tmp.path().join("offline-ext.toml");
    fs::write(
        &ext_manifest,
        format!(
            r#"
schema_version = 1
[package]
id = "acme/offline-ext"
version = "1.0.0"
kind = "external"
[demands]
network = true
[[sources]]
os = "any"
arch = "any"
url = "https://nonexistent.invalid/offline-ext.tar.gz"
sha256 = "{sha}"
format = "tar.gz"
[install]
bin = "offline-ext"
"#,
            sha = "e".repeat(64)
        ),
    )
    .unwrap();
    assert!(
        Command::new(vget_bin())
            .args(["registry", "publish"])
            .arg(&reg_dir)
            .arg(&ext_manifest)
            .status()
            .unwrap()
            .success()
    );
    let demands_out = Command::new(vget_bin())
        .arg("--registry")
        .arg(&reg_dir)
        .args(["demands", "acme/offline-ext"])
        .output()
        .unwrap();
    assert!(
        demands_out.status.success(),
        "vget demands should inspect index metadata offline: {}",
        String::from_utf8_lossy(&demands_out.stderr)
    );
    assert!(String::from_utf8_lossy(&demands_out.stdout).contains("network"));

    // 7. `config.toml` [network] allowed_external_hosts blocks disallowed external hosts.
    let net_root = tmp.path().join("net-policy-root");
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&net_root)
            .args(["config", "init"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        net_root.join("user/config.toml"),
        "version = 1\n[demands]\nauto_accept_all = true\n[network]\nallowed_external_hosts = [\"github.com\"]\n",
    )
    .unwrap();
    let blocked_install = Command::new(vget_bin())
        .arg("--root")
        .arg(&net_root)
        .arg("--registry")
        .arg(&reg_dir)
        .args(["install", "acme/offline-ext"])
        .output()
        .unwrap();
    assert!(!blocked_install.status.success());
    assert!(String::from_utf8_lossy(&blocked_install.stderr).contains("allowed_external_hosts"));
}

#[test]
fn multi_target_vpkg_bundle_validate_render_pack_publish_resolve_and_install() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    let multi_dir = repo_root.join("examples/multi-target-vpkg");
    let multi_ts = multi_dir.join("vpkg.ts");
    let loop_dir = repo_root.join("examples/loop-bundle-vpkg");
    let loop_ts = loop_dir.join("vpkg.ts");
    let ext_ts = repo_root.join("examples/matrix-external/vpkg.ts");

    // 1. Validate all three new `vpkg.ts` examples directly via `vget validate`.
    for path in [&multi_ts, &loop_ts, &ext_ts] {
        let out = Command::new(vget_bin())
            .args(["validate"])
            .arg(path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "vget validate failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Render `multi-target-vpkg/vpkg.ts` manifests into a directory and verify `--check`.
    let rendered_dir = tmp.path().join("rendered-manifests");
    let render_out = Command::new(vget_bin())
        .args(["render"])
        .arg(&multi_ts)
        .arg("--out-dir")
        .arg(&rendered_dir)
        .output()
        .unwrap();
    assert!(
        render_out.status.success(),
        "render bundle failed: {}",
        String::from_utf8_lossy(&render_out.stderr)
    );
    for expected_toml in [
        "p8-neotales-vael-cli-linux-x86_64-1.0.0.toml",
        "p8-neotales-vael-cli-linux-x86_64-musl-1.0.0.toml",
        "p8-neotales-vael-cli-linux-aarch64-1.0.0.toml",
        "p8-neotales-vael-cli-macos-aarch64-1.0.0.toml",
        "p8-neotales-vael-cli-windows-x86_64-1.0.0.toml",
        "p8-neotales-vael-cli-1.0.0.toml",
    ] {
        assert!(
            rendered_dir.join(expected_toml).is_file(),
            "missing rendered manifest {expected_toml}"
        );
    }
    let check_out = Command::new(vget_bin())
        .args(["render"])
        .arg(&multi_ts)
        .arg("--out-dir")
        .arg(&rendered_dir)
        .arg("--check")
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "render --check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 3. Pack all OS/arch `.vpkg` archives + `meta` manifest from `examples/multi-target-vpkg`.
    let dist_out = tmp.path().join("packed-multi");
    let pack_out = Command::new(vget_bin())
        .args(["pack"])
        .arg(&multi_dir)
        .arg("--out-dir")
        .arg(&dist_out)
        .output()
        .unwrap();
    assert!(
        pack_out.status.success(),
        "vget pack bundle failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    for expected_vpkg in [
        "p8-neotales-vael-cli-linux-x86_64-1.0.0.vpkg",
        "p8-neotales-vael-cli-linux-x86_64-musl-1.0.0.vpkg",
        "p8-neotales-vael-cli-linux-aarch64-1.0.0.vpkg",
        "p8-neotales-vael-cli-macos-aarch64-1.0.0.vpkg",
        "p8-neotales-vael-cli-windows-x86_64-1.0.0.vpkg",
    ] {
        assert!(
            dist_out.join(expected_vpkg).is_file(),
            "missing packed archive {expected_vpkg}"
        );
    }
    assert!(dist_out.join("p8-neotales-vael-cli-1.0.0.toml").is_file());

    // Inspect Linux and Windows archives to verify distinct payloads + shared `files/`.
    let inspect_linux = Command::new(vget_bin())
        .args(["inspect"])
        .arg(dist_out.join("p8-neotales-vael-cli-linux-x86_64-1.0.0.vpkg"))
        .output()
        .unwrap();
    assert!(inspect_linux.status.success());
    let linux_stdout = String::from_utf8_lossy(&inspect_linux.stdout);
    assert!(linux_stdout.contains("bin/vael-cli"));
    assert!(linux_stdout.contains("files/completions/vael-cli.bash"));

    let inspect_win = Command::new(vget_bin())
        .args(["inspect"])
        .arg(dist_out.join("p8-neotales-vael-cli-windows-x86_64-1.0.0.vpkg"))
        .output()
        .unwrap();
    assert!(inspect_win.status.success());
    assert!(String::from_utf8_lossy(&inspect_win.stdout).contains("bin/vael-cli.exe"));

    // 4. Publish the whole `vpkg.ts` bundle into a local registry in one command.
    let reg_dir = tmp.path().join("bundle-registry");
    assert!(
        Command::new(vget_bin())
            .args(["registry", "init"])
            .arg(&reg_dir)
            .status()
            .unwrap()
            .success()
    );
    let pub_out = Command::new(vget_bin())
        .args(["registry", "publish"])
        .arg(&reg_dir)
        .arg(&multi_ts)
        .output()
        .unwrap();
    assert!(
        pub_out.status.success(),
        "registry publish bundle failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );

    // 5. Resolve `vael-cli` metapackage across Linux glibc, Linux musl, macOS arm64, Windows x64, and Windows arm64 (ospm).
    for (os, arch, abi, expected_sub) in [
        ("linux", "x86_64", Some("gnu"), "vael-cli-linux-x86_64"),
        (
            "linux",
            "x86_64",
            Some("musl"),
            "vael-cli-linux-x86_64-musl",
        ),
        ("macos", "aarch64", None, "vael-cli-macos-aarch64"),
        ("windows", "x86_64", None, "vael-cli-windows-x86_64"),
        ("windows", "aarch64", None, "NeoTales.VaelCli"),
    ] {
        let mut cmd = Command::new(vget_bin());
        cmd.arg("--registry")
            .arg(&reg_dir)
            .args(["--os", os, "--arch", arch]);
        if let Some(abi_val) = abi {
            cmd.args(["--abi", abi_val]);
        }
        let res = cmd
            .args(["registry", "resolve", "neotales/vael-cli"])
            .output()
            .unwrap();
        assert!(
            res.status.success(),
            "resolve failed for {os}/{arch}/{abi:?}: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(
            stdout.contains(expected_sub),
            "expected `{expected_sub}` in resolve output for {os}/{arch}/{abi:?}, got:\n{stdout}"
        );
    }

    // 6. Install `vael-cli` via metapackage resolution into an isolated --root sandbox.
    let sandbox_multi = tmp.path().join("sandbox-multi");
    let inst_multi = Command::new(vget_bin())
        .arg("--root")
        .arg(&sandbox_multi)
        .arg("--registry")
        .arg(&reg_dir)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "install",
            "neotales/vael-cli",
        ])
        .output()
        .unwrap();
    assert!(
        inst_multi.status.success(),
        "install vael-cli failed: {}",
        String::from_utf8_lossy(&inst_multi.stderr)
    );
    assert!(sandbox_multi.join("user/bin/vael-cli").is_file());
    assert!(
        sandbox_multi
            .join("user/completions/bash/vael-cli")
            .is_file()
    );
    assert!(sandbox_multi.join("user/man/man1/vael-cli.1").is_file());

    // 7. Pack, publish, and install `examples/loop-bundle-vpkg` (`forge`) into a sandbox root.
    let loop_dist = tmp.path().join("packed-loop");
    let loop_pack = Command::new(vget_bin())
        .args(["pack"])
        .arg(&loop_dir)
        .arg("--out-dir")
        .arg(&loop_dist)
        .output()
        .unwrap();
    assert!(
        loop_pack.status.success(),
        "pack loop-bundle-vpkg failed: {}",
        String::from_utf8_lossy(&loop_pack.stderr)
    );
    for expected in [
        "p8-neotales-forge-linux-x86_64-0.4.0.vpkg",
        "p8-neotales-forge-macos-aarch64-0.4.0.vpkg",
        "p8-neotales-forge-windows-x86_64-0.4.0.vpkg",
        "p8-neotales-forge-0.4.0.toml",
    ] {
        assert!(loop_dist.join(expected).is_file(), "missing {expected}");
    }

    let loop_pub = Command::new(vget_bin())
        .args(["registry", "publish"])
        .arg(&reg_dir)
        .arg(&loop_dir)
        .output()
        .unwrap();
    assert!(
        loop_pub.status.success(),
        "publish loop-bundle-vpkg failed: {}",
        String::from_utf8_lossy(&loop_pub.stderr)
    );

    let sandbox_loop = tmp.path().join("sandbox-loop");
    let inst_loop = Command::new(vget_bin())
        .arg("--root")
        .arg(&sandbox_loop)
        .arg("--registry")
        .arg(&reg_dir)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "install",
            "neotales/forge",
        ])
        .output()
        .unwrap();
    assert!(
        inst_loop.status.success(),
        "install forge failed: {}",
        String::from_utf8_lossy(&inst_loop.stderr)
    );
    assert!(sandbox_loop.join("user/bin/forge").is_file());
    assert!(
        sandbox_loop
            .join("user/config/neotales/forge-linux-x86_64/forge.toml")
            .is_file()
    );
}

#[test]
fn uninstall_dry_run_all_versions_update_alias_dependency_upgrade_and_windows_env() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("sandbox-root");
    let reg = tmp.path().join("registry");
    assert!(
        Command::new(vget_bin())
            .args(["registry", "init"])
            .arg(&reg)
            .status()
            .unwrap()
            .success()
    );

    let make_and_publish = |id: &str, version: &str, dep: Option<(&str, &str)>| {
        let pkg_id = format!("acme/{id}");
        let (scope, name) = pkg_id.split_once('/').expect("scoped package id");
        let slug = format!("p{}-{scope}-{name}", scope.len());
        let dir = tmp.path().join(format!("{slug}-{version}"));
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(
            dir.join(format!("bin/{id}")),
            format!("#!/bin/sh\necho {id}-{version}\n"),
        )
        .unwrap();
        let dep_block = match dep {
            Some((dep_id, req)) => {
                format!("\n[[dependencies]]\nid = \"acme/{dep_id}\"\nversion_req = \"{req}\"\n")
            }
            None => String::new(),
        };
        fs::write(
            dir.join("vpkg.toml"),
            format!(
                "schema_version = 1\n[package]\nid = \"{pkg_id}\"\nversion = \"{version}\"\n{dep_block}[[install.bins]]\nsrc = \"bin/{id}\"\n"
            ),
        )
        .unwrap();
        let out = Command::new(vget_bin())
            .args(["registry", "publish"])
            .arg(&reg)
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "publish {id} {version} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Publish lib 1.0.0, lib 1.1.0, app 1.0.0 (^1.0.0 -> 1.0.0 when installed directly first), app 1.1.0 (>=1.1.0).
    make_and_publish("libx", "1.0.0", None);
    make_and_publish("appx", "1.0.0", Some(("libx", "^1.0.0")));

    // Install local-only package not in registry to verify `outdated` and `update --all` skip it.
    let local_bin = tmp.path().join("localonly");
    fs::write(&local_bin, b"#!/bin/sh\necho local\n").unwrap();
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["install-bin"])
            .arg(&local_bin)
            .args(["--id", "acme/local-only", "--version", "1.0.0"])
            .status()
            .unwrap()
            .success()
    );

    // Pin libx 1.0.0 via local vpkg dir first so appx 1.0.0 stays on libx 1.0.0, then publish 1.1.0s.
    let libx10_dir = tmp.path().join("p4-acme-libx-1.0.0");
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["install"])
            .arg(&libx10_dir)
            .status()
            .unwrap()
            .success()
    );
    let appx10_dir = tmp.path().join("p4-acme-appx-1.0.0");
    assert!(
        Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["install"])
            .arg(&appx10_dir)
            .status()
            .unwrap()
            .success()
    );

    make_and_publish("libx", "1.1.0", None);
    make_and_publish("appx", "1.1.0", Some(("libx", ">=1.1.0")));

    // 1. `vget outdated` skips `local-only` cleanly and lists `libx` and `appx`.
    let outdated = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&reg)
        .args(["--json", "outdated"])
        .output()
        .unwrap();
    assert!(
        outdated.status.success(),
        "outdated failed: {}",
        String::from_utf8_lossy(&outdated.stderr)
    );
    let outdated_stdout = String::from_utf8_lossy(&outdated.stdout);
    assert!(outdated_stdout.contains("libx"));
    assert!(outdated_stdout.contains("appx"));

    // 2. `vget --dry-run upgrade appx` reports planned upgrade without modifying disk.
    let dry_up = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&reg)
        .args(["--dry-run", "update", "acme/appx"])
        .output()
        .unwrap();
    assert!(
        dry_up.status.success(),
        "dry-run update failed: {}",
        String::from_utf8_lossy(&dry_up.stderr)
    );
    assert!(String::from_utf8_lossy(&dry_up.stdout).contains("[dry-run] would upgrade"));
    let list_before = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["list"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&list_before.stdout).contains("acme/appx 1.0.0"));

    // 3. `vget update appx` upgrades required `libx` (1.0.0 -> 1.1.0) and `appx` (1.0.0 -> 1.1.0) cleanly.
    let up_app = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&reg)
        .args(["update", "acme/appx"])
        .output()
        .unwrap();
    assert!(
        up_app.status.success(),
        "update appx failed: {}",
        String::from_utf8_lossy(&up_app.stderr)
    );
    let list_after = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["list"])
        .output()
        .unwrap();
    let after_str = String::from_utf8_lossy(&list_after.stdout);
    assert!(after_str.contains("acme/libx 1.1.0"), "{after_str}");
    assert!(after_str.contains("acme/appx 1.1.0"), "{after_str}");

    // 4. `vget --dry-run uninstall --cascade libx` leaves everything intact.
    let dry_un = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "uninstall", "--cascade", "acme/libx"])
        .output()
        .unwrap();
    assert!(
        dry_un.status.success(),
        "dry-run uninstall failed: {}",
        String::from_utf8_lossy(&dry_un.stderr)
    );
    assert!(String::from_utf8_lossy(&dry_un.stdout).contains("[dry-run] would uninstall"));
    assert!(root.join("user/bin/libx").is_file());
    assert!(root.join("user/bin/appx").is_file());

    // 5. Real `vget update --all` succeeds cleanly even with `local-only` installed.
    let up_all = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&reg)
        .args(["update", "--all"])
        .output()
        .unwrap();
    assert!(
        up_all.status.success(),
        "update --all failed: {}",
        String::from_utf8_lossy(&up_all.stderr)
    );

    // 6. Side-by-side multi-version uninstall hints & `--all-versions` cleanup.
    let sbs_bin = tmp.path().join("tool");
    fs::write(&sbs_bin, b"#!/bin/sh\necho sbs\n").unwrap();
    for ver in ["1.0.0", "2.0.0"] {
        assert!(
            Command::new(vget_bin())
                .arg("--root")
                .arg(&root)
                .args(["install-bin"])
                .arg(&sbs_bin)
                .args(["--id", "acme/sbs-app", "--version", ver, "--side-by-side"])
                .status()
                .unwrap()
                .success()
        );
    }
    let hint_err = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["uninstall", "acme/sbs-app"])
        .output()
        .unwrap();
    assert!(!hint_err.status.success());
    let err_txt = String::from_utf8_lossy(&hint_err.stderr);
    assert!(err_txt.contains("--all-versions"), "{err_txt}");
    assert!(err_txt.contains("--version"), "{err_txt}");

    let shim_name = if cfg!(windows) { "tool.cmd" } else { "tool" };
    for flag in ["-a", "--all"] {
        let dry_sbs = Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["--dry-run", "uninstall", "acme/sbs-app", flag])
            .output()
            .unwrap();
        assert!(dry_sbs.status.success(), "dry-run {flag} failed");
        assert!(root.join("user").join("bin").join(shim_name).is_file());
    }

    let rem_sbs = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["uninstall", "acme/sbs-app", "--all-versions"])
        .output()
        .unwrap();
    assert!(
        rem_sbs.status.success(),
        "uninstall --all-versions failed: {}",
        String::from_utf8_lossy(&rem_sbs.stderr)
    );
    assert!(!root.join("user").join("bin").join(shim_name).exists());

    // 7. `vget --os windows env` defaults to PowerShell output and `which` resolves `.exe`, `.cmd`, `.bat`.
    let win_bin_dir = tmp.path().join("win-bin-pkg");
    fs::create_dir_all(win_bin_dir.join("bin")).unwrap();
    fs::write(win_bin_dir.join("bin/winapp.exe"), b"MZ").unwrap();
    fs::write(win_bin_dir.join("bin/wincmd.cmd"), b"@echo off\r\n").unwrap();
    fs::write(win_bin_dir.join("bin/winbat.bat"), b"@echo off\r\n").unwrap();
    fs::write(
        win_bin_dir.join("vpkg.toml"),
        "[package]\nid = \"acme/win-exts\"\nversion = \"1.0.0\"\n[install]\nbins = [\"bin/winapp\", \"bin/wincmd\", \"bin/winbat\"]\n",
    )
    .unwrap();
    let win_inst = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["--os", "windows", "--arch", "x86_64", "-y", "install"])
        .arg(&win_bin_dir)
        .output()
        .unwrap();
    assert!(
        win_inst.status.success(),
        "windows sandbox install failed: {}",
        String::from_utf8_lossy(&win_inst.stderr)
    );
    for (query, expected_suffix) in [
        ("winapp", "winapp.exe"),
        ("wincmd", "wincmd.cmd"),
        ("winbat", "winbat.bat"),
    ] {
        let w = Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["--os", "windows", "which", query])
            .output()
            .unwrap();
        assert!(w.status.success(), "which {query} failed");
        assert!(
            String::from_utf8_lossy(&w.stdout)
                .trim()
                .ends_with(expected_suffix),
            "expected {expected_suffix}, got {}",
            String::from_utf8_lossy(&w.stdout)
        );
    }

    let win_env = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["--os", "windows", "env"])
        .output()
        .unwrap();
    assert!(win_env.status.success());
    assert!(String::from_utf8_lossy(&win_env.stdout).contains("$env:PATH"));
}

#[test]
fn registry_index_crawls_examples_with_cron_idempotency_and_signed_feed_verification() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let examples_dir = repo_root.join("examples");
    let feed_dir = tmp.path().join("flat-feed");
    let key_path = tmp.path().join("feed.key");
    let pub_path = tmp.path().join("feed.pub");

    // 1. Generate a feed signing keypair.
    assert!(
        Command::new(vget_bin())
            .args(["keygen", "--out"])
            .arg(&key_path)
            .arg("--pub-out")
            .arg(&pub_path)
            .status()
            .unwrap()
            .success()
    );

    // 2. Crawl `examples/` into a v2 canonical-JSON signed flat feed.
    let idx1 = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&examples_dir)
        .arg("--out")
        .arg(&feed_dir)
        .args(["--name", "examples-feed", "--sign-key"])
        .arg(&key_path)
        .args(["--sign-packages", "--expires-in", "14d", "--json"])
        .output()
        .unwrap();
    assert!(
        idx1.status.success(),
        "registry index failed: {}",
        String::from_utf8_lossy(&idx1.stderr)
    );
    let rep1: serde_json::Value = serde_json::from_slice(&idx1.stdout).unwrap();
    assert!(!rep1["indexed"].as_array().unwrap().is_empty());
    assert_eq!(rep1["signed"], true);
    assert!(rep1["expires_at"].as_str().is_some());
    assert!(
        rep1["skipped"].as_array().unwrap().iter().any(|s| s["path"]
            .as_str()
            .unwrap_or_default()
            .contains("machine-dsc")),
        "machine-dsc profile should be cleanly skipped: {rep1}"
    );
    assert!(feed_dir.join("feed.json").is_file());
    assert!(feed_dir.join("feed.json.sig").is_file());
    assert!(feed_dir.join("catalog.ndjson.zst").is_file());
    assert!(feed_dir.join("index/n/neotales/vael-cli.ndjson").is_file());
    assert!(
        feed_dir
            .join("packages/n/neotales/vael-cli/vpkg.1.0.0.json")
            .is_file()
    );
    assert!(
        feed_dir
            .join("packages/n/neotales/vael-cli-linux-x86_64/vael-cli-linux-x86_64-1.0.0.vpkg.sig")
            .is_file()
    );

    // 3. Full Merkle + signature verification passes with `--require-sig`.
    let verify_ok = Command::new(vget_bin())
        .args(["registry", "verify"])
        .arg(&feed_dir)
        .arg("--pubkey")
        .arg(&pub_path)
        .args(["--require-sig", "--json"])
        .output()
        .unwrap();
    assert!(
        verify_ok.status.success(),
        "registry verify failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let vrep: serde_json::Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(vrep["signature_verified"], true);
    assert!(vrep["package_count"].as_u64().unwrap() >= 4);

    // 4. Re-running `vget registry index` on unchanged tree is idempotent (cron-friendly).
    let idx2 = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&examples_dir)
        .arg("--out")
        .arg(&feed_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        idx2.status.success(),
        "idempotent registry index failed: {}",
        String::from_utf8_lossy(&idx2.stderr)
    );
    let rep2: serde_json::Value = serde_json::from_slice(&idx2.stdout).unwrap();
    assert_eq!(rep2["indexed"].as_array().unwrap().len(), 0);
    assert!(!rep2["unchanged"].as_array().unwrap().is_empty());

    // Re-sign feed after idempotent check (`registry sign`).
    let resign = Command::new(vget_bin())
        .args(["registry", "sign"])
        .arg(&feed_dir)
        .arg("--key")
        .arg(&key_path)
        .args(["--expires-in", "7d"])
        .output()
        .unwrap();
    assert!(
        resign.status.success(),
        "registry sign failed: {}",
        String::from_utf8_lossy(&resign.stderr)
    );

    // 5. Search & sandboxed install with `--feed-pubkey` works end to end.
    let search_out = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed_dir)
        .arg("--feed-pubkey")
        .arg(&pub_path)
        .args(["registry", "search", "vael-cli", "--json"])
        .output()
        .unwrap();
    assert!(
        search_out.status.success(),
        "search failed: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let hits: serde_json::Value = serde_json::from_slice(&search_out.stdout).unwrap();
    let hit_arr = hits.as_array().unwrap();
    assert_eq!(hit_arr.len(), 6);
    assert!(hit_arr.iter().any(|h| h["id"] == "neotales/vael-cli"));

    let sandbox = tmp.path().join("sandbox");
    let install_out = Command::new(vget_bin())
        .arg("--root")
        .arg(&sandbox)
        .args(["--os", "linux", "--arch", "x86_64"])
        .arg("--registry")
        .arg(&feed_dir)
        .arg("--feed-pubkey")
        .arg(&pub_path)
        .args([
            "-y",
            "install",
            "neotales/vael-cli",
            "--verify-sig",
            "--pubkey",
        ])
        .arg(&pub_path)
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "signed-feed install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    assert!(sandbox.join("user/bin/vael-cli").is_file() || sandbox.join("user/bin").exists());

    // 6. Tampering with `feed.json` causes `--feed-pubkey` and `registry verify` to fail closed.
    let raw_feed = fs::read_to_string(feed_dir.join("feed.json")).unwrap();
    fs::write(
        feed_dir.join("feed.json"),
        raw_feed.replace("examples-feed", "tampered-feed"),
    )
    .unwrap();
    assert!(
        !Command::new(vget_bin())
            .arg("--registry")
            .arg(&feed_dir)
            .arg("--feed-pubkey")
            .arg(&pub_path)
            .args(["registry", "search"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        !Command::new(vget_bin())
            .args(["registry", "verify"])
            .arg(&feed_dir)
            .arg("--pubkey")
            .arg(&pub_path)
            .arg("--require-sig")
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn registry_index_consolidates_multi_format_precedence_to_canonical_json() {
    let tmp = tempdir().unwrap();
    let curated = tmp.path().join("curated");
    let feed = tmp.path().join("feed");

    // Package A: directory has both `vpkg.vts` (wins) and stale `vpkg.toml`!
    let pkg_a = curated.join("alpha");
    fs::create_dir_all(pkg_a.join("bin")).unwrap();
    fs::write(pkg_a.join("bin/alpha"), b"#!/bin/sh\necho alpha\n").unwrap();
    fs::write(
        pkg_a.join("vpkg.toml"),
        "[package]\nid = \"acme/stale-toml\"\nversion = \"0.0.1\"\n[install]\nbin = \"bin/alpha\"\n",
    )
    .unwrap();
    fs::write(
        pkg_a.join("vpkg.vts"),
        r#"
export default defineConfig({
  package: { id: "acme/alpha-vts", version: "2.0.0" },
  install: { bin: "bin/alpha" },
});
"#,
    )
    .unwrap();

    // Package B: `vpkg.yaml` consolidated into canonical `vpkg.json` inside `.vpkg` + `vpkg.<ver>.json`.
    let pkg_b = curated.join("beta");
    fs::create_dir_all(pkg_b.join("bin")).unwrap();
    fs::write(pkg_b.join("bin/beta"), b"#!/bin/sh\necho beta\n").unwrap();
    fs::write(
        pkg_b.join("vpkg.yaml"),
        "schema_version: 1\npackage:\n  id: acme/beta-yaml\n  version: 1.3.0\ninstall:\n  bin: bin/beta\n",
    )
    .unwrap();

    // Package C: standalone external YAML manifest in `standalone/`.
    let standalone = curated.join("standalone");
    fs::create_dir_all(&standalone).unwrap();
    fs::write(
        standalone.join("ext-tool.yaml"),
        "schema_version: 1\npackage:\n  id: acme/ext-yaml\n  version: 3.1.0\n  kind: external\nsources:\n  - os: any\n    arch: any\n    url: https://example.invalid/ext.tar.gz\n    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .unwrap();
    // Stray unrelated TOML file should be cleanly skipped, never fail the crawl.
    fs::write(standalone.join("notes.toml"), "title = \"ignore me\"\n").unwrap();

    let out = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&curated)
        .arg("--out")
        .arg(&feed)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "crawl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        feed.join("packages/a/acme/alpha-vts/vpkg.2.0.0.json")
            .is_file()
    );
    assert!(!feed.join("packages/a/acme/stale-toml").exists());
    assert!(
        feed.join("packages/a/acme/beta-yaml/vpkg.1.3.0.json")
            .is_file()
    );
    assert!(
        feed.join("packages/a/acme/ext-yaml/vpkg.3.1.0.json")
            .is_file()
    );

    // Confirm packed `.vpkg` embeds canonical `vpkg.json`.
    let inspect_out = Command::new(vget_bin())
        .args(["inspect", "--json"])
        .arg(feed.join("packages/a/acme/beta-yaml/beta-yaml-1.3.0.vpkg"))
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspected: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    let entries = inspected["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e == "vpkg.json"));
    assert!(!entries.iter().any(|e| e == "vpkg.toml"));
}

#[test]
fn init_validate_render_and_install_support_vjs_and_vts_scripts() {
    let tmp = tempdir().unwrap();
    let vjs_dir = tmp.path().join("vjs-app");

    // 1. `vget init --format vjs` scaffolds `vpkg.vjs` + `vaelget.d.ts`.
    let init_out = Command::new(vget_bin())
        .args(["init", "--format", "vjs", "--id", "acme/vjs-app"])
        .arg(&vjs_dir)
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init --format vjs failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(vjs_dir.join("vpkg.vjs").is_file());
    assert!(vjs_dir.join("vaelget.d.ts").is_file());

    // Add `scripts/install.vjs` and wire it cleanly.
    fs::create_dir_all(vjs_dir.join("bin")).unwrap();
    fs::create_dir_all(vjs_dir.join("scripts")).unwrap();
    fs::write(vjs_dir.join("bin/vjs-app"), b"#!/bin/sh\necho vjs\n").unwrap();
    fs::write(
        vjs_dir.join("scripts/install.vjs"),
        "export function install(vg) { vg.installBin(\"bin/vjs-app\"); }\n",
    )
    .unwrap();
    fs::write(
        vjs_dir.join("vpkg.vjs"),
        r#"import { defineConfig } from "vaelget:config";
export default defineConfig({
  schemaVersion: 1,
  package: { id: "acme/vjs-app", version: "1.0.0", kind: "package" },
  demands: { script: true },
  install: { script: "scripts/install.vjs" },
});
"#,
    )
    .unwrap();

    assert!(
        Command::new(vget_bin())
            .arg("validate")
            .arg(vjs_dir.join("vpkg.vjs"))
            .status()
            .unwrap()
            .success()
    );
    let rendered = Command::new(vget_bin())
        .args(["render", "--format", "json"])
        .arg(&vjs_dir)
        .output()
        .unwrap();
    assert!(rendered.status.success());
    assert!(String::from_utf8_lossy(&rendered.stdout).contains("acme/vjs-app"));

    let root = tmp.path().join("sandbox");
    let inst = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["-y", "install"])
        .arg(&vjs_dir)
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "install vpkg.vjs + install.vjs failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    assert!(root.join("user/bin/vjs-app").is_file());
}

#[test]
fn dsc_project_scope_resolution_for_concise_host_yaml() {
    let f = DependencyFixture::new();
    f.publish("scope-tool", "1.0.0", &[], "");
    let project = f.tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let host = f.tmp.path().join("host.yaml");
    fs::write(
        &host,
        r#"
env:
  EDITOR: nvim
tasks:
  bootstrap: "true"
packages:
  - acme/scope-tool@1.0.0
  - id: acme/apt-pkg
    provider: apt
    package: curl
  - id: acme/scoop-pkg
    provider: scoop
    package: jq
  - id: acme/brew-pkg
    provider: brew
    package: jq
"#,
    )
    .unwrap();
    let plan = dsc_json(
        f.run(&[
            "--project",
            project.to_str().unwrap(),
            "--os",
            "linux",
            "--json",
            "apply",
            host.to_str().unwrap(),
            "--section",
            "packages",
            "--diff",
        ]),
        0,
    );
    let steps = plan["steps"].as_array().unwrap();
    let scope_of = |id: &str| {
        steps
            .iter()
            .find(|s| s["id"] == id)
            .unwrap_or_else(|| panic!("missing step {id} in {steps:?}"))["scope"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(scope_of("acme/scope-tool"), "project");
    assert_eq!(scope_of("acme/apt-pkg"), "global");
    assert_eq!(scope_of("acme/scoop-pkg"), "user");
    assert_eq!(scope_of("acme/brew-pkg"), "user");
}

#[test]
fn dsc_section_apply_installs_local_vpkg_into_project_store_and_env_reports_bin() {
    let f = DependencyFixture::new();
    f.publish("local-tool", "1.0.0", &[], "");
    fs::copy(
        f.tmp.path().join("p4-acme-local-tool-1.0.0.vpkg"),
        f.tmp.path().join("local-tool.vpkg"),
    )
    .unwrap();
    let project = f.tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let host = f.tmp.path().join("host.yaml");
    fs::write(
        &host,
        r#"
packages:
  - id: acme/local-tool
    path: ./local-tool.vpkg
    side_by_side: true
"#,
    )
    .unwrap();
    let result = dsc_json(
        f.run(&[
            "--project",
            project.to_str().unwrap(),
            "--json",
            "apply",
            host.to_str().unwrap(),
            "--section",
            "packages",
            "--yes",
        ]),
        0,
    );
    assert_eq!(result["status"], "converged");
    let version_bin = f
        .root
        .join("vael/installs/vpkg/acme/local-tool/1.0.0/bin/local-tool");
    assert!(version_bin.is_file(), "missing {version_bin:?}");
    assert!(!f.root.join("user/bin/local-tool").exists());

    let env_out = f.run(&["--project", project.to_str().unwrap(), "--json", "env"]);
    assert!(
        env_out.status.success(),
        "{}",
        String::from_utf8_lossy(&env_out.stderr)
    );
    let env_json: serde_json::Value = serde_json::from_slice(&env_out.stdout).unwrap();
    let entries: Vec<String> = env_json["path_entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let expected_bin = f
        .root
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("local-tool")
        .join("1.0.0")
        .join("bin")
        .to_string_lossy()
        .into_owned();
    assert!(
        entries.iter().any(|e| e == &expected_bin),
        "path_entries {entries:?} must contain {expected_bin}"
    );
}

#[test]
fn validate_and_render_accept_section_for_static_and_script_host_configs() {
    let f = DependencyFixture::new();
    let host = f.tmp.path().join("host.yaml");
    fs::write(
        &host,
        r#"
env:
  EDITOR: nvim
tasks:
  bootstrap: "true"
packages:
  - acme/ripgrep@14.1.0
  - brew:jq
"#,
    )
    .unwrap();
    let workspace = f.tmp.path().join("workspace.vts");
    fs::write(
        &workspace,
        r#"
const packages = ["acme/ripgrep@14.1.0", "brew:jq"];
export default {
  name: "workspace",
  tasks: { bootstrap: "true" },
  packages,
};
export { packages };
"#,
    )
    .unwrap();

    for target in [host.to_str().unwrap(), workspace.to_str().unwrap()] {
        let out = f.run(&["validate", target, "--section", "packages"]);
        assert!(
            out.status.success(),
            "validate {target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("valid machine profile"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let rendered_json = f.ok(&[
        "render",
        host.to_str().unwrap(),
        "--section",
        "packages",
        "--format",
        "json",
    ]);
    let profile: serde_json::Value = serde_json::from_str(&rendered_json).unwrap();
    let ids: Vec<&str> = profile["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["acme/ripgrep", "brew/jq"]);

    let rendered_toml = f.ok(&[
        "render",
        workspace.to_str().unwrap(),
        "--section",
        "packages",
        "--format",
        "toml",
    ]);
    let parsed = vaelget_manifest::MachineProfile::parse(
        &rendered_toml,
        vaelget_manifest::ManifestFormat::Toml,
    )
    .unwrap();
    assert_eq!(parsed.packages.len(), 2);
    assert_eq!(parsed.packages[0].id.as_str(), "acme/ripgrep");
}

#[test]
fn dsc_manual_and_automatic_resume_recover_nested_section() {
    let f = DependencyFixture::new();
    for id in ["driver-pkg", "post-reboot-app"] {
        f.publish(id, "1.0.0", &[], "");
    }
    let host = f.tmp.path().join("host.yaml");
    fs::write(
        &host,
        r#"
deploy:
  packages:
    - id: acme/driver-pkg
      reboot: required
    - id: acme/post-reboot-app
      depends_on: ["acme/driver-pkg"]
"#,
    )
    .unwrap();
    let result = dsc_json(
        f.run(&[
            "--json",
            "apply",
            host.to_str().unwrap(),
            "--section",
            "deploy.packages",
            "--reboot-policy",
            "defer",
            "--resume-on-boot",
            "--yes",
        ]),
        3,
    );
    assert_eq!(result["status"], "reboot_required");
    // Automatic continuation carries the section.
    // Unix shells use the unquoted form; Windows PowerShell quoting
    // single-quotes each argument that needs quoting.
    let resume_command = result["resume_command"].as_str().unwrap();
    assert!(
        resume_command.contains("--section deploy.packages")
            || resume_command.contains("'--section' 'deploy.packages'"),
        "{}",
        result["resume_command"]
    );
    let id = result["run_id"].as_str().unwrap();
    // Explicit mismatched section fails closed.
    let mismatch = f.run(&[
        "--json",
        "apply",
        "--resume",
        id,
        "--section",
        "deploy.other",
        "--yes",
    ]);
    assert!(!mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr)
            .contains("DSC checkpoint section does not match --section"),
        "{}",
        String::from_utf8_lossy(&mismatch.stderr)
    );
    // Manual resume without --section or a profile path recovers both.
    let resumed = dsc_json(f.run(&["--json", "apply", "--resume", id, "--yes"]), 0);
    assert_eq!(resumed["status"], "converged");
    assert!(f.root.join("user/bin/post-reboot-app").is_file());
}

#[test]
fn empty_project_env_has_no_path_entries_and_installed_project_only_version_bin() {
    let f = DependencyFixture::new();
    let project = f.tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let env_json = |f: &DependencyFixture| {
        let out = f.run(&["--project", project.to_str().unwrap(), "--json", "env"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    assert_eq!(env_json(&f)["path_entries"], serde_json::json!([]));

    f.publish("local-tool", "1.0.0", &[], "");
    fs::copy(
        f.tmp.path().join("p4-acme-local-tool-1.0.0.vpkg"),
        f.tmp.path().join("local-tool.vpkg"),
    )
    .unwrap();
    f.ok(&[
        "-y",
        "--project",
        project.to_str().unwrap(),
        "install",
        f.tmp.path().join("local-tool.vpkg").to_str().unwrap(),
    ]);
    let expected = f
        .root
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("local-tool")
        .join("1.0.0")
        .join("bin")
        .to_string_lossy()
        .into_owned();
    assert_eq!(env_json(&f)["path_entries"], serde_json::json!([expected]));
}

#[cfg(unix)]
#[test]
fn project_env_rejects_symlinked_env_file() {
    let f = DependencyFixture::new();
    let project = f.tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    f.publish("local-tool", "1.0.0", &[], "");
    fs::copy(
        f.tmp.path().join("p4-acme-local-tool-1.0.0.vpkg"),
        f.tmp.path().join("local-tool.vpkg"),
    )
    .unwrap();
    f.ok(&[
        "-y",
        "--project",
        project.to_str().unwrap(),
        "install",
        f.tmp.path().join("local-tool.vpkg").to_str().unwrap(),
    ]);
    let outside = f.tmp.path().join("outside-evil.json");
    fs::write(
        &outside,
        r#"[{"key":"PWNED","value":"outside-secret-value"}]"#,
    )
    .unwrap();
    let env_dir = f.root.join("vael/installs/vpkg/acme/local-tool/1.0.0/env");
    fs::create_dir_all(&env_dir).unwrap();
    std::os::unix::fs::symlink(&outside, env_dir.join("evil.json")).unwrap();

    let out = f.run(&["--project", project.to_str().unwrap(), "--json", "env"]);
    assert!(
        !out.status.success(),
        "symlinked env file must fail closed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("outside-secret-value") && !combined.contains("PWNED"),
        "outside env target must never be read: {combined}"
    );
}

#[test]
fn validate_and_render_define_packages_map_default_export() {
    let f = DependencyFixture::new();
    let workspace = f.tmp.path().join("workspace.vts");
    fs::write(
        &workspace,
        r#"
import { definePackages } from "vaelget:config";
export default definePackages({ "acme/ripgrep": "1.0.0", "acme/jq": { provider: "brew", package: "jq" } });
"#,
    )
    .unwrap();
    let w = workspace.to_str().unwrap();
    let out = f.run(&["validate", w]);
    assert!(
        out.status.success(),
        "validate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("valid machine profile"));
    let rendered = f.ok(&["render", w, "--format", "json"]);
    let profile: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    let ids: Vec<&str> = profile["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["acme/jq", "acme/ripgrep"]);
    let jq = profile["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "acme/jq")
        .unwrap();
    assert_eq!(jq["source"]["provider"], "brew");
    assert_eq!(jq["source"]["package"], "jq");
}

#[cfg(unix)]
#[test]
fn dsc_resume_command_preserves_feed_pubkey_and_tampered_feed_fails() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let feed_dir = tmp.path().join("feed");
    let key_path = tmp.path().join("feed.key");
    let pub_path = tmp.path().join("feed.pub");
    assert!(
        Command::new(vget_bin())
            .args(["keygen", "--out"])
            .arg(&key_path)
            .arg("--pub-out")
            .arg(&pub_path)
            .status()
            .unwrap()
            .success()
    );
    let idx = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(repo_root.join("examples"))
        .arg("--out")
        .arg(&feed_dir)
        .args(["--name", "examples-feed", "--sign-key"])
        .arg(&key_path)
        .args(["--sign-packages", "--expires-in", "14d", "--json"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "registry index: {}",
        String::from_utf8_lossy(&idx.stderr)
    );
    let sandbox = tmp.path().join("sandbox");
    let profile = tmp.path().join("machine.toml");
    fs::write(
        &profile,
        "[machine]\nid = \"machine/feed-reboot\"\n[[packages]]\nid = \"neotales/hello-vpkg\"\nreboot = \"required\"\n[[packages]]\nid = \"neotales/advanced-vpkg\"\ndepends_on = [\"neotales/hello-vpkg\"]\n",
    )
    .unwrap();
    let run_apply = |extra: &[&str]| {
        let mut cmd = Command::new(vget_bin());
        cmd.arg("--root")
            .arg(&sandbox)
            .arg("--registry")
            .arg(&feed_dir)
            .arg("--feed-pubkey")
            .arg(&pub_path)
            .arg("--json");
        cmd.args(extra).output().unwrap()
    };
    let result = dsc_json(run_apply(&["apply", profile.to_str().unwrap(), "--yes"]), 3);
    assert_eq!(result["status"], "reboot_required");
    let command = result["resume_command"].as_str().unwrap().to_owned();
    assert!(command.contains("--feed-pubkey"), "{command}");
    assert!(command.contains("feed.pub"), "{command}");

    // Tampering with the signed feed between checkpoint and resume fails.
    let feed_path = feed_dir.join("feed.json");
    let original_feed = fs::read_to_string(&feed_path).unwrap();
    fs::write(
        &feed_path,
        original_feed.replace("examples-feed", "tampered-feed"),
    )
    .unwrap();
    let tampered = Command::new("sh").args(["-c", &command]).output().unwrap();
    assert!(
        !tampered.status.success(),
        "tampered resume unexpectedly succeeded: {} {}",
        String::from_utf8_lossy(&tampered.stdout),
        String::from_utf8_lossy(&tampered.stderr)
    );
    fs::write(&feed_path, &original_feed).unwrap();
    let resumed = dsc_json(
        Command::new("sh").args(["-c", &command]).output().unwrap(),
        0,
    );
    assert_eq!(resumed["status"], "converged");
}

#[test]
fn cli_env_json_and_shells_render_runtime_env_ops_and_exec_receives_env() {
    let tmp = tempdir().unwrap();
    let project = tmp.path().join("project");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&project).unwrap();

    let pkg_dir = tmp.path().join("env-runtime-pkg");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tool = pkg_dir.join("bin").join("print-env");
        fs::write(
            &tool,
            "#!/bin/sh\nprintf 'JAVA_HOME=%s\\nSYS_OPT=%s\\nSDK_DIR=%s\\nPRE_PATH=%s\\nAPP_PATH=%s\\n' \"$JAVA_HOME\" \"$SYS_OPT\" \"$SDK_DIR\" \"$PRE_PATH\" \"$APP_PATH\"\n",
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        let tool = pkg_dir.join("bin").join("print-env.cmd");
        fs::write(
            &tool,
            "@echo off\r\necho JAVA_HOME=%JAVA_HOME%\r\necho SYS_OPT=%SYS_OPT%\r\necho SDK_DIR=%SDK_DIR%\r\necho PRE_PATH=%PRE_PATH%\r\necho APP_PATH=%APP_PATH%\r\n",
        )
        .unwrap();
    }

    let bin_src = if cfg!(windows) {
        "bin/print-env.cmd"
    } else {
        "bin/print-env"
    };
    let bin_name = if cfg!(windows) {
        "print-env.cmd"
    } else {
        "print-env"
    };
    fs::write(
        pkg_dir.join("vpkg.toml"),
        format!(
            r#"schema_version = 1
[package]
id = "acme/env-runtime"
name = "Env Runtime"
version = "1.0.0"
kind = "package"

[demands]
env = true

[install]
bins = [{{ src = "{bin_src}", name = "{bin_name}" }}]

[[install.env]]
key = "JAVA_HOME"
root = "app"

[[install.env]]
key = "SYS_OPT"
path = "opt/tool"

[[install.env]]
key = "SDK_DIR"
root = "${{MY_SDK_ROOT}}"
path = "sub"
op = "default"

[[install.env]]
key = "PRE_PATH"
value = "first"
op = "prepend_path"

[[install.env]]
key = "APP_PATH"
value = "last"
op = "append_path"
"#
        ),
    )
    .unwrap();

    let archive = tmp.path().join("env-runtime.vpkg");
    let pack = Command::new(vget_bin())
        .arg("pack")
        .arg(&pkg_dir)
        .arg("-o")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        pack.status.success(),
        "{}",
        String::from_utf8_lossy(&pack.stderr)
    );

    scope_run(&project, &sandbox, &["install", archive.to_str().unwrap()]);

    let sdk_base = if cfg!(windows) {
        r"C:\SdkBase"
    } else {
        "/sdk/base"
    };

    // 1. env --json with MY_SDK_ROOT set emits env and env_ops with op + source_package.
    let json_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["env", "--json"])
        .env("MY_SDK_ROOT", sdk_base)
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let expected_app = sandbox
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("env-runtime")
        .join("1.0.0")
        .join("app")
        .to_string_lossy()
        .replace('\\', "/");
    assert_eq!(
        parsed["env"]["JAVA_HOME"]
            .as_str()
            .unwrap()
            .replace('\\', "/"),
        expected_app
    );
    assert_eq!(parsed["env"]["PRE_PATH"], "first");
    assert_eq!(parsed["env"]["APP_PATH"], "last");
    assert!(parsed["env"]["SDK_DIR"].as_str().is_some());

    let ops = parsed["env_ops"].as_array().unwrap();
    assert_eq!(ops.len(), 5, "{ops:?}");
    assert_eq!(ops[0]["key"], "JAVA_HOME");
    assert_eq!(ops[0]["op"], "set");
    assert_eq!(ops[0]["source_package"], "p4-acme-env-runtime");
    assert_eq!(ops[2]["key"], "SDK_DIR");
    assert_eq!(ops[2]["op"], "default");
    assert_eq!(ops[3]["key"], "PRE_PATH");
    assert_eq!(ops[3]["op"], "prepend_path");
    assert_eq!(ops[4]["key"], "APP_PATH");
    assert_eq!(ops[4]["op"], "append_path");

    // 2. When MY_SDK_ROOT is unset, SDK_DIR is cleanly omitted.
    let unset_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["env", "--json"])
        .env_remove("MY_SDK_ROOT")
        .output()
        .unwrap();
    assert!(unset_out.status.success());
    let unset_json: serde_json::Value = serde_json::from_slice(&unset_out.stdout).unwrap();
    assert!(unset_json["env"].get("SDK_DIR").is_none());

    // 3. All 5 shells render set, default, prepend_path, and append_path cleanly.
    let sep = if cfg!(windows) { ";" } else { ":" };
    for shell in ["bash", "zsh", "fish", "powershell", "nushell"] {
        let shell_out = Command::new(vget_bin())
            .arg("--project")
            .arg(&project)
            .arg("--root")
            .arg(&sandbox)
            .args(["env", "--shell", shell])
            .env("MY_SDK_ROOT", sdk_base)
            .output()
            .unwrap();
        assert!(
            shell_out.status.success(),
            "{shell}: {}",
            String::from_utf8_lossy(&shell_out.stderr)
        );
        let text = String::from_utf8(shell_out.stdout).unwrap();
        assert!(text.contains("JAVA_HOME"), "{shell}: {text}");
        assert!(text.contains("SYS_OPT"), "{shell}: {text}");
        assert!(text.contains("SDK_DIR"), "{shell}: {text}");
        assert!(text.contains("PRE_PATH"), "{shell}: {text}");
        assert!(text.contains("APP_PATH"), "{shell}: {text}");
        match shell {
            "bash" | "zsh" => {
                assert!(text.contains("export JAVA_HOME="), "{text}");
                assert!(text.contains("if [ -z \"${SDK_DIR:-}\" ]"), "{text}");
                assert!(
                    text.contains(&format!(
                        "export PRE_PATH='first'\"${{PRE_PATH:+{sep}${{PRE_PATH}}}}\""
                    )),
                    "{text}"
                );
                assert!(
                    text.contains(&format!(
                        "export APP_PATH=\"${{APP_PATH:+${{APP_PATH}}{sep}}}\"'last'"
                    )),
                    "{text}"
                );
            }
            "fish" => {
                assert!(text.contains("set -gx JAVA_HOME "), "{text}");
                assert!(text.contains("if not set -q SDK_DIR;"), "{text}");
                assert!(
                    text.contains(&format!(
                        "if set -q PRE_PATH; and test -n \"$PRE_PATH\"; set -gx PRE_PATH 'first''{sep}'\"$PRE_PATH\"; else; set -gx PRE_PATH 'first'; end"
                    )),
                    "{text}"
                );
                assert!(
                    text.contains(&format!(
                        "if set -q APP_PATH; and test -n \"$APP_PATH\"; set -gx APP_PATH \"$APP_PATH\"'{sep}''last'; else; set -gx APP_PATH 'last'; end"
                    )),
                    "{text}"
                );
            }
            "powershell" => {
                assert!(text.contains("$env:JAVA_HOME = "), "{text}");
                assert!(
                    text.contains("[string]::IsNullOrEmpty($env:SDK_DIR)"),
                    "{text}"
                );
                assert!(
                    text.contains("[string]::IsNullOrEmpty($env:PRE_PATH)"),
                    "{text}"
                );
                assert!(
                    text.contains("[string]::IsNullOrEmpty($env:APP_PATH)"),
                    "{text}"
                );
            }
            "nushell" => {
                assert!(text.contains("$env.JAVA_HOME = "), "{text}");
                assert!(
                    text.contains("$env.SDK_DIR? | default '' | is-empty"),
                    "{text}"
                );
                assert!(
                    text.contains("$env.PRE_PATH? | default '' | is-empty"),
                    "{text}"
                );
                assert!(
                    text.contains("$env.APP_PATH? | default '' | is-empty"),
                    "{text}"
                );
            }
            _ => unreachable!(),
        }
    }

    // 3b. Cross-OS Fish output for Windows quotes ';' so Fish never splits the command.
    let win_fish_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["--os", "windows", "env", "--shell", "fish"])
        .env("MY_SDK_ROOT", sdk_base)
        .output()
        .unwrap();
    assert!(win_fish_out.status.success());
    let win_fish = String::from_utf8(win_fish_out.stdout).unwrap();
    assert!(
        win_fish.contains("set -gx PRE_PATH 'first'';'\"$PRE_PATH\""),
        "{win_fish}"
    );
    assert!(
        win_fish.contains("set -gx APP_PATH \"$APP_PATH\"';''last'"),
        "{win_fish}"
    );

    // 3c. PowerShell PATH prepend guards against empty/unset $env:PATH.
    let win_ps_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["--os", "windows", "env", "--shell", "powershell"])
        .env("MY_SDK_ROOT", sdk_base)
        .output()
        .unwrap();
    assert!(win_ps_out.status.success());
    let win_ps = String::from_utf8(win_ps_out.stdout).unwrap();
    assert!(
        win_ps.contains("$env:PATH = if ([string]::IsNullOrEmpty($env:PATH))"),
        "{win_ps}"
    );

    // 3d. Execute real sh/bash on rendered `vget env --shell bash` output for both populated and unset vars.
    #[cfg(unix)]
    {
        let bash_out = Command::new(vget_bin())
            .arg("--project")
            .arg(&project)
            .arg("--root")
            .arg(&sandbox)
            .args(["env", "--shell", "bash"])
            .env("MY_SDK_ROOT", sdk_base)
            .output()
            .unwrap();
        assert!(bash_out.status.success());
        let rendered = String::from_utf8(bash_out.stdout).unwrap();
        let script =
            format!("{rendered}\nprintf '%s|%s\\n' \"${{PRE_PATH:-}}\" \"${{APP_PATH:-}}\"");
        for shell_bin in ["sh", "bash"] {
            let pop = Command::new(shell_bin)
                .args(["-c", &script])
                .env("PRE_PATH", "existing pre")
                .env("APP_PATH", "existing app")
                .output()
                .unwrap();
            assert!(
                pop.status.success(),
                "{shell_bin}: {}",
                String::from_utf8_lossy(&pop.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&pop.stdout).trim(),
                "first:existing pre|existing app:last"
            );

            let unset = Command::new(shell_bin)
                .args(["-c", &script])
                .env_remove("PRE_PATH")
                .env_remove("APP_PATH")
                .output()
                .unwrap();
            assert!(
                unset.status.success(),
                "{shell_bin}: {}",
                String::from_utf8_lossy(&unset.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&unset.stdout).trim(), "first|last");
        }
    }

    // 3e. PowerShell quotes Unicode curly single quotes (U+2018-U+201B) in `vget env --shell powershell`.
    let curly_dir = sandbox
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("env-runtime")
        .join("1.0.0")
        .join("env");
    fs::write(
        curly_dir.join("vaelget-curly.json"),
        r#"[{"key":"CURLY_PS","value":"it’s; evil"}]"#,
    )
    .unwrap();
    let curly_ps_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["env", "--shell", "powershell"])
        .output()
        .unwrap();
    assert!(curly_ps_out.status.success());
    let curly_ps = String::from_utf8(curly_ps_out.stdout).unwrap();
    assert!(
        curly_ps.contains("$env:CURLY_PS = 'it\u{2019}\u{2019}s; evil'"),
        "{curly_ps}"
    );
    fs::remove_file(curly_dir.join("vaelget-curly.json")).unwrap();

    // 4. `vget exec` injects managed env vars (including PrependPath / AppendPath / Default).
    let exec_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["exec", "--", "print-env"])
        .env("MY_SDK_ROOT", sdk_base)
        .env("PRE_PATH", "existing_pre")
        .env("APP_PATH", "existing_app")
        .env_remove("SDK_DIR")
        .output()
        .unwrap();
    assert!(
        exec_out.status.success(),
        "{}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    let stdout = String::from_utf8(exec_out.stdout).unwrap();
    let norm = stdout.replace('\\', "/");
    assert!(
        norm.contains(&format!("JAVA_HOME={expected_app}")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("PRE_PATH=first{sep}existing_pre")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("APP_PATH=existing_app{sep}last")),
        "{stdout}"
    );
    assert!(stdout.contains("SDK_DIR="), "{stdout}");
}

#[test]
fn validates_and_installs_runtime_env_vpkg_example_in_project_scope() {
    let tmp = tempdir().unwrap();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let manifest = repo_root.join("examples/runtime-env-vpkg/vpkg.toml");
    let project = tmp.path().join("project");
    let sandbox = tmp.path().join("sandbox");
    fs::create_dir_all(&project).unwrap();

    // 1. Validate the example manifest directly.
    let val_out = Command::new(vget_bin())
        .arg("validate")
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(
        val_out.status.success(),
        "{}",
        String::from_utf8_lossy(&val_out.stderr)
    );

    // 2. Install side-by-side in sandboxed --project scope (--no-activate), then activate via `use`.
    scope_run(
        &project,
        &sandbox,
        &[
            "install",
            "--side-by-side",
            "--no-activate",
            manifest.to_str().unwrap(),
        ],
    );
    let pre_use_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["env", "--json"])
        .output()
        .unwrap();
    assert!(pre_use_out.status.success());
    let pre_use_json: serde_json::Value = serde_json::from_slice(&pre_use_out.stdout).unwrap();
    assert!(pre_use_json["env"].get("JAVA_HOME").is_none());

    scope_run(
        &project,
        &sandbox,
        &["use", "neotales/runtime-env-vpkg@0.1.0"],
    );

    let ver_dir = sandbox.join("vael/installs/vpkg/neotales/runtime-env-vpkg/0.1.0");
    assert!(ver_dir.join("bin/demo-runtime").is_file());
    assert!(!sandbox.join("vael/shims").exists());
    let which_out = scope_run(&project, &sandbox, &["which", "demo-runtime"]);
    assert!(
        which_out
            .replace('\\', "/")
            .contains("vael/installs/vpkg/neotales/runtime-env-vpkg/0.1.0/bin/demo-runtime"),
        "{which_out}"
    );
    #[cfg(unix)]
    {
        let exec_out = scope_run(&project, &sandbox, &["exec", "--", "demo-runtime"]);
        assert_eq!(exec_out.trim(), "demo-runtime");
    }

    // 3. Resolve project env --json portably across Linux, macOS, and Windows.
    let prog_files = if cfg!(windows) {
        r"C:\Program Files"
    } else {
        "/opt/Program Files"
    };
    let env_out = Command::new(vget_bin())
        .arg("--project")
        .arg(&project)
        .arg("--root")
        .arg(&sandbox)
        .args(["env", "--json"])
        .env("Program Files", prog_files)
        .output()
        .unwrap();
    assert!(
        env_out.status.success(),
        "{}",
        String::from_utf8_lossy(&env_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&env_out.stdout).unwrap();

    let norm = |p: &std::path::Path| p.to_string_lossy().replace('\\', "/");
    let expected_app = norm(&ver_dir.join("app"));
    let expected_app_bin = norm(&ver_dir.join("app/bin"));
    let expected_ver_bin = norm(&ver_dir.join("bin"));
    let expected_pkg_cfg = norm(&ver_dir.join("app/lib/pkgconfig"));
    let expected_sdk = format!("{}/Vendor/SDK", prog_files.replace('\\', "/"));
    let expected_cache = norm(&project.join(".runtime-cache"));

    let path_entries: Vec<String> = parsed["path_entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().replace('\\', "/"))
        .collect();
    assert!(
        path_entries.contains(&expected_app_bin),
        "missing app/bin in {path_entries:?}"
    );
    assert!(
        path_entries.contains(&expected_ver_bin),
        "missing bin in {path_entries:?}"
    );

    assert_eq!(
        parsed["env"]["JAVA_HOME"]
            .as_str()
            .unwrap()
            .replace('\\', "/"),
        expected_app
    );
    assert_eq!(
        parsed["env"]["PKG_CONFIG_PATH"]
            .as_str()
            .unwrap()
            .replace('\\', "/"),
        expected_pkg_cfg
    );
    let ssl_cert = parsed["env"]["SSL_CERT_FILE"]
        .as_str()
        .unwrap()
        .replace('\\', "/");
    assert!(
        ssl_cert.ends_with("/etc/ssl/certs/ca-certificates.crt"),
        "{ssl_cert}"
    );
    assert_eq!(
        parsed["env"]["CUSTOM_SDK"]
            .as_str()
            .unwrap()
            .replace('\\', "/"),
        expected_sdk
    );
    assert_eq!(
        parsed["env"]["RUNTIME_CACHE"]
            .as_str()
            .unwrap()
            .replace('\\', "/"),
        expected_cache
    );

    let ops = parsed["env_ops"].as_array().unwrap();
    assert_eq!(ops.len(), 5, "{ops:?}");
    assert_eq!(ops[1]["key"], "PKG_CONFIG_PATH");
    assert_eq!(ops[1]["op"], "prepend_path");
    assert_eq!(ops[3]["key"], "CUSTOM_SDK");
    assert_eq!(ops[3]["op"], "default");
}

#[test]
fn install_and_uninstall_multiple_packages() {
    let f = DependencyFixture::new();
    f.publish("alpha", "1.0.0", &[], "");
    f.publish("beta", "1.0.0", &[], "");

    // Multi-target install (text output preserved per package).
    f.ok(&["-y", "install", "acme/alpha", "acme/beta"]);
    assert!(f.root.join("user/bin/alpha").is_file());
    assert!(f.root.join("user/bin/beta").is_file());

    // `--version` with multiple package IDs fails cleanly and removes nothing.
    let rejected = f.run(&["uninstall", "acme/alpha", "acme/beta", "--version", "1.0.0"]);
    assert!(!rejected.status.success());
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        stderr.contains("--version may only be used when uninstalling a single package"),
        "{stderr}"
    );
    assert!(f.root.join("user/bin/alpha").is_file());
    assert!(f.root.join("user/bin/beta").is_file());

    // Multi-target uninstall.
    f.ok(&["-y", "uninstall", "acme/alpha", "acme/beta"]);
    assert!(!f.root.join("user/bin/alpha").exists());
    assert!(!f.root.join("user/bin/beta").exists());
}

#[test]
fn install_and_uninstall_multiple_packages_json_is_single_array() {
    let f = DependencyFixture::new();
    f.publish("alpha", "1.0.0", &[], "");
    f.publish("beta", "1.0.0", &[], "");

    let installed = dsc_json(
        f.run(&["--json", "-y", "install", "acme/alpha", "acme/beta"]),
        0,
    );
    let arr = installed.as_array().expect("install --json with 2 targets");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["package_id"], "acme/alpha");
    assert_eq!(arr[1]["package_id"], "acme/beta");
    assert!(f.root.join("user/bin/alpha").is_file());
    assert!(f.root.join("user/bin/beta").is_file());

    let removed = dsc_json(
        f.run(&["--json", "-y", "uninstall", "acme/alpha", "acme/beta"]),
        0,
    );
    let arr = removed.as_array().expect("uninstall --json with 2 targets");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["package_id"], "acme/alpha");
    assert_eq!(arr[1]["package_id"], "acme/beta");
    assert!(!f.root.join("user/bin/alpha").exists());
    assert!(!f.root.join("user/bin/beta").exists());

    // Single-target --json remains a bare object, not an array.
    f.ok(&["-y", "install", "acme/alpha"]);
    let single = dsc_json(f.run(&["--json", "-y", "uninstall", "acme/alpha"]), 0);
    assert!(single.is_object(), "{single}");
    assert_eq!(single["package_id"], "acme/alpha");
}

#[test]
fn install_and_uninstall_duplicate_targets_succeed_once() {
    let f = DependencyFixture::new();
    f.publish("alpha", "1.0.0", &[], "");

    f.ok(&["-y", "install", "acme/alpha", "acme/alpha"]);
    assert!(f.root.join("user/bin/alpha").is_file());

    f.ok(&["-y", "uninstall", "acme/alpha", "acme/alpha"]);
    assert!(!f.root.join("user/bin/alpha").exists());
}

#[test]
fn external_releases_vts_validates_indexes_resolves_and_pins_latest() {
    let tmp = tempdir().unwrap();
    let curated = tmp.path().join("curated");
    let pkg_dir = curated.join("mux-tool");
    let feed = tmp.path().join("feed");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("vpkg.vts"),
        r#"
import { defineExternalReleases, sourceMatrix } from "vaelget:config";

export default defineExternalReleases({
  package: {
    id: "acme/mux-tool",
    name: "Mux Tool",
    description: "Multi-version external tool",
    license: "MIT",
    tags: ["cli"],
  },
  latest: "1.0.0",
  releases: {
    "1.0.0": { sha: "a".repeat(64) },
    "2.0.0": { sha: "b".repeat(64) },
  },
  sources: (rel, version) => sourceMatrix(
    {
      "linux-x86_64": {
        url: `https://example.com/v${version}/mux-tool-linux.tar.gz`,
        sha256: rel.sha,
      },
      "windows-x86_64": {
        asset: `mux-tool-${version}-windows.zip`,
        sha256: rel.sha,
      },
    },
    {
      github: { repo: "acme/mux-tool", tag: `v${version}` },
      format: (target) => (target.os === "windows" ? "zip" : "tar.gz"),
      stripComponents: 1,
      verifyBin: "mux-tool",
      omitAbi: ["musl"],
    },
  ),
  install: { bin: "mux-tool" },
});
"#,
    )
    .unwrap();

    // 1. `vget validate` accepts the external-release bundle and prints a clean summary.
    let validate = Command::new(vget_bin())
        .arg("validate")
        .arg(&pkg_dir)
        .output()
        .unwrap();
    assert!(
        validate.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&validate.stderr)
    );
    let validate_stdout = String::from_utf8_lossy(&validate.stdout);
    assert!(
        validate_stdout
            .contains("valid external releases: acme/mux-tool (2 version(s), latest=1.0.0)"),
        "unexpected validate output: {validate_stdout}"
    );
    let validate_json = Command::new(vget_bin())
        .arg("validate")
        .arg(&pkg_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(validate_json.status.success());
    let vjson: serde_json::Value = serde_json::from_slice(&validate_json.stdout).unwrap();
    assert_eq!(vjson["kind"], "external_releases");
    assert_eq!(vjson["package_id"], "acme/mux-tool");
    assert_eq!(vjson["latest"], "1.0.0");
    assert_eq!(vjson["packages"].as_array().unwrap().len(), 2);

    // 2. `vget registry index` publishes both versions and pins latest = 1.0.0.
    let index = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&curated)
        .arg("--out")
        .arg(&feed)
        .args(["--name", "external-feed", "--json"])
        .output()
        .unwrap();
    assert!(
        index.status.success(),
        "registry index failed: {}",
        String::from_utf8_lossy(&index.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&index.stdout).unwrap();
    assert_eq!(report["indexed"].as_array().unwrap().len(), 2);
    assert!(feed.join("index/a/acme/mux-tool.ndjson").is_file());

    // 3. Feed verification passes.
    let verify = Command::new(vget_bin())
        .args(["registry", "verify"])
        .arg(&feed)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "registry verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // 4. `registry show` lists both versions; `search` reflects pinned latest.
    let show = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "show", "acme/mux-tool", "--json"])
        .output()
        .unwrap();
    assert!(
        show.status.success(),
        "registry show failed: {}",
        String::from_utf8_lossy(&show.stderr)
    );
    let show_json: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
    let versions: Vec<&str> = show_json["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, vec!["1.0.0", "2.0.0"]);
    let search = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "search", "acme/mux-tool", "--json"])
        .output()
        .unwrap();
    assert!(search.status.success());
    let hits: serde_json::Value = serde_json::from_slice(&search.stdout).unwrap();
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["latest_version"], "1.0.0");

    // 5. `registry resolve` uses explicit latest by default, and exact reqs still work.
    let resolve_default = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "registry",
            "resolve",
            "acme/mux-tool",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        resolve_default.status.success(),
        "resolve default failed: {}",
        String::from_utf8_lossy(&resolve_default.stderr)
    );
    let resolved_default: serde_json::Value =
        serde_json::from_slice(&resolve_default.stdout).unwrap();
    assert_eq!(resolved_default["version"], "1.0.0");
    let resolve_exact = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "registry",
            "resolve",
            "acme/mux-tool",
            "--version",
            "=2.0.0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        resolve_exact.status.success(),
        "resolve exact failed: {}",
        String::from_utf8_lossy(&resolve_exact.stderr)
    );
    let resolved_exact: serde_json::Value = serde_json::from_slice(&resolve_exact.stdout).unwrap();
    assert_eq!(resolved_exact["version"], "2.0.0");

    // 6. `registry set-latest` switches latest to 2.0.0; re-running is idempotent.
    let set_latest = Command::new(vget_bin())
        .args(["registry", "set-latest"])
        .arg(&feed)
        .args(["acme/mux-tool", "2.0.0", "--json"])
        .output()
        .unwrap();
    assert!(
        set_latest.status.success(),
        "set-latest failed: {}",
        String::from_utf8_lossy(&set_latest.stderr)
    );
    let set_json: serde_json::Value = serde_json::from_slice(&set_latest.stdout).unwrap();
    assert_eq!(set_json["changed"], true);
    let set_again = Command::new(vget_bin())
        .args(["registry", "set-latest"])
        .arg(&feed)
        .args(["acme/mux-tool", "2.0.0", "--json"])
        .output()
        .unwrap();
    assert!(set_again.status.success());
    let set_again_json: serde_json::Value = serde_json::from_slice(&set_again.stdout).unwrap();
    assert_eq!(set_again_json["changed"], false);

    let resolve_after = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "registry",
            "resolve",
            "acme/mux-tool",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(resolve_after.status.success());
    let resolved_after: serde_json::Value = serde_json::from_slice(&resolve_after.stdout).unwrap();
    assert_eq!(resolved_after["version"], "2.0.0");

    // Feed remains verifiable after pinning.
    let verify_after = Command::new(vget_bin())
        .args(["registry", "verify"])
        .arg(&feed)
        .output()
        .unwrap();
    assert!(
        verify_after.status.success(),
        "verify after set-latest failed: {}",
        String::from_utf8_lossy(&verify_after.stderr)
    );
}

#[test]
fn registry_index_reports_latest_only_update_without_republishing() {
    let tmp = tempdir().unwrap();
    let curated = tmp.path().join("curated");
    let pkg_dir = curated.join("mux-tool");
    let feed = tmp.path().join("feed");
    fs::create_dir_all(&pkg_dir).unwrap();
    let write_config = |latest: &str| {
        let src = r#"
import { defineExternalReleases, sourceMatrix } from "vaelget:config";

export default defineExternalReleases({
  package: { id: "acme/mux-tool", name: "Mux Tool", license: "MIT" },
  latest: "__LATEST__",
  releases: {
    "1.0.0": { sha: "a".repeat(64) },
    "2.0.0": { sha: "b".repeat(64) },
  },
  sources: (rel, version) => sourceMatrix(
    {
      "linux-x86_64": {
        url: `https://example.com/v${version}/mux-tool-linux.tar.gz`,
        sha256: rel.sha,
      },
    },
    { format: "tar.gz", verifyBin: "mux-tool" },
  ),
  install: { bin: "mux-tool" },
});
"#
        .replace("__LATEST__", latest);
        fs::write(pkg_dir.join("vpkg.vts"), src).unwrap();
    };
    let run_index = || {
        Command::new(vget_bin())
            .args(["registry", "index"])
            .arg(&curated)
            .arg("--out")
            .arg(&feed)
            .args(["--name", "latest-feed", "--json"])
            .output()
            .unwrap()
    };

    write_config("1.0.0");
    let first = run_index();
    assert!(
        first.status.success(),
        "first index failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first_json["indexed"].as_array().unwrap().len(), 2);
    assert_eq!(first_json["latest_updated"].as_array().unwrap().len(), 1);
    assert_eq!(first_json["latest_updated"][0]["id"], "acme/mux-tool");
    assert_eq!(first_json["latest_updated"][0]["latest"], "1.0.0");
    let first_snapshot = first_json["snapshot_version"].as_u64().unwrap();

    // Change only the bundle `latest`; packages stay idempotently unchanged.
    write_config("2.0.0");
    let second = run_index();
    assert!(
        second.status.success(),
        "second index failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second_json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second_json["indexed"].as_array().unwrap().len(), 0);
    assert_eq!(second_json["unchanged"].as_array().unwrap().len(), 2);
    assert_eq!(
        second_json["latest_updated"],
        serde_json::json!([{ "id": "acme/mux-tool", "latest": "2.0.0" }])
    );
    let second_snapshot = second_json["snapshot_version"].as_u64().unwrap();
    assert!(
        second_snapshot > first_snapshot,
        "snapshot_version did not bump: {first_snapshot} -> {second_snapshot}"
    );
}

#[test]
fn validate_rejects_multi_id_bundle_with_latest() {
    let tmp = tempdir().unwrap();
    let pkg_dir = tmp.path().join("multi");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("vpkg.vts"),
        r#"
import { defineBundle } from "vaelget:config";

export default defineBundle({
  packages: [
    { manifest: { package: { id: "acme/one", version: "1.0.0", kind: "external" }, sources: [{ os: "linux", arch: "x86_64", url: "https://example.com/1", sha256: "a".repeat(64), format: "tar.gz" }] } },
    { manifest: { package: { id: "acme/two", version: "1.0.0", kind: "external" }, sources: [{ os: "linux", arch: "x86_64", url: "https://example.com/2", sha256: "b".repeat(64), format: "tar.gz" }] } },
  ],
  latest: "1.0.0",
});
"#,
    )
    .unwrap();
    for args in [vec!["validate"], vec!["validate", "--json"]] {
        let validate = Command::new(vget_bin())
            .args(&args)
            .arg(&pkg_dir)
            .output()
            .unwrap();
        assert!(
            !validate.status.success(),
            "{args:?} unexpectedly succeeded: {}",
            String::from_utf8_lossy(&validate.stdout)
        );
        let stderr = String::from_utf8_lossy(&validate.stderr);
        assert!(
            stderr.contains("single package id"),
            "{args:?} unexpected stderr: {stderr}"
        );
    }
}

#[test]
fn registry_install_without_version_honors_explicit_latest_pin() {
    let f = DependencyFixture::new();
    f.publish("pin-install", "1.0.0", &[], "");
    f.publish("pin-install", "2.0.0", &[], "");
    assert!(
        Command::new(vget_bin())
            .args(["registry", "set-latest"])
            .arg(&f.registry)
            .args(["acme/pin-install", "1.0.0"])
            .status()
            .unwrap()
            .success()
    );
    f.ok(&["-y", "install", "acme/pin-install"]);
    let installed = fs::read_to_string(f.root.join("user/bin/pin-install")).unwrap();
    assert_eq!(installed, "pin-install-1.0.0");
}

#[test]
fn uninstall_prevalidates_targets_before_removing_anything() {
    let f = DependencyFixture::new();
    f.publish("alpha", "1.0.0", &[], "");
    f.ok(&["-y", "install", "acme/alpha"]);

    let rejected = f.run(&["-y", "uninstall", "acme/alpha", "acme/missing"]);
    assert!(!rejected.status.success());
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("missing"), "{stderr}");
    assert!(
        f.root.join("user/bin/alpha").is_file(),
        "alpha must still be installed after pre-validation failure"
    );
}

#[test]
fn install_partial_multi_target_failure_reports_completed_failed_and_not_attempted() {
    // Text mode.
    let f = DependencyFixture::new();
    f.publish("alpha", "1.0.0", &[], "");
    f.publish("beta", "1.0.0", &[], "");

    let failed = f.run(&["-y", "install", "acme/alpha", "acme/missing", "acme/beta"]);
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("completed: [acme/alpha]"), "{stderr}");
    assert!(stderr.contains("failed: acme/missing"), "{stderr}");
    assert!(stderr.contains("not attempted: [acme/beta]"), "{stderr}");
    assert!(f.root.join("user/bin/alpha").is_file());
    assert!(!f.root.join("user/bin/beta").exists());

    // `--json` mode: nothing is emitted to stdout on partial failure.
    let g = DependencyFixture::new();
    g.publish("alpha", "1.0.0", &[], "");
    g.publish("beta", "1.0.0", &[], "");

    let failed = g.run(&[
        "--json",
        "-y",
        "install",
        "acme/alpha",
        "acme/missing",
        "acme/beta",
    ]);
    assert!(!failed.status.success());
    let stdout = String::from_utf8_lossy(&failed.stdout);
    assert!(stdout.trim().is_empty(), "stdout: {stdout}");
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("completed: [acme/alpha]"), "{stderr}");
    assert!(stderr.contains("failed: acme/missing"), "{stderr}");
    assert!(stderr.contains("not attempted: [acme/beta]"), "{stderr}");
    assert!(g.root.join("user/bin/alpha").is_file());
    assert!(!g.root.join("user/bin/beta").exists());
}

#[test]
fn registry_aliases_tags_search_and_approved_alias_install_uninstall() {
    let tmp = tempdir().unwrap();
    let curated = tmp.path().join("curated");
    let feed = tmp.path().join("feed");

    let jq_dir = curated.join("jq");
    fs::create_dir_all(jq_dir.join("bin")).unwrap();
    fs::write(jq_dir.join("bin/jq"), b"#!/bin/sh\necho jq\n").unwrap();
    fs::write(
        jq_dir.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "jqlang/jq"
name = "jq"
version = "1.0.0"
kind = "package"
aliases = ["jq"]
tags = ["json", "cli"]
[install]
bins = ["bin/jq"]
"#,
    )
    .unwrap();

    let tool_dir = curated.join("tool");
    fs::create_dir_all(tool_dir.join("bin")).unwrap();
    fs::write(tool_dir.join("bin/tool"), b"#!/bin/sh\necho tool\n").unwrap();
    fs::write(
        tool_dir.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "acme/tool"
name = "tool"
version = "1.0.0"
kind = "package"
aliases = ["tool"]
tags = ["cli"]
[install]
bins = ["bin/tool"]
"#,
    )
    .unwrap();

    fs::write(
        curated.join("aliases.toml"),
        "[aliases]\njq = \"jqlang/jq\"\n",
    )
    .unwrap();

    let index = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&curated)
        .arg("--out")
        .arg(&feed)
        .args(["--name", "alias-feed", "--aliases"])
        .arg(curated.join("aliases.toml"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        index.status.success(),
        "registry index failed: {}",
        String::from_utf8_lossy(&index.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&index.stdout).unwrap();
    assert_eq!(report["aliases_updated"], true);
    assert!(curated.join("aliases.toml").is_file());
    assert!(!feed.join("packages.json").exists());

    // Approved aliases list contains only the curated `jq` alias, never the
    // manifest-declared `tool` alias from `acme/tool`.
    let aliases_out = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "aliases", "--json"])
        .output()
        .unwrap();
    assert!(
        aliases_out.status.success(),
        "registry aliases failed: {}",
        String::from_utf8_lossy(&aliases_out.stderr)
    );
    let aliases: serde_json::Value = serde_json::from_slice(&aliases_out.stdout).unwrap();
    assert_eq!(aliases.as_array().unwrap().len(), 1);
    assert_eq!(aliases[0]["alias"], "jq");
    assert_eq!(aliases[0]["id"], "jqlang/jq");

    // Tags index lists tags with package counts and `search --tag` uses AND semantics.
    let tags_out = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "tags", "--json"])
        .output()
        .unwrap();
    assert!(
        tags_out.status.success(),
        "registry tags failed: {}",
        String::from_utf8_lossy(&tags_out.stderr)
    );
    let tags: serde_json::Value = serde_json::from_slice(&tags_out.stdout).unwrap();
    let tag_entries = tags.as_array().unwrap();
    assert_eq!(tag_entries.len(), 2);
    assert!(
        tag_entries
            .iter()
            .any(|entry| entry["tag"] == "cli" && entry["packages"].as_array().unwrap().len() == 2)
    );

    let search_cli = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "search", "--tag", "cli", "--json"])
        .output()
        .unwrap();
    assert!(search_cli.status.success());
    let hits: serde_json::Value = serde_json::from_slice(&search_cli.stdout).unwrap();
    assert_eq!(hits.as_array().unwrap().len(), 2);

    let search_json = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args([
            "registry", "search", "--tag", "cli", "--tag", "json", "--json",
        ])
        .output()
        .unwrap();
    assert!(search_json.status.success());
    let hits: serde_json::Value = serde_json::from_slice(&search_json.stdout).unwrap();
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["id"], "jqlang/jq");

    let invalid_tag = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "search", "--tag", "BAD_TAG"])
        .output()
        .unwrap();
    assert!(!invalid_tag.status.success());

    // `approve-alias` rejects conflicts without `--force`, supports reassignment, and `revoke-alias` removes it.
    let approve_other = Command::new(vget_bin())
        .args(["registry", "approve-alias"])
        .arg(&feed)
        .args(["tool2", "acme/tool"])
        .output()
        .unwrap();
    assert!(approve_other.status.success());
    let conflict = Command::new(vget_bin())
        .args(["registry", "approve-alias"])
        .arg(&feed)
        .args(["tool2", "jqlang/jq"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    let forced = Command::new(vget_bin())
        .args(["registry", "approve-alias"])
        .arg(&feed)
        .args(["tool2", "jqlang/jq", "--force"])
        .output()
        .unwrap();
    assert!(forced.status.success());
    let revoked = Command::new(vget_bin())
        .args(["registry", "revoke-alias"])
        .arg(&feed)
        .args(["tool2"])
        .output()
        .unwrap();
    assert!(revoked.status.success());
    let aliases_out = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "aliases", "--json"])
        .output()
        .unwrap();
    let aliases: serde_json::Value = serde_json::from_slice(&aliases_out.stdout).unwrap();
    assert_eq!(aliases.as_array().unwrap().len(), 1);

    // Approved alias installs and uninstalls cleanly; unapproved manifest aliases fail closed.
    let root = tmp.path().join("root");
    let install_jq = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&feed)
        .args(["-y", "install", "jq"])
        .output()
        .unwrap();
    assert!(
        install_jq.status.success(),
        "alias install failed: {}",
        String::from_utf8_lossy(&install_jq.stderr)
    );
    assert!(root.join("user/bin/jq").is_file());

    let unapproved = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&feed)
        .args(["-y", "install", "tool"])
        .output()
        .unwrap();
    assert!(!unapproved.status.success());
    let stderr = String::from_utf8_lossy(&unapproved.stderr);
    assert!(
        stderr.contains("tool") && stderr.contains("not approved"),
        "{stderr}"
    );

    let approve_tool = Command::new(vget_bin())
        .args(["registry", "approve-alias"])
        .arg(&feed)
        .args(["tool", "acme/tool"])
        .output()
        .unwrap();
    assert!(approve_tool.status.success());
    let install_tool = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&feed)
        .args(["-y", "install", "tool"])
        .output()
        .unwrap();
    assert!(
        install_tool.status.success(),
        "approved alias install failed: {}",
        String::from_utf8_lossy(&install_tool.stderr)
    );
    assert!(root.join("user/bin/tool").is_file());

    let uninstall_jq = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--registry")
        .arg(&feed)
        .args(["uninstall", "jq"])
        .output()
        .unwrap();
    assert!(
        uninstall_jq.status.success(),
        "alias uninstall failed: {}",
        String::from_utf8_lossy(&uninstall_jq.stderr)
    );
    assert!(!root.join("user/bin/jq").exists());
}

#[test]
fn registry_config_feeds_list_add_set_default_remove_and_default_install() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let curated = tmp.path().join("curated");
    let feed = tmp.path().join("feed");

    let pkg_dir = curated.join("alpha");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(pkg_dir.join("bin/alpha"), b"#!/bin/sh\necho alpha\n").unwrap();
    fs::write(
        pkg_dir.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "acme/alpha"
name = "alpha"
version = "1.0.0"
kind = "package"
[install]
bins = ["bin/alpha"]
"#,
    )
    .unwrap();
    let index = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&curated)
        .arg("--out")
        .arg(&feed)
        .args(["--name", "local-feed"])
        .output()
        .unwrap();
    assert!(
        index.status.success(),
        "registry index failed: {}",
        String::from_utf8_lossy(&index.stderr)
    );

    // Built-in default feed is listed as default before any configured feeds exist.
    let list_initial = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["registry", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        list_initial.status.success(),
        "registry list failed: {}",
        String::from_utf8_lossy(&list_initial.stderr)
    );
    let initial: serde_json::Value = serde_json::from_slice(&list_initial.stdout).unwrap();
    assert!(
        initial
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "vaelget" && entry["default"] == true)
    );

    let add = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["registry", "add", "local"])
        .arg(feed.to_str().unwrap())
        .arg("--default")
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "registry add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let cfg_path = root.join("user/config.toml");
    assert!(cfg_path.is_file());
    let cfg_text = fs::read_to_string(&cfg_path).unwrap();
    assert!(cfg_text.contains("name = \"local\""), "{cfg_text}");
    assert!(cfg_text.contains("default = true"), "{cfg_text}");

    let list_after_add = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["registry", "list", "--json"])
        .output()
        .unwrap();
    assert!(list_after_add.status.success());
    let entries: serde_json::Value = serde_json::from_slice(&list_after_add.stdout).unwrap();
    let local_entry = entries
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "local")
        .expect("configured feed listed");
    assert_eq!(local_entry["default"], true);

    // Installing without `--registry` uses the configured default feed.
    let install = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["-y", "install", "acme/alpha"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "default-feed install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(root.join("user/bin/alpha").is_file());

    // `set-default` switches to the built-in feed and clears conflicting feed defaults.
    let set_default = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["registry", "set-default", "vaelget"])
        .output()
        .unwrap();
    assert!(
        set_default.status.success(),
        "set-default failed: {}",
        String::from_utf8_lossy(&set_default.stderr)
    );
    let list_after_default = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["registry", "list", "--json"])
        .output()
        .unwrap();
    let entries: serde_json::Value = serde_json::from_slice(&list_after_default.stdout).unwrap();
    let builtin = entries
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "vaelget")
        .unwrap();
    assert_eq!(builtin["default"], true);
    assert_eq!(
        builtin["location"],
        "https://raw.githubusercontent.com/vaelworks/vaelget-feed/dev/feed"
    );
    let local_entry = entries
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "local")
        .unwrap();
    assert_eq!(local_entry["default"], false);

    // `remove` deletes the configured feed and clears default_feed when matching.
    let set_local = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["registry", "set-default", "local"])
        .output()
        .unwrap();
    assert!(set_local.status.success());
    let remove = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["registry", "remove", "local"])
        .output()
        .unwrap();
    assert!(
        remove.status.success(),
        "remove failed: {}",
        String::from_utf8_lossy(&remove.stderr)
    );
    let cfg_text = fs::read_to_string(&cfg_path).unwrap();
    assert!(!cfg_text.contains("name = \"local\""), "{cfg_text}");
    assert!(!cfg_text.contains("default_feed = \"local\""), "{cfg_text}");

    // Unknown names fail closed.
    assert!(
        !Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["registry", "remove", "local"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        !Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["registry", "set-default", "missing"])
            .status()
            .unwrap()
            .success()
    );

    // `--no-default-feed` and the environment switch hide/disable the built-in feed.
    let list_disabled = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--no-default-feed")
        .args(["registry", "list", "--json"])
        .output()
        .unwrap();
    assert!(list_disabled.status.success());
    let entries: serde_json::Value = serde_json::from_slice(&list_disabled.stdout).unwrap();
    assert!(entries.as_array().unwrap().is_empty(), "{entries}");

    let list_env_disabled = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
        .args(["registry", "list", "--json"])
        .output()
        .unwrap();
    assert!(list_env_disabled.status.success());
    let entries: serde_json::Value = serde_json::from_slice(&list_env_disabled.stdout).unwrap();
    assert!(entries.as_array().unwrap().is_empty(), "{entries}");
}

#[test]
fn registry_aliases_file_accepts_json_and_rejects_duplicates_invalid_or_unscoped() {
    let tmp = tempdir().unwrap();
    let curated = tmp.path().join("curated");
    let pkg_dir = curated.join("pkg");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(pkg_dir.join("bin/pkg"), b"#!/bin/sh\necho pkg\n").unwrap();
    fs::write(
        pkg_dir.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "jqlang/jq"
name = "jq"
version = "1.0.0"
kind = "package"
[install]
bins = ["bin/pkg"]
"#,
    )
    .unwrap();

    let aliases_json = curated.join("aliases.json");
    fs::write(&aliases_json, "{\"aliases\":{\"jq\":\"jqlang/jq\"}}\n").unwrap();
    let feed = tmp.path().join("feed");
    let index = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&curated)
        .arg("--out")
        .arg(&feed)
        .args(["--aliases"])
        .arg(&aliases_json)
        .output()
        .unwrap();
    assert!(
        index.status.success(),
        "aliases.json index failed: {}",
        String::from_utf8_lossy(&index.stderr)
    );
    let aliases = Command::new(vget_bin())
        .arg("--registry")
        .arg(&feed)
        .args(["registry", "aliases", "--json"])
        .output()
        .unwrap();
    assert!(aliases.status.success());
    let entries: serde_json::Value = serde_json::from_slice(&aliases.stdout).unwrap();
    assert_eq!(entries[0]["alias"], "jq");
    assert_eq!(entries[0]["id"], "jqlang/jq");

    for (name, content) in [
        ("dup.json", "{\"jq\":\"jqlang/jq\",\"jq\":\"acme/other\"}\n"),
        ("unscoped.json", "{\"jq\":\"jq\"}\n"),
        ("invalid-alias.json", "{\"Bad_Alias\":\"jqlang/jq\"}\n"),
        (
            "fallback-invalid.json",
            "{\"aliases\":{\"jq\":\"jqlang/jq\"},\"x\":\"a/b\"}\n",
        ),
    ] {
        let bad = tmp.path().join(name);
        fs::write(&bad, content).unwrap();
        let out = Command::new(vget_bin())
            .args(["registry", "index"])
            .arg(&curated)
            .arg("--out")
            .arg(tmp.path().join("feed-bad"))
            .args(["--aliases"])
            .arg(&bad)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{name} unexpectedly succeeded");
    }
}

#[test]
fn approved_alias_precedence_blocks_wrong_basename_uninstall() {
    let f = DependencyFixture::new();
    f.publish("other/tool", "1.0.0", &[], "");
    f.publish("acme/tool", "1.0.0", &[], "");
    f.ok(&[
        "registry",
        "approve-alias",
        f.registry.to_str().unwrap(),
        "tool",
        "acme/tool",
    ]);
    f.ok(&["-y", "install", "other/tool"]);
    assert!(f.root.join("user/bin/tool").is_file());

    let rejected = f.run(&["uninstall", "tool"]);
    assert!(!rejected.status.success());
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("approved alias"), "{stderr}");
    assert!(stderr.contains("acme/tool"), "{stderr}");
    assert!(stderr.contains("other/tool"), "{stderr}");
    assert!(
        f.root.join("user/bin/tool").is_file(),
        "other/tool must remain installed after fail-closed alias resolution"
    );
}

#[test]
fn configured_default_feed_aliases_work_with_default_feed_switches_disabled() {
    let f = DependencyFixture::new();
    f.publish("tool", "1.0.0", &[], "");
    f.ok(&[
        "registry",
        "approve-alias",
        f.registry.to_str().unwrap(),
        "tool",
        "acme/tool",
    ]);
    let add = Command::new(vget_bin())
        .arg("--root")
        .arg(&f.root)
        .args(["registry", "add", "local"])
        .arg(f.registry.to_str().unwrap())
        .arg("--default")
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "registry add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // Configured-feed alias resolution works with the CLI switch disabling only the built-in feed.
    f.ok(&["-y", "install", "acme/tool"]);
    assert!(f.root.join("user/bin/tool").is_file());
    let disabled_cli = Command::new(vget_bin())
        .arg("--root")
        .arg(&f.root)
        .arg("--no-default-feed")
        .args(["uninstall", "tool"])
        .env_remove("VAELGET_DISABLE_DEFAULT_FEED")
        .output()
        .unwrap();
    assert!(
        disabled_cli.status.success(),
        "--no-default-feed configured alias uninstall failed: {}",
        String::from_utf8_lossy(&disabled_cli.stderr)
    );
    assert!(!f.root.join("user/bin/tool").exists());

    // Same with the environment switch.
    f.ok(&["-y", "install", "acme/tool"]);
    assert!(f.root.join("user/bin/tool").is_file());
    let disabled_env = Command::new(vget_bin())
        .arg("--root")
        .arg(&f.root)
        .args(["uninstall", "tool"])
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
        .output()
        .unwrap();
    assert!(
        disabled_env.status.success(),
        "VAELGET_DISABLE_DEFAULT_FEED configured alias uninstall failed: {}",
        String::from_utf8_lossy(&disabled_env.stderr)
    );
    assert!(!f.root.join("user/bin/tool").exists());
}

#[test]
fn uninstall_deduplicates_alias_and_scoped_target_after_resolution() {
    let f = DependencyFixture::new();
    f.publish("tool", "1.0.0", &[], "");
    f.ok(&[
        "registry",
        "approve-alias",
        f.registry.to_str().unwrap(),
        "tool",
        "acme/tool",
    ]);
    f.ok(&["-y", "install", "tool"]);
    assert!(f.root.join("user/bin/tool").is_file());

    f.ok(&["-y", "uninstall", "tool", "acme/tool"]);
    assert!(!f.root.join("user/bin/tool").exists());
}

#[test]
fn local_commands_reject_inline_at_version_for_uninstall_verify_and_versions() {
    let f = DependencyFixture::new();
    f.publish("tool", "1.0.0", &[], "");
    f.ok(&["-y", "install", "acme/tool"]);
    assert!(f.root.join("user/bin/tool").is_file());

    let uninstall = f.run(&["uninstall", "acme/tool@1.0.0"]);
    assert!(!uninstall.status.success());
    let stderr = String::from_utf8_lossy(&uninstall.stderr);
    assert!(stderr.contains("--version"), "{stderr}");
    assert!(f.root.join("user/bin/tool").is_file());

    let verify = f.run(&["verify", "acme/tool@1.0.0"]);
    assert!(!verify.status.success());
    let stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(stderr.contains("@version"), "{stderr}");

    let versions = f.run(&["versions", "acme/tool@1.0.0"]);
    assert!(!versions.status.success());
    let stderr = String::from_utf8_lossy(&versions.stderr);
    assert!(stderr.contains("@version"), "{stderr}");
    assert!(f.root.join("user/bin/tool").is_file());
}

#[cfg(unix)]
#[test]
fn registry_index_rejects_symlinked_aliases_file_fail_closed() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let curated = tmp.path().join("curated");
    let pkg_dir = curated.join("pkg");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(pkg_dir.join("bin/pkg"), b"#!/bin/sh\necho pkg\n").unwrap();
    fs::write(
        pkg_dir.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "jqlang/jq"
name = "jq"
version = "1.0.0"
kind = "package"
[install]
bins = ["bin/pkg"]
"#,
    )
    .unwrap();
    let aliases_real = tmp.path().join("aliases.toml");
    fs::write(&aliases_real, "[aliases]\njq = \"jqlang/jq\"\n").unwrap();
    let aliases_link = tmp.path().join("aliases-link.toml");
    symlink(&aliases_real, &aliases_link).unwrap();

    let out = Command::new(vget_bin())
        .args(["registry", "index"])
        .arg(&curated)
        .arg("--out")
        .arg(tmp.path().join("feed"))
        .arg("--aliases")
        .arg(&aliases_link)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("non-symlink") || stderr.contains("aliases file"),
        "{stderr}"
    );
}

fn write_demand_color_manifest(dir: &std::path::Path) -> PathBuf {
    let manifest = dir.join("color-demo.toml");
    fs::write(
        &manifest,
        r#"schema_version = 1
[package]
id = "acme/color-demo"
name = "Color demo"
version = "1.2.3"
kind = "package"
[demands]
network = true
"#,
    )
    .unwrap();
    manifest
}

fn strip_color_env(cmd: &mut Command) -> &mut Command {
    cmd.env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("FORCE_COLOR")
        .env_remove("COLORTERM")
        .env_remove("WT_SESSION")
        .env_remove("TERM_PROGRAM")
        .env_remove("KONSOLE_VERSION")
        .env_remove("VTE_VERSION")
        .env_remove("TERM")
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
}

#[test]
fn demands_color_modes_emit_truecolor_ansi256_and_plain_text() {
    let tmp = tempdir().unwrap();
    let manifest = write_demand_color_manifest(tmp.path());

    // TrueColor when the terminal advertises 24-bit support.
    let mut truecolor_cmd = Command::new(vget_bin());
    strip_color_env(&mut truecolor_cmd);
    let truecolor = truecolor_cmd
        .args(["--color", "always", "demands"])
        .arg(&manifest)
        .env("COLORTERM", "truecolor")
        .env("TERM", "xterm-256color")
        .output()
        .unwrap();
    assert!(
        truecolor.status.success(),
        "truecolor demands failed: {}",
        String::from_utf8_lossy(&truecolor.stderr)
    );
    let truecolor_text = String::from_utf8_lossy(&truecolor.stdout);
    assert!(
        truecolor_text.contains("\x1b[38;2;168;85;247m"),
        "{truecolor_text:?}"
    );
    assert!(
        truecolor_text.contains("\x1b[38;2;251;191;36m"),
        "{truecolor_text:?}"
    );

    // 8-bit xterm-256 fallback without TrueColor capability signals.
    let mut ansi_cmd = Command::new(vget_bin());
    strip_color_env(&mut ansi_cmd);
    let ansi = ansi_cmd
        .args(["--color", "always", "demands"])
        .arg(&manifest)
        .env("TERM", "xterm-256color")
        .output()
        .unwrap();
    assert!(
        ansi.status.success(),
        "ansi256 demands failed: {}",
        String::from_utf8_lossy(&ansi.stderr)
    );
    let ansi_text = String::from_utf8_lossy(&ansi.stdout);
    assert!(ansi_text.contains("\x1b[38;5;135m"), "{ansi_text:?}");
    assert!(!ansi_text.contains("\x1b[38;2;"), "{ansi_text:?}");

    // `--color never` disables escapes even when color is advertised.
    let mut never_cmd = Command::new(vget_bin());
    strip_color_env(&mut never_cmd);
    let never = never_cmd
        .args(["--color", "never", "demands"])
        .arg(&manifest)
        .env("COLORTERM", "truecolor")
        .env("TERM", "xterm-256color")
        .output()
        .unwrap();
    assert!(never.status.success());
    let never_text = String::from_utf8_lossy(&never.stdout);
    assert!(!never_text.contains("\x1b["), "{never_text:?}");

    // `NO_COLOR` disables color in Auto mode for piped output.
    let mut no_color_cmd = Command::new(vget_bin());
    strip_color_env(&mut no_color_cmd);
    let no_color = no_color_cmd
        .args(["demands"])
        .arg(&manifest)
        .env("NO_COLOR", "1")
        .env("COLORTERM", "truecolor")
        .env("TERM", "xterm-256color")
        .output()
        .unwrap();
    assert!(no_color.status.success());
    let no_color_text = String::from_utf8_lossy(&no_color.stdout);
    assert!(!no_color_text.contains("\x1b["), "{no_color_text:?}");
    assert!(
        no_color_text.contains("downloads external upstream artifact(s)"),
        "{no_color_text}"
    );
}

#[test]
fn interactive_demand_prompt_does_not_repeat_category_listing() {
    let tmp = tempdir().unwrap();
    let pkg_dir = tmp.path().join("prompt-demo");
    fs::create_dir_all(pkg_dir.join("scripts")).unwrap();
    fs::write(
        pkg_dir.join("scripts/install.ts"),
        "export function install() {}\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("vpkg.toml"),
        r#"schema_version = 1
[package]
id = "acme/prompt-demo"
version = "1.0.0"
kind = "package"
[demands]
script = true
script_modules = ["vael:fs"]
[install]
script = "scripts/install.ts"
"#,
    )
    .unwrap();

    let root = tmp.path().join("root");
    let mut child = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args([
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "install",
            "--interactive",
        ])
        .arg(pkg_dir.join("vpkg.toml"))
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"n\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("[approval required]"), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("Accept these demands and continue? [y/N]:"),
        "{stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("Acceptance required for package demands:"),
        "non-JSON report must not repeat category listing:\n{stdout}"
    );
    assert_eq!(
        stdout.matches("privileged `vael:*` script modules").count(),
        1,
        "{stdout}"
    );
    assert!(
        !stdout.contains("  * script_modules"),
        "category bullet list should not be repeated:\n{stdout}"
    );
}

#[test]
fn list_alias_compact_json_pins_unpin_and_install_pin() {
    let f = DependencyFixture::new();
    // Missing DB: compact output is empty, JSON is an empty array.
    assert_eq!(f.ok(&["list", "-z"]), "");
    assert_eq!(f.ok(&["ls", "--compact"]), "");
    assert_eq!(f.ok(&["list", "--json"]).trim(), "[]");
    assert!(f.ok(&["list"]).contains("no installed packages"));

    f.publish("tool", "1.0.0", &[], "");
    f.publish("extra", "1.0.0", &[], "");
    f.ok(&["-y", "install", "acme/tool"]);
    f.ok(&["-y", "install", "acme/extra"]);

    assert_eq!(
        f.ok(&["ls", "-z"]),
        "acme/extra|1.0.0|user|false\nacme/tool|1.0.0|user|false\n"
    );
    assert_eq!(
        f.ok(&["list", "--compact"]),
        "acme/extra|1.0.0|user|false\nacme/tool|1.0.0|user|false\n"
    );
    let json = f.ok(&["--json", "list"]);
    let rows: serde_json::Value = serde_json::from_str(&json).unwrap();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["pinned"], false);
        assert!(row["id"].is_string());
        assert!(row["version"].is_string());
        assert!(row["scope"].is_string());
        assert!(row["kind"].is_string());
        assert!(row["source"].is_string());
        assert!(row["manifest_sha256"].is_string());
        assert!(row["installed_at"].is_string());
    }

    let pinned = f.ok(&["pin", "acme/tool"]);
    assert!(pinned.contains("pinned acme/tool 1.0.0"), "{pinned}");
    let pin_json = f.ok(&["--json", "pin", "acme/tool"]);
    let pin_obj: serde_json::Value = serde_json::from_str(&pin_json).unwrap();
    assert_eq!(
        pin_obj,
        serde_json::json!({
            "id": "acme/tool",
            "version": "1.0.0",
            "scope": "user",
            "pinned": true,
        })
    );
    assert!(f.ok(&["list"]).contains("acme/tool 1.0.0 (user) [pinned]"));
    assert!(f.ok(&["ls"]).contains("acme/tool 1.0.0 (user) [pinned]"));
    assert_eq!(
        f.ok(&["list", "-z"]),
        "acme/extra|1.0.0|user|false\nacme/tool|1.0.0|user|true\n"
    );
    let json = f.ok(&["--json", "list"]);
    let rows: serde_json::Value = serde_json::from_str(&json).unwrap();
    let tool = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "acme/tool")
        .unwrap();
    assert_eq!(tool["pinned"], true);

    // Multiple targets with --json emit an array.
    let multi = f.ok(&["--json", "pin", "acme/tool", "acme/extra"]);
    let multi: serde_json::Value = serde_json::from_str(&multi).unwrap();
    let arr = multi.as_array().expect("multi pin JSON is an array");
    assert_eq!(arr.len(), 2);
    assert!(arr.iter().all(|item| item["pinned"] == true));
    let unpinned_multi = f.ok(&["--json", "unpin", "acme/tool", "acme/extra"]);
    let unpinned_multi: serde_json::Value = serde_json::from_str(&unpinned_multi).unwrap();
    let arr = unpinned_multi
        .as_array()
        .expect("multi unpin JSON is an array");
    assert_eq!(arr.len(), 2);
    assert!(arr.iter().all(|item| item["pinned"] == false));
    assert_eq!(
        f.ok(&["list", "-z"]),
        "acme/extra|1.0.0|user|false\nacme/tool|1.0.0|user|false\n"
    );
    let unpinned = f.ok(&["unpin", "acme/extra"]);
    assert!(unpinned.contains("unpinned acme/extra 1.0.0"), "{unpinned}");

    // Missing packages fail closed for both pin and unpin.
    let missing_pin = f.run(&["pin", "acme/missing"]);
    assert!(!missing_pin.status.success());
    let missing_unpin = f.run(&["unpin", "acme/missing"]);
    assert!(!missing_unpin.status.success());

    // `--side-by-side` conflicts with `--pin`.
    f.publish("sbs", "1.0.0", &[], "");
    let conflict = f.run(&["install", "--side-by-side", "--pin", "acme/sbs"]);
    assert!(!conflict.status.success());

    // `install --pin` pins the singleton package immediately.
    f.publish("auto", "1.0.0", &[], "");
    f.ok(&["-y", "install", "--pin", "acme/auto"]);
    assert_eq!(
        f.ok(&["list", "-z"])
            .lines()
            .find(|line| line.starts_with("acme/auto|"))
            .unwrap(),
        "acme/auto|1.0.0|user|true"
    );
}

#[test]
fn outdated_pin_markers_and_upgrade_pin_skip_and_bypass() {
    let f = DependencyFixture::new();
    f.publish("alpha", "1.0.0", &[], "");
    f.publish("beta", "1.0.0", &[], "");
    f.ok(&["-y", "install", "--pin", "acme/alpha"]);
    f.ok(&["-y", "install", "acme/beta"]);

    f.publish("alpha", "1.1.0", &[], "");
    f.publish("beta", "1.1.0", &[], "");

    let outdated_human = f.ok(&["outdated"]);
    assert!(outdated_human.contains(" [pinned]"), "{outdated_human}");
    let alpha_line = outdated_human
        .lines()
        .find(|line| line.contains("acme/alpha"))
        .unwrap();
    assert!(alpha_line.contains("[pinned]"), "{alpha_line}");
    let beta_line = outdated_human
        .lines()
        .find(|line| line.contains("acme/beta"))
        .unwrap();
    assert!(!beta_line.contains("[pinned]"), "{beta_line}");

    let outdated_json = f.ok(&["--json", "outdated"]);
    let rows: serde_json::Value = serde_json::from_str(&outdated_json).unwrap();
    let alpha = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "acme/alpha")
        .unwrap();
    let beta = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "acme/beta")
        .unwrap();
    assert_eq!(alpha["pinned"], true);
    assert_eq!(beta["pinned"], false);

    // Explicit upgrade of a pinned package fails closed and suggests unpin/--ignore-pin.
    let blocked = f.run(&["upgrade", "acme/alpha"]);
    assert!(!blocked.status.success());
    let blocked_err = String::from_utf8_lossy(&blocked.stderr);
    assert!(blocked_err.contains("pinned"), "{blocked_err}");
    assert!(
        blocked_err.contains("vget unpin acme/alpha"),
        "{blocked_err}"
    );
    assert!(blocked_err.contains("--ignore-pin"), "{blocked_err}");
    assert_eq!(
        f.ok(&["list", "-z"])
            .lines()
            .find(|line| line.starts_with("acme/alpha|"))
            .unwrap(),
        "acme/alpha|1.0.0|user|true"
    );

    // `upgrade --all` skips pinned packages and upgrades unpinned ones.
    let up_all = f.ok(&["upgrade", "--all"]);
    assert!(
        up_all.contains("skipped pinned acme/alpha 1.0.0"),
        "{up_all}"
    );
    let list = f.ok(&["list", "-z"]);
    assert!(
        list.lines().any(|l| l == "acme/alpha|1.0.0|user|true"),
        "{list}"
    );
    assert!(
        list.lines().any(|l| l == "acme/beta|1.1.0|user|false"),
        "{list}"
    );

    // With only pinned packages outdated, the summary names the pinned count.
    f.publish("alpha", "1.2.0", &[], "");
    let up_pinned_only = f.ok(&["upgrade", "--all"]);
    assert!(
        up_pinned_only.contains("all unpinned packages up to date (1 pinned)"),
        "{up_pinned_only}"
    );
    assert!(
        up_pinned_only.contains("skipped pinned acme/alpha 1.0.0"),
        "{up_pinned_only}"
    );

    // `--ignore-pin` explicitly bypasses the pin for that invocation.
    f.ok(&["upgrade", "acme/alpha", "--ignore-pin"]);
    let list = f.ok(&["list", "-z"]);
    assert!(
        list.lines().any(|l| l == "acme/alpha|1.2.0|user|true"),
        "{list}"
    );
    f.ok(&["unpin", "acme/alpha"]);
    let list = f.ok(&["list", "-z"]);
    assert!(
        list.lines().any(|l| l == "acme/alpha|1.2.0|user|false"),
        "{list}"
    );
}

#[test]
fn pinned_dependency_blocks_transitive_upgrade_unless_ignore_pin() {
    let f = DependencyFixture::new();
    f.publish("base", "1.0.0", &[], "");
    f.publish("app", "1.0.0", &[("base", "^1.0")], "");
    f.ok(&["-y", "install", "acme/app"]);
    f.ok(&["pin", "acme/base"]);

    f.publish("base", "1.1.0", &[], "");
    f.publish("app", "1.1.0", &[("base", ">=1.1.0")], "");

    let blocked = f.run(&["upgrade", "acme/app"]);
    assert!(!blocked.status.success());
    let err = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        err.contains("dependency acme/base is pinned at 1.0.0"),
        "{err}"
    );
    assert!(err.contains("vget unpin acme/base"), "{err}");
    assert!(err.contains("--ignore-pin"), "{err}");
    let list = f.ok(&["list", "-z"]);
    assert!(
        list.lines().any(|l| l == "acme/app|1.0.0|user|false"),
        "{list}"
    );
    assert!(
        list.lines().any(|l| l == "acme/base|1.0.0|user|true"),
        "{list}"
    );

    f.ok(&["upgrade", "acme/app", "--ignore-pin"]);
    let list = f.ok(&["list", "-z"]);
    assert!(
        list.lines().any(|l| l == "acme/app|1.1.0|user|false"),
        "{list}"
    );
    assert!(
        list.lines().any(|l| l == "acme/base|1.1.0|user|true"),
        "{list}"
    );
}

#[cfg(unix)]
#[test]
fn exec_alias_x_runs_installed_binary() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let pkg_dir = tmp.path().join("pkg");
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    let bin = pkg_dir.join("bin/x-hello");
    fs::write(&bin, "#!/bin/sh\necho from-x-alias\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        pkg_dir.join("vpkg.toml"),
        "[package]\nid = \"acme/x-tool\"\nversion = \"1.0.0\"\n[install]\nbins = [\"bin/x-hello\"]\n",
    )
    .unwrap();
    let archive = tmp.path().join("x-tool.vpkg");
    assert!(
        Command::new(vget_bin())
            .args(["pack"])
            .arg(&pkg_dir)
            .arg("-o")
            .arg(&archive)
            .status()
            .unwrap()
            .success()
    );
    let install = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["install"])
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let via_exec = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["exec", "x-hello"])
        .output()
        .unwrap();
    assert!(via_exec.status.success());
    assert_eq!(
        String::from_utf8_lossy(&via_exec.stdout).trim(),
        "from-x-alias"
    );
    let via_x = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .args(["x", "x-hello"])
        .output()
        .unwrap();
    assert!(
        via_x.status.success(),
        "{}",
        String::from_utf8_lossy(&via_x.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&via_x.stdout).trim(),
        "from-x-alias"
    );
}

#[test]
fn sources_rename_aliases_and_global_flags_work() {
    let f = DependencyFixture::new();
    f.publish("tool", "1.0.0", &[], "");

    // Canonical `sources` command and `ls` alias, plus compatibility `registry` aliases.
    assert!(f.run(&["sources", "list"]).status.success());
    assert!(f.run(&["sources", "ls"]).status.success());
    assert!(f.run(&["source", "list"]).status.success());
    assert!(f.run(&["registry", "list"]).status.success());

    // Canonical `--source` global flag installs from the feed.
    let install = Command::new(vget_bin())
        .arg("--root")
        .arg(&f.root)
        .arg("--source")
        .arg(&f.registry)
        .arg("--no-default-source")
        .args(["-y", "install", "acme/tool"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(f.root.join("user/bin/tool").is_file());

    // `sources add` persists a named feed.
    let add = f.run(&["sources", "add", "corp", f.registry.to_str().unwrap()]);
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    let listed = f.ok(&["sources", "ls", "--json"]);
    let entries: serde_json::Value = serde_json::from_str(&listed).unwrap();
    assert!(
        entries
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "corp")
    );

    // Compatibility `--registry` and `--no-default-feed` still work.
    let compat = Command::new(vget_bin())
        .arg("--root")
        .arg(&f.root)
        .arg("--registry")
        .arg(&f.registry)
        .arg("--no-default-feed")
        .args(["registry", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        compat.status.success(),
        "{}",
        String::from_utf8_lossy(&compat.stderr)
    );
}

#[test]
fn narrow_terminal_help_wraps_and_indents_continuations() {
    let vget = vget_bin();
    let cases: Vec<(&PathBuf, Vec<&str>)> = vec![
        (&vget, vec!["--help"]),
        (&vget, vec!["-h"]),
        (&vget, vec!["install", "--help"]),
        (&vget, vec!["sources", "--help"]),
    ];
    for width in [50usize, 60, 80] {
        for (bin, args) in &cases {
            let output = Command::new(bin)
                .env("COLUMNS", width.to_string())
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{bin:?} {args:?} COLUMNS={width} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(
                !stdout.contains('\x1b'),
                "help emitted ANSI escapes: {stdout}"
            );
            let lines: Vec<&str> = stdout.lines().collect();
            let max_len = lines
                .iter()
                .map(|line| line.chars().count())
                .max()
                .unwrap_or(0);
            assert!(
                max_len <= 100,
                "{bin:?} {args:?} COLUMNS={width}: line exceeded 100 cols ({max_len})\n{stdout}"
            );
            let usage_index = lines
                .iter()
                .position(|line| line.starts_with("Usage:"))
                .expect("help includes Usage line");
            for line in &lines[usage_index + 1..] {
                if line.trim().is_empty() {
                    continue;
                }
                if line.starts_with(char::is_whitespace) {
                    continue;
                }
                // Section headings and help entries at column 0 are allowed; wrapped
                // description continuation lines must be indented under their entry.
                assert!(
                    line.ends_with(':') || line.starts_with("Usage:"),
                    "{bin:?} {args:?} COLUMNS={width}: unindented wrapped description line: {line:?}\n{stdout}"
                );
            }
            // Ensure narrow widths actually wrap at least one option/subcommand description.
            if width < 76 {
                assert!(
                    lines.iter().any(|line| line.starts_with("          ")),
                    "{bin:?} {args:?} COLUMNS={width}: expected next-line indented help"
                );
            }
        }
    }
}

fn write_fake_vpm(dir: &std::path::Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("fake-vpm.sh");
        fs::write(
            &script,
            "#!/bin/sh\n\
             {\n\
               printf 'CHAIN=%s\\n' \"$VAELGET_DELEGATION_CHAIN\"\n\
               for a in \"$@\"; do printf 'ARG=%s\\n' \"$a\"; done\n\
             } >> \"$FAKE_VPM_LOG\"\n\
             has_json=0\n\
             for a in \"$@\"; do [ \"$a\" = \"--json\" ] && has_json=1; done\n\
             if [ \"$has_json\" = \"1\" ]; then\n\
               printf '{\"provider\":\"fake\",\"code\":0,\"stdout\":\"fake-vpm-ok\\n\",\"stderr\":\"\"}\\n'\n\
             else\n\
               printf 'fake-vpm-ok\\n'\n\
             fi\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        script
    }
    #[cfg(windows)]
    {
        let script = dir.join("fake-vpm.cmd");
        fs::write(
            &script,
            r#"@echo off
setlocal EnableExtensions EnableDelayedExpansion
>>"%FAKE_VPM_LOG%" echo CHAIN=!VAELGET_DELEGATION_CHAIN!
call :fake_vpm_log %*
set "FAKE_VPM_HAS_JSON=0"
call :fake_vpm_check %*
if "%FAKE_VPM_HAS_JSON%"=="1" (
  echo {"provider":"fake","code":0,"stdout":"fake-vpm-ok\n","stderr":""}
) else (
  echo fake-vpm-ok
)
exit /b 0

:fake_vpm_log
if "%~1"=="" exit /b 0
>>"%FAKE_VPM_LOG%" echo ARG=%~1
shift
goto fake_vpm_log

:fake_vpm_check
if "%~1"=="" exit /b 0
if "%~1"=="--json" set "FAKE_VPM_HAS_JSON=1"
shift
goto fake_vpm_check
"#,
        )
        .unwrap();
        script
    }
}

fn vget_without_root(
    tmp: &std::path::Path,
    args: &[&str],
    envs: &[(&str, String)],
) -> std::process::Output {
    let home = tmp.join("delegation-home");
    fs::create_dir_all(&home).unwrap();
    let mut cmd = Command::new(vget_bin());
    isolate_host_env(&mut cmd, &home, &home.join("vael-data"));
    cmd.env_remove("VAELGET_DELEGATION_CHAIN");
    cmd.env_remove("VAELGET_PROVIDER");
    cmd.env_remove("VAELGET_VPM_BIN");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.args(args);
    cmd.output().unwrap()
}

fn publish_shared_preference_meta(f: &DependencyFixture) -> PathBuf {
    let meta = f.tmp.path().join("shared-meta.toml");
    fs::write(
        &meta,
        r#"
schema_version = 1
[package]
id = "acme/shared-meta"
version = "1.0.0"
kind = "meta"

[[targets]]
os = "any"
arch = "any"
package = "acme/nativepkg"
version = "^1.0"

[[targets]]
os = "any"
arch = "any"
[targets.ospm]
provider = "apt"
package = "shared-pkg"
"#,
    )
    .unwrap();
    f.ok(&[
        "registry",
        "publish",
        f.registry.to_str().unwrap(),
        meta.to_str().unwrap(),
    ]);
    meta
}

fn vget_delegation_with_root(
    f: &DependencyFixture,
    args: &[&str],
    envs: &[(&str, String)],
) -> std::process::Output {
    let home = f.tmp.path().join("delegation-home");
    fs::create_dir_all(&home).unwrap();
    let mut cmd = Command::new(vget_bin());
    isolate_host_env(&mut cmd, &home, &home.join("vael-data"));
    cmd.arg("--root")
        .arg(&f.root)
        .arg("--registry")
        .arg(&f.registry);
    cmd.env_remove("VAELGET_DELEGATION_CHAIN");
    cmd.env_remove("VAELGET_PROVIDER");
    cmd.env_remove("VAELGET_VPM_BIN");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.args(args);
    cmd.output().unwrap()
}

#[test]
fn meta_preference_native_default_and_vpm_delegation_work_end_to_end() {
    let f = DependencyFixture::new();
    f.publish("nativepkg", "1.0.0", &[], "");
    publish_shared_preference_meta(&f);
    let script = write_fake_vpm(f.tmp.path());
    let log = f.tmp.path().join("vpm.log");

    // Default NativeFirst installs the native .vpkg target inside --root.
    f.ok(&["install", "acme/shared-meta"]);
    assert!(f.root.join("user/bin/nativepkg").is_file());

    // `--provider apt` selects the OSPM target and delegates to vpm without --root.
    let out = vget_without_root(
        f.tmp.path(),
        &[
            "--registry",
            f.registry.to_str().unwrap(),
            "install",
            "--provider",
            "apt",
            "--yes",
            "acme/shared-meta",
        ],
        &[
            ("VAELGET_VPM_BIN", script.to_string_lossy().into_owned()),
            ("FAKE_VPM_LOG", log.to_string_lossy().into_owned()),
        ],
    );
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let logged = fs::read_to_string(&log).unwrap();
    assert!(logged.contains("ARG=--scope"), "{logged}");
    assert!(logged.contains("ARG=user"), "{logged}");
    assert!(logged.contains("ARG=install"), "{logged}");
    assert!(logged.contains("ARG=apt:shared-pkg"), "{logged}");
    assert!(
        logged.contains("CHAIN=vget:acme/shared-meta->apt:shared-pkg"),
        "{logged}"
    );

    // `VAELGET_PROVIDER=apt` behaves like `--provider apt` with structured JSON output.
    let _ = fs::remove_file(&log);
    let out = vget_without_root(
        f.tmp.path(),
        &[
            "--json",
            "--registry",
            f.registry.to_str().unwrap(),
            "install",
            "--yes",
            "acme/shared-meta",
        ],
        &[
            ("VAELGET_VPM_BIN", script.to_string_lossy().into_owned()),
            ("FAKE_VPM_LOG", log.to_string_lossy().into_owned()),
            ("VAELGET_PROVIDER", "apt".to_owned()),
        ],
    );
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["delegated_to"], "vpm");
    assert_eq!(parsed["provider"], "apt");
    assert_eq!(parsed["package"], "shared-pkg");
    assert_eq!(parsed["code"], 0);
    assert!(parsed["stdout"].as_str().unwrap().contains("fake-vpm-ok"));

    // `vget plan` displays the planned vpm delegation without spawning vpm.
    let plan = vget_without_root(
        f.tmp.path(),
        &[
            "--json",
            "--registry",
            f.registry.to_str().unwrap(),
            "plan",
            "--provider",
            "apt",
            "acme/shared-meta",
        ],
        &[],
    );
    assert!(
        plan.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&plan.stdout),
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan_json: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan_json["delegated_to"], "vpm");
    assert_eq!(plan_json["provider"], "apt");
    assert_eq!(plan_json["package"], "shared-pkg");

    // `registry resolve` honors provider preference.
    let native_resolve = f.ok(&[
        "--os",
        "linux",
        "--arch",
        "x86_64",
        "registry",
        "resolve",
        "acme/shared-meta",
    ]);
    assert!(native_resolve.contains("nativepkg"), "{native_resolve}");
    let ospm_resolve = f.ok(&[
        "--os",
        "linux",
        "--arch",
        "x86_64",
        "registry",
        "resolve",
        "acme/shared-meta",
        "--provider",
        "apt",
    ]);
    assert!(ospm_resolve.contains("shared-pkg"), "{ospm_resolve}");
}

#[test]
fn meta_ospm_delegation_rejects_root_missing_vpm_and_loops() {
    let f = DependencyFixture::new();
    f.publish("nativepkg", "1.0.0", &[], "");
    publish_shared_preference_meta(&f);
    let script = write_fake_vpm(f.tmp.path());
    let log = f.tmp.path().join("vpm.log");
    let delegation_env = [
        ("VAELGET_VPM_BIN", script.to_string_lossy().into_owned()),
        ("FAKE_VPM_LOG", log.to_string_lossy().into_owned()),
    ];

    // --root refuses OSPM delegation and never invokes vpm.
    let rooted = vget_delegation_with_root(
        &f,
        &["install", "--provider", "apt", "--yes", "acme/shared-meta"],
        &delegation_env,
    );
    assert!(!rooted.status.success());
    let stderr = String::from_utf8_lossy(&rooted.stderr);
    assert!(
        stderr.contains("cannot delegate OS package manager apt:shared-pkg to vpm with --root"),
        "{stderr}"
    );
    assert!(!log.exists());

    // --root plan refuses to emit a host-modifying OSPM delegation and never invokes vpm.
    let rooted_plan = vget_delegation_with_root(
        &f,
        &["plan", "--provider", "apt", "acme/shared-meta"],
        &delegation_env,
    );
    assert!(!rooted_plan.status.success());
    let stderr = String::from_utf8_lossy(&rooted_plan.stderr);
    assert!(
        stderr.contains("cannot delegate OS package manager apt:shared-pkg to vpm with --root"),
        "{stderr}"
    );
    assert!(!log.exists());

    // --root apply on an OSPM profile refuses and never invokes vpm.
    let ospm_profile = f.tmp.path().join("ospm-root-apply.toml");
    fs::write(
        &ospm_profile,
        r#"
[machine]
id = "machine/ospm-root-guard"
[[packages]]
id = "acme/shared-pkg"
source = { type = "ospm", provider = "apt", package = "shared-pkg" }
ensure = "present"
"#,
    )
    .unwrap();
    let rooted_apply = vget_delegation_with_root(
        &f,
        &["--json", "apply", ospm_profile.to_str().unwrap(), "--yes"],
        &delegation_env,
    );
    assert!(!rooted_apply.status.success());
    let stderr = String::from_utf8_lossy(&rooted_apply.stderr);
    assert!(
        stderr.contains("cannot execute OS package manager apt with --root"),
        "{stderr}"
    );
    assert!(!log.exists());

    // Missing vpm reports the exact missing-binary requirement.
    let missing = vget_without_root(
        f.tmp.path(),
        &[
            "--registry",
            f.registry.to_str().unwrap(),
            "install",
            "--provider",
            "apt",
            "--yes",
            "acme/shared-meta",
        ],
        &[(
            "VAELGET_VPM_BIN",
            f.tmp
                .path()
                .join("does-not-exist")
                .to_string_lossy()
                .into_owned(),
        )],
    );
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("vpm not found on PATH"), "{stderr}");
    assert!(
        stderr.contains("`vpm` is required to install acme/shared-meta via apt:shared-pkg"),
        "{stderr}"
    );

    // Pre-seeded active hop fails closed with a loop error.
    let looped = vget_without_root(
        f.tmp.path(),
        &[
            "--registry",
            f.registry.to_str().unwrap(),
            "install",
            "--provider",
            "apt",
            "--yes",
            "acme/shared-meta",
        ],
        &[
            ("VAELGET_VPM_BIN", script.to_string_lossy().into_owned()),
            ("FAKE_VPM_LOG", log.to_string_lossy().into_owned()),
            (
                "VAELGET_DELEGATION_CHAIN",
                "vget:acme/shared-meta->apt:shared-pkg".to_owned(),
            ),
        ],
    );
    assert!(!looped.status.success());
    assert!(
        String::from_utf8_lossy(&looped.stderr).contains("delegation loop detected"),
        "{}",
        String::from_utf8_lossy(&looped.stderr)
    );
    assert!(!log.exists());

    // Four active hops hit the nesting limit on the fifth.
    let nested = vget_without_root(
        f.tmp.path(),
        &[
            "--registry",
            f.registry.to_str().unwrap(),
            "install",
            "--provider",
            "apt",
            "--yes",
            "acme/shared-meta",
        ],
        &[
            ("VAELGET_VPM_BIN", script.to_string_lossy().into_owned()),
            ("FAKE_VPM_LOG", log.to_string_lossy().into_owned()),
            ("VAELGET_DELEGATION_CHAIN", "h1,h2,h3,h4".to_owned()),
        ],
    );
    assert!(!nested.status.success());
    assert!(
        String::from_utf8_lossy(&nested.stderr).contains("delegation nesting limit (4) exceeded"),
        "{}",
        String::from_utf8_lossy(&nested.stderr)
    );
    assert!(!log.exists());
}

#[test]
fn shell_help_and_completions_hide_completion_and_support_aliases() {
    let help = Command::new(vget_bin()).args(["--help"]).output().unwrap();
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("shell"), "{help_out}");
    assert!(!help_out.contains("completion"), "{help_out}");

    let shell_help = Command::new(vget_bin())
        .args(["shell", "--help"])
        .output()
        .unwrap();
    assert!(shell_help.status.success());
    let shell_help_out = String::from_utf8_lossy(&shell_help.stdout);
    for command in ["hook", "activate", "deactivate"] {
        assert!(shell_help_out.contains(command), "{shell_help_out}");
    }
    assert!(!shell_help_out.contains("completion"), "{shell_help_out}");

    for (args, needle) in [
        (vec!["shell", "completion", "bash"], "complete -W"),
        (vec!["shell", "completions", "zsh"], "#compdef vget"),
        (vec!["shell", "completions", "fish"], "complete -c vget"),
        (
            vec!["shell", "completions", "pwsh"],
            "Register-ArgumentCompleter",
        ),
        (vec!["completion", "bash"], "complete -W"),
    ] {
        let out = Command::new(vget_bin()).args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(needle), "{args:?}: {stdout}");
        assert!(stdout.contains("shell"), "{args:?}: {stdout}");
        assert!(!stdout.contains("completion"), "{args:?}: {stdout}");
    }
}

#[test]
fn shell_hook_renders_all_shells_and_shims_option() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("sandbox");
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    for (shell, needle) in [
        ("bash", "PROMPT_COMMAND"),
        ("zsh", "add-zsh-hook chpwd"),
        ("fish", "--on-variable PWD"),
        ("powershell", "function global:prompt"),
        ("nushell", "hooks.env_change.PWD"),
    ] {
        let out = Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .args(["shell", "hook", shell])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{shell}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(needle), "{shell}: {text}");
        assert!(
            text.contains(&format!("vget shell activate {shell} --hook")),
            "{shell}: {text}"
        );
    }

    let sh = Command::new(vget_bin())
        .args(["shell", "hook", "sh"])
        .output()
        .unwrap();
    assert!(!sh.status.success());

    let with_shims = Command::new(vget_bin())
        .arg("--root")
        .arg(&root)
        .arg("--project")
        .arg(&project)
        .args(["shell", "hook", "bash", "--shims"])
        .output()
        .unwrap();
    assert!(
        with_shims.status.success(),
        "{}",
        String::from_utf8_lossy(&with_shims.stderr)
    );
    let shims_out = String::from_utf8_lossy(&with_shims.stdout);
    let expected_shims = root.join("vael").join("shims");
    assert!(
        shims_out.contains(&expected_shims.to_string_lossy().to_string()),
        "{shims_out}"
    );
}

fn apply_bash_activation_diff(env: &mut std::collections::BTreeMap<String, String>, script: &str) {
    for line in script.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            let (key, raw) = rest.split_once('=').expect("export assignment");
            let inner = raw
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or_else(|| panic!("expected single-quoted value in {line:?}"));
            let value = inner.replace("'\\''", "'");
            env.insert(key.to_owned(), value);
        } else if let Some(key) = line.strip_prefix("unset ") {
            env.remove(key.trim());
        } else {
            panic!("unexpected activation line: {line:?}");
        }
    }
}

fn run_vget_shell(
    root: &std::path::Path,
    cwd: &std::path::Path,
    env: &std::collections::BTreeMap<String, String>,
    args: &[&str],
) -> std::process::Output {
    let mut cmd = Command::new(vget_bin());
    cmd.arg("--root").arg(root);
    cmd.args(args);
    cmd.current_dir(cwd);
    cmd.env_clear();
    #[cfg(windows)]
    if let Some(sr) = std::env::var_os("SYSTEMROOT") {
        cmd.env("SYSTEMROOT", sr);
    }
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.output().unwrap()
}

#[test]
fn shell_activate_deactivate_and_hook_restore_exact_host_state() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let project_a = tmp.path().join("project-a");
    let project_b = tmp.path().join("project-b");
    let outside = tmp.path().join("outside");
    let home = tmp.path().join("home");
    for dir in [&project_a, &project_b, &outside, &home] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::create_dir_all(project_a.join(".vael")).unwrap();
    fs::create_dir_all(project_b.join(".vael")).unwrap();

    let install_variant = |version: &str| {
        format!(
            "[[install.env]]\nkey = \"PROJECT_MARKER\"\nvalue = \"{version}\"\n[[install.env]]\nkey = \"OVERRIDE_TEST\"\nvalue = \"pkg-{version}\"\n"
        )
    };
    let pkg_a = scope_fixture(
        &tmp.path().join("pkg-a"),
        "1.0.0",
        &install_variant("1.0.0"),
        "env = true",
    );
    let pkg_b = scope_fixture(
        &tmp.path().join("pkg-b"),
        "2.0.0",
        &install_variant("2.0.0"),
        "env = true",
    );
    scope_run(&project_a, &root, &["install", pkg_a.to_str().unwrap()]);
    scope_run(&project_b, &root, &["install", pkg_b.to_str().unwrap()]);

    let path_sep = if cfg!(windows) { ';' } else { ':' };
    let host_path = format!("/usr/local/bin{path_sep}/usr/bin");
    let mut host_env = std::collections::BTreeMap::new();
    host_env.insert("PATH".to_owned(), host_path.clone());
    host_env.insert("HOME".to_owned(), home.to_string_lossy().into_owned());
    host_env.insert("OVERRIDE_TEST".to_owned(), "host".to_owned());
    let mut env = host_env.clone();

    // Enter project A from its directory through the hook path.
    let out = run_vget_shell(
        &root,
        &project_a,
        &env,
        &["shell", "activate", "bash", "--hook"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    apply_bash_activation_diff(&mut env, &String::from_utf8_lossy(&out.stdout));
    let path_a = root
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("scope-fixture")
        .join("1.0.0")
        .join("bin")
        .to_string_lossy()
        .into_owned();
    assert!(
        env["PATH"].starts_with(&format!("{path_a}{path_sep}")),
        "{}",
        env["PATH"]
    );
    assert!(env["PATH"].ends_with(&host_path));
    assert_eq!(env.get("PROJECT_MARKER").map(String::as_str), Some("1.0.0"));
    assert_eq!(
        env.get("OVERRIDE_TEST").map(String::as_str),
        Some("pkg-1.0.0")
    );
    assert!(env.contains_key("__VGET_PREV_TOOL_PATHS"));
    assert!(env.contains_key("__VGET_PREV_MANAGED_ENV"));

    // Re-entering the same project emits an empty diff.
    let again = run_vget_shell(
        &root,
        &project_a,
        &env,
        &["shell", "activate", "bash", "--hook"],
    );
    assert!(again.status.success());
    assert!(
        String::from_utf8_lossy(&again.stdout).trim().is_empty(),
        "{}",
        String::from_utf8_lossy(&again.stdout)
    );

    // Switch to project B.
    let switch = run_vget_shell(
        &root,
        &project_b,
        &env,
        &["shell", "activate", "bash", "--hook"],
    );
    assert!(
        switch.status.success(),
        "{}",
        String::from_utf8_lossy(&switch.stderr)
    );
    apply_bash_activation_diff(&mut env, &String::from_utf8_lossy(&switch.stdout));
    let path_b = root
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("scope-fixture")
        .join("2.0.0")
        .join("bin")
        .to_string_lossy()
        .into_owned();
    assert!(
        env["PATH"].starts_with(&format!("{path_b}{path_sep}")),
        "{}",
        env["PATH"]
    );
    assert!(!env["PATH"].contains(&path_a), "{}", env["PATH"]);
    assert_eq!(env.get("PROJECT_MARKER").map(String::as_str), Some("2.0.0"));
    assert_eq!(
        env.get("OVERRIDE_TEST").map(String::as_str),
        Some("pkg-2.0.0")
    );

    // Leave to a directory outside any project: exact host PATH/env restored.
    let leave = run_vget_shell(
        &root,
        &outside,
        &env,
        &["shell", "activate", "bash", "--hook"],
    );
    assert!(
        leave.status.success(),
        "{}",
        String::from_utf8_lossy(&leave.stderr)
    );
    apply_bash_activation_diff(&mut env, &String::from_utf8_lossy(&leave.stdout));
    assert_eq!(env, host_env);

    // Convenience `deactivate` subcommand also restores exactly.
    let enter = run_vget_shell(
        &root,
        &project_a,
        &env,
        &["shell", "activate", "bash", "--hook"],
    );
    assert!(enter.status.success());
    apply_bash_activation_diff(&mut env, &String::from_utf8_lossy(&enter.stdout));
    let deactivate = run_vget_shell(&root, &project_a, &env, &["shell", "deactivate", "bash"]);
    assert!(
        deactivate.status.success(),
        "{}",
        String::from_utf8_lossy(&deactivate.stderr)
    );
    apply_bash_activation_diff(&mut env, &String::from_utf8_lossy(&deactivate.stdout));
    assert_eq!(env, host_env);
}

fn pack_payload_package(dir: &std::path::Path, id: &str, version: &str) -> PathBuf {
    fs::create_dir_all(dir.join("files")).unwrap();
    fs::write(dir.join("files/payload"), version).unwrap();
    let manifest = dir.join("vpkg.toml");
    fs::write(
        &manifest,
        format!(
            "schema_version = 1\n[package]\nid = \"{id}\"\nname = \"Hello\"\nversion = \"{version}\"\nkind = \"package\"\n[demands]\nenv = true\n[[install.files]]\nsrc = \"payload\"\nroot = \"data\"\ndest = \"payload\"\n[[install.env]]\nkey = \"FROM_PACKAGE\"\nvalue = \"{version}\"\n"
        ),
    )
    .unwrap();
    let package = dir.join("package.vpkg");
    let out = Command::new(vget_bin())
        .args(["pack"])
        .arg(dir)
        .arg("-o")
        .arg(&package)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    package
}

fn apply_nushell_activation_diff(
    env: &mut std::collections::BTreeMap<String, String>,
    payload: &str,
) {
    let delta: serde_json::Value =
        serde_json::from_str(payload).expect("nushell delta must be valid JSON");
    let sep = if cfg!(windows) { ';' } else { ':' };
    if let Some(set) = delta["set"].as_object() {
        for (key, value) in set {
            if key.eq_ignore_ascii_case("PATH") {
                let joined = value
                    .as_array()
                    .expect("PATH must be a JSON array")
                    .iter()
                    .map(|part| part.as_str().expect("PATH entries must be strings"))
                    .collect::<Vec<_>>()
                    .join(&sep.to_string());
                env.insert("PATH".to_owned(), joined);
            } else {
                env.insert(
                    key.clone(),
                    value
                        .as_str()
                        .expect("set values must be strings")
                        .to_owned(),
                );
            }
        }
    }
    for key in delta["unset"].as_array().expect("unset must be an array") {
        env.remove(key.as_str().expect("unset entries must be strings"));
    }
}

#[test]
fn shell_activate_nushell_json_emits_structured_enter_switch_leave_deltas() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let project_a = tmp.path().join("project-a");
    let project_b = tmp.path().join("project-b");
    let outside = tmp.path().join("outside");
    let home = tmp.path().join("home");
    for dir in [&project_a, &project_b, &outside, &home] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::create_dir_all(project_a.join(".vael")).unwrap();
    fs::create_dir_all(project_b.join(".vael")).unwrap();

    let install = |version: &str| {
        format!(
            "[[install.env]]\nkey = \"PROJECT_MARKER\"\nvalue = \"{version}\"\n[[install.env]]\nkey = \"OVERRIDE_TEST\"\nvalue = \"pkg-{version}\"\n"
        )
    };
    let pkg_a = scope_fixture(
        &tmp.path().join("pkg-a"),
        "1.0.0",
        &install("1.0.0"),
        "env = true",
    );
    let pkg_b = scope_fixture(
        &tmp.path().join("pkg-b"),
        "2.0.0",
        &install("2.0.0"),
        "env = true",
    );
    scope_run(&project_a, &root, &["install", pkg_a.to_str().unwrap()]);
    scope_run(&project_b, &root, &["install", pkg_b.to_str().unwrap()]);

    let path_sep = if cfg!(windows) { ';' } else { ':' };
    let host_path = format!("/usr/local/bin{path_sep}/usr/bin");
    let mut host_env = std::collections::BTreeMap::new();
    host_env.insert("PATH".to_owned(), host_path.clone());
    host_env.insert("HOME".to_owned(), home.to_string_lossy().into_owned());
    host_env.insert("OVERRIDE_TEST".to_owned(), "host".to_owned());
    let mut env = host_env.clone();

    let delta_json = |cwd: &std::path::Path,
                      env: &std::collections::BTreeMap<String, String>|
     -> serde_json::Value {
        let out = run_vget_shell(
            &root,
            cwd,
            env,
            &["--json", "shell", "activate", "nushell", "--hook"],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let enter = delta_json(&project_a, &env);
    let path_a = root
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("scope-fixture")
        .join("1.0.0")
        .join("bin")
        .to_string_lossy()
        .into_owned();
    assert_eq!(enter["set"]["PATH"][0], path_a.as_str());
    assert_eq!(enter["set"]["PROJECT_MARKER"], "1.0.0");
    assert_eq!(enter["set"]["OVERRIDE_TEST"], "pkg-1.0.0");
    assert!(enter["unset"].as_array().unwrap().is_empty());
    apply_nushell_activation_diff(&mut env, &enter.to_string());
    assert!(env["PATH"].starts_with(&format!("{path_a}{path_sep}")));
    assert_eq!(env.get("PROJECT_MARKER").map(String::as_str), Some("1.0.0"));

    let again = delta_json(&project_a, &env);
    assert!(again["set"].as_object().unwrap().is_empty(), "{again}");
    assert!(again["unset"].as_array().unwrap().is_empty(), "{again}");

    let switch = delta_json(&project_b, &env);
    let path_b = root
        .join("vael")
        .join("installs")
        .join("vpkg")
        .join("acme")
        .join("scope-fixture")
        .join("2.0.0")
        .join("bin")
        .to_string_lossy()
        .into_owned();
    assert_eq!(switch["set"]["PATH"][0], path_b.as_str());
    apply_nushell_activation_diff(&mut env, &switch.to_string());
    assert!(env["PATH"].starts_with(&format!("{path_b}{path_sep}")));
    assert_eq!(env.get("PROJECT_MARKER").map(String::as_str), Some("2.0.0"));

    let leave = delta_json(&outside, &env);
    let unset: Vec<&str> = leave["unset"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(unset.contains(&"PROJECT_MARKER"), "{leave}");
    assert!(unset.contains(&"__VGET_PREV_TOOL_PATHS"), "{leave}");
    assert_eq!(
        leave["set"]["PATH"],
        serde_json::json!(["/usr/local/bin", "/usr/bin"])
    );
    apply_nushell_activation_diff(&mut env, &leave.to_string());
    assert_eq!(env, host_env);
}

#[test]
fn shell_hook_nushell_and_powershell_idempotence_guards() {
    let nu = Command::new(vget_bin())
        .args(["shell", "hook", "nushell"])
        .output()
        .unwrap();
    assert!(
        nu.status.success(),
        "{}",
        String::from_utf8_lossy(&nu.stderr)
    );
    let nu = String::from_utf8_lossy(&nu.stdout);
    for needle in [
        "def --env _vget_hook []",
        "load-env $delta.set",
        "hide-env -i $k",
        "__VGET_HOOK_REGISTERED",
        "vget shell activate nushell --hook --json",
    ] {
        assert!(nu.contains(needle), "missing {needle:?}: {nu}");
    }
    assert!(nu.ends_with("_vget_hook\n"), "{nu}");

    let ps = Command::new(vget_bin())
        .args(["shell", "hook", "powershell"])
        .output()
        .unwrap();
    assert!(
        ps.status.success(),
        "{}",
        String::from_utf8_lossy(&ps.stderr)
    );
    let ps = String::from_utf8_lossy(&ps.stdout);
    assert!(
        ps.contains(
            "if (-not (Get-Variable -Scope Global -Name _vget_original_prompt -ErrorAction SilentlyContinue))"
        ),
        "{ps}"
    );
    assert!(
        ps.contains("$global:_vget_original_prompt = $function:prompt"),
        "{ps}"
    );
}

#[test]
fn vaelenv_apply_without_scope_resumes_from_project_store() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let project = tmp.path().join("project");
    fs::create_dir_all(project.join("files")).unwrap();
    fs::write(project.join("files/payload"), "reboot-payload").unwrap();
    fs::write(
        project.join("vpkg.toml"),
        "schema_version = 1\n[package]\nid = \"acme/reboot-vaelenv\"\nname = \"Reboot vaelenv\"\nversion = \"1.0.0\"\nkind = \"package\"\n[install]\nreboot_required = true\nreboot_reason = \"driver update\"\n[[install.files]]\nsrc = \"payload\"\nroot = \"data\"\ndest = \"payload\"\n",
    )
    .unwrap();
    let package = project.join("reboot.vpkg");
    let packed = Command::new(vget_bin())
        .args(["pack"])
        .arg(&project)
        .arg("-o")
        .arg(&package)
        .output()
        .unwrap();
    assert!(
        packed.status.success(),
        "{}",
        String::from_utf8_lossy(&packed.stderr)
    );
    fs::write(
        project.join("vaelenv.yaml"),
        "packages:\n  - id: \"acme/reboot-vaelenv\"\n    path: ./reboot.vpkg\n",
    )
    .unwrap();

    let run = |args: &[&str]| {
        Command::new(vget_bin())
            .arg("--root")
            .arg(&root)
            .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
            .args(args)
            .current_dir(&project)
            .output()
            .unwrap()
    };

    let applied = dsc_json(run(&["--json", "-y", "apply"]), 3);
    assert_eq!(applied["status"], "reboot_required");
    assert_eq!(applied["remaining_steps"], 0);
    let id = applied["run_id"].as_str().unwrap();
    assert!(!root.join("user/state.sqlite").exists());
    assert!(root.join("vael/projects").is_dir());
    let resume_command = applied["resume_command"].as_str().unwrap();
    assert!(
        resume_command.contains(if cfg!(windows) {
            "'--scope' 'project'"
        } else {
            "--scope project"
        }),
        "{resume_command}"
    );
    assert!(resume_command.contains("--project"), "{resume_command}");
    let canonical_project = fs::canonicalize(&project).unwrap_or_else(|_| project.clone());
    let canonical_str = canonical_project.to_string_lossy();
    let canonical_stripped = canonical_str
        .strip_prefix(r"\\?\")
        .unwrap_or(&canonical_str);
    assert!(
        resume_command.contains(project.to_string_lossy().as_ref())
            || resume_command.contains(canonical_stripped),
        "{resume_command}"
    );

    // Manual resume from the project directory with no --scope and no profile.
    let resumed = dsc_json(
        run(&[
            "--json",
            "apply",
            "--resume",
            id,
            "--ignore-reboot-barrier",
            "-y",
        ]),
        0,
    );
    assert_eq!(resumed["status"], "converged");
    let installed = root.join("vael/installs/vpkg/acme/reboot-vaelenv/1.0.0/data/payload");
    assert!(installed.is_file(), "missing {}", installed.display());
}

#[test]
fn vaelenv_files_apply_and_validate_packages_only_in_project_scope() {
    let tmp = tempdir().unwrap();

    for filename in ["vaelenv.yaml", "vaelenv.toml", "vaelenv.ts"] {
        for mode in ["explicit", "zero-arg"] {
            let label = format!("{}-{}", filename.replace('.', "-"), mode);
            let project = tmp.path().join(format!("project-{label}"));
            let root = tmp.path().join(format!("root-{label}"));
            let neutral = tmp.path().join("neutral");
            let pkg_id = format!("acme/hello-{label}");
            fs::create_dir_all(&project).unwrap();
            fs::create_dir_all(&neutral).unwrap();
            let package =
                pack_payload_package(&tmp.path().join(format!("pkg-{label}")), &pkg_id, "1.0.0");
            fs::copy(&package, project.join("hello.vpkg")).unwrap();
            let profile_path = project.join(filename);
            let body = match filename {
                "vaelenv.yaml" => format!(
                    "env:\n  SHOULD_NOT_APPLY: \"1\"\ntasks:\n  bootstrap: \"true\"\npackages:\n  - id: {pkg_id}\n    path: ./hello.vpkg\n"
                ),
                "vaelenv.toml" => format!(
                    "packages = [{{ id = \"{pkg_id}\", path = \"./hello.vpkg\" }}]\n[env]\nSHOULD_NOT_APPLY = \"1\"\n[tasks]\nbootstrap = \"true\"\n"
                ),
                "vaelenv.ts" => format!(
                    "import {{ defineConfig }} from \"vael:env\";\nexport default defineConfig({{\n  env: {{ SHOULD_NOT_APPLY: \"1\" }},\n  tasks: {{ bootstrap: \"true\" }},\n  packages: [{{ id: \"{pkg_id}\", path: \"./hello.vpkg\" }}],\n}});\n"
                ),
                _ => unreachable!(),
            };
            fs::write(&profile_path, body).unwrap();

            // `validate` defaults vaelenv files to the `packages` section.
            let validated = Command::new(vget_bin())
                .arg("validate")
                .arg(&profile_path)
                .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
                .output()
                .unwrap();
            assert!(
                validated.status.success(),
                "{filename} validate: {}",
                String::from_utf8_lossy(&validated.stderr)
            );
            assert!(
                String::from_utf8_lossy(&validated.stdout).contains("valid machine profile"),
                "{filename} validate: {}",
                String::from_utf8_lossy(&validated.stdout)
            );

            let mut cmd = Command::new(vget_bin());
            cmd.arg("--root").arg(&root).args(["--json", "-y", "apply"]);
            if mode == "explicit" {
                cmd.arg(&profile_path);
                cmd.current_dir(&neutral);
            } else {
                cmd.current_dir(&project);
            }
            let out = cmd
                .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{label}: {}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(result["status"], "converged", "{label}: {result}");
            let installed = root
                .join("vael/installs/vpkg")
                .join(&pkg_id)
                .join("1.0.0/data/payload");
            assert!(
                installed.is_file(),
                "{label}: missing {}",
                installed.display()
            );
            assert!(
                !root.join("user/state.sqlite").exists(),
                "{label}: vaelenv apply must default to project scope"
            );

            let env_out = Command::new(vget_bin())
                .arg("--root")
                .arg(&root)
                .arg("--project")
                .arg(&project)
                .args(["--json", "env"])
                .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
                .output()
                .unwrap();
            assert!(
                env_out.status.success(),
                "{label} env: {}",
                String::from_utf8_lossy(&env_out.stderr)
            );
            let env_json: serde_json::Value = serde_json::from_slice(&env_out.stdout).unwrap();
            assert_eq!(
                env_json["env"]["FROM_PACKAGE"], "1.0.0",
                "{label}: {env_json}"
            );
            assert!(
                env_json["env"].get("SHOULD_NOT_APPLY").is_none(),
                "{label}: sibling env section leaked: {env_json}"
            );
            let paths = env_json["path_entries"].as_array().unwrap();
            assert!(
                paths.iter().any(|entry| {
                    entry
                        .as_str()
                        .unwrap()
                        .replace('\\', "/")
                        .ends_with(&format!("{pkg_id}/1.0.0/bin"))
                }),
                "{label}: {env_json}"
            );
        }
    }

    // Quick check: `"vael:hearth"` remains a temporary compatibility alias
    // for the canonical `"vael:env"` declarative config shim.
    let hearth_project = tmp.path().join("project-hearth-alias");
    fs::create_dir_all(&hearth_project).unwrap();
    let hearth_pkg_id = "acme/hello-hearth-alias";
    let hearth_package =
        pack_payload_package(&tmp.path().join("pkg-hearth-alias"), hearth_pkg_id, "1.0.0");
    fs::copy(&hearth_package, hearth_project.join("hello.vpkg")).unwrap();
    let hearth_profile = hearth_project.join("vaelenv.ts");
    fs::write(
        &hearth_profile,
        format!(
            "import {{ defineConfig }} from \"vael:hearth\";\nexport default defineConfig({{\n  env: {{ SHOULD_NOT_APPLY: \"1\" }},\n  packages: [{{ id: \"{hearth_pkg_id}\", path: \"./hello.vpkg\" }}],\n}});\n"
        ),
    )
    .unwrap();
    let hearth_validated = Command::new(vget_bin())
        .arg("validate")
        .arg(&hearth_profile)
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
        .output()
        .unwrap();
    assert!(
        hearth_validated.status.success(),
        "vael:hearth alias validate: {}",
        String::from_utf8_lossy(&hearth_validated.stderr)
    );
    assert!(
        String::from_utf8_lossy(&hearth_validated.stdout).contains("valid machine profile"),
        "vael:hearth alias validate: {}",
        String::from_utf8_lossy(&hearth_validated.stdout)
    );
}

// ---- `vget self` offline integration tests against a fake `file://` release ----

const SELF_FAKE_VERSION: &str = "0.0.0-alpha.99";
const SELF_FAKE_VGET: &[u8] = b"fake-vget-binary\n";
const SELF_FAKE_VPM: &[u8] = b"fake-vpm-binary\n";

fn self_file_url(path: &Path) -> String {
    format!("file://{}", path.display().to_string().replace('\\', "/"))
}

#[cfg(not(windows))]
fn self_archive_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = tar::Builder::new(&mut gz);
        for (name, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_path(name).unwrap();
            header.set_size(u64::try_from(bytes.len()).unwrap());
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, *bytes).unwrap();
        }
        builder.finish().unwrap();
    }
    gz.finish().unwrap()
}

#[cfg(windows)]
fn self_archive_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in files {
        zw.start_file(
            *name,
            zip::write::SimpleFileOptions::default().unix_permissions(0o755),
        )
        .unwrap();
        zw.write_all(bytes).unwrap();
    }
    zw.finish().unwrap().into_inner()
}

struct SelfFixture {
    tmp: tempfile::TempDir,
    release_base: String,
    latest_url: String,
    install_dir: PathBuf,
    suffix: &'static str,
}

impl SelfFixture {
    fn new() -> Self {
        let tmp = tempdir().unwrap();
        let target = vaelget_installer::self_update::ReleaseTarget::current(None).unwrap();
        let asset = target.asset_name(SELF_FAKE_VERSION);
        let vget_name = format!("vget{}", target.bin_suffix);
        let vpm_name = format!("vpm{}", target.bin_suffix);
        let archive = self_archive_bytes(&[
            (vget_name.as_str(), SELF_FAKE_VGET),
            (vpm_name.as_str(), SELF_FAKE_VPM),
        ]);
        let release_dir = tmp
            .path()
            .join("release")
            .join(format!("v{SELF_FAKE_VERSION}"));
        fs::create_dir_all(&release_dir).unwrap();
        fs::write(release_dir.join(&asset), &archive).unwrap();
        fs::write(
            release_dir.join("SHA256SUMS.txt"),
            format!("{}  {asset}\n", sha256_hex(&archive)),
        )
        .unwrap();
        let base_dir = tmp.path().join("release");
        fs::write(
            base_dir.join("latest.txt"),
            format!("v{SELF_FAKE_VERSION}\n"),
        )
        .unwrap();
        Self {
            suffix: target.bin_suffix,
            release_base: self_file_url(&base_dir),
            latest_url: self_file_url(&base_dir.join("latest.txt")),
            install_dir: tmp.path().join("bin"),
            tmp,
        }
    }

    fn bin(&self, name: &str) -> PathBuf {
        self.install_dir.join(format!("{name}{}", self.suffix))
    }

    fn seed_old(&self) {
        fs::create_dir_all(&self.install_dir).unwrap();
        fs::write(self.bin("vget"), b"old-vget\n").unwrap();
        fs::write(self.bin("vpm"), b"old-vpm\n").unwrap();
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new(vget_bin());
        cmd.stdin(Stdio::null())
            .env("VAELGET_NO_MODIFY_PATH", "1")
            .env_remove("VAELGET_RELEASE_BASE")
            .env_remove("VAELGET_LATEST_URL")
            .env_remove("VAELGET_INSTALL_DIR")
            .env_remove("VAELGET_LIBC")
            .args(args);
        cmd.output().unwrap()
    }

    #[cfg(unix)]
    fn add_release(&self, bare_version: &str, vget_bytes: &[u8], vpm_bytes: &[u8]) {
        let target = vaelget_installer::self_update::ReleaseTarget::current(None).unwrap();
        let asset = target.asset_name(bare_version);
        let vget_name = format!("vget{}", target.bin_suffix);
        let vpm_name = format!("vpm{}", target.bin_suffix);
        let archive = self_archive_bytes(&[
            (vget_name.as_str(), vget_bytes),
            (vpm_name.as_str(), vpm_bytes),
        ]);
        let release_dir = self
            .tmp
            .path()
            .join("release")
            .join(format!("v{bare_version}"));
        fs::create_dir_all(&release_dir).unwrap();
        fs::write(release_dir.join(&asset), &archive).unwrap();
        fs::write(
            release_dir.join("SHA256SUMS.txt"),
            format!("{}  {asset}\n", sha256_hex(&archive)),
        )
        .unwrap();
    }

    fn ok(&self, args: &[&str]) -> std::process::Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }
}

#[test]
fn self_info_and_check_json_report_version_slug_and_update_available() {
    let f = SelfFixture::new();
    let target = vaelget_installer::self_update::ReleaseTarget::current(None).unwrap();
    let inst = f.install_dir.to_str().unwrap();

    let info = f.ok(&["--json", "self", "info", "--install-dir", inst]);
    let info_json: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
    assert_eq!(
        info_json["version"],
        env!("CARGO_PKG_VERSION"),
        "{info_json}"
    );
    assert_eq!(info_json["target_slug"], target.slug, "{info_json}");
    assert!(
        info_json["current_exe"]
            .as_str()
            .is_some_and(|p| !p.is_empty())
    );
    assert_eq!(info_json["install_dir"], inst);

    let check = f.ok(&[
        "--allow-file-urls",
        "--json",
        "self",
        "check",
        "--release-base",
        &f.release_base,
        "--latest-url",
        &f.latest_url,
        "--install-dir",
        inst,
    ]);
    let check_json: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["update_available"], true, "{check_json}");
    assert_eq!(check_json["comparison"], "UpdateAvailable", "{check_json}");
    assert_eq!(
        check_json["target_version"], SELF_FAKE_VERSION,
        "{check_json}"
    );
    assert_eq!(check_json["target_slug"], target.slug, "{check_json}");
}

#[test]
fn self_update_dry_run_leaves_dir_and_update_replaces_both_binaries() {
    let f = SelfFixture::new();
    f.seed_old();
    let inst = f.install_dir.to_str().unwrap();

    // `--dry-run` (via the `upgrade` alias) must not touch the install dir.
    let dry = f.ok(&[
        "--allow-file-urls",
        "self",
        "upgrade",
        "--dry-run",
        "--release-base",
        &f.release_base,
        "--latest-url",
        &f.latest_url,
        "--install-dir",
        inst,
    ]);
    assert!(
        String::from_utf8_lossy(&dry.stdout).contains("dry run"),
        "{}",
        String::from_utf8_lossy(&dry.stdout)
    );
    assert_eq!(fs::read(f.bin("vget")).unwrap(), b"old-vget\n");
    assert_eq!(fs::read(f.bin("vpm")).unwrap(), b"old-vpm\n");

    let updated = f.ok(&[
        "--allow-file-urls",
        "-y",
        "self",
        "update",
        "--release-base",
        &f.release_base,
        "--latest-url",
        &f.latest_url,
        "--install-dir",
        inst,
    ]);
    let stdout = String::from_utf8_lossy(&updated.stdout);
    assert!(stdout.contains(SELF_FAKE_VERSION), "{stdout}");
    assert!(stdout.contains("vget"), "{stdout}");
    assert!(stdout.contains("vpm"), "{stdout}");
    assert_eq!(fs::read(f.bin("vget")).unwrap(), SELF_FAKE_VGET);
    assert_eq!(fs::read(f.bin("vpm")).unwrap(), SELF_FAKE_VPM);
}

#[test]
fn self_update_up_to_date_with_equal_version() {
    let f = SelfFixture::new();
    f.seed_old();
    let inst = f.install_dir.to_str().unwrap();
    let version = format!("v{}", env!("CARGO_PKG_VERSION"));
    let out = f.ok(&[
        "--allow-file-urls",
        "-y",
        "self",
        "update",
        "--version",
        &version,
        "--release-base",
        &f.release_base,
        "--latest-url",
        &f.latest_url,
        "--install-dir",
        inst,
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "vget and vpm are up to date ({})",
            env!("CARGO_PKG_VERSION")
        )),
        "{stdout}"
    );
    assert_eq!(fs::read(f.bin("vget")).unwrap(), b"old-vget\n");
    assert_eq!(fs::read(f.bin("vpm")).unwrap(), b"old-vpm\n");
}

#[test]
fn self_update_without_yes_fails_closed_on_non_tty() {
    let f = SelfFixture::new();
    f.seed_old();
    let inst = f.install_dir.to_str().unwrap();
    let out = f.run(&[
        "--allow-file-urls",
        "self",
        "update",
        "--release-base",
        &f.release_base,
        "--latest-url",
        &f.latest_url,
        "--install-dir",
        inst,
    ]);
    assert!(!out.status.success(), "non-TTY update without -y must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("-y"), "{stderr}");
    assert_eq!(fs::read(f.bin("vget")).unwrap(), b"old-vget\n");
    assert_eq!(fs::read(f.bin("vpm")).unwrap(), b"old-vpm\n");
}

#[test]
fn self_update_rejects_http_release_base() {
    let f = SelfFixture::new();
    let inst = f.install_dir.to_str().unwrap();
    let out = f.run(&[
        "--allow-file-urls",
        "-y",
        "self",
        "update",
        "--release-base",
        "http://example.invalid/releases",
        "--latest-url",
        &f.latest_url,
        "--install-dir",
        inst,
    ]);
    assert!(
        !out.status.success(),
        "http:// release base must be rejected"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("HTTPS"), "{stderr}");
}

#[test]
fn self_update_root_sandbox_writes_only_under_root_user_bin() {
    let f = SelfFixture::new();
    let sandbox = f.tmp.path().join("sandbox");
    let sandbox_str = sandbox.to_str().unwrap();
    let out = f.ok(&[
        "--allow-file-urls",
        "--root",
        sandbox_str,
        "-y",
        "self",
        "update",
        "--release-base",
        &f.release_base,
        "--latest-url",
        &f.latest_url,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected_vget = sandbox.join("user/bin").join(format!("vget{}", f.suffix));
    let expected_vpm = sandbox.join("user/bin").join(format!("vpm{}", f.suffix));
    assert_eq!(fs::read(&expected_vget).unwrap(), SELF_FAKE_VGET);
    assert_eq!(fs::read(&expected_vpm).unwrap(), SELF_FAKE_VPM);
    assert!(
        !f.install_dir.exists(),
        "sandbox must not touch the host bin dir"
    );
}

/// Serves `contents` to the first reader of the FIFO at `path` (blocks
/// until the child opens it for the check-time `latest.txt` read).
#[cfg(unix)]
fn fifo_serve_once(path: &Path, contents: &str) {
    use std::io::Write as _;
    let mut writer = fs::OpenOptions::new().write(true).open(path).unwrap();
    writer.write_all(contents.as_bytes()).unwrap();
    writer.flush().unwrap();
}

/// Waits until the child has closed its end of the FIFO (its check-time
/// read finished) *and kept it closed*, so the second writer cannot
/// attach to the first read stream and append to it (which surfaces as
/// "release version contains control characters"). A single
/// closed-sighting is not enough: under load the child can close and
/// reopen the FIFO between two `latest.txt` reads, and a transient
/// `/proc/<pid>/fd` error also reads as "closed". Require the fd to
/// stay absent for a stable streak before returning. On Linux this
/// polls /proc/<pid>/fd for the FIFO's pipe inode; elsewhere it falls
/// back to a short delay.
#[cfg(unix)]
fn wait_until_fifo_released(child: &mut std::process::Child, fifo: &Path) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(meta) = fs::metadata(fifo) else {
            return;
        };
        let needle = format!("pipe:[{}]", meta.ino());
        // 2000 polls x 5ms = 10s budget; require 20 consecutive absent
        // sightings (>= 100ms, more under load) before treating the
        // FIFO as released.
        let mut absent_streak = 0u32;
        for _ in 0..2000 {
            if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
            let still_open = fs::read_dir(format!("/proc/{}/fd", child.id()))
                .map(|entries| {
                    entries.flatten().any(|e| {
                        fs::read_link(e.path()).is_ok_and(|t| t.to_string_lossy() == needle)
                    })
                })
                .unwrap_or(false);
            if still_open {
                absent_streak = 0;
            } else {
                absent_streak += 1;
                if absent_streak >= 20 {
                    return;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (child, fifo);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

#[cfg(unix)]
fn make_latest_fifo(tmp: &Path) -> PathBuf {
    let fifo = tmp.join("latest.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success(), "mkfifo failed");
    fifo
}

#[cfg(unix)]
#[test]
fn self_update_pins_confirmed_tag_when_latest_txt_changes() {
    let f = SelfFixture::new();
    f.add_release("0.0.0-alpha.100", b"second-vget\n", b"second-vpm\n");
    f.seed_old();
    let inst = f.install_dir.to_str().unwrap();
    let fifo = make_latest_fifo(f.tmp.path());
    let fifo_url = self_file_url(&fifo);

    let mut child = Command::new(vget_bin())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("VAELGET_NO_MODIFY_PATH", "1")
        .env_remove("VAELGET_RELEASE_BASE")
        .env_remove("VAELGET_INSTALL_DIR")
        .args([
            "--allow-file-urls",
            "-y",
            "self",
            "update",
            "--release-base",
            &f.release_base,
            "--latest-url",
            &fifo_url,
            "--install-dir",
            inst,
        ])
        .spawn()
        .unwrap();

    // First read (the check) sees alpha.99; a second reader would see
    // alpha.100. The performer must never become that second reader.
    fifo_serve_once(&fifo, &format!("v{SELF_FAKE_VERSION}\n"));
    wait_until_fifo_released(&mut child, &fifo);
    let fifo2 = fifo.clone();
    std::thread::spawn(move || {
        fifo_serve_once(&fifo2, "v0.0.0-alpha.100\n");
    });

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(f.bin("vget")).unwrap(),
        SELF_FAKE_VGET,
        "pinned (checked) tag must be installed, not the moved latest.txt"
    );
    assert_eq!(fs::read(f.bin("vpm")).unwrap(), SELF_FAKE_VPM);
}

#[cfg(unix)]
#[test]
fn self_update_without_yes_never_installs_when_latest_moves_after_check() {
    let f = SelfFixture::new();
    f.seed_old();
    let inst = f.install_dir.to_str().unwrap();
    let fifo = make_latest_fifo(f.tmp.path());
    let fifo_url = self_file_url(&fifo);

    let mut child = Command::new(vget_bin())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("VAELGET_NO_MODIFY_PATH", "1")
        .env_remove("VAELGET_RELEASE_BASE")
        .env_remove("VAELGET_INSTALL_DIR")
        .args([
            "--allow-file-urls",
            "self",
            "update",
            "--release-base",
            &f.release_base,
            "--latest-url",
            &fifo_url,
            "--install-dir",
            inst,
        ])
        .spawn()
        .unwrap();

    // First read (the check) says up-to-date; a second read would find a
    // newer release. Without `-y` nothing may be installed either way.
    fifo_serve_once(&fifo, &format!("v{}\n", env!("CARGO_PKG_VERSION")));
    wait_until_fifo_released(&mut child, &fifo);
    let fifo2 = fifo.clone();
    std::thread::spawn(move || {
        fifo_serve_once(&fifo2, &format!("v{SELF_FAKE_VERSION}\n"));
    });

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("up to date"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(fs::read(f.bin("vget")).unwrap(), b"old-vget\n");
    assert_eq!(fs::read(f.bin("vpm")).unwrap(), b"old-vpm\n");
}
