//! End-to-end CLI tests for `vpm`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use tempfile::tempdir;

fn vpm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vpm"))
}

#[test]
fn vpm_providers_dry_run_config_and_state_work_end_to_end() {
    let tmp = tempdir().unwrap();
    let state_root = tmp.path().join("vpm-root");

    // 1. `vpm providers --json`
    let prov = Command::new(vpm_bin())
        .args(["providers", "--json"])
        .output()
        .unwrap();
    assert!(prov.status.success());
    let prov_json = String::from_utf8_lossy(&prov.stdout);
    assert!(prov_json.contains("apt"));
    assert!(prov_json.contains("winget"));
    assert!(prov_json.contains("chocolatey"));

    // 2. `vpm -D chocolatey list --dry-run` (must not emit --local-only)
    let choco = Command::new(vpm_bin())
        .args(["-D", "chocolatey", "list", "--dry-run"])
        .output()
        .unwrap();
    assert!(choco.status.success());
    let choco_out = String::from_utf8_lossy(&choco.stdout);
    assert!(choco_out.contains("choco list"));
    assert!(!choco_out.contains("--local-only"));

    // 3. `-D` rejects directory paths.
    let bad_driver = Command::new(vpm_bin())
        .args(["-D", "/tmp/dir", "list"])
        .output()
        .unwrap();
    assert!(!bad_driver.status.success());

    // 4. Sources & Pins persist in SQLite StateStore.
    assert!(
        Command::new(vpm_bin())
            .arg("--root")
            .arg(&state_root)
            .args(["sources", "add", "apt", "debian", "https://deb.debian.org"])
            .status()
            .unwrap()
            .success()
    );
    let sources_list = Command::new(vpm_bin())
        .arg("--root")
        .arg(&state_root)
        .args(["sources", "list"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&sources_list.stdout).contains("apt:debian"));

    assert!(
        Command::new(vpm_bin())
            .arg("--root")
            .arg(&state_root)
            .args(["pins", "add", "winget:BurntSushi.ripgrep.MSVC", "14.1.0"])
            .status()
            .unwrap()
            .success()
    );
    let pins_list = Command::new(vpm_bin())
        .arg("--root")
        .arg(&state_root)
        .args(["pins", "list"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&pins_list.stdout)
            .contains("winget:BurntSushi.ripgrep.MSVC = 14.1.0")
    );

    // 5. `vpm config check` validates strict Bundle v1.
    let bundle_path = tmp.path().join("bundle.toml");
    fs::write(
        &bundle_path,
        r#"
version = 1
[tools.jq]
provider = "apt"
package = "jq"
version = "1.7"
[pins]
jq = "1.7"
"#,
    )
    .unwrap();
    assert!(
        Command::new(vpm_bin())
            .args(["config", "check"])
            .arg(&bundle_path)
            .status()
            .unwrap()
            .success()
    );

    // 6. `vpm plan install apt:curl` persists plan digest, and `vpm apply <digest> --dry-run` replays it.
    let plan_out = Command::new(vpm_bin())
        .arg("--root")
        .arg(&state_root)
        .args(["plan", "install", "apt:curl"])
        .output()
        .unwrap();
    assert!(plan_out.status.success());
    let plan_stdout = String::from_utf8_lossy(&plan_out.stdout);
    assert!(plan_stdout.contains("plan digest:"));
    let digest = plan_stdout
        .lines()
        .find_map(|l| l.strip_prefix("plan digest: "))
        .unwrap()
        .trim();

    let apply_out = Command::new(vpm_bin())
        .arg("--root")
        .arg(&state_root)
        .args(["apply", digest, "--dry-run"])
        .output()
        .unwrap();
    assert!(apply_out.status.success());
    assert!(String::from_utf8_lossy(&apply_out.stdout).contains("apt-get install -y -- curl"));

    // 7. `vpm config check-neoenv` validates native tool-only profile.
    let neoenv_path = tmp.path().join("neoenv.toml");
    fs::write(
        &neoenv_path,
        r#"
format_version = 1
[[tools]]
id = "demo"
version = "v1.2.3"
provider = "github-release"
binaries = ["demo"]
[tools.github_release]
repository = "owner/demo"
asset = "demo-{os}-{arch}.tar.gz"
"#,
    )
    .unwrap();
    assert!(
        Command::new(vpm_bin())
            .args(["config", "check-neoenv"])
            .arg(&neoenv_path)
            .status()
            .unwrap()
            .success()
    );

    // 8. `vpm completion bash` emits shell completion text.
    let comp = Command::new(vpm_bin())
        .args(["completion", "bash"])
        .output()
        .unwrap();
    assert!(comp.status.success());
    assert!(String::from_utf8_lossy(&comp.stdout).contains("vpm"));

    // 9. `flatpak --scope global` & `aur` safety boundary checks.
    let fp = Command::new(vpm_bin())
        .args([
            "--scope",
            "global",
            "-D",
            "flatpak",
            "install",
            "org.mozilla.firefox",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(fp.status.success());
    let fp_out = String::from_utf8_lossy(&fp.stdout);
    assert!(fp_out.contains("--system"));
    assert!(fp_out.contains("--noninteractive"));

    let aur_install = Command::new(vpm_bin())
        .args(["-D", "aur", "install", "yay-bin"])
        .output()
        .unwrap();
    assert!(!aur_install.status.success());
}

#[test]
fn narrow_terminal_help_wraps_and_indents_continuations() {
    for width in [50usize, 60, 80] {
        let output = Command::new(vpm_bin())
            .env("COLUMNS", width.to_string())
            .args(["--help"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "vpm --help COLUMNS={width} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(!stdout.contains('\x1b'), "help emitted ANSI escapes");
        let lines: Vec<&str> = stdout.lines().collect();
        let max_len = lines
            .iter()
            .map(|line| line.chars().count())
            .max()
            .unwrap_or(0);
        assert!(
            max_len <= 100,
            "COLUMNS={width}: line exceeded 100 cols ({max_len})\n{stdout}"
        );
        let usage_index = lines
            .iter()
            .position(|line| line.starts_with("Usage:"))
            .expect("help includes Usage line");
        for line in &lines[usage_index + 1..] {
            if line.trim().is_empty() || line.starts_with(char::is_whitespace) {
                continue;
            }
            assert!(
                line.ends_with(':') || line.starts_with("Usage:"),
                "COLUMNS={width}: unindented wrapped description line: {line:?}\n{stdout}"
            );
        }
        if width < 76 {
            assert!(
                lines.iter().any(|line| line.starts_with("          ")),
                "COLUMNS={width}: expected next-line indented help"
            );
        }
    }
}

fn vget_binary_for_vpm_tests() -> PathBuf {
    use std::process::Command;
    let debug_dir = vpm_bin().parent().unwrap().to_path_buf();
    for name in ["vget", "vget.exe"] {
        let candidate = debug_dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let status = Command::new("cargo")
        .current_dir(&workspace)
        .args(["build", "-p", "vaelget", "--bin", "vget"])
        .status()
        .unwrap();
    assert!(status.success());
    let candidate = debug_dir.join(if cfg!(windows) { "vget.exe" } else { "vget" });
    assert!(
        candidate.is_file(),
        "missing built vget at {}",
        candidate.display()
    );
    candidate
}

fn write_fake_vget(dir: &std::path::Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("fake-vget.sh");
        fs::write(
            &script,
            "#!/bin/sh\n\
             {\n\
               printf 'CHAIN=%s\\n' \"$VAELGET_DELEGATION_CHAIN\"\n\
               for a in \"$@\"; do printf 'ARG=%s\\n' \"$a\"; done\n\
             } >> \"$FAKE_VGET_LOG\"\n\
             has_json=0\n\
             for a in \"$@\"; do [ \"$a\" = \"--json\" ] && has_json=1; done\n\
             if [ \"$has_json\" = \"1\" ]; then\n\
               printf '{\"delegated_to\":\"vmp-fake\",\"code\":0,\"stdout\":\"fake-vget-ok\\n\",\"stderr\":\"\"}\\n'\n\
             else\n\
               printf 'fake-vget-ok\\n'\n\
             fi\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        script
    }
    #[cfg(windows)]
    {
        let script = dir.join("fake-vget.cmd");
        fs::write(
            &script,
            r#"@echo off
setlocal EnableExtensions EnableDelayedExpansion
>>"%FAKE_VGET_LOG%" echo CHAIN=!VAELGET_DELEGATION_CHAIN!
call :fake_vget_log %*
set "FAKE_VGET_HAS_JSON=0"
call :fake_vget_check %*
if "%FAKE_VGET_HAS_JSON%"=="1" (
  echo {"delegated_to":"vmp-fake","code":0,"stdout":"fake-vget-ok\n","stderr":""}
) else (
  echo fake-vget-ok
)
exit /b 0

:fake_vget_log
if "%~1"=="" exit /b 0
>>"%FAKE_VGET_LOG%" echo ARG=%~1
shift
goto fake_vget_log

:fake_vget_check
if "%~1"=="" exit /b 0
if "%~1"=="--json" set "FAKE_VGET_HAS_JSON=1"
shift
goto fake_vget_check
"#,
        )
        .unwrap();
        script
    }
}

#[test]
fn vpm_delegates_vget_install_to_built_vget_binary() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("tool-src");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(src.join("bin/tool"), b"tool-binary").unwrap();
    fs::write(
        src.join("vpkg.toml"),
        r#"[package]
id = "acme/tool"
version = "1.0.0"

[install]
bins = ["tool"]
"#,
    )
    .unwrap();
    let vget = vget_binary_for_vpm_tests();
    let archive = tmp.path().join("tool-1.0.0.vpkg");
    let pack = Command::new(&vget)
        .args(["pack"])
        .arg(&src)
        .arg("-o")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(
        pack.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let sandbox = tmp.path().join("sandbox");
    let result = Command::new(vpm_bin())
        .current_dir(tmp.path())
        .args(["-y", "--root"])
        .arg(&sandbox)
        .args(["install", "vget:tool-1.0.0.vpkg"])
        .env("VAELGET_VGET_BIN", &vget)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("VAEL_DATA_HOME", home.join("vael-data"))
        .env("LOCALAPPDATA", home.join("AppData/Local"))
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("VAELGET_DISABLE_DEFAULT_FEED", "1")
        .env_remove("VAELGET_DELEGATION_CHAIN")
        .env_remove("VAELGET_PROVIDER")
        .env_remove("VAELGET_VPM_BIN")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "vpm vget install failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        sandbox.join("user/bin/tool").is_file(),
        "expected vget installation in sandbox"
    );
}

#[test]
fn vpm_vget_delegation_forwards_args_chain_and_fails_closed() {
    let tmp = tempdir().unwrap();
    let script = write_fake_vget(tmp.path());
    let log = tmp.path().join("vget.log");

    // Real delegation forwards --root, -y, --json and --scope, plus chain env.
    let linked = Command::new(vpm_bin())
        .args([
            "install",
            "--scope",
            "user",
            "--json",
            "-y",
            "--root",
            tmp.path().join("sandbox").to_str().unwrap(),
            "vget:acme/tool",
        ])
        .env("VAELGET_VGET_BIN", &script)
        .env("FAKE_VGET_LOG", &log)
        .env_remove("VAELGET_DELEGATION_CHAIN")
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&linked.stdout),
        String::from_utf8_lossy(&linked.stderr)
    );
    let logged = fs::read_to_string(&log).unwrap();
    assert!(logged.contains("ARG=--root"), "{logged}");
    assert!(logged.contains("ARG=-y"), "{logged}");
    assert!(logged.contains("ARG=--json"), "{logged}");
    assert!(logged.contains("ARG=--scope"), "{logged}");
    assert!(logged.contains("ARG=install"), "{logged}");
    assert!(logged.contains("ARG=acme/tool"), "{logged}");
    assert!(
        logged.contains("CHAIN=vpm:vget:install:acme/tool"),
        "{logged}"
    );
    let parsed: serde_json::Value = serde_json::from_slice(&linked.stdout).unwrap();
    assert_eq!(parsed["provider"], "vget");
    assert_eq!(parsed["code"], 0);
    assert!(parsed["stdout"].as_str().unwrap().contains("fake-vget-ok"));

    // Missing vget fails clearly.
    let missing = Command::new(vpm_bin())
        .args([
            "-y",
            "--root",
            tmp.path().join("sandbox").to_str().unwrap(),
            "install",
            "vget:acme/tool",
        ])
        .env("VAELGET_VGET_BIN", tmp.path().join("missing-vget"))
        .env_remove("VAELGET_DELEGATION_CHAIN")
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("vget not found on PATH"), "{stderr}");
    assert!(
        stderr.contains("`vget` is required to manage vget/vpkg packages"),
        "{stderr}"
    );

    // Loop and nesting-limit protection fail closed before spawning vget.
    let _ = fs::remove_file(&log);
    let looped = Command::new(vpm_bin())
        .args(["--dry-run", "install", "vget:acme/tool"])
        .env("VAELGET_VGET_BIN", &script)
        .env("FAKE_VGET_LOG", &log)
        .env("VAELGET_DELEGATION_CHAIN", "vpm:vget:install:acme/tool")
        .output()
        .unwrap();
    assert!(!looped.status.success());
    assert!(
        String::from_utf8_lossy(&looped.stderr).contains("delegation loop detected"),
        "{}",
        String::from_utf8_lossy(&looped.stderr)
    );
    assert!(!log.exists());

    let nested = Command::new(vpm_bin())
        .args(["--dry-run", "install", "vget:acme/tool"])
        .env("VAELGET_VGET_BIN", &script)
        .env("FAKE_VGET_LOG", &log)
        .env("VAELGET_DELEGATION_CHAIN", "h1,h2,h3,h4")
        .output()
        .unwrap();
    assert!(!nested.status.success());
    assert!(
        String::from_utf8_lossy(&nested.stderr).contains("delegation nesting limit (4) exceeded"),
        "{}",
        String::from_utf8_lossy(&nested.stderr)
    );
    assert!(!log.exists());

    // `vpm plan` + `vpm apply --dry-run` reject/plan vget delegation.
    let state_root = tmp.path().join("state");
    let plan = Command::new(vpm_bin())
        .arg("--root")
        .arg(&state_root)
        .args(["plan", "install", "vget:acme/tool"])
        .output()
        .unwrap();
    assert!(plan.status.success());
    let digest = String::from_utf8_lossy(&plan.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("plan digest: "))
        .unwrap()
        .trim()
        .to_owned();
    let apply = Command::new(vpm_bin())
        .arg("--root")
        .arg(&state_root)
        .args(["apply", &digest, "--dry-run"])
        .env_remove("VAELGET_DELEGATION_CHAIN")
        .output()
        .unwrap();
    assert!(
        apply.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&apply.stdout),
        String::from_utf8_lossy(&apply.stderr)
    );
    assert!(
        String::from_utf8_lossy(&apply.stdout).contains("[dry-run] vget"),
        "{}",
        String::from_utf8_lossy(&apply.stdout)
    );
}
