//! End-to-end CLI tests for `vpm`.

use std::fs;
#[cfg(windows)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

#[test]
fn vpm_defaults_os_driver_and_winget_store_with_precedence() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");

    // 1. No `-D` and no `<driver>:` prefix: OS default resolves without error.
    let default_out = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jq"])
        .env_remove("VPM_DRIVER")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(
        default_out.status.success(),
        "OS default failed: {}",
        String::from_utf8_lossy(&default_out.stderr)
    );
    let default_stdout = String::from_utf8_lossy(&default_out.stdout);
    assert!(
        default_stdout.contains("[dry-run]") && default_stdout.contains("jq"),
        "{default_stdout}"
    );

    // 2. `VPM_DRIVER=winget` defaults to `--source winget`.
    let winget_out = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jqlang.jq"])
        .env("VPM_DRIVER", "winget")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(
        winget_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&winget_out.stderr)
    );
    let winget_stdout = String::from_utf8_lossy(&winget_out.stdout);
    assert!(winget_stdout.contains("--source winget"), "{winget_stdout}");

    // 3. `VPM_WINGET_STORE` overrides the default store.
    let store_out = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jqlang.jq"])
        .env("VPM_DRIVER", "winget")
        .env("VPM_WINGET_STORE", "msstore")
        .output()
        .unwrap();
    assert!(
        store_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&store_out.stderr)
    );
    let store_stdout = String::from_utf8_lossy(&store_out.stdout);
    assert!(store_stdout.contains("--source msstore"), "{store_stdout}");

    // 4. `[vpm]` in config.toml under `--root` sets driver and store.
    fs::create_dir_all(root.join("user")).unwrap();
    fs::write(
        root.join("user/config.toml"),
        r#"
version = 1
[vpm]
default_driver = "winget"
winget_store = "msstore"
"#,
    )
    .unwrap();

    let cfg_out = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jqlang.jq"])
        .env_remove("VPM_DRIVER")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(
        cfg_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cfg_out.stderr)
    );
    let cfg_stdout = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(cfg_stdout.contains("winget install"), "{cfg_stdout}");
    assert!(cfg_stdout.contains("--source msstore"), "{cfg_stdout}");

    // 5. Env vars override config.toml values.
    let store_override = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jqlang.jq"])
        .env_remove("VPM_DRIVER")
        .env("VPM_WINGET_STORE", "winget")
        .output()
        .unwrap();
    assert!(store_override.status.success());
    let store_override_stdout = String::from_utf8_lossy(&store_override.stdout);
    assert!(
        store_override_stdout.contains("--source winget"),
        "{store_override_stdout}"
    );

    let driver_override = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "curl"])
        .env("VPM_DRIVER", "apt")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(
        driver_override.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&driver_override.stderr)
    );
    let driver_override_stdout = String::from_utf8_lossy(&driver_override.stdout);
    assert!(
        driver_override_stdout.contains("apt-get install"),
        "{driver_override_stdout}"
    );

    // 6. Explicit `-D` and `<driver>:` prefix override env vars.
    let explicit_flag = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["-D", "apt", "--dry-run", "install", "curl"])
        .env("VPM_DRIVER", "winget")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(explicit_flag.status.success());
    let explicit_flag_stdout = String::from_utf8_lossy(&explicit_flag.stdout);
    assert!(
        explicit_flag_stdout.contains("apt-get install"),
        "{explicit_flag_stdout}"
    );

    let explicit_prefix = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "apt:curl"])
        .env("VPM_DRIVER", "winget")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(explicit_prefix.status.success());
    let explicit_prefix_stdout = String::from_utf8_lossy(&explicit_prefix.stdout);
    assert!(
        explicit_prefix_stdout.contains("apt-get install"),
        "{explicit_prefix_stdout}"
    );

    // 7. Invalid `VPM_WINGET_STORE` and `VPM_DRIVER` fail closed.
    let bad_store = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jqlang.jq"])
        .env("VPM_DRIVER", "winget")
        .env("VPM_WINGET_STORE", "--evil")
        .output()
        .unwrap();
    assert!(!bad_store.status.success());
    let bad_store_stderr = String::from_utf8_lossy(&bad_store.stderr);
    assert!(
        bad_store_stderr.contains("invalid winget store"),
        "{bad_store_stderr}"
    );

    let bad_driver = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jqlang.jq"])
        .env("VPM_DRIVER", "--evil")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(!bad_driver.status.success());

    // 8. Invalid `[vpm]` config under `--root` fails closed on load.
    fs::write(
        root.join("user/config.toml"),
        "version = 1\n[vpm]\nwinget_store = \"--bad\"\n",
    )
    .unwrap();
    let bad_config = Command::new(vpm_bin())
        .arg("--root")
        .arg(&root)
        .args(["--dry-run", "install", "jqlang.jq"])
        .env("VPM_DRIVER", "winget")
        .env_remove("VPM_WINGET_STORE")
        .output()
        .unwrap();
    assert!(!bad_config.status.success());
    let bad_config_stderr = String::from_utf8_lossy(&bad_config.stderr);
    assert!(
        bad_config_stderr.contains("winget_store"),
        "{bad_config_stderr}"
    );
}

fn write_fake_executable(dir: &std::path::Path, name: &str) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let path = dir.join(format!("{name}.cmd"));
        fs::write(&path, "@echo off\r\nexit /b 0\r\n").unwrap();
        path
    }
}

#[test]
fn vpm_doctor_and_dr_report_healthy_and_failures() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("root");
    let fake_bin = tmp.path().join("fake-bin");
    write_fake_executable(&fake_bin, "brew");

    let doctor = |extra_env: &[(&str, &str)], path_env: &std::path::Path, args: &[&str]| {
        let mut cmd = Command::new(vpm_bin());
        cmd.arg("--root").arg(&root);
        cmd.args(args);
        cmd.env("PATH", path_env);
        cmd.env_remove("VPM_DRIVER");
        cmd.env_remove("VPM_WINGET_STORE");
        cmd.env_remove("VAELGET_VGET_BIN");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        cmd.output().unwrap()
    };

    // Healthy human report via `doctor` and JSON via alias `dr`.
    let human = doctor(&[("VPM_DRIVER", "brew")], &fake_bin, &["doctor"]);
    assert!(
        human.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    let human_out = String::from_utf8_lossy(&human.stdout);
    assert!(human_out.contains("host: "), "{human_out}");
    assert!(
        human_out.contains("driver: brew (source: env:VPM_DRIVER)"),
        "{human_out}"
    );
    assert!(human_out.contains("available: true"), "{human_out}");
    assert!(human_out.contains("OS providers"), "{human_out}");
    assert!(human_out.contains("language-tool providers"), "{human_out}");
    assert!(human_out.contains("status: healthy"), "{human_out}");

    let json = doctor(&[("VPM_DRIVER", "brew")], &fake_bin, &["dr", "--json"]);
    assert!(json.status.success());
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["healthy"], true);
    assert_eq!(report["issues"], serde_json::json!([]));
    assert_eq!(report["driver"]["resolved"], "brew");
    assert_eq!(report["driver"]["source"], "env:VPM_DRIVER");
    assert_eq!(report["driver"]["executable"], "brew");
    assert_eq!(report["driver"]["available"], true);
    assert!(report["providers"]["os"]["available"].is_array());
    assert!(report["providers"]["language_tools"]["missing"].is_array());
    assert_eq!(report["config"]["exists"], false);
    assert_eq!(report["state_db"]["exists"], false);

    // Missing default driver on PATH: non-zero exit, JSON still printed.
    let missing = doctor(
        &[("VPM_DRIVER", "brew")],
        &tmp.path().join("empty-bin"),
        &["doctor", "--json"],
    );
    assert!(!missing.status.success());
    let missing_report: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing_report["healthy"], false);
    assert_eq!(missing_report["driver"]["resolved"], "brew");
    assert_eq!(missing_report["driver"]["available"], false);
    assert!(
        missing_report["driver"]["hint"]
            .as_str()
            .unwrap()
            .contains("VPM_DRIVER")
    );
    assert!(
        missing_report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("not available on PATH"))
    );

    // Human failure still prints the report before returning non-zero.
    let missing_human = doctor(
        &[("VPM_DRIVER", "brew")],
        &tmp.path().join("empty-bin"),
        &["doctor"],
    );
    assert!(!missing_human.status.success());
    assert!(String::from_utf8_lossy(&missing_human.stdout).contains("status: unhealthy"));

    // Invalid config.toml is reported and returns non-zero while printing the report.
    fs::create_dir_all(root.join("user")).unwrap();
    fs::write(
        root.join("user/config.toml"),
        "version = 1\n[vpm]\ndefault_driver = \"--bad\"\n",
    )
    .unwrap();
    let bad_cfg = doctor(&[("VPM_DRIVER", "brew")], &fake_bin, &["doctor", "--json"]);
    assert!(!bad_cfg.status.success());
    let bad_cfg_report: serde_json::Value = serde_json::from_slice(&bad_cfg.stdout).unwrap();
    assert_eq!(bad_cfg_report["config"]["exists"], true);
    assert_eq!(bad_cfg_report["config"]["valid"], false);
    assert!(
        bad_cfg_report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("invalid config.toml"))
    );

    // Winget store resolution reports overrides when winget is selected.
    fs::remove_file(root.join("user/config.toml")).unwrap();
    write_fake_executable(&fake_bin, "winget");
    let winget = doctor(
        &[("VPM_DRIVER", "winget"), ("VPM_WINGET_STORE", "msstore")],
        &fake_bin,
        &["doctor", "--json"],
    );
    assert!(
        winget.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&winget.stdout),
        String::from_utf8_lossy(&winget.stderr)
    );
    let winget_report: serde_json::Value = serde_json::from_slice(&winget.stdout).unwrap();
    assert_eq!(winget_report["winget"]["store"], "msstore");
    assert_eq!(winget_report["winget"]["source"], "env:VPM_WINGET_STORE");
}

#[test]
fn vpm_completion_commands_are_hidden_but_all_aliases_work() {
    let help = Command::new(vpm_bin()).args(["--help"]).output().unwrap();
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        !help_out.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("completion") || line.starts_with("shell")
        }),
        "{help_out}"
    );
    assert!(!help_out.contains("completion"), "{help_out}");
    assert!(!help_out.contains("shell"), "{help_out}");
    assert!(help_out.contains("doctor"), "{help_out}");

    for (args, needle) in [
        (vec!["shell", "completion", "bash"], "complete -W"),
        (vec!["shell", "completions", "zsh"], "#compdef vpm"),
        (
            vec!["shell", "completions", "pwsh"],
            "Register-ArgumentCompleter",
        ),
        (vec!["completion", "bash"], "complete -W"),
    ] {
        let out = Command::new(vpm_bin()).args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(needle), "{args:?}: {stdout}");
        assert!(
            stdout.contains("doctor") && stdout.contains("dr"),
            "{args:?}: {stdout}"
        );
    }
}

// ---- `vpm self` offline integration tests against a fake `file://` release ----

const SELF_FAKE_VERSION: &str = "0.0.0-alpha.99";
const SELF_FAKE_VGET: &[u8] = b"fake-vget-binary\n";
const SELF_FAKE_VPM: &[u8] = b"fake-vpm-binary\n";

fn self_file_url(path: &Path) -> String {
    format!("file://{}", path.display().to_string().replace('\\', "/"))
}

#[cfg(not(windows))]
fn self_archive_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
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
            format!("{}  {asset}\n", vaelget_core::sha256_hex(&archive)),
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
        let mut cmd = Command::new(vpm_bin());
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
            format!("{}  {asset}\n", vaelget_core::sha256_hex(&archive)),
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
        "--json",
        "self",
        "check",
        "--allow-file-urls",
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

    let dry = f.ok(&[
        "self",
        "upgrade",
        "--dry-run",
        "--allow-file-urls",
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
        "-y",
        "self",
        "update",
        "--allow-file-urls",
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
        "-y",
        "self",
        "update",
        "--allow-file-urls",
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
        "self",
        "update",
        "--allow-file-urls",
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
        "-y",
        "self",
        "update",
        "--allow-file-urls",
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
        "--root",
        sandbox_str,
        "-y",
        "self",
        "update",
        "--allow-file-urls",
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

    let mut child = Command::new(vpm_bin())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("VAELGET_NO_MODIFY_PATH", "1")
        .env_remove("VAELGET_RELEASE_BASE")
        .env_remove("VAELGET_INSTALL_DIR")
        .args([
            "-y",
            "self",
            "update",
            "--allow-file-urls",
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

    let mut child = Command::new(vpm_bin())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("VAELGET_NO_MODIFY_PATH", "1")
        .env_remove("VAELGET_RELEASE_BASE")
        .env_remove("VAELGET_INSTALL_DIR")
        .args([
            "self",
            "update",
            "--allow-file-urls",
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
