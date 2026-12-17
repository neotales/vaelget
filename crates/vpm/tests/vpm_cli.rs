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
