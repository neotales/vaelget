# Machine Desired State Configuration

`vget apply` converges a machine profile: it inspects current state, plans package changes, applies them in dependency order, and records durable progress so an interrupted reboot-required run can resume. Shared project and multi-version data resolves as `$VAEL_DATA_HOME`, then `$XDG_DATA_HOME/vael`, then `~/.local/share/vael` on Linux/macOS; Windows uses `%USERPROFILE%\.local\share\vael` with `%LOCALAPPDATA%\vael` fallback. Versioned packages are under `installs/vpkg/<id>/<version>/`, project state under `projects/<key>/state.sqlite`. User binaries and active user-version shims go to `~/.local/bin` (Windows `%LOCALAPPDATA%\Vaelget\bin`). Project scope has no project-local artifacts, shims, or user shim writes, and does not touch vaelhearth's `shims`; activate via vaelhearth, project setup, or `vget --project <dir> which|exec|env`. Profiles use `schema_version = 1` and may be TOML, YAML, JSON, or TypeScript (`machine.ts` / `machine.vts`) evaluated with `defineMachineConfig`.

## Profile formats

The runnable TOML and TypeScript examples are [`examples/machine-dsc/machine.toml`](../examples/machine-dsc/machine.toml) and [`examples/machine-dsc/machine.ts`](../examples/machine-dsc/machine.ts). The TOML example references a local `./registry`; provide that registry (and package IDs used by the profile) before applying it.

```toml
schema_version = 1

[machine]
id = "developer-workstation"

[defaults]
scope = "user"
reboot_policy = "defer"

[[registries]]
name = "workstation"
location = "./registry"

[[packages]]
id = "git"
ensure = "present"
scope = "machine"
reboot = "if_required"

[[packages]]
id = "editor"
ensure = "latest"
scope = "user"
depends_on = ["git"]
```

Profiles can mix package scopes (`machine`, `global`, `system`, `host`, `user`, and `project`) in one run. The machine/global/system/host spellings represent the global installation scope; `user` and `project` select their respective scopes. Each `[[registries]]` entry has a `name` and `location`. A `vpkg` source may identify a registry package or local path; `ospm` sources specify a provider and OS package name. `ensure` is `present` (satisfy existence/version constraint), `latest` (converge to the latest permitted version), or `absent`. `depends_on` orders profile entries topologically. `side_by_side` is supported for vpkg entries. OS/architecture filters allow entries to be skipped on nonmatching targets.

TypeScript supports ordinary loops and conditionals plus `ctx.vars`; camelCase keys such as `schemaVersion`, `rebootPolicy`, and `dependsOn` are normalized to profile field names. The example uses `defineMachineConfig`. The scripting config module also exports `ENSURE`, `REBOOT_POLICY`, and `REBOOT` constants for typed profile authoring.

```sh
vget render examples/machine-dsc/machine.ts --format toml
vget apply examples/machine-dsc/machine.toml --diff
vget apply examples/machine-dsc/machine.toml --dry-run
vget apply examples/machine-dsc/machine.toml
```

`--diff` plans without changing the machine. `--dry-run` also avoids effects. For profile variables use repeatable `--var KEY=VALUE` (for TypeScript `ctx.vars`), e.g. `vget apply profile.ts --var profile=dev --diff`. `--root DIR` selects an isolated sandbox; OSPM operations are refused with `--root`, and cross-OS apply requires it.

## Reboot checkpoints and resume

A reboot boundary can be requested by a profile entry's `reboot = "required"`, a package manifest's `[install] reboot_required = true` (optionally with `reboot_reason`), an OS installer exit status `3010` (`ERROR_SUCCESS_REBOOT_REQUIRED`), or `reboot = "if_required"` when the platform reboot-pending probe reports pending state. Probes include `/var/run/reboot-required` on Linux and Windows PendingFileRenameOperations/RebootRequired indicators.

The effective policy is selected with `--reboot-policy defer|prompt|auto|never` (or the profile default):

- `defer`: checkpoint and stop for a later resume.
- `prompt`: ask before rebooting when interactive.
- `auto`: trigger reboot through the platform driver.
- `never`: continue execution without stopping at the reboot boundary.

At a reboot-required checkpoint, apply exits with code **3**. Human output identifies the checkpoint; `--json` emits structured JSON including the run outcome. Checkpoints are durable, atomic SQLite v5 records in `dsc_runs` and `dsc_run_steps`.

```sh
# Resume the latest eligible run, or choose a run explicitly:
vget apply --resume
vget apply --resume=RUN_ID

# Inspect latest run or a selected run:
vget apply --status
vget apply --status=RUN_ID --json

# Schedule continuation after reboot, then resume it:
vget apply profile.toml --resume-on-boot
```

Resume verifies the profile's SHA-256 against the saved run. A `boot_id` barrier prevents continuing an awaiting-reboot run before the machine has rebooted; `--ignore-reboot-barrier` explicitly bypasses that check and requires `--resume`. `--resume-on-boot` uses platform-appropriate systemd, LaunchAgent, or RunOnce registration where supported, and removes the exact registration on completion. `--status[=RUN_ID]` reports saved steps without applying them.

Additional apply options verified by the CLI include `--deny-scripts`, repeatable `--accept-script-module MODULE`, `--verify-sig`, and `--pub-key PATH`. Global options include `--scope`, `--project`, `--os`, `--arch`, `--abi`, `--registry`, `--root`, `--dry-run`, and `--json`.
