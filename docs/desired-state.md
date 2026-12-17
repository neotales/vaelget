# Machine desired state

`vget apply` compares a machine profile with installed packages, plans changes, and applies them in dependency order. SQLite records progress so a run can continue after a reboot.

Profiles support TOML, YAML, JSON, and pure `.vts`, `.ts`, `.mts`, `.vjs`, `.js`, and `.mjs` config files. Parsing limits input to 1 MiB, nesting to 64 levels, and values to 65,536 nodes.

## Write a package profile

The concise `packages` field accepts a list, a map, or detailed objects. The `machine` metadata is optional. Without it, `vget` uses `machine/<file-stem>` or `machine/profile` (library callers can also set `MachineParseOptions::fallback_id`).

List items accept package IDs, ID and version pairs, provider prefixes, and local package paths:

```yaml
packages:
  - acme/ripgrep
  - acme/ripgrep@14.1.0
  - jqlang/jq@latest
  - brew:jq
  - apt:curl
  - vpkg:acme/my-app@^1.2
  - ./dist/my-app.vpkg
```

Map entries use the key as the package name. A string value sets its version. An object can set fields such as `provider` and `os`:

```yaml
packages:
  acme/ripgrep: "14.1.0"
  acme/jq:
    provider: brew
    package: jq
    os: macos
  "apt:curl": latest
```

Detailed objects accept `id`, `provider`, `package`, `path`, `registry`, `version`, `scope`, `ensure`, `os`, `arch`, `depends_on`, `reboot`, `reboot_reason`, `accept_demands`, and `side_by_side`. The camelCase forms `dependsOn`, `rebootReason`, `acceptDemands`, and `sideBySide` are aliases. `scope` selects the installation scope; `target` is an alias for `scope`. `os` and `arch` accept a string or a list. `registries` accepts a list of `{ name, location }` objects or a map from registry name to location. Profiles with no `registries` and no `--registry` use configured feeds in `config.toml` (or the built-in official feed unless disabled with `--no-default-feed`/`VAELGET_DISABLE_DEFAULT_FEED=1`).

Conflicting aliases fail closed. For example, a profile cannot set both `schema_version` and `schemaVersion`, or both `packages` and `tools`. A provider source cannot combine incompatible fields such as `provider: apt` with `path` or `registry`.

The full legacy form remains supported:

```toml
[[packages]]
id = "acme/git"
ensure = "present"

[packages.source]
type = "vpkg"
registry = "workstation"
```

## Extract a section from a host config

Use `--section` to select a dot-separated path on `vget apply`, `vget validate`, or `vget render`:

```sh
vget apply vaelenv.yaml --section packages --diff
vget validate vael.toml --section vaelget
vget render workspace.vts --section deploy.packages --format toml
```

`vget` recognizes host environment filenames `vaelenv.vts`, `.vaelenv.vts`, `vaelenv.ts`, `.vaelenv.ts`, `vaelenv.toml`, `.vaelenv.toml`, `vaelenv.yaml`, `.vaelenv.yaml`, `vaelenv.yml`, and `.vaelenv.yml` (precedence order). For these files:

- `vget apply` and `vget validate` default `--section` to `packages` when omitted, so sibling `env`, `tasks`, `context`, and `vault` sections are never read as desired package state.
- `vget apply` defaults the effective scope to `project` rooted at the profile directory when `--scope` is omitted.
- Omitting the profile argument on `vget apply` auto-discovers the nearest `vaelenv.*` file from `--project` or the current directory.
- `vaelenv.ts` files importing `defineConfig`, `defineProject`, `definePackages`, `defineTask`, `defineJob`, `defineContext`, `defineEnv`, or `defineVault` from `"vael:env"` (the canonical shared multi-tool config shim; `"vael:hearth"` remains a temporary compatibility alias) evaluate through a pure pass-through shim, and only the `packages` section is extracted.

Explicit `--section` and `--scope` options override these defaults.

```sh
vget apply vaelenv.yaml --diff      # packages only, project scope
vget apply --diff                   # auto-discovered vaelenv.*
vget validate vaelenv.ts            # packages section only
```

Supported data formats are TOML, YAML, and JSON. Scripted host files can use pure `.vts`, `.ts`, `.mts`, `.vjs`, `.js`, or `.mjs` source. Scripts can export a default object, `definePackages(...)`, or `defineMachineConfig(...)`. They can also export named `packages`, `vaelget`, or `tools` values. Script configs can import sibling `.vts` and `.vjs` helpers.

Without `--section`, parsing checks a `vaelget` table first. It then checks a standalone envelope containing `machine`, `defaults`, `registries`, or `schema_version`, followed by embedded `packages`, then `tools`. The last form supports Vaelhearth and Vaelflow configs.

The outer host config may contain unrelated keys such as `env`, `tasks`, `workflows`, and `vaults`. The parser ignores those keys outside the selected data. It rejects unknown fields inside `vaelget`, `packages`, `tools`, `machine`, `defaults`, and `registries`. Standalone `.vpkg` definitions use strict root validation and do not use this relaxed outer boundary. See [manifest root shapes](manifest.md#two-root-shapes-strict-package-manifest-and-embedded-desired-state).

## Resolve scopes

Packages without an explicit scope inherit the caller's default. `vget --project <dir>` sets the default to `project`. Standalone `vget` defaults to `user`. Embedders can set `defaults.scope`.

Native `vpkg` packages and project-capable providers accept `project`, `user`, or `global`. The aliases `machine`, `system`, and `host` mean `global`. Project-capable providers include `cargo`, `go`, `npm`, `pnpm`, `yarn`, `bun`, `deno`, `uv`, `pipx`, `dotnet`, `gem`, `composer`, `aqua`, `github`, `gitlab`, `archive`, and `builtin`.

OS package managers enforce their installer's scope:

| Provider class | Providers | Default | Accepted scopes |
| --- | --- | --- | --- |
| Machine only | `apt`, `dnf`, `yum`, `pacman`, `apk`, `zypper`, `choco`, `pkgin`, `macports`, `freebsd-ports`, `pkg`, `aur` | `global` | `global` |
| User only | `scoop` | `user` | `user` |
| User or machine | `winget`, `brew`, `flatpak`, `win-installer` | `user`, or `defaults.scope` | `user`, `global` |

The third class accepts `defaults.scope` only when it is `user` or `global`. It rejects `project`. Providers reject all unsupported scope overrides.

## Activate project packages

Project packages use the shared store. The data root is `$VAEL_DATA_HOME`, then `$XDG_DATA_HOME/vael`, then `~/.local/share/vael` on Linux and macOS. Windows uses `%USERPROFILE%\.local\share\vael`, then `%LOCALAPPDATA%\vael`.

Versioned packages live at `installs/vpkg/<scope>/<name>/<version>/`. Project state lives at `projects/<key>/state.sqlite`. Project scope does not write project-local binaries or modify `~/.local/bin`. User binaries and active user-version shims go in `$XDG_BIN_HOME` or `~/.local/bin` on Linux and macOS, or `XDG_BIN_HOME` or `%LOCALAPPDATA%\Programs\bin` on Windows (automatically added to the user `PATH`).

`vget --project <dir> env` outputs validated active package `PATH` entries and managed package environment variables (`set`, `default`, `prepend_path`, and `append_path`) for `bash`, `zsh`, `fish`, `powershell`, and `nushell`. With `--json`, it returns `path_entries`, `env`, and `env_ops` entries carrying `key`, `op`, `value`, and `source_package` (the package file slug `p<scope-len>-<scope>-<name>`). `vget --project <dir> exec` also applies the resolved managed environment variables and `PATH` entries to the child process:

```sh
eval "$(vget --project . env)"
vget --project . exec ripgrep --version
vget --project . env --json
```

For directory-switching hooks, `vget shell hook <shell>` emits a hook for bash (`PROMPT_COMMAND`), zsh (`add-zsh-hook chpwd`), fish (`--on-variable PWD`), powershell (wrapped `prompt`), or nushell (`hooks.env_change.PWD`), optionally prepending the managed shims directory with `--shims`. `vget shell activate <shell>` (with `--hook` for hook invocations) and `vget shell deactivate <shell>` emit minimal diff-only scripts; re-entering the same project emits nothing, switching projects restores removed variables, and leaving restores the exact host `PATH` and environment. Completions live under the hidden `vget shell completion <shell>` / `vget shell completions <shell>` subcommands (and legacy `vget completion <shell>`).

Vaelhearth and other Rust embedders can call `vaelget_installer::resolve_project_env`, `vaelget_installer::resolve_project_env_with_env`, or `vaelget_installer::resolve_scope_env` along with `ResolvedEnv::apply_to_env`, or use the shared reusable engine in `vaelget-env::shell` (`ShellKind`, `HookStateVars`, `ShellEnvDiff`, `compute_shell_activation_diff`, `render_shell_hook`). The engine fails closed on invalid environment keys, control characters, blocked sensitive/injection keys, and poisoned tracking variables such as `__VGET_PREV_MANAGED_ENV` (or custom prefixes), and computes a diff-only delta on directory changes that restores prior values when exiting the directory.

## Apply and inspect a profile

The [machine DSC examples](../examples/README.md#machine-profiles) show TOML, TypeScript, YAML, and VTS inputs.

```sh
vget render examples/machine-dsc/machine.ts --format toml
vget apply examples/machine-dsc/machine.toml --diff
vget apply examples/machine-dsc/machine.toml --dry-run
vget apply examples/machine-dsc/machine.toml
```

`--diff` prints the plan without changing the machine. `--dry-run` also avoids effects. Use repeatable `--var KEY=VALUE` to set profile variables.

## Resume after a reboot

Set `reboot` to `required` on a profile entry, or let a package or installer request a reboot. The `defer` policy saves a checkpoint and stops. A reboot-required checkpoint exits with code 3.

```sh
vget apply --resume
vget apply --resume=RUN_ID
vget apply --status
vget apply --status=RUN_ID --json
vget apply profile.toml --resume-on-boot
```

SQLite stores the profile section in `dsc_runs.profile_section`. Manual resume recovers the original `--section`. A conflicting section override fails. Automatic resume commands also retain `--section` and `--feed-pubkey`, so they use the same profile data and feed trust keys.

Resume checks the profile SHA-256 saved with the run. A boot ID check blocks continuation before the machine reboots. Pass `--ignore-reboot-barrier` with `--resume` to bypass that check. `--status` reports saved steps and does not apply changes.

Set `--reboot-policy` to `defer`, `prompt`, `auto`, or `never`. Use `--root DIR` for an isolated sandbox. OSPM operations are refused in that sandbox.
