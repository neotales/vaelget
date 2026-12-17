# Cross-platform manifests, demands, and metapackages

`VaelManifest` (`schema_version = 1`) supports scripted configs (`.vts`, `.ts`, `.mts`, `.vjs`, `.js`, `.mjs`) and declarative manifests (`.json`, `.toml`, `.yaml`, `.yml`). Unknown fields are rejected across manifests, the `InstallAction` IR, and policy configs.

## Authoring precedence and canonical JSON

When discovering a package inside a directory (`vget pack`, `vget registry publish`, `vget registry index`), Vaelget evaluates entrypoints in deterministic precedence:

1. `vpkg.vts`, then `vpkg.ts`, then `vpkg.mts`
2. `vpkg.vjs`, then `vpkg.js`, then `vpkg.mjs`
3. `vpkg.json`, then `vpkg.toml`, then `vpkg.yaml`, then `vpkg.yml`

All formats compile down to validated `VaelManifest` structures and are consolidated into **canonical JSON** (`vpkg.json` inside `.vpkg` archives and `packages/<shard>/<scope>/<name>/vpkg.<version>.json` in v2 flat feeds, where `<shard>` is the first byte of the package's `<scope>` segment: `a`..`z`, or `0` for digits and other non-letters). Package identifiers are scoped `<scope>/<name>` (`PackageId`), e.g. `jqlang/jq` or `neotales/hello-vpkg`.

`package.aliases` declares validated short-alias proposals (up to 16 unique `PackageAlias` entries, no `/`); publishing or indexing into a registry never auto-approves them. Only an explicit approved alias index (`aliases.ndjson.zst`) makes an alias resolvable. `package.tags` declares validated `PackageTag` search tags (up to 16 unique lowercase `[a-z0-9-]` entries without `--`) that a feed indexes into `tags.ndjson.zst`.

## Two root shapes: strict package manifest and embedded desired state

A document has one root shape, and the parser rejects the other shape instead of guessing.

**Strict package manifest root.** `VaelManifest` uses `deny_unknown_fields` at the root and in nested structs. The root holds only `schema_version`, `package`, `demands`, `dependencies`, `targets`, `sources`, and `install`. A top-level `machine`, `packages`, `tools`, or `vaelget` key is an unknown field here and fails validation. Use this shape for one installable package.

**Embeddable desired state section.** Desired state is the separate `MachineProfile` type in the same crate. It is not a field of `VaelManifest`. A host document may carry it in a section, and the section is bounded before it is read as a profile:

- No section: the root may be a full envelope (`machine`, `defaults`, `registries`, `packages`), a `vaelget` object holding that envelope, or a packages-only object holding `packages` or `tools` with no envelope keys. In the packages-only form, sibling host keys are ignored. A root with `package` and no `vaelget` is rejected as a package manifest, not a profile.
- `--section <path>`: a dot-separated path such as `packages`, `vaelget`, or `deploy.packages` is traversed segment by segment. An array, or a `packages` or `tools` object without envelope keys, becomes a packages-only profile. An object with envelope keys is parsed as a full envelope. Empty segments and missing sections fail.
- The full envelope is strict. Unknown envelope keys fail, and `packages` and `tools` must not both be set.

`vget validate`, `vget render`, and `vget apply` accept `--section`. Without `--section`, `vget validate` tries the profile parser first and falls back to the strict manifest parser. With `--section`, only the named section is validated as a profile. A scripted host config may export the section by name, hold it under `packages`, `tools`, or `vaelget` in the default export, or use `definePackages`. Other top-level host keys stay unread. See [desired-state.md](desired-state.md) for applying a profile, reboot checkpoints, and resume.

### Concise package entries and scope resolution

Inside `packages` (or its alias `tools`), entries may be strings, a map, or detailed objects:

- String list: `"acme/ripgrep"`, `"cargo:rg@0.1.0"`, `"jqlang/jq@latest"` (which sets `ensure = "latest"`), `"vpkg:acme/bat@0.24.0"`, or a local path such as `"./tools/my-tool.vpkg"`. A provider prefix selects that provider; non-`vpkg` provider shorthands derive a scoped local id `<provider>/<package>` (for example `brew:jq` becomes `brew/jq`). A scoped ID becomes a `vpkg` entry with package, path, and registry unset. Local path stems derive `local/<stem>`, and `DesiredPackageSpec` IDs must be scoped `<scope>/<name>`.
- Map: keys are scoped package ids (`<scope>/<name>`) or provider-qualified names. Values `""`, `"*"`, `"latest"`, and `"absent"` set presence or `ensure`. Any other string is a version requirement, or a provider shorthand when it carries a prefix.
- Detailed objects: use a nested `source`, or flat `provider`, `package`, `path`, and `registry` fields. Setting both forms fails. `id` must agree with a map key when both are present.

CamelCase aliases are accepted for `schemaVersion`, `rebootPolicy`, `allowMajorUpgrades`, `dependsOn`, `rebootReason`, `acceptDemands`, and `sideBySide`. Setting both the snake_case and camelCase spellings of one field fails instead of discarding one value.

Parsing is bounded. A profile document is limited to 1 MiB, nesting depth 64, and 65,536 nodes. `MachineParseOptions` carries the caller default scope, the section path, and a fallback machine id. A packages-only profile gets `schema_version = 1`, no registries, the caller default scope (user when the caller sets none), and the fallback machine id sanitized to `machine/<name>` (`machine/profile` when no usable fallback is given).

Scopes resolve per provider through `ospm_provider_scopes`. Providers such as `cargo`, `go`, `pnpm`, and `vpkg` support project, user, and global scopes. System managers such as `apt`, `dnf`, `pacman`, and `choco` support global only. `scoop` supports user only. `winget`, `brew`, and `flatpak`, plus any unrecognized provider, support user and global, and a project default falls back to user. An explicit scope outside the supported set fails closed. `DesiredPackageSpec::effective_scope` applies the same rule for one entry.

## Package kinds

### 1. `kind = "package"`

Native `.vpkg` package containing top-level binaries (`bin/`), payload assets (`files/`), and declarative `[install]` entries. A package may also carry an optional constrained lifecycle script (`scripts/install.{vts,ts,mts,vjs,js,mjs}`).

Keep `.vpkg` archives single-target to avoid multi-OS binary bloat in one archive. On Windows targets, extensionless bin references (`bin = "bin/tool"`, `bins = ["mytool"]`, and `bin:mytool` in services and launchers) automatically resolve `.exe`, `.cmd`, and `.bat` without creating redundant `.cmd` wrapper shims when an entrypoint already has `.exe`, `.cmd`, or `.bat`.

For runtime packages and external archives, `install.copy_dirs` accepts `src = "."` or `"tmp:."` (and `dest = "."`), and `install.bin` / `install.bins` accepts `app:<rel>` trampoline shims (on Windows, extensionless `app:<rel>` probes `.exe`, `.cmd`, and `.bat` before `<rel>`). On `[[sources]]`, `[[install.extract_archives]]`, and `[[install.copy_dirs]]`, `allow_relative_symlinks` defaults to `false`, is Unix-only, and rejects escaping, absolute, chained, directory, and dangling symlinks.

### 2. `kind = "meta"` (metapackages)

Routes one logical package ID to OS, arch, and ABI-specific destinations (`[[targets]]`). Resolution ranks specificity deterministically:

1. Exact `os`, exact `arch`, exact `abi`
2. Exact `os`, exact `arch`
3. Exact `os`, `arch = "any"`
4. `os = "any"`, `arch = "any"`

Each `[[targets]]` entry selects exactly one of:

- `package = "<pkg-id>"` (with optional SemVer `version` requirement)
- `url = "https://..."` plus mandatory `sha256 = "..."`
- `[targets.ospm]` (`provider`, `package`, optional `version`)

When both a non-OSPM (`package`/`url`) target and an `ospm` target exist for the same OS/arch, resolution defaults to **`NativeFirst`**: prefer the non-OSPM target, and fall back to `ospm` only when no non-OSPM target matches. Override per invocation with `vget install --provider <value>` / `vget plan --provider <value>` / `vget sources resolve --provider <value>` or `VAELGET_PROVIDER`:

- `auto` / `default` (default) — `NativeFirst`
- `vpkg` / `native` — `NativeOnly` (reject OSPM-only platforms)
- `ospm` — `OspmFirst`
- any OSPM provider name or alias (for example `winget`, `brew`, `apt`, `choco`, `freebsd-ports`) — require that provider's `ospm` target; ties list the tied providers and ask for `--provider <name>` or `VAELGET_PROVIDER`.

`vget` installs a selected `ospm` target by delegating to `vpm` (`--scope`, `install|upgrade|uninstall`, `<provider>:<package>[@version]`). Delegation fails closed under `--root` (it would modify the host OS), refuses cross-OS targets unless `--dry-run`, requires `--yes` or `--interactive` approval outside dry-run, and fails with `vpm not found on PATH` when `vpm` is unavailable (`VAELGET_VPM_BIN` overrides discovery, then sibling `vpm`, then `PATH`). `vpm` can likewise manage `vget`/`vpkg` packages through the `vget` provider (aliases `vpkg:`); every delegation hop appends to `VAELGET_DELEGATION_CHAIN`, failing closed on loops or nesting depth above 4.

### 3. `kind = "external"` (upstream software manifests)

Downloads existing upstream software (`raw`, `tar`, `tar.gz`, `tar.zst`, `tar.xz`, `zip`) over HTTPS, or `file://` when `--allow-file-urls` is set. It verifies **mandatory `sha256`** (and optional `blake3`) **before** extraction, enforces archive safety limits and `[network].allowed_external_hosts`, and executes `[install]` actions.

## `[demands]` capability gate

Dependencies are declared as `[[dependencies]]` with package IDs and optional SemVer constraints. Registry installs resolve the transitive DAG before writing files. Upgrades compare the persisted SQLite baseline against the new `DemandsReport` via `DemandsDiff` and require renewed approval if privileged demands increase.

Shared project and multi-version installs live under `$VAEL_DATA_HOME`, `$XDG_DATA_HOME/vael`, or `~/.local/share/vael` (Windows: `%USERPROFILE%\.local\share\vael` with `%LOCALAPPDATA%\vael` fallback) in `installs/vpkg/<scope>/<name>/<version>/`, with project state at `projects/<key>/state.sqlite`. User binaries and active user shims go to `$XDG_BIN_HOME` or `~/.local/bin` (Windows: `XDG_BIN_HOME` or `%LOCALAPPDATA%\Programs\bin`, automatically added to the user `PATH`). Project scope writes no project-local binaries, shims, or user shims. Use `vget --project <dir> which`, `exec`, or `env`, or use Vaelhearth.

Privileged operations must be declared upfront in `[demands]`:

```toml
[demands]
tmp = true
services = true
win_registry = ["Software\\NeoTales\\MyApp"]
scheduled_tasks = true
kill_processes = ["my-daemon"]
file_extensions = true
desktop_shortcuts = true
menu_entries = true
script_modules = ["vael:fs", "vael:os/env"]
reboot = true
machine = true
env = true

[[demands.folders]]
root = "data"
path = "vault"
allow_chmod = true
allow_acl = true
allow_extract = true
```

`script_modules` entries such as `vael:os/env` are privileged host modules: they must be demanded here and explicitly accepted (or auto-accepted by policy) before a script runs; undeclared privileged modules are denied. (`"vael:env"` is not a script module — it is the zero-privilege declarative config shim for `vaelenv.ts` files, with `"vael:hearth"` as a temporary compatibility alias.)

Optional reboot metadata lives under `[install]`:

```toml
[install]
reboot_required = true
reboot_reason = "System component update"
```

Trust and network policy in `config.toml` support `[trust]` (`require_signatures`, `require_signed_feeds`, `trusted_keys`, `trusted_feed_keys`) and `[network]` (`allowed_external_hosts`). See [desired-state.md](desired-state.md) for machine convergence and reboot checkpoints.

## Managed environment variables (`[[install.env]]`)

Packages declare managed environment variables under `[[install.env]]`, gated by `[demands] env = true`. Side-by-side installs across `project`, `user`, and `global` scopes isolate `SafeRoot::Env` inside `installs/vpkg/<scope>/<name>/<version>/env/`. In `user` and `global` scopes, `vget use` switches the projected environment files alongside shims.

- **`key`.** Validated by `validate_env_key`. It rejects linker and runtime injection keys: `LD_*`, `DYLD_*`, `PATH`, `IFS`, `BASH_ENV`, `ENV`, `COMSPEC`, `PATHEXT`, `PROMPT_COMMAND`, `ZDOTDIR`, `SHELLOPTS`, `PS4`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `GIT_SSH_COMMAND`, and `GIT_EXEC_PATH`.
- **Literal or template `value`.** Cannot be combined with `root` or `path`. Supports compile-time placeholders (`{{package_id}}`, `{{version}}`, `{{os}}`, `{{arch}}`, `{{scope}}`), install-time placeholders (`{{install_dir}}`, `{{bin_dir}}`, `{{app_dir}}`, `{{data_dir}}`, `{{config_dir}}`, `{{cache_dir}}`), and activation-time `{{project_dir}}`. `{{project_dir}}` expands only in `project` scope and is skipped outside it so shared version slots stay project-agnostic.
- **Path-based `root` and optional `path` (`EnvPathRoot`).** Cannot be combined with `value`. Accepts package roots (`app`, `bin`, `data`, `config`, `cache`), the OS primary root (`system` or `/`), or a host environment variable (`${ENV_VAR}`). When `path` is supplied without `root`, `root` defaults to the OS primary root, which resolves to `/` on Unix and `%SystemDrive%\` with `C:\` fallback on Windows. Host variable roots such as `${ProgramFiles}`, `${Program Files}`, or `${HOME}` resolve at activation time and are skipped when unset or whitespace-only.
- **`op` (`EnvVarOp`).** Controls how the value applies: `set` overwrites unconditionally and is the default, `default` sets only if unset or empty, and `prepend_path` and `append_path` join entries with `:` on Unix or `;` on Windows. Path-list operators reject empty or whitespace-only values.

```toml
[demands]
env = true

[[install.env]]
key = "JAVA_HOME"
root = "app"

[[install.env]]
key = "PKG_CONFIG_PATH"
root = "app"
path = "lib/pkgconfig"
op = "prepend_path"

[[install.env]]
key = "SSL_CERT_FILE"
path = "etc/ssl/certs/ca-certificates.crt"

[[install.env]]
key = "SDK_BIN"
root = "${Program Files}"
path = "Vendor/SDK/bin"
op = "append_path"
```

## Safe root categories

Files and OS integrations target managed [`SafeRoot`](../crates/vaelget-core/src/lib.rs) categories:
`bin`, `app`, `data`, `config`, `cache`, `fonts`, `icons`, `desktop`, `menu`, `mime`, `tmp` (ephemeral), `services` (`InstallService` and `InstallScheduledTask` only), and `registry` (`SetRegistryValue` only).
