# Cross-Platform Manifests, `[demands]`, & Metapackages

`VaelManifest` (`schema_version = 1`) supports TOML (`.toml`), YAML (`.yaml`/`.yml`), and JSON (`.json`). Unknown fields are rejected across both manifests and `InstallAction` IR.

## Package Kinds

### 1. `kind = "package"`
Native `.vpkg` package containing payload files (`files/`) and declarative `[install]` entries and/or an optional constrained `install.script` (`scripts/install.js` or `.ts`).

### 2. `kind = "meta"` (Metapackages)
Routes a single logical package ID to OS/arch/ABI-specific destinations (`[[targets]]`). Resolution ranks specificity deterministically:

1. Exact `os` + exact `arch` + exact `abi`
2. Exact `os` + exact `arch`
3. Exact `os` + `arch = "any"`
4. `os = "any"` + `arch = "any"`

Each `[[targets]]` entry selects exactly one of:
- `package = "<pkg-id>"` (with optional SemVer `version` requirement)
- `url = "https://..."` + mandatory `sha256 = "..."`
- `[targets.ospm]` (`provider`, `package`, optional `version`)

### 3. `kind = "external"` (Upstream Software Manifests)
Downloads existing upstream software (`raw`, `tar`, `tar.gz`, `tar.zst`, `tar.xz`, `zip`) over HTTPS (or `file://` when `--allow-file-urls` is set), verifies **mandatory `sha256`** (and optional `blake3`) **before** extraction, enforces archive safety limits, and runs `[install]` actions.

## `[demands]` Capability Gate

Dependencies are declared as `[[dependencies]]` with package IDs and optional SemVer constraints; registry installs resolve the transitive dependency DAG. An upgrade recalculates the demands report and requires approval when `DemandsDiff` detects new capabilities. Project tools and side-by-side package versions share the user-level store at `~/.local/share/vael/`; user-facing binaries and shims are exposed through `~/.local/bin`. This store model complements vaelhearth.

Privileged operations must be declared upfront in `[demands]`:

```toml
[demands]
tmp = true
services = true
win_registry = ["Software\\NeoTales\\MyApp"]
scheduled_tasks = true
kill_processes = true
file_extensions = true
desktop_shortcuts = true
menu_entries = true
script_modules = ["vael:fs"]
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

The full demand categories are `scheduled_tasks`, `kill_processes`, `file_extensions`, `desktop_shortcuts`, `menu_entries`, `script_modules`, `reboot`, `machine`, `env`, `tmp`, `folders`, and `win_registry` (as well as service demands). Signature trust is configured in `config.toml` under `[trust]`, including `require_signatures` and trusted keys optionally restricted to package IDs.

Package installation may declare reboot metadata:

```toml
[install]
reboot_required = true
reboot_reason = "System component update"
```

See the [machine desired-state guide](desired-state.md) for profile-level reboot behavior and resumable application.

## Safe Root Categories

Files and OS integrations target managed [`SafeRoot`](../crates/vaelget-core/src/lib.rs) categories:
`bin`, `app`, `data`, `config`, `cache`, `fonts`, `icons`, `desktop`, `menu`, `mime`, `tmp` (ephemeral), `services` (`InstallService` only), `registry` (`SetRegistryValue` only).
