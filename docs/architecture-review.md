# Architecture and security review

This document summarizes Vaelget's threat model, cross-platform invariants, and sandboxing boundaries.

## Security and sandbox guarantees

1. **Constrained QuickJS Sandbox (`vaelget-script`)**
   - Scripts execute in `vaeljs-lite-core` with bounded heap (`16 MiB`), call stack (`1 MiB`), and interrupt tick (`500_000`) limits.
   - Config evaluation (`vpkg.vts`/`.ts`/`.mts`/`.vjs`/`.js`/`.mjs`) and default lifecycle scripts run hermetically inside an in-memory `VirtualFs` (`4 MiB` limit) with zero host filesystem, network, process, or environment access.
   - Privileged `vael:*` script modules are demand-gated (must appear in BOTH `[demands].script_modules` and `--accept-script-module` / policy), non-demanded modules are overridden with denying stubs, and host-access modules are unconditionally blocked in `--root` sandboxes.
   - `sdk.js` captures primordials (`Object.hasOwn`, `Object.freeze`, `Object.create(null)`, `JSON.stringify`, `Array.isArray`) at module load time so prototype pollution cannot inject unknown fields or `toJSON` hooks.
   - `InstallAction` enforces `#[serde(deny_unknown_fields)]`.

2. **Upfront `[demands]` Capability Gate (`vaelget-manifest` + `vaelget-installer`)**
   - `[demands]` declares `tmp`, `folders` (`allow_chmod`, `allow_acl`, `allow_extract`), `services`, `scheduled_tasks`, `kill_processes`, `win_registry`, `env`, `file_extensions`, `desktop_shortcuts`, `menu_entries`, `script`, `script_modules`, `network`, `machine`, and `reboot`.
   - Enforced at manifest validation time, script compilation time (`run_install_script_with_capabilities`), upgrade diff time (`DemandsDiff` against SQLite baseline), and installer execution time (`execute_plan`).

3. **Safe Paths, No-Symlink Containment, and Exact Rollback (`vaelget-installer`)**
   - `PackageId` rejects Windows reserved device names such as `CON` and `NUL`.
   - `validate_exec_ref` restricts desktop/menu/file-extension/service executables to `<bin>`, `bin:<name>`, or `app:<rel>` with zero shell metacharacters, quotes, or whitespace.
   - `RegisterFileExtension` rejects executable extensions such as `.exe`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.msi`, `.dll`, and `.reg`.
   - Every directory walk (`ensure_root_dir`, `ensure_contained_dir`, `resolve_contained_file`, `uninstall_package`) checks `fs::symlink_metadata` so post-install symlink swaps cannot escape roots; shared store slots lock with `rustix::fs::openat` (Unix) / file handle identity (Windows).
   - Overwritten files are snapshotted (`OverwrittenFileBackup`) so mid-install rollback restores pre-existing files rather than deleting them.

4. **Restricted Permissions, Nested Archives, Services, and Windows Registry**
   - `SafeRoot::Tmp` is backed by a per-install RAII `0o700` `TempDir` cleaned up on both commit and error. `tmp:<rel>` enables chaining nested archives without touching persistent roots.
   - `ExtractArchive` and `.vpkg` inspection share streaming bounds: cumulative size (`1 GiB`), entry count (`16_384` extract / `8_192` vpkg), single file (`256 MiB`), compression bomb (`100:1`), and case-insensitive collision guards. `.vpkg` fails closed if both `vpkg.json` and `vpkg.toml` are present.
   - `SetPermissions` is restricted to `demands.folders` inside package-private roots (`app`, `data`, `config`, `cache`) and paths owned by the package. Unix modes forbid `suid`/`sgid`/`sticky`/world-write and require owner-read (`0o400`); uninstall restores owner-write so read-only directories clean up safely.
   - `InstallService` / `InstallScheduledTask` render systemd `.service`/`.timer`, launchd `.plist`, and Task Scheduler XML into `SafeRoot::Services` (raw writes into `Services`/`Registry` are forbidden) and deactivate services before deleting artifacts.
   - `SetRegistryValue` enforces `User -> HKCU` / `Global -> HKLM`, blocks `Microsoft`/`Classes`/`Policies`/`CurrentVersion\Run*` persistence locations, requires `[demands].win_registry` prefix match, snapshots previous values, and restores/deletes keys on uninstall.

5. **Package & Feed Cryptographic Verification (`vaelget-core` + `vaelget-registry`)**
   - Ed25519 package signatures (`vaelget-ed25519-v1`) and multi-signature-capable feed signatures (`vaelget-feed-ed25519-v1`, `schema_version = 2` bundles) enforce strict domain separation and TOCTOU-free byte verification.
   - Signed v2 feeds bind `feed.json.sig` -> `feed.json` (`snapshot_version`, `expires_at`, `catalog_sha256`, `aliases_sha256`, `tags_sha256`) -> `catalog.ndjson.zst` (`index_sha256`), `aliases.ndjson.zst`, and `tags.ndjson.zst` -> `index/<shard>/<scope>/<name>.ndjson` (`manifest_sha256`) -> Tier-3 `vpkg.<ver>.json` and `.vpkg`. Publishing never auto-approves manifest aliases, and all trust checks fail closed.

6. **OSPM Provider Hardening (`vaelget-ospm`)**
   - `SystemRunner` drains `stdout` and `stderr` concurrently on scoped reader threads (eliminating pipe-buffer deadlocks).
   - Queries reject leading `-`, control characters, and Windows `cmd.exe` metacharacters (`&`, `|`, `^`, `%`, `<`, `>`, `"`, `;`), and CLI invocations pass `--` before package/query args.
   - `aur` provides read-only AUR RPC v5 search + `pacman -Qm` listing while failing closed on automated `install`/`update` so unreviewed `PKGBUILD` shell scripts are never executed implicitly.
