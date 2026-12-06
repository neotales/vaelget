# Architecture & Security Review

This document summarizes Vaelget's threat model, cross-platform invariants, and sandboxing boundaries after the architectural review.

## Key Security & Sandboxing Guarantees

1. **Zero-host-FS `vaeljs-lite-core` Sandbox (`vaelget-script`)**
   - `vaeljs-lite-core` is compiled with `default-features = false`, omitting `vael-exec`, real `vael-fs`, `vael-fetch`, `vael-archive`, `vael-ssh`, `vael-os`, `node-compat`, `remote`, and `npm`.
   - Scripts run strictly inside a 4 MiB in-memory `VirtualFs` with bounded heap (`16 MiB`), call stack (`1 MiB`), and interrupt tick (`500_000`) limits.
   - `sdk.js` captures primordials (`Object.hasOwn`, `Object.freeze`, `Object.create(null)`, `JSON.stringify`, `Array.isArray`) at module load time so prototype pollution cannot inject unknown fields or `toJSON` hooks.
   - `InstallAction` enforces `#[serde(deny_unknown_fields)]`.

2. **Upfront `[demands]` Capability Gate (`vaelget-manifest` + `vaelget-installer`)**
   - `[demands]` in `vpkg.toml` declares `tmp`, `folders` (`allow_chmod`, `allow_acl`, `allow_extract`), `services`, and `win_registry` prefixes.
   - Enforced at manifest validation time, script compilation time (`run_install_script_with_demands`), and installer execution time (`execute_plan`).

3. **Safe Paths, No-Symlink Containment, and Exact Rollback (`vaelget-installer`)**
   - `PackageId` rejects Windows reserved device names (`CON`, `NUL`, etc.).
   - `validate_exec_ref` restricts desktop/menu/file-extension/service executables to `<bin>`, `bin:<name>`, or `app:<rel>` with zero shell metacharacters, quotes, or whitespace.
   - `RegisterFileExtension` rejects dangerous executable extensions (`.exe`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.msi`, `.dll`, `.reg`, etc.).
   - Every directory walk (`ensure_root_dir`, `ensure_contained_dir`, `resolve_contained_file`, `uninstall_package`) checks `fs::symlink_metadata` so post-install symlink swaps cannot escape roots.
   - Overwritten files are snapshotted (`OverwrittenFileBackup`) so mid-install rollback restores pre-existing user files rather than deleting them.

4. **Restricted Permissions, Nested Archives, Services, and Windows Registry**
   - `SafeRoot::Tmp` is backed by a per-install RAII `0o700` `TempDir` cleaned up on both commit and error. `tmp:<rel>` enables chaining nested archives without touching persistent roots.
   - `ExtractArchive` shares a single streaming extractor with cumulative byte (`1 GiB`), entry (`16_384`), file (`256 MiB`), compression-bomb (`100:1`), and case-insensitive collision guards.
   - `SetPermissions` is restricted to `demands.folders` inside package-private roots (`app`, `data`, `config`, `cache`) AND paths created/owned by the package. Unix modes forbid `suid`/`sgid`/`sticky`/world-write and require owner-read (`0o400`); pre-mutation permissions are snapshotted and owner-write is restored before removal so read-only directories uninstall cleanly.
   - `InstallService` renders systemd `.service`/`.timer`, launchd `.plist`, and Task Scheduler XML into `SafeRoot::Services` (raw file writes into `Services` and `Registry` are blocked) and runs `systemctl disable --now` / `launchctl bootout` / `schtasks /Delete` before file deletion on uninstall.
   - `SetRegistryValue` enforces `User -> HKCU` / `Global -> HKLM`, blocks `Microsoft`/`Classes`/`Policies`/`CurrentVersion\Run*` persistence locations, requires `[demands] win_registry` prefix match, snapshots previous values, and restores/deletes keys cleanly on uninstall.

5. **OSPM Provider Hardening (`vaelget-ospm`)**
   - `SystemRunner` drains `stdout` and `stderr` concurrently on scoped reader threads (eliminating pipe-buffer deadlocks).
   - Queries reject leading `-`, control characters, and Windows `cmd.exe` metacharacters (`&`, `|`, `^`, `%`, `<`, `>`, `"`, `;`), and CLI invocations pass `--` before package/query args.
   - `aur` provides read-only AUR RPC v5 search + `pacman -Qm` listing while failing closed on automated `install`/`update` so unreviewed `PKGBUILD` shell scripts are never executed implicitly.
