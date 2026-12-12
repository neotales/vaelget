# Constrained `vaeljs-lite` Scripting

Vaelget embeds `vaeljs-lite-core` 0.0.0-alpha.11 (QuickJS) instead of allowing arbitrary `bash` or `pwsh` installer scripts.

## Security Boundary

`vaeljs-lite-core` is compiled with `default-features = false` and **excludes**:
- `vael-exec` (no shell or child processes)
- `vael-fs` real host filesystem (replaced by `virtual-fs` in-memory filesystem)
- `vael-archive` (nested archive extraction runs in Rust via `vg.extractArchive` against `SafeRoot::Tmp` or demanded `allow_extract` folders)
- `vael-fetch`, `vael-ssh`, `remote`, `npm` (no network access)
- `vael-os`, `node-compat`

Enabled safe modules:
- `vael:template` (Go `text/template` + Sprig helpers)
- `vael:strings`, `vael:path`, `vael:fmt`, `vael:console`, `vael:error`, `vael:results`
- Erasable TypeScript stripping (`.ts` / `.mts`)
- `virtual-fs` (bounded 4 MiB in-memory store holding `/vaelget/context.json`, `/vaelget/sdk.js`, `/pkg/...`, and `/vaelget/actions.json`)

## SDK Surface (`/vaelget/sdk.js`)

Install scripts export `install(vg)` (sync or `async` Promise-chain) and emit declarative [`InstallAction`](../crates/vaelget-manifest/src/action.rs) records via:

- `vg.mkdir(root, path)`
- `vg.copyFile(src, root, dest, opts?)` (supports `tmp:<rel>` sources when `[demands] tmp = true`)
- `vg.copyDir(src, root, dest, opts?)`
- `vg.writeConfig(dest, content, opts?)` / `vg.writeFile(root, dest, content, opts?)`
- `vg.installBin(src, name?)`
- `vg.installFont(src, name?)`
- `vg.installIcon(src, name, size?)`
- `vg.installDesktopIcon({ name, exec, icon?, comment?, categories?, terminal? })`
- `vg.installMenuEntry({ name, exec, icon?, comment?, categories?, terminal?, mimeTypes? })`
- `vg.registerFileExtension({ extension, mimeType, appName, exec, icon?, description? })`
- `vg.extractArchive({ src, format, root, dest, stripComponents?, members?, sha256?, overwrite? })`
- `vg.setPermissions({ root, path, preset?, unixMode?, windowsAcl?, recursive? })`
- `vg.installService({ name, description, exec, args?, workingDir?, env?, trigger, enable?, startNow? })`
- `vg.setRegistryValue({ hive, subkey, name, value, overwrite? })`

Every emitted action is validated against `[demands]` and `InstallScope` by `vaelget-manifest::validate_action_with_demands` before `vaelget-installer` touches disk.

## Privileged script modules and lifecycle

Privileged `vael:*` `script_modules` are demand-gated. The default is a `VirtualFs`; host modules must be explicitly accepted with `--accept-script-module MODULE` (or approved by policy). Modules requiring host access are denied inside the `--root` sandbox. An optional `uninstall(vg)` lifecycle script is persisted and its complete bundle SHA-256 is verified at uninstall time.

## Config authoring

Package config scripts may use `defineConfig`, `defineBundle`, and `defineTargetMatrix`; machine profiles use `defineMachineConfig`. TypeScript declaration output is available through `vget types`, while `vget render` evaluates `vpkg.ts`/`vpkg.vts` into TOML, YAML, or JSON. `vget init --format ts|vts` scaffolds the package config and types.
