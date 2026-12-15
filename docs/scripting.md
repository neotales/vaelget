# Script and config authoring

Vaelget embeds `vaeljs-lite-core` version `=0.0.0-alpha.18`, which runs package configs and lifecycle scripts in QuickJS. The runtime does not provide shell access. See [the architecture review](architecture-review.md) for its resource limits and security boundary.

## Supported file types

Package and machine configs and install or uninstall scripts accept these extensions:

| Language | Extensions |
| --- | --- |
| TypeScript with erasable type syntax | `.vts`, `.ts`, `.mts` |
| JavaScript ESM | `.vjs`, `.js`, `.mjs` |

Package discovery checks `vpkg.vts`, `vpkg.ts`, `vpkg.mts`, `vpkg.vjs`, `vpkg.js`, and `vpkg.mjs`, in that order. The runtime maps `.vts` imports to TypeScript files and `.vjs` imports to JavaScript files. Config files and lifecycle scripts can import sibling `.vts` and `.vjs` helpers.

## Write package and machine configs

Package configs can use `defineConfig`, `defineBundle`, or `defineTargetMatrix`. Machine configs can use `defineMachineConfig`. `definePackages` creates a machine package section for an embedded host config:

```ts
import { definePackages } from "vaelget:config";

export default definePackages([
  "ripgrep",
  { id: "jq", provider: "brew", os: "macos" },
]);
```

Pure host-config files support a default object, a default `definePackages(...)` or `defineMachineConfig(...)` call, and named exports such as `packages`, `vaelget`, or `tools`. `vget apply`, `vget validate`, and `vget render` can extract a section with `--section`. The parser ignores unrelated host keys outside the selected section and rejects unknown fields inside it. See [desired-state section extraction](desired-state.md#extract-a-section-from-a-host-config).

Use `vget init --format vts|ts|vjs|js|toml|yaml` to create a package config. Use `vget types` to print TypeScript declarations. Use `vget render` to emit JSON, TOML, or YAML.

## Pass host-evaluated config to Rust

Vaelhearth, Vaelflow, and Vaelimago can evaluate host-only modules such as `vael:hearth`, then pass the resulting JSON value into `MachineProfile::from_json_value(&value, &options)`. Set the default scope to project for project tools:

```rust
let options = MachineParseOptions::default()
    .with_default_scope(InstallScope::Project);
let profile = MachineProfile::from_json_value(&value, &options)?;
```

For raw section text, call `MachineProfile::parse_section(raw, format, &options)`. Both APIs use the same validation and scope resolution as `vget`.

## Run lifecycle scripts

Install scripts export `install(vg)` and return validated install actions through the SDK at `/vaelget/sdk.js`:

| Method | Effect |
| --- | --- |
| `vg.mkdir(root, path)` | Create a directory |
| `vg.copyFile(src, root, dest, opts?)` | Copy a file |
| `vg.copyDir(src, root, dest, opts?)` | Copy a staging or `tmp:` directory (`"."` / `"tmp:."` for root) |
| `vg.writeConfig(dest, content, opts?)` | Write config data |
| `vg.writeFile(root, dest, content, opts?)` | Write a file |
| `vg.installBin(src, name?)` | Install a binary or `app:<rel>` trampoline shim |
| `vg.installFont(src, name?)` | Install a font |
| `vg.installIcon(src, name, size?)` | Install an icon |
| `vg.installDesktopIcon(options)` | Create a desktop entry |
| `vg.installMenuEntry(options)` | Create a menu entry |
| `vg.registerFileExtension(options)` | Register a file extension |
| `vg.extractArchive(options)` | Extract a bounded archive |
| `vg.setPermissions(options)` | Set permitted file permissions |
| `vg.installService(options)` | Install a service |
| `vg.installScheduledTask(options)` | Install a scheduled task |
| `vg.killProcess(options)` | Stop a process |
| `vg.setRegistryValue(options)` | Set a Windows registry value |
| `vg.setEnv(options)` | Set or update a managed environment variable (`demands.env = true`) |
| `vg.addToPath(options?)` | Prepend a package directory to `PATH` (`demands.env = true`) |

On `vg.copyDir` and `vg.extractArchive`, `allowRelativeSymlinks` defaults to `false` and is Unix-only; escaping, absolute, chained, directory, and dangling symlinks are rejected. On Windows, extensionless `app:<rel>` targets probe `.exe`, `.cmd`, and `.bat` before `<rel>`.

The installer checks every action against the manifest's `[demands]` and package scope before it writes to disk. A declared uninstall script is stored with the package bundle SHA-256. Vaelget checks that digest before running the script.

## Understand the script boundary

By default, scripts use an in-memory virtual filesystem capped at 4 MiB. The runtime caps the heap at 16 MiB, the stack at 1 MiB, and execution at 500,000 interrupt ticks. Scripts cannot access host files, the network, processes, or environment variables by default.

Privileged `vael:*` modules require declarations under `[demands].script_modules` and approval through `--accept-script-module MODULE` or policy. `--root` blocks host-access modules.
