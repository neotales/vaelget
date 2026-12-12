# Vaelget Examples

Runnable example manifests and `vpkg.ts` bundles for `vget`.

## Index

| Example | Kind | Highlights |
| --- | --- | --- |
| [hello-vpkg](hello-vpkg/vpkg.toml) | `package` (TOML) | Declarative `vpkg.toml` + sandboxed `scripts/install.js`, fonts, icons, desktop/menu/MIME entries |
| [hello-meta](hello-meta/vpkg.toml) | `meta` (TOML) | Metapackage mapping Linux/macOS to `hello-vpkg` and Windows to `ospm` (`winget`) |
| [advanced-vpkg](advanced-vpkg/vpkg.toml) | `package` (TOML) | Permissions presets, services, scheduled tasks, configs, completions, PATH, demands |
| [external-tool](external-tool/vpkg.toml) | `external` (TOML) | Direct SHA-256 verified upstream archive download (`[demands] network = true`) |
| [matrix-meta](matrix-meta/vpkg.ts) | `meta` (`vpkg.ts`) | `defineConfig` + `for` loop building a standalone `meta` target matrix |
| [multi-target-vpkg](multi-target-vpkg/vpkg.ts) | Bundle (`defineTargetMatrix`) | Single `vpkg.ts` packing 5 OS/arch `.vpkg` archives + shared `files/` + `vael-cli` `meta` manifest (with `ospm` fallback) |
| [loop-bundle-vpkg](loop-bundle-vpkg/vpkg.ts) | Bundle (`defineBundle` + `for`) | Explicit `for` loop with per-artifact `bins` remapping (`dist/...` -> `bin/forge`), per-OS generated config, and `meta` manifest |
| [matrix-external](matrix-external/vpkg.ts) | `external` (`vpkg.ts`) | `defineConfig` + `for` loop generating a GitHub release matrix across Linux/macOS/Windows |
| [machine-dsc](machine-dsc/machine.toml) | Machine DSC (TOML and TypeScript) | Workstation scopes, dependencies, OS filters, reboots, and variable-driven configuration |

## Common Workflows

### Machine profiles

The [TOML](machine-dsc/machine.toml) and [TypeScript](machine-dsc/machine.ts)
profiles illustrate desired workstation state. Their package IDs and `./registry`
are examples: publish appropriate packages there or adapt the profile before applying.
The registry path is relative to the profile; project-scoped packages need a project.
Review the plan before changing a machine:

```sh
vget validate examples/machine-dsc/machine.toml
vget validate examples/machine-dsc/machine.ts
vget render examples/machine-dsc/machine.ts --format toml
vget apply examples/machine-dsc/machine.ts --var profile=dev --diff --project .
```

Remove `--diff` to converge. A deferred reboot returns exit code 3; use the
reported run ID with `vget apply --resume <run_id>` after restarting.

### 1. Validate & render `vpkg.ts` into `.toml` / `.yaml`

```sh
vget validate examples/multi-target-vpkg/vpkg.ts
vget render examples/multi-target-vpkg/vpkg.ts --out-dir /tmp/vael-cli-manifests
vget render examples/matrix-external/vpkg.ts --format yaml
```

### 2. Pack multiple OS/arch `.vpkg` files + `meta` manifest from one `vpkg.ts`

```sh
vget pack examples/multi-target-vpkg --out-dir /tmp/vael-cli-dist
vget inspect /tmp/vael-cli-dist/vael-cli-linux-x86_64-1.0.0.vpkg
```

You can also use `defineBundle` with an explicit `for` loop to remap flat compiler outputs:

```sh
vget pack examples/loop-bundle-vpkg --out-dir /tmp/forge-dist
```

### 3. Publish a multi-target `vpkg.ts` bundle into a local registry & test cross-platform resolution

```sh
vget registry init /tmp/vael-reg --name demo
vget registry publish /tmp/vael-reg examples/multi-target-vpkg/vpkg.ts

# Inspect how the `vael-cli` metapackage resolves for each platform:
vget --registry /tmp/vael-reg --os linux --arch x86_64 registry resolve vael-cli
vget --registry /tmp/vael-reg --os linux --arch x86_64 --abi musl registry resolve vael-cli
vget --registry /tmp/vael-reg --os macos --arch aarch64 registry resolve vael-cli
vget --registry /tmp/vael-reg --os windows --arch x86_64 registry resolve vael-cli
vget --registry /tmp/vael-reg --os windows --arch aarch64 registry resolve vael-cli

# Test installing into an isolated sandbox directory:
vget --root /tmp/vael-sandbox --registry /tmp/vael-reg install vael-cli
```

### 4. Generate TypeScript IDE declarations

```sh
vget types -o vaelget.d.ts
```
