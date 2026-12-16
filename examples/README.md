# Vaelget examples

These examples use `vget` to validate manifests, render scripted configs, pack packages, and apply machine profiles. Package IDs are scoped `<scope>/<name>` (for example `neotales/hello-vpkg` and `acme/matrix-meta`) and local registries are placeholders. Add matching packages before you apply a profile.

## Package examples

| Example | Format | What it shows |
| --- | --- | --- |
| [hello-vpkg](hello-vpkg/vpkg.toml) | TOML package | Install script, fonts, icons, desktop and menu entries |
| [hello-meta](hello-meta/vpkg.toml) | TOML metapackage | Route by OS to a Vaelget package or `winget` |
| [advanced-vpkg](advanced-vpkg/vpkg.toml) | TOML package | Permissions, services, scheduled tasks, config, and demands |
| [runtime-env-vpkg](runtime-env-vpkg/vpkg.toml) | TOML package | Side-by-side runtime env vars, path roots, and operators |
| [external-tool](external-tool/vpkg.toml) | TOML external manifest | Download an upstream archive and verify its SHA-256 |
| [matrix-meta](matrix-meta/vpkg.ts) | TypeScript metapackage | Build a target matrix with `defineConfig` |
| [multi-target-vpkg](multi-target-vpkg/vpkg.ts) | TypeScript bundle | Pack target-specific archives and a metapackage |
| [loop-bundle-vpkg](loop-bundle-vpkg/vpkg.ts) | TypeScript bundle | Map build outputs to package binary names |
| [matrix-external](matrix-external/vpkg.ts) | TypeScript external manifest | Define platform-specific upstream downloads |

Keep each `.vpkg` archive limited to one target. Use a metapackage or external manifest to select platform-specific packages.

Validate and render a scripted manifest:

```sh
vget validate examples/multi-target-vpkg/vpkg.ts
vget render examples/multi-target-vpkg/vpkg.ts --out-dir /tmp/vael-cli-manifests
vget render examples/matrix-external/vpkg.ts --format yaml
```

Pack a target matrix:

```sh
vget pack examples/multi-target-vpkg --out-dir /tmp/vael-cli-dist
vget inspect /tmp/vael-cli-dist/p8-neotales-vael-cli-linux-x86_64-1.0.0.vpkg
```

Create a local registry, publish a package, then install it in an isolated root:

```sh
vget registry init /tmp/vael-reg --name demo
vget registry publish /tmp/vael-reg examples/multi-target-vpkg/vpkg.ts
vget --registry /tmp/vael-reg --os linux --arch x86_64 registry resolve neotales/vael-cli
vget --root /tmp/vael-sandbox --registry /tmp/vael-reg install neotales/vael-cli
```

## Machine profiles

| Example | Format | What it shows |
| --- | --- | --- |
| [machine.toml](machine-dsc/machine.toml) | TOML | Scopes, dependencies, filters, and reboot policy |
| [machine.ts](machine-dsc/machine.ts) | TypeScript | Scripted profile with variables |
| [vaelenv.yaml](machine-dsc/vaelenv.yaml) | YAML host config | Embedded concise `packages` section |
| [workspace.vts](machine-dsc/workspace.vts) | VTS host config | Scripted host config with default and named packages exports |

The profiles use example scoped package IDs (`machine/developer-workstation` and `acme/*` packages) and the relative `./registry` location. Create the registry, publish those packages, and optionally curate aliases/tags (`aliases.toml`, `package.tags`) before you apply them. Without a profile registry, `vget` uses configured/default feeds or the built-in official feed (`--no-default-feed` disables it). Review each plan first:

```sh
vget validate examples/machine-dsc/machine.toml
vget validate examples/machine-dsc/machine.ts
vget render examples/machine-dsc/machine.ts --format toml
vget apply examples/machine-dsc/machine.toml --diff
vget --project . apply examples/machine-dsc/vaelenv.yaml --section packages --diff
vget --project . apply examples/machine-dsc/workspace.vts --section packages --diff
```

Remove `--diff` to apply a profile. A deferred reboot exits with code 3. Resume with the run ID shown by `vget`:

```sh
vget apply --resume RUN_ID
```

## Generate declarations

Write TypeScript declarations to the current directory:

```sh
vget types -o vaelget.d.ts
```
