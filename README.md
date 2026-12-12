# Vaelget (`prototypes`)

Cross-platform universal package manager, deterministic `.vpkg` package format, registry, application installer, and desired-state convergence.

Vaelget complements [vaelhearth](https://github.com/vaelget/vaelhearth): shared project and multi-version data defaults to `$VAEL_DATA_HOME`, then `$XDG_DATA_HOME/vael`, then `~/.local/share/vael` on Linux/macOS (`%USERPROFILE%\.local\share\vael`, falling back to `%LOCALAPPDATA%\vael` on Windows). Versioned packages live under `installs/vpkg/<id>/<version>/`; project state lives under `projects/<key>/state.sqlite`. User binaries and active user-version shims go to `~/.local/bin` (Windows: `%LOCALAPPDATA%\Vaelget\bin`). Project scope creates no project-local or user shims and never uses vaelhearth's `shims`; activate with vaelhearth, project setup, or `vget --project <dir> which|exec|env`.

> **Branch note:** The `dev` branch intentionally holds only `README.md` and `LICENSE.md`. Active prototyping lives here on `prototypes` while `vendor/rs-ospm`, `.vpkg`, and the `vaeljs-lite` installer runtime are built out.

## Two CLIs

- **`vget`** — Native Vaelget `.vpkg` & manifest package manager:
  - Installs in `project`, `user`, or `machine` scope; `which`, `exec`, and `env` inspect and use installed commands.
  - Packs (`pack`, `pack-bin`), renders (`render`), generates types (`types`), initializes (`init`), inspects, validates, plans, verifies, and installs packages.
  - Manages registries (`registry`), resolves transitive install dependencies, reports `outdated` packages, supports `upgrade`/`autoremove`, and removes dependencies with `uninstall --cascade`.
  - Signs artifacts (`keygen`, `sign`, `verify-sig`), supports side-by-side `use`/`versions`, and applies machine profiles with `apply` and resumable reboot checkpoints.
  - Supports **metapackages** (`kind = "meta"`) that resolve to OS/arch-specific `.vpkg` packages, direct `.vpkg` URLs, or `ospm` fallback packages.
  - Supports **external software manifests** (`kind = "external"`) that download upstream archives over HTTPS (or `file://` when explicitly enabled), verify mandatory SHA-256 checksums before extraction, and run safe install actions.
  - Executes constrained **QuickJS (`vaeljs-lite-core`)** install scripts inside an in-memory `VirtualFs` with strict CPU/memory budgets and **no** shell (`bash`/`pwsh`), process spawning, host FS, or network modules.
  - Provides safe cross-platform installer actions: directories, file/dir copies, binaries/shims, fonts, icons, desktop icons, OS menu entries, and file-extension registrations.
- **`vpm`** — Universal OS package manager CLI powered by [`vendor/rs-ospm`](vendor/rs-ospm) plus extended adapters (`winget`, `chocolatey`, `dnf`, `yum`, `scoop`) and ported `neoget` configuration validation + SQLite state storage (`sources`, `pins`, `bundle_plans`).

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| [`vaelget-core`](crates/vaelget-core) | Shared identities, target triples, checksums, safe roots, and path safety |
| [`vaelget-config`](crates/vaelget-config) | Ported `neoget` strict Bundle v1 / Neoenv config validators & pure platform root resolution |
| [`vaelget-state`](crates/vaelget-state) | SQLite `StateStore` for sources, pins, install/artifact journals, and DSC run/step checkpoints |
| [`vaelget-manifest`](crates/vaelget-manifest) | Cross-platform `VaelManifest`, metapackage resolution, external sources, and `InstallAction` IR |
| [`vaelget-script`](crates/vaelget-script) | Sandboxed `vaeljs-lite-core` (QuickJS) script runner emitting validated `InstallAction` plans |
| [`vaelget-installer`](crates/vaelget-installer) | Transactional cross-platform installer, hardened archive extractor, verify & rollback/uninstall |
| [`vaelget-vpkg`](crates/vaelget-vpkg) | Deterministic `.vpkg` (`.tar.zst`) packer, inspector, and checksum-verified extractor |
| [`vaelget-registry`](crates/vaelget-registry) | Static-hostable `.vpkg` / manifest registry with metapackage & target-triple resolution |
| [`vaelget-ospm`](crates/vaelget-ospm) | `vendor/rs-ospm` integration + `winget`, `chocolatey`, `dnf`, `yum`, `scoop` adapters |
| [`vget`](crates/vget) | Native `.vpkg`, manifest, registry, and installer CLI |
| [`vpm`](crates/vpm) | Universal OS package manager CLI (`rs-ospm` + `neoget` config/state) |

## Documentation

- [Architecture](docs/architecture.md)
- [`.vpkg` Package Format](docs/vpkg-format.md)
- [Cross-Platform Manifests & Metapackages](docs/manifest.md)
- [Constrained `vaeljs-lite` Scripting](docs/scripting.md)
- [Machine Desired State Configuration](docs/desired-state.md)
- [OSPM Providers (`vpm`)](docs/ospm-providers.md)
- [Runnable examples](examples/README.md)

## Quality Gates

```sh
./eng/ci.sh
```

## License

Licensed under the [MIT License](LICENSE.md).
