# Vaelget (`prototypes`)

Cross-platform universal package manager, `.vpkg` package format, registry, and application installer.

> **Branch note:** The `dev` branch intentionally holds only `README.md` and `LICENSE.md`. Active prototyping lives here on `prototypes` while `vendor/rs-ospm`, `.vpkg`, and the `vaeljs-lite` installer runtime are built out.

## Two CLIs

- **`vget`** — Native Vaelget `.vpkg` & manifest package manager:
  - Packs, inspects, validates, plans, installs, verifies, and uninstalls `.vpkg` archives and standalone manifests.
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
| [`vaelget-state`](crates/vaelget-state) | Strict SQLite `StateStore` for sources, pins, plans, and install/artifact journals |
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
- [OSPM Providers (`vpm`)](docs/ospm-providers.md)

## Quality Gates

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
```

## License

Licensed under the [MIT License](LICENSE.md).
