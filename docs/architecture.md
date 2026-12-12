# Vaelget Architecture

Vaelget separates native cross-platform application installation (`vget`) from universal OS package manager orchestration (`vpm`), while sharing strict identity contracts, safe root resolution, and SQLite state persistence.

## Crate Map

1. **`vaelget-core`** — `PackageId`, `ProviderId`, `PackageIdentity`, `PackageTarget`, `TargetOs`/`TargetArch`/`TargetTriple` specificity matching, `SafeRoot`, cryptographic checksums (SHA-256 & BLAKE3), and cross-platform path/filename/extension safety.
2. **`vaelget-config`** — Ported Neoget Bundle v1 and Neoenv tool-only config validators, redacted parse diagnostics, and pure `PlatformRoots` resolution across Linux (XDG), macOS, Windows, and isolated `--root` sandboxes.
3. **`vaelget-state`** — SQLite v5 `StateStore` storing sources, pins, verified bundle plans, installs and artifacts, side-by-side versions, dependency records, install flags, persisted manifests, uninstall scripts, and durable DSC `dsc_runs` / `dsc_run_steps`.
4. **`vaelget-manifest`** — Cross-platform `VaelManifest` (`schema_version = 1`), supporting `package`, `meta` (metapackages), and `external` (checksum-verified upstream software), plus the unified `InstallAction` IR.
5. **`vaelget-script`** — Selective `vaeljs-lite-core` runtime with safe virtual filesystem and modules, TypeScript stripping, `defineConfig`, `defineBundle`, `defineTargetMatrix`, and `defineMachineConfig`. Privileged `vael:*` modules are demand-gated.
6. **`vaelget-installer`** — Transactional installer with symlink-safe containment, atomic writes, rollback, integrity verification, dependency-aware upgrades, and machine DSC convergence/checkpointing through `RebootDriver`.
7. **`vaelget-vpkg`** — Deterministic `.vpkg` packer, inspector, payload cross-validation, per-file checksum verification, and detached Ed25519 signatures.
8. **`vaelget-registry`** — Static-hostable registry and backtracking DAG dependency solver for `.vpkg`, meta, and external packages.
9. **`vaelget-ospm`** — Submodule integration with `vendor/rs-ospm` (`apt-cli`, `pacman-cli`, `brew`, `cargo-tool`, `go-tool`, `pnpm`, `aqua`, `github`, `gitlab`, `archive`, `release`) plus `neotales-ospm-core` adapters for `winget`, `chocolatey`, `dnf`, `yum`, and `scoop`.
10. **`vget`** & **`vpm`** — Focused CLIs. `vget` supports `project`, `user`, and `machine` scopes and transactional `upgrade_package`.

Ed25519 signatures use detached sidecars; `[trust]` policy can require signatures and scope trusted keys to package IDs. Signature verification fails closed. Machine profiles use the same scopes and converge with durable reboot checkpoints. Project-tool installs and side-by-side package versions use the shared `~/.local/share/vael/` store; user-facing binaries and shims are placed in `~/.local/bin`. Vaelget complements vaelhearth, sharing this store model. `--root` isolates sandbox operations.
