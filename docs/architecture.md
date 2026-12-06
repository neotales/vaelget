# Vaelget Architecture

Vaelget separates native cross-platform application installation (`vget`) from universal OS package manager orchestration (`vpm`), while sharing strict identity contracts, safe root resolution, and SQLite state persistence.

## Crate Map

1. **`vaelget-core`** — `PackageId`, `ProviderId`, `PackageIdentity`, `PackageTarget`, `TargetOs`/`TargetArch`/`TargetTriple` specificity matching, `SafeRoot`, cryptographic checksums (SHA-256 & BLAKE3), and cross-platform path/filename/extension safety.
2. **`vaelget-config`** — Ported Neoget Bundle v1 and Neoenv tool-only config validators, redacted parse diagnostics, and pure `PlatformRoots` resolution across Linux (XDG), macOS, Windows, and isolated `--root` sandboxes.
3. **`vaelget-state`** — Strict SQLite `StateStore` storing `sources`, `pins`, `bundle_plans` (SHA-256 verified), `installed_packages`, and `installed_artifacts` (ordered rollback/uninstall journal).
4. **`vaelget-manifest`** — Cross-platform `VaelManifest` (`schema_version = 1`), supporting `package`, `meta` (metapackages), and `external` (checksum-verified upstream software), plus the unified `InstallAction` IR.
5. **`vaelget-script`** — Selective `vaeljs-lite-core` (QuickJS) runtime configured with `default-features = false` and strictly safe modules (`virtual-fs`, `vael:path`, `vael:strings`, `vael:template`, `vael:fmt`, `vael:console`, `vael:error`, `vael:results`, TypeScript type stripping). Scripts never get shell, process spawning, host filesystem, or network access.
6. **`vaelget-installer`** — Transactional installer executing validated `InstallAction` plans against `PlatformRoots`, with symlink-safe path containment, atomic writes, rollback on error, integrity verification (`vget verify`), and journal-ordered uninstallation (`vget uninstall`).
7. **`vaelget-vpkg`** — Deterministic `.vpkg` (`.tar.zst`) packer, inspector, and per-file checksum verifier.
8. **`vaelget-registry`** — Static-hostable registry (local directory + HTTPS client) supporting `.vpkg` archives, `meta` recursive target resolution, and `external` manifests.
9. **`vaelget-ospm`** — Submodule integration with `vendor/rs-ospm` (`apt-cli`, `pacman-cli`, `brew`, `cargo-tool`, `go-tool`, `pnpm`, `aqua`, `github`, `gitlab`, `archive`, `release`) plus `neotales-ospm-core` adapters for `winget`, `chocolatey`, `dnf`, `yum`, and `scoop`.
10. **`vget`** & **`vpm`** — Focused CLIs.
