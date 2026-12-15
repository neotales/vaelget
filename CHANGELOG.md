# Changelog

All notable changes to Vaelget are documented here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.0.0-alpha.0] - 2026-12-15

### Added

- Added the `vget` native package and desired-state CLI and the `vpm` OS and language package-manager CLI.
- Added deterministic `.vpkg` packages, TOML/YAML/JSON manifests, and constrained TypeScript/JavaScript config evaluation with `defineConfig`.
- Added Ed25519 package signatures and signed version-2 flat feeds.
- Added side-by-side scopes, a shared `~/.local/share/vael` store, and managed runtime environment-variable activation.
- Added `vaelget-env` and modular, feature-gated crates for embedding package, registry, installer, and environment capabilities.
- Added cross-platform support for Linux, macOS, and Windows.
