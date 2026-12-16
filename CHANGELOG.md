# Changelog

All notable changes to Vaelget are documented here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.0.0-alpha.0] - 2026-12-16

### Added

- Added the `vget` (`vaelget` crate) and `vpm` (`vaelget-pm` crate) CLIs, shipped together in prebuilt release archives across 10 Linux, macOS, and Windows targets with `SHA256SUMS.txt`, build provenance attestations, and `install.sh` / `install.ps1` installers (`windows-amd32`, `linux-amd32-musl`, and `linux-arm32-musl` omitted pending `vaeljs-quickjs-sys` bindings).
- Added strictly scoped `<scope>/<name>` package IDs, curator-approved aliases (`aliases.ndjson.zst`), typed tags (`tags.ndjson.zst`), `scope-27bucket` v2 flat feeds, Ed25519 package and feed signing, and a built-in signed official default feed (`vaelworks/vaelget-feed`).
- Added deterministic `.vpkg` packages, TOML/YAML/JSON manifests, and constrained TypeScript/JavaScript configs (`defineConfig`, `defineTargetMatrix`, `sourceMatrix`, `defineExternalReleases`).
- Added side-by-side scopes over `~/.local/share/vael`, managed runtime environment activation, and `vaelget-env` plus modular feature-gated embedder crates.
- Added cross-platform support for Linux, macOS, and Windows.
