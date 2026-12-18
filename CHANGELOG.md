# Changelog

All notable changes to Vaelget are documented here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Removed

- Removed embedded self-update from `vget`, `vpm`, and `vaelget-installer`: the `vget self` / `vpm self` commands (`info`, `check`, `update`, alias `self upgrade`), their shell-completion entries, and the `vaelget_installer::self_update` module and root re-exports are gone. This is a breaking change for intervening prototype builds that shipped them (the tagged `0.0.0-alpha.0` source does not contain them); a release carrying this removal needs a new version number. Ordinary package upgrades (`vget upgrade` / `vget update`, `vpm upgrade`) are unchanged. The binaries are upgraded by re-running `install.sh` / `install.ps1` into an explicitly identified install directory (`--install-dir` / `-InstallDir` or `VAELGET_INSTALL_DIR`; the scripts do not discover the running executable's directory and take no `vget --root`), while `cargo install vaelget` / `cargo install vaelget-pm` installs into Cargo's separate root — see "Updating" in the README, including preserving (never automatically restoring from or deleting) a `.vaelget-self-update.json` journal left by an interrupted intervening-build self-update. Release `SHA256SUMS.txt` verification remains a same-origin corruption check, not a publisher signature.

## [0.0.0-alpha.0] - 2026-12-16

### Added

- Added the `vget` (`vaelget` crate) and `vpm` (`vaelget-pm` crate) CLIs, shipped together in prebuilt release archives across 10 Linux, macOS, and Windows targets with `SHA256SUMS.txt`, build provenance attestations, and `install.sh` / `install.ps1` installers (`windows-amd32`, `linux-amd32-musl`, and `linux-arm32-musl` omitted pending `vaeljs-quickjs-sys` bindings).
- Added strictly scoped `<scope>/<name>` package IDs, curator-approved aliases (`aliases.ndjson.zst`), typed tags (`tags.ndjson.zst`), `scope-27bucket` v2 flat feeds, Ed25519 package and feed signing, and a built-in signed official default feed (`vaelworks/vaelget-feed`).
- Added deterministic `.vpkg` packages, TOML/YAML/JSON manifests, and constrained TypeScript/JavaScript configs (`defineConfig`, `defineTargetMatrix`, `sourceMatrix`, `defineExternalReleases`).
- Added side-by-side scopes over `~/.local/share/vael`, managed runtime environment activation, and `vaelget-env` plus modular feature-gated embedder crates.
- Added cross-platform support for Linux, macOS, and Windows.
