# OSPM Providers in `vendor/rs-ospm` and `vaelget-ospm`

All **25** universal `vpm` provider drivers are implemented upstream in [`vendor/rs-ospm`](../vendor/rs-ospm/)
and consumed by `vaelget-ospm` through feature-gated MIT umbrella bundles.

## 1. Upstream Provider Matrix (25 Drivers)

| `vpm` Driver | Aliases | Upstream Crate | Interface / Scope | Platform |
| --- | --- | --- | --- | --- |
| `apt` | — | `neotales-ospm-apt-cli` + `apt` / `apt-shim` | CLI + LGPL `libapt-pkg` C ABI shim | Linux |
| `pacman` | — | `neotales-ospm-pacman-cli` + `pacman` / `pacman-shim` | CLI + LGPL `libalpm` C ABI shim | Linux |
| `dnf` | — | `neotales-ospm-dnf-cli` + `rpm` / `rpm-shim` | DNF4/DNF5 CLI + LGPL `librpm` query shim | Linux |
| `yum` | — | `neotales-ospm-yum-cli` + `rpm` / `rpm-shim` | YUM CLI + LGPL `librpm` query shim | Linux |
| `aur` | — | `neotales-ospm-aur` | Read-only AUR RPC v5 JSON + `pacman -Qm/-R` | Linux |
| `flatpak` | — | `neotales-ospm-flatpak-cli` + `flatpak` / `flatpak-shim` | CLI + LGPL `libflatpak` query shim (`--user`/`--system`) | Linux |
| `winget` | — | `neotales-ospm-winget-cli` + `neotales-ospm-winget` | CLI + MIT `ole32`/`combase` COM/WinRT FFI | Windows |
| `chocolatey` | `choco` | `neotales-ospm-chocolatey-cli` | Chocolatey v2+ CLI | Windows |
| `scoop` | — | `neotales-ospm-scoop-cli` | Scoop CLI (`--global` support) | Windows |
| `brew` | — | `neotales-ospm-brew-cli` | Homebrew formulae/casks CLI | Linux, macOS |
| `macports` | — | `neotales-ospm-macports-cli` | MacPorts (`port`) CLI | macOS |
| `ports` | `freebsd-ports` | `neotales-ospm-freebsd-ports-cli` | FreeBSD Ports `make` build + `pkg info -ao` | FreeBSD |
| `cargo` | — | `neotales-ospm-cargo-cli` | `cargo install` / `uninstall` / `search` | Cross-platform |
| `go` | — | `neotales-ospm-go-cli` | `go install <module>@<ver>` | Cross-platform |
| `dotnet` | `dotnet-tool` | `neotales-ospm-dotnet-tool` | `dotnet tool` (`--global`/`--tool-path`/`--local`) | Cross-platform |
| `pnpm` | — | `neotales-ospm-pnpm-cli` | `pnpm add -g` / `remove -g` / `list -g --json` | Cross-platform |
| `uv` | `uv-tool` | `neotales-ospm-uv-tool` | `uv tool` (PEP 503 matching) | Cross-platform |
| `gem` | `ruby` | `neotales-ospm-gem-cli` | RubyGems `gem` CLI (`--user-install`) | Cross-platform |
| `rv` | `spinel` | `neotales-ospm-rv-tool` | Spinel Cooperative `rv tool` (`--format json` + table fallback) | Cross-platform |
| `mint` | `swift` | `neotales-ospm-mint-cli` | Swift `mint` (`owner/repo[@ver]`) | macOS, Linux |
| `composer` | `php` | `neotales-ospm-composer-cli` | PHP `composer global` (`vendor/package`) | Cross-platform |
| `jbang` | — | `neotales-ospm-jbang-cli` | Java `jbang app` (plain list & `name = ref`) | Cross-platform |
| `mix` | `elixir`, `mix-escript` | `neotales-ospm-mix-escript` | Elixir `mix escript` | Cross-platform |
| `cabal` | `haskell` | `neotales-ospm-cabal-cli` | Haskell `cabal` (`--installdir`, `list`) | Cross-platform |
| `luarocks` | `lua` | `neotales-ospm-luarocks-cli` | LuaRocks (`--local` support) | Cross-platform |

## 2. Native FFI Clients, LGPL Shims & Bundle Crates

- **MIT Native COM FFI (`neotales-ospm-winget`)**: dynamically loads `ole32.dll` and `combase.dll` on Windows using `libloading` rather than depending on a multi-megabyte WinRT metadata crate.
- **LGPL C ABI Shims (`apt-shim`, `pacman-shim`, `rpm-shim`, `flatpak-shim`)**: build standalone `cdylib` libraries encapsulating GPL/LGPL C/C++ libraries (`libapt-pkg`, `libalpm`, `librpm`, `libflatpak`). MIT client crates (`apt`, `pacman`, `rpm`, `flatpak`) load the shims dynamically at runtime and are included in `neotales-ospm-linux`.
- **Feature-Gated MIT Bundles (`vendor/rs-ospm/bundles/*`)**:
  - `neotales-ospm-linux` (`linux`)
  - `neotales-ospm-windows` (`windows`)
  - `neotales-ospm-macos` (`macos`)
  - `neotales-ospm-lang-tools` (`lang-tools`)
  - `neotales-ospm-archives` (`archives`)
  All default to `default = []` so unused backends are compiled/stripped out cleanly.

## 3. Windows Installer Runner & Portable Extraction (`neotales-ospm-win-installer`)

Verified HTTPS/local Windows installer automation modeled after `neotales-ospm-github` / `neotales-ospm-archive`:
- **MSI**: silent `/i ... /qn /norestart`, user/machine scope, target directory property overrides, `/x` uninstall, and **`/a` Administrative Portable Extraction** (`msiexec /a <msi> /qn TARGETDIR=<abs_dir>`).
- **MSIX / AppX**: `Add-AppxPackage` / `Add-AppxProvisionedPackage` and safe OPC ZIP portable extraction (`zip-slip` protected, skips signature/blockmap metadata).
- **NSIS**: `/S` with validated unquoted trailing `/D=<abs_dir>`.
- **Inno Setup**: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-` plus portable `/CURRENTUSER /NOICONS /DIR=<dir>`.
- **Squirrel**: `--silent`, `Update.exe --uninstall -s`, and `.nupkg` portable `lib/<tfm>/` extraction.
- **WiX Burn**: `/install /quiet /norestart`, `/uninstall`, and bundle variables.
- **Exit Code Classification**: distinguishes `0`, `3010` (`RebootRequired`), `1641` (`RebootInitiated`), Inno `8`, user cancel (`1602`, Inno `2`/`5`, NSIS `1`), `1603`, `1618`, `1619`, `1625`, `1638`.

## 4. Live E2E Testing

- **Linux Disposable Docker Containers (`NEOTALES_OSPM_E2E=1`)**: `neotales-ospm-e2e` verifies live container lifecycles across `debian:12-slim` (`apt`), `fedora:41` (`dnf5`), `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` (`uv`), `ruby:3.3-slim` (`gem`), `ubuntu:24.04` + CRuby 3.4 (`rv`), `composer:2` (`composer`), `alpine:3.21` (`luarocks`), `mcr.microsoft.com/dotnet/sdk:9.0-alpine` (`dotnet`), `eclipse-temurin:21-jdk` (`jbang`), `elixir:1.18-otp-27-slim` (`mix`), and `haskell:9.6-slim` (`cabal`).
- **Windows / macOS Host Runners (`NEOTALES_OSPM_HOST_E2E=1`)**: `tests/host_runners.rs` runs read-only checks on GitHub Actions `windows-latest` (`choco`, `winget`, `WingetNative::connect()`) and `macos-latest` (`port`).
