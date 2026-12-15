# OSPM providers in `vendor/rs-ospm` and `vaelget-ospm`

All **25** universal `vpm` provider drivers are implemented upstream in [`vendor/rs-ospm`](../vendor/rs-ospm/),
which is consolidated into **8 publishable crates** (+ 1 unpublished `e2e` crate) consumed by `vaelget-ospm`
through `neotales-ospm` (`vendor/rs-ospm/ospm`).

## Consolidated `vendor/rs-ospm` crate layout

| Crate | Licence | Feature Modules (`default = []`) |
| --- | --- | --- |
| `neotales-ospm-core` (`core/`) | MIT | Zero-dep traits (`Install`, `Remove`, `Update`, `List`, `Search`, …) & `PackageName` |
| `neotales-ospm-linux` (`linux/`) | MIT | `apt-cli`, `pacman-cli`, `dnf-cli`, `yum-cli`, `flatpak-cli`, `aur`, plus dynamic MIT clients (`apt-native`, `pacman-native`, `rpm-native`, `flatpak-native`) |
| `neotales-ospm-linux-shims` (`linux-shims/`) | LGPL-2.1-or-later | Isolated `cdylib` C ABI shims (`apt-native`, `pacman`, `rpm`, `flatpak`) |
| `neotales-ospm-windows` (`windows/`) | MIT | `winget-native` (`ole32`/`combase` COM FFI), `winget-cli`, `chocolatey-cli`, `scoop-cli`, `installers-local`, `installers-https` (`win-installer`) |
| `neotales-ospm-unix` (`unix/`) | MIT | `brew`, `macports-cli`, `freebsd-ports` |
| `neotales-ospm-lang-tools` (`lang-tools/`) | MIT | `bun`, `cabal`, `cargo`, `composer`, `dotnet`, `gem`, `go`, `jbang`, `luarocks`, `mint`, `mix`, `pnpm`, `rv`, `uv` (`js` & `ruby` presets) |
| `neotales-ospm-archives` (`archives/`) | MIT | `release`, `archive`, `github`, `gitlab`, `aqua` |
| `neotales-ospm` (`ospm/`) | MIT | Top-level facade re-exporting all MIT domain crates (never links LGPL shims) |

## Upstream provider matrix

| `vpm` Driver | Aliases | Consolidated Module | Interface / Scope | Platform |
| --- | --- | --- | --- | --- |
| `apt` | None | `linux::{apt_cli, apt}` + `linux-shims::apt` | CLI + LGPL `libapt-pkg` C ABI shim | Linux |
| `pacman` | None | `linux::{pacman_cli, pacman}` + `linux-shims::pacman` | CLI + LGPL `libalpm` C ABI shim | Linux |
| `dnf` | None | `linux::{dnf_cli, rpm}` + `linux-shims::rpm` | DNF4/DNF5 CLI + LGPL `librpm` query shim | Linux |
| `yum` | None | `linux::{yum_cli, rpm}` + `linux-shims::rpm` | YUM CLI + LGPL `librpm` query shim | Linux |
| `aur` | None | `linux::aur` | Read-only AUR RPC v5 JSON + `pacman -Qm/-R` | Linux |
| `flatpak` | None | `linux::{flatpak_cli, flatpak}` + `linux-shims::flatpak` | CLI + LGPL `libflatpak` query shim (`--user`/`--system`) | Linux |
| `winget` | None | `windows::{winget_cli, winget}` | CLI + MIT `ole32`/`combase` COM/WinRT FFI | Windows |
| `chocolatey` | `choco` | `windows::chocolatey_cli` | Chocolatey v2+ CLI | Windows |
| `scoop` | None | `windows::scoop_cli` | Scoop CLI (`--global` support) | Windows |
| `brew` | None | `unix::brew` | Homebrew formulae and casks CLI | Linux, macOS |
| `macports` | None | `unix::macports_cli` | MacPorts (`port`) CLI | macOS |
| `ports` | `freebsd-ports` | `unix::freebsd_ports` | FreeBSD Ports `make` build + `pkg info -ao` | FreeBSD |
| `cargo` | None | `lang_tools::cargo` | `cargo install`, `uninstall`, and `search` | Cross-platform |
| `go` | None | `lang_tools::go` | `go install <module>@<ver>` | Cross-platform |
| `dotnet` | `dotnet-tool` | `lang_tools::dotnet` | `dotnet tool` (`--global`/`--tool-path`/`--local`) | Cross-platform |
| `pnpm` | None | `lang_tools::pnpm` | `pnpm add -g`, `remove -g`, and `list -g --json` | Cross-platform |
| `uv` | `uv-tool` | `lang_tools::uv` | `uv tool` (PEP 503 matching) | Cross-platform |
| `gem` | `ruby` | `lang_tools::gem` | RubyGems `gem` CLI (`--user-install`) | Cross-platform |
| `rv` | `spinel` | `lang_tools::rv` | Spinel Cooperative `rv tool` (`--format json` + table fallback) | Cross-platform |
| `mint` | `swift` | `lang_tools::mint` | Swift `mint` (`owner/repo[@ver]`) | macOS, Linux |
| `composer` | `php` | `lang_tools::composer` | PHP `composer global` (`vendor/package`) | Cross-platform |
| `jbang` | None | `lang_tools::jbang` | Java `jbang app` with plain lists and `name = ref` entries | Cross-platform |
| `mix` | `elixir`, `mix-escript` | `lang_tools::mix` | Elixir `mix escript` | Cross-platform |
| `cabal` | `haskell` | `lang_tools::cabal` | Haskell `cabal` (`--installdir`, `list`) | Cross-platform |
| `luarocks` | `lua` | `lang_tools::luarocks` | LuaRocks (`--local` support) | Cross-platform |

## Windows installer runner

Supports both `installers-local` (zero TLS/HTTP deps) and `installers-https` (verified downloads):
- **MSI**: silent `/i ... /qn /norestart`, user/machine scope, target directory property overrides, `/x` uninstall, and **`/a` Administrative Portable Extraction** (`msiexec /a <msi> /qn TARGETDIR=<abs_dir>`).
- **MSIX / AppX**: `Add-AppxPackage` / `Add-AppxProvisionedPackage` and safe OPC ZIP portable extraction (`zip-slip` protected, skips signature/blockmap metadata).
- **NSIS**: `/S` with validated unquoted trailing `/D=<abs_dir>`.
- **Inno Setup**: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-` plus portable `/CURRENTUSER /NOICONS /DIR=<dir>`.
- **Squirrel**: `--silent`, `Update.exe --uninstall -s`, and `.nupkg` portable `lib/<tfm>/` extraction.
- **WiX Burn**: `/install /quiet /norestart`, `/uninstall`, and bundle variables.
- **Exit Code Classification**: distinguishes `0`, `3010` (`RebootRequired`), `1641` (`RebootInitiated`), Inno `8`, user cancel (`1602`, Inno `2`/`5`, NSIS `1`), `1603`, `1618`, `1619`, `1625`, `1638`.

## Live E2E testing

- **Linux Disposable Docker Containers (`NEOTALES_OSPM_E2E=1`)**: `neotales-ospm-e2e` verifies live container lifecycles across `debian:12-slim` (`apt`), `fedora:41` (`dnf5`), `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` (`uv`), `ruby:3.3-slim` (`gem`), `ubuntu:24.04` + CRuby 3.4 (`rv`), `composer:2` (`composer`), `alpine:3.21` (`luarocks`), `mcr.microsoft.com/dotnet/sdk:9.0-alpine` (`dotnet`), `eclipse-temurin:21-jdk` (`jbang`), `elixir:1.18-otp-27-slim` (`mix`), and `haskell:9.6-slim` (`cabal`).
- **Windows / macOS Host Runners (`NEOTALES_OSPM_HOST_E2E=1`)**: `tests/host_runners.rs` runs read-only checks on GitHub Actions `windows-latest` (`choco`, `winget`, `WingetNative::connect()`) and `macos-latest` (`port`).
