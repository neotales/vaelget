# Engineering automation

`eng/` holds this repository's own build and test tooling. GitHub workflows are in
`.github/workflows/`; the shared Rust setup is the composite action in
`.github/actions/setup-rust/`.

## Quality gates

Run the same gates CI runs:

```sh
./eng/ci.sh
```

`ci.sh` runs, in order:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo clippy -p vaelget-installer --no-default-features --features vpkg --all-targets -- -D warnings`
4. `cargo test -p vaelget-installer --no-default-features --features vpkg`
5. `cargo test --workspace`

Set `CARGO_NET_OFFLINE=true` to pass `--offline` to every Cargo invocation.

## CI

`.github/workflows/ci.yml` triggers on pushes to any branch, pull requests, and
manual dispatch. The `quality` job runs `./eng/ci.sh` and builds and smoke-tests
the `vget` and `vpm` release binaries on six native runners: `ubuntu-24.04`,
`ubuntu-24.04-arm`, `macos-15-intel`, `macos-15`, `windows-2025`, and
`windows-11-arm`. The workflow runs `actions/checkout` with
`submodules: recursive`. The `.github/actions/setup-rust` composite action
installs the pinned Rust `1.100.0` toolchain and configures caching. CI also
checks `install.sh` on Unix runners and `install.ps1` on Windows runners (see
Installers below).

## Installers

The repository root ships `latest.txt`, which names the current release
(`v0.1.0`, matching the workspace version in `Cargo.toml`). The release
workflow verifies that `latest.txt` matches the tag before it builds.

`install.sh` runs under bash on Linux, macOS, and Git Bash on Windows.
`install.ps1` runs under Windows PowerShell 5.1 and PowerShell 7 on Windows,
Linux, and macOS. Both installers download `vget` and `vpm` from GitHub
Releases over HTTPS only, verify the archive against `SHA256SUMS.txt` before
extraction, and reject absolute paths and `..` traversal entries before
extraction. Both installers share the same controls:

| Control | Shell spelling | Meaning |
|---|---|---|
| Version pin | `VAELGET_VERSION` | Release to install, with or without the leading `v`. Beats `latest.txt`. |
| Install directory | `VAELGET_INSTALL_DIR` | Direct bin directory. Beats `XDG_BIN_HOME` and the platform default. |
| Shared user bin | `XDG_BIN_HOME` | Honoured on Linux, macOS, and Windows. Beats the platform default (`~/.local/bin` on Unix, `%LOCALAPPDATA%\Programs\bin` on Windows). |
| CPU selection | `ARCH`, then `VAELGET_ARCH`, then host detection | Normalised to `amd64`, `amd32`, `arm32`, or `arm64` before the slug is chosen. |
| Print only | `--check` / `-Check` | Prints `<slug> <asset>` and exits without downloading or installing. |
| Offline checks | `--self-test` / `-SelfTest` | Runs local checksum and archive entry checks with no network access. |

Every release publishes `install.sh` and `install.ps1` alongside the 10
release archives. `SHA256SUMS.txt` covers all 10 archives plus both
installers. CI checks `install.sh` with `bash -n`, `--check`, and
`--self-test` on Unix runners (plus `shellcheck` when present) and parses
`install.ps1` with both `powershell.exe` and `pwsh` before it runs `-Check`
and `-SelfTest` on Windows runners.

## Release

`.github/workflows/release.yml` triggers on `v*` tags and on manual dispatch.
Manual dispatch builds and smoke-tests every archive without publishing a
GitHub Release. The publish job runs only when the event is a `push` to a
`v*` tag ref, so manual dispatch on a tag never publishes.

Release builds are cold (no Rust cache) and use the pinned Rust `1.100.0`
toolchain. Archives are named `vaelget-<version>-<os>-<arch>[-<libc>].tar.gz`
(Unix) or `.zip` (Windows), each containing `vget`, `vpm`, `README.md`, and
`LICENSE.md`. The packed archive is unpacked and smoke-tested (`--version`
for both binaries, `validate`, and a `render` check) before upload; 32-bit
Linux archives run under `qemu-i386` / `qemu-arm`. Publishing requires exactly
10 archives, copies `install.sh` and `install.ps1` into the release assets,
generates `SHA256SUMS.txt` over the 10 archives and both installers, attests
build provenance over `release-assets/*`, and creates the GitHub Release.

| Label | Rust target | Runner | Archive |
|---|---|---|---|
| `linux-amd64-glibc` | `x86_64-unknown-linux-gnu` | `ubuntu-24.04` | `tar.gz` |
| `linux-amd64-musl` | `x86_64-unknown-linux-musl` | `ubuntu-24.04` | `tar.gz` |
| `linux-amd32-glibc` | `i686-unknown-linux-gnu` | `ubuntu-24.04` | `tar.gz` |
| `linux-arm32-glibc` | `armv7-unknown-linux-gnueabihf` | `ubuntu-24.04` | `tar.gz` |
| `linux-arm64-glibc` | `aarch64-unknown-linux-gnu` | `ubuntu-24.04-arm` | `tar.gz` |
| `linux-arm64-musl` | `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` | `tar.gz` |
| `windows-amd64` | `x86_64-pc-windows-msvc` | `windows-2025` | `zip` |
| `windows-arm64` | `aarch64-pc-windows-msvc` | `windows-11-arm` | `zip` |
| `macos-amd64` | `x86_64-apple-darwin` | `macos-15-intel` | `tar.gz` |
| `macos-arm64` | `aarch64-apple-darwin` | `macos-15` | `tar.gz` |

### Omitted targets

`binary-releases.md` defines a 13-cell default matrix. Three cells are omitted
because `vaeljs-quickjs-sys 0.0.0-alpha.0` lacks pregenerated bindings for them:

- `windows-amd32` (`i686-pc-windows-msvc`)
- `linux-amd32-musl` (`i686-unknown-linux-musl`)
- `linux-arm32-musl` (`armv7-unknown-linux-musleabihf`)

Do not list omitted targets as shipped. Add a cell only when the bindings exist
and the packed archive passes the smoke tests.
