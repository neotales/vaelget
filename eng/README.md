# Engineering automation

`eng/` holds this repository's own build and test tooling. GitHub workflows are in
`.github/workflows/`; the shared Rust setup is the composite action in
`.github/actions/setup-rust/`.

## Quality gates

Run the same gates CI runs:

```sh
./eng/ci.sh
```

`ci.sh` is the authoritative gate list — read it directly rather than relying on a summary here. It runs `cargo fmt --all -- --check`, workspace and feature-reduced `cargo clippy ... -- -D warnings` variants, feature-reduced test runs, a workspace test run, and explicit doctest gates (`cargo test --doc` for `vaelget-env`, `vaelget-installer`, and the workspace default-feature build).

Set `CARGO_NET_OFFLINE=true` to pass `--offline` to every Cargo invocation.

Two opt-in extras are available locally (they are not part of the default GitHub CI run):

- `./eng/ci.sh --deps` also runs `cargo machete` (unused-dependency scan) when installed. It exits non-zero when machete reports unused dependencies.
- `./eng/ci.sh --feature-matrix` also runs `cargo hack --each-feature --no-dev-deps check` for `vaelget-installer`, `vaelget-registry`, `vaelget-core`, and `vaelget-config` when installed.

## Local build tooling (mise)

The repo root `mise.toml` pins the local developer toolchain. Run this once per clone (and after pulling changes to `mise.toml`):

```sh
mise install
```

Fresh-machine note: the `cargo:` tools (`cargo-hack`, `cargo-machete`) compile from source with the mold linker flags from `mise.toml`'s `[env]` (below), so mold must be installed before they link. On a brand-new machine, run `mise install mold` first and then `mise install` — or simply re-run `mise install`. Either way the second attempt succeeds.

Pinned tools:

| Tool | Version | Role |
|---|---|---|
| `rust` (with `mr_boxington = true`) | `1.100.0` | Makes mise route Cargo builds through mbx inside the mise environment only. |
| `mr-boxington` (`mbx`) | `2.2.0` | Cross-worktree content-addressed build cache; also powers `eng/gc.sh` (`mbx gc`). |
| `cargo-nextest` | `0.9.154` | Process-per-test runner used by `eng/ci.sh` when present. |
| `mold` | `3.0.0` | Fast linker, used via `clang -fuse-ld=mold` (see below). |
| `cargo:cargo-hack` | `0.6.48` | Feature-matrix checks (`./eng/ci.sh --feature-matrix`). |
| `cargo:cargo-machete` | `0.10.1` | Unused-dependency scan (`./eng/ci.sh --deps`). |

How they are used locally — and only locally:

- **mbx**: activated by the `mr_boxington = true` rust tool option in `mise.toml`, so it applies under `mise exec -- …` or an activated mise shell. `RUSTC_WRAPPER` is deliberately **not** set in `.cargo/config.toml`. Inspect it with `mbx stats` / `mbx explain --last`. When mbx is active it replaces the repo `target/` directory with a symlink into its managed store (`~/.cache/mbx/targets/…`); use `du -shL target` (not plain `du -sh target`) to see the real size.
- **mold**: linked only for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, and only inside the mise environment, via `CARGO_TARGET_…_LINKER=clang` plus `CARGO_TARGET_…_RUSTFLAGS="-C link-arg=-fuse-ld=mold"` in `mise.toml`'s `[env]` table. It is deliberately **not** set unconditionally in `.cargo/config.toml` (see the comments there): an unconditional config would break machines without `clang`/`mold` and the CI/release cross targets (musl, i686, armv7, macOS, Windows). `clang` is a host prerequisite (e.g. Fedora `/usr/bin/clang`); `mold` comes from mise.
- **nextest**: `eng/ci.sh` uses `cargo nextest run` for its test gates when `cargo-nextest` is on PATH and falls back to `cargo test` otherwise. Configuration lives in `.config/nextest.toml` (`fail-fast = false`, per-test slow timeout with terminate-after, plus a `ci` profile that GitHub CI selects via `NEXTEST_PROFILE=ci`). Nextest does not run doctests, so `ci.sh` always runs the doctest gates explicitly. The FIFO-based self-update tests carry a narrowly scoped nextest retry in that file — their `/proc/<pid>/fd` poll helper can race under cold-build load. The `cargo test` fallback path has no retries.
- **Disk cleanup**: `./eng/gc.sh` runs `mbx gc` when mbx is available (`--dry-run` supported), otherwise `cargo clean` for this repo's `target/` only, after a confirmation prompt (`-y` skips it). It refuses to run if `CARGO_TARGET_DIR` points outside the repo.

**GitHub CI uses mbx/mold/nextest; release builds stay cache-free.** The CI `quality` job (only) routes Cargo through mbx via the pinned `jdx/mr-boxington-action`, uses mbx's managed mold linker on Linux, and installs the pinned `cargo-nextest` — see the CI section below. Release artifacts are still built cold: `release.yml` uses no mise, mbx, cache action, or linker flags, and `.cargo/config.toml` deliberately sets none of these either. Do not add `RUSTC_WRAPPER`, cache actions, or linker flags to `release.yml` or `.cargo/config.toml`.

The workspace `Cargo.toml` dev/test profiles (`debug = "line-tables-only"` for workspace crates, `debug = false` for all packages' dependencies, `test` inheriting `dev`) shrink `target/` without changing `[profile.release]`. `split-debuginfo = "unpacked"` is intentionally not set: Cargo profiles are platform-global, so it would also change macOS/Windows debug layouts on CI runners rather than being a harmless Linux-only default.

## CI

`.github/workflows/ci.yml` triggers on pushes to any branch, pull requests, and
manual dispatch. The `quality` job runs `./eng/ci.sh` and smoke-tests the
debug `vget` and `vpm` binaries the test build already produced (release-mode
builds are covered by `release.yml` on tags, not CI) on six native runners:
`ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15-intel`, `macos-15`,
`windows-2025`, and `windows-11-arm`. The workflow runs `actions/checkout`
with `submodules: recursive`. The `.github/actions/setup-rust` composite
action installs the pinned Rust `1.100.0` toolchain and then, pinned by full
commit SHA:

- **mbx build cache** — `jdx/mr-boxington-action` (mbx `2.2.0`) with the
  GitHub Actions cache backend, replacing the former Swatinem/rust-cache
  target caching (the two are never stacked). Cache policy: a successful
  push to `prototypes` (the default branch) restores **and saves**; pull
  requests and all other branches are restore-only, so untrusted code cannot
  poison the cache that `prototypes` builds later reuse. The job keeps
  least-privilege `permissions: contents: read` — the cache needs no extra
  permission. `eng/ci.sh` auto-prefixes its compile gates with `mbx` when
  mbx is on PATH (mbx sets `RUSTC_WRAPPER` itself and refuses a manually
  set `RUSTC_WRAPPER=mbx`). Exception: mbx `2.2.0` ships no
  `x86_64-apple-darwin` binary, so the `macos-15-intel` leg cannot run mbx
  and falls back to the pinned Swatinem/rust-cache on that leg only (never
  stacked — mbx is absent there).
- **mold linker (Linux only)** — `MBX_LINKER=mold@3.0.0`: mbx's managed
  linker, downloaded once and SHA-256-verified by mbx. macOS and Windows
  runners keep their system linkers.
- **cargo-nextest `0.9.154`** — installed checksum-verified via the pinned
  `taiki-e/install-action`; `eng/ci.sh` auto-selects nextest when present
  (doctests still run explicitly) and CI sets `NEXTEST_PROFILE=ci`.

CI also checks `install.sh` on Unix runners and `install.ps1` on Windows
runners (see Installers below). `release.yml` is **cache-free by design** —
no mbx, no cache actions, cold builds on tags only (see Release below).

## Installers

The repository root ships `latest.txt`, which names the current release
(`v0.0.0-alpha.0`, matching the workspace version in `Cargo.toml`). The release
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
