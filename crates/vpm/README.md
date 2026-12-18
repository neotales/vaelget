# `vaelget-pm` (`vpm`) — 0.0.0-alpha.0

The `vaelget-pm` crate builds and installs `vpm`, a universal operating-system and language package-manager wrapper powered by `rs-ospm`. It is distinct from `vaelget`, which builds Vaelget's native `.vpkg`, manifest, registry, and desired-state CLI `vget`.

```sh
cargo install vaelget-pm
# Installs the `vpm` command.
vpm --help
```

## Role

`vpm` orchestrates external package managers through provider adapters and includes a `vget` provider (alias `vpkg:`) that delegates Vaelget `.vpkg`/metapackage work to the sibling or `PATH` `vget` binary. Supported providers are determined by the bundled `neotales-ospm` adapters and platform availability.

Delegating to `vget` forwards `--root`, `-y`, `--json`, and `--scope`, sets `VAELGET_DELEGATION_CHAIN`, and fails with `vget not found on PATH` when `vget` cannot be located (`VAELGET_VGET_BIN`, sibling `vget`, then `PATH`). Delegation chains share the same `VAELGET_DELEGATION_CHAIN` guard as `vget` -> `vpm`: repeated hops are rejected as loops and nesting depth above 4 fails closed.

## Driver defaults and `winget` source

When `-D/--driver` and a `<driver>:` target prefix are both absent, `vpm` resolves the driver in this order:

1. `VPM_DRIVER` (validated provider ID, normalized through provider aliases).
2. `[vpm].default_driver` in `config.toml`.
3. Per-OS default: `winget` on Windows, `brew` on macOS (users who prefer MacPorts can set `VPM_DRIVER=macports`, `[vpm].default_driver = "macports"`, or `-D macports`), and the first available of `apt` (`apt-get`), `dnf`, `pacman`, `yum`, `brew`, or `flatpak` on Linux.

Explicit CLI selection always overrides environment and configuration. `vpm` loads `config.toml` from the resolved scope/platform path (or under `--root`), for example:

```toml
version = 1
[vpm]
default_driver = "winget"
winget_store = "msstore" # default is "winget"; "*" or "all" omits --source
```

For `winget`, `install`, `upgrade`, and `search` pass `--source <store>` where `<store>` defaults to `winget` (not `msstore`). Override with `VPM_WINGET_STORE` (highest precedence), `[vpm].winget_store`, or leave unset for `winget`. `uninstall`, `list`, and `source update` do not filter by source so packages from any source remain manageable. Invalid store values (leading `-`, whitespace, control characters, or characters outside `[A-Za-z0-9._-*]`) and invalid drivers fail closed.

## Self-update (`vpm self`)

`vpm self info|check|update` (alias `self upgrade`) is identical to `vget self` and updates both `vget` and `vpm` together from the verified release archive: `info` prints the version, executable path, release target slug, and resolved install directory; `check` compares the running version to the latest release; `update` prompts on a TTY unless `-y` is passed (non-TTY without `-y` fails closed) and supports `--dry-run`, `--force`, and `--version <tag>`. The global `--json` and `--root` flags apply (`--root` installs into `<root>/user/bin` only, never the host `PATH`). Hidden overrides `--release-base`, `--latest-url`, and `--install-dir` mirror the `VAELGET_RELEASE_BASE`, `VAELGET_LATEST_URL`, `VAELGET_INSTALL_DIR`, and `VAELGET_LIBC` environment variables; `file://` release URLs require the hidden `self check --allow-file-urls` / `self update --allow-file-urls` flags (HTTPS-only otherwise). `vpm` depends on `vaelget-installer` with only the `network`, `archive-gzip`, and `archive-zip` features, so it stays free of QuickJS/`vpkg`/`script` support.

## Doctor (`vpm doctor` / `vpm dr`)

`vpm doctor` performs read-only diagnostics and never mutates system state: it reports host OS/architecture, the resolved `config.toml` path and validity, the state DB path and readability, the resolved default driver with its source (`cli`, `env:VPM_DRIVER`, `config`, `os-default`, or `none`), executable availability and an OS-specific remediation hint when missing, the effective `winget` store (on Windows or when `winget` is selected), `vget` binary resolution (`VAELGET_VGET_BIN`, sibling, or `PATH`), and host-applicable OS and language-tool providers split into available and missing groups. Output is terminal-sanitized; `--json` emits a machine-readable report. The report is printed for both healthy (exit 0) and unhealthy (non-zero, for example missing driver or invalid `config.toml`) runs. Shell completion lists include `doctor` and `dr`; completions remain available via hidden `vpm shell completion[s] <shell>` and legacy `vpm completion <shell>`.

The crate is a binary package. Its OSPM integration uses `neotales-ospm` and `neotales-ospm-core` 0.1.0, with `ureq` 3.6 and `rustls` using the `ring` provider.

## Workspace

```sh
cargo build --release -p vaelget-pm
```

See the [root README](../../README.md) and [OSPM provider reference](../../docs/ospm-providers.md).

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
