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
3. Per-OS default: `winget` on Windows, `brew` (or `macports` when only `port` is installed) on macOS, and the first available of `apt` (`apt-get`), `dnf`, `pacman`, `yum`, `brew`, or `flatpak` on Linux.

Explicit CLI selection always overrides environment and configuration. `vpm` loads `config.toml` from the resolved scope/platform path (or under `--root`), for example:

```toml
version = 1
[vpm]
default_driver = "winget"
winget_store = "msstore" # default is "winget"; "*" or "all" omits --source
```

For `winget`, `install`, `upgrade`, and `search` pass `--source <store>` where `<store>` defaults to `winget` (not `msstore`). Override with `VPM_WINGET_STORE` (highest precedence), `[vpm].winget_store`, or leave unset for `winget`. `uninstall`, `list`, and `source update` do not filter by source so packages from any source remain manageable. Invalid store values (leading `-`, whitespace, control characters, or characters outside `[A-Za-z0-9._-*]`) and invalid drivers fail closed.

The crate is a binary package. Its OSPM integration uses `neotales-ospm` and `neotales-ospm-core` 0.1.0, with `ureq` 3.6 and `rustls` using the `ring` provider.

## Workspace

```sh
cargo build --release -p vaelget-pm
```

See the [root README](../../README.md) and [OSPM provider reference](../../docs/ospm-providers.md).

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
