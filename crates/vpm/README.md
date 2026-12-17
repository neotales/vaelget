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

The crate is a binary package. Its OSPM integration uses `neotales-ospm` and `neotales-ospm-core` 0.1.0, with `ureq` 3.6 and `rustls` using the `ring` provider.

## Workspace

```sh
cargo build --release -p vaelget-pm
```

See the [root README](../../README.md) and [OSPM provider reference](../../docs/ospm-providers.md).

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
