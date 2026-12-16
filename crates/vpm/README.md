# `vaelget-pm` (`vpm`) — 0.0.0-alpha.0

The `vaelget-pm` crate builds and installs `vpm`, a universal operating-system and language package-manager wrapper powered by `rs-ospm`. It is distinct from `vaelget`, which builds Vaelget's native `.vpkg`, manifest, registry, and desired-state CLI `vget`.

```sh
cargo install vaelget-pm
# Installs the `vpm` command.
vpm --help
```

## Role

`vpm` orchestrates external package managers through provider adapters; it does not install Vaelget `.vpkg` packages. Supported providers are determined by the bundled `neotales-ospm` adapters and platform availability.

The crate is a binary package. Its OSPM integration uses `neotales-ospm` and `neotales-ospm-core` 0.1.0, with `ureq` 3.6 and `rustls` using the `ring` provider.

## Workspace

```sh
cargo build --release -p vaelget-pm
```

See the [root README](../../README.md) and [OSPM provider reference](../../docs/ospm-providers.md).

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
