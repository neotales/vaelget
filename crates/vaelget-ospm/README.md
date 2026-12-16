# `vaelget-ospm` — 0.0.0-alpha.0

Adapters for operating-system and language package managers, built on `neotales-ospm` 0.1.0 and its core adapters.

```toml
[dependencies]
vaelget-ospm = "0.0.0-alpha.0"
```

## Dependencies and scope

The crate integrates the `rs-ospm` providers and extends cross-platform adapters. Its HTTP access uses `ureq` 3.6 with `rustls` and the `ring` crypto provider.

This crate orchestrates external package managers; native Vaelget `.vpkg` packages are handled by `vaelget` / `vget`. Provider availability depends on the host operating system and installed package-manager tools.

See the [OSPM provider reference](../../docs/ospm-providers.md) for provider details.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
