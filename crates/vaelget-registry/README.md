# `vaelget-registry` — 0.0.0-alpha.0

Offline-first models and operations for version-2 flat and API feeds, package indexing, dependency resolution, and Ed25519 feed signing and verification.

```toml
[dependencies]
vaelget-registry = "0.0.0-alpha.0"
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `network` | No | Enables HTTPS access through `ureq` 3.6 and `rustls` with `ring`; no `aws-lc-rs`. |

The default build supports local and `file://` feeds, indexing, signing, verification, publishing, and solving without network access. This default suits offline consumers such as Vaelhoard and server-side embedders.

```toml
vaelget-registry = { version = "0.0.0-alpha.0", features = ["network"] }
```

Flat-feed Tier-2 package records use Cargo-style two-level sharding (`index/<shard>/<id>.ndjson`). Tier-3 payloads use 27-bucket sharding under `packages/<shard>/<id>/` where `<shard>` is the leading ASCII lowercase letter `a`..`z` or `0` for digits and other non-letters: `vpkg.<ver>.json`, plus `<id>-<ver>.vpkg` and optional `.vpkg.sig` for concrete packages. Clients read explicit paths from each `FlatIndexVersion` record, so legacy `packages/<id>/<ver>/manifest.json` feeds remain readable. Signing uses Ed25519 and the feed signature format; verification must be configured with trusted keys.

## License

MIT. Source: [neotales/vaelget](https://github.com/neotales/vaelget).
