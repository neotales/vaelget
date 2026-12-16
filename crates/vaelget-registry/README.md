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

Flat-feed Tier-2 package records and Tier-3 payloads both use 27-bucket `<scope>` sharding where `<shard>` is the first byte of the scoped ID's `<scope>` (`a`..`z`, or `0` for digits and other non-letters): `index/<shard>/<scope>/<name>.ndjson`, and `packages/<shard>/<scope>/<name>/` containing `vpkg.<ver>.json`, `<name>-<ver>.vpkg`, and optional `.vpkg.sig`. Clients read explicit paths from each `FlatIndexVersion` record, so legacy `packages/<id>/<ver>/manifest.json` feeds remain readable.

Approved aliases live in `aliases.ndjson.zst` (verified against `flat.aliases_sha256`) and tags in `tags.ndjson.zst` (verified against `flat.tags_sha256`). Publishing never auto-approves `manifest.package.aliases`; use `set_approved_aliases`, `approve_alias`, or `revoke_alias` and the `RegistryClient::aliases`, `resolve_alias`, `resolve_ref`, `tags`, and `search_with_tags` APIs. `verify_feed` checks alias/tag digests, ordering, catalog parity, and every shard Merkle digest. Multi-file feed mutations hold an exclusive `.vaelget-feed.lock` advisory lock, recover pending `.vaelget-feed.txn` write-ahead transactions, and commit staged, fsynced files through an ordered rename plan recorded in `.vaelget-feed.txn` (local `verify_feed` fails closed while that marker exists). `.vaelget-feed.lock` (advisory writer lock) and `.vaelget-feed.txn` (crash-recovery marker) are runtime files: keep them git-ignored and excluded from static publishing/CDN sync, and never unlink them under active writers. `RegistryClient::verify_client_trust` pins the verified `FeedDescriptor` so later alias/tag/catalog lookups use its authenticated digests rather than re-fetching an unverified `feed.json`. Signing uses Ed25519 and the feed signature format; verification must be configured with trusted keys.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
