# Two-protocol registries and signed flat feeds

Vaelget (`schema_version = 2`) unifies dynamic registry APIs (such as Vaelhoard) and self-hostable static flat feeds behind a single `feed.json` discovery descriptor while retaining read fallback support for legacy v1 (`registry.toml` + `index/<prefix>/<id>.toml`) registries.

## Discovery (`feed.json`)

Every v2 registry exposes `feed.json` at its root, advertising at least one protocol block:

- **`flat`:** A three-tier static layout that uses canonical JSON and zstd-compressed NDJSON.
- **`api`:** An optional HTTPS search endpoint (`<api.base_url>/<api.search>?q=<query>`). The client uses `flat.catalog` when the endpoint is absent or returns `404`.

## Three-tier flat feed layout

```text
feed-root/
├── feed.json                     # Root descriptor (snapshot_version, generated_at, optional expires_at, catalog_sha256)
├── feed.json.sig                 # Optional detached signature bundle (domain: vaelget-feed-ed25519-v1)
├── catalog.ndjson.zst            # Tier 1: zstd NDJSON search catalog (1 line/package, with index_sha256)
├── index/<shard>/<id>.ndjson     # Tier 2: Cargo 2-level sharded per-package version index (manifest_sha256)
└── packages/<shard>/<id>/
    ├── vpkg.<ver>.json           # Tier 3: consolidated canonical VaelManifest JSON
    ├── <id>-<ver>.vpkg           # Concrete package archive (when kind = "package")
    └── <id>-<ver>.vpkg.sig       # Optional detached package signature (when signed)
```

- **Cargo two-level sharding (`cargo-2level`):** Tier-2 index files use `1/a.ndjson`, `2/rg.ndjson`, `3/b/bat.ndjson`, and `va/el/vael-cli.ndjson` for IDs with four or more characters.
- **Tier-3 27-bucket sharding:** Tier-3 payload paths are `packages/<shard>/<id>/vpkg.<ver>.json` (plus `<id>-<ver>.vpkg` and optional `.vpkg.sig` for `kind = "package"`). `<shard>` is the package ID's leading ASCII lowercase letter `a`..`z`, or `0` when the ID starts with a digit or any non-letter (`7zip`, `0x`, `_tool` all map to `0`). Multiple versions of one package sit side by side as `vpkg.<ver>.json` without collision.
- **Legacy Tier-3 compatibility:** Clients read Tier-3 paths from each `FlatIndexVersion` record's `manifest`, `artifact`, and `sig` fields, so feeds using the older `packages/<id>/<ver>/manifest.json` layout remain readable and verifiable.
- **`O(deps)` resolution:** Install and upgrade resolve only transitive dependency shards (`index/<shard>/<id>.ndjson`) and third-tier payloads. They do not download `catalog.ndjson.zst`.

## Index package sources

`vget registry index` recursively crawls a curated directory (resolving `vpkg.vts` > `vpkg.ts`/`mts` > `vpkg.vjs` > `vpkg.js`/`mjs` > `vpkg.json` > `vpkg.toml` > `vpkg.yaml`/`yml`, `.vpkg` archives, and standalone `meta`/`external` manifests) into a signed v2 flat feed:

```sh
vget registry index ./packages \
  --out /srv/vaelget-feed \
  --name corp-feed \
  --sign-key ./feed.key \
  --sign-packages \
  --expires-in 14d
```

- **Cron idempotency:** Unchanged `(id, version, sha256, manifest_sha256)` entries are skipped (`unchanged`) without bumping `snapshot_version`; content changes for an existing version fail closed unless `--force` is passed.
- **Safety:** Refuses symlinks, skips hidden directories, `node_modules`, `target`, machine DSC profiles (`machine.*`), and unrelated non-manifest config files cleanly.

Bundles produced by `defineExternalReleases` (or `defineBundle` with `latest`) publish all `package`, `meta`, and `external` entries, then pin the catalog `latest` version before signing `feed.json`. `vget registry set-latest <DIR> <PACKAGE_ID> <VERSION>` applies the same pin to an existing feed (idempotently: unchanged pins do not bump `snapshot_version` and missing or yanked versions fail closed). `vget registry show` lists every version, while `registry resolve` / `install` without a version req honor the catalog `latest` pin and explicit requirements such as `=2.0.0` still select non-latest versions. `registry verify` fails closed if any catalog `latest` points to a missing or yanked version.

## Sign and verify feeds

Feed signing binds `feed.json.sig` (`vaelget-feed-ed25519-v1`) -> `feed.json` (`snapshot_version`, `expires_at`, `catalog_sha256`) -> `catalog.ndjson.zst` (`index_sha256`) -> `index/<shard>/<id>.ndjson` (`manifest_sha256`) -> `packages/<shard>/<id>/vpkg.<ver>.json` + `<id>-<ver>.vpkg`.

```sh
vget keygen --out feed.key --pub-out feed.pub
vget registry sign /srv/vaelget-feed --key feed.key --expires-in 14d
vget registry set-latest /srv/vaelget-feed my-pkg 1.2.0
vget registry sign /srv/vaelget-feed --key feed.key --expires-in 14d
vget registry verify /srv/vaelget-feed --pubkey feed.pub --require-sig
vget --registry /srv/vaelget-feed --feed-pubkey feed.pub install my-pkg
```

`feed.json.sig` uses a versioned `signatures` array (`schema_version = 2`), enabling key rotation and future post-quantum dual-signing (e.g., hybrid `ed25519` + `ml-dsa-65`). Persistent trust can also be configured under `[trust]` (`require_signed_feeds = true`, `trusted_feed_keys`) in `config.toml`.
