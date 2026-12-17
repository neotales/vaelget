# Two-protocol registries, approved aliases, tags, and signed flat feeds

Vaelget (`schema_version = 2`) unifies dynamic registry APIs (such as Vaelhoard) and self-hostable static flat feeds behind a single `feed.json` discovery descriptor while retaining read fallback support for legacy v1 (`registry.toml` + `index/<prefix>/<id>.toml`) registries. Package identities are scoped `<scope>/<name>` (`PackageId`), and short aliases (`PackageAlias`) are only usable once explicitly approved by a feed maintainer.

## Discovery (`feed.json`)

Every v2 registry exposes `feed.json` at its root, advertising at least one protocol block:

- **`flat`:** A three-tier static layout that uses canonical JSON and zstd-compressed NDJSON, plus optional `aliases`, `aliases_sha256`, `tags`, and `tags_sha256` fields binding the approved alias and tag indexes.
- **`api`:** An optional HTTPS search endpoint (`<api.base_url>/<api.search>?q=<query>` plus `&tag=<tag>` for each requested tag, and optional `aliases`/`tags` index paths). The client uses `flat.catalog` when the endpoint is absent or returns `404`.

## Three-tier flat feed layout

```text
feed-root/
├── feed.json                     # Root descriptor (snapshot_version, generated_at, expires_at, catalog_sha256, aliases_sha256, tags_sha256)
├── feed.json.sig                 # Optional detached signature bundle (domain: vaelget-feed-ed25519-v1)
├── .vaelget-feed.lock            # Runtime advisory writer lock (git-ignore; exclude from static publishing/CDN sync)
├── .vaelget-feed.txn             # Runtime crash-recovery marker (git-ignore; exclude from static publishing/CDN sync)
├── catalog.ndjson.zst            # Tier 1: zstd NDJSON search catalog (1 line/package, with index_sha256 and approved aliases)
├── aliases.ndjson.zst            # Approved alias index ({"alias":"scope/name"} per line)
├── tags.ndjson.zst               # Tag index ({"tag": "...", "packages": ["scope/name", ...]} per line)
├── index/<shard>/<scope>/<name>.ndjson  # Tier 2: scope-sharded per-package version index (manifest_sha256)
└── packages/<shard>/<scope>/<name>/
    ├── vpkg.<ver>.json           # Tier 3: consolidated canonical VaelManifest JSON
    ├── <name>-<ver>.vpkg         # Concrete package archive (when kind = "package")
    └── <name>-<ver>.vpkg.sig     # Optional detached package signature (when signed)
```

- **27-bucket `<scope>` sharding (`scope-27bucket`):** Both Tier-2 and Tier-3 paths shard by the first byte of the package ID's `<scope>` segment: `a`..`z` map to that letter, and digits or any other leading byte map to `0`. For example, `jqlang/jq` lives at `index/j/jqlang/jq.ndjson` and `packages/j/jqlang/jq/vpkg.<ver>.json`, while `7zip/7zip` lives at `index/0/7zip/7zip.ndjson` and `packages/0/7zip/7zip/vpkg.<ver>.json`. Manifest `index_template` is `index/{shard}/{scope}/{name}.ndjson`.
- **Tier-3 payloads:** `packages/<shard>/<scope>/<name>/vpkg.<ver>.json`, plus `<name>-<ver>.vpkg` and optional `.vpkg.sig` for `kind = "package"`. Multiple versions of one package sit side by side as `vpkg.<ver>.json` without collision.
- **Legacy Tier-3 compatibility:** Clients read Tier-3 paths from each `FlatIndexVersion` record's `manifest`, `artifact`, and `sig` fields, so feeds using the older `packages/<id>/<ver>/manifest.json` layout remain readable and verifiable.
- **`O(deps)` resolution:** Install and upgrade resolve only transitive dependency shards (`index/<shard>/<scope>/<name>.ndjson`) and third-tier payloads. They do not download `catalog.ndjson.zst`.

## Approved aliases and tags

- **Manifest aliases are proposals, never auto-approved.** `package.aliases` in a manifest declares candidate short aliases (validated `PackageAlias` values with no `/`). Publishing or indexing a package never claims them: `upsert_v2_feed` preserves only aliases already present in the approved alias index. Clients resolve bare names only through the verified `aliases.ndjson.zst`; an unapproved alias fails closed with an error naming the alias, and `resolve_ref("jqlang/jq")` (scoped) always works without an alias.
- **Alias index format:** `aliases.ndjson.zst` contains one `{"alias":"jq","id":"jqlang/jq"}` record per line, sorted and unique. `feed.flat.aliases` and `feed.flat.aliases_sha256` must be both present or both absent; only one present fails closed. Legacy feeds with neither field return an empty alias list.
- **Tag index format:** `tags.ndjson.zst` contains one `{"tag":"cli","packages":["acme/tool","jqlang/jq"]}` record per line, sorted by tag with deduplicated, sorted package IDs. It is rebuilt from the catalog by publishing/indexing and verified for exact parity (`build_tag_index`). Legacy feeds with neither `tags` nor `tags_sha256` derive tags from the verified catalog.
- **Approved alias curation:** `vget sources approve-alias <DIR> <ALIAS> <SCOPE/NAME> [--force]` and `vget sources revoke-alias <DIR> <ALIAS>` update the alias index and catalog through the locked write-ahead commit protocol; `vget sources index --aliases aliases.toml` applies a curated alias map after crawling and before signing. The library exposes `set_approved_aliases`, `approve_alias`, `revoke_alias`, `RegistryClient::aliases`, `resolve_alias`, `resolve_ref`, `tags`, and `search_with_tags`.
- **Alias files:** `.toml` accepts a `[aliases]` table or a flat `alias = "scope/name"` map; `.json` accepts `{"aliases": {...}}` or a flat object. Duplicate keys, invalid aliases, and unscoped IDs fail closed.

`vget sources verify` checks `aliases.ndjson.zst` and `tags.ndjson.zst` SHA-256 digests, unique sorted ordering, every alias target existing in the catalog, each catalog entry's approved aliases matching the alias map, exact tag-index/catalog parity, and the complete shard `index_sha256` Merkle chain. It also fails closed if a local feed still has an interrupted uncommitted `.vaelget-feed.txn` marker.

### Locked write-ahead feed commits

Multi-file feed mutations (`publish`, `set_package_latest`, `set_approved_aliases`, `approve_alias`, `revoke_alias`, and `sources index`) serialize writers on the feed directory with an exclusive advisory file lock on `.vaelget-feed.lock` (opened through the symlink-safe anchored filesystem layer). Under that lock they first replay any pending `.vaelget-feed.txn` transaction from a crashed writer, then validate every target path against symlinks, write each updated file (`aliases.ndjson.zst`, `catalog.ndjson.zst`, `tags.ndjson.zst`, `feed.json`, optional `registry.toml`) to a unique staged file in the same parent directory with `sync_all`, atomically write and sync `.vaelget-feed.txn` listing the ordered `{ stage_rel, target_rel }` renames, rename each staged file onto its target, and finally unlink `.vaelget-feed.txn`. A crash after the marker is durable is completed by the next mutating operation; readers of an interrupted feed fail closed instead of following partially updated digests.

`.vaelget-feed.lock` (advisory writer lock) and `.vaelget-feed.txn` (crash-recovery marker) are runtime files, not published feed content. Keep both git-ignored and exclude them from static publishing/CDN sync, and never unlink them while writers may be active.

## Index package sources

`vget sources index` recursively crawls a curated directory (resolving `vpkg.vts` > `vpkg.ts`/`mts` > `vpkg.vjs` > `vpkg.js`/`mjs` > `vpkg.json` > `vpkg.toml` > `vpkg.yaml`/`yml`, `.vpkg` archives, and standalone `meta`/`external` manifests) into a signed v2 flat feed:

```sh
vget sources index ./packages \
  --out /srv/vaelget-feed \
  --name corp-feed \
  --aliases ./aliases.toml \
  --sign-key ./feed.key \
  --sign-packages \
  --expires-in 14d
```

- **Cron idempotency:** Unchanged `(id, version, sha256, manifest_sha256)` entries are skipped (`unchanged`) without bumping `snapshot_version`; content changes for an existing version fail closed unless `--force` is passed.
- **Safety:** Refuses symlinks, skips hidden directories, `node_modules`, `target`, machine DSC profiles (`machine.*`), `aliases.toml`/`aliases.json`, and unrelated non-manifest config files cleanly.

Bundles produced by `defineExternalReleases` (or `defineBundle` with `latest`) publish all `package`, `meta`, and `external` entries, then pin the catalog `latest` version before applying `--aliases`, before signing `feed.json`. `vget sources set-latest <DIR> <SCOPE/NAME> <VERSION>` applies the same pin to an existing feed (idempotently: unchanged pins do not bump `snapshot_version` and missing or yanked versions fail closed). `vget sources show` lists every version, while `sources resolve` / `install` without a version req honor the catalog `latest` pin and explicit requirements such as `=2.0.0` still select non-latest versions. `sources verify` fails closed if any catalog `latest` points to a missing or yanked version.

## Search, tags, and aliases

`vget sources` is the canonical source-management command; `vget source` is a visible alias and `vget registry` (along with `--registry`, `--no-default-feed`, and `--feed-pubkey`) remains accepted for compatibility with existing scripts and CI. Use `vget sources ls` to list configured sources, global `--source` to select a source path/name/URL, `--no-default-source` to disable the built-in default source, and `--source-pubkey` to trust signing keys.

```sh
vget --source /srv/vaelget-feed sources search jq --tag cli --tag json --json
vget --source /srv/vaelget-feed sources tags --json
vget --source /srv/vaelget-feed sources aliases --json
vget --source /srv/vaelget-feed sources show jq
vget --source /srv/vaelget-feed sources resolve jq --version '=1.0.0'
vget --source /srv/vaelget-feed install jq
```

`--tag` may be repeated; all requested tags must match (AND semantics). In flat fallback search, `query` matches scoped IDs, names, summaries, tags, and approved aliases. `sources approve-alias` / `revoke-alias` manage aliases on disk; conflicts require `--force`.

## Default feeds and feed configuration

Without `--source`, `vget` resolves the default feed from `config.toml` (`default_feed`, `[[feeds]]` entries with `name`, `location`, `default`, optional `require_signed`, and `public_keys`). If no feed is configured, the built-in official feed `vaelget` (`https://raw.githubusercontent.com/vaelworks/vaelget-feed/dev/feed`, signed with the built-in public key) is used. Disable it with `--no-default-source` or `VAELGET_DISABLE_DEFAULT_FEED=1`/`true` (also `disable_default_feed = true` in config).

```sh
vget sources list --json
vget sources add corp https://feeds.example.com/vaelget --default --pubkey feed.pub --require-signed
vget sources set-default corp
vget sources remove corp
vget --root /tmp/sandbox install acme/tool
```

Feed-specific `public_keys`/`require_signed` merge with `--source-pubkey` and `[trust]` (`trusted_feed_keys`, `require_signed_feeds`). Scoped IDs (`acme/tool`) and approved aliases (`tool`) are accepted by `install`, `plan`, `demands`, `sources show`/`resolve`, `upgrade`, and local-state commands (`uninstall`, `use`, `versions`, `verify`).

## Installed-package listing and update pins

- `vget list` (alias `vget ls`) lists installed singleton packages, appending `[pinned]` for pinned packages; `--json` includes every installed record field plus `"pinned"`. `-z`/`--compact` prints plain `<id>|<version>|<scope>|<pinned>` lines (and nothing when no database or no packages are installed) for scripts.
- `vget pin <id|alias>...` / `vget unpin <id|alias>...` manage update pins for the selected scope; `vget install --pin` pins a singleton install immediately.
- Pinned packages appear in `vget outdated` with an amber `[pinned]` marker (and `"pinned": true` in JSON), are skipped by `vget upgrade --all` (reported as `skipped pinned <id> <version>`), fail closed on explicit `vget upgrade <pkg>` or transitive dependency upgrades unless `--ignore-pin` is passed, and are treated as reachable by `vget autoremove`.
- `vget exec <bin>` has the alias `vget x <bin>`.

## Sign and verify feeds

Feed signing binds `feed.json.sig` (`vaelget-feed-ed25519-v1`) -> `feed.json` (`snapshot_version`, `expires_at`, `catalog_sha256`, `aliases_sha256`, `tags_sha256`) -> `catalog.ndjson.zst`/`aliases.ndjson.zst`/`tags.ndjson.zst` -> `index/<shard>/<scope>/<name>.ndjson` (`manifest_sha256`) -> `packages/<shard>/<scope>/<name>/vpkg.<ver>.json` + `<name>-<ver>.vpkg`.

```sh
vget keygen --out feed.key --pub-out feed.pub
vget sources sign /srv/vaelget-feed --key feed.key --expires-in 14d
vget sources set-latest /srv/vaelget-feed acme/tool 1.2.0
vget sources sign /srv/vaelget-feed --key feed.key --expires-in 14d
vget sources verify /srv/vaelget-feed --pubkey feed.pub --require-sig
vget --source /srv/vaelget-feed --source-pubkey feed.pub install acme/tool
```

`feed.json.sig` uses a versioned `signatures` array (`schema_version = 2`), enabling key rotation and future post-quantum dual-signing (e.g., hybrid `ed25519` + `ml-dsa-65`). Persistent trust can also be configured under `[trust]` (`require_signed_feeds = true`, `trusted_feed_keys`) or per-feed in `[[feeds]]` in `config.toml`.
