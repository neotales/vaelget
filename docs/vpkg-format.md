# `.vpkg` package format

A `.vpkg` file is a deterministic Zstandard-compressed GNU `tar` archive (`tar.zst`) with normalized metadata (`uid=0`, `gid=0`, `mtime=0`) and sorted entries for reproducible builds. Its embedded `vpkg.json` uses a scoped package ID (`<scope>/<name>`); default `vget pack`/`pack-bin` output filenames use `PackageId::file_slug()` (`p<scope-len>-<scope>-<name>-<ver>.vpkg`). A slug is the injective, letter-prefixed encoding `p<scope-len>-<scope>-<name>` (only `[a-z0-9._-]`, at most 133 bytes), so distinct package IDs never collide on disk.

> Keep `.vpkg` archives single-target and thin. For multi-OS/arch distribution, publish separate per-target `.vpkg` archives routed through a `kind = "meta"` manifest, use `kind = "external"` per-target URLs, or generate the full matrix with `vpkg.ts`/`vpkg.vts` (`defineTargetMatrix` / `defineBundle`).

## Container layout

```text
my-pkg-0.1.0.vpkg
├── CHECKSUMS.sha256     # Sorted "<sha256>  <relpath>" for every entry
├── vpkg.json            # Canonical consolidated VaelManifest (or legacy vpkg.toml, never both)
├── bin/                 # Executable binaries installed into SafeRoot::Bin
│   └── my-pkg
├── files/               # Payload files installed via install.files / copy_dirs / fonts / icons
│   ├── fonts/VaelMono.ttf
│   └── icons/my-pkg.svg
└── scripts/             # Optional constrained vaeljs-lite scripts (.vts/.ts/.mts/.vjs/.js/.mjs)
    └── install.vjs
```

`vget pack` and `vget registry index` consolidate declarative (`vpkg.json`, `vpkg.yaml`/`vpkg.yml`) and scripted (`vpkg.vts`, `vpkg.ts`/`vpkg.mts`, `vpkg.vjs`, `vpkg.js`/`vpkg.mjs`) sources into canonical `vpkg.json` inside `.vpkg` (preserving exact bytes only when packing explicit `vpkg.toml` inputs). Only `kind = "package"` archives may contain `bin/` or `files/`.

## Verification guarantees

- Every `.vpkg` entry must be a regular file with a safe relative path (no `..`, no absolute paths, no symlinks, no hardlinks, no case-insensitive collisions, no Windows reserved device names).
- Archives containing both `vpkg.json` and `vpkg.toml` fail closed.
- Streaming inspection and extraction enforce cumulative byte (`1 GiB`), entry-count (`8,192`), single-file (`256 MiB`), and decompression-ratio (`100:1`) bounds.
- `verify_and_extract` checks archive-level SHA-256 (when supplied) **and** verifies every entry against `CHECKSUMS.sha256` before writing to disk. Unchecksummed extra files or missing checksummed files are rejected.
- Packing cross-validates payloads both before and after OS/arch target filtering; on Windows targets, extensionless binary declarations (`bin/tool`) match `.exe`, `.cmd`, or `.bat` payloads.

## Detached package signatures

Detached Ed25519 signatures are stored as JSON envelopes in `<artifact>.sig` sidecars using the `vaelget-ed25519-v1\n<sha256>` domain:

```sh
vget keygen --out signing.key --pub-out signing.pub
vget sign package.vpkg --key signing.key
vget verify-sig package.vpkg --pubkey signing.pub
vget pack ./package --sign-key signing.key
```

Verification authenticates the exact archive bytes that are unpacked, eliminating time-of-check/time-of-use swaps. `[trust]` in `config.toml` can require package signatures (`require_signatures = true`) and restrict `trusted_keys` by package ID prefix.
