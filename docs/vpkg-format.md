# `.vpkg` Package Format

A `.vpkg` file is a deterministic Zstandard-compressed tar archive (`tar.zst`) with fixed metadata (`uid=0`, `gid=0`, `mtime=0`) and sorted entries for reproducible builds.

## Layout

```text
my-pkg-0.1.0.vpkg
├── CHECKSUMS.sha256     # Sorted "<sha256>  <relpath>" for every entry
├── vpkg.toml            # Validated VaelManifest (kind = "package")
├── files/               # Payload files staged during installation
│   ├── bin/hello-vpkg
│   ├── fonts/VaelMono.ttf
│   └── icons/hello-vpkg.svg
└── scripts/             # Optional constrained vaeljs-lite scripts
    └── install.js
```

## Verification Guarantees

- Every `.vpkg` entry must be a regular file with a safe relative path (no `..`, no absolute paths, no symlinks, no hardlinks, no Windows reserved device names).
- `verify_and_extract` checks the archive-level SHA-256 (when supplied by a registry or metapackage) AND verifies every single entry against `CHECKSUMS.sha256` before staging payload files.
- Unchecksummed extra files or missing checksummed files are rejected.
