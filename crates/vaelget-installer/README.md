# `vaelget-installer` — 0.0.0-alpha.0

Transactional installer for native packages and manifests, with rollback, integrity checks, and filesystem containment designed to resist symlink and TOCTOU attacks. Embedders that need only environment activation should depend on `vaelget-env` instead.

```toml
[dependencies]
vaelget-installer = "0.0.0-alpha.0"
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `vpkg` | Yes | Enables `.vpkg` package support. |
| `script` | Yes | Enables constrained lifecycle scripts. |
| `network` | Yes | Enables network downloads using `ureq` and `rustls`/`ring`. |
| `archive-gzip` | Yes | Enables gzip archive handling. |
| `archive-xz` | Yes | Enables xz archive handling. |
| `archive-zip` | Yes | Enables zip archive handling. |
| `archive-zstd` | Yes | Enables zstd archive handling. |

Disable defaults and select only the formats and capabilities needed:

```toml
vaelget-installer = { version = "0.0.0-alpha.0", default-features = false, features = ["vpkg"] }
```

Installs stage and verify content before committing changes; failed operations use journaled rollback where supported. Filesystem operations enforce safe-root containment and verify bytes rather than trusting paths alone.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
