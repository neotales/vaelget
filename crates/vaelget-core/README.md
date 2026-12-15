# `vaelget-core` — 0.0.0-alpha.0

Shared types and contracts for Vaelget packages: identities, target matching, checksums, safe paths, environment operations, and install journals. The crate forbids unsafe code.

```toml
[dependencies]
vaelget-core = "0.0.0-alpha.0"
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `signing` | Yes | Enables Ed25519 signing and verification APIs; pulls `ring`, `base64`, and `zeroize`. |

To omit signing and those dependencies:

```toml
vaelget-core = { version = "0.0.0-alpha.0", default-features = false }
```

## API

The crate root re-exports commonly used contracts and provides `prelude`. `CoreError::code()` returns a stable error code. `CoreError` is marked `#[non_exhaustive]`, requiring downstream callers to include a wildcard match arm.

With `signing` enabled, signing types are available at the crate root, including `SigningKeyPair`, `VerifyingKey`, and `SignatureEnvelope`.

## License

MIT. Source: [neotales/vaelget](https://github.com/neotales/vaelget).
