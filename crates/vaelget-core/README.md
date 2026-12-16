# `vaelget-core` — 0.0.0-alpha.0

Shared types and contracts for Vaelget packages: scoped identities (`PackageId` `<scope>/<name>`, `PackageAlias`, and `PackageTag`), target matching, checksums, safe paths, environment operations, and install journals. The crate forbids unsafe code. Scoped IDs validate each segment (`<= 64` lowercase bytes, safe separators), and `PackageId::file_slug()` produces the injective, letter-prefixed `p<scope-len>-<scope>-<name>` slug (at most 133 bytes of `[a-z0-9._-]`) for flat filenames and launcher identifiers.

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

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
