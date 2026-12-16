# `vaelget-vpkg` — 0.0.0-alpha.0

Builds, inspects, and extracts deterministic `.vpkg` package containers (`.tar.zst`), validating manifests and file checksums. It is used by Vaelpack and Vaelhoard.

```toml
[dependencies]
vaelget-vpkg = "0.0.0-alpha.0"
```

## API

`VpkgBuilder` creates package archives; inspection and extraction APIs validate archive contents and checksums before returning staged files. Full packages can carry binaries and files; external and meta packages can be manifest-only.

The crate re-exports `SigningKeyPair`, `VerifyingKey`, and `SignatureEnvelope` from `vaelget-core` for package signing and verification workflows.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
