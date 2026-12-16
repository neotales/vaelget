# `vaelget-manifest` — 0.0.0-alpha.0

Validated Vaelget package manifests and machine desired-state profiles, with a shared `InstallAction` intermediate representation. The crate parses TOML, YAML, and JSON and has no `ring` dependency.

```toml
[dependencies]
vaelget-manifest = "0.0.0-alpha.0"
```

## API and formats

`VaelManifest` represents package, external-source, and metapackage manifests using scoped package IDs (`<scope>/<name>`). `package.aliases` are validated short-alias proposals (never auto-approved by a registry) and `package.tags` are validated `PackageTag` search tags (up to 16 unique entries each). `MachineProfile` represents desired machine state with scoped package IDs and can parse supported profile sections. `InstallAction` is the common action IR consumed by installer planning and execution.

Manifest `[demands]` declares requested capabilities, including script modules; consumers enforce the policy before granting capabilities. Parsing is schema validation, not authorization.

```rust
use vaelget_core::CoreError;
use vaelget_manifest::{ManifestFormat, VaelManifest};

fn parse(input: &str) -> Result<VaelManifest, CoreError> {
    VaelManifest::parse(input, ManifestFormat::Toml)
}
```

Add `vaelget-core` as a direct dependency when naming its error type in application code.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
