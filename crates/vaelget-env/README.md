# `vaelget-env` — 0.0.0-alpha.0

Thin embedder crate for resolving managed package environments and applying their environment-variable delta. It lets applications activate installed tools without depending on the full installer.

```toml
[dependencies]
vaelget-env = "0.0.0-alpha.0"
```

## API

Use `ResolvedEnv`, `resolve_project_env` and related `resolve_project_env*` functions, `resolve_scope_env*`, and `ResolvedEnv::apply_to_env`. The resolver reports the environment for installed scopes; `apply_to_env` applies the computed changes to a caller-provided environment map.

This crate intentionally excludes archive handling, `winreg`, `ureq`, `rusqlite`, `ring`, and QuickJS. It is used by Vaelhearth and Vaelweave for environment activation without compiling `vaelget-installer`.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
