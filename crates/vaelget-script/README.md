# `vaelget-script` — 0.0.0-alpha.0

Runs constrained JavaScript and TypeScript package configuration and lifecycle scripts on the pinned `vaeljs-lite-core` (`=0.0.0-alpha.21`) QuickJS runtime. This is not an unrestricted host JavaScript runtime. Host environment access in install scripts is the privileged `vael:os/env` module (demanded in `[demands] script_modules` and explicitly accepted); `"vael:env"` is the zero-privilege declarative config shim for `vaelenv.ts` (with `"vael:hearth"` as a temporary compatibility alias).

```toml
[dependencies]
vaelget-script = "0.0.0-alpha.0"
```

## Evaluation and script policy

Config evaluation supports `vpkg.ts` and `vpkg.vts` inputs and Vaelget's `defineConfig` configuration surface. Install and uninstall scripts execute in a constrained virtual filesystem. Privileged modules are demand-gated: declared demands must be explicitly approved, and undeclared privileged modules remain denied.

The crate exposes runner APIs for install and uninstall scripts, including variants that accept manifest demands and explicit capabilities. See the [scripting guide](../../docs/scripting.md) for supported authoring shapes.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
