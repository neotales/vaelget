# `vaelget-env` — 0.0.0-alpha.0

Thin embedder crate for resolving managed package environments and applying their environment-variable delta. It lets applications activate installed tools without depending on the full installer.

```toml
[dependencies]
vaelget-env = "0.0.0-alpha.0"
```

## API

Use `ResolvedEnv`, `resolve_project_env` and related `resolve_project_env*` functions, `resolve_scope_env*`, and `ResolvedEnv::apply_to_env`. The resolver reports the environment for installed scopes; `apply_to_env` applies the computed changes to a caller-provided environment map.

The `shell` module provides the shared directory-switching activation engine used by both `vget` and Vaelhearth: `ShellKind`, `HookStateVars` (`HookStateVars::vget()` or `with_prefix`, e.g. `"__VH"`), `is_allowed_hook_env_key`, `ShellEnvOp`, `ShellEnvDiff` (validated `set`/`unset` and `render` for bash, zsh, sh, fish, powershell, and nushell), `compute_shell_activation_diff` (idempotent enter/switch/leave diff with poisoned-state filtering and exact host restoration), and `render_shell_hook` for bash, zsh, fish, powershell, and nushell with an optional shims `PATH` prepend. Activation and hook rendering fail closed on invalid keys, control characters, sensitive/injection keys (`LD_*`, `DYLD_*`, `PROMPT_COMMAND`, `BASH_ENV`, and related), and forged tracking state.

This crate intentionally excludes archive handling, `winreg`, `ureq`, `rusqlite`, `ring`, and QuickJS. It is used by Vaelhearth and Vaelweave for environment activation without compiling `vaelget-installer`.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
