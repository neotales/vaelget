# OSPM Providers (`vpm`)

`vpm` delegates native OS and language-tool operations through `vaelget-ospm`, combining `vendor/rs-ospm` crates with extended `neotales-ospm-core` adapters.

## Provider Matrix

| Provider | Origin | Operations | Notes |
| --- | --- | --- | --- |
| `apt` | `vendor/rs-ospm/apt-cli` | install, remove, update, list, search, refresh | Explicit `apt-get` / `dpkg-query` / `apt-cache` |
| `pacman` | `vendor/rs-ospm/pacman-cli` | install, remove, update, list, search, refresh | Explicit `pacman` CLI |
| `dnf` | `vaelget-ospm` | install, remove, update, list, search, refresh | Passes `--` before targets; rejects flag-like queries |
| `yum` | `vaelget-ospm` | install, remove, update, list, search, refresh | Passes `--` before targets; rejects flag-like queries |
| `aur` | `vaelget-ospm` | search (RPC v5), list (`pacman -Qm`), remove | Automated install/update intentionally disabled (`PKGBUILD` safety) |
| `flatpak` | `vaelget-ospm` | install, remove, update, list, search, refresh | `--user` / `--system` via `--scope`, `--noninteractive`, reverse-DNS app IDs |
| `brew` | `vendor/rs-ospm/brew` | install, remove, update, list, search, refresh | Sets `HOMEBREW_NO_AUTO_UPDATE=1` |
| `cargo` | `vendor/rs-ospm/cargo-tool` | install, remove, list, search | Crate executables |
| `go` | `vendor/rs-ospm/go-tool` | install | Validated `module@version` targets |
| `pnpm` | `vendor/rs-ospm/pnpm` | install, remove, update, list | Global packages (`-g`), including `@scope/pkg` |
| `winget` | `vaelget-ospm` | install, remove, update, list, search, refresh | `--exact --id`, `--scope user\|machine`, `--version`, `--disable-interactivity` |
| `chocolatey` | `vaelget-ospm` | install, remove, update, list, search | Chocolatey v2+ (`choco list -r` without `--local-only`) |
| `scoop` | `vaelget-ospm` | install, remove, update, list, search, refresh | `--global` scope, strict `cmd.exe` metacharacter query guard |
