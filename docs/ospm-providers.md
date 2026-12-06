# OSPM Providers (`vpm`)

`vpm` delegates native OS and language-tool operations through `vaelget-ospm`, combining `vendor/rs-ospm` crates with extended `neotales-ospm-core` adapters.

## Provider Matrix

| Provider | Origin | Operations | Notes |
| --- | --- | --- | --- |
| `apt` | `vendor/rs-ospm/apt-cli` | install, remove, update, list, search, refresh | Explicit `apt-get` / `dpkg-query` / `apt-cache` |
| `pacman` | `vendor/rs-ospm/pacman-cli` | install, remove, update, list, search, refresh | Explicit `pacman` CLI |
| `brew` | `vendor/rs-ospm/brew` | install, remove, update, list, search, refresh | Sets `HOMEBREW_NO_AUTO_UPDATE=1` |
| `cargo` | `vendor/rs-ospm/cargo-tool` | install, remove, list, search | Crate executables |
| `go` | `vendor/rs-ospm/go-tool` | install | Explicit module@version |
| `pnpm` | `vendor/rs-ospm/pnpm` | install, remove, update, list | Global packages (`-g`) |
| `winget` | `vaelget-ospm` | install, remove, update, list, search, refresh | Implements `neotales-ospm-core` traits |
| `chocolatey` | `vaelget-ospm` | install, remove, update, list, search | Chocolatey v2+ (`choco list` without `--local-only`) |
| `dnf` | `vaelget-ospm` | install, remove, update, list, search, refresh | Implements `neotales-ospm-core` traits |
| `yum` | `vaelget-ospm` | install, remove, update, list, search, refresh | Implements `neotales-ospm-core` traits |
| `scoop` | `vaelget-ospm` | install, remove, update, list, search, refresh | Implements `neotales-ospm-core` traits |
