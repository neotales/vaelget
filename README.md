# Vaelget

Vaelget installs native `.vpkg` applications and applies desired package state across Linux, macOS, and Windows. Use `vget` for Vaelget packages, manifests, registries, and machine profiles. Use `vpm` to manage packages through operating-system and language package managers.

## Quick start

### Prebuilt binaries

Each release archive ships both `vget` and `vpm`.

Linux, macOS, or Git Bash:

```sh
curl -fsSL https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.sh | bash
```

Windows (PowerShell 5.1+ or PowerShell 7+):

```powershell
irm https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.ps1 | iex
```

The installer downloads over HTTPS, verifies `SHA256SUMS.txt` before extraction, and installs into `~/.local/bin` on Linux and macOS or `%LOCALAPPDATA%\Programs\bin` on Windows. It honours `VAELGET_INSTALL_DIR` and `XDG_BIN_HOME`. Use `--check` / `--self-test` (`-Check` / `-SelfTest` in PowerShell) to print the selected archive or run offline checksum and archive-safety checks.

### From source

With a Rust toolchain:

```sh
cargo install vaelget      # installs the native package manager: vget
cargo install vaelget-pm   # installs the OS/language package wrapper: vpm
```

Apply packages from a concise YAML profile:

```yaml
packages:
  - acme/ripgrep
  - jqlang/jq@latest
```

Save the file as `packages.yaml`, then review the plan and apply it:

```sh
vget apply packages.yaml --diff
vget apply packages.yaml
```

To extract the `packages` section from a Vaelhearth environment file, pass `--project` and `--section`:

```sh
vget --project . apply vaelenv.yaml --section packages --diff
vget --project . apply vaelenv.yaml --section packages
```

Activate project-scoped tools in the current shell or for one command:

```sh
eval "$(vget --project . env)"
vget --project . exec ripgrep --version
```

Create a package, validate it, pack it, then install it in an isolated root:

```sh
vget init ./hello
vget validate ./hello
vget pack ./hello --output /tmp/hello.vpkg
vget --root /tmp/sandbox install /tmp/hello.vpkg
```

`vget --root` confines package changes to the selected sandbox. It does not install host OSPM packages or allow privileged script modules. Without `--source`, commands use configured sources in `config.toml` or the built-in official source; disable the built-in default with `--no-default-source` or `VAELGET_DISABLE_DEFAULT_FEED=1` (`--registry`, `--no-default-feed`, and `--feed-pubkey` remain aliases).

Metapackages with both native (`package`/`url`) and `ospm` targets resolve **native first** by default; override with `--provider` on `vget install`/`plan`/`sources resolve` or `VAELGET_PROVIDER` (`auto`, `vpkg`/`native`, `ospm`, or a provider such as `winget`, `brew`, `apt`). Installing an `ospm` target delegates to `vpm` and fails closed under `--root`, reports `vpm not found on PATH` when `vpm` is missing, and requires `--yes` or `--interactive` approval. `vpm` can also delegate `vget`/`vpkg` packages to `vget` (`vpm install vget:<pkg>`); both directions propagate `VAELGET_DELEGATION_CHAIN` and fail closed on loops or nesting depth above 4.

`vpm` picks a per-OS default driver when neither `-D/--driver` nor a `<driver>:` prefix is given: `winget` on Windows, `brew` or `macports` on macOS, and the detected native manager (`apt`, `dnf`, `pacman`, `yum`, `brew`, or `flatpak`) on Linux. Override it with `VPM_DRIVER`, `[vpm].default_driver` in `config.toml`, or the explicit CLI flags (in that precedence order). `winget` installs, upgrades, and searches pass `--source winget` by default rather than `msstore`; set `VPM_WINGET_STORE` or `[vpm].winget_store` in `config.toml` to choose another store, or `*`/`all` to omit the source filter.

Manage installed packages and update pins:

```sh
vget list                      # alias: vget ls
vget list -z                   # compact `id|version|scope|pinned` (no ANSI)
vget pin acme/ripgrep          # skip in `upgrade --all` unless `--ignore-pin`
vget unpin acme/ripgrep
vget --project . x ripgrep     # alias for `vget exec`
vget sources list              # alias: vget sources ls; `vget registry ...` also works
```

## Where files live

| Scope | Linux | macOS | Windows |
| --- | --- | --- | --- |
| `project` | Shared store under `$VAEL_DATA_HOME`, `$XDG_DATA_HOME/vael`, or `~/.local/share/vael` | Shared store under `$VAEL_DATA_HOME`, `$XDG_DATA_HOME/vael`, or `~/.local/share/vael` | Shared store under `%USERPROFILE%\.local\share\vael`, falling back to `%LOCALAPPDATA%\vael` |
| `user` | Shared store, with binaries and active version shims in `$XDG_BIN_HOME` or `~/.local/bin` | Shared store, with binaries and active version shims in `$XDG_BIN_HOME` or `~/.local/bin` | Shared store, with binaries and active version shims in `XDG_BIN_HOME` or `%LOCALAPPDATA%\Programs\bin` (automatically added to the user `PATH`) |
| `machine` | Installer-managed system locations | Installer-managed system locations | Installer-managed system locations |

Versioned packages live in `installs/vpkg/<scope>/<name>/<version>/`. Package IDs are scoped `<scope>/<name>`; short aliases are only usable when approved by the active feed. Project state lives in `projects/<key>/state.sqlite`. Project scope does not write binaries into the project or user bin directory. Use `vget --project <dir> env` or `vget --project <dir> exec <command>` to activate installed project tools. [Vaelhearth](https://github.com/neotales/vaelhearth) can also activate them.

## Workspace crates

| Package | Role and key features |
| --- | --- |
| [`vaelget-core`](crates/vaelget-core) | Shared library; default `signing` feature is optional. |
| [`vaelget-config`](crates/vaelget-config) | Config/root-resolution library; default `signing` feature is optional. |
| [`vaelget-manifest`](crates/vaelget-manifest) | Manifest, profile, and install-action library. |
| [`vaelget-env`](crates/vaelget-env) | Lightweight environment embedder library. |
| [`vaelget-state`](crates/vaelget-state) | SQLite state-journal library; bundled SQLite. |
| [`vaelget-vpkg`](crates/vaelget-vpkg) | `.vpkg` builder, inspector, and extractor library. |
| [`vaelget-registry`](crates/vaelget-registry) | Feed library; `default = []`, opt-in `network`. |
| [`vaelget-script`](crates/vaelget-script) | Constrained QuickJS config and lifecycle-script library. |
| [`vaelget-ospm`](crates/vaelget-ospm) | OS and language package-manager adapter library. |
| [`vaelget-installer`](crates/vaelget-installer) | Transactional installer library; `vpkg`, `script`, `network`, and per-format `archive-*` features. |
| [`vaelget`](crates/vget) | Binary package: `cargo install vaelget` installs `vget`, the native `.vpkg`/manifest/registry/desired-state CLI. |
| [`vaelget-pm`](crates/vpm) | Binary package: `cargo install vaelget-pm` installs `vpm`, the universal OS/language package-manager wrapper. |

## Documentation

- [Documentation index](docs/README.md)
- [Architecture and storage](docs/architecture.md)
- [Package manifest reference](docs/manifest.md)
- [Desired-state profiles](docs/desired-state.md)
- [Script and config authoring](docs/scripting.md)
- [Package archive format](docs/vpkg-format.md)
- [Registry setup and signed feeds](docs/registry.md)
- [OSPM provider reference](docs/ospm-providers.md)
- [Runnable examples](examples/README.md)

## Development and checks

Work on the `prototypes` branch. The `dev` branch intentionally contains only `README.md` and `LICENSE.md`.

Initialize the required OSPM submodule, then run the full quality gate:

```sh
git submodule update --init
./eng/ci.sh
```

The workspace requires Rust 1.100.0. The CI script runs formatting, Clippy, and the installer and workspace test suites.

## License

Licensed under the [MIT License](LICENSE.md).
