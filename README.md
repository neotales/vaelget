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

### Updating

Neither binary updates itself. Intervening prototype builds temporarily shipped `vget self info|check|update` / `vpm self info|check|update` (alias `self upgrade`) plus the `vaelget_installer::self_update` Rust module, and this change removes all of them: it is a **breaking prototype removal** for any script or embedder built against those intervening builds (the tagged `v0.0.0-alpha.0` source does not contain them, and a build carrying this removal must be released under a new version rather than reusing `0.0.0-alpha.0`). Ordinary package upgrades are unaffected: `vget upgrade` / `vget update <pkg>` and `vpm upgrade <pkg>` still upgrade packages as before.

To upgrade the binaries themselves, first identify the exact directory of the copies you actually run — resolve `vget`/`vpm` on `PATH` (`command -v vget` on Unix, `(Get-Command vget).Source` or `where.exe vget` on Windows) and check any custom install locations you use; you may have more than one. The removed updater chose the running executable's parent directory by default, but the bootstrap scripts do **not** discover it: they write only to the directory selected with `--install-dir <dir>` in `install.sh` (`VAELGET_INSTALL_DIR` works too) or `-InstallDir <dir>` in `install.ps1` (same environment variable), falling back to `XDG_BIN_HOME` and then the platform default (`~/.local/bin` on Unix, `%LOCALAPPDATA%\Programs\bin` on Windows). The scripts take no `--root` argument — `--root` is a `vget`/`vpm` CLI flag, not a bootstrap option — so to update binaries under a previous `--root` location, select that directory explicitly by path. Repeat the upgrade for each install directory you own and use; updating one directory leaves the others unchanged:

```sh
command -v vget; command -v vpm   # identify the directory you actually run
curl -fsSL https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.sh | bash -s -- --install-dir /path/to/bin
```

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.ps1))) -InstallDir C:\path\to\bin
```

The scripts download the release archive over HTTPS, verify it against `SHA256SUMS.txt` before extraction, and replace both `vget` and `vpm` in the selected directory (`--version` / `-Version` or `VAELGET_VERSION` pins a specific release tag instead of the latest). `SHA256SUMS.txt` is fetched from the same HTTPS release origin as the archive: it detects corruption and checksum mismatches, but it is **not a publisher signature** and does not authenticate a compromised release origin. Afterwards verify by explicit path — `<dir>/vget --version` and `<dir>/vpm --version` (`vget.exe` / `vpm.exe` on Windows) — and re-check `PATH` resolution, since a bare `vget` may still resolve to a different, shadowing copy.

Building from source is a separate path with its own install root, not a drop-in upgrade for a bootstrap or custom install: `cargo install vaelget` / `cargo install vaelget-pm` install into Cargo's root (`$CARGO_HOME/bin` by default, or the directory given to Cargo's own `--root` flag), do not replace binaries in the bootstrap-selected directory, and may skip a reinstall of the same version — use `cargo install --force` only when intentionally reinstalling an identical version into that Cargo root. Verify the explicit paths and `PATH` resolution afterwards, as above.

If an intervening build was interrupted mid-self-update, its install directory may still hold `.vaelget-self-update.json` (the transaction journal), `.vaelget-self-update.lock`, and journal-listed `.vget.*.old.*` / `.vpm.*.old.*` backups or `.new.` staging files. No current code reads that journal, and it must not be treated as automatic recovery instructions: the journal records file names, destinations, and a transaction-wide `committed` flag, not proof that any particular backup exists, is valid, or is the right version, and there may be multiple backups. Stop any still-running intervening-build updater process, then preserve the journal and every uncertain file as-is for manual inspection — do not automatically move a backup over a destination or delete journal-listed files. Any manual inspection that later considers moving or removing a file must first verify that the name is a plain file name inside the identified install directory, map it to its expected destination, confirm it exists as a regular file and not a symlink, and account for multiple backups. Recovery is to reinstall a verified known-good pair into the identified directory with the bootstrap selector above, then verify the explicit binary paths and `PATH` resolution; uncertain journal files stay preserved until that manual inspection is done.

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

`vget apply` and `vget validate` recognize `vaelenv.vts`, `.vaelenv.vts`, `vaelenv.ts`, `.vaelenv.ts`, `vaelenv.toml`, `.vaelenv.toml`, `vaelenv.yaml`, `.vaelenv.yaml`, `vaelenv.yml`, and `.vaelenv.yml`. For those files, `vget` defaults to the `packages` section only and (when `--scope` is omitted) project scope rooted at the profile directory. Omitting the profile auto-discovers the nearest `vaelenv.*` file from `--project` or the current directory:

```sh
vget apply vaelenv.yaml --diff      # packages section only, project scope
vget apply --diff                   # auto-discover vaelenv.* in the current tree
vget validate vaelenv.ts            # validates only the packages section
vget apply vaelenv.yaml --section packages --project .   # explicit overrides still work
```

`vaelenv.ts` files may `import { defineConfig } from "vael:env"` (the canonical shared multi-tool config shim, with `"vael:hearth"` as a temporary compatibility alias); `vget` evaluates a pure pass-through shim and reads only `packages`, ignoring sibling `env`, `tasks`, and `vault` sections. Explicit `--section` and `--scope` flags always override the defaults.

Activate project-scoped tools in the current shell or for one command:

```sh
eval "$(vget --project . env)"
vget --project . exec ripgrep --version
```

For automatic directory switching, install a hook and evaluate the emitted activation diff (it is idempotent and restores the exact host `PATH` and environment when leaving):

```sh
eval "$(vget shell hook bash)"       # also zsh, fish, powershell, nushell
vget shell activate bash             # emit enter/switch/leave diff for the current project
vget shell deactivate bash           # emit restoration diff
```

`vget shell hook <shell> --shims` also prepends the managed shims directory. The same diff-only engine is reusable from Rust as `vaelget-env::shell` (`compute_shell_activation_diff`, `render_shell_hook`).

Create a package, validate it, pack it, then install it in an isolated root:

```sh
vget init ./hello
vget validate ./hello
vget pack ./hello --output /tmp/hello.vpkg
vget --root /tmp/sandbox install /tmp/hello.vpkg
```

`vget --root` confines package changes to the selected sandbox. It does not install host OSPM packages or allow privileged script modules. Without `--source`, commands use configured sources in `config.toml` or the built-in official source; disable the built-in default with `--no-default-source` or `VAELGET_DISABLE_DEFAULT_FEED=1` (`--registry`, `--no-default-feed`, and `--feed-pubkey` remain aliases).

Metapackages with both native (`package`/`url`) and `ospm` targets resolve **native first** by default; override with `--provider` on `vget install`/`plan`/`sources resolve` or `VAELGET_PROVIDER` (`auto`, `vpkg`/`native`, `ospm`, or a provider such as `winget`, `brew`, `apt`). Installing an `ospm` target delegates to `vpm` and fails closed under `--root`, reports `vpm not found on PATH` when `vpm` is missing, and requires `--yes` or `--interactive` approval. `vpm` can also delegate `vget`/`vpkg` packages to `vget` (`vpm install vget:<pkg>`); both directions propagate `VAELGET_DELEGATION_CHAIN` and fail closed on loops or nesting depth above 4.

`vpm` picks a per-OS default driver when neither `-D/--driver` nor a `<driver>:` prefix is given: `winget` on Windows, `brew` on macOS, and the detected native manager (`apt`, `dnf`, `pacman`, `yum`, `brew`, or `flatpak`) on Linux. Override it with `VPM_DRIVER`, `[vpm].default_driver` in `config.toml`, or the explicit CLI flags (in that precedence order); macOS users who prefer MacPorts can set `VPM_DRIVER=macports`, `[vpm].default_driver = "macports"`, or `-D macports`. `winget` installs, upgrades, and searches pass `--source winget` by default rather than `msstore`; set `VPM_WINGET_STORE` or `[vpm].winget_store` in `config.toml` to choose another store, or `*`/`all` to omit the source filter.

Run `vpm doctor` (alias `vpm dr`) to diagnose host OS/architecture, `config.toml` and state DB health, the resolved default driver and its provenance (`cli`, `env:VPM_DRIVER`, `config`, `os-default`), executable availability with OS-specific remediation hints, the effective `winget` store, `vget` integration, and available/missing host providers. It never mutates state, supports `--json`, and prints the report even when returning a non-zero exit for critical issues.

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
