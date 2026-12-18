# `vaelget` (`vget`) — 0.0.0-alpha.0

The `vaelget` crate builds and installs the `vget` CLI: Vaelget's native `.vpkg` package manager, manifest installer, signed feed indexer/client, and desired-state applier. It is distinct from `vaelget-pm`, which builds `vpm`, the OS and language package-manager wrapper.

```sh
cargo install vaelget
# Installs the `vget` command.
vget --help
```

## Main operations

`vget` creates, validates, packs, inspects, installs, and removes `.vpkg` packages; applies manifests and machine profiles; and manages signed flat feeds and registry clients. Package IDs are scoped `<scope>/<name>`; short aliases resolve only through an active feed's approved alias index, and `package.tags` power tag-filtered search. `--root <dir>` confines supported package filesystem changes to an isolated root.

Sources default to feeds configured in `config.toml` (`vget sources list/add/set-default/remove`, `vget sources ls`; `vget registry ...` remains a compatibility alias) or the built-in official source (`--no-default-source` or `VAELGET_DISABLE_DEFAULT_FEED=1` disables it; `--source` selects a source path/name/URL and `--source-pubkey` trusts feed keys, with `--registry`/`--no-default-feed`/`--feed-pubkey` aliases). `vget sources index --aliases <file>` applies a curated alias map before signing; `sources aliases`, `tags`, `search --tag`, `approve-alias`, and `revoke-alias` manage and inspect the alias and tag indexes. Output filenames use `PackageId::file_slug()` (`p<scope-len>-<scope>-<name>-<ver>`), and `vget init`/`install-bin` default to `local/<sanitized>` IDs.

Package management shortcuts:

- `vget list` / `vget ls` lists installed packages; `-z`/`--compact` prints plain `id|version|scope|pinned` lines (nothing when empty), and `--json` includes `"pinned"`.
- `vget exec <bin>` has the alias `vget x <bin>`.
- `vget self info|check|update` (alias `self upgrade`) manages this installation: `info` prints the version, executable path, release target slug, and resolved install directory; `check` compares the running version to the latest release; `update` atomically replaces both `vget` and `vpm` from the verified release archive. `self update` prompts on a TTY unless `-y` is passed (non-TTY without `-y` fails closed), supports `--dry-run`, `--force`, and `--version <tag>`, honours the global `--json`/`--root` flags (`--root` installs into `<root>/user/bin` only), and accepts `file://` release URLs only with the global `--allow-file-urls`. Hidden overrides `--release-base`, `--latest-url`, and `--install-dir` mirror the `VAELGET_RELEASE_BASE`, `VAELGET_LATEST_URL`, `VAELGET_INSTALL_DIR`, and `VAELGET_LIBC` environment variables.
- `vget pin <id...>` / `vget unpin <id...>` manage update pins; `vget install --pin` pins a singleton install immediately. Pinned packages are skipped by `upgrade --all`, rejected by explicit `upgrade <pkg>` and transitive dependency upgrades unless `--ignore-pin` is passed, marked `[pinned]` by `outdated`, and protected from `autoremove`.

```sh
vget init ./hello
vget validate ./hello
vget pack ./hello --output /tmp/hello.vpkg
vget --root /tmp/sandbox install /tmp/hello.vpkg
```

`vget apply` and `vget validate` auto-handle `vaelenv.vts`, `.vaelenv.vts`, `vaelenv.ts`, `.vaelenv.ts`, `vaelenv.toml`, `.vaelenv.toml`, `vaelenv.yaml`, `.vaelenv.yaml`, `vaelenv.yml`, and `.vaelenv.yml`: they default to the `packages` section, `vget apply` defaults to project scope rooted at the profile directory when `--scope` is omitted, and omitting the profile auto-discovers the nearest `vaelenv.*` file. Script profiles may import declarative helpers from `vael:env` (with `vael:hearth` as a temporary compatibility alias); they are pure pass-throughs so only `packages` is extracted.

For directory-switching shell integration, `vget shell hook <shell>` prints hooks for bash, zsh, fish, powershell, and nushell (`--shims` prepends the managed shims directory). `vget shell activate <shell>` (with `--hook` for hook invocations), `vget shell deactivate <shell>`, and the legacy `vget env` emit validated activation/restoration scripts. Completions are available via `vget shell completion <shell>` / `vget shell completions <shell>` (hidden from help) and the legacy `vget completion <shell>`.

Metapackage OSPM targets (`kind = "meta"` with `[targets.ospm]`) delegate to `vpm` (`--scope`, `install|upgrade|uninstall`, `<provider>:<package>[@version]`). Resolution defaults to `NativeFirst` (prefer `package`/`url`, fall back to `ospm`); override with `--provider` on `install`/`plan`/`sources resolve` or `VAELGET_PROVIDER` (`auto`, `vpkg`/`native`, `ospm`, or a provider such as `winget`, `brew`, `apt`). Delegation refuses `--root`, refuses cross-OS targets without `--dry-run`, requires `--yes`/`--interactive` approval, and reports `vpm not found on PATH` when `vpm` is missing (`VAELGET_VPM_BIN`, sibling `vpm`, then `PATH`). Delegation hops propagate through `VAELGET_DELEGATION_CHAIN` and fail closed on cycles or nesting depth above 4.

The crate is a binary package, not a library API. It enables `vaelget-registry`'s `network` feature for HTTPS registry access.

## Workspace

For build-from-source use, build this package from the workspace:

```sh
cargo build --release -p vaelget
```

See the [root README](../../README.md) for project setup and [CLI documentation](../../docs/README.md) for commands and formats.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
