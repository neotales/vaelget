# `vaelget` (`vget`) — 0.0.0-alpha.0

The `vaelget` crate builds and installs the `vget` CLI: Vaelget's native `.vpkg` package manager, manifest installer, signed feed indexer/client, and desired-state applier. It is distinct from `vaelget-pm`, which builds `vpm`, the OS and language package-manager wrapper.

```sh
cargo install vaelget
# Installs the `vget` command.
vget --help
```

## Main operations

`vget` creates, validates, packs, inspects, installs, and removes `.vpkg` packages; applies manifests and machine profiles; and manages signed flat feeds and registry clients. Package IDs are scoped `<scope>/<name>`; short aliases resolve only through an active feed's approved alias index, and `package.tags` power tag-filtered search. `--root <dir>` confines supported package filesystem changes to an isolated root.

Registries default to feeds configured in `config.toml` (`vget registry list/add/set-default/remove`) or the built-in official feed (`--no-default-feed` or `VAELGET_DISABLE_DEFAULT_FEED=1` disables it). `vget registry index --aliases <file>` applies a curated alias map before signing; `registry aliases`, `tags`, `search --tag`, `approve-alias`, and `revoke-alias` manage and inspect the alias and tag indexes. Output filenames use `PackageId::file_slug()` (`p<scope-len>-<scope>-<name>-<ver>`), and `vget init`/`install-bin` default to `local/<sanitized>` IDs.

```sh
vget init ./hello
vget validate ./hello
vget pack ./hello --output /tmp/hello.vpkg
vget --root /tmp/sandbox install /tmp/hello.vpkg
```

The crate is a binary package, not a library API. It enables `vaelget-registry`'s `network` feature for HTTPS registry access.

## Workspace

For build-from-source use, build this package from the workspace:

```sh
cargo build --release -p vaelget
```

See the [root README](../../README.md) for project setup and [CLI documentation](../../docs/README.md) for commands and formats.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
