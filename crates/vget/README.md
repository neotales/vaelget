# `vaelget` (`vget`) — 0.0.0-alpha.0

The `vaelget` crate builds and installs the `vget` CLI: Vaelget's native `.vpkg` package manager, manifest installer, signed feed indexer/client, and desired-state applier. It is distinct from `vaelget-pm`, which builds `vpm`, the OS and language package-manager wrapper.

```sh
cargo install vaelget
# Installs the `vget` command.
vget --help
```

## Main operations

`vget` creates, validates, packs, inspects, installs, and removes `.vpkg` packages; applies manifests and machine profiles; and manages signed flat feeds and registry clients. `--root <dir>` confines supported package filesystem changes to an isolated root.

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

MIT. Source: [neotales/vaelget](https://github.com/neotales/vaelget).
