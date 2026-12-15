# Vaelget

Vaelget installs native `.vpkg` applications and applies desired package state across Linux, macOS, and Windows. Use `vget` for Vaelget packages, manifests, registries, and machine profiles. Use `vpm` to manage packages through operating-system and language package managers.

## Quick start

Apply packages from a concise YAML profile:

```yaml
packages:
  - ripgrep
  - jq@latest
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

`vget --root` confines package changes to the selected sandbox. It does not install host OSPM packages or allow privileged script modules.

## Where files live

| Scope | Linux | macOS | Windows |
| --- | --- | --- | --- |
| `project` | Shared store under `$VAEL_DATA_HOME`, `$XDG_DATA_HOME/vael`, or `~/.local/share/vael` | Shared store under `$VAEL_DATA_HOME`, `$XDG_DATA_HOME/vael`, or `~/.local/share/vael` | Shared store under `%USERPROFILE%\.local\share\vael`, falling back to `%LOCALAPPDATA%\vael` |
| `user` | Shared store, with binaries and active version shims in `~/.local/bin` | Shared store, with binaries and active version shims in `~/.local/bin` | Shared store, with binaries and active version shims in `%LOCALAPPDATA%\Vaelget\bin` |
| `machine` | Installer-managed system locations | Installer-managed system locations | Installer-managed system locations |

Versioned packages live in `installs/vpkg/<id>/<version>/`. Project state lives in `projects/<key>/state.sqlite`. Project scope does not write binaries into the project or user bin directory. Use `vget --project <dir> env` or `vget --project <dir> exec <command>` to activate installed project tools. [Vaelhearth](https://github.com/neotales/vaelhearth) can also activate them.

## Workspace crates

| Crate | Purpose |
| --- | --- |
| [`vaelget-core`](crates/vaelget-core) | Package identities, target matching, checksums, and safe paths |
| [`vaelget-config`](crates/vaelget-config) | Bundle and environment config validation |
| [`vaelget-state`](crates/vaelget-state) | SQLite state for installs, registries, and desired-state runs |
| [`vaelget-manifest`](crates/vaelget-manifest) | Package manifests, machine profiles, and install actions |
| [`vaelget-script`](crates/vaelget-script) | Sandboxed config and lifecycle script runner |
| [`vaelget-installer`](crates/vaelget-installer) | Package installation, rollback, and desired-state execution |
| [`vaelget-env`](crates/vaelget-env) | Managed environment resolution and diff-only activation for embedders |
| [`vaelget-vpkg`](crates/vaelget-vpkg) | Deterministic package archive tools |
| [`vaelget-registry`](crates/vaelget-registry) | Package registry and signed flat-feed support (optional `network` feature) |
| [`vaelget-ospm`](crates/vaelget-ospm) | Operating-system and language package manager providers |
| [`vget`](crates/vget) | Native package and desired-state CLI |
| [`vpm`](crates/vpm) | Universal OS package manager CLI |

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
