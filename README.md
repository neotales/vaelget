# Vaelget

Cross-platform universal package manager, `.vpkg` package format, registry, and application installer.

> **Status:** Active early prototyping is on the [`prototypes`](../../tree/prototypes) branch while the [`vendor/rs-ospm`](https://github.com/neotales/rs-ospm) integration, `.vpkg` format, cross-platform manifests, and constrained `vaeljs-lite` installer runtime stabilize.

## Overview

Vaelget splits its surface into two focused CLIs:

- **`vget`** — Native `.vpkg` package manager, cross-platform manifest & metapackage installer, registry client, and constrained QuickJS (`vaeljs-lite-core`) installer scripting runtime.
- **`vpm`** — Universal OS package manager CLI powered by `rs-ospm` (`apt`, `pacman`, `winget`, `chocolatey`, `dnf`, `yum`, `scoop`, `brew`, `cargo`, `go`, `pnpm`, `github`, `gitlab`, `aqua`).

## License

Licensed under the [MIT License](LICENSE.md).
