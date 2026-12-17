# Vaelget documentation

Choose a guide by the task you need to finish.

## Choose a guide

| If you need to... | Open |
| --- | --- |
| Understand the crate layout, scopes, or shared storage | [Architecture](architecture.md) |
| Write or inspect a `.vpkg` manifest | [Manifest reference](manifest.md) |
| Define machine packages or resume after a reboot | [Desired-state guide](desired-state.md) |
| Write package configs or lifecycle scripts | [Script and config guide](scripting.md) |
| Inspect package archive contents and signatures | [Package format](vpkg-format.md) |
| Create or verify package sources (registries) | [Sources and registry guide](registry.md) |
| Find an OS or language package provider | [OSPM provider reference](ospm-providers.md) |
| Review security boundaries | [Architecture and security review](architecture-review.md) |
| Run a working example | [Examples index](../examples/README.md) |

## Reference

| Document | Contents |
| --- | --- |
| [architecture.md](architecture.md) | Crates, storage paths, install scopes, and project environment activation |
| [architecture-review.md](architecture-review.md) | Script limits, capability checks, filesystem safety, and provider controls |
| [manifest.md](manifest.md) | Standalone package manifests, package kinds, demands, and root validation |
| [desired-state.md](desired-state.md) | Concise package syntax, embedded sections, provider scopes, and reboot resume |
| [scripting.md](scripting.md) | Supported script files, config exports, Rust embedding, and lifecycle SDK |
| [vpkg-format.md](vpkg-format.md) | Archive layout, integrity checks, and package signatures |
| [registry.md](registry.md) | Source/registry layouts, `vget sources` (alias `registry`), indexing, feed signatures, verification, pins, and compact listings |
| [ospm-providers.md](ospm-providers.md) | Provider crate map, provider matrix, installer support, and E2E tests |
