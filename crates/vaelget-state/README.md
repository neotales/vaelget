# `vaelget-state` — 0.0.0-alpha.0

SQLite-backed state journal for package sources, pins, plans, installed artifacts, and resumable desired-state runs. SQLite is bundled, so consumers do not need a system SQLite installation.

```toml
[dependencies]
vaelget-state = "0.0.0-alpha.0"
```

## Opening a store

`StateStore::open` opens or creates a writable database and applies supported schema migrations. `StateStore::open_read_only` opens an existing database without write access; it does not create or migrate one.

```rust
use vaelget_core::CoreError;
use vaelget_state::StateStore;

fn open_store() -> Result<StateStore, CoreError> {
    StateStore::open("state.sqlite")
}
```

Add `vaelget-core` as a direct dependency when naming its error type in application code. The crate journals state; it does not itself perform package installation.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
