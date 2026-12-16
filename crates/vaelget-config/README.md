# `vaelget-config` — 0.0.0-alpha.0

Configuration validation and platform-root resolution shared by Vaelget binaries and embedders. It parses supported config formats and resolves paths without performing installation effects.

```toml
[dependencies]
vaelget-config = "0.0.0-alpha.0"
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `signing` | Yes | Forwards signing support to `vaelget-core`. |

When `signing` is disabled (`default-features = false`), `TrustPolicy::keys_for_package` and `TrustPolicy::keys_for_feed` are omitted, and any config with non-empty `trusted_keys` or `trusted_feed_keys` fails closed with `CoreError::Unsupported` (`code() == "UNSUPPORTED"`) — see `VaelgetConfig::validate` and `parse_vaelget_config`.

For parsing and root resolution without `ring`, disable default features:

```toml
vaelget-config = { version = "0.0.0-alpha.0", default-features = false }
```

## API

The crate exposes `parse_vaelget_config`, `load_vaelget_config`, `PlatformRoots`, and related validation and root-resolution types. It also defines feed configuration (`FeedConfig`, `ResolvedFeed`, `VaelgetConfig::resolve_feed`, `default_feed`, `disable_default_feed`, and the built-in `OFFICIAL_DEFAULT_FEED_NAME`/`OFFICIAL_DEFAULT_FEED_URL`/`OFFICIAL_DEFAULT_FEED_PUBKEY`) with fail-closed feed-name and `https://`/`file://` location validation. `vaelget-env` itself uses this crate with default features disabled.

## License

MIT. Source: [vaelworks/vaelget](https://github.com/vaelworks/vaelget).
