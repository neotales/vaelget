# Repository Guide

- **Branches:** `dev` intentionally contains only `README.md` and `LICENSE.md`. Active development lands on `prototypes`; never work on or modify `dev`.
- **Submodule:** `vendor/rs-ospm` is required. In a new worktree initialize it with `git submodule update --init --reference /home/dev/work/vaelget/vendor/rs-ospm`.
- **Quality gates:** before merging, run `./eng/ci.sh`. It executes, cheap-first:
  1. `cargo fmt --all -- --check`
  2. `cargo clippy --workspace --all-targets -- -D warnings`
  3. `cargo clippy -p vaelget-installer --no-default-features --features vpkg --all-targets -- -D warnings`
  4. `cargo test -p vaelget-installer --no-default-features --features vpkg`
  5. `cargo test --workspace`
- **Security invariants:** Rust code forbids unsafe code (`#![forbid(unsafe_code)]`). Signature and trust verification fail closed. Filesystem operations must preserve symlink safety and verify the exact bytes used (no TOCTOU gap). Project-tool installs and multi-version packages use the shared `~/.local/share/vael/` store; user-facing binaries and shims go in `~/.local/bin`. `--root` provides an isolated sandbox and must not modify the host.
- Keep docs and examples consistent with `crates/vget/src/main.rs`, `crates/vget/src/dsc.rs`, and `examples/`.
