#!/usr/bin/env bash
set -euo pipefail

# Quality gates. The default (no arguments) run is exactly what GitHub
# CI executes (`.github/workflows/ci.yml`, `release.yml`).
#
# Test gates use `cargo nextest run` when cargo-nextest is on PATH
# (locally via `mise install` in the repo root; in the CI quality job via
# the pinned installer in `.github/actions/setup-rust`, with
# `NEXTEST_PROFILE=ci`) and fall back to `cargo test` otherwise.
# Doctests are not run by nextest, so they always
# run explicitly via `cargo test --doc` below.
#
# Opt-in extras (never part of the default/CI run):
#   --deps            cargo machete (unused-dependency scan)
#   --feature-matrix  cargo hack --each-feature check per feature crate

usage() {
  cat <<'EOF'
Usage: ./eng/ci.sh [--deps] [--feature-matrix]

Runs the standard quality gates (fmt, clippy, tests, doctests).
Test gates use cargo-nextest when installed, else cargo test.

Options:
  --deps            Also run `cargo machete` when installed.
  --feature-matrix  Also run `cargo hack --each-feature --no-dev-deps
                    check` for vaelget-installer, vaelget-registry,
                    vaelget-core, and vaelget-config.
  -h, --help        Show this help.

Env:
  CARGO_NET_OFFLINE=true  Pass --offline to every Cargo invocation.
EOF
}

run_deps=false
run_feature_matrix=false
for arg in "$@"; do
  case "$arg" in
    --deps) run_deps=true ;;
    --feature-matrix) run_feature_matrix=true ;;
    -h|--help) usage; exit 0 ;;
    *)
      printf 'ci.sh: unknown argument: %s\n' "$arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

cargo_prefix=(cargo)
if [[ "${CARGO_NET_OFFLINE:-false}" == "true" ]]; then
  cargo_prefix+=(--offline)
fi

run_gate() {
  printf '\n==> %s\n' "${cargo_prefix[*]} $*"
  "${cargo_prefix[@]}" "$@"
}

have_nextest=false
if command -v cargo-nextest >/dev/null 2>&1; then
  have_nextest=true
fi

# Test gates: nextest when available, cargo test otherwise. Same
# package/feature arguments either way.
run_test_gate() {
  if [[ "$have_nextest" == true ]]; then
    printf '\n==> %s nextest run %s\n' "${cargo_prefix[*]}" "$*"
    "${cargo_prefix[@]}" nextest run "$@"
  else
    printf '\n==> %s test %s\n' "${cargo_prefix[*]}" "$*"
    "${cargo_prefix[@]}" test "$@"
  fi
}

if [[ "$have_nextest" == true ]]; then
  printf '\n==> test runner: cargo nextest (doctests via cargo test --doc)\n'
else
  printf '\n==> test runner: cargo test (cargo-nextest not installed)\n'
fi

run_gate fmt --all -- --check
run_gate clippy --workspace --all-targets -- -D warnings
run_gate clippy -p vaelget-installer --no-default-features --features vpkg --all-targets -- -D warnings
run_gate clippy -p vaelget-installer --no-default-features --features network,archive-gzip,archive-zip --all-targets -- -D warnings
run_gate clippy -p vaelget-env --all-targets -- -D warnings
run_gate clippy -p vaelget-registry --no-default-features --all-targets -- -D warnings
run_gate clippy -p vaelget-registry --features network --all-targets -- -D warnings
run_gate clippy -p vaelget-core --no-default-features --all-targets -- -D warnings
run_gate clippy -p vaelget-config --no-default-features --all-targets -- -D warnings
run_test_gate -p vaelget-env
run_test_gate -p vaelget-registry --no-default-features
run_test_gate -p vaelget-registry --features network
run_test_gate -p vaelget-core --no-default-features
run_test_gate -p vaelget-config --no-default-features
run_test_gate -p vaelget-installer --no-default-features --features vpkg
run_test_gate --workspace

# Doctests (nextest does not run them). Crates with doctests:
# vaelget-env and vaelget-installer. The workspace --doc gate covers
# the default-feature doctest build, mirroring the old single
# `cargo test --workspace` gate.
run_gate test -p vaelget-env --doc
run_gate test -p vaelget-installer --no-default-features --features vpkg --doc
run_gate test --workspace --doc

if [[ "$run_deps" == true ]]; then
  if command -v cargo-machete >/dev/null 2>&1; then
    run_gate machete
  else
    printf '\n==> cargo-machete not installed; skipping --deps (run `mise install` in the repo root)\n'
  fi
fi

if [[ "$run_feature_matrix" == true ]]; then
  if command -v cargo-hack >/dev/null 2>&1; then
    for crate in vaelget-installer vaelget-registry vaelget-core vaelget-config; do
      run_gate hack --each-feature --no-dev-deps -p "$crate" check
    done
  else
    printf '\n==> cargo-hack not installed; skipping --feature-matrix (run `mise install` in the repo root)\n'
  fi
fi
