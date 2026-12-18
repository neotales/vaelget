#!/usr/bin/env bash
set -euo pipefail

cargo_args=()
if [[ "${CARGO_NET_OFFLINE:-false}" == "true" ]]; then
  cargo_args+=(--offline)
fi

run_gate() {
  printf '\n==> %s\n' "$*"
  if [[ "${#cargo_args[@]}" -gt 0 ]]; then
    cargo "${cargo_args[@]}" "$@"
  else
    cargo "$@"
  fi
}

run_gate fmt --all -- --check
run_gate clippy --workspace --all-targets -- -D warnings
run_gate clippy -p vaelget-installer --no-default-features --features vpkg --all-targets -- -D warnings
run_gate clippy -p vaelget-installer --no-default-features --features network,archive-gzip,archive-zip --all-targets -- -D warnings
run_gate clippy -p vaelget-env --all-targets -- -D warnings
run_gate clippy -p vaelget-registry --no-default-features --all-targets -- -D warnings
run_gate clippy -p vaelget-registry --features network --all-targets -- -D warnings
run_gate clippy -p vaelget-core --no-default-features --all-targets -- -D warnings
run_gate clippy -p vaelget-config --no-default-features --all-targets -- -D warnings
run_gate test -p vaelget-env
run_gate test -p vaelget-registry --no-default-features
run_gate test -p vaelget-registry --features network
run_gate test -p vaelget-core --no-default-features
run_gate test -p vaelget-config --no-default-features
run_gate test -p vaelget-installer --no-default-features --features vpkg
run_gate test --workspace
