#!/usr/bin/env bash
set -euo pipefail

# Reclaim disk from build artifacts.
#
# When `mbx` is available (locally via `mise install` in the repo
# root), delegates to `mbx gc`, which prunes stale worktree targets
# and over-budget cache entries. Otherwise falls back to
# `cargo clean` for THIS repo's `target/` only, after a confirmation
# (skippable with `-y`).
#
# Safety: this script never deletes anything outside the repo root's
# `target/` directory itself. If CARGO_TARGET_DIR points somewhere
# else, the cargo-clean path refuses to run rather than cleaning a
# directory outside the repo.

usage() {
  cat <<'EOF'
Usage: ./eng/gc.sh [--dry-run] [-y|--yes]

  --dry-run   Report what would be removed; delete nothing.
  -y, --yes   Skip the confirmation prompt (cargo clean path only).
  -h, --help  Show this help.
EOF
}

dry_run=false
assume_yes=false
for arg in "$@"; do
  case "$arg" in
    --dry-run) dry_run=true ;;
    -y|--yes) assume_yes=true ;;
    -h|--help) usage; exit 0 ;;
    *)
      printf 'gc.sh: unknown argument: %s\n' "$arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
target_dir="$repo_root/target"

if command -v mbx >/dev/null 2>&1; then
  if [[ "$dry_run" == true ]]; then
    printf '==> mbx gc --dry-run (repo: %s)\n' "$repo_root"
    mbx gc --dry-run
  else
    printf '==> mbx gc (repo: %s)\n' "$repo_root"
    mbx gc
  fi
  exit 0
fi

# Fallback: cargo clean of this repo's target/ only.
if [[ -n "${CARGO_TARGET_DIR:-}" && "${CARGO_TARGET_DIR}" != "$target_dir" ]]; then
  printf 'gc.sh: CARGO_TARGET_DIR=%s is outside this repo (%s); refusing to clean it.\n' \
    "$CARGO_TARGET_DIR" "$target_dir" >&2
  printf 'gc.sh: unset CARGO_TARGET_DIR (or clean that directory manually).\n' >&2
  exit 1
fi

if [[ -d "$target_dir" ]]; then
  # -L: when mbx is active, target/ is a symlink into the mbx managed
  # store; without -L, du would report the symlink itself (~4K).
  printf 'target/ size: %s\n' "$(du -shL "$target_dir" | cut -f1)"
else
  printf 'target/ size: (no target directory)\n'
fi

if [[ "$dry_run" == true ]]; then
  printf '==> dry run: would run `cargo clean` in %s\n' "$repo_root"
  exit 0
fi

if [[ "$assume_yes" != true ]]; then
  printf 'Delete %s and rebuild from scratch? [y/N] ' "$target_dir"
  read -r reply
  case "$reply" in
    y|Y|yes|YES) ;;
    *)
      printf 'Aborted; nothing deleted.\n'
      exit 0
      ;;
  esac
fi

printf '==> cargo clean (repo: %s)\n' "$repo_root"
(cd "$repo_root" && cargo clean)
printf 'Done.\n'
