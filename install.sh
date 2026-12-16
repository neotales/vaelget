#!/usr/bin/env bash
# Install vget and vpm from GitHub Releases.
#
# Supports Linux (amd64, amd32, arm32, arm64; glibc and musl), macOS (amd64,
# arm64), and Windows Git Bash / MSYS2 / Cygwin (amd64, arm64).
# Bash 3.2+ compatible (macOS /bin/bash). Verifies SHA256SUMS.txt before
# extract, rejects symlinks / hardlinks / path traversal, and never edits
# shell profiles.
#
#   curl -fsSL https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.sh | bash
#   VAELGET_VERSION=v0.1.0 bash install.sh

set -euo pipefail
set -f
export LC_ALL=C
umask 022

DEFAULT_RELEASE_BASE="https://github.com/vaelworks/vaelget/releases/download"
DEFAULT_LATEST_URL="https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/latest.txt"

MAX_TAG_LEN=80
MAX_LATEST_BYTES=128
MAX_SUMS_BYTES=1048576
MAX_ARCHIVE_BYTES=104857600
MAX_ARCHIVE_ENTRIES=256

VERSION="${VAELGET_VERSION:-}"
INSTALL_DIR="${VAELGET_INSTALL_DIR:-}"
LIBC="${VAELGET_LIBC:-}"
RELEASE_BASE="${VAELGET_RELEASE_BASE:-${DEFAULT_RELEASE_BASE}}"
LATEST_URL="${VAELGET_LATEST_URL:-${DEFAULT_LATEST_URL}}"
ARCH_OVERRIDE="${ARCH:-${VAELGET_ARCH:-}}"
NO_MODIFY_PATH=0
SHOW_HELP=0
DO_CHECK=0
DO_SELF_TEST=0

if [[ "${VAELGET_NO_MODIFY_PATH:-0}" = "1" || "${VAELGET_NO_MODIFY_PATH:-}" = "true" ]]; then
  NO_MODIFY_PATH=1
fi

TMP_DIR=""
CLEANED=0

die() {
  printf 'vaelget: error: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'vaelget: %s\n' "$*" >&2
}

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Install vget and vpm from GitHub Releases into your bin directory.
Runs on Linux, macOS, and Windows Git Bash / MSYS2 / Cygwin (bash 3.2+).
Verifies SHA256SUMS.txt before extracting. Never modifies shell profiles.

Options:
  -v, --version <tag>       Release tag (e.g. v0.1.0 or 0.1.0).
                            Default: latest.txt
  -d, --install-dir <dir>   Direct bin directory (default: XDG_BIN_HOME,
                            ~/.local/bin on Unix, %LOCALAPPDATA%\Programs\bin
                            on Windows)
  --libc <glibc|musl>       Linux libc flavor (default: auto-detect)
  --release-base <url>      Override release download base URL
  --latest-url <url>        Override latest.txt URL
  --check                   Print "<slug> <asset>" and exit. No download.
  --self-test               Run offline checksum and archive safety tests.
  --no-modify-path          Do not print a PATH export hint
  -h, --help                Show this help and exit

Environment overrides:
  VAELGET_VERSION           Same as --version. Beats latest.txt.
  VAELGET_INSTALL_DIR       Same as --install-dir (direct bin directory)
  XDG_BIN_HOME              Fallback bin directory when VAELGET_INSTALL_DIR
                            is unset
  ARCH                      CPU selection. Beats VAELGET_ARCH.
  VAELGET_ARCH              CPU selection when ARCH is unset
  VAELGET_LIBC              Same as --libc (glibc or musl)
  VAELGET_RELEASE_BASE      Same as --release-base
  VAELGET_LATEST_URL        Same as --latest-url
  VAELGET_NO_MODIFY_PATH=1  Same as --no-modify-path

Examples:
  curl -fsSL https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.sh | bash
  curl -fsSL https://raw.githubusercontent.com/vaelworks/vaelget/prototypes/install.sh | bash -s -- --version v0.1.0
  VAELGET_VERSION=0.1.0 bash install.sh --check
EOF
}

cleanup() {
  if [[ "${CLEANED}" -eq 1 ]]; then
    return 0
  fi
  CLEANED=1
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf -- "${TMP_DIR}"
    TMP_DIR=""
  fi
}

on_signal() {
  cleanup
  exit 130
}

trap cleanup EXIT
trap on_signal INT TERM HUP

make_tmp_dir() {
  local prefix="$1"
  local base candidate
  for base in "${TMPDIR:-}" "/tmp" "${XDG_CACHE_HOME:-}" "${HOME:-}/.cache" "${HOME:-}"; do
    if [[ -z "${base}" ]]; then
      continue
    fi
    mkdir -p -- "${base}" 2>/dev/null || continue
    candidate=$(mktemp -d "${base%/}/${prefix}.XXXXXX" 2>/dev/null) || continue
    if ( head -c 65536 /dev/zero > "${candidate}/.probe" ) 2>/dev/null; then
      rm -f -- "${candidate}/.probe"
      printf '%s' "${candidate}"
      return 0
    fi
    rm -rf -- "${candidate}"
  done
  die "failed to create a temporary directory"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -v|--version)
        [[ $# -ge 2 ]] || die "$1 requires a value"
        VERSION="$2"
        shift 2
        ;;
      --version=*)
        VERSION="${1#*=}"
        shift
        ;;
      -d|--install-dir)
        [[ $# -ge 2 ]] || die "$1 requires a value"
        INSTALL_DIR="$2"
        shift 2
        ;;
      --install-dir=*)
        INSTALL_DIR="${1#*=}"
        shift
        ;;
      --libc)
        [[ $# -ge 2 ]] || die "$1 requires a value"
        LIBC="$2"
        shift 2
        ;;
      --libc=*)
        LIBC="${1#*=}"
        shift
        ;;
      --release-base)
        [[ $# -ge 2 ]] || die "$1 requires a value"
        RELEASE_BASE="$2"
        shift 2
        ;;
      --release-base=*)
        RELEASE_BASE="${1#*=}"
        shift
        ;;
      --latest-url)
        [[ $# -ge 2 ]] || die "$1 requires a value"
        LATEST_URL="$2"
        shift 2
        ;;
      --latest-url=*)
        LATEST_URL="${1#*=}"
        shift
        ;;
      --check)
        DO_CHECK=1
        shift
        ;;
      --self-test)
        DO_SELF_TEST=1
        shift
        ;;
      --no-modify-path)
        NO_MODIFY_PATH=1
        shift
        ;;
      -h|--help)
        SHOW_HELP=1
        shift
        ;;
      --)
        shift
        if [[ $# -gt 0 ]]; then
          die "unexpected positional argument: $1"
        fi
        ;;
      *)
        die "unknown option: $1 (try --help)"
        ;;
    esac
  done
}

validate_url() {
  local url="$1"
  case "${url}" in
    https://*)
      return 0
      ;;
    *)
      die "refusing non-HTTPS URL: ${url}"
      ;;
  esac
}

download_file() {
  local url="$1"
  local dest="$2"
  local max_bytes="$3"

  validate_url "${url}"

  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-filesize "${max_bytes}" --output "${dest}" "${url}" \
      || die "failed to download ${url}"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only --secure-protocol=TLSv1_2 -O "${dest}" "${url}" \
      || die "failed to download ${url}"
  else
    die "either curl or wget is required"
  fi

  local actual_size
  actual_size=$(wc -c < "${dest}" | tr -d '[:space:]')
  if [[ -z "${actual_size}" || "${actual_size}" -gt "${max_bytes}" ]]; then
    die "downloaded file from ${url} exceeds size cap (${max_bytes} bytes)"
  fi
}

validate_tag() {
  local raw="$1"
  raw=$(printf '%s' "${raw}" | tr -d '\r\n' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
  if [[ -z "${raw}" ]]; then
    die "release version is empty"
  fi
  if [[ "${#raw}" -gt "${MAX_TAG_LEN}" ]]; then
    die "release version is too long"
  fi
  if [[ "${raw}" != v* ]]; then
    raw="v${raw}"
  fi
  if ! printf '%s' "${raw}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    die "invalid release version: ${raw}"
  fi
  printf '%s' "${raw}"
}

normalize_arch() {
  local raw="$1"
  local lower
  lower=$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')
  case "${lower}" in
    amd64|x86_64|x64)
      printf '%s' "amd64"
      ;;
    amd32|i686|i386|x86)
      printf '%s' "amd32"
      ;;
    arm64|aarch64)
      printf '%s' "arm64"
      ;;
    arm32|armv7l|armv7|armhf|armv7*)
      printf '%s' "arm32"
      ;;
    *)
      die "unsupported architecture: ${raw}"
      ;;
  esac
}

detect_libc() {
  if [[ -n "${LIBC}" ]]; then
    case "${LIBC}" in
      glibc|musl)
        printf '%s' "${LIBC}"
        return 0
        ;;
      *)
        die "unsupported VAELGET_LIBC '${LIBC}' (expected glibc or musl)"
        ;;
    esac
  fi

  if command -v ldd >/dev/null 2>&1; then
    if ldd --version 2>&1 | grep -qi 'musl'; then
      printf 'musl'
      return 0
    fi
  fi
  if [[ -f /etc/alpine-release ]]; then
    printf 'musl'
    return 0
  fi
  printf 'glibc'
}

assert_supported_slug() {
  local slug="$1"
  case "${slug}" in
    linux-amd64-glibc|linux-amd64-musl|linux-amd32-glibc|linux-arm32-glibc|linux-arm64-glibc|linux-arm64-musl|macos-amd64|macos-arm64|windows-amd64|windows-arm64)
      return 0
      ;;
    windows-amd32)
      die "unsupported target: ${slug} (windows-amd32 is not shipped)"
      ;;
    linux-amd32-musl)
      die "unsupported target: ${slug} (linux-amd32-musl is not shipped; use linux-amd32-glibc)"
      ;;
    linux-arm32-musl)
      die "unsupported target: ${slug} (linux-arm32-musl is not shipped; use linux-arm32-glibc)"
      ;;
    *)
      die "unsupported target: ${slug}"
      ;;
  esac
}

# Prints: slug|os|arch|libc_suffix|ext|bin_suffix
detect_platform() {
  local uname_s uname_m os arch libc_suffix ext bin_suffix slug_override_os slug_override_libc
  uname_s=$(uname -s)
  uname_m=$(uname -m)
  slug_override_os=""
  slug_override_libc=""

  case "${uname_s}" in
    Linux)
      os="linux"
      ext="tar.gz"
      bin_suffix=""
      ;;
    Darwin)
      os="macos"
      ext="tar.gz"
      bin_suffix=""
      ;;
    MINGW*|MSYS*|CYGWIN*)
      os="windows"
      ext="zip"
      bin_suffix=".exe"
      ;;
    *)
      die "unsupported operating system: ${uname_s}"
      ;;
  esac

  if [[ -n "${ARCH_OVERRIDE}" ]]; then
    case "${ARCH_OVERRIDE}" in
      *-*|*_*)
        # Full slug form, for example linux-amd64-musl or macos-arm64.
        # Hyphen form wins over host detection for os, arch, and libc.
        case "${ARCH_OVERRIDE}" in
          *-*)
            local slug_os slug_arch slug_libc rest
            slug_os="${ARCH_OVERRIDE%%-*}"
            rest="${ARCH_OVERRIDE#*-}"
            slug_arch="${rest%%-*}"
            slug_libc=""
            case "${rest}" in
              *-*) slug_libc="${rest#*-}" ;;
            esac
            case "${slug_os}" in
              linux|macos|windows)
                slug_override_os="${slug_os}"
                ;;
              *)
                die "unsupported architecture: ${ARCH_OVERRIDE}"
                ;;
            esac
            arch=$(normalize_arch "${slug_arch}")
            if [[ -n "${slug_libc}" ]]; then
              case "${slug_libc}" in
                glibc|musl)
                  slug_override_libc="${slug_libc}"
                  ;;
                *)
                  die "unsupported architecture: ${ARCH_OVERRIDE}"
                  ;;
              esac
            fi
            ;;
          *_*)
            arch=$(normalize_arch "${ARCH_OVERRIDE}")
            ;;
        esac
        ;;
      *)
        arch=$(normalize_arch "${ARCH_OVERRIDE}")
        ;;
    esac
  else
    arch=$(normalize_arch "${uname_m}")
  fi

  if [[ -n "${slug_override_os}" ]]; then
    os="${slug_override_os}"
    if [[ "${os}" = "windows" ]]; then
      ext="zip"
      bin_suffix=".exe"
    else
      ext="tar.gz"
      bin_suffix=""
    fi
  fi

  if [[ "${os}" = "linux" ]]; then
    if [[ -n "${slug_override_libc}" && -z "${LIBC}" ]]; then
      libc_suffix="-${slug_override_libc}"
    else
      libc_suffix="-$(detect_libc)"
    fi
    assert_supported_slug "${os}-${arch}${libc_suffix}"
  else
    libc_suffix=""
    assert_supported_slug "${os}-${arch}"
  fi

  printf '%s|%s|%s|%s|%s|%s' "${os}-${arch}${libc_suffix}" "${os}" "${arch}" "${libc_suffix}" "${ext}" "${bin_suffix}"
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "${file}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "${file}" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "${file}" | awk '{print tolower($NF)}'
  else
    die "no SHA-256 tool found (need sha256sum, shasum, or openssl)"
  fi
}

verify_checksum() {
  local sums_file="$1"
  local archive_file="$2"
  local asset_name="$3"
  local expected actual

  expected=$(awk -v name="${asset_name}" '
    {
      fname = $2
      sub(/^\*/, "", fname)
      if (fname == name) {
        print tolower($1)
        exit 0
      }
    }
  ' "${sums_file}")

  if [[ -z "${expected}" ]]; then
    die "checksum for ${asset_name} not found in SHA256SUMS.txt"
  fi
  if ! printf '%s' "${expected}" | grep -Eq '^[0-9a-f]{64}$'; then
    die "malformed SHA-256 entry for ${asset_name} in SHA256SUMS.txt"
  fi

  actual=$(sha256_file "${archive_file}")
  if [[ "${actual}" != "${expected}" ]]; then
    die "SHA-256 mismatch for ${asset_name} (expected ${expected}, got ${actual})"
  fi
}

check_tar_safety() {
  local archive="$1"
  local count=0
  local line normalized first

  if ! tar -tzf "${archive}" >/dev/null 2>&1; then
    die "failed to list tar archive: ${archive}"
  fi
  while IFS= read -r line; do
    count=$((count + 1))
    if [[ "${count}" -gt "${MAX_ARCHIVE_ENTRIES}" ]]; then
      die "archive has too many entries (>${MAX_ARCHIVE_ENTRIES})"
    fi
    # Normalize backslashes so Windows-style traversal ('..\evil',
    # 'a\..\b'), absolute ('\abs'), and drive ('C:\abs') paths are
    # rejected on every platform, not only separators tar would honour.
    normalized="${line//\\//}"
    case "${normalized}" in
      /*|*../*|..|*/..)
        die "refusing archive containing unsafe path: ${line}"
        ;;
      [A-Za-z]:*)
        die "refusing archive containing unsafe path: ${line}"
        ;;
    esac
  done < <(tar -tzf "${archive}")

  while IFS= read -r line; do
    if [[ -z "${line}" ]]; then
      continue
    fi
    first="${line:0:1}"
    case "${first}" in
      -|d) ;;
      *)
        die "refusing archive containing non-regular entry: ${line}"
        ;;
    esac
  done < <(tar -tvzf "${archive}")
}

check_zip_safety() {
  local archive="$1"
  local entry normalized bad_link line first
  # Normalize backslashes to '/' before checking so '..\evil',
  # 'a\..\b', '\abs', and 'C:\abs' are rejected before extraction.
  if command -v unzip >/dev/null 2>&1; then
    if ! unzip -Z1 "${archive}" >/dev/null 2>&1; then
      die "failed to list zip archive: ${archive}"
    fi
    while IFS= read -r entry; do
      normalized="${entry//\\//}"
      case "${normalized}" in
        /*|*../*|..|*/..|[A-Za-z]:*)
          die "refusing zip containing unsafe path: ${entry}"
          ;;
      esac
    done < <(unzip -Z1 "${archive}")
    bad_link=$(unzip -Z "${archive}" 2>/dev/null | grep -E '^l' || true)
    if [[ -n "${bad_link}" ]]; then
      die "refusing zip containing symlink entry: ${bad_link}"
    fi
  elif command -v tar >/dev/null 2>&1; then
    if ! tar -tf "${archive}" >/dev/null 2>&1; then
      die "failed to list zip archive: ${archive}"
    fi
    if ! tar -tvf "${archive}" >/dev/null 2>&1; then
      die "failed to list zip archive: ${archive}"
    fi
    while IFS= read -r entry; do
      normalized="${entry//\\//}"
      case "${normalized}" in
        /*|*../*|..|*/..|[A-Za-z]:*)
          die "refusing zip containing unsafe path: ${entry}"
          ;;
      esac
    done < <(tar -tf "${archive}")
    while IFS= read -r line; do
      if [[ -z "${line}" ]]; then
        continue
      fi
      first="${line:0:1}"
      case "${first}" in
        -|d) ;;
        *)
          die "refusing zip containing non-regular entry: ${line}"
          ;;
      esac
    done < <(tar -tvf "${archive}")
  else
    die "either unzip or tar is required to inspect .zip archives"
  fi
}

extract_archive() {
  local archive="$1"
  local ext="$2"
  local dest_dir="$3"
  mkdir -p -- "${dest_dir}"

  if [[ "${ext}" = "tar.gz" ]]; then
    check_tar_safety "${archive}"
    tar -xzf "${archive}" -C "${dest_dir}"
  elif [[ "${ext}" = "zip" ]]; then
    check_zip_safety "${archive}"
    if command -v unzip >/dev/null 2>&1; then
      unzip -q -o "${archive}" -d "${dest_dir}"
    else
      tar -xf "${archive}" -C "${dest_dir}"
    fi
  else
    die "unsupported archive format: ${ext}"
  fi
}

script_dir() {
  local src="$0"
  case "${src}" in
    */*)
      (cd -- "$(dirname -- "${src}")" 2>/dev/null && pwd)
      ;;
    *)
      printf '%s' "."
      ;;
  esac
}

# Resolve VERSION without network when a local latest.txt is available.
# Returns 0 and prints the raw version, or 1 when no local source exists.
local_latest_version() {
  local dir candidate
  dir=$(script_dir)
  for candidate in "${dir}/latest.txt" "./latest.txt"; do
    if [[ -f "${candidate}" ]]; then
      cat -- "${candidate}"
      return 0
    fi
  done
  return 1
}

resolve_version() {
  # $1 = "check" when callers must stay offline if a local source exists.
  local mode="${1:-install}"
  if [[ -n "${VERSION}" ]]; then
    printf '%s' "${VERSION}"
    return 0
  fi
  local local_version
  if local_version=$(local_latest_version); then
    printf '%s' "${local_version}"
    return 0
  fi
  if [[ "${mode}" = "check" ]]; then
    die "no version available offline: set VAELGET_VERSION or provide a local latest.txt"
  fi
  if [[ -z "${TMP_DIR}" ]]; then
    TMP_DIR=$(make_tmp_dir "vaelget-install")
  fi
  local latest_file="${TMP_DIR}/latest.txt"
  download_file "${LATEST_URL}" "${latest_file}" "${MAX_LATEST_BYTES}"
  cat -- "${latest_file}"
}

run_self_test() {
  TMP_DIR=$(make_tmp_dir "vaelget-self-test")

  # Checksum verification: a good archive passes, a tampered copy fails.
  local fixture_dir="${TMP_DIR}/fixture"
  mkdir -p -- "${fixture_dir}"
  printf 'dummy vget\n' > "${fixture_dir}/vget"
  printf 'dummy vpm\n' > "${fixture_dir}/vpm"
  tar -czf "${TMP_DIR}/good.tar.gz" -C "${fixture_dir}" vget vpm
  local good_hash
  good_hash=$(sha256_file "${TMP_DIR}/good.tar.gz")
  printf '%s  %s\n' "${good_hash}" "good.tar.gz" > "${TMP_DIR}/SHA256SUMS.txt"
  verify_checksum "${TMP_DIR}/SHA256SUMS.txt" "${TMP_DIR}/good.tar.gz" "good.tar.gz"
  cp -- "${TMP_DIR}/good.tar.gz" "${TMP_DIR}/tampered.tar.gz"
  printf 'tamper' >> "${TMP_DIR}/tampered.tar.gz"
  if ( verify_checksum "${TMP_DIR}/SHA256SUMS.txt" "${TMP_DIR}/tampered.tar.gz" "good.tar.gz" ) 2>/dev/null; then
    die "self-test failed: tampered archive passed checksum verification"
  fi

  # Archive safety: a safe tar passes, a traversal tar is rejected.
  check_tar_safety "${TMP_DIR}/good.tar.gz"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "${TMP_DIR}/bad.tar.gz" "${TMP_DIR}/bad.zip" "${TMP_DIR}/bad-backslash.tar.gz" "${TMP_DIR}/bad-backslash.zip" <<'PYEOF'
import sys
import tarfile
import zipfile

tar_path, zip_path, bad_bs_tar_path, bad_bs_zip_path = sys.argv[1:5]
with tarfile.open(tar_path, "w:gz") as tar:
    info = tarfile.TarInfo("../evil")
    data = b"evil\n"
    info.size = len(data)
    import io
    tar.addfile(info, io.BytesIO(data))
with zipfile.ZipFile(zip_path, "w") as zf:
    zf.writestr("../evil", "evil\n")
with tarfile.open(bad_bs_tar_path, "w:gz") as tar:
    info = tarfile.TarInfo("..\\evil")
    data = b"evil\n"
    info.size = len(data)
    import io
    tar.addfile(info, io.BytesIO(data))
with zipfile.ZipFile(bad_bs_zip_path, "w") as zf:
    zf.writestr("..\\evil", "evil\n")
PYEOF
    if ( check_tar_safety "${TMP_DIR}/bad.tar.gz" ) 2>/dev/null; then
      die "self-test failed: tar with ../ entry was not rejected"
    fi
    if ( check_tar_safety "${TMP_DIR}/bad-backslash.tar.gz" ) 2>/dev/null; then
      die "self-test failed: tar with backslash traversal entry was not rejected"
    fi
    if command -v unzip >/dev/null 2>&1 || command -v tar >/dev/null 2>&1; then
      if ( check_zip_safety "${TMP_DIR}/bad.zip" ) 2>/dev/null; then
        die "self-test failed: zip with ../ entry was not rejected"
      fi
      if ( check_zip_safety "${TMP_DIR}/bad-backslash.zip" ) 2>/dev/null; then
        die "self-test failed: zip with backslash traversal entry was not rejected"
      fi
    fi
  else
    die "self-test failed: python3 is required to build traversal fixtures"
  fi

  # Architecture normalisation used by ARCH / VAELGET_ARCH handling.
  [[ "$(normalize_arch x64)" = "amd64" ]] || die "self-test failed: x64 did not normalise to amd64"
  [[ "$(normalize_arch i686)" = "amd32" ]] || die "self-test failed: i686 did not normalise to amd32"
  [[ "$(normalize_arch aarch64)" = "arm64" ]] || die "self-test failed: aarch64 did not normalise to arm64"
  [[ "$(normalize_arch armv7l)" = "arm32" ]] || die "self-test failed: armv7l did not normalise to arm32"

  printf '%s\n' "vaelget: self-test passed"
}

main() {
  parse_args "$@"

  if [[ "${SHOW_HELP}" -eq 1 ]]; then
    usage
    exit 0
  fi

  if [[ "${DO_SELF_TEST}" -eq 1 ]]; then
    run_self_test
    exit 0
  fi

  local raw_version tag bare_version
  if [[ "${DO_CHECK}" -eq 1 ]]; then
    raw_version=$(resolve_version check)
  else
    TMP_DIR=$(make_tmp_dir "vaelget-install")
    raw_version=$(resolve_version install)
  fi
  tag=$(validate_tag "${raw_version}")
  bare_version="${tag#v}"

  local platform slug os arch libc_suffix ext bin_suffix
  platform=$(detect_platform)
  IFS='|' read -r slug os arch libc_suffix ext bin_suffix <<< "${platform}"

  local asset_name="vaelget-${bare_version}-${slug}.${ext}"

  if [[ "${DO_CHECK}" -eq 1 ]]; then
    printf '%s %s\n' "${slug}" "${asset_name}"
    exit 0
  fi

  local bin_dir
  if [[ -n "${INSTALL_DIR}" ]]; then
    bin_dir="${INSTALL_DIR}"
  elif [[ -n "${XDG_BIN_HOME:-}" ]]; then
    bin_dir="${XDG_BIN_HOME}"
  elif [[ "${os}" = "windows" ]]; then
    if [[ -n "${LOCALAPPDATA:-}" ]] && command -v cygpath >/dev/null 2>&1; then
      bin_dir="$(cygpath -u "${LOCALAPPDATA}")/Programs/bin"
    else
      bin_dir="${HOME}/AppData/Local/Programs/bin"
    fi
  else
    bin_dir="${HOME}/.local/bin"
  fi
  if [[ "${bin_dir}" != "/" ]]; then
    bin_dir="${bin_dir%/}"
  fi

  local base_trimmed="${RELEASE_BASE%/}"
  local archive_url="${base_trimmed}/${tag}/${asset_name}"
  local sums_url="${base_trimmed}/${tag}/SHA256SUMS.txt"

  local sums_file="${TMP_DIR}/SHA256SUMS.txt"
  local archive_file="${TMP_DIR}/${asset_name}"
  local extract_dir="${TMP_DIR}/extract"

  log "downloading ${asset_name} (${tag})"
  download_file "${sums_url}" "${sums_file}" "${MAX_SUMS_BYTES}"
  download_file "${archive_url}" "${archive_file}" "${MAX_ARCHIVE_BYTES}"

  log "verifying SHA-256 checksum"
  verify_checksum "${sums_file}" "${archive_file}" "${asset_name}"

  extract_archive "${archive_file}" "${ext}" "${extract_dir}"

  mkdir -p -- "${bin_dir}"
  local bin_name bin_filename extracted_bin target_bin staged_bin
  for bin_name in vget vpm; do
    bin_filename="${bin_name}${bin_suffix}"
    extracted_bin=""
    if [[ -f "${extract_dir}/${bin_filename}" && ! -L "${extract_dir}/${bin_filename}" ]]; then
      extracted_bin="${extract_dir}/${bin_filename}"
    else
      extracted_bin=$(find "${extract_dir}" -maxdepth 2 -type f -name "${bin_filename}" | head -n 1 || true)
    fi
    if [[ -z "${extracted_bin}" || ! -f "${extracted_bin}" || -L "${extracted_bin}" ]]; then
      die "expected binary '${bin_filename}' not found in archive"
    fi
    target_bin="${bin_dir}/${bin_filename}"
    staged_bin="${bin_dir}/.${bin_filename}.tmp.$$"
    install -m 0755 -- "${extracted_bin}" "${staged_bin}"
    mv -f -- "${staged_bin}" "${target_bin}"
    log "installed ${target_bin} (${tag})"
  done

  if [[ "${NO_MODIFY_PATH}" -eq 0 ]]; then
    case ":${PATH:-}:" in
      *":${bin_dir}:"*) ;;
      *)
        # shellcheck disable=SC2016 # $PATH is intentionally literal in the hint
        printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "${bin_dir}" "${bin_dir}" >&2
        ;;
    esac
  fi
}

main "$@"
