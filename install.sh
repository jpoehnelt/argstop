#!/bin/sh
set -eu

REPO="${ARGSTOP_REPO:-jpoehnelt/argstop}"
VERSION="${ARGSTOP_VERSION:-}"
INSTALL_DIR="${ARGSTOP_INSTALL_DIR:-$HOME/.local/bin}"
FROM_DIR=""

usage() {
  cat <<'EOF'
Usage: install.sh [--version <vX.Y.Z>] [--dir <path>] [--from-dir <path>] [--repo <owner/repo>]

Installs verified prebuilt `argstop` and `argstop-shim` binaries.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="$2"
      shift 2
      ;;
    --dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --from-dir)
      FROM_DIR="$2"
      shift 2
      ;;
    --repo)
      REPO="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'error: unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

detect_target() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"
  case "$os_raw" in
    Darwin) os_part="apple-darwin" ;;
    Linux) os_part="unknown-linux-musl" ;;
    *)
      printf 'error: unsupported operating system: %s\n' "$os_raw" >&2
      exit 1
      ;;
  esac
  case "$arch_raw" in
    arm64|aarch64) arch_part="aarch64" ;;
    x86_64|amd64) arch_part="x86_64" ;;
    *)
      printf 'error: unsupported architecture: %s\n' "$arch_raw" >&2
      exit 1
      ;;
  esac
  printf '%s-%s\n' "$arch_part" "$os_part"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    printf 'error: sha256sum or shasum is required to verify downloads\n' >&2
    exit 1
  fi
}

check_manifest() {
  manifest_dir="$1"
  (
    cd "$manifest_dir"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c MANIFEST.sha256
    else
      shasum -a 256 -c MANIFEST.sha256
    fi
  )
}

TARGET="$(detect_target)"

if [ -z "$VERSION" ]; then
  if [ -n "$FROM_DIR" ]; then
    printf 'error: --version is required with --from-dir\n' >&2
    exit 1
  fi
  latest_json="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest")"
  VERSION="$(printf '%s\n' "$latest_json" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$VERSION" ]; then
    printf 'error: could not determine latest release tag for %s\n' "$REPO" >&2
    exit 1
  fi
fi

ARCHIVE="argstop-${VERSION}-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ -n "$FROM_DIR" ]; then
  cp "$FROM_DIR/$ARCHIVE" "$TMP_DIR/$ARCHIVE"
  cp "$FROM_DIR/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  printf 'Downloading %s\n' "$ARCHIVE"
  curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "$TMP_DIR/$ARCHIVE"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"
fi

EXPECTED_HASH="$(awk -v file="$ARCHIVE" '$2 == file || $2 == "*"file { print $1; exit }' "$TMP_DIR/SHA256SUMS.txt")"
if [ -z "$EXPECTED_HASH" ]; then
  printf 'error: checksum entry for %s not found in SHA256SUMS.txt\n' "$ARCHIVE" >&2
  exit 1
fi
ACTUAL_HASH="$(sha256_file "$TMP_DIR/$ARCHIVE")"
if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  printf 'error: SHA-256 mismatch for %s (expected %s, got %s)\n' "$ARCHIVE" "$EXPECTED_HASH" "$ACTUAL_HASH" >&2
  exit 1
fi

EXTRACT_DIR="$TMP_DIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$EXTRACT_DIR"
check_manifest "$EXTRACT_DIR"

mkdir -p "$INSTALL_DIR"
cp "$EXTRACT_DIR/bin/argstop" "$INSTALL_DIR/argstop"
cp "$EXTRACT_DIR/bin/argstop-shim" "$INSTALL_DIR/argstop-shim"
chmod 0755 "$INSTALL_DIR/argstop" "$INSTALL_DIR/argstop-shim"

"$INSTALL_DIR/argstop-shim" canary >/dev/null

printf 'Installed argstop and argstop-shim (%s, %s) to %s\n' "$VERSION" "$TARGET" "$INSTALL_DIR"
case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    printf 'Add %s to your PATH to run argstop directly:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
