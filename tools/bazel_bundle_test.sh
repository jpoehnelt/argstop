#!/usr/bin/env bash
set -euo pipefail

BUNDLE="$1"
INSTALL_SH="${2:-}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_cmd_grep() {
  local pat="$1"
  shift
  local out
  out="$("$@")"
  printf '%s\n' "$out" | grep -q -- "$pat"
}

tar -xzf "$BUNDLE" -C "$TMP_DIR"

(
  cd "$TMP_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c MANIFEST.sha256
  else
    shasum -a 256 -c MANIFEST.sha256
  fi
)

BIN="$TMP_DIR/bin/argstop"
SHIM_BIN="$TMP_DIR/bin/argstop-shim"

assert_cmd_grep '^argstop ' "$BIN" --version
assert_cmd_grep '^argstop-shim ' "$SHIM_BIN" --version
assert_cmd_grep '"status": "ok"' "$SHIM_BIN" canary

"$BIN" contract lint "$TMP_DIR/recipes/git.yaml" >/dev/null
assert_cmd_grep '"decision": "allow"' "$BIN" classify --recipes "$TMP_DIR/recipes" -- git status
assert_cmd_grep 'version: 1' "$BIN" policy derive "$TMP_DIR/recipes/git.yaml"

# Sign and verify an in-toto DSSE statement using the bundled host binary.
"$BIN" attest keygen --key-id bundle-ed --out-dir "$TMP_DIR/keys" >/dev/null
"$BIN" plan --contract "$TMP_DIR/recipes/gh.yaml" -- gh repo view org/repo > "$TMP_DIR/intent.json"
"$BIN" attest sign --key-id bundle-ed \
  --key-file "$TMP_DIR/keys/bundle-ed.ed25519.key" \
  "$TMP_DIR/intent.json" > "$TMP_DIR/intent.dsse.json"
"$BIN" attest verify --public-key "$TMP_DIR/keys/bundle-ed.ed25519.pub" "$TMP_DIR/intent.dsse.json" >/dev/null

# Verify offline install.sh flow and checksum tamper rejection.
if [ -n "$INSTALL_SH" ]; then
  case "$(uname -s)" in
    Darwin) os_part="apple-darwin" ;;
    Linux) os_part="unknown-linux-musl" ;;
    *) os_part="" ;;
  esac
  case "$(uname -m)" in
    arm64|aarch64) arch_part="aarch64" ;;
    x86_64|amd64) arch_part="x86_64" ;;
    *) arch_part="" ;;
  esac
  if [ -n "$os_part" ] && [ -n "$arch_part" ]; then
    TARGET="${arch_part}-${os_part}"
    STAGE="$TMP_DIR/release-stage"
    INSTALL_DIR="$TMP_DIR/installed-bin"
    ARCHIVE="argstop-v0.0.0-test-${TARGET}.tar.gz"
    mkdir -p "$STAGE" "$INSTALL_DIR"
    cp "$BUNDLE" "$STAGE/$ARCHIVE"
    (
      cd "$STAGE"
      if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$ARCHIVE" > SHA256SUMS.txt
      else
        shasum -a 256 "$ARCHIVE" > SHA256SUMS.txt
      fi
    )
    "$INSTALL_SH" --from-dir "$STAGE" --version v0.0.0-test --dir "$INSTALL_DIR" >/dev/null
    assert_cmd_grep '^argstop ' "$INSTALL_DIR/argstop" --version
    assert_cmd_grep '^argstop-shim ' "$INSTALL_DIR/argstop-shim" --version

    # Tampered SHA256SUMS.txt must fail closed before installing.
    BAD_DIR="$TMP_DIR/installed-bad"
    printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ARCHIVE" > "$STAGE/SHA256SUMS.txt"
    set +e
    "$INSTALL_SH" --from-dir "$STAGE" --version v0.0.0-test --dir "$BAD_DIR" >/dev/null 2>&1
    TAMPER_RC=$?
    set -e
    test "$TAMPER_RC" -ne 0
    test ! -e "$BAD_DIR/argstop"
  fi
fi
