#!/usr/bin/env bash
set -euo pipefail

OUT_TAR="$1"
BIN="$2"
SHIM_BIN="$3"
shift 3

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/bin" "$STAGE/recipes" "$STAGE/schemas"
cp "$BIN" "$STAGE/bin/argstop"
cp "$SHIM_BIN" "$STAGE/bin/argstop-shim"
chmod 0755 "$STAGE/bin/argstop" "$STAGE/bin/argstop-shim"

HAS_CLAWS=0
for file in "$@"; do
  case "$file" in
    recipes/*) cp "$file" "$STAGE/recipes/$(basename "$file")" ;;
    schemas/*) cp "$file" "$STAGE/schemas/$(basename "$file")" ;;
    examples/claws/*)
      rel="${file#examples/claws/}"
      mkdir -p "$STAGE/claws/$(dirname "$rel")"
      cp "$file" "$STAGE/claws/$rel"
      HAS_CLAWS=1
      ;;
  esac
done

hash_cmd() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

DIRS=(bin recipes schemas)
if [ "$HAS_CLAWS" -eq 1 ]; then
  DIRS+=(claws)
fi

(
  cd "$STAGE"
  LC_ALL=C find "${DIRS[@]}" -type f | LC_ALL=C sort | while read -r rel; do
    hash_cmd "$rel"
  done > MANIFEST.sha256
)

tar -czf "$OUT_TAR" -C "$STAGE" "${DIRS[@]}" MANIFEST.sha256
