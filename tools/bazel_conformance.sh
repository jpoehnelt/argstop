#!/usr/bin/env bash
set -euo pipefail

BIN="$1"
CORPUS="$2"

exec "$BIN" contract test "$CORPUS"
