#!/usr/bin/env bash
set -euo pipefail

BIN="$1"
SHIM_BIN="$2"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_cmd_grep() {
  local pat="$1"
  shift
  local out
  out="$("$@")"
  printf '%s\n' "$out" | grep -q -- "$pat"
}

# 1. Boot-time canary check on both host binary and minimal shim binary.
assert_cmd_grep '"status": "ok"' "$BIN" shim canary
assert_cmd_grep '"status": "ok"' "$SHIM_BIN" canary
"$BIN" contract pin --recipes recipes --tools git > "$TMP_DIR/pins.json"
assert_cmd_grep '"status": "ok"' "$BIN" shim canary --pins "$TMP_DIR/pins.json"
assert_cmd_grep '"status": "ok"' "$SHIM_BIN" canary --pins "$TMP_DIR/pins.json"

sed 's/"sha256": "[0-9a-f]*"/"sha256": "0000000000000000000000000000000000000000000000000000000000000000"/' \
  "$TMP_DIR/pins.json" > "$TMP_DIR/bad-pins.json"
set +e
"$BIN" shim canary --pins "$TMP_DIR/bad-pins.json" >/dev/null
BAD_PIN_RC=$?
"$SHIM_BIN" canary --pins "$TMP_DIR/bad-pins.json" >/dev/null
SHIM_BAD_PIN_RC=$?
"$SHIM_BIN" canary --require-system-boundary >/dev/null
SYS_RC=$?
set -e
test "$BAD_PIN_RC" -eq 81
test "$SHIM_BAD_PIN_RC" -eq 81
test "$SYS_RC" -eq 81

# 2. Intent escalation self-test passes cleanly.
./tools/check_intent_escalation.sh --self-test "$BIN" >/dev/null

# 3. Native upstream CLI drift monitor produces a valid drift report.
"$BIN" contract drift --recipes recipes > "$TMP_DIR/drift.json"
grep -q '"schema_version": "https://argstop.dev/drift/v1"' "$TMP_DIR/drift.json"

# 4. Native runtime attestation monitor: clean pass + unmediated execve + undeclared egress + write on read.
mkdir -p "$TMP_DIR/intents"
"$BIN" plan --contract gh -- gh repo view org/repo > "$TMP_DIR/intents/gh-read.json"
cp examples/attestation-events/git-push-intent.json "$TMP_DIR/intents/git-push.json"

cat > "$TMP_DIR/clean.ndjson" <<'EOF'
{"event":"execve","intent_id":"git-push","binary":"/usr/bin/git"}
{"event":"connect","intent_id":"git-push","host":"github.com","port":443}
EOF
assert_cmd_grep '"status": "ok"' "$BIN" attest monitor \
  --intents-dir "$TMP_DIR/intents" \
  --observer-log "$TMP_DIR/clean.ndjson"

cat > "$TMP_DIR/unmediated.ndjson" <<'EOF'
{"event":"execve","binary":"/usr/bin/git"}
EOF
set +e
unmed_out="$("$BIN" attest monitor --intents-dir "$TMP_DIR/intents" --observer-log "$TMP_DIR/unmediated.ndjson")"
rc_unmed=$?
set -e
test "$rc_unmed" -eq 1
printf '%s\n' "$unmed_out" | grep -q '"unmediated_execve"'

cat > "$TMP_DIR/egress.ndjson" <<'EOF'
{"event":"execve","intent_id":"git-push","binary":"/usr/bin/git"}
{"event":"connect","intent_id":"git-push","host":"evil.example.com","port":443}
EOF
set +e
egress_out="$("$BIN" attest monitor --intents-dir "$TMP_DIR/intents" --observer-log "$TMP_DIR/egress.ndjson")"
rc_egress=$?
set -e
test "$rc_egress" -eq 1
printf '%s\n' "$egress_out" | grep -q 'evil.example.com:443'

cat > "$TMP_DIR/write_on_read.ndjson" <<'EOF'
{"event":"execve","intent_id":"gh-read","binary":"/usr/bin/gh"}
{"event":"write","intent_id":"gh-read","path":"/tmp/pwned"}
EOF
set +e
write_out="$("$BIN" attest monitor --intents-dir "$TMP_DIR/intents" --observer-log "$TMP_DIR/write_on_read.ndjson")"
rc_write=$?
set -e
test "$rc_write" -eq 1
printf '%s\n' "$write_out" | grep -q 'observed filesystem write during read intent /tmp/pwned'

echo "boundary_monitor_test passed."
