#!/usr/bin/env bash
set -euo pipefail

BIN="$1"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_cmd_grep() {
  local pat="$1"
  shift
  local out
  out="$("$@")"
  printf '%s\n' "$out" | grep -q -- "$pat"
}

for tool in git ffmpeg gh curl kubectl todoist bw himalaya docker npm cargo terraform aws gcloud ssh rsync op stripe wrangler psql; do
  "$BIN" contract lint "recipes/${tool}.yaml" >/dev/null
  "$BIN" contract schema contract --validate "recipes/${tool}.yaml" >/dev/null
  "$BIN" policy derive "recipes/${tool}.yaml" | diff -u "examples/openshell-policy/${tool}.openshell.yaml" -
done

for manifest in gh git bw himalaya; do
  "$BIN" contract lint "examples/manifests/${manifest}.manifest.yaml" >/dev/null
  "$BIN" contract schema contract --validate "examples/manifests/${manifest}.manifest.yaml" >/dev/null
  "$BIN" policy derive "examples/manifests/${manifest}.manifest.yaml" | diff -u "examples/openshell-policy/${manifest}-manifest.openshell.yaml" -
done

"$BIN" policy admit examples/attestation-events/git-push-intent.json | diff -u examples/openshell-policy/git-push-intent.openshell.yaml -
"$BIN" policy admit --public-key examples/attestation-events/example.ed25519.pub examples/attestation-events/git-push-intent.dsse.json | diff -u examples/openshell-policy/git-push-intent.openshell.yaml -

"$BIN" contract schema intent --validate examples/attestation-events/git-push-intent.json >/dev/null
"$BIN" contract schema dsse --validate examples/attestation-events/git-push-intent.dsse.json >/dev/null
"$BIN" contract schema attestation --validate examples/attestation-events/git-push-match.json >/dev/null

"$BIN" attest verify --public-key examples/attestation-events/example.ed25519.pub examples/attestation-events/git-push-intent.dsse.json >/dev/null
"$BIN" attest check --intent examples/attestation-events/git-push-intent.json --observed examples/attestation-events/git-push-observed.json | diff -u examples/attestation-events/git-push-match.json -
"$BIN" attest check --intent examples/attestation-events/git-push-intent.dsse.json --public-key examples/attestation-events/example.ed25519.pub --observed examples/attestation-events/git-push-observed.json | diff -u examples/attestation-events/git-push-match.json -
assert_cmd_grep '"class_uid": 1007' "$BIN" attest check --format ocsf --intent examples/attestation-events/git-push-intent.json --observed examples/attestation-events/git-push-observed.json
assert_cmd_grep '"type_uid": 100799' "$BIN" attest check --format ocsf --intent examples/attestation-events/git-push-intent.json --observed examples/attestation-events/git-push-observed.json

assert_cmd_grep '"destructiveHint": true' "$BIN" classify --recipes recipes -- gh repo delete org/repo
assert_cmd_grep '"decision": "allow"' "$BIN" classify --recipes recipes -- git status
assert_cmd_grep '"decision": "unclassified"' "$BIN" classify --recipes recipes -- uncategorized_tool
assert_cmd_grep '"sha256"' "$BIN" contract digest "$BIN"
assert_cmd_grep '"schema_version": "https://argstop.dev/pins/v1"' "$BIN" contract pin --recipes recipes --tools git
assert_cmd_grep '"count": 20' "$BIN" contract list
assert_cmd_grep '"schema_version": "https://argstop.dev/contract/v1"' "$BIN" contract describe git

"$BIN" attest keygen --key-id bazel-ed --out-dir "$TMP_DIR/keys" >/dev/null
"$BIN" attest sign --key-id bazel-ed --key-file "$TMP_DIR/keys/bazel-ed.ed25519.key" examples/attestation-events/git-push-intent.json > "$TMP_DIR/intent.dsse.json"
"$BIN" attest verify --public-key "$TMP_DIR/keys/bazel-ed.ed25519.pub" "$TMP_DIR/intent.dsse.json" >/dev/null

"$BIN" plan --contract recipes/gh.yaml -- gh repo view org/repo > "$TMP_DIR/gh-read.intent.json"
"$BIN" plan --contract recipes/gh.yaml -- gh repo delete org/repo > "$TMP_DIR/gh-del.intent.json"
assert_cmd_grep '"risk_escalated": true' "$BIN" policy diff "$TMP_DIR/gh-read.intent.json" "$TMP_DIR/gh-del.intent.json"
set +e
"$BIN" policy diff --fail-on-escalation "$TMP_DIR/gh-read.intent.json" "$TMP_DIR/gh-del.intent.json" >/dev/null
DIFF_RC=$?
set -e
test "$DIFF_RC" -eq 81
