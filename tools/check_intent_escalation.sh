#!/usr/bin/env bash
set -euo pipefail

# Verify recipe edits do not silently escalate intent risk (network, credentials, effect).
# Usage:
#   check_intent_escalation.sh --self-test <argstop-bin>
#   check_intent_escalation.sh <argstop-bin> [base-ref]

if [[ "${1:-}" == "--self-test" ]]; then
  BIN="${2:?usage: check_intent_escalation.sh --self-test <bin>}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  "$BIN" plan --contract gh -- gh repo view org/repo > "$TMP/read.json"
  "$BIN" plan --contract gh -- gh repo delete org/repo > "$TMP/delete.json"

  "$BIN" policy diff --fail-on-escalation "$TMP/read.json" "$TMP/read.json" >/dev/null
  set +e
  "$BIN" policy diff --fail-on-escalation "$TMP/read.json" "$TMP/delete.json" >/dev/null
  rc=$?
  set -e
  if [[ "$rc" -ne 81 ]]; then
    echo "expected policy diff --fail-on-escalation exit 81, got $rc" >&2
    exit 1
  fi
  echo "check_intent_escalation self-test passed."
  exit 0
fi

BIN="${1:?usage: check_intent_escalation.sh <bin> [base-ref]}"
BASE_REF="${2:-origin/main}"

if ! git rev-parse --verify "$BASE_REF" >/dev/null 2>&1; then
  echo "base ref $BASE_REF unavailable; running self-test instead" >&2
  exec "$0" --self-test "$BIN"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Representative probes per bundled recipe (command + args).
probe_cmd() {
  case "$1" in
    git) printf 'git status\n' ;;
    gh) printf 'gh repo view org/repo\n' ;;
    curl) printf 'curl https://api.example.com/health\n' ;;
    kubectl) printf 'kubectl version\n' ;;
    rsync) printf 'rsync -av src/ dst/\n' ;;
    *) printf '%s\n' "$1" ;;
  esac
}

CHANGED_RECIPES="$(git diff --name-only "$BASE_REF"...HEAD -- 'recipes/*.yaml' || true)"
if [[ -z "$CHANGED_RECIPES" ]]; then
  echo "No recipe changes relative to $BASE_REF."
  exit 0
fi

ESCALATED=0
for recipe in $CHANGED_RECIPES; do
  [[ -f "$recipe" ]] || continue
  tool="$(basename "$recipe" .yaml)"
  if ! git cat-file -e "${BASE_REF}:${recipe}" 2>/dev/null; then
    continue
  fi
  git show "${BASE_REF}:${recipe}" > "$TMP/${tool}.base.yaml"
  read -r -a args <<< "$(probe_cmd "$tool")"
  if "$BIN" plan --contract "$TMP/${tool}.base.yaml" -- "${args[@]}" > "$TMP/${tool}.base.intent.json" 2>/dev/null \
    && "$BIN" plan --contract "$recipe" -- "${args[@]}" > "$TMP/${tool}.head.intent.json" 2>/dev/null; then
    set +e
    "$BIN" policy diff --fail-on-escalation "$TMP/${tool}.base.intent.json" "$TMP/${tool}.head.intent.json"
    rc=$?
    set -e
    if [[ "$rc" -eq 81 ]]; then
      echo "ESCALATION DETECTED in $recipe" >&2
      ESCALATED=1
    fi
  fi
done

if [[ "$ESCALATED" -ne 0 ]]; then
  exit 81
fi
echo "No unintended intent escalations across changed recipes."
