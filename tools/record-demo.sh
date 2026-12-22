#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=tools/demos/common.sh
source "$REPO_ROOT/tools/demos/common.sh"

usage() {
  cat <<'EOF'
Usage: ./tools/record-demo.sh <cli|container|openclaw|hermes|openshell|all> [options]

Targets:
  cli         Local PATH shim <-> host interactive/policy broker (docs/assets/argstop-cli-demo.gif)
  container   Non-root Linux sandbox <-> host interactive/policy broker (docs/assets/argstop-container-demo.gif)
  openclaw    Real OpenClaw CLI + plugin + webhook bridge (docs/assets/argstop-openclaw-demo.gif)
  hermes      Real Hermes SandboxedShell + pre_tool_call + webhook bridge (docs/assets/argstop-hermes-demo.gif)
  openshell   Real NVIDIA OpenShell CLI + Z3 prover + attest monitor (docs/assets/argstop-openshell-demo.gif)
  all         Record all five targets sequentially into docs/assets/

Options:
  --output <path>   Output GIF path (single target only)
  --mp4 <path>      Optional additional MP4 output path (single target only)
  --rebuild-image   Force rebuild of argstop-adversarial-e2e:local
  -h, --help        Show this help message
EOF
}

if [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  usage
  exit 0
fi

TARGET="$1"
shift

OUT_GIF=""
OUT_MP4=""
REBUILD_IMAGE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --output)
      [ $# -ge 2 ] || { echo "error: --output requires a path" >&2; exit 2; }
      OUT_GIF="$2"
      shift 2
      ;;
    --mp4)
      [ $# -ge 2 ] || { echo "error: --mp4 requires a path" >&2; exit 2; }
      OUT_MP4="$2"
      shift 2
      ;;
    --rebuild-image)
      REBUILD_IMAGE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$TARGET" in
  cli|container|openclaw|hermes|openshell|all) ;;
  *)
    echo "error: unknown target '$TARGET'" >&2
    usage >&2
    exit 2
    ;;
esac

if [ "$TARGET" = "all" ]; then
  if [ -n "$OUT_GIF" ] || [ -n "$OUT_MP4" ]; then
    echo "error: --output and --mp4 cannot be used with target 'all'" >&2
    exit 2
  fi
  for t in cli container openclaw hermes openshell; do
    extra=()
    if [ "$REBUILD_IMAGE" -eq 1 ] && [ "$t" = "container" ]; then
      extra+=(--rebuild-image)
    fi
    "$0" "$t" "${extra[@]}"
  done
  exit 0
fi

command -v python3 >/dev/null 2>&1 || { echo "error: python3 is required" >&2; exit 1; }
if [ "$TARGET" != "cli" ]; then
  command -v docker >/dev/null 2>&1 || { echo "error: docker is required" >&2; exit 1; }
  docker info >/dev/null 2>&1 || { echo "error: docker daemon is not running" >&2; exit 1; }
fi

if [ -z "$OUT_GIF" ]; then
  OUT_GIF="$REPO_ROOT/docs/assets/argstop-${TARGET}-demo.gif"
fi
OUT_GIF="$(abspath "$OUT_GIF")"
mkdir -p "$(dirname "$OUT_GIF")"
if [ -n "$OUT_MP4" ]; then
  OUT_MP4="$(abspath "$OUT_MP4")"
  mkdir -p "$(dirname "$OUT_MP4")"
fi

ensure_host_argstop "$REPO_ROOT"

WORK_DIR="$(mktemp -d /tmp/am-demo.XXXXXX)"
VOL_NAME=""
SIDECAR_NAME=""
SANDBOX_NAME="am-demo-${TARGET}-$$"
TMUX_SOCKET="amdemo-${TARGET}-$$"
BROKER_PID=""
RELAY_PID=""
EXTRACT_CID=""
trap cleanup_demo EXIT

mkdir -p "$WORK_DIR/ctx" "$WORK_DIR/keys"
init_caption_helper "$WORK_DIR"
export AM_CAPTION_BAR="$REPO_ROOT/tools/demos/caption_bar.py"
if [ "$TARGET" != "cli" ]; then
  extract_linux_bins "$REPO_ROOT" "$WORK_DIR/ctx" "$REBUILD_IMAGE"
fi

wait_for_host_sock() {
  local ready=0
  for _ in $(seq 1 100); do
    if [ -S "$WORK_DIR/host.sock" ]; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$ready" -ne 1 ]; then
    echo "error: host broker socket $WORK_DIR/host.sock did not become ready" >&2
    cat "$WORK_DIR/broker.log" >&2 || true
    exit 1
  fi
}

case "$TARGET" in
  cli)
    TMUX_SOCKET="amdemo-cli-$$"
    if [ ! -x "$REPO_ROOT/target/debug/argstop-shim" ]; then
      command -v cargo >/dev/null 2>&1 || { echo "error: cargo is required to build target/debug/argstop-shim" >&2; exit 1; }
      echo "Building host argstop-shim binary..."
      cargo build -p argstop-shim
    fi
    rewrite_tape_outputs "$REPO_ROOT/tools/demo.tape" "$WORK_DIR/run.tape" "$OUT_GIF" "$OUT_MP4"

    export AM_DEMO_DIR="$WORK_DIR"
    export AM_DEMO_BIN="$REPO_ROOT/target/debug"
    export AM_DEMO_TMUX="$TMUX_SOCKET"
    ;;

  container)
    VOL_NAME="am-demo-vol-$$"
    SIDECAR_NAME="am-demo-relay-$$"
    TMUX_SOCKET="amcdemo"
    SANDBOX_IMAGE="argstop-sandbox:local"

    "$REPO_ROOT/target/debug/argstop" attest keygen --key-id demo --out-dir "$WORK_DIR/keys" >/dev/null
    cp "$WORK_DIR/keys/demo.ed25519.pub" "$WORK_DIR/ctx/approval.pub"
    rm -f "$WORK_DIR/ctx/argstop"

    echo "Building ${SANDBOX_IMAGE} (public key only)..."
    docker build -q -f "$REPO_ROOT/examples/claws/nemoclaw/Dockerfile.sandbox" -t "$SANDBOX_IMAGE" "$WORK_DIR/ctx" >/dev/null

    cat <<'EOF' > "$WORK_DIR/policy.sh"
#!/bin/sh
jq -e '.intent.reversible != "no"' >/dev/null
EOF
    chmod +x "$WORK_DIR/policy.sh"

    cat <<'EOF' > "$WORK_DIR/s4.cmd"
argstop broker --mode exec --policy-cmd ./policy.sh --socket host.sock --key-file keys/demo.ed25519.key 2>&1 | jq --unbuffered -c 'select(.event=="approval_decision") | {command,effect,reversible,approved,signed}'
EOF

    start_socket_relay "$REPO_ROOT" "$WORK_DIR" "$VOL_NAME" "$SIDECAR_NAME"
    rewrite_tape_outputs "$REPO_ROOT/tools/demo-container.tape" "$WORK_DIR/run.tape" "$OUT_GIF" "$OUT_MP4"

    export AM_CDEMO_DIR="$WORK_DIR"
    export AM_CDEMO_VOL="$VOL_NAME"
    export AM_CDEMO_IMAGE="$SANDBOX_IMAGE"
    export AM_CDEMO_CNAME="$SANDBOX_NAME"
    export AM_CDEMO_BIN="$REPO_ROOT/target/debug"
    ;;

  openclaw)
    command -v node >/dev/null 2>&1 || { echo "error: node is required for openclaw demo host bridge" >&2; exit 1; }
    VOL_NAME="am-demo-vol-$$"
    SIDECAR_NAME="am-demo-relay-$$"
    SANDBOX_IMAGE="argstop-demo-openclaw:local"

    "$REPO_ROOT/target/debug/argstop" attest keygen --key-id demo --out-dir "$WORK_DIR/keys" >/dev/null
    cp "$WORK_DIR/keys/demo.ed25519.pub" "$WORK_DIR/ctx/approval.pub"
    rm -f "$WORK_DIR/ctx/argstop"
    cp -R "$REPO_ROOT/examples/claws/openclaw" "$WORK_DIR/ctx/plugin"
    cp "$REPO_ROOT/tools/demos/openclaw/demo_hook.mjs" "$WORK_DIR/ctx/demo_hook.mjs"

    echo "Building ${SANDBOX_IMAGE}..."
    docker build -q -f "$REPO_ROOT/tools/demos/openclaw/Dockerfile" -t "$SANDBOX_IMAGE" "$WORK_DIR/ctx" >/dev/null

    BRIDGE_PORT="$(free_tcp_port)"
    WEBHOOK_TOKEN="$(random_token)"

    ARGSTOP_WEBHOOK_TOKEN="$WEBHOOK_TOKEN" \
      "$REPO_ROOT/target/debug/argstop" broker \
        --mode webhook \
        --quiet \
        --webhook-url "http://127.0.0.1:${BRIDGE_PORT}/approve" \
        --webhook-token-env ARGSTOP_WEBHOOK_TOKEN \
        --socket "$WORK_DIR/host.sock" \
        --key-file "$WORK_DIR/keys/demo.ed25519.key" \
        >"$WORK_DIR/broker.log" 2>&1 &
    BROKER_PID=$!
    wait_for_host_sock

    start_socket_relay "$REPO_ROOT" "$WORK_DIR" "$VOL_NAME" "$SIDECAR_NAME"
    rewrite_tape_outputs "$REPO_ROOT/tools/demos/openclaw/demo.tape" "$WORK_DIR/run.tape" "$OUT_GIF" "$OUT_MP4"

    export AM_DEMO_DIR="$WORK_DIR"
    export AM_DEMO_VOL="$VOL_NAME"
    export AM_DEMO_IMAGE="$SANDBOX_IMAGE"
    export AM_DEMO_CNAME="$SANDBOX_NAME"
    export AM_DEMO_REPO_ROOT="$REPO_ROOT"
    export AM_DEMO_BRIDGE_PORT="$BRIDGE_PORT"
    export AM_DEMO_WEBHOOK_TOKEN="$WEBHOOK_TOKEN"
    export AM_DEMO_TMUX="$TMUX_SOCKET"
    ;;

  hermes)
    VOL_NAME="am-demo-vol-$$"
    SIDECAR_NAME="am-demo-relay-$$"
    SANDBOX_IMAGE="argstop-demo-hermes:local"

    "$REPO_ROOT/target/debug/argstop" attest keygen --key-id demo --out-dir "$WORK_DIR/keys" >/dev/null
    cp "$WORK_DIR/keys/demo.ed25519.pub" "$WORK_DIR/ctx/approval.pub"
    rm -f "$WORK_DIR/ctx/argstop"
    cp -R "$REPO_ROOT/examples/claws/hermes" "$WORK_DIR/ctx/plugin"
    cp "$REPO_ROOT/tools/demos/hermes/demo_hermes.py" "$WORK_DIR/ctx/demo_hermes.py"

    echo "Building ${SANDBOX_IMAGE}..."
    docker build -q -f "$REPO_ROOT/tools/demos/hermes/Dockerfile" -t "$SANDBOX_IMAGE" "$WORK_DIR/ctx" >/dev/null

    BRIDGE_PORT="$(free_tcp_port)"
    WEBHOOK_TOKEN="$(random_token)"

    ARGSTOP_WEBHOOK_TOKEN="$WEBHOOK_TOKEN" \
      "$REPO_ROOT/target/debug/argstop" broker \
        --mode webhook \
        --quiet \
        --webhook-url "http://127.0.0.1:${BRIDGE_PORT}/approve" \
        --webhook-token-env ARGSTOP_WEBHOOK_TOKEN \
        --socket "$WORK_DIR/host.sock" \
        --key-file "$WORK_DIR/keys/demo.ed25519.key" \
        >"$WORK_DIR/broker.log" 2>&1 &
    BROKER_PID=$!
    wait_for_host_sock

    start_socket_relay "$REPO_ROOT" "$WORK_DIR" "$VOL_NAME" "$SIDECAR_NAME"
    rewrite_tape_outputs "$REPO_ROOT/tools/demos/hermes/demo.tape" "$WORK_DIR/run.tape" "$OUT_GIF" "$OUT_MP4"

    export AM_DEMO_DIR="$WORK_DIR"
    export AM_DEMO_VOL="$VOL_NAME"
    export AM_DEMO_IMAGE="$SANDBOX_IMAGE"
    export AM_DEMO_CNAME="$SANDBOX_NAME"
    export AM_DEMO_REPO_ROOT="$REPO_ROOT"
    export AM_DEMO_BRIDGE_PORT="$BRIDGE_PORT"
    export AM_DEMO_WEBHOOK_TOKEN="$WEBHOOK_TOKEN"
    export AM_DEMO_TMUX="$TMUX_SOCKET"
    ;;

  openshell)
    SANDBOX_IMAGE="argstop-demo-openshell:local"

    mkdir -p "$WORK_DIR/ctx/policies"
    cp "$REPO_ROOT/policies/org-boundary.openshell.yaml" "$WORK_DIR/ctx/policies/org-boundary.openshell.yaml"
    cp -R "$REPO_ROOT/recipes" "$WORK_DIR/ctx/recipes"
    cp "$REPO_ROOT/examples/attestation-events/git-push-intent.json" "$WORK_DIR/ctx/git-push-intent.json"

    echo "Building ${SANDBOX_IMAGE}..."
    docker build -q -f "$REPO_ROOT/tools/demos/openshell/Dockerfile" -t "$SANDBOX_IMAGE" "$WORK_DIR/ctx" >/dev/null

    rewrite_tape_outputs "$REPO_ROOT/tools/demos/openshell/demo.tape" "$WORK_DIR/run.tape" "$OUT_GIF" "$OUT_MP4"

    export AM_DEMO_DIR="$WORK_DIR"
    export AM_DEMO_IMAGE="$SANDBOX_IMAGE"
    export AM_DEMO_CNAME="$SANDBOX_NAME"
    export AM_DEMO_TMUX="$TMUX_SOCKET"
    ;;
esac

echo "Recording ${TARGET} demo..."
run_vhs "$WORK_DIR/run.tape"

echo "Recorded outputs (${TARGET}):"
ls -lh "$OUT_GIF"
if [ -n "$OUT_MP4" ]; then
  ls -lh "$OUT_MP4"
fi
