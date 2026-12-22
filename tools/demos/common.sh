#!/usr/bin/env bash
# Shared helpers for tools/record-demo.sh.

abspath() {
  python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1"
}

free_tcp_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("0.0.0.0",0)); print(s.getsockname()[1]); s.close()'
}

random_token() {
  python3 -c 'import secrets; print(secrets.token_hex(24))'
}

ensure_host_argstop() {
  local repo_root="$1"
  if [ ! -x "$repo_root/target/debug/argstop" ]; then
    command -v cargo >/dev/null 2>&1 || { echo "error: cargo is required to build target/debug/argstop" >&2; exit 1; }
    echo "Building host argstop binary..."
    cargo build -p argstop
  fi
}

extract_linux_bins() {
  local repo_root="$1"
  local out_dir="$2"
  local rebuild="$3"

  if [ "$rebuild" -eq 1 ] || ! docker image inspect argstop-adversarial-e2e:local >/dev/null 2>&1; then
    echo "Building argstop-adversarial-e2e:local..."
    docker build -f "$repo_root/examples/adversarial-sandbox/Dockerfile" -t argstop-adversarial-e2e:local "$repo_root"
  fi

  EXTRACT_CID="$(docker create argstop-adversarial-e2e:local)"
  docker cp "${EXTRACT_CID}:/usr/local/bin/argstop-shim" "$out_dir/argstop-shim"
  docker cp "${EXTRACT_CID}:/usr/local/sbin/argstop" "$out_dir/argstop"
  docker rm -f "$EXTRACT_CID" >/dev/null 2>&1 || true
  EXTRACT_CID=""
}

start_socket_relay() {
  local repo_root="$1"
  local work_dir="$2"
  local vol_name="$3"
  local sidecar_name="$4"

  local relay_port
  relay_port="$(free_tcp_port)"

  python3 "$repo_root/examples/claws/nemoclaw/socket_relay.py" host \
    --listen "0.0.0.0:${relay_port}" \
    --unix-socket "${work_dir}/host.sock" \
    >"${work_dir}/host-relay.log" 2>&1 &
  RELAY_PID=$!

  docker volume create "$vol_name" >/dev/null

  local extra_host_args=()
  if [ "$(uname -s)" = "Linux" ]; then
    extra_host_args+=(--add-host=host.docker.internal:host-gateway)
  fi

  docker run -d --name "$sidecar_name" \
    "${extra_host_args[@]}" \
    -v "${vol_name}:/run/argstop" \
    -v "${repo_root}/examples/claws/nemoclaw:/relay:ro" \
    python:3-slim \
    python3 /relay/socket_relay.py sandbox \
      --unix-socket /run/argstop/approval.sock \
      --socket-mode 0666 \
      --connect "host.docker.internal:${relay_port}" >/dev/null

  local ready=0
  for _ in $(seq 1 100); do
    if docker exec "$sidecar_name" test -S /run/argstop/approval.sock >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$ready" -ne 1 ]; then
    echo "error: sidecar socket /run/argstop/approval.sock did not become ready" >&2
    docker logs "$sidecar_name" >&2 || true
    exit 1
  fi
}

rewrite_tape_outputs() {
  local src="$1"
  local dst="$2"
  local out_gif="$3"
  local out_mp4="${4:-}"

  python3 - "$src" "$dst" "$out_gif" "$out_mp4" <<'PY'
import sys

src, dst, out_gif, out_mp4 = sys.argv[1:5]
with open(src, "r", encoding="utf-8") as f:
    lines = f.readlines()

out = []
replaced = False
for line in lines:
    if not replaced and line.startswith("Output "):
        out.append(f'Output "{out_gif}"\n')
        if out_mp4:
            out.append(f'Output "{out_mp4}"\n')
        replaced = True
    else:
        out.append(line)

if not replaced:
    raise SystemExit(f"{src} is missing an Output line")

with open(dst, "w", encoding="utf-8") as f:
    f.writelines(out)
PY
}

run_vhs() {
  local tape="$1"
  local have_all=1
  for tool in vhs ttyd ffmpeg tmux jq; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      have_all=0
      break
    fi
  done

  if [ "$have_all" -eq 1 ]; then
    vhs "$tape"
  else
    nix shell nixpkgs#vhs nixpkgs#ttyd nixpkgs#ffmpeg nixpkgs#tmux nixpkgs#jq -c vhs "$tape"
  fi
}

init_caption_helper() {
  local work_dir="$1"
  cat <<EOF > "$work_dir/say"
#!/usr/bin/env bash
set -euo pipefail
python3 - "\$1" "\$2" "\$3" "$work_dir/caption.json" <<'PY'
import json, os, sys
badge, title, subtitle, dest = sys.argv[1:5]
tmp = dest + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump({"badge": badge, "title": title, "subtitle": subtitle}, f)
os.replace(tmp, dest)
PY
sleep 0.08
EOF
  chmod +x "$work_dir/say"
}

cleanup_demo() {
  if [ -n "${BROKER_PID:-}" ]; then
    kill "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
  if [ -n "${RELAY_PID:-}" ]; then
    kill "$RELAY_PID" 2>/dev/null || true
    wait "$RELAY_PID" 2>/dev/null || true
  fi
  if [ -n "${EXTRACT_CID:-}" ]; then
    docker rm -f "$EXTRACT_CID" >/dev/null 2>&1 || true
  fi
  if [ -n "${SANDBOX_NAME:-}" ] || [ -n "${SIDECAR_NAME:-}" ]; then
    docker rm -f ${SANDBOX_NAME:+"$SANDBOX_NAME"} ${SIDECAR_NAME:+"$SIDECAR_NAME"} >/dev/null 2>&1 || true
  fi
  if [ -n "${VOL_NAME:-}" ]; then
    docker volume rm -f "$VOL_NAME" >/dev/null 2>&1 || true
  fi
  if [ -n "${TMUX_SOCKET:-}" ] && command -v tmux >/dev/null 2>&1; then
    tmux -L "$TMUX_SOCKET" kill-server 2>/dev/null || true
  fi
  if [ -n "${WORK_DIR:-}" ]; then
    rm -rf "$WORK_DIR"
  fi
}
