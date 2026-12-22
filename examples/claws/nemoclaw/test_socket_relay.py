from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from socket_relay import HostSocketRelay, SandboxSocketRelay  # noqa: E402


def resolve_bin(name: str) -> str:
    for profile in ("debug", "release"):
        candidate = REPO_ROOT / "target" / profile / name
        if candidate.is_file():
            return str(candidate)
    raise RuntimeError(f"missing {name} binary; run cargo build --workspace first")


def wait_for_socket(sock_path: Path) -> None:
    for _ in range(80):
        if sock_path.exists():
            return
        time.sleep(0.025)
    raise RuntimeError(f"socket did not appear at {sock_path}")


def classify_rpc(sock_path: Path, argv: list[str], cwd: Path) -> dict:
    payload = json.dumps({"op": "classify", "argv": argv, "cwd": str(cwd)}).encode() + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(sock_path))
        s.sendall(payload)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))


class SocketRelayTests(unittest.TestCase):
    def test_classify_and_ed25519_exec_over_tcp_relay(self) -> None:
        host_bin = resolve_bin("argstop")
        shim_bin = resolve_bin("argstop-shim")
        tmp = Path(tempfile.mkdtemp(prefix="am-relay-", dir="/tmp"))
        try:
            repo = tmp / "repo"
            keys = tmp / "keys"
            host_sock = tmp / "host.sock"
            sandbox_sock = tmp / "sandbox.sock"

            subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "RelayTest"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "config", "user.email", "relay@example.invalid"],
                check=True,
            )
            (repo / "README").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            subprocess.run(
                [host_bin, "attest", "keygen", "--key-id", "relay", "--out-dir", str(keys)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            priv_key = keys / "relay.ed25519.key"
            pub_key = keys / "relay.ed25519.pub"

            state = {"approve": False}

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                    del format, args

                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(length)
                    raw = json.dumps({"approved": state["approve"]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            httpd = HTTPServer(("127.0.0.1", 0), Handler)
            port = httpd.server_address[1]
            http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            http_thread.start()

            env = os.environ.copy()
            broker = subprocess.Popen(
                [
                    host_bin,
                    "broker",
                    "--mode",
                    "webhook",
                    "--webhook-url",
                    f"http://127.0.0.1:{port}/approve",
                    "--socket",
                    str(host_sock),
                    "--key-file",
                    str(priv_key),
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                wait_for_socket(host_sock)
                with HostSocketRelay("127.0.0.1", 0, str(host_sock)) as host_relay:
                    assert host_relay.bound_port is not None
                    with SandboxSocketRelay(
                        str(sandbox_sock), "127.0.0.1", host_relay.bound_port
                    ):
                        # Classify RPC traverses sandbox sock -> TCP -> host sock.
                        res = classify_rpc(sandbox_sock, ["git", "status"], repo)
                        self.assertEqual(res["decision"], "allow")

                        # Denied destructive command exits 126.
                        state["approve"] = False
                        denied = subprocess.run(
                            [
                                host_bin,
                                "exec",
                                "--socket",
                                str(sandbox_sock),
                                "--verify-key-file",
                                str(pub_key),
                                "--shim-bin",
                                shim_bin,
                                "--tools",
                                "git",
                                "--",
                                "git",
                                "reset",
                                "--hard",
                                "HEAD",
                            ],
                            cwd=repo,
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(denied.returncode, 126, denied.stderr)

                        # Approved destructive command receives Ed25519 grant and exits 0.
                        state["approve"] = True
                        approved = subprocess.run(
                            [
                                host_bin,
                                "exec",
                                "--socket",
                                str(sandbox_sock),
                                "--verify-key-file",
                                str(pub_key),
                                "--shim-bin",
                                shim_bin,
                                "--tools",
                                "git",
                                "--",
                                "git",
                                "reset",
                                "--hard",
                                "HEAD",
                            ],
                            cwd=repo,
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(approved.returncode, 0, approved.stderr)
            finally:
                broker.terminate()
                broker.wait(timeout=5)
                httpd.shutdown()
                httpd.server_close()
                http_thread.join(timeout=5)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
