"""Zero-dependency Hermes Agent adapter for argstop.

Provides:
- `ArgstopHostSandbox` matching Hermes's `HostSandbox` + `ShellPolicy` protocol
  (`prepare`, `accept_cwd`, `prefix`, and `close` in `agent/terminal_env_provider.py`).
- `classify_via_socket` for zero-fork Unix socket `classify` RPCs.
- `make_pre_tool_call_hook` returning Hermes `{"action": "block", "message": ...}` dicts.
- `format_hermes_approval_card` for `approval/gateway_wait.py` and
  `approval/smart.py` guardian LLM context.
- `ArgstopHermesWebhookBridge` receiving `argstop broker --mode webhook`
  requests with constant-time Bearer token verification.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

MAX_BODY_BYTES = 1024 * 1024
_SHELL_META_RE = re.compile(r"[|&;`<>\n\r$]|\$\(")
_ALLOW_DECISIONS = frozenset({"allow", "approve", "allow-once", "allow-always", "auto_approve"})


def matches_auto_approve_tier(tier: str, card: dict[str, Any]) -> bool:
    """Return True when an approval card matches the given `auto_approve` tier.

    Mirrors `AutoApproveTier::matches_intent` in `argstop-core`.
    """
    normalized = (tier or "none").strip().lower()
    if normalized == "all":
        return True
    if normalized not in ("local", "reversible"):
        return False
    effect = card.get("effect") or "admin"
    reversible = card.get("reversible") or "no"
    destructive = bool(card.get("destructive"))
    network = card.get("network") or []
    if effect not in ("read", "write") or reversible == "no" or destructive:
        return False
    if normalized == "local":
        return len(network) == 0
    return True


def _decision_is_approved(decision: Any) -> bool:
    if decision is True:
        return True
    if isinstance(decision, str):
        return decision.strip().lower() in _ALLOW_DECISIONS
    if isinstance(decision, dict):
        if decision.get("approved") is True:
            return True
        raw = decision.get("decision")
        if isinstance(raw, str):
            return raw.strip().lower() in _ALLOW_DECISIONS
    return False


class ArgstopHostSandbox:
    """Implements Hermes `HostSandbox` and `ShellPolicy` using persistent `argstop-shim` PATH shims.

    Installs shims into an owned `0700` directory (or uses a caller-provided root-owned
    `shims_dir`) and re-prepends it in `prepare()` so Hermes's login-shell snapshot
    restoration cannot drop the shim directory from `PATH`.
    """

    def __init__(
        self,
        socket_path: str,
        verify_key_file: str,
        *,
        argstop_bin: str = "argstop",
        shim_bin: str | None = None,
        shims_dir: str | None = None,
        tools: str | None = None,
        audit_log: str | None = None,
    ) -> None:
        if not socket_path or not isinstance(socket_path, str):
            raise ValueError("socket_path must be a non-empty string")
        if not verify_key_file or not isinstance(verify_key_file, str):
            raise ValueError("verify_key_file must be a non-empty string")
        self.socket_path = socket_path
        self.verify_key_file = verify_key_file
        self.argstop_bin = argstop_bin
        self.shim_bin = shim_bin
        self.tools = tools
        self.audit_log = audit_log
        self._shims_dir = shims_dir
        self._owned_shims_dir: str | None = None

    def _ensure_shims_dir(self) -> str:
        if self._shims_dir:
            return self._shims_dir
        d = tempfile.mkdtemp(prefix="am-hermes-shims-")
        try:
            os.chmod(d, 0o700)
            cmd = [self.argstop_bin, "shim", "install", "--dir", d]
            if self.shim_bin:
                cmd.extend(["--target", self.shim_bin])
            if self.tools:
                cmd.extend(["--tools", self.tools])
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        except Exception:
            shutil.rmtree(d, ignore_errors=True)
            raise
        self._shims_dir = d
        self._owned_shims_dir = d
        return d

    def prepare(self, command: str, cwd: str) -> str:
        del cwd
        shims_dir = self._ensure_shims_dir()
        return f'export PATH={shlex.quote(shims_dir)}:"$PATH"\n{command}'

    def accept_cwd(self, cwd: str) -> bool:
        del cwd
        return True

    def prefix(self, launch: Any = None) -> tuple[str, ...]:
        del launch
        shims_dir = self._ensure_shims_dir()
        existing_path = os.environ.get("PATH", "/usr/bin:/bin")
        argv = [
            "env",
            f"PATH={shims_dir}:{existing_path}",
            f"ARGSTOP_APPROVAL_SOCK={self.socket_path}",
            f"ARGSTOP_APPROVAL_VERIFY_KEY_FILE={self.verify_key_file}",
        ]
        if self.audit_log:
            argv.append(f"ARGSTOP_AUDIT_LOG={self.audit_log}")
        return tuple(argv)

    def close(self) -> None:
        if self._owned_shims_dir is not None:
            shutil.rmtree(self._owned_shims_dir, ignore_errors=True)
            if self._shims_dir == self._owned_shims_dir:
                self._shims_dir = None
            self._owned_shims_dir = None


def split_simple_argv(command: str) -> list[str] | None:
    """Split a simple shell command string, returning None for operators or expansions."""
    if not isinstance(command, str):
        return None
    stripped = command.strip()
    if not stripped or _SHELL_META_RE.search(stripped):
        return None
    try:
        tokens = shlex.split(stripped, posix=True)
    except ValueError:
        return None
    return tokens or None


def make_pre_tool_call_hook(
    socket_path: str | None = None,
    *,
    auto_approve: str | None = None,
    approval_mode: str = "shim-webhook",
) -> Callable[..., dict[str, str] | None]:
    """Build a Hermes `pre_tool_call` hook backed by the broker socket `classify` RPC.

    `approval_mode="shim-webhook"` (default) lets `argstop-shim` prompt once when the CLI runs.
    `approval_mode="hermes-native"` returns Hermes's `{"action": "approve", ...}` directive on `ask`.
    """

    def _on_pre_tool_call(
        tool_name: str = "",
        args: Any = None,
        **_: Any,
    ) -> dict[str, str] | None:
        active_sock = socket_path or os.environ.get("ARGSTOP_APPROVAL_SOCK")
        if not active_sock or tool_name not in ("terminal", "shell", "bash", "exec"):
            return None
        if not isinstance(args, dict):
            return None
        raw_argv = args.get("argv")
        cwd = args.get("cwd") or args.get("workdir")
        if isinstance(raw_argv, list) and raw_argv:
            argv = [str(x) for x in raw_argv]
        else:
            argv = split_simple_argv(args.get("command", ""))
        if not argv:
            return None
        res = classify_via_socket(
            active_sock,
            argv,
            cwd if isinstance(cwd, str) else None,
            auto_approve=auto_approve,
        )
        decision = res.get("decision")
        if decision == "deny":
            reason = res.get("reason") or "blocked by argstop contract"
            return {
                "action": "block",
                "message": f"argstop denied `{argv[0]}`: {reason}",
            }
        if decision == "ask" and approval_mode == "hermes-native":
            intent = res.get("intent") or {}
            tool = intent.get("tool") or argv[0]
            cmd = intent.get("command") or " ".join(argv[1:])
            return {
                "action": "approve",
                "message": f"argstop approval required for `{' '.join(argv)}`",
                "rule_key": f"argstop:{tool}:{cmd}",
            }
        return None

    return _on_pre_tool_call


def register(ctx: Any) -> None:
    """Entrypoint for Hermes PluginManager (`hermes_agent.plugins` and directory plugins)."""
    auto_approve = os.environ.get("ARGSTOP_AUTO_APPROVE") or None
    approval_mode = os.environ.get("ARGSTOP_HERMES_APPROVAL_MODE", "shim-webhook")
    ctx.register_hook(
        "pre_tool_call",
        make_pre_tool_call_hook(auto_approve=auto_approve, approval_mode=approval_mode),
    )


def classify_via_socket(
    socket_path: str,
    argv: list[str],
    cwd: str | None = None,
    timeout: float = 5.0,
    *,
    auto_approve: str | None = None,
) -> dict[str, Any]:
    """Send a `classify` RPC to the host broker Unix socket without forking."""
    req: dict[str, Any] = {
        "op": "classify",
        "argv": list(argv),
        "cwd": cwd if cwd is not None else os.getcwd(),
    }
    if auto_approve and auto_approve != "none":
        req["auto_approve"] = auto_approve
    payload = json.dumps(req).encode("utf-8") + b"\n"

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            if b"\n" in data:
                chunks.append(data.split(b"\n", 1)[0])
                break
            chunks.append(data)

    raw = b"".join(chunks).decode("utf-8").strip()
    if not raw:
        raise RuntimeError("argstop broker closed connection without replying")
    parsed = json.loads(raw)
    if isinstance(parsed, dict) and parsed.get("error"):
        raise RuntimeError(str(parsed["error"]))
    return parsed


def format_hermes_approval_card(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize an `argstop broker --mode webhook` payload for Hermes approvals."""
    canonical = payload.get("card")
    if isinstance(canonical, dict):
        tool = canonical.get("tool") or "unknown"
        command = canonical.get("command") or "unknown"
        destructive = bool(canonical.get("destructive"))
        return {
            "boundary": "argstop-execve",
            "title": canonical.get("title") or f"Approve {tool} {command}",
            "severity": canonical.get("severity") or ("critical" if destructive else "warning"),
            "tool": tool,
            "command": command,
            "argv": list(canonical.get("argv") or []),
            "cwd": canonical.get("cwd"),
            "effect": canonical.get("effect") or "unknown",
            "reversible": canonical.get("reversible") or "unknown",
            "destructive": destructive,
            "network": list(canonical.get("network") or []),
            "intent_sha256": canonical.get("intent_sha256") or payload.get("intent_sha256"),
            "nonce": canonical.get("nonce") or payload.get("nonce"),
            "ttl_ms": canonical.get("ttl_ms") or payload.get("ttl_ms"),
            "summary": canonical.get("summary") or payload.get("summary") or f"{tool} {command}",
        }
    intent = payload.get("intent") or {}
    annotations = intent.get("annotations") or {}
    tool = intent.get("tool") or "unknown"
    command = intent.get("command") or "unknown"
    destructive = bool(annotations.get("destructiveHint"))
    return {
        "boundary": "argstop-execve",
        "title": f"Approve {tool} {command}",
        "severity": "critical" if destructive else "warning",
        "tool": tool,
        "command": command,
        "argv": list(intent.get("argv") or []),
        "cwd": intent.get("cwd"),
        "effect": intent.get("effect") or "unknown",
        "reversible": intent.get("reversible") or "unknown",
        "destructive": destructive,
        "network": list(intent.get("network") or []),
        "intent_sha256": payload.get("intent_sha256"),
        "nonce": payload.get("nonce"),
        "ttl_ms": payload.get("ttl_ms"),
        "summary": payload.get("summary") or f"{tool} {command}",
    }


class ArgstopHermesWebhookBridge:
    """Local HTTP bridge from `argstop broker --mode webhook` to Hermes approvals."""

    def __init__(
        self,
        decide_fn: Callable[[dict[str, Any]], Any],
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        bearer_token: str = "",
        auto_approve: str = "none",
    ) -> None:
        self._decide_fn = decide_fn
        self._host = host
        self._port = port
        self._bearer_token = bearer_token
        self._auto_approve = auto_approve
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str | None = None

    def start(self) -> str:
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                del format, args

            def _send_json(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/approve":
                    self._send_json(404, {"approved": False, "reason": "not_found"})
                    return

                if bridge._bearer_token:
                    expected = f"Bearer {bridge._bearer_token}"
                    actual = self.headers.get("Authorization", "")
                    if not hmac.compare_digest(actual, expected):
                        self._send_json(401, {"approved": False, "reason": "unauthorized"})
                        return

                try:
                    content_length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"approved": False, "reason": "invalid_length"})
                    return

                if content_length < 0 or content_length > MAX_BODY_BYTES:
                    self._send_json(413, {"approved": False, "reason": "payload_too_large"})
                    return

                body = self.rfile.read(content_length)
                try:
                    payload = json.loads(body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"approved": False, "reason": "invalid_json"})
                    return

                try:
                    card = format_hermes_approval_card(payload)
                    if matches_auto_approve_tier(bridge._auto_approve, card):
                        self._send_json(200, {"approved": True, "auto_approved": True})
                        return
                    approved = _decision_is_approved(bridge._decide_fn(card))
                    self._send_json(200, {"approved": approved})
                except Exception:
                    self._send_json(200, {"approved": False, "reason": "handler_error"})

        self._server = ThreadingHTTPServer((self._host, self._port), Handler)
        actual_port = self._server.server_address[1]
        self.url = f"http://{self._host}:{actual_port}/approve"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        self.url = None

    def __enter__(self) -> "ArgstopHermesWebhookBridge":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
