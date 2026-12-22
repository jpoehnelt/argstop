from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from argstop_hermes import (  # noqa: E402
    ArgstopHermesWebhookBridge,
    ArgstopHostSandbox,
    classify_via_socket,
    make_pre_tool_call_hook,
    split_simple_argv,
)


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


def init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "HermesTest"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "hermes@example.invalid"],
        check=True,
    )
    (repo / "README").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)


class HermesAdapterTests(unittest.TestCase):
    def test_host_sandbox_classify_and_webhook_bridge(self) -> None:
        host_bin = resolve_bin("argstop")
        shim_bin = resolve_bin("argstop-shim")
        tmp = Path(tempfile.mkdtemp(prefix="am-hermes-", dir="/tmp"))
        try:
            repo = tmp / "repo"
            keys = tmp / "keys"
            sock_path = tmp / "broker.sock"
            init_git_repo(repo)

            subprocess.run(
                [host_bin, "attest", "keygen", "--key-id", "hermes", "--out-dir", str(keys)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            priv_key = keys / "hermes.ed25519.key"
            pub_key = keys / "hermes.ed25519.pub"

            cards: list[dict] = []
            decision = {"approve": False, "raise": False}
            token = "hermes-secret-token"

            def decide(card: dict) -> bool:
                cards.append(card)
                if decision["raise"]:
                    raise RuntimeError("guardian unavailable")
                return decision["approve"]

            with ArgstopHermesWebhookBridge(decide, bearer_token=token) as bridge:
                assert bridge.url is not None

                # Invalid token must be rejected with 401.
                bad_req = urllib.request.Request(
                    bridge.url,
                    data=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer wrong-token",
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                env = os.environ.copy()
                env["TEST_HERMES_WEBHOOK_TOKEN"] = token
                broker = subprocess.Popen(
                    [
                        host_bin,
                        "broker",
                        "--mode",
                        "webhook",
                        "--webhook-url",
                        bridge.url,
                        "--webhook-token-env",
                        "TEST_HERMES_WEBHOOK_TOKEN",
                        "--socket",
                        str(sock_path),
                        "--key-file",
                        str(priv_key),
                    ],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    wait_for_socket(sock_path)

                    # Zero-fork classify RPC over Unix socket.
                    read_cls = classify_via_socket(str(sock_path), ["git", "status"], str(repo))
                    self.assertEqual(read_cls["decision"], "allow")
                    self.assertTrue(read_cls["intent"]["annotations"]["readOnlyHint"])

                    ask_cls = classify_via_socket(
                        str(sock_path), ["gh", "repo", "delete", "org/repo"], str(repo)
                    )
                    self.assertEqual(ask_cls["decision"], "ask")
                    self.assertTrue(ask_cls["intent"]["annotations"]["destructiveHint"])

                    unknown_cls = classify_via_socket(
                        str(sock_path), ["unknown-hermes-tool"], str(repo)
                    )
                    self.assertEqual(unknown_cls["decision"], "unclassified")

                    sandbox = ArgstopHostSandbox(
                        str(sock_path),
                        str(pub_key),
                        argstop_bin=host_bin,
                        shim_bin=shim_bin,
                        tools="git",
                    )
                    prefix = sandbox.prefix()
                    self.assertIsInstance(prefix, tuple)
                    self.assertGreater(len(prefix), 0)
                    owned_dir = sandbox._owned_shims_dir
                    assert owned_dir is not None
                    self.assertTrue(Path(owned_dir).is_dir())
                    prepared = sandbox.prepare("git status", str(repo))
                    self.assertIn(owned_dir, prepared)
                    self.assertTrue(prepared.endswith("\ngit status"))
                    self.assertTrue(sandbox.accept_cwd(str(repo)))

                    # Regression check: simulate Hermes login-shell snapshot resetting PATH.
                    reset_path_smuggle = subprocess.run(
                        [
                            *prefix,
                            "bash",
                            "-c",
                            "export PATH=/usr/bin:/bin\n"
                            + sandbox.prepare("git -c core.sshCommand=id status", str(repo)),
                        ],
                        cwd=repo,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(reset_path_smuggle.returncode, 126)

                    # pre_tool_call hook follows Hermes {"action": "block", "message": ...} contract.
                    self.assertIsNone(split_simple_argv("g=git; $g reset --hard HEAD"))
                    hook = make_pre_tool_call_hook(str(sock_path))
                    self.assertIsNone(
                        hook(tool_name="terminal", args={"command": "git status --short", "cwd": str(repo)})
                    )
                    blocked = hook(
                        tool_name="terminal",
                        args={"command": "git -c core.sshCommand=id status", "cwd": str(repo)},
                    )
                    self.assertIsNotNone(blocked)
                    self.assertEqual(blocked["action"], "block")
                    self.assertIn("argstop", blocked["message"])
                    self.assertIsNone(
                        hook(
                            tool_name="terminal",
                            args={"command": "sh -c 'g=git; $g reset --hard HEAD'", "cwd": str(repo)},
                        )
                    )

                    # Safe read runs transparently.
                    read_run = subprocess.run(
                        [*prefix, "git", "status", "--short"],
                        cwd=repo,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(read_run.returncode, 0, read_run.stderr)

                    # Flag smuggling fails closed with exit 126.
                    smuggle = subprocess.run(
                        [*prefix, "git", "-c", "core.sshCommand=id", "status"],
                        cwd=repo,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(smuggle.returncode, 126)

                    # Gated command denied when Hermes bridge returns False.
                    decision["approve"] = False
                    denied = subprocess.run(
                        [*prefix, "git", "reset", "--hard", "HEAD"],
                        cwd=repo,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(denied.returncode, 126, denied.stderr)
                    self.assertEqual(len(cards), 1)
                    self.assertEqual(cards[0]["boundary"], "argstop-execve")
                    self.assertEqual(cards[0]["command"], "reset")
                    self.assertTrue(cards[0]["destructive"])

                    # Bridge fails closed if decide_fn raises.
                    decision["raise"] = True
                    errored = subprocess.run(
                        [*prefix, "git", "reset", "--hard", "HEAD"],
                        cwd=repo,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(errored.returncode, 126)
                    decision["raise"] = False

                    # Obfuscated shell command intercepted post-expansion and approved.
                    decision["approve"] = True
                    approved = subprocess.run(
                        [*prefix, "sh", "-c", "g=git; $g reset --hard HEAD"],
                        cwd=repo,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(approved.returncode, 0, approved.stderr)
                    self.assertEqual(len(cards), 3)
                    self.assertEqual(cards[2]["command"], "reset")

                    sandbox.close()
                    self.assertFalse(Path(owned_dir).exists())
                    sandbox.close()  # idempotent
                finally:
                    broker.terminate()
                    broker.wait(timeout=5)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_webhook_bridge_auto_approve_canonical_card_and_decision_strings(self) -> None:
        import json as _json

        calls: list[dict] = []

        def decide(card: dict) -> dict:
            calls.append(card)
            return {"decision": "allow-once"}

        with ArgstopHermesWebhookBridge(decide, auto_approve="local") as bridge:
            assert bridge.url is not None
            # Reversible local write auto-approves without calling decide.
            req1 = urllib.request.Request(
                bridge.url,
                data=_json.dumps(
                    {
                        "card": {
                            "title": "Approve git rebase",
                            "severity": "warning",
                            "tool": "git",
                            "command": "rebase",
                            "argv": ["git", "rebase", "main"],
                            "effect": "write",
                            "reversible": "partial",
                            "destructive": False,
                            "network": [],
                            "intent_sha256": "aaa",
                            "nonce": "n1",
                        }
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req1, timeout=5) as resp:
                self.assertEqual(
                    _json.loads(resp.read().decode("utf-8")),
                    {"approved": True, "auto_approved": True},
                )
            self.assertEqual(len(calls), 0)

            # Destructive command still prompts and accepts universal "allow-once".
            req2 = urllib.request.Request(
                bridge.url,
                data=_json.dumps(
                    {
                        "card": {
                            "title": "Approve git reset",
                            "severity": "critical",
                            "tool": "git",
                            "command": "reset",
                            "argv": ["git", "reset", "--hard", "HEAD"],
                            "effect": "delete",
                            "reversible": "no",
                            "destructive": True,
                            "network": [],
                            "intent_sha256": "bbb",
                            "nonce": "n2",
                        }
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req2, timeout=5) as resp:
                self.assertEqual(
                    _json.loads(resp.read().decode("utf-8")),
                    {"approved": True},
                )
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["severity"], "critical")
            self.assertEqual(calls[0]["intent_sha256"], "bbb")

    def test_classify_via_socket_forwards_auto_approve(self) -> None:
        host_bin = resolve_bin("argstop")
        tmp = Path(tempfile.mkdtemp(prefix="am-hermes-cls-", dir="/tmp"))
        try:
            sock_path = tmp / "broker.sock"
            repo = tmp / "repo"
            init_git_repo(repo)
            broker = subprocess.Popen(
                [host_bin, "broker", "--mode", "deny-all", "--socket", str(sock_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                wait_for_socket(sock_path)
                res_default = classify_via_socket(
                    str(sock_path), ["git", "rebase", "main"], str(repo)
                )
                self.assertEqual(res_default["decision"], "ask")
                res_local = classify_via_socket(
                    str(sock_path),
                    ["git", "rebase", "main"],
                    str(repo),
                    auto_approve="local",
                )
                self.assertEqual(res_local["decision"], "allow")
                self.assertEqual(res_local["reason"], "auto_approved:local")

                # hermes-native mode returns Hermes's {"action": "approve", ...} directive on ask.
                native_hook = make_pre_tool_call_hook(
                    str(sock_path), approval_mode="hermes-native"
                )
                verdict = native_hook(
                    tool_name="terminal",
                    args={"command": "git rebase main", "cwd": str(repo)},
                )
                self.assertIsNotNone(verdict)
                assert verdict is not None
                self.assertEqual(verdict["action"], "approve")
                self.assertEqual(verdict["rule_key"], "argstop:git:rebase")

                # Entrypoint register(ctx) registers pre_tool_call.
                from argstop_hermes import register

                registered: list[str] = []

                class _Ctx:
                    def register_hook(self, name: str, _fn: object) -> None:
                        registered.append(name)

                register(_Ctx())
                self.assertEqual(registered, ["pre_tool_call"])
            finally:
                broker.terminate()
                broker.wait(timeout=5)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
