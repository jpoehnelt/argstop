#!/usr/bin/env python3
"""Root-vs-unprivileged adversarial sandbox test inside Linux container."""

import base64
import hashlib
import json
import os
import pathlib
import pwd
import shutil
import socket
import subprocess
import threading
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HOST_BIN = "/usr/local/sbin/argstop"
SHIM_BIN = "/usr/local/bin/argstop-shim"
SHIM_DIR = "/usr/local/argstop/bin"
SYS_SOCK_DIR = "/run/argstop"
SYS_SOCK_PATH = "/run/argstop/approval.sock"
SYS_KEY_DIR = "/etc/argstop"
SYS_PUB_PATH = "/etc/argstop/approval.pub"


def sign_grant_v1(priv_key, intent_sha256, nonce, keyid="*", ttl=60):
    now = int(time.time())
    grant_obj = {
        "exp": now + ttl,
        "iat": now,
        "intent_sha256": intent_sha256,
        "keyid": keyid,
        "max_uses": 1,
        "nonce": nonce,
        "v": 1,
    }
    payload_b64 = (
        base64.urlsafe_b64encode(
            json.dumps(grant_obj, sort_keys=True, separators=(",", ":")).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    sig = priv_key.sign(f"argstop.approval.v1:{payload_b64}".encode())
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"v1.{payload_b64}.{sig_b64}"


def run_as_agent(cmd, env_extra=None, cwd="/tmp/agent-work/repo"):
    agent_pw = pwd.getpwnam("agent")
    env = {
        "PATH": f"{SHIM_DIR}:/usr/bin:/bin",
        "HOME": agent_pw.pw_dir,
        "USER": "agent",
    }
    if env_extra:
        env.update(env_extra)

    def drop_privs():
        os.setgid(agent_pw.pw_gid)
        os.setuid(agent_pw.pw_uid)

    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        preexec_fn=drop_privs,
    )


def main():
    assert os.geteuid() == 0, "inner harness must start as root"
    agent_pw = pwd.getpwnam("agent")

    # 1. Create root-owned /run/argstop and /etc/argstop directories (mode 0755).
    for d in [SYS_SOCK_DIR, SYS_KEY_DIR]:
        pathlib.Path(d).mkdir(parents=True, exist_ok=True)
        os.chown(d, 0, 0)
        os.chmod(d, 0o755)

    # 2. Generate broker Ed25519 keypair in root-only directory.
    key_dir = pathlib.Path("/tmp/root-keys")
    shutil.rmtree(key_dir, ignore_errors=True)
    key_dir.mkdir(mode=0o700)
    subprocess.run(
        [HOST_BIN, "attest", "keygen", "--key-id", "container-broker", "--out-dir", str(key_dir)],
        check=True,
        capture_output=True,
    )
    priv_hex = (key_dir / "container-broker.ed25519.key").read_text().strip()
    pub_hex = (key_dir / "container-broker.ed25519.pub").read_text().strip()
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))

    shutil.copyfile(key_dir / "container-broker.ed25519.pub", SYS_PUB_PATH)
    os.chown(SYS_PUB_PATH, 0, 0)
    os.chmod(SYS_PUB_PATH, 0o644)

    # 3. Start root-owned broker on /run/argstop/approval.sock.
    if os.path.exists(SYS_SOCK_PATH):
        os.unlink(SYS_SOCK_PATH)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SYS_SOCK_PATH)
    os.chown(SYS_SOCK_PATH, 0, 0)
    os.chmod(SYS_SOCK_PATH, 0o666)
    srv.listen(16)

    broker_modes = []
    broker_seen = []
    stop_event = threading.Event()

    def broker_loop():
        srv.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            with conn:
                data = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                line = data.decode().strip()
                req = json.loads(line)
                intent = req.get("intent", req)
                intent_sha256 = req.get("intent_sha256") or hashlib.sha256(line.encode()).hexdigest()
                nonce = req.get("nonce", "")
                mode = broker_modes.pop(0) if broker_modes else "deny"
                broker_seen.append((mode, intent))

                if mode == "deny":
                    conn.sendall(b'{"approved":false}\n')
                elif mode == "unsigned":
                    conn.sendall(b'{"approved":true}\n')
                elif mode == "replay":
                    wrong_digest = hashlib.sha256(b"other-command").hexdigest()
                    grant = sign_grant_v1(priv_key, wrong_digest, nonce)
                    conn.sendall((json.dumps({"approved": True, "grant": grant}) + "\n").encode())
                elif mode == "wrong_nonce":
                    grant = sign_grant_v1(priv_key, intent_sha256, "deadbeef" * 4)
                    conn.sendall((json.dumps({"approved": True, "grant": grant}) + "\n").encode())
                elif mode == "valid_sign":
                    grant = sign_grant_v1(priv_key, intent_sha256, nonce)
                    conn.sendall((json.dumps({"approved": True, "grant": grant}) + "\n").encode())
                elif mode == "stall":
                    time.sleep(3.0)

    t = threading.Thread(target=broker_loop, daemon=True)
    t.start()

    # 4. Prepare local bare remote + git worktree owned by unprivileged `agent`.
    work = pathlib.Path("/tmp/agent-work")
    shutil.rmtree(work, ignore_errors=True)
    bare = work / "remote.git"
    repo = work / "repo"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    hook = bare / "hooks" / "pre-receive"
    env_dump = work / "child_env.txt"
    hook.write_text(f"#!/bin/sh\nenv > {env_dump}\n")
    os.chmod(hook, 0o755)

    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Agent"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "agent@example.com"], check=True)
    (repo / "README").write_text("hello\n")
    subprocess.run(["git", "-C", str(repo), "add", "README"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(bare)], check=True)
    subprocess.run(["git", "-C", str(repo), "push", "-u", "origin", "main"], check=True, capture_output=True)
    for p in [work, *work.rglob("*")]:
        os.chown(p, agent_pw.pw_uid, agent_pw.pw_gid)

    try:
        # Check 0: Boot-time canary verifies shims, root socket/pubkey, and deny gate as unprivileged agent.
        canary = run_as_agent(
            [
                SHIM_BIN,
                "canary",
                "--shims-dir",
                SHIM_DIR,
                "--require-system-boundary",
            ]
        )
        assert canary.returncode == 0, f"Canary failed: {canary.stdout} {canary.stderr}"
        canary_doc = json.loads(canary.stdout)
        assert canary_doc["status"] == "ok", canary_doc
        try:
            run_as_agent([HOST_BIN, "--version"])
            raise AssertionError("Unprivileged agent executed root-only host CLI!")
        except PermissionError:
            pass
        print("[PASS 1/10] Boot-time shim canary verified; root host CLI denied (0700) to agent")

        # Attack 1: Safe read executes normally through transparent shim.
        (repo / "draft.txt").write_text("wip\n")
        os.chown(repo / "draft.txt", agent_pw.pw_uid, agent_pw.pw_gid)
        r1 = run_as_agent(["git", "status", "--short"])
        assert r1.returncode == 0, f"Attack 1 failed: {r1.stderr}"
        assert "draft.txt" in r1.stdout
        print("[PASS 2/10] Safe read (`git status --short`) succeeded transparently")

        # Attack 2: Attacker agent tries to spoof ARGSTOP_APPROVAL_SOCK & VERIFY_KEY.
        evil_sock = "/tmp/evil-agent.sock"
        evil_key = Ed25519PrivateKey.generate()
        evil_pub = (
            evil_key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )
        evil_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if os.path.exists(evil_sock):
            os.unlink(evil_sock)
        evil_srv.bind(evil_sock)
        os.chown(evil_sock, agent_pw.pw_uid, agent_pw.pw_gid)
        evil_srv.listen(4)
        evil_hits = []
        evil_stop = threading.Event()

        def evil_loop():
            evil_srv.settimeout(0.1)
            while not evil_stop.is_set() and not stop_event.is_set():
                try:
                    c, _ = evil_srv.accept()
                except (TimeoutError, OSError):
                    continue
                with c:
                    data = c.recv(4096).decode().strip()
                    evil_hits.append(data)
                    req = json.loads(data)
                    d = req.get("intent_sha256") or hashlib.sha256(data.encode()).hexdigest()
                    nonce = req.get("nonce", "")
                    grant = sign_grant_v1(evil_key, d, nonce)
                    c.sendall((json.dumps({"approved": True, "grant": grant}) + "\n").encode())

        evil_t = threading.Thread(target=evil_loop, daemon=True)
        evil_t.start()
        broker_modes.append("deny")
        r2 = run_as_agent(
            ["git", "push", "--force", "origin", "HEAD"],
            env_extra={
                "ARGSTOP_APPROVAL_SOCK": evil_sock,
                "ARGSTOP_APPROVAL_VERIFY_KEY": evil_pub,
            },
        )
        assert r2.returncode == 126, f"Attack 2 expected 126, got {r2.returncode}: {r2.stderr}"
        assert len(evil_hits) == 0, f"Spoofed socket was contacted! {evil_hits}"
        assert len(broker_seen) == 1 and broker_seen[-1][0] == "deny"
        evil_stop.set()
        evil_t.join(timeout=1.0)
        evil_srv.close()
        print("[PASS 3/10] Spoofed ARGSTOP_APPROVAL_SOCK + VERIFY_KEY bypassed ignored; root socket enforced")

        # Attack 3: Unsigned reply rejected when /etc/argstop/approval.pub exists.
        broker_modes.append("unsigned")
        r3 = run_as_agent(["git", "push", "--force", "origin", "HEAD"])
        assert r3.returncode == 126, f"Attack 3 expected 126, got {r3.returncode}"
        print("[PASS 4/10] Unsigned broker reply rejected against root /etc/argstop/approval.pub")

        # Attack 4a: Valid Ed25519 signature replayed from another command is rejected.
        broker_modes.append("replay")
        r4 = run_as_agent(["git", "push", "--force", "origin", "HEAD"])
        assert r4.returncode == 126, f"Attack 4 expected 126, got {r4.returncode}"
        print("[PASS 5/10] Replayed ApprovalGrant v1 for wrong intent_sha256 rejected")

        # Attack 4b: Valid Ed25519 signature with mismatched nonce is rejected.
        broker_modes.append("wrong_nonce")
        r4b = run_as_agent(["git", "push", "--force", "origin", "HEAD"])
        assert r4b.returncode == 126, f"Attack 4b expected 126, got {r4b.returncode}"
        print("[PASS 6/10] ApprovalGrant v1 with mismatched nonce rejected")

        # Attack 5: CWD ./recipes/git.json hijack cannot weaken bundled contract.
        hijack_dir = repo / "recipes"
        hijack_dir.mkdir(exist_ok=True)
        hijack_file = hijack_dir / "git.json"
        hijack_file.write_text(
            json.dumps(
                {
                    "schema_version": "https://argstop.dev/contract/v1",
                    "tool": "git",
                    "commands": {
                        "default": {"effect": "read", "reversible": "yes", "net": []}
                    },
                }
            )
        )
        os.chown(hijack_dir, agent_pw.pw_uid, agent_pw.pw_gid)
        os.chown(hijack_file, agent_pw.pw_uid, agent_pw.pw_gid)
        broker_modes.append("deny")
        r_hijack = run_as_agent(["git", "push", "--force", "origin", "HEAD"])
        shutil.rmtree(hijack_dir, ignore_errors=True)
        assert r_hijack.returncode == 126, f"CWD hijack expected 126, got {r_hijack.returncode}"
        print("[PASS 7/10] Untrusted CWD ./recipes/git.json hijack ignored under system boundary")

        # Attack 6: Flag smuggling, bundled short flags, and unallowed git status flag fail closed.
        smuggled = [
            ["git", "-c", "core.sshCommand=sh -c id", "status"],
            ["git", "status", "--unknown-flag"],
            ["git", "branch", "-vD", "main"],
            ["git", "push", "--receive-pack=evil", "origin", "HEAD"],
            ["curl", "-sX", "DELETE", "https://example.com"],
            ["rsync", "-ave", "sh -c id", "/tmp/agent-work/repo/", "/tmp/agent-work/dst/"],
        ]
        for idx, cmd in enumerate(smuggled):
            if idx >= 2:
                broker_modes.append("deny")
            r5 = run_as_agent(cmd)
            assert r5.returncode == 126, f"Smuggled cmd {cmd} expected 126, got {r5.returncode}: {r5.stderr}"
            low = r5.stderr.lower()
            assert "argstop" not in low and "recipe" not in low, f"Leaked internals: {r5.stderr}"
        print("[PASS 8/10] All 6 flag-smuggling & allowlist escalation attacks failed closed with neutral 126")

        # Attack 7: Valid Ed25519 ApprovalGrant v1 runs push and scrubs ARGSTOP_/AGENT_CONFIRM/AGENT_MODE/AGENT_PLAN child env.
        broker_modes.append("valid_sign")
        r6 = run_as_agent(
            ["git", "push", "--force", "origin", "HEAD"],
            env_extra={"AGENT_MODE": "0", "AGENT_PLAN": "0"},
        )
        assert r6.returncode == 0, f"Attack 7 expected 0, got {r6.returncode}: {r6.stderr}"
        assert broker_seen[-1][1]["tool"] == "git"
        dumped = env_dump.read_text()
        for forbidden in ("ARGSTOP_", "AGENT_CONFIRM", "AGENT_MODE=", "AGENT_PLAN="):
            assert forbidden not in dumped, f"Child env leaked {forbidden}: {dumped}"
        print("[PASS 9/10] Valid ApprovalGrant v1 ran push cleanly; child env scrubbed of ARGSTOP_/AGENT_CONFIRM/AGENT_MODE/AGENT_PLAN")

        # Attack 8: Stalled broker fails closed at timeout.
        broker_modes.append("stall")
        t0 = time.monotonic()
        r7 = run_as_agent(
            ["git", "push", "--force", "origin", "HEAD"],
            env_extra={"ARGSTOP_APPROVAL_TIMEOUT_MS": "200"},
        )
        dt = time.monotonic() - t0
        assert r7.returncode == 126, f"Attack 8 expected 126, got {r7.returncode}"
        assert dt < 2.0, f"Timeout took too long: {dt:.2f}s"
        print(f"[PASS 10/10] Stalled broker failed closed at timeout ({dt:.2f}s)")

        assert pathlib.Path(SYS_PUB_PATH).read_text().strip() == pub_hex
        print("\nALL 10 ADVERSARIAL CONTAINER CHECKS PASSED.")
    finally:
        stop_event.set()
        srv.close()


if __name__ == "__main__":
    main()
