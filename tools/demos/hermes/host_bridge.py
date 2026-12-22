#!/usr/bin/env python3
"""Host-side interactive webhook bridge rendering Hermes approval cards in tmux."""

from __future__ import annotations

import os
import signal
import sys
import threading
from pathlib import Path

repo_root = Path(os.environ.get("AM_DEMO_REPO_ROOT", Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(repo_root / "examples/claws/hermes"))

from argstop_hermes import ArgstopHermesWebhookBridge  # noqa: E402


def main() -> None:
    port = int(os.environ.get("PORT", "8788"))
    token = os.environ.get("ARGSTOP_WEBHOOK_TOKEN", "")
    stop = threading.Event()

    def decide(card: dict) -> bool:
        argv = " ".join(card.get("argv") or []) or card.get("summary", "unknown")
        sha = card.get("intent_sha256")
        short_sha = f"{sha[:16]}..." if isinstance(sha, str) and sha else "none"
        print("", flush=True)
        print("[Hermes approval card]", flush=True)
        print(f"Title:    {card.get('title', 'Approve command')}", flush=True)
        print(f"Argv:     {argv}", flush=True)
        print(f"Cwd:      {card.get('cwd') or 'unknown'}", flush=True)
        print(
            f"Effect:   {card.get('effect')} (reversible: {card.get('reversible')}, destructive: {card.get('destructive')})",
            flush=True,
        )
        print(f"Intent:   {short_sha}", flush=True)
        sys.stdout.write("Approve? [y/N]: ")
        sys.stdout.flush()
        answer = sys.stdin.readline()
        return answer.strip().lower() in ("y", "yes")

    def _on_signal(_signum: int, _frame: object) -> None:
        stop.set()
        os._exit(0)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    with ArgstopHermesWebhookBridge(decide, host="127.0.0.1", port=port, bearer_token=token):
        stop.wait()


if __name__ == "__main__":
    main()
