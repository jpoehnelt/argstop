#!/usr/bin/env python3
"""Live 2-line Story Bar viewer for VHS terminal demos."""

from __future__ import annotations

import json
import os
import signal
import sys
import time


def _render(data: dict) -> str:
    badge = str(data.get("badge", "")).strip()
    title = str(data.get("title", "")).strip()
    subtitle = str(data.get("subtitle", "")).strip()
    line1 = (
        f"\033[1;38;2;11;17;23;48;2;20;184;166m {badge} \033[0m  "
        f"\033[1;38;2;248;250;252m{title}\033[0m"
    )
    line2 = f"\033[38;2;203;213;225m{subtitle}\033[0m"
    return f"\033[H\033[2J\033[3J{line1}\r\n{line2}"


def main() -> None:
    if len(sys.argv) != 2:
        sys.stderr.write("usage: caption_bar.py <caption.json>\n")
        sys.exit(2)

    path = sys.argv[1]
    stop = False

    def _on_signal(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    sys.stdout.write("\033[?25l")
    sys.stdout.flush()

    last_raw: str | None = None
    try:
        while not stop:
            try:
                if os.path.exists(path):
                    with open(path, "r", encoding="utf-8") as f:
                        raw = f.read()
                    if raw and raw != last_raw:
                        data = json.loads(raw)
                        sys.stdout.write(_render(data))
                        sys.stdout.flush()
                        last_raw = raw
            except (OSError, json.JSONDecodeError):
                pass
            time.sleep(0.04)
    finally:
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
