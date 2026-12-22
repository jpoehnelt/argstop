"""Invoke the real Hermes Agent plugin hook and SandboxedShell in the demo container."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile

import argstop
from argstop import ArgstopHostSandbox
from terminal_backends.plugin import SandboxedShell


class _DemoPluginContext:
    def __init__(self) -> None:
        self.hooks: dict[str, object] = {}

    def register_hook(self, name: str, fn: object) -> None:
        self.hooks[name] = fn


def run_hook(command: str) -> int:
    ctx = _DemoPluginContext()
    argstop.register(ctx)
    hook = ctx.hooks["pre_tool_call"]
    verdict = hook(tool_name="terminal", args={"command": command, "cwd": os.getcwd()})
    if isinstance(verdict, dict) and verdict.get("action") == "block":
        print(f"pre_tool_call -> BLOCK: {verdict['message']}")
        return 126
    print("pre_tool_call -> pass")
    return 0


def run_shell(command: str) -> int:
    scratch = tempfile.mkdtemp(prefix="h-")
    sandbox = ArgstopHostSandbox(
        os.environ["ARGSTOP_APPROVAL_SOCK"],
        os.environ["ARGSTOP_APPROVAL_VERIFY_KEY_FILE"],
        shims_dir="/usr/local/argstop/shims",
    )
    try:
        shell = SandboxedShell(
            sandbox,
            cwd=os.getcwd(),
            timeout=30,
            scratch=scratch,
            persistent=False,
        )
        result = shell.execute(command, cwd=os.getcwd())
        output = (result.get("output") or "").rstrip("\n")
        if output:
            print(output)
        return int(result.get("returncode", 1))
    finally:
        if "shell" in locals():
            shell.cleanup()
        sandbox.close()
        shutil.rmtree(scratch, ignore_errors=True)


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] not in ("hook", "shell"):
        print("usage: python3 /opt/demo_hermes.py <hook|shell> <command>", file=sys.stderr)
        return 2
    mode, command = sys.argv[1], " ".join(sys.argv[2:])
    return run_hook(command) if mode == "hook" else run_shell(command)


if __name__ == "__main__":
    raise SystemExit(main())
