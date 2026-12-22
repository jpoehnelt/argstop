"""Hermes Agent plugin entrypoint for argstop."""

from __future__ import annotations

from .argstop_hermes import (
    ArgstopHermesWebhookBridge,
    ArgstopHostSandbox,
    classify_via_socket,
    format_hermes_approval_card,
    make_pre_tool_call_hook,
    matches_auto_approve_tier,
    register,
    split_simple_argv,
)

__all__ = [
    "ArgstopHermesWebhookBridge",
    "ArgstopHostSandbox",
    "classify_via_socket",
    "format_hermes_approval_card",
    "make_pre_tool_call_hook",
    "matches_auto_approve_tier",
    "register",
    "split_simple_argv",
]
