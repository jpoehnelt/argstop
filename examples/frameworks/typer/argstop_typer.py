"""Reference Python AST-native adapter for Typer or Click CLI trees."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Callable

CONTRACT_SCHEMA_V1 = "https://argstop.dev/contract/v1"
INTENT_SCHEMA_V1 = "https://argstop.dev/intent/v1"
EXIT_CONFIRMATION_REQUIRED = 82


@dataclass
class CommandMeta:
    name: str
    effect: str
    reversible: str
    idempotent: bool | None = None
    requires_confirmation: bool = False
    static_net: list[str] = field(default_factory=list)
    host_handles: list[str] = field(default_factory=list)
    state_fn: Callable[[dict[str, Any]], str] | None = None

    def to_spec(self) -> dict[str, Any]:
        spec: dict[str, Any] = {
            "effect": self.effect,
            "reversible": self.reversible,
            "net": [{"kind": "static", "endpoint": ep} for ep in self.static_net],
        }
        if self.idempotent is not None:
            spec["idempotent"] = self.idempotent
        if self.requires_confirmation:
            spec["requires_confirmation"] = True
            spec["plan"] = {"mode": "native", "args": ["AGENT_PLAN=1"]}
        if self.host_handles:
            spec["credentials"] = {"host_handles": list(self.host_handles)}
        return spec


class ArgStopApp:
    """Binds Argstop Spec v1 contracts to a command table without shell parsing."""

    def __init__(self, tool: str, version: str = "0.1.0") -> None:
        self.tool = tool
        self.version = version
        self._commands: dict[str, CommandMeta] = {}

    def command(
        self,
        name: str,
        *,
        effect: str = "read",
        reversible: str = "yes",
        idempotent: bool | None = None,
        confirm: bool = False,
        static_net: list[str] | None = None,
        host_handles: list[str] | None = None,
        state_fn: Callable[[dict[str, Any]], str] | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        meta = CommandMeta(
            name=name,
            effect=effect,
            reversible=reversible,
            idempotent=idempotent,
            requires_confirmation=confirm,
            static_net=list(static_net or []),
            host_handles=list(host_handles or []),
            state_fn=state_fn,
        )
        self._commands[name] = meta

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            fn._argstop_meta = meta  # type: ignore[attr-defined]
            return fn

        return decorator

    def export_contract(self) -> dict[str, Any]:
        return {
            "schema_version": CONTRACT_SCHEMA_V1,
            "tool": self.tool,
            "contract_version": self.version,
            "commands": {name: meta.to_spec() for name, meta in self._commands.items()},
        }

    def evaluate(
        self,
        command_name: str,
        parsed_params: dict[str, Any],
        argv: list[str],
        env: dict[str, str] | None = None,
    ) -> tuple[str, int, str]:
        env_map = os.environ if env is None else env
        meta = self._commands[command_name]
        state_fp = meta.state_fn(parsed_params) if meta.state_fn else "stateless"
        creds = {"env": [], "host_handles": list(meta.host_handles)}
        idempotent = meta.idempotent if meta.idempotent is not None else (meta.effect == "read")

        argv_hash = _sha256_json(argv)
        env_hash = _sha256_json({})
        cred_hash = _sha256_json(creds)
        core = {
            "schema_version": INTENT_SCHEMA_V1,
            "tool": self.tool,
            "command": command_name,
            "effect": meta.effect,
            "reversible": meta.reversible,
            "idempotent": idempotent,
            "argv": argv,
            "argv_hash": argv_hash,
            "env_hash": env_hash,
            "credentials": creds,
            "credential_hash": cred_hash,
            "state_fingerprint": state_fp,
            "network": list(meta.static_net),
        }
        digest = _sha256_json(core)
        intent = {**core, "token": digest[:16]}

        if env_map.get("AGENT_PLAN") == "1":
            return ("plan", 0, json.dumps(intent, indent=2))

        if env_map.get("AGENT_MODE") == "1" and meta.requires_confirmation:
            supplied = env_map.get("AGENT_CONFIRM", "")
            enforce_signed = bool(env_map.get("ARGSTOP_APPROVAL_VERIFY_KEY"))
            if not supplied or (not enforce_signed and supplied != intent["token"]):
                err: dict[str, Any] = {
                    "code": "confirmation_required",
                    "retryable": False,
                    "remediation": (
                        "signed Ed25519 ApprovalGrant required"
                        if enforce_signed
                        else "command requires plan confirmation; rerun with AGENT_CONFIRM=<token>"
                    ),
                }
                if not enforce_signed:
                    err["token"] = intent["token"]
                return ("deny", EXIT_CONFIRMATION_REQUIRED, json.dumps(err))

        return ("proceed", 0, "")


def _sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


if __name__ == "__main__":
    app = ArgStopApp("repo-cli", "0.1.0")

    @app.command("status", effect="read", reversible="yes", idempotent=True)
    def status() -> None:
        pass

    @app.command(
        "push",
        effect="write",
        reversible="partial",
        confirm=True,
        static_net=["https://github.com"],
        host_handles=["git-credential"],
    )
    def push(remote: str, branch: str) -> None:
        pass

    if "--argstop-contract" in sys.argv:
        print(json.dumps(app.export_contract(), indent=2))
