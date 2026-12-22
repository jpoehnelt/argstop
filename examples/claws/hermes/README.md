# Hermes Agent integration

Hermes Agent already ships terminal sandbox backends (`docker`, `modal`, `daytona`, `ssh`, `vercel_sandbox`, and the `HostSandbox` + `ShellPolicy` protocol in `agent/terminal_env_provider.py`), interactive approvals (`approval/gateway_wait.py`), and a guardian LLM (`approval/smart.py`). Its pre-shell checks in `approval/detection/` inspect raw command strings. `argstop` slots underneath to enforce real commands after shell expansion.

![Hermes Agent SandboxedShell and webhook bridge with argstop](../../../docs/assets/argstop-hermes-demo.gif)

## What overlaps and what changes

| Layer | Owner | Role |
| --- | --- | --- |
| Terminal isolation | Hermes `terminal_backends/` | Isolates local, container, SSH, or cloud execution |
| Approval transport and chat cards | Hermes `approval/gateway_wait.py` | Delivers prompts to CLI, Telegram, Discord, Slack, and MCP elicitation |
| Guardian triage | Hermes `approval/smart.py` | Evaluates risk using normalized post-expansion `Intent` fields |
| Contracted CLI subcommands and flags | `argstop-shim` | Blocks smuggled flags and verifies single-use Ed25519 `ApprovalGrant` v1 when the CLI runs |

Keep `approval/detection/` for shell built-ins and uncontracted commands. Use `argstop-shim` so scripts, `sh -c`, variable expansion, and `xargs` cannot bypass CLI flag rules.

## Plugin and adapter API

Install directly with one command (writes the plugin to `~/.hermes/plugins/argstop`, installs shims, creates user keys, and starts the broker):

```bash
argstop setup hermes --auto-approve local
```

Or install as a Python package exposing the `hermes_agent.plugins` entry point (`pyproject.toml`):

```bash
pip install ./examples/claws/hermes
```

Or copy this directory into `~/.hermes/plugins/argstop`:

- [plugin.yaml](plugin.yaml) declares the plugin manifest (`provides_hooks: [pre_tool_call]`).
- [__init__.py](__init__.py) exports `register(ctx)` registering `pre_tool_call`, returning `{"action": "block", "message": ...}` on `deny` and `None` on allow, ask, or compound shell commands.
- [argstop_hermes.py](argstop_hermes.py) uses only Python 3 standard library modules:
  - `ArgstopHostSandbox` implements Hermes's `HostSandbox` and `ShellPolicy` protocol (`prepare`, `accept_cwd`, `prefix`, and `close`). Pass it directly into `terminal_backends.plugin.SandboxedShell`. It installs shims once into an owned `0700` directory (or accepts a root-owned `shims_dir`) and re-prepends `PATH` in `prepare()` so Hermes's login-shell snapshot restoration cannot bypass the shims.
  - `classify_via_socket(socket_path, argv, cwd, auto_approve=...)` sends a zero-fork `classify` RPC to the broker Unix socket.
  - `format_hermes_approval_card(payload)` consumes the broker's canonical `card` object directly (falling back to `intent` for older brokers) and exposes `title`, `severity`, `boundary: "argstop-execve"`, `tool`, `command`, `argv`, `effect`, `reversible`, `destructive`, `network`, `intent_sha256`, and `nonce`.
  - `ArgstopHermesWebhookBridge` runs a local `127.0.0.1` `POST /approve` server with constant-time Bearer token verification (`hmac.compare_digest`), a 1 MiB body limit, optional `auto_approve="none|local|reversible|all"` using the same tier rules as the host broker, universal decision string acceptance (`"allow"`, `"approve"`, `"allow-once"`, `"allow-always"`, `"auto_approve"`), and fail-closed error handling.

## Wire local and remote backends

1. Start the host broker with the Ed25519 private key outside the agent process:

```bash
argstop attest keygen --key-id hermes --out-dir ~/.config/argstop/keys
ARGSTOP_WEBHOOK_TOKEN="replace-me" argstop broker \
  --mode webhook \
  --webhook-url http://127.0.0.1:8788/approve \
  --webhook-token-env ARGSTOP_WEBHOOK_TOKEN \
  --socket /run/argstop/approval.sock \
  --key-file ~/.config/argstop/keys/hermes.ed25519.key
```

2. Attach the sandbox backend:
   - **Local backend:** use `SandboxedShell(ArgstopHostSandbox("/run/argstop/approval.sock", ".../hermes.ed25519.pub"), cwd=..., timeout=30, scratch=..., persistent=False)`.
   - **Docker backend:** bake `argstop-shim` and `hermes.ed25519.pub` into the image using [Dockerfile.sandbox](../nemoclaw/Dockerfile.sandbox) and bind-mount `/run/argstop/approval.sock`.
   - **SSH, Modal, or Daytona backends:** forward `/run/argstop/approval.sock` with `ssh -R` or [socket_relay.py](../nemoclaw/socket_relay.py) so `argstop-shim` keeps talking to a local Unix socket.

See [OpenClaw](../openclaw/README.md) and [NemoClaw and OpenShell](../nemoclaw/README.md) for companion setups.

## Verify

```bash
cargo build -p argstop -p argstop-shim
python3 -m unittest discover -s examples/claws/hermes
```

Reproduce and re-record the live Hermes Agent container demo above (requires Docker, Python 3, and either VHS tooling on `PATH` or Nix):

```bash
./tools/record-demo.sh hermes
```
