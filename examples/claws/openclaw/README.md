# OpenClaw integration

OpenClaw owns chat approvals (Slack, Telegram, Discord, Matrix, Control UI) and container sandboxing (`docker`, `podman`, `openshell`, `ssh`, `crabbox`). Its `exec-approvals.json` rules match command strings before the shell expands them. `argstop` sits below the shell and classifies real `argv` after shell expansion against typed v1 CLI contracts without duplicating OpenClaw's approval UI.

![OpenClaw plugin and webhook approval bridge with argstop](../../../docs/assets/argstop-openclaw-demo.gif)

## What overlaps and what changes

| Layer | Owner | Role |
| --- | --- | --- |
| Chat approval routing and `/approve` cards | OpenClaw Gateway | Prompts the operator once and forwards the decision |
| Container and VM isolation | OpenClaw sandbox backends | Isolates files, network, and processes |
| Contracted CLI subcommands and flags | `argstop-shim` | Enforces real `argv` after shell expansion and verifies Ed25519 `ApprovalGrant` v1 |

Keep `exec-approvals.json` for coarse tool access and uncontracted binaries. Let `argstop-shim` enforce flags on the 20 bundled CLIs (`git`, `gh`, `kubectl`, `aws`, `terraform`, `docker`, and others).

## Install the plugin

This directory is a standalone, zero-dependency OpenClaw plugin package:

- [openclaw.plugin.json](openclaw.plugin.json) declares the plugin manifest and config schema.
- [package.json](package.json) declares the `./plugin.mjs` entrypoint under `openclaw.extensions`.
- [plugin.mjs](plugin.mjs) inlines `classifyViaSocket`, exports a default plugin object (`{ id, name, description, register(api) }`), and exports `createBeforeToolCallHandler`, `formatOpenClawApprovalCard`, `createOpenClawApprovalBridge`, and `registerOpenClawPlugin`.
- [webhook_approver.mjs](webhook_approver.mjs) wraps `createOpenClawApprovalBridge` for standalone webhook testing.

Install directly with one command (writes the plugin to `~/.openclaw/plugins/argstop`, installs shims, creates user keys, and starts the broker):

```bash
argstop setup openclaw --auto-approve local
```

Or install the package into OpenClaw directly:

```bash
openclaw plugins install ./examples/claws/openclaw
openclaw plugins list
```

Set `"manageBroker": true` in `openclaw.plugin.json` if you want OpenClaw's `registerService` lifecycle to start and stop the local `argstop broker` automatically alongside the Gateway, and `"sessionTtlSecs": 300` to cache `"allow-always"` decisions per `(tool, command, cwd)` in the host broker.

1. `before_tool_call` returns OpenClaw's `BeforeToolCallResult` using the broker Unix socket `classify` RPC:
   - `allow`: returns `undefined` so safe reads run without glob allowlists.
   - `deny`: returns `{ block: true, blockReason }` so smuggled flags such as `git -c core.sshCommand=id status` stop immediately.
   - `ask`: returns `undefined` in default `approvalMode: "shim-webhook"` so `argstop-shim` prompts once when the CLI runs. Set `approvalMode: "openclaw-native"` to return `{ requireApproval }` for OpenClaw `/approve` cards instead.
   - Compound shell strings containing pipes, operators, substitutions, or expansions return `undefined` and defer to post-expansion `argstop-shim`.
2. Route `argstop broker --mode webhook` to the bridge's `POST /approve` endpoint with a Bearer token (`crypto.timingSafeEqual` verification, 1 MiB body limit, fail-closed error handling). The broker sends one canonical `card` object (`title`, `severity`, `tool`, `command`, `argv`, `cwd`, `effect`, `reversible`, `destructive`, `network`, `intent_sha256`, `nonce`, `ttl_ms`) so the adapter needs minimal translation. OpenClaw can return `{ approved: true }` or universal decision strings (`"allow"`, `"approve"`, `"allow-once"`, `"allow-always"`, `"auto_approve"`).
3. Control auto-approval from the host with `"autoApprove": "none" | "local" | "reversible" | "all"` in `openclaw.plugin.json` (or `--auto-approve` on `argstop broker` / `argstop exec`). The broker and bridge share the exact same tier rules (`local` allows reversible writes without network egress; `reversible` allows reversible writes with or without network; `delete`, `admin`, irreversible flags, and unknown escalated flags still prompt or deny unless `all` is set).

## Launch OpenClaw with transparent shims

```bash
WEBHOOK_BEARER_TOKEN="replace-me" node examples/claws/openclaw/webhook_approver.mjs

WEBHOOK_BEARER_TOKEN="replace-me" \
argstop exec \
  --mode webhook \
  --webhook-url http://127.0.0.1:8787/approve \
  --webhook-token-env WEBHOOK_BEARER_TOKEN \
  --audit-log /tmp/openclaw-audit.ndjson \
  -- openclaw gateway
```

For OpenClaw's `openshell` sandbox backend, see [NemoClaw and OpenShell](../nemoclaw/README.md). For Hermes Agent, see [Hermes Agent](../hermes/README.md).

## Verify

```bash
cargo build -p argstop -p argstop-shim
node --test examples/claws/node/test_client.mjs
node --test examples/claws/openclaw/test_plugin.mjs
```

Reproduce and re-record the live OpenClaw container demo above (requires Docker, Node.js, Python 3, and either VHS tooling on `PATH` or Nix):

```bash
./tools/record-demo.sh openclaw
```
