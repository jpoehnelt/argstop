# argstop

Stop maintaining CLI permission regexes for every agent. `argstop` enforces one typed CLI contract when commands actually run, after the shell expands variables and scripts, across Google Antigravity (`agy`), Codex CLI, OpenClaw, Hermes Agent, and OpenShell. Safe reads such as `git status` and `gh pr view` run directly. Smuggled flags such as `git -c ...` fail closed with exit `126`. Your broker or claw configures what auto-approves, prompts, or denies.

Pair `argstop` with an OS sandbox or computer-use runtime such as NVIDIA OpenShell, NOCA, or `srt`. The sandbox isolates files, hosts, and VMs. `argstop` governs which subcommands and flags run inside that boundary.

![argstop CLI demo](docs/assets/argstop-cli-demo.gif)

## Install

Install prebuilt binaries with SHA-256 checksum verification:

```bash
curl -fsSL https://raw.githubusercontent.com/jpoehnelt/argstop/main/install.sh | sh
```

To install with `cargo-binstall`:

```bash
cargo binstall argstop
```

## Try it

Inspect what `argstop` decides for a command:

```bash
argstop classify -- git push --force origin HEAD
```

The JSON output includes `"decision": "ask"`, `"effect": "write"`, `"reversible": "no"`, `"network": ["github.com:443"]`, canonical SHA-256 hashes (`argv_hash`, `env_hash`, `credential_hash`, `state_fingerprint`), and MCP `annotations` (`destructiveHint: true`, `openWorldHint: true`).

Run live checks with `argstop exec`. Click Deny on the fourth command so `git` does not push:

```bash
argstop exec -- git status --short
argstop exec -- git -c core.sshCommand=id status
argstop exec --mode deny-all -- git push --force origin HEAD
argstop exec -- git push --force origin HEAD
```

Inside a managed session, the agent sees normal tool output and exit code `126` on denials:

```text
$ git status --short
?? draft.rs
[exit=0]

$ git -c core.sshCommand=id status
git: permission denied
[exit=126]

$ git push --force origin HEAD   # denied
git: operation requires approval and was denied
[exit=126]

$ git push --force origin HEAD   # approved
Everything up-to-date
[exit=0]
```

## Connect your agent

Add one line to `~/.zshrc` or `~/.bashrc` so `agy`, `codex`, `openclaw`, and `hermes` run through `argstop`:

```bash
eval "$(argstop setup shell)"
```

Then run `agy`, `codex`, `openclaw`, or `hermes` as usual. Your interactive shell `PATH` stays unchanged.

To pair with Auto mode by auto-approving reversible local writes while prompting on networked, destructive, or admin commands:

```bash
eval "$(argstop setup shell --auto-approve local --mode macos-dialog)"
```

For single sessions, native claw setup, sandboxes, or custom tool lists:

| Workflow | Setup | Command you run |
| --- | --- | --- |
| Antigravity native plugin + broker | `argstop setup antigravity --auto-approve local` | Open Antigravity or `agy` |
| OpenClaw plugin + broker | `argstop setup openclaw` | `openclaw gateway` |
| Hermes Agent plugin + broker | `argstop setup hermes` | Launch Hermes Agent |
| Codex CLI rules + broker | `argstop setup codex` | `codex` |
| Single ephemeral session | None | `argstop exec -- agy` |
| Sandboxed session with `srt` | None | `argstop exec --sandbox-srt -- agy` |
| Container or OpenShell sandbox | `COPY --from=ghcr.io/jpoehnelt/argstop-shim:v0.2.0 /usr/local/argstop /usr/local/argstop` | `PATH="/usr/local/argstop/shims:$PATH" <agent>` |

Install via `install.sh`, `cargo binstall argstop`, `nix profile install github:jpoehnelt/argstop`, or Homebrew (`Formula/argstop.rb`).

Check status, stop the background broker, or uninstall any claw setup:

```bash
argstop setup status
argstop setup stop
argstop setup antigravity --uninstall
```

## Approval policy and claw control

`argstop-shim` sends each confirmation-gated command to the host broker over a Unix socket and waits for a signed `ApprovalGrant` v1 response. Control policy in two orthogonal dimensions:

1. **What auto-approves (`--auto-approve`):** `none` (default), `local` (reversible `write` calls with no network egress), `reversible` (reversible `write` calls with or without network), or `all` (all gated commands, still signed and audited). Hard contract denials and smuggled flags always exit `126`, and unknown flags on `allowed_flags` commands escalate as irreversible so `local` and `reversible` never auto-approve them.
2. **Who decides the rest (`--mode`):**

| Environment | Mode flag | Behavior |
| --- | --- | --- |
| macOS desktop (default) | `--mode macos-dialog` | Opens a macOS dialog with the command, flags, working directory, and Deny and Approve buttons |
| Terminal or tmux pane | `--mode interactive` | Prompts `Approve? [y/N]` in the broker terminal (default for `argstop exec` on Linux) |
| OpenClaw, Hermes, Slack, or CI | `--mode webhook --webhook-url <url>` | Posts the canonical `card` and intent JSON; accepts `{"approved": true}` or `{"decision": "allow-once"}` |
| Local policy script | `--mode exec --policy-cmd <cmd>` | Runs your command with the intent JSON on stdin and approves on exit `0` |
| Unattended deny | `--mode deny-all` | Denies every gated command immediately |
| Unattended allow | `--mode allow-all` | Approves every gated command immediately while still signing and logging |

Every claw adapter shares the same canonical `card` webhook payload (`https://argstop.dev/webhook/v1`) and `auto_approve` tier (`autoApprove` in OpenClaw's plugin config, `auto_approve` on Hermes's webhook bridge, `--auto-approve` on the broker and classify RPC), and the broker accepts universal decision strings (`allow`, `approve`, `allow-once`, `allow-always`, `auto_approve`). Pass `--session-ttl-secs <n>` so `"allow-always"` caches `(tool, command, cwd)` in the host broker while still minting a fresh single-use signed `ApprovalGrant` v1 for every call. The sandboxed agent never holds the signing key or webhook token.

Pass `--mode`, `--auto-approve`, and `--session-ttl-secs` to `argstop setup <claw|shell>`, `argstop exec`, or `argstop broker`.

## Scope boundary

`argstop` governs contracted CLIs (`git`, `gh`, `kubectl`, `aws`, `terraform`, `stripe`, `wrangler`, `psql`, and the rest of the 20 bundled contracts, plus custom YAML contracts). Keep an OS sandbox (`OpenShell`, `srt`, Antigravity sandbox, or Docker) underneath for shell built-ins (`rm`, `mv`), arbitrary scripts (`python -c`, `node -e`), filesystem isolation, and network egress rules.

## Manage contracts

Inspect bundled contracts, classify a command, or scaffold a contract in `audit` mode:

```bash
argstop contract list
argstop contract describe git
argstop classify -- kubectl delete pod web-1
argstop contract init mytool --out ~/.local/share/argstop/contracts/mytool.yaml
argstop contract audit-summary --log /tmp/audit.ndjson
```

Twenty contracts ship bundled (`argstop contract list` prints the current set): `aws`, `bw`, `cargo`, `curl`, `docker`, `ffmpeg`, `gcloud`, `gh`, `git`, `himalaya`, `kubectl`, `npm`, `op`, `psql`, `rsync`, `ssh`, `stripe`, `terraform`, `todoist`, and `wrangler`.

## How it works

```text
agent runs: git push --force origin main
      |
      v  (PATH shim)
argstop-shim --> checks bundled or system contract
      |
      +-- safe read (git status) --------------> runs /usr/bin/git
      +-- smuggled or unmatched (-c ...) ------> exit 126 (neutral)
      +-- gated (git push --force) ------------> Unix socket --> host broker / claw
                                                                   |
                                                       signed ApprovalGrant v1
                                                                   v
                                                            runs /usr/bin/git
```

Two binaries split the runtime and control plane:

- `argstop-shim` runs from the agent `PATH`. It embeds precompiled JSON contracts, verifies Ed25519 approval grants, scrubs `ARGSTOP_*` environment variables, and runs the real binary.
- `argstop` runs on the host to serve the approval broker, compile policies, sign artifacts with Ed25519, lint contracts, and check attestations.

This design enforces five security controls for agent CLI execution:

| Control | How `argstop` enforces it |
| --- | --- |
| Above proposes, below decides | The agent runs normal CLIs while `argstop-shim` and the host broker decide outside the agent |
| Authoritative policy below the boundary | Contracts live in root-owned `/etc/argstop/contracts` or compiled into `argstop-shim` and ignore workspace overrides |
| Check every effect | `argstop-shim` parses real `argv` after shell expansion and classifies every call as `read`, `write`, `delete`, or `admin` |
| Just-in-time access | Gated commands require a single-use, short-lived Ed25519 `ApprovalGrant` v1 bound to the exact intent hash and nonce |
| Isolation and recovery | `argstop policy derive` exports OpenShell, `srt`, Antigravity, and Codex policies while `argstop attest monitor` audits observed execution |

## Contracts and policy export

Each v1 contract (`https://argstop.dev/contract/v1`) classifies subcommands and flags as `read`, `write`, `delete`, or `admin`:

```yaml
schema_version: https://argstop.dev/contract/v1
tool: git
commands:
  status:
    effect: read
    reversible: 'yes'
    net: []
  reset:
    effect: write
    reversible: partial
    net: []
    rules:
      - when: { kind: flag, match_flags: [--hard] }
        then: { effect: delete, reversible: 'no', requires_confirmation: true }
  push:
    effect: write
    reversible: partial
    requires_confirmation: true
```

Compile any contract into native sandbox or agent policy files:

```bash
argstop policy derive --target openshell recipes/git.yaml
argstop policy derive --target srt --approval-socket /tmp/am.sock recipes/gh.yaml
argstop policy derive --target antigravity recipes/git.yaml
argstop policy derive --target codex recipes/gh.yaml
```

## Guides and reference

Read the guides for agent integrations, framework adapters, and protocol details:

- **Agents:** [Terminal agents and Antigravity](examples/claws/terminal-agents/README.md), [OpenClaw](examples/claws/openclaw/README.md), [Hermes Agent](examples/claws/hermes/README.md), and [NemoClaw and OpenShell](examples/claws/nemoclaw/README.md).
- **CLI frameworks:** [Rust clap](examples/frameworks/clap/README.md), [Go Cobra](examples/frameworks/cobra/README.md), [Python Typer](examples/frameworks/typer/README.md), and [the adoption guide](docs/adoption.md).
- **Spec and security:** [Specification v1.0](docs/spec.md), [threat model](docs/threat-model.md), [plan and apply](docs/plan-apply.md), [policy derivation](docs/policy-derive.md), [conformance](docs/conformance.md), and [roadmap](docs/roadmap.md).

## Build from source

Build the workspace and run the Cargo, Bazel, and container security test suites:

```bash
cargo build --workspace
bazel test //...
cargo test --workspace
./tools/adversarial_e2e.sh
```
