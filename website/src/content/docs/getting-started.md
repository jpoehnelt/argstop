---
title: Getting started
description: Install argstop, verify enforcement in 10 seconds, connect Antigravity, Codex, OpenClaw, or Hermes, and tune auto-approve tiers.
---

Stop maintaining CLI permission regexes for every agent. `argstop` enforces one typed CLI contract when commands actually run, after the shell expands variables and scripts. Safe reads such as `git status` and `gh pr view` run directly. Smuggled flags fail closed with exit `126`.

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

Inspect what `argstop` decides for a command before running it:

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

For native claw setups, single sessions, or sandboxes:

| Workflow | Setup | Command you run |
| --- | --- | --- |
| Antigravity native plugin + broker | `argstop setup antigravity --auto-approve local` | Open Antigravity or `agy` |
| OpenClaw plugin + broker | `argstop setup openclaw` | `openclaw gateway` |
| Hermes Agent plugin + broker | `argstop setup hermes` | Launch Hermes Agent |
| Codex CLI rules + broker | `argstop setup codex` | `codex` |
| Single ephemeral session | None | `argstop exec -- agy` |
| Sandboxed session with `srt` | None | `argstop exec --sandbox-srt -- agy` |
| Container or OpenShell sandbox | `COPY --from=ghcr.io/jpoehnelt/argstop-shim:v0.2.0 /usr/local/argstop /usr/local/argstop` | `PATH="/usr/local/argstop/shims:$PATH" <agent>` |

Also installable with `nix profile install github:jpoehnelt/argstop` or Homebrew (`Formula/argstop.rb`).

## Tune approval policy

Control **what auto-approves** separately from **who decides**:

- `--auto-approve none` (default): every confirmation-gated command goes to the broker.
- `--auto-approve local`: auto-approves reversible `write` commands with no network egress.
- `--auto-approve reversible`: auto-approves reversible `write` commands with or without network egress.
- `--auto-approve all`: auto-approves all gated commands while still signing grants and blocking smuggled flags.

For `--mode webhook`, the broker sends a canonical `card` object (`https://argstop.dev/webhook/v1`) and accepts universal decision strings (`allow`, `approve`, `allow-once`, `allow-always`, `auto_approve`), so OpenClaw, Hermes, and custom host controllers plug in with minimal translation. Add `--session-ttl-secs <n>` to cache `allow-always` decisions per `(tool, command, cwd)` in the host broker while still issuing fresh single-use Ed25519 grants.

**Scope boundary:** `argstop` governs contracted CLIs (`git`, `gh`, `kubectl`, `aws`, `terraform`, etc.). Keep an OS sandbox (`OpenShell`, `srt`, Antigravity sandbox, or Docker) underneath for shell built-ins (`rm`, `mv`) and arbitrary `python -c` or `node -e` code.

## Manage contracts

Inspect bundled contracts, classify a command, or scaffold a new contract in `audit` mode:

```bash
argstop contract list
argstop contract describe git
argstop classify -- kubectl delete pod web-1
argstop contract init mytool --out ~/.local/share/argstop/contracts/mytool.yaml
argstop contract audit-summary --log /tmp/audit.ndjson
```

## Export sandbox and agent policies

Compile any v1 contract into native policy files for OpenShell, `srt`, Google Antigravity, or Codex CLI:

```bash
argstop policy derive --target openshell recipes/git.yaml
argstop policy derive --target srt --approval-socket /tmp/am.sock recipes/gh.yaml
argstop policy derive --target antigravity recipes/git.yaml
argstop policy derive --target codex recipes/gh.yaml
```

See the [bundled contracts catalog](../contracts/) for all 20 built-in definitions and [policy derivation](../reference/policy-derive/) for Z3 containment proof details.
