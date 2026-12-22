# Terminal agents and Google Antigravity

This guide covers running `argstop` with Google Antigravity (`agy`), Codex CLI, and other terminal coding harnesses for command-level and flag-level enforcement.

## Shell setup (`agy`, `codex`, `openclaw`, and `hermes`)

Add one line to `~/.zshrc` or `~/.bashrc` so all four terminal agents run through `argstop exec`:

```bash
eval "$(argstop setup shell)"
```

To auto-approve reversible local writes and prompt only on networked, destructive, or admin commands:

```bash
eval "$(argstop setup shell --auto-approve local --mode macos-dialog)"
```

## Google Antigravity (`agy`)

Install the native Antigravity plugin (`plugin.json`, `hooks.json`, `assets/logo.svg`, and `skills/argstop/SKILL.md`) into `~/.gemini/config/plugins/argstop` and start the background broker in one command:

```bash
argstop setup antigravity --auto-approve local
```

Or configure the hook and policy manually with Antigravity's **Request Review** or **Auto** preset:

1. **Hook pre-filter:** `argstop classify --stdin-hook --format antigravity-hook` reads Antigravity's `PreToolUse` stdin JSON and emits:
   - `{"decision": "auto_approve"}` for safe reads (and writes matched by `--auto-approve`)
   - `{"decision": "deny", "reason": "Blocked by argstop contract"}` for smuggled flags and hard denials
   - `{"decision": "ask", "reason": "..."}` for confirmation-gated calls
   - `{}` for non-shell tools, compound shell operators, or `$VAR` expansions so enforcement defers to `argstop-shim` after shell expansion

   Add `--auto-approve local` (or `reversible` / `all`) to match your broker policy:

   ```bash
   argstop classify --stdin-hook --format antigravity-hook --auto-approve local
   ```

2. **Policy export:** generate Antigravity `command(...)` rules (`Deny > Ask > Allow`) from any v1 contract:

   ```bash
   argstop policy derive --target antigravity recipes/git.yaml
   ```

   Keep `argstop-shim` on `PATH` (via `argstop exec -- agy`) so indirect calls inside scripts and `sh -c` stay enforced after expansion.

## Codex CLI

Export Starlark `.rules` for Codex CLI `execpolicy`:

```bash
argstop policy derive --target codex recipes/gh.yaml > ~/.codex/rules/gh.rules
codex execpolicy check --rules ~/.codex/rules/gh.rules -- gh repo view org/repo
```

Starlark prefix rules cannot parse intervening global flags such as `gh -R org/repo`. Keep `argstop-shim` on `PATH` (via `argstop exec -- codex`) for enforcement after shell expansion.

## Compose with `srt`

`srt` blocks Unix domain sockets unless listed in `network.allowUnixSockets`. Generate a valid `srt` settings JSON file from a v1 contract:

```bash
argstop policy derive \
  --target srt \
  --approval-socket /tmp/am.sock \
  recipes/gh.yaml > ~/.srt-settings.json
```

Or pass `--sandbox-srt` to `argstop exec` to merge `allowedDomains` from every shimmed contract and allow the ephemeral approval socket automatically:

```bash
argstop exec --sandbox-srt --mode macos-dialog -- agy
```

## Onboard a new CLI with audit-to-enforce

Scaffold a starter v1 contract in `enforcement: audit` mode from `--help`, a `carapace-spec` file, or a `clispec` JSON schema:

```bash
argstop contract init mytool --out ~/.local/share/argstop/contracts/mytool.yaml
argstop contract init --from-carapace mytool.carapace.yaml --out ~/.local/share/argstop/contracts/mytool.yaml
argstop contract init --from-clispec mytool.clispec.json --out ~/.local/share/argstop/contracts/mytool.yaml
```

Run your claw with `--audit-log /tmp/audit.ndjson`, review observed usage and unmatched commands, tighten destructive entries, then pass `--enforce` or edit `enforcement: enforce`:

```bash
argstop contract audit-summary --log /tmp/audit.ndjson
```
