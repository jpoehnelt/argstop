---
name: argstop
description: Classify CLI commands, inspect bundled v1 contracts, scaffold new contracts in audit mode, and tune --auto-approve tiers.
---

# argstop

Use `argstop` to check how a contracted CLI command is classified before executing it or when onboarding a new CLI.

## Common commands

- Classify a command (returns `allow`, `ask`, `deny`, or `unclassified` plus MCP annotations):
  `argstop classify -- <tool> <args...>`
- List or inspect bundled v1 contracts (20 CLIs):
  `argstop contract list`
  `argstop contract describe <tool>`
- Scaffold a new contract in `audit` mode:
  `argstop contract init <tool> --out ~/.local/share/argstop/contracts/<tool>.yaml`
- Export Antigravity `command(...)` rules (`Deny > Ask > Allow`):
  `argstop policy derive --target antigravity recipes/<tool>.yaml`

## Auto-approve tiers

- `none` (default): every confirmation-gated command goes to the host broker.
- `local`: auto-approves reversible `write` commands with no network egress.
- `reversible`: auto-approves reversible `write` commands (local or networked).
- `all`: auto-approves all gated commands while still signing grants and blocking smuggled flags.

Hard contract denials and smuggled flags always exit `126` regardless of tier.
