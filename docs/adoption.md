# Adoption

Argstop supports two adoption paths based on whether a CLI changes upstream or runs wrapped behind shims.

## Transparent binary shims

Use `argstop-shim` with v1 contracts (`recipes/*.yaml`) for existing CLIs that cannot change upstream. Each contract declares:

- wrapper prompt-suppression environment variables and error normalization rules (`wrapper`)
- shared defaults for filesystem paths, credentials, network targets, probes, and IO (`defaults`)
- command effects, reversibility, idempotency, allowed flags, and policy rules (`commands`)
- confirmation gates and optional platform binary SHA-256 pins (`binary_sha256`)

Placing `argv[0]` shims (hardlinks with copy fallback) targeting `argstop-shim` first on `PATH` inside an OS sandbox such as OpenShell or a NOCA target VM intercepts every CLI call after shell expansion from the agent, subagents, and helper scripts. `argstop-shim` embeds precompiled JSON contracts at build time, keeping the shim self-contained inside the sandbox.

For local terminals, run `argstop setup antigravity` (or `openclaw`, `hermes`, `codex`) or add `eval "$(argstop setup shell)"` to your shell profile for `agy`, `codex`, `openclaw`, and `hermes`.

To onboard a CLI without a bundled contract, scaffold a starter contract in `enforcement: audit` mode from `--help`, `carapace-spec`, or `clispec` JSON, run with `ARGSTOP_AUDIT_LOG`, and review the summary before switching to `enforcement: enforce`:

```bash
argstop contract init mytool --out ~/.local/share/argstop/contracts/mytool.yaml
argstop contract init --from-carapace mytool.carapace.yaml --out ~/.local/share/argstop/contracts/mytool.yaml
argstop contract init --from-clispec mytool.clispec.json --out ~/.local/share/argstop/contracts/mytool.yaml
argstop contract audit-summary --log /tmp/audit.ndjson
```

See the integration guides for [OpenClaw](../examples/claws/openclaw/README.md), [Hermes Agent](../examples/claws/hermes/README.md), [NemoClaw and OpenShell](../examples/claws/nemoclaw/README.md), and [Terminal agents and Antigravity](../examples/claws/terminal-agents/README.md).

## Native framework support

Long term, new CLIs should expose the contract directly from their command framework. A framework adapter should:

- derive the `https://argstop.dev/contract/v1` contract from command AST metadata
- honor `AGENT_MODE=1` and emit reserved exit codes (`80` to `84`)
- return an `Intent` (`https://argstop.dev/intent/v1`) record when `AGENT_PLAN=1`
- verify `AGENT_CONFIRM` via `ApprovalGrant` v1 when `/etc/argstop/keys.json`, `/etc/argstop/approval.pub`, or `ARGSTOP_APPROVAL_*KEY*` is set

Reference framework adapters included in this repository:

- Rust: `argstop-clap` and `argstop-clap-derive` (`#[derive(ArgStop)]`) built directly on `argstop-core` in [the clap framework adapter](../examples/frameworks/clap/README.md)
- Go: [the Cobra adapter](../examples/frameworks/cobra/README.md)
- Python: [the Typer adapter](../examples/frameworks/typer/README.md)
