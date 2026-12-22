# Threat model

Argstop is a contract and binary-mediation layer, not a kernel sandbox. This page states what its gates protect against, what they do not, and how a runtime strengthens them. If a claim here and a claim elsewhere in the docs disagree, follow this page.

## Control model

Argstop separates action proposal from policy enforcement across five controls aligned with NVIDIA's [computer-use security model](https://research.nvidia.com/ai-security/five-controls-help-keep-computer-use-agents-within-scope):

1. **Above proposes, below decides:** the agent runs ordinary CLI binaries. `argstop-shim` and the out-of-band host `argstop broker` make the allow or deny decision outside the model and agent runtime.
2. **Authoritative policy below the boundary:** contracts, Ed25519 verification keys, and the approval socket live in root-owned paths (`/etc/argstop`, `/run/argstop`) or compiled into `argstop-shim`. When a system boundary is active, user and workspace overrides do not apply.
3. **Check every effect:** `argstop-shim` lexes post-expansion `argv`, bundled short flags, and global flags at `execve`. Every command maps to `read`, `write`, `delete`, or `admin` with MCP `ToolAnnotations` and optional binary SHA-256 pins.
4. **Just-in-time access:** confirmation-gated actions require a single-use, short-lived Ed25519 `ApprovalGrant` v1 bound to `intent_sha256` and a per-request `nonce`, with post-approval pin and state checks before execution.
5. **Isolation and recovery:** OS sandboxes such as OpenShell, NOCA target VMs, and `srt` isolate filesystems and networks, while `argstop policy derive` and `argstop attest monitor` enforce least-privilege boundaries and immutable audit trails.

Inside computer-use runtimes such as [NVIDIA NOCA](https://github.com/NVIDIA/NOCA), where `terminal_controller` executes shell commands in a persistent target-user Bash session, placing `argstop-shim` first on the target `PATH` adds per-subcommand and per-flag enforcement beneath coarse tool approvals.

## What the gates protect against

The plan and apply flow, `ApprovalGrant` v1 verification, fail-closed lexing, and strict discovery precedence stop both accidents and local approval spoofing inside an unprivileged sandbox:

- **Unplanned mutations:** guarded commands stop at `confirmation_required` (`82`) or neutral `126` until an approval exists.
- **Stale or replayed approvals:** `ApprovalGrant` v1 binds `intent_sha256` (RFC 8785 canonical JSON over `IntentCore`), request `nonce`, `iat`, `exp`, `max_uses`, and `keyid`. Single-use nonces stop cross-request replay, and post-approval pin and state checks stop TOCTOU drift between approval and execution.
- **Contract shadowing from untrusted workspaces:** `bundled.rs` never implicitly reads `./recipes` from the current working directory. When a trusted system boundary is active, root-owned `/etc/argstop/contracts` and `$XDG_DATA_DIRS` lock out `$HOME` overrides and `ARGSTOP_RECIPES`.
- **Argv and flag smuggling:** invocations matching no contract entry fail closed under `enforcement: enforce`, undeclared global flags such as `git -c` fail closed, bundled POSIX short-flag clusters and `--opt=val` forms are expanded with flag arity and single-dash word rules, and unknown flags on allowlisted commands escalate according to `allowed_flags_mode`.
- **Recursive self-invocation and environment leaks:** `locate_real_binary` skips `argstop-shim`, `argstop`, and hardlinks, copies, or symlinks targeting them, while child execution scrubs `ARGSTOP_*`, `AGENT_CONFIRM`, `AGENT_MODE`, and `AGENT_PLAN`.

## What the gates do not protect against

**The shim is voluntary without PATH and sandbox enforcement.** Nothing in `argstop-shim` stops an agent that ignores `PATH` from invoking `/usr/bin/git` directly unless OS containment (such as OpenShell, mount permissions, or `no_new_privs` plus restricted binaries) enforces it. Making the shim mandatory is the OS sandbox job.

**Unsigned `AGENT_CONFIRM` tokens are not secrets.** Without a configured Ed25519 verification key or keyring, `intent.token` is an unkeyed SHA-256 prefix over the canonical intent core. Any process that can run `plan` can compute it, so unsigned tokens check deliberateness rather than authorization.

**Contracts and unwrapped binaries are trusted unless pinned.** A contract that declares the wrong effect or omits a flag produces inaccurate intents. Setting `binary_sha256` on a contract binds execution to an exact binary digest per platform (`argstop contract digest` computes it), refusing shadowed or modified binaries with `policy_denied`.

## Trusted computing base split

The workspace separates the privileged host CLI from the unprivileged shim runtime:

- **`argstop-shim` (small TCB in agent `PATH`):** links pure safe-Rust lexing, Ed25519 verification, and compiled JSON contracts built into `argstop-core`.
- **`argstop` (root or host control plane):** owns YAML parsing, key generation, DSSE signing, broker execution, OpenShell policy derivation, conformance testing, and telemetry monitoring. Inside `examples/adversarial-sandbox/Dockerfile`, `/usr/local/sbin/argstop` is installed mode `0700` owned by root while `/usr/local/bin/argstop-shim` (`0755`) is readable by the agent UID.

## Asymmetric Ed25519 approval and key rotation

When root-owned `/etc/argstop/keys.json`, root-owned `/etc/argstop/approval.pub`, `ARGSTOP_APPROVAL_KEYRING_FILE`, `ARGSTOP_APPROVAL_VERIFY_KEY_FILE`, or `ARGSTOP_APPROVAL_VERIFY_KEY` is configured:

- Every `AGENT_CONFIRM` value in explicit contract mode (`AGENT_MODE=1`) MUST be an `ApprovalGrant` v1 token (`v1.<b64url(payload)>.<b64url(sig)>`) signed over `argstop.approval.v1:<b64url(payload)>`, and stderr redacts the plain plan token.
- Every broker JSON response (`{"approved": true, "grant": "v1...."}`) MUST carry a valid `ApprovalGrant` v1 signature matching `intent_sha256` and the request `nonce` within `[iat, exp]`.
- `KeyringFile` (`https://argstop.dev/keyring/v1`) supports zero-downtime key rotation using `keyid`, `not_before`, `not_after`, and `revoked` entries. Only the broker holds private keys (`--key-file` on `argstop broker`). Placing public keys or keyrings inside the sandbox never grants signing authority.

## Out-of-band approval socket

When trusted `/run/argstop/approval.sock`, `ARGSTOP_APPROVAL_SOCK`, or `ARGSTOP_APPROVAL_CMD` is configured, `argstop-shim` sends a canonical v1 request envelope containing `intent`, `intent_sha256`, `nonce`, `iat`, and `ttl_ms` before executing confirmation-gated commands.

To block local spoofing from inside the same shell:

- On Unix, if `/run/argstop/approval.sock` is a socket inside a root-owned non-writable directory, `argstop-shim` uses that socket exclusively and ignores `ARGSTOP_APPROVAL_SOCK` and `ARGSTOP_APPROVAL_CMD`.
- Likewise, root-owned non-writable `/etc/argstop/keys.json` or `/etc/argstop/approval.pub` takes precedence over `ARGSTOP_APPROVAL_*` verification environment variables.
- Socket reads, writes, and callback commands fail closed after `ARGSTOP_APPROVAL_TIMEOUT_MS` milliseconds (default `120000`). Set `ARGSTOP_APPROVAL_TIMEOUT_MS=0` for asynchronous workflows so gated commands fail immediately without blocking.
- Verify root socket precedence, root-only host CLI isolation, `ApprovalGrant` v1 signature and nonce replay rejection, CWD recipe-hijack resistance, flag smuggling checks, env scrubbing, and timeout behavior inside a Linux container with `./tools/adversarial_e2e.sh`.

## Continuous boundary verification

Four automated controls detect drift across policies, containers, upstream CLIs, and live telemetry:

- **Master boundary and intent escalation gates:** OpenShell Z3 checks verify every derived policy against [the CODEOWNERS-protected master boundary](../policies/org-boundary.openshell.yaml), and `tools/check_intent_escalation.sh` catches unreviewed risk increases across contract edits.
- **Boot canary:** container entrypoints can run `argstop-shim canary --shims-dir <dir> --pins <pins.json> --require-system-boundary` before launching an agent to fail closed if root ownership, binary digests, or deny rules break.
- **Upstream CLI drift monitor:** `argstop contract drift --recipes recipes` (scheduled weekly in `.github/workflows/boundary-monitor.yml`) compares installed `--help` flags and `argstop contract pin` digests against bundled contracts.
- **Live runtime attestation monitor:** `argstop attest monitor --intents-dir <dir> --observer-log <ndjson>` correlates kernel `execve`, `connect`, and `write` NDJSON events with signed intents through `argstop attest check --format ocsf` to flag unmediated executions, undeclared egress, and writes on `read` intents.

## Residual risks

- Command resolution is flag-lexer token matching rather than a full reimplementation of each wrapped CLI grammar. Commands with `allowed_flags` lists escalate unrecognized flags when `allowed_flags_mode` is `escalate` (the default) or deny them under `strict`.
- Error normalization uses stderr regular expressions that can drift across upstream tool versions and locales.
- State and network probes (`kind: exec` and probe-backed `NetTarget`) execute the underlying tool with the same filesystem authority as the shim.
