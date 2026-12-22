# Argstop specification v1.0

Edition: `2026-12`

This specification defines the Agent Userland Contract format, deterministic CLI execution semantics, cryptographic approval protocol, and attestation bindings for agent runtimes.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document carry the meanings described in RFC 2119.

## Profiles and conformance levels

Implementations declare conformance against four orthogonal profiles:

- **Profile A (CLI runtime):** parses `Contract` v1 documents, resolves commands and flags, honors `AGENT_MODE=1`, `AGENT_PLAN=1`, and `AGENT_CONFIRM`, derives `Intent` v1 records, and emits reserved exit codes (`80` to `84`).
- **Profile B (Approval and attestation):** verifies Ed25519 `ApprovalGrant` v1 tokens and `KeyringFile` rotations, signs and verifies DSSE `in-toto` Statement v1 envelopes, and emits OCSF Class `1007` findings (`type_uid: 100799`).
- **Profile C (Wrapper and shim):** dispatches `argv[0]` shims on `PATH`, strips output-shaping injections in transparent mode, enforces strict discovery precedence, scrubs control environment variables from child processes, preserves binary or piped IO, and fails closed with exit `126`.
- **Profile D (Host enforcement and telemetry):** derives OpenShell v1 policies, runs an out-of-band Unix socket approval broker, and checks observed `execve`, `connect`, and `write` NDJSON logs against signed intents.

Compliance progresses across three levels:

- **L0 agent-safe:** promptless, non-blocking execution with deterministic exit codes. Conforms to Profile A runtime safety rules (`wrapper.env`, `io.tty: forbid`, exit normalization).
- **L1 agent-native:** Profile A plus typed schemas, dry-run or plan support, `Intent` v1 emission, MCP `ToolAnnotations`, and `ApprovalGrant` v1 confirmation gates.
- **L2 policy-bound:** Profile A, Profile B, and Profile D, with Ed25519 DSSE-signed artifacts, static and admission OpenShell policies verified by Z3 containment proofs, binary SHA-256 pins, and conformance coverage.

## Versioned schemas

Every serialized artifact carries an HTTPS schema URI under `argstop.dev`. Bundled schemas live under [schemas](../schemas/contract.schema.json):

- Contract: `https://argstop.dev/contract/v1` ([contract.schema.json](../schemas/contract.schema.json))
- Intent: `https://argstop.dev/intent/v1` ([intent.schema.json](../schemas/intent.schema.json))
- Attestation verdict: `https://argstop.dev/attestation/v1` ([attestation.schema.json](../schemas/attestation.schema.json))
- Webhook approval card and decision: `https://argstop.dev/webhook/v1` ([webhook.schema.json](../schemas/webhook.schema.json))
- DSSE envelope: [dsse.schema.json](../schemas/dsse.schema.json)
- Classification output: `https://argstop.dev/classification/v1`
- Binary pin lockfile: `https://argstop.dev/pins/v1`
- Keyring file: `https://argstop.dev/keyring/v1`
- Drift report: `https://argstop.dev/drift/v1`
- Intent diff: `https://argstop.dev/diff/v1`
- Telemetry monitor report: `https://argstop.dev/monitor/v1`
- Audit log record: `https://argstop.dev/audit/v1`
- Tool inventory: `https://argstop.dev/tools/v1`

Consumers MUST reject unknown top-level contract fields (`additionalProperties: false` in JSON Schema and `#[serde(deny_unknown_fields)]` in Rust).

## Unified contract format

A `Contract` document unifies native framework contracts and wrapped legacy tool contracts:

- `schema_version`: MUST equal `https://argstop.dev/contract/v1`.
- `tool`: canonical command name.
- `contract_version`, optional `tool_version`, and optional `binary_sha256` platform digest map (`<os>-<arch>` or `any`).
- `enforcement`: `enforce` (default, blocks unmatched or policy-denied commands) or `audit` (records and permits unblocked paths when `enforce` is disabled).
- `defaults`: shared command fields (`filesystem`, `credentials`, `subprocesses`, `net`, `state_probes`, `rules`, `io`) merged into every command.
- `probes`: named map of `Probe` entries referenced by `state_probes` and probe-backed `NetTarget` resolvers (`kind: exec`, `kind: file_hash`, or `kind: file_meta`).
- `commands`: map of command names (`status`, `repo.delete`, `default` catch-all for single-command binaries) to `CommandSpec` definitions.
- `wrapper`: optional legacy wrapper metadata (`real_binary`, `flags`, `normalize`, `env`, `errors`). Native framework CLIs omit `wrapper`.

Each `CommandSpec` declares:

- `effect`: `read`, `write`, `delete`, or `admin`.
- `reversible`: `yes`, `partial`, or `no`.
- `idempotent`: optional boolean override. When omitted, `idempotentHint` defaults to `effect == read`.
- `requires_confirmation`: boolean flag gating execution on explicit confirmation.
- `io`: `IoSpec` declaring `stdin` (`none` or `pipe`), `stdout` (`buffered`, `stream`, or `binary`), and `tty` (`forbid` or `allow`).
- `plan`: `PlanSpec` (`mode` of `none`, `native`, or `synthesized`, plus `args`).
- `net`: optional array of typed `NetTarget` objects (`kind: static` with optional `l7_rules`, `kind: arg` with `url` or `host_arg`, or `kind: probe`).
- `allowed_flags` and `allowed_flags_mode` (`escalate`, `strict`, or `open`).
- `rules`: list of `PolicyRule` entries pairing a predicate (`kind: flag`, `kind: env_prefix`, or `kind: path_exists`) with monotonic escalations (`effect`, `reversible`, `idempotent`, `requires_confirmation`, `confirm_inject`).
- `inject` and `confirm_inject`: flags injected in explicit contract mode or confirmation mode. Transparent shims strip output-shaping flags such as `--json` or `--porcelain=v2` while preserving safety flags such as `--dry-run`.

## Contract discovery and precedence

When resolving a tool contract in Profile C or Profile A without an explicit `--contract` file:

1. System contracts under root-owned non-writable `/etc/argstop/contracts` and `$XDG_DATA_DIRS` directories MUST take precedence over user directories.
2. When a trusted system boundary is active (`/run/argstop/approval.sock` or `/etc/argstop/approval.pub` is root-owned), runtimes MUST ignore `$HOME` user contracts, `$ARGSTOP_RECIPES`, and working-directory files.
3. Runtimes MUST NOT implicitly read relative `./recipes` in the working directory unless the caller passes `--recipes` explicitly.
4. Shims and discovery tooling MAY fall back to precompiled bundled contracts built into the binary.
5. `argstop contract discover <tool>` resolves this order and with `--probe-binary` MAY inspect a binary for an embedded contract or `--argstop-contract` output outside trusted system boundaries.

When `locate_real_binary` resolves the wrapped binary from `PATH`, it MUST skip `argstop-shim`, `argstop`, and hardlinks, copies, or symlinks targeting them to prevent infinite recursion.

## Command resolution and lexer rules

Command resolution inspects real `argv` after shell expansion:

1. Strip declared global value flags and bare global flags specified in `wrapper.flags` (`scope: global`). Undeclared global flags appearing before the subcommand token MUST cause fail-closed denial.
2. Match the longest command key in `commands`, or fall back to `default` when declared. Unmatched commands MUST fail with `policy_denied` (`81`) in contract mode or exit `126` in transparent shim mode when `enforcement` is `enforce`.
3. Refuse invocations where an interrupting option precedes a deeper subcommand token when a nested command key exists.
4. Lex flags using per-flag `takes_value` and `single_dash_word` metadata up to `--`, detecting exact options, `--opt=val` assignments, and bundled POSIX short-flag clusters.
5. Normalize aliased flags via `wrapper.normalize` before computing `argv_hash`.
6. Apply matching `PolicyRule` escalations monotonically and enforce `allowed_flags` according to `allowed_flags_mode`.

## Intent v1 and canonical hashing

`argstop plan` and runtime classification build an `Intent` (`https://argstop.dev/intent/v1`) splitting hashed core fields (`core`) from runtime presentation fields:

- Hashed core fields (`IntentCore`): `schema_version`, `tool`, `command`, `effect`, `reversible`, `idempotent`, `argv`, `argv_hash`, `env_hash`, `credentials`, `credential_hash`, `state_fingerprint`, `stdin_sha256` (when stdin bytes are piped), `network`, `subprocesses`, `binary`, `cwd`, and optional `actor`.
- Unhashed fields on `Intent`: MCP `annotations`, plain confirmation `token`, and optional `evidence` from native dry-run execution.

Both offline `plan` and runtime `run` compute `intent_core_digest` as lowercase hex SHA-256 of RFC 8785 canonical JSON over `IntentCore`. Excluding `evidence` and `annotations` guarantees that an offline `plan` digest matches the runtime execution digest.

Every classified intent carries MCP `ToolAnnotations`:

- `readOnlyHint`: `effect == "read"`
- `destructiveHint`: `effect` is `delete` or `admin`, or `effect == "write"` with `reversible == "no"`
- `idempotentHint`: declared `idempotent` value when set, otherwise `effect == "read"`
- `openWorldHint`: resolved `network` list is non-empty

`argstop classify -- <tool> <args...>` emits `Classification` (`https://argstop.dev/classification/v1`) with `decision` (`allow`, `ask`, `deny`, or `unclassified`) and exits `0` for valid classifications including `unclassified`.

## Approval protocol and key rotation

Protected executions that require confirmation use `ApprovalGrant` v1 tokens in `v1.<b64url(payload)>.<b64url(ed25519_sig)>` compact format:

- `payload` contains JSON fields `v` (`1`), `keyid`, `intent_sha256`, `nonce` (random hex per request or empty for offline tokens), `iat`, `exp`, and `max_uses`.
- Ed25519 signing and verification operate strictly over the domain-separated ASCII message `argstop.approval.v1:<b64url(payload)>`.
- Keys are loaded from root-owned non-writable `/etc/argstop/keys.json` (`https://argstop.dev/keyring/v1`) or `/etc/argstop/approval.pub`, falling back outside trusted system boundaries to `ARGSTOP_APPROVAL_KEYRING_FILE`, `ARGSTOP_APPROVAL_VERIFY_KEY_FILE`, or `ARGSTOP_APPROVAL_VERIFY_KEY`.
- Brokers MUST bind approved replies to the request `intent_sha256` and `nonce` and redeem single-use nonces against replay within the TTL window.
- Before executing a gated command after approval, the runtime MUST re-check `binary_sha256` pins and state probes. State or binary changes invalidate the grant and fail closed.

Before invoking the wrapped binary, `argstop-shim` and `argstop` MUST scrub `ARGSTOP_*`, `AGENT_CONFIRM`, `AGENT_MODE`, and `AGENT_PLAN` from child process environments. Child termination by signal maps to exit code `128 + signal`.

## Claw broker protocol v1

Host brokers expose one protocol shared across terminal agents and claws so adapters require minimal translation:

- **Auto-approve tiers (`--auto-approve`):** `none` (default), `local` (allows `effect <= write`, `reversible != no`, and empty `network`), `reversible` (allows `effect <= write` and `reversible != no`), and `all` (allows any confirmation-gated command while still signing and logging). Hard contract denials and smuggled flags NEVER reach the broker. Unrecognized flags on `allowed_flags` commands under `escalate` or `strict` modes MUST escalate to `reversible: no` so `local` and `reversible` never auto-approve them.
- **Socket `classify` RPC:** send `{"op": "classify", "argv": [...], "cwd": "...", "auto_approve": "local"}` over the broker Unix socket (one newline-delimited JSON line). `auto_approve` is optional and overrides the broker default for that classification query only; it MUST NOT relax execution enforcement.
- **Canonical webhook payload (`https://argstop.dev/webhook/v1`):** `argstop broker --mode webhook` POSTs `v: 1`, `intent`, `intent_sha256`, `nonce`, `ttl_ms`, `summary`, and a normalized `card` object (`title`, `summary`, `severity`, `tool`, `command`, `argv`, `cwd`, `effect`, `reversible`, `destructive`, `network`, `intent_sha256`, `nonce`, `ttl_ms`).
- **Universal response tokens:** brokers approve when `approved === true` or case-insensitive `decision` is one of `allow`, `approve`, `allow-once`, `allow-always`, or `auto_approve`. Any other value, error, or timeout fails closed.
- **Optional session-scoped caching (`--session-ttl-secs`):** when non-zero, an `allow-always` decision (or `a`/`always` in interactive mode) MAY cache `(tool, command, cwd)` in the host broker for that TTL window. Even on a cache hit, the broker MUST mint a fresh single-use `ApprovalGrant` v1 (`max_uses: 1`) bound to the current request's exact `intent_sha256` and `nonce`.

## Explicit contract errors

When `AGENT_MODE=1`, structured JSON errors written to stderr map to reserved exit codes:

```text
80 auth_required
81 policy_denied
82 confirmation_required
83 rate_limited
84 invalid_agent_contract
```

When verification keys are active, errors redact the plain confirmation `token` field. In transparent shim mode (`AGENT_MODE` unset or `--transparent`), denials exit neutrally with `126` and never print contract metadata to stderr.

## Standards composition

- **Model Context Protocol (MCP):** `annotations` fields map directly onto MCP `ToolAnnotations` hints.
- **NVIDIA OpenShell (`v0.1.13`):** `argstop policy derive` and `argstop policy admit` emit OpenShell v1 `filesystem_policy`, `landlock`, `process`, and `network_policies` (including L7 `rules` on static targets) verifiable with `openshell policy lint` and `openshell-prover check`.
- **in-toto DSSE v1:** `argstop attest sign` and `argstop attest verify` bind `subject[0].digest.sha256` to the canonical bytes of JSON payloads or exact UTF-8 bytes of YAML policies and omit non-standard envelope fields.
- **OCSF Class `1007` (Process Activity):** `argstop attest check --format ocsf` emits Schema-aligned Process Activity records with `class_uid: 1007`, `type_uid: 100799`, epoch millisecond `time`, severity mapping, `enrichments` carrying intent digests and violations, and no `unmapped` block.
