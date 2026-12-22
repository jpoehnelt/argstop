# Plan and apply

Mutations can emit a canonical intent record before execution.

The `https://argstop.dev/intent/v1` record splits hashed core execution facts (`IntentCore`) from runtime presentation fields so offline `plan` digests match runtime `run` digests:

- Core hashed fields: `schema_version`, `tool`, `command`, `effect`, `reversible`, `idempotent`, `argv`, `argv_hash`, `env_hash`, `credentials`, `credential_hash`, `state_fingerprint`, optional `stdin_sha256`, `network`, `subprocesses`, optional `binary` digest, `cwd`, and optional `actor`.
- Unhashed fields: MCP `annotations`, plain confirmation `token`, and optional `evidence` from native dry-run execution.

Explicit runtimes (`AGENT_MODE=1`) guard apply with `AGENT_CONFIRM`. If `argv`, piped stdin, environment, remote state, or guarded files change, the canonical `IntentCore` digest changes and execution fails closed.

When `/etc/argstop/keys.json`, `/etc/argstop/approval.pub`, `ARGSTOP_APPROVAL_KEYRING_FILE`, `ARGSTOP_APPROVAL_VERIFY_KEY_FILE`, or `ARGSTOP_APPROVAL_VERIFY_KEY` is configured, `AGENT_CONFIRM` MUST contain a valid Ed25519 `ApprovalGrant` v1 token (`v1.<payload>.<sig>` signed over `argstop.approval.v1:<payload>`), and `argstop` redacts the plain plan token from errors. Without a verification key configured, `intent.token` acts as an unsigned deliberateness check that any process able to run `plan` can compute. Read [the threat model](threat-model.md) for the exact security assumptions.

Transparent `$PATH` shims skip the two-step retry loop by sending canonical v1 request envelopes (containing `intent`, `intent_sha256`, `nonce`, `iat`, and `ttl_ms`) to `/run/argstop/approval.sock` or `ARGSTOP_APPROVAL_SOCK`. Run `argstop broker` on the host side to inspect requests and issue single-use `ApprovalGrant` v1 responses. Before running an approved command, the shim re-checks binary SHA-256 pins and state probes.

`argstop policy admit` compiles a resolved intent or verified DSSE envelope into an OpenShell runtime admission policy:

```bash
argstop policy admit examples/attestation-events/git-push-intent.json
argstop policy admit \
  --public-key examples/attestation-events/example.ed25519.pub \
  examples/attestation-events/git-push-intent.dsse.json
```

Contract policy describes the static boundary of a tool. Intent admission narrows that policy to the endpoints resolved at plan time.

`argstop attest sign` wraps any intent, contract, or policy in a standard DSSE `in-toto` Statement v1 envelope signed with Ed25519, binding `subject[0].digest.sha256` directly to the canonical artifact bytes:

```bash
argstop attest keygen --key-id ci-ed25519 --out-dir /tmp/keys
argstop attest sign \
  --key-id ci-ed25519 \
  --key-file /tmp/keys/ci-ed25519.ed25519.key \
  examples/attestation-events/git-push-intent.json > /tmp/intent.dsse.json
argstop attest verify \
  --public-key /tmp/keys/ci-ed25519.ed25519.pub \
  /tmp/intent.dsse.json
```

`argstop attest verify` fails closed when the DSSE signature, statement type, or `in-toto` subject SHA-256 digest does not match.

`argstop attest check` compares a declared or DSSE-signed intent against observed runtime evidence and emits `https://argstop.dev/attestation/v1` (or OCSF Class `1007` with `type_uid: 100799` under `--format ocsf`):

```bash
argstop attest check \
  --intent examples/attestation-events/git-push-intent.dsse.json \
  --public-key examples/attestation-events/example.ed25519.pub \
  --observed examples/attestation-events/git-push-observed.json
```

Ed25519 DSSE and `KeyringFile` verification let sandboxes, brokers, and verifiers check signed intents and policies using public keys.
