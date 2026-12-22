# Roadmap

## v0.1

- Git plan and apply flow, JSON schemas, and conformance fixtures.
- OpenShell adapter and per-intent admission policies.
- Contracts and normalization sketches for `git`, `ffmpeg`, `gh`, `curl`, `kubectl`, `todoist`, `bw`, and `himalaya`.
- Signed artifact and attestation commands plus `argstop-clap` starter adapter.

## v0.2

- Split minimal safe-Rust `argstop-shim` from host `argstop` control plane via shared `argstop-core`.
- Asymmetric Ed25519 approval keys and DSSE `in-toto` Statement v1 envelopes.
- Transparent `argv[0]` `$PATH` shims, built-in Unix socket `argstop broker`, and root-vs-agent Docker adversarial tests.
- Expanded to 20 bundled CLI contracts, MCP `ToolAnnotations`, binary SHA-256 pinning, Z3 `openshell-prover` CI checks, and Bazel builds.

## v1.0 (current)

- Formalized Spec v1.0 (`2026-12`) with `https://argstop.dev/{contract,intent,classification,attestation,pins,drift,keyring}/v1` URIs, RFC 2119 profiles (A, B, C, D), and conformance levels (L0, L1, L2).
- Unified strict `Contract` v1 (`wrapper`, `defaults`, `probes`, `NetTarget`, `PolicyRule`, `IoSpec`, `enforcement`) across all 20 bundled recipes and 4 native manifests, with declarative `git` L7 HTTP rules in OpenShell derivation.
- Hardened contract discovery precedence (no implicit working-directory `./recipes` loading, root-owned `/etc/argstop/contracts` lock when trusted boundary is active), child scrubbing of `AGENT_MODE` and `AGENT_PLAN`, and `ArgStopShim` recursion guards.
- Split `IntentCore` hashed digest from unhashed `evidence` so offline `plan` grants match runtime `run` execution, added `ApprovalGrant` v1 (`nonce`, `iat`, `exp`, `max_uses`, `keyid`) with `KeyringFile` rotation and post-approval TOCTOU rechecks.
- Added streamed stdio, binary stdout, stdin SHA-256 binding, and `128 + signal` exits.
- Bound `in-toto` DSSE `subject[0]` digests cleanly without non-standard fields and aligned `attest check --format ocsf` with OCSF Class `1007` (`type_uid: 100799`, `time`, `enrichments`, zero `unmapped`).
- Added `argstop-clap-derive` (`#[derive(ArgStop)]`), AST-walking `argstop-clap`, and Go Cobra and Python Typer adapters.
- Added zero-build GitHub Releases (4 OS and arch targets with SLSA build provenance), SHA-256 verified `install.sh`, and `cargo-binstall` metadata.
- Added `argstop setup <antigravity|openclaw|hermes|codex>`, `argstop setup shell`, `argstop exec` (with `--sandbox-srt` and `ARGSTOP_AUDIT_LOG`), broker `--mode webhook`, socket `op: "classify"` RPC, multi-target `policy derive` (`openshell`, `srt`, `antigravity`, `codex`, `gemini`), `contract init` (`--help`, `--from-carapace`, `--from-clispec`), `contract audit-summary`, and hardlinked shims with inode and digest self-checks.

## Next

- Signed OCI sandbox tool image bundling verified upstream binaries, hardlinked shims, `binary_sha256` pins, and OpenShell policies.
- Standalone `spec/v1.0/` directory freeze with complete JSON Schemas and language-agnostic golden test vectors.
- Optional `MIT OR Apache-2.0` dual license and `libargstop` C-ABI crate for in-process Go, Python, Node, and C embedding.
