# Native clap adapter

`argstop-clap` and `argstop-clap-derive` derive unified `https://argstop.dev/contract/v1` contracts and `ApprovalGrant` v1 `plan` and `confirm` enforcement directly from a `clap` command tree.

## Build and test

Run the crate unit tests and Bazel checks:

```bash
cargo test -p argstop-clap
bazel test //examples/frameworks/clap/...
```

## Export and validate the contract

Print the contract derived from `#[derive(ArgStop)]` and `clap::Command` metadata in `src/bin/demo_cli.rs` and verify it with `argstop`:

```bash
cargo run -p argstop-clap --bin demo_cli -- --argstop-contract > /tmp/repo-cli.contract.yaml
cargo run -- contract lint /tmp/repo-cli.contract.yaml
cargo run -- contract schema contract --validate /tmp/repo-cli.contract.yaml
cargo run -- policy derive /tmp/repo-cli.contract.yaml
```

## Enforce `AGENT_PLAN` and `AGENT_CONFIRM`

Plan a confirmation-gated command, then rerun it with a matching confirmation token or `ApprovalGrant` v1 signature:

```bash
AGENT_MODE=1 AGENT_PLAN=1 cargo run -p argstop-clap --bin demo_cli -- push origin main
```

When `AGENT_MODE=1` is active without a valid `AGENT_CONFIRM` value, `demo_cli` exits `82` (`confirmation_required`) and emits structured JSON on stderr. When `/etc/argstop/keys.json`, `/etc/argstop/approval.pub`, `ARGSTOP_APPROVAL_KEYRING_FILE`, `ARGSTOP_APPROVAL_VERIFY_KEY_FILE`, or `ARGSTOP_APPROVAL_VERIFY_KEY` is configured, `demo_cli` requires an `ApprovalGrant` v1 token (`v1.<payload>.<sig>` signed over `argstop.approval.v1:<payload>`) and redacts the plain plan token from stderr.

See also the reference adapters for [Go Cobra](../cobra/README.md) and [Python Typer](../typer/README.md).
