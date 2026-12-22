# Policy derivation

Derive static sandbox policies and claw rule files from any v1 contract (recipe YAML or manifest YAML), and admission policies from a resolved intent or DSSE envelope:

```bash
argstop policy derive --target openshell recipes/git.yaml
argstop policy derive --target openshell --tools git,gh,kubectl --approval-socket /run/argstop/approval.sock
argstop policy derive --target srt --approval-socket /tmp/am.sock recipes/gh.yaml
argstop policy derive --target codex recipes/gh.yaml
argstop policy derive --target antigravity recipes/git.yaml
argstop policy derive --target gemini recipes/git.yaml
argstop policy admit examples/attestation-events/git-push-intent.json
```

Pass one or more contract paths or `--tools <comma-separated-list>` to merge multiple contracts into a single OpenShell, `srt`, Antigravity, Codex, or Gemini policy. Adding `--approval-socket <path>` appends the host broker socket to `filesystem_policy.read_write` (OpenShell) or `network.allowUnixSockets` (`srt`).

For Google Antigravity (`agy`), `--target antigravity` emits `command(...)` rules grouped under `# Allow` and `# Ask` matching Antigravity's `Deny > Ask > Allow` precedence. Pair it with the `PreToolUse` hook (`argstop classify --stdin-hook --format antigravity-hook`) and `argstop-shim` on `PATH` so variable expansions and indirect shell scripts are caught after expansion.

The OpenShell adapter outputs:

- `version: 1`
- `filesystem_policy`
- `landlock`
- `process`
- `network_policies`, when the contract declares static endpoints in `defaults.net` or command `net` (`kind: static`, including optional HTTP `l7_rules`)

`recipes/git.yaml` resolves remotes via `kind: probe`, so its static OpenShell policy emits `network_policies: {}`. `examples/manifests/git.manifest.yaml` declares static GitHub HTTPS endpoints with declarative L7 HTTP rules, and `argstop policy admit` narrows resolved intents to concrete endpoints.

The `gh`, `todoist`, `bw`, `docker`, `npm`, `cargo`, `gcloud`, `op`, `stripe`, and `wrangler` policies emit static API and registry egress from their contracts. `ffmpeg`, `curl`, `kubectl`, `himalaya`, `terraform`, `aws`, `ssh`, `rsync`, and `psql` emit filesystem and process policies at contract level because their network destinations are empty, argument-derived (`kind: arg`), or probe-derived (`kind: probe`).

`argstop policy admit` accepts either a plain `https://argstop.dev/intent/v1` file or a DSSE `in-toto` envelope verified with `--public-key`.

CI downloads verified OpenShell `v0.1.13` (`openshell` and `openshell-prover`) binaries, lints [the operator-owned master boundary](../policies/org-boundary.openshell.yaml), and runs Z3 SMT containment proofs across every derived policy:

```bash
openshell policy lint policies/org-boundary.openshell.yaml
for tool in git ffmpeg gh curl kubectl todoist bw himalaya docker npm cargo terraform aws gcloud ssh rsync op stripe wrangler psql; do
  argstop policy derive "recipes/${tool}.yaml" > "${tool}.openshell.yaml"
  openshell policy lint "${tool}.openshell.yaml"
  openshell-prover check "${tool}.openshell.yaml" --boundary policies/org-boundary.openshell.yaml -o json
done
argstop policy derive examples/manifests/gh.manifest.yaml > gh-manifest.openshell.yaml
argstop policy admit examples/attestation-events/git-push-intent.json > git-push-intent.openshell.yaml
openshell policy lint gh-manifest.openshell.yaml
openshell-prover check gh-manifest.openshell.yaml --boundary policies/org-boundary.openshell.yaml -o json
openshell policy lint git-push-intent.openshell.yaml
openshell-prover check git-push-intent.openshell.yaml --boundary policies/org-boundary.openshell.yaml -o json
```

These checks prove policy syntax and Z3 boundary containment offline. A weekly workflow in `.github/workflows/boundary-monitor.yml` also checks upstream CLI `--help` flags and binary digests via `argstop contract drift`.
