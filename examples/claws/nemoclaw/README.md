# NemoClaw and OpenShell integration

NemoClaw runs agents such as OpenClaw and Hermes inside NVIDIA OpenShell sandboxes with Landlock filesystem rules, seccomp profiles, an L7 HTTP proxy, and host-side credential injection. OpenShell restricts paths, syscalls, and hosts. `argstop` governs which subcommands and flags execute inside that boundary, distinguishing `git fetch` from `git push --force` when both talk to `github.com:443`.

![Linux container sandbox with out-of-band host Ed25519 broker](../../../docs/assets/argstop-container-demo.gif)

## Layer responsibilities

| Layer | Owner | Enforces |
| --- | --- | --- |
| Filesystem, syscalls, L7 egress, credentials | OpenShell / NemoClaw | Landlock read-only `/usr` and `/etc`, seccomp, host allowlists, token injection |
| Subcommands, flags, approval grants | `argstop-shim` + host broker | Post-expansion `argv` classification, fail-closed exit `126`, single-use Ed25519 `ApprovalGrant` v1 |
| Runtime drift detection | `argstop attest monitor` | OCSF 1007 events catching unmediated calls (`unmediated_execve`) and undeclared egress |

## 1. Derive a merged OpenShell blueprint policy

Pass `--tools` with a comma-separated list of contracted CLIs and `--approval-socket` to merge filesystem paths, static L7 network rules, and the host broker socket into one OpenShell v1 YAML file:

```bash
argstop policy derive \
  --target openshell \
  --tools git,gh,kubectl \
  --approval-socket /run/argstop/approval.sock \
  > examples/claws/nemoclaw/blueprint.openshell.yaml
```

Lint and prove containment against the operator-owned master boundary [org-boundary.openshell.yaml](../../../policies/org-boundary.openshell.yaml):

```bash
openshell policy lint examples/claws/nemoclaw/blueprint.openshell.yaml
openshell-prover check examples/claws/nemoclaw/blueprint.openshell.yaml \
  --boundary policies/org-boundary.openshell.yaml -o json
```

![OpenShell policy derivation, Z3 prover, and runtime attestation monitor](../../../docs/assets/argstop-openshell-demo.gif)

CI verifies [blueprint.openshell.yaml](blueprint.openshell.yaml) stays in sync, passes Z3 containment (`"result": "within_boundary"`), and verifies its DSSE Ed25519 signature.

## 2. Layer `argstop-shim` into the sandbox image

Pull the published multi-arch OCI shim layer directly in any Dockerfile (zero Rust toolchain required):

```dockerfile
COPY --from=ghcr.io/jpoehnelt/argstop-shim:v0.2.0 /usr/local/argstop /usr/local/argstop
```

[Dockerfile.shim-layer](Dockerfile.shim-layer) defines this `FROM scratch` layer with hardlinked `argv[0]` shims for all 20 bundled CLIs. For local single-arch builds, [Dockerfile.sandbox](Dockerfile.sandbox) installs:

- `argstop-shim` (`0755`, root-owned) under `/usr/local/argstop/bin/argstop-shim`
- hardlinked `argv[0]` shims (`git`, `gh`, `kubectl`) under `/usr/local/argstop/shims`
- only the Ed25519 public key (`0644`) at `/etc/argstop/approval.pub`

Because OpenShell mounts `/usr` and `/etc` read-only under Landlock, the sandboxed agent cannot modify shims, embedded contracts, or the verification key.

## 3. Connect the host broker socket

Choose the transport that matches your runtime:

- **Local Docker, Podman, or OpenShell:** bind-mount the host's `/run/argstop/approval.sock` into the sandbox at `/run/argstop/approval.sock`.
- **SSH-backed sandboxes:** reverse-forward the socket with `ssh -R /run/argstop/approval.sock:/run/argstop/approval.sock`.
- **Remote backends without Unix socket mounts (Modal, Daytona, Kubernetes pods):** run [socket_relay.py](socket_relay.py) as a pure stdlib host/sidecar bridge so `argstop-shim` stays strictly Unix-socket-only:

```bash
# Host side (alongside `argstop broker`)
python3 examples/claws/nemoclaw/socket_relay.py host \
  --listen 127.0.0.1:18443 \
  --unix-socket /run/argstop/approval.sock

# Sandbox sidecar (alongside `argstop-shim`)
python3 examples/claws/nemoclaw/socket_relay.py sandbox \
  --unix-socket /run/argstop/approval.sock \
  --connect 127.0.0.1:18443
```

Route the host broker (`--mode webhook`) into OpenClaw's [approval bridge](../openclaw/README.md) or Hermes's [approval bridge](../hermes/README.md) so operators keep one approval stream.

## Verify

```bash
cargo build -p argstop -p argstop-shim
python3 -m unittest discover -s examples/claws/nemoclaw
```

Reproduce and re-record the live container and OpenShell demos (requires Docker, Python 3, and either VHS tooling on `PATH` or Nix):

```bash
./tools/record-demo.sh container
./tools/record-demo.sh openshell
./tools/record-demo.sh all
```
