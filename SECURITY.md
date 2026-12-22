# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `< 0.2` | No |

## Security boundary

Review [docs/threat-model.md](docs/threat-model.md) before reporting an issue. It documents what `argstop` guarantees (post-expansion enforcement for contracted CLIs, fail-closed flag handling, Ed25519 `ApprovalGrant` verification, and TCB separation between `argstop-shim` and the host broker) as well as non-goals that require an underlying OS sandbox (shell built-ins, arbitrary scripts, filesystem isolation, and network egress).

## Reporting a vulnerability

Report suspected vulnerabilities privately via GitHub Security Advisories:

https://github.com/jpoehnelt/argstop/security/advisories/new

Do not open public issues or pull requests for unpatched security bugs. Include the affected commit or version, reproduction steps, and the security boundary impact.
