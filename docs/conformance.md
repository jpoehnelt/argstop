# Conformance

Run one conformance corpus directory with `argstop contract test`:

```bash
argstop contract test <corpus-dir>
```

Run all 20 CLI conformance suites from the repository root with a shell loop or `bazel test //...`:

```bash
for tool in git ffmpeg gh curl kubectl todoist bw himalaya docker npm cargo terraform aws gcloud ssh rsync op stripe wrangler psql; do
  argstop contract test "examples/${tool}"
done
```

Each conformance case is a YAML file describing the contract, command, fixture, and expected outcome:

```yaml
name: git status is promptless
contract: ../../recipes/git.yaml
command: [git, status]
env:
  AGENT_MODE: "1"
fixture: git_dirty_repo
expect:
  exit_code: 0
  stdout_contains: "? tracked.txt"
```

The runner executes commands against v1 contracts (`https://argstop.dev/contract/v1`) and supports these built-in test fixtures:

- `git_dirty_repo`
- `git_remote_repo`
- `fake_git_auth_failure`
- `ffmpeg_existing_output`
- `ffmpeg_tiny_wav`
- `fake_gh_auth_failure`
- `fake_kubectl_auth_failure`
- `fake_todoist_auth_failure`
- `fake_bw_auth_failure`
- `fake_himalaya_auth_failure`

Set `skip_if_binary_missing: <tool>` on cases that require a host binary not present in every environment.
