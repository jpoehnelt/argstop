# argstop

`argstop` checks the subcommands and flags an AI agent passes to a CLI.

If you allow every command that starts with `git branch`, you've also allowed `git branch -D topic`. That deletes the local branch even if you haven't merged it.

The [Git contract](recipes/git.yaml) lets the agent list branches and requires approval to delete one. The same rules apply when a script calls Git through `PATH` because `argstop` checks the arguments after the shell expands variables.

## Install

The macOS and Linux installer checks the download against [SHA256SUMS.txt](https://github.com/jpoehnelt/argstop/releases/latest/download/SHA256SUMS.txt). It installs `argstop` and `argstop-shim` in `~/.local/bin` by default.

```bash
curl -fsSL https://raw.githubusercontent.com/jpoehnelt/argstop/main/install.sh | sh
```

If the installer prints an `export PATH` command, run it in your shell.

## Check a command

Run `classify` in a Git repository. It prints JSON without running the command you pass after `--`.

```bash
argstop classify -- git branch
argstop classify -- git branch -D topic
argstop classify -- git -c color.ui=never branch
```

Look for the `decision` field in each result.

| Command | Decision | Why |
| --- | --- | --- |
| `git branch` | `allow` | Git lists local branches. |
| `git branch -D topic` | `ask` | The `-D` flag deletes a branch. |
| `git -c color.ui=never branch` | `deny` | The contract rejects the global `-c` flag, even for a color setting. |

To see what the agent sees, run the last command with `exec`.

```bash
argstop exec -- git -c color.ui=never branch
```

The shim prints `git: permission denied` and exits with status `126` before Git starts. To list branches without color, use the flag on `branch` itself.

```bash
argstop exec -- git branch --no-color
```

![Terminal demo of argstop checking Git commands](docs/assets/argstop-cli-demo.gif)

## Connect your agent

`argstop exec` puts a shim ahead of each supported CLI on the agent's `PATH`. The shim checks the arguments and asks the broker for approval when the contract requires it.

An agent that can run `/usr/bin/git` directly can skip the shim. Use an [OS sandbox](docs/threat-model.md) to restrict direct access to binaries, files, and the network.

Start a single Codex session with `argstop exec`.

```bash
argstop exec -- codex
```

To wrap Antigravity (`agy`), Codex, OpenClaw, and Hermes in Bash or Zsh, add this line to `~/.bashrc` or `~/.zshrc`.

```bash
eval "$(argstop setup shell)"
```

Open a new shell and start your agent as usual. The shell functions change how you launch the agent. Running `git` yourself still uses your original `PATH`.

## Documentation

- [Browse CLI contracts](https://jpoehnelt.github.io/argstop/contracts/) or list them with `argstop contract list`.
- [Configure approvals](https://jpoehnelt.github.io/argstop/getting-started/#tune-approval-policy) or inspect the available modes with `argstop exec --help`.
- [Connect terminal agents](examples/claws/terminal-agents/README.md), [OpenClaw](examples/claws/openclaw/README.md), or [Hermes](examples/claws/hermes/README.md).
- [Run the shim in a container with OpenShell](examples/claws/nemoclaw/README.md).
- [Add a contract to your CLI](docs/adoption.md) or [export a sandbox policy](docs/policy-derive.md).
- [Read the specification](docs/spec.md) and [threat model](docs/threat-model.md).

## Build and test

```bash
cargo build --workspace
cargo test --workspace
bazel test //...
./tools/adversarial_e2e.sh
```
