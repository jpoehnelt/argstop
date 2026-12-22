# Google Antigravity plugin

Install the native `argstop` plugin into `~/.gemini/config/plugins/argstop` and start the local broker:

```bash
argstop setup antigravity --auto-approve local
```

Or copy this directory directly to `~/.gemini/config/plugins/argstop` and reload plugins in Antigravity.

## Contents

- [plugin.json](plugin.json): Plugin metadata (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`).
- [hooks.json](hooks.json): `PreToolUse` hook running `argstop classify --stdin-hook --format antigravity-hook` on `run_command`.
- [skills/argstop/SKILL.md](skills/argstop/SKILL.md): Skill for classifying commands, inspecting contracts, and scaffolding new CLIs.
- [assets/logo.svg](assets/logo.svg): Square plugin icon.

To pair with shell-level post-expansion enforcement for `agy` CLI sessions, also run `eval "$(argstop setup shell)"`. For Codex CLI and other terminal agents, see [Terminal agents and Antigravity](../terminal-agents/README.md).
