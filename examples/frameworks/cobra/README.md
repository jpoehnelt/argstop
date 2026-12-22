# Cobra framework adapter sketch

`argstop_cobra.go` shows how a Go Cobra CLI binds Argstop Spec v1 metadata onto parsed `*cobra.Command` nodes without duplicating argument parsing.

## How it works

1. Call `agentcobra.Bind(cmd, Spec{...})` on each leaf command.
2. Call `agentcobra.Install(rootCmd)` to register `--argstop-contract` and a `PersistentPreRunE` hook that inspects `AGENT_PLAN=1`, `AGENT_MODE=1`, and `AGENT_CONFIRM`.
3. Evaluate confirmation gates against Cobra's already-parsed `cmd` and `args`, so global flags anywhere on the command line resolve accurately.
