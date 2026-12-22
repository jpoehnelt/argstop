use crate::artifact::{
    AttestFormat, attest_paths, diff_intent_paths, generate_ed25519_keypair,
    intent_from_path_verified, monitor_telemetry, sign_path_dsse_in_toto, to_ocsf_event,
    verify_path,
};
use crate::broker::{
    BrokerAutoApprove, BrokerConfig, BrokerMode, default_broker_socket_path, run_broker,
};
use crate::conformance::run_conformance;
use crate::contract_io::{
    lint_contract_path, list_available_contracts, load_contract_or_tool, load_contract_path,
    resolve_contract,
};
use crate::drift::run_drift_check;
use crate::exec_cmd::{ExecConfig, resolve_shim_binary, run_exec};
use crate::init_contract::{
    init_contract_from_carapace, init_contract_from_clispec, init_contract_from_help,
    summarize_audit_log,
};
use crate::policy::{PolicyTarget, derive_openshell_intent_policy, derive_policy_merged};
use crate::schema::{SchemaName, schema_str, validate_path};
use crate::setup_cmd::{
    ClawTarget, SetupClawConfig, run_setup_claw, run_setup_shell, run_setup_status, run_setup_stop,
};
use anyhow::{Result, anyhow};
use argstop_core::bundled::{load_json_contract, xdg_data_contracts_dirs};
use argstop_core::contract::{
    AutoApproveTier, EnforcementMode, ErrorCode, INVALID_AGENT_CONTRACT, PINS_SCHEMA_V1,
    POLICY_DENIED, error_json,
};
use argstop_core::engine::{
    RunOptions, classify_argv, current_platform, default_shims_dir, install_shims,
    locate_real_binary, plan_result, print_result, resolve_binary_info, run_canary,
    run_result_with_options, status_shims, uninstall_shims,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ClassifyFormat {
    Json,
    AntigravityHook,
}

#[derive(Parser)]
#[command(name = "argstop")]
#[command(
    version,
    about = "Agent Userland Contracts, sandbox policy derivation, Ed25519 broker, and DSSE attestation."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command through a contract (accepts a file path or bundled tool name).
    Run {
        #[arg(long, alias = "recipe")]
        contract: PathBuf,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        transparent: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Emit a canonical plan intent for an invocation.
    Plan {
        #[arg(long, alias = "recipe")]
        contract: PathBuf,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Classify an invocation with MCP annotations, effect, network, and binary digest.
    Classify {
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "json")]
        format: ClassifyFormat,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long)]
        stdin_hook: bool,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Run a command or claw with ephemeral PATH shims, Ed25519 keys, and an approval broker.
    Exec {
        #[arg(long, value_enum)]
        mode: Option<BrokerMode>,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long, default_value_t = 0)]
        session_ttl_secs: u64,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        webhook_token_env: Option<String>,
        #[arg(long)]
        policy_cmd: Option<String>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        verify_key_file: Option<PathBuf>,
        #[arg(long)]
        shim_bin: Option<PathBuf>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        all_tools: bool,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(long)]
        sandbox_srt: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Manage transparent PATH shims (`argv[0]`) and boot canaries.
    Shim {
        #[command(subcommand)]
        command: ShimCommands,
    },
    /// Configure persistent claw plugins, rules, or shell wrappers so agents work without `exec`.
    Setup {
        #[command(subcommand)]
        command: SetupCommands,
    },
    /// Run an out-of-band Unix socket approval broker signing intents with Ed25519.
    Broker {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long, default_value = "default")]
        key_id: String,
        #[arg(long, value_enum, default_value = "interactive")]
        mode: BrokerMode,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long, default_value_t = 0)]
        session_ttl_secs: u64,
        #[arg(long)]
        policy_cmd: Option<String>,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        webhook_token_env: Option<String>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        max_requests: Option<usize>,
        #[arg(long)]
        socket_mode: Option<String>,
        /// Suppress broker_listening and approval_decision JSON logs on stderr.
        #[arg(long)]
        quiet: bool,
    },
    /// Derive sandbox or claw policies and diff intent escalations.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Lint, inspect, pin, schema-check, test conformance, or monitor CLI drift.
    Contract {
        #[command(subcommand)]
        command: ContractCommands,
    },
    /// Manage Ed25519 keys, DSSE in-toto signatures, and OCSF runtime attestation.
    Attest {
        #[command(subcommand)]
        command: AttestCommands,
    },
}

#[derive(Subcommand)]
enum SetupCommands {
    /// Install the native Google Antigravity plugin and start a background user broker.
    Antigravity {
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
        #[arg(long, value_enum)]
        mode: Option<BrokerMode>,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long, default_value_t = 0)]
        session_ttl_secs: u64,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        webhook_token_env: Option<String>,
        #[arg(long)]
        policy_cmd: Option<String>,
        #[arg(long)]
        shim_bin: Option<PathBuf>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        all_tools: bool,
        #[arg(long)]
        uninstall: bool,
    },
    /// Install the OpenClaw plugin package and start a background user broker.
    Openclaw {
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
        #[arg(long, value_enum)]
        mode: Option<BrokerMode>,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long, default_value_t = 0)]
        session_ttl_secs: u64,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        webhook_token_env: Option<String>,
        #[arg(long)]
        policy_cmd: Option<String>,
        #[arg(long)]
        shim_bin: Option<PathBuf>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        all_tools: bool,
        #[arg(long)]
        uninstall: bool,
    },
    /// Install the Hermes Agent plugin package and start a background user broker.
    Hermes {
        #[arg(long)]
        plugin_dir: Option<PathBuf>,
        #[arg(long, value_enum)]
        mode: Option<BrokerMode>,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long, default_value_t = 0)]
        session_ttl_secs: u64,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        webhook_token_env: Option<String>,
        #[arg(long)]
        policy_cmd: Option<String>,
        #[arg(long)]
        shim_bin: Option<PathBuf>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        all_tools: bool,
        #[arg(long)]
        uninstall: bool,
    },
    /// Write merged Codex Starlark execpolicy rules and start a background user broker.
    Codex {
        #[arg(long)]
        rules_file: Option<PathBuf>,
        #[arg(long, value_enum)]
        mode: Option<BrokerMode>,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long, default_value_t = 0)]
        session_ttl_secs: u64,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        webhook_token_env: Option<String>,
        #[arg(long)]
        policy_cmd: Option<String>,
        #[arg(long)]
        shim_bin: Option<PathBuf>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        all_tools: bool,
        #[arg(long)]
        uninstall: bool,
    },
    /// Print POSIX/zsh/bash wrapper functions for terminal claws.
    Shell {
        #[arg(long)]
        tools: Option<String>,
        #[arg(long, value_enum)]
        mode: Option<BrokerMode>,
        #[arg(long, value_enum, default_value = "none")]
        auto_approve: BrokerAutoApprove,
        #[arg(long, default_value_t = 0)]
        session_ttl_secs: u64,
    },
    /// Show status of user shims, keys, broker socket, and installed claw integrations.
    Status,
    /// Stop the background user broker started by `argstop setup`.
    Stop,
}

#[derive(Subcommand)]
enum ShimCommands {
    /// Install `argv[0]` shims (hardlinks with copy fallback) targeting `argstop-shim`.
    Install {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        target: Option<PathBuf>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
    },
    /// Show installed shims and the real binaries they wrap.
    Status {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        target: Option<PathBuf>,
    },
    /// Remove argstop shims from the shim directory.
    Uninstall {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        target: Option<PathBuf>,
    },
    /// Verify transparent deny enforcement, shims, binary pins, and root socket/pubkey.
    Canary {
        #[arg(long)]
        shims_dir: Option<PathBuf>,
        #[arg(long)]
        pins: Option<PathBuf>,
        #[arg(long)]
        require_system_boundary: bool,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Derive a sandbox or claw policy from one or more contract files or bundled tools.
    Derive {
        #[arg(long, value_enum, default_value = "openshell")]
        target: PolicyTarget,
        #[arg(long)]
        approval_socket: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        recipes: Option<PathBuf>,
        paths: Vec<PathBuf>,
    },
    /// Derive an admission policy from a resolved intent or DSSE envelope.
    Admit {
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long, default_value = "ARGSTOP_VERIFY_KEY")]
        public_key_env: String,
        intent: PathBuf,
    },
    /// Diff two intent records and fail on risk escalation.
    Diff {
        base: PathBuf,
        candidate: PathBuf,
        #[arg(long)]
        fail_on_escalation: bool,
    },
}

#[derive(Subcommand)]
enum ContractCommands {
    /// Validate a YAML or JSON contract.
    Lint { path: PathBuf },
    /// List available bundled and override contracts.
    List {
        #[arg(long)]
        recipes: Option<PathBuf>,
    },
    /// Describe a tool's contract, safe global flags, and MCP annotations.
    Describe {
        tool: String,
        #[arg(long)]
        recipes: Option<PathBuf>,
    },
    /// Compute the SHA-256 digest and resolved path of a binary.
    Digest { binary: String },
    /// Resolve installed binaries into a platform SHA-256 pin lockfile.
    Pin {
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        tools: Option<String>,
    },
    /// Run a conformance test corpus directory.
    Test { corpus_dir: PathBuf },
    /// Print or validate bundled JSON schemas.
    Schema {
        #[arg(long)]
        validate: Option<PathBuf>,
        #[arg(default_value = "contract")]
        name: SchemaName,
    },
    /// Check upstream CLI `--help` long flags and host binary digests for drift.
    Drift {
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        fail_on_unmodeled_flags: bool,
    },
    /// Discover a tool contract from system paths, embedded binary sections, or bundled defaults.
    Discover {
        tool: String,
        #[arg(long)]
        recipes: Option<PathBuf>,
        #[arg(long)]
        probe_binary: bool,
    },
    /// Scaffold a v1 contract from --help, carapace-spec, or clispec JSON (defaults to audit mode).
    Init {
        tool: Option<String>,
        #[arg(long)]
        binary: Option<String>,
        #[arg(long)]
        from_carapace: Option<PathBuf>,
        #[arg(long)]
        from_clispec: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        enforce: bool,
    },
    /// Summarize an ARGSTOP_AUDIT_LOG NDJSON file.
    AuditSummary {
        #[arg(long)]
        log: PathBuf,
    },
}

#[derive(Subcommand)]
enum AttestCommands {
    /// Generate an Ed25519 signing keypair.
    Keygen {
        #[arg(long, default_value = "local-dev")]
        key_id: String,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Sign a JSON or YAML artifact into a DSSE in-toto Statement v1 envelope.
    Sign {
        #[arg(long, default_value = "local-dev")]
        key_id: String,
        #[arg(long, default_value = "ARGSTOP_SIGNING_KEY")]
        key_env: String,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        payload_type: Option<String>,
        path: PathBuf,
    },
    /// Verify an Ed25519 DSSE in-toto envelope.
    Verify {
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long, default_value = "ARGSTOP_VERIFY_KEY")]
        public_key_env: String,
        path: PathBuf,
    },
    /// Compare one declared intent against observed runtime telemetry.
    Check {
        #[arg(long)]
        intent: PathBuf,
        #[arg(long)]
        observed: PathBuf,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long, default_value = "ARGSTOP_VERIFY_KEY")]
        public_key_env: String,
        #[arg(long, value_enum, default_value = "native")]
        format: AttestFormat,
    },
    /// Correlate observer NDJSON telemetry (`execve`, `connect`, `write`) against intents.
    Monitor {
        #[arg(long)]
        intents_dir: PathBuf,
        #[arg(long)]
        observer_log: PathBuf,
        #[arg(long, default_value = "git,gh,curl,kubectl,rsync")]
        covered_tools: String,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long, default_value = "ARGSTOP_VERIFY_KEY")]
        public_key_env: String,
    },
}

pub fn run() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            let envelope = error_json(
                ErrorCode::InvalidAgentContract,
                false,
                Some(&err.to_string()),
                None,
            );
            eprintln!("{envelope}");
            ExitCode::from(INVALID_AGENT_CONTRACT as u8)
        }
    }
}

fn run_cli() -> Result<i32> {
    let cli = Cli::parse();
    let cwd = std::env::current_dir()?;
    match cli.command {
        Commands::Run {
            contract,
            recipes,
            transparent,
            command,
        } => {
            let resolved = load_contract_or_tool(&contract, recipes.as_deref())?;
            let result = if std::env::var("AGENT_PLAN").as_deref() == Ok("1") {
                plan_result(&resolved.contract, &command, &cwd, true)?
            } else {
                run_result_with_options(
                    &resolved.contract,
                    &command,
                    &cwd,
                    &RunOptions {
                        transparent,
                        stream_io: true,
                        stdin_bytes: None,
                    },
                )?
            };
            print_result(&result)?;
            Ok(result.code)
        }
        Commands::Plan {
            contract,
            recipes,
            command,
        } => {
            let resolved = load_contract_or_tool(&contract, recipes.as_deref())?;
            let result = plan_result(&resolved.contract, &command, &cwd, true)?;
            print_result(&result)?;
            Ok(result.code)
        }
        Commands::Classify {
            recipes,
            format,
            auto_approve,
            stdin_hook,
            command,
        } => {
            let auto_tier: AutoApproveTier = auto_approve.into();
            if stdin_hook {
                return run_stdin_hook_classify(recipes.as_deref(), auto_tier);
            }
            let Some(tool) = command.first() else {
                return Err(anyhow!("missing command after `--`"));
            };
            let resolved = resolve_contract(tool, recipes.as_deref())?;
            let mut report = classify_argv(resolved.as_ref().map(|r| &r.contract), &command, &cwd)?;
            report.apply_auto_approve(auto_tier);
            match format {
                ClassifyFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    Ok(if report.decision == "deny" {
                        POLICY_DENIED
                    } else {
                        0
                    })
                }
                ClassifyFormat::AntigravityHook => {
                    emit_antigravity_hook_decision(&report);
                    Ok(0)
                }
            }
        }
        Commands::Exec {
            mode,
            auto_approve,
            session_ttl_secs,
            webhook_url,
            webhook_token_env,
            policy_cmd,
            socket,
            verify_key_file,
            shim_bin,
            recipes,
            tools,
            all_tools,
            timeout_ms,
            audit_log,
            sandbox_srt,
            command,
        } => {
            let cfg = ExecConfig {
                mode,
                auto_approve: auto_approve.into(),
                session_ttl_secs,
                webhook_url,
                webhook_token_env,
                policy_cmd,
                socket,
                verify_key_file,
                shim_bin,
                recipes_dir: recipes,
                tools: parse_csv_opt(tools),
                all_tools,
                timeout_ms,
                audit_log,
                sandbox_srt,
                command,
            };
            run_exec(&cfg)
        }
        Commands::Shim { command } => run_shim_command(command),
        Commands::Setup { command } => match command {
            SetupCommands::Antigravity {
                plugin_dir,
                mode,
                auto_approve,
                session_ttl_secs,
                webhook_url,
                webhook_token_env,
                policy_cmd,
                shim_bin,
                recipes,
                tools,
                all_tools,
                uninstall,
            } => run_setup_claw(
                ClawTarget::Antigravity,
                &SetupClawConfig {
                    target_path: plugin_dir,
                    mode,
                    auto_approve: auto_approve.into(),
                    session_ttl_secs,
                    webhook_url,
                    webhook_token_env,
                    policy_cmd,
                    shim_bin,
                    recipes_dir: recipes,
                    tools: parse_csv_opt(tools),
                    all_tools,
                    uninstall,
                },
            ),
            SetupCommands::Openclaw {
                plugin_dir,
                mode,
                auto_approve,
                session_ttl_secs,
                webhook_url,
                webhook_token_env,
                policy_cmd,
                shim_bin,
                recipes,
                tools,
                all_tools,
                uninstall,
            } => run_setup_claw(
                ClawTarget::Openclaw,
                &SetupClawConfig {
                    target_path: plugin_dir,
                    mode,
                    auto_approve: auto_approve.into(),
                    session_ttl_secs,
                    webhook_url,
                    webhook_token_env,
                    policy_cmd,
                    shim_bin,
                    recipes_dir: recipes,
                    tools: parse_csv_opt(tools),
                    all_tools,
                    uninstall,
                },
            ),
            SetupCommands::Hermes {
                plugin_dir,
                mode,
                auto_approve,
                session_ttl_secs,
                webhook_url,
                webhook_token_env,
                policy_cmd,
                shim_bin,
                recipes,
                tools,
                all_tools,
                uninstall,
            } => run_setup_claw(
                ClawTarget::Hermes,
                &SetupClawConfig {
                    target_path: plugin_dir,
                    mode,
                    auto_approve: auto_approve.into(),
                    session_ttl_secs,
                    webhook_url,
                    webhook_token_env,
                    policy_cmd,
                    shim_bin,
                    recipes_dir: recipes,
                    tools: parse_csv_opt(tools),
                    all_tools,
                    uninstall,
                },
            ),
            SetupCommands::Codex {
                rules_file,
                mode,
                auto_approve,
                session_ttl_secs,
                webhook_url,
                webhook_token_env,
                policy_cmd,
                shim_bin,
                recipes,
                tools,
                all_tools,
                uninstall,
            } => run_setup_claw(
                ClawTarget::Codex,
                &SetupClawConfig {
                    target_path: rules_file,
                    mode,
                    auto_approve: auto_approve.into(),
                    session_ttl_secs,
                    webhook_url,
                    webhook_token_env,
                    policy_cmd,
                    shim_bin,
                    recipes_dir: recipes,
                    tools: parse_csv_opt(tools),
                    all_tools,
                    uninstall,
                },
            ),
            SetupCommands::Shell {
                tools,
                mode,
                auto_approve,
                session_ttl_secs,
            } => run_setup_shell(
                tools.as_deref(),
                mode,
                auto_approve.into(),
                session_ttl_secs,
            ),
            SetupCommands::Status => run_setup_status(),
            SetupCommands::Stop => run_setup_stop(),
        },
        Commands::Broker {
            socket,
            key_file,
            key_id,
            mode,
            auto_approve,
            session_ttl_secs,
            policy_cmd,
            webhook_url,
            webhook_token_env,
            recipes,
            max_requests,
            socket_mode,
            quiet,
        } => {
            let parsed_mode = match socket_mode {
                Some(raw) => Some(
                    u32::from_str_radix(raw.trim_start_matches("0o"), 8).map_err(|_| {
                        anyhow!("--socket-mode `{raw}` must be octal bits such as 0600 or 0666")
                    })?,
                ),
                None => None,
            };
            let cfg = BrokerConfig {
                socket_path: socket.unwrap_or_else(default_broker_socket_path),
                key_file,
                key_id,
                mode,
                auto_approve: auto_approve.into(),
                session_ttl_secs,
                policy_cmd,
                webhook_url,
                webhook_token_env,
                recipes_dir: recipes,
                max_requests,
                socket_mode: parsed_mode,
                quiet,
            };
            run_broker(&cfg)
        }
        Commands::Policy { command } => match command {
            PolicyCommands::Derive {
                target,
                approval_socket,
                tools,
                recipes,
                paths,
            } => {
                let mut contracts = Vec::new();
                let mut seen_tools = BTreeSet::new();
                for path in &paths {
                    let contract = load_contract_path(path)?;
                    if seen_tools.insert(contract.tool.clone()) {
                        contracts.push(contract);
                    }
                }
                if let Some(raw_tools) = tools {
                    let available = list_available_contracts(recipes.as_deref())?;
                    for item in raw_tools
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let found = available
                            .iter()
                            .find(|entry| entry.contract.tool == item)
                            .ok_or_else(|| {
                                anyhow!("no contract found for requested tool `{item}`")
                            })?;
                        if seen_tools.insert(found.contract.tool.clone()) {
                            contracts.push(found.contract.clone());
                        }
                    }
                }
                if contracts.is_empty() {
                    return Err(anyhow!(
                        "provide at least one contract path or --tools <comma-separated-list>"
                    ));
                }
                print!(
                    "{}",
                    derive_policy_merged(&contracts, target, approval_socket.as_deref())?
                );
                Ok(0)
            }
            PolicyCommands::Admit {
                public_key,
                public_key_env,
                intent,
            } => {
                let resolved =
                    intent_from_path_verified(&intent, public_key.as_deref(), &public_key_env)?;
                print!("{}", derive_openshell_intent_policy(&resolved)?);
                Ok(0)
            }
            PolicyCommands::Diff {
                base,
                candidate,
                fail_on_escalation,
            } => {
                let diff = diff_intent_paths(&base, &candidate)?;
                println!("{}", serde_json::to_string_pretty(&diff)?);
                if fail_on_escalation && diff.risk_escalated {
                    Ok(POLICY_DENIED)
                } else {
                    Ok(0)
                }
            }
        },
        Commands::Contract { command } => match command {
            ContractCommands::Lint { path } => {
                let report = lint_contract_path(&path)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(0)
            }
            ContractCommands::List { recipes } => {
                let available = list_available_contracts(recipes.as_deref())?;
                let items: Vec<_> = available
                    .into_iter()
                    .map(|entry| {
                        serde_json::json!({
                            "tool": entry.contract.tool,
                            "binary": entry.contract.binary_name(),
                            "source": entry.source,
                            "command_count": entry.contract.commands.len(),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": "https://argstop.dev/tools/v1",
                        "count": items.len(),
                        "tools": items,
                    }))?
                );
                Ok(0)
            }
            ContractCommands::Describe { tool, recipes } => {
                let resolved = load_contract_or_tool(Path::new(&tool), recipes.as_deref())?;
                let contract = resolved.contract;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": contract.schema_version,
                        "tool": contract.tool,
                        "binary": contract.binary_name(),
                        "source": resolved.source,
                        "flags": contract.wrapper_flags(),
                        "env": contract.wrapper_env(),
                        "defaults": contract.defaults,
                        "probes": contract.probes,
                        "commands": contract.commands,
                    }))?
                );
                Ok(0)
            }
            ContractCommands::Digest { binary } => {
                let info = resolve_binary_info(&binary)?
                    .ok_or_else(|| anyhow!("binary `{binary}` not found in PATH or filesystem"))?;
                println!("{}", serde_json::to_string_pretty(&info)?);
                Ok(0)
            }
            ContractCommands::Pin { recipes, tools } => {
                let filter: Option<BTreeSet<String>> =
                    parse_csv_opt(tools).map(|v| v.into_iter().collect());
                let available = list_available_contracts(recipes.as_deref())?;
                let mut binaries = serde_json::Map::new();
                let mut missing = Vec::new();
                for entry in available {
                    if let Some(allowed) = &filter
                        && !allowed.contains(&entry.contract.tool)
                    {
                        continue;
                    }
                    let bin_name = entry.contract.binary_name().to_string();
                    match resolve_binary_info(&bin_name)? {
                        Some(info) => {
                            binaries.insert(
                                entry.contract.tool,
                                serde_json::json!({
                                    "binary": bin_name,
                                    "path": info.path,
                                    "sha256": info.sha256,
                                }),
                            );
                        }
                        None => missing.push(entry.contract.tool),
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": PINS_SCHEMA_V1,
                        "platform": current_platform(),
                        "binaries": binaries,
                        "missing": missing,
                    }))?
                );
                Ok(0)
            }
            ContractCommands::Test { corpus_dir } => run_conformance(&corpus_dir),
            ContractCommands::Schema { validate, name } => {
                if let Some(path) = validate {
                    let report = validate_path(name, &path)?;
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("{}", schema_str(name));
                }
                Ok(0)
            }
            ContractCommands::Drift {
                recipes,
                fail_on_unmodeled_flags,
            } => {
                let (report, code) = run_drift_check(recipes.as_deref(), fail_on_unmodeled_flags)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(code)
            }
            ContractCommands::Discover {
                tool,
                recipes,
                probe_binary,
            } => discover_contract(&tool, recipes.as_deref(), probe_binary),
            ContractCommands::Init {
                tool,
                binary,
                from_carapace,
                from_clispec,
                out,
                enforce,
            } => {
                let enforcement = if enforce {
                    EnforcementMode::Enforce
                } else {
                    EnforcementMode::Audit
                };
                let contract = if let Some(path) = from_carapace {
                    init_contract_from_carapace(&path, tool.as_deref(), enforcement)?
                } else if let Some(path) = from_clispec {
                    init_contract_from_clispec(&path, tool.as_deref(), enforcement)?
                } else {
                    let tool_name = tool.as_deref().ok_or_else(|| {
                        anyhow!("tool name is required unless --from-carapace or --from-clispec is passed")
                    })?;
                    init_contract_from_help(tool_name, binary.as_deref(), enforcement)?
                };
                let yaml = serde_yaml_ng::to_string(&contract)?;
                if let Some(out_path) = out {
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&out_path, yaml)?;
                } else {
                    print!("{yaml}");
                }
                Ok(0)
            }
            ContractCommands::AuditSummary { log } => {
                let report = summarize_audit_log(&log)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(0)
            }
        },
        Commands::Attest { command } => match command {
            AttestCommands::Keygen { key_id, out_dir } => {
                let kp = generate_ed25519_keypair(&key_id)?;
                if let Some(dir) = out_dir {
                    std::fs::create_dir_all(&dir)?;
                    let priv_path = dir.join(format!("{key_id}.ed25519.key"));
                    let pub_path = dir.join(format!("{key_id}.ed25519.pub"));
                    std::fs::write(&priv_path, format!("{}\n", kp.private_key_hex))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            &priv_path,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                    }
                    std::fs::write(&pub_path, format!("{}\n", kp.public_key_hex))?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "key_id": kp.key_id,
                            "alg": kp.alg,
                            "private_key_file": priv_path,
                            "public_key_file": pub_path,
                            "public_key_hex": kp.public_key_hex,
                        }))?
                    );
                } else {
                    println!("{}", serde_json::to_string_pretty(&kp)?);
                }
                Ok(0)
            }
            AttestCommands::Sign {
                key_id,
                key_env,
                key_file,
                payload_type,
                path,
            } => {
                let dsse = sign_path_dsse_in_toto(
                    &path,
                    &key_id,
                    &key_env,
                    key_file.as_deref(),
                    payload_type.as_deref(),
                )?;
                println!("{}", serde_json::to_string_pretty(&dsse)?);
                Ok(0)
            }
            AttestCommands::Verify {
                public_key,
                public_key_env,
                path,
            } => {
                let report = verify_path(&path, public_key.as_deref(), &public_key_env)?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(0)
            }
            AttestCommands::Check {
                intent,
                observed,
                public_key,
                public_key_env,
                format,
            } => {
                let event =
                    attest_paths(&intent, &observed, public_key.as_deref(), &public_key_env)?;
                match format {
                    AttestFormat::Native => {
                        println!("{}", serde_json::to_string_pretty(&event)?);
                    }
                    AttestFormat::Ocsf => {
                        println!("{}", serde_json::to_string_pretty(&to_ocsf_event(&event))?);
                    }
                }
                Ok(0)
            }
            AttestCommands::Monitor {
                intents_dir,
                observer_log,
                covered_tools,
                public_key,
                public_key_env,
            } => {
                let covered: BTreeSet<String> = parse_csv_opt(Some(covered_tools))
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                let (report, code) = monitor_telemetry(
                    &intents_dir,
                    &observer_log,
                    &covered,
                    public_key.as_deref(),
                    &public_key_env,
                )?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(code)
            }
        },
    }
}

fn parse_csv_opt(raw: Option<String>) -> Option<Vec<String>> {
    raw.map(|s| {
        s.split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    })
}

fn has_compound_shell_syntax(cmd: &str) -> bool {
    cmd.contains("&&")
        || cmd.contains("||")
        || cmd.contains("$(")
        || cmd
            .chars()
            .any(|c| matches!(c, '|' | ';' | '`' | '>' | '<' | '$' | '\n' | '\r'))
}

fn emit_antigravity_hook_decision(report: &argstop_core::contract::Classification) {
    let payload = match report.decision.as_str() {
        "allow" => serde_json::json!({ "decision": "auto_approve" }),
        "deny" => serde_json::json!({
            "decision": "deny",
            "reason": "Blocked by argstop contract",
        }),
        "ask" => serde_json::json!({
            "decision": "ask",
            "reason": report
                .reason
                .as_deref()
                .unwrap_or("Command requires approval under argstop contract"),
        }),
        _ => serde_json::json!({}),
    };
    println!("{payload}");
}

fn run_stdin_hook_classify(recipes: Option<&Path>, auto_approve: AutoApproveTier) -> Result<i32> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&input) else {
        println!("{{}}");
        return Ok(0);
    };

    let Some(tc) = val.get("toolCall") else {
        println!("{{}}");
        return Ok(0);
    };
    if tc.get("name").and_then(serde_json::Value::as_str) != Some("run_command") {
        println!("{{}}");
        return Ok(0);
    }
    let Some(cmd_str) = tc
        .get("args")
        .and_then(|a| a.get("CommandLine").or_else(|| a.get("command")))
        .and_then(serde_json::Value::as_str)
    else {
        println!("{{}}");
        return Ok(0);
    };

    if has_compound_shell_syntax(cmd_str) {
        println!("{{}}");
        return Ok(0);
    }
    let Ok(argv) = shell_words::split(cmd_str) else {
        println!("{{}}");
        return Ok(0);
    };
    let Some(tool) = argv.first() else {
        println!("{{}}");
        return Ok(0);
    };
    let cwd = val
        .get("cwd")
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let resolved = resolve_contract(tool, recipes)?;
    let mut report = classify_argv(resolved.as_ref().map(|r| &r.contract), &argv, &cwd)?;
    report.apply_auto_approve(auto_approve);
    emit_antigravity_hook_decision(&report);
    Ok(0)
}

fn run_shim_command(command: ShimCommands) -> Result<i32> {
    match command {
        ShimCommands::Install {
            dir,
            target,
            recipes,
            tools,
        } => {
            let shims_dir = default_shims_dir(dir)?;
            let target_bin = resolve_shim_binary(target.as_deref())?;
            let names: Vec<String> = list_available_contracts(recipes.as_deref())?
                .into_iter()
                .map(|r| r.contract.tool)
                .collect();
            let report = install_shims(&shims_dir, &target_bin, tools.as_deref(), &names)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(0)
        }
        ShimCommands::Status { dir, target } => {
            let shims_dir = default_shims_dir(dir)?;
            let target_bin = resolve_shim_binary(target.as_deref())?;
            let report = status_shims(&shims_dir, &target_bin)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(0)
        }
        ShimCommands::Uninstall { dir, target } => {
            let shims_dir = default_shims_dir(dir)?;
            let target_bin = resolve_shim_binary(target.as_deref())?;
            let report = uninstall_shims(&shims_dir, &target_bin)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(0)
        }
        ShimCommands::Canary {
            shims_dir,
            pins,
            require_system_boundary,
        } => {
            let (report, code) = run_canary(
                shims_dir.as_deref(),
                pins.as_deref(),
                require_system_boundary,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(code)
        }
    }
}

fn discover_contract(tool: &str, recipes: Option<&Path>, probe_binary: bool) -> Result<i32> {
    let sys_path = Path::new("/etc/argstop/contracts").join(format!("{tool}.json"));
    let (source, contract) = if sys_path.is_file() {
        let contract = load_json_contract(&sys_path)?;
        (sys_path.display().to_string(), contract)
    } else if let Some(cand) = xdg_data_contracts_dirs()
        .into_iter()
        .map(|dir| dir.join(format!("{tool}.json")))
        .find(|cand| cand.is_file())
    {
        let contract = load_json_contract(&cand)?;
        (cand.display().to_string(), contract)
    } else if probe_binary
        && let Some(bin_path) = locate_real_binary(tool)
        && let Ok(out) = std::process::Command::new(&bin_path)
            .arg("--argstop-contract")
            .stdin(std::process::Stdio::null())
            .output()
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout);
        let contract =
            crate::contract_io::parse_and_validate_contract(&raw, &bin_path.display().to_string())?;
        (format!("binary_flag:{}", bin_path.display()), contract)
    } else {
        let resolved = resolve_contract(tool, recipes)?
            .ok_or_else(|| anyhow!("no contract discovered for `{tool}`"))?;
        (resolved.source, resolved.contract)
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "source": source,
            "contract": contract,
        }))?
    );
    Ok(0)
}
