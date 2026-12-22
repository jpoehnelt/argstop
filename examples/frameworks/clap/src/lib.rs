pub use argstop_clap_derive::ArgStop;
pub use argstop_core::contract::{Effect, Reversibility};

use anyhow::{Result, anyhow};
use argstop_core::contract::{
    AllowedFlagsMode, ArgNetMode, CONFIRMATION_REQUIRED, CONTRACT_SCHEMA_V1, CommandDefaults,
    CommandSpec, Contract, CredentialsSpec, EnforcementMode, ErrorCode, FilesystemSpec,
    INTENT_SCHEMA_V1, Intent, IntentCore, NetTarget, PlanMode, PlanSpec, error_json_detailed,
};
use argstop_core::crypto::{canonical_json_bytes, intent_core_digest, sha256_hex};
use argstop_core::engine::{derive_annotations, resolve_approval_keyring, verify_confirm_value};
use clap::CommandFactory;
use serde::Serialize;
use std::collections::BTreeMap;
use std::marker::PhantomData;

/// Trait implemented by `#[derive(ArgStop)]` on `clap::Subcommand` enums.
pub trait ArgStopSubcommands {
    fn argstop_commands() -> BTreeMap<String, CommandContract>;
}

/// Contract metadata declared alongside a `clap` command or subcommand.
#[derive(Debug, Clone)]
pub struct CommandContract {
    pub effect: Effect,
    pub reversible: Reversibility,
    pub idempotent: Option<bool>,
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    pub static_net: Vec<String>,
    pub arg_net: bool,
    pub credential_env: Vec<String>,
    pub credential_handles: Vec<String>,
    pub subprocesses: Vec<String>,
    pub requires_confirmation: bool,
}

impl CommandContract {
    pub fn read() -> Self {
        Self::new(Effect::Read, Reversibility::Yes)
    }

    pub fn write() -> Self {
        Self::new(Effect::Write, Reversibility::Partial)
    }

    pub fn delete() -> Self {
        Self {
            requires_confirmation: true,
            ..Self::new(Effect::Delete, Reversibility::No)
        }
    }

    pub fn admin() -> Self {
        Self {
            requires_confirmation: true,
            ..Self::new(Effect::Admin, Reversibility::No)
        }
    }

    pub fn new(effect: Effect, reversible: Reversibility) -> Self {
        Self {
            effect,
            reversible,
            idempotent: None,
            read_paths: Vec::new(),
            write_paths: Vec::new(),
            static_net: Vec::new(),
            arg_net: false,
            credential_env: Vec::new(),
            credential_handles: Vec::new(),
            subprocesses: Vec::new(),
            requires_confirmation: false,
        }
    }

    pub fn idempotent(mut self, idempotent: bool) -> Self {
        self.idempotent = Some(idempotent);
        self
    }

    pub fn read_path(mut self, path: impl Into<String>) -> Self {
        self.read_paths.push(path.into());
        self
    }

    pub fn write_path(mut self, path: impl Into<String>) -> Self {
        self.write_paths.push(path.into());
        self
    }

    pub fn static_net(mut self, endpoint: impl Into<String>) -> Self {
        self.static_net.push(endpoint.into());
        self
    }

    pub fn arg_net(mut self) -> Self {
        self.arg_net = true;
        self
    }

    pub fn credential_env(mut self, var: impl Into<String>) -> Self {
        self.credential_env.push(var.into());
        self
    }

    pub fn credential_handle(mut self, handle: impl Into<String>) -> Self {
        self.credential_handles.push(handle.into());
        self
    }

    pub fn subprocess(mut self, binary: impl Into<String>) -> Self {
        self.subprocesses.push(binary.into());
        self
    }

    pub fn requires_confirmation(mut self) -> Self {
        self.requires_confirmation = true;
        self
    }

    fn to_command_spec(&self) -> CommandSpec {
        let mut net = self
            .static_net
            .iter()
            .map(|ep| NetTarget::Static {
                endpoint: ep.clone(),
                l7_rules: None,
            })
            .collect::<Vec<_>>();
        if self.arg_net {
            net.push(NetTarget::Arg {
                mode: ArgNetMode::Url,
                flags: Vec::new(),
            });
        }
        CommandSpec {
            effect: self.effect,
            reversible: self.reversible,
            idempotent: self.idempotent,
            requires_confirmation: self.requires_confirmation,
            io: None,
            plan: if self.requires_confirmation {
                PlanSpec {
                    mode: PlanMode::Native,
                    args: vec!["AGENT_PLAN=1".to_string()],
                }
            } else {
                PlanSpec::default()
            },
            net: Some(net),
            state_probes: Vec::new(),
            filesystem: FilesystemSpec {
                read: self.read_paths.clone(),
                write: self.write_paths.clone(),
            },
            credentials: CredentialsSpec {
                env: self.credential_env.clone(),
                host_handles: self.credential_handles.clone(),
            },
            subprocesses: self.subprocesses.clone(),
            allowed_flags: None,
            allowed_flags_mode: AllowedFlagsMode::default(),
            rules: Vec::new(),
            inject: Vec::new(),
            confirm_inject: Vec::new(),
        }
    }
}

/// Outcome of evaluating `AGENT_MODE`, `AGENT_PLAN`, and `AGENT_CONFIRM` for a CLI call.
#[derive(Debug, Clone)]
pub enum Evaluation {
    Plan(Intent),
    Proceed(Intent),
    Deny { code: i32, stderr_json: String },
}

/// Wraps a `clap::CommandFactory` type to export a pure v1 capability `Contract`
/// from its parsed AST and enforce plan/confirm using `clap::ArgMatches`.
pub struct ArgStopApp<C: CommandFactory> {
    contracts: BTreeMap<String, CommandContract>,
    _marker: PhantomData<C>,
}

impl<C: CommandFactory> Default for ArgStopApp<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: CommandFactory> ArgStopApp<C> {
    pub fn new() -> Self {
        Self {
            contracts: BTreeMap::new(),
            _marker: PhantomData,
        }
    }

    pub fn from_subcommands<S: ArgStopSubcommands>() -> Self {
        Self {
            contracts: S::argstop_commands(),
            _marker: PhantomData,
        }
    }

    pub fn command(mut self, name: impl Into<String>, contract: CommandContract) -> Self {
        self.contracts.insert(name.into(), contract);
        self
    }

    pub fn validate(&self) -> Result<()> {
        let cmd = C::command();
        let mut leaves = Vec::new();
        collect_leaf_subcommands(&cmd, String::new(), &mut leaves);

        for registered in self.contracts.keys() {
            if registered != "default" && !subcommand_exists(&cmd, registered) {
                return Err(anyhow!(
                    "registered contract `{registered}` does not exist on clap command `{}`",
                    cmd.get_name()
                ));
            }
        }
        for leaf in leaves {
            if !self.contracts.contains_key(&leaf) {
                return Err(anyhow!(
                    "clap subcommand `{leaf}` on `{}` is missing an ArgStop contract",
                    cmd.get_name()
                ));
            }
        }
        Ok(())
    }

    pub fn contract(&self) -> Result<Contract> {
        self.validate()?;
        let cmd = C::command();
        let commands = self
            .contracts
            .iter()
            .map(|(name, contract)| (name.clone(), contract.to_command_spec()))
            .collect();
        Ok(Contract {
            schema_version: CONTRACT_SCHEMA_V1.to_string(),
            tool: cmd.get_name().to_string(),
            contract_version: cmd.get_version().unwrap_or("0.1.0").to_string(),
            tool_version: cmd.get_version().map(str::to_string),
            binary_sha256: None,
            enforcement: EnforcementMode::Enforce,
            defaults: CommandDefaults::default(),
            probes: BTreeMap::new(),
            commands,
            wrapper: None,
        })
    }

    pub fn contract_yaml(&self) -> Result<String> {
        Ok(serde_yaml_ng::to_string(&self.contract()?)?)
    }

    pub fn evaluate(&self, argv: &[String], state_fingerprint: &str) -> Result<Evaluation> {
        self.validate()?;
        let cmd = C::command();
        let tool = cmd.get_name().to_string();
        let (subcommand, contract) = self.resolve_command_ast(&cmd, argv)?;
        let intent = build_native_intent(&tool, &subcommand, contract, argv, state_fingerprint)?;

        let agent_mode = std::env::var("AGENT_MODE").as_deref() == Ok("1");
        let agent_plan = std::env::var("AGENT_PLAN").as_deref() == Ok("1");
        if agent_plan {
            return Ok(Evaluation::Plan(intent));
        }

        if agent_mode && contract.requires_confirmation {
            let keyring = resolve_approval_keyring()?;
            let supplied = std::env::var("AGENT_CONFIRM").unwrap_or_default();
            let valid = !supplied.is_empty()
                && verify_confirm_value(&intent, &supplied, keyring.as_deref())?;
            if !valid {
                let remediation = if keyring.is_some() {
                    "valid Ed25519 ApprovalGrant v1 required; obtain signed AGENT_CONFIRM from broker"
                } else {
                    "command requires plan confirmation; rerun with AGENT_CONFIRM=<token>"
                };
                let leaked_token = if keyring.is_some() {
                    None
                } else {
                    Some(intent.token.as_str())
                };
                return Ok(Evaluation::Deny {
                    code: CONFIRMATION_REQUIRED,
                    stderr_json: error_json_detailed(
                        ErrorCode::ConfirmationRequired,
                        false,
                        Some(remediation),
                        leaked_token,
                        Some(&tool),
                        Some(&subcommand),
                        Some(CONFIRMATION_REQUIRED),
                        None,
                    ),
                });
            }
        }

        Ok(Evaluation::Proceed(intent))
    }

    /// Resolve subcommand using clap's real AST parser (`try_get_matches_from`),
    /// so global flags before subcommands (e.g. `cli --verbose push ...`) work cleanly.
    fn resolve_command_ast<'a>(
        &'a self,
        cmd: &clap::Command,
        argv: &[String],
    ) -> Result<(String, &'a CommandContract)> {
        let matches = cmd
            .clone()
            .try_get_matches_from(argv)
            .map_err(|err| anyhow!("invalid arguments: {err}"))?;
        let mut path_parts = Vec::new();
        let mut cur = &matches;
        while let Some((sub_name, sub_matches)) = cur.subcommand() {
            path_parts.push(sub_name.to_string());
            cur = sub_matches;
        }
        let candidate = if path_parts.is_empty() {
            "default".to_string()
        } else {
            path_parts.join(".")
        };
        self.contracts
            .get(&candidate)
            .map(|contract| (candidate.clone(), contract))
            .ok_or_else(|| anyhow!("no ArgStop contract registered for `{candidate}`"))
    }
}

fn collect_leaf_subcommands(cmd: &clap::Command, prefix: String, out: &mut Vec<String>) {
    let visible: Vec<&clap::Command> = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help")
        .collect();
    if visible.is_empty() {
        if !prefix.is_empty() {
            out.push(prefix);
        }
        return;
    }
    for sub in visible {
        let next = if prefix.is_empty() {
            sub.get_name().to_string()
        } else {
            format!("{prefix}.{}", sub.get_name())
        };
        collect_leaf_subcommands(sub, next, out);
    }
}

fn subcommand_exists(cmd: &clap::Command, dotted: &str) -> bool {
    let mut cur = cmd;
    for part in dotted.split('.') {
        let Some(sub) = cur.find_subcommand(part) else {
            return false;
        };
        cur = sub;
    }
    true
}

fn build_native_intent(
    tool: &str,
    subcommand: &str,
    contract: &CommandContract,
    argv: &[String],
    state_fingerprint: &str,
) -> Result<Intent> {
    let network = contract.static_net.clone();
    let credentials = CredentialsSpec {
        env: contract.credential_env.clone(),
        host_handles: contract.credential_handles.clone(),
    };
    let argv_hash = sha256_json(argv)?;
    let env_hash = sha256_json(&BTreeMap::<String, String>::new())?;
    let credential_hash = sha256_json(&credentials)?;
    let idempotent = contract
        .idempotent
        .unwrap_or(contract.effect == Effect::Read);
    let annotations = derive_annotations(
        contract.effect,
        contract.reversible,
        Some(idempotent),
        &network,
    );

    let core = IntentCore {
        schema_version: INTENT_SCHEMA_V1.to_string(),
        tool: tool.to_string(),
        command: subcommand.to_string(),
        effect: contract.effect,
        reversible: contract.reversible,
        idempotent,
        argv: argv.to_vec(),
        argv_hash,
        env_hash,
        credentials,
        credential_hash,
        state_fingerprint: state_fingerprint.to_string(),
        stdin_sha256: None,
        network,
        subprocesses: contract.subprocesses.clone(),
        binary: None,
        cwd: std::env::current_dir()
            .ok()
            .map(|p| p.display().to_string()),
        actor: None,
    };
    let token = intent_core_digest(&core)?[..16].to_string();

    Ok(Intent {
        core,
        annotations: Some(annotations),
        token,
        evidence: None,
    })
}

fn sha256_json<T: Serialize + ?Sized>(val: &T) -> Result<String> {
    let value = serde_json::to_value(val)?;
    Ok(sha256_hex(&canonical_json_bytes(&value)?))
}
