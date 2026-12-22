use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

pub const CONTRACT_SCHEMA_V1: &str = "https://argstop.dev/contract/v1";
pub const INTENT_SCHEMA_V1: &str = "https://argstop.dev/intent/v1";
pub const CLASSIFICATION_SCHEMA_V1: &str = "https://argstop.dev/classification/v1";
pub const ATTESTATION_SCHEMA_V1: &str = "https://argstop.dev/attestation/v1";
pub const DIFF_SCHEMA_V1: &str = "https://argstop.dev/diff/v1";
pub const MONITOR_SCHEMA_V1: &str = "https://argstop.dev/monitor/v1";
pub const PINS_SCHEMA_V1: &str = "https://argstop.dev/pins/v1";
pub const SHIMS_SCHEMA_V1: &str = "https://argstop.dev/shims/v1";
pub const KEYRING_SCHEMA_V1: &str = "https://argstop.dev/keyring/v1";
pub const AUDIT_SCHEMA_V1: &str = "https://argstop.dev/audit/v1";

pub const AUTH_REQUIRED: i32 = 80;
pub const POLICY_DENIED: i32 = 81;
pub const CONFIRMATION_REQUIRED: i32 = 82;
pub const RATE_LIMITED: i32 = 83;
pub const INVALID_AGENT_CONTRACT: i32 = 84;

fn default_contract_schema_version() -> String {
    CONTRACT_SCHEMA_V1.to_string()
}

fn default_contract_version() -> String {
    "0.1.0".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    #[default]
    Read,
    Write,
    Delete,
    Admin,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Read => "read",
            Effect::Write => "write",
            Effect::Delete => "delete",
            Effect::Admin => "admin",
        }
    }
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    #[default]
    Yes,
    Partial,
    No,
}

impl Reversibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Reversibility::Yes => "yes",
            Reversibility::Partial => "partial",
            Reversibility::No => "no",
        }
    }
}

impl fmt::Display for Reversibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    #[default]
    Enforce,
    Audit,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoApproveTier {
    #[default]
    None,
    Local,
    Reversible,
    All,
}

impl AutoApproveTier {
    pub fn as_str(self) -> &'static str {
        match self {
            AutoApproveTier::None => "none",
            AutoApproveTier::Local => "local",
            AutoApproveTier::Reversible => "reversible",
            AutoApproveTier::All => "all",
        }
    }

    /// Returns true if an intent may be auto-approved under this tier.
    /// Hard contract denials are never routed here; only confirmation-gated calls.
    pub fn matches_intent(self, intent: &Intent) -> bool {
        match self {
            AutoApproveTier::None => false,
            AutoApproveTier::Local => {
                intent.core.effect <= Effect::Write
                    && intent.core.reversible != Reversibility::No
                    && intent.core.network.is_empty()
            }
            AutoApproveTier::Reversible => {
                intent.core.effect <= Effect::Write && intent.core.reversible != Reversibility::No
            }
            AutoApproveTier::All => true,
        }
    }
}

impl fmt::Display for AutoApproveTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for AutoApproveTier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Ok(AutoApproveTier::None),
            "local" => Ok(AutoApproveTier::Local),
            "reversible" => Ok(AutoApproveTier::Reversible),
            "all" => Ok(AutoApproveTier::All),
            other => Err(format!(
                "invalid auto-approve tier `{other}`; expected none, local, reversible, or all"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinMode {
    #[default]
    None,
    Pipe,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdoutMode {
    #[default]
    Buffered,
    Stream,
    Binary,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TtyMode {
    #[default]
    Forbid,
    Allow,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoSpec {
    #[serde(default)]
    pub stdin: StdinMode,
    #[serde(default)]
    pub stdout: StdoutMode,
    #[serde(default)]
    pub tty: TtyMode,
}

impl IoSpec {
    pub fn is_default(&self) -> bool {
        self.stdin == StdinMode::None
            && self.stdout == StdoutMode::Buffered
            && self.tty == TtyMode::Forbid
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanMode {
    #[default]
    None,
    Native,
    Synthesized,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanSpec {
    #[serde(default)]
    pub mode: PlanMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

impl PlanSpec {
    pub fn is_default(&self) -> bool {
        self.mode == PlanMode::None && self.args.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedFlagsMode {
    #[default]
    Escalate,
    Strict,
    Open,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagScope {
    Global,
    #[default]
    Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagSpec {
    pub flag: String,
    #[serde(default)]
    pub takes_value: bool,
    #[serde(default)]
    pub single_dash_word: bool,
    #[serde(default)]
    pub scope: FlagScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizeRule {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PathMode {
    #[default]
    First,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Probe {
    Exec {
        argv: Vec<String>,
    },
    FileHash {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        paths: Vec<String>,
        #[serde(default)]
        mode: PathMode,
    },
    FileMeta {
        path: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct L7Rule {
    pub method: String,
    pub path: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgNetMode {
    #[default]
    Url,
    HostArg,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetTarget {
    Static {
        endpoint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        l7_rules: Option<Vec<L7Rule>>,
    },
    Arg {
        #[serde(default)]
        mode: ArgNetMode,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        flags: Vec<String>,
    },
    Probe {
        probe: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FilesystemSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write: Vec<String>,
}

impl FilesystemSpec {
    pub fn is_empty(&self) -> bool {
        self.read.is_empty() && self.write.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialsSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_handles: Vec<String>,
}

impl CredentialsSpec {
    pub fn is_empty(&self) -> bool {
        self.env.is_empty() && self.host_handles.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RulePredicate {
    Flag {
        match_flags: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        value_in: Vec<String>,
    },
    EnvPrefix {
        name: String,
        prefixes: Vec<String>,
    },
    PathExists {
        path: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDelta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<Effect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversible: Option<Reversibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_confirmation: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirm_inject: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub when: RulePredicate,
    pub then: PolicyDelta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorRule {
    pub regex: String,
    pub code: ErrorCode,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrapperSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<FlagSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normalize: Vec<NormalizeRule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ErrorRule>,
}

impl WrapperSpec {
    pub fn is_empty(&self) -> bool {
        self.real_binary.is_none()
            && self.flags.is_empty()
            && self.normalize.is_empty()
            && self.env.is_empty()
            && self.errors.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandDefaults {
    #[serde(default, skip_serializing_if = "FilesystemSpec::is_empty")]
    pub filesystem: FilesystemSpec,
    #[serde(default, skip_serializing_if = "CredentialsSpec::is_empty")]
    pub credentials: CredentialsSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subprocesses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net: Vec<NetTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_probes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "IoSpec::is_default")]
    pub io: IoSpec,
}

impl CommandDefaults {
    pub fn is_empty(&self) -> bool {
        self.filesystem.is_empty()
            && self.credentials.is_empty()
            && self.subprocesses.is_empty()
            && self.net.is_empty()
            && self.state_probes.is_empty()
            && self.rules.is_empty()
            && self.io.is_default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    pub effect: Effect,
    pub reversible: Reversibility,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent: Option<bool>,
    #[serde(default)]
    pub requires_confirmation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io: Option<IoSpec>,
    #[serde(default, skip_serializing_if = "PlanSpec::is_default")]
    pub plan: PlanSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<Vec<NetTarget>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_probes: Vec<String>,
    #[serde(default, skip_serializing_if = "FilesystemSpec::is_empty")]
    pub filesystem: FilesystemSpec,
    #[serde(default, skip_serializing_if = "CredentialsSpec::is_empty")]
    pub credentials: CredentialsSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subprocesses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_flags: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_flags_mode: AllowedFlagsMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirm_inject: Vec<String>,
}

/// Agent Userland Contract Spec v1.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    #[serde(default = "default_contract_schema_version")]
    pub schema_version: String,
    pub tool: String,
    #[serde(default = "default_contract_version")]
    pub contract_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub enforcement: EnforcementMode,
    #[serde(default, skip_serializing_if = "CommandDefaults::is_empty")]
    pub defaults: CommandDefaults,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probes: BTreeMap<String, Probe>,
    #[serde(default)]
    pub commands: BTreeMap<String, CommandSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper: Option<WrapperSpec>,
}

impl Contract {
    pub fn binary_name(&self) -> &str {
        self.wrapper
            .as_ref()
            .and_then(|w| w.real_binary.as_deref())
            .unwrap_or(&self.tool)
    }

    pub fn wrapper_env(&self) -> Option<&BTreeMap<String, String>> {
        self.wrapper.as_ref().map(|w| &w.env)
    }

    pub fn wrapper_flags(&self) -> &[FlagSpec] {
        self.wrapper
            .as_ref()
            .map(|w| w.flags.as_slice())
            .unwrap_or(&[])
    }

    pub fn wrapper_normalize(&self) -> &[NormalizeRule] {
        self.wrapper
            .as_ref()
            .map(|w| w.normalize.as_slice())
            .unwrap_or(&[])
    }

    pub fn wrapper_errors(&self) -> &[ErrorRule] {
        self.wrapper
            .as_ref()
            .map(|w| w.errors.as_slice())
            .unwrap_or(&[])
    }

    /// Merge `defaults` into a `CommandSpec` so consumers inspect one effective command view.
    pub fn merge_command_defaults(&self, cmd: &CommandSpec) -> EffectiveCommandView {
        let fs_read = merge_unique(&self.defaults.filesystem.read, &cmd.filesystem.read);
        let fs_write = merge_unique(&self.defaults.filesystem.write, &cmd.filesystem.write);
        let cred_env = merge_unique(&self.defaults.credentials.env, &cmd.credentials.env);
        let cred_handles = merge_unique(
            &self.defaults.credentials.host_handles,
            &cmd.credentials.host_handles,
        );
        let subprocesses = merge_unique(&self.defaults.subprocesses, &cmd.subprocesses);
        let state_probes = merge_unique(&self.defaults.state_probes, &cmd.state_probes);
        let net = cmd.net.clone().unwrap_or_else(|| self.defaults.net.clone());
        let io = cmd.io.unwrap_or(self.defaults.io);
        let mut rules = self.defaults.rules.clone();
        rules.extend(cmd.rules.clone());

        EffectiveCommandView {
            filesystem: FilesystemSpec {
                read: fs_read,
                write: fs_write,
            },
            credentials: CredentialsSpec {
                env: cred_env,
                host_handles: cred_handles,
            },
            subprocesses,
            state_probes,
            net,
            io,
            rules,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EffectiveCommandView {
    pub filesystem: FilesystemSpec,
    pub credentials: CredentialsSpec,
    pub subprocesses: Vec<String>,
    pub state_probes: Vec<String>,
    pub net: Vec<NetTarget>,
    pub io: IoSpec,
    pub rules: Vec<PolicyRule>,
}

fn merge_unique(base: &[String], extra: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in base.iter().chain(extra.iter()) {
        if seen.insert(item.clone()) {
            out.push(item.clone());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryInfo {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    AuthRequired,
    PolicyDenied,
    ConfirmationRequired,
    RateLimited,
    InvalidAgentContract,
}

impl ErrorCode {
    pub fn exit_code(&self) -> i32 {
        match self {
            ErrorCode::AuthRequired => AUTH_REQUIRED,
            ErrorCode::PolicyDenied => POLICY_DENIED,
            ErrorCode::ConfirmationRequired => CONFIRMATION_REQUIRED,
            ErrorCode::RateLimited => RATE_LIMITED,
            ErrorCode::InvalidAgentContract => INVALID_AGENT_CONTRACT,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::AuthRequired => "auth_required",
            ErrorCode::PolicyDenied => "policy_denied",
            ErrorCode::ConfirmationRequired => "confirmation_required",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::InvalidAgentContract => "invalid_agent_contract",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ErrorEnvelope<'a> {
    pub code: &'a str,
    pub retryable: bool,
    pub remediation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActorInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_intent_id: Option<String>,
}

/// Canonical hashed core of an intent. `evidence` and display `annotations` are excluded
/// so offline `plan` digests strictly match runtime `run` digests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntentCore {
    pub schema_version: String,
    pub tool: String,
    pub command: String,
    pub effect: Effect,
    pub reversible: Reversibility,
    pub idempotent: bool,
    pub argv: Vec<String>,
    pub argv_hash: String,
    pub env_hash: String,
    pub credentials: CredentialsSpec,
    pub credential_hash: String,
    pub state_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_sha256: Option<String>,
    pub network: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subprocesses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<BinaryInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Intent {
    #[serde(flatten)]
    pub core: IntentCore,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Classification {
    pub schema_version: String,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<Intent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Classification {
    pub fn apply_auto_approve(&mut self, tier: AutoApproveTier) -> bool {
        if self.decision == "ask" && self.intent.as_ref().is_some_and(|i| tier.matches_intent(i)) {
            self.decision = "allow".to_string();
            self.reason = Some(format!("auto_approved:{tier}"));
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalGrant {
    pub v: u8,
    pub keyid: String,
    pub intent_sha256: String,
    pub nonce: String,
    pub iat: u64,
    pub exp: u64,
    pub max_uses: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyringEntry {
    pub keyid: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyringFile {
    pub schema_version: String,
    pub keys: Vec<KeyringEntry>,
}

#[derive(Debug)]
pub struct RunResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Deserialize)]
pub struct ConformanceCase {
    pub name: String,
    #[serde(alias = "recipe")]
    pub contract: PathBuf,
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub fixture: Option<String>,
    pub skip_if_binary_missing: Option<String>,
    pub expect: ConformanceExpect,
}

#[derive(Debug, Deserialize)]
pub struct ConformanceExpect {
    pub exit_code: Option<i32>,
    pub stdout_contains: Option<String>,
    pub stderr_json: Option<BTreeMap<String, Value>>,
    pub effect: Option<String>,
    pub network: Option<Vec<String>>,
}

pub enum ConformanceOutcome {
    Passed,
    Skipped(String),
}

pub fn error_json(
    code: ErrorCode,
    retryable: bool,
    remediation: Option<&str>,
    token: Option<&str>,
) -> String {
    error_json_detailed(code, retryable, remediation, token, None, None, None, None)
}

#[allow(clippy::too_many_arguments)]
pub fn error_json_detailed(
    code: ErrorCode,
    retryable: bool,
    remediation: Option<&str>,
    token: Option<&str>,
    tool: Option<&str>,
    command: Option<&str>,
    exit_code: Option<i32>,
    reason_code: Option<&str>,
) -> String {
    serde_json::to_string(&ErrorEnvelope {
        code: code.as_str(),
        retryable,
        remediation,
        token,
        tool,
        command,
        exit_code,
        reason_code,
    })
    .unwrap_or_else(|_| "{\"code\":\"invalid_agent_contract\"}".to_string())
}

pub struct EnvGuard {
    old: BTreeMap<String, Option<String>>,
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

impl EnvGuard {
    pub fn set(values: &BTreeMap<String, String>) -> Self {
        let mut old = BTreeMap::new();
        for (key, value) in values {
            old.insert(key.clone(), std::env::var(key).ok());
            unsafe {
                std::env::set_var(key, value);
            }
        }
        Self { old }
    }

    pub fn restore(&mut self) {
        for (key, value) in std::mem::take(&mut self.old) {
            match value {
                Some(value) => unsafe {
                    std::env::set_var(key, value);
                },
                None => unsafe {
                    std::env::remove_var(key);
                },
            }
        }
    }
}
