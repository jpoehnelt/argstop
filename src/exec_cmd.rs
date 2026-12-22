use crate::artifact::generate_ed25519_keypair;
use crate::broker::{BrokerConfig, BrokerMode, spawn_broker};
use crate::contract_io::list_available_contracts;
use crate::policy::derive_srt_merged_policy;
use anyhow::{Context, Result, anyhow};
use argstop_core::contract::{AutoApproveTier, Contract};
use argstop_core::engine::{install_shims, locate_real_binary};
use std::collections::BTreeSet;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct ExecConfig {
    pub mode: Option<BrokerMode>,
    pub auto_approve: AutoApproveTier,
    pub session_ttl_secs: u64,
    pub webhook_url: Option<String>,
    pub webhook_token_env: Option<String>,
    pub policy_cmd: Option<String>,
    pub socket: Option<PathBuf>,
    pub verify_key_file: Option<PathBuf>,
    pub shim_bin: Option<PathBuf>,
    pub recipes_dir: Option<PathBuf>,
    pub tools: Option<Vec<String>>,
    pub all_tools: bool,
    pub timeout_ms: Option<u64>,
    pub audit_log: Option<PathBuf>,
    pub sandbox_srt: bool,
    pub command: Vec<String>,
}

struct EphemeralDir(PathBuf);

impl EphemeralDir {
    fn create() -> Result<Self> {
        let base = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("argstop"))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        fs::create_dir_all(&base)
            .with_context(|| format!("failed to create runtime dir {}", base.display()))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("am-exec-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create ephemeral dir {}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EphemeralDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn resolve_shim_binary(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.canonicalize().unwrap_or_else(|_| path.to_path_buf()));
        }
        return Err(anyhow!("--shim-bin `{}` does not exist", path.display()));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Ok(canon) = exe.canonicalize()
        && let Some(parent) = canon.parent()
    {
        let sibling = parent.join("argstop-shim");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(found) = locate_real_binary("argstop-shim") {
        return Ok(found.canonicalize().unwrap_or(found));
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("argstop-shim");
            if candidate.is_file() {
                return Ok(candidate.canonicalize().unwrap_or(candidate));
            }
        }
    }
    Err(anyhow!(
        "argstop-shim binary not found next to argstop or on PATH; pass --shim-bin <path>"
    ))
}

pub fn select_contracts(
    recipes_dir: Option<&Path>,
    tools: Option<&[String]>,
    all_tools: bool,
) -> Result<(Vec<String>, Vec<Contract>)> {
    let available = list_available_contracts(recipes_dir)?;
    let filter: Option<BTreeSet<&str>> =
        tools.map(|items| items.iter().map(String::as_str).collect());
    let mut names = Vec::new();
    let mut contracts = Vec::new();
    for entry in available {
        let tool = entry.contract.tool.clone();
        if let Some(allowed) = &filter {
            if !allowed.contains(tool.as_str()) {
                continue;
            }
        } else if !all_tools && locate_real_binary(entry.contract.binary_name()).is_none() {
            continue;
        }
        names.push(tool);
        contracts.push(entry.contract);
    }
    if let Some(allowed) = &filter {
        let selected_set: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        for missing in allowed {
            if !selected_set.contains(missing) {
                return Err(anyhow!("no contract found for requested tool `{missing}`"));
            }
        }
    }
    Ok((names, contracts))
}

fn default_broker_mode(cfg: &ExecConfig) -> BrokerMode {
    if let Some(mode) = cfg.mode {
        return mode;
    }
    if cfg.webhook_url.as_deref().is_some_and(|s| !s.is_empty()) {
        return BrokerMode::Webhook;
    }
    if cfg.policy_cmd.as_deref().is_some_and(|s| !s.is_empty()) {
        return BrokerMode::Exec;
    }
    if cfg!(target_os = "macos") {
        BrokerMode::MacosDialog
    } else {
        BrokerMode::Interactive
    }
}

pub fn run_exec(cfg: &ExecConfig) -> Result<i32> {
    #[cfg(not(unix))]
    {
        let _ = cfg;
        Err(anyhow!("argstop exec requires a Unix-like host"))
    }
    #[cfg(unix)]
    run_exec_unix(cfg)
}

#[cfg(unix)]
fn run_exec_unix(cfg: &ExecConfig) -> Result<i32> {
    let (prog, prog_args) = cfg
        .command
        .split_first()
        .ok_or_else(|| anyhow!("missing command after `--`"))?;

    let eph = EphemeralDir::create()?;
    let shims_dir = eph.path().join("shims");
    let shim_bin = resolve_shim_binary(cfg.shim_bin.as_deref())?;
    let (tool_names, selected_contracts) = select_contracts(
        cfg.recipes_dir.as_deref(),
        cfg.tools.as_deref(),
        cfg.all_tools,
    )?;
    if !tool_names.is_empty() {
        install_shims(&shims_dir, &shim_bin, None, &tool_names)?;
    } else {
        fs::create_dir_all(&shims_dir)?;
    }

    let (sock_path, verify_key_file, broker_handle) = if let Some(existing_sock) = &cfg.socket {
        (existing_sock.clone(), cfg.verify_key_file.clone(), None)
    } else {
        let keys_dir = eph.path().join("keys");
        fs::create_dir_all(&keys_dir)?;
        let kp = generate_ed25519_keypair("exec")?;
        let key_path = keys_dir.join("exec.ed25519.key");
        let pub_path = keys_dir.join("exec.ed25519.pub");
        fs::write(&key_path, format!("{}\n", kp.private_key_hex))?;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        fs::write(&pub_path, format!("{}\n", kp.public_key_hex))?;
        fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o644))?;

        let sock = eph.path().join("approval.sock");
        let broker_cfg = BrokerConfig {
            socket_path: sock.clone(),
            key_file: Some(key_path),
            key_id: "exec".to_string(),
            mode: default_broker_mode(cfg),
            auto_approve: cfg.auto_approve,
            session_ttl_secs: cfg.session_ttl_secs,
            policy_cmd: cfg.policy_cmd.clone(),
            webhook_url: cfg.webhook_url.clone(),
            webhook_token_env: cfg.webhook_token_env.clone(),
            recipes_dir: cfg.recipes_dir.clone(),
            max_requests: None,
            socket_mode: Some(0o600),
            quiet: true,
        };
        let handle = spawn_broker(broker_cfg)?;
        (sock, Some(pub_path), Some(handle))
    };

    let existing_path = std::env::var("PATH").unwrap_or_default();
    let new_path = if existing_path.is_empty() {
        shims_dir.display().to_string()
    } else {
        format!("{}:{existing_path}", shims_dir.display())
    };

    let mut cmd = if cfg.sandbox_srt {
        let srt_path = eph.path().join("srt-settings.json");
        let srt_json = derive_srt_merged_policy(&selected_contracts, Some(&sock_path))?;
        fs::write(&srt_path, srt_json)?;
        let mut c = Command::new("srt");
        c.arg("--settings").arg(&srt_path).arg(prog).args(prog_args);
        c
    } else {
        let mut c = Command::new(prog);
        c.args(prog_args);
        c
    };

    cmd.env("PATH", new_path)
        .env("ARGSTOP_APPROVAL_SOCK", &sock_path)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(pub_path) = &verify_key_file {
        cmd.env("ARGSTOP_APPROVAL_VERIFY_KEY_FILE", pub_path);
    }
    if let Some(ms) = cfg.timeout_ms {
        cmd.env("ARGSTOP_APPROVAL_TIMEOUT_MS", ms.to_string());
    }
    if let Some(audit_log) = &cfg.audit_log {
        cmd.env("ARGSTOP_AUDIT_LOG", audit_log);
    }

    let status = cmd
        .status()
        .with_context(|| format!("failed to launch `{prog}`"))?;

    if let Some(handle) = broker_handle {
        handle.shutdown();
    }

    let code = status
        .code()
        .or_else(|| status.signal().map(|sig| 128 + sig))
        .unwrap_or(1);
    Ok(code)
}
