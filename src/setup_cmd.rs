use crate::artifact::generate_ed25519_keypair;
use crate::broker::BrokerMode;
use crate::exec_cmd::{resolve_shim_binary, select_contracts};
use crate::policy::derive_codex_rules;
use anyhow::{Context, Result, anyhow};
use argstop_core::contract::AutoApproveTier;
use argstop_core::engine::install_shims;
use serde_json::json;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_SHELL_TOOLS: &str = "agy,codex,openclaw,hermes";

const AG_PLUGIN_JSON: &str = include_str!("../examples/claws/antigravity/plugin.json");
const AG_HOOKS_JSON: &str = include_str!("../examples/claws/antigravity/hooks.json");
const AG_LOGO_SVG: &str = include_str!("../examples/claws/antigravity/assets/logo.svg");
const AG_SKILL_MD: &str = include_str!("../examples/claws/antigravity/skills/argstop/SKILL.md");

const OPENCLAW_PACKAGE_JSON: &str = include_str!("../examples/claws/openclaw/package.json");
const OPENCLAW_PLUGIN_JSON: &str = include_str!("../examples/claws/openclaw/openclaw.plugin.json");
const OPENCLAW_PLUGIN_MJS: &str = include_str!("../examples/claws/openclaw/plugin.mjs");
const OPENCLAW_WEBHOOK_MJS: &str = include_str!("../examples/claws/openclaw/webhook_approver.mjs");

const HERMES_PLUGIN_YAML: &str = include_str!("../examples/claws/hermes/plugin.yaml");
const HERMES_INIT_PY: &str = include_str!("../examples/claws/hermes/__init__.py");
const HERMES_ADAPTER_PY: &str = include_str!("../examples/claws/hermes/argstop_hermes.py");

#[derive(Debug, Clone)]
pub struct UserPaths {
    pub base_dir: PathBuf,
    pub keys_dir: PathBuf,
    pub priv_key: PathBuf,
    pub pub_key: PathBuf,
    pub shims_dir: PathBuf,
    pub pid_file: PathBuf,
    pub log_file: PathBuf,
    pub sock_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClawTarget {
    Antigravity,
    Openclaw,
    Hermes,
    Codex,
}

impl ClawTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            ClawTarget::Antigravity => "antigravity",
            ClawTarget::Openclaw => "openclaw",
            ClawTarget::Hermes => "hermes",
            ClawTarget::Codex => "codex",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SetupClawConfig {
    pub target_path: Option<PathBuf>,
    pub mode: Option<BrokerMode>,
    pub auto_approve: AutoApproveTier,
    pub session_ttl_secs: u64,
    pub webhook_url: Option<String>,
    pub webhook_token_env: Option<String>,
    pub policy_cmd: Option<String>,
    pub shim_bin: Option<PathBuf>,
    pub recipes_dir: Option<PathBuf>,
    pub tools: Option<Vec<String>>,
    pub all_tools: bool,
    pub uninstall: bool,
}

fn current_uid_str() -> String {
    if let Ok(uid) = std::env::var("UID")
        && !uid.trim().is_empty()
    {
        return uid.trim().to_string();
    }
    Command::new("id")
        .arg("-u")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "user".to_string())
}

pub fn resolve_user_paths() -> Result<UserPaths> {
    let custom_home = std::env::var("ARGSTOP_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let base_dir = if let Some(ref dir) = custom_home {
        PathBuf::from(dir)
    } else if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        PathBuf::from(xdg).join("argstop")
    } else {
        let home = std::env::var("HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| anyhow!("HOME or ARGSTOP_HOME must be set"))?;
        PathBuf::from(home).join(".local/share/argstop")
    };

    let sock_path = if custom_home.is_some() {
        base_dir.join("approval.sock")
    } else if let Ok(xdg_rt) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg_rt.trim().is_empty()
    {
        PathBuf::from(xdg_rt).join("argstop/approval.sock")
    } else {
        PathBuf::from(format!("/tmp/argstop-{}", current_uid_str())).join("approval.sock")
    };

    let keys_dir = base_dir.join("keys");
    Ok(UserPaths {
        priv_key: keys_dir.join("broker.ed25519.key"),
        pub_key: keys_dir.join("broker.ed25519.pub"),
        keys_dir,
        shims_dir: base_dir.join("shims"),
        pid_file: base_dir.join("broker.pid"),
        log_file: base_dir.join("broker.log"),
        sock_path,
        base_dir,
    })
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create directory {}", dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn ensure_keys(paths: &UserPaths) -> Result<bool> {
    if paths.priv_key.is_file() && paths.pub_key.is_file() {
        return Ok(false);
    }
    ensure_dir_0700(&paths.keys_dir)?;
    let kp = generate_ed25519_keypair("user-broker")?;
    fs::write(&paths.priv_key, format!("{}\n", kp.private_key_hex))?;
    #[cfg(unix)]
    fs::set_permissions(&paths.priv_key, fs::Permissions::from_mode(0o600))?;
    fs::write(&paths.pub_key, format!("{}\n", kp.public_key_hex))?;
    #[cfg(unix)]
    fs::set_permissions(&paths.pub_key, fs::Permissions::from_mode(0o644))?;
    Ok(true)
}

fn ensure_shims(
    paths: &UserPaths,
    shim_bin: Option<&Path>,
    recipes_dir: Option<&Path>,
    tools: Option<&[String]>,
    all_tools: bool,
) -> Result<Vec<String>> {
    let resolved_shim = resolve_shim_binary(shim_bin)?;
    let (selected, _) = select_contracts(recipes_dir, tools, all_tools)?;
    if !selected.is_empty() {
        install_shims(&paths.shims_dir, &resolved_shim, None, &selected)?;
    } else {
        fs::create_dir_all(&paths.shims_dir)?;
    }
    Ok(selected)
}

fn broker_is_alive(sock_path: &Path) -> bool {
    #[cfg(unix)]
    {
        sock_path.exists() && UnixStream::connect(sock_path).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = sock_path;
        false
    }
}

fn effective_daemon_mode(
    mode: Option<BrokerMode>,
    webhook_url: Option<&str>,
    policy_cmd: Option<&str>,
) -> BrokerMode {
    if let Some(m) = mode {
        return m;
    }
    if webhook_url.is_some_and(|s| !s.trim().is_empty()) {
        return BrokerMode::Webhook;
    }
    if policy_cmd.is_some_and(|s| !s.trim().is_empty()) {
        return BrokerMode::Exec;
    }
    if cfg!(target_os = "macos") {
        BrokerMode::MacosDialog
    } else {
        // Avoid blocking on a non-existent /dev/tty in a detached daemon.
        BrokerMode::DenyAll
    }
}

struct BrokerStart<'a> {
    mode: Option<BrokerMode>,
    auto_approve: AutoApproveTier,
    session_ttl_secs: u64,
    webhook_url: Option<&'a str>,
    webhook_token_env: Option<&'a str>,
    policy_cmd: Option<&'a str>,
    recipes_dir: Option<&'a Path>,
}

fn ensure_broker(paths: &UserPaths, opts: &BrokerStart<'_>) -> Result<bool> {
    if broker_is_alive(&paths.sock_path) {
        return Ok(false);
    }
    ensure_dir_0700(&paths.base_dir)?;
    if let Some(parent) = paths.sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_0700(parent)?;
    }
    if paths.sock_path.exists() {
        let _ = fs::remove_file(&paths.sock_path);
    }

    let exe = std::env::current_exe()?.canonicalize()?;
    let chosen_mode = effective_daemon_mode(opts.mode, opts.webhook_url, opts.policy_cmd);
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.log_file)
        .with_context(|| format!("failed to open broker log {}", paths.log_file.display()))?;

    let mut cmd = Command::new(exe);
    cmd.arg("broker")
        .arg("--mode")
        .arg(chosen_mode.as_str())
        .arg("--socket")
        .arg(&paths.sock_path)
        .arg("--key-file")
        .arg(&paths.priv_key)
        .arg("--key-id")
        .arg("user-broker")
        .arg("--socket-mode")
        .arg("0600")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_file));
    if opts.auto_approve != AutoApproveTier::None {
        cmd.arg("--auto-approve").arg(opts.auto_approve.as_str());
    }
    if opts.session_ttl_secs > 0 {
        cmd.arg("--session-ttl-secs")
            .arg(opts.session_ttl_secs.to_string());
    }
    if let Some(url) = opts.webhook_url {
        cmd.arg("--webhook-url").arg(url);
    }
    if let Some(tok_env) = opts.webhook_token_env {
        cmd.arg("--webhook-token-env").arg(tok_env);
    }
    if let Some(pcmd) = opts.policy_cmd {
        cmd.arg("--policy-cmd").arg(pcmd);
    }
    if let Some(dir) = opts.recipes_dir {
        cmd.arg("--recipes").arg(dir);
    }

    let child = cmd
        .spawn()
        .with_context(|| "failed to start background argstop broker")?;
    let pid = child.id();
    let _ = fs::write(&paths.pid_file, format!("{pid}\n"));

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if broker_is_alive(&paths.sock_path) {
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(anyhow!(
        "background broker did not bind {} in time (check {})",
        paths.sock_path.display(),
        paths.log_file.display()
    ))
}

fn stop_broker(paths: &UserPaths) -> bool {
    let mut signaled = false;
    if let Ok(raw) = fs::read_to_string(&paths.pid_file) {
        let pid = raw.trim();
        if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
            signaled = Command::new("kill")
                .args(["-TERM", pid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
        }
    }
    if signaled {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && broker_is_alive(&paths.sock_path) {
            thread::sleep(Duration::from_millis(25));
        }
    }
    let _ = fs::remove_file(&paths.pid_file);
    if !broker_is_alive(&paths.sock_path) {
        let _ = fs::remove_file(&paths.sock_path);
    }
    signaled
}

pub fn run_setup_shell(
    tools: Option<&str>,
    mode: Option<BrokerMode>,
    auto_approve: AutoApproveTier,
    session_ttl_secs: u64,
) -> Result<i32> {
    let raw = tools.unwrap_or(DEFAULT_SHELL_TOOLS);
    let mode_flag = mode
        .map(|m| format!(" --mode {}", m.as_str()))
        .unwrap_or_default();
    let auto_flag = if auto_approve != AutoApproveTier::None {
        format!(" --auto-approve {}", auto_approve.as_str())
    } else {
        String::new()
    };
    let ttl_flag = if session_ttl_secs > 0 {
        format!(" --session-ttl-secs {session_ttl_secs}")
    } else {
        String::new()
    };
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !item
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(anyhow!("invalid tool name `{item}` for shell wrapper"));
        }
        println!(
            "{item}() {{ command argstop exec{mode_flag}{auto_flag}{ttl_flag} -- {item} \"$@\"; }}"
        );
    }
    Ok(0)
}

fn default_claw_path(target: ClawTarget, explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow!("HOME must be set or pass an explicit destination flag"))?;
    let home_dir = PathBuf::from(home);
    Ok(match target {
        ClawTarget::Antigravity => home_dir.join(".gemini/config/plugins/argstop"),
        ClawTarget::Openclaw => home_dir.join(".openclaw/plugins/argstop"),
        ClawTarget::Hermes => home_dir.join(".hermes/plugins/argstop"),
        ClawTarget::Codex => home_dir.join(".codex/rules/argstop.rules"),
    })
}

fn write_plugin_file(root: &Path, rel: &str, contents: &str) -> Result<()> {
    let dest = root.join(rel);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dest, contents)
        .with_context(|| format!("failed to write plugin file {}", dest.display()))?;
    Ok(())
}

pub fn run_setup_claw(target: ClawTarget, cfg: &SetupClawConfig) -> Result<i32> {
    let paths = resolve_user_paths()?;
    let dest = default_claw_path(target, cfg.target_path.as_deref())?;

    if cfg.uninstall {
        let removed = if target == ClawTarget::Codex {
            if dest.is_file() {
                fs::remove_file(&dest)?;
                true
            } else {
                false
            }
        } else if dest.is_dir() {
            fs::remove_dir_all(&dest)?;
            true
        } else {
            false
        };
        let stopped = stop_broker(&paths);
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "uninstalled",
                "target": target.as_str(),
                "path": dest,
                "removed": removed,
                "broker_stopped": stopped,
            }))?
        );
        return Ok(0);
    }

    let keys_created = ensure_keys(&paths)?;
    let shimmed_tools = ensure_shims(
        &paths,
        cfg.shim_bin.as_deref(),
        cfg.recipes_dir.as_deref(),
        cfg.tools.as_deref(),
        cfg.all_tools,
    )?;
    let broker_started = ensure_broker(
        &paths,
        &BrokerStart {
            mode: cfg.mode,
            auto_approve: cfg.auto_approve,
            session_ttl_secs: cfg.session_ttl_secs,
            webhook_url: cfg.webhook_url.as_deref(),
            webhook_token_env: cfg.webhook_token_env.as_deref(),
            policy_cmd: cfg.policy_cmd.as_deref(),
            recipes_dir: cfg.recipes_dir.as_deref(),
        },
    )?;

    match target {
        ClawTarget::Antigravity => {
            fs::create_dir_all(&dest)?;
            write_plugin_file(&dest, "plugin.json", AG_PLUGIN_JSON)?;
            let hooks_rendered = if cfg.auto_approve != AutoApproveTier::None {
                AG_HOOKS_JSON.replace(
                    "argstop classify --stdin-hook --format antigravity-hook",
                    &format!(
                        "argstop classify --stdin-hook --format antigravity-hook --auto-approve {}",
                        cfg.auto_approve.as_str()
                    ),
                )
            } else {
                AG_HOOKS_JSON.to_string()
            };
            write_plugin_file(&dest, "hooks.json", &hooks_rendered)?;
            write_plugin_file(&dest, "assets/logo.svg", AG_LOGO_SVG)?;
            write_plugin_file(&dest, "skills/argstop/SKILL.md", AG_SKILL_MD)?;
        }
        ClawTarget::Openclaw => {
            fs::create_dir_all(&dest)?;
            write_plugin_file(&dest, "package.json", OPENCLAW_PACKAGE_JSON)?;
            write_plugin_file(&dest, "openclaw.plugin.json", OPENCLAW_PLUGIN_JSON)?;
            write_plugin_file(&dest, "plugin.mjs", OPENCLAW_PLUGIN_MJS)?;
            write_plugin_file(&dest, "webhook_approver.mjs", OPENCLAW_WEBHOOK_MJS)?;
        }
        ClawTarget::Hermes => {
            fs::create_dir_all(&dest)?;
            write_plugin_file(&dest, "plugin.yaml", HERMES_PLUGIN_YAML)?;
            write_plugin_file(&dest, "__init__.py", HERMES_INIT_PY)?;
            write_plugin_file(&dest, "argstop_hermes.py", HERMES_ADAPTER_PY)?;
        }
        ClawTarget::Codex => {
            let (_, contracts) = select_contracts(
                cfg.recipes_dir.as_deref(),
                cfg.tools.as_deref(),
                cfg.all_tools,
            )?;
            let mut sections = Vec::with_capacity(contracts.len());
            for contract in &contracts {
                sections.push(derive_codex_rules(contract)?);
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, sections.join("\n"))
                .with_context(|| format!("failed to write Codex rules {}", dest.display()))?;
        }
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "ok",
            "target": target.as_str(),
            "path": dest,
            "shims_dir": paths.shims_dir,
            "shimmed_tools": shimmed_tools,
            "keys_created": keys_created,
            "socket_path": paths.sock_path,
            "verify_key_file": paths.pub_key,
            "broker_started": broker_started,
            "auto_approve": cfg.auto_approve.as_str(),
            "session_ttl_secs": cfg.session_ttl_secs,
        }))?
    );
    Ok(0)
}

pub fn run_setup_status() -> Result<i32> {
    let paths = resolve_user_paths()?;
    let shims_installed = fs::read_dir(&paths.shims_dir)
        .map(|iter| iter.filter_map(Result::ok).count())
        .unwrap_or(0);
    let ag_installed = default_claw_path(ClawTarget::Antigravity, None)
        .ok()
        .is_some_and(|p| p.join("plugin.json").is_file());
    let openclaw_installed = default_claw_path(ClawTarget::Openclaw, None)
        .ok()
        .is_some_and(|p| p.join("openclaw.plugin.json").is_file());
    let hermes_installed = default_claw_path(ClawTarget::Hermes, None)
        .ok()
        .is_some_and(|p| p.join("plugin.yaml").is_file());
    let codex_installed = default_claw_path(ClawTarget::Codex, None)
        .ok()
        .is_some_and(|p| p.is_file());
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "base_dir": paths.base_dir,
            "shims_dir": paths.shims_dir,
            "shims_installed": shims_installed,
            "keys_present": paths.priv_key.is_file() && paths.pub_key.is_file(),
            "socket_path": paths.sock_path,
            "broker_running": broker_is_alive(&paths.sock_path),
            "antigravity_plugin_installed": ag_installed,
            "openclaw_plugin_installed": openclaw_installed,
            "hermes_plugin_installed": hermes_installed,
            "codex_rules_installed": codex_installed,
        }))?
    );
    Ok(0)
}

pub fn run_setup_stop() -> Result<i32> {
    let paths = resolve_user_paths()?;
    let stopped = stop_broker(&paths);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "socket_path": paths.sock_path,
            "stopped": stopped,
        }))?
    );
    Ok(0)
}
