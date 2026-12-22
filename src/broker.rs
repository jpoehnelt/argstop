use anyhow::{Context, Result, anyhow};
use argstop_core::contract::{ApprovalGrant, AutoApproveTier, Effect, Intent, Reversibility};
use argstop_core::crypto::{decode_hex_32, intent_core_digest, sign_approval_grant};
use argstop_core::engine::classify_argv;
use clap::ValueEnum;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_GRANT_TTL_SECS: u64 = 120;
const MAX_WEBHOOK_RESPONSE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum BrokerMode {
    Interactive,
    MacosDialog,
    AllowAll,
    DenyAll,
    Exec,
    Webhook,
}

impl BrokerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            BrokerMode::Interactive => "interactive",
            BrokerMode::MacosDialog => "macos-dialog",
            BrokerMode::AllowAll => "allow-all",
            BrokerMode::DenyAll => "deny-all",
            BrokerMode::Exec => "exec",
            BrokerMode::Webhook => "webhook",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum BrokerAutoApprove {
    #[default]
    None,
    Local,
    Reversible,
    All,
}

impl From<BrokerAutoApprove> for AutoApproveTier {
    fn from(val: BrokerAutoApprove) -> Self {
        match val {
            BrokerAutoApprove::None => AutoApproveTier::None,
            BrokerAutoApprove::Local => AutoApproveTier::Local,
            BrokerAutoApprove::Reversible => AutoApproveTier::Reversible,
            BrokerAutoApprove::All => AutoApproveTier::All,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApprovalDecision {
    Denied,
    AllowOnce,
    AllowAlways,
}

#[cfg(unix)]
type SessionGrantCache = Arc<Mutex<HashMap<(String, String, String), u64>>>;

#[cfg(unix)]
type SigningKeyState = Option<(Option<SystemTime>, [u8; 32])>;

#[cfg(unix)]
type SharedSigningKey = Arc<Mutex<SigningKeyState>>;

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub socket_path: PathBuf,
    pub key_file: Option<PathBuf>,
    pub key_id: String,
    pub mode: BrokerMode,
    pub auto_approve: AutoApproveTier,
    pub session_ttl_secs: u64,
    pub policy_cmd: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_token_env: Option<String>,
    pub recipes_dir: Option<PathBuf>,
    pub max_requests: Option<usize>,
    pub socket_mode: Option<u32>,
    pub quiet: bool,
}

#[derive(Debug, Deserialize)]
struct BrokerRequestEnvelope {
    intent: Intent,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    ttl_ms: Option<u64>,
}

#[cfg(unix)]
pub struct BrokerHandle {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl BrokerHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wake up blocking accept() on the listener socket.
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for BrokerHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

pub fn default_broker_socket_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("argstop").join("approval.sock");
    }
    PathBuf::from("/tmp").join("argstop-approval.sock")
}

pub fn run_broker(cfg: &BrokerConfig) -> Result<i32> {
    #[cfg(not(unix))]
    {
        let _ = cfg;
        Err(anyhow!("argstop broker requires a Unix-like host"))
    }
    #[cfg(unix)]
    run_broker_unix(cfg)
}

#[cfg(unix)]
fn validate_broker_config(cfg: &BrokerConfig) -> Result<()> {
    if cfg.mode == BrokerMode::Exec
        && cfg
            .policy_cmd
            .as_deref()
            .is_none_or(|cmd| cmd.trim().is_empty())
    {
        return Err(anyhow!("--policy-cmd is required when --mode exec is used"));
    }
    if cfg.mode == BrokerMode::Webhook {
        let url = cfg
            .webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("--webhook-url is required when --mode webhook is used"))?;
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(anyhow!("--webhook-url must start with http:// or https://"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn load_signing_key_state(key_file: Option<&Path>) -> Result<SigningKeyState> {
    let Some(path) = key_file else {
        return Ok(None);
    };
    let meta = std::fs::metadata(path).ok();
    let mtime = meta.and_then(|m| m.modified().ok());
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read Ed25519 private key {}", path.display()))?;
    let bytes = decode_hex_32(raw.trim(), "broker Ed25519 private key")?;
    Ok(Some((mtime, bytes)))
}

#[cfg(unix)]
fn bind_broker_listener(cfg: &BrokerConfig) -> Result<(UnixListener, SharedSigningKey)> {
    validate_broker_config(cfg)?;
    let initial_key = load_signing_key_state(cfg.key_file.as_deref())?;
    let key_state = Arc::new(Mutex::new(initial_key));

    if let Some(parent) = cfg.socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create socket parent directory {}",
                parent.display()
            )
        })?;
    }
    if cfg.socket_path.exists() {
        std::fs::remove_file(&cfg.socket_path).with_context(|| {
            format!(
                "failed to remove stale socket {}",
                cfg.socket_path.display()
            )
        })?;
    }

    let listener = UnixListener::bind(&cfg.socket_path)
        .with_context(|| format!("failed to bind socket {}", cfg.socket_path.display()))?;
    let mode_bits = cfg.socket_mode.unwrap_or(0o600);
    std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(mode_bits))?;

    if !cfg.quiet {
        eprintln!(
            "{}",
            json!({
                "event": "broker_listening",
                "socket": cfg.socket_path,
                "mode": cfg.mode.as_str(),
                "auto_approve": cfg.auto_approve.as_str(),
                "session_ttl_secs": cfg.session_ttl_secs,
                "key_id": cfg.key_id,
                "signed": cfg.key_file.is_some(),
            })
        );
    }
    Ok((listener, key_state))
}

#[cfg(unix)]
fn accept_loop(
    listener: UnixListener,
    cfg: BrokerConfig,
    key_state: SharedSigningKey,
    stop: Arc<AtomicBool>,
) {
    let redeemed_nonces: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::new()));
    let session_grants: SessionGrantCache = Arc::new(Mutex::new(HashMap::new()));
    let ui_lock = Arc::new(Mutex::new(()));

    let mut handled = 0usize;
    let mut workers = Vec::new();
    for conn in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let stream = match conn {
            Ok(stream) => stream,
            Err(err) => {
                if !stop.load(Ordering::SeqCst) {
                    eprintln!(
                        "{}",
                        json!({"event": "accept_error", "error": err.to_string()})
                    );
                }
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }

        // Reload key file automatically when rotated on disk.
        if let Some(path) = &cfg.key_file
            && let Ok(meta) = std::fs::metadata(path)
            && let Ok(mtime) = meta.modified()
        {
            let mut guard = key_state.lock().unwrap();
            let stale = guard.as_ref().is_none_or(|(prev, _)| *prev != Some(mtime));
            if stale && let Ok(Some(new_state)) = load_signing_key_state(Some(path)) {
                *guard = Some(new_state);
            }
        }

        let cfg_clone = cfg.clone();
        let key_arc = Arc::clone(&key_state);
        let nonces_arc = Arc::clone(&redeemed_nonces);
        let sessions_arc = Arc::clone(&session_grants);
        let ui_arc = Arc::clone(&ui_lock);
        workers.push(thread::spawn(move || {
            handle_connection(
                stream,
                &cfg_clone,
                &key_arc,
                &nonces_arc,
                &sessions_arc,
                &ui_arc,
            );
        }));

        handled += 1;
        if let Some(limit) = cfg.max_requests
            && handled >= limit
        {
            break;
        }
    }

    for w in workers {
        let _ = w.join();
    }
    let _ = std::fs::remove_file(&cfg.socket_path);
}

#[cfg(unix)]
pub fn spawn_broker(cfg: BrokerConfig) -> Result<BrokerHandle> {
    let (listener, key_state) = bind_broker_listener(&cfg)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let sock_path = cfg.socket_path.clone();
    let thread = thread::spawn(move || {
        accept_loop(listener, cfg, key_state, stop_clone);
    });
    Ok(BrokerHandle {
        socket_path: sock_path,
        stop,
        thread: Some(thread),
    })
}

#[cfg(unix)]
fn run_broker_unix(cfg: &BrokerConfig) -> Result<i32> {
    let (listener, key_state) = bind_broker_listener(cfg)?;
    let stop = Arc::new(AtomicBool::new(false));
    accept_loop(listener, cfg.clone(), key_state, stop);
    Ok(0)
}

#[cfg(unix)]
fn handle_classify_rpc(mut stream: UnixStream, cfg: &BrokerConfig, val: &Value) {
    let argv: Vec<String> = val
        .get("argv")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if argv.is_empty() {
        let _ = stream.write_all(b"{\"error\":\"argv must be a non-empty string array\"}\n");
        return;
    }
    let cwd = val.get("cwd").and_then(Value::as_str).unwrap_or(".");
    let contract_opt =
        match crate::contract_io::resolve_contract(&argv[0], cfg.recipes_dir.as_deref()) {
            Ok(found) => found.map(|r| r.contract),
            Err(err) => {
                let reply = json!({
                    "error": format!("failed to load contract for `{}`: {err}", argv[0]),
                });
                let _ = stream.write_all(format!("{reply}\n").as_bytes());
                return;
            }
        };
    let effective_tier = match val.get("auto_approve").and_then(Value::as_str) {
        Some(raw) => match raw.parse::<AutoApproveTier>() {
            Ok(t) => t,
            Err(err) => {
                let reply = json!({ "error": err });
                let _ = stream.write_all(format!("{reply}\n").as_bytes());
                return;
            }
        },
        None => cfg.auto_approve,
    };
    let reply = match classify_argv(contract_opt.as_ref(), &argv, Path::new(cwd)) {
        Ok(mut classification) => {
            classification.apply_auto_approve(effective_tier);
            serde_json::to_string(&classification)
                .unwrap_or_else(|_| "{\"error\":\"serialization failed\"}".to_string())
        }
        Err(err) => json!({ "error": err.to_string() }).to_string(),
    };
    let _ = stream.write_all(format!("{reply}\n").as_bytes());
}

#[cfg(unix)]
fn handle_connection(
    mut stream: UnixStream,
    cfg: &BrokerConfig,
    key_state: &SharedSigningKey,
    redeemed_nonces: &Arc<Mutex<HashMap<String, u64>>>,
    session_grants: &SessionGrantCache,
    ui_lock: &Arc<Mutex<()>>,
) {
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        let _ = stream.write_all(b"{\"approved\":false,\"decision\":\"deny\"}\n");
        return;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }

    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && val.get("op").and_then(Value::as_str) == Some("classify")
    {
        handle_classify_rpc(stream, cfg, &val);
        return;
    }

    let (intent, nonce, ttl_ms) =
        if let Ok(env) = serde_json::from_str::<BrokerRequestEnvelope>(trimmed) {
            (env.intent, env.nonce, env.ttl_ms)
        } else if let Ok(intent) = serde_json::from_str::<Intent>(trimmed) {
            (intent, String::new(), None)
        } else {
            let _ = stream.write_all(b"{\"approved\":false,\"decision\":\"deny\"}\n");
            return;
        };

    let Ok(intent_sha256) = intent_core_digest(&intent.core) else {
        let _ = stream.write_all(b"{\"approved\":false,\"decision\":\"deny\"}\n");
        return;
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Reject single-use nonce replay across concurrent clients.
    if !nonce.is_empty() {
        let mut guard = redeemed_nonces.lock().unwrap();
        guard.retain(|_, exp| *exp >= now_secs);
        if guard.contains_key(&nonce) {
            let _ = stream.write_all(
                b"{\"approved\":false,\"decision\":\"deny\",\"reason\":\"nonce_replayed\"}\n",
            );
            return;
        }
        guard.insert(nonce.clone(), now_secs + DEFAULT_GRANT_TTL_SECS);
    }

    let auto_approved = cfg.auto_approve.matches_intent(&intent);
    let session_key = (
        intent.core.tool.clone(),
        intent.core.command.clone(),
        intent.core.cwd.clone().unwrap_or_default(),
    );
    let mut session_cached = false;
    let approved = if auto_approved {
        true
    } else {
        if cfg.session_ttl_secs > 0 {
            let mut guard = session_grants.lock().unwrap();
            guard.retain(|_, exp| *exp >= now_secs);
            if guard.contains_key(&session_key) {
                session_cached = true;
            }
        }
        if session_cached {
            true
        } else {
            let _ui_guard = match cfg.mode {
                BrokerMode::Interactive | BrokerMode::MacosDialog => Some(ui_lock.lock().unwrap()),
                _ => None,
            };
            match evaluate_decision(cfg, &intent, trimmed, &intent_sha256, &nonce, ttl_ms) {
                Ok(ApprovalDecision::AllowAlways) => {
                    if cfg.session_ttl_secs > 0 {
                        let mut guard = session_grants.lock().unwrap();
                        guard.insert(session_key, now_secs + cfg.session_ttl_secs);
                    }
                    true
                }
                Ok(ApprovalDecision::AllowOnce) => true,
                Ok(ApprovalDecision::Denied) => false,
                Err(err) => {
                    eprintln!(
                        "{}",
                        json!({
                            "event": "approval_error",
                            "mode": cfg.mode.as_str(),
                            "error": err.to_string(),
                        })
                    );
                    false
                }
            }
        }
    };

    let sk_opt = key_state.lock().unwrap().map(|(_, sk)| sk);
    let reply = if approved {
        if let Some(sk) = sk_opt {
            let ttl_secs = ttl_ms
                .map(|ms| (ms / 1000).clamp(5, 3600))
                .unwrap_or(DEFAULT_GRANT_TTL_SECS);
            let grant = ApprovalGrant {
                v: 1,
                keyid: cfg.key_id.clone(),
                intent_sha256: intent_sha256.clone(),
                nonce: nonce.clone(),
                iat: now_secs,
                exp: now_secs + ttl_secs,
                max_uses: 1,
            };
            match sign_approval_grant(&sk, &grant) {
                Ok(grant_tok) => json!({
                    "approved": true,
                    "decision": "allow",
                    "grant": grant_tok,
                    "keyid": cfg.key_id,
                }),
                Err(_) => json!({
                    "approved": false,
                    "decision": "deny",
                }),
            }
        } else {
            json!({
                "approved": true,
                "decision": "allow",
            })
        }
    } else {
        json!({
            "approved": false,
            "decision": "deny",
        })
    };

    let _ = stream.write_all(format!("{reply}\n").as_bytes());
    if !cfg.quiet {
        eprintln!(
            "{}",
            json!({
                "event": "approval_decision",
                "tool": intent.core.tool,
                "command": intent.core.command,
                "effect": intent.core.effect,
                "reversible": intent.core.reversible,
                "cwd": intent.core.cwd,
                "approved": approved,
                "auto_approved": auto_approved,
                "auto_approve": cfg.auto_approve.as_str(),
                "session_cached": session_cached,
                "signed": approved && sk_opt.is_some(),
                "key_id": cfg.key_id,
                "intent_sha256": intent_sha256,
            })
        );
    }
}

fn evaluate_decision(
    cfg: &BrokerConfig,
    intent: &Intent,
    raw_line: &str,
    intent_sha256: &str,
    nonce: &str,
    ttl_ms: Option<u64>,
) -> Result<ApprovalDecision> {
    match cfg.mode {
        BrokerMode::AllowAll => Ok(ApprovalDecision::AllowOnce),
        BrokerMode::DenyAll => Ok(ApprovalDecision::Denied),
        BrokerMode::Exec => {
            let cmd_line = cfg
                .policy_cmd
                .as_deref()
                .ok_or_else(|| anyhow!("missing --policy-cmd"))?;
            Ok(if evaluate_policy_command(cmd_line, raw_line)? {
                ApprovalDecision::AllowOnce
            } else {
                ApprovalDecision::Denied
            })
        }
        BrokerMode::Webhook => evaluate_webhook(cfg, intent, intent_sha256, nonce, ttl_ms),
        BrokerMode::Interactive => prompt_interactive(intent),
        BrokerMode::MacosDialog => Ok(if prompt_macos_dialog(intent)? {
            ApprovalDecision::AllowOnce
        } else {
            ApprovalDecision::Denied
        }),
    }
}

fn parse_approval_json_body(body: &str) -> Result<ApprovalDecision> {
    let val: Value = serde_json::from_str(body.trim())
        .with_context(|| "webhook returned non-JSON response body")?;
    if let Some(d) = val.get("decision").and_then(Value::as_str) {
        match d.trim().to_ascii_lowercase().as_str() {
            "allow-always" => return Ok(ApprovalDecision::AllowAlways),
            "allow" | "approve" | "allow-once" | "auto_approve" => {
                return Ok(ApprovalDecision::AllowOnce);
            }
            "deny" | "block" | "reject" => return Ok(ApprovalDecision::Denied),
            _ => {}
        }
    }
    if val
        .get("approved")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Ok(ApprovalDecision::AllowOnce);
    }
    Ok(ApprovalDecision::Denied)
}

fn evaluate_webhook(
    cfg: &BrokerConfig,
    intent: &Intent,
    intent_sha256: &str,
    nonce: &str,
    ttl_ms: Option<u64>,
) -> Result<ApprovalDecision> {
    let url = cfg
        .webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing --webhook-url"))?;
    let token = cfg
        .webhook_token_env
        .as_deref()
        .and_then(|name| std::env::var(name).ok())
        .filter(|val| !val.is_empty());
    let timeout = Duration::from_millis(
        ttl_ms
            .unwrap_or(DEFAULT_GRANT_TTL_SECS * 1000)
            .clamp(1000, 3_600_000),
    );
    let summary = format_intent_summary(intent);
    let destructive = intent
        .annotations
        .as_ref()
        .is_some_and(|a| a.destructive_hint)
        || intent.core.effect >= Effect::Delete
        || intent.core.reversible == Reversibility::No;
    let severity = if destructive { "critical" } else { "warning" };
    let effective_ttl_ms = ttl_ms.unwrap_or(DEFAULT_GRANT_TTL_SECS * 1000);
    let payload = serde_json::to_string(&json!({
        "v": 1,
        "intent": intent,
        "intent_sha256": intent_sha256,
        "nonce": nonce,
        "ttl_ms": effective_ttl_ms,
        "summary": summary,
        "card": {
            "title": format!("Approve {} {}", intent.core.tool, intent.core.command),
            "summary": summary,
            "severity": severity,
            "tool": intent.core.tool,
            "command": intent.core.command,
            "argv": intent.core.argv,
            "cwd": intent.core.cwd,
            "effect": intent.core.effect,
            "reversible": intent.core.reversible,
            "destructive": destructive,
            "network": intent.core.network,
            "intent_sha256": intent_sha256,
            "nonce": nonce,
            "ttl_ms": effective_ttl_ms,
        },
    }))?;

    if let Some(rest) = url.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = parse_http_authority(authority, 80)?;
        let addr = (host.as_str(), port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| anyhow!("could not resolve webhook host `{host}`"))?;
        let mut stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(10)))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut req = format!(
            "POST {path} HTTP/1.0\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            payload.len()
        );
        if let Some(tok) = &token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut resp = String::new();
        stream
            .take(MAX_WEBHOOK_RESPONSE_BYTES)
            .read_to_string(&mut resp)?;
        let (headers, body) = resp
            .split_once("\r\n\r\n")
            .or_else(|| resp.split_once("\n\n"))
            .ok_or_else(|| anyhow!("invalid HTTP response from webhook"))?;
        let status_line = headers.lines().next().unwrap_or_default();
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("invalid HTTP status line from webhook: {status_line}"))?;
        if !(200..300).contains(&status_code) {
            return Err(anyhow!("webhook returned HTTP {status_code}"));
        }
        return parse_approval_json_body(body);
    }

    if url.starts_with("https://") {
        let max_secs = timeout.as_secs().clamp(1, 3600).to_string();
        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsS",
            "--proto",
            "=https",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--max-time",
            &max_secs,
            "--data-binary",
            "@-",
        ]);
        if let Some(tok) = &token {
            cmd.args(["-H", &format!("Authorization: Bearer {tok}")]);
        }
        cmd.arg(url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .with_context(|| "failed to invoke curl for https:// webhook")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(payload.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(anyhow!(
                "https webhook failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        return parse_approval_json_body(&String::from_utf8_lossy(&out.stdout));
    }

    Err(anyhow!("unsupported webhook URL scheme: {url}"))
}

fn parse_http_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (host, rest) = after_open
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 host in webhook URL: {authority}"))?;
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse()
                .with_context(|| format!("invalid port in webhook URL: {authority}"))?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p
            .parse()
            .with_context(|| format!("invalid port in webhook URL: {authority}"))?;
        return Ok((host.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}

fn evaluate_policy_command(cmd_line: &str, raw_line: &str) -> Result<bool> {
    let parts = shell_words::split(cmd_line)
        .map_err(|err| anyhow!("invalid --policy-cmd `{cmd_line}`: {err}"))?;
    let (prog, args) = parts
        .split_first()
        .ok_or_else(|| anyhow!("--policy-cmd must not be empty"))?;
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn policy command `{prog}`"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(raw_line.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let status = child.wait()?;
    Ok(status.success())
}

fn format_intent_summary(intent: &Intent) -> String {
    let net = if intent.core.network.is_empty() {
        "none".to_string()
    } else {
        intent.core.network.join(", ")
    };
    let destructive = intent
        .annotations
        .as_ref()
        .is_some_and(|a| a.destructive_hint);
    let cwd = intent.core.cwd.as_deref().unwrap_or("<unknown>");
    format!(
        "Tool: {}\nCommand: {}\nCwd: {}\nArgv: {}\nEffect: {} (reversible: {}, destructive: {})\nNetwork: {}",
        intent.core.tool,
        intent.core.command,
        cwd,
        intent.core.argv.join(" "),
        intent.core.effect,
        intent.core.reversible,
        destructive,
        net
    )
}

fn prompt_interactive(intent: &Intent) -> Result<ApprovalDecision> {
    let summary = format_intent_summary(intent);
    let prompt_body = format!("\n[argstop approval request]\n{summary}\nApprove? [y/a/N]: ");
    let parse = |raw: &str| match raw.trim().to_ascii_lowercase().as_str() {
        "a" | "always" => ApprovalDecision::AllowAlways,
        "y" | "yes" => ApprovalDecision::AllowOnce,
        _ => ApprovalDecision::Denied,
    };
    if let Ok(mut tty) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(Path::new("/dev/tty"))
    {
        tty.write_all(prompt_body.as_bytes())?;
        tty.flush()?;
        let mut buf = String::new();
        let mut reader = BufReader::new(tty);
        reader.read_line(&mut buf)?;
        return Ok(parse(&buf));
    }
    let mut buf = String::new();
    let _ = std::io::stdin().take(64).read_to_string(&mut buf);
    Ok(parse(&buf))
}

fn prompt_macos_dialog(intent: &Intent) -> Result<bool> {
    #[cfg(target_os = "macos")]
    {
        let summary = format_intent_summary(intent);
        let script = r#"on run argv
set msg to item 1 of argv
display dialog msg with title "Argstop Approval" buttons {"Deny", "Approve"} default button "Deny" cancel button "Deny"
end run"#;
        let output = Command::new("osascript")
            .args(["-e", script, "--", &summary])
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(output.status.success() && stdout.contains("button returned:Approve"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = intent;
        Ok(false)
    }
}
