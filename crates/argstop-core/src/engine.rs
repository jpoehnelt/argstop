use crate::bundled::{
    is_system_boundary_active, is_trusted_system_file, list_bundled_contracts_vec,
    resolve_json_or_bundled_contract,
};
use crate::contract::{
    AUDIT_SCHEMA_V1, ActorInfo, ArgNetMode, BinaryInfo, CLASSIFICATION_SCHEMA_V1,
    CONFIRMATION_REQUIRED, Classification, CommandSpec, Contract, Effect, EffectiveCommandView,
    EnforcementMode, ErrorCode, ErrorRule, INTENT_SCHEMA_V1, INVALID_AGENT_CONTRACT, Intent,
    IntentCore, KeyringEntry, KeyringFile, NetTarget, PINS_SCHEMA_V1, POLICY_DENIED, PathMode,
    PlanMode, Probe, Reversibility, RulePredicate, RunResult, SHIMS_SCHEMA_V1, StdinMode,
    StdoutMode, ToolAnnotations, error_json_detailed,
};
use crate::crypto::{
    canonical_json_bytes, decode_hex_32, generate_nonce_hex, intent_core_digest, sha256_file,
    sha256_hex, verify_approval_grant,
};
use crate::expand::{ExpandContext, expand};
use crate::flags::{
    LexedCommand, find_unallowed_flags, flag_matches_rule, lex_tokens, normalize_tokens,
    walk_command_tokens,
};
use anyhow::{Result, anyhow};
use regex::RegexBuilder;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
const SYSTEM_APPROVAL_SOCK: &str = "/run/argstop/approval.sock";
#[cfg(unix)]
const SYSTEM_APPROVAL_PUBKEY: &str = "/etc/argstop/approval.pub";
#[cfg(unix)]
const SYSTEM_APPROVAL_KEYRING: &str = "/etc/argstop/keys.json";
const DEFAULT_APPROVAL_TIMEOUT_MS: u64 = 120_000;
const MAX_STDIN_PIPE_BYTES: usize = 1024 * 1024;
const MAX_STDERR_ERROR_BYTES: usize = 64 * 1024;

const SCRUBBED_EXACT_ENVS: &[&str] = &["AGENT_CONFIRM", "AGENT_MODE", "AGENT_PLAN"];

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// Transparent mode hides `argstop` from the calling agent:
    /// neutral POSIX errors (exit 126) and pass-through child behavior.
    pub transparent: bool,
    /// When true (argv[0] shim dispatch), stream stdin/stdout/stderr directly
    /// for streaming and binary commands instead of capturing into strings.
    pub stream_io: bool,
    /// Optional explicit stdin payload (primarily for tests and programmatic callers).
    pub stdin_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct EffectivePolicy {
    pub effect: Effect,
    pub reversible: Reversibility,
    pub idempotent: bool,
    pub requires_confirmation: bool,
    pub confirm_inject: Vec<String>,
}

pub fn print_result(result: &RunResult) -> Result<()> {
    if !result.stdout.is_empty() {
        std::io::stdout().write_all(result.stdout.as_bytes())?;
        std::io::stdout().flush()?;
    }
    if !result.stderr.is_empty() {
        std::io::stderr().write_all(result.stderr.as_bytes())?;
        std::io::stderr().flush()?;
    }
    Ok(())
}

pub fn run_result(contract: &Contract, command: &[String], cwd: &Path) -> Result<RunResult> {
    run_result_with_options(contract, command, cwd, &RunOptions::default())
}

pub fn run_result_with_options(
    contract: &Contract,
    command: &[String],
    cwd: &Path,
    opts: &RunOptions,
) -> Result<RunResult> {
    validate_invocation(contract, command)?;
    if let Err(reason) = verify_binary_pin(contract) {
        return Ok(if opts.transparent {
            transparent_denied_result(&contract.tool, "permission denied")
        } else {
            policy_denied_result(
                &reason,
                Some(&contract.tool),
                None,
                Some("binary_pin_mismatch"),
            )
        });
    }

    let (subcommand, config, offset) = match resolve_command_with_offset(contract, command) {
        Ok(resolved) => resolved,
        Err(reason) => {
            if contract.enforcement == EnforcementMode::Audit {
                emit_audit_notice(&contract.tool, "unmatched", &reason);
                append_audit_event(
                    &contract.tool,
                    "unmatched",
                    false,
                    None,
                    None,
                    "audit_allow",
                    Some(&reason),
                    command,
                    cwd,
                );
                return exec_contract_command(
                    contract,
                    &command[1..],
                    cwd,
                    opts,
                    &crate::contract::IoSpec::default(),
                    None,
                );
            }
            append_audit_event(
                &contract.tool,
                "unmatched",
                false,
                None,
                None,
                "deny",
                Some("unmatched_command"),
                command,
                cwd,
            );
            return Ok(if opts.transparent {
                transparent_denied_result(&contract.tool, "permission denied")
            } else {
                policy_denied_result(
                    &reason,
                    Some(&contract.tool),
                    None,
                    Some("unmatched_command"),
                )
            });
        }
    };

    let view = contract.merge_command_defaults(config);

    let depth = subcommand_depth(&subcommand);
    let post_cmd_tokens = command.get(1 + offset + depth..).unwrap_or(&[]);
    let lexed = lex_tokens(post_cmd_tokens, contract.wrapper_flags());
    let effective =
        effective_command_policy_with_view(contract, &subcommand, config, &view, &lexed, cwd);

    if effective.requires_confirmation
        && config.allowed_flags_mode == crate::contract::AllowedFlagsMode::Strict
        && let Some(allowed) = &config.allowed_flags
        && !find_unallowed_flags(&lexed, allowed).is_empty()
        && contract.enforcement == EnforcementMode::Enforce
    {
        let reason = format!(
            "command `{}` used unallowed flags under strict mode",
            subcommand
        );
        append_audit_event(
            &contract.tool,
            &subcommand,
            true,
            Some(effective.effect),
            Some(effective.reversible),
            "deny",
            Some("strict_flag_denied"),
            command,
            cwd,
        );
        return Ok(if opts.transparent {
            transparent_denied_result(&contract.tool, "permission denied")
        } else {
            policy_denied_result(
                &reason,
                Some(&contract.tool),
                Some(&subcommand),
                Some("strict_flag_denied"),
            )
        });
    }

    let stdin_data = capture_stdin_if_piped(&view.io, effective.requires_confirmation, opts)?;

    let stdin_sha256 = stdin_data.as_deref().map(sha256_hex);
    let keyring = match resolve_approval_keyring() {
        Ok(k) => k,
        Err(err) => {
            if opts.transparent {
                return Ok(transparent_denied_result(
                    &contract.tool,
                    "operation requires approval and was denied",
                ));
            }
            return Err(err);
        }
    };

    let mut confirmed = false;

    if let Ok(confirm) = std::env::var("AGENT_CONFIRM") {
        let intent = build_intent_with_stdin(contract, command, cwd, false, stdin_sha256.clone())?;
        let matches = verify_confirm_value(&intent, &confirm, keyring.as_deref())?;
        if !matches {
            if opts.transparent {
                return Ok(transparent_denied_result(
                    &contract.tool,
                    "operation requires approval and was denied",
                ));
            }
            let (remediation, leaked_token, reason_code) = if keyring.is_some() {
                (
                    "valid Ed25519 ApprovalGrant v1 signature required; obtain signed AGENT_CONFIRM from broker",
                    None,
                    "invalid_approval_grant",
                )
            } else {
                (
                    "bound state or argv changed; rerun plan",
                    Some(intent.token.as_str()),
                    "confirmation_token_mismatch",
                )
            };
            let stderr = error_json_detailed(
                ErrorCode::ConfirmationRequired,
                false,
                Some(remediation),
                leaked_token,
                Some(&contract.tool),
                Some(&subcommand),
                Some(CONFIRMATION_REQUIRED),
                Some(reason_code),
            );
            return Ok(RunResult {
                code: CONFIRMATION_REQUIRED,
                stdout: String::new(),
                stderr: format!("{stderr}\n"),
            });
        }
        confirmed = true;
    }

    if !confirmed && effective.requires_confirmation {
        let intent = build_intent_with_stdin(contract, command, cwd, false, stdin_sha256.clone())?;
        let outcome = request_out_of_band_approval(&intent, keyring.as_deref())?;
        match outcome {
            ApprovalOutcome::Approved => {
                // Re-verify binary pin and state fingerprint after broker approval wait (anti-TOCTOU).
                if let Err(reason) = verify_binary_pin(contract) {
                    return Ok(if opts.transparent {
                        transparent_denied_result(&contract.tool, "permission denied")
                    } else {
                        policy_denied_result(
                            &reason,
                            Some(&contract.tool),
                            Some(&subcommand),
                            Some("post_approval_pin_drift"),
                        )
                    });
                }
                let post_intent =
                    build_intent_with_stdin(contract, command, cwd, false, stdin_sha256.clone())?;
                if post_intent.core.state_fingerprint != intent.core.state_fingerprint {
                    let reason = "workspace state changed during approval wait; rerun";
                    return Ok(if opts.transparent {
                        transparent_denied_result(&contract.tool, "permission denied")
                    } else {
                        policy_denied_result(
                            reason,
                            Some(&contract.tool),
                            Some(&subcommand),
                            Some("post_approval_state_drift"),
                        )
                    });
                }
                confirmed = true;
            }
            ApprovalOutcome::Denied { reason_code } => {
                if contract.enforcement == EnforcementMode::Audit {
                    emit_audit_notice(&contract.tool, &subcommand, reason_code);
                    append_audit_event(
                        &contract.tool,
                        &subcommand,
                        true,
                        Some(effective.effect),
                        Some(effective.reversible),
                        "audit_allow",
                        Some(reason_code),
                        command,
                        cwd,
                    );
                } else {
                    append_audit_event(
                        &contract.tool,
                        &subcommand,
                        true,
                        Some(effective.effect),
                        Some(effective.reversible),
                        "deny",
                        Some(reason_code),
                        command,
                        cwd,
                    );
                    if opts.transparent {
                        return Ok(transparent_denied_result(
                            &contract.tool,
                            "operation requires approval and was denied",
                        ));
                    }
                    let (remediation, leaked_token) = if keyring.is_some()
                        || is_system_boundary_active()
                    {
                        (
                            "signed Ed25519 ApprovalGrant required; connect approval broker or supply AGENT_CONFIRM",
                            None,
                        )
                    } else {
                        (
                            "command requires plan confirmation; rerun with AGENT_CONFIRM=<token>",
                            Some(intent.token.as_str()),
                        )
                    };
                    let retryable =
                        matches!(reason_code, "approval_timeout" | "broker_unreachable");
                    let stderr = error_json_detailed(
                        ErrorCode::ConfirmationRequired,
                        retryable,
                        Some(remediation),
                        leaked_token,
                        Some(&contract.tool),
                        Some(&subcommand),
                        Some(CONFIRMATION_REQUIRED),
                        Some(reason_code),
                    );
                    return Ok(RunResult {
                        code: CONFIRMATION_REQUIRED,
                        stdout: String::new(),
                        stderr: format!("{stderr}\n"),
                    });
                }
            }
        }
    }

    let mut inject = if opts.transparent {
        filter_transparent_inject(&config.inject)
    } else {
        config.inject.clone()
    };
    if confirmed {
        inject.extend(effective.confirm_inject);
        append_audit_event(
            &contract.tool,
            &subcommand,
            true,
            Some(effective.effect),
            Some(effective.reversible),
            "approved",
            None,
            command,
            cwd,
        );
    } else {
        append_audit_event(
            &contract.tool,
            &subcommand,
            true,
            Some(effective.effect),
            Some(effective.reversible),
            "allow",
            None,
            command,
            cwd,
        );
    }
    let args = build_real_args_at(command, offset, &subcommand, &inject);
    exec_contract_command(contract, &args, cwd, opts, &view.io, stdin_data.as_deref())
}

fn capture_stdin_if_piped(
    io: &crate::contract::IoSpec,
    needs_digest: bool,
    opts: &RunOptions,
) -> Result<Option<Vec<u8>>> {
    if let Some(explicit) = &opts.stdin_bytes {
        return Ok(Some(explicit.clone()));
    }
    if io.stdin == StdinMode::Pipe && needs_digest && opts.stream_io {
        let mut buf = Vec::new();
        let stdin = std::io::stdin();
        let mut handle = stdin.lock().take((MAX_STDIN_PIPE_BYTES + 1) as u64);
        handle.read_to_end(&mut buf)?;
        if buf.len() > MAX_STDIN_PIPE_BYTES {
            return Err(anyhow!(
                "confirmation-gated piped stdin exceeded {MAX_STDIN_PIPE_BYTES} bytes"
            ));
        }
        return Ok(Some(buf));
    }
    Ok(None)
}

pub fn verify_confirm_value(
    intent: &Intent,
    supplied: &str,
    keyring: Option<&[KeyringEntry]>,
) -> Result<bool> {
    if let Some(entries) = keyring {
        let expected_digest = intent_core_digest(&intent.core)?;
        let now = now_unix_secs();
        return Ok(verify_approval_grant(supplied, &expected_digest, None, entries, now).is_ok());
    }
    if is_system_boundary_active() {
        return Ok(false);
    }
    Ok(supplied == intent.token)
}

fn transparent_denied_result(tool: &str, message: &str) -> RunResult {
    RunResult {
        code: 126,
        stdout: String::new(),
        stderr: format!("{tool}: {message}\n"),
    }
}

fn emit_audit_notice(tool: &str, command: &str, reason: &str) {
    eprintln!(
        "{}",
        json!({
            "event": "argstop_audit_allow",
            "tool": tool,
            "command": command,
            "reason": reason,
        })
    );
}

#[allow(clippy::too_many_arguments)]
fn append_audit_event(
    tool: &str,
    command: &str,
    matched: bool,
    effect: Option<Effect>,
    reversible: Option<Reversibility>,
    decision: &str,
    reason: Option<&str>,
    argv: &[String],
    cwd: &Path,
) {
    if is_system_boundary_active() {
        return;
    }
    let Ok(path) = std::env::var("ARGSTOP_AUDIT_LOG") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    else {
        return;
    };
    let line = json!({
        "schema_version": AUDIT_SCHEMA_V1,
        "ts": now_unix_secs(),
        "tool": tool,
        "command": command,
        "matched": matched,
        "effect": effect.map(Effect::as_str),
        "reversible": reversible.map(Reversibility::as_str),
        "decision": decision,
        "reason": reason,
        "argv": argv,
        "cwd": cwd.display().to_string(),
    });
    let _ = writeln!(file, "{line}");
}

/// Strip output-formatting flags in transparent mode so the calling agent
/// receives native CLI output, while preserving non-interactive safety flags.
pub fn filter_transparent_inject(inject: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < inject.len() {
        let tok = &inject[i];
        if tok == "--output" || tok == "--json" {
            if inject.get(i + 1).is_some_and(|next| !next.starts_with('-')) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if tok == "-json"
            || tok.starts_with("--porcelain")
            || tok.starts_with("--output=")
            || tok.starts_with("--format=")
        {
            i += 1;
            continue;
        }
        out.push(tok.clone());
        i += 1;
    }
    out
}

fn policy_denied_result(
    reason: &str,
    tool: Option<&str>,
    command: Option<&str>,
    reason_code: Option<&str>,
) -> RunResult {
    let stderr = error_json_detailed(
        ErrorCode::PolicyDenied,
        false,
        Some(reason),
        None,
        tool,
        command,
        Some(POLICY_DENIED),
        reason_code,
    );
    RunResult {
        code: POLICY_DENIED,
        stdout: String::new(),
        stderr: format!("{stderr}\n"),
    }
}

#[derive(Debug)]
enum ApprovalTarget {
    Socket(PathBuf),
    Command(String),
    SystemBoundaryMissingSocket,
    None,
}

enum ApprovalOutcome {
    Approved,
    Denied { reason_code: &'static str },
}

#[cfg(unix)]
fn is_trusted_system_socket(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(parent_meta) = crate::bundled::is_root_not_group_world_writable(parent) else {
        return false;
    };
    if !parent_meta.is_dir() {
        return false;
    }
    std::fs::metadata(path)
        .ok()
        .is_some_and(|meta| meta.file_type().is_socket())
}

#[cfg(unix)]
pub fn system_approval_socket_is_trusted() -> bool {
    is_trusted_system_socket(Path::new(SYSTEM_APPROVAL_SOCK))
}

#[cfg(not(unix))]
pub fn system_approval_socket_is_trusted() -> bool {
    false
}

pub fn system_approval_pubkey_is_trusted() -> Result<bool> {
    if is_trusted_system_file(Path::new(SYSTEM_APPROVAL_KEYRING)) {
        let raw = std::fs::read_to_string(SYSTEM_APPROVAL_KEYRING)?;
        let kf: KeyringFile = serde_json::from_str(&raw)?;
        return Ok(!kf.keys.is_empty());
    }
    if is_trusted_system_file(Path::new(SYSTEM_APPROVAL_PUBKEY)) {
        let raw = std::fs::read_to_string(SYSTEM_APPROVAL_PUBKEY)?;
        return Ok(decode_hex_32(raw.trim(), "system approval public key").is_ok());
    }
    Ok(false)
}

fn resolve_approval_target() -> ApprovalTarget {
    #[cfg(unix)]
    {
        let sys_sock = Path::new(SYSTEM_APPROVAL_SOCK);
        if is_trusted_system_socket(sys_sock) {
            return ApprovalTarget::Socket(sys_sock.to_path_buf());
        }
        if is_system_boundary_active() {
            return ApprovalTarget::SystemBoundaryMissingSocket;
        }
        if let Ok(sock_path) = std::env::var("ARGSTOP_APPROVAL_SOCK")
            && !sock_path.is_empty()
        {
            return ApprovalTarget::Socket(PathBuf::from(sock_path));
        }
    }
    if is_system_boundary_active() {
        return ApprovalTarget::SystemBoundaryMissingSocket;
    }
    if let Ok(cmd_line) = std::env::var("ARGSTOP_APPROVAL_CMD")
        && !cmd_line.trim().is_empty()
    {
        return ApprovalTarget::Command(cmd_line);
    }
    ApprovalTarget::None
}

pub fn resolve_approval_keyring() -> Result<Option<Vec<KeyringEntry>>> {
    #[cfg(unix)]
    {
        let sys_keyring = Path::new(SYSTEM_APPROVAL_KEYRING);
        if is_trusted_system_file(sys_keyring) {
            let raw = std::fs::read_to_string(sys_keyring)?;
            let parsed: KeyringFile = serde_json::from_str(&raw)?;
            return Ok(Some(parsed.keys));
        }
        let sys_key = Path::new(SYSTEM_APPROVAL_PUBKEY);
        if is_trusted_system_file(sys_key) {
            let raw = std::fs::read_to_string(sys_key)?;
            decode_hex_32(raw.trim(), "system approval public key")?;
            return Ok(Some(vec![KeyringEntry {
                keyid: "*".to_string(),
                public_key: raw.trim().to_string(),
                not_before: None,
                not_after: None,
                revoked: false,
            }]));
        }
        if is_system_boundary_active() {
            return Ok(None);
        }
    }

    if let Ok(path) = std::env::var("ARGSTOP_APPROVAL_KEYRING_FILE")
        && !path.is_empty()
    {
        let raw = std::fs::read_to_string(&path)
            .map_err(|err| anyhow!("ARGSTOP_APPROVAL_KEYRING_FILE {path} unreadable: {err}"))?;
        let parsed: KeyringFile = serde_json::from_str(&raw)?;
        return Ok(Some(parsed.keys));
    }

    if let Ok(path) = std::env::var("ARGSTOP_APPROVAL_VERIFY_KEY_FILE")
        && !path.is_empty()
    {
        let raw = std::fs::read_to_string(&path)
            .map_err(|err| anyhow!("ARGSTOP_APPROVAL_VERIFY_KEY_FILE {path} unreadable: {err}"))?;
        decode_hex_32(raw.trim(), "ARGSTOP_APPROVAL_VERIFY_KEY_FILE")?;
        return Ok(Some(vec![KeyringEntry {
            keyid: "*".to_string(),
            public_key: raw.trim().to_string(),
            not_before: None,
            not_after: None,
            revoked: false,
        }]));
    }

    if let Ok(hex_key) = std::env::var("ARGSTOP_APPROVAL_VERIFY_KEY")
        && !hex_key.trim().is_empty()
    {
        decode_hex_32(hex_key.trim(), "ARGSTOP_APPROVAL_VERIFY_KEY")?;
        return Ok(Some(vec![KeyringEntry {
            keyid: "*".to_string(),
            public_key: hex_key.trim().to_string(),
            not_before: None,
            not_after: None,
            revoked: false,
        }]));
    }
    Ok(None)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_approval_timeout() -> Result<Option<Duration>> {
    let Ok(raw) = std::env::var("ARGSTOP_APPROVAL_TIMEOUT_MS") else {
        return Ok(Some(Duration::from_millis(DEFAULT_APPROVAL_TIMEOUT_MS)));
    };
    if raw.trim().is_empty() {
        return Ok(Some(Duration::from_millis(DEFAULT_APPROVAL_TIMEOUT_MS)));
    }
    let ms: u64 = raw
        .trim()
        .parse()
        .map_err(|_| anyhow!("ARGSTOP_APPROVAL_TIMEOUT_MS must be a non-negative integer"))?;
    if ms == 0 {
        return Ok(None);
    }
    Ok(Some(Duration::from_millis(ms)))
}

fn request_out_of_band_approval(
    intent: &Intent,
    keyring: Option<&[KeyringEntry]>,
) -> Result<ApprovalOutcome> {
    let target = resolve_approval_target();
    match target {
        ApprovalTarget::SystemBoundaryMissingSocket => {
            return Ok(ApprovalOutcome::Denied {
                reason_code: "broker_unreachable",
            });
        }
        ApprovalTarget::None => {
            return Ok(ApprovalOutcome::Denied {
                reason_code: "no_approval_channel",
            });
        }
        _ => {}
    }
    let Some(timeout) = resolve_approval_timeout()? else {
        return Ok(ApprovalOutcome::Denied {
            reason_code: "approval_timeout_disabled",
        });
    };

    let intent_sha256 = intent_core_digest(&intent.core)?;
    let nonce = generate_nonce_hex()?;
    let iat = now_unix_secs();
    let req = json!({
        "v": 1,
        "intent": intent,
        "intent_sha256": intent_sha256,
        "nonce": nonce,
        "iat": iat,
        "ttl_ms": timeout.as_millis() as u64,
    });
    let wire_bytes = canonical_json_bytes(&req)?;

    match target {
        #[cfg(unix)]
        ApprovalTarget::Socket(sock_path) => Ok(request_socket_approval(
            &sock_path,
            &wire_bytes,
            &intent_sha256,
            &nonce,
            keyring,
            timeout,
        )),
        #[cfg(not(unix))]
        ApprovalTarget::Socket(_) => Ok(ApprovalOutcome::Denied {
            reason_code: "broker_unreachable",
        }),
        ApprovalTarget::Command(cmd_line) => Ok(request_command_approval(
            &cmd_line,
            &wire_bytes,
            &intent_sha256,
            &nonce,
            keyring,
            timeout,
        )),
        ApprovalTarget::SystemBoundaryMissingSocket | ApprovalTarget::None => {
            Ok(ApprovalOutcome::Denied {
                reason_code: "broker_unreachable",
            })
        }
    }
}

#[cfg(unix)]
fn request_socket_approval(
    sock_path: &Path,
    wire_bytes: &[u8],
    intent_sha256: &str,
    expected_nonce: &str,
    keyring: Option<&[KeyringEntry]>,
    timeout: Duration,
) -> ApprovalOutcome {
    let Ok(mut stream) = UnixStream::connect(sock_path) else {
        return ApprovalOutcome::Denied {
            reason_code: "broker_unreachable",
        };
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if stream.write_all(wire_bytes).is_err()
        || stream.write_all(b"\n").is_err()
        || stream.flush().is_err()
    {
        return ApprovalOutcome::Denied {
            reason_code: "broker_unreachable",
        };
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => ApprovalOutcome::Denied {
            reason_code: "approval_timeout",
        },
        Ok(_) => parse_approval_response_v1(&line, intent_sha256, expected_nonce, keyring),
    }
}

fn request_command_approval(
    cmd_line: &str,
    wire_bytes: &[u8],
    intent_sha256: &str,
    expected_nonce: &str,
    keyring: Option<&[KeyringEntry]>,
    timeout: Duration,
) -> ApprovalOutcome {
    let Ok(parts) = shell_words::split(cmd_line) else {
        return ApprovalOutcome::Denied {
            reason_code: "broker_unreachable",
        };
    };
    let Some((prog, args)) = parts.split_first() else {
        return ApprovalOutcome::Denied {
            reason_code: "broker_unreachable",
        };
    };
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    apply_scrubbed_env(&mut cmd);
    let Ok(mut child) = cmd.spawn() else {
        return ApprovalOutcome::Denied {
            reason_code: "broker_unreachable",
        };
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(wire_bytes);
        let _ = stdin.write_all(b"\n");
    }
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return ApprovalOutcome::Denied {
                        reason_code: "human_denied",
                    };
                }
                let mut stdout_buf = String::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_string(&mut stdout_buf);
                }
                return parse_approval_response_v1(
                    &stdout_buf,
                    intent_sha256,
                    expected_nonce,
                    keyring,
                );
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ApprovalOutcome::Denied {
                        reason_code: "approval_timeout",
                    };
                }
                std::thread::sleep(Duration::from_millis(20).min(timeout));
            }
            Err(_) => {
                return ApprovalOutcome::Denied {
                    reason_code: "broker_unreachable",
                };
            }
        }
    }
}

fn parse_approval_response_v1(
    raw: &str,
    intent_sha256: &str,
    expected_nonce: &str,
    keyring: Option<&[KeyringEntry]>,
) -> ApprovalOutcome {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ApprovalOutcome::Denied {
            reason_code: "approval_timeout",
        };
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return ApprovalOutcome::Denied {
            reason_code: "invalid_broker_reply",
        };
    };
    let approved = val
        .get("approved")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || val
            .get("decision")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|d| d == "allow" || d == "approve");
    if !approved {
        return ApprovalOutcome::Denied {
            reason_code: "human_denied",
        };
    }
    if let Some(entries) = keyring {
        let Some(grant_tok) = val
            .get("grant")
            .or_else(|| val.get("signature"))
            .and_then(serde_json::Value::as_str)
        else {
            return ApprovalOutcome::Denied {
                reason_code: "missing_approval_grant",
            };
        };
        let nonce_opt = (!expected_nonce.is_empty()).then_some(expected_nonce);
        if verify_approval_grant(
            grant_tok,
            intent_sha256,
            nonce_opt,
            entries,
            now_unix_secs(),
        )
        .is_ok()
        {
            ApprovalOutcome::Approved
        } else {
            ApprovalOutcome::Denied {
                reason_code: "invalid_approval_grant",
            }
        }
    } else if is_system_boundary_active() {
        ApprovalOutcome::Denied {
            reason_code: "missing_keyring",
        }
    } else {
        ApprovalOutcome::Approved
    }
}

pub fn plan_result(
    contract: &Contract,
    command: &[String],
    cwd: &Path,
    with_evidence: bool,
) -> Result<RunResult> {
    validate_invocation(contract, command)?;
    if let Err(reason) = verify_binary_pin(contract) {
        return Ok(policy_denied_result(
            &reason,
            Some(&contract.tool),
            None,
            Some("binary_pin_mismatch"),
        ));
    }
    if let Err(reason) = resolve_command(contract, command) {
        return Ok(policy_denied_result(
            &reason,
            Some(&contract.tool),
            None,
            Some("unmatched_command"),
        ));
    }
    let intent = build_intent_with_stdin(contract, command, cwd, with_evidence, None)?;
    Ok(RunResult {
        code: 0,
        stdout: format!("{}\n", serde_json::to_string_pretty(&intent)?),
        stderr: String::new(),
    })
}

pub fn classify_argv(
    contract: Option<&Contract>,
    command: &[String],
    cwd: &Path,
) -> Result<Classification> {
    let Some(contract) = contract else {
        return Ok(Classification {
            schema_version: CLASSIFICATION_SCHEMA_V1.to_string(),
            decision: "unclassified".to_string(),
            intent: None,
            reason: Some("no contract covers invoked tool".to_string()),
        });
    };

    if let Err(err) = validate_invocation(contract, command) {
        return Ok(Classification {
            schema_version: CLASSIFICATION_SCHEMA_V1.to_string(),
            decision: "deny".to_string(),
            intent: None,
            reason: Some(err.to_string()),
        });
    }
    if let Err(reason) = verify_binary_pin(contract) {
        return Ok(Classification {
            schema_version: CLASSIFICATION_SCHEMA_V1.to_string(),
            decision: "deny".to_string(),
            intent: None,
            reason: Some(reason),
        });
    }

    let (subcommand, config, offset) = match resolve_command_with_offset(contract, command) {
        Ok(resolved) => resolved,
        Err(reason) => {
            return Ok(Classification {
                schema_version: CLASSIFICATION_SCHEMA_V1.to_string(),
                decision: "deny".to_string(),
                intent: None,
                reason: Some(reason),
            });
        }
    };

    let view = contract.merge_command_defaults(config);
    let depth = subcommand_depth(&subcommand);
    let lexed = lex_tokens(
        command.get(1 + offset + depth..).unwrap_or(&[]),
        contract.wrapper_flags(),
    );
    let effective =
        effective_command_policy_with_view(contract, &subcommand, config, &view, &lexed, cwd);

    let intent = build_intent_with_stdin(contract, command, cwd, false, None)?;
    let decision = if effective.requires_confirmation {
        "ask"
    } else {
        "allow"
    };

    Ok(Classification {
        schema_version: CLASSIFICATION_SCHEMA_V1.to_string(),
        decision: decision.to_string(),
        intent: Some(intent),
        reason: None,
    })
}

pub fn validate_invocation(contract: &Contract, command: &[String]) -> Result<()> {
    let Some(program) = command.first() else {
        return Err(anyhow!("empty command"));
    };
    let invoked = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program.as_str());
    let expected_binary = contract.binary_name();
    if invoked != contract.tool && invoked != expected_binary {
        return Err(anyhow!(
            "contract expects `{}` (or `{}`), got `{program}`",
            contract.tool,
            expected_binary
        ));
    }
    Ok(())
}

pub fn resolve_command<'a>(
    contract: &'a Contract,
    command: &[String],
) -> Result<(String, &'a CommandSpec), String> {
    let (name, spec, _) = resolve_command_with_offset(contract, command)?;
    Ok((name, spec))
}

pub fn resolve_command_with_offset<'a>(
    contract: &'a Contract,
    command: &[String],
) -> Result<(String, &'a CommandSpec, usize), String> {
    let raw = &command[1..];
    let walk = walk_command_tokens(raw, contract.wrapper_flags());

    // Longest-prefix match over collected subcommand words.
    for end in (1..=walk.prefix_words.len()).rev() {
        let candidate = walk.prefix_words[..end]
            .iter()
            .map(|(w, _)| w.as_str())
            .collect::<Vec<_>>()
            .join(".");
        if let Some(spec) = contract.commands.get(&candidate) {
            if let Some(deeper) =
                find_shadowed_subcommand(contract, &candidate, &walk.trailing_words)
            {
                return Err(format!(
                    "command `{}` contains interrupting option before subcommand `{deeper}` (refusing ambiguous invocation)",
                    command.join(" ")
                ));
            }
            // Calculate offset before subcommand word[0]. If leading global flags were before prefix_words[0],
            // offset is leading_global_end.
            let offset = walk.leading_global_end;
            return Ok((candidate, spec, offset));
        }
    }

    let only_default = contract.commands.len() == 1 && contract.commands.contains_key("default");
    if walk.leading_unknown_opt && !only_default {
        let bad = raw
            .get(walk.leading_global_end)
            .map(String::as_str)
            .unwrap_or("");
        return Err(format!(
            "unsafe or unrecognized global flag `{bad}` for `{}`",
            contract.tool
        ));
    }

    if (only_default || !walk.leading_unknown_opt)
        && let Some(spec) = contract.commands.get("default")
    {
        return Ok(("default".to_string(), spec, walk.leading_global_end));
    }

    Err(format!(
        "command `{}` matches no declared entry in `{}` contract",
        command.join(" "),
        contract.tool
    ))
}

fn find_shadowed_subcommand<'a>(
    contract: &'a Contract,
    matched: &str,
    trailing_words: &[String],
) -> Option<&'a String> {
    if matched == "default" {
        return None;
    }
    let prefix = format!("{matched}.");
    for word in trailing_words {
        for key in contract.commands.keys() {
            if let Some(rest) = key.strip_prefix(&prefix)
                && rest.split('.').next() == Some(word.as_str())
            {
                return Some(key);
            }
        }
    }
    None
}

pub fn build_real_args_at(
    command: &[String],
    offset: usize,
    subcommand: &str,
    inject: &[String],
) -> Vec<String> {
    let raw = &command[1..];
    let depth = subcommand_depth(subcommand);
    let split_at = (offset + depth).min(raw.len());
    let mut args = Vec::with_capacity(raw.len() + inject.len());
    args.extend_from_slice(&raw[..split_at]);
    args.extend_from_slice(inject);
    args.extend_from_slice(&raw[split_at..]);
    args
}

fn apply_scrubbed_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|k| k.starts_with("ARGSTOP_")) {
            cmd.env_remove(&key);
        }
    }
    for var in SCRUBBED_EXACT_ENVS {
        cmd.env_remove(var);
    }
}

fn exec_contract_command(
    contract: &Contract,
    args: &[String],
    cwd: &Path,
    opts: &RunOptions,
    io: &crate::contract::IoSpec,
    stdin_data: Option<&[u8]>,
) -> Result<RunResult> {
    let bin_name = contract.binary_name();
    let binary = locate_real_binary(bin_name).unwrap_or_else(|| PathBuf::from(bin_name));
    let mut cmd = Command::new(&binary);
    cmd.args(args).current_dir(cwd);
    if let Some(env_map) = contract.wrapper_env() {
        cmd.envs(env_map);
    }
    apply_scrubbed_env(&mut cmd);

    let pass_through =
        opts.stream_io && (io.stdout != StdoutMode::Buffered || io.stdin == StdinMode::Pipe);

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else if io.stdin == StdinMode::Pipe && opts.stream_io {
        cmd.stdin(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null());
    }

    if pass_through && io.stdout != StdoutMode::Buffered {
        cmd.stdout(Stdio::inherit());
        cmd.stderr(Stdio::inherit());
    } else {
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if opts.transparent {
                return Ok(RunResult {
                    code: 127,
                    stdout: String::new(),
                    stderr: format!("{}: {err}\n", contract.tool),
                });
            }
            let stderr = error_json_detailed(
                ErrorCode::InvalidAgentContract,
                false,
                Some(&format!("failed to execute {bin_name}: {err}")),
                None,
                Some(&contract.tool),
                None,
                Some(INVALID_AGENT_CONTRACT),
                Some("spawn_failed"),
            );
            return Ok(RunResult {
                code: INVALID_AGENT_CONTRACT,
                stdout: String::new(),
                stderr: format!("{stderr}\n"),
            });
        }
    };

    if let Some(bytes) = stdin_data
        && let Some(mut child_stdin) = child.stdin.take()
    {
        let _ = child_stdin.write_all(bytes);
    }

    let output = child.wait_with_output()?;
    let code = status_exit_code(&output.status);

    if io.stdout == StdoutMode::Binary {
        if !output.stdout.is_empty() && opts.stream_io {
            std::io::stdout().write_all(&output.stdout)?;
            std::io::stdout().flush()?;
        }
        let stderr_raw = String::from_utf8_lossy(&output.stderr).to_string();
        if pass_through {
            return Ok(RunResult {
                code,
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        return Ok(RunResult {
            code,
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: stderr_raw,
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr_raw = String::from_utf8_lossy(&output.stderr).to_string();

    if !opts.transparent
        && code != 0
        && let Some((rule, remediation)) =
            matching_error_rule_with_remediation(contract, &stderr_raw, Some(&stdout))
    {
        let stderr = error_json_detailed(
            rule.code,
            rule.retryable,
            remediation.as_deref(),
            None,
            Some(&contract.tool),
            None,
            Some(code),
            None,
        );
        return Ok(RunResult {
            code: rule.code.exit_code(),
            stdout,
            stderr: format!("{stderr}\n"),
        });
    }

    Ok(RunResult {
        code,
        stdout,
        stderr: stderr_raw,
    })
}

fn status_exit_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = status.signal() {
        return 128 + sig;
    }
    1
}

fn matching_error_rule_with_remediation<'a>(
    contract: &'a Contract,
    stderr: &'a str,
    stdout: Option<&'a str>,
) -> Option<(&'a ErrorRule, Option<String>)> {
    for source in std::iter::once(stderr).chain(stdout) {
        let bounded = &source[..source.len().min(MAX_STDERR_ERROR_BYTES)];
        for rule in contract.wrapper_errors() {
            let Ok(re) = RegexBuilder::new(&rule.regex)
                .case_insensitive(true)
                .build()
            else {
                continue;
            };
            if let Some(caps) = re.captures(bounded) {
                let rem = rule.remediation.as_ref().map(|template| {
                    let mut out = String::new();
                    caps.expand(template, &mut out);
                    out
                });
                return Some((rule, rem));
            }
        }
    }
    None
}

pub fn subcommand_depth(subcommand: &str) -> usize {
    if subcommand == "default" {
        0
    } else {
        subcommand.split('.').count()
    }
}

pub fn derive_annotations(
    effect: Effect,
    reversible: Reversibility,
    idempotent: Option<bool>,
    network: &[String],
) -> ToolAnnotations {
    ToolAnnotations {
        read_only_hint: effect == Effect::Read,
        destructive_hint: matches!(effect, Effect::Delete | Effect::Admin)
            || (effect == Effect::Write && reversible == Reversibility::No),
        idempotent_hint: idempotent.unwrap_or(effect == Effect::Read),
        open_world_hint: !network.is_empty(),
    }
}

pub fn effective_command_policy(
    contract: &Contract,
    subcommand: &str,
    config: &CommandSpec,
    command: &[String],
) -> EffectivePolicy {
    let view = contract.merge_command_defaults(config);
    let walk = walk_command_tokens(&command[1..], contract.wrapper_flags());
    let depth = subcommand_depth(subcommand);
    let lexed = lex_tokens(
        command
            .get(1 + walk.leading_global_end + depth..)
            .unwrap_or(&[]),
        contract.wrapper_flags(),
    );
    effective_command_policy_with_view(contract, subcommand, config, &view, &lexed, Path::new("."))
}

pub fn effective_command_policy_with_view(
    contract: &Contract,
    _subcommand: &str,
    config: &CommandSpec,
    view: &EffectiveCommandView,
    lexed: &LexedCommand,
    cwd: &Path,
) -> EffectivePolicy {
    let mut effect = config.effect;
    let mut reversible = config.reversible;
    let mut idempotent = config.idempotent;
    let mut requires_confirmation = config.requires_confirmation;
    let mut confirm_inject = config.confirm_inject.clone();

    // Unrecognized flags on allowlisted commands escalate as irreversible under Escalate/Strict modes.
    if config.allowed_flags_mode != crate::contract::AllowedFlagsMode::Open
        && let Some(allowed) = &config.allowed_flags
        && !find_unallowed_flags(lexed, allowed).is_empty()
    {
        if effect < Effect::Write {
            effect = Effect::Write;
        }
        reversible = Reversibility::No;
        requires_confirmation = true;
    }

    let ctx = ExpandContext {
        raw: &[],
        positionals: &lexed.positionals,
        flags: &lexed.flags,
    };

    for rule in &view.rules {
        let matched = match &rule.when {
            RulePredicate::Flag {
                match_flags,
                value_in,
            } => flag_matches_rule(lexed, match_flags, value_in),
            RulePredicate::EnvPrefix { name, prefixes } => std::env::var(name)
                .ok()
                .is_some_and(|val| prefixes.iter().any(|p| val.starts_with(p))),
            RulePredicate::PathExists { path } => {
                let expanded = expand(path, &ctx);
                !expanded.missing_ref
                    && !expanded.value.is_empty()
                    && !expanded.value.starts_with('-')
                    && resolve_path(cwd, &expanded.value).exists()
            }
        };
        if !matched {
            continue;
        }
        if let Some(new_eff) = rule.then.effect
            && new_eff > effect
        {
            effect = new_eff;
        }
        if let Some(new_rev) = rule.then.reversible
            && new_rev > reversible
        {
            reversible = new_rev;
        }
        if let Some(idem) = rule.then.idempotent {
            idempotent = Some(idem);
        }
        if rule.then.requires_confirmation.unwrap_or(false) {
            requires_confirmation = true;
        }
        if !rule.then.confirm_inject.is_empty() {
            confirm_inject.extend(rule.then.confirm_inject.clone());
        }
    }

    let _ = contract;
    EffectivePolicy {
        effect,
        reversible,
        idempotent: idempotent.unwrap_or(effect == Effect::Read),
        requires_confirmation,
        confirm_inject,
    }
}

pub fn current_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn resolve_binary_info(binary: &str) -> Result<Option<BinaryInfo>> {
    let Some(path) = locate_real_binary(binary) else {
        return Ok(None);
    };
    let digest = sha256_file(&path)?;
    Ok(Some(BinaryInfo {
        path: path.display().to_string(),
        sha256: digest,
    }))
}

fn is_same_binary(
    candidate: &Path,
    target: &Path,
    target_meta: Option<&std::fs::Metadata>,
    target_digest: &mut Option<String>,
) -> bool {
    if candidate.canonicalize().ok().as_deref() == Some(target) {
        return true;
    }
    let (Ok(cand_meta), Some(t_meta)) = (std::fs::metadata(candidate), target_meta) else {
        return false;
    };
    #[cfg(unix)]
    if cand_meta.dev() == t_meta.dev() && cand_meta.ino() == t_meta.ino() {
        return true;
    }
    if cand_meta.len() != t_meta.len() {
        return false;
    }
    if target_digest.is_none() {
        *target_digest = sha256_file(target).ok();
    }
    if let Some(expected) = target_digest.as_deref()
        && let Ok(actual) = sha256_file(candidate)
    {
        return actual == expected;
    }
    false
}

pub fn locate_real_binary(binary: &str) -> Option<PathBuf> {
    let bin_path = Path::new(binary);
    if bin_path.components().count() > 1 {
        return bin_path.is_file().then(|| bin_path.to_path_buf());
    }
    let self_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());
    let self_meta = self_exe.as_deref().and_then(|p| std::fs::metadata(p).ok());
    let mut self_digest: Option<String> = None;

    let sibling_shim = self_exe.as_deref().and_then(|me| {
        let sib = me.parent()?.join("argstop-shim");
        if sib.is_file() {
            let canon = sib.canonicalize().ok()?;
            if Some(canon.as_path()) != self_exe.as_deref() {
                return Some(canon);
            }
        }
        None
    });
    let sibling_meta = sibling_shim
        .as_deref()
        .and_then(|p| std::fs::metadata(p).ok());
    let mut sibling_digest: Option<String> = None;

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if !candidate.is_file() {
            continue;
        }
        if let Some(me) = self_exe.as_deref()
            && is_same_binary(&candidate, me, self_meta.as_ref(), &mut self_digest)
        {
            continue;
        }
        if let Some(sib) = sibling_shim.as_deref()
            && is_same_binary(&candidate, sib, sibling_meta.as_ref(), &mut sibling_digest)
        {
            continue;
        }
        if let Ok(canon) = candidate.canonicalize()
            && let Some(canon_name) = canon.file_name().and_then(|n| n.to_str())
            && (canon_name == "argstop-shim" || canon_name == "argstop")
        {
            continue;
        }
        return Some(candidate);
    }
    None
}

pub fn verify_binary_pin(contract: &Contract) -> Result<(), String> {
    let Some(pins) = &contract.binary_sha256 else {
        return Ok(());
    };
    let platform = current_platform();
    let expected = pins
        .get(&platform)
        .or_else(|| pins.get("any"))
        .ok_or_else(|| format!("binary_sha256 has no entry for platform `{platform}`"))?;
    let bin_name = contract.binary_name();
    let info = resolve_binary_info(bin_name)
        .map_err(|err| format!("failed to digest `{bin_name}`: {err}"))?
        .ok_or_else(|| format!("pinned binary `{bin_name}` not found on PATH"))?;
    if !info.sha256.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "binary digest mismatch for `{}`: expected `{expected}`, got `{}`",
            info.path, info.sha256
        ));
    }
    Ok(())
}

pub fn build_intent(
    contract: &Contract,
    command: &[String],
    cwd: &Path,
    with_evidence: bool,
) -> Result<Intent> {
    build_intent_with_stdin(contract, command, cwd, with_evidence, None)
}

pub fn build_intent_with_stdin(
    contract: &Contract,
    command: &[String],
    cwd: &Path,
    with_evidence: bool,
    stdin_sha256: Option<String>,
) -> Result<Intent> {
    let (subcommand, config, offset) =
        resolve_command_with_offset(contract, command).map_err(|reason| anyhow!(reason))?;
    let view = contract.merge_command_defaults(config);
    let depth = subcommand_depth(&subcommand);
    let post_cmd_tokens = command.get(1 + offset + depth..).unwrap_or(&[]);
    let lexed = lex_tokens(post_cmd_tokens, contract.wrapper_flags());
    let effective =
        effective_command_policy_with_view(contract, &subcommand, config, &view, &lexed, cwd);

    let argv = canonical_argv(contract, command);
    let argv_hash = hash_json(&argv)?;
    let env_map = contract.wrapper_env().cloned().unwrap_or_default();
    let env_hash = hash_json(&env_map)?;
    let credentials = view.credentials.clone();
    let credential_hash = credential_hash(&credentials)?;

    let ctx = ExpandContext {
        raw: command.get(1 + offset..).unwrap_or(&[]),
        positionals: &lexed.positionals,
        flags: &lexed.flags,
    };

    let mut probe_cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let state_fingerprint = state_fingerprint(contract, &view, cwd, &ctx, &mut probe_cache)?;
    let network = resolve_network(contract, &view, &ctx, &lexed, &mut probe_cache)?;
    let annotations = Some(derive_annotations(
        effective.effect,
        effective.reversible,
        Some(effective.idempotent),
        &network,
    ));
    let pinned_binary = if contract.binary_sha256.is_some() {
        resolve_binary_info(contract.binary_name())?
    } else {
        None
    };
    let actor = current_actor_info();
    let core = IntentCore {
        schema_version: INTENT_SCHEMA_V1.to_string(),
        tool: contract.tool.clone(),
        command: subcommand,
        effect: effective.effect,
        reversible: effective.reversible,
        idempotent: effective.idempotent,
        argv,
        argv_hash,
        env_hash,
        credentials,
        credential_hash,
        state_fingerprint,
        stdin_sha256,
        network,
        subprocesses: view.subprocesses,
        binary: pinned_binary,
        cwd: Some(cwd.display().to_string()),
        actor,
    };
    let token = intent_core_digest(&core)?[..16].to_string();
    let evidence = if with_evidence {
        native_plan_evidence(contract, command, cwd).ok()
    } else {
        None
    };
    Ok(Intent {
        core,
        annotations,
        token,
        evidence,
    })
}

fn current_actor_info() -> Option<ActorInfo> {
    let agent_id = std::env::var("ARGSTOP_AGENT_ID")
        .ok()
        .filter(|s| !s.is_empty());
    let session_id = std::env::var("ARGSTOP_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty());
    let parent_intent_id = std::env::var("ARGSTOP_PARENT_INTENT_ID")
        .ok()
        .filter(|s| !s.is_empty());
    if agent_id.is_none() && session_id.is_none() && parent_intent_id.is_none() {
        None
    } else {
        Some(ActorInfo {
            agent_id,
            session_id,
            parent_intent_id,
        })
    }
}

pub fn canonical_argv(contract: &Contract, command: &[String]) -> Vec<String> {
    normalize_tokens(command, contract.wrapper_normalize())
}

fn hash_json<T: serde::Serialize>(val: &T) -> Result<String> {
    let value = serde_json::to_value(val)?;
    Ok(sha256_hex(&canonical_json_bytes(&value)?))
}

fn credential_hash(creds: &crate::contract::CredentialsSpec) -> Result<String> {
    let mut env_scopes = BTreeMap::new();
    for var in &creds.env {
        let scope = match std::env::var(var) {
            Ok(val) if !val.is_empty() => classify_env_prefix(&val),
            _ => "absent",
        };
        env_scopes.insert(var.clone(), scope);
    }
    hash_json(&json!({
        "env": env_scopes,
        "host_handles": creds.host_handles,
    }))
}

fn classify_env_prefix(val: &str) -> &'static str {
    if val.starts_with("sk_live_") || val.starts_with("rk_live_") {
        "live_key"
    } else if val.starts_with("sk_test_") || val.starts_with("rk_test_") {
        "test_key"
    } else {
        "present"
    }
}

fn evaluate_probe(
    contract: &Contract,
    name: &str,
    cwd: &Path,
    ctx: &ExpandContext,
    cache: &mut BTreeMap<String, Option<String>>,
) -> Result<Option<String>> {
    if let Some(cached) = cache.get(name) {
        return Ok(cached.clone());
    }
    let Some(probe) = contract.probes.get(name) else {
        return Err(anyhow!(
            "unknown probe `{name}` in contract `{}`",
            contract.tool
        ));
    };
    let result = match probe {
        Probe::Exec { argv } => {
            let mut rendered = Vec::with_capacity(argv.len());
            let mut missing = false;
            for item in argv {
                let exp = expand(item, ctx);
                if exp.missing_ref || exp.value.trim().is_empty() {
                    missing = true;
                    break;
                }
                rendered.push(exp.value);
            }
            if missing {
                None
            } else {
                let (prog, args) = rendered
                    .split_first()
                    .ok_or_else(|| anyhow!("empty state probe `{name}`"))?;
                let mut cmd = Command::new(prog);
                cmd.args(args).current_dir(cwd).stdin(Stdio::null());
                if let Some(env_map) = contract.wrapper_env() {
                    cmd.envs(env_map);
                }
                apply_scrubbed_env(&mut cmd);
                cmd.output().ok().and_then(|out| {
                    if out.status.success() {
                        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
                    } else {
                        None
                    }
                })
            }
        }
        Probe::FileHash { path, paths, mode } => {
            let candidates: Vec<&String> = path.iter().chain(paths.iter()).collect();
            let mut entries = Vec::new();
            for candidate in candidates {
                let expanded = expand(candidate, ctx);
                if expanded.missing_ref || expanded.value.trim().is_empty() {
                    continue;
                }
                let resolved = resolve_path(cwd, &expanded.value);
                if resolved.is_file() {
                    let digest = sha256_file(&resolved)?;
                    entries.push(format!("{}:{digest}", expanded.value));
                    if *mode == PathMode::First {
                        break;
                    }
                }
            }
            Some(if entries.is_empty() {
                "missing".to_string()
            } else {
                entries.join(",")
            })
        }
        Probe::FileMeta { path } => {
            let expanded = expand(path, ctx);
            if expanded.missing_ref || expanded.value.trim().is_empty() {
                Some("missing".to_string())
            } else {
                let resolved = resolve_path(cwd, &expanded.value);
                if let Ok(meta) = std::fs::metadata(resolved) {
                    Some(format!("exists:{}", meta.len()))
                } else {
                    Some("missing".to_string())
                }
            }
        }
    };
    cache.insert(name.to_string(), result.clone());
    Ok(result)
}

fn state_fingerprint(
    contract: &Contract,
    view: &EffectiveCommandView,
    cwd: &Path,
    ctx: &ExpandContext,
    cache: &mut BTreeMap<String, Option<String>>,
) -> Result<String> {
    if view.state_probes.is_empty() {
        return Ok("stateless".to_string());
    }
    let mut parts = Vec::new();
    for probe_name in &view.state_probes {
        if let Some(val) = evaluate_probe(contract, probe_name, cwd, ctx, cache)? {
            parts.push(format!("{probe_name}={val}"));
        }
    }
    if parts.is_empty() {
        return Ok("stateless".to_string());
    }
    hash_json(&parts)
}

fn resolve_path(cwd: &Path, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

fn resolve_network(
    contract: &Contract,
    view: &EffectiveCommandView,
    ctx: &ExpandContext,
    lexed: &LexedCommand,
    cache: &mut BTreeMap<String, Option<String>>,
) -> Result<Vec<String>> {
    let cwd = std::env::current_dir()?;
    let mut seen = BTreeSet::new();
    let mut endpoints = Vec::new();

    for target in &view.net {
        match target {
            NetTarget::Static { endpoint, .. } => {
                if seen.insert(endpoint.clone()) {
                    endpoints.push(endpoint.clone());
                }
            }
            NetTarget::Arg { mode, flags } => {
                for ep in extract_arg_endpoints(ctx.raw, lexed, *mode, flags) {
                    if seen.insert(ep.clone()) {
                        endpoints.push(ep);
                    }
                }
            }
            NetTarget::Probe { probe } => {
                if let Some(out) = evaluate_probe(contract, probe, &cwd, ctx, cache)?
                    && let Some(ep) = remote_endpoint(&out)
                    && seen.insert(ep.clone())
                {
                    endpoints.push(ep);
                }
            }
        }
    }
    Ok(endpoints)
}

fn extract_arg_endpoints(
    raw: &[String],
    lexed: &LexedCommand,
    mode: ArgNetMode,
    target_flags: &[String],
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut seen_bare_host = false;

    let mut check_val = |candidate: &str, allow_bare: bool| {
        let trimmed = candidate.trim();
        if let Some(ep) = remote_endpoint(trimmed)
            && seen.insert(ep.clone())
        {
            if allow_bare {
                seen_bare_host = true;
            }
            out.push(ep);
            return;
        }
        if mode == ArgNetMode::HostArg {
            if trimmed.contains('@') || trimmed.contains(':') {
                if let Some(ep) = host_arg_endpoint(trimmed, false)
                    && seen.insert(ep.clone())
                {
                    out.push(ep);
                }
            } else if allow_bare
                && !seen_bare_host
                && let Some(ep) = host_arg_endpoint(trimmed, true)
                && seen.insert(ep.clone())
            {
                seen_bare_host = true;
                out.push(ep);
            }
        }
    };

    for flag in &lexed.flags {
        if let Some(val) = &flag.value
            && (target_flags.is_empty() || target_flags.contains(&flag.name))
        {
            check_val(val, false);
        }
    }
    for tok in &lexed.positionals {
        check_val(tok, true);
    }
    for tok in raw {
        if let Some((_, rhs)) = tok.split_once('=')
            && tok.starts_with('-')
        {
            check_val(rhs, false);
        }
    }
    out
}

fn host_arg_endpoint(arg: &str, allow_bare: bool) -> Option<String> {
    if arg.is_empty()
        || arg.starts_with('-')
        || arg.starts_with('/')
        || arg.starts_with('.')
        || arg.contains("://")
    {
        return None;
    }
    if let Some((host, _)) = arg.split_once("::") {
        return (!host.is_empty()).then(|| format!("{host}:873"));
    }
    if let Some((_, rhs)) = arg.split_once('@') {
        let host = rhs.split(':').next().unwrap_or("");
        if !host.is_empty() && !host.contains('/') {
            return Some(format!("{host}:22"));
        }
        return None;
    }
    if let Some((host, _)) = arg.split_once(':')
        && !host.is_empty()
        && !host.contains('/')
    {
        return Some(format!("{host}:22"));
    }
    if allow_bare
        && !arg.contains('/')
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Some(format!("{arg}:22"));
    }
    None
}

pub fn remote_endpoint(remote_url: &str) -> Option<String> {
    if remote_url.is_empty() || remote_url.starts_with('/') || remote_url.starts_with("file://") {
        return None;
    }
    for (prefix, default_port) in [
        ("https://", 443),
        ("http://", 80),
        ("ssh://", 22),
        ("git://", 9418),
        ("postgres://", 5432),
        ("postgresql://", 5432),
        ("redis://", 6379),
        ("rediss://", 6380),
        ("rsync://", 873),
    ] {
        if let Some(rest) = remote_url.strip_prefix(prefix) {
            return host_port(rest, default_port);
        }
    }
    if remote_url.starts_with("s3://") {
        return Some("s3.amazonaws.com:443".to_string());
    }
    if let Some((_, rest)) = remote_url.split_once('@')
        && let Some((host, _)) = rest.split_once(':')
    {
        let host = host.trim();
        if !host.is_empty() && !host.contains('/') {
            return Some(format!("{host}:22"));
        }
    }
    None
}

fn host_port(rest: &str, default_port: u16) -> Option<String> {
    let authority = rest.split(['/', '?', '#']).next()?.split('@').next_back()?;
    if authority.is_empty() {
        return None;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if let Some(port) = after.strip_prefix(':') {
            return Some(format!("[{host}]:{port}"));
        }
        return Some(format!("[{host}]:{default_port}"));
    }
    if authority.contains(':') {
        Some(authority.to_string())
    } else {
        Some(format!("{authority}:{default_port}"))
    }
}

fn native_plan_evidence(contract: &Contract, command: &[String], cwd: &Path) -> Result<String> {
    let (subcommand, config, offset) =
        resolve_command_with_offset(contract, command).map_err(|reason| anyhow!(reason))?;
    let mut env_overrides: BTreeMap<String, String> =
        contract.wrapper_env().cloned().unwrap_or_default();
    let inject = match config.plan.mode {
        PlanMode::Native => {
            let mut flags = Vec::new();
            for item in &config.plan.args {
                if let Some((k, v)) = item.split_once('=')
                    && k.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                {
                    env_overrides.insert(k.to_string(), v.to_string());
                } else {
                    flags.push(item.clone());
                }
            }
            flags
        }
        PlanMode::Synthesized | PlanMode::None => config.plan.args.clone(),
    };
    if inject.is_empty() && env_overrides.len() == contract.wrapper_env().map_or(0, |e| e.len()) {
        return Ok("no native plan available".to_string());
    }
    let args = build_real_args_at(command, offset, &subcommand, &inject);
    let bin_name = contract.binary_name();
    let binary = locate_real_binary(bin_name).unwrap_or_else(|| PathBuf::from(bin_name));
    let mut cmd = Command::new(&binary);
    cmd.args(args)
        .envs(&env_overrides)
        .current_dir(cwd)
        .stdin(Stdio::null());
    apply_scrubbed_env(&mut cmd);
    let output = cmd.output()?;
    let mut evidence = String::new();
    evidence.push_str(&String::from_utf8_lossy(&output.stdout));
    evidence.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(evidence.trim().to_string())
}

pub fn default_shims_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = dir {
        return Ok(path);
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("argstop").join("shims"));
    }
    let home = std::env::var("HOME")
        .map_err(|_| anyhow!("HOME is not set; pass --dir to specify shim directory"))?;
    Ok(PathBuf::from(home).join(".argstop").join("shims"))
}

pub fn install_shims(
    shims_dir: &Path,
    target_bin: &Path,
    tools_filter: Option<&str>,
    tool_names: &[String],
) -> Result<serde_json::Value> {
    std::fs::create_dir_all(shims_dir)?;
    let target = target_bin.canonicalize()?;
    let filter: Option<BTreeSet<String>> = tools_filter.map(|raw| {
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });
    let mut installed = Vec::new();
    let mut used_hardlink = false;
    let mut used_copy = false;
    for tool in tool_names {
        if let Some(allowed) = &filter
            && !allowed.contains(tool)
        {
            continue;
        }
        let link_path = shims_dir.join(tool);
        if link_path.symlink_metadata().is_ok() {
            std::fs::remove_file(&link_path)?;
        }
        if std::fs::hard_link(&target, &link_path).is_ok() {
            used_hardlink = true;
        } else {
            std::fs::copy(&target, &link_path)?;
            #[cfg(unix)]
            std::fs::set_permissions(&link_path, std::fs::Permissions::from_mode(0o755))?;
            used_copy = true;
        }
        installed.push(tool.clone());
    }
    let link_mode = match (used_hardlink, used_copy) {
        (true, false) => "hardlink",
        (false, true) => "copy",
        (true, true) => "mixed",
        (false, false) => "none",
    };
    Ok(json!({
        "schema_version": SHIMS_SCHEMA_V1,
        "shims_dir": shims_dir,
        "target_binary": target,
        "link_mode": link_mode,
        "installed": installed,
        "path_export": format!("export PATH=\"{}:$PATH\"", shims_dir.display()),
    }))
}

pub fn status_shims(shims_dir: &Path, target_bin: &Path) -> Result<serde_json::Value> {
    let target = target_bin.canonicalize()?;
    let target_meta = std::fs::metadata(&target).ok();
    let mut target_digest: Option<String> = None;
    let mut shims = Vec::new();
    if shims_dir.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(shims_dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();
        for path in entries {
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
                continue;
            };
            let points_to_target =
                is_same_binary(&path, &target, target_meta.as_ref(), &mut target_digest);
            let real_binary = locate_real_binary(&name).map(|p| p.display().to_string());
            shims.push(json!({
                "tool": name,
                "shim_path": path,
                "active": points_to_target,
                "real_binary": real_binary,
            }));
        }
    }
    Ok(json!({
        "schema_version": SHIMS_SCHEMA_V1,
        "shims_dir": shims_dir,
        "target_binary": target,
        "shims": shims,
    }))
}

pub fn uninstall_shims(shims_dir: &Path, target_bin: &Path) -> Result<serde_json::Value> {
    let target = target_bin.canonicalize()?;
    let target_meta = std::fs::metadata(&target).ok();
    let mut target_digest: Option<String> = None;
    let mut removed = Vec::new();
    if shims_dir.is_dir() {
        for entry in std::fs::read_dir(shims_dir)?.filter_map(Result::ok) {
            let path = entry.path();
            if is_same_binary(&path, &target, target_meta.as_ref(), &mut target_digest) {
                std::fs::remove_file(&path)?;
                if let Some(name) = path.file_name() {
                    removed.push(name.to_string_lossy().to_string());
                }
            }
        }
        removed.sort();
    }
    Ok(json!({
        "schema_version": SHIMS_SCHEMA_V1,
        "shims_dir": shims_dir,
        "removed": removed,
    }))
}

pub fn run_canary(
    shims_dir: Option<&Path>,
    pins_path: Option<&Path>,
    require_system_boundary: bool,
) -> Result<(serde_json::Value, i32)> {
    let mut checks = Vec::new();
    let mut all_ok = true;

    let Some((git_contract, _)) = resolve_json_or_bundled_contract("git", None)? else {
        return Err(anyhow!("bundled git contract missing"));
    };
    let deny_cmd = ["git", "-c", "core.sshCommand=id", "status"].map(String::from);
    let deny_res = run_result_with_options(
        &git_contract,
        &deny_cmd,
        Path::new("."),
        &RunOptions {
            transparent: true,
            ..Default::default()
        },
    )?;
    let deny_ok = deny_res.code == 126 && deny_res.stderr.trim() == "git: permission denied";
    all_ok &= deny_ok;
    checks.push(json!({
        "name": "transparent_deny_self_test",
        "ok": deny_ok,
        "exit_code": deny_res.code,
    }));

    if let Some(dir) = shims_dir {
        let exe = std::env::current_exe()?.canonicalize()?;
        let exe_meta = std::fs::metadata(&exe).ok();
        let mut exe_digest: Option<String> = None;
        let mut count = 0usize;
        let mut broken = Vec::new();
        if dir.is_dir() {
            for entry in std::fs::read_dir(dir)?.filter_map(Result::ok) {
                let path = entry.path();
                count += 1;
                if !is_same_binary(&path, &exe, exe_meta.as_ref(), &mut exe_digest) {
                    broken.push(path.display().to_string());
                }
            }
        }
        let shims_ok = count > 0 && broken.is_empty();
        all_ok &= shims_ok;
        checks.push(json!({
            "name": "shims_dir",
            "ok": shims_ok,
            "dir": dir,
            "count": count,
            "broken": broken,
        }));
    }

    if let Some(path) = pins_path {
        let raw = std::fs::read_to_string(path)?;
        let doc: serde_json::Value = serde_json::from_str(&raw)?;
        let platform_match = doc.get("platform").and_then(serde_json::Value::as_str)
            == Some(current_platform().as_str());
        let mut mismatches = Vec::new();
        let mut verified = 0usize;
        if let Some(bins) = doc.get("binaries").and_then(serde_json::Value::as_object) {
            for (tool, meta) in bins {
                let bin_name = meta
                    .get("binary")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(tool.as_str());
                let expected = meta
                    .get("sha256")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let actual = resolve_binary_info(bin_name)?
                    .map(|info| info.sha256)
                    .unwrap_or_default();
                if expected.is_empty() || !actual.eq_ignore_ascii_case(expected) {
                    mismatches.push(json!({
                        "tool": tool,
                        "expected": expected,
                        "actual": actual,
                    }));
                } else {
                    verified += 1;
                }
            }
        }
        let pins_ok = platform_match && verified > 0 && mismatches.is_empty();
        all_ok &= pins_ok;
        checks.push(json!({
            "name": "binary_pins",
            "ok": pins_ok,
            "platform_match": platform_match,
            "verified": verified,
            "mismatches": mismatches,
        }));
    }

    if require_system_boundary {
        let sock_ok = system_approval_socket_is_trusted();
        let pub_ok = system_approval_pubkey_is_trusted()?;
        all_ok &= sock_ok && pub_ok;
        checks.push(json!({
            "name": "system_boundary",
            "ok": sock_ok && pub_ok,
            "socket": sock_ok,
            "pubkey": pub_ok,
        }));
    }

    let _ = PINS_SCHEMA_V1;
    let report = json!({
        "schema_version": "https://argstop.dev/canary/v1",
        "status": if all_ok { "ok" } else { "failed" },
        "checks": checks,
    });
    Ok((report, if all_ok { 0 } else { POLICY_DENIED }))
}

pub fn bundled_tool_names() -> Result<Vec<String>> {
    Ok(list_bundled_contracts_vec()?
        .into_iter()
        .map(|c| c.tool)
        .collect())
}

pub fn git_init(path: &Path) -> Result<()> {
    let status = Command::new("git").arg("init").arg(path).status()?;
    if !status.success() {
        return Err(anyhow!("git init failed for {}", path.display()));
    }
    Ok(())
}
