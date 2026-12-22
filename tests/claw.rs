use argstop::artifact::generate_ed25519_keypair;
use argstop::broker::{BrokerConfig, BrokerMode, spawn_broker};
use argstop_core::contract::AutoApproveTier;
use argstop_core::crypto::intent_core_digest;
use argstop_core::engine::{git_init, plan_result};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn argstop_bin() -> PathBuf {
    let pb = PathBuf::from(env!("CARGO_BIN_EXE_argstop"));
    pb.canonicalize().unwrap_or(pb)
}

fn argstop_shim_bin() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_argstop_shim") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return pb.canonicalize().unwrap_or(pb);
        }
    }
    if let Some(p) = std::env::var_os("CARGO_BIN_EXE_argstop_shim") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return pb.canonicalize().unwrap_or(pb);
        }
    }
    let sibling = argstop_bin().with_file_name("argstop-shim");
    let status = Command::new("cargo")
        .args(["build", "--quiet", "-p", "argstop-shim"])
        .status()
        .expect("build argstop-shim");
    assert!(status.success(), "cargo build -p argstop-shim failed");
    assert!(sibling.exists(), "missing {}", sibling.display());
    sibling.canonicalize().unwrap_or(sibling)
}

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("am-{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git_init(dir).unwrap();
    for args in [
        &["config", "user.name", "ClawTest"][..],
        &["config", "user.email", "claw@example.invalid"][..],
    ] {
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::write(dir.join("README"), "hello\n").unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["add", "README"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["commit", "-q", "-m", "init"])
            .status()
            .unwrap()
            .success()
    );
}

fn send_socket_json(sock: &Path, payload: &Value) -> Value {
    let mut stream = UnixStream::connect(sock).unwrap();
    writeln!(stream, "{payload}").unwrap();
    stream.flush().unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

#[test]
fn webhook_broker_and_socket_classify_rpc() {
    let dir = temp_dir("claw-webhook");
    let repo = dir.join("repo");
    let sock_path = dir.join("broker.sock");
    let key_file = dir.join("broker.key");
    init_git_repo(&repo);

    let kp = generate_ed25519_keypair("claw-test").unwrap();
    std::fs::write(&key_file, format!("{}\n", kp.private_key_hex)).unwrap();

    // Start local HTTP webhook server checking Bearer token header.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let approve = Arc::new(AtomicBool::new(false));
    let approve_srv = Arc::clone(&approve);
    let seen_auth = Arc::new(AtomicBool::new(false));
    let seen_auth_srv = Arc::clone(&seen_auth);

    let srv_thread = thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let mut s = stream.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&buf[..pos]);
                    let content_len: usize = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&buf);
            if req
                .to_ascii_lowercase()
                .contains("authorization: bearer test-secret")
            {
                seen_auth_srv.store(true, Ordering::SeqCst);
            }
            let body = if approve_srv.load(Ordering::SeqCst) {
                r#"{"approved":true}"#
            } else {
                r#"{"approved":false}"#
            };
            let resp = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
        }
    });

    // Safe token env var name unique to this test process.
    let token_env = "ARGSTOP_CLAW_TEST_WEBHOOK_TOKEN";
    // SAFETY: single-threaded env read inside broker worker spawned after set.
    unsafe {
        std::env::set_var(token_env, "test-secret");
    }

    let handle = spawn_broker(BrokerConfig {
        socket_path: sock_path.clone(),
        key_file: Some(key_file),
        key_id: "claw-test".to_string(),
        mode: BrokerMode::Webhook,
        auto_approve: AutoApproveTier::None,
        session_ttl_secs: 0,
        policy_cmd: None,
        webhook_url: Some(format!("http://{addr}/approve")),
        webhook_token_env: Some(token_env.to_string()),
        recipes_dir: None,
        max_requests: None,
        socket_mode: Some(0o600),
        quiet: false,
    })
    .unwrap();

    // 1. Socket classify RPC (zero fork).
    let read_res = send_socket_json(
        &sock_path,
        &json!({ "op": "classify", "argv": ["git", "status"], "cwd": repo }),
    );
    assert_eq!(read_res["decision"], "allow");
    assert_eq!(read_res["intent"]["annotations"]["readOnlyHint"], true);

    let ask_res = send_socket_json(
        &sock_path,
        &json!({ "op": "classify", "argv": ["gh", "repo", "delete", "org/repo"], "cwd": repo }),
    );
    assert_eq!(ask_res["decision"], "ask");
    assert_eq!(ask_res["intent"]["annotations"]["destructiveHint"], true);

    let unclass_res = send_socket_json(
        &sock_path,
        &json!({ "op": "classify", "argv": ["unknown-claw-tool"], "cwd": repo }),
    );
    assert_eq!(unclass_res["decision"], "unclassified");

    // 2. Webhook approval deny then allow via `argstop exec --socket`.
    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();
    let pub_file = dir.join("broker.pub");
    std::fs::write(&pub_file, format!("{}\n", kp.public_key_hex)).unwrap();

    approve.store(false, Ordering::SeqCst);
    let deny = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--socket"])
        .arg(&sock_path)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(deny.status.code(), Some(126));

    approve.store(true, Ordering::SeqCst);
    let allow = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--socket"])
        .arg(&sock_path)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert!(
        allow.status.success(),
        "webhook-approved exec failed: {}",
        String::from_utf8_lossy(&allow.stderr)
    );

    handle.shutdown();
    srv_thread.join().unwrap();
    assert!(seen_auth.load(Ordering::SeqCst));
    unsafe {
        std::env::remove_var(token_env);
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn exec_launcher_runs_read_blocks_smuggle_approves_and_logs_audit() {
    let dir = temp_dir("claw-exec");
    let repo = dir.join("repo");
    let audit_log = dir.join("audit.ndjson");
    init_git_repo(&repo);
    std::fs::write(repo.join("draft.txt"), "wip\n").unwrap();

    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();

    // Safe read succeeds transparently.
    let read_out = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--mode", "allow-all", "--shim-bin"])
        .arg(&shim_bin)
        .args(["--tools", "git", "--audit-log"])
        .arg(&audit_log)
        .args(["--", "git", "status", "--short"])
        .output()
        .unwrap();
    assert!(read_out.status.success());
    assert!(String::from_utf8_lossy(&read_out.stdout).contains("draft.txt"));
    assert!(
        !String::from_utf8_lossy(&read_out.stderr).contains("broker_listening"),
        "argstop exec should not emit broker_listening on stderr: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );

    // Flag smuggling fails closed with neutral 126.
    let smuggle = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--mode", "allow-all", "--shim-bin"])
        .arg(&shim_bin)
        .args(["--tools", "git", "--audit-log"])
        .arg(&audit_log)
        .args(["--", "git", "-c", "core.sshCommand=id", "status"])
        .output()
        .unwrap();
    assert_eq!(smuggle.status.code(), Some(126));

    // Gated command runs after built-in Ed25519 broker signs ApprovalGrant v1.
    let gated = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--mode", "allow-all", "--shim-bin"])
        .arg(&shim_bin)
        .args(["--tools", "git", "--audit-log"])
        .arg(&audit_log)
        .args(["--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert!(gated.status.success());
    let gated_stderr = String::from_utf8_lossy(&gated.stderr);
    assert!(
        !gated_stderr.contains("broker_listening"),
        "argstop exec should not emit broker_listening on stderr: {gated_stderr}"
    );
    assert!(
        !gated_stderr.contains("approval_decision"),
        "argstop exec should not emit approval_decision on stderr: {gated_stderr}"
    );

    // Audit summary reads the NDJSON events cleanly.
    let summary_out = Command::new(&host_bin)
        .args(["contract", "audit-summary", "--log"])
        .arg(&audit_log)
        .output()
        .unwrap();
    assert!(summary_out.status.success());
    let summary: Value = serde_json::from_slice(&summary_out.stdout).unwrap();
    assert_eq!(summary["total_events"], 3);
    assert_eq!(summary["unmatched_commands"].as_array().unwrap().len(), 1);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn multi_target_policy_derive_srt_codex_gemini() {
    let host_bin = argstop_bin();

    let srt_out = Command::new(&host_bin)
        .args([
            "policy",
            "derive",
            "--target",
            "srt",
            "--approval-socket",
            "/tmp/test-am.sock",
            "recipes/gh.yaml",
        ])
        .output()
        .unwrap();
    assert!(srt_out.status.success());
    let srt_json: Value = serde_json::from_slice(&srt_out.stdout).unwrap();
    assert!(
        srt_json["network"]["allowedDomains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "api.github.com")
    );
    assert_eq!(
        srt_json["network"]["allowUnixSockets"][0],
        "/tmp/test-am.sock"
    );

    let codex_out = Command::new(&host_bin)
        .args(["policy", "derive", "--target", "codex", "recipes/gh.yaml"])
        .output()
        .unwrap();
    assert!(codex_out.status.success());
    let codex_txt = String::from_utf8_lossy(&codex_out.stdout);
    assert!(codex_txt.contains("prefix_rule("));
    assert!(codex_txt.contains("decision = \"allow\""));
    assert!(codex_txt.contains("decision = \"prompt\""));

    let gemini_out = Command::new(&host_bin)
        .args(["policy", "derive", "--target", "gemini", "recipes/git.yaml"])
        .output()
        .unwrap();
    assert!(gemini_out.status.success());
    let gemini_txt = String::from_utf8_lossy(&gemini_out.stdout);
    assert!(gemini_txt.contains("[[rule]]"));
    assert!(gemini_txt.contains("toolName = \"run_shell_command\""));
    assert!(gemini_txt.contains("decision = \"allow\""));
    assert!(gemini_txt.contains("decision = \"ask_user\""));
}

#[test]
fn contract_init_from_help_carapace_and_clispec_validate() {
    let dir = temp_dir("claw-init");
    let host_bin = argstop_bin();

    // 1. --help (against real `git`)
    let help_out = dir.join("git-init.yaml");
    assert!(
        Command::new(&host_bin)
            .args(["contract", "init", "git", "--out"])
            .arg(&help_out)
            .status()
            .unwrap()
            .success()
    );
    let help_txt = std::fs::read_to_string(&help_out).unwrap();
    assert!(help_txt.contains("enforcement: audit"));

    // 2. --from-carapace
    let carapace = dir.join("demo.carapace.yaml");
    std::fs::write(
        &carapace,
        "name: demo\npersistentflags:\n  --profile=:\n    description: profile\ncommands:\n  - name: list\n  - name: delete\n",
    )
    .unwrap();
    let car_out = dir.join("demo-car.yaml");
    assert!(
        Command::new(&host_bin)
            .args(["contract", "init", "--from-carapace"])
            .arg(&carapace)
            .arg("--out")
            .arg(&car_out)
            .status()
            .unwrap()
            .success()
    );

    // 3. --from-clispec
    let clispec = dir.join("demo.clispec.json");
    std::fs::write(
        &clispec,
        json!({
            "name": "democli",
            "version": "1.2.0",
            "flags": [{ "long": "config", "takes_value": true }],
            "commands": [
                { "name": "status", "read_only": true },
                { "name": "destroy", "destructive": true }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let spec_out = dir.join("demo-spec.yaml");
    assert!(
        Command::new(&host_bin)
            .args(["contract", "init", "--from-clispec"])
            .arg(&clispec)
            .arg("--out")
            .arg(&spec_out)
            .status()
            .unwrap()
            .success()
    );

    for generated in [&help_out, &car_out, &spec_out] {
        assert!(
            Command::new(&host_bin)
                .args(["contract", "lint"])
                .arg(generated)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new(&host_bin)
                .args(["contract", "schema", "contract", "--validate"])
                .arg(generated)
                .status()
                .unwrap()
                .success()
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn setup_status_and_shell_init_work_hermetically() {
    let dir = temp_dir("claw-setup");
    let am_home = dir.join("home");
    let host_bin = argstop_bin();

    // Status reports no running broker in a fresh ARGSTOP_HOME.
    let status_out = Command::new(&host_bin)
        .env("ARGSTOP_HOME", &am_home)
        .args(["setup", "status"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["broker_running"], false);
    assert_eq!(status_json["antigravity_plugin_installed"], false);

    // Shell wrapper output (default tools + explicit flags).
    let default_shell_out = Command::new(&host_bin)
        .args(["setup", "shell"])
        .output()
        .unwrap();
    assert!(default_shell_out.status.success());
    let default_shell_txt = String::from_utf8_lossy(&default_shell_out.stdout);
    for tool in ["agy", "codex", "openclaw", "hermes"] {
        assert!(
            default_shell_txt.contains(&format!(
                "{tool}() {{ command argstop exec -- {tool} \"$@\"; }}"
            )),
            "missing default shell wrapper for `{tool}`:\n{default_shell_txt}"
        );
    }

    let shell_out = Command::new(&host_bin)
        .args([
            "setup",
            "shell",
            "--tools",
            "agy,codex",
            "--auto-approve",
            "local",
            "--mode",
            "macos-dialog",
        ])
        .output()
        .unwrap();
    assert!(shell_out.status.success());
    let shell_txt = String::from_utf8_lossy(&shell_out.stdout);
    assert!(shell_txt.contains(
        "agy() { command argstop exec --mode macos-dialog --auto-approve local -- agy \"$@\"; }"
    ));
    assert!(shell_txt.contains(
        "codex() { command argstop exec --mode macos-dialog --auto-approve local -- codex \"$@\"; }"
    ));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn broker_exec_policy_cmd_deny_all_and_nonce_replay_protection() {
    let tmp = tempfile::Builder::new()
        .prefix("am-broker-modes-")
        .tempdir_in("/tmp")
        .unwrap();
    let dir = tmp.path();
    let allow_repo = dir.join("ALLOW_THIS_REPO");
    let deny_repo = dir.join("OTHER_REPO");
    init_git_repo(&allow_repo);
    init_git_repo(&deny_repo);

    let key_file = dir.join("broker.key");
    let pub_file = dir.join("broker.pub");
    let kp = generate_ed25519_keypair("modes-k").unwrap();
    std::fs::write(&key_file, format!("{}\n", kp.private_key_hex)).unwrap();
    std::fs::write(&pub_file, format!("{}\n", kp.public_key_hex)).unwrap();

    let policy_script = dir.join("policy.sh");
    std::fs::write(
        &policy_script,
        "#!/bin/sh\nbody=$(cat)\ncase \"$body\" in *'\"command\":\"reset\"'*ALLOW_THIS_REPO*) exit 0 ;; *) exit 1 ;; esac\n",
    )
    .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&policy_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let exec_sock = dir.join("exec.sock");
    let exec_handle = spawn_broker(BrokerConfig {
        socket_path: exec_sock.clone(),
        key_file: Some(key_file.clone()),
        key_id: "modes-k".to_string(),
        mode: BrokerMode::Exec,
        auto_approve: AutoApproveTier::None,
        session_ttl_secs: 0,
        policy_cmd: Some(policy_script.display().to_string()),
        webhook_url: None,
        webhook_token_env: None,
        recipes_dir: None,
        max_requests: None,
        socket_mode: Some(0o600),
        quiet: false,
    })
    .unwrap();

    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();

    let allowed = Command::new(&host_bin)
        .current_dir(&allow_repo)
        .args(["exec", "--socket"])
        .arg(&exec_sock)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "policy-approved exec failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    let denied = Command::new(&host_bin)
        .current_dir(&deny_repo)
        .args(["exec", "--socket"])
        .arg(&exec_sock)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(126));

    // Nonce replay: sending the same BrokerRequestEnvelope nonce twice rejects the second request.
    let git = argstop::contract_io::load_contract_path(Path::new("recipes/git.yaml")).unwrap();
    let plan = plan_result(
        &git,
        &["git", "reset", "--hard", "HEAD"].map(String::from),
        &allow_repo,
        false,
    )
    .unwrap();
    let intent: argstop_core::contract::Intent = serde_json::from_str(&plan.stdout).unwrap();
    let digest = intent_core_digest(&intent.core).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let envelope = json!({
        "v": 1,
        "intent": intent,
        "intent_sha256": digest,
        "nonce": "deadbeef00112233445566778899aabb",
        "iat": now,
        "ttl_ms": 60_000,
    });

    let first = send_socket_json(&exec_sock, &envelope);
    assert_eq!(first["approved"], true);
    assert!(first["grant"].as_str().is_some());

    let second = send_socket_json(&exec_sock, &envelope);
    assert_eq!(second["approved"], false);
    assert_eq!(second["decision"], "deny");
    assert_eq!(second["reason"], "nonce_replayed");

    exec_handle.shutdown();

    // DenyAll broker always denies gated commands.
    let deny_sock = dir.join("deny.sock");
    let deny_handle = spawn_broker(BrokerConfig {
        socket_path: deny_sock.clone(),
        key_file: Some(key_file),
        key_id: "modes-k".to_string(),
        mode: BrokerMode::DenyAll,
        auto_approve: AutoApproveTier::None,
        session_ttl_secs: 0,
        policy_cmd: None,
        webhook_url: None,
        webhook_token_env: None,
        recipes_dir: None,
        max_requests: None,
        socket_mode: Some(0o600),
        quiet: false,
    })
    .unwrap();

    let deny_all = Command::new(&host_bin)
        .current_dir(&allow_repo)
        .args(["exec", "--socket"])
        .arg(&deny_sock)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(deny_all.status.code(), Some(126));

    deny_handle.shutdown();
}

#[test]
fn policy_derive_merges_multiple_tools_and_requires_input() {
    let host_bin = argstop_bin();
    let merged = Command::new(&host_bin)
        .args([
            "policy",
            "derive",
            "--target",
            "openshell",
            "--tools",
            "git,gh,kubectl",
            "--approval-socket",
            "/run/argstop/approval.sock",
        ])
        .output()
        .unwrap();
    assert!(
        merged.status.success(),
        "merged policy derive failed: {}",
        String::from_utf8_lossy(&merged.stderr)
    );
    let expected =
        std::fs::read_to_string("examples/claws/nemoclaw/blueprint.openshell.yaml").unwrap();
    assert_eq!(String::from_utf8_lossy(&merged.stdout), expected);

    let missing = Command::new(&host_bin)
        .args(["policy", "derive", "--target", "openshell"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
}

#[test]
fn auto_approve_tiers_enforce_boundaries_and_canonical_webhook_card() {
    let tmp = tempfile::Builder::new()
        .prefix("am-auto-approve-")
        .tempdir_in("/tmp")
        .unwrap();
    let dir = tmp.path();
    let repo = dir.join("repo");
    init_git_repo(&repo);

    let key_file = dir.join("broker.key");
    let pub_file = dir.join("broker.pub");
    let kp = generate_ed25519_keypair("auto-k").unwrap();
    std::fs::write(&key_file, format!("{}\n", kp.private_key_hex)).unwrap();
    std::fs::write(&pub_file, format!("{}\n", kp.public_key_hex)).unwrap();

    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();

    // 1. Local tier auto-approves reversible local writes (git rebase) with Ed25519 grant,
    //    while denying irreversible (git reset --hard), networked/admin (op read), and
    //    unknown escalated flags (git status --nonexistent-flag) under DenyAll fallback.
    let local_sock = dir.join("local.sock");
    let local_handle = spawn_broker(BrokerConfig {
        socket_path: local_sock.clone(),
        key_file: Some(key_file.clone()),
        key_id: "auto-k".to_string(),
        mode: BrokerMode::DenyAll,
        auto_approve: AutoApproveTier::Local,
        session_ttl_secs: 0,
        policy_cmd: None,
        webhook_url: None,
        webhook_token_env: None,
        recipes_dir: None,
        max_requests: None,
        socket_mode: Some(0o600),
        quiet: true,
    })
    .unwrap();

    // Classify RPC honors broker's configured tier and per-request override.
    let rebase_cls = send_socket_json(
        &local_sock,
        &json!({ "op": "classify", "argv": ["git", "rebase", "main"], "cwd": repo }),
    );
    assert_eq!(rebase_cls["decision"], "allow");
    assert_eq!(rebase_cls["reason"], "auto_approved:local");

    let reset_cls = send_socket_json(
        &local_sock,
        &json!({ "op": "classify", "argv": ["git", "reset", "--hard", "HEAD"], "cwd": repo }),
    );
    assert_eq!(reset_cls["decision"], "ask");

    let reset_override = send_socket_json(
        &local_sock,
        &json!({
            "op": "classify",
            "argv": ["git", "reset", "--hard", "HEAD"],
            "cwd": repo,
            "auto_approve": "all"
        }),
    );
    assert_eq!(reset_override["decision"], "allow");
    assert_eq!(reset_override["reason"], "auto_approved:all");

    let bad_override = send_socket_json(
        &local_sock,
        &json!({
            "op": "classify",
            "argv": ["git", "status"],
            "cwd": repo,
            "auto_approve": "invalid-tier"
        }),
    );
    assert!(bad_override["error"].as_str().is_some());

    let admin_cls = send_socket_json(
        &local_sock,
        &json!({ "op": "classify", "argv": ["op", "read", "op://vault/item/pass"], "cwd": repo }),
    );
    assert_eq!(admin_cls["decision"], "ask");

    let unknown_flag_cls = send_socket_json(
        &local_sock,
        &json!({ "op": "classify", "argv": ["git", "status", "--nonexistent-flag"], "cwd": repo }),
    );
    assert_eq!(unknown_flag_cls["decision"], "ask");

    // End-to-end shim enforcement with Local tier + DenyAll fallback.
    let rebase_ok = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--socket"])
        .arg(&local_sock)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "rebase", "HEAD"])
        .output()
        .unwrap();
    assert!(
        rebase_ok.status.success(),
        "local auto-approve git rebase failed: {}",
        String::from_utf8_lossy(&rebase_ok.stderr)
    );

    for denied_args in [
        vec!["git", "reset", "--hard", "HEAD"],
        vec!["git", "status", "--nonexistent-flag"],
        vec!["git", "-c", "core.sshCommand=id", "status"],
    ] {
        let out = Command::new(&host_bin)
            .current_dir(&repo)
            .args(["exec", "--socket"])
            .arg(&local_sock)
            .arg("--verify-key-file")
            .arg(&pub_file)
            .arg("--shim-bin")
            .arg(&shim_bin)
            .args(["--tools", "git", "--"])
            .args(&denied_args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(126),
            "expected 126 for {denied_args:?}, got {:?}",
            out.status.code()
        );
    }
    local_handle.shutdown();

    // 2. All tier auto-approves irreversible git reset --hard while smuggled -c STILL exits 126.
    let all_sock = dir.join("all.sock");
    let all_handle = spawn_broker(BrokerConfig {
        socket_path: all_sock.clone(),
        key_file: Some(key_file.clone()),
        key_id: "auto-k".to_string(),
        mode: BrokerMode::DenyAll,
        auto_approve: AutoApproveTier::All,
        session_ttl_secs: 0,
        policy_cmd: None,
        webhook_url: None,
        webhook_token_env: None,
        recipes_dir: None,
        max_requests: None,
        socket_mode: Some(0o600),
        quiet: true,
    })
    .unwrap();

    let reset_ok = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--socket"])
        .arg(&all_sock)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert!(reset_ok.status.success());

    let smuggled = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--socket"])
        .arg(&all_sock)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args([
            "--tools",
            "git",
            "--",
            "git",
            "-c",
            "core.sshCommand=id",
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(smuggled.status.code(), Some(126));
    all_handle.shutdown();

    // 3. Broker webhook sends canonical `card` and accepts universal decision `"allow-once"`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_card: std::sync::Arc<std::sync::Mutex<Option<Value>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let cap_clone = std::sync::Arc::clone(&captured_card);
    let srv = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = vec![0u8; 16384];
            let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, body)) = req.split_once("\r\n\r\n")
                && let Ok(parsed) = serde_json::from_str::<Value>(body)
            {
                *cap_clone.lock().unwrap() = parsed.get("card").cloned();
            }
            let reply_body = r#"{"decision":"allow-once"}"#;
            let resp = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply_body}",
                reply_body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let wh_sock = dir.join("wh.sock");
    let wh_handle = spawn_broker(BrokerConfig {
        socket_path: wh_sock.clone(),
        key_file: Some(key_file),
        key_id: "auto-k".to_string(),
        mode: BrokerMode::Webhook,
        auto_approve: AutoApproveTier::None,
        session_ttl_secs: 0,
        policy_cmd: None,
        webhook_url: Some(format!("http://{addr}/approve")),
        webhook_token_env: None,
        recipes_dir: None,
        max_requests: None,
        socket_mode: Some(0o600),
        quiet: true,
    })
    .unwrap();

    let wh_ok = Command::new(&host_bin)
        .current_dir(&repo)
        .args(["exec", "--socket"])
        .arg(&wh_sock)
        .arg("--verify-key-file")
        .arg(&pub_file)
        .arg("--shim-bin")
        .arg(&shim_bin)
        .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert!(
        wh_ok.status.success(),
        "allow-once webhook reply failed: {}",
        String::from_utf8_lossy(&wh_ok.stderr)
    );
    srv.join().unwrap();
    let card = captured_card
        .lock()
        .unwrap()
        .clone()
        .expect("missing canonical card");
    assert_eq!(card["tool"], "git");
    assert_eq!(card["command"], "reset");
    assert_eq!(card["severity"], "critical");
    assert_eq!(card["destructive"], true);
    assert!(card["intent_sha256"].as_str().is_some());
    wh_handle.shutdown();
}

#[test]
fn antigravity_hook_classify_emits_pre_tool_use_decisions() {
    let host_bin = argstop_bin();
    let run_ag = |cmd: &str, auto_approve: Option<&str>| -> Value {
        let mut args = vec![
            "classify",
            "--stdin-hook",
            "--format",
            "antigravity-hook",
            "--recipes",
            "recipes",
        ];
        if let Some(tier) = auto_approve {
            args.extend(["--auto-approve", tier]);
        }
        let mut child = Command::new(&host_bin)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let payload = json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "run_command",
                "args": { "CommandLine": cmd }
            }
        });
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        serde_json::from_slice(&out.stdout).unwrap()
    };

    assert_eq!(run_ag("git status", None)["decision"], "auto_approve");
    assert_eq!(
        run_ag("git -c core.sshCommand=id status", None)["decision"],
        "deny"
    );
    assert_eq!(run_ag("git rebase main", None)["decision"], "ask");
    assert_eq!(
        run_ag("git rebase main", Some("local"))["decision"],
        "auto_approve"
    );
    assert_eq!(
        run_ag("git reset --hard HEAD", Some("local"))["decision"],
        "ask"
    );
    assert_eq!(run_ag("$CMD reset --hard HEAD", None), json!({}));
}

#[test]
fn session_ttl_caches_allow_always_and_mints_fresh_grants() {
    let tmp = tempfile::Builder::new()
        .prefix("am-session-ttl-")
        .tempdir_in("/tmp")
        .unwrap();
    let dir = tmp.path();
    let repo_a = dir.join("repo_a");
    let repo_b = dir.join("repo_b");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);

    let key_file = dir.join("broker.key");
    let pub_file = dir.join("broker.pub");
    let kp = generate_ed25519_keypair("sess-k").unwrap();
    std::fs::write(&key_file, format!("{}\n", kp.private_key_hex)).unwrap();
    std::fs::write(&pub_file, format!("{}\n", kp.public_key_hex)).unwrap();

    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_srv = std::sync::Arc::clone(&hits);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let Ok(mut s) = stream else { break };
            let mut buf = vec![0u8; 16384];
            let _ = std::io::Read::read(&mut s, &mut buf);
            let n = hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // First call (repo_a) returns allow-always; second (repo_b) returns allow-once.
            let body = if n == 0 {
                r#"{"decision":"allow-always"}"#
            } else {
                r#"{"decision":"allow-once"}"#
            };
            let resp = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let sock = dir.join("sess.sock");
    let handle = spawn_broker(BrokerConfig {
        socket_path: sock.clone(),
        key_file: Some(key_file),
        key_id: "sess-k".to_string(),
        mode: BrokerMode::Webhook,
        auto_approve: AutoApproveTier::None,
        session_ttl_secs: 60,
        policy_cmd: None,
        webhook_url: Some(format!("http://{addr}/approve")),
        webhook_token_env: None,
        recipes_dir: None,
        max_requests: None,
        socket_mode: Some(0o600),
        quiet: true,
    })
    .unwrap();

    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();
    let run_reset = |cwd: &Path| {
        Command::new(&host_bin)
            .current_dir(cwd)
            .args(["exec", "--socket"])
            .arg(&sock)
            .arg("--verify-key-file")
            .arg(&pub_file)
            .arg("--shim-bin")
            .arg(&shim_bin)
            .args(["--tools", "git", "--", "git", "reset", "--hard", "HEAD"])
            .output()
            .unwrap()
    };

    // 1. repo_a first call -> hits webhook (allow-always), caches (git, reset, repo_a).
    assert!(run_reset(&repo_a).status.success());
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 2. repo_a second call -> cache hit! Webhook NOT called again, fresh signed grant issued.
    assert!(run_reset(&repo_a).status.success());
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 3. repo_b call -> different cwd misses cache, hits webhook (allow-once).
    assert!(run_reset(&repo_b).status.success());
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

    srv.join().unwrap();
    handle.shutdown();
}

#[test]
fn setup_antigravity_openclaw_hermes_and_codex_work_hermetically() {
    let dir = temp_dir("claw-setup-all");
    let am_home = dir.join("am-home");
    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();
    let ag_dir = dir.join("antigravity-plugin");
    let oc_dir = dir.join("openclaw-plugin");
    let hm_dir = dir.join("hermes-plugin");
    let codex_rules = dir.join("codex/argstop.rules");

    // Antigravity
    let ag = Command::new(&host_bin)
        .env("ARGSTOP_HOME", &am_home)
        .args(["setup", "antigravity", "--plugin-dir"])
        .arg(&ag_dir)
        .args([
            "--mode",
            "deny-all",
            "--auto-approve",
            "local",
            "--shim-bin",
        ])
        .arg(&shim_bin)
        .args(["--tools", "git"])
        .output()
        .unwrap();
    assert!(
        ag.status.success(),
        "{}",
        String::from_utf8_lossy(&ag.stderr)
    );
    assert!(ag_dir.join("plugin.json").is_file());
    assert!(ag_dir.join("assets/logo.svg").is_file());
    assert!(ag_dir.join("skills/argstop/SKILL.md").is_file());
    let hooks_txt = std::fs::read_to_string(ag_dir.join("hooks.json")).unwrap();
    assert!(hooks_txt.contains("--auto-approve local"));

    // OpenClaw
    let oc = Command::new(&host_bin)
        .env("ARGSTOP_HOME", &am_home)
        .args(["setup", "openclaw", "--plugin-dir"])
        .arg(&oc_dir)
        .args(["--mode", "deny-all", "--shim-bin"])
        .arg(&shim_bin)
        .args(["--tools", "git"])
        .output()
        .unwrap();
    assert!(
        oc.status.success(),
        "{}",
        String::from_utf8_lossy(&oc.stderr)
    );
    assert!(oc_dir.join("openclaw.plugin.json").is_file());
    assert!(oc_dir.join("plugin.mjs").is_file());

    // Hermes
    let hm = Command::new(&host_bin)
        .env("ARGSTOP_HOME", &am_home)
        .args(["setup", "hermes", "--plugin-dir"])
        .arg(&hm_dir)
        .args(["--mode", "deny-all", "--shim-bin"])
        .arg(&shim_bin)
        .args(["--tools", "git"])
        .output()
        .unwrap();
    assert!(
        hm.status.success(),
        "{}",
        String::from_utf8_lossy(&hm.stderr)
    );
    assert!(hm_dir.join("plugin.yaml").is_file());
    assert!(hm_dir.join("argstop_hermes.py").is_file());

    // Codex
    let cx = Command::new(&host_bin)
        .env("ARGSTOP_HOME", &am_home)
        .args(["setup", "codex", "--rules-file"])
        .arg(&codex_rules)
        .args(["--mode", "deny-all", "--shim-bin"])
        .arg(&shim_bin)
        .args(["--tools", "git"])
        .output()
        .unwrap();
    assert!(
        cx.status.success(),
        "{}",
        String::from_utf8_lossy(&cx.stderr)
    );
    let rules_txt = std::fs::read_to_string(&codex_rules).unwrap();
    assert!(rules_txt.contains("prefix_rule("));

    // Uninstall all cleanly (and stop broker).
    for (sub, flag, target) in [
        ("antigravity", "--plugin-dir", &ag_dir),
        ("openclaw", "--plugin-dir", &oc_dir),
        ("hermes", "--plugin-dir", &hm_dir),
        ("codex", "--rules-file", &codex_rules),
    ] {
        let u = Command::new(&host_bin)
            .env("ARGSTOP_HOME", &am_home)
            .args(["setup", sub, "--uninstall", flag])
            .arg(target)
            .output()
            .unwrap();
        assert!(u.status.success(), "{}", String::from_utf8_lossy(&u.stderr));
        assert!(!target.exists());
    }

    std::fs::remove_dir_all(&dir).ok();
}
