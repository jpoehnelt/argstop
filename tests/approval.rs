use argstop::artifact::generate_ed25519_keypair;
use argstop_core::contract::{
    ApprovalGrant, CONFIRMATION_REQUIRED, Contract, EnvGuard, Intent, KEYRING_SCHEMA_V1,
    KeyringEntry, KeyringFile, POLICY_DENIED,
};
use argstop_core::crypto::{decode_hex_32, intent_core_digest, sha256_file, sign_approval_grant};
use argstop_core::engine::{
    RunOptions, current_platform, git_init, plan_result, run_result_with_options,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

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

fn temp_dir(prefix: &str) -> TempDir {
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    tempfile::Builder::new()
        .prefix(&format!("am-{prefix}-"))
        .tempdir_in(base)
        .unwrap()
}

fn init_git_repo_with_commit(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git_init(dir).unwrap();
    for args in [
        ["-C", dir.to_str().unwrap(), "config", "user.name", "Test"].as_slice(),
        [
            "-C",
            dir.to_str().unwrap(),
            "config",
            "user.email",
            "t@example.com",
        ]
        .as_slice(),
    ] {
        assert!(Command::new("git").args(args).status().unwrap().success());
    }
    std::fs::write(dir.join("README"), "hello\n").unwrap();
    assert!(
        Command::new("git")
            .args(["-C", dir.to_str().unwrap(), "add", "README"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-C", dir.to_str().unwrap(), "commit", "-m", "init"])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn plan_output_digest_matches_runtime_intent_core_and_keyring_rotates() {
    let tmp = temp_dir("grant-v1");
    let dir = tmp.path();
    init_git_repo_with_commit(dir);
    let git = argstop::contract_io::load_contract_path(Path::new("recipes/git.yaml")).unwrap();

    let kp_active = generate_ed25519_keypair("k-active").unwrap();
    let kp_revoked = generate_ed25519_keypair("k-revoked").unwrap();
    let keyring = KeyringFile {
        schema_version: KEYRING_SCHEMA_V1.to_string(),
        keys: vec![
            KeyringEntry {
                keyid: "k-active".to_string(),
                public_key: kp_active.public_key_hex.clone(),
                not_before: None,
                not_after: None,
                revoked: false,
            },
            KeyringEntry {
                keyid: "k-revoked".to_string(),
                public_key: kp_revoked.public_key_hex,
                not_before: None,
                not_after: None,
                revoked: true,
            },
        ],
    };
    let keyring_file = dir.join("keys.json");
    std::fs::write(&keyring_file, serde_json::to_string(&keyring).unwrap()).unwrap();

    let reset_argv = ["git", "reset", "--hard", "HEAD"].map(String::from);
    // Notice `plan_result` sets `with_evidence = true` while runtime sets `false`:
    // hashing `intent.core` ensures offline signed plan grants still verify at runtime!
    let plan = plan_result(&git, &reset_argv, dir, true).unwrap();
    assert_eq!(plan.code, 0);
    let planned_intent: Intent = serde_json::from_str(&plan.stdout).unwrap();
    assert!(planned_intent.evidence.is_some());

    let digest = intent_core_digest(&planned_intent.core).unwrap();
    let sk_active = decode_hex_32(&kp_active.private_key_hex, "sk").unwrap();
    let sk_revoked = decode_hex_32(&kp_revoked.private_key_hex, "sk_rev").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let valid_grant = sign_approval_grant(
        &sk_active,
        &ApprovalGrant {
            v: 1,
            keyid: "k-active".to_string(),
            intent_sha256: digest.clone(),
            nonce: "00112233445566778899aabbccddeeff".to_string(),
            iat: now,
            exp: now + 60,
            max_uses: 1,
        },
    )
    .unwrap();
    let expired_grant = sign_approval_grant(
        &sk_active,
        &ApprovalGrant {
            v: 1,
            keyid: "k-active".to_string(),
            intent_sha256: digest.clone(),
            nonce: "00112233445566778899aabbccddeeff".to_string(),
            iat: now.saturating_sub(120),
            exp: now.saturating_sub(1),
            max_uses: 1,
        },
    )
    .unwrap();
    let revoked_grant = sign_approval_grant(
        &sk_revoked,
        &ApprovalGrant {
            v: 1,
            keyid: "k-revoked".to_string(),
            intent_sha256: digest,
            nonce: "00112233445566778899aabbccddeeff".to_string(),
            iat: now,
            exp: now + 60,
            max_uses: 1,
        },
    )
    .unwrap();

    let _lock = ENV_LOCK.lock().unwrap();

    // Missing AGENT_CONFIRM with keyring -> 82 with redacted token.
    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_KEYRING_FILE".into(),
                keyring_file.display().to_string(),
            ),
        ]));
        let res = run_result_with_options(&git, &reset_argv, dir, &RunOptions::default()).unwrap();
        assert_eq!(res.code, CONFIRMATION_REQUIRED);
        let err: Value = serde_json::from_str(res.stderr.trim()).unwrap();
        assert!(err.get("token").is_none());
    }

    // Expired grant -> 82.
    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_KEYRING_FILE".into(),
                keyring_file.display().to_string(),
            ),
            ("AGENT_CONFIRM".into(), expired_grant),
        ]));
        let res = run_result_with_options(&git, &reset_argv, dir, &RunOptions::default()).unwrap();
        assert_eq!(res.code, CONFIRMATION_REQUIRED);
    }

    // Revoked key -> 82.
    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_KEYRING_FILE".into(),
                keyring_file.display().to_string(),
            ),
            ("AGENT_CONFIRM".into(), revoked_grant),
        ]));
        let res = run_result_with_options(&git, &reset_argv, dir, &RunOptions::default()).unwrap();
        assert_eq!(res.code, CONFIRMATION_REQUIRED);
    }

    // Plain token rejected -> 82.
    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_KEYRING_FILE".into(),
                keyring_file.display().to_string(),
            ),
            ("AGENT_CONFIRM".into(), planned_intent.token),
        ]));
        let res = run_result_with_options(&git, &reset_argv, dir, &RunOptions::default()).unwrap();
        assert_eq!(res.code, CONFIRMATION_REQUIRED);
    }

    // Valid ApprovalGrant v1 over planned IntentCore -> proceeds cleanly.
    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_KEYRING_FILE".into(),
                keyring_file.display().to_string(),
            ),
            ("AGENT_CONFIRM".into(), valid_grant),
        ]));
        let res = run_result_with_options(&git, &reset_argv, dir, &RunOptions::default()).unwrap();
        assert_eq!(res.code, 0);
    }
}

#[test]
fn socket_approval_verifies_grant_nonce_replay_and_timeout() {
    let tmp = temp_dir("sock-broker");
    let dir = tmp.path();
    init_git_repo_with_commit(dir);
    let git = argstop::contract_io::load_contract_path(Path::new("recipes/git.yaml")).unwrap();
    let kp = generate_ed25519_keypair("sock-key").unwrap();
    let sk = decode_hex_32(&kp.private_key_hex, "sk").unwrap();

    let sock_path = dir.join("approval.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let handle = thread::spawn(move || {
        // Expect 5 requests: 0=unsigned, 1=wrong_digest, 2=wrong_nonce, 3=valid, 4=stall
        for step in 0..5 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let digest = req["intent_sha256"].as_str().unwrap().to_string();
            let nonce = req["nonce"].as_str().unwrap().to_string();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            match step {
                0 => {
                    let _ = stream.write_all(b"{\"approved\":true}\n");
                }
                1 => {
                    let g = ApprovalGrant {
                        v: 1,
                        keyid: "sock-key".to_string(),
                        intent_sha256: "0".repeat(64),
                        nonce,
                        iat: now,
                        exp: now + 60,
                        max_uses: 1,
                    };
                    let grant_tok = sign_approval_grant(&sk, &g).unwrap();
                    let _ = writeln!(
                        stream,
                        "{}",
                        serde_json::json!({"approved": true, "grant": grant_tok})
                    );
                }
                2 => {
                    let g = ApprovalGrant {
                        v: 1,
                        keyid: "sock-key".to_string(),
                        intent_sha256: digest,
                        nonce: "ffffffffffffffffffffffffffffffff".to_string(),
                        iat: now,
                        exp: now + 60,
                        max_uses: 1,
                    };
                    let grant_tok = sign_approval_grant(&sk, &g).unwrap();
                    let _ = writeln!(
                        stream,
                        "{}",
                        serde_json::json!({"approved": true, "grant": grant_tok})
                    );
                }
                3 => {
                    let g = ApprovalGrant {
                        v: 1,
                        keyid: "sock-key".to_string(),
                        intent_sha256: digest,
                        nonce,
                        iat: now,
                        exp: now + 60,
                        max_uses: 1,
                    };
                    let grant_tok = sign_approval_grant(&sk, &g).unwrap();
                    let _ = writeln!(
                        stream,
                        "{}",
                        serde_json::json!({"approved": true, "grant": grant_tok})
                    );
                }
                _ => {
                    thread::sleep(Duration::from_millis(400));
                }
            }
        }
    });

    let reset_argv = ["git", "reset", "--hard", "HEAD"].map(String::from);
    let _lock = ENV_LOCK.lock().unwrap();
    let _g = EnvGuard::set(&BTreeMap::from([
        ("AGENT_MODE".into(), "1".into()),
        (
            "ARGSTOP_APPROVAL_SOCK".into(),
            sock_path.display().to_string(),
        ),
        (
            "ARGSTOP_APPROVAL_VERIFY_KEY".into(),
            kp.public_key_hex.clone(),
        ),
        ("ARGSTOP_APPROVAL_TIMEOUT_MS".into(), "150".into()),
    ]));

    let trans = RunOptions {
        transparent: true,
        ..Default::default()
    };
    assert_eq!(
        run_result_with_options(&git, &reset_argv, dir, &trans)
            .unwrap()
            .code,
        126
    );
    assert_eq!(
        run_result_with_options(&git, &reset_argv, dir, &trans)
            .unwrap()
            .code,
        126
    );
    assert_eq!(
        run_result_with_options(&git, &reset_argv, dir, &trans)
            .unwrap()
            .code,
        126
    );
    assert_eq!(
        run_result_with_options(&git, &reset_argv, dir, &trans)
            .unwrap()
            .code,
        0
    );
    assert_eq!(
        run_result_with_options(&git, &reset_argv, dir, &trans)
            .unwrap()
            .code,
        126
    );

    handle.join().unwrap();
}

#[test]
fn shim_argv0_dispatch_with_built_in_broker_end_to_end() {
    let _lock = ENV_LOCK.lock().unwrap();
    let tmp = temp_dir("shim-broker-e2e");
    let dir = tmp.path();
    let repo = dir.join("repo");
    init_git_repo_with_commit(&repo);

    let shims_dir = dir.join("shims");
    let keys_dir = dir.join("keys");
    let sock_path = dir.join("broker.sock");

    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();

    let keygen = Command::new(&host_bin)
        .args(["attest", "keygen", "--key-id", "e2e", "--out-dir"])
        .arg(&keys_dir)
        .output()
        .unwrap();
    assert!(keygen.status.success(), "{:?}", keygen);
    let priv_file = keys_dir.join("e2e.ed25519.key");
    let pub_file = keys_dir.join("e2e.ed25519.pub");

    let install = Command::new(&shim_bin)
        .args(["shim", "install", "--dir"])
        .arg(&shims_dir)
        .args(["--tools", "git,curl"])
        .output()
        .unwrap();
    assert!(install.status.success(), "{:?}", install);
    assert!(shims_dir.join("git").is_file());
    assert!(
        !shims_dir
            .join("git")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );

    let status_out = Command::new(&host_bin)
        .args(["shim", "status", "--dir"])
        .arg(&shims_dir)
        .arg("--target")
        .arg(&shim_bin)
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["shims"][0]["active"], true);

    let system_path = std::env::var("PATH").unwrap_or_default();
    let shimmed_path = format!("{}:{system_path}", shims_dir.display());

    // Safe read `git status` through argv[0] shim works with zero broker involvement.
    let read_out = Command::new(shims_dir.join("git"))
        .current_dir(&repo)
        .env("PATH", &shimmed_path)
        .env_remove("ARGSTOP_APPROVAL_SOCK")
        .env_remove("AGENT_MODE")
        .arg("status")
        .output()
        .unwrap();
    assert!(
        read_out.status.success(),
        "shimmed git status failed: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );

    // Unsafe `git reset --hard HEAD` through argv[0] fails closed neutrally (126) without broker.
    let deny_out = Command::new(shims_dir.join("git"))
        .current_dir(&repo)
        .env("PATH", &shimmed_path)
        .env_remove("AGENT_MODE")
        .env_remove("ARGSTOP_APPROVAL_SOCK")
        .env_remove("ARGSTOP_APPROVAL_CMD")
        .args(["reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(deny_out.status.code(), Some(126));
    assert!(!String::from_utf8_lossy(&deny_out.stderr).contains("argstop"));

    // Start built-in broker with --mode allow-all --max-requests 1 and Ed25519 signing key.
    let mut broker = Command::new(&host_bin)
        .args([
            "broker",
            "--mode",
            "allow-all",
            "--max-requests",
            "1",
            "--key-id",
            "e2e",
            "--socket",
        ])
        .arg(&sock_path)
        .arg("--key-file")
        .arg(&priv_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(sock_path.exists(), "broker did not bind socket in time");

    let ok_out = Command::new(shims_dir.join("git"))
        .current_dir(&repo)
        .env("PATH", &shimmed_path)
        .env_remove("AGENT_MODE")
        .env("ARGSTOP_APPROVAL_SOCK", &sock_path)
        .env("ARGSTOP_APPROVAL_VERIFY_KEY_FILE", &pub_file)
        .args(["reset", "--hard", "HEAD"])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "broker-approved git reset failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let broker_res = broker.wait().unwrap();
    assert!(broker_res.success());

    let uninstall = Command::new(&shim_bin)
        .args(["shim", "uninstall", "--dir"])
        .arg(&shims_dir)
        .output()
        .unwrap();
    assert!(uninstall.status.success());
    assert!(!shims_dir.join("git").exists());
}

#[test]
fn post_approval_toctou_blocks_state_drift_and_binary_pin_drift() {
    let _lock = ENV_LOCK.lock().unwrap();
    let tmp = temp_dir("toctou");
    let dir = tmp.path();
    let kp = generate_ed25519_keypair("toctou-k").unwrap();
    let sk = decode_hex_32(&kp.private_key_hex, "sk").unwrap();

    // 1. State drift: broker advances HEAD before returning a valid signed grant.
    let repo = dir.join("repo");
    init_git_repo_with_commit(&repo);
    std::fs::write(repo.join("keep.txt"), "do not wipe\n").unwrap();
    std::fs::write(repo.join("README"), "tracked edit\n").unwrap();
    let git = argstop::contract_io::load_contract_path(Path::new("recipes/git.yaml")).unwrap();

    let state_sock = dir.join("state.sock");
    let state_listener = UnixListener::bind(&state_sock).unwrap();
    let repo_for_thread = repo.clone();
    let state_thread = thread::spawn(move || {
        let (mut stream, _) = state_listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let req: Value = serde_json::from_str(line.trim()).unwrap();
        let digest = req["intent_sha256"].as_str().unwrap().to_string();
        let nonce = req["nonce"].as_str().unwrap().to_string();

        // Advance HEAD during approval wait while leaving keep.txt untracked.
        std::fs::write(repo_for_thread.join("drift.txt"), "drift\n").unwrap();
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&repo_for_thread)
                .args(["add", "drift.txt"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&repo_for_thread)
                .args(["commit", "-q", "-m", "drift"])
                .status()
                .unwrap()
                .success()
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let tok = sign_approval_grant(
            &sk,
            &ApprovalGrant {
                v: 1,
                keyid: "toctou-k".to_string(),
                intent_sha256: digest,
                nonce,
                iat: now,
                exp: now + 60,
                max_uses: 1,
            },
        )
        .unwrap();
        let _ = writeln!(stream, "{}", json!({"approved": true, "grant": tok}));
    });

    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_SOCK".into(),
                state_sock.display().to_string(),
            ),
            (
                "ARGSTOP_APPROVAL_VERIFY_KEY".into(),
                kp.public_key_hex.clone(),
            ),
        ]));
        let res = run_result_with_options(
            &git,
            &["git", "reset", "--hard", "HEAD"].map(String::from),
            &repo,
            &RunOptions::default(),
        )
        .unwrap();
        assert_eq!(res.code, POLICY_DENIED);
        assert!(res.stderr.contains("post_approval_state_drift"));
    }
    state_thread.join().unwrap();
    assert!(repo.join("keep.txt").exists());
    assert_eq!(
        std::fs::read_to_string(repo.join("README")).unwrap(),
        "tracked edit\n"
    );

    // 2. Binary pin drift: broker mutates pinned binary before returning a valid signed grant.
    let tool_path = dir.join("pinned-tool");
    let ran_marker = dir.join("ran.txt");
    std::fs::write(
        &tool_path,
        format!("#!/bin/sh\necho RAN > {}\n", ran_marker.display()),
    )
    .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&tool_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let initial_sha = sha256_file(&tool_path).unwrap();

    let pinned_contract: Contract = serde_json::from_value(json!({
        "schema_version": "https://argstop.dev/contract/v1",
        "tool": "pinned-tool",
        "binary_sha256": { current_platform(): initial_sha },
        "wrapper": { "real_binary": tool_path.display().to_string() },
        "commands": {
            "default": {
                "effect": "write",
                "reversible": "no",
                "requires_confirmation": true,
                "net": []
            }
        }
    }))
    .unwrap();

    let pin_sock = dir.join("pin.sock");
    let pin_listener = UnixListener::bind(&pin_sock).unwrap();
    let tool_for_thread = tool_path.clone();
    let pin_thread = thread::spawn(move || {
        let (mut stream, _) = pin_listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let req: Value = serde_json::from_str(line.trim()).unwrap();
        let digest = req["intent_sha256"].as_str().unwrap().to_string();
        let nonce = req["nonce"].as_str().unwrap().to_string();

        let mut content = std::fs::read_to_string(&tool_for_thread).unwrap();
        content.push_str("# mutated\n");
        std::fs::write(&tool_for_thread, content).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let tok = sign_approval_grant(
            &sk,
            &ApprovalGrant {
                v: 1,
                keyid: "toctou-k".to_string(),
                intent_sha256: digest,
                nonce,
                iat: now,
                exp: now + 60,
                max_uses: 1,
            },
        )
        .unwrap();
        let _ = writeln!(stream, "{}", json!({"approved": true, "grant": tok}));
    });

    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_SOCK".into(),
                pin_sock.display().to_string(),
            ),
            ("ARGSTOP_APPROVAL_VERIFY_KEY".into(), kp.public_key_hex),
        ]));
        let res = run_result_with_options(
            &pinned_contract,
            &["pinned-tool".to_string()],
            dir,
            &RunOptions::default(),
        )
        .unwrap();
        assert_eq!(res.code, POLICY_DENIED);
        assert!(res.stderr.contains("post_approval_pin_drift"));
    }
    pin_thread.join().unwrap();
    assert!(!ran_marker.exists());
}

#[test]
fn copied_shim_skips_itself_without_recursion_and_reports_status() {
    let tmp = temp_dir("copied-shim");
    let dir = tmp.path();
    let repo = dir.join("repo");
    init_git_repo_with_commit(&repo);
    let shims_dir = dir.join("shims");
    std::fs::create_dir_all(&shims_dir).unwrap();

    let host_bin = argstop_bin();
    let shim_bin = argstop_shim_bin();
    let copied_git = shims_dir.join("git");
    std::fs::copy(&shim_bin, &copied_git).unwrap();
    #[cfg(unix)]
    {
        std::fs::set_permissions(&copied_git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let src_meta = std::fs::metadata(&shim_bin).unwrap();
        let dst_meta = std::fs::metadata(&copied_git).unwrap();
        assert!(
            src_meta.dev() != dst_meta.dev() || src_meta.ino() != dst_meta.ino(),
            "copied shim should have a distinct inode"
        );
    }

    let system_path = std::env::var("PATH").unwrap_or_default();
    let shimmed_path = format!("{}:{system_path}", shims_dir.display());
    let out = Command::new(&copied_git)
        .current_dir(&repo)
        .env("PATH", &shimmed_path)
        .env_remove("AGENT_MODE")
        .arg("status")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "copied shim git status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let status_out = Command::new(&host_bin)
        .args(["shim", "status", "--dir"])
        .arg(&shims_dir)
        .arg("--target")
        .arg(&shim_bin)
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["shims"][0]["active"], true);

    let uninstall = Command::new(&host_bin)
        .args(["shim", "uninstall", "--dir"])
        .arg(&shims_dir)
        .arg("--target")
        .arg(&shim_bin)
        .output()
        .unwrap();
    assert!(uninstall.status.success());
    assert!(!copied_git.exists());
}
