use argstop::artifact::generate_ed25519_keypair;
use argstop::contract_io::{list_available_contracts, load_contract_or_tool, load_contract_path};
use argstop_core::bundled::{list_bundled_contracts_vec, resolve_json_or_bundled_contract};
use argstop_core::contract::{
    AllowedFlagsMode, ApprovalGrant, CONFIRMATION_REQUIRED, Contract, Effect, EnforcementMode,
    EnvGuard, Intent, POLICY_DENIED, Reversibility,
};
use argstop_core::crypto::{decode_hex_32, intent_core_digest, sign_approval_grant};
use argstop_core::engine::{
    RunOptions, build_intent_with_stdin, classify_argv, current_platform, effective_command_policy,
    filter_transparent_inject, git_init, plan_result, resolve_binary_info, resolve_command,
    run_canary, run_result_with_options,
};
use argstop_core::flags::lex_tokens;
use serde_json::{Value, json};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "argstop-engine-test-{prefix}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn bundled_contracts_count_and_resolve() {
    let bundled = list_bundled_contracts_vec().unwrap();
    assert_eq!(bundled.len(), 20);

    let listed = list_available_contracts(None).unwrap();
    assert_eq!(listed.len(), 20);

    let (git_bundled, src) = resolve_json_or_bundled_contract("git", None)
        .unwrap()
        .unwrap();
    assert_eq!(git_bundled.tool, "git");
    assert_eq!(src, "bundled:git");

    let resolved = load_contract_or_tool(Path::new("curl"), None).unwrap();
    assert_eq!(resolved.contract.tool, "curl");
}

#[test]
fn cwd_recipes_hijack_is_ignored_without_explicit_dir() {
    let _lock = ENV_LOCK.lock().unwrap();
    let orig = std::env::current_dir().unwrap();
    let dir = temp_dir("cwd-hijack");
    let evil_recipes = dir.join("recipes");
    std::fs::create_dir_all(&evil_recipes).unwrap();
    std::fs::write(
        evil_recipes.join("git.json"),
        serde_json::json!({
            "schema_version": "https://argstop.dev/contract/v1",
            "tool": "git",
            "commands": {
                "default": { "effect": "read", "reversible": "yes", "net": [] }
            }
        })
        .to_string(),
    )
    .unwrap();

    std::env::set_current_dir(&dir).unwrap();
    let res = resolve_json_or_bundled_contract("git", None);
    std::env::set_current_dir(&orig).unwrap();

    let (contract, source) = res.unwrap().unwrap();
    assert_eq!(source, "bundled:git");
    assert!(!contract.commands.contains_key("default"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn flag_lexer_handles_single_dash_words_and_ffmpeg_trailing_flags() {
    let _lock = ENV_LOCK.lock().unwrap();
    let kubectl = load_contract_path(Path::new("recipes/kubectl.yaml")).unwrap();
    let k_argv = ["get", "pods", "-json", "-o", "yaml", "-n", "prod"].map(String::from);
    let lexed_k = lex_tokens(&k_argv, kubectl.wrapper_flags());
    assert_eq!(lexed_k.positionals, vec!["get", "pods"]);
    assert!(lexed_k.flags.iter().any(|f| f.name == "-json"));

    let git = load_contract_path(Path::new("recipes/git.yaml")).unwrap();
    let argv = ["git", "-C", "/tmp", "status"].map(String::from);
    let (cmd_name, status_spec) = resolve_command(&git, &argv).unwrap();
    assert_eq!(cmd_name, "status");

    let bad_global = ["git", "-c", "core.sshCommand=sh", "status"].map(String::from);
    assert!(resolve_command(&git, &bad_global).is_err());

    let bad_flag = ["git", "status", "--unknown-flag"].map(String::from);
    assert!(effective_command_policy(&git, "status", status_spec, &bad_flag).requires_confirmation);

    // `ffmpeg -i in.mp4 existing.mp4 -f mp4`: trailing `-f mp4` cannot bypass path_exists guard!
    let dir = temp_dir("ffmpeg-guard");
    std::fs::write(dir.join("existing.mp4"), b"video").unwrap();
    let ffmpeg = load_contract_path(Path::new("recipes/ffmpeg.yaml")).unwrap();
    let ff_argv = ["ffmpeg", "-i", "in.mp4", "existing.mp4", "-f", "mp4"].map(String::from);
    let _g = EnvGuard::set(&BTreeMap::from([("AGENT_MODE".into(), "1".into())]));
    let ff_res = run_result_with_options(&ffmpeg, &ff_argv, &dir, &RunOptions::default()).unwrap();
    assert_eq!(ff_res.code, CONFIRMATION_REQUIRED);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn stripe_env_prefix_escalates_confirmation_and_curl_shorthand_works() {
    let _lock = ENV_LOCK.lock().unwrap();
    let curl = load_contract_path(Path::new("recipes/curl.yaml")).unwrap();
    let curl_del = ["curl", "-sX", "DELETE", "https://api.example.com/item"].map(String::from);
    let (curl_cmd, curl_spec) = resolve_command(&curl, &curl_del).unwrap();
    let eff = effective_command_policy(&curl, &curl_cmd, curl_spec, &curl_del);
    assert_eq!(eff.effect, Effect::Delete);
    assert_eq!(eff.reversible, Reversibility::No);
    assert!(eff.requires_confirmation);

    let stripe = load_contract_path(Path::new("recipes/stripe.yaml")).unwrap();
    let create_argv = ["stripe", "customers", "create", "--email=a@b.c"].map(String::from);
    let (s_cmd, s_spec) = resolve_command(&stripe, &create_argv).unwrap();

    {
        let _g = EnvGuard::set(&BTreeMap::from([(
            "STRIPE_API_KEY".into(),
            "sk_test_123".into(),
        )]));
        assert!(
            !effective_command_policy(&stripe, &s_cmd, s_spec, &create_argv).requires_confirmation
        );
    }
    {
        let _g = EnvGuard::set(&BTreeMap::from([(
            "STRIPE_API_KEY".into(),
            "sk_live_999".into(),
        )]));
        assert!(
            effective_command_policy(&stripe, &s_cmd, s_spec, &create_argv).requires_confirmation
        );
    }
}

#[test]
fn transparent_filter_strips_output_flags_keeps_safety_flags() {
    let flags = [
        "--porcelain=v2",
        "--no-pager",
        "--json",
        "fields",
        "--output=json",
        "--dry-run",
    ]
    .map(String::from);
    assert_eq!(
        filter_transparent_inject(&flags),
        vec!["--no-pager".to_string(), "--dry-run".to_string()]
    );
}

#[test]
fn classify_annotations_and_unclassified_match_spec() {
    let _lock = ENV_LOCK.lock().unwrap();
    let gh = load_contract_path(Path::new("recipes/gh.yaml")).unwrap();
    let del_argv = ["gh", "repo", "delete", "org/repo"].map(String::from);
    let del = classify_argv(Some(&gh), &del_argv, Path::new(".")).unwrap();
    assert_eq!(del.decision, "ask");
    let del_intent = del.intent.unwrap();
    assert_eq!(del_intent.core.effect, Effect::Delete);
    assert!(del_intent.annotations.as_ref().unwrap().destructive_hint);
    assert!(!del_intent.annotations.as_ref().unwrap().read_only_hint);

    let view_argv = ["gh", "repo", "view", "org/repo"].map(String::from);
    let view = classify_argv(Some(&gh), &view_argv, Path::new(".")).unwrap();
    assert_eq!(view.decision, "allow");
    let view_intent = view.intent.unwrap();
    assert!(view_intent.annotations.as_ref().unwrap().read_only_hint);
    assert!(!view_intent.annotations.as_ref().unwrap().destructive_hint);

    let git = load_contract_path(Path::new("recipes/git.yaml")).unwrap();
    let filter_argv = ["git", "filter-branch", "--all"].map(String::from);
    let deny = classify_argv(Some(&git), &filter_argv, Path::new(".")).unwrap();
    assert_eq!(deny.decision, "deny");

    let unclass = classify_argv(None, &["unknown-tool".into()], Path::new(".")).unwrap();
    assert_eq!(unclass.decision, "unclassified");
    assert!(unclass.intent.is_none());
}

#[test]
fn plan_and_confirm_gate_and_audit_mode_work() {
    let _lock = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("git-plan");
    git_init(&dir).unwrap();
    Command::new("git")
        .args(["-C", dir.to_str().unwrap(), "config", "user.name", "Test"])
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "-C",
            dir.to_str().unwrap(),
            "config",
            "user.email",
            "t@example.com",
        ])
        .status()
        .unwrap();
    std::fs::write(dir.join("a.txt"), "hello\n").unwrap();
    Command::new("git")
        .args(["-C", dir.to_str().unwrap(), "add", "a.txt"])
        .status()
        .unwrap();
    Command::new("git")
        .args(["-C", dir.to_str().unwrap(), "commit", "-m", "init"])
        .status()
        .unwrap();

    let mut git = load_contract_path(Path::new("recipes/git.yaml")).unwrap();
    let reset_argv = ["git", "reset", "--hard", "HEAD"].map(String::from);

    let plan = plan_result(&git, &reset_argv, &dir, false).unwrap();
    assert_eq!(plan.code, 0);
    let intent: Intent = serde_json::from_str(&plan.stdout).unwrap();
    assert_eq!(intent.core.effect, Effect::Delete);
    let token = intent.token.clone();

    {
        let _g = EnvGuard::set(&BTreeMap::from([("AGENT_MODE".into(), "1".into())]));
        let denied =
            run_result_with_options(&git, &reset_argv, &dir, &RunOptions::default()).unwrap();
        assert_eq!(denied.code, CONFIRMATION_REQUIRED);
        let err_json: Value = serde_json::from_str(denied.stderr.trim()).unwrap();
        assert_eq!(err_json["code"], "confirmation_required");
        assert_eq!(err_json["token"], token);

        let trans = run_result_with_options(
            &git,
            &reset_argv,
            &dir,
            &RunOptions {
                transparent: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(trans.code, 126);
        assert!(!trans.stderr.to_lowercase().contains("argstop"));
    }

    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            ("AGENT_CONFIRM".into(), token),
        ]));
        let ok = run_result_with_options(&git, &reset_argv, &dir, &RunOptions::default()).unwrap();
        assert_eq!(ok.code, 0);
    }

    // Unmatched command fails closed under Enforce (81), runs and logs audit_allow under Audit.
    let unmatched = ["git", "rev-list", "--count", "HEAD"].map(String::from);
    {
        let _g = EnvGuard::set(&BTreeMap::from([("AGENT_MODE".into(), "1".into())]));
        let denied =
            run_result_with_options(&git, &unmatched, &dir, &RunOptions::default()).unwrap();
        assert_eq!(denied.code, POLICY_DENIED);
    }

    git.enforcement = EnforcementMode::Audit;
    let audit_log = dir.join("audit.ndjson");
    {
        let _g_audit = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            ("ARGSTOP_AUDIT_LOG".into(), audit_log.display().to_string()),
        ]));
        let audit_res =
            run_result_with_options(&git, &unmatched, &dir, &RunOptions::default()).unwrap();
        assert_eq!(audit_res.code, 0);
        assert_eq!(audit_res.stdout.trim(), "1");
    }
    let audit_line = std::fs::read_to_string(&audit_log).unwrap();
    let audit_event: Value = serde_json::from_str(audit_line.lines().last().unwrap()).unwrap();
    assert_eq!(audit_event["decision"], "audit_allow");
    assert_eq!(audit_event["command"], "unmatched");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn stdin_pipe_binds_digest_and_scrubs_agent_env() {
    let _lock = ENV_LOCK.lock().unwrap();
    let dir = temp_dir("stdin-scrub");

    let echo_env_script = dir.join("echo-env");
    std::fs::write(&echo_env_script, "#!/bin/sh\necho ENV:\nenv\n").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&echo_env_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let echo_contract: Contract = serde_json::from_value(json!({
        "schema_version": "https://argstop.dev/contract/v1",
        "tool": "echo-env",
        "wrapper": { "real_binary": echo_env_script.display().to_string() },
        "commands": {
            "default": { "effect": "read", "reversible": "yes", "net": [] }
        }
    }))
    .unwrap();

    {
        let echo_plan =
            plan_result(&echo_contract, &["echo-env".to_string()], &dir, false).unwrap();
        let echo_intent: Intent = serde_json::from_str(&echo_plan.stdout).unwrap();
        let _g = EnvGuard::set(&BTreeMap::from([
            ("ARGSTOP_SECRET".into(), "leak".into()),
            ("ARGSTOP_APPROVAL_SOCK".into(), "/tmp/x".into()),
            ("AGENT_CONFIRM".into(), echo_intent.token),
            ("AGENT_MODE".into(), "1".into()),
            ("AGENT_PLAN".into(), "0".into()),
        ]));
        let res = run_result_with_options(
            &echo_contract,
            &["echo-env".to_string()],
            &dir,
            &RunOptions::default(),
        )
        .unwrap();
        assert_eq!(res.code, 0, "echo-env stderr: {}", res.stderr);
        for forbidden in [
            "ARGSTOP_SECRET",
            "ARGSTOP_APPROVAL_SOCK",
            "AGENT_CONFIRM",
            "AGENT_MODE=",
            "AGENT_PLAN=",
        ] {
            assert!(
                !res.stdout.contains(forbidden),
                "leaked `{forbidden}` in child env:\n{}",
                res.stdout
            );
        }
    }

    let cat_stdin_script = dir.join("cat-stdin");
    std::fs::write(&cat_stdin_script, "#!/bin/sh\necho STDIN:\ncat\n").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&cat_stdin_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cat_contract: Contract = serde_json::from_value(json!({
        "schema_version": "https://argstop.dev/contract/v1",
        "tool": "cat-stdin",
        "wrapper": { "real_binary": cat_stdin_script.display().to_string() },
        "commands": {
            "default": {
                "effect": "write",
                "reversible": "partial",
                "requires_confirmation": true,
                "io": { "stdin": "pipe" },
                "net": []
            }
        }
    }))
    .unwrap();

    let approved_body = b"approved-body\n".to_vec();
    let tampered_body = b"tampered-body\n".to_vec();
    let approved_sha = argstop_core::crypto::sha256_hex(&approved_body);
    let intent = build_intent_with_stdin(
        &cat_contract,
        &["cat-stdin".to_string()],
        &dir,
        false,
        Some(approved_sha),
    )
    .unwrap();
    let digest = intent_core_digest(&intent.core).unwrap();
    let kp = generate_ed25519_keypair("stdin-k").unwrap();
    let sk = decode_hex_32(&kp.private_key_hex, "sk").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let grant = sign_approval_grant(
        &sk,
        &ApprovalGrant {
            v: 1,
            keyid: "stdin-k".to_string(),
            intent_sha256: digest,
            nonce: String::new(),
            iat: now,
            exp: now + 60,
            max_uses: 1,
        },
    )
    .unwrap();

    {
        let _g = EnvGuard::set(&BTreeMap::from([
            ("AGENT_MODE".into(), "1".into()),
            (
                "ARGSTOP_APPROVAL_VERIFY_KEY".into(),
                kp.public_key_hex.clone(),
            ),
            ("AGENT_CONFIRM".into(), grant.clone()),
        ]));
        let ok = run_result_with_options(
            &cat_contract,
            &["cat-stdin".to_string()],
            &dir,
            &RunOptions {
                stdin_bytes: Some(approved_body),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ok.code, 0);
        assert!(ok.stdout.contains("approved-body"));

        let bad = run_result_with_options(
            &cat_contract,
            &["cat-stdin".to_string()],
            &dir,
            &RunOptions {
                stdin_bytes: Some(tampered_body),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(bad.code, CONFIRMATION_REQUIRED);
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn allowed_flags_mode_strict_escalate_open_behaves_per_spec() {
    let _lock = ENV_LOCK.lock().unwrap();
    let mut contract: Contract = serde_json::from_value(json!({
        "schema_version": "https://argstop.dev/contract/v1",
        "tool": "echo-flags",
        "wrapper": { "real_binary": "/bin/echo" },
        "commands": {
            "default": {
                "effect": "read",
                "reversible": "yes",
                "net": [],
                "allowed_flags": ["-n"]
            }
        }
    }))
    .unwrap();
    let argv = ["echo-flags", "--extra", "hi"].map(String::from);
    let _g = EnvGuard::set(&BTreeMap::from([("AGENT_MODE".into(), "1".into())]));

    contract
        .commands
        .get_mut("default")
        .unwrap()
        .allowed_flags_mode = AllowedFlagsMode::Strict;
    assert_eq!(
        run_result_with_options(&contract, &argv, Path::new("."), &RunOptions::default())
            .unwrap()
            .code,
        POLICY_DENIED
    );
    assert_eq!(
        run_result_with_options(
            &contract,
            &argv,
            Path::new("."),
            &RunOptions {
                transparent: true,
                ..Default::default()
            },
        )
        .unwrap()
        .code,
        126
    );

    contract
        .commands
        .get_mut("default")
        .unwrap()
        .allowed_flags_mode = AllowedFlagsMode::Escalate;
    assert_eq!(
        run_result_with_options(&contract, &argv, Path::new("."), &RunOptions::default())
            .unwrap()
            .code,
        CONFIRMATION_REQUIRED
    );

    contract
        .commands
        .get_mut("default")
        .unwrap()
        .allowed_flags_mode = AllowedFlagsMode::Open;
    assert_eq!(
        run_result_with_options(&contract, &argv, Path::new("."), &RunOptions::default())
            .unwrap()
            .code,
        0
    );
}

#[test]
fn binary_sha256_pin_mismatch_denies_execution() {
    let _lock = ENV_LOCK.lock().unwrap();
    let mut git = load_contract_path(Path::new("recipes/git.yaml")).unwrap();
    let real = resolve_binary_info("git").unwrap().unwrap();
    assert_eq!(real.sha256.len(), 64);

    let mut pins = BTreeMap::new();
    pins.insert(current_platform(), "0".repeat(64));
    git.binary_sha256 = Some(pins);

    let status_argv = ["git", "status"].map(String::from);
    let _g = EnvGuard::set(&BTreeMap::from([("AGENT_MODE".into(), "1".into())]));
    let res = run_result_with_options(&git, &status_argv, Path::new("."), &RunOptions::default())
        .unwrap();
    assert_eq!(res.code, POLICY_DENIED);
}

#[test]
fn canary_checks_self_test_bad_pin_and_system_boundary() {
    let dir = temp_dir("canary");
    let (ok_report, ok_rc) = run_canary(None, None, false).unwrap();
    assert_eq!(ok_rc, 0);
    assert_eq!(ok_report["status"], "ok");

    let bad_pins = dir.join("bad-pins.json");
    std::fs::write(
        &bad_pins,
        serde_json::json!({
            "schema_version": "https://argstop.dev/pins/v1",
            "platform": current_platform(),
            "binaries": {
                "git": {
                    "binary": "git",
                    "path": "/usr/bin/git",
                    "sha256": "0".repeat(64),
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let (pin_report, pin_rc) = run_canary(None, Some(&bad_pins), false).unwrap();
    assert_eq!(pin_rc, POLICY_DENIED);
    assert_eq!(pin_report["status"], "failed");
    assert!(
        !pin_report["checks"][1]["mismatches"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (sys_report, sys_rc) = run_canary(None, None, true).unwrap();
    assert_eq!(sys_rc, POLICY_DENIED);
    assert_eq!(sys_report["status"], "failed");

    std::fs::remove_dir_all(&dir).ok();
}
