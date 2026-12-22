use argstop::artifact::{
    AttestationVerdict, attest_observation, generate_ed25519_keypair, intent_from_path,
    intent_from_path_verified, monitor_telemetry, sign_dsse_in_toto_ed25519, to_ocsf_event,
    verify_dsse_envelope_ed25519, verify_dsse_envelope_with_keyring, verify_path,
};
use argstop_core::contract::{Effect, KeyringEntry};
use argstop_core::crypto::decode_hex_32;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "argstop-crypto-test-{prefix}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dsse_ed25519_fixture_verifies_and_emits_compliant_ocsf_1007() {
    let report = verify_path(
        Path::new("examples/attestation-events/git-push-intent.dsse.json"),
        Some("examples/attestation-events/example.ed25519.pub"),
        "ARGSTOP_VERIFY_KEY",
    )
    .unwrap();
    assert_eq!(report.status, "ok");
    assert_eq!(report.key_id, "example-ed25519");

    let intent = intent_from_path_verified(
        Path::new("examples/attestation-events/git-push-intent.dsse.json"),
        Some("examples/attestation-events/example.ed25519.pub"),
        "ARGSTOP_VERIFY_KEY",
    )
    .unwrap();
    let observed: Value = serde_json::from_str(
        &std::fs::read_to_string("examples/attestation-events/git-push-observed.json").unwrap(),
    )
    .unwrap();
    let event = attest_observation(&intent, &observed).unwrap();
    assert_eq!(event.verdict, AttestationVerdict::Match);

    let ocsf = to_ocsf_event(&event);
    assert_eq!(ocsf["class_uid"], 1007);
    assert_eq!(ocsf["type_uid"], 100799);
    assert_eq!(ocsf["activity_id"], 99);
    assert_eq!(ocsf["status_id"], 1);
    assert!(ocsf["time"].as_u64().unwrap() > 0);
    assert!(!ocsf["enrichments"].as_array().unwrap().is_empty());
    assert!(ocsf.get("unmapped").is_none());
}

#[test]
fn dsse_binds_binary_subject_checks_keyring_and_rejects_tamper() {
    let kp1 = generate_ed25519_keypair("k1").unwrap();
    let kp2 = generate_ed25519_keypair("k2").unwrap();
    let sk1 = decode_hex_32(&kp1.private_key_hex, "sk1").unwrap();
    let pk1 = decode_hex_32(&kp1.public_key_hex, "pk1").unwrap();
    let pk2 = decode_hex_32(&kp2.public_key_hex, "pk2").unwrap();

    let bin_sha = "a".repeat(64);
    let payload = json!({
        "tool": "git",
        "command": "push",
        "binary": { "path": "/usr/bin/git", "sha256": bin_sha }
    });
    let mut env = sign_dsse_in_toto_ed25519(&payload, "git-push.json", "k1", &sk1, None).unwrap();
    let env_val = serde_json::to_value(&env).unwrap();
    assert!(env_val["signatures"][0].get("alg").is_none());

    let rep = verify_dsse_envelope_ed25519(&env, &pk1).unwrap();
    assert_eq!(rep.status, "ok");
    assert_eq!(rep.subject_name, "git");

    // Keyring lookup with revoked key rejects cleanly.
    let revoked = [KeyringEntry {
        keyid: "k1".to_string(),
        public_key: kp1.public_key_hex.clone(),
        not_before: None,
        not_after: None,
        revoked: true,
    }];
    assert!(verify_dsse_envelope_with_keyring(&env, &revoked).is_err());

    let active = [KeyringEntry {
        keyid: "k1".to_string(),
        public_key: kp1.public_key_hex,
        not_before: None,
        not_after: None,
        revoked: false,
    }];
    assert_eq!(
        verify_dsse_envelope_with_keyring(&env, &active)
            .unwrap()
            .key_id,
        "k1"
    );

    // Wrong key fails.
    assert!(verify_dsse_envelope_ed25519(&env, &pk2).is_err());

    // Tampered payload fails.
    env.payload = "e30=".to_string();
    assert!(verify_dsse_envelope_ed25519(&env, &pk1).is_err());
}

#[test]
fn attest_observation_catches_undeclared_egress_and_write_on_read() {
    let mut intent = intent_from_path(Path::new(
        "examples/attestation-events/git-push-intent.json",
    ))
    .unwrap();
    let bad_net = json!({
        "network": ["evil.example.com:443"],
        "processes": ["git"]
    });
    let net_ev = attest_observation(&intent, &bad_net).unwrap();
    assert_eq!(net_ev.verdict, AttestationVerdict::Violation);
    assert!(net_ev.violations[0].contains("evil.example.com:443"));

    intent.core.effect = Effect::Read;
    let write_on_read = json!({
        "filesystem": {"write": ["/tmp/pwned"]},
        "processes": ["git"]
    });
    let fs_ev = attest_observation(&intent, &write_on_read).unwrap();
    assert_eq!(fs_ev.verdict, AttestationVerdict::Violation);
    assert!(fs_ev.violations[0].contains("/tmp/pwned"));
}

#[test]
fn runtime_attest_monitor_detects_unmediated_execve_egress_and_write_on_read() {
    let dir = temp_dir("monitor");
    let intents_dir = dir.join("intents");
    std::fs::create_dir_all(&intents_dir).unwrap();

    std::fs::copy(
        "examples/attestation-events/git-push-intent.json",
        intents_dir.join("git-push.json"),
    )
    .unwrap();
    let mut read_intent = intent_from_path(Path::new(
        "examples/attestation-events/git-push-intent.json",
    ))
    .unwrap();
    read_intent.core.tool = "gh".to_string();
    read_intent.core.command = "repo.view".to_string();
    read_intent.core.effect = Effect::Read;
    read_intent.core.subprocesses = vec!["gh".to_string()];
    read_intent.token = "read-token".to_string();
    read_intent.core.network = vec!["api.github.com:443".to_string()];
    std::fs::write(
        intents_dir.join("gh-read.json"),
        serde_json::to_string(&read_intent).unwrap(),
    )
    .unwrap();

    let covered: BTreeSet<String> = ["git", "gh", "curl"]
        .into_iter()
        .map(String::from)
        .collect();

    // Clean trace -> 0
    let clean_log = dir.join("clean.ndjson");
    std::fs::write(
        &clean_log,
        "{\"event\":\"execve\",\"intent_id\":\"git-push\",\"binary\":\"/usr/bin/git\"}\n\
         {\"event\":\"connect\",\"intent_id\":\"git-push\",\"host\":\"github.com\",\"port\":443}\n",
    )
    .unwrap();
    let (clean_rep, clean_rc) = monitor_telemetry(
        &intents_dir,
        &clean_log,
        &covered,
        None,
        "ARGSTOP_VERIFY_KEY",
    )
    .unwrap();
    assert_eq!(clean_rc, 0);
    assert_eq!(clean_rep.status, "ok");

    // Unmediated execve -> 1
    let unmed_log = dir.join("unmediated.ndjson");
    std::fs::write(
        &unmed_log,
        "{\"event\":\"execve\",\"binary\":\"/usr/bin/git\"}\n",
    )
    .unwrap();
    let (unmed_rep, unmed_rc) = monitor_telemetry(
        &intents_dir,
        &unmed_log,
        &covered,
        None,
        "ARGSTOP_VERIFY_KEY",
    )
    .unwrap();
    assert_eq!(unmed_rc, 1);
    assert_eq!(unmed_rep.violations[0]["type"], "unmediated_execve");

    // Undeclared connect -> 1
    let egress_log = dir.join("egress.ndjson");
    std::fs::write(
        &egress_log,
        "{\"event\":\"execve\",\"intent_id\":\"git-push\",\"binary\":\"/usr/bin/git\"}\n\
         {\"event\":\"connect\",\"intent_id\":\"git-push\",\"host\":\"evil.example.com\",\"port\":443}\n",
    )
    .unwrap();
    let (egress_rep, egress_rc) = monitor_telemetry(
        &intents_dir,
        &egress_log,
        &covered,
        None,
        "ARGSTOP_VERIFY_KEY",
    )
    .unwrap();
    assert_eq!(egress_rc, 1);
    assert_eq!(egress_rep.violations[0]["type"], "attest_violation");

    // Write on read -> 1
    let write_log = dir.join("write_on_read.ndjson");
    std::fs::write(
        &write_log,
        "{\"event\":\"execve\",\"intent_id\":\"gh-read\",\"binary\":\"/usr/bin/gh\"}\n\
         {\"event\":\"write\",\"intent_id\":\"gh-read\",\"path\":\"/tmp/pwned\"}\n",
    )
    .unwrap();
    let (write_rep, write_rc) = monitor_telemetry(
        &intents_dir,
        &write_log,
        &covered,
        None,
        "ARGSTOP_VERIFY_KEY",
    )
    .unwrap();
    assert_eq!(write_rc, 1);
    assert_eq!(write_rep.violations[0]["type"], "attest_violation");

    std::fs::remove_dir_all(&dir).ok();
}
