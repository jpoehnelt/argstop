use argstop::artifact::{diff_intents, intent_from_path};
use argstop::contract_io::{list_available_contracts, load_contract_path};
use argstop::policy::{
    PolicyTarget, derive_openshell_intent_policy, derive_openshell_merged_policy,
    derive_openshell_policy, derive_policy,
};
use argstop_core::contract::Effect;
use argstop_core::engine::{classify_argv, plan_result};
use serde_json::Value;
use std::path::Path;

#[test]
fn derived_openshell_policies_match_committed_fixtures_for_all_recipes() {
    let tools = [
        "aws",
        "bw",
        "cargo",
        "curl",
        "docker",
        "ffmpeg",
        "gcloud",
        "gh",
        "git",
        "himalaya",
        "kubectl",
        "npm",
        "op",
        "psql",
        "rsync",
        "ssh",
        "stripe",
        "terraform",
        "todoist",
        "wrangler",
    ];
    for tool in tools {
        let contract = load_contract_path(&Path::new("recipes").join(format!("{tool}.yaml")))
            .unwrap_or_else(|e| panic!("failed to load recipe {tool}: {e}"));
        let derived = derive_openshell_policy(&contract).unwrap();
        let expected = std::fs::read_to_string(
            Path::new("examples/openshell-policy").join(format!("{tool}.openshell.yaml")),
        )
        .unwrap();
        assert_eq!(derived, expected, "policy drift for recipes/{tool}.yaml");
    }
}

#[test]
fn derived_openshell_policies_match_committed_fixtures_for_all_manifests() {
    for manifest in ["bw", "gh", "git", "himalaya"] {
        let contract = load_contract_path(
            &Path::new("examples/manifests").join(format!("{manifest}.manifest.yaml")),
        )
        .unwrap_or_else(|e| panic!("failed to load manifest {manifest}: {e}"));
        let derived = derive_openshell_policy(&contract).unwrap();
        let expected = std::fs::read_to_string(
            Path::new("examples/openshell-policy")
                .join(format!("{manifest}-manifest.openshell.yaml")),
        )
        .unwrap();
        assert_eq!(derived, expected, "policy drift for manifest {manifest}");
    }
}

#[test]
fn intent_policy_derivation_works_on_plain_dsse_and_ipv6() {
    let expected =
        std::fs::read_to_string("examples/openshell-policy/git-push-intent.openshell.yaml")
            .unwrap();

    let plain_intent = intent_from_path(Path::new(
        "examples/attestation-events/git-push-intent.json",
    ))
    .unwrap();
    assert_eq!(
        derive_openshell_intent_policy(&plain_intent).unwrap(),
        expected
    );

    let dsse_intent = intent_from_path(Path::new(
        "examples/attestation-events/git-push-intent.dsse.json",
    ))
    .unwrap();
    assert_eq!(
        derive_openshell_intent_policy(&dsse_intent).unwrap(),
        expected
    );

    // IPv6 endpoint [::1]:443 must compile cleanly instead of mis-splitting on `:`.
    let mut ipv6_intent = plain_intent;
    ipv6_intent.core.network = vec!["[::1]:443".to_string()];
    let ipv6_policy = derive_openshell_intent_policy(&ipv6_intent).unwrap();
    assert!(ipv6_policy.contains("host: ::1"));
    assert!(ipv6_policy.contains("port: 443"));
}

#[test]
fn diff_intents_detects_effect_and_network_escalations() {
    let gh = load_contract_path(Path::new("recipes/gh.yaml")).unwrap();
    let read_plan = plan_result(
        &gh,
        &["gh", "repo", "view", "org/repo"].map(String::from),
        Path::new("."),
        false,
    )
    .unwrap();
    let delete_plan = plan_result(
        &gh,
        &["gh", "repo", "delete", "org/repo"].map(String::from),
        Path::new("."),
        false,
    )
    .unwrap();

    let read_intent: argstop_core::contract::Intent =
        serde_json::from_str(&read_plan.stdout).unwrap();
    let delete_intent: argstop_core::contract::Intent =
        serde_json::from_str(&delete_plan.stdout).unwrap();

    let same = diff_intents(&read_intent, &read_intent);
    assert!(!same.risk_escalated);

    let escalated = diff_intents(&read_intent, &delete_intent);
    assert!(escalated.risk_escalated);
    assert!(escalated.effect_changed);
}

#[test]
fn all_bundled_contracts_derive_all_targets_and_satisfy_annotation_invariants() {
    let contracts = list_available_contracts(None).unwrap();
    assert_eq!(contracts.len(), 20);
    let sock = Path::new("/tmp/am.sock");

    for entry in contracts {
        let contract = entry.contract;
        for target in [
            PolicyTarget::Openshell,
            PolicyTarget::Srt,
            PolicyTarget::Codex,
            PolicyTarget::Gemini,
            PolicyTarget::Antigravity,
        ] {
            let rendered = derive_policy(&contract, target, Some(sock))
                .unwrap_or_else(|e| panic!("{} target {target:?} failed: {e}", contract.tool));
            assert!(
                !rendered.trim().is_empty(),
                "{} target {target:?} rendered empty policy",
                contract.tool
            );
            if target == PolicyTarget::Openshell {
                assert!(
                    rendered.contains("- /tmp/am.sock"),
                    "{} openshell missing approval socket in read_write",
                    contract.tool
                );
            }
            if target == PolicyTarget::Srt {
                let srt_json: Value = serde_json::from_str(&rendered)
                    .unwrap_or_else(|e| panic!("{} srt invalid JSON: {e}", contract.tool));
                let sockets = srt_json["network"]["allowUnixSockets"].as_array().unwrap();
                assert!(
                    sockets.iter().any(|v| v == "/tmp/am.sock"),
                    "{} srt missing approval socket",
                    contract.tool
                );
            }
            if target == PolicyTarget::Antigravity && contract.tool == "git" {
                assert!(
                    rendered.contains("# Allow\n") && rendered.contains("command(git status)"),
                    "git antigravity policy missing safe allow rule:\n{rendered}"
                );
                assert!(
                    rendered.contains("# Ask\n") && rendered.contains("command(git push)"),
                    "git antigravity policy missing gated ask rule:\n{rendered}"
                );
            }
        }

        for cmd_key in contract.commands.keys() {
            if cmd_key == "default" {
                continue;
            }
            let mut argv = vec![contract.tool.clone()];
            argv.extend(cmd_key.split('.').map(String::from));
            let classified = classify_argv(Some(&contract), &argv, Path::new("."))
                .unwrap_or_else(|e| panic!("{} `{cmd_key}` classify failed: {e}", contract.tool));
            let intent = classified.intent.unwrap_or_else(|| {
                panic!(
                    "{} `{cmd_key}` returned decision `{}` without intent",
                    contract.tool, classified.decision
                )
            });
            let ann = intent.annotations.as_ref().unwrap();
            if intent.core.effect == Effect::Read {
                assert!(
                    ann.read_only_hint && !ann.destructive_hint,
                    "{} `{cmd_key}` read annotation mismatch: {ann:?}",
                    contract.tool
                );
            }
            if matches!(intent.core.effect, Effect::Delete | Effect::Admin) {
                assert!(
                    ann.destructive_hint,
                    "{} `{cmd_key}` delete/admin missing destructiveHint: {ann:?}",
                    contract.tool
                );
            }
            assert_eq!(
                ann.open_world_hint,
                !intent.core.network.is_empty(),
                "{} `{cmd_key}` openWorldHint mismatch: {ann:?} net={:?}",
                contract.tool,
                intent.core.network
            );
        }
    }
}

#[test]
fn merged_openshell_policy_matches_nemoclaw_blueprint_fixture() {
    let git = load_contract_path(Path::new("recipes/git.yaml")).unwrap();
    let gh = load_contract_path(Path::new("recipes/gh.yaml")).unwrap();
    let kubectl = load_contract_path(Path::new("recipes/kubectl.yaml")).unwrap();
    let sock = Path::new("/run/argstop/approval.sock");

    let derived = derive_openshell_merged_policy(&[git, gh, kubectl], Some(sock)).unwrap();
    let expected =
        std::fs::read_to_string("examples/claws/nemoclaw/blueprint.openshell.yaml").unwrap();

    assert!(derived.contains("- /run/argstop/approval.sock"));
    assert!(derived.contains("gh-api-github-com-443:"));
    assert!(derived.contains("gh-github-com-443:"));
    assert_eq!(derived, expected);
}
