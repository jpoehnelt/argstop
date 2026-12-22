use argstop::schema::{SchemaName, validate_path};
use regex::Regex;
use std::path::Path;

#[test]
fn all_contracts_intents_and_attestations_match_bundled_schemas() {
    let mut recipe_paths = Vec::new();
    for entry in std::fs::read_dir("recipes").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("yaml") {
            recipe_paths.push(path);
        }
    }
    recipe_paths.sort();
    assert_eq!(recipe_paths.len(), 20);
    for path in recipe_paths {
        validate_path(SchemaName::Contract, &path)
            .unwrap_or_else(|e| panic!("{} schema error: {e}", path.display()));
    }

    for manifest in ["bw", "gh", "git", "himalaya"] {
        let path = Path::new("examples/manifests").join(format!("{manifest}.manifest.yaml"));
        validate_path(SchemaName::Contract, &path)
            .unwrap_or_else(|e| panic!("{} schema error: {e}", path.display()));
    }

    validate_path(
        SchemaName::Intent,
        Path::new("examples/attestation-events/git-push-intent.json"),
    )
    .unwrap();
    validate_path(
        SchemaName::Dsse,
        Path::new("examples/attestation-events/git-push-intent.dsse.json"),
    )
    .unwrap();
    validate_path(
        SchemaName::Attestation,
        Path::new("examples/attestation-events/git-push-match.json"),
    )
    .unwrap();
    validate_path(
        SchemaName::Webhook,
        Path::new("examples/attestation-events/git-push-webhook.json"),
    )
    .unwrap();

    // Validate native Antigravity plugin manifest and hooks.json structure.
    let ag_plugin: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string("examples/claws/antigravity/plugin.json").unwrap(),
    )
    .unwrap();
    assert_eq!(ag_plugin["name"], "argstop");
    assert_eq!(ag_plugin["logo"], "assets/logo.svg");
    let ag_hooks: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string("examples/claws/antigravity/hooks.json").unwrap(),
    )
    .unwrap();
    assert!(
        ag_hooks["argstop-cli-guard"]["PreToolUse"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
}

#[test]
fn markdown_relative_links_resolve_to_existing_files() {
    let link_re = Regex::new(r"\[[^\]]+\]\(([^)#?\s]+)(?:[?#][^)]*)?\)").unwrap();
    let mut md_files = vec![
        Path::new("README.md").to_path_buf(),
        Path::new("SECURITY.md").to_path_buf(),
        Path::new("examples/claws/terminal-agents/README.md").to_path_buf(),
        Path::new("examples/claws/antigravity/README.md").to_path_buf(),
        Path::new("examples/claws/openclaw/README.md").to_path_buf(),
        Path::new("examples/claws/hermes/README.md").to_path_buf(),
        Path::new("examples/claws/nemoclaw/README.md").to_path_buf(),
        Path::new("examples/frameworks/clap/README.md").to_path_buf(),
        Path::new("examples/frameworks/cobra/README.md").to_path_buf(),
        Path::new("examples/frameworks/typer/README.md").to_path_buf(),
    ];
    for entry in std::fs::read_dir("docs").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("md") {
            md_files.push(path);
        }
    }

    for doc in md_files {
        let content = std::fs::read_to_string(&doc).unwrap();
        let base_dir = doc.parent().unwrap_or_else(|| Path::new("."));
        for cap in link_re.captures_iter(&content) {
            let target = &cap[1];
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
            {
                continue;
            }
            let resolved = base_dir.join(target);
            assert!(
                resolved.exists(),
                "broken link `{target}` in {} (resolved to {})",
                doc.display(),
                resolved.display()
            );
        }
    }
}
