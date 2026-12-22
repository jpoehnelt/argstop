use crate::contract_io::list_available_contracts;
use anyhow::Result;
use argstop_core::engine::{current_platform, resolve_binary_info};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};

pub fn run_drift_check(
    recipes_dir: Option<&Path>,
    fail_on_unmodeled: bool,
) -> Result<(Value, i32)> {
    let contracts = list_available_contracts(recipes_dir)?;
    let long_flag_re = Regex::new(r"(?:^|[^A-Za-z0-9-])(--[A-Za-z0-9][A-Za-z0-9-]*)")?;

    let mut pinned = serde_json::Map::new();
    let mut missing = Vec::new();
    let mut drift_entries = Vec::new();
    let mut unmodeled_total = 0usize;

    for resolved in &contracts {
        let contract = &resolved.contract;
        match resolve_binary_info(contract.binary_name())? {
            Some(info) => {
                pinned.insert(
                    contract.tool.clone(),
                    json!({
                        "binary": contract.binary_name(),
                        "path": info.path,
                        "sha256": info.sha256,
                    }),
                );

                let allowlisted: Vec<(&String, &Vec<String>)> = contract
                    .commands
                    .iter()
                    .filter_map(|(name, spec)| {
                        spec.allowed_flags.as_ref().map(|flags| (name, flags))
                    })
                    .collect();
                if !allowlisted.is_empty() {
                    let mut cmd_reports = serde_json::Map::new();
                    for (cmd_name, allowed) in allowlisted {
                        let allowed_base: BTreeSet<&str> = allowed
                            .iter()
                            .filter_map(|flag| flag.split('=').next())
                            .collect();
                        let mut probe_args: Vec<&str> = if cmd_name == "default" {
                            Vec::new()
                        } else {
                            cmd_name.split('.').collect()
                        };
                        probe_args.push("--help");
                        let Ok(out) = Command::new(&info.path)
                            .args(&probe_args)
                            .stdin(Stdio::null())
                            .output()
                        else {
                            cmd_reports.insert(cmd_name.clone(), json!({"status": "probe_failed"}));
                            continue;
                        };
                        let text = format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&out.stdout),
                            String::from_utf8_lossy(&out.stderr)
                        );
                        let mut upstream = BTreeSet::new();
                        for cap in long_flag_re.captures_iter(&text) {
                            upstream.insert(cap[1].to_string());
                        }
                        let unmodeled: Vec<String> = upstream
                            .iter()
                            .filter(|flag| !allowed_base.contains(flag.as_str()))
                            .cloned()
                            .collect();
                        unmodeled_total += unmodeled.len();
                        cmd_reports.insert(
                            cmd_name.clone(),
                            json!({
                                "status": "ok",
                                "allowed_count": allowed_base.len(),
                                "upstream_long_flag_count": upstream.len(),
                                "unmodeled_long_flags": unmodeled,
                            }),
                        );
                    }
                    drift_entries.push(json!({
                        "tool": contract.tool,
                        "binary": info.path,
                        "commands": cmd_reports,
                    }));
                }
            }
            None => {
                missing.push(contract.tool.clone());
                if contract
                    .commands
                    .values()
                    .any(|c| c.allowed_flags.is_some())
                {
                    drift_entries.push(json!({
                        "tool": contract.tool,
                        "status": "binary_missing",
                    }));
                }
            }
        }
    }

    let report = json!({
        "schema_version": "https://argstop.dev/drift/v1",
        "platform": current_platform(),
        "pinned_binaries": pinned,
        "missing_binaries": missing,
        "allowlist_drift": drift_entries,
        "total_unmodeled_long_flags": unmodeled_total,
    });
    let code = if fail_on_unmodeled && unmodeled_total > 0 {
        1
    } else {
        0
    };
    Ok((report, code))
}
