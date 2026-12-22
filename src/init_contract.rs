use crate::contract_io::validate_contract;
use anyhow::{Context, Result, anyhow};
use argstop_core::contract::{
    AllowedFlagsMode, CONTRACT_SCHEMA_V1, CommandDefaults, CommandSpec, Contract, Effect,
    EnforcementMode, FlagScope, FlagSpec, PlanSpec, Reversibility, WrapperSpec,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Stdio};

const READ_VERBS: &[&str] = &[
    "get", "list", "ls", "show", "describe", "status", "version", "help", "info", "view", "diff",
    "log", "search", "find", "inspect", "cat", "check", "lint", "validate", "print", "whoami",
    "env", "config", "explain",
];

const DELETE_VERBS: &[&str] = &[
    "delete",
    "del",
    "rm",
    "remove",
    "destroy",
    "purge",
    "drop",
    "reset",
    "prune",
    "kill",
    "uninstall",
    "revoke",
    "wipe",
    "clean",
];

const SAFE_GLOBAL_FLAGS: &[&str] = &[
    "--help",
    "-h",
    "--version",
    "-V",
    "--verbose",
    "-v",
    "--quiet",
    "-q",
    "--no-color",
];

fn classify_verb(name: &str) -> (Effect, Reversibility, bool) {
    let leaf = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    if READ_VERBS.contains(&leaf.as_str()) {
        (Effect::Read, Reversibility::Yes, false)
    } else if DELETE_VERBS.contains(&leaf.as_str()) {
        (Effect::Delete, Reversibility::No, true)
    } else {
        (Effect::Write, Reversibility::Partial, true)
    }
}

fn make_command_spec(effect: Effect, reversible: Reversibility, confirm: bool) -> CommandSpec {
    CommandSpec {
        effect,
        reversible,
        idempotent: if effect == Effect::Read {
            Some(true)
        } else {
            None
        },
        requires_confirmation: confirm,
        io: None,
        plan: PlanSpec::default(),
        net: Some(Vec::new()),
        state_probes: Vec::new(),
        filesystem: Default::default(),
        credentials: Default::default(),
        subprocesses: Vec::new(),
        allowed_flags: None,
        allowed_flags_mode: AllowedFlagsMode::Escalate,
        rules: Vec::new(),
        inject: Vec::new(),
        confirm_inject: Vec::new(),
    }
}

fn is_valid_command_token(tok: &str) -> bool {
    !tok.is_empty()
        && !tok.starts_with('-')
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
        && tok.bytes().any(|b| b.is_ascii_alphabetic())
}

fn parse_help_subcommands(help: &str) -> (Vec<String>, Vec<FlagSpec>) {
    let mut commands = BTreeSet::new();
    let mut in_cmd_section = false;

    for raw_line in help.lines() {
        let trimmed = raw_line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            in_cmd_section = lower.ends_with("commands:")
                || lower == "available commands:"
                || lower == "subcommands:"
                || lower == "management commands:"
                || lower == "core commands:";
            continue;
        }
        if in_cmd_section && let Some(first) = trimmed.split_whitespace().next() {
            let cleaned = first.trim_end_matches(',').trim_end_matches(':');
            if is_valid_command_token(cleaned) {
                commands.insert(cleaned.to_string());
            }
        }
    }

    let mut flags = Vec::new();
    for flag in SAFE_GLOBAL_FLAGS {
        let present = help
            .split(|c: char| {
                c.is_whitespace()
                    || c == ','
                    || c == '['
                    || c == ']'
                    || c == '|'
                    || c == '('
                    || c == ')'
            })
            .any(|tok| tok == *flag);
        if present {
            flags.push(FlagSpec {
                flag: (*flag).to_string(),
                takes_value: false,
                single_dash_word: false,
                scope: FlagScope::Global,
            });
        }
    }

    (commands.into_iter().collect(), flags)
}

pub fn init_contract_from_help(
    tool: &str,
    binary: Option<&str>,
    enforcement: EnforcementMode,
) -> Result<Contract> {
    let bin = binary.unwrap_or(tool);
    let mut help_text = run_help(bin, "--help").unwrap_or_default();
    if help_text.trim().is_empty() {
        help_text = run_help(bin, "-h").unwrap_or_default();
    }
    if help_text.trim().is_empty() {
        return Err(anyhow!(
            "failed to read `--help` or `-h` output from `{bin}`"
        ));
    }

    let (subcmds, flags) = parse_help_subcommands(&help_text);
    let mut commands = BTreeMap::new();
    if subcmds.is_empty() {
        commands.insert(
            "default".to_string(),
            make_command_spec(Effect::Write, Reversibility::Partial, true),
        );
    } else {
        for sub in subcmds {
            let (effect, rev, confirm) = classify_verb(&sub);
            commands.insert(sub, make_command_spec(effect, rev, confirm));
        }
    }

    let wrapper = if flags.is_empty() && binary.is_none() {
        None
    } else {
        Some(WrapperSpec {
            real_binary: binary.map(ToOwned::to_owned),
            flags,
            normalize: Vec::new(),
            env: BTreeMap::new(),
            errors: Vec::new(),
        })
    };

    let contract = Contract {
        schema_version: CONTRACT_SCHEMA_V1.to_string(),
        tool: tool.to_string(),
        contract_version: "0.1.0".to_string(),
        tool_version: None,
        binary_sha256: None,
        enforcement,
        defaults: CommandDefaults::default(),
        probes: BTreeMap::new(),
        commands,
        wrapper,
    };
    validate_contract(&contract)?;
    Ok(contract)
}

fn run_help(bin: &str, flag: &str) -> Result<String> {
    let out = Command::new(bin)
        .arg(flag)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("failed to run `{bin} {flag}`"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stdout.trim().is_empty() {
        Ok(stdout.to_string())
    } else {
        Ok(stderr.to_string())
    }
}

fn parse_carapace_flags(map: Option<&serde_json::Map<String, Value>>, out: &mut Vec<FlagSpec>) {
    let Some(entries) = map else {
        return;
    };
    let mut seen: BTreeSet<String> = out.iter().map(|f| f.flag.clone()).collect();
    for key in entries.keys() {
        let takes_value = key.ends_with('=');
        let stripped = key.trim_end_matches('=').trim_end_matches('*');
        for part in stripped.split(',').map(str::trim) {
            if part.starts_with('-') && !part.is_empty() && seen.insert(part.to_string()) {
                out.push(FlagSpec {
                    flag: part.to_string(),
                    takes_value,
                    single_dash_word: false,
                    scope: FlagScope::Global,
                });
            }
        }
    }
}

fn collect_carapace_commands(
    arr: Option<&Vec<Value>>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, CommandSpec>,
) {
    let Some(items) = arr else {
        return;
    };
    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !is_valid_command_token(name) {
            continue;
        }
        let full = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}.{name}")
        };
        let (effect, rev, confirm) = classify_verb(&full);
        out.insert(full.clone(), make_command_spec(effect, rev, confirm));
        if depth < 2 {
            collect_carapace_commands(
                item.get("commands").and_then(Value::as_array),
                &full,
                depth + 1,
                out,
            );
        }
    }
}

pub fn init_contract_from_carapace(
    path: &Path,
    tool_override: Option<&str>,
    enforcement: EnforcementMode,
) -> Result<Contract> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read carapace spec {}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .or_else(|_| serde_yaml_ng::from_str(&raw))
        .with_context(|| format!("failed to parse carapace spec {}", path.display()))?;

    let tool = tool_override
        .or_else(|| val.get("name").and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("carapace spec is missing `name`"))?
        .to_string();

    let mut flags = Vec::new();
    parse_carapace_flags(
        val.get("persistentflags").and_then(Value::as_object),
        &mut flags,
    );
    parse_carapace_flags(val.get("flags").and_then(Value::as_object), &mut flags);

    let mut commands = BTreeMap::new();
    collect_carapace_commands(
        val.get("commands").and_then(Value::as_array),
        "",
        1,
        &mut commands,
    );
    if commands.is_empty() {
        commands.insert(
            "default".to_string(),
            make_command_spec(Effect::Write, Reversibility::Partial, true),
        );
    }

    let contract = Contract {
        schema_version: CONTRACT_SCHEMA_V1.to_string(),
        tool,
        contract_version: "0.1.0".to_string(),
        tool_version: None,
        binary_sha256: None,
        enforcement,
        defaults: CommandDefaults::default(),
        probes: BTreeMap::new(),
        commands,
        wrapper: if flags.is_empty() {
            None
        } else {
            Some(WrapperSpec {
                real_binary: None,
                flags,
                normalize: Vec::new(),
                env: BTreeMap::new(),
                errors: Vec::new(),
            })
        },
    };
    validate_contract(&contract)?;
    Ok(contract)
}

fn classify_clispec_entry(name: &str, obj: &Value) -> (Effect, Reversibility, bool) {
    if obj
        .get("destructive")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return (Effect::Delete, Reversibility::No, true);
    }
    if obj
        .get("read_only")
        .or_else(|| obj.get("readOnly"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return (Effect::Read, Reversibility::Yes, false);
    }
    classify_verb(name)
}

pub fn init_contract_from_clispec(
    path: &Path,
    tool_override: Option<&str>,
    enforcement: EnforcementMode,
) -> Result<Contract> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read clispec {}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse clispec JSON {}", path.display()))?;

    let tool = tool_override
        .or_else(|| val.get("name").and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("clispec is missing `name`"))?
        .to_string();

    let mut flags = Vec::new();
    let mut seen_flags = BTreeSet::new();
    if let Some(items) = val
        .get("flags")
        .or_else(|| val.get("options"))
        .and_then(Value::as_array)
    {
        for item in items {
            let name = item
                .get("long")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let flag_tok = if name.starts_with('-') {
                name.to_string()
            } else if !name.is_empty() {
                format!("--{name}")
            } else {
                continue;
            };
            let takes_value = item
                .get("takes_value")
                .or_else(|| item.get("arg"))
                .is_some_and(|v| !matches!(v, Value::Bool(false) | Value::Null));
            if seen_flags.insert(flag_tok.clone()) {
                flags.push(FlagSpec {
                    flag: flag_tok,
                    takes_value,
                    single_dash_word: false,
                    scope: FlagScope::Global,
                });
            }
        }
    }

    let mut commands = BTreeMap::new();
    match val.get("commands") {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    let key = name.trim().replace(' ', ".");
                    let (effect, rev, confirm) = classify_clispec_entry(&key, item);
                    commands.insert(key, make_command_spec(effect, rev, confirm));
                }
            }
        }
        Some(Value::Object(map)) => {
            for (name, item) in map {
                let key = name.trim().replace(' ', ".");
                let (effect, rev, confirm) = classify_clispec_entry(&key, item);
                commands.insert(key, make_command_spec(effect, rev, confirm));
            }
        }
        _ => {}
    }
    if commands.is_empty() {
        commands.insert(
            "default".to_string(),
            make_command_spec(Effect::Write, Reversibility::Partial, true),
        );
    }

    let contract = Contract {
        schema_version: CONTRACT_SCHEMA_V1.to_string(),
        tool,
        contract_version: val
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("0.1.0")
            .to_string(),
        tool_version: val
            .get("version")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        binary_sha256: None,
        enforcement,
        defaults: CommandDefaults::default(),
        probes: BTreeMap::new(),
        commands,
        wrapper: if flags.is_empty() {
            None
        } else {
            Some(WrapperSpec {
                real_binary: None,
                flags,
                normalize: Vec::new(),
                env: BTreeMap::new(),
                errors: Vec::new(),
            })
        },
    };
    validate_contract(&contract)?;
    Ok(contract)
}

pub fn summarize_audit_log(path: &Path) -> Result<Value> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read audit log {}", path.display()))?;
    let mut total = 0usize;
    let mut counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut unmatched: BTreeMap<(String, String), usize> = BTreeMap::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .with_context(|| format!("invalid NDJSON line in {}", path.display()))?;
        total += 1;
        let tool = val
            .get("tool")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let command = val
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let decision = val
            .get("decision")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        *counts
            .entry((tool.clone(), command.clone(), decision))
            .or_insert(0) += 1;
        if !val.get("matched").and_then(Value::as_bool).unwrap_or(true) {
            let argv_str = val
                .get("argv")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            *unmatched.entry((tool, argv_str)).or_insert(0) += 1;
        }
    }

    let entries: Vec<Value> = counts
        .into_iter()
        .map(|((tool, command, decision), count)| {
            json!({
                "tool": tool,
                "command": command,
                "decision": decision,
                "count": count,
            })
        })
        .collect();
    let unmatched_entries: Vec<Value> = unmatched
        .into_iter()
        .map(|((tool, argv), count)| {
            json!({
                "tool": tool,
                "argv": argv,
                "count": count,
            })
        })
        .collect();

    Ok(json!({
        "log": path,
        "total_events": total,
        "counts": entries,
        "unmatched_commands": unmatched_entries,
    }))
}
