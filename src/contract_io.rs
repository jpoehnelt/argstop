use anyhow::{Context, Result, anyhow};
use argstop_core::bundled::{
    is_system_boundary_active, load_bundled_contracts, resolve_json_or_bundled_contract,
    user_contracts_dir,
};
use argstop_core::contract::{Contract, NetTarget, Probe, RulePredicate};
use argstop_core::expand::validate_template;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct ResolvedContract {
    pub contract: Contract,
    pub source: String,
}

pub fn load_contract_path(path: &Path) -> Result<Contract> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read contract {}", path.display()))?;
    parse_and_validate_contract(&contents, &path.display().to_string())
}

pub fn parse_and_validate_contract(contents: &str, label: &str) -> Result<Contract> {
    let contract: Contract = serde_json::from_str(contents)
        .or_else(|_| serde_yaml_ng::from_str(contents))
        .with_context(|| format!("failed to parse contract {label}"))?;
    validate_contract(&contract)?;
    Ok(contract)
}

/// Load a contract from an explicit file path (YAML or JSON) or resolve by bare tool name
/// without checking implicit unverified CWD `./recipes`.
pub fn load_contract_or_tool(spec: &Path, explicit_dir: Option<&Path>) -> Result<ResolvedContract> {
    let spec_str = spec.to_string_lossy();
    let looks_like_path = spec.exists()
        || spec_str.contains('/')
        || spec_str.ends_with(".yaml")
        || spec_str.ends_with(".yml")
        || spec_str.ends_with(".json");
    if looks_like_path {
        let contract = load_contract_path(spec)?;
        return Ok(ResolvedContract {
            contract,
            source: spec.display().to_string(),
        });
    }
    resolve_contract(&spec_str, explicit_dir)?.ok_or_else(|| {
        anyhow!("no contract found for `{spec_str}` (checked filesystem and bundled contracts)")
    })
}

pub fn resolve_contract(
    tool: &str,
    explicit_dir: Option<&Path>,
) -> Result<Option<ResolvedContract>> {
    if !is_system_boundary_active() {
        let mut candidate_dirs: Vec<PathBuf> = Vec::new();
        if let Some(dir) = explicit_dir {
            candidate_dirs.push(dir.to_path_buf());
        }
        if let Ok(env_dir) = std::env::var("ARGSTOP_RECIPES")
            && !env_dir.is_empty()
        {
            candidate_dirs.push(PathBuf::from(env_dir));
        }
        if let Some(user_dir) = user_contracts_dir()
            && user_dir.is_dir()
        {
            candidate_dirs.push(user_dir);
        }

        for dir in candidate_dirs {
            for ext in ["yaml", "yml", "json"] {
                let candidate = dir.join(format!("{tool}.{ext}"));
                if candidate.is_file() {
                    let contract = load_contract_path(&candidate)?;
                    return Ok(Some(ResolvedContract {
                        contract,
                        source: candidate.display().to_string(),
                    }));
                }
            }
        }
    }

    Ok(resolve_json_or_bundled_contract(tool, explicit_dir)?
        .map(|(contract, source)| ResolvedContract { contract, source }))
}

pub fn list_available_contracts(explicit_dir: Option<&Path>) -> Result<Vec<ResolvedContract>> {
    let mut by_tool: BTreeMap<String, ResolvedContract> = BTreeMap::new();
    for (name, contract) in load_bundled_contracts()? {
        validate_contract(&contract)?;
        by_tool.insert(
            name.clone(),
            ResolvedContract {
                contract,
                source: format!("bundled:{name}"),
            },
        );
    }

    if !is_system_boundary_active() {
        let mut overlay_dirs: Vec<PathBuf> = Vec::new();
        if let Some(user_dir) = user_contracts_dir()
            && user_dir.is_dir()
        {
            overlay_dirs.push(user_dir);
        }
        if let Ok(env_dir) = std::env::var("ARGSTOP_RECIPES")
            && !env_dir.is_empty()
        {
            overlay_dirs.push(PathBuf::from(env_dir));
        }
        if let Some(dir) = explicit_dir
            && dir.is_dir()
        {
            overlay_dirs.push(dir.to_path_buf());
        }

        for dir in overlay_dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if !matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yaml" | "yml" | "json")
                ) {
                    continue;
                }
                let contract = load_contract_path(&path)?;
                by_tool.insert(
                    contract.tool.clone(),
                    ResolvedContract {
                        contract,
                        source: path.display().to_string(),
                    },
                );
            }
        }
    }

    Ok(by_tool.into_values().collect())
}

pub fn lint_contract_path(path: &Path) -> Result<Value> {
    let contract = load_contract_path(path)?;
    Ok(json!({
        "path": path,
        "schema_version": contract.schema_version,
        "kind": if contract.wrapper.is_some() { "wrapper" } else { "native" },
        "status": "ok",
        "tool": contract.tool,
        "contract_version": contract.contract_version,
        "commands": contract.commands.keys().collect::<Vec<_>>(),
    }))
}

pub fn validate_contract(contract: &Contract) -> Result<()> {
    if contract.tool.trim().is_empty() {
        return Err(anyhow!("contract.tool must not be empty"));
    }
    if contract.contract_version.trim().is_empty() {
        return Err(anyhow!("contract.contract_version must not be empty"));
    }
    if let Some(pins) = &contract.binary_sha256 {
        if pins.is_empty() {
            return Err(anyhow!("contract.binary_sha256 must not be empty when set"));
        }
        for (platform, digest) in pins {
            if platform.trim().is_empty() {
                return Err(anyhow!(
                    "contract.binary_sha256 platform key must not be empty"
                ));
            }
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(anyhow!(
                    "contract.binary_sha256.{platform} must be a 64-character hex sha256 digest"
                ));
            }
        }
    }
    if let Some(wrapper) = &contract.wrapper {
        if let Some(bin) = &wrapper.real_binary
            && bin.trim().is_empty()
        {
            return Err(anyhow!(
                "contract.wrapper.real_binary must not be empty when set"
            ));
        }
        for (index, flag) in wrapper.flags.iter().enumerate() {
            if flag.flag.trim().is_empty() || !flag.flag.starts_with('-') {
                return Err(anyhow!(
                    "contract.wrapper.flags[{index}].flag must start with '-'"
                ));
            }
        }
        for (index, rule) in wrapper.normalize.iter().enumerate() {
            if rule.from.trim().is_empty() || rule.to.trim().is_empty() {
                return Err(anyhow!(
                    "contract.wrapper.normalize[{index}] needs non-empty from and to"
                ));
            }
        }
        for rule in &wrapper.errors {
            Regex::new(&rule.regex).with_context(|| format!("invalid regex {}", rule.regex))?;
        }
    }

    for (name, probe) in &contract.probes {
        if name.trim().is_empty() {
            return Err(anyhow!("probe name must not be empty"));
        }
        validate_probe(probe).with_context(|| format!("contract.probes.{name} is invalid"))?;
    }

    for (index, target) in contract.defaults.net.iter().enumerate() {
        validate_net_target(target, contract)
            .with_context(|| format!("contract.defaults.net[{index}] is invalid"))?;
    }
    for probe_name in &contract.defaults.state_probes {
        if !contract.probes.contains_key(probe_name) {
            return Err(anyhow!(
                "contract.defaults.state_probes references unknown probe `{probe_name}`"
            ));
        }
    }
    for (index, rule) in contract.defaults.rules.iter().enumerate() {
        validate_rule(&rule.when)
            .with_context(|| format!("contract.defaults.rules[{index}] is invalid"))?;
    }

    if contract.commands.is_empty() {
        return Err(anyhow!("contract.commands must not be empty"));
    }

    for (name, command) in &contract.commands {
        if name.trim().is_empty() {
            return Err(anyhow!("contract command name must not be empty"));
        }
        if let Some(net) = &command.net {
            for (index, target) in net.iter().enumerate() {
                validate_net_target(target, contract)
                    .with_context(|| format!("contract.commands.{name}.net[{index}] is invalid"))?;
            }
        }
        for probe_name in &command.state_probes {
            if !contract.probes.contains_key(probe_name) {
                return Err(anyhow!(
                    "contract.commands.{name}.state_probes references unknown probe `{probe_name}`"
                ));
            }
        }
        for (index, rule) in command.rules.iter().enumerate() {
            validate_rule(&rule.when)
                .with_context(|| format!("contract.commands.{name}.rules[{index}] is invalid"))?;
        }
    }

    Ok(())
}

fn validate_probe(probe: &Probe) -> Result<()> {
    match probe {
        Probe::Exec { argv } => {
            if argv.is_empty() {
                return Err(anyhow!("exec probe needs a non-empty argv"));
            }
            for arg in argv {
                validate_template(arg)?;
            }
        }
        Probe::FileHash { path, paths, .. } => {
            if path.is_none() && paths.is_empty() {
                return Err(anyhow!("file_hash probe needs path or paths"));
            }
            for template in path.iter().chain(paths.iter()) {
                validate_template(template)?;
            }
        }
        Probe::FileMeta { path } => validate_template(path)?,
    }
    Ok(())
}

fn validate_net_target(target: &NetTarget, contract: &Contract) -> Result<()> {
    match target {
        NetTarget::Static { endpoint, l7_rules } => {
            if endpoint.trim().is_empty() {
                return Err(anyhow!("static endpoint must not be empty"));
            }
            if let Some(rules) = l7_rules {
                for r in rules {
                    if r.method.trim().is_empty() || r.path.trim().is_empty() {
                        return Err(anyhow!("l7_rules entries need non-empty method and path"));
                    }
                }
            }
        }
        NetTarget::Arg { .. } => {}
        NetTarget::Probe { probe } => {
            if !contract.probes.contains_key(probe) {
                return Err(anyhow!("unknown probe `{probe}`"));
            }
        }
    }
    Ok(())
}

fn validate_rule(pred: &RulePredicate) -> Result<()> {
    match pred {
        RulePredicate::Flag {
            match_flags,
            value_in,
        } => {
            if match_flags.is_empty() || match_flags.iter().any(|f| f.trim().is_empty()) {
                return Err(anyhow!("flag rule requires non-empty match_flags"));
            }
            if value_in.iter().any(|v| v.trim().is_empty()) {
                return Err(anyhow!("flag rule value_in entries must not be empty"));
            }
        }
        RulePredicate::EnvPrefix { name, prefixes } => {
            if name.trim().is_empty() || prefixes.is_empty() {
                return Err(anyhow!(
                    "env_prefix rule requires non-empty name and prefixes"
                ));
            }
        }
        RulePredicate::PathExists { path } => validate_template(path)?,
    }
    Ok(())
}
