use crate::contract::Contract;
use anyhow::{Context, Result, anyhow};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const BUNDLED_CONTRACTS_JSON: &str =
    include_str!(concat!(env!("OUT_DIR"), "/bundled_contracts.json"));

const SYSTEM_CONTRACTS_DIR: &str = "/etc/argstop/contracts";

pub fn load_bundled_contracts() -> Result<BTreeMap<String, Contract>> {
    serde_json::from_str(BUNDLED_CONTRACTS_JSON)
        .context("failed to deserialize build-time bundled contracts JSON")
}

pub fn list_bundled_contracts_vec() -> Result<Vec<Contract>> {
    Ok(load_bundled_contracts()?.into_values().collect())
}

pub fn load_bundled_contract(tool: &str) -> Result<Option<Contract>> {
    let all = load_bundled_contracts()?;
    Ok(all.into_iter().find(|(k, _)| k == tool).map(|(_, v)| v))
}

pub fn load_json_contract(path: &Path) -> Result<Contract> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read JSON contract {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse JSON contract {}", path.display()))
}

#[cfg(unix)]
pub fn is_root_not_group_world_writable(path: &Path) -> Option<std::fs::Metadata> {
    let meta = std::fs::metadata(path).ok()?;
    let mode = meta.mode();
    if meta.uid() == 0 && (mode & 0o022) == 0 {
        Some(meta)
    } else {
        None
    }
}

#[cfg(not(unix))]
pub fn is_root_not_group_world_writable(_path: &Path) -> Option<std::fs::Metadata> {
    None
}

#[cfg(unix)]
pub fn is_trusted_system_file(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(parent_meta) = is_root_not_group_world_writable(parent) else {
        return false;
    };
    if !parent_meta.is_dir() {
        return false;
    }
    is_root_not_group_world_writable(path).is_some_and(|meta| meta.is_file())
}

#[cfg(not(unix))]
pub fn is_trusted_system_file(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
pub fn is_system_boundary_active() -> bool {
    if std::env::var("ARGSTOP_REQUIRE_SYSTEM_BOUNDARY").as_deref() == Ok("1") {
        return true;
    }
    is_root_not_group_world_writable(Path::new("/etc/argstop")).is_some_and(|m| m.is_dir())
        || is_root_not_group_world_writable(Path::new("/run/argstop")).is_some_and(|m| m.is_dir())
}

#[cfg(not(unix))]
pub fn is_system_boundary_active() -> bool {
    std::env::var("ARGSTOP_REQUIRE_SYSTEM_BOUNDARY").as_deref() == Ok("1")
}

pub fn user_contracts_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("argstop").join("contracts"));
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(|home| PathBuf::from(home).join(".config/argstop/contracts"))
}

pub fn xdg_data_contracts_dirs() -> Vec<PathBuf> {
    let raw = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
    raw.split(':')
        .filter(|s| !s.is_empty())
        .map(|dir| PathBuf::from(dir).join("argstop").join("contracts"))
        .collect()
}

/// Resolve a bare tool name into a compiled/JSON `Contract`.
///
/// Discovery precedence (never trusts implicit CWD `./recipes`):
/// - Under an active system boundary (`/etc/argstop`, `/run/argstop`, or
///   `ARGSTOP_REQUIRE_SYSTEM_BOUNDARY=1`):
///   1. Root-owned `/etc/argstop/contracts/<tool>.json`
///   2. Root-owned `$XDG_DATA_DIRS/argstop/contracts/<tool>.json`
///   3. Compiled-in `bundled_contracts.json`
///
///   `explicit_dir`, `ARGSTOP_RECIPES`, and `$XDG_CONFIG_HOME` are ignored.
///
/// Outside an active system boundary:
///   1. `explicit_dir` (`--recipes`)
///   2. `ARGSTOP_RECIPES`
///   3. `$XDG_CONFIG_HOME/argstop/contracts/<tool>.json`
///   4. `$XDG_DATA_DIRS/argstop/contracts/<tool>.json`
///   5. Compiled-in `bundled_contracts.json`
pub fn resolve_json_or_bundled_contract(
    tool: &str,
    explicit_dir: Option<&Path>,
) -> Result<Option<(Contract, String)>> {
    let json_name = format!("{tool}.json");

    if is_system_boundary_active() {
        let sys_candidate = Path::new(SYSTEM_CONTRACTS_DIR).join(&json_name);
        if is_trusted_system_file(&sys_candidate) {
            let contract = load_json_contract(&sys_candidate)?;
            return Ok(Some((contract, sys_candidate.display().to_string())));
        }
        for data_dir in xdg_data_contracts_dirs() {
            let candidate = data_dir.join(&json_name);
            if is_trusted_system_file(&candidate) {
                let contract = load_json_contract(&candidate)?;
                return Ok(Some((contract, candidate.display().to_string())));
            }
        }
        if let Some(contract) = load_bundled_contract(tool)? {
            return Ok(Some((contract, format!("bundled:{tool}"))));
        }
        return Ok(None);
    }

    let mut dirs = Vec::new();
    if let Some(dir) = explicit_dir {
        dirs.push(dir.to_path_buf());
    }
    if let Ok(env_dir) = std::env::var("ARGSTOP_RECIPES")
        && !env_dir.is_empty()
    {
        dirs.push(PathBuf::from(env_dir));
    }
    if let Some(user_dir) = user_contracts_dir()
        && user_dir.is_dir()
    {
        dirs.push(user_dir);
    }
    dirs.extend(xdg_data_contracts_dirs());

    for dir in dirs {
        let candidate = dir.join(&json_name);
        if candidate.is_file() {
            let contract = load_json_contract(&candidate)?;
            return Ok(Some((contract, candidate.display().to_string())));
        }
    }
    if let Some(contract) = load_bundled_contract(tool)? {
        return Ok(Some((contract, format!("bundled:{tool}"))));
    }
    Ok(None)
}

pub fn load_shim_contract(spec: &Path, explicit_dir: Option<&Path>) -> Result<(Contract, String)> {
    let spec_str = spec.to_string_lossy();
    let looks_like_path = spec.exists() || spec_str.contains('/') || spec_str.ends_with(".json");
    if looks_like_path {
        if is_system_boundary_active() && !is_trusted_system_file(spec) {
            return Err(anyhow!(
                "refusing untrusted contract path `{}` while system boundary is active",
                spec.display()
            ));
        }
        let contract = load_json_contract(spec)?;
        return Ok((contract, spec.display().to_string()));
    }
    resolve_json_or_bundled_contract(&spec_str, explicit_dir)?
        .ok_or_else(|| anyhow!("no bundled or JSON contract found for `{spec_str}`"))
}
