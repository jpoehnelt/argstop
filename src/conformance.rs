use crate::contract_io::load_contract_path;
use anyhow::{Context, Result, anyhow};
use argstop_core::contract::{ConformanceCase, ConformanceOutcome, EnvGuard, Intent, RunResult};
use argstop_core::engine::{git_init, plan_result, run_result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::TempDir;
use walkdir::WalkDir;

pub fn run_conformance(corpus_dir: &Path) -> Result<i32> {
    let mut total = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    for entry in WalkDir::new(corpus_dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file())
        .filter(|entry| {
            matches!(
                entry.path().extension().and_then(OsStr::to_str),
                Some("yaml" | "yml")
            )
        })
    {
        total += 1;
        let case_path = entry.path();
        match run_conformance_case(case_path) {
            Ok(ConformanceOutcome::Passed) => println!("PASS {}", case_path.display()),
            Ok(ConformanceOutcome::Skipped(reason)) => {
                skipped += 1;
                println!("SKIP {}: {reason}", case_path.display());
            }
            Err(err) => {
                failed += 1;
                eprintln!("FAIL {}: {err:#}", case_path.display());
            }
        }
    }
    println!("conformance: {total} cases, {failed} failed, {skipped} skipped");
    Ok(if failed == 0 { 0 } else { 1 })
}

fn run_conformance_case(case_path: &Path) -> Result<ConformanceOutcome> {
    let contents = std::fs::read_to_string(case_path)?;
    let case: ConformanceCase = serde_yaml_ng::from_str(&contents)
        .with_context(|| format!("failed to parse {}", case_path.display()))?;
    if let Some(binary) = &case.skip_if_binary_missing
        && !binary_available(binary)
    {
        return Ok(ConformanceOutcome::Skipped(format!("{binary} not found")));
    }
    let case_dir = case_path.parent().unwrap_or_else(|| Path::new("."));
    let contract_path = case_dir.join(&case.contract);
    let contract = load_contract_path(&contract_path)?;
    let fixture = setup_fixture(case.fixture.as_deref())?;
    let cwd = fixture
        .as_ref()
        .map(|fixture| fixture.temp.path())
        .unwrap_or(case_dir);
    let mut env = fixture
        .as_ref()
        .map(|fixture| fixture.env.clone())
        .unwrap_or_default();
    env.extend(case.env.clone());
    let mut env_guard = EnvGuard::set(&env);
    let result = if case.env.get("AGENT_PLAN").map(String::as_str) == Some("1") {
        plan_result(&contract, &case.command, cwd, true)?
    } else {
        run_result(&contract, &case.command, cwd)?
    };
    env_guard.restore();
    assert_conformance_expectations(&case, &result)?;
    Ok(ConformanceOutcome::Passed)
}

fn binary_available(binary: &str) -> bool {
    Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

struct Fixture {
    temp: TempDir,
    env: BTreeMap<String, String>,
}

fn setup_fixture(name: Option<&str>) -> Result<Option<Fixture>> {
    match name {
        None => Ok(None),
        Some("git_dirty_repo") => {
            let temp = tempfile::tempdir()?;
            git_init(temp.path())?;
            fs::write(temp.path().join("tracked.txt"), "hello\n")?;
            Ok(Some(Fixture {
                temp,
                env: BTreeMap::new(),
            }))
        }
        Some("git_remote_repo") => {
            let temp = tempfile::tempdir()?;
            git_init(temp.path())?;
            Command::new("git")
                .args(["remote", "add", "origin", "https://github.com/a/b.git"])
                .current_dir(temp.path())
                .output()?;
            Ok(Some(Fixture {
                temp,
                env: BTreeMap::new(),
            }))
        }
        Some("fake_git_auth_failure") => fake_failing_binary_fixture(
            "git",
            "fatal: could not read Username for 'https://github.com': terminal prompts disabled",
        ),
        Some("ffmpeg_existing_output") => {
            let temp = tempfile::tempdir()?;
            fs::write(temp.path().join("out.mp4"), "existing\n")?;
            Ok(Some(Fixture {
                temp,
                env: BTreeMap::new(),
            }))
        }
        Some("ffmpeg_tiny_wav") => {
            let temp = tempfile::tempdir()?;
            write_tiny_wav(&temp.path().join("in.wav"))?;
            Ok(Some(Fixture {
                temp,
                env: BTreeMap::new(),
            }))
        }
        Some("fake_gh_auth_failure") => fake_failing_binary_fixture(
            "gh",
            "To get started with GitHub CLI, please run: gh auth login (not logged in)",
        ),
        Some("fake_kubectl_auth_failure") => fake_failing_binary_fixture(
            "kubectl",
            "error: You must be logged in to the server (Unauthorized)",
        ),
        Some("fake_todoist_auth_failure") => {
            fake_failing_binary_fixture("todoist", "Error: unauthorized: invalid API token")
        }
        Some("fake_bw_auth_failure") => fake_failing_binary_fixture("bw", "Vault is locked."),
        Some("fake_himalaya_auth_failure") => fake_failing_binary_fixture(
            "himalaya",
            "Error: cannot authenticate to IMAP server (authentication failed)",
        ),
        Some(other) => Err(anyhow!("unknown fixture {other}")),
    }
}

fn write_tiny_wav(path: &Path) -> Result<()> {
    let mut bytes = Vec::with_capacity(44 + 1600);
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&(36u32 + 1600u32).to_le_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes.extend_from_slice(b"fmt ");
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&8000u32.to_le_bytes());
    bytes.extend_from_slice(&16000u32.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&16u16.to_le_bytes());
    bytes.extend_from_slice(b"data");
    bytes.extend_from_slice(&1600u32.to_le_bytes());
    bytes.resize(44 + 1600, 0);
    fs::write(path, bytes)?;
    Ok(())
}

fn fake_failing_binary_fixture(binary_name: &str, message: &str) -> Result<Option<Fixture>> {
    let temp = tempfile::tempdir()?;
    let script_path = temp.path().join(binary_name);
    fs::write(
        &script_path,
        format!("#!/bin/sh\necho \"{message}\" >&2\nexit 1\n"),
    )?;
    #[cfg(unix)]
    {
        let mut permissions = fs::metadata(&script_path)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions)?;
    }
    let old_path = std::env::var("PATH").unwrap_or_default();
    let new_path = if old_path.is_empty() {
        temp.path().display().to_string()
    } else {
        format!("{}:{old_path}", temp.path().display())
    };
    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), new_path);
    Ok(Some(Fixture { temp, env }))
}

fn assert_conformance_expectations(case: &ConformanceCase, result: &RunResult) -> Result<()> {
    if let Some(expected_code) = case.expect.exit_code
        && result.code != expected_code
    {
        return Err(anyhow!(
            "expected exit_code {expected_code}, got {} (stderr: {})",
            result.code,
            result.stderr.trim()
        ));
    }

    if let Some(fragment) = &case.expect.stdout_contains
        && !result.stdout.contains(fragment)
    {
        return Err(anyhow!(
            "expected stdout to contain {fragment:?}, got {:?}",
            result.stdout
        ));
    }

    if let Some(expected_json) = &case.expect.stderr_json {
        let actual: Value = serde_json::from_str(result.stderr.trim())
            .with_context(|| format!("expected stderr JSON, got {:?}", result.stderr))?;
        for (key, expected_value) in expected_json {
            let actual_value = actual.get(key);
            if actual_value != Some(expected_value) {
                return Err(anyhow!(
                    "expected stderr JSON field {key}={expected_value}, got {:?}",
                    actual_value
                ));
            }
        }
    }

    if case.expect.effect.is_some() || case.expect.network.is_some() {
        let intent: Intent = serde_json::from_str(result.stdout.trim())
            .with_context(|| format!("expected plan intent JSON, got {:?}", result.stdout))?;
        if let Some(expected_effect) = &case.expect.effect
            && intent.core.effect.as_str() != expected_effect
        {
            return Err(anyhow!(
                "expected intent effect {expected_effect}, got {}",
                intent.core.effect
            ));
        }
        if let Some(expected_network) = &case.expect.network
            && intent.core.network != *expected_network
        {
            return Err(anyhow!(
                "expected intent network {:?}, got {:?}",
                expected_network,
                intent.core.network
            ));
        }
    }

    Ok(())
}
