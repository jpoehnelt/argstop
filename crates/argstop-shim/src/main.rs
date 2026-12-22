use anyhow::{Result, anyhow};
use argstop_core::bundled::{load_shim_contract, resolve_json_or_bundled_contract};
use argstop_core::contract::{ErrorCode, INVALID_AGENT_CONTRACT, error_json};
use argstop_core::engine::{
    RunOptions, bundled_tool_names, default_shims_dir, install_shims, plan_result, print_result,
    run_canary, run_result_with_options, status_shims, uninstall_shims,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run_main() {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            if std::env::var("AGENT_MODE").as_deref() == Ok("1") {
                let envelope = error_json(
                    ErrorCode::InvalidAgentContract,
                    false,
                    Some(&err.to_string()),
                    None,
                );
                eprintln!("{envelope}");
            } else {
                eprintln!("{err}");
            }
            ExitCode::from(INVALID_AGENT_CONTRACT as u8)
        }
    }
}

fn try_argv0_dispatch(args: &[String]) -> Result<Option<i32>> {
    let Some(argv0) = args.first() else {
        return Ok(None);
    };
    let Some(invoked_name) = Path::new(argv0).file_name().and_then(|name| name.to_str()) else {
        return Ok(None);
    };
    if invoked_name == "argstop-shim" || invoked_name == "argstop" {
        return Ok(None);
    }
    let Some((contract, _)) = resolve_json_or_bundled_contract(invoked_name, None)? else {
        return Ok(None);
    };
    let mut forwarded = Vec::with_capacity(args.len());
    forwarded.push(contract.tool.clone());
    forwarded.extend(args[1..].iter().cloned());

    let cwd = std::env::current_dir()?;
    let agent_mode = std::env::var("AGENT_MODE").as_deref() == Ok("1");
    let agent_plan = std::env::var("AGENT_PLAN").as_deref() == Ok("1");
    let result = if agent_plan {
        plan_result(&contract, &forwarded, &cwd, agent_mode)?
    } else {
        run_result_with_options(
            &contract,
            &forwarded,
            &cwd,
            &RunOptions {
                transparent: !agent_mode,
                stream_io: true,
                stdin_bytes: None,
            },
        )?
    };
    print_result(&result)?;
    Ok(Some(result.code))
}

fn run_main() -> Result<i32> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = try_argv0_dispatch(&args)? {
        return Ok(code);
    }

    let Some(sub) = args.get(1).map(String::as_str) else {
        print_help();
        return Ok(0);
    };

    match sub {
        "--help" | "-h" | "help" => {
            print_help();
            Ok(0)
        }
        "--version" | "-V" => {
            println!("argstop-shim {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "run" => cmd_run(&args[2..]),
        "plan" => cmd_plan(&args[2..]),
        "shim" => cmd_shim(&args[2..]),
        "canary" => cmd_canary(&args[2..]),
        other => Err(anyhow!(
            "unknown subcommand `{other}`; expected run, plan, shim, or canary"
        )),
    }
}

fn cmd_run(rest: &[String]) -> Result<i32> {
    let mut contract_spec: Option<PathBuf> = None;
    let mut transparent = false;
    let mut sep_idx: Option<usize> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--transparent" => {
                transparent = true;
                i += 1;
            }
            "--recipe" | "--contract" => {
                let val = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("missing value after {}", rest[i]))?;
                contract_spec = Some(PathBuf::from(val));
                i += 2;
            }
            "--" => {
                sep_idx = Some(i + 1);
                break;
            }
            other => return Err(anyhow!("unexpected argument `{other}` in `run`")),
        }
    }
    let spec = contract_spec.ok_or_else(|| anyhow!("--contract or --recipe is required"))?;
    let cmd_start = sep_idx.ok_or_else(|| anyhow!("missing `-- <tool> <args...>`"))?;
    let command = &rest[cmd_start..];
    if command.is_empty() {
        return Err(anyhow!("missing command after `--`"));
    }
    let (contract, _) = load_shim_contract(&spec, None)?;
    let cwd = std::env::current_dir()?;
    let agent_plan = std::env::var("AGENT_PLAN").as_deref() == Ok("1");
    let res = if agent_plan {
        plan_result(&contract, command, &cwd, true)?
    } else {
        run_result_with_options(
            &contract,
            command,
            &cwd,
            &RunOptions {
                transparent,
                stream_io: true,
                stdin_bytes: None,
            },
        )?
    };
    print_result(&res)?;
    Ok(res.code)
}

fn cmd_plan(rest: &[String]) -> Result<i32> {
    let mut contract_spec: Option<PathBuf> = None;
    let mut sep_idx: Option<usize> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--recipe" | "--contract" => {
                let val = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("missing value after {}", rest[i]))?;
                contract_spec = Some(PathBuf::from(val));
                i += 2;
            }
            "--" => {
                sep_idx = Some(i + 1);
                break;
            }
            other => return Err(anyhow!("unexpected argument `{other}` in `plan`")),
        }
    }
    let spec = contract_spec.ok_or_else(|| anyhow!("--contract or --recipe is required"))?;
    let cmd_start = sep_idx.ok_or_else(|| anyhow!("missing `-- <tool> <args...>`"))?;
    let command = &rest[cmd_start..];
    if command.is_empty() {
        return Err(anyhow!("missing command after `--`"));
    }
    let (contract, _) = load_shim_contract(&spec, None)?;
    let cwd = std::env::current_dir()?;
    let res = plan_result(&contract, command, &cwd, true)?;
    print_result(&res)?;
    Ok(res.code)
}

fn cmd_shim(rest: &[String]) -> Result<i32> {
    let Some(action) = rest.first().map(String::as_str) else {
        return Err(anyhow!(
            "expected `shim install`, `shim status`, `shim uninstall`, or `shim canary`"
        ));
    };
    if action == "canary" {
        return cmd_canary(&rest[1..]);
    }
    let mut dir: Option<PathBuf> = None;
    let mut tools: Option<String> = None;
    let mut i = 1;
    while i < rest.len() {
        match rest[i].as_str() {
            "--dir" => {
                let val = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("missing value after --dir"))?;
                dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--tools" => {
                let val = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("missing value after --tools"))?;
                tools = Some(val.clone());
                i += 2;
            }
            other => return Err(anyhow!("unexpected argument `{other}` in `shim {action}`")),
        }
    }
    let shims_dir = default_shims_dir(dir)?;
    let exe = std::env::current_exe()?.canonicalize()?;
    let report = match action {
        "install" => {
            let names = bundled_tool_names()?;
            install_shims(&shims_dir, &exe, tools.as_deref(), &names)?
        }
        "status" => status_shims(&shims_dir, &exe)?,
        "uninstall" => uninstall_shims(&shims_dir, &exe)?,
        other => return Err(anyhow!("unknown shim action `{other}`")),
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(0)
}

fn cmd_canary(rest: &[String]) -> Result<i32> {
    let mut shims_dir: Option<PathBuf> = None;
    let mut pins: Option<PathBuf> = None;
    let mut require_sys = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--shims-dir" => {
                let val = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("missing value after --shims-dir"))?;
                shims_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--pins" => {
                let val = rest
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("missing value after --pins"))?;
                pins = Some(PathBuf::from(val));
                i += 2;
            }
            "--require-system-boundary" => {
                require_sys = true;
                i += 1;
            }
            other => return Err(anyhow!("unexpected argument `{other}` in `canary`")),
        }
    }
    let (report, code) = run_canary(shims_dir.as_deref(), pins.as_deref(), require_sys)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(code)
}

fn print_help() {
    println!(
        "argstop-shim {}\n\nUsage:\n  \
         argstop-shim run [--transparent] --contract <tool-or-json> -- <cmd...>\n  \
         argstop-shim plan --contract <tool-or-json> -- <cmd...>\n  \
         argstop-shim shim [install|status|uninstall|canary] [options]\n  \
         argstop-shim canary [--shims-dir <dir>] [--pins <file>] [--require-system-boundary]",
        env!("CARGO_PKG_VERSION")
    );
}
