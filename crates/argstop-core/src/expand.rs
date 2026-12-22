use crate::flags::{ParsedFlag, find_flag_value};
use anyhow::{Result, anyhow};

/// Context for expanding `${...}` placeholders using flag-aware parsed tokens.
pub struct ExpandContext<'a> {
    pub raw: &'a [String],
    pub positionals: &'a [String],
    pub flags: &'a [ParsedFlag],
}

#[derive(Debug, Default)]
pub struct Expanded {
    pub value: String,
    pub missing_ref: bool,
}

/// Supported selectors:
///
/// - `${env:NAME}` and `${env:NAME:default}`
/// - `${positional:N}` and `${positional:N:default}` (flag values already excluded)
/// - `${positional:last}`
/// - `${flag:-o,--output}` and `${flag:-o,--output:default}`
/// - `${arg:last}`
pub fn expand(template: &str, ctx: &ExpandContext) -> Expanded {
    let mut out = String::new();
    let mut missing_ref = false;
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Expanded {
                value: out,
                missing_ref,
            };
        };
        match resolve_selector(&after[..end], ctx) {
            Some(value) => out.push_str(&value),
            None => missing_ref = true,
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Expanded {
        value: out,
        missing_ref,
    }
}

fn resolve_selector(selector: &str, ctx: &ExpandContext) -> Option<String> {
    let mut parts = selector.splitn(3, ':');
    let kind = parts.next().unwrap_or_default();
    let name = parts.next().unwrap_or_default();
    let default = parts.next();
    match kind {
        "env" => match std::env::var(name) {
            Ok(value) if !value.is_empty() => Some(value),
            _ => default.map(str::to_string),
        },
        "positional" => {
            let found = if name == "last" {
                ctx.positionals.last()
            } else {
                name.parse::<usize>()
                    .ok()
                    .and_then(|index| ctx.positionals.get(index))
            };
            found.cloned().or_else(|| default.map(str::to_string))
        }
        "flag" => {
            let flag_names: Vec<&str> = name
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            find_flag_value(ctx.flags, &flag_names)
                .map(str::to_string)
                .or_else(|| default.map(str::to_string))
        }
        "arg" if name == "last" => ctx.raw.last().cloned(),
        _ => None,
    }
}

/// Reject templates with unknown placeholders at lint time.
pub fn validate_template(template: &str) -> Result<()> {
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Err(anyhow!("unterminated placeholder in {template:?}"));
        };
        let selector = &after[..end];
        let mut parts = selector.splitn(3, ':');
        let kind = parts.next().unwrap_or_default();
        let name = parts.next().unwrap_or_default();
        match kind {
            "env" if !name.is_empty() => {}
            "positional" if name == "last" || name.parse::<usize>().is_ok() => {}
            "flag" if !name.is_empty() => {}
            "arg" if name == "last" => {}
            _ => return Err(anyhow!("unsupported placeholder ${{{selector}}}")),
        }
        rest = &after[end + 1..];
    }
    Ok(())
}
