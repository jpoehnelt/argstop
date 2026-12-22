use crate::contract::{FlagScope, FlagSpec, NormalizeRule};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFlag {
    pub name: String,
    pub value: Option<String>,
    pub raw_index: usize,
    pub attached: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LexedCommand {
    pub flags: Vec<ParsedFlag>,
    pub positionals: Vec<String>,
}

/// Single POSIX/GNU flag lexer shared by global flag stripping, positional
/// extraction, flag-value lookups, normalization, and allowed-flag checking.
pub fn lex_tokens(tokens: &[String], specs: &[FlagSpec]) -> LexedCommand {
    let spec_map: BTreeMap<&str, &FlagSpec> = specs.iter().map(|s| (s.flag.as_str(), s)).collect();
    let mut flags = Vec::new();
    let mut positionals = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            positionals.extend(tokens[i + 1..].iter().cloned());
            break;
        }
        if tok.starts_with("--") && tok.len() > 2 {
            if let Some((name, val)) = tok.split_once('=') {
                flags.push(ParsedFlag {
                    name: name.to_string(),
                    value: Some(val.to_string()),
                    raw_index: i,
                    attached: true,
                });
                i += 1;
                continue;
            }
            let takes_val = spec_map.get(tok.as_str()).is_some_and(|s| s.takes_value);
            if takes_val && i + 1 < tokens.len() {
                flags.push(ParsedFlag {
                    name: tok.clone(),
                    value: Some(tokens[i + 1].clone()),
                    raw_index: i,
                    attached: false,
                });
                i += 2;
                continue;
            }
            flags.push(ParsedFlag {
                name: tok.clone(),
                value: None,
                raw_index: i,
                attached: false,
            });
            i += 1;
            continue;
        }

        if tok.starts_with('-') && tok.len() > 1 {
            if let Some((name, val)) = tok.split_once('=')
                && spec_map.get(name).is_some_and(|s| s.single_dash_word)
            {
                flags.push(ParsedFlag {
                    name: name.to_string(),
                    value: Some(val.to_string()),
                    raw_index: i,
                    attached: true,
                });
                i += 1;
                continue;
            }
            if let Some(spec) = spec_map.get(tok.as_str())
                && (tok.len() == 2 || spec.single_dash_word)
            {
                if spec.takes_value && i + 1 < tokens.len() {
                    flags.push(ParsedFlag {
                        name: tok.clone(),
                        value: Some(tokens[i + 1].clone()),
                        raw_index: i,
                        attached: false,
                    });
                    i += 2;
                } else {
                    flags.push(ParsedFlag {
                        name: tok.clone(),
                        value: None,
                        raw_index: i,
                        attached: false,
                    });
                    i += 1;
                }
                continue;
            }
            if tok.len() > 2 {
                let chars: Vec<char> = tok[1..].chars().collect();
                let mut idx = 0usize;
                let mut consumed_next = false;
                while idx < chars.len() {
                    let short = format!("-{}", chars[idx]);
                    let takes_val = spec_map.get(short.as_str()).is_some_and(|s| s.takes_value);
                    if takes_val {
                        if idx + 1 < chars.len() {
                            let attached_val: String = chars[idx + 1..].iter().collect();
                            flags.push(ParsedFlag {
                                name: short,
                                value: Some(attached_val),
                                raw_index: i,
                                attached: true,
                            });
                        } else if i + 1 < tokens.len() {
                            flags.push(ParsedFlag {
                                name: short,
                                value: Some(tokens[i + 1].clone()),
                                raw_index: i,
                                attached: false,
                            });
                            consumed_next = true;
                        } else {
                            flags.push(ParsedFlag {
                                name: short,
                                value: None,
                                raw_index: i,
                                attached: false,
                            });
                        }
                        break;
                    }
                    flags.push(ParsedFlag {
                        name: short,
                        value: None,
                        raw_index: i,
                        attached: false,
                    });
                    idx += 1;
                }
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
            flags.push(ParsedFlag {
                name: tok.clone(),
                value: None,
                raw_index: i,
                attached: false,
            });
            i += 1;
            continue;
        }

        positionals.push(tok.clone());
        i += 1;
    }

    LexedCommand { flags, positionals }
}

pub fn normalize_tokens(command: &[String], rules: &[NormalizeRule]) -> Vec<String> {
    if rules.is_empty() {
        return command.to_vec();
    }
    let exact: BTreeMap<&str, &str> = rules
        .iter()
        .map(|r| (r.from.as_str(), r.to.as_str()))
        .collect();
    command
        .iter()
        .enumerate()
        .map(|(idx, arg)| {
            if idx == 0 {
                return arg.clone();
            }
            exact
                .get(arg.as_str())
                .map(|mapped| (*mapped).to_string())
                .unwrap_or_else(|| arg.clone())
        })
        .collect()
}

pub struct CommandWalk {
    /// Leading and inter-subcommand words before any undeclared option (with their raw indices in `tokens`).
    pub prefix_words: Vec<(String, usize)>,
    /// Words that appeared after an undeclared option (checked for deeper subcommand shadowing).
    pub trailing_words: Vec<String>,
    /// Raw index in `tokens` after leading declared global flags end.
    pub leading_global_end: usize,
    /// True if an undeclared option appeared before the first subcommand word.
    pub leading_unknown_opt: bool,
}

/// Walk `tokens` (after tool binary) to extract candidate subcommand words while
/// skipping declared `FlagScope::Global` flags anywhere before `--`.
pub fn walk_command_tokens(tokens: &[String], specs: &[FlagSpec]) -> CommandWalk {
    let global_specs: BTreeMap<&str, &FlagSpec> = specs
        .iter()
        .filter(|s| s.scope == FlagScope::Global)
        .map(|s| (s.flag.as_str(), s))
        .collect();
    let all_specs: BTreeMap<&str, &FlagSpec> = specs.iter().map(|s| (s.flag.as_str(), s)).collect();

    let mut prefix_words = Vec::new();
    let mut trailing_words = Vec::new();
    let mut saw_unknown_opt = false;
    let mut leading_unknown_opt = false;
    let mut seen_first_word = false;
    let mut leading_global_end = 0usize;
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            break;
        }
        if tok.starts_with('-') && tok.len() > 1 {
            if let Some((prefix, _)) = tok.split_once('=')
                && global_specs.contains_key(prefix)
            {
                i += 1;
                if !seen_first_word && !saw_unknown_opt {
                    leading_global_end = i;
                }
                continue;
            }
            if let Some(spec) = global_specs.get(tok.as_str()) {
                i += if spec.takes_value && i + 1 < tokens.len() {
                    2
                } else {
                    1
                };
                if !seen_first_word && !saw_unknown_opt {
                    leading_global_end = i;
                }
                continue;
            }
            // Non-global option: stop extending subcommand prefix and record if known flag takes value
            // so we don't mistake its value for a shadowed subcommand word.
            saw_unknown_opt = true;
            if !seen_first_word {
                leading_unknown_opt = true;
            }
            if !tok.contains('=')
                && all_specs.get(tok.as_str()).is_some_and(|s| s.takes_value)
                && i + 1 < tokens.len()
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        seen_first_word = true;
        if !saw_unknown_opt {
            prefix_words.push((tok.clone(), i));
        } else {
            trailing_words.push(tok.clone());
        }
        i += 1;
    }

    CommandWalk {
        prefix_words,
        trailing_words,
        leading_global_end,
        leading_unknown_opt,
    }
}

pub fn find_flag_value<'a>(flags: &'a [ParsedFlag], flag_names: &[&str]) -> Option<&'a str> {
    let want: BTreeSet<&str> = flag_names.iter().copied().collect();
    flags
        .iter()
        .find(|f| want.contains(f.name.as_str()))
        .and_then(|f| f.value.as_deref())
}

pub fn find_unallowed_flags(lexed: &LexedCommand, allowed: &[String]) -> Vec<String> {
    let allowed_set: BTreeSet<&str> = allowed.iter().map(String::as_str).collect();
    let mut bad = Vec::new();
    for flag in &lexed.flags {
        let mut ok = allowed_set.contains(flag.name.as_str());
        if !ok && let Some(val) = &flag.value {
            let combined = format!("{}={val}", flag.name);
            if allowed_set.contains(combined.as_str()) {
                ok = true;
            }
        }
        if !ok {
            bad.push(flag.name.clone());
        }
    }
    bad
}

pub fn flag_matches_rule(
    lexed: &LexedCommand,
    match_flags: &[String],
    value_in: &[String],
) -> bool {
    let want: BTreeSet<&str> = match_flags.iter().map(String::as_str).collect();
    for flag in &lexed.flags {
        if !want.contains(flag.name.as_str()) {
            continue;
        }
        if value_in.is_empty() {
            return true;
        }
        if let Some(val) = &flag.value {
            let val_up = val.to_ascii_uppercase();
            if value_in
                .iter()
                .any(|cand| cand == val || cand.to_ascii_uppercase() == val_up)
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn flag_spec(
        flag: &str,
        scope: FlagScope,
        takes_value: bool,
        single_dash_word: bool,
    ) -> FlagSpec {
        FlagSpec {
            flag: flag.to_string(),
            scope,
            takes_value,
            single_dash_word,
        }
    }

    #[test]
    fn lex_tokens_enforces_double_dash_barrier_and_short_clusters() {
        let specs = vec![
            flag_spec("-s", FlagScope::Command, false, false),
            flag_spec("-X", FlagScope::Command, true, false),
            flag_spec("-json", FlagScope::Command, false, true),
            flag_spec("-o", FlagScope::Command, true, false),
        ];

        let barrier = lex_tokens(&["reset", "--", "--hard"].map(String::from), &specs);
        assert!(barrier.flags.is_empty());
        assert_eq!(barrier.positionals, vec!["reset", "--hard"]);

        let before_barrier =
            lex_tokens(&["reset", "--hard", "--", "file"].map(String::from), &specs);
        assert_eq!(before_barrier.flags.len(), 1);
        assert_eq!(before_barrier.flags[0].name, "--hard");
        assert_eq!(before_barrier.positionals, vec!["reset", "file"]);

        let attached = lex_tokens(&["-sXDELETE"].map(String::from), &specs);
        assert_eq!(attached.flags.len(), 2);
        assert_eq!(attached.flags[0].name, "-s");
        assert_eq!(attached.flags[0].value, None);
        assert_eq!(attached.flags[1].name, "-X");
        assert_eq!(attached.flags[1].value.as_deref(), Some("DELETE"));

        let separated = lex_tokens(&["-sX", "DELETE"].map(String::from), &specs);
        assert_eq!(separated.flags.len(), 2);
        assert_eq!(separated.flags[1].name, "-X");
        assert_eq!(separated.flags[1].value.as_deref(), Some("DELETE"));

        let word = lex_tokens(
            &["get", "-json", "-o", "yaml", "--output=json"].map(String::from),
            &specs,
        );
        assert!(word.flags.iter().any(|f| f.name == "-json"));
        assert!(
            word.flags
                .iter()
                .any(|f| f.name == "-o" && f.value.as_deref() == Some("yaml"))
        );
        assert!(
            word.flags
                .iter()
                .any(|f| f.name == "--output" && f.value.as_deref() == Some("json"))
        );
    }

    #[test]
    fn walk_command_tokens_flags_smuggled_globals_and_shadowed_subcommands() {
        let specs = vec![flag_spec("-C", FlagScope::Global, true, false)];

        let ok = walk_command_tokens(&["-C", "/tmp", "status"].map(String::from), &specs);
        assert!(!ok.leading_unknown_opt);
        assert_eq!(ok.prefix_words, vec![("status".to_string(), 2)]);
        assert_eq!(ok.leading_global_end, 2);

        for bad in [
            ["-c", "core.sshCommand=id", "status"].map(String::from),
            ["--git-dir=/tmp/x", "status", "a"].map(String::from),
            ["--exec-path=/tmp/x", "status", "a"].map(String::from),
        ] {
            let walked = walk_command_tokens(&bad, &specs);
            assert!(
                walked.leading_unknown_opt,
                "expected unknown opt for {bad:?}"
            );
        }

        let interrupted = walk_command_tokens(
            &["repo", "--unknown-flag", "delete"].map(String::from),
            &specs,
        );
        assert!(!interrupted.leading_unknown_opt);
        assert_eq!(interrupted.prefix_words, vec![("repo".to_string(), 0)]);
        assert_eq!(interrupted.trailing_words, vec!["delete"]);
    }

    #[test]
    fn normalize_tokens_is_idempotent_and_lex_handles_adversarial_input_fast() {
        let rules = vec![NormalizeRule {
            from: "-f".to_string(),
            to: "--force".to_string(),
        }];
        let input = ["git", "push", "-f", "origin"].map(String::from);
        let once = normalize_tokens(&input, &rules);
        let twice = normalize_tokens(&once, &rules);
        assert_eq!(once, ["git", "push", "--force", "origin"]);
        assert_eq!(once, twice);

        let mut corpus = Vec::with_capacity(1000);
        for i in 0..250 {
            corpus.push(format!("--key-{i}={}", "x".repeat(64)));
            corpus.push("-abcd".to_string());
            corpus.push(String::new());
            corpus.push("café-".to_string());
        }
        corpus.push("-".to_string());
        let start = Instant::now();
        let lexed = lex_tokens(&corpus, &[]);
        assert!(start.elapsed().as_millis() < 50);
        assert!(!lexed.flags.is_empty());
        assert!(!lexed.positionals.is_empty());
    }
}
