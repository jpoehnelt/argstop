use argstop_clap::{ArgStop, ArgStopApp, Evaluation};
use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "repo-cli", version = "0.1.0")]
struct Cli {
    /// Print the native Argstop v1 contract YAML derived from the clap AST and exit.
    #[arg(long)]
    argstop_contract: bool,

    #[arg(long)]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, ArgStop)]
enum Commands {
    /// Inspect repository status cleanly.
    #[argstop(effect = "read", reversible = "yes", idempotent)]
    Status,
    /// Push local commits to a remote branch (confirmation gated).
    #[argstop(
        effect = "write",
        reversible = "partial",
        confirm,
        static_net = "https://github.com",
        handle = "git-credential"
    )]
    Push { remote: String, branch: String },
}

fn app() -> ArgStopApp<Cli> {
    ArgStopApp::<Cli>::from_subcommands::<Commands>()
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let app = app();

    if cli.argstop_contract {
        match app.contract_yaml() {
            Ok(yaml) => {
                print!("{yaml}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(84);
            }
        }
    }

    let Some(cmd) = cli.command else {
        eprintln!("expected a subcommand (`status` or `push`) or --argstop-contract");
        return ExitCode::from(2);
    };

    let argv: Vec<String> = std::env::args().collect();
    match app.evaluate(&argv, "demo-state-v1") {
        Ok(Evaluation::Plan(intent)) => {
            println!("{}", serde_json::to_string_pretty(&intent).unwrap());
            ExitCode::SUCCESS
        }
        Ok(Evaluation::Deny { code, stderr_json }) => {
            eprintln!("{stderr_json}");
            ExitCode::from(code as u8)
        }
        Ok(Evaluation::Proceed(_)) => {
            match cmd {
                Commands::Status => println!("clean (branch main)"),
                Commands::Push { remote, branch } => {
                    println!("pushed {branch} to {remote}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(84)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argstop::artifact::generate_ed25519_keypair;
    use argstop::policy::derive_openshell_policy;
    use argstop::schema::{SchemaName, schema_str, validate_value};
    use argstop_clap::CommandContract;
    use argstop_core::contract::{ApprovalGrant, Effect, EnvGuard, NetTarget};
    use argstop_core::crypto::{decode_hex_32, intent_core_digest, sign_approval_grant};
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn clap_derive_contract_validates_against_v1_schema_and_derives_openshell() {
        let app = app();
        let contract = app.contract().unwrap();
        assert_eq!(contract.tool, "repo-cli");
        assert!(contract.wrapper.is_none());
        assert_eq!(contract.commands["status"].effect, Effect::Read);
        assert_eq!(
            contract.commands["push"].net.as_ref().unwrap()[0],
            NetTarget::Static {
                endpoint: "https://github.com".to_string(),
                l7_rules: None,
            }
        );

        let contract_schema: serde_json::Value =
            serde_json::from_str(schema_str(SchemaName::Contract)).unwrap();
        validate_value(&contract_schema, &serde_json::to_value(&contract).unwrap()).unwrap();

        let openshell = derive_openshell_policy(&contract).unwrap();
        assert!(openshell.contains("version: 1"));
    }

    #[test]
    fn clap_ast_resolution_handles_global_flags_and_approval_grant_v1() {
        let app = app();
        let push_argv = ["repo-cli", "--verbose", "push", "origin", "main"].map(String::from);
        let keypair = generate_ed25519_keypair("demo-key").unwrap();

        let env_plan = BTreeMap::from([
            ("AGENT_MODE".to_string(), "1".to_string()),
            ("AGENT_PLAN".to_string(), "1".to_string()),
            (
                "ARGSTOP_APPROVAL_VERIFY_KEY".to_string(),
                keypair.public_key_hex.clone(),
            ),
        ]);
        let _g1 = EnvGuard::set(&env_plan);
        let plan_eval = app.evaluate(&push_argv, "state-1").unwrap();
        let Evaluation::Plan(intent) = plan_eval else {
            panic!("expected Plan evaluation");
        };
        assert_eq!(intent.core.command, "push");
        let intent_schema: serde_json::Value =
            serde_json::from_str(schema_str(SchemaName::Intent)).unwrap();
        validate_value(&intent_schema, &serde_json::to_value(&intent).unwrap()).unwrap();
        drop(_g1);

        // Missing AGENT_CONFIRM under Ed25519 verify key -> redacted confirmation_required (82).
        let env_deny = BTreeMap::from([
            ("AGENT_MODE".to_string(), "1".to_string()),
            (
                "ARGSTOP_APPROVAL_VERIFY_KEY".to_string(),
                keypair.public_key_hex.clone(),
            ),
        ]);
        let _g2 = EnvGuard::set(&env_deny);
        let deny_eval = app.evaluate(&push_argv, "state-1").unwrap();
        let Evaluation::Deny { code, stderr_json } = deny_eval else {
            panic!("expected Deny evaluation");
        };
        assert_eq!(code, 82);
        assert!(!stderr_json.contains(&intent.token));
        drop(_g2);

        // Valid Ed25519 ApprovalGrant v1 -> Proceed.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let grant = ApprovalGrant {
            v: 1,
            keyid: "demo-key".to_string(),
            intent_sha256: intent_core_digest(&intent.core).unwrap(),
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            iat: now,
            exp: now + 60,
            max_uses: 1,
        };
        let priv_bytes = decode_hex_32(&keypair.private_key_hex, "private key").unwrap();
        let sig_grant = sign_approval_grant(&priv_bytes, &grant).unwrap();
        let env_ok = BTreeMap::from([
            ("AGENT_MODE".to_string(), "1".to_string()),
            (
                "ARGSTOP_APPROVAL_VERIFY_KEY".to_string(),
                keypair.public_key_hex,
            ),
            ("AGENT_CONFIRM".to_string(), sig_grant),
        ]);
        let _g3 = EnvGuard::set(&env_ok);
        assert!(matches!(
            app.evaluate(&push_argv, "state-1").unwrap(),
            Evaluation::Proceed(_)
        ));
    }

    #[test]
    fn clap_validate_catches_stale_or_missing_contracts() {
        let incomplete: ArgStopApp<Cli> =
            ArgStopApp::new().command("status", CommandContract::read());
        assert!(incomplete.validate().is_err());

        let stale = app().command("ghost", CommandContract::read());
        assert!(stale.validate().is_err());
    }
}
