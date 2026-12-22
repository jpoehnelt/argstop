use anyhow::{Context, Result, anyhow};
use argstop_core::contract::{
    ATTESTATION_SCHEMA_V1, DIFF_SCHEMA_V1, Effect, Intent, KeyringEntry, KeyringFile,
    MONITOR_SCHEMA_V1, Reversibility,
};
use argstop_core::crypto::{
    canonical_json_bytes, canonicalize_value, decode_hex_32, intent_core_digest, sha256_hex,
};
use clap::ValueEnum;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const ED25519_ALG: &str = "Ed25519";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntentDiff {
    pub schema_version: &'static str,
    pub base_tool: String,
    pub candidate_tool: String,
    pub base_command: String,
    pub candidate_command: String,
    pub effect_changed: bool,
    pub base_effect: Effect,
    pub candidate_effect: Effect,
    pub reversible_changed: bool,
    pub base_reversible: Reversibility,
    pub candidate_reversible: Reversibility,
    pub added_network: Vec<String>,
    pub removed_network: Vec<String>,
    pub added_credentials_env: Vec<String>,
    pub added_host_handles: Vec<String>,
    pub argv_changed: bool,
    pub state_changed: bool,
    pub risk_escalated: bool,
    pub escalation_reasons: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AttestFormat {
    Native,
    Ocsf,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedKeypair {
    pub key_id: String,
    pub alg: &'static str,
    pub private_key_hex: String,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub status: &'static str,
    pub payload_type: String,
    pub key_id: String,
    pub payload_sha256: String,
    pub subject_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttestationEvent {
    pub schema_version: String,
    pub tool: String,
    pub token: String,
    pub observed: Value,
    pub declared: Value,
    pub verdict: AttestationVerdict,
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttestationVerdict {
    Match,
    Violation,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct MonitorReport {
    pub schema_version: &'static str,
    pub status: &'static str,
    pub checked_intents: usize,
    pub violations: Vec<Value>,
}

pub fn generate_ed25519_keypair(key_id: &str) -> Result<GeneratedKeypair> {
    if key_id.trim().is_empty() {
        return Err(anyhow!("key_id must not be empty"));
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| anyhow!("CSPRNG failed: {err}"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    Ok(GeneratedKeypair {
        key_id: key_id.to_string(),
        alg: ED25519_ALG,
        private_key_hex: hex::encode(seed),
        public_key_hex: hex::encode(verifying_key.to_bytes()),
    })
}

pub fn sign_path_dsse_in_toto(
    path: &Path,
    key_id: &str,
    key_env: &str,
    key_file: Option<&Path>,
    payload_type: Option<&str>,
) -> Result<DsseEnvelope> {
    let payload = read_value(path)?;
    let subject_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());
    let key = load_ed25519_key_bytes(key_env, key_file)?;
    sign_dsse_in_toto_ed25519(&payload, &subject_name, key_id, &key, payload_type)
}

pub fn sign_dsse_in_toto_ed25519(
    payload: &Value,
    subject_name: &str,
    key_id: &str,
    secret_key: &[u8; 32],
    payload_type: Option<&str>,
) -> Result<DsseEnvelope> {
    let statement_bytes = build_in_toto_statement_bytes(payload, subject_name, payload_type)?;
    let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, &statement_bytes);
    let signing_key = SigningKey::from_bytes(secret_key);
    let sig = signing_key.sign(&pae);
    Ok(DsseEnvelope {
        payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_string(),
        payload: base64_encode(&statement_bytes),
        signatures: vec![DsseSignature {
            keyid: key_id.to_string(),
            sig: base64_encode(&sig.to_bytes()),
        }],
    })
}

pub fn verify_dsse_envelope_ed25519(
    envelope: &DsseEnvelope,
    public_key: &[u8; 32],
) -> Result<VerifyReport> {
    let keyring = vec![KeyringEntry {
        keyid: "*".to_string(),
        public_key: hex::encode(public_key),
        not_before: None,
        not_after: None,
        revoked: false,
    }];
    verify_dsse_envelope_with_keyring(envelope, &keyring)
}

pub fn verify_dsse_envelope_with_keyring(
    envelope: &DsseEnvelope,
    keyring: &[KeyringEntry],
) -> Result<VerifyReport> {
    if envelope.signatures.is_empty() {
        return Err(anyhow!("DSSE envelope contains no signatures"));
    }
    let statement_bytes = base64_decode(&envelope.payload).context("DSSE payload is not base64")?;
    let statement: Value = serde_json::from_slice(&statement_bytes)
        .context("DSSE payload is not valid JSON statement")?;
    let pae = dsse_pae(&envelope.payload_type, &statement_bytes);
    let now_secs = now_unix_secs();

    let mut matched_keyid = None;
    for sig_entry in &envelope.signatures {
        let Ok(sig_bytes) = base64_decode(&sig_entry.sig) else {
            continue;
        };
        let Ok(sig_array) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            continue;
        };
        let signature = Signature::from_bytes(&sig_array);

        let mut exact = keyring
            .iter()
            .filter(|k| k.keyid == sig_entry.keyid)
            .peekable();
        let candidates: Vec<&KeyringEntry> = if exact.peek().is_some() {
            exact.collect()
        } else {
            keyring.iter().filter(|k| k.keyid == "*").collect()
        };

        for entry in candidates {
            if entry.revoked
                || entry.not_before.is_some_and(|nb| now_secs < nb)
                || entry.not_after.is_some_and(|na| now_secs > na)
            {
                continue;
            }
            let Ok(pk) = decode_hex_32(entry.public_key.trim(), "keyring public key") else {
                continue;
            };
            let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
                continue;
            };
            if vk.verify(&pae, &signature).is_ok() {
                matched_keyid = Some(sig_entry.keyid.clone());
                break;
            }
        }
        if matched_keyid.is_some() {
            break;
        }
    }

    let key_id = matched_keyid
        .ok_or_else(|| anyhow!("Ed25519 DSSE signature mismatch across provided keys"))?;
    validate_in_toto_statement(&statement, &key_id, &envelope.payload_type)
}

pub fn verify_path(
    path: &Path,
    public_key: Option<&str>,
    public_key_env: &str,
) -> Result<VerifyReport> {
    let raw_str = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read DSSE envelope {}", path.display()))?;
    let dsse: DsseEnvelope = serde_json::from_str(&raw_str)
        .with_context(|| format!("failed to parse DSSE envelope {}", path.display()))?;
    let keyring = load_keyring_or_pubkey(public_key, public_key_env)?;
    verify_dsse_envelope_with_keyring(&dsse, &keyring)
}

pub fn intent_from_path(intent_path: &Path) -> Result<Intent> {
    intent_from_path_verified(intent_path, None, "ARGSTOP_VERIFY_KEY")
}

pub fn intent_from_path_verified(
    intent_path: &Path,
    public_key: Option<&str>,
    public_key_env: &str,
) -> Result<Intent> {
    let value = read_value(intent_path)?;
    let is_dsse = value.get("payloadType").is_some() && value.get("signatures").is_some();
    if is_dsse {
        let dsse: DsseEnvelope = serde_json::from_value(value.clone())
            .with_context(|| format!("expected DSSE envelope in {}", intent_path.display()))?;
        if let Some(pk_input) = public_key {
            let keyring = load_keyring_or_pubkey(Some(pk_input), public_key_env)?;
            verify_dsse_envelope_with_keyring(&dsse, &keyring)?;
        }
        let statement_bytes = base64_decode(&dsse.payload)?;
        let statement: Value = serde_json::from_slice(&statement_bytes)?;
        validate_in_toto_statement(&statement, "unverified", &dsse.payload_type)?;
        let predicate = statement
            .get("predicate")
            .cloned()
            .ok_or_else(|| anyhow!("DSSE statement missing predicate"))?;
        return serde_json::from_value(predicate)
            .with_context(|| format!("failed to parse DSSE intent {}", intent_path.display()));
    }
    if public_key.is_some() {
        return Err(anyhow!(
            "expected DSSE envelope when --public-key is supplied ({})",
            intent_path.display()
        ));
    }
    serde_json::from_value(value)
        .with_context(|| format!("failed to parse intent {}", intent_path.display()))
}

pub fn diff_intent_paths(base_path: &Path, candidate_path: &Path) -> Result<IntentDiff> {
    let base = intent_from_path(base_path)?;
    let candidate = intent_from_path(candidate_path)?;
    Ok(diff_intents(&base, &candidate))
}

pub fn diff_intents(base: &Intent, candidate: &Intent) -> IntentDiff {
    let base_net: BTreeSet<&String> = base.core.network.iter().collect();
    let cand_net: BTreeSet<&String> = candidate.core.network.iter().collect();
    let added_network: Vec<String> = cand_net
        .difference(&base_net)
        .map(|s| (*s).clone())
        .collect();
    let removed_network: Vec<String> = base_net
        .difference(&cand_net)
        .map(|s| (*s).clone())
        .collect();

    let base_env: BTreeSet<&String> = base.core.credentials.env.iter().collect();
    let cand_env: BTreeSet<&String> = candidate.core.credentials.env.iter().collect();
    let added_credentials_env: Vec<String> = cand_env
        .difference(&base_env)
        .map(|s| (*s).clone())
        .collect();

    let base_handles: BTreeSet<&String> = base.core.credentials.host_handles.iter().collect();
    let cand_handles: BTreeSet<&String> = candidate.core.credentials.host_handles.iter().collect();
    let added_host_handles: Vec<String> = cand_handles
        .difference(&base_handles)
        .map(|s| (*s).clone())
        .collect();

    let mut escalation_reasons = Vec::new();
    if candidate.core.effect > base.core.effect {
        escalation_reasons.push(format!(
            "effect escalated from {} to {}",
            base.core.effect, candidate.core.effect
        ));
    }
    if candidate.core.reversible > base.core.reversible {
        escalation_reasons.push(format!(
            "reversibility weakened from {} to {}",
            base.core.reversible, candidate.core.reversible
        ));
    }
    if !added_network.is_empty() {
        escalation_reasons.push(format!(
            "added network endpoints: [{}]",
            added_network.join(", ")
        ));
    }
    if !added_credentials_env.is_empty() {
        escalation_reasons.push(format!(
            "added credential env vars: [{}]",
            added_credentials_env.join(", ")
        ));
    }
    if !added_host_handles.is_empty() {
        escalation_reasons.push(format!(
            "added credential host handles: [{}]",
            added_host_handles.join(", ")
        ));
    }

    IntentDiff {
        schema_version: DIFF_SCHEMA_V1,
        base_tool: base.core.tool.clone(),
        candidate_tool: candidate.core.tool.clone(),
        base_command: base.core.command.clone(),
        candidate_command: candidate.core.command.clone(),
        effect_changed: base.core.effect != candidate.core.effect,
        base_effect: base.core.effect,
        candidate_effect: candidate.core.effect,
        reversible_changed: base.core.reversible != candidate.core.reversible,
        base_reversible: base.core.reversible,
        candidate_reversible: candidate.core.reversible,
        added_network,
        removed_network,
        added_credentials_env,
        added_host_handles,
        argv_changed: base.core.argv_hash != candidate.core.argv_hash,
        state_changed: base.core.state_fingerprint != candidate.core.state_fingerprint,
        risk_escalated: !escalation_reasons.is_empty(),
        escalation_reasons,
    }
}

pub fn attest_paths(
    intent_path: &Path,
    observed_path: &Path,
    public_key: Option<&str>,
    public_key_env: &str,
) -> Result<AttestationEvent> {
    let intent = intent_from_path_verified(intent_path, public_key, public_key_env)?;
    let observed = read_value(observed_path)
        .with_context(|| format!("failed to parse observed event {}", observed_path.display()))?;
    attest_observation(&intent, &observed)
}

pub fn attest_observation(intent: &Intent, observed: &Value) -> Result<AttestationEvent> {
    let observed = canonicalize_value(observed);
    let declared_network: BTreeSet<String> = intent.core.network.iter().cloned().collect();
    let mut observed_network = string_array_at(&observed, "network")?;
    let mut observed_processes = string_array_at(&observed, "processes")?;

    if let Some(connects) = observed.get("connect").and_then(Value::as_array) {
        for item in connects {
            if let Some(endpoint) = item.as_str() {
                observed_network.push(endpoint.to_string());
            } else if let Some(host) = item.get("host").and_then(Value::as_str)
                && let Some(port) = item.get("port").and_then(Value::as_u64)
            {
                observed_network.push(format!("{host}:{port}"));
            }
        }
    }
    if let Some(execs) = observed.get("exec").and_then(Value::as_array) {
        for item in execs {
            if let Some(proc_name) = item.as_str() {
                observed_processes.push(proc_basename(proc_name));
            } else if let Some(binary) = item.get("binary").and_then(Value::as_str) {
                observed_processes.push(proc_basename(binary));
            }
        }
    }

    let has_evidence = observed.get("network").is_some()
        || observed.get("processes").is_some()
        || observed.get("filesystem").is_some()
        || observed.get("connect").is_some()
        || observed.get("exec").is_some();

    let mut violations = Vec::new();
    for endpoint in &observed_network {
        if !declared_network.contains(endpoint) {
            violations.push(format!("observed undeclared network endpoint {endpoint}"));
        }
    }
    let allowed_procs: BTreeSet<String> = std::iter::once(intent.core.tool.clone())
        .chain(intent.core.subprocesses.iter().cloned())
        .collect();
    if !observed_processes.is_empty()
        && !observed_processes
            .iter()
            .any(|process| allowed_procs.contains(process))
    {
        violations.push(format!(
            "observed processes did not include {}",
            intent.core.tool
        ));
    }
    if intent.core.effect == Effect::Read
        && let Some(fs_writes) = observed
            .get("filesystem")
            .and_then(|fs| fs.get("write"))
            .and_then(Value::as_array)
    {
        for path in fs_writes.iter().filter_map(Value::as_str) {
            violations.push(format!(
                "observed filesystem write during read intent {path}"
            ));
        }
    }

    let verdict = if !has_evidence {
        AttestationVerdict::Unknown
    } else if violations.is_empty() {
        AttestationVerdict::Match
    } else {
        AttestationVerdict::Violation
    };

    Ok(AttestationEvent {
        schema_version: ATTESTATION_SCHEMA_V1.to_string(),
        tool: intent.core.tool.clone(),
        token: intent.token.clone(),
        observed,
        declared: json!({
            "command": intent.core.command,
            "effect": intent.core.effect,
            "reversible": intent.core.reversible,
            "idempotent": intent.core.idempotent,
            "argv_hash": intent.core.argv_hash,
            "env_hash": intent.core.env_hash,
            "credentials": intent.core.credentials,
            "credential_hash": intent.core.credential_hash,
            "state_fingerprint": intent.core.state_fingerprint,
            "network": intent.core.network,
        }),
        verdict,
        violations,
    })
}

/// Emit OCSF v1.3.0 Class `1007` (`Process Activity`, `type_uid = 100799` `Other`)
/// with compliant standard attributes and `enrichments` rather than dumping into `unmapped`.
pub fn to_ocsf_event(event: &AttestationEvent) -> Value {
    let (severity_id, status_id, status) = match event.verdict {
        AttestationVerdict::Match => (1, 1, "Success"),
        AttestationVerdict::Violation => (4, 2, "Failure"),
        AttestationVerdict::Unknown => (0, 0, "Unknown"),
    };
    let time_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let mut process = json!({
        "name": event.tool,
    });
    if let Some(cmd) = event.declared.get("command").and_then(Value::as_str) {
        process["cmd_line"] = json!(format!("{} {cmd}", event.tool));
    }

    json!({
        "metadata": {
            "version": "1.3.0",
            "product": {
                "name": "argstop",
                "vendor_name": "argstop",
            },
        },
        "time": time_ms,
        "category_uid": 1,
        "category_name": "System Activity",
        "class_uid": 1007,
        "class_name": "Process Activity",
        "type_uid": 100799,
        "activity_id": 99,
        "activity_name": "Other",
        "severity_id": severity_id,
        "status_id": status_id,
        "status": status,
        "process": process,
        "enrichments": [
            {
                "name": "argstop.attestation",
                "value": event.schema_version,
                "data": {
                    "token": event.token,
                    "verdict": event.verdict,
                    "violations": event.violations,
                    "declared": event.declared,
                    "observed": event.observed,
                }
            }
        ],
    })
}

pub fn monitor_telemetry(
    intents_dir: &Path,
    observer_log: &Path,
    covered_tools: &BTreeSet<String>,
    public_key: Option<&str>,
    public_key_env: &str,
) -> Result<(MonitorReport, i32)> {
    let mut by_id: HashMap<String, Intent> = HashMap::new();
    let mut files: Vec<PathBuf> = std::fs::read_dir(intents_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    files.sort();
    for path in files {
        let intent = intent_from_path_verified(&path, public_key, public_key_env)?;
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            by_id.insert(stem.to_string(), intent.clone());
        }
        if let Ok(digest) = intent_core_digest(&intent.core) {
            by_id.insert(digest, intent.clone());
        }
        by_id.insert(intent.token.clone(), intent);
    }

    #[derive(Default)]
    struct Bucket {
        exec: Vec<Value>,
        connect: Vec<Value>,
        writes: Vec<Value>,
    }

    let mut grouped: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut violations: Vec<Value> = Vec::new();
    let log_raw = std::fs::read_to_string(observer_log)?;
    for (idx, line) in log_raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: Value = serde_json::from_str(trimmed)
            .with_context(|| format!("invalid observer NDJSON on line {}", idx + 1))?;
        let kind = ev.get("event").and_then(Value::as_str).unwrap_or_default();
        let intent_id = ev
            .get("intent_id")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        match kind {
            "execve" => {
                let binary = ev
                    .get("binary")
                    .or_else(|| ev.get("tool"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let tool_name = proc_basename(binary);
                if covered_tools.contains(&tool_name)
                    && intent_id.as_ref().is_none_or(|id| !by_id.contains_key(id))
                {
                    violations.push(json!({
                        "type": "unmediated_execve",
                        "line": idx + 1,
                        "tool": tool_name,
                        "binary": binary,
                        "intent_id": intent_id,
                    }));
                    continue;
                }
                if let Some(id) = intent_id
                    && by_id.contains_key(&id)
                {
                    grouped
                        .entry(id)
                        .or_default()
                        .exec
                        .push(json!({"binary": binary}));
                }
            }
            "connect" => {
                if let Some(id) = intent_id
                    && by_id.contains_key(&id)
                {
                    grouped.entry(id).or_default().connect.push(json!({
                        "host": ev.get("host"),
                        "port": ev.get("port"),
                    }));
                }
            }
            "write" => {
                if let Some(id) = intent_id
                    && by_id.contains_key(&id)
                    && let Some(path) = ev.get("path")
                {
                    grouped.entry(id).or_default().writes.push(path.clone());
                }
            }
            _ => {}
        }
    }

    let checked_intents = grouped.len();
    for (intent_id, bucket) in grouped {
        let intent = &by_id[&intent_id];
        let observed = json!({
            "exec": bucket.exec,
            "connect": bucket.connect,
            "filesystem": { "write": bucket.writes },
        });
        let event = attest_observation(intent, &observed)?;
        let ocsf = to_ocsf_event(&event);
        if ocsf.get("status_id").and_then(Value::as_u64) == Some(2) || !event.violations.is_empty()
        {
            violations.push(json!({
                "type": "attest_violation",
                "intent_id": intent_id,
                "status": ocsf.get("status"),
                "violations": event.violations,
            }));
        }
    }

    let clean = violations.is_empty();
    let report = MonitorReport {
        schema_version: MONITOR_SCHEMA_V1,
        status: if clean { "ok" } else { "violations_detected" },
        checked_intents,
        violations,
    };
    Ok((report, if clean { 0 } else { 1 }))
}

/// Construct an in-toto Statement v1 where `subject[0]` names the actual target
/// artifact (binary pin digest on Contract/Intent when present, or the canonical artifact)
/// rather than duplicating the predicate hash blindly when a binary subject exists.
fn build_in_toto_statement_bytes(
    payload: &Value,
    fallback_subject_name: &str,
    payload_type: Option<&str>,
) -> Result<Vec<u8>> {
    let canonical_payload = canonicalize_value(payload);
    let predicate_sha256 = sha256_hex(&canonical_json_bytes(&canonical_payload)?);
    let inferred_type = payload_type
        .map(ToString::to_string)
        .unwrap_or_else(|| infer_payload_type(&canonical_payload));

    let subject = if let Some(bin_sha) = canonical_payload
        .get("binary")
        .and_then(|b| b.get("sha256"))
        .and_then(Value::as_str)
    {
        let tool_name = canonical_payload
            .get("tool")
            .and_then(Value::as_str)
            .unwrap_or(fallback_subject_name);
        json!([
            {
                "name": tool_name,
                "digest": { "sha256": bin_sha },
            },
            {
                "name": fallback_subject_name,
                "digest": { "sha256": predicate_sha256 },
            }
        ])
    } else if let Some(tool_name) = canonical_payload.get("tool").and_then(Value::as_str)
        && canonical_payload.get("commands").is_some()
    {
        let mut subjects = vec![json!({
            "name": format!("{tool_name}.contract"),
            "digest": { "sha256": predicate_sha256 },
        })];
        if let Some(pins) = canonical_payload
            .get("binary_sha256")
            .and_then(Value::as_object)
        {
            for (plat, sha) in pins {
                if let Some(s) = sha.as_str() {
                    subjects.push(json!({
                        "name": format!("{tool_name}:{plat}"),
                        "digest": { "sha256": s },
                    }));
                }
            }
        }
        Value::Array(subjects)
    } else {
        json!([{
            "name": fallback_subject_name,
            "digest": { "sha256": predicate_sha256 },
        }])
    };

    let predicate_type = if inferred_type.starts_with("https://") {
        inferred_type
    } else {
        format!("https://argstop.dev/predicates/{inferred_type}")
    };

    let statement = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subject,
        "predicateType": predicate_type,
        "predicate": canonical_payload,
    });
    canonical_json_bytes(&statement)
}

fn validate_in_toto_statement(
    statement: &Value,
    key_id: &str,
    payload_type: &str,
) -> Result<VerifyReport> {
    if statement.get("_type").and_then(Value::as_str) != Some(IN_TOTO_STATEMENT_TYPE) {
        return Err(anyhow!("in-toto statement _type is invalid"));
    }
    let predicate = statement
        .get("predicate")
        .ok_or_else(|| anyhow!("in-toto statement missing predicate"))?;
    let subjects = statement
        .get("subject")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| anyhow!("in-toto statement missing subject entries"))?;

    let mut primary_name = String::new();
    for (idx, subj) in subjects.iter().enumerate() {
        let name = subj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("in-toto subject[{idx}] missing name"))?;
        if idx == 0 {
            primary_name = name.to_string();
        }
        let sha = subj
            .get("digest")
            .and_then(|d| d.get("sha256"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("in-toto subject[{idx}] missing digest.sha256"))?;
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(anyhow!("in-toto subject[{idx}].digest.sha256 is invalid"));
        }
    }

    let actual_digest = sha256_hex(&canonical_json_bytes(predicate)?);
    // If an artifact digest entry (not a pure binary pin) matches the predicate filename/contract,
    // verify its digest matches actual predicate digest.
    for subj in subjects {
        let name = subj.get("name").and_then(Value::as_str).unwrap_or("");
        if (name.ends_with(".json") || name.ends_with(".yaml") || name.ends_with(".contract"))
            && let Some(expected) = subj
                .get("digest")
                .and_then(|d| d.get("sha256"))
                .and_then(Value::as_str)
            && expected != actual_digest
        {
            return Err(anyhow!(
                "in-toto predicate sha256 digest mismatch for `{name}`"
            ));
        }
    }

    Ok(VerifyReport {
        status: "ok",
        payload_type: payload_type.to_string(),
        key_id: key_id.to_string(),
        payload_sha256: actual_digest,
        subject_name: primary_name,
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_ed25519_key_bytes(key_env: &str, key_file: Option<&Path>) -> Result<[u8; 32]> {
    let raw = if let Some(path) = key_file {
        std::fs::read_to_string(path)
            .with_context(|| format!("failed to read Ed25519 key file {}", path.display()))?
    } else {
        std::env::var(key_env).with_context(|| format!("{key_env} is not set"))?
    };
    decode_hex_32(raw.trim(), "Ed25519 private key")
}

fn load_keyring_or_pubkey(
    public_key: Option<&str>,
    public_key_env: &str,
) -> Result<Vec<KeyringEntry>> {
    let raw = if let Some(input) = public_key {
        let as_path = Path::new(input);
        if as_path.exists() {
            std::fs::read_to_string(as_path)
                .with_context(|| format!("failed to read public key file {}", as_path.display()))?
        } else {
            input.to_string()
        }
    } else {
        std::env::var(public_key_env).with_context(|| {
            format!(
                "neither --public-key nor {public_key_env} is set for Ed25519 DSSE verification"
            )
        })?
    };
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && let Ok(kf) = serde_json::from_str::<KeyringFile>(trimmed)
    {
        return Ok(kf.keys);
    }
    decode_hex_32(trimmed, "Ed25519 public key")?;
    Ok(vec![KeyringEntry {
        keyid: "*".to_string(),
        public_key: trimmed.to_string(),
        not_before: None,
        not_after: None,
        revoked: false,
    }])
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err(anyhow!("invalid base64 length"));
    }
    let val = |b: u8| -> Result<u32> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(anyhow!("invalid base64 character")),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        let c = if c_pad { 0 } else { val(chunk[2])? };
        let d = if d_pad { 0 } else { val(chunk[3])? };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if !c_pad {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !d_pad {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn infer_payload_type(payload: &Value) -> String {
    if let Some(schema_version) = payload.get("schema_version").and_then(Value::as_str) {
        return schema_version.to_string();
    }
    if payload.get("version").and_then(Value::as_u64) == Some(1)
        && payload.get("network_policies").is_some()
    {
        return "https://argstop.dev/openshell/v1".to_string();
    }
    "https://argstop.dev/artifact/v1".to_string()
}

fn proc_basename(value: &str) -> String {
    Path::new(value)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| value.to_string())
}

fn read_value(path: &Path) -> Result<Value> {
    let contents = std::fs::read_to_string(path)?;
    serde_json::from_str(&contents)
        .or_else(|_| serde_yaml_ng::from_str(&contents))
        .with_context(|| format!("failed to parse JSON or YAML {}", path.display()))
}

fn string_array_at(value: &Value, key: &str) -> Result<Vec<String>> {
    let Some(items) = value.get(key) else {
        return Ok(Vec::new());
    };
    let arr = items
        .as_array()
        .ok_or_else(|| anyhow!("observed.{key} must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| anyhow!("observed.{key} items must be strings"))?;
        out.push(s.to_string());
    }
    Ok(out)
}
