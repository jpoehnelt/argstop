use crate::contract::{ApprovalGrant, IntentCore, KeyringEntry};
use anyhow::{Context, Result, anyhow};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

pub const APPROVAL_DOMAIN_V1: &str = "argstop.approval.v1:";

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn generate_nonce_hex() -> Result<String> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).map_err(|err| anyhow!("CSPRNG failed: {err}"))?;
    Ok(hex::encode(buf))
}

pub fn decode_hex_32(input: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(input).with_context(|| format!("{label} must be 64 hex characters"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes (64 hex characters)"))
}

pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&canonicalize_value(value))?)
}

pub fn intent_core_digest(core: &IntentCore) -> Result<String> {
    let value = serde_json::to_value(core)?;
    Ok(sha256_hex(&canonical_json_bytes(&value)?))
}

/// RFC 8785 (JCS) canonical object key ordering by UTF-16 code units.
pub fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut output = Map::new();
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            for key in keys {
                output.insert(key.clone(), canonicalize_value(&map[key]));
            }
            Value::Object(output)
        }
        other => other.clone(),
    }
}

/// Sign an `ApprovalGrant` into `v1.<b64url(payload)>.<b64url(ed25519_sig)>`.
pub fn sign_approval_grant(private_key: &[u8; 32], grant: &ApprovalGrant) -> Result<String> {
    let payload_bytes = canonical_json_bytes(&serde_json::to_value(grant)?)?;
    let payload_b64 = base64url_encode(&payload_bytes);
    let signing_input = format!("{APPROVAL_DOMAIN_V1}{payload_b64}");
    let signing_key = SigningKey::from_bytes(private_key);
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = base64url_encode(&sig.to_bytes());
    Ok(format!("v1.{payload_b64}.{sig_b64}"))
}

/// Verify `v1.<b64url(payload)>.<b64url(ed25519_sig)>` against the active keyring,
/// `expected_intent_sha256`, optional single-request `expected_nonce`, and current time.
pub fn verify_approval_grant(
    token: &str,
    expected_intent_sha256: &str,
    expected_nonce: Option<&str>,
    keyring: &[KeyringEntry],
    now_secs: u64,
) -> Result<ApprovalGrant> {
    let mut parts = token.trim().split('.');
    let Some(version) = parts.next() else {
        return Err(anyhow!("empty approval grant"));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(anyhow!("malformed approval grant (missing payload)"));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(anyhow!("malformed approval grant (missing signature)"));
    };
    if parts.next().is_some() || version != "v1" {
        return Err(anyhow!("unsupported approval grant format"));
    }

    let payload_bytes = base64url_decode(payload_b64)?;
    let grant: ApprovalGrant =
        serde_json::from_slice(&payload_bytes).context("invalid ApprovalGrant payload")?;
    if grant.v != 1 || grant.max_uses == 0 {
        return Err(anyhow!("invalid ApprovalGrant version or max_uses"));
    }
    if grant.intent_sha256 != expected_intent_sha256 {
        return Err(anyhow!("ApprovalGrant intent_sha256 mismatch"));
    }
    if let Some(nonce) = expected_nonce
        && grant.nonce != nonce
    {
        return Err(anyhow!("ApprovalGrant nonce mismatch"));
    }
    if grant.iat > grant.exp || now_secs < grant.iat || now_secs > grant.exp {
        return Err(anyhow!("ApprovalGrant expired or not yet valid"));
    }

    let sig_raw = base64url_decode(sig_b64)?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| anyhow!("Ed25519 approval signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let signing_input = format!("{APPROVAL_DOMAIN_V1}{payload_b64}");

    let mut matching = keyring.iter().filter(|k| k.keyid == grant.keyid).peekable();
    let candidates: Vec<&KeyringEntry> = if matching.peek().is_some() {
        matching.collect()
    } else {
        keyring.iter().filter(|k| k.keyid == "*").collect()
    };

    if candidates.is_empty() {
        return Err(anyhow!("unknown approval keyid `{}`", grant.keyid));
    }

    for entry in candidates {
        if entry.revoked {
            continue;
        }
        if entry.not_before.is_some_and(|nb| now_secs < nb) {
            continue;
        }
        if entry.not_after.is_some_and(|na| now_secs > na) {
            continue;
        }
        let Ok(pk) = decode_hex_32(entry.public_key.trim(), "keyring public key") else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
            continue;
        };
        if vk.verify(signing_input.as_bytes(), &sig).is_ok() {
            return Ok(grant);
        }
    }

    Err(anyhow!(
        "ApprovalGrant Ed25519 signature verification failed"
    ))
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(B64URL_ALPHABET[b0 >> 2] as char);
        out.push(B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(B64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_ALPHABET[b2 & 0x3f] as char);
        }
    }
    out
}

pub fn base64url_decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.trim_end_matches('=').as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(anyhow!("invalid base64url length"));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (idx, ch) in chunk.iter().enumerate() {
            vals[idx] = match ch {
                b'A'..=b'Z' => ch - b'A',
                b'a'..=b'z' => ch - b'a' + 26,
                b'0'..=b'9' => ch - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err(anyhow!("invalid base64url byte")),
            };
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if chunk.len() > 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if chunk.len() > 3 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_700_000_000;

    fn test_keypair(seed: u8) -> ([u8; 32], String) {
        let sk = [seed; 32];
        let vk = SigningKey::from_bytes(&sk).verifying_key();
        (sk, hex::encode(vk.to_bytes()))
    }

    fn base_grant(keyid: &str) -> ApprovalGrant {
        ApprovalGrant {
            v: 1,
            keyid: keyid.to_string(),
            intent_sha256: "a".repeat(64),
            nonce: "00112233445566778899aabbccddeeff".to_string(),
            iat: NOW - 10,
            exp: NOW + 60,
            max_uses: 1,
        }
    }

    #[test]
    fn verify_approval_grant_covers_full_validity_and_keyring_matrix() {
        let (sk, pk_hex) = test_keypair(7);
        let (other_sk, _) = test_keypair(9);
        let keyring = [KeyringEntry {
            keyid: "k1".to_string(),
            public_key: pk_hex.clone(),
            not_before: None,
            not_after: None,
            revoked: false,
        }];
        let expected_digest = "a".repeat(64);
        let expected_nonce = "00112233445566778899aabbccddeeff";

        let valid = sign_approval_grant(&sk, &base_grant("k1")).unwrap();
        let verified = verify_approval_grant(
            &valid,
            &expected_digest,
            Some(expected_nonce),
            &keyring,
            NOW,
        )
        .unwrap();
        assert_eq!(verified.keyid, "k1");

        // Future iat must fail closed.
        let mut future_iat = base_grant("k1");
        future_iat.iat = NOW + 10;
        future_iat.exp = NOW + 60;
        let tok = sign_approval_grant(&sk, &future_iat).unwrap();
        assert!(
            verify_approval_grant(&tok, &expected_digest, Some(expected_nonce), &keyring, NOW)
                .is_err()
        );

        // Expired grant must fail closed.
        let mut expired = base_grant("k1");
        expired.iat = NOW - 60;
        expired.exp = NOW - 1;
        let tok = sign_approval_grant(&sk, &expired).unwrap();
        assert!(
            verify_approval_grant(&tok, &expected_digest, Some(expected_nonce), &keyring, NOW)
                .is_err()
        );

        // Inverted window (iat > exp) must fail closed.
        let mut inverted = base_grant("k1");
        inverted.iat = NOW + 10;
        inverted.exp = NOW + 5;
        let tok = sign_approval_grant(&sk, &inverted).unwrap();
        assert!(
            verify_approval_grant(&tok, &expected_digest, Some(expected_nonce), &keyring, NOW)
                .is_err()
        );

        // max_uses == 0 and v != 1 must fail closed.
        let mut zero_uses = base_grant("k1");
        zero_uses.max_uses = 0;
        let tok = sign_approval_grant(&sk, &zero_uses).unwrap();
        assert!(
            verify_approval_grant(&tok, &expected_digest, Some(expected_nonce), &keyring, NOW)
                .is_err()
        );

        let mut bad_ver = base_grant("k1");
        bad_ver.v = 2;
        let tok = sign_approval_grant(&sk, &bad_ver).unwrap();
        assert!(
            verify_approval_grant(&tok, &expected_digest, Some(expected_nonce), &keyring, NOW)
                .is_err()
        );

        // Wrong digest and wrong nonce must fail closed.
        assert!(
            verify_approval_grant(&valid, &"b".repeat(64), Some(expected_nonce), &keyring, NOW)
                .is_err()
        );
        assert!(
            verify_approval_grant(
                &valid,
                &expected_digest,
                Some("ffffffffffffffffffffffffffffffff"),
                &keyring,
                NOW
            )
            .is_err()
        );

        // Wrong signing key, flipped signature byte, and tampered payload must fail closed.
        let wrong_sig = sign_approval_grant(&other_sk, &base_grant("k1")).unwrap();
        assert!(
            verify_approval_grant(
                &wrong_sig,
                &expected_digest,
                Some(expected_nonce),
                &keyring,
                NOW
            )
            .is_err()
        );

        let parts: Vec<&str> = valid.split('.').collect();
        let mut sig_bytes = base64url_decode(parts[2]).unwrap();
        sig_bytes[0] ^= 0x01;
        let flipped = format!("{}.{}.{}", parts[0], parts[1], base64url_encode(&sig_bytes));
        assert!(
            verify_approval_grant(
                &flipped,
                &expected_digest,
                Some(expected_nonce),
                &keyring,
                NOW
            )
            .is_err()
        );

        let mut tampered_grant = base_grant("k1");
        tampered_grant.max_uses = 99;
        let tampered_payload = base64url_encode(
            &canonical_json_bytes(&serde_json::to_value(tampered_grant).unwrap()).unwrap(),
        );
        let tampered = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
        assert!(
            verify_approval_grant(
                &tampered,
                &expected_digest,
                Some(expected_nonce),
                &keyring,
                NOW
            )
            .is_err()
        );

        // Unknown keyid fails unless wildcard "*" matches.
        let unknown_key_tok = sign_approval_grant(&sk, &base_grant("other-id")).unwrap();
        assert!(
            verify_approval_grant(
                &unknown_key_tok,
                &expected_digest,
                Some(expected_nonce),
                &keyring,
                NOW
            )
            .is_err()
        );

        let wildcard_ring = [KeyringEntry {
            keyid: "*".to_string(),
            public_key: pk_hex.clone(),
            not_before: None,
            not_after: None,
            revoked: false,
        }];
        assert!(
            verify_approval_grant(
                &unknown_key_tok,
                &expected_digest,
                Some(expected_nonce),
                &wildcard_ring,
                NOW
            )
            .is_ok()
        );

        // Revoked, not_before > NOW, and not_after < NOW must fail closed.
        let revoked_ring = [KeyringEntry {
            keyid: "k1".to_string(),
            public_key: pk_hex.clone(),
            not_before: None,
            not_after: None,
            revoked: true,
        }];
        assert!(
            verify_approval_grant(
                &valid,
                &expected_digest,
                Some(expected_nonce),
                &revoked_ring,
                NOW
            )
            .is_err()
        );

        let not_yet_ring = [KeyringEntry {
            keyid: "k1".to_string(),
            public_key: pk_hex.clone(),
            not_before: Some(NOW + 1),
            not_after: None,
            revoked: false,
        }];
        assert!(
            verify_approval_grant(
                &valid,
                &expected_digest,
                Some(expected_nonce),
                &not_yet_ring,
                NOW
            )
            .is_err()
        );

        let ended_ring = [KeyringEntry {
            keyid: "k1".to_string(),
            public_key: pk_hex,
            not_before: None,
            not_after: Some(NOW - 1),
            revoked: false,
        }];
        assert!(
            verify_approval_grant(
                &valid,
                &expected_digest,
                Some(expected_nonce),
                &ended_ring,
                NOW
            )
            .is_err()
        );
    }

    #[test]
    fn base64url_roundtrips_all_lengths_and_rejects_invalid_inputs() {
        for len in 0..=64 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let enc = base64url_encode(&data);
            assert_eq!(base64url_decode(&enc).unwrap(), data);
        }
        assert!(base64url_decode("a").is_err());
        assert!(base64url_decode("ab+d").is_err());
    }

    #[test]
    fn canonical_json_is_order_independent_and_idempotent() {
        let mut m1 = Map::new();
        m1.insert("z".to_string(), json!(1));
        m1.insert("a".to_string(), json!({"y": 2, "b": 3}));
        let mut m2 = Map::new();
        m2.insert("a".to_string(), json!({"b": 3, "y": 2}));
        m2.insert("z".to_string(), json!(1));
        let v1 = Value::Object(m1);
        let v2 = Value::Object(m2);
        assert_eq!(
            canonical_json_bytes(&v1).unwrap(),
            canonical_json_bytes(&v2).unwrap()
        );
        let once = canonicalize_value(&v1);
        let twice = canonicalize_value(&once);
        assert_eq!(once, twice);
    }
}
