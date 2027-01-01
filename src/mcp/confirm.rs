//! Stage M1: Ephemeral HMAC-SHA256 Dry-Run Safety Protocol (`confirm_token`).
//!
//! Wire format: `pvec1.<base64url_payload>.<base64url_hmac_sha256>`
//! Binds: `v1 | tool | sha256(canonical_sorted_json(args_without_dry_run_and_confirm_token))
//!         | caller_id | caller_scope | cluster_id | exp_unix_secs | nonce16`
//! Single-use replay table (`DashMap`) + constant-time HMAC verification via `ring`.

use crate::mcp::tokens::McpScope;
use crate::mcp::{decode_base64url_nopad, encode_base64url_nopad, now_unix_secs};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use ring::digest::{SHA256, digest};
use ring::hmac::{HMAC_SHA256, Key, sign, verify as hmac_verify};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const CONFIRM_TOKEN_TTL_SECS: u64 = 300;
pub const CONFIRM_TOKEN_PREFIX: &str = "pvec1";
const MAX_NONCES_BEFORE_PRUNE: usize = 4096;
const MAX_CONSUMED_NONCES_HARD_CAP: usize = 16_384;

pub const ERR_CONFIRMATION_REQUIRED: &str = "CONFIRMATION_REQUIRED";
pub const ERR_CONFIRM_TOKEN_INVALID: &str = "CONFIRM_TOKEN_INVALID";
pub const ERR_CONFIRM_TOKEN_EXPIRED: &str = "CONFIRM_TOKEN_EXPIRED";
pub const ERR_CONFIRM_TOKEN_REPLAYED: &str = "CONFIRM_TOKEN_REPLAYED";
pub const ERR_SCOPE_INSUFFICIENT: &str = "SCOPE_INSUFFICIENT";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmError {
    pub code: &'static str,
    pub message: String,
}

impl ConfirmError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConfirmPayload {
    args_sha256: String,
    caller_id: String,
    caller_scope: String,
    cluster_id: String,
    exp: u64,
    nonce: String,
    tool: String,
    v: String,
}

#[derive(Debug, Clone)]
pub struct MintedConfirmToken {
    pub token: String,
    pub expires_in_secs: u64,
}

pub struct ConfirmTokenManager {
    hmac_key: Key,
    rng: SystemRandom,
    consumed_nonces: DashMap<String, u64>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for ConfirmTokenManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfirmTokenManager {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(now_unix_secs))
    }

    pub fn with_clock(clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        let rng = SystemRandom::new();
        let mut key_bytes = [0u8; 32];
        rng.fill(&mut key_bytes)
            .expect("OS CSPRNG must provide 256-bit HMAC key");
        let hmac_key = Key::new(HMAC_SHA256, &key_bytes);
        Self {
            hmac_key,
            rng,
            consumed_nonces: DashMap::new(),
            clock,
        }
    }

    fn now_secs(&self) -> u64 {
        (self.clock)()
    }

    /// Mints a short-lived (`<= 300s`), caller- and argument-bound HMAC-SHA256 `confirm_token`.
    /// Read-only callers NEVER mint confirmation tokens.
    pub fn mint(
        &self,
        tool: &str,
        args: &serde_json::Value,
        caller_id: &str,
        caller_scope: McpScope,
        cluster_id: &str,
    ) -> Result<MintedConfirmToken, ConfirmError> {
        if caller_scope == McpScope::Read {
            return Err(ConfirmError::new(
                ERR_SCOPE_INSUFFICIENT,
                "Read-only scope cannot mint confirmation tokens or execute mutations",
            ));
        }

        let mut nonce_bytes = [0u8; 16];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| ConfirmError::new(ERR_CONFIRM_TOKEN_INVALID, "OS CSPRNG failure"))?;
        let now = self.now_secs();
        let exp = now.saturating_add(CONFIRM_TOKEN_TTL_SECS);
        let payload = ConfirmPayload {
            args_sha256: canonical_args_sha256(args),
            caller_id: caller_id.to_string(),
            caller_scope: caller_scope.as_str().to_string(),
            cluster_id: cluster_id.to_string(),
            exp,
            nonce: hex::encode(nonce_bytes),
            tool: tool.to_string(),
            v: "v1".to_string(),
        };

        let payload_json = serde_json::to_vec(&payload).map_err(|_| {
            ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "failed to encode confirm payload",
            )
        })?;
        let payload_b64 = encode_base64url_nopad(&payload_json);
        let signing_input = format!("{CONFIRM_TOKEN_PREFIX}.{payload_b64}");
        let tag = sign(&self.hmac_key, signing_input.as_bytes());
        let hmac_b64 = encode_base64url_nopad(tag.as_ref());

        Ok(MintedConfirmToken {
            token: format!("{signing_input}.{hmac_b64}"),
            expires_in_secs: CONFIRM_TOKEN_TTL_SECS,
        })
    }

    /// Verifies and consumes a single-use `confirm_token` for `dry_run: false` execution.
    pub fn verify_and_consume(
        &self,
        token_opt: Option<&str>,
        tool: &str,
        args: &serde_json::Value,
        caller_id: &str,
        caller_scope: McpScope,
        cluster_id: &str,
    ) -> Result<(), ConfirmError> {
        if caller_scope == McpScope::Read {
            return Err(ConfirmError::new(
                ERR_SCOPE_INSUFFICIENT,
                "Read-only scope cannot execute mutations",
            ));
        }

        let Some(raw_token) = token_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(ConfirmError::new(
                ERR_CONFIRMATION_REQUIRED,
                format!(
                    "Destructive tool '{tool}' requires a valid server-issued confirm_token from a prior dry_run=true call"
                ),
            ));
        };

        let mut parts = raw_token.split('.');
        let (Some(prefix), Some(payload_b64), Some(hmac_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "Malformed confirm_token structure",
            ));
        };
        if prefix != CONFIRM_TOKEN_PREFIX || payload_b64.is_empty() || hmac_b64.is_empty() {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "Invalid confirm_token prefix or segments",
            ));
        }

        let provided_hmac = decode_base64url_nopad(hmac_b64).map_err(|_| {
            ConfirmError::new(ERR_CONFIRM_TOKEN_INVALID, "Invalid confirm_token encoding")
        })?;
        if provided_hmac.len() != 32 || encode_base64url_nopad(&provided_hmac) != hmac_b64 {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "Non-canonical confirm_token signature encoding",
            ));
        }
        let signing_input = format!("{prefix}.{payload_b64}");
        if hmac_verify(&self.hmac_key, signing_input.as_bytes(), &provided_hmac).is_err() {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "confirm_token signature verification failed",
            ));
        }

        let payload_bytes = decode_base64url_nopad(payload_b64).map_err(|_| {
            ConfirmError::new(ERR_CONFIRM_TOKEN_INVALID, "Invalid confirm_token payload")
        })?;
        if encode_base64url_nopad(&payload_bytes) != payload_b64 {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "Non-canonical confirm_token payload encoding",
            ));
        }
        let payload: ConfirmPayload = serde_json::from_slice(&payload_bytes).map_err(|_| {
            ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "Corrupt confirm_token payload JSON",
            )
        })?;

        if payload.v != "v1" || payload.nonce.len() != 32 {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "Unsupported confirm_token version or nonce",
            ));
        }

        let expected_args_hash = canonical_args_sha256(args);
        if payload.tool != tool
            || payload.args_sha256 != expected_args_hash
            || payload.caller_id != caller_id
            || payload.caller_scope != caller_scope.as_str()
            || payload.cluster_id != cluster_id
        {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_INVALID,
                "confirm_token does not match tool, arguments, cluster, or caller identity/scope",
            ));
        }

        let now = self.now_secs();
        if now > payload.exp {
            return Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_EXPIRED,
                "confirm_token has expired; run dry_run=true again to mint a fresh token",
            ));
        }

        if self.consumed_nonces.len() >= MAX_NONCES_BEFORE_PRUNE {
            self.consumed_nonces.retain(|_, exp| *exp >= now);
        }
        let at_hard_cap = self.consumed_nonces.len() >= MAX_CONSUMED_NONCES_HARD_CAP;

        match self.consumed_nonces.entry(payload.nonce) {
            Entry::Occupied(_) => Err(ConfirmError::new(
                ERR_CONFIRM_TOKEN_REPLAYED,
                "confirm_token has already been used (single-use replay rejected)",
            )),
            Entry::Vacant(vacant) => {
                if at_hard_cap {
                    return Err(ConfirmError::new(
                        ERR_CONFIRM_TOKEN_INVALID,
                        "confirmation replay table at capacity; retry after pending tokens expire",
                    ));
                }
                vacant.insert(payload.exp);
                Ok(())
            }
        }
    }
}

/// Computes SHA-256 hex digest over canonical sorted JSON of tool arguments with
/// `dry_run` and `confirm_token` removed at the top level.
pub fn canonical_args_sha256(args: &serde_json::Value) -> String {
    let mut cleaned = match args {
        serde_json::Value::Object(map) => {
            let mut m = serde_json::Map::new();
            for (k, v) in map {
                if k == "dry_run" || k == "confirm_token" {
                    continue;
                }
                m.insert(k.clone(), v.clone());
            }
            serde_json::Value::Object(m)
        }
        other => other.clone(),
    };
    cleaned = canonicalize_value(cleaned);
    let mut buf = String::new();
    write_canonical_json(&cleaned, &mut buf);
    hex::encode(digest(&SHA256, buf.as_bytes()).as_ref())
}

fn canonicalize_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(canonicalize_value).collect())
        }
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<String, serde_json::Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        other => other,
    }
}

fn write_canonical_json(val: &serde_json::Value, out: &mut String) {
    match val {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => {
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()));
        }
        serde_json::Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&String, &serde_json::Value> = map.iter().collect();
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn confirm_token_binding_tamper_expiry_replay_and_read_scope_block() {
        let now = Arc::new(AtomicU64::new(1_767_000_000));
        let reader = Arc::clone(&now);
        let mgr = ConfirmTokenManager::with_clock(Arc::new(move || reader.load(Ordering::Acquire)));

        let args = serde_json::json!({
            "vmid": 103,
            "node": "pve-02",
            "guest_type": "qemu",
            "dry_run": true
        });
        let args_reordered = serde_json::json!({
            "guest_type": "qemu",
            "node": "pve-02",
            "vmid": 103,
            "dry_run": false,
            "confirm_token": "ignored-for-hash"
        });
        assert_eq!(
            canonical_args_sha256(&args),
            canonical_args_sha256(&args_reordered)
        );

        // Read scope cannot mint
        let read_err = mgr
            .mint(
                "delete_guest",
                &args,
                "tok_read",
                McpScope::Read,
                "prod-dc1",
            )
            .unwrap_err();
        assert_eq!(read_err.code, ERR_SCOPE_INSUFFICIENT);

        // Missing token -> CONFIRMATION_REQUIRED
        let missing_err = mgr
            .verify_and_consume(
                None,
                "delete_guest",
                &args_reordered,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err();
        assert_eq!(missing_err.code, ERR_CONFIRMATION_REQUIRED);

        // Mint valid token
        let minted = mgr
            .mint(
                "delete_guest",
                &args,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap();
        assert!(minted.token.starts_with("pvec1."));
        assert_eq!(minted.expires_in_secs, CONFIRM_TOKEN_TTL_SECS);

        // Tampered HMAC rejected
        let mut tampered = minted.token.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(
            mgr.verify_and_consume(
                Some(&tampered),
                "delete_guest",
                &args_reordered,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );

        // Wrong vmid rejected
        let other_vm = serde_json::json!({ "vmid": 102, "node": "pve-02", "guest_type": "qemu" });
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "delete_guest",
                &other_vm,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );

        // Wrong tool / caller / scope / cluster rejected
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "guest_power",
                &args_reordered,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "delete_guest",
                &args_reordered,
                "tok_other",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "delete_guest",
                &args_reordered,
                "tok_admin",
                McpScope::Operator,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "delete_guest",
                &args_reordered,
                "tok_admin",
                McpScope::Admin,
                "edge-vn",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );

        // Valid verify succeeds once, then replay fails
        mgr.verify_and_consume(
            Some(&minted.token),
            "delete_guest",
            &args_reordered,
            "tok_admin",
            McpScope::Admin,
            "prod-dc1",
        )
        .unwrap();
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "delete_guest",
                &args_reordered,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_REPLAYED
        );

        // Expiry check
        let minted2 = mgr
            .mint(
                "delete_guest",
                &args,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap();
        now.store(
            1_767_000_000 + CONFIRM_TOKEN_TTL_SECS + 1,
            Ordering::Release,
        );
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted2.token),
                "delete_guest",
                &args_reordered,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_EXPIRED
        );
    }

    #[test]
    fn confirm_token_rejects_non_canonical_base64_and_extra_json_keys() {
        let now = Arc::new(AtomicU64::new(1_767_000_000));
        let reader = Arc::clone(&now);
        let mgr = ConfirmTokenManager::with_clock(Arc::new(move || reader.load(Ordering::Acquire)));

        let args = serde_json::json!({
            "vmid": 100,
            "nested": { "a": 1, "b": "x" },
            "dry_run": true
        });
        let minted = mgr
            .mint(
                "update_guest_resources",
                &args,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap();

        // Extra top-level argument must invalidate canonical args hash
        let with_extra = serde_json::json!({
            "vmid": 100,
            "nested": { "b": "x", "a": 1 },
            "force": true,
            "dry_run": false
        });
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "update_guest_resources",
                &with_extra,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );

        // Modified nested argument must invalidate canonical args hash
        let with_nested_mod = serde_json::json!({
            "vmid": 100,
            "nested": { "a": 2, "b": "x" },
            "dry_run": false
        });
        assert_eq!(
            mgr.verify_and_consume(
                Some(&minted.token),
                "update_guest_resources",
                &with_nested_mod,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );

        // Non-canonical trailing base64url padding bits on 32-byte HMAC (43 chars; last char has 2 low padding bits)
        let parts: Vec<&str> = minted.token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let hmac_b64 = parts[2];
        let last_ch = hmac_b64.chars().last().unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let idx = alphabet.find(last_ch).unwrap();
        let non_canon_idx = idx ^ 0x01; // flip lowest unused padding bit
        let non_canon_ch = alphabet.as_bytes()[non_canon_idx] as char;
        let non_canon_hmac = format!("{}{}", &hmac_b64[..hmac_b64.len() - 1], non_canon_ch);
        let non_canon_tok = format!("{}.{}.{}", parts[0], parts[1], non_canon_hmac);
        assert_eq!(
            mgr.verify_and_consume(
                Some(&non_canon_tok),
                "update_guest_resources",
                &args,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );

        // Truncated token must fail
        assert_eq!(
            mgr.verify_and_consume(
                Some("pvec1.onlytwo"),
                "update_guest_resources",
                &args,
                "tok_admin",
                McpScope::Admin,
                "prod-dc1",
            )
            .unwrap_err()
            .code,
            ERR_CONFIRM_TOKEN_INVALID
        );
    }
}
