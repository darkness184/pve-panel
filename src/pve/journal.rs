use crate::auth::{AuthManager, RequireSession};
use crate::error::{AppError, sanitize_json_value, sanitize_secrets};
use crate::pve::client::{PveClient, UpstreamAuth};
use crate::pve::collector::ClusterCollector;
use axum::body::Bytes;
use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Bounded ring-buffer cap per resource key (`cluster::resource_key`).
pub const MAX_PER_RESOURCE: usize = 100;

/// Mask placeholder for sensitive configuration values (e.g. `cipassword`, `password`, tokens).
pub const SECRET_MASK: &str = "**********";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalTarget {
    pub scope: String,
    pub resource_id: String,
    pub resource_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffModifiedValue {
    pub before: serde_json::Value,
    pub after: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffItem {
    pub key: String,
    pub op: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<serde_json::Value>,
    pub masked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct JournalDiff {
    pub added: BTreeMap<String, serde_json::Value>,
    pub modified: BTreeMap<String, DiffModifiedValue>,
    pub removed: BTreeMap<String, serde_json::Value>,
    pub changes: Vec<DiffItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub rev_id: String,
    pub seq: u64,
    pub timestamp: u64,
    pub timestamp_ms: u64,
    pub actor: String,
    pub cluster: String,
    pub scope: String,
    pub resource_id: String,
    pub resource_key: String,
    pub operation: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_of: Option<String>,
    pub before: BTreeMap<String, serde_json::Value>,
    pub after: BTreeMap<String, serde_json::Value>,
    pub diff: JournalDiff,
}

pub struct RecordParams {
    pub cluster_id: String,
    pub target: JournalTarget,
    pub actor: String,
    pub operation: String,
    pub before_raw: BTreeMap<String, serde_json::Value>,
    pub after_raw: BTreeMap<String, serde_json::Value>,
    pub forced_modified_keys: BTreeSet<String>,
    pub digest: Option<String>,
    pub rollback_of: Option<String>,
    pub custom_rev_id: Option<String>,
    pub custom_timestamp_ms: Option<u64>,
}

pub struct RevisionJournal {
    buckets: RwLock<HashMap<String, VecDeque<JournalEntry>>>,
    next_seq: AtomicU64,
}

impl Default for RevisionJournal {
    fn default() -> Self {
        Self {
            buckets: RwLock::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
        }
    }
}

impl RevisionJournal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Creates a `RevisionJournal` pre-populated with realistic historical revisions
    /// on mock VM `100` (`guest:100`, 4 revisions including masked `cipassword` rotations
    /// and `+`/`~`/`-` changes) and `pve-01` network (`node:pve-01:network`, 4 revisions
    /// culminating in `pve-01`'s exact initial live mock state).
    pub fn new_with_mock_seed(default_cluster_id: &str) -> Arc<Self> {
        let journal = Self::new();
        seed_mock_history(&journal, default_cluster_id);
        journal
    }

    /// Records a config revision if any key was added, modified, or removed.
    /// Returns `None` for no-op mutations so duplicate entries are never written.
    /// All secret keys and sensitive substrings are scrubbed before storage.
    pub fn record(&self, params: RecordParams) -> Option<JournalEntry> {
        let mut added = BTreeMap::new();
        let mut modified = BTreeMap::new();
        let mut removed = BTreeMap::new();
        let mut changes = Vec::new();

        let mut all_keys: BTreeSet<&String> = BTreeSet::new();
        all_keys.extend(params.before_raw.keys());
        all_keys.extend(params.after_raw.keys());

        for key in all_keys {
            let before_opt = params.before_raw.get(key);
            let after_opt = params.after_raw.get(key);
            let forced_mod = params.forced_modified_keys.contains(key);

            match (before_opt, after_opt) {
                (None, Some(after_val)) => {
                    let (masked_after, masked) = mask_config_value(key, after_val);
                    added.insert(key.clone(), masked_after.clone());
                    changes.push(DiffItem {
                        key: key.clone(),
                        op: "added".to_string(),
                        symbol: "+".to_string(),
                        before: None,
                        after: Some(masked_after),
                        masked,
                    });
                }
                (Some(before_val), None) => {
                    let (masked_before, masked) = mask_config_value(key, before_val);
                    removed.insert(key.clone(), masked_before.clone());
                    changes.push(DiffItem {
                        key: key.clone(),
                        op: "removed".to_string(),
                        symbol: "-".to_string(),
                        before: Some(masked_before),
                        after: None,
                        masked,
                    });
                }
                (Some(before_val), Some(after_val)) => {
                    if before_val != after_val || forced_mod {
                        let (masked_before, m1) = mask_config_value(key, before_val);
                        let (masked_after, m2) = mask_config_value(key, after_val);
                        modified.insert(
                            key.clone(),
                            DiffModifiedValue {
                                before: masked_before.clone(),
                                after: masked_after.clone(),
                            },
                        );
                        changes.push(DiffItem {
                            key: key.clone(),
                            op: "modified".to_string(),
                            symbol: "~".to_string(),
                            before: Some(masked_before),
                            after: Some(masked_after),
                            masked: m1 || m2 || is_secret_config_key(key),
                        });
                    }
                }
                (None, None) => {}
            }
        }

        if changes.is_empty() {
            return None;
        }

        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let timestamp_ms = params.custom_timestamp_ms.unwrap_or_else(now_unix_ms);
        let timestamp = timestamp_ms / 1000;
        let rev_id = params
            .custom_rev_id
            .unwrap_or_else(|| format!("rev-{seq:06}-{timestamp_ms}"));

        let before = mask_config_map(&params.before_raw);
        let after = mask_config_map(&params.after_raw);
        let summary = build_diff_summary(&added, &modified, &removed, &changes);
        let actor = sanitize_actor(&params.actor);
        let operation = sanitize_secrets(params.operation.trim());
        let cluster = sanitize_secrets(params.cluster_id.trim());

        let entry = JournalEntry {
            rev_id,
            seq,
            timestamp,
            timestamp_ms,
            actor,
            cluster: cluster.clone(),
            scope: params.target.scope.clone(),
            resource_id: params.target.resource_id.clone(),
            resource_key: params.target.resource_key.clone(),
            operation,
            summary,
            digest: params
                .digest
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty()),
            rollback_of: params
                .rollback_of
                .map(|r| sanitize_secrets(r.trim()))
                .filter(|r| !r.is_empty()),
            before,
            after,
            diff: JournalDiff {
                added,
                modified,
                removed,
                changes,
            },
        };

        let bucket_key = format!("{cluster}::{}", params.target.resource_key);
        let mut guard = self.buckets.write().unwrap();
        let deque = guard.entry(bucket_key).or_default();
        while deque.len() >= MAX_PER_RESOURCE {
            deque.pop_front();
        }
        deque.push_back(entry.clone());
        Some(entry)
    }

    /// Lists revisions for `(cluster_id, target)` in newest-first order.
    pub fn list(&self, cluster_id: &str, target: &JournalTarget) -> Vec<JournalEntry> {
        let bucket_key = format!("{}::{}", cluster_id.trim(), target.resource_key);
        let guard = self.buckets.read().unwrap();
        guard
            .get(&bucket_key)
            .map(|d| d.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    /// Looks up a specific revision by `rev_id` within `(cluster_id, target)`.
    pub fn get_revision(
        &self,
        cluster_id: &str,
        target: &JournalTarget,
        rev_id: &str,
    ) -> Option<JournalEntry> {
        let bucket_key = format!("{}::{}", cluster_id.trim(), target.resource_key);
        let guard = self.buckets.read().unwrap();
        guard
            .get(&bucket_key)
            .and_then(|d| d.iter().find(|e| e.rev_id == rev_id).cloned())
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sanitize_actor(raw: &str) -> String {
    let cleaned = sanitize_secrets(raw.trim());
    if cleaned.is_empty() {
        "system".to_string()
    } else {
        cleaned.chars().take(80).collect()
    }
}

fn build_diff_summary(
    added: &BTreeMap<String, serde_json::Value>,
    modified: &BTreeMap<String, DiffModifiedValue>,
    removed: &BTreeMap<String, serde_json::Value>,
    changes: &[DiffItem],
) -> String {
    let mut parts = Vec::new();
    if !added.is_empty() {
        parts.push(format!("+{} added", added.len()));
    }
    if !modified.is_empty() {
        parts.push(format!("~{} modified", modified.len()));
    }
    if !removed.is_empty() {
        parts.push(format!("-{} removed", removed.len()));
    }
    let key_preview: Vec<&str> = changes.iter().take(4).map(|c| c.key.as_str()).collect();
    let suffix = if changes.len() > 4 {
        format!(" ({}, +{} more)", key_preview.join(", "), changes.len() - 4)
    } else if !key_preview.is_empty() {
        format!(" ({})", key_preview.join(", "))
    } else {
        String::new()
    };
    format!("{}{suffix}", parts.join(", "))
}

pub fn is_secret_config_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "cipassword"
            | "password"
            | "passwd"
            | "secret"
            | "token"
            | "apitoken"
            | "api_token"
            | "api-token"
            | "ticket"
            | "vncticket"
            | "pveapitoken"
            | "pveauthcookie"
            | "csrf_token"
            | "pve_csrf_token"
            | "csrfpreventiontoken"
            | "tfa-challenge"
            | "tfa_ticket"
            | "private_key"
            | "private-key"
            | "ssh_private_key"
            | "privkey"
            | "bind_pw"
            | "bind-pw"
            | "acme_account_key"
            | "eab-hmac-key"
            | "encryption-key"
            | "encryption_key"
            | "client-key"
            | "client_key"
            | "client_secret"
            | "keyring"
            | "totp-secret"
            | "totp_secret"
            | "totp_uri"
            | "gotify-token"
            | "gotify_token"
            | "webhook-secret"
            | "webhook_secret"
    ) || lower.ends_with("_password")
        || lower.ends_with("-password")
        || lower.ends_with("_secret")
        || lower.ends_with("-secret")
        || lower.ends_with("_token")
        || lower.ends_with("-token")
        || lower.ends_with("_apikey")
        || lower.ends_with("-apikey")
        || lower.ends_with("_private_key")
        || lower.ends_with("-private-key")
}

pub fn mask_config_value(key: &str, val: &serde_json::Value) -> (serde_json::Value, bool) {
    if is_secret_config_key(key) {
        if val.is_null() || val.as_str() == Some("") {
            return (val.clone(), false);
        }
        return (serde_json::Value::String(SECRET_MASK.to_string()), true);
    }
    let sanitized = sanitize_json_value(val.clone());
    let masked = sanitized != *val;
    (sanitized, masked)
}

pub fn mask_config_map(
    raw: &BTreeMap<String, serde_json::Value>,
) -> BTreeMap<String, serde_json::Value> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let (mv, _) = mask_config_value(k, v);
        out.insert(k.clone(), mv);
    }
    out
}

fn validate_safe_segment(val: &str, label: &str) -> Result<(), AppError> {
    if val.is_empty()
        || val.len() > 64
        || val.contains("..")
        || val.contains('/')
        || val.contains('\\')
        || val.chars().any(|c| c.is_control())
        || !val
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::BadRequest(format!("invalid {label}")));
    }
    Ok(())
}

fn parse_valid_vmid(raw: &str) -> Result<u32, AppError> {
    crate::security::parse_and_validate_vmid_str(raw)
}

fn validate_rev_id(raw: &str) -> Result<(), AppError> {
    if raw.is_empty()
        || raw.len() > 96
        || raw.contains("..")
        || !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::BadRequest("invalid rev_id".to_string()));
    }
    Ok(())
}

fn validate_sha1_digest(digest: &str) -> Result<(), AppError> {
    if !matches!(digest.len(), 40 | 64) || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest(
            "digest must be a 40-character SHA1 or 64-character SHA256 hex string".to_string(),
        ));
    }
    Ok(())
}

fn encode_seg(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

pub fn guest_target(vmid: u32) -> JournalTarget {
    JournalTarget {
        scope: "guest".to_string(),
        resource_id: vmid.to_string(),
        resource_key: format!("guest:{vmid}"),
    }
}

pub fn node_network_target(node: &str) -> JournalTarget {
    JournalTarget {
        scope: "node_network".to_string(),
        resource_id: node.to_string(),
        resource_key: format!("node:{node}:network"),
    }
}

pub fn firewall_cluster_target() -> JournalTarget {
    JournalTarget {
        scope: "firewall".to_string(),
        resource_id: "cluster".to_string(),
        resource_key: "firewall:cluster".to_string(),
    }
}

pub fn firewall_node_target(node: &str) -> JournalTarget {
    JournalTarget {
        scope: "firewall".to_string(),
        resource_id: format!("node:{node}"),
        resource_key: format!("firewall:node:{node}"),
    }
}

pub fn firewall_guest_target(vmid: u32) -> JournalTarget {
    JournalTarget {
        scope: "firewall".to_string(),
        resource_id: format!("guest:{vmid}"),
        resource_key: format!("firewall:guest:{vmid}"),
    }
}

pub fn parse_journal_target(scope_raw: &str, id_raw: &str) -> Result<JournalTarget, AppError> {
    let scope = scope_raw.trim().to_ascii_lowercase();
    let id = id_raw.trim();
    if scope.is_empty()
        || id.is_empty()
        || id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || id.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(
            "invalid journal scope or resource id".to_string(),
        ));
    }

    match scope.as_str() {
        "guest" => {
            let vmid_str = id
                .strip_prefix("qemu:")
                .or_else(|| id.strip_prefix("lxc:"))
                .or_else(|| id.strip_prefix("guest:"))
                .unwrap_or(id);
            let vmid = parse_valid_vmid(vmid_str)?;
            Ok(guest_target(vmid))
        }
        "node_network" | "network" => {
            validate_safe_segment(id, "node")?;
            Ok(node_network_target(id))
        }
        "firewall" => {
            if id.eq_ignore_ascii_case("cluster") || id.eq_ignore_ascii_case("datacenter") {
                Ok(firewall_cluster_target())
            } else if let Some(node) = id.strip_prefix("node:") {
                validate_safe_segment(node, "firewall node")?;
                Ok(firewall_node_target(node))
            } else if let Some(vm_str) = id
                .strip_prefix("guest:")
                .or_else(|| id.strip_prefix("qemu:"))
                .or_else(|| id.strip_prefix("lxc:"))
            {
                let vmid = parse_valid_vmid(vm_str)?;
                Ok(firewall_guest_target(vmid))
            } else {
                Err(AppError::BadRequest(format!(
                    "invalid firewall journal resource id '{id}' (expected 'cluster', 'node:<name>', or 'guest:<vmid>')"
                )))
            }
        }
        _ => Err(AppError::BadRequest(format!(
            "unsupported journal scope '{scope}' (expected 'guest', 'node_network', or 'firewall')"
        ))),
    }
}

fn is_truthy_json(v: Option<&serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_i64().is_some_and(|x| x != 0),
        Some(serde_json::Value::String(s)) => {
            let t = s.trim();
            t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
        }
        _ => false,
    }
}

pub fn compute_map_sha1_digest(map: &BTreeMap<String, serde_json::Value>) -> String {
    let mut hasher = Sha1::new();
    for (k, v) in map {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        let encoded = serde_json::to_string(v).unwrap_or_default();
        hasher.update(encoded.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

// ---------------------------------------------------------------------------
// Shared Snapshot Extractors (used by Route Recording Hooks & Rollback)
// ---------------------------------------------------------------------------

pub fn extract_effective_guest_snapshot(
    raw_config: &serde_json::Value,
    pending_rows: &[serde_json::Value],
) -> (BTreeMap<String, serde_json::Value>, Option<String>) {
    let mut map = BTreeMap::new();
    let mut digest = None;
    if let Some(obj) = raw_config.as_object() {
        for (k, v) in obj {
            if k == "digest" {
                digest = v.as_str().map(str::to_string);
                continue;
            }
            if k == "sshkeys_decoded" || v.is_null() {
                continue;
            }
            map.insert(k.clone(), v.clone());
        }
    }
    for row in pending_rows {
        let Some(key) = row.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        if key == "digest" || key == "sshkeys_decoded" {
            continue;
        }
        if is_truthy_json(row.get("delete")) {
            map.remove(key);
        } else if let Some(p_val) = row.get("pending")
            && !p_val.is_null()
        {
            map.insert(key.to_string(), p_val.clone());
        }
    }
    (map, digest)
}

pub async fn fetch_guest_effective_snapshot(
    pve: &PveClient,
    auth: &UpstreamAuth,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Result<
    (
        BTreeMap<String, serde_json::Value>,
        Option<String>,
        serde_json::Value,
        Vec<serde_json::Value>,
    ),
    AppError,
> {
    let enc_node = encode_seg(node);
    let raw_config: serde_json::Value = pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{guest_type}/{vmid}/config"),
            auth,
        )
        .await?;
    let pending_rows: Vec<serde_json::Value> = match pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{guest_type}/{vmid}/pending"),
            auth,
        )
        .await
    {
        Ok(rows) => rows,
        Err(AppError::UpstreamStatus { status, .. })
            if status == StatusCode::NOT_FOUND || status == StatusCode::NOT_IMPLEMENTED =>
        {
            Vec::new()
        }
        Err(err) => return Err(err),
    };
    let (map, digest) = extract_effective_guest_snapshot(&raw_config, &pending_rows);
    Ok((map, digest, raw_config, pending_rows))
}

const NET_OPT_FIELDS: &[&str] = &[
    "cidr",
    "gateway",
    "cidr6",
    "gateway6",
    "mtu",
    "bridge_ports",
    "bridge_vlan_aware",
    "bridge_vids",
    "slaves",
    "bond_mode",
    "bond-primary",
    "bond_xmit_hash_policy",
    "vlan-id",
    "vlan-raw-device",
    "comments",
];

fn normalize_net_iface_entry(item: &serde_json::Value) -> Option<(String, serde_json::Value)> {
    let obj = item.as_object()?;
    let iface = obj.get("iface")?.as_str()?.trim();
    if iface.is_empty() {
        return None;
    }
    let iface_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("eth")
        .trim()
        .to_string();
    let autostart = if is_truthy_json(obj.get("autostart")) {
        1u64
    } else {
        0u64
    };
    let mut clean = serde_json::Map::new();
    clean.insert("type".to_string(), serde_json::json!(iface_type));
    clean.insert("autostart".to_string(), serde_json::json!(autostart));

    for &field in NET_OPT_FIELDS {
        let Some(val) = obj.get(field) else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        if field == "bridge_vlan_aware" {
            if is_truthy_json(Some(val)) {
                clean.insert(field.to_string(), serde_json::json!(1));
            }
            continue;
        }
        if field == "mtu" || field == "vlan-id" {
            if let Some(n) = val
                .as_u64()
                .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                && n > 0
            {
                clean.insert(field.to_string(), serde_json::json!(n));
            }
            continue;
        }
        if let Some(s) = val.as_str() {
            let t = s.trim();
            if !t.is_empty() {
                clean.insert(field.to_string(), serde_json::Value::String(t.to_string()));
            }
        } else {
            clean.insert(field.to_string(), val.clone());
        }
    }

    Some((iface.to_string(), serde_json::Value::Object(clean)))
}

pub fn extract_node_network_map(
    interfaces: &[serde_json::Value],
) -> (BTreeMap<String, serde_json::Value>, Option<String>) {
    let mut map = BTreeMap::new();
    let mut digest = None;
    for item in interfaces {
        if digest.is_none() {
            digest = item
                .get("digest")
                .and_then(|d| d.as_str())
                .map(str::to_string);
        }
        if let Some((iface, val)) = normalize_net_iface_entry(item) {
            map.insert(iface, val);
        }
    }
    (map, digest)
}

pub fn extract_firewall_rules_map(
    rules: &[serde_json::Value],
) -> (BTreeMap<String, serde_json::Value>, String) {
    let mut sorted: Vec<&serde_json::Value> = rules.iter().collect();
    sorted.sort_by_key(|r| r.get("pos").and_then(|v| v.as_u64()).unwrap_or(u64::MAX));

    let mut map = BTreeMap::new();
    for (idx, r) in sorted.into_iter().enumerate() {
        let Some(obj) = r.as_object() else {
            continue;
        };
        let mut clean = serde_json::Map::new();
        let enable = if obj.contains_key("enable") {
            if is_truthy_json(obj.get("enable")) {
                1u64
            } else {
                0u64
            }
        } else {
            1u64
        };
        clean.insert("enable".to_string(), serde_json::json!(enable));
        for field in [
            "type",
            "action",
            "macro",
            "proto",
            "source",
            "dest",
            "sport",
            "dport",
            "iface",
            "log",
            "icmp-type",
            "comment",
        ] {
            if let Some(v) = obj.get(field) {
                if v.is_null() {
                    continue;
                }
                if let Some(s) = v.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        clean.insert(field.to_string(), serde_json::Value::String(t.to_string()));
                    }
                } else {
                    clean.insert(field.to_string(), v.clone());
                }
            }
        }
        map.insert(format!("rule_{idx:02}"), serde_json::Value::Object(clean));
    }
    let digest = compute_map_sha1_digest(&map);
    (map, digest)
}

pub async fn fetch_firewall_rules_snapshot(
    pve: &PveClient,
    auth: &UpstreamAuth,
    rules_path: &str,
) -> Result<(BTreeMap<String, serde_json::Value>, String, usize), AppError> {
    let rules: Vec<serde_json::Value> = pve.get_json(rules_path, auth).await?;
    let count = rules.len();
    let (map, digest) = extract_firewall_rules_map(&rules);
    Ok((map, digest, count))
}

// ---------------------------------------------------------------------------
// Mock Historical Seed (`--mock-pve`)
// ---------------------------------------------------------------------------

fn seed_mock_history(journal: &RevisionJournal, cluster_id: &str) {
    let now_ms = now_unix_ms();
    let day_ms = 86_400_000u64;
    let hour_ms = 3_600_000u64;

    // 1) Mock VM 100 (k8s-cp-01) — 4 realistic chronological revisions culminating in
    // exact initial mock effective state (config + pending["memory"] = 12288).
    let guest_100 = guest_target(100);

    let vm100_v1 = BTreeMap::from([
        ("name".into(), serde_json::json!("k8s-cp-01")),
        ("ostype".into(), serde_json::json!("l26")),
        ("bios".into(), serde_json::json!("seabios")),
        ("cores".into(), serde_json::json!(2)),
        ("sockets".into(), serde_json::json!(1)),
        ("memory".into(), serde_json::json!(4096)),
        ("cpu".into(), serde_json::json!("x86-64-v2-AES")),
        ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
        (
            "scsi0".into(),
            serde_json::json!("local-nvme:vm-100-disk-0,discard=on,iothread=1,size=32G"),
        ),
        (
            "ide2".into(),
            serde_json::json!("local-nvme:vm-100-cloudinit,media=cdrom"),
        ),
        (
            "net0".into(),
            serde_json::json!("virtio=BC:24:11:10:01:00,bridge=vmbr0,tag=20,firewall=1"),
        ),
        ("ciuser".into(), serde_json::json!("ubuntu")),
        (
            "cipassword".into(),
            serde_json::json!("seed-initial-secret-pw-1"),
        ),
        (
            "ipconfig0".into(),
            serde_json::json!("ip=192.168.10.100/24,gw=192.168.10.1"),
        ),
        ("boot".into(), serde_json::json!("order=scsi0;ide2;net0")),
    ]);

    let mut vm100_v2 = vm100_v1.clone();
    vm100_v2.insert("cores".into(), serde_json::json!(4));
    vm100_v2.insert(
        "net1".into(),
        serde_json::json!("virtio=BC:24:11:10:11:00,bridge=vmbr1,tag=100,mtu=9000"),
    );
    vm100_v2.insert("nameserver".into(), serde_json::json!("1.1.1.1 8.8.8.8"));
    vm100_v2.insert("searchdomain".into(), serde_json::json!("prod.local"));
    vm100_v2.insert("serial0".into(), serde_json::json!("socket"));
    vm100_v2.insert(
        "cipassword".into(),
        serde_json::json!("seed-rotated-secret-pw-2"),
    );

    let mut vm100_v3 = vm100_v2.clone();
    vm100_v3.insert("memory".into(), serde_json::json!(8192));
    vm100_v3.insert(
        "scsi0".into(),
        serde_json::json!("local-nvme:vm-100-disk-0,discard=on,iothread=1,size=64G"),
    );
    vm100_v3.insert("agent".into(), serde_json::json!("1"));
    vm100_v3.insert("tags".into(), serde_json::json!("prod;k8s"));
    vm100_v3.insert(
        "description".into(),
        serde_json::json!(
            "# Kubernetes Control Plane 01\n\n- Primary `etcd` + API node\n- Managed via **pve-panel**"
        ),
    );

    let mut vm100_v4 = vm100_v3.clone();
    vm100_v4.insert("memory".into(), serde_json::json!(12288));
    vm100_v4.insert("onboot".into(), serde_json::json!(1));
    vm100_v4.insert(
        "cipassword".into(),
        serde_json::json!("seed-rotated-secret-pw-4"),
    );
    vm100_v4.remove("serial0");

    let guest_revs = [
        (
            "rev-seed-guest-100-01",
            now_ms.saturating_sub(14 * day_ms),
            "root@pam",
            "Create QEMU VM 100 (k8s-cp-01)",
            BTreeMap::new(),
            vm100_v1.clone(),
        ),
        (
            "rev-seed-guest-100-02",
            now_ms.saturating_sub(7 * day_ms),
            "devops@pve",
            "Configure Cloud-Init & Storage NIC (net1, cipassword, cores)",
            vm100_v1,
            vm100_v2.clone(),
        ),
        (
            "rev-seed-guest-100-03",
            now_ms.saturating_sub(2 * day_ms),
            "root@pam",
            "Scale Memory & Resize Root Disk (memory, scsi0)",
            vm100_v2,
            vm100_v3.clone(),
        ),
        (
            "rev-seed-guest-100-04",
            now_ms.saturating_sub(3 * hour_ms),
            "sre@pve",
            "Stage 12 GiB RAM Upgrade & Rotate Cloud-Init Password",
            vm100_v3,
            vm100_v4,
        ),
    ];

    for (rev_id, ts_ms, actor, op, before_raw, after_raw) in guest_revs {
        let digest = Some(compute_map_sha1_digest(&mask_config_map(&after_raw)));
        journal.record(RecordParams {
            cluster_id: cluster_id.to_string(),
            target: guest_100.clone(),
            actor: actor.to_string(),
            operation: op.to_string(),
            before_raw,
            after_raw,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: Some(rev_id.to_string()),
            custom_timestamp_ms: Some(ts_ms),
        });
    }

    // 2) Mock Node pve-01 Network — 4 realistic chronological revisions culminating in
    // exact initial pve-01 live network map (`eno1..4`, `bond0`, `vmbr0`, `vmbr1`).
    let pve01_net = node_network_target("pve-01");

    let net_v1 = BTreeMap::from([
        (
            "eno1".into(),
            serde_json::json!({
                "type": "eth",
                "autostart": 1,
                "mtu": 1500,
                "comments": "10GbE LACP Trunk Member A"
            }),
        ),
        (
            "eno2".into(),
            serde_json::json!({
                "type": "eth",
                "autostart": 1,
                "mtu": 1500,
                "comments": "10GbE LACP Trunk Member B"
            }),
        ),
        (
            "eno3".into(),
            serde_json::json!({
                "type": "eth",
                "autostart": 1,
                "mtu": 1500,
                "comments": "25GbE Storage NIC"
            }),
        ),
        (
            "eno4".into(),
            serde_json::json!({
                "type": "eth",
                "autostart": 0,
                "comments": "25GbE Unassigned NIC"
            }),
        ),
        (
            "bond0".into(),
            serde_json::json!({
                "type": "bond",
                "autostart": 1,
                "mtu": 1500,
                "slaves": "eno1 eno2",
                "bond_mode": "802.3ad",
                "bond_xmit_hash_policy": "layer2+3",
                "comments": "LACP 802.3ad Uplink Bond (eno1 + eno2)"
            }),
        ),
        (
            "vmbr0".into(),
            serde_json::json!({
                "type": "bridge",
                "autostart": 1,
                "cidr": "192.168.10.11/24",
                "gateway": "192.168.10.1",
                "bridge_ports": "bond0",
                "bridge_vlan_aware": 1,
                "bridge_vids": "2-4094",
                "comments": "Management & Production VLAN Trunk (over bond0)"
            }),
        ),
    ]);

    let mut net_v2 = net_v1.clone();
    net_v2.insert(
        "vlan99".into(),
        serde_json::json!({
            "type": "vlan",
            "autostart": 1,
            "cidr": "192.168.99.11/24",
            "vlan-id": 99,
            "vlan-raw-device": "vmbr0",
            "comments": "Provisioning VLAN 99"
        }),
    );

    let mut net_v3 = net_v2.clone();
    net_v3.insert(
        "eno3".into(),
        serde_json::json!({
            "type": "eth",
            "autostart": 1,
            "mtu": 9000,
            "comments": "25GbE Ceph & Storage NIC"
        }),
    );

    let mut net_v4 = net_v3.clone();
    net_v4.remove("vlan99");
    net_v4.insert(
        "eno4".into(),
        serde_json::json!({
            "type": "eth",
            "autostart": 0,
            "comments": "25GbE Spare NIC"
        }),
    );
    net_v4.insert(
        "vmbr1".into(),
        serde_json::json!({
            "type": "bridge",
            "autostart": 1,
            "cidr": "10.20.0.11/24",
            "mtu": 9000,
            "bridge_ports": "eno3",
            "bridge_vlan_aware": 1,
            "bridge_vids": "10-200",
            "comments": "Ceph & Storage Replication Bridge"
        }),
    );

    let net_revs = [
        (
            "rev-seed-net-pve01-01",
            now_ms.saturating_sub(21 * day_ms),
            "root@pam",
            "Bootstrap LACP Uplink Bond & Management Bridge (bond0, vmbr0)",
            BTreeMap::new(),
            net_v1.clone(),
        ),
        (
            "rev-seed-net-pve01-02",
            now_ms.saturating_sub(10 * day_ms),
            "netops@pve",
            "Stage Provisioning VLAN 99 Interface (vlan99)",
            net_v1,
            net_v2.clone(),
        ),
        (
            "rev-seed-net-pve01-03",
            now_ms.saturating_sub(4 * day_ms),
            "netops@pve",
            "Enable Jumbo Frames MTU 9000 on Storage NIC (eno3)",
            net_v2,
            net_v3.clone(),
        ),
        (
            "rev-seed-net-pve01-04",
            now_ms.saturating_sub(5 * hour_ms),
            "root@pam",
            "Add Ceph Replication Bridge vmbr1 & Decommission vlan99",
            net_v3,
            net_v4,
        ),
    ];

    for (rev_id, ts_ms, actor, op, before_raw, after_raw) in net_revs {
        let digest = Some(compute_map_sha1_digest(&after_raw));
        journal.record(RecordParams {
            cluster_id: cluster_id.to_string(),
            target: pve01_net.clone(),
            actor: actor.to_string(),
            operation: op.to_string(),
            before_raw,
            after_raw,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: Some(rev_id.to_string()),
            custom_timestamp_ms: Some(ts_ms),
        });
    }
}

// ---------------------------------------------------------------------------
// HTTP Router (`GET /api/journal/{scope}/{id}` & `POST .../restore/{rev_id}`)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct JournalRouteState {
    pub cluster_id: String,
    pub journal: Arc<RevisionJournal>,
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub collector: Arc<ClusterCollector>,
}

impl FromRef<JournalRouteState> for Arc<AuthManager> {
    fn from_ref(state: &JournalRouteState) -> Self {
        Arc::clone(&state.auth)
    }
}

pub fn journal_router() -> Router<JournalRouteState> {
    Router::new()
        .route("/api/journal/{scope}/{id}", get(handle_journal_list))
        .route(
            "/api/journal/{scope}/{id}/restore/{rev_id}",
            post(handle_journal_restore),
        )
}

async fn locate_guest_node_and_type(
    pve: &PveClient,
    auth: &UpstreamAuth,
    vmid: u32,
) -> Result<(String, String), AppError> {
    let resources: Vec<serde_json::Value> = pve
        .get_json("/api2/json/cluster/resources?type=vm", auth)
        .await?;
    for item in resources {
        if item.get("vmid").and_then(|v| v.as_u64()) == Some(u64::from(vmid)) {
            let node = item
                .get("node")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let gtype = item
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !node.is_empty() && (gtype == "qemu" || gtype == "lxc") {
                return Ok((node.to_string(), gtype.to_string()));
            }
        }
    }
    Err(AppError::NotFound(format!("Guest {vmid} not found")))
}

async fn resolve_node_mgmt_ip(pve: &PveClient, auth: &UpstreamAuth, node: &str) -> Option<String> {
    let rows: Vec<serde_json::Value> =
        pve.get_json("/api2/json/cluster/status", auth).await.ok()?;
    for row in rows {
        if row.get("type").and_then(|v| v.as_str()) == Some("node")
            && row.get("name").and_then(|v| v.as_str()) == Some(node)
            && let Some(ip) = row
                .get("ip")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            return Some(ip.to_string());
        }
    }
    None
}

async fn resolve_current_digest_best_effort(
    state: &JournalRouteState,
    auth: &UpstreamAuth,
    target: &JournalTarget,
) -> Option<String> {
    match target.scope.as_str() {
        "guest" => {
            let vmid: u32 = target.resource_id.parse().ok()?;
            let (node, gtype) = locate_guest_node_and_type(&state.pve, auth, vmid)
                .await
                .ok()?;
            let (_, digest, _, _) =
                fetch_guest_effective_snapshot(&state.pve, auth, &node, &gtype, vmid)
                    .await
                    .ok()?;
            digest
        }
        "node_network" => {
            let enc = encode_seg(&target.resource_id);
            let env = state
                .pve
                .proxy_pve_request(
                    reqwest::Method::GET,
                    &format!("/api2/json/nodes/{enc}/network"),
                    None,
                    Vec::new(),
                    auth,
                )
                .await
                .ok()?;
            let arr = env.get("data").and_then(|v| v.as_array())?;
            let (_, digest) = extract_node_network_map(arr);
            digest
        }
        "firewall" => {
            let rules_path = resolve_firewall_rules_path(&state.pve, auth, &target.resource_id)
                .await
                .ok()?;
            let (_, digest, _) = fetch_firewall_rules_snapshot(&state.pve, auth, &rules_path)
                .await
                .ok()?;
            Some(digest)
        }
        _ => None,
    }
}

async fn resolve_firewall_rules_path(
    pve: &PveClient,
    auth: &UpstreamAuth,
    resource_id: &str,
) -> Result<String, AppError> {
    if resource_id == "cluster" {
        return Ok("/api2/json/cluster/firewall/rules".to_string());
    }
    if let Some(node) = resource_id.strip_prefix("node:") {
        validate_safe_segment(node, "node")?;
        return Ok(format!(
            "/api2/json/nodes/{}/firewall/rules",
            encode_seg(node)
        ));
    }
    if let Some(vm_str) = resource_id.strip_prefix("guest:") {
        let vmid = parse_valid_vmid(vm_str)?;
        let (node, gtype) = locate_guest_node_and_type(pve, auth, vmid).await?;
        return Ok(format!(
            "/api2/json/nodes/{}/{gtype}/{vmid}/firewall/rules",
            encode_seg(&node)
        ));
    }
    Err(AppError::BadRequest(format!(
        "unsupported firewall resource '{resource_id}'"
    )))
}

async fn handle_journal_list(
    State(state): State<JournalRouteState>,
    req_session: RequireSession,
    Path((scope, id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let target = parse_journal_target(&scope, &id)?;
    let revisions = state.journal.list(&state.cluster_id, &target);
    let current_digest =
        resolve_current_digest_best_effort(&state, &req_session.upstream_auth, &target).await;

    Ok(Json(serde_json::json!({
        "data": {
            "cluster": sanitize_secrets(&state.cluster_id),
            "scope": target.scope,
            "resource_id": target.resource_id,
            "resource_key": target.resource_key,
            "current_digest": current_digest,
            "count": revisions.len(),
            "max_per_resource": MAX_PER_RESOURCE,
            "revisions": revisions
        }
    })))
}

#[derive(Deserialize, Default)]
struct RestoreJournalRequest {
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    expected_digest: Option<String>,
    #[serde(default)]
    apply_network: Option<bool>,
    #[serde(default)]
    force: Option<bool>,
}

fn map_digest_conflict(err: AppError) -> AppError {
    match &err {
        AppError::UpstreamStatus {
            status, message, ..
        } if *status == StatusCode::CONFLICT
            || message.to_ascii_lowercase().contains("digest")
            || message.to_ascii_lowercase().contains("modified") =>
        {
            AppError::Conflict(format!(
                "Configuration digest conflict: resource was modified concurrently. Refresh and retry. ({message})"
            ))
        }
        _ => err,
    }
}

fn is_disk_volume_key(key: &str) -> bool {
    if key == "rootfs" {
        return true;
    }
    for prefix in ["scsi", "virtio", "sata", "ide", "mp"] {
        if let Some(rest) = key.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn parse_pve_size_bytes(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let last = t.chars().last()?;
    let (num_str, mult) = match last {
        'K' | 'k' => (&t[..t.len() - 1], 1024u64),
        'M' | 'm' => (&t[..t.len() - 1], 1024u64.pow(2)),
        'G' | 'g' => (&t[..t.len() - 1], 1024u64.pow(3)),
        'T' | 't' => (&t[..t.len() - 1], 1024u64.pow(4)),
        '0'..='9' => (t, 1u64),
        _ => return None,
    };
    let n: f64 = num_str.parse().ok()?;
    if !n.is_finite() || n < 0.0 {
        return None;
    }
    Some((n * mult as f64) as u64)
}

fn preserve_non_shrinking_disk_size(current: &str, target: &str) -> String {
    let cur_parts: Vec<&str> = current.split(',').collect();
    let tgt_parts: Vec<&str> = target.split(',').collect();
    let (Some(cur_vol), Some(tgt_vol)) = (cur_parts.first(), tgt_parts.first()) else {
        return target.to_string();
    };
    if cur_vol != tgt_vol {
        return target.to_string();
    }
    let cur_size_tok = cur_parts.iter().find_map(|p| p.strip_prefix("size="));
    let tgt_size_tok = tgt_parts.iter().find_map(|p| p.strip_prefix("size="));
    if let (Some(cs), Some(ts)) = (cur_size_tok, tgt_size_tok)
        && let (Some(cb), Some(tb)) = (parse_pve_size_bytes(cs), parse_pve_size_bytes(ts))
        && tb < cb
    {
        return tgt_parts
            .into_iter()
            .map(|p| {
                if p.starts_with("size=") {
                    format!("size={cs}")
                } else {
                    p.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(",");
    }
    target.to_string()
}

async fn handle_journal_restore(
    State(state): State<JournalRouteState>,
    req_session: RequireSession,
    Path((scope, id, rev_id)): Path<(String, String, String)>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let target = parse_journal_target(&scope, &id)?;
    let clean_rev = rev_id.trim();
    validate_rev_id(clean_rev)?;

    let req: RestoreJournalRequest = if body.is_empty() {
        RestoreJournalRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::BadRequest("invalid JSON payload for journal restore".into()))?
    };

    let expected_digest = req
        .expected_digest
        .as_deref()
        .or(req.digest.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref d) = expected_digest {
        validate_sha1_digest(d)?;
    }

    let entry = state
        .journal
        .get_revision(&state.cluster_id, &target, clean_rev)
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "Revision '{clean_rev}' not found for {}",
                target.resource_key
            ))
        })?;

    match target.scope.as_str() {
        "guest" => {
            restore_guest_revision(&state, &req_session, &target, &entry, expected_digest).await
        }
        "node_network" => {
            restore_node_network_revision(
                &state,
                &req_session,
                &target,
                &entry,
                expected_digest,
                req.apply_network.unwrap_or(true),
                req.force.unwrap_or(false),
            )
            .await
        }
        "firewall" => {
            restore_firewall_revision(&state, &req_session, &target, &entry, expected_digest).await
        }
        _ => Err(AppError::BadRequest(format!(
            "unsupported restore scope '{}'",
            target.scope
        ))),
    }
}

async fn restore_guest_revision(
    state: &JournalRouteState,
    req_session: &RequireSession,
    target: &JournalTarget,
    entry: &JournalEntry,
    expected_digest: Option<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let vmid: u32 = parse_valid_vmid(&target.resource_id)?;
    let (node, gtype) =
        locate_guest_node_and_type(&state.pve, &req_session.upstream_auth, vmid).await?;
    let (before_map, current_digest, raw_config, pending_rows) =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, &gtype, vmid)
            .await?;

    if let Some(ref exp) = expected_digest
        && current_digest.as_deref() != Some(exp.as_str())
    {
        return Err(AppError::Conflict(
            "Configuration digest mismatch: guest configuration changed since timeline was loaded. Reload and retry."
                .to_string(),
        ));
    }

    let mut payload = serde_json::Map::new();
    if let Some(ref d) = current_digest {
        payload.insert("digest".to_string(), serde_json::Value::String(d.clone()));
    }

    let mut revert_keys = Vec::new();
    let mut delete_keys = Vec::new();

    for row in &pending_rows {
        if let Some(k) = row.get("key").and_then(|v| v.as_str())
            && is_truthy_json(row.get("delete"))
            && entry.after.contains_key(k)
        {
            revert_keys.push(k.to_string());
        }
    }

    for k in before_map.keys() {
        if !entry.after.contains_key(k) {
            if gtype == "lxc" && k == "rootfs" {
                continue;
            }
            delete_keys.push(k.clone());
        }
    }

    let _ = raw_config;
    for (k, target_val) in &entry.after {
        if before_map.get(k) == Some(target_val) {
            continue;
        }
        if is_secret_config_key(k)
            && target_val
                .as_str()
                .is_some_and(|s| s == SECRET_MASK || s == "[REDACTED]" || s.contains("[REDACTED]"))
        {
            // Never write masked/redacted secret placeholders to upstream Proxmox config.
            continue;
        }
        let value_to_send = if is_disk_volume_key(k)
            && let (Some(cur_s), Some(tgt_s)) = (
                before_map.get(k).and_then(|v| v.as_str()),
                target_val.as_str(),
            ) {
            serde_json::Value::String(preserve_non_shrinking_disk_size(cur_s, tgt_s))
        } else {
            target_val.clone()
        };
        payload.insert(k.clone(), value_to_send);
    }

    if !revert_keys.is_empty() {
        payload.insert(
            "revert".to_string(),
            serde_json::json!(revert_keys.join(",")),
        );
    }
    if !delete_keys.is_empty() {
        payload.insert(
            "delete".to_string(),
            serde_json::json!(delete_keys.join(",")),
        );
    }

    let has_mutation = payload.keys().any(|k| k != "digest");
    if has_mutation {
        let enc_node = encode_seg(&node);
        let upstream = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config");
        let raw_bytes = serde_json::to_vec(&serde_json::Value::Object(payload))
            .map_err(|e| AppError::BadRequest(format!("serialization error: {e}")))?;
        state
            .pve
            .proxy_pve_request(
                reqwest::Method::PUT,
                &upstream,
                Some("application/json"),
                raw_bytes,
                &req_session.upstream_auth,
            )
            .await
            .map_err(map_digest_conflict)?;
        state.collector.notify_wake();
    }

    let (after_map, new_digest, _, _) =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, &gtype, vmid)
            .await?;

    let rollback_entry = state.journal.record(RecordParams {
        cluster_id: state.cluster_id.clone(),
        target: target.clone(),
        actor: req_session.session.username.clone(),
        operation: format!("Rollback to {}", entry.rev_id),
        before_raw: before_map,
        after_raw: after_map,
        forced_modified_keys: BTreeSet::new(),
        digest: new_digest.clone(),
        rollback_of: Some(entry.rev_id.clone()),
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });

    Ok(Json(serde_json::json!({
        "data": {
            "restored_rev_id": entry.rev_id,
            "resource_key": target.resource_key,
            "node": node,
            "guest_type": gtype,
            "current_digest": new_digest,
            "changed": rollback_entry.is_some(),
            "rollback_entry": rollback_entry
        }
    })))
}

fn net_iface_carries_ip(val: &serde_json::Value, ip: &str) -> bool {
    if let Some(cidr) = val.get("cidr").and_then(|v| v.as_str())
        && cidr.split('/').next() == Some(ip)
    {
        return true;
    }
    if let Some(cidr6) = val.get("cidr6").and_then(|v| v.as_str())
        && cidr6.split('/').next() == Some(ip)
    {
        return true;
    }
    false
}

fn net_delete_order(val: &serde_json::Value) -> u8 {
    match val.get("type").and_then(|v| v.as_str()).unwrap_or("") {
        "vlan" => 0,
        "bridge" | "OVSBridge" => 1,
        "bond" | "OVSBond" => 2,
        _ => 3,
    }
}

fn net_create_order(val: &serde_json::Value) -> u8 {
    match val.get("type").and_then(|v| v.as_str()).unwrap_or("") {
        "bond" | "OVSBond" => 0,
        "bridge" | "OVSBridge" => 1,
        "vlan" => 2,
        _ => 3,
    }
}

fn json_scalar_to_form(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_string()),
        _ => None,
    }
}

async fn send_form_pve(
    pve: &PveClient,
    method: reqwest::Method,
    path: &str,
    form: &[(String, String)],
    auth: &UpstreamAuth,
) -> Result<serde_json::Value, AppError> {
    let encoded = {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in form {
            ser.append_pair(k, v);
        }
        ser.finish()
    };
    let resp = pve
        .proxy_pve_request(
            method,
            path,
            Some("application/x-www-form-urlencoded"),
            encoded.into_bytes(),
            auth,
        )
        .await
        .map_err(map_digest_conflict)?;
    Ok(resp.get("data").cloned().unwrap_or(serde_json::Value::Null))
}

async fn fetch_node_network_live(
    pve: &PveClient,
    auth: &UpstreamAuth,
    node: &str,
) -> Result<(BTreeMap<String, serde_json::Value>, Option<String>), AppError> {
    let enc = encode_seg(node);
    let env = pve
        .proxy_pve_request(
            reqwest::Method::GET,
            &format!("/api2/json/nodes/{enc}/network"),
            None,
            Vec::new(),
            auth,
        )
        .await?;
    let arr = env
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(extract_node_network_map(&arr))
}

async fn restore_node_network_revision(
    state: &JournalRouteState,
    req_session: &RequireSession,
    target: &JournalTarget,
    entry: &JournalEntry,
    expected_digest: Option<String>,
    apply_network: bool,
    force: bool,
) -> Result<Json<serde_json::Value>, AppError> {
    let node = &target.resource_id;
    let enc_node = encode_seg(node);
    let (before_map, mut active_digest) =
        fetch_node_network_live(&state.pve, &req_session.upstream_auth, node).await?;

    if let Some(ref exp) = expected_digest
        && active_digest.as_deref() != Some(exp.as_str())
    {
        return Err(AppError::Conflict(
            "Configuration digest mismatch: node network changed since timeline was loaded. Reload and retry."
                .to_string(),
        ));
    }

    // Active management connectivity guard (unless force=true)
    if !force
        && let Some(mgmt_ip) =
            resolve_node_mgmt_ip(&state.pve, &req_session.upstream_auth, node).await
        && let Some((mgmt_iface, _)) = before_map
            .iter()
            .find(|(_, v)| net_iface_carries_ip(v, &mgmt_ip))
    {
        match entry.after.get(mgmt_iface) {
            None => {
                return Err(AppError::BadRequest(format!(
                    "Refusing to rollback network because target revision deletes active management interface '{mgmt_iface}' ({mgmt_ip}) without force=true"
                )));
            }
            Some(tgt_val) => {
                if !net_iface_carries_ip(tgt_val, &mgmt_ip) {
                    return Err(AppError::BadRequest(format!(
                        "Refusing to rollback network because target revision changes active management IP ({mgmt_ip}) on '{mgmt_iface}' without force=true"
                    )));
                }
                if let Some(ports) = tgt_val.get("bridge_ports").and_then(|v| v.as_str()) {
                    for tok in ports.split_whitespace() {
                        if !entry.after.contains_key(tok) && !before_map.contains_key(tok) {
                            return Err(AppError::BadRequest(format!(
                                "Refusing to rollback network because uplink '{tok}' for management bridge '{mgmt_iface}' is missing without force=true"
                            )));
                        }
                    }
                }
            }
        }
    }

    let mut mutated = false;

    // 1. Delete extra non-physical interfaces in reverse dependency order (vlan -> bridge -> bond)
    let mut to_delete: Vec<(&String, &serde_json::Value)> = before_map
        .iter()
        .filter(|(iface, val)| {
            !entry.after.contains_key(*iface)
                && val.get("type").and_then(|v| v.as_str()) != Some("eth")
        })
        .collect();
    to_delete.sort_by_key(|(name, val)| (net_delete_order(val), (*name).clone()));

    for (iface, _) in to_delete {
        let enc_iface = encode_seg(iface);
        let upstream = match active_digest.as_deref() {
            Some(d) => format!(
                "/api2/json/nodes/{enc_node}/network/{enc_iface}?digest={}",
                encode_seg(d)
            ),
            None => format!("/api2/json/nodes/{enc_node}/network/{enc_iface}"),
        };
        state
            .pve
            .proxy_pve_request(
                reqwest::Method::DELETE,
                &upstream,
                None,
                Vec::new(),
                &req_session.upstream_auth,
            )
            .await
            .map_err(map_digest_conflict)?;
        mutated = true;
        let (_, next_d) =
            fetch_node_network_live(&state.pve, &req_session.upstream_auth, node).await?;
        active_digest = next_d;
    }

    // 2. Create missing interfaces in dependency order (bond -> bridge -> vlan)
    let mut to_create: Vec<(&String, &serde_json::Value)> = entry
        .after
        .iter()
        .filter(|(iface, _)| !before_map.contains_key(*iface))
        .collect();
    to_create.sort_by_key(|(name, val)| (net_create_order(val), (*name).clone()));

    for (iface, tgt_val) in to_create {
        let mut form = vec![("iface".to_string(), iface.clone())];
        if let Some(ref d) = active_digest {
            form.push(("digest".to_string(), d.clone()));
        }
        if let Some(obj) = tgt_val.as_object() {
            for (k, v) in obj {
                if let Some(s) = json_scalar_to_form(v) {
                    form.push((k.clone(), s));
                }
            }
        }
        send_form_pve(
            &state.pve,
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_node}/network"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
        mutated = true;
        let (_, next_d) =
            fetch_node_network_live(&state.pve, &req_session.upstream_auth, node).await?;
        active_digest = next_d;
    }

    // 3. Update modified interfaces
    for (iface, tgt_val) in &entry.after {
        let Some(cur_val) = before_map.get(iface) else {
            continue;
        };
        if cur_val == tgt_val {
            continue;
        }
        let mut form = Vec::new();
        if let Some(ref d) = active_digest {
            form.push(("digest".to_string(), d.clone()));
        }
        let tgt_obj = tgt_val.as_object();
        let cur_obj = cur_val.as_object();
        if let Some(obj) = tgt_obj {
            for (k, v) in obj {
                if let Some(s) = json_scalar_to_form(v) {
                    form.push((k.clone(), s));
                }
            }
        }
        let mut delete_fields = Vec::new();
        if let Some(cur) = cur_obj {
            for &field in NET_OPT_FIELDS {
                if cur.contains_key(field) && !tgt_obj.is_some_and(|t| t.contains_key(field)) {
                    delete_fields.push(field.to_string());
                }
            }
        }
        if !delete_fields.is_empty() {
            form.push(("delete".to_string(), delete_fields.join(",")));
        }
        let enc_iface = encode_seg(iface);
        send_form_pve(
            &state.pve,
            reqwest::Method::PUT,
            &format!("/api2/json/nodes/{enc_node}/network/{enc_iface}"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
        mutated = true;
        let (_, next_d) =
            fetch_node_network_live(&state.pve, &req_session.upstream_auth, node).await?;
        active_digest = next_d;
    }

    // 4. Apply staged network configuration (`ifreload -a`) so live active state matches immediately
    let mut upid = serde_json::Value::Null;
    if mutated && apply_network {
        upid = send_form_pve(
            &state.pve,
            reqwest::Method::PUT,
            &format!("/api2/json/nodes/{enc_node}/network"),
            &[],
            &req_session.upstream_auth,
        )
        .await?;
        state.collector.notify_wake();
    }

    let (after_map, new_digest) =
        fetch_node_network_live(&state.pve, &req_session.upstream_auth, node).await?;

    let rollback_entry = state.journal.record(RecordParams {
        cluster_id: state.cluster_id.clone(),
        target: target.clone(),
        actor: req_session.session.username.clone(),
        operation: format!("Rollback to {}", entry.rev_id),
        before_raw: before_map,
        after_raw: after_map,
        forced_modified_keys: BTreeSet::new(),
        digest: new_digest.clone(),
        rollback_of: Some(entry.rev_id.clone()),
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });

    Ok(Json(serde_json::json!({
        "data": {
            "restored_rev_id": entry.rev_id,
            "resource_key": target.resource_key,
            "node": node,
            "applied": apply_network && mutated,
            "upid": sanitize_json_value(upid),
            "current_digest": new_digest,
            "changed": rollback_entry.is_some(),
            "rollback_entry": rollback_entry
        }
    })))
}

async fn restore_firewall_revision(
    state: &JournalRouteState,
    req_session: &RequireSession,
    target: &JournalTarget,
    entry: &JournalEntry,
    expected_digest: Option<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let rules_path =
        resolve_firewall_rules_path(&state.pve, &req_session.upstream_auth, &target.resource_id)
            .await?;
    let (before_map, current_digest, current_count) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await?;

    if let Some(ref exp) = expected_digest
        && current_digest != *exp
    {
        return Err(AppError::Conflict(
            "Configuration digest mismatch: firewall rules changed since timeline was loaded. Reload and retry."
                .to_string(),
        ));
    }

    if before_map != entry.after {
        // Delete existing rules from highest position down to 0
        for pos in (0..current_count).rev() {
            send_form_pve(
                &state.pve,
                reqwest::Method::DELETE,
                &format!("{rules_path}/{pos}"),
                &[],
                &req_session.upstream_auth,
            )
            .await?;
        }

        // Re-create target rules in exact ascending order with explicit `pos`
        for (idx, (_rule_key, rule_val)) in entry.after.iter().enumerate() {
            let mut form = vec![("pos".to_string(), idx.to_string())];
            if let Some(obj) = rule_val.as_object() {
                for (k, v) in obj {
                    if matches!(k.as_str(), "pos" | "digest" | "ipversion") {
                        continue;
                    }
                    if let Some(s) = json_scalar_to_form(v) {
                        form.push((k.clone(), s));
                    }
                }
            }
            send_form_pve(
                &state.pve,
                reqwest::Method::POST,
                &rules_path,
                &form,
                &req_session.upstream_auth,
            )
            .await?;
        }
        state.collector.notify_wake();
    }

    let (after_map, new_digest, _) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await?;

    let rollback_entry = state.journal.record(RecordParams {
        cluster_id: state.cluster_id.clone(),
        target: target.clone(),
        actor: req_session.session.username.clone(),
        operation: format!("Rollback to {}", entry.rev_id),
        before_raw: before_map,
        after_raw: after_map,
        forced_modified_keys: BTreeSet::new(),
        digest: Some(new_digest.clone()),
        rollback_of: Some(entry.rev_id.clone()),
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });

    Ok(Json(serde_json::json!({
        "data": {
            "restored_rev_id": entry.rev_id,
            "resource_key": target.resource_key,
            "current_digest": new_digest,
            "changed": rollback_entry.is_some(),
            "rollback_entry": rollback_entry
        }
    })))
}

/// Stage M1 MCP helper: parses & validates a Time-Machine target `(scope, resource_id)`.
pub(crate) fn parse_journal_target_for_mcp(
    scope: &str,
    id: &str,
) -> Result<JournalTarget, AppError> {
    parse_journal_target(scope, id)
}

/// Stage M1 MCP helper: restores a Time-Machine revision with explicit `actor` attribution
/// and digest optimistic concurrency verification without requiring an HTTP browser session.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn restore_revision_for_mcp(
    cluster_id: &str,
    journal: &Arc<RevisionJournal>,
    pve: &Arc<PveClient>,
    auth_mgr: &Arc<AuthManager>,
    collector: &Arc<ClusterCollector>,
    upstream_auth: &UpstreamAuth,
    actor: &str,
    scope: &str,
    id: &str,
    rev_id: &str,
    expected_digest: Option<String>,
    apply_network: bool,
    force: bool,
) -> Result<serde_json::Value, AppError> {
    let target = parse_journal_target(scope, id)?;
    let clean_rev = rev_id.trim();
    validate_rev_id(clean_rev)?;
    if let Some(ref d) = expected_digest {
        validate_sha1_digest(d)?;
    }
    let entry = journal
        .get_revision(cluster_id, &target, clean_rev)
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "Revision '{clean_rev}' not found for {}",
                target.resource_key
            ))
        })?;

    let state = JournalRouteState {
        cluster_id: cluster_id.to_string(),
        journal: Arc::clone(journal),
        pve: Arc::clone(pve),
        auth: Arc::clone(auth_mgr),
        collector: Arc::clone(collector),
    };
    let synthetic_session = crate::auth::session::PanelSession {
        session_id: String::new(),
        csrf_token: String::new(),
        username: actor.to_string(),
        realm: "mcp".to_string(),
        primary_cluster_id: cluster_id.to_string(),
        kind: crate::auth::session::SessionAuthKind::Appliance { elevated: None },
        cluster_tickets: HashMap::new(),
        tfa_verified: false,
        remember_me: false,
        created_at: std::time::Instant::now(),
        last_seen_at: std::time::Instant::now(),
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(60),
    };
    let req_session = RequireSession {
        session: synthetic_session,
        upstream_auth: upstream_auth.clone(),
    };

    let Json(resp) = match target.scope.as_str() {
        "guest" => {
            restore_guest_revision(&state, &req_session, &target, &entry, expected_digest).await?
        }
        "node_network" => {
            restore_node_network_revision(
                &state,
                &req_session,
                &target,
                &entry,
                expected_digest,
                apply_network,
                force,
            )
            .await?
        }
        "firewall" => {
            restore_firewall_revision(&state, &req_session, &target, &entry, expected_digest)
                .await?
        }
        _ => {
            return Err(AppError::BadRequest(format!(
                "unsupported restore scope '{}'",
                target.scope
            )));
        }
    };
    Ok(resp.get("data").cloned().unwrap_or(serde_json::Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_caps_at_100_and_orders_newest_first() {
        let journal = RevisionJournal::new();
        let target = guest_target(100);
        let other_guest = guest_target(101);

        for i in 1..=115u64 {
            let before =
                BTreeMap::from([("memory".into(), serde_json::json!(1024 + (i - 1) * 64))]);
            let after = BTreeMap::from([("memory".into(), serde_json::json!(1024 + i * 64))]);
            let rec = journal.record(RecordParams {
                cluster_id: "prod-dc1".into(),
                target: target.clone(),
                actor: "root@pam".into(),
                operation: format!("Scale RAM #{i}"),
                before_raw: before,
                after_raw: after,
                forced_modified_keys: BTreeSet::new(),
                digest: None,
                rollback_of: None,
                custom_rev_id: Some(format!("rev-test-{i:03}")),
                custom_timestamp_ms: Some(1_700_000_000_000 + i * 1000),
            });
            assert!(rec.is_some());
        }

        // Different resource & different cluster stay isolated
        journal.record(RecordParams {
            cluster_id: "edge-vn".into(),
            target: target.clone(),
            actor: "ops@pve".into(),
            operation: "Edge VM 100 edit".into(),
            before_raw: BTreeMap::new(),
            after_raw: BTreeMap::from([("cores".into(), serde_json::json!(2))]),
            forced_modified_keys: BTreeSet::new(),
            digest: None,
            rollback_of: None,
            custom_rev_id: Some("rev-edge-01".into()),
            custom_timestamp_ms: None,
        });
        journal.record(RecordParams {
            cluster_id: "prod-dc1".into(),
            target: other_guest.clone(),
            actor: "root@pam".into(),
            operation: "VM 101 edit".into(),
            before_raw: BTreeMap::new(),
            after_raw: BTreeMap::from([("cores".into(), serde_json::json!(4))]),
            forced_modified_keys: BTreeSet::new(),
            digest: None,
            rollback_of: None,
            custom_rev_id: Some("rev-101-01".into()),
            custom_timestamp_ms: None,
        });

        let list = journal.list("prod-dc1", &target);
        assert_eq!(list.len(), MAX_PER_RESOURCE);
        assert_eq!(list[0].rev_id, "rev-test-115");
        assert_eq!(list[99].rev_id, "rev-test-016");
        assert!(
            journal
                .get_revision("prod-dc1", &target, "rev-test-001")
                .is_none()
        );
        assert!(
            journal
                .get_revision("prod-dc1", &target, "rev-test-015")
                .is_none()
        );
        assert!(
            journal
                .get_revision("prod-dc1", &target, "rev-test-016")
                .is_some()
        );

        assert_eq!(journal.list("edge-vn", &target).len(), 1);
        assert_eq!(journal.list("prod-dc1", &other_guest).len(), 1);
    }

    #[test]
    fn secret_masking_redacts_passwords_and_tokens_while_preserving_diff() {
        let journal = RevisionJournal::new();
        let target = guest_target(100);

        let before = BTreeMap::from([
            ("memory".into(), serde_json::json!(4096)),
            ("serial0".into(), serde_json::json!("socket")),
            ("cipassword".into(), serde_json::json!(SECRET_MASK)),
            (
                "api_token".into(),
                serde_json::json!("old-secret-token-xyz"),
            ),
        ]);
        let after = BTreeMap::from([
            ("memory".into(), serde_json::json!(8192)),
            ("onboot".into(), serde_json::json!(1)),
            ("cipassword".into(), serde_json::json!("MySuperSecret!Pass")),
            (
                "api_token".into(),
                serde_json::json!("new-secret-token-999"),
            ),
            (
                "description".into(),
                serde_json::json!(
                    "note with PVEAPIToken=root@pam!tok=12345678-1234-1234-1234-1234567890ab"
                ),
            ),
        ]);

        let forced = BTreeSet::from(["cipassword".to_string()]);
        let entry = journal
            .record(RecordParams {
                cluster_id: "prod-dc1".into(),
                target: target.clone(),
                actor: "root@pam".into(),
                operation: "Update Config & Rotate Secret".into(),
                before_raw: before,
                after_raw: after,
                forced_modified_keys: forced,
                digest: None,
                rollback_of: None,
                custom_rev_id: None,
                custom_timestamp_ms: None,
            })
            .expect("entry recorded");

        // Verify +, ~, - diff classification
        assert!(entry.diff.added.contains_key("onboot"));
        assert!(entry.diff.added.contains_key("description"));
        assert!(entry.diff.modified.contains_key("memory"));
        assert!(entry.diff.modified.contains_key("cipassword"));
        assert!(entry.diff.modified.contains_key("api_token"));
        assert!(entry.diff.removed.contains_key("serial0"));

        let ci_item = entry
            .diff
            .changes
            .iter()
            .find(|c| c.key == "cipassword")
            .unwrap();
        assert_eq!(ci_item.symbol, "~");
        assert!(ci_item.masked);
        assert_eq!(ci_item.before, Some(serde_json::json!(SECRET_MASK)));
        assert_eq!(ci_item.after, Some(serde_json::json!(SECRET_MASK)));

        // Verify zero plaintext secret leakage in serialized JSON
        let serialized = serde_json::to_string(&entry).unwrap();
        assert!(!serialized.contains("MySuperSecret!Pass"));
        assert!(!serialized.contains("old-secret-token-xyz"));
        assert!(!serialized.contains("new-secret-token-999"));
        assert!(!serialized.contains("12345678-1234-1234-1234-1234567890ab"));
    }

    #[test]
    fn target_validation_rejects_invalid_scopes_and_traversal() {
        assert_eq!(
            parse_journal_target("guest", "100").unwrap().resource_key,
            "guest:100"
        );
        assert_eq!(
            parse_journal_target("guest", "qemu:100")
                .unwrap()
                .resource_key,
            "guest:100"
        );
        assert_eq!(
            parse_journal_target("node_network", "pve-01")
                .unwrap()
                .resource_key,
            "node:pve-01:network"
        );
        assert_eq!(
            parse_journal_target("firewall", "cluster")
                .unwrap()
                .resource_key,
            "firewall:cluster"
        );
        assert_eq!(
            parse_journal_target("firewall", "node:pve-01")
                .unwrap()
                .resource_key,
            "firewall:node:pve-01"
        );
        assert_eq!(
            parse_journal_target("firewall", "guest:100")
                .unwrap()
                .resource_key,
            "firewall:guest:100"
        );

        assert!(parse_journal_target("unknown", "100").is_err());
        assert!(parse_journal_target("guest", "99").is_err());
        assert!(parse_journal_target("guest", "notanumber").is_err());
        assert!(parse_journal_target("node_network", "../etc").is_err());
        assert!(parse_journal_target("firewall", "badscope").is_err());
    }

    #[test]
    fn mock_seed_populates_vm100_and_pve01_with_masked_secrets_and_rich_diffs() {
        let journal = RevisionJournal::new_with_mock_seed("prod-dc1");

        let vm100_list = journal.list("prod-dc1", &guest_target(100));
        assert_eq!(vm100_list.len(), 4);
        assert_eq!(vm100_list[0].rev_id, "rev-seed-guest-100-04");
        assert!(!vm100_list[0].diff.added.is_empty());
        assert!(!vm100_list[0].diff.modified.is_empty());
        assert!(!vm100_list[0].diff.removed.is_empty());
        let vm100_json = serde_json::to_string(&vm100_list).unwrap();
        assert!(!vm100_json.contains("seed-initial-secret-pw-1"));
        assert!(!vm100_json.contains("seed-rotated-secret-pw-2"));
        assert!(!vm100_json.contains("seed-rotated-secret-pw-4"));
        assert!(vm100_json.contains(SECRET_MASK));

        let net_list = journal.list("prod-dc1", &node_network_target("pve-01"));
        assert_eq!(net_list.len(), 4);
        assert_eq!(net_list[0].rev_id, "rev-seed-net-pve01-04");
        assert!(net_list[0].diff.added.contains_key("vmbr1"));
        assert!(net_list[0].diff.modified.contains_key("eno4"));
        assert!(net_list[0].diff.removed.contains_key("vlan99"));
    }
}
