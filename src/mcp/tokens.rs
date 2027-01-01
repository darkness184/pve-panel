//! Stage M1: Scoped MCP Bearer API Key Lifecycle & Atomic Hash-Only Persistence.
//!
//! Wire format: `pvep_<id8>_<secret43>`
//! - `id8`: 8 lowercase ASCII alphanumeric chars (`[a-z0-9]`)
//! - `secret43`: 256-bit OS CSPRNG encoded as base64url without padding (43 chars)
//! - Persisted at `<data_dir>/mcp_tokens.json` with ONLY metadata + hex `SHA-256(secret43)`.
//! - Verified in constant time via `ring::constant_time::verify_slices_are_equal`.

use crate::auth::session::constant_time_eq;
use crate::config::{McpScopeArg, McpTokenCommand, McpTokenCreateArgs, validate_cluster_id};
use crate::error::AppError;
use crate::mcp::{encode_base64url_nopad, format_utc_rfc3339, now_unix_secs, parse_utc_rfc3339};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const MCP_TOKENS_FILENAME: &str = "mcp_tokens.json";
pub const MCP_TOKENS_SCHEMA_VERSION: u32 = 1;
pub const MAX_TOKEN_NAME_CHARS: usize = 64;
pub const MAX_TOKEN_EXPIRY_DAYS: u32 = 3650;
pub const MAX_STORED_MCP_TOKENS: usize = 512;

const ID8_ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpScope {
    Read,
    Operator,
    Admin,
}

impl McpScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn allows(self, required: McpScope) -> bool {
        self >= required
    }
}

impl From<McpScopeArg> for McpScope {
    fn from(arg: McpScopeArg) -> Self {
        match arg {
            McpScopeArg::Read => Self::Read,
            McpScopeArg::Operator => Self::Operator,
            McpScopeArg::Admin => Self::Admin,
        }
    }
}

impl fmt::Display for McpScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for McpScope {
    type Err = AppError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "operator" => Ok(Self::Operator),
            "admin" => Ok(Self::Admin),
            other => Err(AppError::BadRequest(format!(
                "invalid MCP scope '{other}': expected read, operator, or admin"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTokenRecord {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub secret_sha256: String,
    pub scope: McpScope,
    #[serde(default)]
    pub allowed_clusters: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub last_used_at: Option<String>,
    pub created_by: String,
    #[serde(default)]
    pub revoked: bool,
}

/// Safe public metadata for MCP API keys (NEVER includes plaintext secret or `secret_sha256`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpTokenPublic {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub scope: McpScope,
    pub allowed_clusters: Vec<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_by: String,
    pub revoked: bool,
}

impl From<&McpTokenRecord> for McpTokenPublic {
    fn from(r: &McpTokenRecord) -> Self {
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            prefix: r.prefix.clone(),
            scope: r.scope,
            allowed_clusters: r.allowed_clusters.clone(),
            created_at: r.created_at.clone(),
            expires_at: r.expires_at.clone(),
            last_used_at: r.last_used_at.clone(),
            created_by: r.created_by.clone(),
            revoked: r.revoked,
        }
    }
}

/// One-time creation payload returning the plaintext `pvep_<id8>_<secret43>` token ONCE.
#[derive(Clone, Serialize)]
pub struct CreatedMcpToken {
    #[serde(flatten)]
    pub metadata: McpTokenPublic,
    pub token: String,
}

impl fmt::Debug for CreatedMcpToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedMcpToken")
            .field("metadata", &self.metadata)
            .field("token", &"[REDACTED_MCP_TOKEN]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTokensFile {
    pub version: u32,
    #[serde(default)]
    pub tokens: Vec<McpTokenRecord>,
}

impl Default for McpTokensFile {
    fn default() -> Self {
        Self {
            version: MCP_TOKENS_SCHEMA_VERSION,
            tokens: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct McpTokensSummary {
    pub total: usize,
    pub active: usize,
    pub revoked: usize,
    pub active_by_scope: McpScopeCounts,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct McpScopeCounts {
    pub read: usize,
    pub operator: usize,
    pub admin: usize,
}

#[derive(Debug, Clone)]
pub struct VerifiedMcpToken {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub scope: McpScope,
    pub allowed_clusters: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpAuthError {
    Malformed,
    NotFoundOrInvalid,
    Revoked,
    Expired,
}

impl McpAuthError {
    pub fn reason_code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed_bearer_token",
            Self::NotFoundOrInvalid => "invalid_bearer_token",
            Self::Revoked => "revoked_bearer_token",
            Self::Expired => "expired_bearer_token",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Malformed => "Invalid MCP Bearer token format",
            Self::NotFoundOrInvalid => "Invalid MCP Bearer token",
            Self::Revoked => "MCP Bearer token has been revoked",
            Self::Expired => "MCP Bearer token has expired",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreateMcpTokenParams {
    pub name: String,
    pub scope: McpScope,
    pub expires_days: Option<u32>,
    pub allowed_clusters: Vec<String>,
    pub created_by: String,
}

#[derive(Debug, Default)]
struct StoreInner {
    file: McpTokensFile,
    last_disk_stamp: Option<(SystemTime, u64)>,
}

pub struct McpTokenStore {
    data_dir: PathBuf,
    file_path: PathBuf,
    inner: Mutex<StoreInner>,
    rng: SystemRandom,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl McpTokenStore {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        Self::with_clock(data_dir, Arc::new(now_unix_secs))
    }

    pub fn with_clock(data_dir: PathBuf, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Arc<Self> {
        let file_path = data_dir.join(MCP_TOKENS_FILENAME);
        let store = Arc::new(Self {
            data_dir,
            file_path,
            inner: Mutex::new(StoreInner::default()),
            rng: SystemRandom::new(),
            clock,
        });
        // Best-effort initial load if file already exists (never creates files lazily on read)
        if let Ok(mut guard) = store.inner.lock() {
            let _ = store.reload_if_changed_locked(&mut guard);
        }
        store
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    fn now_secs(&self) -> u64 {
        (self.clock)()
    }

    fn disk_stamp(&self) -> Option<(SystemTime, u64)> {
        let meta = std::fs::metadata(&self.file_path).ok()?;
        let modified = meta.modified().ok()?;
        Some((modified, meta.len()))
    }

    fn reload_if_changed_locked(&self, guard: &mut StoreInner) -> Result<(), AppError> {
        let current_stamp = self.disk_stamp();
        if current_stamp.is_none() {
            if guard.last_disk_stamp.is_some() {
                guard.file = McpTokensFile::default();
                guard.last_disk_stamp = None;
            }
            return Ok(());
        }
        if current_stamp == guard.last_disk_stamp {
            return Ok(());
        }
        let raw = std::fs::read_to_string(&self.file_path).map_err(|e| {
            AppError::Internal(format!(
                "failed to read '{}': {e}",
                self.file_path.display()
            ))
        })?;
        let parsed: McpTokensFile = serde_json::from_str(&raw).map_err(|e| {
            AppError::Internal(format!(
                "failed to parse '{}': {e}",
                self.file_path.display()
            ))
        })?;
        guard.file = parsed;
        guard.last_disk_stamp = current_stamp;
        Ok(())
    }

    fn persist_locked(&self, guard: &mut StoreInner) -> Result<(), AppError> {
        std::fs::create_dir_all(&self.data_dir).map_err(|e| {
            AppError::Internal(format!(
                "failed to create data_dir '{}': {e}",
                self.data_dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.data_dir, std::fs::Permissions::from_mode(0o700));
        }

        let mut nonce = [0u8; 8];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| AppError::Internal("OS CSPRNG failure".to_string()))?;
        let tmp_name = format!(
            ".{MCP_TOKENS_FILENAME}.{}.{}.tmp",
            std::process::id(),
            hex::encode(nonce)
        );
        let tmp_path = self.data_dir.join(tmp_name);

        let serialized = serde_json::to_vec_pretty(&guard.file)
            .map_err(|e| AppError::Internal(format!("failed to serialize mcp_tokens: {e}")))?;

        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path).map_err(|e| {
                AppError::Internal(format!(
                    "failed to open temp file '{}': {e}",
                    tmp_path.display()
                ))
            })?;
            f.write_all(&serialized).map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Internal(format!("failed to write mcp_tokens temp file: {e}"))
            })?;
            f.write_all(b"\n").map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Internal(format!("failed to finalize mcp_tokens temp file: {e}"))
            })?;
            f.sync_all().map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Internal(format!("failed to sync mcp_tokens temp file: {e}"))
            })?;
        }

        if let Err(err) = std::fs::rename(&tmp_path, &self.file_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AppError::Internal(format!(
                "failed to atomically replace '{}': {err}",
                self.file_path.display()
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.file_path, std::fs::Permissions::from_mode(0o600));
        }

        guard.last_disk_stamp = self.disk_stamp();
        Ok(())
    }

    fn generate_id8(&self, existing_prefixes: &HashSet<&str>) -> Result<String, AppError> {
        for _ in 0..64 {
            let mut rnd = [0u8; 8];
            self.rng
                .fill(&mut rnd)
                .map_err(|_| AppError::Internal("OS CSPRNG failure".to_string()))?;
            let id8: String = rnd
                .iter()
                .map(|b| ID8_ALPHABET[(*b as usize) % ID8_ALPHABET.len()] as char)
                .collect();
            if !existing_prefixes.contains(id8.as_str()) {
                return Ok(id8);
            }
        }
        Err(AppError::Internal(
            "failed to allocate unique MCP token prefix".to_string(),
        ))
    }

    fn generate_secret43(&self) -> Result<String, AppError> {
        let mut raw = [0u8; 32];
        self.rng
            .fill(&mut raw)
            .map_err(|_| AppError::Internal("OS CSPRNG failure".to_string()))?;
        Ok(encode_base64url_nopad(&raw))
    }

    pub fn create_token(&self, params: CreateMcpTokenParams) -> Result<CreatedMcpToken, AppError> {
        let name = validate_token_name(&params.name)?;
        if let Some(days) = params.expires_days
            && !(1..=MAX_TOKEN_EXPIRY_DAYS).contains(&days)
        {
            return Err(AppError::BadRequest(format!(
                "expires_days must be between 1 and {MAX_TOKEN_EXPIRY_DAYS}"
            )));
        }

        let mut allowed_clusters = Vec::with_capacity(params.allowed_clusters.len());
        for raw in &params.allowed_clusters {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let valid = validate_cluster_id(trimmed)?;
            if !allowed_clusters.contains(&valid) {
                allowed_clusters.push(valid);
            }
        }

        let created_by = params.created_by.trim();
        let created_by = if created_by.is_empty() {
            "cli".to_string()
        } else {
            created_by.chars().take(64).collect()
        };

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AppError::Internal("token store mutex poisoned".to_string()))?;
        self.reload_if_changed_locked(&mut guard)?;

        if guard.file.tokens.len() >= MAX_STORED_MCP_TOKENS {
            return Err(AppError::BadRequest(format!(
                "maximum number of stored MCP tokens ({MAX_STORED_MCP_TOKENS}) reached"
            )));
        }

        let existing_prefixes: HashSet<&str> = guard
            .file
            .tokens
            .iter()
            .map(|t| t.prefix.as_str())
            .collect();
        let prefix = self.generate_id8(&existing_prefixes)?;
        let secret43 = self.generate_secret43()?;
        debug_assert_eq!(secret43.len(), 43);

        let hash = digest(&SHA256, secret43.as_bytes());
        let secret_sha256 = hex::encode(hash.as_ref());

        let now = self.now_secs();
        let created_at = format_utc_rfc3339(now);
        let expires_at = params
            .expires_days
            .map(|d| format_utc_rfc3339(now.saturating_add(u64::from(d) * 86_400)));

        let record = McpTokenRecord {
            id: format!("tok_{prefix}"),
            name,
            prefix: prefix.clone(),
            secret_sha256,
            scope: params.scope,
            allowed_clusters,
            created_at,
            expires_at,
            last_used_at: None,
            created_by,
            revoked: false,
        };
        let public_meta = McpTokenPublic::from(&record);
        guard.file.version = MCP_TOKENS_SCHEMA_VERSION;
        guard.file.tokens.push(record);
        self.persist_locked(&mut guard)?;

        Ok(CreatedMcpToken {
            metadata: public_meta,
            token: format!("pvep_{prefix}_{secret43}"),
        })
    }

    pub fn list_tokens(&self) -> Result<Vec<McpTokenPublic>, AppError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AppError::Internal("token store mutex poisoned".to_string()))?;
        self.reload_if_changed_locked(&mut guard)?;
        Ok(guard.file.tokens.iter().map(McpTokenPublic::from).collect())
    }

    pub fn summary_counts(&self) -> McpTokensSummary {
        let mut summary = McpTokensSummary {
            total: 0,
            active: 0,
            revoked: 0,
            active_by_scope: McpScopeCounts::default(),
        };
        let Ok(mut guard) = self.inner.lock() else {
            return summary;
        };
        let _ = self.reload_if_changed_locked(&mut guard);
        let now = self.now_secs();
        for tok in &guard.file.tokens {
            summary.total += 1;
            let expired = tok
                .expires_at
                .as_deref()
                .and_then(parse_utc_rfc3339)
                .is_some_and(|exp| now >= exp);
            if tok.revoked || expired {
                summary.revoked += 1;
            } else {
                summary.active += 1;
                match tok.scope {
                    McpScope::Read => summary.active_by_scope.read += 1,
                    McpScope::Operator => summary.active_by_scope.operator += 1,
                    McpScope::Admin => summary.active_by_scope.admin += 1,
                }
            }
        }
        summary
    }

    pub fn revoke_token(&self, id_or_prefix: &str) -> Result<McpTokenPublic, AppError> {
        let needle = id_or_prefix.trim();
        if needle.is_empty() || needle.len() > 64 || needle.chars().any(|c| c.is_control()) {
            return Err(AppError::BadRequest(
                "invalid MCP token ID or prefix".to_string(),
            ));
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AppError::Internal("token store mutex poisoned".to_string()))?;
        self.reload_if_changed_locked(&mut guard)?;

        let exact_idx = guard
            .file
            .tokens
            .iter()
            .position(|t| t.id == needle || t.prefix == needle);

        let target_idx = if let Some(idx) = exact_idx {
            idx
        } else {
            let stripped = needle.strip_prefix("tok_").unwrap_or(needle);
            if stripped.len() < 4 {
                return Err(AppError::NotFound(format!(
                    "MCP token '{needle}' not found"
                )));
            }
            let matches: Vec<usize> = guard
                .file
                .tokens
                .iter()
                .enumerate()
                .filter(|(_, t)| t.prefix.starts_with(stripped) || t.id.starts_with(needle))
                .map(|(i, _)| i)
                .collect();
            match matches.len() {
                0 => {
                    return Err(AppError::NotFound(format!(
                        "MCP token '{needle}' not found"
                    )));
                }
                1 => matches[0],
                _ => {
                    return Err(AppError::BadRequest(format!(
                        "ambiguous MCP token prefix '{needle}'; specify full ID (tok_<id8>)"
                    )));
                }
            }
        };

        guard.file.tokens[target_idx].revoked = true;
        let out = McpTokenPublic::from(&guard.file.tokens[target_idx]);
        self.persist_locked(&mut guard)?;
        Ok(out)
    }

    /// Verifies a raw `pvep_<id8>_<secret43>` Bearer token using constant-time SHA-256 hash
    /// comparison, checking revocation and expiry, and updating `last_used_at`.
    pub fn verify_bearer(&self, raw_token: &str) -> Result<VerifiedMcpToken, McpAuthError> {
        let Some((prefix, secret)) = parse_wire_token(raw_token) else {
            return Err(McpAuthError::Malformed);
        };
        let candidate_hash = digest(&SHA256, secret.as_bytes());

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| McpAuthError::NotFoundOrInvalid)?;
        let _ = self.reload_if_changed_locked(&mut guard);

        let now = self.now_secs();
        let mut matched_idx: Option<usize> = None;
        let mut compared_hash = false;
        for (idx, rec) in guard.file.tokens.iter().enumerate() {
            if rec.prefix != prefix {
                continue;
            }
            let Ok(stored_bytes) = hex::decode(&rec.secret_sha256) else {
                continue;
            };
            compared_hash = true;
            if stored_bytes.len() == 32 && constant_time_eq(&stored_bytes, candidate_hash.as_ref())
            {
                matched_idx = Some(idx);
                break;
            }
        }
        if !compared_hash {
            // Equalize constant-time hash comparison work when prefix is unknown
            let dummy = [0u8; 32];
            let _ = constant_time_eq(&dummy, candidate_hash.as_ref());
        }

        let Some(idx) = matched_idx else {
            return Err(McpAuthError::NotFoundOrInvalid);
        };

        let rec = &mut guard.file.tokens[idx];
        if rec.revoked {
            return Err(McpAuthError::Revoked);
        }
        if let Some(exp_str) = rec.expires_at.as_deref()
            && let Some(exp_secs) = parse_utc_rfc3339(exp_str)
            && now >= exp_secs
        {
            return Err(McpAuthError::Expired);
        }

        let verified = VerifiedMcpToken {
            id: rec.id.clone(),
            name: rec.name.clone(),
            prefix: rec.prefix.clone(),
            scope: rec.scope,
            allowed_clusters: rec.allowed_clusters.clone(),
        };

        let prev_used = rec
            .last_used_at
            .as_deref()
            .and_then(parse_utc_rfc3339)
            .unwrap_or(0);
        let should_persist = now.saturating_sub(prev_used) >= 60 || rec.last_used_at.is_none();
        rec.last_used_at = Some(format_utc_rfc3339(now));
        if should_persist {
            let _ = self.persist_locked(&mut guard);
        }

        Ok(verified)
    }
}

pub fn parse_wire_token(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("pvep_")?;
    let (prefix, secret) = rest.split_once('_')?;
    if prefix.len() != 8
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    if secret.len() != 43
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some((prefix, secret))
}

pub fn validate_token_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "MCP token name cannot be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_TOKEN_NAME_CHARS {
        return Err(AppError::BadRequest(format!(
            "MCP token name exceeds maximum length of {MAX_TOKEN_NAME_CHARS} characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest(
            "MCP token name cannot contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Executes `pve-panel mcp token <create|list|revoke>` CLI subcommands.
pub fn run_cli_token_command(action: &McpTokenCommand, data_dir: &Path) -> Result<(), AppError> {
    let store = McpTokenStore::new(data_dir.to_path_buf());
    match action {
        McpTokenCommand::Create(args) => run_cli_create(&store, args),
        McpTokenCommand::List { json } => {
            let tokens = store.list_tokens()?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&tokens)
                        .map_err(|e| AppError::Internal(e.to_string()))?
                );
            } else if tokens.is_empty() {
                println!("No MCP API keys found in {}", store.file_path().display());
            } else {
                println!(
                    "{:<14} {:<20} {:<10} {:<9} {:<22} {:<22} CLUSTERS",
                    "ID", "NAME", "SCOPE", "STATUS", "CREATED", "EXPIRES"
                );
                for t in &tokens {
                    let status = if t.revoked { "revoked" } else { "active" };
                    let exp = t.expires_at.as_deref().unwrap_or("never");
                    let clusters = if t.allowed_clusters.is_empty() {
                        "*".to_string()
                    } else {
                        t.allowed_clusters.join(",")
                    };
                    println!(
                        "{:<14} {:<20} {:<10} {:<9} {:<22} {:<22} {}",
                        t.id,
                        t.name,
                        t.scope.as_str(),
                        status,
                        t.created_at,
                        exp,
                        clusters
                    );
                }
            }
            Ok(())
        }
        McpTokenCommand::Revoke { id_or_prefix, json } => {
            let revoked = store.revoke_token(id_or_prefix)?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&revoked)
                        .map_err(|e| AppError::Internal(e.to_string()))?
                );
            } else {
                println!(
                    "Revoked MCP API key {} ('{}', scope={})",
                    revoked.id,
                    revoked.name,
                    revoked.scope.as_str()
                );
            }
            Ok(())
        }
    }
}

fn run_cli_create(store: &McpTokenStore, args: &McpTokenCreateArgs) -> Result<(), AppError> {
    let scope = McpScope::from(args.scope);
    let name = args
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("mcp-{}", scope.as_str()));
    let created = store.create_token(CreateMcpTokenParams {
        name,
        scope,
        expires_days: args.expires_days,
        allowed_clusters: args.clusters.clone().unwrap_or_default(),
        created_by: "cli".to_string(),
    })?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&created)
                .map_err(|e| AppError::Internal(e.to_string()))?
        );
    } else {
        println!("Created MCP API key:");
        println!("  ID:       {}", created.metadata.id);
        println!("  Name:     {}", created.metadata.name);
        println!("  Scope:    {}", created.metadata.scope.as_str());
        println!(
            "  Clusters: {}",
            if created.metadata.allowed_clusters.is_empty() {
                "* (all)".to_string()
            } else {
                created.metadata.allowed_clusters.join(", ")
            }
        );
        println!(
            "  Expires:  {}",
            created.metadata.expires_at.as_deref().unwrap_or("never")
        );
        println!("  Token:    {}", created.token);
        println!();
        println!(
            "IMPORTANT: Save this token now. It is stored as a SHA-256 hash and will never be shown again."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "pve_panel_mcp_tok_{label}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scope_ordering_is_read_lt_operator_lt_admin() {
        assert!(McpScope::Read < McpScope::Operator);
        assert!(McpScope::Operator < McpScope::Admin);
        assert!(McpScope::Admin.allows(McpScope::Read));
        assert!(McpScope::Admin.allows(McpScope::Operator));
        assert!(McpScope::Operator.allows(McpScope::Read));
        assert!(!McpScope::Read.allows(McpScope::Operator));
        assert!(!McpScope::Operator.allows(McpScope::Admin));
    }

    #[test]
    fn token_lifecycle_hash_only_persistence_expiry_revocation_and_live_reload() {
        let dir = temp_dir("lifecycle");
        let now = Arc::new(AtomicU64::new(1_767_000_000));
        let now_reader = Arc::clone(&now);
        let clock: Arc<dyn Fn() -> u64 + Send + Sync> =
            Arc::new(move || now_reader.load(Ordering::Acquire));

        let store_server = McpTokenStore::with_clock(dir.clone(), Arc::clone(&clock));
        let store_cli = McpTokenStore::with_clock(dir.clone(), Arc::clone(&clock));

        // Create via CLI store while server store already exists
        let created = store_cli
            .create_token(CreateMcpTokenParams {
                name: "claude-ops".into(),
                scope: McpScope::Operator,
                expires_days: Some(2),
                allowed_clusters: vec!["prod-dc1".into()],
                created_by: "root@pam".into(),
            })
            .unwrap();

        assert!(created.token.starts_with("pvep_"));
        assert_eq!(created.token.len(), 5 + 8 + 1 + 43);
        let (prefix, secret43) = parse_wire_token(&created.token).unwrap();
        assert_eq!(prefix, created.metadata.prefix);
        assert_eq!(created.metadata.id, format!("tok_{prefix}"));

        // Disk file stores hash only — NEVER plaintext secret
        let raw_disk = std::fs::read_to_string(dir.join(MCP_TOKENS_FILENAME)).unwrap();
        assert!(!raw_disk.contains(&created.token));
        assert!(!raw_disk.contains(secret43));
        assert!(raw_disk.contains(&created.metadata.id));
        assert!(raw_disk.contains("\"secret_sha256\""));

        // Running server store reloads immediately and accepts token
        let verified = store_server.verify_bearer(&created.token).unwrap();
        assert_eq!(verified.id, created.metadata.id);
        assert_eq!(verified.scope, McpScope::Operator);
        assert_eq!(verified.allowed_clusters, vec!["prod-dc1".to_string()]);

        // Wrong secret rejected
        let bad_tok = format!("pvep_{prefix}_{}", "A".repeat(43));
        assert_eq!(
            store_server.verify_bearer(&bad_tok).unwrap_err(),
            McpAuthError::NotFoundOrInvalid
        );

        // Expiry enforced deterministically
        now.store(1_767_000_000 + 2 * 86_400 + 5, Ordering::Release);
        assert_eq!(
            store_server.verify_bearer(&created.token).unwrap_err(),
            McpAuthError::Expired
        );

        // Reset clock, revoke via CLI store, and verify server store rejects immediately
        now.store(1_767_000_000 + 100, Ordering::Release);
        assert!(store_server.verify_bearer(&created.token).is_ok());
        store_cli.revoke_token(prefix).unwrap();
        assert_eq!(
            store_server.verify_bearer(&created.token).unwrap_err(),
            McpAuthError::Revoked
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
