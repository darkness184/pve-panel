use crate::error::AppError;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use url::Url;

// =============================================================================
// Centralized Fallback Defaults (Single Source of Truth)
// =============================================================================

pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 2;
pub const DEFAULT_UPDATE_REPO: &str = "darkness184/pve-panel";

pub const DEFAULT_BIND_STR: &str = "127.0.0.1";
pub const DEFAULT_BIND_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
pub const DEFAULT_PORT: u16 = 8007;
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8007";
pub const DEFAULT_PVE_PORT: u16 = 8006;
pub const DEFAULT_SSH_PORT: u16 = 22;
pub const DEFAULT_PVE_URL: &str = "https://127.0.0.1:8006";
pub const DEFAULT_BRAND_TITLE: &str = "PVE Panel";
pub const PROFILE_LABEL_LOCAL: &str = "Local / LAN Comfort";
pub const PROFILE_LABEL_PUBLIC: &str = "Public / Internet Fortress";
pub const MAX_BRAND_TITLE_CHARS: usize = 64;
pub const DEFAULT_DATA_DIR: &str = "./data";
pub const DEFAULT_LOG_LEVEL: &str = "info";

pub const DEFAULT_POLL_INTERVAL_MS: u64 = 2500;
pub const MIN_POLL_INTERVAL_MS: u64 = 250;

pub const DEFAULT_WS_KEEPALIVE_SECS: u64 = 25;
pub const MIN_WS_KEEPALIVE_SECS: u64 = 5;
pub const MAX_WS_KEEPALIVE_SECS: u64 = 3600;

pub const DEFAULT_SESSION_IDLE_MINS: u64 = 480;
pub const DEFAULT_PUBLIC_SESSION_IDLE_MINS: u64 = 30;
pub const MIN_SESSION_IDLE_MINS: u64 = 1;
pub const MAX_SESSION_IDLE_MINS: u64 = 43_200;

pub const DEFAULT_REMEMBER_ME_DAYS: u64 = 7;
pub const MIN_REMEMBER_ME_DAYS: u64 = 1;
pub const MAX_REMEMBER_ME_DAYS: u64 = 365;

pub const DEFAULT_MAX_LOGIN_FAILURES: u32 = 15;
pub const MIN_MAX_LOGIN_FAILURES: u32 = 1;
pub const MAX_MAX_LOGIN_FAILURES: u32 = 1000;

pub const DEFAULT_LOGIN_WINDOW_SECS: u64 = 300;
pub const MIN_LOGIN_WINDOW_SECS: u64 = 1;
pub const MAX_LOGIN_WINDOW_SECS: u64 = 86_400;

pub const DEFAULT_BAN_DURATION_SECS: u64 = 900;
pub const MIN_BAN_DURATION_SECS: u64 = 1;
pub const MAX_BAN_DURATION_SECS: u64 = 604_800;

pub const DEFAULT_ADVISOR_MEM_WARN_PCT: u8 = 90;
pub const DEFAULT_ADVISOR_STORAGE_WARN_PCT: u8 = 85;
pub const DEFAULT_ADVISOR_SNAPSHOT_AGE_DAYS: u32 = 30;
pub const MAX_ADVISOR_SNAPSHOT_AGE_DAYS: u32 = 3650;

/// Returns the default upstream Proxmox VE URL parsed from `DEFAULT_PVE_URL`.
pub fn default_pve_url() -> Url {
    Url::parse(DEFAULT_PVE_URL).expect("DEFAULT_PVE_URL must be a valid URL")
}

/// Extracts deduplicated effective TCP ports from configured Proxmox VE URLs,
/// preserving order and falling back to `DEFAULT_PVE_PORT` when empty.
pub fn extract_pve_ports(urls: &[Url]) -> Vec<u16> {
    let mut ports = Vec::new();
    for u in urls {
        let p = u.port_or_known_default().unwrap_or(DEFAULT_PVE_PORT);
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    if ports.is_empty() {
        ports.push(DEFAULT_PVE_PORT);
    }
    ports
}

/// Composes deduplicated ordered management ports `[pve_ports..., panel_port, ssh_port]`.
/// Under default configuration (`8006`, `8007`, `22`), produces `[8006, 8007, 22]`.
pub fn management_ports_for(panel_port: u16, pve_ports: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    for &p in pve_ports {
        if p > 0 && !out.contains(&p) {
            out.push(p);
        }
    }
    if panel_port > 0 && !out.contains(&panel_port) {
        out.push(panel_port);
    }
    if !out.contains(&DEFAULT_SSH_PORT) {
        out.push(DEFAULT_SSH_PORT);
    }
    out
}

/// Validates an upstream GitHub/mirror repository slug (`<owner>/<repo>`).
pub fn validate_update_repo(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(AppError::Config(format!(
            "invalid update_repo '{raw}': expected <owner>/<repo>"
        )));
    };
    if repo.contains('/')
        || owner.is_empty()
        || repo.is_empty()
        || trimmed.len() > 128
        || owner == "."
        || owner == ".."
        || repo == "."
        || repo == ".."
        || owner.contains("..")
        || repo.contains("..")
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AppError::Config(format!(
            "invalid update_repo '{raw}': expected <owner>/<repo> with ASCII [A-Za-z0-9._-]"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an optional release base URL override (for mirrors or local test servers).
pub fn parse_release_base_url(raw: &str) -> Result<Url, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::Config(
            "invalid release_base_url: must be a valid http(s) URL without whitespace".to_string(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| AppError::Config(format!("invalid release_base_url '{trimmed}': {e}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(AppError::Config(format!(
            "invalid release_base_url '{trimmed}': scheme must be http or https"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(AppError::Config(format!(
            "invalid release_base_url '{trimmed}': missing host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::Config(
            "invalid release_base_url: embedded credentials are not allowed".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::Config(
            "invalid release_base_url: query and fragment are not allowed".to_string(),
        ));
    }
    Ok(parsed)
}

/// Decodes a 32-byte Ed25519 public key from 64-char hex or base64/base64url.
pub fn parse_ed25519_pubkey_bytes(raw: &str) -> Result<[u8; 32], AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Config(
            "release_pubkey cannot be empty".to_string(),
        ));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let decoded = hex::decode(trimmed)
            .map_err(|e| AppError::Config(format!("invalid hex release_pubkey: {e}")))?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| AppError::Config("release_pubkey must be 32 bytes".to_string()))?;
        return Ok(arr);
    }
    let b64url = trimmed
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    let decoded = crate::mcp::decode_base64url_nopad(&b64url)
        .map_err(|e| AppError::Config(format!("invalid release_pubkey: {e}")))?;
    let arr: [u8; 32] = decoded.try_into().map_err(|_| {
        AppError::Config(
            "invalid release_pubkey: expected 32-byte Ed25519 key (64 hex or base64)".to_string(),
        )
    })?;
    Ok(arr)
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Beta,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }
}

impl fmt::Display for UpdateChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpdateChannel {
    type Err = AppError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "stable" => Ok(Self::Stable),
            "beta" => Ok(Self::Beta),
            other => Err(AppError::Config(format!(
                "invalid update_channel '{other}': expected 'stable' or 'beta'"
            ))),
        }
    }
}

/// Validates and trims the panel branding title (1..=64 printable characters, no control chars).
pub fn validate_brand_title(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Config(
            "brand_title cannot be empty or whitespace".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(AppError::Config(
            "brand_title cannot contain control characters".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_BRAND_TITLE_CHARS {
        return Err(AppError::Config(format!(
            "brand_title exceeds maximum length of {MAX_BRAND_TITLE_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an explicit browser Origin (`http://` or `https://`,
/// scheme + host + optional non-default port; rejects paths, credentials, queries, and fragments).
pub fn parse_and_normalize_origin(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': expected http(s)://host[:port]"
        )));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': contains whitespace or control characters"
        )));
    }
    let candidate = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let lower_prefix = candidate.to_ascii_lowercase();
    let after_scheme = if lower_prefix.starts_with("https://") {
        &candidate[8..]
    } else if lower_prefix.starts_with("http://") {
        &candidate[7..]
    } else {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': scheme must be http:// or https://"
        )));
    };
    if after_scheme.is_empty()
        || after_scheme.contains('/')
        || after_scheme.contains('?')
        || after_scheme.contains('#')
        || after_scheme.contains('@')
    {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': must not contain paths, credentials, query, or fragment"
        )));
    }

    let parsed = Url::parse(candidate)
        .map_err(|e| AppError::Config(format!("invalid public origin '{raw}': {e}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': unsupported scheme '{}'",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': credentials are not allowed"
        )));
    }
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': paths, queries, and fragments are not allowed"
        )));
    }
    let Some(host) = parsed.host_str() else {
        return Err(AppError::Config(format!(
            "invalid public origin '{raw}': missing host"
        )));
    };
    let host_lower = host.to_ascii_lowercase();
    let normalized = match parsed.port() {
        Some(port) => format!("{}://{host_lower}:{port}", parsed.scheme()),
        None => format!("{}://{host_lower}", parsed.scheme()),
    };
    Ok(normalized)
}

/// Pure-Rust IPv4/IPv6 CIDR network or single-host IP matcher (used for `--trusted-proxies`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpNet {
    addr: IpAddr,
    prefix_len: u8,
}

impl IpNet {
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn contains(&self, candidate: IpAddr) -> bool {
        let canon = candidate.to_canonical();
        match (self.addr, canon) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(ip) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(ip) & mask) == u128::from(net)
            }
            (IpAddr::V6(net), IpAddr::V4(ip)) => {
                let mapped = ip.to_ipv6_mapped();
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(mapped) & mask) == u128::from(net)
            }
            (IpAddr::V4(_), IpAddr::V6(_)) => false,
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

impl FromStr for IpNet {
    type Err = AppError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AppError::Config(
                "trusted proxy CIDR/IP cannot be empty".to_string(),
            ));
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().map_err(|e| {
                AppError::Config(format!("invalid trusted proxy IP in '{trimmed}': {e}"))
            })?;
            let prefix_len: u8 = prefix_part.trim().parse().map_err(|e| {
                AppError::Config(format!(
                    "invalid trusted proxy prefix length in '{trimmed}': {e}"
                ))
            })?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix_len > 32 {
                        return Err(AppError::Config(format!(
                            "invalid IPv4 CIDR prefix '/{prefix_len}' in '{trimmed}' (must be 0..=32)"
                        )));
                    }
                    let masked = Ipv4Addr::from(u32::from(v4) & ipv4_mask(prefix_len));
                    Ok(Self {
                        addr: IpAddr::V4(masked),
                        prefix_len,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix_len > 128 {
                        return Err(AppError::Config(format!(
                            "invalid IPv6 CIDR prefix '/{prefix_len}' in '{trimmed}' (must be 0..=128)"
                        )));
                    }
                    let masked = Ipv6Addr::from(u128::from(v6) & ipv6_mask(prefix_len));
                    Ok(Self {
                        addr: IpAddr::V6(masked),
                        prefix_len,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed.parse().map_err(|e| {
                AppError::Config(format!("invalid trusted proxy IP '{trimmed}': {e}"))
            })?;
            let canon = ip.to_canonical();
            let prefix_len = match canon {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self {
                addr: canon,
                prefix_len,
            })
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl Serialize for IpNet {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

/// Validates a multi-cluster profile identifier (`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$`,
/// backed by the strict identifier allowlist and rejecting `.`/`..`/traversal/control chars).
pub fn validate_cluster_id(raw: &str) -> Result<String, AppError> {
    let valid = crate::security::validate_strict_identifier(raw, "cluster id")?;
    if valid.len() > 64 {
        return Err(AppError::BadRequest(
            "cluster id must be 1..=64 ASCII characters".to_string(),
        ));
    }
    if !valid
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(AppError::BadRequest(
            "cluster id must start with an ASCII letter or digit".to_string(),
        ));
    }
    Ok(valid.to_string())
}

/// Validates that a Unix file permission mode is strictly owner-only (`mode & 0o077 == 0`).
pub fn check_owner_only_mode(mode: u32, path: &Path, label: &str) -> Result<(), AppError> {
    let masked = mode & 0o777;
    if masked & 0o077 != 0 {
        return Err(AppError::Config(format!(
            "{label} '{}' has overly permissive mode {:04o}; expected owner-only permissions (e.g. 0600 or 0400, no group/other bits)",
            path.display(),
            masked
        )));
    }
    Ok(())
}

/// Reads and parses a Proxmox VE API token from `--token-file` without ever logging file contents.
/// On Unix, enforces owner-only permissions (`mode & 0o077 == 0`).
pub fn read_token_file(path: &Path) -> Result<ApiTokenConfig, AppError> {
    let metadata = std::fs::metadata(path).map_err(|e| {
        AppError::Config(format!(
            "failed to read --token-file '{}': {e}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(AppError::Config(format!(
            "--token-file '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        check_owner_only_mode(metadata.permissions().mode(), path, "--token-file")?;
    }
    let content = std::fs::read_to_string(path).map_err(|e| {
        AppError::Config(format!(
            "failed to read --token-file '{}': {e}",
            path.display()
        ))
    })?;
    let line = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| {
            AppError::Config(format!(
                "--token-file '{}' does not contain an API token",
                path.display()
            ))
        })?;
    ApiTokenConfig::parse(line).map_err(|_| {
        AppError::Config(format!(
            "invalid API token format in --token-file '{}'; expected USER@REALM!TOKENID=SECRET",
            path.display()
        ))
    })
}

/// Parsed Proxmox VE API Token (`USER@REALM!TOKENID=SECRET`).
/// Secret material is redacted in `Debug` and `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiTokenConfig {
    pub full_token_id: String,
    pub user: String,
    pub token_name: String,
    secret: String,
}

impl ApiTokenConfig {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let trimmed = raw.trim();
        let stripped = trimmed.strip_prefix("PVEAPIToken=").unwrap_or(trimmed);
        let (full_id, secret) = stripped.split_once('=').ok_or_else(|| {
            AppError::Config(
                "invalid --token format; expected USER@REALM!TOKENID=SECRET".to_string(),
            )
        })?;
        let full_id = full_id.trim();
        let secret = secret.trim();
        if secret.is_empty() {
            return Err(AppError::Config(
                "invalid --token format; token secret cannot be empty".to_string(),
            ));
        }
        let (user, token_name) = full_id.split_once('!').ok_or_else(|| {
            AppError::Config(
                "invalid --token format; missing '!' separator in USER@REALM!TOKENID".to_string(),
            )
        })?;
        if !user.contains('@') || user.starts_with('@') || user.ends_with('@') {
            return Err(AppError::Config(
                "invalid --token format; user must include @REALM (e.g. root@pam!panel=uuid)"
                    .to_string(),
            ));
        }
        if token_name.is_empty() {
            return Err(AppError::Config(
                "invalid --token format; token name after '!' cannot be empty".to_string(),
            ));
        }
        Ok(Self {
            full_token_id: full_id.to_string(),
            user: user.to_string(),
            token_name: token_name.to_string(),
            secret: secret.to_string(),
        })
    }

    pub fn header_value(&self) -> String {
        format!("PVEAPIToken={}={}", self.full_token_id, self.secret)
    }

    pub fn raw_value(&self) -> String {
        format!("{}={}", self.full_token_id, self.secret)
    }
}

impl fmt::Debug for ApiTokenConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiTokenConfig")
            .field("full_token_id", &self.full_token_id)
            .field("user", &self.user)
            .field("token_name", &self.token_name)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for ApiTokenConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}=[REDACTED]", self.full_token_id)
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpScopeArg {
    Read,
    Operator,
    Admin,
}

impl McpScopeArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSetupTarget {
    #[value(name = "claude-code")]
    ClaudeCode,
    #[value(name = "claude-desktop")]
    ClaudeDesktop,
    #[value(name = "cursor")]
    Cursor,
    #[value(name = "codex")]
    Codex,
    #[value(name = "antigravity")]
    Antigravity,
    #[value(name = "opencode")]
    Opencode,
}

impl McpSetupTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Opencode => "opencode",
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTransportArg {
    Http,
    Stdio,
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct McpStdioArgs {
    /// Hard-cap effective MCP session scope to read-only (never mutates or mints confirm tokens)
    #[arg(long = "read-only")]
    pub read_only: bool,

    /// Pin default target cluster ID for this stdio session
    #[arg(long)]
    pub cluster: Option<String>,

    /// Explicit stdio scope override (capped to read when --read-only is set; default: operator)
    #[arg(long, value_enum)]
    pub scope: Option<McpScopeArg>,

    /// Opt in to admin scope for local stdio sessions (still capped by --read-only)
    #[arg(long = "allow-admin-stdio")]
    pub allow_admin_stdio: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct McpTokenCreateArgs {
    /// Human-readable label for this MCP API key (default: mcp-<scope>)
    #[arg(long)]
    pub name: Option<String>,

    /// Minimum privilege scope granted to this MCP API key
    #[arg(long, value_enum)]
    pub scope: McpScopeArg,

    /// Optional expiration in days (1..=3650)
    #[arg(long = "expires-days")]
    pub expires_days: Option<u32>,

    /// Optional comma-separated list of allowed cluster IDs (empty = all clusters)
    #[arg(long = "clusters", value_delimiter = ',')]
    pub clusters: Option<Vec<String>>,

    /// Emit machine-readable JSON output to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum McpTokenCommand {
    /// Create a new scoped MCP API key (plaintext secret printed once)
    Create(McpTokenCreateArgs),
    /// List configured MCP API keys (metadata only; never secrets)
    List {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Revoke an MCP API key by ID (tok_<id8>) or prefix (<id8>)
    Revoke {
        /// Token ID or prefix to revoke
        id_or_prefix: String,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct McpSetupArgs {
    /// Target AI coding client to configure
    #[arg(value_enum)]
    pub target: McpSetupTarget,

    /// Print configuration snippet and env instructions without writing to disk (default)
    #[arg(long, conflicts_with = "write")]
    pub print: bool,

    /// Non-destructively merge only the pve-panel entry into the client config (creates .bak backup)
    #[arg(long, conflicts_with = "print")]
    pub write: bool,

    /// Override transport mode (default: stdio for claude-desktop, http for all others)
    #[arg(long, value_enum)]
    pub transport: Option<McpTransportArg>,

    /// Optional panel URL hint for setup instructions (credentials are never written to disk)
    #[arg(long)]
    pub url: Option<String>,

    /// Override target configuration file path for deterministic output or testing
    #[arg(long = "config-out")]
    pub config_out: Option<PathBuf>,

    /// Include --read-only when generating a stdio configuration
    #[arg(long = "read-only")]
    pub read_only: bool,

    /// Include --cluster <id> when generating a stdio configuration
    #[arg(long)]
    pub cluster: Option<String>,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum McpCommand {
    /// Run native MCP server over newline-delimited JSON-RPC 2.0 stdin/stdout (logs to stderr only)
    Stdio(McpStdioArgs),
    /// Manage scoped MCP Bearer API keys stored under <data_dir>/mcp_tokens.json
    Token {
        #[command(subcommand)]
        action: McpTokenCommand,
    },
    /// Print or non-destructively install MCP client configuration for 6 AI agents
    Setup(McpSetupArgs),
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct SelfUpdateArgs {
    /// Print current vs target version and exit 0 without modifying disk
    #[arg(long)]
    pub check: bool,

    /// Confirm downloading, verifying SHA256SUMS, self-testing, and atomically replacing binary
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Release channel override (stable or beta)
    #[arg(long, value_enum)]
    pub channel: Option<UpdateChannel>,

    /// Upstream repository slug override (<owner>/<repo>)
    #[arg(long)]
    pub repo: Option<String>,

    /// Optional release base URL override (mirror or local test server)
    #[arg(long = "release-base-url")]
    pub release_base_url: Option<String>,

    /// Optional 32-byte Ed25519 release manifest public key (hex or base64)
    #[arg(long = "release-pubkey")]
    pub release_pubkey: Option<String>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct DoctorArgs {
    /// Emit machine-readable redacted JSON diagnostics to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigMigrateArgs {
    /// Preview schema migration without writing a backup or rewriting config.toml
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Emit machine-readable JSON migration report
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum ConfigCommand {
    /// Safely migrate config.toml to schema_version = 2 with atomic .bak backup
    Migrate(ConfigMigrateArgs),
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthUnlockArgs {
    /// Specific client IP address (IPv4 or IPv6) to unlock from login cooldown/ban
    #[arg(long)]
    pub ip: Option<String>,

    /// Unlock all currently jailed / rate-limited client IPs
    #[arg(long)]
    pub all: bool,

    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum AuthCommand {
    /// Clear login cooldowns or brute-force IP bans for a running panel instance
    Unlock(AuthUnlockArgs),
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Native Model Context Protocol (MCP) server, scoped key manager, and agent setup
    Mcp {
        #[command(subcommand)]
        action: McpCommand,
    },
    /// Manage authentication lockouts and unlock rate-limited client IPs
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// Check for or perform SHA256SUMS-verified atomic in-place binary update with .prev rollback
    #[command(name = "self-update")]
    SelfUpdate(SelfUpdateArgs),
    /// Run redacted system, TLS, MCP token summary, update, and cluster diagnostics
    Doctor(DoctorArgs),
    /// Inspect and migrate versioned TOML configuration files (schema_version = 2)
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
}

#[derive(Parser, Debug, Default, Clone)]
#[command(
    name = "pve-panel",
    version,
    about = "Fast single-binary Rust control panel replacing Proxmox VE web UI"
)]
pub struct CliArgs {
    /// Path to TOML configuration file (defaults to ./config.toml if present)
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Full bind IP:PORT (default 127.0.0.1:8007). Within each precedence layer
    /// (TOML -> Env -> CLI), `listen` sets both IP and port, then `bind` overrides IP,
    /// and `port` overrides port.
    #[arg(long)]
    pub listen: Option<String>,

    /// Bind IP address (overrides the IP component of `listen` within this layer)
    #[arg(long)]
    pub bind: Option<String>,

    /// Listen TCP port 1..=65535 (overrides the port component of `listen` within this layer)
    #[arg(long)]
    pub port: Option<u16>,

    /// Custom UI branding title shown in login, top bar, and page title (1..=64 chars, default "PVE Panel")
    #[arg(long)]
    pub brand_title: Option<String>,

    /// Persistent data directory path (created lazily when needed, default "./data")
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    /// Comma-separated allowed browser origins (http(s)://host[:port]) for Origin/CSRF & WS allowlist
    #[arg(long = "public-origins", value_delimiter = ',')]
    pub public_origins: Option<Vec<String>>,

    /// Comma-separated trusted reverse-proxy CIDRs or IPs (IPv4/IPv6) for forwarded IP headers
    #[arg(long = "trusted-proxies", value_delimiter = ',')]
    pub trusted_proxies: Option<Vec<String>>,

    /// Comma-separated Proxmox VE cluster node URLs for multi-node failover
    #[arg(
        long = "pve-urls",
        visible_alias = "pve-url",
        value_delimiter = ',',
        global = true
    )]
    pub pve_urls: Option<Vec<String>>,

    /// Optional Proxmox VE API token (USER@REALM!TOKENID=SECRET); enables Appliance Mode.
    /// When both `--token` and `--token-file` are provided in the same layer, `--token` wins.
    #[arg(long, global = true)]
    pub token: Option<String>,

    /// Path to a file containing a Proxmox VE API token (USER@REALM!TOKENID=SECRET); enables Appliance Mode.
    /// On Unix requires owner-only permissions (no group/other bits, e.g. 0600).
    #[arg(long, global = true)]
    pub token_file: Option<PathBuf>,

    /// Opt-in Public / Internet Fortress security profile (forces HTTPS/TLS 1.3, HSTS, Secure cookies,
    /// 30-min default idle timeout unless explicitly overridden, and strict lockout policy)
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub public_mode: Option<bool>,

    /// Serve native HTTPS using an auto-generated/reused ECDSA P-256 self-signed cert under --data-dir.
    /// Explicit `--tls-cert` + `--tls-key` takes precedence if also set.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub auto_tls: Option<bool>,

    /// Path to explicit PEM TLS certificate chain (must be paired with --tls-key; wins over --auto-tls)
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,

    /// Path to explicit PEM TLS private key (must be paired with --tls-cert; wins over --auto-tls)
    #[arg(long)]
    pub tls_key: Option<PathBuf>,

    /// Enforce second-factor authentication (2FA/TOTP). In Pass-Through Mode, rejects logins that did not
    /// complete a Proxmox VE 2FA challenge (fail closed). In Appliance Mode, fails closed at startup.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub require_tfa: Option<bool>,

    /// Optional panel password protecting panel access in Appliance Mode
    #[arg(long)]
    pub panel_password: Option<String>,

    /// Accept self-signed/untrusted upstream PVE TLS certificates
    #[arg(long, num_args = 0..=1, default_missing_value = "true", global = true)]
    pub insecure: Option<bool>,

    /// Path to custom PEM CA certificate for upstream PVE TLS verification
    #[arg(long, global = true)]
    pub ca_cert: Option<PathBuf>,

    /// Allow reqwest to use system/environment HTTP proxies (default false; .no_proxy() by default)
    #[arg(long, num_args = 0..=1, default_missing_value = "true", global = true)]
    pub use_system_proxy: Option<bool>,

    /// Serve frontend assets live from disk directory instead of embedded rust-embed assets
    #[arg(long)]
    pub dev_web_dir: Option<PathBuf>,

    /// Run built-in realistic multi-cluster Proxmox VE simulator
    #[arg(long, num_args = 0..=1, default_missing_value = "true", global = true)]
    pub mock_pve: Option<bool>,

    /// Collector polling interval in milliseconds (min 250, default 2500)
    #[arg(long)]
    pub poll_interval_ms: Option<u64>,

    /// WebSocket terminal keepalive interval in seconds (5..=3600, default 25)
    #[arg(long)]
    pub ws_keepalive_secs: Option<u64>,

    /// Panel session idle timeout in minutes (1..=43200, default 480)
    #[arg(long)]
    pub session_idle_mins: Option<u64>,

    /// Remember-me session lifetime in days (1..=365, default 7)
    #[arg(long)]
    pub remember_me_days: Option<u64>,

    /// Maximum consecutive failed logins before temporary ban (1..=1000, default 5)
    #[arg(long)]
    pub max_login_failures: Option<u32>,

    /// Sliding window in seconds for counting failed logins (1..=86400, default 300)
    #[arg(long)]
    pub login_window_secs: Option<u64>,

    /// Temporary ban duration in seconds after max login failures (1..=604800, default 900)
    #[arg(long)]
    pub ban_duration_secs: Option<u64>,

    /// Proactive Health Advisor memory overcommit warning threshold % (1..=100, default 90)
    #[arg(long)]
    pub advisor_mem_warn_pct: Option<u8>,

    /// Proactive Health Advisor storage capacity warning threshold % (1..=100, default 85)
    #[arg(long)]
    pub advisor_storage_warn_pct: Option<u8>,

    /// Proactive Health Advisor aged CoW snapshot warning threshold in days (1..=3650, default 30)
    #[arg(long)]
    pub advisor_snapshot_age_days: Option<u32>,

    /// Acknowledge unauthenticated Appliance Mode exposure on non-loopback listen address
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub allow_unauthenticated_lan: Option<bool>,

    /// Tracing log filter (default info)
    #[arg(long, global = true)]
    pub log_level: Option<String>,

    /// Optional JSON file path for persisting custom/captured blueprints
    #[arg(long, global = true)]
    pub blueprints_file: Option<PathBuf>,

    /// Run fast offline binary integrity self-test (ring crypto, config, embedded assets) and exit
    #[arg(long = "self-test", global = true)]
    pub self_test: bool,

    /// Disable background 6-hour release update checks
    #[arg(long = "no-update-check", num_args = 0..=1, default_missing_value = "true", global = true)]
    pub no_update_check: Option<bool>,

    /// Disable in-place binary self-update
    #[arg(long = "no-self-update", num_args = 0..=1, default_missing_value = "true", global = true)]
    pub no_self_update: Option<bool>,

    /// Release update channel (stable or beta, default stable)
    #[arg(long = "update-channel", value_enum)]
    pub update_channel: Option<UpdateChannel>,

    /// Upstream release repository slug (<owner>/<repo>, default darkness184/pve-panel)
    #[arg(long)]
    pub repo: Option<String>,

    /// Optional release mirror/test base URL override (e.g. https://mirror.example/releases)
    #[arg(long = "release-base-url")]
    pub release_base_url: Option<String>,

    /// Optional 32-byte Ed25519 public key (hex/base64) for signed release-manifest.json verification
    #[arg(long = "release-pubkey")]
    pub release_pubkey: Option<String>,

    /// Opt in to allowing MCP `guest_agent_exec` tool calls (disabled by default; returns GUEST_EXEC_DISABLED unless enabled)
    #[arg(long = "enable-mcp-guest-exec", num_args = 0..=1, default_missing_value = "true", global = true)]
    pub enable_mcp_guest_exec: Option<bool>,

    /// Optional CLI subcommand (omit to run the HTTP/HTTPS control panel server)
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(untagged)]
enum StringOrVec {
    Vec(Vec<String>),
    Str(String),
}

impl StringOrVec {
    fn into_items(self) -> Vec<String> {
        match self {
            Self::Vec(v) => v,
            Self::Str(s) => s
                .split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect(),
        }
    }
}

#[derive(Deserialize, Default, Debug, Clone)]
struct FileClusterConfig {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    pve_urls: Option<Vec<String>>,
    #[serde(default)]
    pve_url: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    insecure: Option<bool>,
}

#[derive(Deserialize, Default, Debug)]
struct FileConfig {
    schema_version: Option<u32>,
    listen: Option<String>,
    bind: Option<String>,
    port: Option<u16>,
    brand_title: Option<String>,
    data_dir: Option<PathBuf>,
    public_origins: Option<StringOrVec>,
    trusted_proxies: Option<StringOrVec>,
    pve_urls: Option<Vec<String>>,
    pve_url: Option<String>,
    token: Option<String>,
    token_file: Option<PathBuf>,
    public_mode: Option<bool>,
    auto_tls: Option<bool>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    require_tfa: Option<bool>,
    panel_password: Option<String>,
    insecure: Option<bool>,
    ca_cert: Option<PathBuf>,
    use_system_proxy: Option<bool>,
    dev_web_dir: Option<PathBuf>,
    mock_pve: Option<bool>,
    poll_interval_ms: Option<u64>,
    ws_keepalive_secs: Option<u64>,
    session_idle_mins: Option<u64>,
    remember_me_days: Option<u64>,
    max_login_failures: Option<u32>,
    login_window_secs: Option<u64>,
    ban_duration_secs: Option<u64>,
    advisor_mem_warn_pct: Option<u8>,
    advisor_storage_warn_pct: Option<u8>,
    advisor_snapshot_age_days: Option<u32>,
    allow_unauthenticated_lan: Option<bool>,
    log_level: Option<String>,
    #[serde(default)]
    blueprints_file: Option<PathBuf>,
    #[serde(default)]
    update_check: Option<bool>,
    #[serde(default)]
    update_channel: Option<String>,
    #[serde(default)]
    update_repo: Option<String>,
    #[serde(default)]
    self_update_enabled: Option<bool>,
    #[serde(default)]
    release_base_url: Option<String>,
    #[serde(default)]
    release_pubkey: Option<String>,
    #[serde(default)]
    enable_mcp_guest_exec: Option<bool>,
    #[serde(default)]
    clusters: Option<Vec<FileClusterConfig>>,
}

/// Summary of an automatic or CLI `config.toml` schema migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigMigrationReport {
    pub config_path: PathBuf,
    pub from_version: u32,
    pub to_version: u32,
    pub migrated: bool,
    pub persisted: bool,
    pub read_only_fallback: bool,
    pub backup_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct ConfigMigrationNotice {
    from_version: u32,
    to_version: u32,
    read_only_fallback: bool,
    config_path_hint: String,
    emitted: bool,
}

/// Configured Proxmox VE cluster profile (`[[clusters]]` or synthesized default).
/// Secret token material is always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ClusterProfileConfig {
    pub id: String,
    pub name: String,
    pub pve_urls: Vec<Url>,
    pub token: Option<ApiTokenConfig>,
    pub insecure: bool,
}

fn sanitize_urls_for_debug(urls: &[Url]) -> Vec<String> {
    urls.iter()
        .map(crate::pve::client::sanitize_url_for_display)
        .collect()
}

impl fmt::Debug for ClusterProfileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterProfileConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("pve_urls", &sanitize_urls_for_debug(&self.pve_urls))
            .field("token", &self.token)
            .field("insecure", &self.insecure)
            .finish()
    }
}

#[derive(Clone)]
pub struct AppConfig {
    pub schema_version: u32,
    pub listen: SocketAddr,
    pub brand_title: String,
    pub data_dir: PathBuf,
    pub public_origins: Vec<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub pve_urls: Vec<Url>,
    pub token: Option<ApiTokenConfig>,
    pub token_file: Option<PathBuf>,
    pub public_mode: bool,
    pub auto_tls: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub require_tfa: bool,
    pub panel_password: Option<String>,
    pub insecure: bool,
    pub ca_cert: Option<PathBuf>,
    pub use_system_proxy: bool,
    pub dev_web_dir: Option<PathBuf>,
    pub mock_pve: bool,
    pub poll_interval_ms: u64,
    pub ws_keepalive_secs: u64,
    pub session_idle_mins: u64,
    pub session_idle_mins_explicit: bool,
    pub remember_me_days: u64,
    pub max_login_failures: u32,
    pub login_window_secs: u64,
    pub ban_duration_secs: u64,
    pub advisor_mem_warn_pct: u8,
    pub advisor_storage_warn_pct: u8,
    pub advisor_snapshot_age_days: u32,
    pub allow_unauthenticated_lan: bool,
    pub log_level: String,
    pub blueprints_file: Option<PathBuf>,
    pub update_check: bool,
    pub update_channel: UpdateChannel,
    pub update_repo: String,
    pub self_update_enabled: bool,
    pub release_base_url: Option<Url>,
    pub release_pubkey: Option<[u8; 32]>,
    pub enable_mcp_guest_exec: bool,
    pub config_path: Option<PathBuf>,
    pub clusters: Vec<ClusterProfileConfig>,
    migration_notice: Option<ConfigMigrationNotice>,
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("schema_version", &self.schema_version)
            .field("listen", &self.listen)
            .field("brand_title", &self.brand_title)
            .field("data_dir", &self.data_dir)
            .field("public_origins", &self.public_origins)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("pve_urls", &sanitize_urls_for_debug(&self.pve_urls))
            .field("token", &self.token)
            .field("token_file", &self.token_file)
            .field("public_mode", &self.public_mode)
            .field("auto_tls", &self.auto_tls)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("require_tfa", &self.require_tfa)
            .field(
                "panel_password",
                &self.panel_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("insecure", &self.insecure)
            .field("ca_cert", &self.ca_cert)
            .field("use_system_proxy", &self.use_system_proxy)
            .field("dev_web_dir", &self.dev_web_dir)
            .field("mock_pve", &self.mock_pve)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("ws_keepalive_secs", &self.ws_keepalive_secs)
            .field("session_idle_mins", &self.session_idle_mins)
            .field(
                "session_idle_mins_explicit",
                &self.session_idle_mins_explicit,
            )
            .field("remember_me_days", &self.remember_me_days)
            .field("max_login_failures", &self.max_login_failures)
            .field("login_window_secs", &self.login_window_secs)
            .field("ban_duration_secs", &self.ban_duration_secs)
            .field("advisor_mem_warn_pct", &self.advisor_mem_warn_pct)
            .field("advisor_storage_warn_pct", &self.advisor_storage_warn_pct)
            .field("advisor_snapshot_age_days", &self.advisor_snapshot_age_days)
            .field("allow_unauthenticated_lan", &self.allow_unauthenticated_lan)
            .field("log_level", &self.log_level)
            .field("blueprints_file", &self.blueprints_file)
            .field("update_check", &self.update_check)
            .field("update_channel", &self.update_channel)
            .field("update_repo", &self.update_repo)
            .field("self_update_enabled", &self.self_update_enabled)
            .field(
                "release_base_url",
                &self
                    .release_base_url
                    .as_ref()
                    .map(crate::pve::client::sanitize_url_for_display),
            )
            .field("has_release_pubkey", &self.release_pubkey.is_some())
            .field("enable_mcp_guest_exec", &self.enable_mcp_guest_exec)
            .field("config_path", &self.config_path)
            .field("clusters", &self.clusters)
            .finish()
    }
}

fn apply_listen_layer(
    bind_ip: &mut IpAddr,
    port: &mut u16,
    listen: Option<&str>,
    bind: Option<&str>,
    layer_port: Option<u16>,
    source_label: &str,
) -> Result<(), AppError> {
    if let Some(raw_listen) = listen {
        let addr: SocketAddr = raw_listen.trim().parse().map_err(|e| {
            AppError::Config(format!(
                "invalid {source_label} listen address '{raw_listen}': {e}"
            ))
        })?;
        if addr.port() == 0 {
            return Err(AppError::Config(format!(
                "invalid {source_label} listen address '{raw_listen}': port must be between 1 and 65535"
            )));
        }
        *bind_ip = addr.ip();
        *port = addr.port();
    }
    if let Some(raw_bind) = bind {
        let parsed_ip: IpAddr = raw_bind.trim().parse().map_err(|e| {
            AppError::Config(format!("invalid {source_label} bind IP '{raw_bind}': {e}"))
        })?;
        *bind_ip = parsed_ip;
    }
    if let Some(p) = layer_port {
        if p == 0 {
            return Err(AppError::Config(format!(
                "invalid {source_label} port '0': port must be between 1 and 65535"
            )));
        }
        *port = p;
    }
    Ok(())
}

/// Checks whether a `std::io::Error` indicates a read-only file/directory or permission denial.
fn is_readonly_or_permission_err(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(13 | 30)) {
        // EACCES (13), EROFS (30)
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(5 | 19)) {
        // ERROR_ACCESS_DENIED (5), ERROR_WRITE_PROTECT (19)
        return true;
    }
    false
}

fn compact_utc_timestamp(unix_secs: u64) -> String {
    let rfc = crate::mcp::format_utc_rfc3339(unix_secs);
    rfc.replace(['-', ':'], "")
}

/// Computes a collision-free backup path (`<config>.v<old>.bak`, or
/// `<config>.v<old>.<YYYYMMDDTHHMMSSZ>.bak` when the primary backup already exists).
pub fn choose_config_backup_path(config_path: &Path, old_version: u32) -> PathBuf {
    let base = config_path.display().to_string();
    let primary = PathBuf::from(format!("{base}.v{old_version}.bak"));
    if !primary.exists() {
        return primary;
    }
    let ts = compact_utc_timestamp(crate::mcp::now_unix_secs());
    let stamped = PathBuf::from(format!("{base}.v{old_version}.{ts}.bak"));
    if !stamped.exists() {
        return stamped;
    }
    for n in 1..=9999u32 {
        let candidate = PathBuf::from(format!("{base}.v{old_version}.{ts}.{n}.bak"));
        if !candidate.exists() {
            return candidate;
        }
    }
    stamped
}

fn normalize_legacy_pve_url_in_table(table: &mut toml::Table) {
    if let Some(val) = table.remove("pve_url") {
        let has_nonempty_urls = table
            .get("pve_urls")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| !arr.is_empty());
        if !has_nonempty_urls
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            table.insert(
                "pve_urls".to_string(),
                toml::Value::Array(vec![toml::Value::String(s.trim().to_string())]),
            );
        }
    }
}

fn migrate_v0_to_v1(table: &mut toml::Table) {
    normalize_legacy_pve_url_in_table(table);
    if let Some(toml::Value::Array(clusters)) = table.get_mut("clusters") {
        for item in clusters.iter_mut() {
            if let toml::Value::Table(ct) = item {
                normalize_legacy_pve_url_in_table(ct);
            }
        }
    }
    table.insert("schema_version".to_string(), toml::Value::Integer(1));
}

fn migrate_v1_to_v2(table: &mut toml::Table) {
    table.insert(
        "schema_version".to_string(),
        toml::Value::Integer(i64::from(CURRENT_CONFIG_SCHEMA_VERSION)),
    );
    if !table.contains_key("update_check") {
        table.insert("update_check".to_string(), toml::Value::Boolean(true));
    }
    if !table.contains_key("update_channel") {
        table.insert(
            "update_channel".to_string(),
            toml::Value::String(UpdateChannel::Stable.as_str().to_string()),
        );
    }
    if !table.contains_key("self_update_enabled") {
        table.insert(
            "self_update_enabled".to_string(),
            toml::Value::Boolean(true),
        );
    }
}

/// Applies ordered, idempotent schema migrations (`v0 -> v1 -> v2`) to a parsed TOML table.
/// Fails closed if `schema_version > CURRENT_CONFIG_SCHEMA_VERSION`.
pub fn migrate_toml_table(table: &mut toml::Table, path: &Path) -> Result<(u32, bool), AppError> {
    let old_version = match table.get("schema_version") {
        None => 0u32,
        Some(toml::Value::Integer(v)) if *v >= 0 => u32::try_from(*v).map_err(|_| {
            AppError::Config(format!(
                "config file '{}' has out-of-range schema_version",
                path.display()
            ))
        })?,
        Some(_) => {
            return Err(AppError::Config(format!(
                "config file '{}' has invalid schema_version: expected non-negative integer",
                path.display()
            )));
        }
    };

    if old_version > CURRENT_CONFIG_SCHEMA_VERSION {
        return Err(AppError::Config(format!(
            "config file '{}' has unsupported future schema_version = {old_version} \
             (maximum supported by this pve-panel binary is {CURRENT_CONFIG_SCHEMA_VERSION}); \
             upgrade pve-panel or restore a matching '{}.v{CURRENT_CONFIG_SCHEMA_VERSION}.bak' backup",
            path.display(),
            path.display()
        )));
    }

    if old_version == CURRENT_CONFIG_SCHEMA_VERSION {
        return Ok((old_version, false));
    }

    let mut cur = old_version;
    while cur < CURRENT_CONFIG_SCHEMA_VERSION {
        match cur {
            0 => {
                migrate_v0_to_v1(table);
                cur = 1;
            }
            1 => {
                migrate_v1_to_v2(table);
                cur = 2;
            }
            _ => break,
        }
    }
    Ok((old_version, true))
}

fn serialize_migrated_toml_table(table: &toml::Table) -> Result<String, AppError> {
    let mut scalar_keys = Vec::new();
    let mut table_keys = Vec::new();
    for (k, v) in table {
        if k == "schema_version" {
            continue;
        }
        let is_table_like = matches!(v, toml::Value::Table(_))
            || matches!(
                v,
                toml::Value::Array(arr) if arr.iter().any(|item| matches!(item, toml::Value::Table(_)))
            );
        if is_table_like {
            table_keys.push(k.clone());
        } else {
            scalar_keys.push(k.clone());
        }
    }

    let mut out = String::new();
    if let Some(sv) = table.get("schema_version") {
        let mut head = toml::Table::new();
        head.insert("schema_version".to_string(), sv.clone());
        let s = toml::to_string_pretty(&toml::Value::Table(head))
            .map_err(|e| AppError::Config(format!("failed to serialize migrated config: {e}")))?;
        out.push_str(&s);
    }
    if !scalar_keys.is_empty() {
        let mut scalars = toml::Table::new();
        for k in scalar_keys {
            if let Some(v) = table.get(&k) {
                scalars.insert(k, v.clone());
            }
        }
        let s = toml::to_string_pretty(&toml::Value::Table(scalars))
            .map_err(|e| AppError::Config(format!("failed to serialize migrated config: {e}")))?;
        out.push_str(&s);
    }
    if !table_keys.is_empty() {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        let mut tables = toml::Table::new();
        for k in table_keys {
            if let Some(v) = table.get(&k) {
                tables.insert(k, v.clone());
            }
        }
        let s = toml::to_string_pretty(&toml::Value::Table(tables))
            .map_err(|e| AppError::Config(format!("failed to serialize migrated config: {e}")))?;
        out.push_str(&s);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn write_config_backup_and_atomic_replace(
    path: &Path,
    original_bytes: &[u8],
    migrated_toml: &str,
    old_version: u32,
) -> Result<PathBuf, std::io::Error> {
    use std::io::Write;
    if let Ok(sym_meta) = std::fs::symlink_metadata(path)
        && sym_meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to overwrite symlinked config file during schema migration; run config migrate against the target file directly",
        ));
    }
    let bak_path = choose_config_backup_path(path, old_version);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config.toml");

    // 1. Copy exact original bytes to versioned .bak (mode 0600 on Unix)
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut bak_file = opts.open(&bak_path)?;
        bak_file.write_all(original_bytes)?;
        bak_file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bak_path, std::fs::Permissions::from_mode(0o600));
        }
    }

    // 2. Write migrated TOML to same-directory temp file, sync_all(), and atomically rename
    let mut rnd = [0u8; 6];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rnd);
    let tmp_path = parent.join(format!(
        ".{file_name}.migrate.{}.{}.tmp",
        std::process::id(),
        hex::encode(rnd)
    ));

    #[cfg(unix)]
    let orig_mode: Option<u32> = std::fs::metadata(path).ok().map(|m| {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777
    });

    let write_tmp_res = (|| -> Result<(), std::io::Error> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(orig_mode.unwrap_or(0o600));
        }
        let mut tmp_file = opts.open(&tmp_path)?;
        tmp_file.write_all(migrated_toml.as_bytes())?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_tmp_res {
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_file(&bak_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_file(&bak_path);
        return Err(err);
    }

    #[cfg(unix)]
    if let Some(mode) = orig_mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }

    Ok(bak_path)
}

fn has_active_tracing_subscriber() -> bool {
    tracing::dispatcher::get_default(|d| !d.is::<tracing::subscriber::NoSubscriber>())
}

fn emit_migration_log(notice: &ConfigMigrationNotice) {
    if notice.read_only_fallback {
        tracing::warn!(
            from_version = notice.from_version,
            to_version = notice.to_version,
            "config file is read-only; applied schema migration v{} -> v{} in memory (run 'sudo pve-panel config migrate --config {}' to persist)",
            notice.from_version,
            notice.to_version,
            notice.config_path_hint
        );
    } else {
        tracing::info!(
            from_version = notice.from_version,
            to_version = notice.to_version,
            "config schema migrated from v{} to v{}; backup written",
            notice.from_version,
            notice.to_version
        );
    }
}

fn load_and_migrate_file_config(
    path: &Path,
    persist_migration: bool,
    allow_readonly_fallback: bool,
) -> Result<
    (
        FileConfig,
        ConfigMigrationReport,
        Option<ConfigMigrationNotice>,
    ),
    AppError,
> {
    let raw_bytes = std::fs::read(path).map_err(|e| {
        AppError::Config(format!(
            "failed to read config file '{}': {e}",
            path.display()
        ))
    })?;
    let content = std::str::from_utf8(&raw_bytes).map_err(|e| {
        AppError::Config(format!(
            "config file '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    let mut table: toml::Table = toml::from_str(content).map_err(|e| {
        AppError::Config(format!(
            "failed to parse TOML config '{}': {e}",
            path.display()
        ))
    })?;

    let (from_version, migrated) = migrate_toml_table(&mut table, path)?;
    let migrated_toml = if migrated {
        Some(serialize_migrated_toml_table(&table)?)
    } else {
        None
    };

    // Validate the migrated TOML deserializes into FileConfig BEFORE modifying disk
    let parsed: FileConfig = if let Some(ref text) = migrated_toml {
        toml::from_str(text).map_err(|e| {
            AppError::Config(format!(
                "failed to validate migrated TOML config '{}': {e}",
                path.display()
            ))
        })?
    } else {
        toml::from_str(content).map_err(|e| {
            AppError::Config(format!(
                "failed to parse TOML config '{}': {e}",
                path.display()
            ))
        })?
    };

    if !migrated {
        return Ok((
            parsed,
            ConfigMigrationReport {
                config_path: path.to_path_buf(),
                from_version,
                to_version: CURRENT_CONFIG_SCHEMA_VERSION,
                migrated: false,
                persisted: false,
                read_only_fallback: false,
                backup_path: None,
            },
            None,
        ));
    }

    if !persist_migration {
        return Ok((
            parsed,
            ConfigMigrationReport {
                config_path: path.to_path_buf(),
                from_version,
                to_version: CURRENT_CONFIG_SCHEMA_VERSION,
                migrated: true,
                persisted: false,
                read_only_fallback: false,
                backup_path: None,
            },
            None,
        ));
    }

    let safe_hint = crate::format_safe_data_dir(path);
    match write_config_backup_and_atomic_replace(
        path,
        &raw_bytes,
        migrated_toml.as_deref().unwrap_or(content),
        from_version,
    ) {
        Ok(bak_path) => {
            let mut notice = ConfigMigrationNotice {
                from_version,
                to_version: CURRENT_CONFIG_SCHEMA_VERSION,
                read_only_fallback: false,
                config_path_hint: safe_hint,
                emitted: false,
            };
            if has_active_tracing_subscriber() {
                emit_migration_log(&notice);
                notice.emitted = true;
            }
            Ok((
                parsed,
                ConfigMigrationReport {
                    config_path: path.to_path_buf(),
                    from_version,
                    to_version: CURRENT_CONFIG_SCHEMA_VERSION,
                    migrated: true,
                    persisted: true,
                    read_only_fallback: false,
                    backup_path: Some(bak_path),
                },
                Some(notice),
            ))
        }
        Err(io_err) if allow_readonly_fallback && is_readonly_or_permission_err(&io_err) => {
            let mut notice = ConfigMigrationNotice {
                from_version,
                to_version: CURRENT_CONFIG_SCHEMA_VERSION,
                read_only_fallback: true,
                config_path_hint: safe_hint,
                emitted: false,
            };
            if has_active_tracing_subscriber() {
                emit_migration_log(&notice);
                notice.emitted = true;
            }
            Ok((
                parsed,
                ConfigMigrationReport {
                    config_path: path.to_path_buf(),
                    from_version,
                    to_version: CURRENT_CONFIG_SCHEMA_VERSION,
                    migrated: true,
                    persisted: false,
                    read_only_fallback: true,
                    backup_path: None,
                },
                Some(notice),
            ))
        }
        Err(io_err) => Err(AppError::Config(format!(
            "failed to migrate config file '{}' on disk: {io_err}",
            path.display()
        ))),
    }
}

/// Runs explicit `pve-panel config migrate [--config <path>] [--dry-run] [--json]`.
pub fn run_cli_config_migrate(
    cli: &CliArgs,
    args: &ConfigMigrateArgs,
    env_map: &HashMap<String, String>,
    cwd: &Path,
) -> Result<ConfigMigrationReport, AppError> {
    let target_path = cli
        .config
        .clone()
        .or_else(|| env_non_empty(env_map, "PVE_PANEL_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| cwd.join("config.toml"));
    if !target_path.is_file() {
        return Err(AppError::Config(format!(
            "config file '{}' not found; pass --config <path>",
            target_path.display()
        )));
    }

    // First validate the full migrated configuration in memory so invalid configs never touch disk
    let mut check_cli = cli.clone();
    check_cli.config = Some(target_path.clone());
    let _validated = AppConfig::load_from_sources_with_options(&check_cli, env_map, cwd, false)?;

    // Perform actual migration (or dry-run) with fail-closed disk write on non-dry-run
    let (_fc, report, _notice) = load_and_migrate_file_config(&target_path, !args.dry_run, false)?;

    if args.json {
        let json_out = serde_json::to_string_pretty(&report)
            .map_err(|e| AppError::Internal(format!("failed to format migration report: {e}")))?;
        println!("{json_out}");
    } else if !report.migrated {
        println!(
            "Config '{}' is already at schema_version = {}.",
            crate::format_safe_data_dir(&report.config_path),
            report.to_version
        );
    } else if args.dry_run {
        println!(
            "Dry run: '{}' would migrate from schema_version v{} to v{} (no files modified).",
            crate::format_safe_data_dir(&report.config_path),
            report.from_version,
            report.to_version
        );
    } else {
        let bak_display = report
            .backup_path
            .as_deref()
            .map(crate::format_safe_data_dir)
            .unwrap_or_else(|| "none".to_string());
        println!(
            "Migrated '{}' from schema_version v{} to v{} (backup: {}).",
            crate::format_safe_data_dir(&report.config_path),
            report.from_version,
            report.to_version,
            bak_display
        );
    }

    Ok(report)
}

impl AppConfig {
    pub fn load_from_cli() -> Result<Self, AppError> {
        let (_, cfg) = Self::load_from_cli_with_args()?;
        Ok(cfg)
    }

    pub fn load_from_cli_with_args() -> Result<(CliArgs, Self), AppError> {
        let cli = CliArgs::parse();
        let env_map: HashMap<String, String> = std::env::vars().collect();
        let cwd = std::env::current_dir()
            .map_err(|e| AppError::Config(format!("failed to read current directory: {e}")))?;
        let cfg = Self::load_from_sources(&cli, &env_map, &cwd)?;
        Ok((cli, cfg))
    }

    /// Loads layered configuration in strict precedence order:
    /// 1. Defaults
    /// 2. `config.toml` (`--config` or `PVE_PANEL_CONFIG`, else `./config.toml` if present)
    /// 3. `PVE_PANEL_*` environment variables
    /// 4. CLI flags
    pub fn load_from_sources(
        cli: &CliArgs,
        env_map: &HashMap<String, String>,
        cwd: &Path,
    ) -> Result<Self, AppError> {
        Self::load_from_sources_with_options(cli, env_map, cwd, true)
    }

    pub fn load_from_sources_with_options(
        cli: &CliArgs,
        env_map: &HashMap<String, String>,
        cwd: &Path,
        persist_migration: bool,
    ) -> Result<Self, AppError> {
        // Layer 1: Defaults
        let mut schema_version = CURRENT_CONFIG_SCHEMA_VERSION;
        let mut bind_ip = DEFAULT_BIND_IP;
        let mut port = DEFAULT_PORT;
        let mut brand_title_raw = DEFAULT_BRAND_TITLE.to_string();
        let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
        let mut public_origin_strings: Vec<String> = Vec::new();
        let mut trusted_proxy_strings: Vec<String> = Vec::new();
        let mut pve_url_strings: Vec<String> = vec![DEFAULT_PVE_URL.to_string()];
        enum TokenSource {
            Inline(String),
            File(PathBuf),
        }
        let mut token_source: Option<TokenSource> = None;
        let mut token_file: Option<PathBuf> = None;
        let mut public_mode = false;
        let mut auto_tls = false;
        let mut tls_cert: Option<PathBuf> = None;
        let mut tls_key: Option<PathBuf> = None;
        let mut require_tfa = false;
        let mut panel_password: Option<String> = None;
        let mut insecure = false;
        let mut ca_cert: Option<PathBuf> = None;
        let mut use_system_proxy = false;
        let mut dev_web_dir: Option<PathBuf> = None;
        let mut mock_pve = false;
        let mut poll_interval_ms = DEFAULT_POLL_INTERVAL_MS;
        let mut ws_keepalive_secs = DEFAULT_WS_KEEPALIVE_SECS;
        let mut session_idle_mins = DEFAULT_SESSION_IDLE_MINS;
        let mut session_idle_mins_explicit = false;
        let mut remember_me_days = DEFAULT_REMEMBER_ME_DAYS;
        let mut max_login_failures = DEFAULT_MAX_LOGIN_FAILURES;
        let mut login_window_secs = DEFAULT_LOGIN_WINDOW_SECS;
        let mut ban_duration_secs = DEFAULT_BAN_DURATION_SECS;
        let mut advisor_mem_warn_pct = DEFAULT_ADVISOR_MEM_WARN_PCT;
        let mut advisor_storage_warn_pct = DEFAULT_ADVISOR_STORAGE_WARN_PCT;
        let mut advisor_snapshot_age_days = DEFAULT_ADVISOR_SNAPSHOT_AGE_DAYS;
        let mut allow_unauthenticated_lan = false;
        let mut log_level = DEFAULT_LOG_LEVEL.to_string();
        let mut blueprints_file: Option<PathBuf> = None;
        let mut update_check = true;
        let mut update_channel_raw = UpdateChannel::Stable.as_str().to_string();
        let mut update_repo_raw = DEFAULT_UPDATE_REPO.to_string();
        let mut self_update_enabled = true;
        let mut release_base_url_raw: Option<String> = None;
        let mut release_pubkey_raw: Option<String> = None;
        let mut enable_mcp_guest_exec = false;
        let mut file_clusters: Option<Vec<FileClusterConfig>> = None;
        let mut env_or_cli_overrode_urls = false;
        let mut env_or_cli_overrode_token = false;
        let mut env_or_cli_overrode_insecure = false;

        // Layer 2: config.toml (with ordered schema_version v0 -> v1 -> v2 migration)
        let explicit_config = cli
            .config
            .clone()
            .or_else(|| env_non_empty(env_map, "PVE_PANEL_CONFIG").map(PathBuf::from));
        let (config_path, file_cfg, migration_notice) = if let Some(path) = explicit_config {
            let (parsed, _report, notice) =
                load_and_migrate_file_config(&path, persist_migration, true)?;
            (Some(path), Some(parsed), notice)
        } else {
            let default_path = cwd.join("config.toml");
            if default_path.is_file() {
                let (parsed, _report, notice) =
                    load_and_migrate_file_config(&default_path, persist_migration, true)?;
                (Some(default_path), Some(parsed), notice)
            } else {
                (None, None, None)
            }
        };

        if let Some(fc) = file_cfg {
            if let Some(sv) = fc.schema_version {
                schema_version = sv;
            }
            apply_listen_layer(
                &mut bind_ip,
                &mut port,
                fc.listen.as_deref(),
                fc.bind.as_deref(),
                fc.port,
                "config.toml",
            )?;
            if let Some(v) = fc.brand_title {
                brand_title_raw = v;
            }
            if let Some(v) = fc.data_dir {
                data_dir = v;
            }
            if let Some(v) = fc.public_origins {
                public_origin_strings = v.into_items();
            }
            if let Some(v) = fc.trusted_proxies {
                trusted_proxy_strings = v.into_items();
            }
            if let Some(urls) = fc.pve_urls {
                if !urls.is_empty() {
                    pve_url_strings = urls;
                }
            } else if let Some(single) = fc.pve_url
                && !single.trim().is_empty()
            {
                pve_url_strings = vec![single];
            }
            if let Some(v) = fc.token_file.filter(|p| !p.as_os_str().is_empty()) {
                token_file = Some(v.clone());
                token_source = Some(TokenSource::File(v));
            }
            if let Some(v) = fc.token.filter(|s| !s.trim().is_empty()) {
                token_source = Some(TokenSource::Inline(v));
            }
            if let Some(v) = fc.public_mode {
                public_mode = v;
            }
            if let Some(v) = fc.auto_tls {
                auto_tls = v;
            }
            let fc_cert = fc.tls_cert.filter(|p| !p.as_os_str().is_empty());
            let fc_key = fc.tls_key.filter(|p| !p.as_os_str().is_empty());
            if fc_cert.is_some() != fc_key.is_some() {
                return Err(AppError::Config(
                    "config.toml: tls_cert and tls_key must both be provided together".to_string(),
                ));
            }
            if let (Some(c), Some(k)) = (fc_cert, fc_key) {
                tls_cert = Some(c);
                tls_key = Some(k);
            }
            if let Some(v) = fc.require_tfa {
                require_tfa = v;
            }
            if let Some(v) = fc.panel_password.filter(|s| !s.is_empty()) {
                panel_password = Some(v);
            }
            if let Some(v) = fc.insecure {
                insecure = v;
            }
            if let Some(v) = fc.ca_cert {
                ca_cert = Some(v);
            }
            if let Some(v) = fc.use_system_proxy {
                use_system_proxy = v;
            }
            if let Some(v) = fc.dev_web_dir {
                dev_web_dir = Some(v);
            }
            if let Some(v) = fc.mock_pve {
                mock_pve = v;
            }
            if let Some(v) = fc.poll_interval_ms {
                poll_interval_ms = v;
            }
            if let Some(v) = fc.ws_keepalive_secs {
                ws_keepalive_secs = v;
            }
            if let Some(v) = fc.session_idle_mins {
                session_idle_mins = v;
                session_idle_mins_explicit = true;
            }
            if let Some(v) = fc.remember_me_days {
                remember_me_days = v;
            }
            if let Some(v) = fc.max_login_failures {
                max_login_failures = v;
            }
            if let Some(v) = fc.login_window_secs {
                login_window_secs = v;
            }
            if let Some(v) = fc.ban_duration_secs {
                ban_duration_secs = v;
            }
            if let Some(v) = fc.advisor_mem_warn_pct {
                advisor_mem_warn_pct = v;
            }
            if let Some(v) = fc.advisor_storage_warn_pct {
                advisor_storage_warn_pct = v;
            }
            if let Some(v) = fc.advisor_snapshot_age_days {
                advisor_snapshot_age_days = v;
            }
            if let Some(v) = fc.allow_unauthenticated_lan {
                allow_unauthenticated_lan = v;
            }
            if let Some(v) = fc.log_level.filter(|s| !s.trim().is_empty()) {
                log_level = v;
            }
            if let Some(v) = fc.blueprints_file {
                blueprints_file = Some(v);
            }
            if let Some(v) = fc.update_check {
                update_check = v;
            }
            if let Some(v) = fc.update_channel.filter(|s| !s.trim().is_empty()) {
                update_channel_raw = v;
            }
            if let Some(v) = fc.update_repo.filter(|s| !s.trim().is_empty()) {
                update_repo_raw = v;
            }
            if let Some(v) = fc.self_update_enabled {
                self_update_enabled = v;
            }
            if let Some(v) = fc.release_base_url.filter(|s| !s.trim().is_empty()) {
                release_base_url_raw = Some(v);
            }
            if let Some(v) = fc.release_pubkey.filter(|s| !s.trim().is_empty()) {
                release_pubkey_raw = Some(v);
            }
            if let Some(v) = fc.enable_mcp_guest_exec {
                enable_mcp_guest_exec = v;
            }
            if let Some(clusters) = fc.clusters
                && !clusters.is_empty()
            {
                file_clusters = Some(clusters);
            }
        }

        // Layer 3: PVE_PANEL_* Environment Variables
        let env_listen = env_non_empty(env_map, "PVE_PANEL_LISTEN");
        let env_bind = env_non_empty(env_map, "PVE_PANEL_BIND");
        let env_port = match env_non_empty(env_map, "PVE_PANEL_PORT") {
            Some(v) => Some(
                v.parse::<u16>()
                    .map_err(|e| AppError::Config(format!("invalid PVE_PANEL_PORT '{v}': {e}")))?,
            ),
            None => None,
        };
        apply_listen_layer(
            &mut bind_ip,
            &mut port,
            env_listen.as_deref(),
            env_bind.as_deref(),
            env_port,
            "env",
        )?;
        if let Some(v) = env_map.get("PVE_PANEL_BRAND_TITLE")
            && !v.is_empty()
        {
            brand_title_raw = v.clone();
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_DATA_DIR") {
            data_dir = PathBuf::from(v);
        }
        if let Some(v) = env_map.get("PVE_PANEL_PUBLIC_ORIGINS") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                public_origin_strings = trimmed
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        if let Some(v) = env_map.get("PVE_PANEL_TRUSTED_PROXIES") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                trusted_proxy_strings = trimmed
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_PVE_URLS")
            .or_else(|| env_non_empty(env_map, "PVE_PANEL_PVE_URL"))
        {
            let split: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !split.is_empty() {
                pve_url_strings = split;
                env_or_cli_overrode_urls = true;
            }
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_TOKEN_FILE") {
            let p = PathBuf::from(v);
            token_file = Some(p.clone());
            token_source = Some(TokenSource::File(p));
            env_or_cli_overrode_token = true;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_TOKEN") {
            token_source = Some(TokenSource::Inline(v));
            env_or_cli_overrode_token = true;
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_PUBLIC_MODE")? {
            public_mode = v;
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_AUTO_TLS")? {
            auto_tls = v;
        }
        let env_tls_cert = env_non_empty(env_map, "PVE_PANEL_TLS_CERT").map(PathBuf::from);
        let env_tls_key = env_non_empty(env_map, "PVE_PANEL_TLS_KEY").map(PathBuf::from);
        if env_tls_cert.is_some() != env_tls_key.is_some() {
            return Err(AppError::Config(
                "env: PVE_PANEL_TLS_CERT and PVE_PANEL_TLS_KEY must both be provided together"
                    .to_string(),
            ));
        }
        if let (Some(c), Some(k)) = (env_tls_cert, env_tls_key) {
            tls_cert = Some(c);
            tls_key = Some(k);
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_REQUIRE_TFA")? {
            require_tfa = v;
        }
        if let Some(v) = env_map
            .get("PVE_PANEL_PANEL_PASSWORD")
            .filter(|s| !s.is_empty())
        {
            panel_password = Some(v.clone());
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_INSECURE")? {
            insecure = v;
            env_or_cli_overrode_insecure = true;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_CA_CERT") {
            ca_cert = Some(PathBuf::from(v));
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_USE_SYSTEM_PROXY")? {
            use_system_proxy = v;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_DEV_WEB_DIR") {
            dev_web_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_MOCK_PVE")? {
            mock_pve = v;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_POLL_INTERVAL_MS") {
            poll_interval_ms = v.parse::<u64>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_POLL_INTERVAL_MS '{v}': {e}"))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_WS_KEEPALIVE_SECS") {
            ws_keepalive_secs = v.parse::<u64>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_WS_KEEPALIVE_SECS '{v}': {e}"))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_SESSION_IDLE_MINS") {
            session_idle_mins = v.parse::<u64>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_SESSION_IDLE_MINS '{v}': {e}"))
            })?;
            session_idle_mins_explicit = true;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_REMEMBER_ME_DAYS") {
            remember_me_days = v.parse::<u64>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_REMEMBER_ME_DAYS '{v}': {e}"))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_MAX_LOGIN_FAILURES") {
            max_login_failures = v.parse::<u32>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_MAX_LOGIN_FAILURES '{v}': {e}"))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_LOGIN_WINDOW_SECS") {
            login_window_secs = v.parse::<u64>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_LOGIN_WINDOW_SECS '{v}': {e}"))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_BAN_DURATION_SECS") {
            ban_duration_secs = v.parse::<u64>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_BAN_DURATION_SECS '{v}': {e}"))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_ADVISOR_MEM_WARN_PCT") {
            advisor_mem_warn_pct = v.parse::<u8>().map_err(|e| {
                AppError::Config(format!("invalid PVE_PANEL_ADVISOR_MEM_WARN_PCT '{v}': {e}"))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_ADVISOR_STORAGE_WARN_PCT") {
            advisor_storage_warn_pct = v.parse::<u8>().map_err(|e| {
                AppError::Config(format!(
                    "invalid PVE_PANEL_ADVISOR_STORAGE_WARN_PCT '{v}': {e}"
                ))
            })?;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_ADVISOR_SNAPSHOT_AGE_DAYS") {
            advisor_snapshot_age_days = v.parse::<u32>().map_err(|e| {
                AppError::Config(format!(
                    "invalid PVE_PANEL_ADVISOR_SNAPSHOT_AGE_DAYS '{v}': {e}"
                ))
            })?;
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_ALLOW_UNAUTHENTICATED_LAN")? {
            allow_unauthenticated_lan = v;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_LOG_LEVEL")
            .or_else(|| env_non_empty(env_map, "RUST_LOG"))
        {
            log_level = v;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_BLUEPRINTS_FILE") {
            blueprints_file = Some(PathBuf::from(v));
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_UPDATE_CHECK")? {
            update_check = v;
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_NO_UPDATE_CHECK")? {
            update_check = !v;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_UPDATE_CHANNEL") {
            update_channel_raw = v;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_UPDATE_REPO")
            .or_else(|| env_non_empty(env_map, "PVE_PANEL_REPO"))
        {
            update_repo_raw = v;
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_SELF_UPDATE_ENABLED")? {
            self_update_enabled = v;
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_NO_SELF_UPDATE")? {
            self_update_enabled = !v;
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_RELEASE_BASE_URL") {
            release_base_url_raw = Some(v);
        }
        if let Some(v) = env_non_empty(env_map, "PVE_PANEL_RELEASE_PUBKEY") {
            release_pubkey_raw = Some(v);
        }
        if let Some(v) = parse_env_bool(env_map, "PVE_PANEL_ENABLE_MCP_GUEST_EXEC")? {
            enable_mcp_guest_exec = v;
        }

        // Layer 4: CLI Flags
        apply_listen_layer(
            &mut bind_ip,
            &mut port,
            cli.listen.as_deref(),
            cli.bind.as_deref(),
            cli.port,
            "CLI",
        )?;
        if let Some(v) = &cli.brand_title {
            brand_title_raw = v.clone();
        }
        if let Some(v) = &cli.data_dir {
            data_dir = v.clone();
        }
        if let Some(origins) = &cli.public_origins {
            public_origin_strings = origins
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(proxies) = &cli.trusted_proxies {
            trusted_proxy_strings = proxies
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(urls) = &cli.pve_urls {
            let cleaned: Vec<String> = urls
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !cleaned.is_empty() {
                pve_url_strings = cleaned;
                env_or_cli_overrode_urls = true;
            }
        }
        if let Some(v) = cli
            .token_file
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
        {
            token_file = Some(v.clone());
            token_source = Some(TokenSource::File(v.clone()));
            env_or_cli_overrode_token = true;
        }
        if let Some(v) = cli.token.as_ref().filter(|s| !s.trim().is_empty()) {
            token_source = Some(TokenSource::Inline(v.clone()));
            env_or_cli_overrode_token = true;
        }
        if let Some(v) = cli.public_mode {
            public_mode = v;
        }
        if let Some(v) = cli.auto_tls {
            auto_tls = v;
        }
        let cli_tls_cert = cli.tls_cert.as_ref().filter(|p| !p.as_os_str().is_empty());
        let cli_tls_key = cli.tls_key.as_ref().filter(|p| !p.as_os_str().is_empty());
        if cli_tls_cert.is_some() != cli_tls_key.is_some() {
            return Err(AppError::Config(
                "--tls-cert and --tls-key must both be provided together".to_string(),
            ));
        }
        if let (Some(c), Some(k)) = (cli_tls_cert, cli_tls_key) {
            tls_cert = Some(c.clone());
            tls_key = Some(k.clone());
        }
        if let Some(v) = cli.require_tfa {
            require_tfa = v;
        }
        if let Some(v) = cli.panel_password.as_ref().filter(|s| !s.is_empty()) {
            panel_password = Some(v.clone());
        }
        if let Some(v) = cli.insecure {
            insecure = v;
            env_or_cli_overrode_insecure = true;
        }
        if let Some(v) = &cli.ca_cert {
            ca_cert = Some(v.clone());
        }
        if let Some(v) = cli.use_system_proxy {
            use_system_proxy = v;
        }
        if let Some(v) = &cli.dev_web_dir {
            dev_web_dir = Some(v.clone());
        }
        if let Some(v) = cli.mock_pve {
            mock_pve = v;
        }
        if let Some(v) = cli.poll_interval_ms {
            poll_interval_ms = v;
        }
        if let Some(v) = cli.ws_keepalive_secs {
            ws_keepalive_secs = v;
        }
        if let Some(v) = cli.session_idle_mins {
            session_idle_mins = v;
            session_idle_mins_explicit = true;
        }
        if let Some(v) = cli.remember_me_days {
            remember_me_days = v;
        }
        if let Some(v) = cli.max_login_failures {
            max_login_failures = v;
        }
        if let Some(v) = cli.login_window_secs {
            login_window_secs = v;
        }
        if let Some(v) = cli.ban_duration_secs {
            ban_duration_secs = v;
        }
        if let Some(v) = cli.advisor_mem_warn_pct {
            advisor_mem_warn_pct = v;
        }
        if let Some(v) = cli.advisor_storage_warn_pct {
            advisor_storage_warn_pct = v;
        }
        if let Some(v) = cli.advisor_snapshot_age_days {
            advisor_snapshot_age_days = v;
        }
        if let Some(v) = cli.allow_unauthenticated_lan {
            allow_unauthenticated_lan = v;
        }
        if let Some(v) = cli.log_level.as_ref().filter(|s| !s.trim().is_empty()) {
            log_level = v.clone();
        }
        if let Some(v) = &cli.blueprints_file {
            blueprints_file = Some(v.clone());
        }
        if let Some(no_chk) = cli.no_update_check {
            update_check = !no_chk;
        }
        if let Some(no_su) = cli.no_self_update {
            self_update_enabled = !no_su;
        }
        if let Some(ch) = cli.update_channel {
            update_channel_raw = ch.as_str().to_string();
        }
        if let Some(r) = cli.repo.as_ref().filter(|s| !s.trim().is_empty()) {
            update_repo_raw = r.clone();
        }
        if let Some(u) = cli
            .release_base_url
            .as_ref()
            .filter(|s| !s.trim().is_empty())
        {
            release_base_url_raw = Some(u.clone());
        }
        if let Some(pk) = cli.release_pubkey.as_ref().filter(|s| !s.trim().is_empty()) {
            release_pubkey_raw = Some(pk.clone());
        }
        if let Some(v) = cli.enable_mcp_guest_exec {
            enable_mcp_guest_exec = v;
        }
        if let Some(CliCommand::SelfUpdate(su)) = &cli.command {
            if let Some(ch) = su.channel {
                update_channel_raw = ch.as_str().to_string();
            }
            if let Some(r) = su.repo.as_ref().filter(|s| !s.trim().is_empty()) {
                update_repo_raw = r.clone();
            }
            if let Some(u) = su
                .release_base_url
                .as_ref()
                .filter(|s| !s.trim().is_empty())
            {
                release_base_url_raw = Some(u.clone());
            }
            if let Some(pk) = su.release_pubkey.as_ref().filter(|s| !s.trim().is_empty()) {
                release_pubkey_raw = Some(pk.clone());
            }
        }

        // Validate and normalize typed values
        let update_channel = <UpdateChannel as FromStr>::from_str(&update_channel_raw)?;
        let update_repo = validate_update_repo(&update_repo_raw)?;
        let release_base_url = release_base_url_raw
            .as_deref()
            .map(parse_release_base_url)
            .transpose()?;
        let release_pubkey = release_pubkey_raw
            .as_deref()
            .map(parse_ed25519_pubkey_bytes)
            .transpose()?;
        let listen = SocketAddr::new(bind_ip, port);
        let brand_title = validate_brand_title(&brand_title_raw)?;

        let data_dir_str = data_dir.to_string_lossy();
        if data_dir_str.trim().is_empty() || data_dir_str.contains('\0') {
            return Err(AppError::Config(
                "data_dir must be a non-empty valid filesystem path".to_string(),
            ));
        }

        let mut public_origins = Vec::with_capacity(public_origin_strings.len());
        for raw in &public_origin_strings {
            let norm = parse_and_normalize_origin(raw)?;
            if public_mode && norm.starts_with("http://") {
                return Err(AppError::Config(format!(
                    "--public-origins cannot contain plain HTTP origin '{norm}' when --public-mode is enabled; use https://"
                )));
            }
            if !public_origins.contains(&norm) {
                public_origins.push(norm);
            }
        }

        let mut trusted_proxies = Vec::with_capacity(trusted_proxy_strings.len());
        for raw in &trusted_proxy_strings {
            let net = IpNet::from_str(raw)?;
            if !trusted_proxies.contains(&net) {
                trusted_proxies.push(net);
            }
        }

        if tls_cert.is_some() != tls_key.is_some() {
            return Err(AppError::Config(
                "--tls-cert and --tls-key must both be provided together".to_string(),
            ));
        }
        if let (Some(c), Some(k)) = (&tls_cert, &tls_key) {
            crate::tls::validate_pem_cert_and_key_files(c, k)?;
        }

        if public_mode && !session_idle_mins_explicit {
            session_idle_mins = DEFAULT_PUBLIC_SESSION_IDLE_MINS;
        }

        let mut pve_urls = parse_pve_urls(&pve_url_strings)?;

        let mut token = match token_source {
            Some(TokenSource::Inline(raw)) => Some(ApiTokenConfig::parse(&raw)?),
            Some(TokenSource::File(path)) => Some(read_token_file(&path)?),
            None => None,
        };

        if poll_interval_ms < MIN_POLL_INTERVAL_MS {
            return Err(AppError::Config(format!(
                "poll_interval_ms ({poll_interval_ms}) must be at least {MIN_POLL_INTERVAL_MS}ms"
            )));
        }
        if !(MIN_WS_KEEPALIVE_SECS..=MAX_WS_KEEPALIVE_SECS).contains(&ws_keepalive_secs) {
            return Err(AppError::Config(format!(
                "ws_keepalive_secs ({ws_keepalive_secs}) must be between {MIN_WS_KEEPALIVE_SECS} and {MAX_WS_KEEPALIVE_SECS}"
            )));
        }
        if !(MIN_SESSION_IDLE_MINS..=MAX_SESSION_IDLE_MINS).contains(&session_idle_mins) {
            return Err(AppError::Config(format!(
                "session_idle_mins ({session_idle_mins}) must be between {MIN_SESSION_IDLE_MINS} and {MAX_SESSION_IDLE_MINS}"
            )));
        }
        if !(MIN_REMEMBER_ME_DAYS..=MAX_REMEMBER_ME_DAYS).contains(&remember_me_days) {
            return Err(AppError::Config(format!(
                "remember_me_days ({remember_me_days}) must be between {MIN_REMEMBER_ME_DAYS} and {MAX_REMEMBER_ME_DAYS}"
            )));
        }
        if !(MIN_MAX_LOGIN_FAILURES..=MAX_MAX_LOGIN_FAILURES).contains(&max_login_failures) {
            return Err(AppError::Config(format!(
                "max_login_failures ({max_login_failures}) must be between {MIN_MAX_LOGIN_FAILURES} and {MAX_MAX_LOGIN_FAILURES}"
            )));
        }
        if !(MIN_LOGIN_WINDOW_SECS..=MAX_LOGIN_WINDOW_SECS).contains(&login_window_secs) {
            return Err(AppError::Config(format!(
                "login_window_secs ({login_window_secs}) must be between {MIN_LOGIN_WINDOW_SECS} and {MAX_LOGIN_WINDOW_SECS}"
            )));
        }
        if !(MIN_BAN_DURATION_SECS..=MAX_BAN_DURATION_SECS).contains(&ban_duration_secs) {
            return Err(AppError::Config(format!(
                "ban_duration_secs ({ban_duration_secs}) must be between {MIN_BAN_DURATION_SECS} and {MAX_BAN_DURATION_SECS}"
            )));
        }
        if !(1..=100).contains(&advisor_mem_warn_pct) {
            return Err(AppError::Config(format!(
                "advisor_mem_warn_pct ({advisor_mem_warn_pct}) must be between 1 and 100"
            )));
        }
        if !(1..=100).contains(&advisor_storage_warn_pct) {
            return Err(AppError::Config(format!(
                "advisor_storage_warn_pct ({advisor_storage_warn_pct}) must be between 1 and 100"
            )));
        }
        if !(1..=MAX_ADVISOR_SNAPSHOT_AGE_DAYS).contains(&advisor_snapshot_age_days) {
            return Err(AppError::Config(format!(
                "advisor_snapshot_age_days ({advisor_snapshot_age_days}) must be between 1 and {MAX_ADVISOR_SNAPSHOT_AGE_DAYS}"
            )));
        }

        let clusters = if let Some(raw_clusters) = file_clusters {
            let mut seen_ids = HashSet::with_capacity(raw_clusters.len());
            let mut parsed_clusters = Vec::with_capacity(raw_clusters.len());
            for fc in raw_clusters {
                let id = validate_cluster_id(&fc.id)
                    .map_err(|e| AppError::Config(format!("invalid [[clusters]] id: {e}")))?;
                if !seen_ids.insert(id.clone()) {
                    return Err(AppError::Config(format!(
                        "duplicate cluster id '{id}' in [[clusters]]"
                    )));
                }
                let name = fc
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| id.clone());
                let raw_urls = if let Some(urls) = fc.pve_urls {
                    urls.into_iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                } else if let Some(single) = fc.pve_url {
                    let s = single.trim().to_string();
                    if s.is_empty() { Vec::new() } else { vec![s] }
                } else {
                    Vec::new()
                };
                let c_urls = parse_pve_urls(&raw_urls).map_err(|e| {
                    AppError::Config(format!("cluster '{id}' has invalid pve_urls: {e}"))
                })?;
                let c_token = match fc.token.filter(|s| !s.trim().is_empty()) {
                    Some(raw) => Some(ApiTokenConfig::parse(&raw).map_err(|e| {
                        AppError::Config(format!("cluster '{id}' has invalid token: {e}"))
                    })?),
                    None => None,
                };
                let c_insecure = fc.insecure.unwrap_or(insecure);
                parsed_clusters.push(ClusterProfileConfig {
                    id,
                    name,
                    pve_urls: c_urls,
                    token: c_token,
                    insecure: c_insecure,
                });
            }

            // Keep top-level AppConfig fields and clusters[0] in sync with 4-layer precedence
            if let Some(first) = parsed_clusters.first_mut() {
                if env_or_cli_overrode_urls {
                    first.pve_urls = pve_urls.clone();
                } else {
                    pve_urls = first.pve_urls.clone();
                }
                if env_or_cli_overrode_token {
                    first.token = token.clone();
                } else {
                    token = first.token.clone();
                }
                if env_or_cli_overrode_insecure {
                    first.insecure = insecure;
                } else {
                    insecure = first.insecure;
                }
            }
            parsed_clusters
        } else {
            let (default_id, default_name) = if mock_pve {
                ("prod-dc1".to_string(), "Production DC-1".to_string())
            } else {
                ("default".to_string(), "Default Cluster".to_string())
            };
            vec![ClusterProfileConfig {
                id: default_id,
                name: default_name,
                pve_urls: pve_urls.clone(),
                token: token.clone(),
                insecure,
            }]
        };

        if require_tfa && (token.is_some() || clusters.iter().any(|c| c.token.is_some())) {
            return Err(AppError::Config(
                "--require-tfa cannot be combined with Appliance Mode (--token / --token-file) or [[clusters]] API tokens because API tokens have no second-factor verifier; remove tokens to use Pass-Through Mode with Proxmox VE 2FA/TOTP"
                    .to_string(),
            ));
        }

        Ok(Self {
            schema_version,
            listen,
            brand_title,
            data_dir,
            public_origins,
            trusted_proxies,
            pve_urls,
            token,
            token_file,
            public_mode,
            auto_tls,
            tls_cert,
            tls_key,
            require_tfa,
            panel_password,
            insecure,
            ca_cert,
            use_system_proxy,
            dev_web_dir,
            mock_pve,
            poll_interval_ms,
            ws_keepalive_secs,
            session_idle_mins,
            session_idle_mins_explicit,
            remember_me_days,
            max_login_failures,
            login_window_secs,
            ban_duration_secs,
            advisor_mem_warn_pct,
            advisor_storage_warn_pct,
            advisor_snapshot_age_days,
            allow_unauthenticated_lan,
            log_level,
            blueprints_file,
            update_check,
            update_channel,
            update_repo,
            self_update_enabled,
            release_base_url,
            release_pubkey,
            enable_mcp_guest_exec,
            config_path,
            clusters,
            migration_notice,
        })
    }

    /// Creates `data_dir` lazily on disk when a subsystem needs persistent storage.
    pub fn ensure_data_dir(&self) -> Result<&Path, AppError> {
        std::fs::create_dir_all(&self.data_dir).map_err(|e| {
            AppError::Config(format!(
                "failed to create data_dir '{}': {e}",
                self.data_dir.display()
            ))
        })?;
        Ok(self.data_dir.as_path())
    }

    pub fn is_appliance_mode(&self) -> bool {
        self.token.is_some()
    }

    pub fn profile_label(&self) -> &'static str {
        if self.public_mode {
            PROFILE_LABEL_PUBLIC
        } else {
            PROFILE_LABEL_LOCAL
        }
    }

    pub fn is_tls_enabled(&self) -> bool {
        self.public_mode || self.auto_tls || self.tls_cert.is_some()
    }

    /// Returns a clear security warning banner when Appliance Mode (`--token`) is exposed
    /// on a non-loopback address (or in `--public-mode`) without `--panel-password`.
    pub fn security_guard_warning(&self) -> Option<String> {
        let has_token = self.token.is_some() || self.clusters.iter().any(|c| c.token.is_some());
        let non_loopback = !self.listen.ip().is_loopback();
        let missing_password = self.panel_password.as_deref().unwrap_or("").is_empty();
        if has_token && self.public_mode && missing_password {
            return Some(format!(
                "SECURITY WARNING: Appliance Mode (--token) is active in Public / Internet Fortress mode ({}) \
                 without --panel-password. Passwordless auto-entry is disabled in --public-mode; set --panel-password.",
                self.listen
            ));
        }
        if has_token && non_loopback && missing_password && !self.allow_unauthenticated_lan {
            Some(format!(
                "SECURITY WARNING: Appliance Mode (--token) is bound to non-loopback address {} \
                 without --panel-password. Anyone who can reach {} can invoke upstream Proxmox \
                 API operations via this panel. Set --panel-password, bind --listen {DEFAULT_LISTEN}, \
                 or pass --allow-unauthenticated-lan to acknowledge this exposure.",
                self.listen, self.listen
            ))
        } else {
            None
        }
    }

    pub fn emit_startup_warnings(&self) {
        if let Some(notice) = &self.migration_notice
            && !notice.emitted
        {
            emit_migration_log(notice);
        }
        if let Some(warning) = self.security_guard_warning() {
            tracing::warn!("============================================================");
            tracing::warn!("{warning}");
            tracing::warn!("============================================================");
        } else if self.token.is_some()
            && !self.listen.ip().is_loopback()
            && self.panel_password.as_deref().unwrap_or("").is_empty()
            && self.allow_unauthenticated_lan
        {
            tracing::warn!(
                listen = %self.listen,
                "Appliance Mode running on non-loopback interface without --panel-password (--allow-unauthenticated-lan enabled)"
            );
        }
    }
}

fn parse_pve_urls(raw_urls: &[String]) -> Result<Vec<Url>, AppError> {
    let mut pve_urls = Vec::with_capacity(raw_urls.len());
    for raw in raw_urls {
        let parsed = Url::parse(raw)
            .map_err(|e| AppError::Config(format!("invalid PVE URL '{raw}': {e}")))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(AppError::Config(format!(
                "unsupported PVE URL scheme '{}' in '{raw}'; expected http or https",
                parsed.scheme()
            )));
        }
        if parsed.host_str().is_none() {
            return Err(AppError::Config(format!(
                "PVE URL '{raw}' must include a host"
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AppError::Config(
                "PVE URL must not embed username or password credentials; use --token or --token-file instead"
                    .to_string(),
            ));
        }
        pve_urls.push(parsed);
    }
    if pve_urls.is_empty() {
        return Err(AppError::Config(
            "at least one Proxmox VE URL must be configured".to_string(),
        ));
    }
    Ok(pve_urls)
}

fn env_non_empty(env_map: &HashMap<String, String>, key: &str) -> Option<String> {
    env_map
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_env_bool(env_map: &HashMap<String, String>, key: &str) -> Result<Option<bool>, AppError> {
    let Some(raw) = env_non_empty(env_map, key) else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        _ => Err(AppError::Config(format!(
            "invalid boolean value '{raw}' for {key}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pve_panel_cfg_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn defaults_apply_when_no_sources_given() {
        let dir = unique_temp_dir("defaults");
        let cli = CliArgs::parse_from(["pve-panel"]);
        let cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8007".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.brand_title, DEFAULT_BRAND_TITLE);
        assert_eq!(cfg.data_dir, PathBuf::from(DEFAULT_DATA_DIR));
        assert!(cfg.public_origins.is_empty());
        assert!(cfg.trusted_proxies.is_empty());
        assert_eq!(cfg.pve_urls.len(), 1);
        assert_eq!(cfg.pve_urls[0].as_str(), "https://127.0.0.1:8006/");
        assert!(!cfg.insecure);
        assert!(!cfg.use_system_proxy);
        assert!(!cfg.mock_pve);
        assert_eq!(cfg.poll_interval_ms, DEFAULT_POLL_INTERVAL_MS);
        assert_eq!(cfg.ws_keepalive_secs, DEFAULT_WS_KEEPALIVE_SECS);
        assert_eq!(cfg.session_idle_mins, DEFAULT_SESSION_IDLE_MINS);
        assert!(!cfg.session_idle_mins_explicit);
        assert_eq!(cfg.remember_me_days, DEFAULT_REMEMBER_ME_DAYS);
        assert_eq!(cfg.max_login_failures, DEFAULT_MAX_LOGIN_FAILURES);
        assert_eq!(cfg.login_window_secs, DEFAULT_LOGIN_WINDOW_SECS);
        assert_eq!(cfg.ban_duration_secs, DEFAULT_BAN_DURATION_SECS);
        assert_eq!(cfg.advisor_mem_warn_pct, DEFAULT_ADVISOR_MEM_WARN_PCT);
        assert_eq!(
            cfg.advisor_storage_warn_pct,
            DEFAULT_ADVISOR_STORAGE_WARN_PCT
        );
        assert_eq!(
            cfg.advisor_snapshot_age_days,
            DEFAULT_ADVISOR_SNAPSHOT_AGE_DAYS
        );
        assert!(cfg.token.is_none());
        assert!(cfg.token_file.is_none());
        assert!(!cfg.public_mode);
        assert!(!cfg.auto_tls);
        assert!(cfg.tls_cert.is_none());
        assert!(cfg.tls_key.is_none());
        assert!(!cfg.require_tfa);
        assert_eq!(cfg.profile_label(), PROFILE_LABEL_LOCAL);
        assert!(!cfg.is_tls_enabled());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn layered_precedence_defaults_toml_env_cli() {
        let dir = unique_temp_dir("precedence");
        let toml_path = dir.join("config.toml");
        fs::write(
            &toml_path,
            r#"
listen = "127.0.0.1:9001"
pve_urls = ["https://10.0.0.1:8006", "https://10.0.0.2:8006"]
insecure = true
poll_interval_ms = 4000
panel_password = "from-toml-password"
"#,
        )
        .unwrap();

        let mut env_map = HashMap::new();
        env_map.insert("PVE_PANEL_LISTEN".into(), "127.0.0.1:9002".into());
        env_map.insert("PVE_PANEL_POLL_INTERVAL_MS".into(), "3500".into());
        env_map.insert("PVE_PANEL_MOCK_PVE".into(), "true".into());

        // CLI overrides listen and poll_interval_ms, omits --insecure so TOML's true survives.
        let cli = CliArgs::parse_from([
            "pve-panel",
            "--listen",
            "127.0.0.1:9003",
            "--poll-interval-ms",
            "1500",
        ]);

        let cfg = AppConfig::load_from_sources(&cli, &env_map, &dir).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:9003".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.poll_interval_ms, 1500);
        assert!(cfg.insecure, "CLI omitting --insecure must keep TOML true");
        assert!(cfg.mock_pve, "Env PVE_PANEL_MOCK_PVE=true must apply");
        assert_eq!(cfg.panel_password.as_deref(), Some("from-toml-password"));
        assert_eq!(cfg.pve_urls.len(), 2);
        assert_eq!(cfg.pve_urls[1].as_str(), "https://10.0.0.2:8006/");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_pve_url_alias_and_explicit_false_override() {
        let dir = unique_temp_dir("alias");
        let toml_path = dir.join("config.toml");
        fs::write(&toml_path, "insecure = true\n").unwrap();

        let cli = CliArgs::parse_from([
            "pve-panel",
            "--pve-url",
            "https://pve1.lan:8006,https://pve2.lan:8006",
            "--insecure=false",
            "--use-system-proxy",
        ]);

        let cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg.pve_urls.len(), 2);
        assert_eq!(cfg.pve_urls[0].host_str(), Some("pve1.lan"));
        assert_eq!(cfg.pve_urls[1].host_str(), Some("pve2.lan"));
        assert!(!cfg.insecure);
        assert!(cfg.use_system_proxy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_token_parse_and_redaction() {
        let tok =
            ApiTokenConfig::parse("root@pam!panel=00000000-1111-2222-3333-444444444444").unwrap();
        assert_eq!(tok.user, "root@pam");
        assert_eq!(tok.token_name, "panel");
        assert_eq!(tok.full_token_id, "root@pam!panel");
        assert_eq!(
            tok.header_value(),
            "PVEAPIToken=root@pam!panel=00000000-1111-2222-3333-444444444444"
        );
        let debug_str = format!("{tok:?}");
        assert!(!debug_str.contains("444444444444"));
        assert!(debug_str.contains("[REDACTED]"));

        // Accepts PVEAPIToken= prefix as well
        let tok2 = ApiTokenConfig::parse("PVEAPIToken=ops@pve!ci=abcd-efgh").unwrap();
        assert_eq!(tok2.full_token_id, "ops@pve!ci");

        // Rejects malformed tokens
        assert!(ApiTokenConfig::parse("root@pam=secret").is_err());
        assert!(ApiTokenConfig::parse("root!panel=secret").is_err());
        assert!(ApiTokenConfig::parse("root@pam!panel=").is_err());
    }

    #[test]
    fn security_startup_guard_triggers_only_on_exposed_unprotected_appliance() {
        let dir = unique_temp_dir("guard");
        let base_token = "root@pam!panel=00000000-0000-0000-0000-000000000000";

        // Exposed LAN + token + no password => WARN
        let cli_warn = CliArgs::parse_from([
            "pve-panel",
            "--listen",
            "0.0.0.0:8007",
            "--token",
            base_token,
        ]);
        let cfg_warn = AppConfig::load_from_sources(&cli_warn, &HashMap::new(), &dir).unwrap();
        assert!(cfg_warn.security_guard_warning().is_some());

        // Loopback + token + no password => safe, no warning
        let cli_loopback = CliArgs::parse_from([
            "pve-panel",
            "--listen",
            "127.0.0.1:8007",
            "--token",
            base_token,
        ]);
        let cfg_loopback =
            AppConfig::load_from_sources(&cli_loopback, &HashMap::new(), &dir).unwrap();
        assert!(cfg_loopback.security_guard_warning().is_none());

        // Exposed LAN + token + password => protected, no warning
        let cli_pw = CliArgs::parse_from([
            "pve-panel",
            "--listen",
            "0.0.0.0:8007",
            "--token",
            base_token,
            "--panel-password",
            "strong-secret",
        ]);
        let cfg_pw = AppConfig::load_from_sources(&cli_pw, &HashMap::new(), &dir).unwrap();
        assert!(cfg_pw.security_guard_warning().is_none());
        let debug_cfg = format!("{cfg_pw:?}");
        assert!(!debug_cfg.contains("strong-secret"));
        assert!(!debug_cfg.contains("00000000-0000-0000-0000-000000000000"));

        // Exposed LAN + token + --allow-unauthenticated-lan => acknowledged, no guard banner
        let cli_ack = CliArgs::parse_from([
            "pve-panel",
            "--listen",
            "0.0.0.0:8007",
            "--token",
            base_token,
            "--allow-unauthenticated-lan",
        ]);
        let cfg_ack = AppConfig::load_from_sources(&cli_ack, &HashMap::new(), &dir).unwrap();
        assert!(cfg_ack.security_guard_warning().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_cluster_toml_profiles_parse_validate_and_redact_secrets() {
        let dir = unique_temp_dir("clusters");
        let toml_path = dir.join("config.toml");
        fs::write(
            &toml_path,
            r#"
listen = "127.0.0.1:8007"

[[clusters]]
id = "prod-dc1"
name = "Production DC-1"
pve_urls = ["https://10.0.1.11:8006", "https://10.0.1.12:8006"]
token = "root@pam!prod=11111111-aaaa-bbbb-cccc-222222222222"
insecure = true

[[clusters]]
id = "edge-vn"
name = "Vietnam Edge Cluster"
pve_urls = ["https://10.84.1.11:8006"]
token = "root@pam!edge=99999999-dddd-eeee-ffff-888888888888"
insecure = false
"#,
        )
        .unwrap();

        let cli = CliArgs::parse_from(["pve-panel"]);
        let cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg.clusters.len(), 2);
        assert_eq!(cfg.clusters[0].id, "prod-dc1");
        assert_eq!(cfg.clusters[0].name, "Production DC-1");
        assert_eq!(cfg.clusters[0].pve_urls.len(), 2);
        assert!(cfg.clusters[0].insecure);
        assert_eq!(cfg.clusters[1].id, "edge-vn");
        assert_eq!(cfg.clusters[1].name, "Vietnam Edge Cluster");
        assert!(!cfg.clusters[1].insecure);
        // Primary cluster syncs top-level fields for backward compatibility
        assert_eq!(cfg.pve_urls.len(), 2);
        assert!(cfg.token.is_some());

        // Debug redacts all cluster token secrets
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("11111111-aaaa-bbbb-cccc-222222222222"));
        assert!(!dbg.contains("99999999-dddd-eeee-ffff-888888888888"));
        assert!(dbg.contains("[REDACTED]"));

        // Duplicate cluster id must fail cleanly
        fs::write(
            &toml_path,
            r#"
[[clusters]]
id = "dup-1"
pve_urls = ["https://10.0.1.11:8006"]

[[clusters]]
id = "dup-1"
pve_urls = ["https://10.0.2.11:8006"]
"#,
        )
        .unwrap();
        let dup_err = AppConfig::load_from_sources(&cli, &HashMap::new(), &dir).unwrap_err();
        assert!(dup_err.to_string().contains("duplicate cluster id"));

        // Invalid cluster id must fail cleanly
        assert!(validate_cluster_id("").is_err());
        assert!(validate_cluster_id("../bad").is_err());
        assert!(validate_cluster_id("-leading-dash").is_err());
        assert!(validate_cluster_id("valid_Cluster-01").is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blueprints_file_follows_layered_precedence() {
        let dir = unique_temp_dir("blueprints_file");
        let toml_path = dir.join("config.toml");
        fs::write(&toml_path, "blueprints_file = \"from-toml.json\"\n").unwrap();

        let cli_none = CliArgs::parse_from(["pve-panel"]);
        let cfg_toml = AppConfig::load_from_sources(&cli_none, &HashMap::new(), &dir).unwrap();
        assert_eq!(
            cfg_toml.blueprints_file,
            Some(PathBuf::from("from-toml.json"))
        );

        let mut env_map = HashMap::new();
        env_map.insert(
            "PVE_PANEL_BLUEPRINTS_FILE".to_string(),
            "from-env.json".to_string(),
        );
        let cfg_env = AppConfig::load_from_sources(&cli_none, &env_map, &dir).unwrap();
        assert_eq!(
            cfg_env.blueprints_file,
            Some(PathBuf::from("from-env.json"))
        );

        let cli_override = CliArgs::parse_from(["pve-panel", "--blueprints-file", "from-cli.json"]);
        let cfg_cli = AppConfig::load_from_sources(&cli_override, &env_map, &dir).unwrap();
        assert_eq!(
            cfg_cli.blueprints_file,
            Some(PathBuf::from("from-cli.json"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s1_listen_bind_port_merge_precedence_and_validation() {
        let dir = unique_temp_dir("listen_bind_port");

        // 1. --bind and --port individually and combined
        let cli_bind = CliArgs::parse_from(["pve-panel", "--bind", "0.0.0.0"]);
        let cfg = AppConfig::load_from_sources(&cli_bind, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:8007".parse::<SocketAddr>().unwrap());

        let cli_port = CliArgs::parse_from(["pve-panel", "--port", "9443"]);
        let cfg = AppConfig::load_from_sources(&cli_port, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:9443".parse::<SocketAddr>().unwrap());

        let cli_both = CliArgs::parse_from(["pve-panel", "--bind", "::1", "--port", "8443"]);
        let cfg = AppConfig::load_from_sources(&cli_both, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg.listen, "[::1]:8443".parse::<SocketAddr>().unwrap());

        // 2. Deterministic merge: TOML listen -> Env port -> CLI bind
        fs::write(dir.join("config.toml"), "listen = \"10.0.0.5:8080\"\n").unwrap();
        let mut env_map = HashMap::new();
        env_map.insert("PVE_PANEL_PORT".into(), "8443".into());
        let cli_override_bind = CliArgs::parse_from(["pve-panel", "--bind", "127.0.0.1"]);
        let cfg = AppConfig::load_from_sources(&cli_override_bind, &env_map, &dir).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8443".parse::<SocketAddr>().unwrap());

        // 3. CLI --listen + --port / --bind deterministic precedence within CLI layer
        let cli_lp = CliArgs::parse_from([
            "pve-panel",
            "--listen",
            "127.0.0.1:9000",
            "--port",
            "9001",
            "--bind",
            "0.0.0.0",
        ]);
        let cfg = AppConfig::load_from_sources(&cli_lp, &env_map, &dir).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:9001".parse::<SocketAddr>().unwrap());

        // 4. Reject port 0 and invalid bind IP
        let cli_zero = CliArgs::parse_from(["pve-panel", "--port", "0"]);
        assert!(AppConfig::load_from_sources(&cli_zero, &HashMap::new(), &dir).is_err());

        let cli_listen_zero = CliArgs::parse_from(["pve-panel", "--listen", "127.0.0.1:0"]);
        assert!(AppConfig::load_from_sources(&cli_listen_zero, &HashMap::new(), &dir).is_err());

        let cli_bad_bind = CliArgs::parse_from(["pve-panel", "--bind", "not-an-ip"]);
        assert!(AppConfig::load_from_sources(&cli_bad_bind, &HashMap::new(), &dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s1_new_fields_follow_layered_precedence_defaults_toml_env_cli() {
        let dir = unique_temp_dir("s1_precedence");
        fs::write(
            dir.join("config.toml"),
            r#"
brand_title = "TOML Brand"
data_dir = "./toml-data"
public_origins = ["https://toml.example.com:443/"]
trusted_proxies = ["10.0.0.0/8"]
ws_keepalive_secs = 20
session_idle_mins = 120
remember_me_days = 14
max_login_failures = 8
login_window_secs = 600
ban_duration_secs = 1800
advisor_mem_warn_pct = 88
advisor_storage_warn_pct = 80
advisor_snapshot_age_days = 21
"#,
        )
        .unwrap();

        let cli_empty = CliArgs::parse_from(["pve-panel"]);
        let cfg_toml = AppConfig::load_from_sources(&cli_empty, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg_toml.brand_title, "TOML Brand");
        assert_eq!(cfg_toml.data_dir, PathBuf::from("./toml-data"));
        assert_eq!(cfg_toml.public_origins, vec!["https://toml.example.com"]);
        assert_eq!(cfg_toml.trusted_proxies.len(), 1);
        assert_eq!(cfg_toml.trusted_proxies[0].to_string(), "10.0.0.0/8");
        assert_eq!(cfg_toml.ws_keepalive_secs, 20);
        assert_eq!(cfg_toml.session_idle_mins, 120);
        assert!(cfg_toml.session_idle_mins_explicit);
        assert_eq!(cfg_toml.remember_me_days, 14);
        assert_eq!(cfg_toml.max_login_failures, 8);
        assert_eq!(cfg_toml.login_window_secs, 600);
        assert_eq!(cfg_toml.ban_duration_secs, 1800);
        assert_eq!(cfg_toml.advisor_mem_warn_pct, 88);
        assert_eq!(cfg_toml.advisor_storage_warn_pct, 80);
        assert_eq!(cfg_toml.advisor_snapshot_age_days, 21);

        // Env overrides TOML
        let mut env_map = HashMap::new();
        env_map.insert("PVE_PANEL_BRAND_TITLE".into(), "Env Brand".into());
        env_map.insert("PVE_PANEL_DATA_DIR".into(), "./env-data".into());
        env_map.insert(
            "PVE_PANEL_PUBLIC_ORIGINS".into(),
            "https://env.example.com,http://localhost:8080".into(),
        );
        env_map.insert(
            "PVE_PANEL_TRUSTED_PROXIES".into(),
            "172.16.0.0/12,::1".into(),
        );
        env_map.insert("PVE_PANEL_WS_KEEPALIVE_SECS".into(), "15".into());
        env_map.insert("PVE_PANEL_SESSION_IDLE_MINS".into(), "60".into());
        env_map.insert("PVE_PANEL_REMEMBER_ME_DAYS".into(), "30".into());
        env_map.insert("PVE_PANEL_MAX_LOGIN_FAILURES".into(), "4".into());
        env_map.insert("PVE_PANEL_LOGIN_WINDOW_SECS".into(), "240".into());
        env_map.insert("PVE_PANEL_BAN_DURATION_SECS".into(), "1200".into());
        env_map.insert("PVE_PANEL_ADVISOR_MEM_WARN_PCT".into(), "82".into());
        env_map.insert("PVE_PANEL_ADVISOR_STORAGE_WARN_PCT".into(), "78".into());
        env_map.insert("PVE_PANEL_ADVISOR_SNAPSHOT_AGE_DAYS".into(), "14".into());

        let cfg_env = AppConfig::load_from_sources(&cli_empty, &env_map, &dir).unwrap();
        assert_eq!(cfg_env.brand_title, "Env Brand");
        assert_eq!(cfg_env.data_dir, PathBuf::from("./env-data"));
        assert_eq!(
            cfg_env.public_origins,
            vec!["https://env.example.com", "http://localhost:8080"]
        );
        assert_eq!(cfg_env.trusted_proxies.len(), 2);
        assert_eq!(cfg_env.ws_keepalive_secs, 15);
        assert_eq!(cfg_env.session_idle_mins, 60);
        assert_eq!(cfg_env.remember_me_days, 30);
        assert_eq!(cfg_env.max_login_failures, 4);
        assert_eq!(cfg_env.login_window_secs, 240);
        assert_eq!(cfg_env.ban_duration_secs, 1200);
        assert_eq!(cfg_env.advisor_mem_warn_pct, 82);
        assert_eq!(cfg_env.advisor_storage_warn_pct, 78);
        assert_eq!(cfg_env.advisor_snapshot_age_days, 14);

        // CLI overrides Env
        let cli_full = CliArgs::parse_from([
            "pve-panel",
            "--brand-title",
            "CLI Cloud",
            "--data-dir",
            "./cli-data",
            "--public-origins",
            "https://cli.example.com:8443",
            "--trusted-proxies",
            "192.168.1.0/24",
            "--ws-keepalive-secs",
            "30",
            "--session-idle-mins",
            "45",
            "--remember-me-days",
            "10",
            "--max-login-failures",
            "3",
            "--login-window-secs",
            "180",
            "--ban-duration-secs",
            "600",
            "--advisor-mem-warn-pct",
            "92",
            "--advisor-storage-warn-pct",
            "88",
            "--advisor-snapshot-age-days",
            "45",
        ]);
        let cfg_cli = AppConfig::load_from_sources(&cli_full, &env_map, &dir).unwrap();
        assert_eq!(cfg_cli.brand_title, "CLI Cloud");
        assert_eq!(cfg_cli.data_dir, PathBuf::from("./cli-data"));
        assert_eq!(cfg_cli.public_origins, vec!["https://cli.example.com:8443"]);
        assert_eq!(cfg_cli.trusted_proxies[0].to_string(), "192.168.1.0/24");
        assert_eq!(cfg_cli.ws_keepalive_secs, 30);
        assert_eq!(cfg_cli.session_idle_mins, 45);
        assert_eq!(cfg_cli.remember_me_days, 10);
        assert_eq!(cfg_cli.max_login_failures, 3);
        assert_eq!(cfg_cli.login_window_secs, 180);
        assert_eq!(cfg_cli.ban_duration_secs, 600);
        assert_eq!(cfg_cli.advisor_mem_warn_pct, 92);
        assert_eq!(cfg_cli.advisor_storage_warn_pct, 88);
        assert_eq!(cfg_cli.advisor_snapshot_age_days, 45);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s1_public_origins_trusted_proxies_and_bounds_validation() {
        // Origin normalization
        assert_eq!(
            parse_and_normalize_origin("https://Panel.Example.COM:443/").unwrap(),
            "https://panel.example.com"
        );
        assert_eq!(
            parse_and_normalize_origin("http://LocalHost:80").unwrap(),
            "http://localhost"
        );
        assert_eq!(
            parse_and_normalize_origin("https://[2001:DB8::1]:8443").unwrap(),
            "https://[2001:db8::1]:8443"
        );
        for bad_origin in [
            "",
            "null",
            "ws://example.com",
            "ftp://example.com",
            "https://example.com/path",
            "https://example.com//",
            "https://user:pass@example.com",
            "https://example.com?a=1",
            "https://example.com#frag",
        ] {
            assert!(
                parse_and_normalize_origin(bad_origin).is_err(),
                "expected bad origin '{bad_origin}' to fail"
            );
        }

        // Pure-Rust IpNet parsing & containment
        let v4_net: IpNet = "10.20.30.40/24".parse().unwrap();
        assert_eq!(v4_net.to_string(), "10.20.30.0/24");
        assert!(v4_net.contains("10.20.30.99".parse().unwrap()));
        assert!(v4_net.contains("::ffff:10.20.30.99".parse().unwrap()));
        assert!(!v4_net.contains("10.20.31.1".parse().unwrap()));

        let v6_net: IpNet = "fd00:1234::1/64".parse().unwrap();
        assert_eq!(v6_net.to_string(), "fd00:1234::/64");
        assert!(v6_net.contains("fd00:1234::abcd".parse().unwrap()));
        assert!(!v6_net.contains("fd00:1235::1".parse().unwrap()));

        let host_ip: IpNet = "192.168.10.5".parse().unwrap();
        assert_eq!(host_ip.to_string(), "192.168.10.5/32");
        assert!(host_ip.contains("192.168.10.5".parse().unwrap()));
        assert!(!host_ip.contains("192.168.10.6".parse().unwrap()));

        for bad_cidr in ["", "10.0.0.0/33", "fd00::/129", "not-an-ip", "10.0.0.1/abc"] {
            assert!(
                IpNet::from_str(bad_cidr).is_err(),
                "expected bad CIDR '{bad_cidr}' to fail"
            );
        }

        // Brand title & numeric bounds validation
        assert!(validate_brand_title("").is_err());
        assert!(validate_brand_title("   ").is_err());
        assert!(validate_brand_title("bad\nline").is_err());
        assert!(validate_brand_title(&"A".repeat(MAX_BRAND_TITLE_CHARS + 1)).is_err());
        assert_eq!(
            validate_brand_title("  My Lab Panel  ").unwrap(),
            "My Lab Panel"
        );

        let dir = unique_temp_dir("s1_bounds");
        for bad_args in [
            vec!["pve-panel", "--ws-keepalive-secs", "4"],
            vec!["pve-panel", "--session-idle-mins", "0"],
            vec!["pve-panel", "--remember-me-days", "0"],
            vec!["pve-panel", "--max-login-failures", "0"],
            vec!["pve-panel", "--login-window-secs", "0"],
            vec!["pve-panel", "--ban-duration-secs", "0"],
            vec!["pve-panel", "--advisor-mem-warn-pct", "0"],
            vec!["pve-panel", "--advisor-mem-warn-pct", "101"],
            vec!["pve-panel", "--advisor-storage-warn-pct", "0"],
            vec!["pve-panel", "--advisor-snapshot-age-days", "0"],
            vec!["pve-panel", "--brand-title", "   "],
            vec!["pve-panel", "--public-origins", "https://bad.example/path"],
            vec!["pve-panel", "--trusted-proxies", "10.0.0.0/99"],
        ] {
            let cli = CliArgs::parse_from(&bad_args);
            assert!(
                AppConfig::load_from_sources(&cli, &HashMap::new(), &dir).is_err(),
                "expected invalid args {bad_args:?} to fail"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn write_test_self_signed_pair(dir: &Path, prefix: &str) -> (PathBuf, PathBuf) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_path = dir.join(format!("{prefix}-cert.pem"));
        let key_path = dir.join(format!("{prefix}-key.pem"));
        fs::write(&cert_path, cert.pem()).unwrap();
        fs::write(&key_path, kp.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    #[test]
    fn s2_public_mode_idle_override_profile_label_and_layering() {
        let dir = unique_temp_dir("s2_public_layering");
        let (toml_cert, toml_key) = write_test_self_signed_pair(&dir, "toml");
        let (env_cert, env_key) = write_test_self_signed_pair(&dir, "env");
        let (cli_cert, cli_key) = write_test_self_signed_pair(&dir, "cli");

        // 1. --public-mode defaults idle timeout to 30m when not explicitly set
        let cli_pub = CliArgs::parse_from(["pve-panel", "--public-mode"]);
        let cfg_pub = AppConfig::load_from_sources(&cli_pub, &HashMap::new(), &dir).unwrap();
        assert!(cfg_pub.public_mode);
        assert!(cfg_pub.is_tls_enabled());
        assert_eq!(cfg_pub.profile_label(), PROFILE_LABEL_PUBLIC);
        assert_eq!(cfg_pub.session_idle_mins, DEFAULT_PUBLIC_SESSION_IDLE_MINS);
        assert!(!cfg_pub.session_idle_mins_explicit);

        // 2. Explicit --session-idle-mins survives --public-mode
        let cli_pub_idle =
            CliArgs::parse_from(["pve-panel", "--public-mode", "--session-idle-mins", "90"]);
        let cfg_pub_idle =
            AppConfig::load_from_sources(&cli_pub_idle, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg_pub_idle.session_idle_mins, 90);
        assert!(cfg_pub_idle.session_idle_mins_explicit);

        // 3. Full 4-layer precedence TOML -> Env -> CLI for S2 fields
        fs::write(
            dir.join("config.toml"),
            format!(
                "public_mode = true\nauto_tls = true\nrequire_tfa = true\ntls_cert = {:?}\ntls_key = {:?}\n",
                toml_cert.to_string_lossy(),
                toml_key.to_string_lossy()
            ),
        )
        .unwrap();
        let cli_empty = CliArgs::parse_from(["pve-panel"]);
        let cfg_toml = AppConfig::load_from_sources(&cli_empty, &HashMap::new(), &dir).unwrap();
        assert!(cfg_toml.public_mode);
        assert!(cfg_toml.auto_tls);
        assert!(cfg_toml.require_tfa);
        assert_eq!(cfg_toml.tls_cert.as_ref(), Some(&toml_cert));
        assert_eq!(cfg_toml.tls_key.as_ref(), Some(&toml_key));

        let mut env_map = HashMap::new();
        env_map.insert("PVE_PANEL_PUBLIC_MODE".into(), "false".into());
        env_map.insert("PVE_PANEL_AUTO_TLS".into(), "false".into());
        env_map.insert("PVE_PANEL_REQUIRE_TFA".into(), "false".into());
        env_map.insert(
            "PVE_PANEL_TLS_CERT".into(),
            env_cert.to_string_lossy().into_owned(),
        );
        env_map.insert(
            "PVE_PANEL_TLS_KEY".into(),
            env_key.to_string_lossy().into_owned(),
        );
        let cfg_env = AppConfig::load_from_sources(&cli_empty, &env_map, &dir).unwrap();
        assert!(!cfg_env.public_mode);
        assert!(!cfg_env.auto_tls);
        assert!(!cfg_env.require_tfa);
        assert_eq!(cfg_env.tls_cert.as_ref(), Some(&env_cert));
        assert_eq!(cfg_env.tls_key.as_ref(), Some(&env_key));
        assert_eq!(cfg_env.session_idle_mins, DEFAULT_SESSION_IDLE_MINS);

        let cli_override = CliArgs::parse_from([
            "pve-panel",
            "--public-mode",
            "--auto-tls",
            "--require-tfa",
            "--tls-cert",
            cli_cert.to_str().unwrap(),
            "--tls-key",
            cli_key.to_str().unwrap(),
        ]);
        let cfg_cli = AppConfig::load_from_sources(&cli_override, &env_map, &dir).unwrap();
        assert!(cfg_cli.public_mode);
        assert!(cfg_cli.auto_tls);
        assert!(cfg_cli.require_tfa);
        assert_eq!(cfg_cli.tls_cert.as_ref(), Some(&cli_cert));
        assert_eq!(cfg_cli.tls_key.as_ref(), Some(&cli_key));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s2_tls_pair_validation_token_file_perms_precedence_and_require_tfa_appliance() {
        let dir = unique_temp_dir("s2_validation");
        let (good_cert, good_key) = write_test_self_signed_pair(&dir, "good");
        let (_, other_key) = write_test_self_signed_pair(&dir, "other");

        // Only --tls-cert without --tls-key fails clearly
        let cli_only_cert =
            CliArgs::parse_from(["pve-panel", "--tls-cert", good_cert.to_str().unwrap()]);
        assert!(
            AppConfig::load_from_sources(&cli_only_cert, &HashMap::new(), &dir)
                .unwrap_err()
                .to_string()
                .contains("both be provided together")
        );

        // Missing/invalid/mismatched PEM fails startup validation
        let cli_missing = CliArgs::parse_from([
            "pve-panel",
            "--tls-cert",
            dir.join("missing.pem").to_str().unwrap(),
            "--tls-key",
            good_key.to_str().unwrap(),
        ]);
        assert!(AppConfig::load_from_sources(&cli_missing, &HashMap::new(), &dir).is_err());

        let cli_mismatch = CliArgs::parse_from([
            "pve-panel",
            "--tls-cert",
            good_cert.to_str().unwrap(),
            "--tls-key",
            other_key.to_str().unwrap(),
        ]);
        assert!(AppConfig::load_from_sources(&cli_mismatch, &HashMap::new(), &dir).is_err());

        // --token-file reading, comment stripping, owner-only mode checks, and --token precedence
        let tok_file = dir.join("api.token");
        fs::write(
            &tok_file,
            "# Proxmox API token\nroot@pam!fromfile=11111111-2222-3333-4444-555555555555\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tok_file, fs::Permissions::from_mode(0o644)).unwrap();
            let cli_perm =
                CliArgs::parse_from(["pve-panel", "--token-file", tok_file.to_str().unwrap()]);
            assert!(AppConfig::load_from_sources(&cli_perm, &HashMap::new(), &dir).is_err());
            fs::set_permissions(&tok_file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Cross-platform unit test of owner-only permission validator
        assert!(check_owner_only_mode(0o600, &tok_file, "--token-file").is_ok());
        assert!(check_owner_only_mode(0o400, &tok_file, "--token-file").is_ok());
        assert!(check_owner_only_mode(0o640, &tok_file, "--token-file").is_err());
        assert!(check_owner_only_mode(0o644, &tok_file, "--token-file").is_err());
        assert!(check_owner_only_mode(0o604, &tok_file, "--token-file").is_err());

        let cli_tf = CliArgs::parse_from(["pve-panel", "--token-file", tok_file.to_str().unwrap()]);
        let cfg_tf = AppConfig::load_from_sources(&cli_tf, &HashMap::new(), &dir).unwrap();
        assert_eq!(
            cfg_tf.token.as_ref().unwrap().full_token_id,
            "root@pam!fromfile"
        );
        let dbg_tf = format!("{cfg_tf:?}");
        assert!(!dbg_tf.contains("555555555555"));

        // When both --token and --token-file are provided in same layer, --token wins deterministically
        let cli_both = CliArgs::parse_from([
            "pve-panel",
            "--token",
            "root@pam!inline=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "--token-file",
            tok_file.to_str().unwrap(),
        ]);
        let cfg_both = AppConfig::load_from_sources(&cli_both, &HashMap::new(), &dir).unwrap();
        assert_eq!(
            cfg_both.token.as_ref().unwrap().full_token_id,
            "root@pam!inline"
        );

        // Invalid token-file fails without leaking contents
        let bad_tok_file = dir.join("bad.token");
        fs::write(&bad_tok_file, "SUPER_SECRET_GARBAGE_TOKEN_999").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bad_tok_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cli_bad_tf =
            CliArgs::parse_from(["pve-panel", "--token-file", bad_tok_file.to_str().unwrap()]);
        let err_bad = AppConfig::load_from_sources(&cli_bad_tf, &HashMap::new(), &dir).unwrap_err();
        assert!(
            !err_bad
                .to_string()
                .contains("SUPER_SECRET_GARBAGE_TOKEN_999")
        );

        // --require-tfa + Appliance Mode fails closed at startup
        let cli_tfa_app = CliArgs::parse_from([
            "pve-panel",
            "--require-tfa",
            "--token",
            "root@pam!inline=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        ]);
        assert!(
            AppConfig::load_from_sources(&cli_tfa_app, &HashMap::new(), &dir)
                .unwrap_err()
                .to_string()
                .contains("--require-tfa")
        );

        // S3-F04: --require-tfa must also reject secondary [[clusters]] token in config file
        let sec_cluster_toml = dir.join("sec_cluster_tfa.toml");
        fs::write(
            &sec_cluster_toml,
            r#"
require_tfa = true
[[clusters]]
id = "primary"
name = "Primary"
pve_urls = ["https://127.0.0.1:8006"]
[[clusters]]
id = "secondary"
name = "Secondary"
pve_urls = ["https://127.0.0.2:8006"]
token = "root@pam!sec=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
"#,
        )
        .unwrap();
        let cli_sec_tfa =
            CliArgs::parse_from(["pve-panel", "--config", sec_cluster_toml.to_str().unwrap()]);
        assert!(
            AppConfig::load_from_sources(&cli_sec_tfa, &HashMap::new(), &dir)
                .unwrap_err()
                .to_string()
                .contains("--require-tfa")
        );

        // S3-F03: --public-mode rejects plain http:// in --public-origins
        let cli_http_origin = CliArgs::parse_from([
            "pve-panel",
            "--public-mode",
            "--public-origins",
            "http://panel.example.com",
        ]);
        assert!(
            AppConfig::load_from_sources(&cli_http_origin, &HashMap::new(), &dir)
                .unwrap_err()
                .to_string()
                .contains("https://")
        );

        // S3-F08: PVE URLs with embedded userinfo credentials are rejected at config load
        let cli_userinfo = CliArgs::parse_from([
            "pve-panel",
            "--pve-url",
            "https://root:TopSecret42@10.0.0.5:8006",
        ]);
        let err_ui =
            AppConfig::load_from_sources(&cli_userinfo, &HashMap::new(), &dir).unwrap_err();
        assert!(!err_ui.to_string().contains("TopSecret42"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m3_cli_grammar_debug_assert_and_subcommands() {
        use clap::CommandFactory;
        CliArgs::command().debug_assert();

        let cli_st = CliArgs::try_parse_from(["pve-panel", "--self-test"]).unwrap();
        assert!(cli_st.self_test);

        let cli_mig = CliArgs::try_parse_from([
            "pve-panel",
            "config",
            "migrate",
            "--config",
            "custom.toml",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        assert_eq!(cli_mig.config, Some(PathBuf::from("custom.toml")));
        assert_eq!(
            cli_mig.command,
            Some(CliCommand::Config {
                action: ConfigCommand::Migrate(ConfigMigrateArgs {
                    dry_run: true,
                    json: true,
                })
            })
        );

        let cli_su = CliArgs::try_parse_from([
            "pve-panel",
            "self-update",
            "--check",
            "--channel",
            "beta",
            "--repo",
            "my-org/pve-panel",
            "--release-base-url",
            "http://127.0.0.1:18888/releases",
        ])
        .unwrap();
        match cli_su.command {
            Some(CliCommand::SelfUpdate(su)) => {
                assert!(su.check);
                assert!(!su.yes);
                assert_eq!(su.channel, Some(UpdateChannel::Beta));
                assert_eq!(su.repo.as_deref(), Some("my-org/pve-panel"));
            }
            other => panic!("unexpected subcommand: {other:?}"),
        }

        let cli_doc = CliArgs::try_parse_from(["pve-panel", "doctor", "--json"]).unwrap();
        assert_eq!(
            cli_doc.command,
            Some(CliCommand::Doctor(DoctorArgs { json: true }))
        );
    }

    #[test]
    fn m3_config_schema_v0_and_v1_migrations_backups_idempotence_forward_fail_and_readonly() {
        let dir = unique_temp_dir("m3_migrations");
        let (cert_path, key_path) = write_test_self_signed_pair(&dir, "m3tls");

        // 1. Legacy v0 config (no schema_version, singular pve_url, custom port, TLS, [[clusters]])
        let v0_path = dir.join("v0.toml");
        let v0_original = format!(
            "# legacy v0 comment\nport = 9443\nbind = \"127.0.0.1\"\nbrand_title = \"Lab Zero\"\npve_url = \"https://10.0.0.10:8006\"\ntls_cert = {:?}\ntls_key = {:?}\ninsecure = true\n\n[[clusters]]\nid = \"edge-1\"\nname = \"Edge One\"\npve_url = \"https://10.84.0.10:8006\"\n",
            cert_path.to_string_lossy(),
            key_path.to_string_lossy()
        );
        fs::write(&v0_path, &v0_original).unwrap();

        let cli_v0 = CliArgs::parse_from(["pve-panel", "--config", v0_path.to_str().unwrap()]);
        let cfg_v0 = AppConfig::load_from_sources(&cli_v0, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg_v0.schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert_eq!(cfg_v0.listen.port(), 9443);
        assert_eq!(cfg_v0.brand_title, "Lab Zero");
        assert_eq!(cfg_v0.tls_cert.as_ref(), Some(&cert_path));
        assert_eq!(cfg_v0.tls_key.as_ref(), Some(&key_path));
        assert!(cfg_v0.update_check);
        assert_eq!(cfg_v0.update_channel, UpdateChannel::Stable);
        assert!(cfg_v0.self_update_enabled);
        assert_eq!(cfg_v0.clusters[0].id, "edge-1");
        assert_eq!(
            cfg_v0.clusters[0].pve_urls[0].as_str(),
            "https://10.84.0.10:8006/"
        );

        // .v0.bak must match exact original bytes
        let v0_bak = PathBuf::from(format!("{}.v0.bak", v0_path.display()));
        assert!(v0_bak.is_file(), "expected .v0.bak to be written");
        assert_eq!(fs::read(&v0_bak).unwrap(), v0_original.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&v0_bak).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Rewritten v0.toml now has schema_version = 2 and pve_urls (no legacy singular pve_url)
        let migrated_raw = fs::read_to_string(&v0_path).unwrap();
        let migrated_tbl: toml::Table = toml::from_str(&migrated_raw).unwrap();
        assert_eq!(
            migrated_tbl
                .get("schema_version")
                .and_then(|v| v.as_integer()),
            Some(2)
        );
        assert!(migrated_tbl.get("pve_url").is_none());
        assert_eq!(
            migrated_tbl
                .get("pve_urls")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str()),
            Some("https://10.0.0.10:8006")
        );

        // 2. Idempotence: loading v2 again does NOT create extra backups or rewrite file
        let bak_count_before = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".bak"))
            .count();
        let cfg_v2_again = AppConfig::load_from_sources(&cli_v0, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg_v2_again.schema_version, 2);
        let bak_count_after = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".bak"))
            .count();
        assert_eq!(bak_count_before, bak_count_after);

        // 3. v1 -> v2 preserves explicit user lifecycle keys & creates timestamped backup if .v1.bak exists
        let v1_path = dir.join("v1.toml");
        let v1_content = "schema_version = 1\nport = 8444\nupdate_check = false\nupdate_channel = \"beta\"\npve_urls = [\"https://10.0.0.11:8006\"]\n";
        let pre_existing_bak = PathBuf::from(format!("{}.v1.bak", v1_path.display()));
        fs::write(&pre_existing_bak, "older backup").unwrap();
        fs::write(&v1_path, v1_content).unwrap();

        let cli_v1 = CliArgs::parse_from(["pve-panel", "--config", v1_path.to_str().unwrap()]);
        let cfg_v1 = AppConfig::load_from_sources(&cli_v1, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg_v1.schema_version, 2);
        assert_eq!(cfg_v1.listen.port(), 8444);
        assert!(
            !cfg_v1.update_check,
            "existing update_check = false must be preserved"
        );
        assert_eq!(cfg_v1.update_channel, UpdateChannel::Beta);
        assert!(
            cfg_v1.self_update_enabled,
            "missing self_update_enabled gets default true"
        );
        // Existing .v1.bak untouched, timestamped .v1.<UTC>.bak written instead
        assert_eq!(
            fs::read_to_string(&pre_existing_bak).unwrap(),
            "older backup"
        );
        let stamped_baks: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("v1.toml.v1.") && n.ends_with(".bak") && n != "v1.toml.v1.bak"
            })
            .collect();
        assert_eq!(stamped_baks.len(), 1);
        assert_eq!(
            fs::read_to_string(stamped_baks[0].path()).unwrap(),
            v1_content
        );

        // 4. Forward version fail-closed (schema_version = 99) without modifying file
        let v99_path = dir.join("future.toml");
        let v99_raw = "schema_version = 99\nport = 8007\n";
        fs::write(&v99_path, v99_raw).unwrap();
        let cli_v99 = CliArgs::parse_from(["pve-panel", "--config", v99_path.to_str().unwrap()]);
        let err_v99 = AppConfig::load_from_sources(&cli_v99, &HashMap::new(), &dir).unwrap_err();
        assert!(err_v99.to_string().contains("schema_version = 99"));
        assert!(err_v99.to_string().contains(".bak"));
        assert_eq!(fs::read_to_string(&v99_path).unwrap(), v99_raw);

        // 5. Read-only fallback: in-memory migration succeeds and original file stays untouched
        let ro_path = dir.join("readonly.toml");
        let ro_raw = "schema_version = 1\nport = 8445\npve_urls = [\"https://10.0.0.12:8006\"]\n";
        fs::write(&ro_path, ro_raw).unwrap();
        let mut perms = fs::metadata(&ro_path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_path, perms).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o555));
        }

        let cli_ro = CliArgs::parse_from(["pve-panel", "--config", ro_path.to_str().unwrap()]);
        let cfg_ro = AppConfig::load_from_sources(&cli_ro, &HashMap::new(), &dir).unwrap();
        assert_eq!(cfg_ro.schema_version, 2);
        assert_eq!(cfg_ro.listen.port(), 8445);
        assert!(cfg_ro.update_check);
        assert_eq!(fs::read_to_string(&ro_path).unwrap(), ro_raw);

        // Restore write permissions before cleanup
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
        }
        let mut perms_w = fs::metadata(&ro_path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms_w.set_readonly(false);
        fs::set_permissions(&ro_path, perms_w).unwrap();

        // 6. Explicit CLI `config migrate` dry-run then real apply
        let cli_dry = CliArgs::parse_from([
            "pve-panel",
            "config",
            "migrate",
            "--config",
            ro_path.to_str().unwrap(),
            "--dry-run",
        ]);
        let dry_rep = run_cli_config_migrate(
            &cli_dry,
            &ConfigMigrateArgs {
                dry_run: true,
                json: false,
            },
            &HashMap::new(),
            &dir,
        )
        .unwrap();
        assert!(dry_rep.migrated);
        assert!(!dry_rep.persisted);
        assert_eq!(fs::read_to_string(&ro_path).unwrap(), ro_raw);

        let real_rep = run_cli_config_migrate(
            &cli_dry,
            &ConfigMigrateArgs {
                dry_run: false,
                json: false,
            },
            &HashMap::new(),
            &dir,
        )
        .unwrap();
        assert!(real_rep.migrated);
        assert!(real_rep.persisted);
        assert!(real_rep.backup_path.unwrap().is_file());

        // Second `config migrate` is idempotent (already current)
        let again_rep = run_cli_config_migrate(
            &cli_dry,
            &ConfigMigrateArgs {
                dry_run: false,
                json: false,
            },
            &HashMap::new(),
            &dir,
        )
        .unwrap();
        assert!(!again_rep.migrated);

        // 7. Layered precedence for M3 lifecycle flags (TOML -> Env -> CLI)
        let mut env_m3 = HashMap::new();
        env_m3.insert("PVE_PANEL_NO_UPDATE_CHECK".into(), "true".into());
        env_m3.insert("PVE_PANEL_UPDATE_CHANNEL".into(), "beta".into());
        env_m3.insert("PVE_PANEL_REPO".into(), "custom-org/custom-repo".into());
        env_m3.insert("PVE_PANEL_NO_SELF_UPDATE".into(), "true".into());
        let cli_m3_env = CliArgs::parse_from(["pve-panel"]);
        let cfg_m3_env = AppConfig::load_from_sources(&cli_m3_env, &env_m3, &dir).unwrap();
        assert!(!cfg_m3_env.update_check);
        assert_eq!(cfg_m3_env.update_channel, UpdateChannel::Beta);
        assert_eq!(cfg_m3_env.update_repo, "custom-org/custom-repo");
        assert!(!cfg_m3_env.self_update_enabled);

        let cli_m3_override = CliArgs::parse_from([
            "pve-panel",
            "--no-update-check=false",
            "--no-self-update=false",
            "--update-channel",
            "stable",
            "--repo",
            "cli-org/cli-repo",
        ]);
        let cfg_m3_cli = AppConfig::load_from_sources(&cli_m3_override, &env_m3, &dir).unwrap();
        assert!(cfg_m3_cli.update_check);
        assert!(cfg_m3_cli.self_update_enabled);
        assert_eq!(cfg_m3_cli.update_channel, UpdateChannel::Stable);
        assert_eq!(cfg_m3_cli.update_repo, "cli-org/cli-repo");

        // Invalid repo / pubkey rejected
        assert!(validate_update_repo("not-a-repo").is_err());
        assert!(validate_update_repo("../evil/repo").is_err());
        assert!(parse_ed25519_pubkey_bytes("short").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r1_extract_pve_ports_supports_portless_443_80_explicit_and_ipv6() {
        let u_https = Url::parse("https://pve.example.com").unwrap();
        let u_http = Url::parse("http://pve.example.com").unwrap();
        let u_explicit = Url::parse("https://pve.example.com:8006").unwrap();
        let u_ipv6_443 = Url::parse("https://[2001:db8::1]").unwrap();
        let u_ipv6_8006 = Url::parse("https://[2001:db8::1]:8006").unwrap();

        assert_eq!(extract_pve_ports(std::slice::from_ref(&u_https)), vec![443]);
        assert_eq!(extract_pve_ports(std::slice::from_ref(&u_http)), vec![80]);
        assert_eq!(
            extract_pve_ports(std::slice::from_ref(&u_explicit)),
            vec![8006]
        );
        assert_eq!(
            extract_pve_ports(std::slice::from_ref(&u_ipv6_443)),
            vec![443]
        );
        assert_eq!(
            extract_pve_ports(std::slice::from_ref(&u_ipv6_8006)),
            vec![8006]
        );
        assert_eq!(
            extract_pve_ports(&[u_https, u_ipv6_443, u_http, u_explicit, u_ipv6_8006]),
            vec![443, 80, 8006]
        );
        // Fallback to DEFAULT_PVE_PORT only when empty or scheme lacks a known default
        assert_eq!(extract_pve_ports(&[]), vec![DEFAULT_PVE_PORT]);
        assert_eq!(
            management_ports_for(DEFAULT_PORT, &[443]),
            vec![443, DEFAULT_PORT, DEFAULT_SSH_PORT]
        );
    }

    #[test]
    fn r2_enable_mcp_guest_exec_4_layer_precedence_defaults_off() {
        let dir = unique_temp_dir("r2_guest_exec_flag");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");

        // 1. Default is false
        let cli_def = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
        let def = AppConfig::load_from_sources(&cli_def, &HashMap::new(), &dir).unwrap();
        assert!(!def.enable_mcp_guest_exec);

        // 2. TOML sets true
        fs::write(
            &cfg_path,
            "schema_version = 2\nenable_mcp_guest_exec = true\n",
        )
        .unwrap();
        let cli_toml = CliArgs::parse_from([
            "pve-panel",
            "--mock-pve",
            "--config",
            cfg_path.to_str().unwrap(),
        ]);
        let from_toml = AppConfig::load_from_sources(&cli_toml, &HashMap::new(), &dir).unwrap();
        assert!(from_toml.enable_mcp_guest_exec);

        // 3. Env overrides TOML -> false
        let mut env_false = HashMap::new();
        env_false.insert(
            "PVE_PANEL_ENABLE_MCP_GUEST_EXEC".to_string(),
            "false".to_string(),
        );
        let from_env_false = AppConfig::load_from_sources(&cli_toml, &env_false, &dir).unwrap();
        assert!(!from_env_false.enable_mcp_guest_exec);

        // 4. CLI overrides Env -> true (works both globally and with `mcp stdio`)
        let cli_override = CliArgs::parse_from([
            "pve-panel",
            "--mock-pve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--enable-mcp-guest-exec",
        ]);
        let from_cli = AppConfig::load_from_sources(&cli_override, &env_false, &dir).unwrap();
        assert!(from_cli.enable_mcp_guest_exec);

        let cli_stdio = CliArgs::parse_from([
            "pve-panel",
            "mcp",
            "stdio",
            "--mock-pve",
            "--enable-mcp-guest-exec",
        ]);
        let from_stdio_cli = AppConfig::load_from_sources(&cli_stdio, &env_false, &dir).unwrap();
        assert!(from_stdio_cli.enable_mcp_guest_exec);

        // Explicit CLI --enable-mcp-guest-exec=false overrides env=true
        let mut env_true = HashMap::new();
        env_true.insert(
            "PVE_PANEL_ENABLE_MCP_GUEST_EXEC".to_string(),
            "true".to_string(),
        );
        let cli_off =
            CliArgs::parse_from(["pve-panel", "--mock-pve", "--enable-mcp-guest-exec=false"]);
        let from_cli_off = AppConfig::load_from_sources(&cli_off, &env_true, &dir).unwrap();
        assert!(!from_cli_off.enable_mcp_guest_exec);

        let _ = fs::remove_dir_all(&dir);
    }
}
