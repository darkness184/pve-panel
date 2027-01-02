//! Stage M3: Rate-Limit-Free 6-Hour Update Checker, Optional Ed25519 Signed Manifest
//! Security Advisory Banner, Offline `--self-test`, and Verified Atomic `self-update`.
//!
//! Zero `api.github.com` polling:
//! - `stable` resolves `Location: .../releases/tag/vX.Y.Z` via `Policy::none()` HEAD/GET.
//! - `beta` parses lightweight `releases.atom` (or static release manifest fallback).
//! - All `reqwest` clients use pure-Rust `rustls` + `ring` and `.no_proxy()` by default.

use crate::auth::session::constant_time_eq;
use crate::config::{
    AppConfig, CliArgs, SelfUpdateArgs, UpdateChannel, parse_ed25519_pubkey_bytes,
    parse_release_base_url, validate_update_repo,
};
use crate::error::{AppError, sanitize_secrets};
use crate::mcp::{decode_base64url_nopad, format_utc_rfc3339, now_unix_secs};
use crate::pve::client::install_ring_crypto_provider;
use crate::web_assets::EmbeddedWebAssets;
use futures_util::StreamExt;
use ring::digest::{Context as DigestContext, SHA256, digest};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use url::Url;

pub const UPDATE_CACHE_FILENAME: &str = "update_check_cache.json";
pub const UPDATE_CACHE_SCHEMA_VERSION: u32 = 1;
pub const UPDATE_CACHE_TTL_SECS: u64 = 21_600; // 6 hours
pub const MANUAL_UPDATE_CHECK_MIN_INTERVAL_SECS: u64 = 30;
pub const WEB_UPGRADE_COMMAND: &str = "pve-panel self-update --yes && systemctl restart pve-panel";
pub const MAX_UPDATE_BINARY_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_ATOM_BYTES: usize = 1024 * 1024;
pub const MAX_SHA256SUMS_BYTES: usize = 64 * 1024;
const SELF_TEST_MARKER: &str = "SELF_TEST_OK";
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreIdent {
    Num(u64),
    Alpha(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Num(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Strict SemVer 2.0.0 version comparator (`0.2.0 > 0.2.0-rc.1 > 0.2.0-beta.10 > 0.2.0-beta.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<PreIdent>,
}

impl SemVer {
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            f.write_str("-")?;
            for (idx, part) in self.pre.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                match part {
                    PreIdent::Num(n) => write!(f, "{n}")?,
                    PreIdent::Alpha(s) => f.write_str(s)?,
                }
            }
        }
        Ok(())
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let no_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if no_v.is_empty() || no_v.len() > 64 {
        return None;
    }
    let without_build = no_v.split_once('+').map(|(a, _)| a).unwrap_or(no_v);
    let (core, pre_part) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut nums = core.split('.');
    let major: u64 = nums.next()?.parse().ok()?;
    let minor: u64 = nums.next()?.parse().ok()?;
    let patch: u64 = nums.next()?.parse().ok()?;
    if nums.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(p) = pre_part {
        if p.is_empty() {
            return None;
        }
        for seg in p.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                let n: u64 = seg.parse().ok()?;
                pre.push(PreIdent::Num(n));
            } else {
                pre.push(PreIdent::Alpha(seg.to_string()));
            }
        }
    }
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Detects container runtime markers (`/.dockerenv` or `/run/.containerenv`).
pub fn detect_in_container() -> bool {
    detect_in_container_with_paths(Path::new("/.dockerenv"), Path::new("/run/.containerenv"))
}

pub fn detect_in_container_with_paths(dockerenv: &Path, containerenv: &Path) -> bool {
    dockerenv.exists() || containerenv.exists()
}

/// Maps `(target_os, target_arch)` to the exact release binary filename published in `SHA256SUMS`.
pub fn platform_release_asset_name(os: &str, arch: &str) -> Result<&'static str, AppError> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("pve-panel-x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("pve-panel-aarch64-unknown-linux-musl"),
        ("windows", "x86_64") => Ok("pve-panel-x86_64-pc-windows-gnu.exe"),
        _ => Err(AppError::Config(format!(
            "in-place self-update is not supported for target platform {os}/{arch}"
        ))),
    }
}

/// Strict Zip-Slip / path-traversal validation for release asset filenames.
pub fn validate_release_asset_name(name: &str) -> Result<&str, AppError> {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.contains(':')
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AppError::BadRequest(format!(
            "rejected unsafe release asset filename '{}'",
            sanitize_secrets(name)
        )));
    }
    Ok(name)
}

/// Validates a parsed release tag before constructing download URLs.
pub fn validate_release_tag(tag: &str) -> Result<&str, AppError> {
    let trimmed = tag.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(AppError::BadRequest(format!(
            "rejected invalid release tag '{}'",
            sanitize_secrets(trimmed)
        )));
    }
    Ok(trimmed)
}

/// Resolves the normalized releases root URL (`.../releases`) while strictly forbidding `api.github.com`.
pub fn resolve_releases_root(
    repo: &str,
    release_base_url: Option<&Url>,
) -> Result<String, AppError> {
    let valid_repo = validate_update_repo(repo)?;
    if let Some(base) = release_base_url {
        if base
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("api.github.com"))
        {
            return Err(AppError::Config(
                "api.github.com is forbidden for update checks; use github.com releases redirect or static mirror"
                    .to_string(),
            ));
        }
        let trimmed = base.as_str().trim_end_matches('/');
        if trimmed.ends_with("/releases") {
            return Ok(trimmed.to_string());
        }
        return Ok(format!("{trimmed}/releases"));
    }
    Ok(format!("https://github.com/{valid_repo}/releases"))
}

/// Validates a redirect target URL against the configured releases root to prevent
/// `https -> http` scheme downgrade, `api.github.com` redirects, embedded credentials,
/// or redirection to untrusted third-party hosts.
pub fn validate_redirect_url_against_base(
    target: &Url,
    base_releases_root: &str,
) -> Result<(), AppError> {
    let base_url = Url::parse(base_releases_root)
        .map_err(|e| AppError::Config(format!("invalid releases root URL: {e}")))?;
    if !matches!(target.scheme(), "http" | "https") {
        return Err(AppError::BadRequest(format!(
            "rejected non-HTTP(S) redirect scheme '{}'",
            target.scheme()
        )));
    }
    if base_url.scheme() == "https" && target.scheme() != "https" {
        return Err(AppError::BadRequest(
            "refusing HTTPS -> HTTP downgrade during release probe/download".to_string(),
        ));
    }
    if !target.username().is_empty() || target.password().is_some() {
        return Err(AppError::BadRequest(
            "refusing release redirect containing embedded credentials".to_string(),
        ));
    }
    let Some(target_host) = target.host_str() else {
        return Err(AppError::BadRequest(
            "release redirect missing host".to_string(),
        ));
    };
    if target_host.eq_ignore_ascii_case("api.github.com") {
        return Err(AppError::BadRequest(
            "redirect to api.github.com blocked".to_string(),
        ));
    }
    let Some(base_host) = base_url.host_str() else {
        return Err(AppError::Config("releases root missing host".to_string()));
    };
    let same_host = target_host.eq_ignore_ascii_case(base_host);
    let github_cdn_allowed = base_host.eq_ignore_ascii_case("github.com")
        && (target_host.eq_ignore_ascii_case("github.com")
            || target_host
                .to_ascii_lowercase()
                .ends_with(".githubusercontent.com"));
    if !same_host && !github_cdn_allowed {
        return Err(AppError::BadRequest(format!(
            "refusing release redirect to untrusted host '{}'",
            sanitize_secrets(target_host)
        )));
    }
    Ok(())
}

/// Maximum duration allowed for outbound TCP + TLS handshakes during update probes
/// and release asset downloads.
pub const UPDATER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn build_update_clients(
    use_system_proxy: bool,
    releases_root: &str,
) -> Result<(reqwest::Client, reqwest::Client), AppError> {
    install_ring_crypto_provider();
    let user_agent = format!("pve-panel/{}", env!("CARGO_PKG_VERSION"));
    let root_owned = releases_root.to_string();

    let mut no_redir = reqwest::Client::builder()
        .user_agent(&user_agent)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(UPDATER_CONNECT_TIMEOUT)
        .timeout(Duration::from_secs(10));
    if !use_system_proxy {
        no_redir = no_redir.no_proxy();
    }
    let no_redirect_http = no_redir
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build update probe client: {e}")))?;

    let safe_redirect = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects while fetching release asset");
        }
        if attempt
            .previous()
            .last()
            .is_some_and(|prev| prev.scheme() == "https" && attempt.url().scheme() != "https")
        {
            return attempt.error("refusing HTTPS -> HTTP downgrade during release download");
        }
        if let Err(err) = validate_redirect_url_against_base(attempt.url(), &root_owned) {
            return attempt.error(err.to_string());
        }
        attempt.follow()
    });

    let mut asset_b = reqwest::Client::builder()
        .user_agent(&user_agent)
        .redirect(safe_redirect)
        .connect_timeout(UPDATER_CONNECT_TIMEOUT);
    if !use_system_proxy {
        asset_b = asset_b.no_proxy();
    }
    let asset_http = asset_b
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build release download client: {e}")))?;

    Ok((no_redirect_http, asset_http))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub latest_version: String,
    #[serde(default)]
    pub security_min_version: Option<String>,
    #[serde(default)]
    pub cve_ids: Vec<String>,
    #[serde(default)]
    pub advisory_url: Option<String>,
    #[serde(default)]
    pub notes_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStatusReport {
    pub enabled: bool,
    pub disabled_reason: Option<String>,
    pub channel: UpdateChannel,
    pub repo: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub latest_tag: Option<String>,
    pub update_available: bool,
    pub security_advisory_required: bool,
    pub security_min_version: Option<String>,
    pub cve_ids: Vec<String>,
    pub advisory_url: Option<String>,
    pub notes_summary: Option<String>,
    pub manifest_verified: bool,
    pub last_checked_at: Option<String>,
    pub cache_ttl_secs: u64,
    pub in_container: bool,
    pub self_update_supported: bool,
    pub last_error: Option<String>,
}

impl UpdateStatusReport {
    pub fn initial(
        config: &AppConfig,
        in_container: bool,
        enabled: bool,
        disabled_reason: Option<String>,
    ) -> Self {
        Self {
            enabled,
            disabled_reason,
            channel: config.update_channel,
            repo: config.update_repo.clone(),
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            latest_version: None,
            latest_tag: None,
            update_available: false,
            security_advisory_required: false,
            security_min_version: None,
            cve_ids: Vec::new(),
            advisory_url: None,
            notes_summary: None,
            manifest_verified: false,
            last_checked_at: None,
            cache_ttl_secs: UPDATE_CACHE_TTL_SECS,
            in_container,
            self_update_supported: config.self_update_enabled && !in_container,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UpdateCacheDiskFile {
    version: u32,
    checked_at_epoch: u64,
    channel: UpdateChannel,
    repo: String,
    release_base_url: Option<String>,
    current_version: String,
    latest_version: Option<String>,
    latest_tag: Option<String>,
    security_min_version: Option<String>,
    #[serde(default)]
    cve_ids: Vec<String>,
    advisory_url: Option<String>,
    notes_summary: Option<String>,
    #[serde(default)]
    manifest_verified: bool,
}

#[derive(Debug)]
struct CachedUpdateState {
    report: UpdateStatusReport,
    checked_at_epoch: Option<u64>,
}

/// Manages rate-limit-free 6-hour release checks, optional signed CVE manifest evaluation,
/// and atomic `<data_dir>/update_check_cache.json` persistence.
pub struct UpdateManager {
    config: Arc<AppConfig>,
    in_container: bool,
    auto_check_enabled: bool,
    disabled_reason: Option<String>,
    cache_path: PathBuf,
    state: Mutex<CachedUpdateState>,
    manual_check_last: Mutex<Option<Instant>>,
    apply_lock: tokio::sync::Mutex<()>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl UpdateManager {
    pub fn from_config(config: Arc<AppConfig>) -> Arc<Self> {
        Self::with_options(config, detect_in_container(), Arc::new(now_unix_secs))
    }

    pub fn with_options(
        config: Arc<AppConfig>,
        in_container: bool,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Self> {
        let (auto_check_enabled, disabled_reason) = if !config.update_check {
            (false, Some("disabled_by_config".to_string()))
        } else if config.mock_pve && config.release_base_url.is_none() {
            (false, Some("mock_pve".to_string()))
        } else {
            (true, None)
        };

        let cache_path = config.data_dir.join(UPDATE_CACHE_FILENAME);
        let initial = UpdateStatusReport::initial(
            &config,
            in_container,
            auto_check_enabled,
            disabled_reason.clone(),
        );
        let mgr = Arc::new(Self {
            config,
            in_container,
            auto_check_enabled,
            disabled_reason,
            cache_path,
            state: Mutex::new(CachedUpdateState {
                report: initial,
                checked_at_epoch: None,
            }),
            manual_check_last: Mutex::new(None),
            apply_lock: tokio::sync::Mutex::new(()),
            clock,
        });
        mgr.load_cache_best_effort();
        mgr
    }

    pub fn is_auto_check_enabled(&self) -> bool {
        self.auto_check_enabled
    }

    pub fn in_container(&self) -> bool {
        self.in_container
    }

    pub fn self_update_supported(&self) -> bool {
        self.config.self_update_enabled && !self.in_container
    }

    /// Probes whether the running executable's directory is writable by this process.
    pub fn self_update_writable(&self) -> bool {
        if !self.self_update_supported() {
            return false;
        }
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let Some(dir) = exe.parent() else {
            return false;
        };
        let mut nonce = [0u8; 6];
        let _ = SystemRandom::new().fill(&mut nonce);
        let probe = dir.join(format!(
            ".pve-panel.write-probe.{}.{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(file) => {
                drop(file);
                let _ = std::fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }

    pub fn cache_path(&self) -> &Path {
        &self.cache_path
    }

    fn now_secs(&self) -> u64 {
        (self.clock)()
    }

    pub fn status_snapshot(&self) -> UpdateStatusReport {
        match self.state.lock() {
            Ok(guard) => guard.report.clone(),
            Err(_) => UpdateStatusReport::initial(
                &self.config,
                self.in_container,
                self.auto_check_enabled,
                self.disabled_reason.clone(),
            ),
        }
    }

    fn load_cache_best_effort(&self) {
        let Ok(raw) = std::fs::read_to_string(&self.cache_path) else {
            return;
        };
        let Ok(disk) = serde_json::from_str::<UpdateCacheDiskFile>(&raw) else {
            tracing::debug!(
                path = %self.cache_path.display(),
                "ignoring corrupt update_check_cache.json"
            );
            return;
        };
        let expected_base = self
            .config
            .release_base_url
            .as_ref()
            .map(|u| u.as_str().to_string());
        if disk.version != UPDATE_CACHE_SCHEMA_VERSION
            || disk.channel != self.config.update_channel
            || disk.repo != self.config.update_repo
            || disk.release_base_url != expected_base
            || disk.current_version != env!("CARGO_PKG_VERSION")
        {
            return;
        }
        let now = self.now_secs();
        if disk.checked_at_epoch > now.saturating_add(60) {
            // Reject future-dated / poisoned cache timestamps so stale entries cannot pin forever
            return;
        }
        if now.saturating_sub(disk.checked_at_epoch) > UPDATE_CACHE_TTL_SECS * 4 {
            // Very old stale cache; ignore on boot until refreshed
            return;
        }
        if self.config.release_pubkey.is_some() && !disk.manifest_verified {
            // Never trust unverified cached manifest advisories when Ed25519 pubkey is pinned
            return;
        }
        let validated_latest_sv = match disk.latest_version.as_deref() {
            Some(v) => {
                let Some(sv) = parse_semver(v) else {
                    return;
                };
                Some(sv)
            }
            None => None,
        };
        let validated_tag = match disk.latest_tag.as_deref() {
            Some(t) => {
                let Ok(vt) = validate_release_tag(t) else {
                    return;
                };
                Some(vt.to_string())
            }
            None => None,
        };
        let validated_sec_min_sv = match disk.security_min_version.as_deref() {
            Some(v) if !v.trim().is_empty() => {
                let Some(sv) = parse_semver(v) else {
                    return;
                };
                Some(sv)
            }
            _ => None,
        };
        let current_sv = parse_semver(env!("CARGO_PKG_VERSION"));
        let update_available = match (validated_latest_sv.as_ref(), current_sv.as_ref()) {
            (Some(lat), Some(cur)) => lat > cur,
            _ => false,
        };
        let security_advisory_required = match (validated_sec_min_sv.as_ref(), current_sv.as_ref())
        {
            (Some(sec_min), Some(cur)) => sec_min > cur,
            _ => false,
        };
        let clean_cves = sanitize_cve_ids(disk.cve_ids);
        let clean_advisory_url = sanitize_advisory_url(disk.advisory_url);
        let clean_notes = sanitize_notes_summary(disk.notes_summary);
        if let Ok(mut guard) = self.state.lock() {
            guard.checked_at_epoch = Some(disk.checked_at_epoch);
            guard.report.latest_version = validated_latest_sv.map(|sv| sv.to_string());
            guard.report.latest_tag = validated_tag;
            guard.report.update_available = update_available;
            guard.report.security_advisory_required = security_advisory_required;
            guard.report.security_min_version = validated_sec_min_sv.map(|sv| sv.to_string());
            guard.report.cve_ids = clean_cves;
            guard.report.advisory_url = clean_advisory_url;
            guard.report.notes_summary = clean_notes;
            guard.report.manifest_verified = disk.manifest_verified;
            guard.report.last_checked_at = Some(format_utc_rfc3339(disk.checked_at_epoch));
        }
    }

    fn persist_cache_atomic(&self, disk: &UpdateCacheDiskFile) -> Result<(), AppError> {
        let Some(parent) = self.cache_path.parent() else {
            return Ok(());
        };
        std::fs::create_dir_all(parent).map_err(|e| {
            AppError::Internal(format!(
                "failed to create update cache dir '{}': {e}",
                parent.display()
            ))
        })?;
        let mut nonce = [0u8; 6];
        let _ = SystemRandom::new().fill(&mut nonce);
        let tmp_path = parent.join(format!(
            ".{UPDATE_CACHE_FILENAME}.{}.{}.tmp",
            std::process::id(),
            hex::encode(nonce)
        ));
        let serialized = serde_json::to_vec_pretty(disk)
            .map_err(|e| AppError::Internal(format!("failed to serialize update cache: {e}")))?;

        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path).map_err(|e| {
                AppError::Internal(format!("failed to create update cache temp file: {e}"))
            })?;
            f.write_all(&serialized).map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Internal(format!("failed to write update cache temp file: {e}"))
            })?;
            f.write_all(b"\n").map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Internal(format!("failed to finalize update cache temp file: {e}"))
            })?;
            f.sync_all().map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Internal(format!("failed to sync update cache temp file: {e}"))
            })?;
        }

        if let Err(err) = std::fs::rename(&tmp_path, &self.cache_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AppError::Internal(format!(
                "failed to replace update cache file: {err}"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.cache_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Executes an update check (respecting 6h cache unless `force == true`).
    /// Never panics or blocks UI on network failures.
    pub async fn check_now(&self, force: bool) -> UpdateStatusReport {
        if !self.auto_check_enabled {
            return self.status_snapshot();
        }

        let now = self.now_secs();
        if !force
            && let Ok(guard) = self.state.lock()
            && let Some(checked) = guard.checked_at_epoch
            && now.saturating_sub(checked) < UPDATE_CACHE_TTL_SECS
            && guard.report.latest_version.is_some()
        {
            return guard.report.clone();
        }

        let result = fetch_latest_release_info(
            &self.config.update_repo,
            self.config.update_channel,
            self.config.release_base_url.as_ref(),
            self.config.release_pubkey.as_ref(),
            self.config.use_system_proxy,
            env!("CARGO_PKG_VERSION"),
        )
        .await;

        match result {
            Ok(info) => {
                let disk = UpdateCacheDiskFile {
                    version: UPDATE_CACHE_SCHEMA_VERSION,
                    checked_at_epoch: now,
                    channel: self.config.update_channel,
                    repo: self.config.update_repo.clone(),
                    release_base_url: self
                        .config
                        .release_base_url
                        .as_ref()
                        .map(|u| u.as_str().to_string()),
                    current_version: env!("CARGO_PKG_VERSION").to_string(),
                    latest_version: Some(info.latest_version.clone()),
                    latest_tag: Some(info.latest_tag.clone()),
                    security_min_version: info.security_min_version.clone(),
                    cve_ids: info.cve_ids.clone(),
                    advisory_url: info.advisory_url.clone(),
                    notes_summary: info.notes_summary.clone(),
                    manifest_verified: info.manifest_verified,
                };
                if let Err(err) = self.persist_cache_atomic(&disk) {
                    tracing::debug!(error = %err, "unable to persist update_check_cache.json");
                }
                if let Ok(mut guard) = self.state.lock() {
                    guard.checked_at_epoch = Some(now);
                    guard.report.latest_version = Some(info.latest_version);
                    guard.report.latest_tag = Some(info.latest_tag);
                    guard.report.update_available = info.update_available;
                    guard.report.security_advisory_required = info.security_advisory_required;
                    guard.report.security_min_version = info.security_min_version;
                    guard.report.cve_ids = info.cve_ids;
                    guard.report.advisory_url = info.advisory_url;
                    guard.report.notes_summary = info.notes_summary;
                    guard.report.manifest_verified = info.manifest_verified;
                    guard.report.last_checked_at = Some(format_utc_rfc3339(now));
                    guard.report.last_error = None;
                    return guard.report.clone();
                }
            }
            Err(err) => {
                let scrubbed = sanitize_secrets(&err.to_string());
                tracing::debug!(error = %scrubbed, "background release update check failed");
                if let Ok(mut guard) = self.state.lock() {
                    guard.report.last_error = Some(scrubbed);
                    return guard.report.clone();
                }
            }
        }
        self.status_snapshot()
    }

    /// Manual web-triggered force check limited to once every 30 seconds.
    pub async fn check_now_manual(&self) -> Result<UpdateStatusReport, AppError> {
        {
            let mut last = self.manual_check_last.lock().map_err(|_| {
                AppError::Internal("manual update check rate-limit lock poisoned".to_string())
            })?;
            if let Some(prev) = *last {
                let elapsed = prev.elapsed().as_secs();
                if elapsed < MANUAL_UPDATE_CHECK_MIN_INTERVAL_SECS {
                    return Err(AppError::RateLimited {
                        message: format!(
                            "update check is limited to once every {MANUAL_UPDATE_CHECK_MIN_INTERVAL_SECS}s"
                        ),
                        retry_after_secs: MANUAL_UPDATE_CHECK_MIN_INTERVAL_SECS - elapsed,
                    });
                }
            }
            *last = Some(Instant::now());
        }
        Ok(self.check_now(true).await)
    }

    /// Verified atomic web self-update for the running executable (serialized).
    pub async fn apply_web_self_update(&self) -> Result<SelfUpdateOutcome, AppError> {
        let _guard = self.apply_lock.lock().await;
        if !self.self_update_supported() {
            return Err(AppError::Forbidden(if self.in_container {
                "in-place self-update is disabled inside container environments; pull the new container image instead"
                    .to_string()
            } else {
                "in-place self-update is disabled by configuration (--no-self-update)".to_string()
            }));
        }
        if !self.self_update_writable() {
            return Err(AppError::Forbidden(
                "self-update binary directory is not writable by the panel process".to_string(),
            ));
        }
        let live_bin = std::env::current_exe().map_err(|e| {
            AppError::Internal(format!("failed to determine current executable: {e}"))
        })?;
        let asset_name = platform_release_asset_name(std::env::consts::OS, std::env::consts::ARCH)?;
        let args = SelfUpdateArgs {
            yes: true,
            ..Default::default()
        };
        execute_self_update_against_binary(
            &self.config,
            &args,
            &live_bin,
            asset_name,
            self.in_container,
            env!("CARGO_PKG_VERSION"),
            run_binary_self_test_process,
        )
        .await
    }

    /// Spawns a non-blocking background 6-hour update checker loop when auto-check is enabled.
    pub fn spawn_background_task(self: &Arc<Self>) -> Option<JoinHandle<()>> {
        if !self.auto_check_enabled {
            return None;
        }
        let mgr = Arc::clone(self);
        Some(tokio::spawn(async move {
            // Brief startup delay so HTTP/HTTPS listener binds immediately without waiting
            tokio::time::sleep(Duration::from_millis(250)).await;
            let _ = mgr.check_now(false).await;
            let mut interval = tokio::time::interval(Duration::from_secs(UPDATE_CACHE_TTL_SECS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = mgr.check_now(true).await;
            }
        }))
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedReleaseInfo {
    pub latest_tag: String,
    pub latest_version: String,
    pub update_available: bool,
    pub security_advisory_required: bool,
    pub security_min_version: Option<String>,
    pub cve_ids: Vec<String>,
    pub advisory_url: Option<String>,
    pub notes_summary: Option<String>,
    pub manifest_verified: bool,
}

/// Parses a `Location` redirect header (`.../releases/tag/vX.Y.Z`) into `(tag, SemVer)`.
pub fn parse_tag_from_redirect_location(location: &str) -> Result<(String, SemVer), AppError> {
    let trimmed = location.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let clean = without_query.trim_end_matches('/');
    let tag_raw = clean
        .rsplit_once("/tag/")
        .map(|(_, t)| t)
        .or_else(|| clean.rsplit_once('/').map(|(_, t)| t))
        .ok_or_else(|| {
            AppError::UpstreamUnreachable(
                "release redirect Location header missing tag segment".to_string(),
            )
        })?;
    let tag = validate_release_tag(tag_raw)?;
    let sv = parse_semver(tag).ok_or_else(|| {
        AppError::UpstreamUnreachable(format!("release redirect tag '{tag}' is not valid semver"))
    })?;
    Ok((tag.to_string(), sv))
}

/// Extracts the highest SemVer `(tag, SemVer)` from a GitHub `releases.atom` feed without external XML crates.
pub fn parse_latest_tag_from_atom(atom_xml: &str) -> Result<(String, SemVer), AppError> {
    let mut best: Option<(String, SemVer)> = None;
    let mut consider = |candidate: &str| {
        let cleaned = candidate.trim().trim_matches(|c| matches!(c, '"' | '\''));
        let Ok(valid_tag) = validate_release_tag(cleaned) else {
            return;
        };
        let Some(sv) = parse_semver(valid_tag) else {
            return;
        };
        if best.as_ref().is_none_or(|(_, best_sv)| sv > *best_sv) {
            best = Some((valid_tag.to_string(), sv));
        }
    };

    // 1. Look for /releases/tag/<tag> links inside Atom href="..." or <id>...</id>
    let mut rest = atom_xml;
    while let Some(idx) = rest.find("/releases/tag/") {
        let after = &rest[idx + "/releases/tag/".len()..];
        let end = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '?' | '#' | '/')
            })
            .unwrap_or(after.len());
        consider(&after[..end]);
        rest = &after[end..];
    }

    // 2. Also scan <title>vX.Y.Z...</title> inside <entry> blocks as fallback
    let mut entry_rest = atom_xml;
    while let Some(e_start) = entry_rest.find("<entry") {
        let after_e = &entry_rest[e_start..];
        let e_end = after_e
            .find("</entry>")
            .map(|p| p + 8)
            .unwrap_or(after_e.len());
        let entry = &after_e[..e_end];
        if let Some(t_start) = entry.find("<title")
            && let Some(gt) = entry[t_start..].find('>')
        {
            let content = &entry[t_start + gt + 1..];
            if let Some(t_end) = content.find("</title>") {
                for token in content[..t_end].split_whitespace() {
                    consider(token);
                }
            }
        }
        entry_rest = &after_e[e_end..];
    }

    best.ok_or_else(|| {
        AppError::UpstreamUnreachable(
            "no valid semver release tags found in releases.atom feed".to_string(),
        )
    })
}

fn sanitize_cve_ids(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw.into_iter().take(16) {
        let up = item.trim().to_ascii_uppercase();
        if up.len() >= 9
            && up.len() <= 32
            && up.starts_with("CVE-")
            && up.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !out.contains(&up)
        {
            out.push(up);
        }
    }
    out
}

fn sanitize_advisory_url(raw: Option<String>) -> Option<String> {
    let s = raw?.trim().to_string();
    if s.is_empty() || s.len() > 512 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let parsed = Url::parse(&s).ok()?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return None;
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(parsed.to_string())
}

fn sanitize_notes_summary(raw: Option<String>) -> Option<String> {
    let s = raw?;
    let scrubbed = sanitize_secrets(&s);
    let cleaned: String = scrubbed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bounded: String = trimmed.chars().take(280).collect();
    Some(bounded)
}

fn decode_ed25519_sig_bytes(raw: &str) -> Result<[u8; 64], AppError> {
    let trimmed = raw.trim();
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed)
            .map_err(|_| AppError::BadRequest("invalid hex manifest signature".to_string()))?;
        return bytes
            .try_into()
            .map_err(|_| AppError::BadRequest("manifest signature must be 64 bytes".to_string()));
    }
    let b64url = trimmed
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    let bytes = decode_base64url_nopad(&b64url)
        .map_err(|_| AppError::BadRequest("invalid base64 manifest signature".to_string()))?;
    bytes
        .try_into()
        .map_err(|_| AppError::BadRequest("manifest signature must be 64 bytes".to_string()))
}

/// Verifies an Ed25519 signature over raw manifest bytes using `ring::signature::ED25519`.
pub fn verify_manifest_ed25519(
    pubkey: &[u8; 32],
    manifest_bytes: &[u8],
    sig_str: &str,
) -> Result<(), AppError> {
    let sig_bytes = decode_ed25519_sig_bytes(sig_str)?;
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey);
    verifier.verify(manifest_bytes, &sig_bytes).map_err(|_| {
        AppError::BadRequest(
            "Ed25519 signature verification failed for release-manifest.json".to_string(),
        )
    })
}

async fn read_bounded_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, AppError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(AppError::BadRequest(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk
            .map_err(|e| AppError::UpstreamUnreachable(format!("failed reading {label}: {e}")))?;
        if buf.len().saturating_add(bytes.len()) > max_bytes {
            return Err(AppError::BadRequest(format!(
                "{label} exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&bytes);
    }
    Ok(buf)
}

async fn fetch_optional_manifest(
    asset_http: &reqwest::Client,
    releases_root: &str,
    tag: &str,
    pubkey: Option<&[u8; 32]>,
) -> Result<Option<(ReleaseManifest, bool)>, AppError> {
    let manifest_url = format!("{releases_root}/download/{tag}/release-manifest.json");
    let resp = match asset_http.get(&manifest_url).send().await {
        Ok(r) => r,
        Err(_) if pubkey.is_none() => return Ok(None),
        Err(e) => {
            return Err(AppError::UpstreamUnreachable(format!(
                "failed to fetch signed release-manifest.json: {e}"
            )));
        }
    };
    if resp.status().as_u16() == 404 {
        if pubkey.is_some() {
            return Err(AppError::BadRequest(
                "release_pubkey is configured but release-manifest.json was not found".to_string(),
            ));
        }
        return Ok(None);
    }
    if !resp.status().is_success() {
        if pubkey.is_some() {
            return Err(AppError::UpstreamUnreachable(format!(
                "release-manifest.json returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        return Ok(None);
    }

    let hdr_sig = resp
        .headers()
        .get("x-manifest-signature")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let raw_bytes = read_bounded_bytes(resp, MAX_MANIFEST_BYTES, "release-manifest.json").await?;

    let mut verified = false;
    if let Some(pk) = pubkey {
        let sig_url = format!("{manifest_url}.sig");
        let detached_sig = match asset_http.get(&sig_url).send().await {
            Ok(sr) if sr.status().is_success() => {
                let b = read_bounded_bytes(sr, 4096, "release-manifest.json.sig").await?;
                String::from_utf8(b).ok()
            }
            _ => None,
        };
        let sig_candidate = detached_sig.or(hdr_sig).ok_or_else(|| {
            AppError::BadRequest(
                "release_pubkey is configured but release-manifest.json.sig is missing".to_string(),
            )
        })?;
        verify_manifest_ed25519(pk, &raw_bytes, &sig_candidate)?;
        verified = true;
    }

    let manifest: ReleaseManifest = serde_json::from_slice(&raw_bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid release-manifest.json payload: {e}")))?;
    Ok(Some((manifest, verified)))
}

/// Resolves the latest release tag/version and optional security advisory manifest
/// without ever calling `api.github.com`.
pub async fn fetch_latest_release_info(
    repo: &str,
    channel: UpdateChannel,
    release_base_url: Option<&Url>,
    release_pubkey: Option<&[u8; 32]>,
    use_system_proxy: bool,
    current_version_str: &str,
) -> Result<ResolvedReleaseInfo, AppError> {
    let releases_root = resolve_releases_root(repo, release_base_url)?;
    let (no_redirect_http, asset_http) = build_update_clients(use_system_proxy, &releases_root)?;
    let current_sv = parse_semver(current_version_str).ok_or_else(|| {
        AppError::Internal(format!("invalid current version '{current_version_str}'"))
    })?;

    let (latest_tag, latest_sv) = match channel {
        UpdateChannel::Stable => {
            let latest_url = format!("{releases_root}/latest");
            let head_resp = no_redirect_http.head(&latest_url).send().await;
            let loc_from_head = head_resp.ok().and_then(|r| {
                if r.status().is_redirection() {
                    r.headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                } else {
                    None
                }
            });

            let location = match loc_from_head {
                Some(loc) => loc,
                None => {
                    let get_resp = no_redirect_http
                        .get(&latest_url)
                        .send()
                        .await
                        .map_err(|e| {
                            AppError::UpstreamUnreachable(format!(
                                "failed to probe stable release redirect: {e}"
                            ))
                        })?;
                    if !get_resp.status().is_redirection() {
                        return Err(AppError::UpstreamUnreachable(format!(
                            "expected 301/302 redirect from releases/latest, got HTTP {}",
                            get_resp.status().as_u16()
                        )));
                    }
                    get_resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                        .ok_or_else(|| {
                            AppError::UpstreamUnreachable(
                                "releases/latest redirect missing Location header".to_string(),
                            )
                        })?
                }
            };
            let latest_base = Url::parse(&latest_url)
                .map_err(|e| AppError::Config(format!("invalid latest release URL: {e}")))?;
            let resolved_loc = latest_base.join(location.trim()).map_err(|e| {
                AppError::BadRequest(format!("invalid release redirect Location URL: {e}"))
            })?;
            validate_redirect_url_against_base(&resolved_loc, &releases_root)?;
            parse_tag_from_redirect_location(resolved_loc.as_str())?
        }
        UpdateChannel::Beta => {
            let atom_url = format!("{releases_root}.atom");
            let atom_resp = asset_http.get(&atom_url).send().await.map_err(|e| {
                AppError::UpstreamUnreachable(format!("failed to fetch releases.atom: {e}"))
            })?;
            if atom_resp.status().is_success() {
                let bytes = read_bounded_bytes(atom_resp, MAX_ATOM_BYTES, "releases.atom").await?;
                let xml = String::from_utf8(bytes).map_err(|_| {
                    AppError::BadRequest("releases.atom is not valid UTF-8".to_string())
                })?;
                parse_latest_tag_from_atom(&xml)?
            } else {
                // Static mirror fallback: latest/download/release-manifest.json
                let fallback_url = format!("{releases_root}/latest/download/release-manifest.json");
                let fb_resp = asset_http.get(&fallback_url).send().await.map_err(|e| {
                    AppError::UpstreamUnreachable(format!(
                        "failed to fetch beta release manifest fallback: {e}"
                    ))
                })?;
                if !fb_resp.status().is_success() {
                    return Err(AppError::UpstreamUnreachable(format!(
                        "releases.atom returned HTTP {} and manifest fallback returned HTTP {}",
                        atom_resp.status().as_u16(),
                        fb_resp.status().as_u16()
                    )));
                }
                let hdr_sig = fb_resp
                    .headers()
                    .get("x-manifest-signature")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let bytes =
                    read_bounded_bytes(fb_resp, MAX_MANIFEST_BYTES, "release-manifest.json")
                        .await?;
                if let Some(pk) = release_pubkey {
                    let sig_url = format!("{fallback_url}.sig");
                    let detached_sig = match asset_http.get(&sig_url).send().await {
                        Ok(sr) if sr.status().is_success() => {
                            let b =
                                read_bounded_bytes(sr, 4096, "release-manifest.json.sig").await?;
                            String::from_utf8(b).ok()
                        }
                        _ => None,
                    };
                    let sig_candidate = detached_sig.or(hdr_sig).ok_or_else(|| {
                        AppError::BadRequest(
                            "release_pubkey is configured but beta fallback release-manifest.json.sig is missing"
                                .to_string(),
                        )
                    })?;
                    verify_manifest_ed25519(pk, &bytes, &sig_candidate)?;
                }
                let m: ReleaseManifest = serde_json::from_slice(&bytes).map_err(|e| {
                    AppError::BadRequest(format!("invalid release-manifest.json: {e}"))
                })?;
                let sv = parse_semver(&m.latest_version).ok_or_else(|| {
                    AppError::BadRequest("manifest latest_version is not valid semver".to_string())
                })?;
                let tag_raw = if m.latest_version.starts_with('v') {
                    m.latest_version.clone()
                } else {
                    format!("v{sv}")
                };
                let valid_tag = validate_release_tag(&tag_raw)?;
                (valid_tag.to_string(), sv)
            }
        }
    };

    let mut effective_tag = latest_tag;
    let mut effective_sv = latest_sv;
    let mut security_min_version: Option<String> = None;
    let mut security_advisory_required = false;
    let mut cve_ids = Vec::new();
    let mut advisory_url = None;
    let mut notes_summary = None;
    let mut manifest_verified = false;

    if let Some((manifest, verified)) =
        fetch_optional_manifest(&asset_http, &releases_root, &effective_tag, release_pubkey).await?
    {
        manifest_verified = verified;
        if let Some(m_sv) = parse_semver(&manifest.latest_version) {
            let channel_ok = channel != UpdateChannel::Stable || !m_sv.is_prerelease();
            if m_sv > effective_sv && channel_ok {
                effective_sv = m_sv;
                if verified {
                    effective_tag = format!("v{effective_sv}");
                }
            }
        } else if release_pubkey.is_some() {
            return Err(AppError::BadRequest(
                "release-manifest.json latest_version is not valid semver".to_string(),
            ));
        }
        if let Some(ref min_raw) = manifest.security_min_version
            && !min_raw.trim().is_empty()
        {
            let min_sv = parse_semver(min_raw).ok_or_else(|| {
                AppError::BadRequest(
                    "release-manifest.json security_min_version is not valid semver".to_string(),
                )
            })?;
            security_min_version = Some(min_sv.to_string());
            if min_sv > current_sv {
                security_advisory_required = true;
            }
        }
        cve_ids = sanitize_cve_ids(manifest.cve_ids);
        advisory_url = sanitize_advisory_url(manifest.advisory_url);
        notes_summary = sanitize_notes_summary(manifest.notes_summary);
    }

    let update_available = effective_sv > current_sv;
    Ok(ResolvedReleaseInfo {
        latest_tag: effective_tag,
        latest_version: effective_sv.to_string(),
        update_available,
        security_advisory_required,
        security_min_version,
        cve_ids,
        advisory_url,
        notes_summary,
        manifest_verified,
    })
}

/// Offline self-test (<2s, zero network/port/disk side effects) invoked by `pve-panel --self-test`.
pub fn run_self_test(
    cli: &CliArgs,
    env_map: &HashMap<String, String>,
    cwd: &Path,
) -> Result<(), AppError> {
    // 1. Verify ring crypto provider (SHA-256 + HMAC-SHA256 + OS CSPRNG)
    install_ring_crypto_provider();
    let d = digest(&SHA256, b"pve-panel-self-test");
    if d.as_ref().len() != 32 {
        return Err(AppError::Internal(
            "ring SHA-256 self-test produced invalid digest length".to_string(),
        ));
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, d.as_ref());
    let tag = hmac::sign(&key, b"self-test-hmac");
    hmac::verify(&key, b"self-test-hmac", tag.as_ref())
        .map_err(|_| AppError::Internal("ring HMAC-SHA256 self-test failed".to_string()))?;
    let mut rnd = [0u8; 16];
    SystemRandom::new()
        .fill(&mut rnd)
        .map_err(|_| AppError::Internal("ring SystemRandom self-test failed".to_string()))?;

    // 2. Validate config in memory ONLY (zero disk side effects!) when --config / PVE_PANEL_CONFIG is set
    let has_explicit_config = cli.config.is_some()
        || env_map
            .get("PVE_PANEL_CONFIG")
            .is_some_and(|v| !v.trim().is_empty());
    if has_explicit_config {
        let _cfg = AppConfig::load_from_sources_with_options(cli, env_map, cwd, false)?;
    }

    // 3. Verify embedded rust-embed frontend assets
    for required in ["index.html", "js/main.js"] {
        let file = EmbeddedWebAssets::get(required).ok_or_else(|| {
            AppError::Internal(format!("missing embedded web asset '{required}'"))
        })?;
        if file.data.is_empty() || std::str::from_utf8(file.data.as_ref()).is_err() {
            return Err(AppError::Internal(format!(
                "corrupt embedded web asset '{required}'"
            )));
        }
    }

    Ok(())
}

/// Parses `SHA256SUMS` and returns the exact 32-byte digest for `asset_name`,
/// rejecting missing, duplicate, malformed, or path-traversal filenames.
pub fn parse_sha256sums_for_asset(content: &str, asset_name: &str) -> Result<[u8; 32], AppError> {
    let target = validate_release_asset_name(asset_name)?;
    let mut matched: Option<[u8; 32]> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hex_digest) = parts.next() else {
            continue;
        };
        let Some(raw_fname) = parts.next() else {
            return Err(AppError::BadRequest(
                "malformed SHA256SUMS line: missing filename".to_string(),
            ));
        };
        if parts.next().is_some() {
            return Err(AppError::BadRequest(
                "malformed SHA256SUMS line: unexpected extra columns".to_string(),
            ));
        }
        let fname = raw_fname.strip_prefix('*').unwrap_or(raw_fname);
        // Validate every filename and digest in SHA256SUMS against path traversal or tampering
        validate_release_asset_name(fname)?;
        if hex_digest.len() != 64 || !hex_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::BadRequest(format!(
                "malformed SHA-256 hex digest in SHA256SUMS for '{fname}'"
            )));
        }
        if fname != target {
            continue;
        }
        let bytes = hex::decode(hex_digest)
            .map_err(|_| AppError::BadRequest("invalid hex digest in SHA256SUMS".to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AppError::BadRequest("SHA-256 digest must be 32 bytes".to_string()))?;
        if matched.is_some() {
            return Err(AppError::BadRequest(format!(
                "duplicate SHA256SUMS entries found for '{target}'"
            )));
        }
        matched = Some(arr);
    }
    matched.ok_or_else(|| {
        AppError::BadRequest(format!(
            "SHA256SUMS does not contain an entry for '{target}'"
        ))
    })
}

fn run_binary_self_test_process(binary: &Path) -> Result<(), AppError> {
    let mut child = Command::new(binary)
        .arg("--self-test")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            AppError::Internal(format!(
                "failed to execute '{}' --self-test: {e}",
                binary.display()
            ))
        })?;

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child.wait_with_output().map_err(|e| {
                    AppError::Internal(format!("failed collecting --self-test output: {e}"))
                })?;
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                if output.status.success() && stdout.contains(SELF_TEST_MARKER) {
                    return Ok(());
                }
                return Err(AppError::Internal(format!(
                    "binary '{}' failed --self-test (status={:?}): {}",
                    binary.display(),
                    output.status.code(),
                    sanitize_secrets(stderr.trim())
                )));
            }
            Ok(None) => {
                if start.elapsed() >= SELF_TEST_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AppError::Internal(format!(
                        "binary '{}' --self-test timed out after {}s",
                        binary.display(),
                        SELF_TEST_TIMEOUT.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(AppError::Internal(format!(
                    "error waiting for --self-test: {e}"
                )));
            }
        }
    }
}

/// Computes the `<live_bin>.prev` rollback path next to `live_bin`.
pub fn prev_backup_path(live_bin: &Path) -> PathBuf {
    let mut os_str = live_bin.as_os_str().to_os_string();
    os_str.push(".prev");
    PathBuf::from(os_str)
}

/// Atomically swaps `staged_path` into `live_bin` keeping `<live_bin>.prev`, running
/// `--self-test` before and after swap and automatically rolling back `.prev` on post-swap failure.
pub fn swap_staged_binary_with_rollback<F>(
    live_bin: &Path,
    staged_path: &Path,
    mut self_test_fn: F,
) -> Result<PathBuf, AppError>
where
    F: FnMut(&Path) -> Result<(), AppError>,
{
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged_path, std::fs::Permissions::from_mode(0o755)).map_err(
            |e| {
                let _ = std::fs::remove_file(staged_path);
                AppError::Internal(format!("failed to chmod 0755 staged binary: {e}"))
            },
        )?;
    }

    // Pre-swap self-test: never touch live_bin if staged binary fails self-test
    if let Err(err) = self_test_fn(staged_path) {
        let _ = std::fs::remove_file(staged_path);
        return Err(AppError::Internal(format!(
            "pre-swap self-test failed; live binary untouched: {err}"
        )));
    }

    let prev_path = prev_backup_path(live_bin);
    if prev_path.exists()
        && let Err(rm_err) = std::fs::remove_file(&prev_path)
    {
        // Best-effort move aside if an older .prev is still locked on Windows
        let stale_old = PathBuf::from(format!(
            "{}.old.{}",
            prev_path.display(),
            std::process::id()
        ));
        if std::fs::rename(&prev_path, &stale_old).is_err() {
            let _ = std::fs::remove_file(staged_path);
            return Err(AppError::Internal(format!(
                "unable to rotate existing rollback binary '{}': {rm_err}",
                prev_path.display()
            )));
        }
        let _ = std::fs::remove_file(&stale_old);
    }

    // Save current live binary -> <live_bin>.prev
    if let Err(err) = std::fs::rename(live_bin, &prev_path) {
        let _ = std::fs::remove_file(staged_path);
        return Err(AppError::Internal(format!(
            "failed to move current binary '{}' to '{}' (check directory write permissions or stop running service): {err}",
            live_bin.display(),
            prev_path.display()
        )));
    }

    // Promote staged -> live
    if let Err(err) = std::fs::rename(staged_path, live_bin) {
        let _ = std::fs::rename(&prev_path, live_bin);
        let _ = std::fs::remove_file(staged_path);
        return Err(AppError::Internal(format!(
            "failed to move staged binary into '{}'; restored previous binary: {err}",
            live_bin.display()
        )));
    }

    // Post-swap self-test on live binary; roll back automatically on failure
    if let Err(err) = self_test_fn(live_bin) {
        let failed_tmp = PathBuf::from(format!(
            "{}.failed.{}",
            live_bin.display(),
            std::process::id()
        ));
        let _ = std::fs::rename(live_bin, &failed_tmp);
        let restore_res = std::fs::rename(&prev_path, live_bin);
        let _ = std::fs::remove_file(&failed_tmp);
        return match restore_res {
            Ok(()) => Err(AppError::Internal(format!(
                "post-swap self-test failed; automatically rolled back previous binary: {err}"
            ))),
            Err(rb_err) => Err(AppError::Internal(format!(
                "post-swap self-test failed ({err}) AND rollback from '{}' failed: {rb_err}",
                prev_path.display()
            ))),
        };
    }

    Ok(prev_path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfUpdateOutcome {
    pub current_version: String,
    pub target_version: String,
    pub target_tag: String,
    pub asset_name: String,
    pub update_available: bool,
    pub applied: bool,
    pub prev_binary_path: Option<PathBuf>,
}

/// Executes `pve-panel self-update` against the current executable path.
pub async fn run_cli_self_update(
    config: &AppConfig,
    args: &SelfUpdateArgs,
) -> Result<(), AppError> {
    let live_bin = std::env::current_exe()
        .map_err(|e| AppError::Internal(format!("failed to determine current executable: {e}")))?;
    let asset_name = platform_release_asset_name(std::env::consts::OS, std::env::consts::ARCH)?;
    let outcome = execute_self_update_against_binary(
        config,
        args,
        &live_bin,
        asset_name,
        detect_in_container(),
        env!("CARGO_PKG_VERSION"),
        run_binary_self_test_process,
    )
    .await?;

    if args.check {
        println!(
            "Current: v{}\nTarget ({}): v{} ({})\nAsset: {}\nUpdate available: {}",
            outcome.current_version,
            args.channel.unwrap_or(config.update_channel),
            outcome.target_version,
            outcome.target_tag,
            outcome.asset_name,
            outcome.update_available
        );
    } else if outcome.applied {
        println!(
            "Updated pve-panel from v{} to v{} ({}). Previous binary preserved at '{}'. Config and data_dir were not modified.",
            outcome.current_version,
            outcome.target_version,
            outcome.target_tag,
            outcome
                .prev_binary_path
                .as_deref()
                .map(crate::format_safe_data_dir)
                .unwrap_or_else(|| ".prev".to_string())
        );
    } else {
        println!(
            "pve-panel v{} is already up to date (target: v{}).",
            outcome.current_version, outcome.target_version
        );
    }
    Ok(())
}

/// Schedules a clean re-exec of the updated binary after the HTTP response can flush.
pub fn schedule_process_restart() {
    let Ok(live_bin) = std::env::current_exe() else {
        tracing::error!("unable to determine current executable for update restart");
        return;
    };
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let err = Command::new(&live_bin)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .exec();
            tracing::error!(error = %err, path = %live_bin.display(), "failed to re-exec updated binary");
        }
        #[cfg(not(unix))]
        {
            match Command::new(&live_bin)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
            {
                Ok(_) => std::process::exit(0),
                Err(err) => {
                    tracing::error!(error = %err, path = %live_bin.display(), "failed to spawn restarted binary");
                }
            }
        }
    });
}

/// Testable core for verified atomic `self-update` against a specific `live_bin` and `asset_name`.
pub async fn execute_self_update_against_binary<F>(
    config: &AppConfig,
    args: &SelfUpdateArgs,
    live_bin: &Path,
    asset_name: &str,
    in_container: bool,
    current_version_str: &str,
    self_test_fn: F,
) -> Result<SelfUpdateOutcome, AppError>
where
    F: FnMut(&Path) -> Result<(), AppError>,
{
    let valid_asset = validate_release_asset_name(asset_name)?;
    let channel = args.channel.unwrap_or(config.update_channel);
    let repo = match &args.repo {
        Some(r) => validate_update_repo(r)?,
        None => config.update_repo.clone(),
    };
    let release_base = match &args.release_base_url {
        Some(u) => Some(parse_release_base_url(u)?),
        None => config.release_base_url.clone(),
    };
    let release_pubkey = match &args.release_pubkey {
        Some(pk) => Some(parse_ed25519_pubkey_bytes(pk)?),
        None => config.release_pubkey,
    };

    let info = fetch_latest_release_info(
        &repo,
        channel,
        release_base.as_ref(),
        release_pubkey.as_ref(),
        config.use_system_proxy,
        current_version_str,
    )
    .await?;

    if args.check {
        return Ok(SelfUpdateOutcome {
            current_version: current_version_str.to_string(),
            target_version: info.latest_version,
            target_tag: info.latest_tag,
            asset_name: valid_asset.to_string(),
            update_available: info.update_available,
            applied: false,
            prev_binary_path: None,
        });
    }

    if !config.self_update_enabled {
        return Err(AppError::Forbidden(
            "in-place self-update is disabled (self_update_enabled = false / --no-self-update)"
                .to_string(),
        ));
    }
    if in_container {
        return Err(AppError::Forbidden(
            "in-place self-update is disabled inside container environments; pull the new container image instead"
                .to_string(),
        ));
    }
    if !info.update_available {
        return Ok(SelfUpdateOutcome {
            current_version: current_version_str.to_string(),
            target_version: info.latest_version,
            target_tag: info.latest_tag,
            asset_name: valid_asset.to_string(),
            update_available: false,
            applied: false,
            prev_binary_path: None,
        });
    }
    if !args.yes {
        return Err(AppError::BadRequest(format!(
            "update available (v{current_version_str} -> v{}); re-run with --yes to download, verify SHA256SUMS, and atomically update",
            info.latest_version
        )));
    }

    let releases_root = resolve_releases_root(&repo, release_base.as_ref())?;
    let (_, asset_http) = build_update_clients(config.use_system_proxy, &releases_root)?;
    let valid_tag = validate_release_tag(&info.latest_tag)?;

    // 1. Download and parse SHA256SUMS
    let sums_url = format!("{releases_root}/download/{valid_tag}/SHA256SUMS");
    let sums_resp = asset_http.get(&sums_url).send().await.map_err(|e| {
        AppError::UpstreamUnreachable(format!("failed to download SHA256SUMS: {e}"))
    })?;
    if !sums_resp.status().is_success() {
        return Err(AppError::UpstreamUnreachable(format!(
            "SHA256SUMS download returned HTTP {}",
            sums_resp.status().as_u16()
        )));
    }
    let sums_bytes = read_bounded_bytes(sums_resp, MAX_SHA256SUMS_BYTES, "SHA256SUMS").await?;
    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| AppError::BadRequest("SHA256SUMS is not valid UTF-8".to_string()))?;
    let expected_sha256 = parse_sha256sums_for_asset(&sums_text, valid_asset)?;

    // 2. Stream target binary directly to same-filesystem staging path (bounded <= 128 MiB)
    let bin_dir = live_bin
        .parent()
        .ok_or_else(|| AppError::Internal("cannot determine binary directory".to_string()))?;
    let mut stage_nonce = [0u8; 6];
    let _ = SystemRandom::new().fill(&mut stage_nonce);
    let staging_path = bin_dir.join(format!(
        ".pve-panel.update.{}.{}.tmp",
        std::process::id(),
        hex::encode(stage_nonce)
    ));
    let _ = std::fs::remove_file(&staging_path);

    let asset_url = format!("{releases_root}/download/{valid_tag}/{valid_asset}");
    let asset_resp = asset_http.get(&asset_url).send().await.map_err(|e| {
        AppError::UpstreamUnreachable(format!("failed to download release binary: {e}"))
    })?;
    if !asset_resp.status().is_success() {
        return Err(AppError::UpstreamUnreachable(format!(
            "release binary download returned HTTP {}",
            asset_resp.status().as_u16()
        )));
    }
    if let Some(len) = asset_resp.content_length()
        && len > MAX_UPDATE_BINARY_BYTES
    {
        return Err(AppError::BadRequest(format!(
            "release binary size ({len} bytes) exceeds 128 MiB safety limit"
        )));
    }

    let download_res: Result<[u8; 32], AppError> = async {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        let mut file = opts.open(&staging_path).map_err(|e| {
            AppError::Internal(format!(
                "failed to create staging file '{}': {e}",
                staging_path.display()
            ))
        })?;
        let mut hasher = DigestContext::new(&SHA256);
        let mut total_bytes: u64 = 0;
        let mut stream = asset_resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| {
                AppError::UpstreamUnreachable(format!("error streaming release binary: {e}"))
            })?;
            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            if total_bytes > MAX_UPDATE_BINARY_BYTES {
                return Err(AppError::BadRequest(
                    "release binary exceeded 128 MiB streaming safety limit".to_string(),
                ));
            }
            hasher.update(&chunk);
            file.write_all(&chunk).map_err(|e| {
                AppError::Internal(format!("failed writing staged release binary: {e}"))
            })?;
        }
        if total_bytes == 0 {
            return Err(AppError::BadRequest(
                "downloaded release binary is empty".to_string(),
            ));
        }
        file.sync_all().map_err(|e| {
            AppError::Internal(format!("failed syncing staged release binary: {e}"))
        })?;
        let actual = hasher.finish();
        let arr: [u8; 32] = actual
            .as_ref()
            .try_into()
            .map_err(|_| AppError::Internal("invalid SHA-256 digest length".to_string()))?;
        Ok(arr)
    }
    .await;

    let actual_sha256 = match download_res {
        Ok(d) => d,
        Err(err) => {
            let _ = std::fs::remove_file(&staging_path);
            return Err(err);
        }
    };

    // 3. Constant-time SHA-256 verification
    if !constant_time_eq(&expected_sha256, &actual_sha256) {
        let _ = std::fs::remove_file(&staging_path);
        return Err(AppError::BadRequest(format!(
            "SHA-256 checksum mismatch for '{valid_asset}'; deleted staged file and aborted update"
        )));
    }

    // 4. Pre-swap self-test -> atomic swap keeping .prev -> post-swap self-test (rollback on failure)
    let prev_path = swap_staged_binary_with_rollback(live_bin, &staging_path, self_test_fn)?;

    Ok(SelfUpdateOutcome {
        current_version: current_version_str.to_string(),
        target_version: info.latest_version,
        target_tag: info.latest_tag,
        asset_name: valid_asset.to_string(),
        update_available: true,
        applied: true,
        prev_binary_path: Some(prev_path),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::routing::get;
    use clap::Parser;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::net::TcpListener;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "pve_panel_updater_{label}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn m3_semver_ordering_asset_validation_and_container_detection() {
        let v010 = parse_semver("v0.1.0").unwrap();
        let v020_b2 = parse_semver("0.2.0-beta.2").unwrap();
        let v020_b10 = parse_semver("v0.2.0-beta.10").unwrap();
        let v020_rc1 = parse_semver("v0.2.0-rc.1").unwrap();
        let v020 = parse_semver("v0.2.0").unwrap();
        assert!(v010 < v020_b2);
        assert!(v020_b2 < v020_b10);
        assert!(v020_b10 < v020_rc1);
        assert!(v020_rc1 < v020);
        assert!(!v020.is_prerelease());
        assert!(v020_b2.is_prerelease());
        assert!(parse_semver("not-a-ver").is_none());

        // Path traversal / Zip-Slip rejection
        for bad in [
            "",
            "../evil",
            "sub/pve-panel",
            "sub\\pve-panel",
            "pve-panel\0.exe",
            ".hidden",
            "C:evil.exe",
            "bad name",
        ] {
            assert!(
                validate_release_asset_name(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
        assert!(validate_release_asset_name("pve-panel-x86_64-unknown-linux-musl").is_ok());
        assert!(validate_release_asset_name("pve-panel-x86_64-pc-windows-gnu.exe").is_ok());

        // Container detection via marker paths
        let dir = unique_temp_dir("container_detect");
        let dockerenv = dir.join(".dockerenv");
        let containerenv = dir.join(".containerenv");
        assert!(!detect_in_container_with_paths(&dockerenv, &containerenv));
        std::fs::write(&dockerenv, "").unwrap();
        assert!(detect_in_container_with_paths(&dockerenv, &containerenv));
        let _ = std::fs::remove_file(&dockerenv);
        std::fs::write(&containerenv, "").unwrap();
        assert!(detect_in_container_with_paths(&dockerenv, &containerenv));
        let _ = std::fs::remove_dir_all(&dir);

        // api.github.com forbidden
        let api_url = Url::parse("https://api.github.com/repos/darkness184/pve-panel").unwrap();
        assert!(resolve_releases_root("darkness184/pve-panel", Some(&api_url)).is_err());
    }

    #[test]
    fn m3_self_test_runs_offline_with_zero_disk_side_effects() {
        let dir = unique_temp_dir("self_test");
        let v1_cfg = dir.join("config.toml");
        let v1_raw = "schema_version = 1\nport = 8449\npve_urls = [\"https://10.0.0.5:8006\"]\n";
        std::fs::write(&v1_cfg, v1_raw).unwrap();

        let cli = CliArgs::parse_from([
            "pve-panel",
            "--self-test",
            "--config",
            v1_cfg.to_str().unwrap(),
        ]);
        run_self_test(&cli, &HashMap::new(), &dir).unwrap();
        // Verify zero disk side effects (v1 config untouched, no .bak created)
        assert_eq!(std::fs::read_to_string(&v1_cfg).unwrap(), v1_raw);
        assert!(!dir.join("config.toml.v1.bak").exists());

        // Invalid future schema fails self-test cleanly
        let bad_cfg = dir.join("bad.toml");
        std::fs::write(&bad_cfg, "schema_version = 99\n").unwrap();
        let cli_bad = CliArgs::parse_from([
            "pve-panel",
            "--self-test",
            "--config",
            bad_cfg.to_str().unwrap(),
        ]);
        assert!(run_self_test(&cli_bad, &HashMap::new(), &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn m3_updater_stable_redirect_beta_atom_signed_manifest_and_6h_cache() {
        let dir = unique_temp_dir("checker_mock");
        let seed = [42u8; 32];
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pubkey_hex = hex::encode(kp.public_key().as_ref());

        let manifest_json = serde_json::json!({
            "latest_version": "9.9.5",
            "security_min_version": "9.9.0",
            "cve_ids": ["CVE-2026-12345"],
            "advisory_url": "https://github.com/darkness184/pve-panel/security/advisories/GHSA-xxxx",
            "notes_summary": "Fixes critical auth bypass."
        });
        let manifest_bytes = serde_json::to_vec(&manifest_json).unwrap();
        let manifest_sig_hex = hex::encode(kp.sign(&manifest_bytes).as_ref());

        let latest_hits = Arc::new(AtomicUsize::new(0));
        let tag_page_hits = Arc::new(AtomicUsize::new(0));
        let lh = Arc::clone(&latest_hits);
        let th = Arc::clone(&tag_page_hits);
        let mb = manifest_bytes.clone();
        let ms = manifest_sig_hex.clone();

        let atom_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>v0.2.0</title>
    <link rel="alternate" type="text/html" href="https://github.com/darkness184/pve-panel/releases/tag/v0.2.0"/>
  </entry>
  <entry>
    <title>v0.3.0-beta.2</title>
    <link rel="alternate" type="text/html" href="https://github.com/darkness184/pve-panel/releases/tag/v0.3.0-beta.2"/>
  </entry>
</feed>"#;

        let router = Router::new()
            .route(
                "/releases/latest",
                get({
                    let lh = Arc::clone(&lh);
                    move || {
                        let lh = Arc::clone(&lh);
                        async move {
                            lh.fetch_add(1, AtomicOrdering::SeqCst);
                            (
                                StatusCode::FOUND,
                                [(
                                    header::LOCATION,
                                    HeaderValue::from_static("/releases/tag/v9.9.5"),
                                )],
                            )
                        }
                    }
                })
                .head({
                    let lh = Arc::clone(&lh);
                    move || {
                        let lh = Arc::clone(&lh);
                        async move {
                            lh.fetch_add(1, AtomicOrdering::SeqCst);
                            (
                                StatusCode::FOUND,
                                [(
                                    header::LOCATION,
                                    HeaderValue::from_static("/releases/tag/v9.9.5"),
                                )],
                            )
                        }
                    }
                }),
            )
            .route(
                "/releases/tag/v9.9.5",
                get(move || {
                    let th = Arc::clone(&th);
                    async move {
                        th.fetch_add(1, AtomicOrdering::SeqCst);
                        (StatusCode::OK, "should not be fetched")
                    }
                }),
            )
            .route(
                "/releases.atom",
                get(move || async move { (StatusCode::OK, atom_xml) }),
            )
            .route(
                "/releases/download/v9.9.5/release-manifest.json",
                get(move || {
                    let mb = mb.clone();
                    async move { (StatusCode::OK, mb) }
                }),
            )
            .route(
                "/releases/download/v9.9.5/release-manifest.json.sig",
                get(move || {
                    let ms = ms.clone();
                    async move { (StatusCode::OK, ms) }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base_url = format!("http://{addr}/releases");
        let now_clock = Arc::new(std::sync::atomic::AtomicU64::new(1_700_000_000));
        let clk_ref = Arc::clone(&now_clock);

        // 1. Stable check with Ed25519 pubkey -> verifies signature, does NOT follow 302 redirect, flags CVE banner
        let cli = CliArgs::parse_from([
            "pve-panel",
            "--mock-pve",
            "--data-dir",
            dir.to_str().unwrap(),
            "--release-base-url",
            &base_url,
            "--release-pubkey",
            &pubkey_hex,
        ]);
        let cfg = Arc::new(AppConfig::load_from_sources(&cli, &HashMap::new(), &dir).unwrap());
        let mgr = UpdateManager::with_options(
            Arc::clone(&cfg),
            false,
            Arc::new(move || clk_ref.load(AtomicOrdering::SeqCst)),
        );
        assert!(mgr.is_auto_check_enabled());
        let rep1 = mgr.check_now(false).await;
        assert_eq!(rep1.latest_version.as_deref(), Some("9.9.5"));
        assert!(rep1.update_available);
        assert!(rep1.security_advisory_required);
        assert_eq!(rep1.security_min_version.as_deref(), Some("9.9.0"));
        assert_eq!(rep1.cve_ids, vec!["CVE-2026-12345"]);
        assert!(rep1.manifest_verified);
        assert_eq!(
            tag_page_hits.load(AtomicOrdering::SeqCst),
            0,
            "stable redirect probe MUST NOT follow Location"
        );
        assert_eq!(latest_hits.load(AtomicOrdering::SeqCst), 1);
        assert!(dir.join(UPDATE_CACHE_FILENAME).is_file());

        // 2. Within 6h window, check_now(false) uses cache without extra HTTP hit
        let rep_cached = mgr.check_now(false).await;
        assert_eq!(rep_cached.latest_version.as_deref(), Some("9.9.5"));
        assert_eq!(latest_hits.load(AtomicOrdering::SeqCst), 1);

        // 3. Advance clock past 6h (21,601s) -> refreshes from upstream
        now_clock.fetch_add(UPDATE_CACHE_TTL_SECS + 1, AtomicOrdering::SeqCst);
        let _rep_fresh = mgr.check_now(false).await;
        assert_eq!(latest_hits.load(AtomicOrdering::SeqCst), 2);

        // 4. Corrupt cache file is ignored gracefully on boot
        std::fs::write(dir.join(UPDATE_CACHE_FILENAME), "{corrupt json").unwrap();
        let mgr_corrupt = UpdateManager::from_config(Arc::clone(&cfg));
        assert!(mgr_corrupt.status_snapshot().latest_version.is_none());

        // 5. Wrong Ed25519 pubkey rejects manifest
        let wrong_seed = [99u8; 32];
        let wrong_kp = Ed25519KeyPair::from_seed_unchecked(&wrong_seed).unwrap();
        let wrong_pk: [u8; 32] = wrong_kp.public_key().as_ref().try_into().unwrap();
        let base_parsed = Url::parse(&base_url).unwrap();
        assert!(
            fetch_latest_release_info(
                "darkness184/pve-panel",
                UpdateChannel::Stable,
                Some(&base_parsed),
                Some(&wrong_pk),
                false,
                "0.1.0",
            )
            .await
            .is_err()
        );

        // 6. Beta channel parses releases.atom without touching api.github.com
        let beta_info = fetch_latest_release_info(
            "darkness184/pve-panel",
            UpdateChannel::Beta,
            Some(&base_parsed),
            None,
            false,
            "0.1.0",
        )
        .await
        .unwrap();
        assert_eq!(beta_info.latest_version, "0.3.0-beta.2");
        assert!(beta_info.update_available);

        // 7. --mock-pve without --release-base-url disables auto-check by default
        let cli_mock_off = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
        let cfg_mock_off =
            Arc::new(AppConfig::load_from_sources(&cli_mock_off, &HashMap::new(), &dir).unwrap());
        let mgr_mock_off = UpdateManager::from_config(cfg_mock_off);
        assert!(!mgr_mock_off.is_auto_check_enabled());
        assert_eq!(
            mgr_mock_off.status_snapshot().disabled_reason.as_deref(),
            Some("mock_pve")
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn m3_self_update_checksum_tamper_traversal_swap_and_rollback() {
        let dir = unique_temp_dir("self_update_flow");
        let live_bin = dir.join("pve-panel-test.bin");
        let config_file = dir.join("config.toml");
        let token_file = dir.join("api.token");
        let original_bin_bytes = b"OLD_BINARY_V010".to_vec();
        let new_bin_bytes = b"NEW_BINARY_V020_PAYLOAD".to_vec();
        let good_sha = hex::encode(digest(&SHA256, &new_bin_bytes).as_ref());
        let tampered_sha = "0".repeat(64);
        let asset_name = "pve-panel-x86_64-unknown-linux-musl";

        std::fs::write(&live_bin, &original_bin_bytes).unwrap();
        std::fs::write(&config_file, "schema_version = 2\nport = 9999\n").unwrap();
        std::fs::write(&token_file, "root@pam!t=secret-token-value\n").unwrap();

        let sums_good = format!("{good_sha}  {asset_name}\n");
        let sums_tampered = format!("{tampered_sha}  {asset_name}\n");
        let use_tampered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ut = Arc::clone(&use_tampered);
        let nb = new_bin_bytes.clone();

        let router = Router::new()
            .route(
                "/releases/latest",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            HeaderValue::from_static("/releases/tag/v0.2.0"),
                        )],
                    )
                })
                .head(|| async {
                    (
                        StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            HeaderValue::from_static("/releases/tag/v0.2.0"),
                        )],
                    )
                }),
            )
            .route(
                "/releases/download/v0.2.0/SHA256SUMS",
                get(move || {
                    let ut = Arc::clone(&ut);
                    let sg = sums_good.clone();
                    let st = sums_tampered.clone();
                    async move {
                        if ut.load(AtomicOrdering::SeqCst) {
                            (StatusCode::OK, st)
                        } else {
                            (StatusCode::OK, sg)
                        }
                    }
                }),
            )
            .route(
                "/releases/download/v0.2.0/pve-panel-x86_64-unknown-linux-musl",
                get(move || {
                    let nb = nb.clone();
                    async move { (StatusCode::OK, nb) }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base_url = format!("http://{addr}/releases");
        let cli = CliArgs::parse_from(["pve-panel", "--release-base-url", &base_url]);
        let cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), &dir).unwrap();

        // 1. --check exits cleanly with zero writes
        let check_out = execute_self_update_against_binary(
            &cfg,
            &SelfUpdateArgs {
                check: true,
                ..Default::default()
            },
            &live_bin,
            asset_name,
            false,
            "0.1.0",
            |_| Ok(()),
        )
        .await
        .unwrap();
        assert!(check_out.update_available);
        assert!(!check_out.applied);
        assert_eq!(std::fs::read(&live_bin).unwrap(), original_bin_bytes);

        // 2. Without --yes, refuses to overwrite
        assert!(
            execute_self_update_against_binary(
                &cfg,
                &SelfUpdateArgs::default(),
                &live_bin,
                asset_name,
                false,
                "0.1.0",
                |_| Ok(()),
            )
            .await
            .is_err()
        );

        // 3. Path traversal asset name rejected immediately
        assert!(
            execute_self_update_against_binary(
                &cfg,
                &SelfUpdateArgs {
                    yes: true,
                    ..Default::default()
                },
                &live_bin,
                "../evil",
                false,
                "0.1.0",
                |_| Ok(()),
            )
            .await
            .is_err()
        );

        // 4. Container environment blocks in-place self-update
        assert!(
            execute_self_update_against_binary(
                &cfg,
                &SelfUpdateArgs {
                    yes: true,
                    ..Default::default()
                },
                &live_bin,
                asset_name,
                true,
                "0.1.0",
                |_| Ok(()),
            )
            .await
            .is_err()
        );

        // 5. Tampered SHA256SUMS rejected & staging file removed, live binary untouched
        use_tampered.store(true, AtomicOrdering::SeqCst);
        let tamper_err = execute_self_update_against_binary(
            &cfg,
            &SelfUpdateArgs {
                yes: true,
                ..Default::default()
            },
            &live_bin,
            asset_name,
            false,
            "0.1.0",
            |_| Ok(()),
        )
        .await
        .unwrap_err();
        assert!(tamper_err.to_string().contains("checksum mismatch"));
        assert_eq!(std::fs::read(&live_bin).unwrap(), original_bin_bytes);
        assert!(
            !dir.join(format!(".pve-panel.update.{}.tmp", std::process::id()))
                .exists()
        );

        // 6. Post-swap --self-test failure automatically rolls back from .prev
        use_tampered.store(false, AtomicOrdering::SeqCst);
        let mut call_num = 0usize;
        let rb_err = execute_self_update_against_binary(
            &cfg,
            &SelfUpdateArgs {
                yes: true,
                ..Default::default()
            },
            &live_bin,
            asset_name,
            false,
            "0.1.0",
            |_| {
                call_num += 1;
                if call_num == 1 {
                    Ok(()) // pre-swap passes
                } else {
                    Err(AppError::Internal("simulated post-swap failure".into()))
                }
            },
        )
        .await
        .unwrap_err();
        assert!(rb_err.to_string().contains("rolled back"));
        assert_eq!(
            std::fs::read(&live_bin).unwrap(),
            original_bin_bytes,
            "live binary must be restored to original bytes after post-swap failure"
        );

        // 7. Full verified update succeeds, preserves .prev and leaves config.toml & token_file untouched
        let ok_out = execute_self_update_against_binary(
            &cfg,
            &SelfUpdateArgs {
                yes: true,
                ..Default::default()
            },
            &live_bin,
            asset_name,
            false,
            "0.1.0",
            |_| Ok(()),
        )
        .await
        .unwrap();
        assert!(ok_out.applied);
        assert_eq!(std::fs::read(&live_bin).unwrap(), new_bin_bytes);
        let prev = ok_out.prev_binary_path.unwrap();
        assert_eq!(std::fs::read(&prev).unwrap(), original_bin_bytes);
        assert_eq!(
            std::fs::read_to_string(&config_file).unwrap(),
            "schema_version = 2\nport = 9999\n"
        );
        assert_eq!(
            std::fs::read_to_string(&token_file).unwrap(),
            "root@pam!t=secret-token-value\n"
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r2_updater_connect_timeout_is_5s_and_aborts_stalled_tls_peer() {
        assert_eq!(UPDATER_CONNECT_TIMEOUT, Duration::from_secs(5));

        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled.local_addr().unwrap();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stalled.accept().await {
                held.push(stream);
            }
        });

        let root = format!("https://{stalled_addr}/releases");
        let (probe_client, asset_client) = build_update_clients(false, &root).unwrap();
        let started = std::time::Instant::now();
        let (r1, r2) = tokio::join!(
            probe_client.get(format!("{root}/latest")).send(),
            asset_client.get(format!("{root}/asset.bin")).send(),
        );
        let elapsed = started.elapsed();

        assert!(r1.is_err(), "stalled update probe must fail");
        assert!(r2.is_err(), "stalled asset download must fail");
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed < Duration::from_secs(8),
            "expected ~5s updater TLS handshake timeout, observed {elapsed:?}"
        );

        holder.abort();
    }
}
