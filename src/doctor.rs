//! Stage M3: 100%-Redacted System Diagnostics (`pve-panel doctor [--json]` and `GET /api/system/diagnostics`).
//!
//! Aggressively scrubs ALL IPv4 (`<IPV4_REDACTED>`), IPv6 (`<IPV6_REDACTED>`),
//! URL hostnames/FQDNs (`<scheme>://<HOST_REDACTED>:<port>`), OS usernames in paths
//! (`~` / `<USER_REDACTED>`), and all credentials/tokens/cookies/PEM keys/Authorization
//! headers across both JSON and human-readable outputs.

use crate::config::{AppConfig, DoctorArgs, check_owner_only_mode};
use crate::error::{AppError, sanitize_json_value, sanitize_secrets};
use crate::mcp::tokens::{McpTokenStore, McpTokensSummary};
use crate::pve::client::{PveClient, PveClientOptions, UpstreamAuth};
use crate::pve::compat::{PveCapabilities, detect_capabilities};
use crate::pve::fleet::{ClusterSource, FleetRegistry};
use crate::pve::mock::DEFAULT_MOCK_TOKEN;
use crate::telemetry::{SelfTelemetry, collect_self_telemetry};
use crate::tls::{DEFAULT_PVE_CERT_CANDIDATES, TlsMode, auto_tls_paths};
use crate::updater::{UpdateManager, UpdateStatusReport, detect_in_container};
use futures_util::future::join_all;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::io::BufReader;
use std::net::Ipv6Addr;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};
use time::OffsetDateTime;

const DOCTOR_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const DOCTOR_PROBE_REQUEST_TIMEOUT: Duration = Duration::from_millis(2500);

#[derive(Debug, Clone, Serialize)]
pub struct DoctorClusterCapabilities {
    pub sdn: bool,
    pub ceph: bool,
    pub ha: bool,
    pub notifications: bool,
    pub oci_pull: bool,
    pub ha_maintenance: bool,
}

impl From<&PveCapabilities> for DoctorClusterCapabilities {
    fn from(c: &PveCapabilities) -> Self {
        Self {
            sdn: c.has_sdn,
            ceph: c.has_ceph,
            ha: c.has_ha,
            notifications: c.supports_notifications_api,
            oci_pull: c.supports_oci_registry_pull,
            ha_maintenance: c.supports_ha_node_maintenance,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterDiagnosticsReport {
    pub id: String,
    pub source: ClusterSource,
    pub endpoints: Vec<String>,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub pve_version: Option<String>,
    pub capabilities: Option<DoctorClusterCapabilities>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsReport {
    pub panel_version: String,
    pub target_os: String,
    pub target_arch: String,
    pub in_container: bool,
    pub runtime_mode: String,
    pub pid: u32,
    pub rss_memory_bytes: Option<u64>,
    pub uptime_secs: u64,
    pub self_telemetry: SelfTelemetry,
    pub config_schema_version: u32,
    pub profile_label: String,
    pub public_mode: bool,
    pub tls_mode: String,
    pub tls_cert_days_remaining: Option<i64>,
    pub data_dir_writable: bool,
    pub token_file_mode_ok: bool,
    pub mcp_tokens_summary: McpTokensSummary,
    pub update_status: UpdateStatusReport,
    pub clusters: Vec<ClusterDiagnosticsReport>,
}

/// Checks if `data_dir` (or its nearest existing parent if not yet lazily created) is writable,
/// cleaning up any temporary probe file immediately without creating `data_dir`.
pub fn check_data_dir_writable(data_dir: &Path) -> bool {
    let probe_dir = if data_dir.is_dir() {
        data_dir.to_path_buf()
    } else if data_dir.exists() {
        return false;
    } else {
        let mut cur = data_dir.parent();
        loop {
            match cur {
                Some(p) if p.is_dir() => break p.to_path_buf(),
                Some(p) if !p.as_os_str().is_empty() => cur = p.parent(),
                _ => {
                    let Ok(cwd) = std::env::current_dir() else {
                        return false;
                    };
                    break cwd;
                }
            }
        }
    };

    let mut rnd = [0u8; 6];
    let _ = SystemRandom::new().fill(&mut rnd);
    let probe = probe_dir.join(format!(
        ".pve-panel-doctor-probe-{}-{}.tmp",
        std::process::id(),
        hex::encode(rnd)
    ));
    let created = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok();
    if created {
        let _ = std::fs::remove_file(&probe);
    }
    created
}

/// Checks whether `--token-file` (when configured) exists as a regular file with owner-only
/// permissions on Unix (`mode & 0o077 == 0`). Returns `true` when no `token_file` is configured.
pub fn check_token_file_mode_ok(token_file: Option<&Path>) -> bool {
    let Some(path) = token_file else {
        return true;
    };
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        check_owner_only_mode(meta.permissions().mode(), path, "token_file").is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = check_owner_only_mode;
        true
    }
}

/// Computes integer days remaining until the active TLS leaf certificate expires (`notAfter`).
pub fn inspect_tls_cert_days_remaining(config: &AppConfig, tls_mode: TlsMode) -> Option<i64> {
    if !tls_mode.is_enabled() {
        return None;
    }
    let cert_path = match tls_mode {
        TlsMode::Disabled => return None,
        TlsMode::Explicit => config.tls_cert.clone()?,
        TlsMode::PveReused => DEFAULT_PVE_CERT_CANDIDATES
            .iter()
            .map(Path::new)
            .find(|p| p.is_file())?
            .to_path_buf(),
        TlsMode::AutoGenerated => auto_tls_paths(&config.data_dir).0,
    };
    let pem_bytes = std::fs::read(&cert_path).ok()?;
    extract_pem_cert_days_remaining(&pem_bytes, OffsetDateTime::now_utc().unix_timestamp())
}

pub fn extract_pem_cert_days_remaining(pem_bytes: &[u8], now_unix_secs: i64) -> Option<i64> {
    let mut reader = BufReader::new(pem_bytes);
    let leaf = rustls_pemfile::certs(&mut reader).next()?.ok()?;
    let not_after = extract_x509_not_after_unix_secs(leaf.as_ref())?;
    Some((not_after - now_unix_secs) / 86_400)
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte & 0x80 == 0 {
        (len_byte as usize, rest)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..num_octets] {
            len = (len << 8) | (b as usize);
        }
        (len, &rest[num_octets..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 00-49 => 2000-2049, 50-99 => 1950-1999)
            let yy: i32 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..])
        }
        0x18 if s.len() == 14 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            let year: i32 = s[0..4].parse().ok()?;
            (year, &s[4..])
        }
        _ => return None,
    };
    let month_u8: u8 = rest[0..2].parse().ok()?;
    let day: u8 = rest[2..4].parse().ok()?;
    let hour: u8 = rest[4..6].parse().ok()?;
    let min: u8 = rest[6..8].parse().ok()?;
    let sec: u8 = rest[8..10].parse().ok()?;
    let month = time::Month::try_from(month_u8).ok()?;
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let dt = date.with_hms(hour, min, sec).ok()?.assume_utc();
    Some(dt.unix_timestamp())
}

/// Pure-Rust bounds-checked X.509 DER parser extracting `TBSCertificate.validity.notAfter`.
pub fn extract_x509_not_after_unix_secs(der: &[u8]) -> Option<i64> {
    let (cert_tag, cert_body, _) = read_der_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut cursor, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional explicit [0] version tag (0xA0)
    if cursor.first() == Some(&0xA0) {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }
    // serialNumber (INTEGER)
    let (_, _, next) = read_der_tlv(cursor)?;
    cursor = next;
    // signature (AlgorithmIdentifier SEQUENCE)
    let (_, _, next) = read_der_tlv(cursor)?;
    cursor = next;
    // issuer (Name SEQUENCE)
    let (_, _, next) = read_der_tlv(cursor)?;
    cursor = next;
    // validity (SEQUENCE { notBefore, notAfter })
    let (val_tag, val_body, _) = read_der_tlv(cursor)?;
    if val_tag != 0x30 {
        return None;
    }
    let (_, _, after_not_before) = read_der_tlv(val_body)?;
    let (na_tag, na_bytes, _) = read_der_tlv(after_not_before)?;
    parse_asn1_time_unix(na_tag, na_bytes)
}

/// Builds a redacted `DiagnosticsReport` from a running server (`AppState` / `McpServer`),
/// optionally filtering clusters via `cluster_filter` (used by MCP cluster allowlists).
pub async fn build_live_diagnostics(
    config: &AppConfig,
    fleet: &FleetRegistry,
    mcp_tokens: &McpTokenStore,
    updater: &UpdateManager,
    tls_mode: TlsMode,
    cluster_filter: Option<&(dyn Fn(&str) -> bool + Sync)>,
) -> DiagnosticsReport {
    let in_container = updater.in_container();
    let update_status = updater.status_snapshot();
    let mcp_tokens_summary = mcp_tokens.summary_counts();
    let data_dir_writable = check_data_dir_writable(&config.data_dir);
    let token_file_mode_ok = check_token_file_mode_ok(config.token_file.as_deref());
    let tls_cert_days_remaining = inspect_tls_cert_days_remaining(config, tls_mode);

    let runtimes: Vec<_> = fleet
        .all_clusters()
        .into_iter()
        .filter(|rt| cluster_filter.is_none_or(|f| f(&rt.id)))
        .collect();

    let probe_futs = runtimes.into_iter().map(|rt| {
        let mock_pve = config.mock_pve;
        async move {
            let endpoints: Vec<String> = rt
                .urls
                .iter()
                .map(|u| redact_url_string(u.as_str()))
                .collect();
            let cached_caps = rt.capabilities.read().await.clone();
            let snap = rt.collector.snapshot().await;

            if let Some(caps) = cached_caps {
                return ClusterDiagnosticsReport {
                    id: redact_diagnostics_text(&rt.id),
                    source: rt.source,
                    endpoints,
                    reachable: snap.connected || rt.source == ClusterSource::Mock,
                    latency_ms: None,
                    pve_version: Some(caps.version.raw_version.clone()),
                    capabilities: Some(DoctorClusterCapabilities::from(&caps)),
                    error: snap.last_error.as_deref().map(redact_diagnostics_text),
                };
            }

            let probe_auth = rt
                .token_ref()
                .map(|tok| UpstreamAuth::ApiToken {
                    header_value: tok.header_value(),
                })
                .or_else(|| {
                    (rt.source == ClusterSource::Mock && mock_pve).then(|| UpstreamAuth::ApiToken {
                        header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
                    })
                });

            let start = Instant::now();
            if let Some(auth) = probe_auth {
                match tokio::time::timeout(
                    DOCTOR_PROBE_REQUEST_TIMEOUT,
                    detect_capabilities(&rt.pve, &auth),
                )
                .await
                {
                    Ok(Ok(caps)) => {
                        let elapsed = start.elapsed().as_millis() as u64;
                        *rt.capabilities.write().await = Some(caps.clone());
                        return ClusterDiagnosticsReport {
                            id: redact_diagnostics_text(&rt.id),
                            source: rt.source,
                            endpoints,
                            reachable: true,
                            latency_ms: Some(elapsed),
                            pve_version: Some(caps.version.raw_version.clone()),
                            capabilities: Some(DoctorClusterCapabilities::from(&caps)),
                            error: None,
                        };
                    }
                    Ok(Err(err)) => {
                        return ClusterDiagnosticsReport {
                            id: redact_diagnostics_text(&rt.id),
                            source: rt.source,
                            endpoints,
                            reachable: false,
                            latency_ms: Some(start.elapsed().as_millis() as u64),
                            pve_version: None,
                            capabilities: None,
                            error: Some(redact_diagnostics_text(&err.to_string())),
                        };
                    }
                    Err(_) => {
                        return ClusterDiagnosticsReport {
                            id: redact_diagnostics_text(&rt.id),
                            source: rt.source,
                            endpoints,
                            reachable: false,
                            latency_ms: Some(start.elapsed().as_millis() as u64),
                            pve_version: None,
                            capabilities: None,
                            error: Some("probe timed out".to_string()),
                        };
                    }
                }
            }

            // Pass-Through Mode without active token: check unauthenticated /access/domains reachability
            let reach_res = tokio::time::timeout(
                DOCTOR_PROBE_REQUEST_TIMEOUT,
                rt.pve.get_json::<serde_json::Value>(
                    "/api2/json/access/domains",
                    &UpstreamAuth::None,
                ),
            )
            .await;
            let elapsed = start.elapsed().as_millis() as u64;
            match reach_res {
                Ok(Ok(_)) => ClusterDiagnosticsReport {
                    id: redact_diagnostics_text(&rt.id),
                    source: rt.source,
                    endpoints,
                    reachable: true,
                    latency_ms: Some(elapsed),
                    pve_version: None,
                    capabilities: None,
                    error: None,
                },
                Ok(Err(err)) => ClusterDiagnosticsReport {
                    id: redact_diagnostics_text(&rt.id),
                    source: rt.source,
                    endpoints,
                    reachable: false,
                    latency_ms: Some(elapsed),
                    pve_version: None,
                    capabilities: None,
                    error: Some(redact_diagnostics_text(&err.to_string())),
                },
                Err(_) => ClusterDiagnosticsReport {
                    id: redact_diagnostics_text(&rt.id),
                    source: rt.source,
                    endpoints,
                    reachable: false,
                    latency_ms: Some(elapsed),
                    pve_version: None,
                    capabilities: None,
                    error: Some("probe timed out".to_string()),
                },
            }
        }
    });

    let clusters = join_all(probe_futs).await;
    let self_telemetry = collect_self_telemetry();

    DiagnosticsReport {
        panel_version: env!("CARGO_PKG_VERSION").to_string(),
        target_os: std::env::consts::OS.to_string(),
        target_arch: std::env::consts::ARCH.to_string(),
        in_container,
        runtime_mode: self_telemetry.runtime_mode.clone(),
        pid: self_telemetry.pid,
        rss_memory_bytes: self_telemetry.rss_memory_bytes,
        uptime_secs: self_telemetry.uptime_secs,
        self_telemetry,
        config_schema_version: config.schema_version,
        profile_label: config.profile_label().to_string(),
        public_mode: config.public_mode,
        tls_mode: tls_mode.as_str().to_string(),
        tls_cert_days_remaining,
        data_dir_writable,
        token_file_mode_ok,
        mcp_tokens_summary,
        update_status,
        clusters,
    }
}

/// Builds a redacted `DiagnosticsReport` directly from `AppConfig` (used by `pve-panel doctor` CLI
/// with short bounded timeouts so offline clusters finish quickly).
pub async fn build_cli_diagnostics(config: &AppConfig, tls_mode: TlsMode) -> DiagnosticsReport {
    let in_container = detect_in_container();
    let mcp_tokens = McpTokenStore::new(config.data_dir.clone());
    let updater = UpdateManager::from_config(std::sync::Arc::new(config.clone()));
    let update_status = updater.status_snapshot();
    let mcp_tokens_summary = mcp_tokens.summary_counts();
    let data_dir_writable = check_data_dir_writable(&config.data_dir);
    let token_file_mode_ok = check_token_file_mode_ok(config.token_file.as_deref());
    let tls_cert_days_remaining = inspect_tls_cert_days_remaining(config, tls_mode);

    let probe_futs = config.clusters.iter().cloned().map(|prof| {
        let ca_cert = config.ca_cert.clone();
        let use_system_proxy = config.use_system_proxy;
        let is_mock = config.mock_pve;
        async move {
            let source = if is_mock {
                ClusterSource::Mock
            } else {
                ClusterSource::Config
            };
            let endpoints: Vec<String> = prof
                .pve_urls
                .iter()
                .map(|u| redact_url_string(u.as_str()))
                .collect();
            let client = match PveClient::new(PveClientOptions {
                urls: prof.pve_urls.clone(),
                insecure: prof.insecure,
                ca_cert,
                use_system_proxy,
                connect_timeout: DOCTOR_PROBE_CONNECT_TIMEOUT,
                request_timeout: DOCTOR_PROBE_REQUEST_TIMEOUT,
            }) {
                Ok(c) => c,
                Err(err) => {
                    return ClusterDiagnosticsReport {
                        id: redact_diagnostics_text(&prof.id),
                        source,
                        endpoints,
                        reachable: false,
                        latency_ms: None,
                        pve_version: None,
                        capabilities: None,
                        error: Some(redact_diagnostics_text(&err.to_string())),
                    };
                }
            };

            let start = Instant::now();
            if let Some(tok) = prof.token.as_ref() {
                let auth = UpstreamAuth::ApiToken {
                    header_value: tok.header_value(),
                };
                match tokio::time::timeout(
                    DOCTOR_PROBE_REQUEST_TIMEOUT,
                    detect_capabilities(&client, &auth),
                )
                .await
                {
                    Ok(Ok(caps)) => ClusterDiagnosticsReport {
                        id: redact_diagnostics_text(&prof.id),
                        source,
                        endpoints,
                        reachable: true,
                        latency_ms: Some(start.elapsed().as_millis() as u64),
                        pve_version: Some(caps.version.raw_version.clone()),
                        capabilities: Some(DoctorClusterCapabilities::from(&caps)),
                        error: None,
                    },
                    Ok(Err(err)) => ClusterDiagnosticsReport {
                        id: redact_diagnostics_text(&prof.id),
                        source,
                        endpoints,
                        reachable: false,
                        latency_ms: Some(start.elapsed().as_millis() as u64),
                        pve_version: None,
                        capabilities: None,
                        error: Some(redact_diagnostics_text(&err.to_string())),
                    },
                    Err(_) => ClusterDiagnosticsReport {
                        id: redact_diagnostics_text(&prof.id),
                        source,
                        endpoints,
                        reachable: false,
                        latency_ms: Some(start.elapsed().as_millis() as u64),
                        pve_version: None,
                        capabilities: None,
                        error: Some("probe timed out".to_string()),
                    },
                }
            } else {
                match tokio::time::timeout(
                    DOCTOR_PROBE_REQUEST_TIMEOUT,
                    client.get_json::<serde_json::Value>(
                        "/api2/json/access/domains",
                        &UpstreamAuth::None,
                    ),
                )
                .await
                {
                    Ok(Ok(_)) => ClusterDiagnosticsReport {
                        id: redact_diagnostics_text(&prof.id),
                        source,
                        endpoints,
                        reachable: true,
                        latency_ms: Some(start.elapsed().as_millis() as u64),
                        pve_version: None,
                        capabilities: None,
                        error: None,
                    },
                    Ok(Err(err)) => ClusterDiagnosticsReport {
                        id: redact_diagnostics_text(&prof.id),
                        source,
                        endpoints,
                        reachable: false,
                        latency_ms: Some(start.elapsed().as_millis() as u64),
                        pve_version: None,
                        capabilities: None,
                        error: Some(redact_diagnostics_text(&err.to_string())),
                    },
                    Err(_) => ClusterDiagnosticsReport {
                        id: redact_diagnostics_text(&prof.id),
                        source,
                        endpoints,
                        reachable: false,
                        latency_ms: Some(start.elapsed().as_millis() as u64),
                        pve_version: None,
                        capabilities: None,
                        error: Some("probe timed out".to_string()),
                    },
                }
            }
        }
    });

    let clusters = join_all(probe_futs).await;
    let self_telemetry = collect_self_telemetry();

    DiagnosticsReport {
        panel_version: env!("CARGO_PKG_VERSION").to_string(),
        target_os: std::env::consts::OS.to_string(),
        target_arch: std::env::consts::ARCH.to_string(),
        in_container,
        runtime_mode: self_telemetry.runtime_mode.clone(),
        pid: self_telemetry.pid,
        rss_memory_bytes: self_telemetry.rss_memory_bytes,
        uptime_secs: self_telemetry.uptime_secs,
        self_telemetry,
        config_schema_version: config.schema_version,
        profile_label: config.profile_label().to_string(),
        public_mode: config.public_mode,
        tls_mode: tls_mode.as_str().to_string(),
        tls_cert_days_remaining,
        data_dir_writable,
        token_file_mode_ok,
        mcp_tokens_summary,
        update_status,
        clusters,
    }
}

/// Serializes `DiagnosticsReport` to JSON and runs the full aggressive `redact_diagnostics_value` pass.
pub fn diagnostics_to_redacted_json(
    report: &DiagnosticsReport,
) -> Result<serde_json::Value, AppError> {
    let raw = serde_json::to_value(report)
        .map_err(|e| AppError::Internal(format!("failed to serialize diagnostics: {e}")))?;
    Ok(redact_diagnostics_value(raw))
}

/// Formats a human-readable diagnostics report and runs `redact_diagnostics_text` over the output.
pub fn format_diagnostics_human(report: &DiagnosticsReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!("pve-panel doctor (v{})", report.panel_version));
    lines.push(format!(
        "  Platform             : {}/{} (container={})",
        report.target_os, report.target_arch, report.in_container
    ));
    let rss_human = report
        .rss_memory_bytes
        .map(|b| format!("{:.2} MiB ({b} B)", (b as f64) / (1024.0 * 1024.0)))
        .unwrap_or_else(|| "n/a (non-Linux)".to_string());
    lines.push(format!(
        "  Self Telemetry       : mode={} pid={} rss={} uptime={}s",
        report.runtime_mode, report.pid, rss_human, report.uptime_secs
    ));
    lines.push(format!(
        "  Config Schema        : v{}",
        report.config_schema_version
    ));
    lines.push(format!(
        "  Security Profile     : {} (public_mode={})",
        report.profile_label, report.public_mode
    ));
    let tls_days = report
        .tls_cert_days_remaining
        .map(|d| format!("{d} days remaining"))
        .unwrap_or_else(|| "n/a".to_string());
    lines.push(format!(
        "  TLS Mode             : {} (cert: {})",
        report.tls_mode, tls_days
    ));
    lines.push(format!(
        "  Data Dir Writable    : {}",
        report.data_dir_writable
    ));
    lines.push(format!(
        "  Token File Mode OK   : {}",
        report.token_file_mode_ok
    ));
    lines.push(format!(
        "  MCP Tokens Summary   : total={} active={} revoked={} (read={}, operator={}, admin={})",
        report.mcp_tokens_summary.total,
        report.mcp_tokens_summary.active,
        report.mcp_tokens_summary.revoked,
        report.mcp_tokens_summary.active_by_scope.read,
        report.mcp_tokens_summary.active_by_scope.operator,
        report.mcp_tokens_summary.active_by_scope.admin
    ));
    lines.push(format!(
        "  Update Checker       : enabled={} channel={} latest={} update_available={} security_required={} self_update_supported={}",
        report.update_status.enabled,
        report.update_status.channel,
        report
            .update_status
            .latest_version
            .as_deref()
            .unwrap_or("unknown"),
        report.update_status.update_available,
        report.update_status.security_advisory_required,
        report.update_status.self_update_supported
    ));
    lines.push(format!("  Clusters ({}):", report.clusters.len()));
    for c in &report.clusters {
        let ver = c.pve_version.as_deref().unwrap_or("unknown");
        let caps_str = match &c.capabilities {
            Some(caps) => format!(
                "sdn={} ceph={} ha={} notifications={} oci_pull={} ha_maintenance={}",
                caps.sdn,
                caps.ceph,
                caps.ha,
                caps.notifications,
                caps.oci_pull,
                caps.ha_maintenance
            ),
            None => "not_probed".to_string(),
        };
        lines.push(format!(
            "    - {} [{}] reachable={} pve={} endpoints=[{}] caps=({})",
            c.id,
            match c.source {
                ClusterSource::Config => "config",
                ClusterSource::Mock => "mock",
                ClusterSource::Runtime => "runtime",
            },
            c.reachable,
            ver,
            c.endpoints.join(", "),
            caps_str
        ));
        if let Some(err) = &c.error {
            lines.push(format!("      error: {err}"));
        }
    }
    redact_diagnostics_text(&lines.join("\n"))
}

/// Prints redacted diagnostics for `pve-panel doctor [--json]`.
pub fn print_doctor_report(report: &DiagnosticsReport, args: &DoctorArgs) -> Result<(), AppError> {
    if args.json {
        let redacted = diagnostics_to_redacted_json(report)?;
        let out = serde_json::to_string_pretty(&redacted)
            .map_err(|e| AppError::Internal(format!("failed to format diagnostics JSON: {e}")))?;
        println!("{}", redact_diagnostics_text(&out));
    } else {
        println!("{}", format_diagnostics_human(report));
    }
    Ok(())
}

// =============================================================================
// 100% Aggressive PII & Secret Scrubbing Engine
// =============================================================================

/// Recursively scrubs every string inside a JSON value with both `sanitize_json_value`
/// and `redact_diagnostics_text`.
pub fn redact_diagnostics_value(val: serde_json::Value) -> serde_json::Value {
    let secret_scrubbed = sanitize_json_value(val);
    redact_json_strings_recursive(secret_scrubbed)
}

fn redact_json_strings_recursive(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(redact_diagnostics_text(&s)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(redact_json_strings_recursive).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_strings_recursive(v)))
                .collect(),
        ),
        other => other,
    }
}

/// Aggressively scrubs secrets, Authorization headers, URLs (hostnames/FQDNs/IPs),
/// OS usernames in paths, IPv4 addresses, IPv6 addresses, and bare FQDNs from arbitrary text.
pub fn redact_diagnostics_text(input: &str) -> String {
    let mut out = sanitize_secrets(input);
    out = redact_authorization_headers(&out);
    out = redact_urls_in_text(&out);
    out = redact_os_user_paths(&out);
    out = redact_ipv4_addresses(&out);
    out = redact_ipv6_addresses(&out);
    out = redact_bare_fqdns_in_text(&out);
    out
}

fn redact_url_string(raw: &str) -> String {
    redact_urls_in_text(raw)
}

fn redact_authorization_headers(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("authorization:") {
        let idx = cursor + rel;
        let prefix_end = idx + "authorization:".len();
        out.push_str(&input[cursor..prefix_end]);
        out.push_str(" [REDACTED]");
        let rest = &input[prefix_end..];
        let trimmed = rest.trim_start_matches([' ', '\t']);
        let leading_ws = rest.len() - trimmed.len();
        let line_end = trimmed
            .find(['\r', '\n', ';', '"', '\'', ',', '}', ')'])
            .unwrap_or(trimmed.len());
        cursor = prefix_end + leading_ws + line_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_urls_in_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("://") {
        let before = &rest[..idx];
        let scheme_start = before
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '-' && c != '.')
            .map(|p| p + 1)
            .unwrap_or(0);
        let scheme = &before[scheme_start..];
        let scheme_lower = scheme.to_ascii_lowercase();
        if !matches!(scheme_lower.as_str(), "http" | "https" | "ws" | "wss") {
            out.push_str(&rest[..idx + 3]);
            rest = &rest[idx + 3..];
            continue;
        }
        out.push_str(&rest[..scheme_start]);
        out.push_str(&scheme_lower);
        out.push_str("://");

        let after_scheme = &rest[idx + 3..];
        // Idempotence: preserve an already-redacted authority placeholder instead of
        // prepending another placeholder when diagnostics are redacted more than once.
        if after_scheme.starts_with("<HOST_REDACTED>") {
            let mut consumed = "<HOST_REDACTED>".len();
            let bytes = after_scheme.as_bytes();
            if bytes.get(consumed) == Some(&b':') {
                let mut j = consumed + 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j > consumed + 1 {
                    consumed = j;
                }
            }
            out.push_str(&after_scheme[..consumed]);
            rest = &after_scheme[consumed..];
            continue;
        }
        // Parse authority (handling bracketed IPv6 like [2001:db8::1]:8006)
        let bytes = after_scheme.as_bytes();
        let mut i = 0usize;
        let mut in_bracket = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'[' {
                in_bracket = true;
                i += 1;
                continue;
            }
            if b == b']' && in_bracket {
                in_bracket = false;
                i += 1;
                continue;
            }
            if !in_bracket
                && (b.is_ascii_whitespace()
                    || matches!(
                        b,
                        b'/' | b'?'
                            | b'#'
                            | b'"'
                            | b'\''
                            | b','
                            | b';'
                            | b')'
                            | b']'
                            | b'}'
                            | b'>'
                            | b'<'
                    ))
            {
                break;
            }
            i += 1;
        }
        let authority = &after_scheme[..i];
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let port_opt = if let Some(bracket_end) = host_port.rfind(']') {
            host_port[bracket_end + 1..]
                .strip_prefix(':')
                .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        } else if let Some((_, p)) = host_port.rsplit_once(':') {
            (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).then_some(p)
        } else {
            None
        };

        out.push_str("<HOST_REDACTED>");
        if let Some(p) = port_opt {
            out.push(':');
            out.push_str(p);
        }
        rest = &after_scheme[i..];
    }
    out.push_str(rest);
    out
}

fn redact_os_user_paths(input: &str) -> String {
    let mut out = input.to_string();

    // 1. Replace current USERPROFILE / HOME prefixes with ~ (forward, single backslash, and JSON-escaped backslash)
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(var) {
            let trimmed = home.trim_end_matches(['/', '\\']);
            if trimmed.len() >= 3 {
                let fwd = trimmed.replace('\\', "/");
                let bwd = trimmed.replace('/', "\\");
                let bwd_escaped = bwd.replace('\\', "\\\\");
                for needle in [bwd_escaped, fwd, bwd] {
                    out = replace_case_insensitive_path_prefix(&out, &needle, "~");
                }
            }
        }
    }

    // 2. Replace generic OS user directory patterns regardless of current OS user
    for marker in [
        "/home/",
        "/Users/",
        "/users/",
        "\\Users\\",
        "\\users\\",
        "\\home\\",
        "Documents and Settings\\",
        "Documents and Settings/",
    ] {
        out = redact_segment_after_marker(&out, marker);
    }

    // 3. Scrub current process USERNAME/USER/LOGNAME if appearing as a path segment
    for var in ["USERNAME", "USER", "LOGNAME"] {
        if let Ok(uname) = std::env::var(var) {
            let u = uname.trim();
            if u.len() >= 3
                && !u.eq_ignore_ascii_case("root")
                && !u.eq_ignore_ascii_case("pve-panel")
            {
                for sep in ["/", "\\\\", "\\"] {
                    let seg = format!("{sep}{u}{sep}");
                    let rep = format!("{sep}<USER_REDACTED>{sep}");
                    out = replace_case_insensitive(&out, &seg, &rep);
                }
            }
        }
    }

    out
}

fn replace_case_insensitive_path_prefix(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let lower = input.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&needle_lower) {
        let idx = cursor + rel;
        let end = idx + needle.len();
        let right_ok = end == input.len()
            || matches!(
                input.as_bytes()[end],
                b'/' | b'\\' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b')'
            );
        if right_ok {
            out.push_str(&input[cursor..idx]);
            out.push_str(replacement);
            cursor = end;
        } else {
            out.push_str(&input[cursor..end]);
            cursor = end;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn replace_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let lower = input.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&needle_lower) {
        let idx = cursor + rel;
        out.push_str(&input[cursor..idx]);
        out.push_str(replacement);
        cursor = idx + needle.len();
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_segment_after_marker(input: &str, marker: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = input[cursor..].find(marker) {
        let idx = cursor + rel;
        let marker_end = idx + marker.len();
        // Skip repeated separators (e.g. JSON double-escaped `C:\\Users\\alice\\`)
        let extra_seps = input[marker_end..]
            .bytes()
            .take_while(|&b| b == b'/' || b == b'\\')
            .count();
        let seg_start = marker_end + extra_seps;
        out.push_str(&input[cursor..seg_start]);
        let rest = &input[seg_start..];
        if rest.starts_with("<USER_REDACTED>") {
            out.push_str("<USER_REDACTED>");
            cursor = seg_start + "<USER_REDACTED>".len();
            continue;
        }
        let seg_end = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '/' | '\\' | '"' | '\'' | ',' | ';' | ')' | ']' | '}' | ':' | '<' | '>'
                    )
            })
            .unwrap_or(rest.len());
        let seg = &rest[..seg_end];
        if seg.is_empty() || seg == "<USER_REDACTED>" {
            out.push_str(seg);
        } else {
            out.push_str("<USER_REDACTED>");
        }
        cursor = seg_start + seg_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn is_fqdn_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':')
}

fn is_known_filename_extension(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "toml"
            | "json"
            | "yaml"
            | "yml"
            | "bak"
            | "tmp"
            | "prev"
            | "pem"
            | "crt"
            | "cer"
            | "key"
            | "der"
            | "exe"
            | "sh"
            | "mjs"
            | "js"
            | "css"
            | "html"
            | "txt"
            | "md"
            | "log"
            | "conf"
            | "service"
            | "lock"
            | "sig"
            | "atom"
            | "tar"
            | "gz"
            | "zst"
            | "xz"
            | "iso"
            | "vv"
            | "func"
            | "env"
            | "rs"
    )
}

fn parse_bare_fqdn_with_optional_port(token: &str) -> Option<Option<&str>> {
    // Strip trailing punctuation like sentence period
    if token.contains("://") || token.contains('<') || token.contains('>') {
        return None;
    }
    let (host, port_opt) = match token.rsplit_once(':') {
        Some((h, p))
            if !p.is_empty()
                && p.len() <= 5
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n > 0)
                && !h.contains(':') =>
        {
            (h, Some(p))
        }
        Some(_) => return None,
        None => (token, None),
    };
    if host.len() < 4 || host.len() > 253 || !host.contains('.') || host.contains("..") {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let mut any_alpha = false;
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        if label.bytes().any(|b| b.is_ascii_alphabetic()) {
            any_alpha = true;
        }
    }
    if !any_alpha {
        return None;
    }
    let tld = labels.last().copied().unwrap_or("");
    // TLD must be alphabetic, 2..=24 chars (filters SemVer like `0.2.0-beta.2` and numbers)
    if tld.len() < 2 || tld.len() > 24 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    // Preserve SemVer prerelease tags like `0.2.0-rc.1` (first label all digits or `v<digits>`)
    let first = labels[0];
    if first.bytes().all(|b| b.is_ascii_digit())
        || first
            .strip_prefix('v')
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    // Do not mangle filenames (`config.toml`, `pve-panel.service`) unless an explicit `:port` is attached
    if port_opt.is_none() && is_known_filename_extension(&tld.to_ascii_lowercase()) {
        return None;
    }
    Some(port_opt)
}

fn redact_bare_fqdns_in_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Preserve already-redacted placeholders (`<HOST_REDACTED>`, `[REDACTED...]`) verbatim
        if bytes[i] == b'<'
            && let Some(end_rel) = input[i..].find('>')
        {
            let end = i + end_rel + 1;
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        if bytes[i] == b'['
            && input[i..].starts_with("[REDACTED")
            && let Some(end_rel) = input[i..].find(']')
        {
            let end = i + end_rel + 1;
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }

        let left_ok = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || matches!(bytes[i - 1], b'.' | b'-' | b'_' | b'/' | b'\\'));
        if left_ok && bytes[i].is_ascii_alphanumeric() {
            let mut end = i;
            while end < bytes.len() && is_fqdn_token_byte(bytes[end]) {
                end += 1;
            }
            // Trim trailing sentence punctuation (`.` or `:`)
            let mut tok_end = end;
            while tok_end > i && matches!(bytes[tok_end - 1], b'.' | b':') {
                tok_end -= 1;
            }
            let right_ok = tok_end == bytes.len()
                || !(bytes[tok_end].is_ascii_alphanumeric()
                    || matches!(bytes[tok_end], b'_' | b'-'));
            let token = &input[i..tok_end];
            if right_ok && let Some(port_opt) = parse_bare_fqdn_with_optional_port(token) {
                out.push_str("<HOST_REDACTED>");
                if let Some(p) = port_opt {
                    out.push(':');
                    out.push_str(p);
                }
                i = tok_end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ipv4_boundary(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'.')
}

fn try_parse_ipv4_at(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    for part_idx in 0..4 {
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - start < 4 {
            pos += 1;
        }
        let digit_len = pos - start;
        if digit_len == 0 || digit_len > 3 {
            return None;
        }
        let octet: u16 = s[start..pos].parse().ok()?;
        if octet > 255 {
            return None;
        }
        if part_idx < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    if pos < bytes.len() && !is_ipv4_boundary(bytes[pos]) {
        return None;
    }
    Some(pos)
}

fn redact_ipv4_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let left_ok = i == 0 || is_ipv4_boundary(bytes[i - 1]);
        if left_ok
            && bytes[i].is_ascii_digit()
            && let Some(len) = try_parse_ipv4_at(&input[i..])
        {
            out.push_str("<IPV4_REDACTED>");
            i += len;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ipv6_token_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'%')
}

fn redact_ipv6_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Handle bracketed IPv6 literal e.g. [2001:db8::1] or [fe80::1%eth0]
        if bytes[i] == b'['
            && let Some(close_rel) = input[i + 1..].find(']')
            && (2..=64).contains(&close_rel)
        {
            let inner = &input[i + 1..i + 1 + close_rel];
            let without_zone = inner.split('%').next().unwrap_or(inner);
            if without_zone.contains(':') && Ipv6Addr::from_str(without_zone).is_ok() {
                out.push_str("<IPV6_REDACTED>");
                i += close_rel + 2;
                continue;
            }
        }

        // Bare IPv6 token (must contain at least 2 colons and parse as Ipv6Addr)
        let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b':');
        if left_ok && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
            let mut end = i;
            while end < bytes.len() && is_ipv6_token_byte(bytes[end]) {
                end += 1;
            }
            // Also handle zone ID like fe80::1%eth0 (alphanumeric after %)
            let mut candidate = &input[i..end];
            if let Some((addr_part, zone_part)) = candidate.split_once('%') {
                // Extend zone if it contains non-hex letters like eth0
                let mut z_end = end;
                while z_end < bytes.len()
                    && (bytes[z_end].is_ascii_alphanumeric() || matches!(bytes[z_end], b'_' | b'-'))
                {
                    z_end += 1;
                }
                if !zone_part.is_empty() || z_end > end {
                    end = z_end;
                    candidate = addr_part;
                }
            }
            // Trim trailing single ':' (e.g. `::1:` before port or prose punctuation)
            let mut trimmed_end = end;
            while trimmed_end > i
                && bytes[trimmed_end - 1] == b':'
                && !(trimmed_end >= i + 2 && bytes[trimmed_end - 2] == b':')
            {
                trimmed_end -= 1;
            }
            let addr_slice = candidate.split('%').next().unwrap_or(candidate);
            let addr_clean = if trimmed_end < end && !candidate.contains('%') {
                &input[i..trimmed_end]
            } else {
                addr_slice
            };
            let colon_count = addr_clean.bytes().filter(|&b| b == b':').count();
            if colon_count >= 2 && Ipv6Addr::from_str(addr_clean).is_ok() {
                out.push_str("<IPV6_REDACTED>");
                i = if trimmed_end < end && !candidate.contains('%') {
                    trimmed_end
                } else {
                    end
                };
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tokens::{CreateMcpTokenParams, McpScope};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "pve_panel_doctor_{label}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn m3_doctor_aggressive_redaction_matrix_covers_pii_and_secrets() {
        let sample = concat!(
            "panel_version=0.1.0 pve=8.4.1 ts=2026-12-30T12:34:56Z\n",
            "ipv4=192.168.1.10 secondary=10.84.1.11/24 loopback=127.0.0.1\n",
            "ipv6=2001:db8::42 bracket=[fe80::1%eth0]:8006 local6=::1\n",
            "urls=https://pve01.corp.internal:8006/api2/json wss://node2.lan:8006/ws http://10.0.0.5:8007/\n",
            "paths=C:\\Users\\alice\\AppData\\Local\\pve /home/bob/data /Users/carol/config.toml\n",
            "creds=PVEAPIToken=root@pam!ops=11111111-aaaa-bbbb-cccc-222222222222 ",
            "pvep_ab12cd34_SuperSecretMcpTokenValue123456789012345 ",
            "PVEAuthCookie=PVE:root@pam:99999::sig CSRFPreventionToken=abc:def ",
            "PVEVNC:vncsecret PVESPICE:spicesecret password=MyTopPassword99\n",
            "Authorization: Basic dXNlcjpwYXNz\n",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n"
        );

        let clean = redact_diagnostics_text(sample);

        // Must preserve non-PII versions & RFC-3339 timestamps
        assert!(clean.contains("0.1.0"), "panel version corrupted: {clean}");
        assert!(clean.contains("8.4.1"), "PVE version corrupted: {clean}");
        assert!(
            clean.contains("2026-12-30T12:34:56Z"),
            "RFC-3339 timestamp corrupted: {clean}"
        );

        // Must redact all IPv4, IPv6, FQDNs, usernames, and secrets
        for forbidden in [
            "192.168.1.10",
            "10.84.1.11",
            "127.0.0.1",
            "2001:db8::42",
            "fe80::1",
            "pve01.corp.internal",
            "node2.lan",
            "10.0.0.5",
            "alice",
            "bob",
            "carol",
            "222222222222",
            "SuperSecretMcpTokenValue",
            "ab12cd34",
            "99999::sig",
            "abc:def",
            "vncsecret",
            "spicesecret",
            "MyTopPassword99",
            "dXNlcjpwYXNz",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
        ] {
            assert!(
                !clean.contains(forbidden),
                "leaked sensitive string '{forbidden}' in redacted diagnostics:\n{clean}"
            );
        }

        assert!(clean.contains("<IPV4_REDACTED>"));
        assert!(clean.contains("<IPV6_REDACTED>"));
        assert!(clean.contains("https://<HOST_REDACTED>:8006/api2/json"));
        assert!(clean.contains("wss://<HOST_REDACTED>:8006/ws"));
        assert!(clean.contains("<USER_REDACTED>"));
        assert!(clean.contains("[REDACTED_MCP_TOKEN]"));
        assert!(clean.contains("[REDACTED PEM PRIVATE KEY]"));

        // Repeated redaction passes (e.g., report + serialization) must stay idempotent
        let twice = redact_diagnostics_text(&clean);
        assert_eq!(clean, twice, "diagnostics redaction must be idempotent");
        assert!(!twice.contains("<HOST_REDACTED><HOST_REDACTED>"));
    }

    #[test]
    fn m3_x509_cert_days_remaining_and_mcp_summary_redaction() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(120);
        let cert = params.self_signed(&kp).unwrap();
        let days = extract_pem_cert_days_remaining(cert.pem().as_bytes(), now.unix_timestamp())
            .expect("parsed X.509 notAfter");
        assert!(
            (119..=120).contains(&days),
            "unexpected days remaining: {days}"
        );

        // MCP tokens summary only exposes scope counts, never names/prefixes/secrets
        let dir = unique_temp_dir("mcp_summary");
        let store = McpTokenStore::new(dir.clone());
        let created = store
            .create_token(CreateMcpTokenParams {
                name: "secret-agent-label".to_string(),
                scope: McpScope::Operator,
                expires_days: Some(30),
                allowed_clusters: vec![],
                created_by: "root@pam".to_string(),
            })
            .unwrap();
        let summary = store.summary_counts();
        assert_eq!(summary.total, 1);
        assert_eq!(summary.active, 1);
        assert_eq!(summary.active_by_scope.operator, 1);
        let serialized = serde_json::to_string(&summary).unwrap();
        assert!(!serialized.contains("secret-agent-label"));
        assert!(!serialized.contains(&created.metadata.prefix));
        assert!(!serialized.contains(&created.token));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v020_doctor_preserves_self_telemetry_without_false_redaction() {
        use crate::config::CliArgs;
        use crate::mcp::tokens::McpScopeCounts;
        use clap::Parser;
        use std::collections::HashMap;

        let cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
        let cfg =
            AppConfig::load_from_sources(&cli, &HashMap::new(), std::path::Path::new(".")).unwrap();
        let self_tel = SelfTelemetry {
            runtime_mode: crate::telemetry::RUNTIME_MODE_UNPRIVILEGED_LXC.to_string(),
            pid: 4242,
            rss_memory_bytes: Some(15_728_640),
            uptime_secs: 3661,
        };
        let report = DiagnosticsReport {
            panel_version: env!("CARGO_PKG_VERSION").to_string(),
            target_os: "linux".to_string(),
            target_arch: "x86_64".to_string(),
            in_container: false,
            runtime_mode: self_tel.runtime_mode.clone(),
            pid: self_tel.pid,
            rss_memory_bytes: self_tel.rss_memory_bytes,
            uptime_secs: self_tel.uptime_secs,
            self_telemetry: self_tel,
            config_schema_version: 2,
            profile_label: "Local / LAN Comfort".to_string(),
            public_mode: false,
            tls_mode: "disabled".to_string(),
            tls_cert_days_remaining: None,
            data_dir_writable: true,
            token_file_mode_ok: true,
            mcp_tokens_summary: McpTokensSummary {
                total: 0,
                active: 0,
                revoked: 0,
                active_by_scope: McpScopeCounts {
                    read: 0,
                    operator: 0,
                    admin: 0,
                },
            },
            update_status: UpdateStatusReport::initial(&cfg, false, false, Some("mock_pve".into())),
            clusters: vec![],
        };

        let json_val = diagnostics_to_redacted_json(&report).unwrap();
        assert_eq!(json_val["runtime_mode"], "Unprivileged LXC");
        assert_eq!(json_val["pid"], 4242);
        assert_eq!(json_val["rss_memory_bytes"], 15_728_640);
        assert_eq!(json_val["uptime_secs"], 3661);
        assert_eq!(
            json_val["self_telemetry"]["runtime_mode"],
            "Unprivileged LXC"
        );
        assert_eq!(json_val["self_telemetry"]["rss_memory_bytes"], 15_728_640);

        let human = format_diagnostics_human(&report);
        assert!(human.contains("mode=Unprivileged LXC"));
        assert!(human.contains("pid=4242"));
        assert!(human.contains("15.00 MiB (15728640 B)"));
        assert!(human.contains("uptime=3661s"));
    }
}
