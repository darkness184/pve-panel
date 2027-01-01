//! Stage S2: Universal OWASP Guards, Trusted Proxy IP/Scheme Resolution,
//! Strict Identifier Allowlist Validators & Structured Audit Middleware.

use crate::auth::session::extract_session_cookie;
use crate::auth::{AuthManager, is_mutating_method};
use crate::config::{IpNet, validate_cluster_id};
use crate::error::{AppError, sanitize_extractor_rejection, sanitize_secrets};
use crate::pve::fleet::CLUSTER_ID_HEADER;
use axum::Json;
use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderName, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
    UPGRADE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use percent_encoding::percent_decode_str;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

pub const CSP_HEADER_VALUE: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:";
pub const HSTS_HEADER_VALUE: &str = "max-age=31536000; includeSubDomains";
pub const X_FRAME_OPTIONS_VALUE: &str = "SAMEORIGIN";
pub const X_CONTENT_TYPE_OPTIONS_VALUE: &str = "nosniff";
pub const REFERRER_POLICY_VALUE: &str = "strict-origin-when-cross-origin";

const CF_CONNECTING_IP_HEADER: HeaderName = HeaderName::from_static("cf-connecting-ip");
const X_FORWARDED_FOR_HEADER: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO_HEADER: HeaderName = HeaderName::from_static("x-forwarded-proto");
const HTTP2_SETTINGS_HEADER: HeaderName = HeaderName::from_static("http2-settings");

#[derive(Clone)]
pub struct SecurityLayerState {
    pub auth: Arc<AuthManager>,
    pub trusted_proxies: Arc<Vec<IpNet>>,
    pub tls_enabled: bool,
    pub public_mode: bool,
}

/// Returns `true` strictly when the real direct TCP peer (`ConnectInfo<SocketAddr>`) is a
/// loopback address (`127.0.0.0/8`, `::1`, or IPv4-mapped `::ffff:127.0.0.0/104`).
/// Fails closed (`false`) whenever `ConnectInfo` is absent — NEVER consults forwarded headers.
pub fn is_direct_loopback_peer(peer_ip: Option<IpAddr>) -> bool {
    peer_ip.is_some_and(|ip| ip.to_canonical().is_loopback())
}

/// Returns `true` strictly when the direct TCP peer matches one of `trusted_proxies`.
/// Never implicitly trusts loopback unless loopback is explicitly listed in `trusted_proxies`.
pub fn is_peer_trusted_proxy(peer_ip: Option<IpAddr>, trusted_proxies: &[IpNet]) -> bool {
    let Some(ip) = peer_ip else {
        return false;
    };
    let canon = ip.to_canonical();
    trusted_proxies.iter().any(|net| net.contains(canon))
}

/// Extracts the canonical direct peer IP from Axum `ConnectInfo<SocketAddr>` extensions.
pub fn extract_peer_ip_from_extensions(extensions: &Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_canonical())
}

/// Resolves the effective client IP from direct peer `ConnectInfo<SocketAddr>`.
/// ONLY when the direct peer matches `trusted_proxies`:
/// 1. Prefer a single valid `CF-Connecting-IP` header (Cloudflare edge / local Tunnel).
/// 2. Otherwise walk `X-Forwarded-For` right-to-left, skipping trusted proxies.
pub fn resolve_client_ip(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let fallback_peer = peer_ip
        .map(|ip| ip.to_canonical())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if !is_peer_trusted_proxy(peer_ip, trusted_proxies) {
        return fallback_peer;
    }

    let peer_is_direct_loopback = is_direct_loopback_peer(peer_ip);
    let mut cf_values = headers.get_all(&CF_CONNECTING_IP_HEADER).iter();
    if let (Some(single), None) = (cf_values.next(), cf_values.next())
        && let Ok(raw) = single.to_str()
        && let Ok(parsed) = raw.trim().parse::<IpAddr>()
    {
        let canon = parsed.to_canonical();
        if !canon.is_loopback() || peer_is_direct_loopback {
            return canon;
        }
    }

    let mut xff_tokens: Vec<&str> = Vec::new();
    for val in headers.get_all(&X_FORWARDED_FOR_HEADER) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    xff_tokens.push(trimmed);
                }
            }
        }
    }

    let mut last_trusted_hop: Option<IpAddr> = None;
    for token in xff_tokens.into_iter().rev() {
        let Ok(parsed) = token.parse::<IpAddr>() else {
            // Ignore garbage / non-IP tokens safely
            continue;
        };
        let canon = parsed.to_canonical();
        // Never allow a non-loopback proxy to spoof a loopback client IP via X-Forwarded-For.
        if canon.is_loopback() && !peer_is_direct_loopback {
            continue;
        }
        if trusted_proxies.iter().any(|net| net.contains(canon)) {
            last_trusted_hop = Some(canon);
            continue;
        }
        return canon;
    }

    last_trusted_hop.unwrap_or(fallback_peer)
}

/// Determines whether the request arrived over a secure HTTPS transport:
/// `tls_enabled || (peer is in trusted_proxies && rightmost X-Forwarded-Proto == "https")`.
/// Spoofed `X-Forwarded-Proto` from untrusted peers (or client-prepended values ahead of a
/// trusted HTTP proxy) is always ignored.
pub fn is_https_request(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    trusted_proxies: &[IpNet],
    tls_enabled: bool,
) -> bool {
    if tls_enabled {
        return true;
    }
    if !is_peer_trusted_proxy(peer_ip, trusted_proxies) {
        return false;
    }
    let mut last_proto: Option<&str> = None;
    for val in headers.get_all(&X_FORWARDED_PROTO_HEADER) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    last_proto = Some(trimmed);
                }
            }
        }
    }
    last_proto.is_some_and(|proto| proto.eq_ignore_ascii_case("https"))
}

/// Enforces the strict identifier allowlist `^[a-zA-Z0-9._:-]+$` while rejecting
/// empty strings, overly long inputs, `.`, `..`, dot-only segments, `".."` substrings,
/// path separators, NUL bytes, and control characters.
pub fn validate_strict_identifier<'a>(raw: &'a str, label: &str) -> Result<&'a str, AppError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw == "."
        || raw == ".."
        || raw.contains("..")
        || raw.bytes().all(|b| b == b'.')
    {
        return Err(AppError::BadRequest(format!("invalid {label}")));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(AppError::BadRequest(format!("invalid {label}")));
    }
    Ok(raw)
}

/// Validates a numeric Proxmox VE VMID (`100..=999_999_999`).
pub fn validate_vmid(vmid: u32) -> Result<u32, AppError> {
    if !(100..=999_999_999).contains(&vmid) {
        return Err(AppError::BadRequest(
            "vmid must be between 100 and 999999999".to_string(),
        ));
    }
    Ok(vmid)
}

/// Strictly parses an ASCII-digits-only VMID string and validates range `100..=999_999_999`.
pub fn parse_and_validate_vmid_str(raw: &str) -> Result<u32, AppError> {
    if raw.is_empty() || raw.len() > 9 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::BadRequest(
            "vmid must be a numeric identifier between 100 and 999999999".to_string(),
        ));
    }
    let vmid: u32 = raw
        .parse()
        .map_err(|_| AppError::BadRequest("vmid must be between 100 and 999999999".to_string()))?;
    validate_vmid(vmid)
}

/// Rejects path traversal segments (`.`, `..`, `%2e%2e`, double-encoded `%252e%252e`,
/// dot-only, backslashes, NUL, control chars) on `/api*` and `/ws*` raw URI paths before
/// route dispatch while preserving valid single-encoded CIDR (`%2F`) and Proxmox volume IDs
/// (`local:iso%2Fubuntu.iso`).
pub fn validate_raw_api_uri_path(raw_path: &str) -> Result<(), AppError> {
    if raw_path.contains('\0')
        || raw_path.contains('\\')
        || raw_path.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest("invalid request path".to_string()));
    }
    for raw_seg in raw_path.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let mut current = raw_seg.to_string();
        let mut stabilized = false;
        for _ in 0..6 {
            let decoded = percent_decode_str(&current)
                .decode_utf8()
                .map_err(|_| AppError::BadRequest("invalid UTF-8 in request path".to_string()))?
                .into_owned();
            if decoded.contains('\0')
                || decoded.contains('\\')
                || decoded.chars().any(|c| c.is_control())
            {
                return Err(AppError::BadRequest("invalid request path".to_string()));
            }
            for sub in decoded.split('/') {
                if sub == "."
                    || sub == ".."
                    || (!sub.is_empty() && sub.bytes().all(|b| b == b'.'))
                    || sub.contains("..")
                {
                    return Err(AppError::BadRequest(
                        "path traversal segment rejected".to_string(),
                    ));
                }
            }
            if decoded == current {
                stabilized = true;
                break;
            }
            current = decoded;
        }
        if !stabilized {
            return Err(AppError::BadRequest(
                "excessive percent-encoding in request path".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates any `?cluster=` query parameter strictly (valid UTF-8 + `validate_cluster_id`)
/// so malformed cluster query values fail closed with HTTP 400 before dispatch.
pub fn validate_cluster_query_if_present(query: Option<&str>) -> Result<(), AppError> {
    let Some(q) = query else {
        return Ok(());
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == "cluster" {
            let decoded = percent_decode_str(v).decode_utf8().map_err(|_| {
                AppError::BadRequest("invalid UTF-8 in cluster query parameter".to_string())
            })?;
            validate_cluster_id(&decoded)?;
        }
    }
    Ok(())
}

/// Scrubs secrets and strips control/BiDi/line-separator characters (preventing log injection)
/// for structured audit fields.
pub fn sanitize_audit_field(raw: &str) -> String {
    let scrubbed = sanitize_secrets(raw);
    let cleaned: String = scrubbed
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= 256 {
        return trimmed.to_string();
    }
    let mut end = 256;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

pub fn emit_auth_ok(ip: IpAddr, username: &str, mode: &str, remember_me: bool) {
    let safe_user = sanitize_audit_field(username);
    let safe_mode = sanitize_audit_field(mode);
    tracing::info!(
        event = "AUTH_OK",
        ip = %ip,
        user = %safe_user,
        mode = %safe_mode,
        remember_me = remember_me,
        "authentication succeeded"
    );
}

pub fn emit_auth_fail(ip: IpAddr, username: &str, reason: &str) {
    let safe_user = sanitize_audit_field(username);
    let safe_reason = sanitize_audit_field(reason);
    tracing::warn!(
        event = "AUTH_FAIL",
        ip = %ip,
        user = %safe_user,
        reason = %safe_reason,
        "authentication failed"
    );
}

pub fn emit_auth_lockout(ip: IpAddr, username: &str, retry_after_secs: u64) {
    let safe_user = sanitize_audit_field(username);
    tracing::warn!(
        event = "AUTH_LOCKOUT",
        ip = %ip,
        user = %safe_user,
        retry_after_secs = retry_after_secs.max(1),
        "authentication temporarily locked out"
    );
}

pub fn emit_mcp_auth_ok(ip: IpAddr, token_id: &str, scope: &str) {
    let safe_id = sanitize_audit_field(token_id);
    let safe_scope = sanitize_audit_field(scope);
    tracing::info!(
        event = "MCP_AUTH_OK",
        ip = %ip,
        token_id = %safe_id,
        scope = %safe_scope,
        "mcp bearer authentication succeeded"
    );
}

pub fn emit_mcp_auth_fail(ip: IpAddr, reason: &str) {
    let safe_reason = sanitize_audit_field(reason);
    tracing::warn!(
        event = "MCP_AUTH_FAIL",
        ip = %ip,
        reason = %safe_reason,
        "mcp bearer authentication failed"
    );
}

#[allow(clippy::too_many_arguments)]
pub fn emit_mcp_tool_call(
    transport: &str,
    ip: Option<IpAddr>,
    caller: &str,
    scope: &str,
    cluster: &str,
    tool: &str,
    dry_run: bool,
    is_error: bool,
) {
    let safe_transport = sanitize_audit_field(transport);
    let safe_caller = sanitize_audit_field(caller);
    let safe_scope = sanitize_audit_field(scope);
    let safe_cluster = sanitize_audit_field(cluster);
    let safe_tool = sanitize_audit_field(tool);
    let ip_str = ip
        .map(|a| a.to_string())
        .unwrap_or_else(|| "stdio".to_string());
    tracing::info!(
        event = "MCP_TOOL_CALL",
        transport = %safe_transport,
        ip = %ip_str,
        caller = %safe_caller,
        scope = %safe_scope,
        cluster = %safe_cluster,
        tool = %safe_tool,
        dry_run = dry_run,
        is_error = is_error,
        "mcp tool invoked"
    );
}

pub fn apply_owasp_security_headers(resp: &mut Response, secure_connection: bool) {
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
    headers.insert(
        X_FRAME_OPTIONS,
        HeaderValue::from_static(X_FRAME_OPTIONS_VALUE),
    );
    headers.insert(
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_VALUE),
    );
    headers.insert(
        REFERRER_POLICY,
        HeaderValue::from_static(REFERRER_POLICY_VALUE),
    );
    if secure_connection {
        headers.insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS_HEADER_VALUE),
        );
    } else {
        headers.remove(STRICT_TRANSPORT_SECURITY);
    }
}

/// Outermost Axum middleware enforcing universal OWASP security headers (+ conditional HSTS),
/// strict `X-Cluster-Id` header validation, raw API/WS path traversal blocking, and
/// structured `event = "MUTATION"` audit logging (query-stripped, zero secrets).
pub async fn owasp_and_audit_middleware(
    State(sec): State<SecurityLayerState>,
    req: Request,
    next: Next,
) -> Response {
    let peer_ip = extract_peer_ip_from_extensions(req.extensions());
    let resolved_ip = resolve_client_ip(req.headers(), peer_ip, &sec.trusted_proxies);
    let secure_conn = sec.public_mode
        || is_https_request(
            req.headers(),
            peer_ip,
            &sec.trusted_proxies,
            sec.tls_enabled,
        );

    let method = req.method().clone();
    let is_mutation = is_mutating_method(&method);
    let raw_path = req.uri().path().to_string();
    let safe_audit_path = if is_mutation {
        sanitize_audit_field(&raw_path)
    } else {
        String::new()
    };
    let audit_user = if is_mutation {
        extract_session_cookie(req.headers())
            .and_then(|sid| sec.auth.sessions.peek_username(&sid))
            .map(|u| sanitize_audit_field(&u))
            .unwrap_or_else(|| "-".to_string())
    } else {
        String::new()
    };

    // Guard 0: Reject cleartext HTTP/2 upgrade (h2c) and any non-WebSocket or non-/ws/* Upgrade
    // headers prior to authentication/dispatch so Upgrade smuggling can never bypass guards.
    let is_ws_path = raw_path == "/ws" || raw_path.starts_with("/ws/");
    let upgrade_rejection: Option<AppError> = if req.headers().contains_key(&HTTP2_SETTINGS_HEADER)
    {
        Some(AppError::BadRequest(
            "Cleartext HTTP/2 upgrade (h2c) is not permitted".to_string(),
        ))
    } else if req.headers().contains_key(UPGRADE) {
        let mut only_websocket = true;
        let mut saw_token = false;
        for val in req.headers().get_all(UPGRADE) {
            let Ok(raw_upg) = val.to_str() else {
                only_websocket = false;
                break;
            };
            for tok in raw_upg.split(',') {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                saw_token = true;
                if !t.eq_ignore_ascii_case("websocket") {
                    only_websocket = false;
                    break;
                }
            }
            if !only_websocket {
                break;
            }
        }
        if !saw_token || !only_websocket {
            Some(AppError::BadRequest(
                "Unsupported HTTP Upgrade protocol".to_string(),
            ))
        } else if !is_ws_path {
            Some(AppError::BadRequest(
                "WebSocket upgrade is only permitted on /ws/* endpoints".to_string(),
            ))
        } else {
            None
        }
    } else {
        None
    };

    if let Some(err) = upgrade_rejection {
        let mut resp = err.into_response();
        apply_owasp_security_headers(&mut resp, secure_conn);
        if is_mutation {
            tracing::info!(
                event = "MUTATION",
                method = %method,
                path = %safe_audit_path,
                ip = %resolved_ip,
                user = %audit_user,
                status = resp.status().as_u16(),
                "http mutation"
            );
        }
        return resp;
    }

    // Guard 1: Validate X-Cluster-Id header universally across all routes if present
    if let Some(raw_cluster_hdr) = req.headers().get(CLUSTER_ID_HEADER) {
        let valid = match raw_cluster_hdr.to_str() {
            Ok(s) => validate_cluster_id(s).map(|_| ()),
            Err(_) => Err(AppError::BadRequest("invalid X-Cluster-Id header".into())),
        };
        if let Err(err) = valid {
            let mut resp = err.into_response();
            apply_owasp_security_headers(&mut resp, secure_conn);
            if is_mutation {
                tracing::info!(
                    event = "MUTATION",
                    method = %method,
                    path = %safe_audit_path,
                    ip = %resolved_ip,
                    user = %audit_user,
                    status = resp.status().as_u16(),
                    "http mutation"
                );
            }
            return resp;
        }
    }

    let is_api_or_ws = raw_path == "/api"
        || raw_path.starts_with("/api/")
        || raw_path == "/api2"
        || raw_path.starts_with("/api2/")
        || raw_path == "/ws"
        || raw_path.starts_with("/ws/")
        || raw_path == "/mcp"
        || raw_path.starts_with("/mcp/");

    // Guard 2: Block raw traversal/control segments and malformed ?cluster= on /api* and /ws* routes
    if is_api_or_ws
        && let Err(err) = validate_raw_api_uri_path(&raw_path)
            .and_then(|()| validate_cluster_query_if_present(req.uri().query()))
    {
        let mut resp = err.into_response();
        apply_owasp_security_headers(&mut resp, secure_conn);
        if is_mutation {
            tracing::info!(
                event = "MUTATION",
                method = %method,
                path = %safe_audit_path,
                ip = %resolved_ip,
                user = %audit_user,
                status = resp.status().as_u16(),
                "http mutation"
            );
        }
        return resp;
    }

    let mut resp = next.run(req).await;

    // Guard 3: Normalize & secret-scrub any plain-text Axum extractor 4xx/5xx rejections on API/WS routes
    if is_api_or_ws && (resp.status().is_client_error() || resp.status().is_server_error()) {
        let is_json = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));
        if !is_json {
            let orig_status = resp.status();
            let raw_bytes = to_bytes(resp.into_body(), 8192).await.unwrap_or_default();
            let raw_text = String::from_utf8_lossy(&raw_bytes);
            resp = match orig_status {
                StatusCode::PAYLOAD_TOO_LARGE => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(serde_json::json!({
                        "error": {
                            "code": "PAYLOAD_TOO_LARGE",
                            "message": "Request payload exceeds maximum allowed size",
                            "status": 413
                        }
                    })),
                )
                    .into_response(),
                StatusCode::UPGRADE_REQUIRED => (
                    StatusCode::UPGRADE_REQUIRED,
                    Json(serde_json::json!({
                        "error": {
                            "code": "UPGRADE_REQUIRED",
                            "message": "WebSocket upgrade required",
                            "status": 426
                        }
                    })),
                )
                    .into_response(),
                StatusCode::NOT_FOUND => {
                    AppError::NotFound("Endpoint not found".to_string()).into_response()
                }
                StatusCode::BAD_REQUEST
                | StatusCode::UNPROCESSABLE_ENTITY
                | StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                    let cleaned = sanitize_extractor_rejection(&raw_text);
                    AppError::BadRequest(if cleaned.is_empty() {
                        "Invalid request".to_string()
                    } else {
                        cleaned
                    })
                    .into_response()
                }
                other => {
                    let cleaned = sanitize_extractor_rejection(&raw_text);
                    (
                        other,
                        Json(serde_json::json!({
                            "error": {
                                "code": "HTTP_ERROR",
                                "message": if cleaned.is_empty() {
                                    format!("Request failed ({})", other.as_u16())
                                } else {
                                    cleaned
                                },
                                "status": other.as_u16()
                            }
                        })),
                    )
                        .into_response()
                }
            };
        }
    }

    apply_owasp_security_headers(&mut resp, secure_conn);

    if is_mutation {
        tracing::info!(
            event = "MUTATION",
            method = %method,
            path = %safe_audit_path,
            ip = %resolved_ip,
            user = %audit_user,
            status = resp.status().as_u16(),
            "http mutation"
        );
    }

    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::str::FromStr;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn s2_strict_identifier_validator_allows_valid_and_rejects_traversal_and_specials() {
        for ok in [
            "pve-01",
            "node_1.lan",
            "ceph:pool-01",
            "local-nvme",
            "A.B_C:D-9",
        ] {
            assert_eq!(validate_strict_identifier(ok, "node").unwrap(), ok);
        }
        for bad in [
            "",
            ".",
            "..",
            "...",
            "pve..01",
            "../etc",
            "pve/01",
            "pve\\01",
            "%2e%2e",
            "pve 01",
            "pve\0null",
            "pve\n01",
            "root@pam",
            "bad$char",
        ] {
            assert!(
                validate_strict_identifier(bad, "node").is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        assert_eq!(parse_and_validate_vmid_str("100").unwrap(), 100);
        assert_eq!(parse_and_validate_vmid_str("999999999").unwrap(), 999999999);
        for bad_vmid in ["", "99", "0", "-100", "+100", "100a", "1000000000", ".."] {
            assert!(
                parse_and_validate_vmid_str(bad_vmid).is_err(),
                "expected vmid '{bad_vmid}' to fail"
            );
        }
    }

    #[test]
    fn s2_client_ip_and_xfp_ignore_untrusted_peers_and_walk_xff_right_to_left() {
        let untrusted: Vec<IpNet> = Vec::new();
        let trusted = vec![
            IpNet::from_str("127.0.0.1/32").unwrap(),
            IpNet::from_str("10.0.0.0/8").unwrap(),
        ];

        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.42"));
        hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https"));

        // Untrusted peer (even 127.0.0.1 when trusted_proxies is empty!) ignores XFF & XFP
        let loopback = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            resolve_client_ip(&hdrs, loopback, &untrusted),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(!is_https_request(&hdrs, loopback, &untrusted, false));

        // Trusted peer honors XFP and walks XFF right-to-left skipping trusted proxies
        assert!(is_https_request(&hdrs, loopback, &trusted, false));
        assert_eq!(
            resolve_client_ip(&hdrs, loopback, &trusted),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );

        // Attacker prepends spoofed 127.0.0.1 + garbage; proxy appends real IP + inner trusted hop
        let mut chain_hdrs = HeaderMap::new();
        chain_hdrs.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, garbage, 203.0.113.55, 10.1.2.3"),
        );
        assert_eq!(
            resolve_client_ip(&chain_hdrs, loopback, &trusted),
            "203.0.113.55".parse::<IpAddr>().unwrap()
        );

        // Pure garbage XFF falls back safely to direct peer IP
        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert("x-forwarded-for", HeaderValue::from_static("unknown, bad"));
        assert_eq!(
            resolve_client_ip(&bad_hdrs, loopback, &trusted),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // Direct TLS always returns secure=true regardless of XFP
        let mut downgrade_hdrs = HeaderMap::new();
        downgrade_hdrs.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert!(is_https_request(&downgrade_hdrs, loopback, &trusted, true));
    }

    #[test]
    fn s2_audit_events_emit_structured_fields_and_redact_all_secrets() {
        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            let ip: IpAddr = "198.51.100.9".parse().unwrap();
            emit_auth_ok(ip, "root@pam", "passthrough", true);
            emit_auth_fail(
                ip,
                "ops@pve\npassword=SuperSecret99",
                "PVEAPIToken=root@pam!p=SecretTok123",
            );
            emit_auth_lockout(ip, "ops@pve", 900);
        });

        let output = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("event=\"AUTH_OK\""));
        assert!(output.contains("event=\"AUTH_FAIL\""));
        assert!(output.contains("event=\"AUTH_LOCKOUT\""));
        assert!(output.contains("198.51.100.9"));
        assert!(!output.contains("SuperSecret99"));
        assert!(!output.contains("SecretTok123"));
    }

    #[test]
    fn s2_owasp_headers_overwrite_without_duplication_and_scope_hsts_to_https() {
        let mut resp = Response::new(axum::body::Body::empty());
        resp.headers_mut()
            .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        apply_owasp_security_headers(&mut resp, false);
        assert_eq!(
            resp.headers()
                .get_all(X_CONTENT_TYPE_OPTIONS)
                .iter()
                .count(),
            1
        );
        assert_eq!(
            resp.headers()
                .get(CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            CSP_HEADER_VALUE
        );
        assert_eq!(
            resp.headers()
                .get(X_FRAME_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "SAMEORIGIN"
        );
        assert_eq!(
            resp.headers()
                .get(REFERRER_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            "strict-origin-when-cross-origin"
        );
        assert!(resp.headers().get(STRICT_TRANSPORT_SECURITY).is_none());

        apply_owasp_security_headers(&mut resp, true);
        assert_eq!(
            resp.headers()
                .get(STRICT_TRANSPORT_SECURITY)
                .unwrap()
                .to_str()
                .unwrap(),
            HSTS_HEADER_VALUE
        );
    }

    #[test]
    fn s3_xfp_uses_rightmost_hop_double_encoded_traversal_blocked_and_unicode_audit_scrubbed() {
        let trusted = vec!["127.0.0.1/32".parse::<IpNet>().unwrap()];
        let loopback = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // S3-F08: Spoofed client "https, http" must read rightmost trusted hop ("http" -> false)
        let mut spoof_https = HeaderMap::new();
        spoof_https.insert("x-forwarded-proto", HeaderValue::from_static("https, http"));
        assert!(!is_https_request(&spoof_https, loopback, &trusted, false));

        // Trusted proxy appended "https" after client's "http" -> rightmost is "https" -> true
        let mut real_https = HeaderMap::new();
        real_https.insert("x-forwarded-proto", HeaderValue::from_static("http, https"));
        assert!(is_https_request(&real_https, loopback, &trusted, false));

        // S3-F06: double-encoded traversal & null bytes rejected
        for bad_path in [
            "/api/nodes/%252e%252e/status",
            "/api/nodes/pve1%252f..%252fetc",
            "/api/nodes/pve1%255c..%255cetc",
            "/api/nodes/pve1%2500",
        ] {
            assert!(
                validate_raw_api_uri_path(bad_path).is_err(),
                "expected double-encoded path '{bad_path}' to be rejected"
            );
        }

        // S3-F06: malformed ?cluster= query validated strictly
        assert!(validate_cluster_query_if_present(Some("cluster=prod-dc1")).is_ok());
        assert!(validate_cluster_query_if_present(Some("cluster=../evil")).is_err());
        assert!(validate_cluster_query_if_present(Some("cluster=%252e%252e")).is_err());
        assert!(validate_cluster_query_if_present(Some("cluster=%FF%FE")).is_err());

        // S3-F08: Unicode line separators & BiDi overrides stripped from audit fields
        let dirty = "root\u{2028}injected\u{202e}spoof\u{2066}ok";
        let clean = sanitize_audit_field(dirty);
        assert!(!clean.contains('\u{2028}'));
        assert!(!clean.contains('\u{202e}'));
        assert!(!clean.contains('\u{2066}'));
        assert!(clean.contains("root"));
    }

    #[test]
    fn r2_direct_loopback_peer_and_xff_spoofing_protection() {
        assert!(!is_direct_loopback_peer(None));
        assert!(is_direct_loopback_peer(Some("127.0.0.1".parse().unwrap())));
        assert!(is_direct_loopback_peer(Some("::1".parse().unwrap())));
        assert!(is_direct_loopback_peer(Some(
            "::ffff:127.0.0.1".parse().unwrap()
        )));
        assert!(!is_direct_loopback_peer(Some("10.0.0.5".parse().unwrap())));
        assert!(!is_direct_loopback_peer(Some(
            "198.51.100.7".parse().unwrap()
        )));

        // Even when 10.0.0.5 is a configured trusted proxy, a spoofed X-Forwarded-For: 127.0.0.1
        // MUST NEVER yield a loopback client IP.
        let trusted = vec!["10.0.0.0/8".parse::<IpNet>().unwrap()];
        let proxy_peer = Some("10.0.0.5".parse::<IpAddr>().unwrap());
        let mut spoof = HeaderMap::new();
        spoof.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        spoof.insert("x-real-ip", HeaderValue::from_static("127.0.0.1"));
        spoof.insert("forwarded", HeaderValue::from_static("for=127.0.0.1"));
        let resolved = resolve_client_ip(&spoof, proxy_peer, &trusted);
        assert!(
            !resolved.is_loopback(),
            "non-loopback proxy must never resolve XFF 127.0.0.1 to loopback, got {resolved}"
        );
        assert_eq!(resolved, "10.0.0.5".parse::<IpAddr>().unwrap());

        // Quadruple-encoded traversal is also blocked
        assert!(validate_raw_api_uri_path("/api/nodes/%2525252e%2525252e/status").is_err());
    }

    #[test]
    fn cloudflare_connecting_ip_precedence_and_loopback_proxy_guard() {
        let loopback = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let trusted_loopback = vec!["127.0.0.1/32".parse::<IpNet>().unwrap()];
        let trusted_private = vec!["10.0.0.0/8".parse::<IpNet>().unwrap()];

        let mut cf_hdrs = HeaderMap::new();
        cf_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.77"));
        cf_hdrs.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.10, 127.0.0.1"),
        );

        // Untrusted peer ignores CF-Connecting-IP and XFF completely
        assert_eq!(
            resolve_client_ip(&cf_hdrs, loopback, &[]),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // Trusted loopback tunnel/proxy prefers CF-Connecting-IP over X-Forwarded-For
        assert_eq!(
            resolve_client_ip(&cf_hdrs, loopback, &trusted_loopback),
            "203.0.113.77".parse::<IpAddr>().unwrap()
        );

        // Duplicate or malformed CF-Connecting-IP falls back safely to X-Forwarded-For
        let mut dup_cf = HeaderMap::new();
        dup_cf.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.77"));
        dup_cf.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.78"));
        dup_cf.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.10"));
        assert_eq!(
            resolve_client_ip(&dup_cf, loopback, &trusted_loopback),
            "198.51.100.10".parse::<IpAddr>().unwrap()
        );

        let mut bad_cf = HeaderMap::new();
        bad_cf.insert("cf-connecting-ip", HeaderValue::from_static("not-an-ip"));
        bad_cf.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.11"));
        assert_eq!(
            resolve_client_ip(&bad_cf, loopback, &trusted_loopback),
            "198.51.100.11".parse::<IpAddr>().unwrap()
        );

        // A non-loopback trusted proxy can NEVER spoof loopback via CF-Connecting-IP
        let proxy_ip: IpAddr = "10.0.0.5".parse().unwrap();
        let proxy_peer = Some(proxy_ip);
        let mut spoof_cf = HeaderMap::new();
        spoof_cf.insert("cf-connecting-ip", HeaderValue::from_static("127.0.0.1"));
        let resolved = resolve_client_ip(&spoof_cf, proxy_peer, &trusted_private);
        assert_eq!(resolved, proxy_ip);
        assert!(!resolved.is_loopback());
    }
}
