//! Stage M1: Authenticated Streamable HTTP `/mcp` Transport & Panel UI `/api/mcp/tokens` API.
//!
//! Security invariants:
//! - `/mcp` strictly requires `Authorization: Bearer pvep_<id8>_<secret43>`.
//! - `/mcp` NEVER accepts `Cookie: pve_panel_sid=...` and NEVER auto-mints Appliance Mode sessions.
//! - Invalid/missing/revoked/expired Bearer tokens return HTTP 401 with
//!   `WWW-Authenticate: Bearer realm="pve-panel-mcp"`, emit `MCP_AUTH_FAIL`, and increment
//!   `LoginJail` failure counters (returning HTTP 429 + `Retry-After` on threshold).
//! - `/api/mcp/tokens*` uses `RequirePanelSession` (`pve_panel_sid` + `X-Panel-CSRF` + Origin).

use crate::auth::{AuthManager, RequirePanelSession};
use crate::error::AppError;
use crate::mcp::tokens::{CreateMcpTokenParams, McpScope, McpTokenStore};
use crate::mcp::{
    DispatchOutcome, MAX_MCP_FRAME_BYTES, MCP_PROTOCOL_VERSION_COMPAT,
    MCP_PROTOCOL_VERSION_PRIMARY, McpCallerContext, McpServer, is_supported_protocol_version,
};
use crate::security::{
    emit_auth_lockout, emit_mcp_auth_fail, emit_mcp_auth_ok, extract_peer_ip_from_extensions,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRef, FromRequestParts, Path, State};
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, RETRY_AFTER,
    WWW_AUTHENTICATE,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::stream;
use serde::Deserialize;
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const MCP_PROTOCOL_VERSION_HEADER: HeaderName = HeaderName::from_static("mcp-protocol-version");
const X_ACCEL_BUFFERING_HEADER: HeaderName = HeaderName::from_static("x-accel-buffering");
const WWW_AUTH_MCP_BEARER: &str = "Bearer realm=\"pve-panel-mcp\"";
const MAX_TOKEN_CREATE_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct McpHttpState {
    pub server: Arc<McpServer>,
    pub auth: Arc<AuthManager>,
    pub tokens: Arc<McpTokenStore>,
}

impl FromRef<McpHttpState> for Arc<AuthManager> {
    fn from_ref(state: &McpHttpState) -> Self {
        Arc::clone(&state.auth)
    }
}

struct PeerIp(Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(extract_peer_ip_from_extensions(&parts.extensions)))
    }
}

pub fn mcp_http_router() -> Router<McpHttpState> {
    let mcp_endpoint = Router::new()
        .route(
            "/mcp",
            post(handle_mcp_post)
                .get(handle_mcp_get)
                .delete(handle_mcp_delete),
        )
        .layer(DefaultBodyLimit::max(MAX_MCP_FRAME_BYTES));

    let token_ui_routes = Router::new()
        .route(
            "/api/mcp/tokens",
            get(handle_api_tokens_list).post(handle_api_tokens_create),
        )
        .route("/api/mcp/tokens/{id}", delete(handle_api_tokens_revoke))
        .layer(DefaultBodyLimit::max(MAX_TOKEN_CREATE_BODY_BYTES));

    Router::new().merge(mcp_endpoint).merge(token_ui_routes)
}

fn mcp_error_json(code: &'static str, message: impl Into<String>) -> serde_json::Value {
    serde_json::json!({
        "code": code,
        "message": message.into(),
    })
}

fn unauthorized_mcp_response(message: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(mcp_error_json("UNAUTHORIZED", message)),
    )
        .into_response();
    resp.headers_mut().insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(WWW_AUTH_MCP_BEARER),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn rate_limited_mcp_response(retry_after_secs: u64) -> Response {
    let secs = retry_after_secs.max(1);
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(mcp_error_json(
            "RATE_LIMITED",
            format!("Too many failed MCP authentication attempts. Retry after {secs}s."),
        )),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn extract_bearer_header(headers: &HeaderMap) -> Result<&str, (&'static str, &'static str)> {
    let mut iter = headers.get_all(AUTHORIZATION).iter();
    let Some(first) = iter.next() else {
        return Err((
            "missing_authorization_header",
            "Missing Authorization: Bearer <token> header for MCP endpoint",
        ));
    };
    if iter.next().is_some() {
        return Err((
            "duplicate_authorization_header",
            "Duplicate Authorization headers are not permitted",
        ));
    }
    let Ok(raw) = first.to_str() else {
        return Err((
            "malformed_authorization_header",
            "Authorization header must be valid ASCII",
        ));
    };
    let trimmed = raw.trim();
    if trimmed.len() < 8 {
        return Err((
            "malformed_authorization_header",
            "Authorization header must use Bearer scheme",
        ));
    }
    let (scheme, rest) = trimmed.split_at(7);
    if !scheme.eq_ignore_ascii_case("bearer ") {
        return Err((
            "unsupported_auth_scheme",
            "Authorization header must use Bearer scheme",
        ));
    }
    let token = rest.trim();
    if token.is_empty() {
        return Err((
            "empty_bearer_token",
            "Authorization Bearer token cannot be empty",
        ));
    }
    Ok(token)
}

/// Strictly authenticates `/mcp` via `Authorization: Bearer pvep_<id8>_<secret43>`.
/// Explicitly ignores `Cookie: pve_panel_sid=...` and Appliance Mode tokens.
#[allow(clippy::result_large_err)]
fn authenticate_mcp_bearer(
    state: &McpHttpState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> Result<McpCallerContext, Response> {
    let (client_ip, _secure) = state.auth.resolve_request_security(headers, peer_ip);
    if let Err(retry_after) = state.auth.jail.check_allowed_with_peer(client_ip, peer_ip) {
        return Err(rate_limited_mcp_response(retry_after));
    }

    let raw_token = match extract_bearer_header(headers) {
        Ok(tok) => tok,
        Err((reason, msg)) => {
            emit_mcp_auth_fail(client_ip, reason);
            if let Some(retry_after) = state.auth.jail.record_failure_with_peer(client_ip, peer_ip)
            {
                emit_auth_lockout(client_ip, "mcp-bearer", retry_after);
                return Err(rate_limited_mcp_response(retry_after));
            }
            return Err(unauthorized_mcp_response(msg));
        }
    };

    match state.tokens.verify_bearer(raw_token) {
        Ok(verified) => {
            state.auth.jail.record_success(client_ip);
            emit_mcp_auth_ok(client_ip, &verified.id, verified.scope.as_str());
            Ok(McpCallerContext {
                caller_id: verified.id,
                scope: verified.scope,
                allowed_clusters: verified.allowed_clusters,
                pinned_cluster_id: None,
                transport: "http",
                client_ip: Some(client_ip),
            })
        }
        Err(err) => {
            emit_mcp_auth_fail(client_ip, err.reason_code());
            if let Some(retry_after) = state.auth.jail.record_failure_with_peer(client_ip, peer_ip)
            {
                emit_auth_lockout(client_ip, "mcp-bearer", retry_after);
                return Err(rate_limited_mcp_response(retry_after));
            }
            Err(unauthorized_mcp_response(err.message()))
        }
    }
}

#[allow(clippy::result_large_err)]
fn validate_protocol_version_header(headers: &HeaderMap) -> Result<&'static str, Response> {
    let Some(val) = headers.get(&MCP_PROTOCOL_VERSION_HEADER) else {
        return Ok(MCP_PROTOCOL_VERSION_PRIMARY);
    };
    let Ok(s) = val.to_str() else {
        return Err(AppError::BadRequest(
            "Invalid Mcp-Protocol-Version header encoding".to_string(),
        )
        .into_response());
    };
    if !is_supported_protocol_version(s) {
        return Err(AppError::BadRequest(format!(
            "Unsupported Mcp-Protocol-Version '{s}'; supported versions: {MCP_PROTOCOL_VERSION_PRIMARY}, {MCP_PROTOCOL_VERSION_COMPAT}"
        ))
        .into_response());
    }
    if s.trim() == MCP_PROTOCOL_VERSION_COMPAT {
        Ok(MCP_PROTOCOL_VERSION_COMPAT)
    } else {
        Ok(MCP_PROTOCOL_VERSION_PRIMARY)
    }
}

fn client_prefers_sse(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    lower.contains("text/event-stream") && !lower.contains("application/json")
}

fn accept_wants_sse(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

fn attach_protocol_header(resp: &mut Response, version: &'static str) {
    resp.headers_mut().insert(
        MCP_PROTOCOL_VERSION_HEADER,
        HeaderValue::from_static(version),
    );
}

#[allow(clippy::result_large_err)]
fn verify_mcp_origin(
    state: &McpHttpState,
    headers: &HeaderMap,
    uri: &Uri,
    peer_ip: Option<IpAddr>,
) -> Result<(), Response> {
    if let Err(err) =
        state
            .auth
            .verify_request_origin(headers, uri.authority().map(|a| a.as_str()), peer_ip)
    {
        let mut resp = err.into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Err(resp);
    }
    Ok(())
}

async fn handle_mcp_post(
    State(state): State<McpHttpState>,
    PeerIp(peer_ip): PeerIp,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = verify_mcp_origin(&state, &headers, &uri, peer_ip) {
        return resp;
    }

    let caller = match authenticate_mcp_bearer(&state, &headers, peer_ip) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let header_version = match validate_protocol_version_header(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if let Some(ct) = headers.get(CONTENT_TYPE) {
        let Ok(ct_str) = ct.to_str() else {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(mcp_error_json(
                    "UNSUPPORTED_MEDIA_TYPE",
                    "Content-Type header must be valid ASCII",
                )),
            )
                .into_response();
        };
        let media = ct_str
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !media.is_empty() && media != "application/json" {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(mcp_error_json(
                    "UNSUPPORTED_MEDIA_TYPE",
                    "MCP POST endpoint requires Content-Type: application/json",
                )),
            )
                .into_response();
        }
    }

    if body.len() > MAX_MCP_FRAME_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(mcp_error_json(
                "PAYLOAD_TOO_LARGE",
                format!("MCP JSON-RPC payload exceeds maximum size ({MAX_MCP_FRAME_BYTES} bytes)"),
            )),
        )
            .into_response();
    }

    match state.server.dispatch_raw_json(&caller, &body).await {
        DispatchOutcome::NotificationOnly => {
            let mut resp = StatusCode::ACCEPTED.into_response();
            attach_protocol_header(&mut resp, header_version);
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        DispatchOutcome::Single {
            response,
            protocol_version,
        } => {
            let ver = if headers.contains_key(&MCP_PROTOCOL_VERSION_HEADER) {
                header_version
            } else {
                protocol_version
            };
            render_mcp_payload(response, ver, client_prefers_sse(&headers))
        }
        DispatchOutcome::Batch {
            responses,
            protocol_version,
        } => {
            let ver = if headers.contains_key(&MCP_PROTOCOL_VERSION_HEADER) {
                header_version
            } else {
                protocol_version
            };
            render_mcp_payload(responses, ver, client_prefers_sse(&headers))
        }
    }
}

fn render_mcp_payload(
    payload: impl serde::Serialize,
    protocol_version: &'static str,
    as_sse: bool,
) -> Response {
    if as_sse {
        let json_str = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
        let event = Event::default().event("message").data(json_str);
        let sse = Sse::new(stream::iter([Ok::<Event, Infallible>(event)]));
        let mut resp = sse.into_response();
        attach_protocol_header(&mut resp, protocol_version);
        resp.headers_mut()
            .insert(X_ACCEL_BUFFERING_HEADER, HeaderValue::from_static("no"));
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        resp
    } else {
        let mut resp = (StatusCode::OK, Json(payload)).into_response();
        attach_protocol_header(&mut resp, protocol_version);
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }
}

async fn handle_mcp_get(
    State(state): State<McpHttpState>,
    PeerIp(peer_ip): PeerIp,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_mcp_origin(&state, &headers, &uri, peer_ip) {
        return resp;
    }

    let caller = match authenticate_mcp_bearer(&state, &headers, peer_ip) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let header_version = match validate_protocol_version_header(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if accept_wants_sse(&headers) {
        let ready_data = serde_json::json!({
            "type": "ready",
            "server": "pve-panel",
            "version": env!("CARGO_PKG_VERSION"),
            "scope": caller.scope.as_str(),
        })
        .to_string();
        let initial = stream::iter([Ok::<Event, Infallible>(
            Event::default().event("ready").data(ready_data),
        )]);
        let pending = stream::pending::<Result<Event, Infallible>>();
        let combined = futures_util::StreamExt::chain(initial, pending);
        let sse = Sse::new(combined).keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keepalive"),
        );
        let mut resp = sse.into_response();
        attach_protocol_header(&mut resp, header_version);
        resp.headers_mut()
            .insert(X_ACCEL_BUFFERING_HEADER, HeaderValue::from_static("no"));
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return resp;
    }

    let descriptor = serde_json::json!({
        "serverInfo": {
            "name": "pve-panel",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "protocolVersion": header_version,
        "supportedProtocolVersions": [MCP_PROTOCOL_VERSION_PRIMARY, MCP_PROTOCOL_VERSION_COMPAT],
        "transport": "streamable-http",
        "scope": caller.scope.as_str(),
        "read_only": caller.scope == McpScope::Read,
        "allowed_clusters": caller.allowed_clusters,
    });
    let mut resp = (StatusCode::OK, Json(descriptor)).into_response();
    attach_protocol_header(&mut resp, header_version);
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn handle_mcp_delete(
    State(state): State<McpHttpState>,
    PeerIp(peer_ip): PeerIp,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_mcp_origin(&state, &headers, &uri, peer_ip) {
        return resp;
    }

    let _caller = match authenticate_mcp_bearer(&state, &headers, peer_ip) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let header_version = match validate_protocol_version_header(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_protocol_header(&mut resp, header_version);
    resp
}

// =============================================================================
// Panel UI MCP API Key Management Endpoints (`/api/mcp/tokens*`)
// Protected by `RequirePanelSession` (`pve_panel_sid` + `X-Panel-CSRF` + Origin)
// =============================================================================

#[derive(Debug, Deserialize)]
struct CreateMcpTokenRequest {
    name: String,
    scope: McpScope,
    #[serde(default)]
    expires_days: Option<u32>,
    #[serde(default)]
    allowed_clusters: Vec<String>,
}

async fn handle_api_tokens_list(
    State(state): State<McpHttpState>,
    _session: RequirePanelSession,
) -> Result<Response, AppError> {
    let tokens = state.tokens.list_tokens()?;
    let summary = state.tokens.summary_counts();
    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({
            "data": tokens,
            "summary": summary,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn handle_api_tokens_create(
    State(state): State<McpHttpState>,
    req_session: RequirePanelSession,
    body: Bytes,
) -> Result<Response, AppError> {
    if body.len() > MAX_TOKEN_CREATE_BODY_BYTES {
        return Err(AppError::BadRequest(
            "MCP token create payload too large".to_string(),
        ));
    }
    let payload: CreateMcpTokenRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::BadRequest(format!("Invalid MCP token payload: {e}")))?;

    let created = state.tokens.create_token(CreateMcpTokenParams {
        name: payload.name,
        scope: payload.scope,
        expires_days: payload.expires_days,
        allowed_clusters: payload.allowed_clusters,
        created_by: req_session.session.username,
    })?;

    tracing::info!(
        event = "MCP_TOKEN_CREATED",
        token_id = %created.metadata.id,
        scope = %created.metadata.scope.as_str(),
        created_by = %created.metadata.created_by,
        "created MCP API key via panel UI"
    );

    // Return plaintext token ONCE in HTTP response (never logged or persisted)
    let mut resp = (
        StatusCode::CREATED,
        Json(serde_json::json!({ "data": created })),
    )
        .into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn handle_api_tokens_revoke(
    State(state): State<McpHttpState>,
    req_session: RequirePanelSession,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let revoked = state.tokens.revoke_token(&id)?;
    tracing::info!(
        event = "MCP_TOKEN_REVOKED",
        token_id = %revoked.id,
        revoked_by = %req_session.session.username,
        "revoked MCP API key via panel UI"
    );
    let mut resp = (StatusCode::OK, Json(serde_json::json!({ "data": revoked }))).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}
