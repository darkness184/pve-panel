use crate::auth::session::{
    CSRF_HEADER_NAME, PanelSession, constant_time_eq, extract_session_cookie,
};
use crate::auth::{AuthManager, AuthMode};
use crate::config::{ApiTokenConfig, DEFAULT_WS_KEEPALIVE_SECS, MIN_WS_KEEPALIVE_SECS};
use crate::error::{AppError, sanitize_secrets};
use crate::pve::client::{PveClient, UpstreamAuth};
use crate::security::{validate_strict_identifier, validate_vmid as security_validate_vmid};
use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message as AxumWsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as UpstreamWsMessage;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

pub const WS_CLOSE_TICKET_REQUIRED: u16 = 4401;
pub const WS_CLOSE_UPSTREAM_ERROR: u16 = 4502;
pub const WS_UPSTREAM_TLS_TIMEOUT: Duration = crate::pve::client::OUTBOUND_TLS_HANDSHAKE_TIMEOUT;
pub const TERM_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(DEFAULT_WS_KEEPALIVE_SECS);
const TERM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HANDSHAKE_BUF_BYTES: usize = 4096;

#[derive(Clone)]
pub struct WsProxyState {
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub cluster_id: String,
    pub cluster_token: Option<ApiTokenConfig>,
    pub ws_keepalive: Duration,
}

impl WsProxyState {
    pub fn new(pve: Arc<PveClient>, auth: Arc<AuthManager>) -> Self {
        let cluster_id = auth.primary_cluster_id.clone();
        Self {
            pve,
            auth,
            cluster_id,
            cluster_token: None,
            ws_keepalive: TERM_KEEPALIVE_INTERVAL,
        }
    }

    pub fn for_cluster(
        cluster_id: String,
        cluster_token: Option<ApiTokenConfig>,
        pve: Arc<PveClient>,
        auth: Arc<AuthManager>,
        ws_keepalive: Duration,
    ) -> Self {
        Self {
            pve,
            auth,
            cluster_id,
            cluster_token,
            ws_keepalive: ws_keepalive.max(Duration::from_secs(MIN_WS_KEEPALIVE_SECS)),
        }
    }
}

pub fn ws_router() -> Router<WsProxyState> {
    Router::new()
        .route("/ws/qemu/{node}/{vmid}/vnc", get(handle_qemu_vnc_ws))
        .route("/ws/lxc/{node}/{vmid}/term", get(handle_lxc_term_ws))
        .route("/ws/node/{node}/term", get(handle_node_term_ws))
        .route("/ws/qemu/{node}/{vmid}/term", get(handle_qemu_term_ws))
}

#[derive(Debug, Default, Deserialize)]
struct WsUpgradeQuery {
    #[serde(default)]
    csrf: Option<String>,
    #[serde(default)]
    serial: Option<String>,
}

/// Proxmox `vncproxy` / `termproxy` response payload (defensive across PVE 6.x–9.x).
#[derive(Clone, Deserialize)]
pub struct VncProxyResponse {
    #[serde(deserialize_with = "deserialize_port")]
    pub port: u16,
    pub ticket: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub upid: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub cert: Option<String>,
    #[serde(flatten)]
    #[allow(dead_code)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl fmt::Debug for VncProxyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VncProxyResponse")
            .field("port", &self.port)
            .field("ticket", &"[REDACTED]")
            .field("user", &self.user)
            .field("upid", &self.upid)
            .finish()
    }
}

fn deserialize_port<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let n = crate::pve::serde_flex::flex_u64(deserializer)?;
    if n == 0 {
        return Err(serde::de::Error::custom("port must be greater than 0"));
    }
    u16::try_from(n).map_err(|_| serde::de::Error::custom(format!("port out of u16 range: {n}")))
}

/// Browser-to-Rust JSON control message for Bridge B (`pve-xtermjs` adapter).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum BrowserTermMessage {
    Input { data: String },
    Resize { cols: u16, rows: u16 },
    Ping,
}

/// Percent-encodes a Proxmox `vncticket` (all non-alphanumeric bytes) for `vncwebsocket` query use.
pub fn encode_vncticket(ticket: &str) -> String {
    utf8_percent_encode(ticket, NON_ALPHANUMERIC).to_string()
}

/// Formats the initial `pve-xtermjs` upstream authentication line `<user>:<ticket>\n`.
pub fn format_termproxy_auth_line(user: &str, ticket: &str) -> String {
    format!("{user}:{ticket}\n")
}

/// Encodes terminal input into Proxmox `pve-xtermjs` wire format `0:<utf8_byte_len>:<data>`.
/// CRITICAL: `<len>` is UTF-8 byte length (`str::len()`, equivalent to `as_bytes().len()`), NEVER char count.
pub fn encode_term_input(data: &str) -> String {
    let byte_len = data.len();
    format!("0:{byte_len}:{data}")
}

/// Encodes terminal resize into Proxmox `pve-xtermjs` wire format `1:<cols>:<rows>:`.
pub fn encode_term_resize(cols: u16, rows: u16) -> String {
    let safe_cols = cols.max(1);
    let safe_rows = rows.max(1);
    format!("1:{safe_cols}:{safe_rows}:")
}

/// Returns Proxmox `pve-xtermjs` keepalive frame (`"2"`), sent every 25s.
pub const fn encode_term_keepalive() -> &'static str {
    "2"
}

/// Parses a browser JSON frame and translates it to a Proxmox `pve-xtermjs` wire frame.
pub fn translate_browser_term_frame(raw_json: &str) -> Result<Option<String>, AppError> {
    let msg: BrowserTermMessage = serde_json::from_str(raw_json)
        .map_err(|e| AppError::BadRequest(format!("invalid terminal client frame: {e}")))?;
    match msg {
        BrowserTermMessage::Input { data } => {
            if data.is_empty() {
                Ok(None)
            } else {
                Ok(Some(encode_term_input(&data)))
            }
        }
        BrowserTermMessage::Resize { cols, rows } => Ok(Some(encode_term_resize(cols, rows))),
        BrowserTermMessage::Ping => Ok(Some(encode_term_keepalive().to_string())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeOutcome {
    NeedMoreBytes,
    Confirmed { remainder: Vec<u8> },
    Rejected(String),
}

/// Pure state machine for the Proxmox `termproxy` `"OK"` handshake response.
/// Handles exact `"OK"`, coalesced `"OK<banner>"`, and split `"O"` + `"K<banner>"` frames.
#[derive(Debug, Default)]
pub struct TermHandshakeMachine {
    buf: Vec<u8>,
    confirmed: bool,
}

impl TermHandshakeMachine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, chunk: &[u8]) -> HandshakeOutcome {
        if self.confirmed {
            return HandshakeOutcome::Confirmed {
                remainder: chunk.to_vec(),
            };
        }
        if chunk.is_empty() {
            return HandshakeOutcome::NeedMoreBytes;
        }
        if self.buf.len().saturating_add(chunk.len()) > MAX_HANDSHAKE_BUF_BYTES {
            return HandshakeOutcome::Rejected(
                "termproxy handshake exceeded maximum buffer size".to_string(),
            );
        }
        self.buf.extend_from_slice(chunk);

        if self.buf.len() == 1 {
            if self.buf[0] == b'O' {
                return HandshakeOutcome::NeedMoreBytes;
            }
            return HandshakeOutcome::Rejected(
                "termproxy handshake rejected by upstream".to_string(),
            );
        }

        if &self.buf[..2] == b"OK" {
            self.confirmed = true;
            let remainder = self.buf[2..].to_vec();
            self.buf.clear();
            HandshakeOutcome::Confirmed { remainder }
        } else {
            let preview = sanitize_ws_close_reason(&String::from_utf8_lossy(&self.buf));
            HandshakeOutcome::Rejected(if preview.is_empty() {
                "termproxy handshake failed".to_string()
            } else {
                format!("termproxy handshake failed: {preview}")
            })
        }
    }
}

/// Scrubs upstream secrets, strips control chars, and truncates safely to <= 120 UTF-8 bytes
/// so WebSocket CloseFrame reasons always satisfy RFC 6455's 123-byte payload limit.
pub fn sanitize_ws_close_reason(raw: &str) -> String {
    let scrubbed = sanitize_secrets(raw);
    let collapsed: String = scrubbed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = collapsed.trim();
    if trimmed.len() <= 120 {
        return trimmed.to_string();
    }
    let mut end = 120;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

#[derive(Clone, Debug)]
enum TermTarget {
    Node {
        node: String,
    },
    Lxc {
        node: String,
        vmid: u32,
    },
    QemuSerial {
        node: String,
        vmid: u32,
        serial: Option<String>,
    },
}

impl TermTarget {
    fn termproxy_path(&self) -> String {
        match self {
            Self::Node { node } => {
                format!("/api2/json/nodes/{}/termproxy", encode_path_segment(node))
            }
            Self::Lxc { node, vmid } => {
                format!(
                    "/api2/json/nodes/{}/lxc/{vmid}/termproxy",
                    encode_path_segment(node)
                )
            }
            Self::QemuSerial { node, vmid, .. } => {
                format!(
                    "/api2/json/nodes/{}/qemu/{vmid}/termproxy",
                    encode_path_segment(node)
                )
            }
        }
    }

    fn termproxy_form(&self) -> Vec<(String, String)> {
        match self {
            Self::QemuSerial {
                serial: Some(dev), ..
            } => vec![("serial".to_string(), dev.clone())],
            _ => Vec::new(),
        }
    }

    fn vncwebsocket_path(&self, port: u16, encoded_ticket: &str) -> String {
        match self {
            Self::Node { node } => format!(
                "/api2/json/nodes/{}/vncwebsocket?port={port}&vncticket={encoded_ticket}",
                encode_path_segment(node)
            ),
            Self::Lxc { node, vmid } => format!(
                "/api2/json/nodes/{}/lxc/{vmid}/vncwebsocket?port={port}&vncticket={encoded_ticket}",
                encode_path_segment(node)
            ),
            Self::QemuSerial { node, vmid, .. } => format!(
                "/api2/json/nodes/{}/qemu/{vmid}/vncwebsocket?port={port}&vncticket={encoded_ticket}",
                encode_path_segment(node)
            ),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Node { node } => format!("node/{node}"),
            Self::Lxc { node, vmid } => format!("lxc/{node}/{vmid}"),
            Self::QemuSerial { node, vmid, .. } => format!("qemu-serial/{node}/{vmid}"),
        }
    }
}

async fn handle_qemu_vnc_ws(
    State(state): State<WsProxyState>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<WsUpgradeQuery>,
    headers: HeaderMap,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    validate_strict_identifier(&node, "node")?;
    security_validate_vmid(vmid)?;
    let peer_ip = connect_info.map(|Extension(ci)| ci.0.ip());
    let session = verify_ws_upgrade(
        &state.auth,
        &headers,
        uri.authority().map(|a| a.as_str()),
        &query,
        peer_ip,
    )?;
    let upstream_auth = state.auth.upstream_auth_for_cluster(
        &state.cluster_id,
        state.cluster_token.as_ref(),
        &session,
    )?;

    Ok(ws.on_upgrade(move |socket| async move {
        run_qemu_vnc_bridge(state, node, vmid, upstream_auth, socket).await;
    }))
}

async fn handle_lxc_term_ws(
    State(state): State<WsProxyState>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<WsUpgradeQuery>,
    headers: HeaderMap,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    validate_strict_identifier(&node, "node")?;
    security_validate_vmid(vmid)?;
    let peer_ip = connect_info.map(|Extension(ci)| ci.0.ip());
    let session = verify_ws_upgrade(
        &state.auth,
        &headers,
        uri.authority().map(|a| a.as_str()),
        &query,
        peer_ip,
    )?;
    check_term_session_pre_upgrade(&state.auth, &state.cluster_id, &session)?;

    Ok(ws
        .max_message_size(256 * 1024)
        .on_upgrade(move |socket| async move {
            run_term_bridge(state, session, TermTarget::Lxc { node, vmid }, socket).await;
        }))
}

async fn handle_node_term_ws(
    State(state): State<WsProxyState>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(node): Path<String>,
    Query(query): Query<WsUpgradeQuery>,
    headers: HeaderMap,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    validate_strict_identifier(&node, "node")?;
    let peer_ip = connect_info.map(|Extension(ci)| ci.0.ip());
    let session = verify_ws_upgrade(
        &state.auth,
        &headers,
        uri.authority().map(|a| a.as_str()),
        &query,
        peer_ip,
    )?;
    check_term_session_pre_upgrade(&state.auth, &state.cluster_id, &session)?;

    Ok(ws
        .max_message_size(256 * 1024)
        .on_upgrade(move |socket| async move {
            run_term_bridge(state, session, TermTarget::Node { node }, socket).await;
        }))
}

async fn handle_qemu_term_ws(
    State(state): State<WsProxyState>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<WsUpgradeQuery>,
    headers: HeaderMap,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
    validate_strict_identifier(&node, "node")?;
    security_validate_vmid(vmid)?;
    let serial = validate_serial_param(query.serial.as_deref())?;
    let peer_ip = connect_info.map(|Extension(ci)| ci.0.ip());
    let session = verify_ws_upgrade(
        &state.auth,
        &headers,
        uri.authority().map(|a| a.as_str()),
        &query,
        peer_ip,
    )?;
    check_term_session_pre_upgrade(&state.auth, &state.cluster_id, &session)?;

    Ok(ws
        .max_message_size(256 * 1024)
        .on_upgrade(move |socket| async move {
            run_term_bridge(
                state,
                session,
                TermTarget::QemuSerial { node, vmid, serial },
                socket,
            )
            .await;
        }))
}

fn check_term_session_pre_upgrade(
    auth: &AuthManager,
    cluster_id: &str,
    session: &PanelSession,
) -> Result<(), AppError> {
    match auth.ticket_auth_for_cluster(cluster_id, session) {
        Ok(_) | Err(AppError::TicketRequired(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

fn verify_ws_upgrade(
    auth: &AuthManager,
    headers: &HeaderMap,
    uri_authority: Option<&str>,
    query: &WsUpgradeQuery,
    peer_ip: Option<IpAddr>,
) -> Result<PanelSession, AppError> {
    let sid = extract_session_cookie(headers)
        .ok_or_else(|| AppError::Unauthorized("Authentication required".to_string()))?;
    let session = auth
        .sessions
        .get_valid(&sid)
        .ok_or_else(|| AppError::Unauthorized("Session expired or invalid".to_string()))?;

    if auth.require_tfa && !session.tfa_verified {
        return Err(AppError::Forbidden(
            "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa)"
                .to_string(),
        ));
    }

    // Cross-Site WebSocket Hijacking protection: scheme-aware same-origin check
    // (or exact configured `--public-origins`), using HTTP/2 `:authority`, loopback host
    // binding, duplicate header rejection, and trusted proxy X-Forwarded-Proto.
    auth.verify_request_origin(headers, uri_authority, peer_ip)?;

    // Require valid panel CSRF token via X-Panel-CSRF header or ?csrf= query parameter.
    let provided_csrf = headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            query
                .csrf
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");

    if provided_csrf.is_empty()
        || !constant_time_eq(session.csrf_token.as_bytes(), provided_csrf.as_bytes())
    {
        return Err(AppError::CsrfInvalid);
    }

    Ok(session)
}

fn validate_serial_param(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if matches!(s, "serial0" | "serial1" | "serial2" | "serial3") {
        Ok(Some(s.to_string()))
    } else {
        Err(AppError::BadRequest(
            "invalid serial device; expected serial0..serial3".to_string(),
        ))
    }
}

fn encode_path_segment(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

async fn close_client_ws(socket: &mut WebSocket, code: u16, reason: &str) {
    let safe_reason = sanitize_ws_close_reason(reason);
    let _ = socket
        .send(AxumWsMessage::Close(Some(CloseFrame {
            code,
            reason: safe_reason.into(),
        })))
        .await;
    let _ = socket.close().await;
}

async fn run_qemu_vnc_bridge(
    state: WsProxyState,
    node: String,
    vmid: u32,
    upstream_auth: UpstreamAuth,
    mut client_ws: WebSocket,
) {
    let enc_node = encode_path_segment(&node);
    let vncproxy_path = format!("/api2/json/nodes/{enc_node}/qemu/{vmid}/vncproxy");
    let form = vec![("websocket".to_string(), "1".to_string())];

    let (base_url, proxy_resp) = match state
        .pve
        .post_form_json_pinned::<VncProxyResponse>(&vncproxy_path, &form, &upstream_auth)
        .await
    {
        Ok(ok) => ok,
        Err(err) => {
            tracing::warn!(
                node = %node,
                vmid = vmid,
                error = %err,
                "QEMU vncproxy handshake failed"
            );
            let code = if matches!(err, AppError::TicketRequired(_)) {
                WS_CLOSE_TICKET_REQUIRED
            } else {
                WS_CLOSE_UPSTREAM_ERROR
            };
            close_client_ws(&mut client_ws, code, &err.to_string()).await;
            return;
        }
    };

    let encoded_ticket = encode_vncticket(&proxy_resp.ticket);
    let ws_path = format!(
        "/api2/json/nodes/{enc_node}/qemu/{vmid}/vncwebsocket?port={}&vncticket={encoded_ticket}",
        proxy_resp.port
    );

    let upstream_ws = match state
        .pve
        .connect_ws_at_base(&base_url, &ws_path, &upstream_auth)
        .await
    {
        Ok(ws) => ws,
        Err(err) => {
            tracing::warn!(
                node = %node,
                vmid = vmid,
                error = %err,
                "QEMU vncwebsocket upstream connect failed"
            );
            close_client_ws(&mut client_ws, WS_CLOSE_UPSTREAM_ERROR, &err.to_string()).await;
            return;
        }
    };

    tracing::debug!(node = %node, vmid = vmid, "established QEMU noVNC bridge");
    pump_vnc_binary(client_ws, upstream_ws).await;
}

async fn pump_vnc_binary(
    mut client_ws: WebSocket,
    mut upstream_ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
) {
    loop {
        tokio::select! {
            client_item = client_ws.recv() => {
                match client_item {
                    Some(Ok(AxumWsMessage::Binary(data))) => {
                        if upstream_ws.send(UpstreamWsMessage::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Text(text))) => {
                        if upstream_ws.send(UpstreamWsMessage::Text(text.as_str().into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Ping(payload))) => {
                        if upstream_ws.send(UpstreamWsMessage::Ping(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Pong(payload))) => {
                        let _ = upstream_ws.send(UpstreamWsMessage::Pong(payload)).await;
                    }
                    Some(Ok(AxumWsMessage::Close(_))) | Some(Err(_)) | None => {
                        let _ = upstream_ws.send(UpstreamWsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            upstream_item = upstream_ws.next() => {
                match upstream_item {
                    Some(Ok(UpstreamWsMessage::Binary(data))) => {
                        if client_ws.send(AxumWsMessage::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(UpstreamWsMessage::Text(text))) => {
                        // noVNC expects binary RFB frames (ArrayBuffer)
                        let bytes = Bytes::copy_from_slice(text.as_bytes());
                        if client_ws.send(AxumWsMessage::Binary(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(UpstreamWsMessage::Ping(payload))) => {
                        if client_ws.send(AxumWsMessage::Ping(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(UpstreamWsMessage::Pong(payload))) => {
                        let _ = client_ws.send(AxumWsMessage::Pong(payload)).await;
                    }
                    Some(Ok(UpstreamWsMessage::Close(_))) | Some(Err(_)) | None => {
                        let _ = client_ws.send(AxumWsMessage::Close(None)).await;
                        break;
                    }
                    Some(Ok(UpstreamWsMessage::Frame(_))) => {}
                }
            }
        }
    }

    let _ = upstream_ws.close(None).await;
    let _ = client_ws.close().await;
}

async fn run_term_bridge(
    state: WsProxyState,
    session: PanelSession,
    target: TermTarget,
    mut client_ws: WebSocket,
) {
    let ticket_auth = match state
        .auth
        .ticket_auth_for_cluster(&state.cluster_id, &session)
    {
        Ok(auth) => auth,
        Err(AppError::TicketRequired(_)) => {
            close_client_ws(&mut client_ws, WS_CLOSE_TICKET_REQUIRED, "TICKET_REQUIRED").await;
            return;
        }
        Err(err) => {
            close_client_ws(&mut client_ws, WS_CLOSE_TICKET_REQUIRED, &err.to_string()).await;
            return;
        }
    };

    let form = target.termproxy_form();
    let (base_url, proxy_resp) = match state
        .pve
        .post_form_json_pinned::<VncProxyResponse>(&target.termproxy_path(), &form, &ticket_auth)
        .await
    {
        Ok(ok) => ok,
        Err(err) => {
            tracing::warn!(
                target = %target.label(),
                cluster = %state.cluster_id,
                error = %err,
                "termproxy handshake failed"
            );
            if (matches!(state.auth.mode, AuthMode::Appliance { .. })
                || state.cluster_token.is_some())
                && matches!(
                    err,
                    AppError::UpstreamStatus {
                        status: StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN,
                        ..
                    }
                )
            {
                state
                    .auth
                    .sessions
                    .clear_cluster_ticket(&session.session_id, &state.cluster_id);
                close_client_ws(&mut client_ws, WS_CLOSE_TICKET_REQUIRED, "TICKET_REQUIRED").await;
                return;
            }
            close_client_ws(&mut client_ws, WS_CLOSE_UPSTREAM_ERROR, &err.to_string()).await;
            return;
        }
    };

    let encoded_ticket = encode_vncticket(&proxy_resp.ticket);
    let ws_path = target.vncwebsocket_path(proxy_resp.port, &encoded_ticket);
    let mut upstream_ws = match state
        .pve
        .connect_ws_at_base(&base_url, &ws_path, &ticket_auth)
        .await
    {
        Ok(ws) => ws,
        Err(err) => {
            tracing::warn!(
                target = %target.label(),
                error = %err,
                "termproxy vncwebsocket connect failed"
            );
            close_client_ws(&mut client_ws, WS_CLOSE_UPSTREAM_ERROR, &err.to_string()).await;
            return;
        }
    };

    let auth_user = if proxy_resp.user.trim().is_empty() {
        session
            .ticket_user_for_cluster(&state.cluster_id, Instant::now())
            .unwrap_or_else(|| session.username.clone())
    } else {
        proxy_resp.user.clone()
    };

    let auth_line = format_termproxy_auth_line(&auth_user, &proxy_resp.ticket);
    if upstream_ws
        .send(UpstreamWsMessage::Text(auth_line.into()))
        .await
        .is_err()
    {
        close_client_ws(
            &mut client_ws,
            WS_CLOSE_UPSTREAM_ERROR,
            "failed sending termproxy auth line",
        )
        .await;
        return;
    }

    // Wait for upstream `"OK"` confirmation, strip `"OK"`, and forward any coalesced banner bytes.
    let mut handshake = TermHandshakeMachine::new();
    let initial_banner = match tokio::time::timeout(TERM_HANDSHAKE_TIMEOUT, async {
        while let Some(item) = upstream_ws.next().await {
            match item {
                Ok(UpstreamWsMessage::Binary(bytes)) => match handshake.feed(&bytes) {
                    HandshakeOutcome::NeedMoreBytes => continue,
                    HandshakeOutcome::Confirmed { remainder } => return Ok(remainder),
                    HandshakeOutcome::Rejected(reason) => return Err(reason),
                },
                Ok(UpstreamWsMessage::Text(text)) => match handshake.feed(text.as_bytes()) {
                    HandshakeOutcome::NeedMoreBytes => continue,
                    HandshakeOutcome::Confirmed { remainder } => return Ok(remainder),
                    HandshakeOutcome::Rejected(reason) => return Err(reason),
                },
                Ok(UpstreamWsMessage::Ping(p)) => {
                    let _ = upstream_ws.send(UpstreamWsMessage::Pong(p)).await;
                }
                Ok(UpstreamWsMessage::Pong(_)) | Ok(UpstreamWsMessage::Frame(_)) => {}
                Ok(UpstreamWsMessage::Close(_)) | Err(_) => {
                    return Err("upstream closed during termproxy handshake".to_string());
                }
            }
        }
        Err("upstream ended before termproxy OK".to_string())
    })
    .await
    {
        Ok(Ok(remainder)) => remainder,
        Ok(Err(reason)) => {
            tracing::warn!(target = %target.label(), reason = %reason, "termproxy OK handshake failed");
            close_client_ws(&mut client_ws, WS_CLOSE_UPSTREAM_ERROR, &reason).await;
            let _ = upstream_ws.close(None).await;
            return;
        }
        Err(_) => {
            close_client_ws(
                &mut client_ws,
                WS_CLOSE_UPSTREAM_ERROR,
                "termproxy handshake timed out",
            )
            .await;
            let _ = upstream_ws.close(None).await;
            return;
        }
    };

    if !initial_banner.is_empty()
        && client_ws
            .send(AxumWsMessage::Binary(Bytes::from(initial_banner)))
            .await
            .is_err()
    {
        let _ = upstream_ws.close(None).await;
        return;
    }

    tracing::debug!(target = %target.label(), "established pve-xtermjs adapter bridge");

    let keepalive_interval = state
        .ws_keepalive
        .max(Duration::from_secs(MIN_WS_KEEPALIVE_SECS));
    let mut keepalive = tokio::time::interval(keepalive_interval);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so keepalive "2" fires after each configured interval.
    keepalive.tick().await;

    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if upstream_ws
                    .send(UpstreamWsMessage::Text(encode_term_keepalive().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            client_item = client_ws.recv() => {
                match client_item {
                    Some(Ok(AxumWsMessage::Text(text))) => {
                        match translate_browser_term_frame(text.as_str()) {
                            Ok(Some(framed)) => {
                                if upstream_ws
                                    .send(UpstreamWsMessage::Text(framed.into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                tracing::debug!(error = %err, "ignoring malformed browser terminal frame");
                            }
                        }
                    }
                    Some(Ok(AxumWsMessage::Binary(bytes))) => {
                        if let Ok(text) = std::str::from_utf8(&bytes)
                            && let Ok(Some(framed)) = translate_browser_term_frame(text)
                            && upstream_ws
                                .send(UpstreamWsMessage::Text(framed.into()))
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMessage::Ping(p))) => {
                        let _ = upstream_ws.send(UpstreamWsMessage::Ping(p)).await;
                    }
                    Some(Ok(AxumWsMessage::Pong(p))) => {
                        let _ = upstream_ws.send(UpstreamWsMessage::Pong(p)).await;
                    }
                    Some(Ok(AxumWsMessage::Close(_))) | Some(Err(_)) | None => {
                        let _ = upstream_ws.send(UpstreamWsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            upstream_item = upstream_ws.next() => {
                match upstream_item {
                    Some(Ok(UpstreamWsMessage::Binary(data))) => {
                        if client_ws.send(AxumWsMessage::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(UpstreamWsMessage::Text(text))) => {
                        let bytes = Bytes::copy_from_slice(text.as_bytes());
                        if client_ws.send(AxumWsMessage::Binary(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(UpstreamWsMessage::Ping(p))) => {
                        if client_ws.send(AxumWsMessage::Ping(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(UpstreamWsMessage::Pong(p))) => {
                        let _ = client_ws.send(AxumWsMessage::Pong(p)).await;
                    }
                    Some(Ok(UpstreamWsMessage::Close(_))) | Some(Err(_)) | None => {
                        let _ = client_ws.send(AxumWsMessage::Close(None)).await;
                        break;
                    }
                    Some(Ok(UpstreamWsMessage::Frame(_))) => {}
                }
            }
        }
    }

    let _ = upstream_ws.close(None).await;
    let _ = client_ws.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::routes::auth_router;
    use crate::auth::session::{CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use crate::config::{ApiTokenConfig, AppConfig, CliArgs};
    use crate::pve::client::PveClientOptions;
    use crate::pve::mock::{
        DEFAULT_MOCK_PASSWORD, DEFAULT_MOCK_TOKEN, DEFAULT_MOCK_USER, MockPveCluster,
    };
    use clap::Parser;
    use tokio::net::TcpListener;
    use tokio::sync::RwLock;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::http::header::{COOKIE as WS_COOKIE, ORIGIN as WS_ORIGIN};

    #[test]
    fn utf8_input_framing_uses_byte_length_for_ascii_vietnamese_cjk_and_emoji() {
        assert_eq!(encode_term_input("uname -a\n"), "0:9:uname -a\n");

        // Vietnamese multibyte UTF-8: 19 chars, 22 bytes ('à' = 2B, 'ệ' = 3B)
        let vn = "Xin chào Việt Nam!\n";
        assert_eq!(vn.chars().count(), 19);
        assert_eq!(vn.len(), 22);
        assert_eq!(encode_term_input(vn), format!("0:22:{vn}"));

        // Emoji + regional indicator flags (4-byte UTF-8 scalars)
        let emoji = "🚀🔥🇻🇳💻";
        assert_eq!(emoji.chars().count(), 5);
        assert_eq!(emoji.len(), 20);
        assert_eq!(encode_term_input(emoji), format!("0:20:{emoji}"));

        // Mixed CJK + Vietnamese + colons inside payload
        let mixed = "0:fake:Chào 你好 🎉";
        assert_eq!(
            encode_term_input(mixed),
            format!("0:{}:{mixed}", mixed.len())
        );
    }

    #[test]
    fn resize_keepalive_and_browser_json_translation_work() {
        assert_eq!(encode_term_resize(120, 36), "1:120:36:");
        assert_eq!(encode_term_resize(0, 0), "1:1:1:");
        assert_eq!(encode_term_keepalive(), "2");
        assert_eq!(
            format_termproxy_auth_line("root@pam", "PVEVNC:123::abc/+=="),
            "root@pam:PVEVNC:123::abc/+==\n"
        );

        let inp = translate_browser_term_frame(r#"{"type":"input","data":"Xin chào 🚀"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(inp, "0:14:Xin chào 🚀");

        let empty = translate_browser_term_frame(r#"{"type":"input","data":""}"#).unwrap();
        assert!(empty.is_none());

        let rsz = translate_browser_term_frame(r#"{"type":"resize","cols":132,"rows":42}"#)
            .unwrap()
            .unwrap();
        assert_eq!(rsz, "1:132:42:");

        let ping = translate_browser_term_frame(r#"{"type":"ping"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(ping, "2");

        assert!(translate_browser_term_frame("not-json").is_err());
    }

    #[test]
    fn handshake_state_machine_strips_ok_across_exact_coalesced_and_split_frames() {
        // Exact "OK"
        let mut m1 = TermHandshakeMachine::new();
        assert_eq!(
            m1.feed(b"OK"),
            HandshakeOutcome::Confirmed {
                remainder: Vec::new()
            }
        );

        // Coalesced "OK" + banner
        let mut m2 = TermHandshakeMachine::new();
        assert_eq!(
            m2.feed(b"OKLinux pve-01\r\nroot@pve-01:~# "),
            HandshakeOutcome::Confirmed {
                remainder: b"Linux pve-01\r\nroot@pve-01:~# ".to_vec()
            }
        );

        // Split across two frames: "O" then "KWelcome\r\n"
        let mut m3 = TermHandshakeMachine::new();
        assert_eq!(m3.feed(b"O"), HandshakeOutcome::NeedMoreBytes);
        assert_eq!(
            m3.feed(b"KWelcome\r\n"),
            HandshakeOutcome::Confirmed {
                remainder: b"Welcome\r\n".to_vec()
            }
        );

        // Rejected upstream response
        let mut m4 = TermHandshakeMachine::new();
        assert!(matches!(
            m4.feed(b"ERR auth"),
            HandshakeOutcome::Rejected(_)
        ));

        // Oversize buffer rejected
        let mut m5 = TermHandshakeMachine::new();
        assert!(matches!(
            m5.feed(&vec![b'X'; MAX_HANDSHAKE_BUF_BYTES + 1]),
            HandshakeOutcome::Rejected(_)
        ));
    }

    #[test]
    fn vncticket_encoding_debug_redaction_and_close_reason_truncation() {
        let raw_ticket = "PVEVNC:6789ABCD::aB+c/d==";
        let encoded = encode_vncticket(raw_ticket);
        assert!(!encoded.contains(':'));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains('='));
        assert!(encoded.contains("%3A"));
        assert!(encoded.contains("%2B"));
        assert!(encoded.contains("%2F"));
        assert!(encoded.contains("%3D"));

        // VncProxyResponse accepts both numeric and string port and redacts ticket in Debug
        let from_str: VncProxyResponse =
            serde_json::from_value(serde_json::json!({"port": "5901", "ticket": raw_ticket}))
                .unwrap();
        assert_eq!(from_str.port, 5901);
        let dbg = format!("{from_str:?}");
        assert!(!dbg.contains("6789ABCD"));
        assert!(dbg.contains("[REDACTED]"));

        // Close reason scrubs secrets and stays <= 120 bytes on UTF-8 boundary
        let long_vn = format!(
            "PVEAPIToken=root@pam!a=secret {}",
            "Xin chào Việt Nam 🚀 ".repeat(12)
        );
        let safe = sanitize_ws_close_reason(&long_vn);
        assert!(!safe.contains("secret"));
        assert!(safe.len() <= 120);
        assert!(std::str::from_utf8(safe.as_bytes()).is_ok());
    }

    struct WsTestHarness {
        cluster: MockPveCluster,
        addr: std::net::SocketAddr,
        http: reqwest::Client,
        server_handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for WsTestHarness {
        fn drop(&mut self) {
            self.server_handle.abort();
        }
    }

    async fn spawn_ws_harness(token: Option<&str>) -> WsTestHarness {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
        let mut cfg =
            AppConfig::load_from_sources(&cli, &HashMap::new(), std::path::Path::new(".")).unwrap();
        cfg.pve_urls = cluster.urls();
        cfg.token = token.map(|t| ApiTokenConfig::parse(t).unwrap());

        let pve = Arc::new(
            PveClient::new(PveClientOptions {
                urls: cluster.urls(),
                insecure: true,
                use_system_proxy: false,
                ..Default::default()
            })
            .unwrap(),
        );
        let caps = Arc::new(RwLock::new(None));
        let auth = AuthManager::new(&cfg, Arc::clone(&pve), caps);

        let app = Router::new()
            .merge(auth_router().with_state(Arc::clone(&auth)))
            .merge(ws_router().with_state(WsProxyState::new(pve, auth)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();

        WsTestHarness {
            cluster,
            addr,
            http,
            server_handle,
        }
    }

    async fn login_mode_a(h: &WsTestHarness) -> (String, String) {
        let resp = h
            .http
            .post(format!("http://{}/api/auth/login", h.addr))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let cookie = resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let sid = cookie
            .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body: serde_json::Value = resp.json().await.unwrap();
        let csrf = body["csrf_token"].as_str().unwrap().to_string();
        (sid, csrf)
    }

    async fn fetch_appliance_session(h: &WsTestHarness) -> (String, String) {
        let resp = h
            .http
            .get(format!("http://{}/api/auth/status", h.addr))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let cookie = resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let sid = cookie
            .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["authenticated"], true);
        assert_eq!(body["has_ticket"], false);
        let csrf = body["csrf_token"].as_str().unwrap().to_string();
        (sid, csrf)
    }

    fn build_ws_req(
        addr: std::net::SocketAddr,
        path_and_query: &str,
        sid: Option<&str>,
        origin: Option<&str>,
    ) -> tokio_tungstenite::tungstenite::http::Request<()> {
        let url = format!("ws://{addr}{path_and_query}");
        let mut req = url.into_client_request().unwrap();
        if let Some(s) = sid {
            req.headers_mut().insert(
                WS_COOKIE,
                HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={s}")).unwrap(),
            );
        }
        if let Some(o) = origin {
            req.headers_mut()
                .insert(WS_ORIGIN, HeaderValue::from_str(o).unwrap());
        }
        req
    }

    async fn read_ws_bytes(
        ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
        min_bytes: usize,
    ) -> Vec<u8> {
        let mut acc = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while acc.len() < min_bytes {
                match ws.next().await {
                    Some(Ok(UpstreamWsMessage::Binary(b))) => acc.extend_from_slice(&b),
                    Some(Ok(UpstreamWsMessage::Text(t))) => acc.extend_from_slice(t.as_bytes()),
                    Some(Ok(UpstreamWsMessage::Ping(_))) | Some(Ok(UpstreamWsMessage::Pong(_))) => {
                    }
                    other => panic!("unexpected WS frame while reading {min_bytes}B: {other:?}"),
                }
            }
        })
        .await
        .expect("timed out reading WS bytes");
        acc
    }

    async fn read_term_until(
        ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
        needle: &str,
    ) -> String {
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !String::from_utf8_lossy(&buf).contains(needle) {
                match ws.next().await {
                    Some(Ok(UpstreamWsMessage::Binary(b))) => buf.extend_from_slice(&b),
                    Some(Ok(UpstreamWsMessage::Text(t))) => buf.extend_from_slice(t.as_bytes()),
                    Some(Ok(UpstreamWsMessage::Ping(_))) | Some(Ok(UpstreamWsMessage::Pong(_))) => {
                    }
                    other => panic!("WS closed before finding '{needle}': {other:?}"),
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for '{needle}'; got: {:?}",
                String::from_utf8_lossy(&buf)
            )
        });
        String::from_utf8_lossy(&buf).to_string()
    }

    #[tokio::test]
    async fn ws_routes_enforce_auth_csrf_origin_and_path_validation() {
        let h = spawn_ws_harness(None).await;

        // 1. Missing session cookie -> 401
        let unauth = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            "/ws/node/pve-01/term",
            None,
            None,
        ))
        .await;
        match unauth {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status(), 401);
            }
            other => panic!("expected HTTP 401, got {other:?}"),
        }

        let (sid, csrf) = login_mode_a(&h).await;

        // 2. Missing CSRF -> 403
        let no_csrf = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            "/ws/qemu/pve-01/100/vnc",
            Some(&sid),
            None,
        ))
        .await;
        match no_csrf {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status(), 403);
            }
            other => panic!("expected HTTP 403 without CSRF, got {other:?}"),
        }

        // 3. Wrong CSRF -> 403
        let bad_csrf = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            "/ws/node/pve-01/term?csrf=wrong-token",
            Some(&sid),
            None,
        ))
        .await;
        match bad_csrf {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status(), 403);
            }
            other => panic!("expected HTTP 403 with wrong CSRF, got {other:?}"),
        }

        // 4. Cross-origin Origin header -> 403 even with valid CSRF
        let cross_origin = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            Some("https://evil.example"),
        ))
        .await;
        match cross_origin {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status(), 403);
            }
            other => panic!("expected HTTP 403 on cross-origin WS, got {other:?}"),
        }

        // 5. Invalid serial param -> 400
        let bad_serial = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/qemu/pve-01/100/term?csrf={csrf}&serial=ttyS9"),
            Some(&sid),
            None,
        ))
        .await;
        match bad_serial {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status(), 400);
            }
            other => panic!("expected HTTP 400 on invalid serial param, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn appliance_mode_term_closes_with_4401_until_ticket_elevated_while_vnc_works() {
        let h = spawn_ws_harness(Some(DEFAULT_MOCK_TOKEN)).await;
        let (sid, csrf) = fetch_appliance_session(&h).await;

        // Node shell without elevated ticket -> upgrades & closes with 4401 TICKET_REQUIRED
        let (mut node_ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            Some(&format!("http://{}", h.addr)),
        ))
        .await
        .unwrap();
        let close_msg = tokio::time::timeout(Duration::from_secs(5), node_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match close_msg {
            UpstreamWsMessage::Close(Some(frame)) => {
                assert_eq!(u16::from(frame.code), WS_CLOSE_TICKET_REQUIRED);
                assert_eq!(frame.reason.as_str(), "TICKET_REQUIRED");
            }
            other => panic!("expected Close(4401, TICKET_REQUIRED), got {other:?}"),
        }

        // LXC console without elevated ticket -> also closes with 4401 TICKET_REQUIRED
        let (mut lxc_ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/lxc/pve-01/200/term?csrf={csrf}"),
            Some(&sid),
            None,
        ))
        .await
        .unwrap();
        let lxc_close = tokio::time::timeout(Duration::from_secs(5), lxc_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match lxc_close {
            UpstreamWsMessage::Close(Some(frame)) => {
                assert_eq!(u16::from(frame.code), WS_CLOSE_TICKET_REQUIRED);
                assert_eq!(frame.reason.as_str(), "TICKET_REQUIRED");
            }
            other => panic!("expected Close(4401, TICKET_REQUIRED) on LXC, got {other:?}"),
        }

        // QEMU VNC works immediately in Appliance Mode with API Token (no elevation required)
        let (mut vnc_ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/qemu/pve-01/100/vnc?csrf={csrf}"),
            Some(&sid),
            None,
        ))
        .await
        .unwrap();
        let greeting = read_ws_bytes(&mut vnc_ws, 12).await;
        assert_eq!(&greeting[..12], b"RFB 003.008\n");
        let _ = vnc_ws.close(None).await;

        // Elevate ticket via POST /api/auth/elevate-ticket with X-Panel-CSRF
        let elev_resp = h
            .http
            .post(format!("http://{}/api/auth/elevate-ticket", h.addr))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "username": DEFAULT_MOCK_USER,
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(elev_resp.status(), 200);

        // Retry Node shell -> succeeds, strips "OK", and delivers prompt!
        let (mut ok_ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            None,
        ))
        .await
        .unwrap();
        let banner = read_term_until(&mut ok_ws, "root@pve-01:~# ").await;
        assert!(!banner.starts_with("OK"));
        assert!(!banner.contains("PVEVNC:"));
        assert!(!banner.contains("PVEAuthCookie"));
        let _ = ok_ws.close(None).await;
    }

    #[tokio::test]
    async fn term_bridge_end_to_end_utf8_resize_and_all_three_term_targets() {
        let h = spawn_ws_harness(None).await;
        let (sid, csrf) = login_mode_a(&h).await;

        // 1. Node Shell: test OK stripping, resize framing, and multibyte Vietnamese/Emoji UTF-8!
        let (mut ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            None,
        ))
        .await
        .unwrap();

        let banner = read_term_until(&mut ws, "root@pve-01:~# ").await;
        assert!(!banner.starts_with("OK"), "leading OK must be stripped");
        assert!(!banner.contains("PVEVNC:"));

        ws.send(UpstreamWsMessage::Text(
            r#"{"type":"resize","cols":132,"rows":43}"#.into(),
        ))
        .await
        .unwrap();
        ws.send(UpstreamWsMessage::Text(
            r#"{"type":"input","data":"stty size\r"}"#.into(),
        ))
        .await
        .unwrap();
        let size_out = read_term_until(&mut ws, "43 132").await;
        assert!(size_out.contains("43 132"));

        ws.send(UpstreamWsMessage::Text(
            serde_json::json!({"type": "input", "data": "echo Xin chào Việt Nam 🚀\r"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let utf8_out = read_term_until(&mut ws, "Xin chào Việt Nam 🚀\r\n").await;
        assert!(utf8_out.contains("Xin chào Việt Nam 🚀"));
        let _ = ws.close(None).await;

        // 2. LXC Console (/ws/lxc/pve-01/200/term)
        let (mut lxc_ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/lxc/pve-01/200/term?csrf={csrf}"),
            Some(&sid),
            None,
        ))
        .await
        .unwrap();
        let lxc_banner = read_term_until(&mut lxc_ws, "root@edge-proxy:/# ").await;
        assert!(!lxc_banner.starts_with("OK"));
        let _ = lxc_ws.close(None).await;

        // 3. QEMU Serial Terminal (/ws/qemu/pve-01/100/term)
        let (mut qemu_ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/qemu/pve-01/100/term?csrf={csrf}&serial=serial0"),
            Some(&sid),
            None,
        ))
        .await
        .unwrap();
        let qemu_banner = read_term_until(&mut qemu_ws, "root@k8s-cp-01:~# ").await;
        assert!(!qemu_banner.starts_with("OK"));
        let _ = qemu_ws.close(None).await;
    }

    #[tokio::test]
    async fn novnc_bridge_end_to_end_rfb_handshake_framebuffer_and_key_events() {
        let h = spawn_ws_harness(None).await;
        let (sid, csrf) = login_mode_a(&h).await;

        let (mut ws, _) = tokio_tungstenite::connect_async(build_ws_req(
            h.addr,
            &format!("/ws/qemu/pve-01/100/vnc?csrf={csrf}"),
            Some(&sid),
            None,
        ))
        .await
        .unwrap();

        // 1. Server RFB 3.8 greeting
        let greeting = read_ws_bytes(&mut ws, 12).await;
        assert_eq!(&greeting[..12], b"RFB 003.008\n");

        // 2. Client version -> SecurityTypes [1, 1]
        ws.send(UpstreamWsMessage::Binary(Bytes::from_static(
            b"RFB 003.008\n",
        )))
        .await
        .unwrap();
        let sec = read_ws_bytes(&mut ws, 2).await;
        assert_eq!(&sec[..2], &[1, 1]);

        // 3. Select SecurityType::None (1) -> SecurityResult [0, 0, 0, 0]
        ws.send(UpstreamWsMessage::Binary(Bytes::from_static(&[1])))
            .await
            .unwrap();
        let sec_res = read_ws_bytes(&mut ws, 4).await;
        assert_eq!(&sec_res[..4], &[0, 0, 0, 0]);

        // 4. ClientInit (shared = 1) -> ServerInit (640x360 + name)
        ws.send(UpstreamWsMessage::Binary(Bytes::from_static(&[1])))
            .await
            .unwrap();
        let init = read_ws_bytes(&mut ws, 24).await;
        let width = u16::from_be_bytes([init[0], init[1]]);
        let height = u16::from_be_bytes([init[2], init[3]]);
        assert_eq!(width, 640);
        assert_eq!(height, 360);
        let name_len = u32::from_be_bytes([init[20], init[21], init[22], init[23]]) as usize;
        let name = String::from_utf8(init[24..24 + name_len].to_vec()).unwrap();
        assert!(name.contains("k8s-cp-01"));

        // 5. Request full FramebufferUpdate (incremental=0)
        let mut fbu_req = vec![3u8, 0];
        fbu_req.extend_from_slice(&0u16.to_be_bytes());
        fbu_req.extend_from_slice(&0u16.to_be_bytes());
        fbu_req.extend_from_slice(&640u16.to_be_bytes());
        fbu_req.extend_from_slice(&360u16.to_be_bytes());
        ws.send(UpstreamWsMessage::Binary(Bytes::from(fbu_req)))
            .await
            .unwrap();

        let expected_fbu_len = 4 + 12 + (640 * 360 * 4);
        let fbu = read_ws_bytes(&mut ws, expected_fbu_len).await;
        assert_eq!(fbu[0], 0); // FramebufferUpdate msg_type
        assert_eq!(u16::from_be_bytes([fbu[2], fbu[3]]), 1); // 1 rect

        // 6. Send incremental request + KeyEvent ('A' down & up) and verify incremental update & recorded key
        let mut inc_req = vec![3u8, 1, 0, 0, 0, 0];
        inc_req.extend_from_slice(&640u16.to_be_bytes());
        inc_req.extend_from_slice(&360u16.to_be_bytes());
        ws.send(UpstreamWsMessage::Binary(Bytes::from(inc_req)))
            .await
            .unwrap();

        let key_down = vec![4u8, 1, 0, 0, 0, 0, 0, b'A'];
        let key_up = vec![4u8, 0, 0, 0, 0, 0, 0, b'A'];
        ws.send(UpstreamWsMessage::Binary(Bytes::from(key_down)))
            .await
            .unwrap();
        ws.send(UpstreamWsMessage::Binary(Bytes::from(key_up)))
            .await
            .unwrap();

        // Expect an incremental FBU in response to the keystroke mutating the display
        let inc_fbu = read_ws_bytes(&mut ws, 16).await;
        assert_eq!(inc_fbu[0], 0);

        let recorded = h.cluster.state.recorded_vnc_keys(100);
        assert!(recorded.contains(&(u32::from(b'A'), true)));
        assert!(recorded.contains(&(u32::from(b'A'), false)));

        let _ = ws.close(None).await;
    }

    #[tokio::test]
    async fn stage9_ws_rejects_non_utf8_origin_and_invalid_vmid() {
        let h = spawn_ws_harness(None).await;
        let (sid, csrf) = login_mode_a(&h).await;

        // 1. Non-UTF-8 Origin header must fail closed with HTTP 403 (sent raw over TCP)
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = TcpStream::connect(h.addr).await.unwrap();
            let mut req_bytes = format!(
                "GET /ws/node/pve-01/term?csrf={csrf} HTTP/1.1\r\n\
                 Host: {}\r\n\
                 Cookie: {SESSION_COOKIE_NAME}={sid}\r\n\
                 Connection: Upgrade\r\n\
                 Upgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Origin: http://",
                h.addr
            )
            .into_bytes();
            req_bytes.extend_from_slice(&[0xff, 0xfe]);
            req_bytes.extend_from_slice(b"\r\n\r\n");
            stream.write_all(&req_bytes).await.unwrap();
            let mut resp_buf = vec![0u8; 512];
            let n = stream.read(&mut resp_buf).await.unwrap();
            let resp_text = String::from_utf8_lossy(&resp_buf[..n]);
            assert!(
                resp_text.starts_with("HTTP/1.1 403"),
                "expected HTTP 403 on non-UTF-8 Origin, got: {resp_text}"
            );
        }

        // 2. Invalid VMID (<100) rejected with 400
        let origin = format!("http://{}", h.addr);
        let bad_vmid_req = build_ws_req(
            h.addr,
            &format!("/ws/qemu/pve-01/99/vnc?csrf={csrf}"),
            Some(&sid),
            Some(&origin),
        );
        let err2 = tokio_tungstenite::connect_async(bad_vmid_req)
            .await
            .unwrap_err();
        match err2 {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            }
            other => panic!("expected HTTP 400 on vmid=99, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn s1_ws_allows_configured_public_origin_and_rejects_unlisted() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let cli = CliArgs::parse_from([
            "pve-panel",
            "--mock-pve",
            "--public-origins",
            "https://panel.example.com",
            "--ws-keepalive-secs",
            "12",
        ]);
        let mut cfg =
            AppConfig::load_from_sources(&cli, &HashMap::new(), std::path::Path::new(".")).unwrap();
        cfg.pve_urls = cluster.urls();

        let pve = Arc::new(
            PveClient::new(PveClientOptions {
                urls: cluster.urls(),
                insecure: true,
                use_system_proxy: false,
                ..Default::default()
            })
            .unwrap(),
        );
        let caps = Arc::new(RwLock::new(None));
        let auth = AuthManager::new(&cfg, Arc::clone(&pve), caps);
        let ws_state = WsProxyState::for_cluster(
            "default".to_string(),
            None,
            pve,
            Arc::clone(&auth),
            Duration::from_secs(cfg.ws_keepalive_secs),
        );
        assert_eq!(ws_state.ws_keepalive, Duration::from_secs(12));

        let app = Router::new()
            .merge(auth_router().with_state(Arc::clone(&auth)))
            .merge(ws_router().with_state(ws_state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let h = WsTestHarness {
            cluster,
            addr,
            http,
            server_handle,
        };
        let (sid, csrf) = login_mode_a(&h).await;

        // 1. Listed public origin is allowed on WS upgrade even when Host is 127.0.0.1:<ephemeral>
        let ok_req = build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            Some("https://panel.example.com"),
        );
        let (mut ws, resp) = tokio_tungstenite::connect_async(ok_req)
            .await
            .expect("configured public_origin must be allowed on WS upgrade");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let _ = ws.close(None).await;

        // 2. Unlisted foreign origin is still rejected with HTTP 403
        let bad_req = build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            Some("https://evil.example.net"),
        );
        let err = tokio_tungstenite::connect_async(bad_req).await.unwrap_err();
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            }
            other => panic!("expected HTTP 403 on unlisted origin, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn s2_ws_rejects_scheme_mismatch_spoofed_xfp_null_origin_and_bad_node() {
        let h = spawn_ws_harness(None).await;
        let (sid, csrf) = login_mode_a(&h).await;

        // 1. HTTPS origin on plain HTTP server with spoofed X-Forwarded-Proto: https -> 403
        let mut spoofed_req = build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            Some(&format!("https://{}", h.addr)),
        );
        spoofed_req
            .headers_mut()
            .insert("x-forwarded-proto", "https".parse().unwrap());
        let err_scheme = tokio_tungstenite::connect_async(spoofed_req)
            .await
            .unwrap_err();
        match err_scheme {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            }
            other => panic!("expected HTTP 403 on scheme mismatch, got {other:?}"),
        }

        // 2. Origin: null -> 403
        let null_req = build_ws_req(
            h.addr,
            &format!("/ws/node/pve-01/term?csrf={csrf}"),
            Some(&sid),
            Some("null"),
        );
        let err_null = tokio_tungstenite::connect_async(null_req)
            .await
            .unwrap_err();
        match err_null {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            }
            other => panic!("expected HTTP 403 on null Origin, got {other:?}"),
        }

        // 3. Invalid node identifier (disallowed char ';') -> 400
        let bad_node_req = build_ws_req(
            h.addr,
            &format!("/ws/node/pve;01/term?csrf={csrf}"),
            Some(&sid),
            Some(&format!("http://{}", h.addr)),
        );
        let err_node = tokio_tungstenite::connect_async(bad_node_req)
            .await
            .unwrap_err();
        match err_node {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            }
            other => panic!("expected HTTP 400 on invalid node id, got {other:?}"),
        }
    }
}
