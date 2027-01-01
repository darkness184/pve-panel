use crate::error::{AppError, sanitize_json_value, sanitize_secrets};
use crate::pve::probe::{SecondaryProbeGate, SecondaryProbeOutcome};
use axum::http::StatusCode;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::Method;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as WsHeaderValue;
use tokio_tungstenite::tungstenite::http::header::{
    AUTHORIZATION as WS_AUTHORIZATION, COOKIE as WS_COOKIE,
};
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use url::Url;

/// Maximum duration allowed for outbound TCP + TLS handshakes to upstream Proxmox VE nodes
/// (HTTP, streaming upload/download, and WebSocket console connections).
pub const OUTBOUND_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upstream authentication credentials attached to Proxmox VE API requests.
/// Secret fields are always redacted in `Debug`.
#[derive(Clone)]
pub enum UpstreamAuth {
    None,
    ApiToken {
        header_value: String,
    },
    Ticket {
        ticket: String,
        csrf_token: Option<String>,
    },
}

impl fmt::Debug for UpstreamAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "UpstreamAuth::None"),
            Self::ApiToken { .. } => write!(f, "UpstreamAuth::ApiToken([REDACTED])"),
            Self::Ticket { csrf_token, .. } => f
                .debug_struct("UpstreamAuth::Ticket")
                .field("ticket", &"[REDACTED]")
                .field("has_csrf", &csrf_token.is_some())
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PveClientOptions {
    pub urls: Vec<Url>,
    pub insecure: bool,
    pub ca_cert: Option<PathBuf>,
    pub use_system_proxy: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for PveClientOptions {
    fn default() -> Self {
        Self {
            urls: vec![crate::config::default_pve_url()],
            insecure: false,
            ca_cert: None,
            use_system_proxy: false,
            connect_timeout: OUTBOUND_TLS_HANDSHAKE_TIMEOUT,
            request_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailoverEvent {
    pub from_index: usize,
    pub to_index: usize,
    pub active_url: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailoverState {
    pub active_index: usize,
    pub active_url: String,
    pub total_nodes: usize,
    pub failover_count: u64,
}

#[derive(Debug, Deserialize)]
pub struct PveEnvelope<T> {
    pub data: T,
    #[serde(default)]
    pub errors: Option<serde_json::Value>,
}

/// Returns the pure-Rust `ring` CryptoProvider (chosen over `aws-lc-rs` so Windows
/// MSVC and `x86_64-pc-windows-gnu` builds never require OpenSSL, CMake, or NASM).
#[allow(deprecated)]
pub fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Installs the pure-Rust `ring` CryptoProvider process-wide (idempotent).
pub fn install_ring_crypto_provider() {
    let _ = ring_crypto_provider().install_default();
}

/// Multi-node Proxmox VE HTTP & WebSocket client with ordered URL failover ring,
/// pure-Rust `rustls` TLS (`ring` provider), and `.no_proxy()` by default.
pub struct PveClient {
    http: reqwest::Client,
    upload_http: reqwest::Client,
    ws_tls_config: Arc<rustls::ClientConfig>,
    urls: Vec<Url>,
    active_index: AtomicUsize,
    failover_count: AtomicU64,
    failover_tx: broadcast::Sender<FailoverEvent>,
    use_system_proxy: bool,
    secondary_probes: Arc<SecondaryProbeGate>,
}

impl PveClient {
    pub fn new(options: PveClientOptions) -> Result<Self, AppError> {
        if options.urls.is_empty() {
            return Err(AppError::Config(
                "PveClient requires at least one Proxmox VE URL".to_string(),
            ));
        }

        // Ensure pure-Rust ring CryptoProvider is installed process-wide.
        install_ring_crypto_provider();

        let pem_bytes = if let Some(ca_path) = &options.ca_cert {
            Some(std::fs::read(ca_path).map_err(|e| {
                AppError::Config(format!(
                    "failed to read --ca-cert '{}': {e}",
                    ca_path.display()
                ))
            })?)
        } else {
            None
        };

        let connect_timeout = options.connect_timeout.min(OUTBOUND_TLS_HANDSHAKE_TIMEOUT);

        let mut builder = reqwest::ClientBuilder::new()
            .connect_timeout(connect_timeout)
            .timeout(options.request_timeout)
            .danger_accept_invalid_certs(options.insecure);

        let mut upload_builder = reqwest::ClientBuilder::new()
            .connect_timeout(connect_timeout)
            .danger_accept_invalid_certs(options.insecure);

        if !options.use_system_proxy {
            builder = builder.no_proxy();
            upload_builder = upload_builder.no_proxy();
        }

        if let Some(bytes) = &pem_bytes {
            let cert = reqwest::Certificate::from_pem(bytes).map_err(|e| {
                AppError::Config(format!(
                    "failed to parse --ca-cert PEM for HTTP client: {e}"
                ))
            })?;
            builder = builder.add_root_certificate(cert.clone());
            upload_builder = upload_builder.add_root_certificate(cert);
        }

        let http = builder.build().map_err(|e| {
            AppError::Config(format!(
                "failed to build upstream reqwest HTTP client: {}",
                sanitize_secrets(&e.to_string())
            ))
        })?;

        let upload_http = upload_builder.build().map_err(|e| {
            AppError::Config(format!(
                "failed to build upstream streaming reqwest client: {}",
                sanitize_secrets(&e.to_string())
            ))
        })?;

        let ws_tls_config = build_ws_tls_config(options.insecure, pem_bytes.as_deref())?;
        let (failover_tx, _) = broadcast::channel(32);

        Ok(Self {
            http,
            upload_http,
            ws_tls_config: Arc::new(ws_tls_config),
            urls: options.urls,
            active_index: AtomicUsize::new(0),
            failover_count: AtomicU64::new(0),
            failover_tx,
            use_system_proxy: options.use_system_proxy,
            secondary_probes: Arc::new(SecondaryProbeGate::new()),
        })
    }

    pub fn secondary_probes(&self) -> &Arc<SecondaryProbeGate> {
        &self.secondary_probes
    }

    #[allow(dead_code)]
    pub fn use_system_proxy(&self) -> bool {
        self.use_system_proxy
    }

    #[allow(dead_code)]
    pub fn urls(&self) -> &[Url] {
        &self.urls
    }

    pub fn active_index(&self) -> usize {
        self.active_index.load(Ordering::Acquire) % self.urls.len()
    }

    pub fn active_url(&self) -> &Url {
        &self.urls[self.active_index()]
    }

    /// Resolves the best upstream Proxmox VE base URL for a specific cluster node name,
    /// matching hostnames, cluster-status IPs, or loopback multi-node indices (`--mock-pve`),
    /// falling back to the active failover URL.
    pub fn resolve_node_url(&self, node: &str, cluster_status: &[serde_json::Value]) -> Url {
        let node_lower = node.trim().to_ascii_lowercase();
        let prefix = format!("{node_lower}.");

        // 1. Direct hostname match against configured PVE URLs
        for u in &self.urls {
            if let Some(host) = u.host_str() {
                let host_lower = host.to_ascii_lowercase();
                if host_lower == node_lower || host_lower.starts_with(&prefix) {
                    return u.clone();
                }
            }
        }

        // 2. Match via /cluster/status node IP or loopback index order
        let node_entries: Vec<&serde_json::Value> = cluster_status
            .iter()
            .filter(|item| item.get("type").and_then(|v| v.as_str()) == Some("node"))
            .collect();

        if let Some((idx, entry)) = node_entries.iter().enumerate().find(|(_, e)| {
            e.get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(&node_lower))
        }) {
            if let Some(ip) = entry.get("ip").and_then(|v| v.as_str())
                && let Some(matched) = self.urls.iter().find(|u| url_matches_ip_str(u, ip))
            {
                return matched.clone();
            }
            let all_loopback = self.urls.iter().all(is_loopback_url);
            if all_loopback && idx < self.urls.len() {
                return self.urls[idx].clone();
            }
        }

        // 3. Fallback loopback index mapping if collector snapshot hasn't populated yet
        let all_loopback = self.urls.iter().all(is_loopback_url);
        if all_loopback
            && self.urls.len() > 1
            && let Some(num_suffix) = node_lower
                .rsplit('-')
                .next()
                .and_then(|s| s.parse::<usize>().ok())
            && num_suffix >= 1
            && num_suffix <= self.urls.len()
        {
            return self.urls[num_suffix - 1].clone();
        }

        self.active_url().clone()
    }

    /// Streams a multipart upload body directly to a resolved upstream Proxmox node without
    /// buffering in RAM and without a 30s total request timeout, preserving exact `Content-Type`
    /// boundary and optional `Content-Length`.
    pub async fn post_multipart_stream_at_base(
        &self,
        base: &Url,
        path: &str,
        content_type: &str,
        content_length: Option<u64>,
        body: reqwest::Body,
        auth: &UpstreamAuth,
    ) -> Result<serde_json::Value, AppError> {
        let full_url = join_pve_url(base, path)?;
        let mut req = self.upload_http.post(full_url);
        req = apply_auth_headers(req, &Method::POST, auth);
        req = req.header(reqwest::header::CONTENT_TYPE, content_type);
        if let Some(len) = content_length {
            req = req.header(reqwest::header::CONTENT_LENGTH, len.to_string());
        }
        let resp = req.body(body).send().await.map_err(|e| {
            AppError::UpstreamUnreachable(format!(
                "streaming upload to {} failed: {}",
                sanitize_url_for_display(base),
                sanitize_secrets(&e.to_string())
            ))
        })?;
        parse_pve_raw_json(resp).await
    }

    /// Sends a form-encoded or empty request directly to a resolved upstream node base URL.
    pub async fn send_at_base(
        &self,
        base: &Url,
        method: Method,
        path: &str,
        form: Option<&[(String, String)]>,
        auth: &UpstreamAuth,
    ) -> Result<serde_json::Value, AppError> {
        let full_url = join_pve_url(base, path)?;
        let mut req = self.http.request(method.clone(), full_url);
        req = apply_auth_headers(req, &method, auth);
        if let Some(pairs) = form {
            req = req.form(pairs);
        }
        let resp = req.send().await.map_err(|e| {
            AppError::UpstreamUnreachable(format!(
                "upstream request to {} failed: {}",
                sanitize_url_for_display(base),
                sanitize_secrets(&e.to_string())
            ))
        })?;
        parse_pve_raw_json(resp).await
    }

    /// Opens a raw streaming GET response from a resolved upstream node (for binary downloads
    /// such as PBS file-restore) without buffering the payload in memory.
    pub async fn get_raw_response(
        &self,
        base: &Url,
        path_and_query: &str,
        auth: &UpstreamAuth,
    ) -> Result<reqwest::Response, AppError> {
        let full_url = join_pve_url(base, path_and_query)?;
        let req = apply_auth_headers(self.upload_http.get(full_url), &Method::GET, auth);
        let resp = req.send().await.map_err(|e| {
            AppError::UpstreamUnreachable(format!(
                "upstream stream request to {} failed: {}",
                sanitize_url_for_display(base),
                sanitize_secrets(&e.to_string())
            ))
        })?;
        if !resp.status().is_success() {
            let status_code =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let bytes = resp.bytes().await.unwrap_or_default();
            return Err(decode_upstream_error(status_code, &bytes));
        }
        Ok(resp)
    }

    pub fn failover_state(&self) -> FailoverState {
        let idx = self.active_index();
        FailoverState {
            active_index: idx,
            active_url: sanitize_url_for_display(&self.urls[idx]),
            total_nodes: self.urls.len(),
            failover_count: self.failover_count.load(Ordering::Acquire),
        }
    }

    #[allow(dead_code)]
    pub fn subscribe_failover(&self) -> broadcast::Receiver<FailoverEvent> {
        self.failover_tx.subscribe()
    }

    /// Executes a bounded, circuit-broken secondary optional GET probe (storage status/content/audit
    /// or RRD telemetry) directly against the active upstream URL without rotating the primary
    /// cluster failover ring or spamming `WARN` logs on storage/RRD timeouts or `403`s.
    pub async fn probe_secondary_json<T>(
        &self,
        target_key: &str,
        path_and_query: &str,
        auth: &UpstreamAuth,
    ) -> Result<SecondaryProbeOutcome<T>, AppError>
    where
        T: Serialize + DeserializeOwned,
    {
        self.secondary_probes
            .run_json(target_key, || async {
                let base = self.active_url();
                let full_url = join_pve_url(base, path_and_query)?;
                let req = apply_auth_headers(self.http.get(full_url), &Method::GET, auth);
                let resp = req.send().await.map_err(|e| {
                    AppError::UpstreamUnreachable(format!(
                        "secondary probe to {} failed: {}",
                        sanitize_url_for_display(base),
                        sanitize_secrets(&e.to_string())
                    ))
                })?;
                parse_pve_envelope(resp).await
            })
            .await
    }

    /// Sends an HTTP GET request to a Proxmox `/api2/json/...` path and unwraps `{"data": T}`.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        auth: &UpstreamAuth,
    ) -> Result<T, AppError> {
        let resp = self
            .send_with_failover(Method::GET, path, auth, RequestPayload::Empty)
            .await?;
        parse_pve_envelope(resp).await
    }

    /// Sends an HTTP POST with `application/x-www-form-urlencoded` body and unwraps `{"data": T}`.
    pub async fn post_form_json<T: DeserializeOwned>(
        &self,
        path: &str,
        form: &[(String, String)],
        auth: &UpstreamAuth,
    ) -> Result<T, AppError> {
        let (_base, data) = self.post_form_json_pinned(path, form, auth).await?;
        Ok(data)
    }

    /// Sends an HTTP POST with `application/x-www-form-urlencoded` body, returning both the exact
    /// upstream base `Url` that handled the request and the unwrapped `{"data": T}`.
    pub async fn post_form_json_pinned<T: DeserializeOwned>(
        &self,
        path: &str,
        form: &[(String, String)],
        auth: &UpstreamAuth,
    ) -> Result<(Url, T), AppError> {
        let (base, resp) = self
            .send_with_failover_pinned(
                Method::POST,
                path,
                auth,
                RequestPayload::Form(form.to_vec()),
            )
            .await?;
        let data = parse_pve_envelope(resp).await?;
        Ok((base, data))
    }

    /// Sends an HTTP POST/PUT/DELETE with optional JSON body and unwraps `{"data": T}`.
    #[allow(dead_code)]
    pub async fn send_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        auth: &UpstreamAuth,
    ) -> Result<T, AppError> {
        let payload = match body {
            Some(b) => {
                let bytes = serde_json::to_vec(b)
                    .map_err(|e| AppError::BadRequest(format!("failed to serialize body: {e}")))?;
                RequestPayload::Json(bytes)
            }
            None => RequestPayload::Empty,
        };
        let resp = self.send_with_failover(method, path, auth, payload).await?;
        parse_pve_envelope(resp).await
    }

    /// Proxies an arbitrary Proxmox `/api2/json/...` REST call (`GET`, `POST`, `PUT`, `DELETE`)
    /// with optional raw request body and content type, returning the sanitized JSON envelope.
    pub async fn proxy_pve_request(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        auth: &UpstreamAuth,
    ) -> Result<serde_json::Value, AppError> {
        let payload = if body.is_empty() {
            RequestPayload::Empty
        } else {
            RequestPayload::Raw {
                content_type: content_type.map(str::to_string),
                bytes: body,
            }
        };
        let resp = self
            .send_with_failover(method, path_and_query, auth, payload)
            .await?;
        parse_pve_raw_json(resp).await
    }

    /// Opens an upstream Proxmox WebSocket connection (`vncwebsocket`) using pure-Rust `rustls`
    /// and the same TLS (`--insecure` / `--ca-cert`) and auth settings as HTTP requests.
    #[allow(dead_code)]
    pub async fn connect_ws(
        &self,
        path_and_query: &str,
        auth: &UpstreamAuth,
    ) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, AppError> {
        self.connect_ws_at_base(self.active_url(), path_and_query, auth)
            .await
    }

    /// Opens an upstream Proxmox WebSocket connection pinned to a specific upstream node base URL.
    pub async fn connect_ws_at_base(
        &self,
        base: &Url,
        path_and_query: &str,
        auth: &UpstreamAuth,
    ) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, AppError> {
        let ws_url = derive_ws_url(base, path_and_query)?;

        let mut req = ws_url.as_str().into_client_request().map_err(|e| {
            AppError::Internal(format!(
                "failed to build upstream WS request: {}",
                sanitize_secrets(&e.to_string())
            ))
        })?;

        match auth {
            UpstreamAuth::None => {}
            UpstreamAuth::ApiToken { header_value } => {
                let val = WsHeaderValue::from_str(header_value)
                    .map_err(|_| AppError::Internal("invalid API token header value".into()))?;
                req.headers_mut().insert(WS_AUTHORIZATION, val);
            }
            UpstreamAuth::Ticket { ticket, .. } => {
                let encoded = encode_pve_cookie_value(ticket);
                let cookie = format!("PVEAuthCookie={encoded}");
                let val = WsHeaderValue::from_str(&cookie)
                    .map_err(|_| AppError::Internal("invalid PVEAuthCookie header value".into()))?;
                req.headers_mut().insert(WS_COOKIE, val);
            }
        }

        let connector = Connector::Rustls(self.ws_tls_config.clone());
        let (ws_stream, _resp) = tokio::time::timeout(
            OUTBOUND_TLS_HANDSHAKE_TIMEOUT,
            tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector)),
        )
        .await
        .map_err(|_| {
            AppError::UpstreamUnreachable(format!(
                "upstream WebSocket TLS handshake timed out after {}s",
                OUTBOUND_TLS_HANDSHAKE_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|e| {
            AppError::UpstreamUnreachable(format!(
                "upstream WebSocket handshake failed: {}",
                sanitize_secrets(&e.to_string())
            ))
        })?;

        Ok(ws_stream)
    }

    async fn send_with_failover(
        &self,
        method: Method,
        path: &str,
        auth: &UpstreamAuth,
        payload: RequestPayload,
    ) -> Result<reqwest::Response, AppError> {
        let (_base, resp) = self
            .send_with_failover_pinned(method, path, auth, payload)
            .await?;
        Ok(resp)
    }

    async fn send_with_failover_pinned(
        &self,
        method: Method,
        path: &str,
        auth: &UpstreamAuth,
        payload: RequestPayload,
    ) -> Result<(Url, reqwest::Response), AppError> {
        let is_idempotent = matches!(method, Method::GET | Method::HEAD);
        let max_attempts = if is_idempotent { self.urls.len() } else { 1 };

        let mut last_error: Option<AppError> = None;

        for attempt in 0..max_attempts {
            let idx = self.active_index();
            let base = &self.urls[idx];
            let full_url = join_pve_url(base, path)?;

            let mut req = self.http.request(method.clone(), full_url);
            req = apply_auth_headers(req, &method, auth);
            req = match &payload {
                RequestPayload::Empty => req,
                RequestPayload::Form(pairs) => req.form(pairs),
                RequestPayload::Json(bytes) => req
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(bytes.clone()),
                RequestPayload::Raw {
                    content_type,
                    bytes,
                } => {
                    if let Some(ct) = content_type {
                        req = req.header(reqwest::header::CONTENT_TYPE, ct);
                    }
                    req.body(bytes.clone())
                }
            };

            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if is_failover_http_status(status) {
                        let reason = format!("HTTP {}", status.as_u16());
                        self.rotate_from(idx, &reason);
                        if is_idempotent && attempt + 1 < max_attempts {
                            continue;
                        }
                        let body_text = resp.text().await.unwrap_or_default();
                        return Err(AppError::UpstreamStatus {
                            status: StatusCode::from_u16(status.as_u16())
                                .unwrap_or(StatusCode::BAD_GATEWAY),
                            message: if body_text.trim().is_empty() {
                                format!("upstream Proxmox node returned HTTP {}", status.as_u16())
                            } else {
                                sanitize_secrets(&body_text)
                            },
                            errors: None,
                        });
                    }
                    return Ok((base.clone(), resp));
                }
                Err(err) => {
                    let reason = if err.is_timeout() {
                        "request timeout".to_string()
                    } else if err.is_connect() {
                        "TCP connection error".to_string()
                    } else {
                        "transport error".to_string()
                    };
                    self.rotate_from(idx, &reason);
                    last_error = Some(AppError::UpstreamUnreachable(format!(
                        "upstream request to {} failed ({reason}): {}",
                        sanitize_url_for_display(base),
                        sanitize_secrets(&err.to_string())
                    )));
                    if is_idempotent && attempt + 1 < max_attempts {
                        continue;
                    }
                    break;
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            AppError::UpstreamUnreachable("all upstream Proxmox nodes failed".to_string())
        }))
    }

    fn rotate_from(&self, failed_idx: usize, reason: &str) {
        if self.urls.len() <= 1 {
            return;
        }
        let next_idx = (failed_idx + 1) % self.urls.len();
        if self
            .active_index
            .compare_exchange(failed_idx, next_idx, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.failover_count.fetch_add(1, Ordering::AcqRel);
            let active_url = sanitize_url_for_display(&self.urls[next_idx]);
            tracing::warn!(
                from_index = failed_idx,
                to_index = next_idx,
                active_url = %active_url,
                reason = %reason,
                "rotating active Proxmox VE upstream node"
            );
            let _ = self.failover_tx.send(FailoverEvent {
                from_index: failed_idx,
                to_index: next_idx,
                active_url,
                reason: reason.to_string(),
            });
        }
    }
}

#[derive(Clone)]
enum RequestPayload {
    Empty,
    Form(Vec<(String, String)>),
    Json(Vec<u8>),
    Raw {
        content_type: Option<String>,
        bytes: Vec<u8>,
    },
}

/// Returns the effective TCP port for a Proxmox VE HTTP/HTTPS/WS/WSS URL strictly via
/// `Url::port_or_known_default()` (`https`/`wss` -> `443`, `http`/`ws` -> `80`, explicit ports preserved).
pub fn effective_url_port(url: &Url) -> Option<u16> {
    url.port_or_known_default()
}

/// Derives an upstream WebSocket URL from a base HTTP(S)/WS(S) URL and path/query,
/// preserving portless `:443`/`:80`, explicit ports, and bracketed IPv6 hosts.
pub fn derive_ws_url(base: &Url, path_and_query: &str) -> Result<Url, AppError> {
    let mut ws_url = join_pve_url(base, path_and_query)?;
    let ws_scheme = match ws_url.scheme() {
        "https" | "wss" => "wss",
        "http" | "ws" => "ws",
        other => {
            return Err(AppError::BadRequest(format!(
                "unsupported scheme '{other}' for upstream WebSocket"
            )));
        }
    };
    ws_url
        .set_scheme(ws_scheme)
        .map_err(|_| AppError::Internal("failed to convert upstream URL scheme to ws".into()))?;
    Ok(ws_url)
}

fn url_matches_ip_str(url: &Url, ip_str: &str) -> bool {
    if url.host_str() == Some(ip_str) {
        return true;
    }
    let Ok(target_ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let target_canon = target_ip.to_canonical();
    match url.host() {
        Some(url::Host::Ipv4(v4)) => IpAddr::V4(v4).to_canonical() == target_canon,
        Some(url::Host::Ipv6(v6)) => IpAddr::V6(v6).to_canonical() == target_canon,
        _ => false,
    }
}

pub fn is_loopback_url(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn is_failover_http_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 502..=504)
}

fn apply_auth_headers(
    mut req: reqwest::RequestBuilder,
    method: &Method,
    auth: &UpstreamAuth,
) -> reqwest::RequestBuilder {
    match auth {
        UpstreamAuth::None => req,
        UpstreamAuth::ApiToken { header_value } => {
            req.header(reqwest::header::AUTHORIZATION, header_value)
        }
        UpstreamAuth::Ticket { ticket, csrf_token } => {
            let encoded = encode_pve_cookie_value(ticket);
            req = req.header(reqwest::header::COOKIE, format!("PVEAuthCookie={encoded}"));
            if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
                && let Some(csrf) = csrf_token
            {
                req = req.header("CSRFPreventionToken", csrf);
            }
            req
        }
    }
}

pub fn encode_pve_cookie_value(ticket: &str) -> String {
    utf8_percent_encode(ticket, NON_ALPHANUMERIC).to_string()
}

pub fn join_pve_url(base: &Url, path_and_query: &str) -> Result<Url, AppError> {
    let trimmed_base = base.as_str().trim_end_matches('/');
    let normalized_path = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };
    Url::parse(&format!("{trimmed_base}{normalized_path}")).map_err(|e| {
        AppError::BadRequest(format!(
            "invalid upstream Proxmox path '{}': {e}",
            sanitize_secrets(path_and_query)
        ))
    })
}

pub fn sanitize_url_for_display(url: &Url) -> String {
    let host = url.host_str().unwrap_or("unknown");
    match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    }
}

async fn parse_pve_raw_json(resp: reqwest::Response) -> Result<serde_json::Value, AppError> {
    let status = resp.status();
    let status_code = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let bytes = resp.bytes().await.map_err(|e| {
        AppError::UpstreamUnreachable(format!(
            "failed reading upstream response body: {}",
            sanitize_secrets(&e.to_string())
        ))
    })?;

    if !status.is_success() {
        return Err(decode_upstream_error(status_code, &bytes));
    }

    if bytes.is_empty() {
        return Ok(serde_json::json!({ "data": null }));
    }

    let val: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
        AppError::Internal(format!(
            "failed to decode upstream Proxmox JSON response: {}",
            sanitize_secrets(&e.to_string())
        ))
    })?;
    Ok(sanitize_json_value(val))
}

fn decode_upstream_error(status_code: StatusCode, bytes: &[u8]) -> AppError {
    let raw_text = String::from_utf8_lossy(bytes);
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(bytes) {
        let msg = json
            .get("message")
            .and_then(|v| v.as_str())
            .or_else(|| json.get("status").and_then(|v| v.as_str()))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Proxmox API returned HTTP {}", status_code.as_u16()));
        let errors = json.get("errors").cloned().map(sanitize_json_value);
        return AppError::UpstreamStatus {
            status: status_code,
            message: sanitize_secrets(&msg),
            errors,
        };
    }
    let fallback = if raw_text.trim().is_empty() {
        format!("Proxmox API returned HTTP {}", status_code.as_u16())
    } else {
        raw_text.trim().to_string()
    };
    AppError::UpstreamStatus {
        status: status_code,
        message: sanitize_secrets(&fallback),
        errors: None,
    }
}

async fn parse_pve_envelope<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T, AppError> {
    let status = resp.status();
    let status_code = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let bytes = resp.bytes().await.map_err(|e| {
        AppError::UpstreamUnreachable(format!(
            "failed reading upstream response body: {}",
            sanitize_secrets(&e.to_string())
        ))
    })?;

    if !status.is_success() {
        return Err(decode_upstream_error(status_code, &bytes));
    }

    let envelope: PveEnvelope<T> = serde_json::from_slice(&bytes).map_err(|e| {
        AppError::Internal(format!(
            "failed to decode Proxmox API envelope: {}",
            sanitize_secrets(&e.to_string())
        ))
    })?;
    if let Some(errs) = &envelope.errors {
        let clean_errs = sanitize_json_value(errs.clone());
        tracing::debug!(errors = %clean_errs, "upstream Proxmox API returned non-fatal errors field");
    }
    Ok(envelope.data)
}

fn build_ws_tls_config(
    insecure: bool,
    custom_ca_pem: Option<&[u8]>,
) -> Result<rustls::ClientConfig, AppError> {
    let provider = Arc::new(ring_crypto_provider());
    if insecure {
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| AppError::Config(format!("failed to init rustls protocol versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth();
        return Ok(cfg);
    }

    let mut root_store = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = root_store.add(cert);
    }
    if let Some(pem) = custom_ca_pem {
        let mut reader = BufReader::new(pem);
        for cert_res in rustls_pemfile::certs(&mut reader) {
            let cert = cert_res.map_err(|e| {
                AppError::Config(format!("failed to parse --ca-cert PEM for WebSocket: {e}"))
            })?;
            root_store.add(cert).map_err(|e| {
                AppError::Config(format!("failed to add --ca-cert to rustls store: {e}"))
            })?;
        }
    }

    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::Config(format!("failed to init rustls protocol versions: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(cfg)
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pve::mock::{DEFAULT_MOCK_TOKEN, MockPveCluster};

    #[tokio::test]
    async fn idempotent_get_fails_over_on_http_503_and_broadcasts_event() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let client = PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();
        assert!(!client.use_system_proxy());
        assert_eq!(client.active_index(), 0);

        let mut rx = client.subscribe_failover();
        // Force node 0 to return HTTP 503 Service Unavailable
        cluster.set_node_fault(0, Some(503));

        let auth = UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        };
        let version: serde_json::Value =
            client.get_json("/api2/json/version", &auth).await.unwrap();
        assert_eq!(version["release"], "8.4");
        assert_eq!(client.active_index(), 1);
        assert_eq!(client.failover_state().failover_count, 1);

        let event = rx.try_recv().unwrap();
        assert_eq!(event.from_index, 0);
        assert_eq!(event.to_index, 1);
        assert!(event.reason.contains("503"));
    }

    #[tokio::test]
    async fn idempotent_get_fails_over_on_unreachable_tcp_port() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        // Bind and immediately drop a local listener to obtain a closed TCP port
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let urls = vec![
            Url::parse(&format!("http://{dead_addr}")).unwrap(),
            cluster.urls()[1].clone(),
        ];

        let client = PveClient::new(PveClientOptions {
            urls,
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
            ..Default::default()
        })
        .unwrap();

        let domains: Vec<serde_json::Value> = client
            .get_json("/api2/json/access/domains", &UpstreamAuth::None)
            .await
            .unwrap();
        assert!(!domains.is_empty());
        assert_eq!(client.active_index(), 1);
        assert_eq!(client.failover_state().failover_count, 1);
    }

    #[tokio::test]
    async fn non_idempotent_post_rotates_on_503_without_replaying() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let client = PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();

        cluster.set_node_fault(0, Some(503));
        let form = vec![
            ("username".to_string(), "root@pam".to_string()),
            ("password".to_string(), "proxmox".to_string()),
        ];
        let err = client
            .post_form_json::<serde_json::Value>(
                "/api2/json/access/ticket",
                &form,
                &UpstreamAuth::None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        // Active node rotated so subsequent requests hit the healthy node 1
        assert_eq!(client.active_index(), 1);
        let ok: serde_json::Value = client
            .post_form_json("/api2/json/access/ticket", &form, &UpstreamAuth::None)
            .await
            .unwrap();
        assert_eq!(ok["username"], "root@pam");
    }

    #[test]
    fn portless_public_https_http_ws_and_ipv6_urls_resolve_effective_ports_cleanly() {
        let https_443 = Url::parse("https://pve.example.com").unwrap();
        let http_80 = Url::parse("http://pve.example.com").unwrap();
        let wss_443 = Url::parse("wss://pve.example.com").unwrap();
        let ws_80 = Url::parse("ws://pve.example.com").unwrap();
        let explicit_8006 = Url::parse("https://pve.example.com:8006").unwrap();
        let ipv6_443 = Url::parse("https://[2001:db8::1]").unwrap();
        let ipv6_8006 = Url::parse("https://[2001:db8::1]:8006").unwrap();

        assert_eq!(effective_url_port(&https_443), Some(443));
        assert_eq!(effective_url_port(&http_80), Some(80));
        assert_eq!(effective_url_port(&wss_443), Some(443));
        assert_eq!(effective_url_port(&ws_80), Some(80));
        assert_eq!(effective_url_port(&explicit_8006), Some(8006));
        assert_eq!(effective_url_port(&ipv6_443), Some(443));
        assert_eq!(effective_url_port(&ipv6_8006), Some(8006));

        assert_eq!(
            sanitize_url_for_display(&https_443),
            "https://pve.example.com"
        );
        assert_eq!(
            sanitize_url_for_display(&explicit_8006),
            "https://pve.example.com:8006"
        );
        assert_eq!(sanitize_url_for_display(&ipv6_443), "https://[2001:db8::1]");
        assert_eq!(
            sanitize_url_for_display(&ipv6_8006),
            "https://[2001:db8::1]:8006"
        );

        // join_pve_url & derive_ws_url preserve portless :443/:80, explicit :8006, and IPv6 brackets
        let ws_path = "/api2/json/nodes/pve-01/vncwebsocket?port=5900&vncticket=abc";
        let derived_wss = derive_ws_url(&https_443, ws_path).unwrap();
        assert_eq!(derived_wss.scheme(), "wss");
        assert_eq!(derived_wss.port(), None);
        assert_eq!(derived_wss.port_or_known_default(), Some(443));
        assert_eq!(
            derived_wss.as_str(),
            "wss://pve.example.com/api2/json/nodes/pve-01/vncwebsocket?port=5900&vncticket=abc"
        );

        let derived_ws = derive_ws_url(&http_80, ws_path).unwrap();
        assert_eq!(derived_ws.scheme(), "ws");
        assert_eq!(derived_ws.port(), None);
        assert_eq!(derived_ws.port_or_known_default(), Some(80));

        let derived_8006 = derive_ws_url(&explicit_8006, ws_path).unwrap();
        assert_eq!(derived_8006.scheme(), "wss");
        assert_eq!(derived_8006.port(), Some(8006));
        assert_eq!(derived_8006.port_or_known_default(), Some(8006));

        let derived_v6_443 = derive_ws_url(&ipv6_443, ws_path).unwrap();
        assert_eq!(derived_v6_443.scheme(), "wss");
        assert_eq!(derived_v6_443.host_str(), Some("[2001:db8::1]"));
        assert_eq!(derived_v6_443.port_or_known_default(), Some(443));

        let derived_v6_8006 = derive_ws_url(&ipv6_8006, ws_path).unwrap();
        assert_eq!(derived_v6_8006.host_str(), Some("[2001:db8::1]"));
        assert_eq!(derived_v6_8006.port_or_known_default(), Some(8006));

        // Loopback classification
        assert!(is_loopback_url(&Url::parse("https://127.0.0.1").unwrap()));
        assert!(is_loopback_url(&Url::parse("https://[::1]").unwrap()));
        assert!(is_loopback_url(
            &Url::parse("http://localhost:8006").unwrap()
        ));
        assert!(!is_loopback_url(&https_443));
        assert!(!is_loopback_url(&ipv6_443));

        // IPv6 Corosync IP matching in resolve_node_url
        let client = PveClient::new(PveClientOptions {
            urls: vec![https_443.clone(), ipv6_443.clone()],
            insecure: true,
            ..Default::default()
        })
        .unwrap();
        let status = vec![serde_json::json!({
            "type": "node",
            "name": "pve-v6",
            "ip": "2001:db8::1"
        })];
        assert_eq!(client.resolve_node_url("pve-v6", &status), ipv6_443);
    }

    #[tokio::test]
    async fn r2_outbound_tls_handshake_timeout_is_5s_for_http_and_ws() {
        assert_eq!(OUTBOUND_TLS_HANDSHAKE_TIMEOUT, Duration::from_secs(5));
        assert_eq!(
            PveClientOptions::default().connect_timeout,
            Duration::from_secs(5)
        );

        // Stalled raw TCP listener that accepts sockets and never completes TLS handshake.
        let stalled_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_listener.local_addr().unwrap();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stalled_listener.accept().await {
                held.push(stream);
            }
        });

        let stalled_url = Url::parse(&format!("https://{stalled_addr}")).unwrap();
        let client = PveClient::new(PveClientOptions {
            urls: vec![stalled_url.clone()],
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(30), // must be clamped to 5s
            request_timeout: Duration::from_secs(30),
            ..Default::default()
        })
        .unwrap();

        let started = std::time::Instant::now();
        let (http_res, ws_res) = tokio::join!(
            client.get_json::<serde_json::Value>("/api2/json/version", &UpstreamAuth::None),
            client.connect_ws_at_base(
                &stalled_url,
                "/api2/json/nodes/pve-01/vncwebsocket?port=5900&vncticket=test",
                &UpstreamAuth::None
            ),
        );
        let elapsed = started.elapsed();

        assert!(http_res.is_err(), "stalled HTTPS request must fail");
        assert!(ws_res.is_err(), "stalled WSS handshake must fail");
        assert!(
            matches!(ws_res.unwrap_err(), AppError::UpstreamUnreachable(msg) if msg.contains("timed out")),
            "WS handshake must report timeout"
        );
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed < Duration::from_secs(8),
            "expected ~5s outbound TLS handshake timeout, observed {elapsed:?}"
        );

        holder.abort();
    }
}
