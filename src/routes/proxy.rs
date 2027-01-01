use crate::auth::{AuthManager, RequireSession, is_mutating_method};
use crate::error::{AppError, sanitize_json_value, strip_acme_plugin_secrets};
use crate::pve::client::{PveClient, UpstreamAuth};
use crate::pve::collector::ClusterCollector;
use crate::pve::compat::{PveCapabilities, PveVersion, UiTimeframe};
use crate::pve::serde_flex::{PveRrdPoint, PveTaskEntry};
use crate::security::{parse_and_validate_vmid_str, validate_strict_identifier, validate_vmid};
use axum::body::{Body, to_bytes};
use axum::extract::{FromRef, Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, Method, Uri};
use axum::routing::{delete, get};
use axum::{Json, Router};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::RwLock;

const MAX_PROXY_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct ProxyState {
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub collector: Arc<ClusterCollector>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
}

impl FromRef<ProxyState> for Arc<AuthManager> {
    fn from_ref(state: &ProxyState) -> Self {
        Arc::clone(&state.auth)
    }
}

pub fn proxy_router() -> Router<ProxyState> {
    Router::new()
        .route("/api/nodes/{node}/tasks/{upid}/log", get(handle_task_log))
        .route(
            "/api/nodes/{node}/tasks/{upid}/status",
            get(handle_task_status),
        )
        .route("/api/nodes/{node}/tasks/{upid}", delete(handle_task_stop))
        .route("/api/rrd/nodes/{node}", get(handle_node_rrd))
        .route(
            "/api/rrd/guests/{guest_type}/{node}/{vmid}",
            get(handle_guest_rrd),
        )
        .route("/api/rrd/storage/{node}/{storage}", get(handle_storage_rrd))
        .route(
            "/api/pve/{*path}",
            get(handle_smart_proxy)
                .post(handle_smart_proxy)
                .put(handle_smart_proxy)
                .delete(handle_smart_proxy),
        )
        .route(
            "/api2/json/{*path}",
            get(handle_smart_proxy)
                .post(handle_smart_proxy)
                .put(handle_smart_proxy)
                .delete(handle_smart_proxy),
        )
}

#[derive(Deserialize)]
struct TaskLogQuery {
    #[serde(default)]
    start: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn handle_task_log(
    State(state): State<ProxyState>,
    req_session: RequireSession,
    Path((node, upid)): Path<(String, String)>,
    Query(query): Query<TaskLogQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_strict_identifier(&node, "node")?;
    validate_path_segment(&upid, "upid")?;
    let enc_node = encode_segment(&node);
    let enc_upid = encode_segment(&upid);
    let start = query.start.unwrap_or(0);
    let limit = query.limit.unwrap_or(500).min(2000);
    let upstream =
        format!("/api2/json/nodes/{enc_node}/tasks/{enc_upid}/log?start={start}&limit={limit}");
    let data = state
        .pve
        .proxy_pve_request(
            reqwest::Method::GET,
            &upstream,
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(data))
}

async fn handle_task_status(
    State(state): State<ProxyState>,
    req_session: RequireSession,
    Path((node, upid)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_strict_identifier(&node, "node")?;
    validate_path_segment(&upid, "upid")?;
    let enc_node = encode_segment(&node);
    let enc_upid = encode_segment(&upid);
    let upstream = format!("/api2/json/nodes/{enc_node}/tasks/{enc_upid}/status");
    let mut data = state
        .pve
        .proxy_pve_request(
            reqwest::Method::GET,
            &upstream,
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    if let Some(inner) = data.get("data").cloned()
        && inner.is_object()
        && let Ok(parsed) = serde_json::from_value::<PveTaskEntry>(inner)
    {
        data["data"] = sanitize_json_value(parsed.into_value());
    }
    Ok(Json(data))
}

async fn handle_task_stop(
    State(state): State<ProxyState>,
    req_session: RequireSession,
    Path((node, upid)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_strict_identifier(&node, "node")?;
    validate_path_segment(&upid, "upid")?;
    let enc_node = encode_segment(&node);
    let enc_upid = encode_segment(&upid);
    let upstream = format!("/api2/json/nodes/{enc_node}/tasks/{enc_upid}");
    let data = state
        .pve
        .proxy_pve_request(
            reqwest::Method::DELETE,
            &upstream,
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(data))
}

#[derive(Deserialize)]
struct RrdQueryParams {
    #[serde(default = "default_ui_tf")]
    timeframe: String,
}

fn default_ui_tf() -> String {
    "1H".to_string()
}

async fn handle_node_rrd(
    State(state): State<ProxyState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Query(query): Query<RrdQueryParams>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_strict_identifier(&node, "node")?;
    let enc_node = encode_segment(&node);
    let path = format!("/api2/json/nodes/{enc_node}/rrddata");
    fetch_compat_rrd(&state, &req_session, &path, &query.timeframe).await
}

async fn handle_guest_rrd(
    State(state): State<ProxyState>,
    req_session: RequireSession,
    Path((guest_type, node, vmid)): Path<(String, String, u32)>,
    Query(query): Query<RrdQueryParams>,
) -> Result<Json<serde_json::Value>, AppError> {
    if guest_type != "qemu" && guest_type != "lxc" {
        return Err(AppError::BadRequest(
            "guest_type must be 'qemu' or 'lxc'".to_string(),
        ));
    }
    validate_strict_identifier(&node, "node")?;
    validate_vmid(vmid)?;
    let enc_node = encode_segment(&node);
    let path = format!("/api2/json/nodes/{enc_node}/{guest_type}/{vmid}/rrddata");
    fetch_compat_rrd(&state, &req_session, &path, &query.timeframe).await
}

async fn handle_storage_rrd(
    State(state): State<ProxyState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<RrdQueryParams>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_strict_identifier(&node, "node")?;
    validate_strict_identifier(&storage, "storage")?;
    let enc_node = encode_segment(&node);
    let enc_storage = encode_segment(&storage);
    let path = format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/rrddata");
    fetch_compat_rrd(&state, &req_session, &path, &query.timeframe).await
}

async fn fetch_compat_rrd(
    state: &ProxyState,
    req_session: &RequireSession,
    base_path: &str,
    raw_tf: &str,
) -> Result<Json<serde_json::Value>, AppError> {
    let ui_tf = parse_ui_timeframe(raw_tf);
    let caps = effective_proxy_capabilities(state, &req_session.upstream_auth).await;
    let plan = caps.map_rrd_timeframe(ui_tf);

    let upstream = format!("{base_path}?timeframe={}", plan.pve_timeframe);
    let target_key = format!("rrd:{base_path}:{}", plan.pve_timeframe);
    let outcome = state
        .pve
        .probe_secondary_json::<Vec<PveRrdPoint>>(
            &target_key,
            &upstream,
            &req_session.upstream_auth,
        )
        .await?;

    let is_permission_limited = outcome.is_permission_limited();
    let is_degraded = outcome.is_degraded();
    let is_circuit_open = outcome.is_circuit_open();
    let mut points = outcome.into_data_or(Vec::new());

    if let Some(window_secs) = plan.slice_seconds
        && let Some(max_time) = points.iter().map(|pt| pt.time).max()
    {
        let cutoff = max_time.saturating_sub(window_secs);
        points.retain(|pt| pt.time >= cutoff);
    }

    let series: Vec<serde_json::Value> = points
        .into_iter()
        .map(|pt| sanitize_json_value(pt.into_value()))
        .collect();

    let mut payload = serde_json::json!({
        "data": series,
        "timeframe": raw_tf,
        "pve_timeframe": plan.pve_timeframe,
        "rrd_v2": caps.rrd_v2_timeframes
    });
    if is_permission_limited {
        payload["permission_limited"] = serde_json::json!(true);
    }
    if is_degraded {
        payload["degraded"] = serde_json::json!(true);
        payload["circuit_open"] = serde_json::json!(is_circuit_open);
    }

    Ok(Json(payload))
}

async fn effective_proxy_capabilities(state: &ProxyState, auth: &UpstreamAuth) -> PveCapabilities {
    if let Some(caps) = state.capabilities.read().await.clone() {
        return caps;
    }
    state
        .auth
        .ensure_capabilities_detected_for(&state.pve, &state.capabilities, auth)
        .await;
    state
        .capabilities
        .read()
        .await
        .clone()
        .unwrap_or_else(|| PveCapabilities::from_version(PveVersion::parse("8.4.0", "8.4", "")))
}

async fn handle_smart_proxy(
    State(state): State<ProxyState>,
    req_session: RequireSession,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, AppError> {
    let (upstream_path_and_query, normalized_lower, decoded_segments) =
        build_safe_upstream_path(&uri, &method)?;

    let reqwest_method = match method {
        Method::GET => reqwest::Method::GET,
        Method::POST => reqwest::Method::POST,
        Method::PUT => reqwest::Method::PUT,
        Method::DELETE => reqwest::Method::DELETE,
        other => {
            return Err(AppError::BadRequest(format!(
                "unsupported proxy HTTP method: {other}"
            )));
        }
    };

    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let body_bytes = to_bytes(body, MAX_PROXY_BODY_BYTES).await.map_err(|_| {
        AppError::BadRequest(format!(
            "request payload exceeds {} byte proxy limit",
            MAX_PROXY_BODY_BYTES
        ))
    })?;

    // Enforce PVE 6-9 capability & safety gates on smart proxy routes
    let caps = effective_proxy_capabilities(&state, &req_session.upstream_auth).await;
    if normalized_lower.ends_with("/download-url") && !caps.supports_download_url {
        return Err(AppError::BadRequest(format!(
            "download-url requires Proxmox VE 8.2 or newer (detected PVE {})",
            caps.version.raw_version
        )));
    }
    if normalized_lower.starts_with("cluster/ha/")
        && normalized_lower.ends_with("/maintenance")
        && !caps.supports_ha_node_maintenance
    {
        return Err(AppError::BadRequest(format!(
            "HA node maintenance mode requires Proxmox VE 9.3 or newer (detected PVE {})",
            caps.version.raw_version
        )));
    }
    if (normalized_lower == "cluster/notifications"
        || normalized_lower.starts_with("cluster/notifications/"))
        && !caps.supports_notifications_api
    {
        return Err(AppError::BadRequest(format!(
            "Notifications API requires Proxmox VE 8.1 or newer (detected PVE {})",
            caps.version.raw_version
        )));
    }
    if !caps.supports_glusterfs
        && matches!(method, Method::POST | Method::PUT)
        && (normalized_lower == "storage"
            || normalized_lower.starts_with("storage/")
            || normalized_lower == "cluster/storage"
            || normalized_lower.starts_with("cluster/storage/"))
    {
        let body_lower = String::from_utf8_lossy(&body_bytes).to_ascii_lowercase();
        if body_lower.contains("glusterfs") {
            return Err(AppError::BadRequest(format!(
                "glusterfs storage plugin was removed in Proxmox VE 9 (detected PVE {})",
                caps.version.raw_version
            )));
        }
    }
    if !caps.has_vm_monitor_priv
        && matches!(method, Method::POST | Method::PUT)
        && (normalized_lower == "access/roles" || normalized_lower.starts_with("access/roles/"))
    {
        let body_lower = String::from_utf8_lossy(&body_bytes).to_ascii_lowercase();
        if body_lower.contains("vm.monitor") {
            return Err(AppError::BadRequest(format!(
                "VM.Monitor privilege was removed in Proxmox VE 9 (detected PVE {}); use Sys.Audit and VM.GuestAgent.*",
                caps.version.raw_version
            )));
        }
    }

    let mut envelope = state
        .pve
        .proxy_pve_request(
            reqwest_method,
            &upstream_path_and_query,
            content_type.as_deref(),
            body_bytes.to_vec(),
            &req_session.upstream_auth,
        )
        .await?;

    // Hide glusterfs storages on PVE >= 9
    let is_storage_listing = normalized_lower == "storage"
        || normalized_lower == "cluster/storage"
        || (decoded_segments.len() == 3
            && decoded_segments[0] == "nodes"
            && decoded_segments[2] == "storage");
    let is_single_storage = (decoded_segments.len() == 2 && decoded_segments[0] == "storage")
        || (decoded_segments.len() == 3
            && decoded_segments[0] == "cluster"
            && decoded_segments[1] == "storage");
    if !caps.supports_glusterfs && method == Method::GET {
        if is_storage_listing
            && let Some(arr) = envelope.get_mut("data").and_then(|d| d.as_array_mut())
        {
            arr.retain(|item| {
                item.get("type")
                    .and_then(|v| v.as_str())
                    .is_none_or(|t| !t.eq_ignore_ascii_case("glusterfs"))
            });
        } else if is_single_storage
            && envelope
                .get("data")
                .and_then(|d| d.get("type"))
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case("glusterfs"))
        {
            return Err(AppError::NotFound(
                "glusterfs storage plugin is not supported on Proxmox VE 9+".to_string(),
            ));
        }
    }

    if normalized_lower == "cluster/acme/plugins"
        || normalized_lower.starts_with("cluster/acme/plugins/")
    {
        envelope = strip_acme_plugin_secrets(envelope);
    }

    if decoded_segments.len() >= 5
        && decoded_segments[0] == "nodes"
        && decoded_segments[2] == "qemu"
        && decoded_segments[4] == "agent"
    {
        envelope = crate::error::sanitize_json_value(envelope);
    }

    if is_mutating_method(&method) {
        state.collector.notify_wake();
    }

    Ok(Json(envelope))
}

fn build_safe_upstream_path(
    uri: &Uri,
    method: &Method,
) -> Result<(String, String, Vec<String>), AppError> {
    let raw_path = uri.path();
    let stripped = raw_path
        .strip_prefix("/api/pve/")
        .or_else(|| raw_path.strip_prefix("/api2/json/"))
        .ok_or_else(|| AppError::BadRequest("invalid smart proxy path prefix".to_string()))?;

    let trimmed = stripped.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("empty Proxmox API path".to_string()));
    }

    let mut decoded_segments = Vec::new();
    let mut raw_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_str(seg)
            .decode_utf8()
            .map_err(|_| AppError::BadRequest("invalid UTF-8 in proxy path".to_string()))?;
        validate_path_segment(&decoded, "path segment")?;
        decoded_segments.push(decoded.to_ascii_lowercase());
        raw_segments.push(seg);
    }

    if decoded_segments.is_empty() {
        return Err(AppError::BadRequest("empty Proxmox API path".to_string()));
    }

    // Strict identifier allowlist enforcement on node, storage, and vmid positions.
    if decoded_segments[0] == "nodes" && decoded_segments.len() >= 2 {
        validate_strict_identifier(&decoded_segments[1], "node")?;
        if decoded_segments.len() >= 4 {
            match decoded_segments[2].as_str() {
                "storage" => {
                    validate_strict_identifier(&decoded_segments[3], "storage")?;
                }
                "qemu" | "lxc" => {
                    parse_and_validate_vmid_str(&decoded_segments[3])?;
                }
                _ => {}
            }
        }
    } else if decoded_segments[0] == "storage" && decoded_segments.len() >= 2 {
        validate_strict_identifier(&decoded_segments[1], "storage")?;
    } else if decoded_segments.len() >= 3
        && decoded_segments[0] == "cluster"
        && decoded_segments[1] == "storage"
    {
        validate_strict_identifier(&decoded_segments[2], "storage")?;
    }

    let normalized_lower = decoded_segments.join("/");
    if normalized_lower == "access/ticket" || normalized_lower.starts_with("access/ticket/") {
        return Err(AppError::Forbidden(
            "Direct /access/ticket proxy access is blocked; use /api/auth/*".to_string(),
        ));
    }

    if normalized_lower == "cluster/config/join"
        || normalized_lower.starts_with("cluster/config/join/")
    {
        return Err(AppError::Forbidden(
            "Direct /cluster/config/join proxy access is blocked; use /api/cluster/config/join"
                .to_string(),
        ));
    }

    if let Some(last) = decoded_segments.last().map(String::as_str)
        && matches!(
            last,
            "termproxy" | "vncproxy" | "spiceproxy" | "vncshell" | "spiceshell" | "vncwebsocket"
        )
    {
        return Err(AppError::Forbidden(
            "Direct console proxy access is blocked; use /ws/... console bridges".to_string(),
        ));
    }

    let is_cluster_fw_opts = normalized_lower == "cluster/firewall/options";
    let is_node_fw_opts = decoded_segments.len() == 4
        && decoded_segments[0] == "nodes"
        && decoded_segments[2] == "firewall"
        && decoded_segments[3] == "options";
    if is_mutating_method(method) && (is_cluster_fw_opts || is_node_fw_opts) {
        return Err(AppError::Forbidden(
            "Direct firewall options mutation via smart proxy is blocked; use /api/cluster/firewall/options or /api/nodes/{node}/firewall/options so Anti-Lockout Guard is enforced"
                .to_string(),
        ));
    }

    let is_token_create = *method == Method::POST
        && decoded_segments.len() == 5
        && decoded_segments[0] == "access"
        && decoded_segments[1] == "users"
        && decoded_segments[3] == "token";
    let is_tfa_create = *method == Method::POST
        && decoded_segments.len() == 3
        && decoded_segments[0] == "access"
        && decoded_segments[1] == "tfa";
    if is_token_create || is_tfa_create {
        return Err(AppError::Forbidden(
            "Direct token/2FA creation via smart proxy is blocked; use /api/access/* endpoints"
                .to_string(),
        ));
    }

    if *method == Method::DELETE
        && (normalized_lower == "storage/local" || normalized_lower == "cluster/storage/local")
    {
        return Err(AppError::Forbidden(
            "Default 'local' storage cannot be deleted".to_string(),
        ));
    }

    let joined = raw_segments.join("/");
    let path_and_query = match uri.query() {
        Some(q) if !q.is_empty() => format!("/api2/json/{joined}?{q}"),
        _ => format!("/api2/json/{joined}"),
    };
    Ok((path_and_query, normalized_lower, decoded_segments))
}

fn validate_path_segment(seg: &str, label: &str) -> Result<(), AppError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains("..")
        || seg.contains('%')
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || seg.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(format!("invalid {label}")));
    }
    Ok(())
}

fn encode_segment(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

fn parse_ui_timeframe(raw: &str) -> UiTimeframe {
    match raw.trim().to_ascii_uppercase().as_str() {
        "1H" | "HOUR" => UiTimeframe::OneHour,
        "24H" | "1D" | "DAY" => UiTimeframe::TwentyFourHours,
        "7D" | "1W" | "WEEK" => UiTimeframe::SevenDays,
        "30D" | "1M" | "MONTH" => UiTimeframe::ThirtyDays,
        "1Y" | "YEAR" => UiTimeframe::OneYear,
        "10Y" | "DECADE" => UiTimeframe::Decade,
        _ => UiTimeframe::OneHour,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::routes::auth_router;
    use crate::auth::session::{CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use crate::config::{AppConfig, CliArgs};
    use crate::pve::client::PveClientOptions;
    use crate::pve::mock::{
        DEFAULT_MOCK_PASSWORD, MockPveCluster, MockPveState, MockVersionConfig,
    };
    use clap::Parser;
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::net::TcpListener;

    struct TestProxyHarness {
        _cluster: MockPveCluster,
        base_url: String,
        http: reqwest::Client,
        server_handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestProxyHarness {
        fn drop(&mut self) {
            self.server_handle.abort();
        }
    }

    async fn spawn_proxy_harness(version: MockVersionConfig) -> TestProxyHarness {
        let mock_state = MockPveState::new_with_version(version.clone(), None);
        let cluster = MockPveCluster::spawn_with_state(mock_state).await.unwrap();
        let cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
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
        let parsed_ver = PveVersion::parse(&version.version, &version.release, &version.repoid);
        let capabilities = Arc::new(RwLock::new(Some(PveCapabilities::from_version(parsed_ver))));
        let auth = AuthManager::new(&cfg, Arc::clone(&pve), Arc::clone(&capabilities));
        let collector =
            ClusterCollector::new(Arc::clone(&pve), Arc::clone(&auth), Duration::from_secs(60));

        let proxy_state = ProxyState {
            pve,
            auth: Arc::clone(&auth),
            collector,
            capabilities,
        };

        let app = Router::new()
            .merge(auth_router().with_state(auth))
            .merge(proxy_router().with_state(proxy_state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        TestProxyHarness {
            _cluster: cluster,
            base_url: format!("http://{addr}"),
            http,
            server_handle,
        }
    }

    async fn login_root(h: &TestProxyHarness) -> (String, String) {
        let resp = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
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

    #[tokio::test]
    async fn smart_proxy_enforces_session_and_csrf_and_blocks_ticket_endpoint() {
        let h = spawn_proxy_harness(MockVersionConfig::default()).await;

        // Unauthenticated GET -> 401
        let unauth = h
            .http
            .get(format!("{}/api/pve/version", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        let (sid, csrf) = login_root(&h).await;
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={sid}");

        // Authenticated GET via /api/pve/... works
        let ver_resp = h
            .http
            .get(format!("{}/api/pve/version", h.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(ver_resp.status(), 200);
        let ver_json: serde_json::Value = ver_resp.json().await.unwrap();
        assert_eq!(ver_json["data"]["release"], "8.4");

        // POST without X-Panel-CSRF -> 403 CSRF_INVALID
        let no_csrf = h
            .http
            .post(format!(
                "{}/api/pve/nodes/pve-02/qemu/103/status/start",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403);
        let no_csrf_json: serde_json::Value = no_csrf.json().await.unwrap();
        assert_eq!(no_csrf_json["error"]["code"], "CSRF_INVALID");

        // PUT with invalid X-Panel-CSRF -> 403
        let bad_csrf = h
            .http
            .put(format!(
                "{}/api/pve/nodes/pve-01/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, "bad-token")
            .json(&serde_json::json!({"tags": "prod"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_csrf.status(), 403);

        // POST with valid X-Panel-CSRF -> 200 returning UPID
        let start_ok = h
            .http
            .post(format!(
                "{}/api/pve/nodes/pve-02/qemu/103/status/start",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(start_ok.status(), 200);
        let start_json: serde_json::Value = start_ok.json().await.unwrap();
        assert!(
            start_json["data"]
                .as_str()
                .unwrap()
                .starts_with("UPID:pve-02:")
        );

        // Direct /access/ticket proxy attempt is blocked (403)
        let blocked = h
            .http
            .post(format!("{}/api/pve/access/ticket", h.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({"username": "root@pam", "password": DEFAULT_MOCK_PASSWORD}))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), 403);

        // Path traversal rejected (400)
        let trav = h
            .http
            .get(format!("{}/api/pve/..%2faccess/domains", h.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(trav.status(), 400);
    }

    #[tokio::test]
    async fn task_log_status_and_stop_routes_work_end_to_end_against_mock_pve() {
        let h = spawn_proxy_harness(MockVersionConfig::default()).await;
        let (sid, csrf) = login_root(&h).await;
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={sid}");

        let tasks_json: serde_json::Value = h
            .http
            .get(format!("{}/api/pve/cluster/tasks", h.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let running = tasks_json["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t.get("endtime").is_none())
            .expect("expected seeded running task");
        let upid = running["upid"].as_str().unwrap();
        let enc_upid = encode_segment(upid);

        // Fetch task log
        let log_resp: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/tasks/{enc_upid}/log?start=0&limit=50",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(log_resp["data"].as_array().unwrap().len() >= 4);

        // DELETE without CSRF -> 403
        let stop_no_csrf = h
            .http
            .delete(format!("{}/api/nodes/pve-01/tasks/{enc_upid}", h.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(stop_no_csrf.status(), 403);

        // DELETE with valid CSRF -> 200 and task transitions to stopped
        let stop_ok = h
            .http
            .delete(format!("{}/api/nodes/pve-01/tasks/{enc_upid}", h.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(stop_ok.status(), 200);

        let status_after: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/tasks/{enc_upid}/status",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_after["data"]["status"], "stopped");
    }

    #[tokio::test]
    async fn rrd_route_maps_timeframes_across_pve_versions() {
        // Test PVE 9 RRD v2 mapping (1H -> day + 3600s slice)
        let h9 = spawn_proxy_harness(MockVersionConfig {
            version: "9.2.0".into(),
            release: "9.2".into(),
            ..Default::default()
        })
        .await;
        let (sid, _) = login_root(&h9).await;
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={sid}");

        let rrd9: serde_json::Value = h9
            .http
            .get(format!("{}/api/rrd/nodes/pve-01?timeframe=1H", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rrd9["pve_timeframe"], "day");
        assert_eq!(rrd9["rrd_v2"], true);
        assert!(!rrd9["data"].as_array().unwrap().is_empty());

        let guest_rrd: serde_json::Value = h9
            .http
            .get(format!(
                "{}/api/rrd/guests/qemu/pve-01/100?timeframe=24H",
                h9.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(guest_rrd["pve_timeframe"], "day");
        assert_eq!(guest_rrd["data"].as_array().unwrap().len(), 24);
    }

    #[tokio::test]
    async fn stage9_smart_proxy_blocks_security_bypasses_and_enforces_compat_and_acme_redaction() {
        let h8 = spawn_proxy_harness(MockVersionConfig::default()).await;
        let (sid, csrf) = login_root(&h8).await;
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={sid}");

        // 1. Blocked security bypasses on /api/pve and /api2/json -> 403
        for (method, path) in [
            (reqwest::Method::PUT, "/api/pve/cluster/firewall/options"),
            (
                reqwest::Method::PUT,
                "/api2/json/nodes/pve-01/firewall/options",
            ),
            (reqwest::Method::POST, "/api/pve/nodes/pve-01/termproxy"),
            (
                reqwest::Method::POST,
                "/api/pve/nodes/pve-01/qemu/100/vncproxy",
            ),
            (
                reqwest::Method::POST,
                "/api/pve/access/users/root@pam/token/sneaky",
            ),
            (reqwest::Method::POST, "/api/pve/access/tfa/root@pam"),
            (reqwest::Method::DELETE, "/api/pve/storage/local"),
        ] {
            let resp = h8
                .http
                .request(method.clone(), format!("{}{path}", h8.base_url))
                .header(reqwest::header::COOKIE, &cookie_hdr)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({"enable": 1}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                403,
                "expected 403 for {method} {path}, got {}",
                resp.status()
            );
        }

        // 2. HA maintenance gated on PVE 8.4 -> 400
        let ha_maint = h8
            .http
            .post(format!(
                "{}/api/pve/cluster/ha/nodes/pve-01/maintenance",
                h8.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(ha_maint.status(), 400);

        // 3. ACME plugins GET via smart proxy strips `data` credentials
        let acme_res: serde_json::Value = h8
            .http
            .get(format!("{}/api/pve/cluster/acme/plugins", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        for item in acme_res["data"].as_array().unwrap_or(&vec![]) {
            assert!(
                item.get("data").is_none(),
                "ACME plugin data must be stripped"
            );
        }

        // 4. PVE 7.4 gates download-url via smart proxy -> 400
        let h7 = spawn_proxy_harness(MockVersionConfig {
            version: "7.4-19".into(),
            release: "7.4".into(),
            has_notifications: false,
            ..Default::default()
        })
        .await;
        let (sid7, csrf7) = login_root(&h7).await;
        let cookie7 = format!("{SESSION_COOKIE_NAME}={sid7}");
        let dl7 = h7
            .http
            .post(format!("{}/api/pve/nodes/pve-01/storage/local/download-url", h7.base_url))
            .header(reqwest::header::COOKIE, &cookie7)
            .header(CSRF_HEADER_NAME, &csrf7)
            .json(&serde_json::json!({"url": "https://example.com/a.iso", "filename": "a.iso", "content": "iso"}))
            .send()
            .await
            .unwrap();
        assert_eq!(dl7.status(), 400);

        // 5. PVE 9.0 rejects glusterfs storage & VM.Monitor role privilege via smart proxy -> 400
        let h9 = spawn_proxy_harness(MockVersionConfig {
            version: "9.0.1".into(),
            release: "9.0".into(),
            ..Default::default()
        })
        .await;
        let (sid9, csrf9) = login_root(&h9).await;
        let cookie9 = format!("{SESSION_COOKIE_NAME}={sid9}");
        let gluster = h9
            .http
            .post(format!("{}/api/pve/storage", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .header(CSRF_HEADER_NAME, &csrf9)
            .json(
                &serde_json::json!({"storage": "gfs1", "type": "glusterfs", "server": "10.0.0.9"}),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(gluster.status(), 400);

        let vm_mon = h9
            .http
            .post(format!("{}/api/pve/access/roles", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .header(CSRF_HEADER_NAME, &csrf9)
            .json(&serde_json::json!({"roleid": "BadRole9", "privs": "VM.Audit,VM.Monitor"}))
            .send()
            .await
            .unwrap();
        assert_eq!(vm_mon.status(), 400);
    }
}
