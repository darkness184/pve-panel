//! Stage 11 — Full End-to-End QA Integration Suite (`cargo test --test qa_e2e`).
//!
//! Exercises the real Axum HTTP/SSE/WebSocket router (`build_app_router`) end-to-end
//! against the built-in `--mock-pve` 2-node cluster simulator (`pve-01`, `pve-02`):
//! 1. Full QEMU VM & LXC Container lifecycle (create, power, snapshots, clone, template,
//!    migrate, hardware, resize/move, Cloud-Init, pending diff/revert/apply, UPID tasks, destroy).
//! 2. Storage & backup (zero-RAM 8 MiB streaming upload with exact byte & SHA1 verification,
//!    mid-stream abort safety, download-url, /aplinfo catalog, vzdump, protected guard,
//!    notes, PBS file-restore list/download/restore, QEMU/LXC restore, storage digest 409).
//! 3. WebSocket wire protocols (`pve-xtermjs` UTF-8 byte framing, resize, keepalive, `"OK"`
//!    stripping; noVNC RFB 3.8 handshake/framebuffer/key events; Mode B 4401 ticket elevation;
//!    zero ticket URL exposure; auth/CSRF/Origin/param rejection).
//! 4. Failover chaos (503 & dead-TCP failover + event broadcast + SSE `event: failover`,
//!    non-idempotent POST rotation without replay, primary recovery, 4-layer multi-URL config).
//! 5. PVE 6.4 / 7.4 / 8.4 / 9.3 compatibility matrix end-to-end across all gated endpoints.
//! 6. Auth & security regressions (2FA, CSRF 403, digest 409, Anti-Lockout Guard 409 + override,
//!    secret scrubbing in responses/errors/SSE, path traversal 400, malformed JSON envelopes).

use axum::body::Bytes;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use pve_panel::auth::AuthManager;
use pve_panel::auth::session::{CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
use pve_panel::config::{ApiTokenConfig, AppConfig, CliArgs, ClusterProfileConfig};
use pve_panel::pve::client::{PveClient, PveClientOptions, UpstreamAuth};
use pve_panel::pve::collector::ClusterCollector;
use pve_panel::pve::compat::{PveCapabilities, detect_capabilities};
use pve_panel::pve::fleet::{CLUSTER_ID_HEADER, ClusterSource, FleetRegistry};
use pve_panel::pve::mock::{
    DEFAULT_MOCK_PASSWORD, DEFAULT_MOCK_TFA_CODE, DEFAULT_MOCK_TFA_PASSWORD, DEFAULT_MOCK_TFA_USER,
    DEFAULT_MOCK_TOKEN, DEFAULT_MOCK_USER, MOCK_EDGE_VN_TOKEN, MOCK_HOMELAB_GPU_TOKEN,
    MockPveCluster, MockPveFleet, MockPveState, MockStorage, MockVersionConfig,
};
use pve_panel::pve::ws_proxy::{
    HandshakeOutcome, TermHandshakeMachine, WS_CLOSE_TICKET_REQUIRED, encode_term_input,
    encode_term_keepalive, encode_term_resize,
};
use pve_panel::security::{
    CSP_HEADER_VALUE, HSTS_HEADER_VALUE, REFERRER_POLICY_VALUE, X_CONTENT_TYPE_OPTIONS_VALUE,
    X_FRAME_OPTIONS_VALUE,
};
use pve_panel::tls::{TlsMode, auto_tls_paths, resolve_tls_material, serve_https};
use pve_panel::web_assets::WebAssetsConfig;
use pve_panel::{AppState, build_app_router};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::http::header::{COOKIE as WS_COOKIE, ORIGIN as WS_ORIGIN};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use url::Url;

fn encode_seg(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("pve-panel-{prefix}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create isolated temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct QaHarness {
    cluster: MockPveCluster,
    pve: Arc<PveClient>,
    addr: SocketAddr,
    base_url: String,
    http: reqwest::Client,
    server_handle: JoinHandle<()>,
    collector_handle: Option<JoinHandle<()>>,
}

impl Drop for QaHarness {
    fn drop(&mut self) {
        if let Some(h) = self.collector_handle.take() {
            h.abort();
        }
        self.server_handle.abort();
    }
}

struct QaHarnessOptions {
    version: MockVersionConfig,
    token: Option<String>,
    dev_web_dir: Option<PathBuf>,
    spawn_collector: bool,
    poll_interval_ms: u64,
    custom_urls: Option<Vec<Url>>,
}

impl Default for QaHarnessOptions {
    fn default() -> Self {
        Self {
            version: MockVersionConfig::default(),
            token: None,
            dev_web_dir: None,
            spawn_collector: false,
            poll_interval_ms: 250,
            custom_urls: None,
        }
    }
}

async fn spawn_qa_harness(opts: QaHarnessOptions) -> QaHarness {
    let extra_tok_owned = opts
        .token
        .as_deref()
        .map(|raw| ApiTokenConfig::parse(raw).expect("valid mock token"))
        .map(|t| (t.raw_value(), t.user));
    let extra_tok_ref = extra_tok_owned
        .as_ref()
        .map(|(raw, u)| (raw.as_str(), u.as_str()));

    let mock_state = MockPveState::new_with_version(opts.version.clone(), extra_tok_ref);
    let cluster = MockPveCluster::spawn_with_state(mock_state)
        .await
        .expect("spawn mock PVE cluster");
    let urls = opts.custom_urls.unwrap_or_else(|| cluster.urls());

    let cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
    let mut cfg =
        AppConfig::load_from_sources(&cli, &HashMap::new(), Path::new(".")).expect("load config");
    cfg.pve_urls = urls.clone();
    cfg.poll_interval_ms = opts.poll_interval_ms;
    cfg.dev_web_dir = opts.dev_web_dir.clone();
    cfg.token = opts
        .token
        .as_deref()
        .map(|t| ApiTokenConfig::parse(t).expect("parse token"));

    let pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls,
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .expect("build PveClient"),
    );

    let probe_auth = UpstreamAuth::ApiToken {
        header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
    };
    let caps = detect_capabilities(&pve, &probe_auth)
        .await
        .expect("detect PVE capabilities");
    let capabilities: Arc<RwLock<Option<PveCapabilities>>> = Arc::new(RwLock::new(Some(caps)));

    let cfg = Arc::new(cfg);
    let auth = AuthManager::new(&cfg, Arc::clone(&pve), Arc::clone(&capabilities));
    let collector = ClusterCollector::new(
        Arc::clone(&pve),
        Arc::clone(&auth),
        Duration::from_millis(cfg.poll_interval_ms),
    );
    let collector_handle = if opts.spawn_collector {
        Some(collector.spawn())
    } else {
        None
    };

    let app = build_app_router(AppState::from_single_cluster(
        cfg,
        Arc::clone(&pve),
        auth,
        collector,
        capabilities,
        WebAssetsConfig {
            dev_web_dir: opts.dev_web_dir,
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind QA server");
    let addr = listener.local_addr().expect("QA local_addr");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("build reqwest client");

    QaHarness {
        cluster,
        pve,
        addr,
        base_url: format!("http://{addr}"),
        http,
        server_handle,
        collector_handle,
    }
}

struct SessionCreds {
    sid: String,
    cookie_header: String,
    csrf: String,
}

async fn login_root(h: &QaHarness) -> SessionCreds {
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
        .expect("POST /api/auth/login");
    assert_eq!(resp.status(), 200);
    let set_cookie = resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("Set-Cookie header present")
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"),
        "cookie missing security attributes: {set_cookie}"
    );
    let sid = set_cookie
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let raw_body = resp.text().await.unwrap();
    assert!(
        !raw_body.contains("PVEAuthCookie")
            && !raw_body.contains("PVEAPIToken")
            && !raw_body.contains("PVE:root@pam"),
        "login response leaked upstream credentials: {raw_body}"
    );
    let json: serde_json::Value = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(json["authenticated"], true);
    let csrf = json["csrf_token"].as_str().unwrap().to_string();
    assert!(!csrf.is_empty());
    SessionCreds {
        cookie_header: format!("{SESSION_COOKIE_NAME}={sid}"),
        sid,
        csrf,
    }
}

async fn fetch_appliance_session(h: &QaHarness) -> SessionCreds {
    let resp = h
        .http
        .get(format!("{}/api/auth/status", h.base_url))
        .send()
        .await
        .expect("GET /api/auth/status");
    assert_eq!(resp.status(), 200);
    let set_cookie = resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("appliance Set-Cookie header")
        .to_str()
        .unwrap()
        .to_string();
    let sid = set_cookie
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
    SessionCreds {
        cookie_header: format!("{SESSION_COOKIE_NAME}={sid}"),
        sid,
        csrf,
    }
}

fn extract_upid(val: &serde_json::Value) -> String {
    val["data"]["upid"]
        .as_str()
        .or_else(|| val["data"].as_str())
        .expect("expected UPID string in response")
        .to_string()
}

fn json_u64(val: &serde_json::Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<u64>().ok()))
}

fn build_ws_request(
    addr: SocketAddr,
    path_and_query: &str,
    sid: Option<&str>,
    origin: Option<&str>,
) -> tokio_tungstenite::tungstenite::http::Request<()> {
    let url = format!("ws://{addr}{path_and_query}");
    let mut req = url.into_client_request().expect("valid WS request");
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
                Some(Ok(WsMessage::Binary(b))) => acc.extend_from_slice(&b),
                Some(Ok(WsMessage::Text(t))) => acc.extend_from_slice(t.as_bytes()),
                Some(Ok(WsMessage::Ping(_))) | Some(Ok(WsMessage::Pong(_))) => {}
                other => panic!("unexpected WS frame reading {min_bytes}B: {other:?}"),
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
                Some(Ok(WsMessage::Binary(b))) => buf.extend_from_slice(&b),
                Some(Ok(WsMessage::Text(t))) => buf.extend_from_slice(t.as_bytes()),
                Some(Ok(WsMessage::Ping(_))) | Some(Ok(WsMessage::Pong(_))) => {}
                other => panic!("WS closed before finding '{needle}': {other:?}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for '{needle}'; output so far: {:?}",
            String::from_utf8_lossy(&buf)
        )
    });
    String::from_utf8_lossy(&buf).to_string()
}

// =============================================================================
// 1. Full QEMU VM & LXC Container Lifecycle E2E
// =============================================================================

#[tokio::test]
async fn qa_01_full_guest_lifecycle() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;

    // Real HTTP realm discovery + login + session status check
    let realms: serde_json::Value = h
        .http
        .get(format!("{}/api/auth/realms", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(realms["default_realm"], "pam");

    let sess = login_root(&h).await;
    let status: serde_json::Value = h
        .http
        .get(format!("{}/api/auth/status", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["authenticated"], true);
    assert_eq!(status["username"], DEFAULT_MOCK_USER);

    let next: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/nextid", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(next["data"]["vmid"].as_u64().unwrap() >= 104);

    // Create QEMU VM 110 & LXC Container 210
    let vm_create: serde_json::Value = h
        .http
        .post(format!("{}/api/nodes/pve-01/qemu", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "vmid": 110,
            "name": "qa-vm-01",
            "ostype": "l26",
            "scsi0": "local-nvme:32,discard=on,iothread=1",
            "net0": "virtio,bridge=vmbr0,firewall=1",
            "cores": 2,
            "memory": 2048,
            "tags": "qa;lifecycle"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vm_create_upid = extract_upid(&vm_create);
    assert!(vm_create_upid.starts_with("UPID:pve-01:"));

    let ct_create: serde_json::Value = h
        .http
        .post(format!("{}/api/nodes/pve-01/lxc", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "vmid": 210,
            "hostname": "qa-ct-01",
            "ostemplate": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
            "rootfs": "local-nvme:8",
            "mp0": "local-nvme:16,mp=/srv/data,backup=1",
            "unprivileged": 1,
            "features": "nesting=1",
            "cores": 2,
            "memory": 1024,
            "net0": "name=eth0,bridge=vmbr0,ip=192.168.10.210/24,gw=192.168.10.1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ct_create_upid = extract_upid(&ct_create);
    assert!(ct_create_upid.starts_with("UPID:pve-01:"));

    // Poll UPID task status & logs for created VM + stop the seeded running task
    let enc_vm_upid = encode_seg(&vm_create_upid);
    let task_status: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/tasks/{enc_vm_upid}/status",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(task_status["data"]["status"], "stopped");

    let task_log: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/tasks/{enc_vm_upid}/log?start=0&limit=100",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!task_log["data"].as_array().unwrap().is_empty());

    // Verify cluster snapshot lists created guests and active tasks; stop seeded running task
    let snap: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/snapshot", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        snap["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "qemu/110")
    );
    assert!(
        snap["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "lxc/210")
    );
    if let Some(running_task) = snap["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t.get("endtime").is_none())
    {
        let running_upid = encode_seg(running_task["upid"].as_str().unwrap());
        let running_node = running_task["node"].as_str().unwrap();
        let stop_task_resp = h
            .http
            .delete(format!(
                "{}/api/nodes/{running_node}/tasks/{running_upid}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(stop_task_resp.status(), 200);
    }

    // Power lifecycle on VM 110 & LXC 210: start -> shutdown -> start -> stop -> start -> reboot
    for (gtype, vmid) in [("qemu", 110u32), ("lxc", 210u32)] {
        for (action, expected_state) in [
            ("start", "running"),
            ("shutdown", "stopped"),
            ("start", "running"),
            ("stop", "stopped"),
            ("start", "running"),
            ("reboot", "running"),
        ] {
            let p_resp = h
                .http
                .post(format!(
                    "{}/api/nodes/pve-01/guests/{gtype}/{vmid}/status/{action}",
                    h.base_url
                ))
                .header(reqwest::header::COOKIE, &sess.cookie_header)
                .header(CSRF_HEADER_NAME, &sess.csrf)
                .send()
                .await
                .unwrap();
            assert_eq!(
                p_resp.status(),
                200,
                "power action {action} failed for {gtype}/{vmid}"
            );
            let p_json: serde_json::Value = p_resp.json().await.unwrap();
            assert!(extract_upid(&p_json).starts_with("UPID:pve-01:"));

            let st: serde_json::Value = h
                .http
                .get(format!(
                    "{}/api/nodes/pve-01/guests/{gtype}/{vmid}/status",
                    h.base_url
                ))
                .header(reqwest::header::COOKIE, &sess.cookie_header)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(st["data"]["status"], expected_state);
        }
    }

    // Hardware add/edit on running VM 110 -> /pending diff -> revert net1 -> reboot apply
    let cfg0: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d0 = cfg0["data"]["digest"].as_str().unwrap().to_string();
    assert_eq!(d0.len(), 40);

    let staged: serde_json::Value = h
        .http
        .put(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "digest": d0,
            "cores": 4,
            "memory": 4096,
            "net1": "virtio,bridge=vmbr1,tag=20",
            "ide2": "none,media=cloudinit"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d1 = staged["data"]["digest"].as_str().unwrap().to_string();
    assert_ne!(d0, d1);
    assert_eq!(json_u64(&staged["data"]["config"]["cores"]), Some(2));
    assert_eq!(
        json_u64(&staged["data"]["pending_map"]["cores"]["pending"]),
        Some(4)
    );
    assert_eq!(
        json_u64(&staged["data"]["pending_map"]["memory"]["pending"]),
        Some(4096)
    );
    assert!(staged["data"]["pending_map"].get("net1").is_some());

    let pending_resp: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/pending",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        pending_resp["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["key"] == "cores" && json_u64(&row["pending"]) == Some(4))
    );

    // Revert only `net1`
    let rev: serde_json::Value = h
        .http
        .post(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/pending/revert",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "keys": ["net1"], "digest": d1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rev["data"]["pending_map"].get("net1").is_none());
    assert_eq!(
        json_u64(&rev["data"]["pending_map"]["cores"]["pending"]),
        Some(4)
    );

    // Reboot applies remaining staged changes (`cores=4`, `memory=4096`)
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/status/reboot",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let cfg_applied: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(json_u64(&cfg_applied["data"]["config"]["cores"]), Some(4));
    assert_eq!(
        json_u64(&cfg_applied["data"]["config"]["memory"]),
        Some(4096)
    );
    assert!(
        cfg_applied["data"]["pending"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Disk resize (+16G -> 48G, shrink rejected 400) & disk move -> ceph-rbd
    assert_eq!(
        h.http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/disk/resize",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({ "disk": "scsi0", "size": "-4G" }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        h.http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/disk/resize",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({ "disk": "scsi0", "size": "+16G" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/disk/move",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "disk": "scsi0",
                "storage": "ceph-rbd",
                "delete_source": false
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let cfg_disk: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scsi0 = cfg_disk["data"]["config"]["scsi0"].as_str().unwrap();
    assert!(scsi0.starts_with("ceph-rbd:vm-110-disk-0"));
    assert!(scsi0.contains("size=48G"));
    assert!(scsi0.contains("discard=on"));
    assert!(scsi0.contains("iothread=1"));
    assert_eq!(
        cfg_disk["data"]["config"]["unused0"],
        "local-nvme:vm-110-disk-0"
    );

    // Cloud-Init config (cipassword scrubbed + sshkeys decoded roundtrip) + regenerate
    let d_ci = cfg_disk["data"]["digest"].as_str().unwrap();
    let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIQaStage11Key qa@prod";
    let ci_resp = h
        .http
        .put(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "digest": d_ci,
            "ciuser": "qaops",
            "cipassword": "qa-super-secret-ci-pass",
            "sshkeys": ssh_pub,
            "ipconfig0": "ip=192.168.10.110/24,gw=192.168.10.1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ci_resp.status(), 200);
    let ci_raw = ci_resp.text().await.unwrap();
    assert!(!ci_raw.contains("qa-super-secret-ci-pass"));
    let ci_json: serde_json::Value = serde_json::from_str(&ci_raw).unwrap();
    assert_eq!(ci_json["data"]["config"]["ciuser"], "qaops");
    assert_eq!(ci_json["data"]["config"]["sshkeys_decoded"], ssh_pub);

    assert_eq!(
        h.http
            .put(format!(
                "{}/api/nodes/pve-01/qemu/110/cloudinit",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Snapshot create -> list -> config -> mutate -> rollback -> delete
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/snapshots",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "snapname": "qa_snap_1",
                "description": "Stage 11 checkpoint",
                "vmstate": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let snap_list: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/snapshots",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        snap_list["data"]["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "qa_snap_1")
    );
    let snap_cfg: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/snapshots/qa_snap_1/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_cfg["data"]["description"], "Stage 11 checkpoint");

    // Mutate tags and verify rollback restores `qa;lifecycle`
    let pre_mut: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d_mut = pre_mut["data"]["digest"].as_str().unwrap();
    assert_eq!(
        h.http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({ "digest": d_mut, "tags": "drifted-tag" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/snapshots/qa_snap_1/rollback",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let post_rb: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post_rb["data"]["config"]["tags"], "qa;lifecycle");

    assert_eq!(
        h.http
            .delete(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/snapshots/qa_snap_1",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let snaps_after_del: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/110/snapshots",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !snaps_after_del["data"]["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "qa_snap_1")
    );

    // Clone VM 110 -> 111, migrate 110 online pve-01 -> pve-02, template 111, linked-clone 112
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/clone",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "newid": 111,
                "name": "qa-vm-clone",
                "full": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/110/migrate",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "target": "pve-02",
                "online": true,
                "with_local_disks": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .get(format!(
                "{}/api/nodes/pve-02/guests/qemu/110/status",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Convert stopped clone 111 to template -> starting template blocked -> linked-clone 112
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/111/template",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/111/status/start",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/111/clone",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "newid": 112,
                "name": "qa-vm-linked",
                "full": false
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Protection guard on seeded VM 101 blocks destroy
    let _ = h
        .http
        .post(format!(
            "{}/api/nodes/pve-01/guests/qemu/101/status/stop",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(
        h.http
            .delete(format!("{}/api/nodes/pve-01/guests/qemu/101", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // Stop & destroy VM 110 (pve-02), VM 112 (pve-01), and LXC 210 (pve-01) -> verify 404
    for (node, gtype, vmid) in [
        ("pve-02", "qemu", 110u32),
        ("pve-01", "qemu", 112u32),
        ("pve-01", "lxc", 210u32),
    ] {
        let _ = h
            .http
            .post(format!(
                "{}/api/nodes/{node}/guests/{gtype}/{vmid}/status/stop",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(
            h.http
                .delete(format!(
                    "{}/api/nodes/{node}/guests/{gtype}/{vmid}",
                    h.base_url
                ))
                .header(reqwest::header::COOKIE, &sess.cookie_header)
                .header(CSRF_HEADER_NAME, &sess.csrf)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            h.http
                .get(format!(
                    "{}/api/nodes/{node}/guests/{gtype}/{vmid}/status",
                    h.base_url
                ))
                .header(reqwest::header::COOKIE, &sess.cookie_header)
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
}

// =============================================================================
// 2. Storage Browser, Zero-RAM 8 MiB Streaming Upload & Backup / PBS Restore
// =============================================================================

#[tokio::test]
async fn qa_02_storage_streaming_upload_and_backup_restore() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;
    let sess = login_root(&h).await;

    // List node & cluster storages and content
    let node_st: serde_json::Value = h
        .http
        .get(format!("{}/api/nodes/pve-01/storage", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(node_st["data"].as_array().unwrap().len() >= 4);

    let cluster_st: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/storage", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        cluster_st["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["storage"] == "nas-iso")
    );

    let local_content: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/storage/local/content",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!local_content["data"].as_array().unwrap().is_empty());

    // Zero-RAM streaming upload: 8 MiB (128 x 64 KiB chunks) streamed on-the-fly directly to pve-02.
    // Exceeds Axum's 2 MiB DefaultBodyLimit and the 4 MiB proxy cap without full-body RAM allocation.
    let chunk_size: usize = 64 * 1024;
    let chunk_count: usize = 128; // 8 MiB exact
    let total_file_bytes: u64 = (chunk_size * chunk_count) as u64;

    let make_chunk = move |idx: usize| -> Vec<u8> {
        let mut buf = vec![0u8; chunk_size];
        let seed = (idx as u8).wrapping_mul(31).wrapping_add(7);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = seed.wrapping_add((i % 251) as u8);
        }
        buf
    };

    let mut expected_hasher = Sha1::new();
    for idx in 0..chunk_count {
        expected_hasher.update(make_chunk(idx));
    }
    let expected_sha1 = hex::encode(expected_hasher.finalize());

    let boundary = "----Qa11ZeroRamStreamBoundary9988";
    let preamble = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\niso\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"qa11-8mib-stream.iso\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    );
    let epilogue = format!("\r\n--{boundary}--\r\n");
    let content_length = preamble.len() as u64 + total_file_bytes + epilogue.len() as u64;

    let upload_stream = futures_util::stream::unfold(
        (
            Some(preamble.into_bytes()),
            0usize,
            Some(epilogue.into_bytes()),
        ),
        move |(head, idx, tail)| async move {
            if let Some(h_bytes) = head {
                return Some((
                    Ok::<Bytes, std::io::Error>(Bytes::from(h_bytes)),
                    (None, idx, tail),
                ));
            }
            if idx < chunk_count {
                return Some((Ok(Bytes::from(make_chunk(idx))), (None, idx + 1, tail)));
            }
            if let Some(t_bytes) = tail {
                return Some((Ok(Bytes::from(t_bytes)), (None, idx, None)));
            }
            None
        },
    );

    let upload_resp = h
        .http
        .post(format!(
            "{}/api/nodes/pve-02/storage/local/upload",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .header(reqwest::header::CONTENT_LENGTH, content_length.to_string())
        .body(reqwest::Body::wrap_stream(upload_stream))
        .send()
        .await
        .expect("8 MiB streaming upload");
    assert_eq!(upload_resp.status(), 200);
    let upload_json: serde_json::Value = upload_resp.json().await.unwrap();
    assert!(
        upload_json["data"]
            .as_str()
            .unwrap()
            .starts_with("UPID:pve-02:")
    );

    let records = h.cluster.state.upload_records();
    let rec = records
        .iter()
        .find(|r| r.filename == "qa11-8mib-stream.iso")
        .expect("upload record captured");
    assert_eq!(rec.received_by_node, "pve-02");
    assert_eq!(rec.bytes_received, total_file_bytes);
    assert_eq!(rec.sha1, expected_sha1);
    assert!(rec.content_type_header.contains(boundary));
    assert_eq!(rec.content_length_header, Some(content_length));

    let pve2_isos: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-02/storage/local/content?content=iso",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let listed = pve2_isos["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["volid"] == "local:iso/qa11-8mib-stream.iso")
        .expect("uploaded 8 MiB ISO listed on pve-02");
    assert_eq!(listed["size"], total_file_bytes);

    // Mid-stream client disconnect aborts cleanly without leaving a corrupt partial volume
    let abort_pre = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\niso\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"qa11-aborted.iso\"\r\n\r\nPARTIAL"
    );
    let broken_stream = futures_util::stream::unfold(
        (Some(abort_pre.into_bytes()), false),
        |(head, done)| async move {
            if let Some(b) = head {
                return Some((Ok::<Bytes, std::io::Error>(Bytes::from(b)), (None, false)));
            }
            if !done {
                tokio::time::sleep(Duration::from_millis(40)).await;
                return Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "client aborted mid-stream",
                    )),
                    (None, true),
                ));
            }
            None
        },
    );
    let _ = h
        .http
        .post(format!(
            "{}/api/nodes/pve-01/storage/local/upload",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(reqwest::Body::wrap_stream(broken_stream))
        .send()
        .await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(h.cluster.state.aborted_upload_count() >= 1);

    // ISO download-url checksum validation & success + /aplinfo template catalog download
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "url": "https://mirror.example.org/qa11.iso",
                "filename": "qa11.iso",
                "content": "iso",
                "checksum-algorithm": "sha256",
                "checksum": "short"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "url": "https://mirror.example.org/qa11.iso",
                "filename": "qa11.iso",
                "content": "iso",
                "checksum-algorithm": "sha256",
                "checksum": "b".repeat(64)
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let apl: serde_json::Value = h
        .http
        .get(format!("{}/api/nodes/pve-01/aplinfo", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let first_tmpl = apl["data"][0]["template"].as_str().unwrap().to_string();
    assert_eq!(
        h.http
            .post(format!("{}/api/nodes/pve-01/aplinfo", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({ "storage": "local", "template": first_tmpl }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Cluster storage config digest optimistic lock (200 valid -> 409 stale)
    let st_get: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/storage/nas-iso", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st_digest = st_get["data"]["digest"].as_str().unwrap().to_string();
    assert_eq!(
        h.http
            .put(format!("{}/api/cluster/storage/nas-iso", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "digest": st_digest,
                "content": "iso,vztmpl,snippets"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .put(format!("{}/api/cluster/storage/nas-iso", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "digest": st_digest,
                "content": "iso"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    // vzdump backup -> protected delete guard -> notes edit -> PBS file-restore -> full restore -> delete
    let bk: serde_json::Value = h
        .http
        .post(format!("{}/api/nodes/pve-01/vzdump", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "vmid": 100,
            "storage": "pbs-backup",
            "mode": "snapshot",
            "compress": "zstd",
            "notes-template": "QA11 {{guestname}} ({{vmid}})",
            "protected": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bk["data"].as_str().unwrap().contains(":vzdump:"));

    let bks: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/storage/pbs-backup/content?content=backup&vmid=100",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bk_vol = bks["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["notes"] == "QA11 k8s-cp-01 (100)")
        .expect("new vzdump backup listed");
    assert_eq!(bk_vol["protected"], 1);
    let volid = bk_vol["volid"].as_str().unwrap().to_string();
    let enc_vol = encode_seg(&volid);

    // Protected volume delete blocked (400)
    assert_eq!(
        h.http
            .delete(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/content/{enc_vol}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // Update notes & unprotect
    assert_eq!(
        h.http
            .put(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/content/{enc_vol}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "notes": "QA11 verified archive",
                "protected": false
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // PBS file-restore list, streaming download, and selective restore
    let fr_list: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/storage/pbs-backup/file-restore/list?volume={enc_vol}&path=%2Fetc",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        fr_list["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"] == "/etc/hostname")
    );

    let fr_dl = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/storage/pbs-backup/file-restore/download?volume={enc_vol}&path=%2Fetc%2Fhostname",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(fr_dl.status(), 200);
    assert_eq!(
        fr_dl
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    assert_eq!(fr_dl.text().await.unwrap().trim(), "k8s-cp-01");

    assert_eq!(
        h.http
            .post(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/file-restore/restore",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "volume": volid,
                "paths": ["/etc/hostname"],
                "target_vmid": 100,
                "target_path": "/tmp/qa11-restore"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Full QEMU restore to VMID 170 on pve-02 + force guard + LXC restore to 270
    assert_eq!(
        h.http
            .post(format!("{}/api/nodes/pve-02/restore", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "vmid": 170,
                "archive": volid,
                "storage": "local-nvme",
                "name": "qa11-restored-vm",
                "unique": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!("{}/api/nodes/pve-02/restore", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({ "vmid": 170, "archive": volid, "force": false }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        h.http
            .post(format!("{}/api/nodes/pve-02/restore", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "vmid": 170,
                "archive": volid,
                "force": true,
                "name": "qa11-restored-overwrite"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.http
            .post(format!("{}/api/nodes/pve-01/restore", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "vmid": 270,
                "archive": "pbs-backup:backup/ct/200/2026-12-28T01:30:00Z",
                "storage": "local-nvme",
                "name": "qa11-restored-ct"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Unprotected backup delete now succeeds
    assert_eq!(
        h.http
            .delete(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/content/{enc_vol}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

// =============================================================================
// 3. WebSocket Wire Protocols (pve-xtermjs, noVNC RFB 3.8, Mode B 4401, Guards)
// =============================================================================

#[tokio::test]
async fn qa_03_websocket_wire_protocols_xterm_novnc_and_4401() {
    // Wire-framing invariants (UTF-8 byte length, resize, keepalive, OK handshake machine)
    let utf8_sample = "Xin chào Việt Nam 🚀";
    assert_eq!(utf8_sample.len(), 25);
    assert_eq!(utf8_sample.chars().count(), 19);
    assert_eq!(
        encode_term_input(utf8_sample),
        format!("0:25:{utf8_sample}")
    );
    assert_eq!(encode_term_resize(132, 43), "1:132:43:");
    assert_eq!(encode_term_keepalive(), "2");

    let mut split_hs = TermHandshakeMachine::new();
    assert_eq!(split_hs.feed(b"O"), HandshakeOutcome::NeedMoreBytes);
    assert_eq!(
        split_hs.feed(b"Kbanner\r\n"),
        HandshakeOutcome::Confirmed {
            remainder: b"banner\r\n".to_vec()
        }
    );

    // Mode A full live WS protocol tests
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;
    let sess = login_root(&h).await;
    let same_origin = format!("http://{}", h.addr);

    // Unauthorized / Forbidden / Invalid WS rejections
    for (path, sid, origin, expected_status) in [
        ("/ws/node/pve-01/term", None, None, 401u16),
        (
            "/ws/qemu/pve-01/100/vnc",
            Some(sess.sid.as_str()),
            None,
            403,
        ),
        (
            "/ws/node/pve-01/term?csrf=wrong-csrf",
            Some(sess.sid.as_str()),
            Some(same_origin.as_str()),
            403,
        ),
        (
            &format!("/ws/node/pve-01/term?csrf={}", sess.csrf),
            Some(sess.sid.as_str()),
            Some("https://evil.example"),
            403,
        ),
        (
            &format!("/ws/qemu/pve-01/99/vnc?csrf={}", sess.csrf),
            Some(sess.sid.as_str()),
            Some(same_origin.as_str()),
            400,
        ),
        (
            &format!("/ws/qemu/pve-01/100/term?csrf={}&serial=ttyS9", sess.csrf),
            Some(sess.sid.as_str()),
            Some(same_origin.as_str()),
            400,
        ),
    ] {
        let res =
            tokio_tungstenite::connect_async(build_ws_request(h.addr, path, sid, origin)).await;
        match res {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status().as_u16(), expected_status, "path={path}");
            }
            other => panic!("expected HTTP {expected_status} for {path}, got {other:?}"),
        }
    }

    // Live Node Shell pve-xtermjs: no upstream ticket in browser URL/headers/banner, UTF-8, resize, keepalive
    let node_ws_path = format!("/ws/node/pve-01/term?csrf={}", sess.csrf);
    assert!(!node_ws_path.contains("vncticket"));
    assert!(!node_ws_path.contains("PVEVNC"));
    let (mut term_ws, upgrade_resp) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &node_ws_path,
        Some(&sess.sid),
        Some(&same_origin),
    ))
    .await
    .expect("connect node term WS");
    for (_, val) in upgrade_resp.headers() {
        let text = String::from_utf8_lossy(val.as_bytes());
        assert!(!text.contains("PVEVNC:") && !text.contains("PVEAuthCookie"));
    }

    let banner = read_term_until(&mut term_ws, "root@pve-01:~# ").await;
    assert!(!banner.starts_with("OK"));
    assert!(!banner.contains("PVEVNC:") && !banner.contains("PVEAuthCookie"));

    // Resize + keepalive ping + multi-byte UTF-8 echo
    term_ws
        .send(WsMessage::Text(
            r#"{"type":"resize","cols":140,"rows":45}"#.into(),
        ))
        .await
        .unwrap();
    term_ws
        .send(WsMessage::Text(r#"{"type":"ping"}"#.into()))
        .await
        .unwrap();
    term_ws
        .send(WsMessage::Text(
            r#"{"type":"input","data":"stty size\r"}"#.into(),
        ))
        .await
        .unwrap();
    let stty_out = read_term_until(&mut term_ws, "45 140").await;
    assert!(stty_out.contains("45 140"));

    term_ws
        .send(WsMessage::Text(
            serde_json::json!({ "type": "input", "data": "echo Tiếng Việt 日本語 🦀\r" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let utf8_out = read_term_until(&mut term_ws, "Tiếng Việt 日本語 🦀\r\n").await;
    assert!(utf8_out.contains("Tiếng Việt 日本語 🦀"));
    let _ = term_ws.close(None).await;

    // Live LXC & QEMU Serial pve-xtermjs
    let (mut lxc_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/lxc/pve-01/200/term?csrf={}", sess.csrf),
        Some(&sess.sid),
        Some(&same_origin),
    ))
    .await
    .unwrap();
    let lxc_out = read_term_until(&mut lxc_ws, "root@edge-proxy:/# ").await;
    assert!(!lxc_out.starts_with("OK"));
    let _ = lxc_ws.close(None).await;

    let (mut serial_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/qemu/pve-01/100/term?csrf={}&serial=serial0", sess.csrf),
        Some(&sess.sid),
        Some(&same_origin),
    ))
    .await
    .unwrap();
    let serial_out = read_term_until(&mut serial_ws, "root@k8s-cp-01:~# ").await;
    assert!(!serial_out.starts_with("OK"));
    let _ = serial_ws.close(None).await;

    // Live noVNC RFB 003.008 handshake + framebuffer + key event
    let (mut vnc_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/qemu/pve-01/100/vnc?csrf={}", sess.csrf),
        Some(&sess.sid),
        Some(&same_origin),
    ))
    .await
    .unwrap();
    let greeting = read_ws_bytes(&mut vnc_ws, 12).await;
    assert_eq!(&greeting[..12], b"RFB 003.008\n");

    vnc_ws
        .send(WsMessage::Binary(Bytes::from_static(b"RFB 003.008\n")))
        .await
        .unwrap();
    assert_eq!(&read_ws_bytes(&mut vnc_ws, 2).await[..2], &[1, 1]);

    vnc_ws
        .send(WsMessage::Binary(Bytes::from_static(&[1])))
        .await
        .unwrap();
    assert_eq!(&read_ws_bytes(&mut vnc_ws, 4).await[..4], &[0, 0, 0, 0]);

    vnc_ws
        .send(WsMessage::Binary(Bytes::from_static(&[1])))
        .await
        .unwrap();
    let srv_init = read_ws_bytes(&mut vnc_ws, 24).await;
    assert_eq!(u16::from_be_bytes([srv_init[0], srv_init[1]]), 640);
    assert_eq!(u16::from_be_bytes([srv_init[2], srv_init[3]]), 360);

    let mut fbu_req = vec![3u8, 0, 0, 0, 0, 0];
    fbu_req.extend_from_slice(&640u16.to_be_bytes());
    fbu_req.extend_from_slice(&360u16.to_be_bytes());
    vnc_ws
        .send(WsMessage::Binary(Bytes::from(fbu_req)))
        .await
        .unwrap();
    let fbu = read_ws_bytes(&mut vnc_ws, 4 + 12 + 640 * 360 * 4).await;
    assert_eq!(fbu[0], 0);

    // Send KeyEvent 'Q' down/up
    let mut inc_req = vec![3u8, 1, 0, 0, 0, 0];
    inc_req.extend_from_slice(&640u16.to_be_bytes());
    inc_req.extend_from_slice(&360u16.to_be_bytes());
    vnc_ws
        .send(WsMessage::Binary(Bytes::from(inc_req)))
        .await
        .unwrap();
    vnc_ws
        .send(WsMessage::Binary(Bytes::from(vec![
            4u8, 1, 0, 0, 0, 0, 0, b'Q',
        ])))
        .await
        .unwrap();
    vnc_ws
        .send(WsMessage::Binary(Bytes::from(vec![
            4u8, 0, 0, 0, 0, 0, 0, b'Q',
        ])))
        .await
        .unwrap();
    let _ = read_ws_bytes(&mut vnc_ws, 16).await;
    let recorded = h.cluster.state.recorded_vnc_keys(100);
    assert!(recorded.contains(&(u32::from(b'Q'), true)));
    assert!(recorded.contains(&(u32::from(b'Q'), false)));
    let _ = vnc_ws.close(None).await;

    // Mode B Appliance: 4401 TICKET_REQUIRED on termproxy until elevated; VNC works immediately
    let h_app = spawn_qa_harness(QaHarnessOptions {
        token: Some(DEFAULT_MOCK_TOKEN.to_string()),
        ..Default::default()
    })
    .await;
    let app_sess = fetch_appliance_session(&h_app).await;
    let app_origin = format!("http://{}", h_app.addr);

    let (mut app_vnc, _) = tokio_tungstenite::connect_async(build_ws_request(
        h_app.addr,
        &format!("/ws/qemu/pve-01/100/vnc?csrf={}", app_sess.csrf),
        Some(&app_sess.sid),
        Some(&app_origin),
    ))
    .await
    .unwrap();
    assert_eq!(
        &read_ws_bytes(&mut app_vnc, 12).await[..12],
        b"RFB 003.008\n"
    );
    let _ = app_vnc.close(None).await;

    let (mut app_term, _) = tokio_tungstenite::connect_async(build_ws_request(
        h_app.addr,
        &format!("/ws/node/pve-01/term?csrf={}", app_sess.csrf),
        Some(&app_sess.sid),
        Some(&app_origin),
    ))
    .await
    .unwrap();
    let close_msg = tokio::time::timeout(Duration::from_secs(5), app_term.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match close_msg {
        WsMessage::Close(Some(frame)) => {
            assert_eq!(u16::from(frame.code), WS_CLOSE_TICKET_REQUIRED);
            assert_eq!(frame.reason.as_str(), "TICKET_REQUIRED");
        }
        other => panic!("expected 4401 TICKET_REQUIRED close, got {other:?}"),
    }

    // Elevate ticket via POST /api/auth/elevate-ticket -> reconnect succeeds
    let elev = h_app
        .http
        .post(format!("{}/api/auth/elevate-ticket", h_app.base_url))
        .header(reqwest::header::COOKIE, &app_sess.cookie_header)
        .header(CSRF_HEADER_NAME, &app_sess.csrf)
        .json(&serde_json::json!({
            "username": DEFAULT_MOCK_USER,
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(elev.status(), 200);

    let (mut elevated_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        h_app.addr,
        &format!("/ws/node/pve-01/term?csrf={}", app_sess.csrf),
        Some(&app_sess.sid),
        Some(&app_origin),
    ))
    .await
    .unwrap();
    let elev_banner = read_term_until(&mut elevated_ws, "root@pve-01:~# ").await;
    assert!(!elev_banner.starts_with("OK"));
    let _ = elevated_ws.close(None).await;
}

// =============================================================================
// 4. Failover Chaos & 4-Layer Multi-URL Config Precedence
// =============================================================================

#[tokio::test]
async fn qa_04_failover_chaos_and_config_precedence() {
    let h = spawn_qa_harness(QaHarnessOptions {
        spawn_collector: true,
        poll_interval_ms: 300,
        ..Default::default()
    })
    .await;
    let sess = login_root(&h).await;
    assert_eq!(h.pve.active_index(), 0);

    // Subscribe to both internal FailoverEvent broadcast and live HTTP SSE /api/events
    let mut failover_rx = h.pve.subscribe_failover();
    let sse_resp = h
        .http
        .get(format!("{}/api/events", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .expect("connect SSE /api/events");
    assert_eq!(sse_resp.status(), 200);
    let mut sse_stream = sse_resp.bytes_stream();

    // Read initial snapshot event first
    let mut sse_buf = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !sse_buf.contains("event: snapshot") {
            let chunk = sse_stream.next().await.unwrap().unwrap();
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await
    .expect("initial SSE snapshot");

    // 1. Primary node 0 returns HTTP 503 -> idempotent GET fails over to node 1 & broadcasts
    h.cluster.set_node_fault(0, Some(503));
    let overview = h
        .http
        .get(format!("{}/api/cluster/overview", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(overview.status(), 200);
    assert_eq!(h.pve.active_index(), 1);
    assert!(h.pve.failover_state().failover_count >= 1);

    let ev = tokio::time::timeout(Duration::from_secs(3), failover_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.from_index, 0);
    assert_eq!(ev.to_index, 1);
    assert!(ev.reason.contains("503"));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !sse_buf.contains("event: failover") {
            let chunk = sse_stream.next().await.unwrap().unwrap();
            sse_buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await
    .expect("SSE emitted event: failover");
    assert!(!sse_buf.contains("PVEAPIToken") && !sse_buf.contains("PVEAuthCookie"));

    // 2. Non-idempotent POST on faulted node 1 rotates safely back to recovered primary node 0 WITHOUT replaying
    h.cluster.set_node_fault(0, None);
    h.cluster.set_node_fault(1, Some(503));

    let post_err = h
        .http
        .post(format!("{}/api/pools", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "poolid": "chaos-no-replay", "comment": "must not duplicate" }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_err.status(), 503);
    assert_eq!(
        h.pve.active_index(),
        0,
        "POST fault must rotate active_index back to recovered node 0"
    );

    // Confirm pool was NOT created by a replay
    let pools_before: serde_json::Value = h
        .http
        .get(format!("{}/api/pools", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !pools_before["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["poolid"] == "chaos-no-replay")
    );

    // 3. Primary node 0 recovery resumes cleanly for subsequent POST & GET
    let post_ok = h
        .http
        .post(format!("{}/api/pools", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "poolid": "chaos-no-replay", "comment": "recovered primary" }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_ok.status(), 200);
    assert_eq!(h.pve.active_index(), 0);

    // 4. Primary unreachable (dead TCP port) fails over on idempotent GET
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let live_cluster = MockPveCluster::spawn(None).await.unwrap();
    let dead_client = PveClient::new(PveClientOptions {
        urls: vec![
            Url::parse(&format!("http://{dead_addr}")).unwrap(),
            live_cluster.urls()[1].clone(),
        ],
        insecure: true,
        use_system_proxy: false,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    })
    .unwrap();
    let mut dead_rx = dead_client.subscribe_failover();
    let domains: Vec<serde_json::Value> = dead_client
        .get_json("/api2/json/access/domains", &UpstreamAuth::None)
        .await
        .unwrap();
    assert!(!domains.is_empty());
    assert_eq!(dead_client.active_index(), 1);
    let dead_ev = dead_rx.try_recv().unwrap();
    assert_eq!(dead_ev.from_index, 0);
    assert_eq!(dead_ev.to_index, 1);

    // 5. 4-layer config multi-URL precedence in isolated temp directory
    let tmp = TempDirGuard::new("cfg-prec");
    let empty_cli = CliArgs::parse_from(["pve-panel"]);
    let empty_env = HashMap::new();

    // Layer 1: Defaults
    let cfg_def = AppConfig::load_from_sources(&empty_cli, &empty_env, tmp.path()).unwrap();
    assert_eq!(cfg_def.pve_urls.len(), 1);
    assert_eq!(cfg_def.pve_urls[0].as_str(), "https://127.0.0.1:8006/");

    // Layer 2: config.toml overrides defaults
    std::fs::write(
        tmp.path().join("config.toml"),
        "pve_urls = [\"https://toml-01.lan:8006\", \"https://toml-02.lan:8006\"]\n",
    )
    .unwrap();
    let cfg_toml = AppConfig::load_from_sources(&empty_cli, &empty_env, tmp.path()).unwrap();
    assert_eq!(
        cfg_toml
            .pve_urls
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>(),
        vec!["https://toml-01.lan:8006/", "https://toml-02.lan:8006/"]
    );

    // Layer 3: PVE_PANEL_PVE_URLS env var overrides config.toml
    let mut env_map = HashMap::new();
    env_map.insert(
        "PVE_PANEL_PVE_URLS".to_string(),
        "https://env-01.lan:8006,https://env-02.lan:8006".to_string(),
    );
    let cfg_env = AppConfig::load_from_sources(&empty_cli, &env_map, tmp.path()).unwrap();
    assert_eq!(
        cfg_env
            .pve_urls
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>(),
        vec!["https://env-01.lan:8006/", "https://env-02.lan:8006/"]
    );

    // Layer 4: CLI --pve-urls overrides env & config.toml
    let cli_override = CliArgs::parse_from([
        "pve-panel",
        "--pve-urls",
        "https://cli-01.lan:8006,https://cli-02.lan:8006",
    ]);
    let cfg_cli = AppConfig::load_from_sources(&cli_override, &env_map, tmp.path()).unwrap();
    assert_eq!(
        cfg_cli
            .pve_urls
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>(),
        vec!["https://cli-01.lan:8006/", "https://cli-02.lan:8006/"]
    );
}

// =============================================================================
// 5. PVE 6.4 / 7.4 / 8.4 / 9.3 Compatibility Matrix E2E
// =============================================================================

#[tokio::test]
async fn qa_05_pve_64_74_84_93_compatibility_matrix() {
    struct MatrixCase {
        version: &'static str,
        release: &'static str,
        has_sdn: bool,
        has_notifications: bool,
        expect_glusterfs: bool,
        expect_ha_maint: bool,
        expect_notifications: bool,
        expect_download_url: bool,
        expect_rrd_v2: bool,
        expect_vm_monitor: bool,
        expect_cpu: &'static str,
        expect_mac_prefix: &'static str,
        expect_apt_file_type: &'static str,
        expect_apt_suite: &'static str,
    }

    let cases = [
        MatrixCase {
            version: "6.4-15",
            release: "6.4",
            has_sdn: false,
            has_notifications: false,
            expect_glusterfs: true,
            expect_ha_maint: false,
            expect_notifications: false,
            expect_download_url: false,
            expect_rrd_v2: false,
            expect_vm_monitor: true,
            expect_cpu: "kvm64",
            expect_mac_prefix: "52:54:00:",
            expect_apt_file_type: "list",
            expect_apt_suite: "buster",
        },
        MatrixCase {
            version: "7.4-19",
            release: "7.4",
            has_sdn: false,
            has_notifications: false,
            expect_glusterfs: true,
            expect_ha_maint: false,
            expect_notifications: false,
            expect_download_url: false,
            expect_rrd_v2: false,
            expect_vm_monitor: true,
            expect_cpu: "kvm64",
            expect_mac_prefix: "52:54:00:",
            expect_apt_file_type: "list",
            expect_apt_suite: "bullseye",
        },
        MatrixCase {
            version: "8.4.1",
            release: "8.4",
            has_sdn: true,
            has_notifications: true,
            expect_glusterfs: true,
            expect_ha_maint: false,
            expect_notifications: true,
            expect_download_url: true,
            expect_rrd_v2: false,
            expect_vm_monitor: true,
            expect_cpu: "x86-64-v2-AES",
            expect_mac_prefix: "BC:24:11:",
            expect_apt_file_type: "list",
            expect_apt_suite: "bookworm",
        },
        MatrixCase {
            version: "9.3.0",
            release: "9.3",
            has_sdn: true,
            has_notifications: true,
            expect_glusterfs: false,
            expect_ha_maint: true,
            expect_notifications: true,
            expect_download_url: true,
            expect_rrd_v2: true,
            expect_vm_monitor: false,
            expect_cpu: "x86-64-v2-AES",
            expect_mac_prefix: "BC:24:11:",
            expect_apt_file_type: "sources",
            expect_apt_suite: "trixie",
        },
    ];

    for c in cases {
        let h = spawn_qa_harness(QaHarnessOptions {
            version: MockVersionConfig {
                version: c.version.to_string(),
                release: c.release.to_string(),
                repoid: format!("qa-{}", c.release),
                has_sdn: c.has_sdn,
                has_ceph: true,
                has_ha: true,
                has_notifications: c.has_notifications,
            },
            ..Default::default()
        })
        .await;

        // Seed a legacy glusterfs storage entry to test visibility filtering
        h.cluster.state.storages.write().unwrap().push(MockStorage {
            storage: "legacy-gluster".to_string(),
            node: "pve-01".to_string(),
            storage_type: "glusterfs".to_string(),
            content: "images,iso".to_string(),
            status: "available".to_string(),
            shared: 1,
            total: 2 * 1024 * 1024 * 1024,
            used: 0,
        });

        // 1. /api/meta capability flags
        let meta: serde_json::Value = h
            .http
            .get(format!("{}/api/meta", h.base_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let caps = &meta["capabilities"];
        assert_eq!(
            caps["supports_glusterfs"], c.expect_glusterfs,
            "ver={}",
            c.version
        );
        assert_eq!(
            caps["supports_ha_node_maintenance"], c.expect_ha_maint,
            "ver={}",
            c.version
        );
        assert_eq!(
            caps["supports_notifications_api"], c.expect_notifications,
            "ver={}",
            c.version
        );
        assert_eq!(
            caps["supports_download_url"], c.expect_download_url,
            "ver={}",
            c.version
        );
        assert_eq!(
            caps["rrd_v2_timeframes"], c.expect_rrd_v2,
            "ver={}",
            c.version
        );
        assert_eq!(
            caps["has_vm_monitor_priv"], c.expect_vm_monitor,
            "ver={}",
            c.version
        );
        assert_eq!(
            caps["vm_defaults"]["default_cpu_type"], c.expect_cpu,
            "ver={}",
            c.version
        );

        let sess = login_root(&h).await;

        // 2. glusterfs storage hidden & rejected >= 9
        let node_st: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/storage", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(node_st["supports_glusterfs"], c.expect_glusterfs);
        let has_gluster = node_st["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["storage"] == "legacy-gluster");
        assert_eq!(has_gluster, c.expect_glusterfs, "ver={}", c.version);

        let gluster_create = h
            .http
            .post(format!("{}/api/cluster/storage", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "storage": "qa-gluster-new",
                "type": "glusterfs",
                "server": "192.168.10.99",
                "volume": "gv0",
                "content": "images,iso"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            gluster_create.status(),
            if c.expect_glusterfs { 200 } else { 400 },
            "glusterfs POST ver={}",
            c.version
        );

        // 3. HA node maintenance >= 9.3
        let ha_maint = h
            .http
            .post(format!(
                "{}/api/cluster/ha/nodes/pve-01/maintenance",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({ "enable": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            ha_maint.status(),
            if c.expect_ha_maint { 200 } else { 400 },
            "HA maintenance ver={}",
            c.version
        );

        // 4. Notifications >= 8.1
        let notif_get: serde_json::Value = h
            .http
            .get(format!("{}/api/cluster/notifications", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            notif_get["data"]["supported"], c.expect_notifications,
            "notifications GET ver={}",
            c.version
        );
        let notif_post = h
            .http
            .post(format!(
                "{}/api/cluster/notifications/endpoints/smtp",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "name": "qa-smtp",
                "server": "smtp.prod.local",
                "from-address": "pve@prod.local"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            notif_post.status(),
            if c.expect_notifications { 200 } else { 400 },
            "notifications POST ver={}",
            c.version
        );

        // 5. RRD timeframe mapping (1H & 7D)
        let rrd_1h: serde_json::Value = h
            .http
            .get(format!("{}/api/rrd/nodes/pve-01?timeframe=1H", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rrd_1h["rrd_v2"], c.expect_rrd_v2);
        assert_eq!(
            rrd_1h["pve_timeframe"],
            if c.expect_rrd_v2 { "day" } else { "hour" }
        );
        let rrd_7d: serde_json::Value = h
            .http
            .get(format!("{}/api/rrd/nodes/pve-01?timeframe=7D", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            rrd_7d["pve_timeframe"],
            if c.expect_rrd_v2 { "month" } else { "week" }
        );

        // 6. APT repositories format (.list vs deb822 .sources) + Debian suite + 1-Click switcher
        let apt_get: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/apt/repositories", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let files = apt_get["data"]["files"].as_array().unwrap();
        assert!(
            files
                .iter()
                .any(|f| f["file-type"] == c.expect_apt_file_type),
            "APT file-type mismatch for ver={}: {files:?}",
            c.version
        );
        let files_text = serde_json::to_string(files).unwrap();
        assert!(
            files_text.contains(c.expect_apt_suite),
            "APT suite '{}' missing for ver={}: {files_text}",
            c.expect_apt_suite,
            c.version
        );

        let apt_sw: serde_json::Value = h
            .http
            .put(format!("{}/api/nodes/pve-01/apt/repositories", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "pve_repo": "no-subscription",
                "ceph_repo": "disabled"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(apt_sw["data"]["pve_profile"], "no-subscription");

        // 7. VM creation defaults per version (CPU type + auto MAC prefix)
        assert_eq!(
            h.http
                .post(format!("{}/api/nodes/pve-01/qemu", h.base_url))
                .header(reqwest::header::COOKIE, &sess.cookie_header)
                .header(CSRF_HEADER_NAME, &sess.csrf)
                .json(&serde_json::json!({
                    "vmid": 140,
                    "name": "compat-vm",
                    "net0": "virtio,bridge=vmbr0"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let vm_cfg: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/140/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(vm_cfg["data"]["config"]["cpu"], c.expect_cpu);
        assert!(
            vm_cfg["data"]["config"]["net0"]
                .as_str()
                .unwrap()
                .contains(c.expect_mac_prefix),
            "MAC prefix mismatch for ver={}: {}",
            c.version,
            vm_cfg["data"]["config"]["net0"]
        );

        // 8. Storage download-url filter (>= 8.2) & VM.Monitor role privilege (< 9)
        let dl = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "url": "https://mirror.example.org/compat.iso",
                "filename": "compat.iso",
                "content": "iso"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            dl.status(),
            if c.expect_download_url { 200 } else { 400 },
            "download-url ver={}",
            c.version
        );

        let role_vm_mon = h
            .http
            .post(format!("{}/api/pve/access/roles", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "roleid": "QaMonitorRole",
                "privs": "VM.Audit,VM.Monitor"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            role_vm_mon.status(),
            if c.expect_vm_monitor { 200 } else { 400 },
            "VM.Monitor role ver={}",
            c.version
        );
    }
}

// =============================================================================
// 6. Auth & Security Regressions (2FA, CSRF, Digest, Anti-Lockout, Scrubbing, Traversal, Envelopes)
// =============================================================================

#[tokio::test]
async fn qa_06_auth_and_security_regressions() {
    let h = spawn_qa_harness(QaHarnessOptions {
        dev_web_dir: Some(PathBuf::from("web")),
        ..Default::default()
    })
    .await;

    // 1. Unauthenticated protected route -> 401 UNAUTHORIZED JSON envelope
    let unauth = h
        .http
        .get(format!("{}/api/cluster/overview", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let unauth_json: serde_json::Value = unauth.json().await.unwrap();
    assert_eq!(unauth_json["error"]["code"], "UNAUTHORIZED");

    // 2. Mode A 2FA/TOTP full roundtrip (ops@pve)
    let tfa_step1: serde_json::Value = h
        .http
        .post(format!("{}/api/auth/login", h.base_url))
        .json(&serde_json::json!({
            "username": "ops",
            "realm": "pve",
            "password": DEFAULT_MOCK_TFA_PASSWORD
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tfa_step1["tfa_required"], true);
    let challenge_id = tfa_step1["challenge_id"].as_str().unwrap();

    let tfa_step2 = h
        .http
        .post(format!("{}/api/auth/tfa", h.base_url))
        .json(&serde_json::json!({
            "challenge_id": challenge_id,
            "code": DEFAULT_MOCK_TFA_CODE
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tfa_step2.status(), 200);

    let sess = login_root(&h).await;

    // 3. CSRF required on all mutations across domains -> 403 CSRF_INVALID
    for (method, path, body) in [
        (
            reqwest::Method::POST,
            "/api/nodes/pve-01/guests/qemu/100/status/reboot",
            serde_json::json!({}),
        ),
        (
            reqwest::Method::POST,
            "/api/nodes/pve-01/vzdump",
            serde_json::json!({"vmid": 100, "storage": "pbs-backup"}),
        ),
        (
            reqwest::Method::POST,
            "/api/nodes/pve-01/services/chronyd/restart",
            serde_json::json!({}),
        ),
        (
            reqwest::Method::POST,
            "/api/pools",
            serde_json::json!({"poolid": "csrf-blocked"}),
        ),
        (
            reqwest::Method::POST,
            "/api/pve/nodes/pve-02/qemu/103/status/start",
            serde_json::json!({}),
        ),
        (
            reqwest::Method::POST,
            "/api/auth/logout",
            serde_json::json!({}),
        ),
    ] {
        let resp = h
            .http
            .request(method.clone(), format!("{}{path}", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            403,
            "expected 403 without CSRF for {method} {path}"
        );
        let err_json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(err_json["error"]["code"], "CSRF_INVALID");
    }

    // 4. Stale 40-char SHA1 digest -> 409 CONFLICT across Guest, Node Hosts, Storage, Backup, Firewall
    let stale_digest = "0".repeat(40);
    for (path, body) in [
        (
            "/api/nodes/pve-01/guests/qemu/100/config".to_string(),
            serde_json::json!({ "digest": stale_digest, "cores": 6 }),
        ),
        (
            "/api/nodes/pve-01/hosts".to_string(),
            serde_json::json!({ "digest": stale_digest, "data": "127.0.0.1 localhost\n" }),
        ),
        (
            "/api/cluster/storage/nas-iso".to_string(),
            serde_json::json!({ "digest": stale_digest, "content": "iso" }),
        ),
        (
            "/api/cluster/firewall/rules/0".to_string(),
            serde_json::json!({ "digest": stale_digest, "comment": "stale" }),
        ),
    ] {
        let resp = h
            .http
            .put(format!("{}{path}", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            409,
            "expected 409 stale digest on PUT {path}"
        );
        let err_json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(err_json["error"]["code"], "CONFLICT");
    }

    // 5. Anti-Lockout Guard 409 FIREWALL_LOCKOUT_RISK + spoof defense + force_override
    let fw_block = h
        .http
        .put(format!("{}/api/cluster/firewall/options", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "enable": true,
            "policy_in": "DROP"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fw_block.status(), 409);
    let fw_block_json: serde_json::Value = fw_block.json().await.unwrap();
    assert_eq!(fw_block_json["error"]["code"], "FIREWALL_LOCKOUT_RISK");
    assert!(fw_block_json["error"]["details"]["suggested_rule"].is_object());

    let fw_override = h
        .http
        .put(format!("{}/api/cluster/firewall/options", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "enable": true,
            "policy_in": "DROP",
            "force_override": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fw_override.status(), 200);
    let fw_ov_json: serde_json::Value = fw_override.json().await.unwrap();
    assert_eq!(fw_ov_json["override_used"], true);

    let node_fw_block = h
        .http
        .put(format!("{}/api/nodes/pve-01/firewall/options", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "enable": true,
            "policy_in": "DROP",
            "client_ip": "198.51.100.88"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(node_fw_block.status(), 409);
    assert_eq!(
        h.http
            .put(format!("{}/api/nodes/pve-01/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "client_ip": "198.51.100.88",
                "force_override": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 6. Secret scrubbing in error responses, GET endpoints, and live SSE stream
    let bad_url_err = h
        .http
        .post(format!(
            "{}/api/nodes/pve-01/storage/local/download-url",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "url": "ftp://ops:password=SecretPass123@host/x.iso?PVEAPIToken=root@pam!qa=SecretTok999",
            "filename": "x.iso",
            "content": "iso"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_url_err.status(), 400);
    let bad_url_text = bad_url_err.text().await.unwrap();
    assert!(!bad_url_text.contains("SecretPass123") && !bad_url_text.contains("SecretTok999"));

    let bad_pem = h
        .http
        .post(format!(
            "{}/api/nodes/pve-01/certificates/custom",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "certificates": "invalid-cert",
            "key": "-----BEGIN PRIVATE KEY-----\nQA11SuperSecretPemKeyBody\n-----END PRIVATE KEY-----"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pem.status(), 400);
    assert!(
        !bad_pem
            .text()
            .await
            .unwrap()
            .contains("QA11SuperSecretPemKeyBody")
    );

    // Create one-time API token -> subsequent GET never reveals secret
    let tok_res: serde_json::Value = h
        .http
        .post(format!(
            "{}/api/access/users/root@pam/tokens/qa11tok",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "comment": "QA11 token", "privsep": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok_secret = tok_res["data"]["value"].as_str().unwrap();
    let tokens_list_text = h
        .http
        .get(format!("{}/api/access/tokens", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!tokens_list_text.contains(tok_secret));

    // SSE stream scrubbing verification
    let sse_resp = h
        .http
        .get(format!("{}/api/events", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    let mut sse_stream = sse_resp.bytes_stream();
    let first_chunk = tokio::time::timeout(Duration::from_secs(5), sse_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let sse_text = String::from_utf8_lossy(&first_chunk);
    assert!(sse_text.contains("event: snapshot"));
    assert!(!sse_text.contains("PVEAPIToken"));
    assert!(!sse_text.contains("PVEAuthCookie"));
    assert!(!sse_text.contains("CSRFPreventionToken"));
    assert!(!sse_text.contains(tok_secret));

    // 7. Path traversal blocked (400) on static assets (raw TCP + Windows drive), proxy, node, storage
    {
        let mut stream = TcpStream::connect(h.addr).await.unwrap();
        stream
            .write_all(
                format!(
                    "GET /%2e%2e/Cargo.toml HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    h.addr
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 400"));
    }

    for traversal_path in [
        "/C:/Windows/win.ini",
        "/api/pve/..%2faccess/domains",
        "/api/nodes/..%2fpve-01/summary",
        "/api/nodes/pve-01/storage/local/content/local:iso%2f..%2fsecret",
    ] {
        let resp = h
            .http
            .get(format!("{}{traversal_path}", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "expected 400 traversal rejection on {traversal_path}"
        );
    }

    // 8. Malformed inputs & unknown routes return structured JSON error envelopes without panic
    let malformed_json = h
        .http
        .delete(format!("{}/api/nodes/pve-01/network/vmbr1", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{broken-json")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed_json.status(), 400);
    let mj_body: serde_json::Value = malformed_json.json().await.unwrap();
    assert!(mj_body["error"]["code"].is_string());

    let overflow_vmid = h
        .http
        .post(format!("{}/api/nodes/pve-01/vzdump", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "vmid": u64::MAX,
            "storage": "pbs-backup"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(overflow_vmid.status(), 400);
    let ov_body: serde_json::Value = overflow_vmid.json().await.unwrap();
    assert_eq!(ov_body["error"]["code"], "BAD_REQUEST");

    let api_404 = h
        .http
        .get(format!("{}/api/unknown-endpoint-qa11", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(api_404.status(), 404);
    let api_404_body: serde_json::Value = api_404.json().await.unwrap();
    assert_eq!(api_404_body["error"]["code"], "NOT_FOUND");

    let static_post = h
        .http
        .post(format!("{}/index.html", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(static_post.status(), 400);
    let sp_body: serde_json::Value = static_post.json().await.unwrap();
    assert_eq!(sp_body["error"]["code"], "BAD_REQUEST");

    // Server remains healthy after all adversarial inputs
    assert_eq!(
        h.http
            .get(format!("{}/api/meta", h.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

// =============================================================================
// 7. Wave 2 Stage W1 (U7 + U2): Storage/Node RRD, Orphan/Unused Volumes & Branched Snapshot DAG
// =============================================================================

#[tokio::test]
async fn qa_07_wave2_stage_w1_rrd_orphans_and_snapshot_dag() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;
    let sess = login_root(&h).await;

    // 1. Node RRD includes CPU, Memory, Network I/O, and Disk I/O series
    let node_rrd: serde_json::Value = h
        .http
        .get(format!("{}/api/rrd/nodes/pve-01?timeframe=1H", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let node_pts = node_rrd["data"].as_array().unwrap();
    assert!(!node_pts.is_empty());
    assert!(node_pts[0].get("cpu").is_some());
    assert!(node_pts[0].get("memused").is_some());
    assert!(node_pts[0].get("netin").is_some());
    assert!(node_pts[0].get("diskread").is_some());
    assert!(node_pts[0].get("diskwrite").is_some());

    // 2. Storage RRD endpoint returns valid capacity time-series
    let storage_rrd: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/rrd/storage/pve-01/local-nvme?timeframe=24H",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st_pts = storage_rrd["data"].as_array().unwrap();
    assert!(!st_pts.is_empty());
    assert!(st_pts[0]["total"].as_u64().unwrap() > 0);
    assert!(st_pts[0]["used"].as_u64().unwrap() > 0);

    // 3. Seeded orphan volume (VMID 199 not in cluster resources) & detached unused0 disk
    let nvme_content: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/storage/local-nvme/content",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        nvme_content["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["volid"] == "local-nvme:vm-199-disk-0" && v["vmid"] == 199),
        "expected seeded orphan disk local-nvme:vm-199-disk-0"
    );

    // Deleting detached unused0 volume on ceph-rbd removes both volume and guest unused0 config key
    let enc_unused = encode_seg("ceph-rbd:vm-102-disk-9");
    let del_unused = h
        .http
        .delete(format!(
            "{}/api/nodes/pve-02/storage/ceph-rbd/content/{enc_unused}",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(del_unused.status(), 200);
    let vm102_cfg: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-02/guests/qemu/102/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(vm102_cfg["data"]["config"].get("unused0").is_none());

    // 4. Seeded branched snapshot DAG on qemu/100 includes >20-day root and side branch
    let snap_resp: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/100/snapshots",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snaps = snap_resp["data"]["snapshots"].as_array().unwrap();
    let root_snap = snaps
        .iter()
        .find(|s| s["name"] == "bootstrap-k8s-1-30")
        .expect("seeded root snapshot bootstrap-k8s-1-30");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        now_secs.saturating_sub(root_snap["snaptime"].as_u64().unwrap()) >= 20 * 86_400,
        "expected seeded snapshot older than 20 days"
    );
    let children_of_root = snaps
        .iter()
        .filter(|s| s["parent"] == "bootstrap-k8s-1-30")
        .count();
    assert!(
        children_of_root >= 2,
        "expected branched snapshot DAG with >=2 children of bootstrap-k8s-1-30, got {children_of_root}"
    );
}

// =============================================================================
// 8. Wave 2 Stage W2 (U1): Enriched Network, Bond, SDN & Multi-NIC/VLAN Guest Topology Mock
// =============================================================================

#[tokio::test]
async fn qa_08_wave2_stage_w2_network_sdn_topology_mock() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;
    let sess = login_root(&h).await;

    // 1. Both pve-01 & pve-02 expose physical NICs, bond0 over eno1+eno2, and vmbr0/vmbr1
    for node in ["pve-01", "pve-02"] {
        let net: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/{node}/network", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ifaces = net["data"].as_array().unwrap();

        for nic in ["eno1", "eno2", "eno3", "eno4"] {
            assert!(
                ifaces
                    .iter()
                    .any(|i| i["iface"] == nic && i["type"] == "eth"),
                "expected physical NIC {nic} on {node}"
            );
        }

        let bond0 = ifaces
            .iter()
            .find(|i| i["iface"] == "bond0" && i["type"] == "bond")
            .unwrap_or_else(|| panic!("expected active bond0 on {node}"));
        assert_eq!(bond0["active"], 1);
        assert_eq!(bond0["bond_mode"], "802.3ad");
        let slaves = bond0["slaves"].as_str().unwrap_or("");
        assert!(
            slaves.contains("eno1") && slaves.contains("eno2"),
            "expected bond0 slaves eno1+eno2 on {node}, got '{slaves}'"
        );

        let vmbr0 = ifaces
            .iter()
            .find(|i| i["iface"] == "vmbr0" && i["type"] == "bridge")
            .unwrap_or_else(|| panic!("expected vmbr0 on {node}"));
        assert_eq!(vmbr0["bridge_ports"], "bond0");
        assert_eq!(vmbr0["bridge_vlan_aware"], 1);

        let vmbr1 = ifaces
            .iter()
            .find(|i| i["iface"] == "vmbr1" && i["type"] == "bridge")
            .unwrap_or_else(|| panic!("expected vmbr1 on {node}"));
        assert_eq!(vmbr1["bridge_ports"], "eno3");
        assert_eq!(vmbr1["bridge_vlan_aware"], 1);
    }

    // 2. Cluster SDN exposes vlanzone (over vmbr0), prodnet (tag 20), devnet (tag 30), and both subnets
    let sdn: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/sdn", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let zones = sdn["data"]["zones"].as_array().unwrap();
    assert!(
        zones
            .iter()
            .any(|z| z["zone"] == "vlanzone" && z["bridge"] == "vmbr0")
    );
    let vnets = sdn["data"]["vnets"].as_array().unwrap();
    assert!(
        vnets
            .iter()
            .any(|v| v["vnet"] == "prodnet" && v["zone"] == "vlanzone" && v["tag"] == 20)
    );
    assert!(
        vnets
            .iter()
            .any(|v| v["vnet"] == "devnet" && v["zone"] == "vlanzone" && v["tag"] == 30)
    );
    let subnets = sdn["data"]["subnets"].as_array().unwrap();
    assert!(
        subnets
            .iter()
            .any(|s| s["vnet"] == "prodnet" && s["cidr"] == "10.20.0.0/24")
    );
    assert!(
        subnets
            .iter()
            .any(|s| s["vnet"] == "devnet" && s["cidr"] == "10.30.0.0/24")
    );

    // 3. Multi-NIC, VLAN tags, vmbr0/vmbr1, and SDN VNet attachments across seeded guests
    let mut saw_multi_nic = false;
    let mut saw_vmbr0 = false;
    let mut saw_vmbr1 = false;
    let mut saw_prodnet = false;
    let mut saw_devnet = false;
    let mut saw_tags = std::collections::BTreeSet::new();

    for (node, gtype, vmid) in [
        ("pve-01", "qemu", 100u32),
        ("pve-01", "qemu", 101),
        ("pve-01", "lxc", 200),
        ("pve-02", "qemu", 102),
        ("pve-02", "qemu", 103),
        ("pve-02", "lxc", 201),
        ("pve-02", "lxc", 202),
    ] {
        let cfg_resp: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/{node}/guests/{gtype}/{vmid}/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cfg = cfg_resp["data"]["config"].as_object().unwrap();
        let net_vals: Vec<&str> = cfg
            .iter()
            .filter(|(k, _)| k.starts_with("net"))
            .filter_map(|(_, v)| v.as_str())
            .collect();
        if net_vals.len() >= 2 {
            saw_multi_nic = true;
        }
        for raw in net_vals {
            if raw.contains("bridge=vmbr0") {
                saw_vmbr0 = true;
            }
            if raw.contains("bridge=vmbr1") {
                saw_vmbr1 = true;
            }
            if raw.contains("bridge=prodnet") {
                saw_prodnet = true;
            }
            if raw.contains("bridge=devnet") {
                saw_devnet = true;
            }
            for tag in ["tag=20", "tag=30", "tag=50", "tag=100"] {
                if raw.contains(tag) {
                    saw_tags.insert(tag);
                }
            }
        }
    }

    assert!(saw_multi_nic, "expected multi-NIC guest attachments");
    assert!(saw_vmbr0, "expected vmbr0 guest attachment");
    assert!(saw_vmbr1, "expected vmbr1 guest attachment");
    assert!(saw_prodnet, "expected SDN prodnet guest attachment");
    assert!(saw_devnet, "expected SDN devnet guest attachment");
    for expected_tag in ["tag=20", "tag=30", "tag=50", "tag=100"] {
        assert!(
            saw_tags.contains(expected_tag),
            "expected guest VLAN attachment with {expected_tag}"
        );
    }
}

// =============================================================================
// 9. Wave 2 Stage W3 (U3 + U4): 2x2 Multi-Console Concurrent WS & PiP Resilience
// =============================================================================

#[tokio::test]
async fn qa_09_wave2_stage_w3_multiconsole_concurrent_ws_and_pip_resilience() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;
    let sess = login_root(&h).await;
    let origin = format!("http://{}", h.addr);

    // Open 4 simultaneous independent console WebSockets matching a 2x2 Multi-Console grid:
    // Pane 1: Node pve-01 Shell, Pane 2: LXC 200, Pane 3: LXC 201 (pve-02), Pane 4: QEMU 100 noVNC
    let (mut ws_node, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/node/pve-01/term?csrf={}", sess.csrf),
        Some(&sess.sid),
        Some(&origin),
    ))
    .await
    .expect("connect Pane 1 Node pve-01 shell");

    let (mut ws_lxc200, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/lxc/pve-01/200/term?csrf={}", sess.csrf),
        Some(&sess.sid),
        Some(&origin),
    ))
    .await
    .expect("connect Pane 2 LXC 200 terminal");

    let (mut ws_lxc201, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/lxc/pve-02/201/term?csrf={}", sess.csrf),
        Some(&sess.sid),
        Some(&origin),
    ))
    .await
    .expect("connect Pane 3 LXC 201 terminal");

    let (mut ws_vnc100, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/qemu/pve-01/100/vnc?csrf={}", sess.csrf),
        Some(&sess.sid),
        Some(&origin),
    ))
    .await
    .expect("connect Pane 4 QEMU 100 noVNC");

    // Verify all 3 terminal banners arrive simultaneously
    let b1 = read_term_until(&mut ws_node, "root@pve-01:~# ").await;
    let b2 = read_term_until(&mut ws_lxc200, "root@edge-proxy:/# ").await;
    let b3 = read_term_until(&mut ws_lxc201, "root@redis-cache:/# ").await;
    assert!(!b1.starts_with("OK") && !b2.starts_with("OK") && !b3.starts_with("OK"));

    // Complete RFB 3.8 handshake on Pane 4 QEMU 100 noVNC
    let ver = read_ws_bytes(&mut ws_vnc100, 12).await;
    assert_eq!(&ver[..12], b"RFB 003.008\n");
    ws_vnc100
        .send(WsMessage::Binary(Bytes::from_static(b"RFB 003.008\n")))
        .await
        .unwrap();
    let sec = read_ws_bytes(&mut ws_vnc100, 2).await;
    assert_eq!(&sec[..2], &[1, 1]);
    ws_vnc100
        .send(WsMessage::Binary(Bytes::from_static(&[1])))
        .await
        .unwrap();
    let sec_res = read_ws_bytes(&mut ws_vnc100, 4).await;
    assert_eq!(&sec_res[..4], &[0, 0, 0, 0]);
    ws_vnc100
        .send(WsMessage::Binary(Bytes::from_static(&[1])))
        .await
        .unwrap();
    let _srv_init = read_ws_bytes(&mut ws_vnc100, 24).await;

    // Broadcast simultaneous command across all 3 terminal panes + RFB keystrokes to VNC pane
    let bcast_frame = serde_json::json!({
        "type": "input",
        "data": "echo \"W3_BCAST_E2E\"\r"
    })
    .to_string();
    ws_node
        .send(WsMessage::Text(bcast_frame.clone().into()))
        .await
        .unwrap();
    ws_lxc200
        .send(WsMessage::Text(bcast_frame.clone().into()))
        .await
        .unwrap();
    ws_lxc201
        .send(WsMessage::Text(bcast_frame.into()))
        .await
        .unwrap();

    // Send KeyEvent ('W' = 0x57) to QEMU 100 VNC
    let mut key_down = vec![4u8, 1, 0, 0];
    key_down.extend_from_slice(&0x0057u32.to_be_bytes());
    let mut key_up = vec![4u8, 0, 0, 0];
    key_up.extend_from_slice(&0x0057u32.to_be_bytes());
    ws_vnc100
        .send(WsMessage::Binary(Bytes::from(key_down)))
        .await
        .unwrap();
    ws_vnc100
        .send(WsMessage::Binary(Bytes::from(key_up)))
        .await
        .unwrap();

    assert!(
        read_term_until(&mut ws_node, "W3_BCAST_E2E")
            .await
            .contains("W3_BCAST_E2E")
    );
    assert!(
        read_term_until(&mut ws_lxc200, "W3_BCAST_E2E")
            .await
            .contains("W3_BCAST_E2E")
    );
    assert!(
        read_term_until(&mut ws_lxc201, "W3_BCAST_E2E")
            .await
            .contains("W3_BCAST_E2E")
    );

    // Close 3 panes while keeping LXC 200 open (simulating detached PiP across workspace navigation)
    let _ = ws_node.close(None).await;
    let _ = ws_lxc201.close(None).await;
    let _ = ws_vnc100.close(None).await;

    // Issue REST requests across Datacenter, Node, Storage, and Firewall while PiP WS stays alive
    for ep in [
        "/api/cluster/overview",
        "/api/nodes/pve-01/network",
        "/api/nodes/pve-01/storage/local/content",
        "/api/cluster/firewall/rules",
        "/api/nodes/pve-01/guests/lxc/200/interfaces",
    ] {
        let r = h
            .http
            .get(format!("{}{ep}", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "expected 200 on {ep}");
    }

    // Detached PiP terminal remains live and interactive after navigation
    ws_lxc200
        .send(WsMessage::Text(
            serde_json::json!({ "type": "input", "data": "hostname\r" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let pip_out = read_term_until(&mut ws_lxc200, "edge-proxy").await;
    assert!(pip_out.contains("edge-proxy"));

    // Confirm VNC keystroke was recorded by mock RFB server
    let recorded = h.cluster.state.recorded_vnc_keys(100);
    assert!(
        recorded.iter().any(|&(ks, down)| ks == 0x57 && down),
        "expected recorded VNC broadcast keystroke 0x57 on VM 100"
    );

    let _ = ws_lxc200.close(None).await;
}

// =============================================================================
// 10. Wave 2 Stage W4 (U5 + U6): Proactive Health Advisor & What-If Telemetry
// =============================================================================

#[tokio::test]
async fn qa_10_wave2_stage_w4_advisor_and_whatif() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;

    // 1. Unauthenticated /api/cluster/advisor must return 401
    let unauth = h
        .http
        .get(format!("{}/api/cluster/advisor", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let sess = login_root(&h).await;

    // 2. Authenticated /api/cluster/advisor returns 200 with zero secret leakage
    let adv_resp = h
        .http
        .get(format!("{}/api/cluster/advisor", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(adv_resp.status(), 200);
    let raw_body = adv_resp.text().await.unwrap();
    for forbidden in [
        "cipassword",
        "PVEAPIToken=",
        "00000000-0000-0000-0000-000000000000",
        "ssh-rsa",
    ] {
        assert!(
            !raw_body.contains(forbidden),
            "advisor payload must never leak secret token '{forbidden}'"
        );
    }

    let adv_json: serde_json::Value = serde_json::from_str(&raw_body).unwrap();
    let data = &adv_json["data"];

    // Rule 2 inputs: backup jobs + backed-up VMIDs (102 & 202 unprotected)
    let backup_jobs = data["backup_jobs"].as_array().unwrap();
    assert!(backup_jobs.len() >= 2, "expected seeded backup jobs");
    let backed_up: Vec<u64> = data["backed_up_vmids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_u64())
        .collect();
    assert!(backed_up.contains(&100));
    assert!(backed_up.contains(&200));
    assert!(!backed_up.contains(&102), "VM 102 should be unprotected");
    assert!(!backed_up.contains(&202), "CT 202 should be unprotected");

    // Rule 3 & Rule 4 inputs: aged snapshots on 100 & 200, agent mismatch on qemu/102
    let guest_details = data["guest_details"].as_array().unwrap();
    let g100 = guest_details
        .iter()
        .find(|g| g["id"] == "qemu/100")
        .expect("qemu/100 advisor detail");
    assert_eq!(g100["agent_available"], true);
    assert!(
        g100["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "bootstrap-k8s-1-30")
    );

    let g102 = guest_details
        .iter()
        .find(|g| g["id"] == "qemu/102")
        .expect("qemu/102 advisor detail");
    assert!(
        g102["agent_config"].as_str().unwrap_or("").starts_with("1"),
        "expected qemu/102 agent enabled in config, got {:?}",
        g102["agent_config"]
    );
    assert_eq!(
        g102["agent_available"], false,
        "expected qemu/102 guest agent unavailable to trigger U5 Rule 4"
    );

    // Rule 5b inputs: unauthenticated enterprise repos on pve-01 & pve-02
    let node_apt = data["node_apt"].as_array().unwrap();
    let apt1 = node_apt
        .iter()
        .find(|n| n["node"] == "pve-01")
        .expect("pve-01 apt advisor entry");
    assert_eq!(apt1["pve_enterprise_enabled"], true);
    assert_eq!(apt1["subscription_active"], false);

    // 3. Rule 1 & Rule 5a inputs via /api/cluster/overview & /api/nodes/pve-01/storage
    let ov: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/overview", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pve01 = ov["data"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node"] == "pve-01")
        .expect("pve-01 overview node");
    assert_eq!(
        pve01["maxmem"].as_u64().unwrap(),
        44 * 1024 * 1024 * 1024,
        "pve-01 seeded maxmem should be 44 GiB for >90% overcommit & U6 Best Fit parity"
    );

    let st_list: serde_json::Value = h
        .http
        .get(format!("{}/api/nodes/pve-01/storage", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pbs = st_list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["storage"] == "pbs-backup")
        .expect("pbs-backup storage");
    let pbs_used = pbs["used"].as_u64().unwrap() as f64;
    let pbs_total = pbs["total"].as_u64().unwrap() as f64;
    assert!(
        pbs_used / pbs_total > 0.85,
        "expected pbs-backup usage > 85% to fire U5 Rule 5a"
    );

    // 4. Switching pve-01 APT repo to no-subscription dynamically clears its enterprise flag
    let sw = h
        .http
        .put(format!("{}/api/nodes/pve-01/apt/repositories", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "pve_repo": "no-subscription",
            "ceph_repo": "no-subscription"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sw.status(), 200);

    let adv_after: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/advisor", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let apt1_after = adv_after["data"]["node_apt"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node"] == "pve-01")
        .unwrap();
    let apt2_after = adv_after["data"]["node_apt"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node"] == "pve-02")
        .unwrap();
    assert_eq!(apt1_after["pve_enterprise_enabled"], false);
    assert_eq!(apt1_after["ceph_enterprise_enabled"], false);
    assert_eq!(apt2_after["pve_enterprise_enabled"], true);

    // 5. Embedded U5 & U6 ES modules serve with strict JS MIME + nosniff
    for asset in ["/js/lib/advisor.js", "/js/ui/what-if.js"] {
        let r = h
            .http
            .get(format!("{}{asset}", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "embedded asset {asset} should return 200");
        assert_eq!(
            r.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            r.headers()
                .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
    }
}

// =============================================================================
// 11. Wave 2 Stage W5 (U8): Installable PWA Manifest, Static-Only SW & Icon Headers
// =============================================================================

#[tokio::test]
async fn qa_11_wave2_stage_w5_pwa_manifest_sw_and_icons() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;

    // 1. Root index.html exposes PWA manifest link, theme-color meta, dynamic favicon link, and Bell toggle
    let index_resp = h.http.get(format!("{}/", h.base_url)).send().await.unwrap();
    assert_eq!(index_resp.status(), 200);
    let html = index_resp.text().await.unwrap();
    assert!(
        html.contains("rel=\"manifest\"") && html.contains("/manifest.webmanifest"),
        "index.html must include manifest link"
    );
    assert!(
        html.contains("name=\"theme-color\""),
        "index.html must include theme-color meta"
    );
    assert!(
        html.contains("id=\"app-favicon\"") && html.contains("/icons/icon.svg"),
        "index.html must include dynamic app-favicon link"
    );
    assert!(
        html.contains("id=\"notify-bell-btn\""),
        "index.html must include Top Bar notification Bell toggle"
    );

    // 2. /manifest.webmanifest -> 200 + application/manifest+json; charset=utf-8 + valid PWA schema
    let manifest_resp = h
        .http
        .get(format!("{}/manifest.webmanifest", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(manifest_resp.status(), 200);
    assert_eq!(
        manifest_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "application/manifest+json; charset=utf-8"
    );
    assert_eq!(
        manifest_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let manifest_json: serde_json::Value = manifest_resp.json().await.unwrap();
    assert_eq!(manifest_json["short_name"], "pve-panel");
    assert_eq!(manifest_json["start_url"], "/");
    assert_eq!(manifest_json["display"], "standalone");
    assert!(
        manifest_json["icons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["src"] == "/icons/icon.svg" && i["type"] == "image/svg+xml"),
        "manifest icons must reference /icons/icon.svg as image/svg+xml"
    );

    // 3. /sw.js -> 200 + text/javascript + Service-Worker-Allowed: / + Cache-Control: no-cache
    let sw_resp = h
        .http
        .get(format!("{}/sw.js", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(sw_resp.status(), 200);
    assert_eq!(
        sw_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        sw_resp
            .headers()
            .get("service-worker-allowed")
            .expect("Service-Worker-Allowed header required on /sw.js")
            .to_str()
            .unwrap(),
        "/"
    );
    assert_eq!(
        sw_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-cache"
    );
    assert_eq!(
        sw_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let sw_body = sw_resp.text().await.unwrap();
    assert!(sw_body.contains("\"/css/\"") && sw_body.contains("\"/js/\""));
    assert!(sw_body.contains("\"/vendor/\"") && sw_body.contains("\"/icons/\""));
    assert!(sw_body.contains("\"/api/\"") && sw_body.contains("\"/ws/\""));

    // 4. /icons/icon.svg -> 200 + image/svg+xml + valid <svg>
    let icon_resp = h
        .http
        .get(format!("{}/icons/icon.svg", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(icon_resp.status(), 200);
    assert_eq!(
        icon_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "image/svg+xml"
    );
    assert_eq!(
        icon_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let svg_body = icon_resp.text().await.unwrap();
    assert!(svg_body.contains("<svg") && svg_body.contains("</svg>"));

    // 5. /js/ui/pwa-notify.js -> 200 + text/javascript + nosniff
    let pwa_js = h
        .http
        .get(format!("{}/js/ui/pwa-notify.js", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(pwa_js.status(), 200);
    assert_eq!(
        pwa_js
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        pwa_js
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );

    // 6. Traversal protection remains strict around new icon & SW paths
    {
        let mut stream = TcpStream::connect(h.addr).await.unwrap();
        stream
            .write_all(
                format!(
                    "GET /icons/%2e%2e/%2e%2e/Cargo.toml HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    h.addr
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        assert!(
            String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 400"),
            "expected HTTP 400 for /icons/%2e%2e/%2e%2e/Cargo.toml"
        );
    }
}

// =============================================================================
// 12. Wave 2 Stage W6: Full Embedded Wave 2 Asset Parity & 50-Switch PiP WS Resilience
// =============================================================================

#[tokio::test]
async fn qa_12_wave2_stage_w6_embedded_assets_and_50_switch_pip_ws_resilience() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;

    // 1. Verify all Wave 2 static assets serve HTTP 200 with strict MIME & security headers in embedded mode
    for (asset_path, expected_ct, expected_cache, expected_sw_allowed) in [
        ("/", "text/html; charset=utf-8", "no-cache", None),
        (
            "/js/ui/topology-map.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/ui/treemap.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/ui/snapshot-graph.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/ui/console-dock.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/ui/snippets-drawer.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/lib/advisor.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/ui/what-if.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/ui/pwa-notify.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/lib/charts.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/js/views/tree.js",
            "text/javascript; charset=utf-8",
            "public, max-age=300",
            None,
        ),
        (
            "/manifest.webmanifest",
            "application/manifest+json; charset=utf-8",
            "no-cache",
            None,
        ),
        (
            "/sw.js",
            "text/javascript; charset=utf-8",
            "no-cache",
            Some("/"),
        ),
        (
            "/icons/icon.svg",
            "image/svg+xml",
            "public, max-age=300",
            None,
        ),
    ] {
        let resp = h
            .http
            .get(format!("{}{asset_path}", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "expected 200 for embedded {asset_path}");
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            expected_ct,
            "Content-Type mismatch on {asset_path}"
        );
        assert_eq!(
            resp.headers()
                .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            expected_cache
        );
        if let Some(scope) = expected_sw_allowed {
            assert_eq!(
                resp.headers()
                    .get("service-worker-allowed")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                scope
            );
        }
        assert!(
            !resp.bytes().await.unwrap().is_empty(),
            "empty body on {asset_path}"
        );
    }

    // 2. Verify /api/meta and unauthenticated auth guards
    let meta: serde_json::Value = h
        .http
        .get(format!("{}/api/meta", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["mock_pve"], true);

    for unauth_ep in ["/api/events", "/api/cluster/advisor"] {
        let r = h
            .http
            .get(format!("{}{unauth_ep}", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            401,
            "expected 401 unauthenticated on {unauth_ep}"
        );
    }

    // 3. Login, verify SSE snapshot stream, and verify PiP WS survives 50 consecutive view API fetches
    let sess = login_root(&h).await;
    let sse_resp = h
        .http
        .get(format!("{}/api/events", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    assert!(
        sse_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/event-stream")
    );
    let mut sse_stream = sse_resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(5), sse_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&first).contains("event: snapshot"));

    let origin = format!("http://{}", h.addr);
    let (mut pip_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        h.addr,
        &format!("/ws/lxc/pve-01/200/term?csrf={}", sess.csrf),
        Some(&sess.sid),
        Some(&origin),
    ))
    .await
    .expect("connect PiP LXC 200 WebSocket");
    let banner = read_term_until(&mut pip_ws, "root@edge-proxy:/# ").await;
    assert!(!banner.starts_with("OK"));

    let nav_endpoints = [
        "/api/cluster/overview",
        "/api/cluster/advisor",
        "/api/cluster/sdn",
        "/api/cluster/firewall/rules",
        "/api/nodes/pve-01/summary",
        "/api/nodes/pve-01/network",
        "/api/rrd/nodes/pve-01?timeframe=1H",
        "/api/nodes/pve-01/guests/qemu/100/snapshots",
        "/api/nodes/pve-01/storage/local-nvme/content",
        "/api/rrd/storage/pve-01/local-nvme?timeframe=1H",
    ];
    for idx in 0..50 {
        let ep = nav_endpoints[idx % nav_endpoints.len()];
        let r = h
            .http
            .get(format!("{}{ep}", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "switch #{idx} failed on {ep}");
    }

    pip_ws
        .send(WsMessage::Text(
            serde_json::json!({ "type": "input", "data": "echo \"W6_E2E_PIP_50_OK\"\r" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let echoed = read_term_until(&mut pip_ws, "W6_E2E_PIP_50_OK").await;
    assert!(echoed.contains("W6_E2E_PIP_50_OK"));
    let _ = pip_ws.close(None).await;
}

// =============================================================================
// 13. Wave 3 Stage W3-1: Basalt 3D Prism Matrix Asset & Telemetry / UPID Arcs Parity
// =============================================================================

#[tokio::test]
async fn qa_13_wave3_stage_w3_1_basalt_prism_3d_assets_and_tasks() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;

    // 1. Embedded /js/ui/prism-3d.js serves HTTP 200 with strict JS MIME and nosniff
    let js_resp = h
        .http
        .get(format!("{}/js/ui/prism-3d.js", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), 200);
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let js_body = js_resp.text().await.unwrap();
    assert!(js_body.contains("export const DECAY = 0.85"));
    assert!(js_body.contains("export function createPrism3dView"));

    // 2. Authenticated /api/cluster/snapshot exposes nodes, guests with live I/O telemetry,
    //    storages, and seeded running vzdump UPID task for 3D particle energy arcs
    let sess = login_root(&h).await;
    let snap: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/snapshot", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resources = snap["resources"].as_array().expect("snapshot resources");
    let nodes_count = resources.iter().filter(|r| r["type"] == "node").count();
    assert_eq!(
        nodes_count, 2,
        "expected 2 mock cluster nodes for 3D islands"
    );

    let vm100 = resources
        .iter()
        .find(|r| r["id"] == "qemu/100")
        .expect("qemu/100 in snapshot");
    assert!(vm100["diskread"].as_u64().unwrap_or(0) > 0);
    assert!(vm100["netin"].as_u64().unwrap_or(0) > 0);

    let tasks = snap["tasks"].as_array().expect("snapshot tasks");
    assert!(
        tasks
            .iter()
            .any(|t| t["type"] == "vzdump" && t["id"] == "100" && t.get("endtime").is_none()),
        "expected seeded running vzdump UPID task for W3-1 energy arc"
    );

    // 3. Triggering a real mock replication run emits a valid zfssync UPID
    let repl = h
        .http
        .post(format!("{}/api/cluster/replication/100-0/run", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "node": "pve-01" }))
        .send()
        .await
        .unwrap();
    assert_eq!(repl.status(), 200);
    let repl_json: serde_json::Value = repl.json().await.unwrap();
    let upid = repl_json["data"]["upid"]
        .as_str()
        .or_else(|| repl_json["data"].as_str())
        .unwrap_or("");
    assert!(
        upid.starts_with("UPID:") && upid.contains("zfssync"),
        "expected zfssync UPID, got '{upid}'"
    );
}

// =============================================================================
// 14. Wave 3 Stage W3-2: Multi-Cluster Fleet Registry, Session/Header Isolation,
//     Runtime CRUD, SSE/WS Cluster Binding & Zero Secret Leakage
// =============================================================================

#[tokio::test]
async fn qa_14_wave3_stage_w3_2_multi_cluster_fleet_registry_and_isolation() {
    // 1. Config [[clusters]] parsing, duplicate rejection, Debug secret redaction & single-cluster compat
    let tmp = TempDirGuard::new("w3_2_cfg");
    let toml_path = tmp.path().join("config.toml");
    std::fs::write(
        &toml_path,
        r#"
listen = "127.0.0.1:8007"
poll_interval_ms = 1200

[[clusters]]
id = "prod-dc1"
name = "Production DC-1"
pve_urls = ["https://10.1.0.11:8006", "https://10.1.0.12:8006"]
token = "root@pam!prod=aaaa1111-bbbb-2222-cccc-3333dddd4444"
insecure = true

[[clusters]]
id = "edge-vn"
name = "Vietnam Edge Cluster"
pve_urls = ["https://10.84.1.11:8006"]
token = "root@pam!edge=eeee5555-ffff-6666-7777-888899990000"
insecure = false
"#,
    )
    .unwrap();
    let cli = CliArgs::parse_from(["pve-panel"]);
    let parsed_cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), tmp.path()).unwrap();
    assert_eq!(parsed_cfg.clusters.len(), 2);
    assert_eq!(parsed_cfg.clusters[0].id, "prod-dc1");
    assert_eq!(parsed_cfg.clusters[1].id, "edge-vn");
    let dbg_cfg = format!("{parsed_cfg:?}");
    assert!(!dbg_cfg.contains("aaaa1111-bbbb-2222-cccc-3333dddd4444"));
    assert!(!dbg_cfg.contains("eeee5555-ffff-6666-7777-888899990000"));

    // Single-cluster backward compatibility (CLI --pve-urls without [[clusters]])
    let tmp_single = TempDirGuard::new("w3_2_single");
    let cli_single = CliArgs::parse_from([
        "pve-panel",
        "--pve-urls",
        "https://10.9.0.1:8006,https://10.9.0.2:8006",
        "--insecure",
    ]);
    let single_cfg =
        AppConfig::load_from_sources(&cli_single, &HashMap::new(), tmp_single.path()).unwrap();
    assert_eq!(single_cfg.clusters.len(), 1);
    assert_eq!(single_cfg.clusters[0].id, "default");
    assert_eq!(single_cfg.clusters[0].pve_urls.len(), 2);

    // 2. Spawn full 3-cluster --mock-pve fleet (prod-dc1, edge-vn, homelab-gpu)
    let mock_fleet = MockPveFleet::spawn(None)
        .await
        .expect("spawn 3-cluster mock fleet");
    let profiles = mock_fleet.cluster_profiles(None);
    let cli_mock = CliArgs::parse_from(["pve-panel", "--mock-pve", "--poll-interval-ms", "250"]);
    let mut cfg = AppConfig::load_from_sources(&cli_mock, &HashMap::new(), Path::new(".")).unwrap();
    cfg.pve_urls = profiles[0].pve_urls.clone();
    cfg.clusters = profiles.clone();

    let primary_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: profiles[0].pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let prod_caps = detect_capabilities(
        &primary_pve,
        &UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        },
    )
    .await
    .unwrap();
    let primary_caps = Arc::new(RwLock::new(Some(prod_caps)));
    let cfg = Arc::new(cfg);
    let auth = AuthManager::new(&cfg, Arc::clone(&primary_pve), Arc::clone(&primary_caps));
    let primary_collector = ClusterCollector::new_for_cluster(
        profiles[0].id.clone(),
        profiles[0].token.clone(),
        Arc::clone(&primary_pve),
        Arc::clone(&auth),
        Duration::from_millis(250),
    );
    let additional: Vec<_> = profiles
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, ClusterSource::Mock))
        .collect();
    let fleet = FleetRegistry::from_profiles_with_primary(
        &cfg,
        Arc::clone(&auth),
        profiles[0].clone(),
        ClusterSource::Mock,
        Arc::clone(&primary_pve),
        Arc::clone(&primary_collector),
        Arc::clone(&primary_caps),
        additional,
    )
    .unwrap();
    fleet.start_all_collectors();

    let app = build_app_router(AppState::from_fleet(
        Arc::clone(&cfg),
        Arc::clone(&primary_pve),
        Arc::clone(&auth),
        Arc::clone(&primary_collector),
        Arc::clone(&primary_caps),
        Arc::clone(&fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // 3. Embedded /js/ui/fleet-switcher.js serves 200 with strict MIME & nosniff
    let js_resp = http
        .get(format!("{base_url}/js/ui/fleet-switcher.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), 200);
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );

    // 4. Auth & CSRF enforcement on /api/clusters*
    let unauth_list = http
        .get(format!("{base_url}/api/clusters"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_list.status(), 401);

    let login_session = |http_client: reqwest::Client, url: String| async move {
        let resp = http_client
            .post(format!("{url}/api/auth/login"))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let raw_cookie = resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let sid = raw_cookie
            .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body: serde_json::Value = resp.json().await.unwrap();
        let csrf = body["csrf_token"].as_str().unwrap().to_string();
        (sid.clone(), format!("{SESSION_COOKIE_NAME}={sid}"), csrf)
    };

    let (sid_a, cookie_a, csrf_a) = login_session(http.clone(), base_url.clone()).await;
    let (_sid_b, cookie_b, _csrf_b) = login_session(http.clone(), base_url.clone()).await;

    // Missing CSRF on mutations -> 403 CSRF_INVALID
    let no_csrf_act = http
        .post(format!("{base_url}/api/clusters/edge-vn/activate"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf_act.status(), 403);
    let no_csrf_add = http
        .post(format!("{base_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .json(&serde_json::json!({
            "id": "no-csrf-cluster",
            "name": "No CSRF",
            "pve_urls": ["http://127.0.0.1:8006"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf_add.status(), 403);

    // 5. GET /api/clusters lists all 3 pre-seeded clusters with live health and ZERO secret leakage
    let list_raw = http
        .get(format!("{base_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(list_raw.status(), 200);
    let list_text = list_raw.text().await.unwrap();
    for forbidden in [
        "PVEAPIToken",
        "PVEAuthCookie",
        "CSRFPreventionToken",
        "22222222-2222",
        "33333333-3333",
        "00000000-0000",
        DEFAULT_MOCK_PASSWORD,
        MOCK_EDGE_VN_TOKEN,
        MOCK_HOMELAB_GPU_TOKEN,
    ] {
        assert!(
            !list_text.contains(forbidden),
            "secret '{forbidden}' leaked in GET /api/clusters"
        );
    }
    let list_json: serde_json::Value = serde_json::from_str(&list_text).unwrap();
    assert_eq!(list_json["active_cluster_id"], "prod-dc1");
    let clusters_arr = list_json["clusters"].as_array().unwrap();
    assert_eq!(clusters_arr.len(), 3);
    let c_prod = clusters_arr.iter().find(|c| c["id"] == "prod-dc1").unwrap();
    let c_edge = clusters_arr.iter().find(|c| c["id"] == "edge-vn").unwrap();
    let c_gpu = clusters_arr
        .iter()
        .find(|c| c["id"] == "homelab-gpu")
        .unwrap();
    assert_eq!(c_prod["active"], true);
    assert_eq!(c_prod["health"]["online"], true);
    assert_eq!(c_prod["health"]["total_nodes"], 2);
    assert_eq!(c_edge["health"]["online"], true);
    assert_eq!(c_edge["health"]["total_nodes"], 2);
    assert_eq!(c_edge["health"]["total_guests"], 5);
    assert_eq!(c_gpu["health"]["online"], true);
    assert_eq!(c_gpu["health"]["total_nodes"], 1);
    assert_eq!(c_gpu["health"]["total_guests"], 4);

    // 6. Activate edge-vn on Session A; verify per-session isolation vs Session B (prod-dc1)
    let act_edge = http
        .post(format!("{base_url}/api/clusters/edge-vn/activate"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CSRF_HEADER_NAME, &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(act_edge.status(), 200);
    let act_edge_json: serde_json::Value = act_edge.json().await.unwrap();
    assert_eq!(act_edge_json["active_cluster_id"], "edge-vn");

    let snap_a: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let res_a = snap_a["resources"].as_array().unwrap();
    assert!(res_a.iter().any(|r| r["id"] == "node/edge-sgn-01"));
    assert!(res_a.iter().any(|r| r["id"] == "node/edge-han-02"));
    assert!(res_a.iter().any(|r| r["id"] == "qemu/301"));
    assert!(!res_a.iter().any(|r| r["id"] == "node/pve-01"));

    // Session B remains on prod-dc1 unaffected by Session A's switch
    let snap_b: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let res_b = snap_b["resources"].as_array().unwrap();
    assert!(res_b.iter().any(|r| r["id"] == "node/pve-01"));
    assert!(res_b.iter().any(|r| r["id"] == "qemu/100"));
    assert!(!res_b.iter().any(|r| r["id"] == "node/edge-sgn-01"));

    // 7. Explicit X-Cluster-Id header override (homelab-gpu) without mutating Session A (edge-vn)
    let snap_gpu: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CLUSTER_ID_HEADER, "homelab-gpu")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let res_gpu = snap_gpu["resources"].as_array().unwrap();
    assert!(res_gpu.iter().any(|r| r["id"] == "node/gpu-node-01"));
    assert!(
        res_gpu
            .iter()
            .any(|r| r["id"] == "qemu/401" && r["name"] == "vllm-llama3-70b")
    );

    let pci_gpu: serde_json::Value = http
        .get(format!("{base_url}/api/nodes/gpu-node-01/hardware/pci"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CLUSTER_ID_HEADER, "homelab-gpu")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        pci_gpu["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_name"].as_str().unwrap_or("").contains("H100"))
    );

    // Invalid / unknown X-Cluster-Id -> clean 400 / 404 JSON error
    let bad_hdr = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CLUSTER_ID_HEADER, "../escape")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hdr.status(), 400);
    let unknown_hdr = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CLUSTER_ID_HEADER, "nonexistent-cluster")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_hdr.status(), 404);

    // 8. SSE /api/events and WS /ws/qemu/edge-sgn-01/301/vnc bind to Session A's active cluster (edge-vn)
    let sse_resp = http
        .get(format!("{base_url}/api/events"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    let mut sse_stream = sse_resp.bytes_stream();
    let first_chunk = tokio::time::timeout(Duration::from_secs(5), sse_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let sse_text = String::from_utf8_lossy(&first_chunk);
    assert!(sse_text.contains("event: snapshot"));
    assert!(sse_text.contains("edge-sgn-01"));
    assert!(!sse_text.contains("22222222-2222"));

    let origin = format!("http://{addr}");
    let (mut vnc_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        addr,
        &format!("/ws/qemu/edge-sgn-01/301/vnc?csrf={csrf_a}"),
        Some(&sid_a),
        Some(&origin),
    ))
    .await
    .expect("connect VNC WebSocket on edge-vn");
    let first_vnc = tokio::time::timeout(Duration::from_secs(5), vnc_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let rfb_bytes = match first_vnc {
        WsMessage::Binary(b) => b,
        other => panic!("expected RFB binary handshake frame, got {other:?}"),
    };
    assert_eq!(&rfb_bytes[..], b"RFB 003.008\n");
    let _ = vnc_ws.close(None).await;

    // 9. Runtime Cluster CRUD: POST add -> 201, duplicate -> 409, activate -> snapshot, seed DELETE -> 400, runtime DELETE -> 200
    let runtime_mock = MockPveCluster::spawn(Some((
        "root@pam!dr-tok=44444444-5555-6666-7777-888888888888",
        "root@pam",
    )))
    .await
    .unwrap();
    let add_resp = http
        .post(format!("{base_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CSRF_HEADER_NAME, &csrf_a)
        .json(&serde_json::json!({
            "id": "runtime-dr",
            "name": "Runtime DR Site",
            "pve_urls": runtime_mock.urls().iter().map(|u| u.as_str()).collect::<Vec<_>>(),
            "token": "root@pam!dr-tok=44444444-5555-6666-7777-888888888888",
            "insecure": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_resp.status(), 201);
    let add_text = add_resp.text().await.unwrap();
    assert!(!add_text.contains("44444444-5555"));
    let add_json: serde_json::Value = serde_json::from_str(&add_text).unwrap();
    assert_eq!(add_json["cluster"]["id"], "runtime-dr");
    assert_eq!(add_json["cluster"]["runtime"], true);
    assert_eq!(add_json["cluster"]["health"]["online"], true);

    let dup_resp = http
        .post(format!("{base_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CSRF_HEADER_NAME, &csrf_a)
        .json(&serde_json::json!({
            "id": "runtime-dr",
            "name": "Duplicate",
            "pve_urls": ["http://127.0.0.1:8006"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), 409);

    // Seed cluster cannot be deleted
    let del_seed = http
        .delete(format!("{base_url}/api/clusters/prod-dc1"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CSRF_HEADER_NAME, &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(del_seed.status(), 400);

    // Activate runtime cluster then delete it -> active session recovers cleanly to prod-dc1
    let act_rt = http
        .post(format!("{base_url}/api/clusters/runtime-dr/activate"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CSRF_HEADER_NAME, &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(act_rt.status(), 200);

    let del_rt = http
        .delete(format!("{base_url}/api/clusters/runtime-dr"))
        .header(reqwest::header::COOKIE, &cookie_a)
        .header(CSRF_HEADER_NAME, &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(del_rt.status(), 200);
    let del_rt_json: serde_json::Value = del_rt.json().await.unwrap();
    assert_eq!(del_rt_json["deleted"], "runtime-dr");
    assert_eq!(del_rt_json["active_cluster_id"], "prod-dc1");

    fleet.stop_all_collectors();
    server.abort();
}

// =============================================================================
// 15. Wave 3 Stage W3-3: Visual Firewall Packet Tracer / Dry-Run Simulator
// =============================================================================

#[tokio::test]
async fn qa_15_wave3_stage_w3_3_firewall_packet_tracer_engine() {
    let h = spawn_qa_harness(QaHarnessOptions {
        dev_web_dir: None, // verify embedded single-binary asset delivery
        ..Default::default()
    })
    .await;

    // 1. Embedded frontend asset /js/ui/firewall-sim.js served with JS MIME & nosniff
    let js_resp = h
        .http
        .get(format!("{}/js/ui/firewall-sim.js", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), 200);
    let ct = js_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.starts_with("text/javascript"), "unexpected MIME: {ct}");
    assert_eq!(
        js_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let js_body = js_resp.text().await.unwrap();
    assert!(js_body.contains("createFirewallPacketTracer"));
    assert!(js_body.contains("FIREWALL_SIM_PRESETS"));

    // 2. Auth (401) & CSRF (403) enforcement on POST /api/firewall/simulate
    let unauth = h
        .http
        .post(format!("{}/api/firewall/simulate", h.base_url))
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 22,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    let unauth_json: serde_json::Value = unauth.json().await.unwrap();
    assert_eq!(unauth_json["error"]["code"], "UNAUTHORIZED");

    let sess = login_root(&h).await;

    let no_csrf = h
        .http
        .post(format!("{}/api/firewall/simulate", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 22,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 403);
    let no_csrf_json: serde_json::Value = no_csrf.json().await.unwrap();
    assert_eq!(no_csrf_json["error"]["code"], "CSRF_INVALID");

    // 3. Malformed inputs return 400 BAD_REQUEST cleanly (no 500/panic)
    let broken_json = h
        .http
        .post(format!("{}/api/firewall/simulate", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{broken-json")
        .send()
        .await
        .unwrap();
    assert_eq!(broken_json.status(), 400);

    for bad_payload in [
        serde_json::json!({
            "direction": "SIDEWAYS",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 22,
            "target": { "node": "pve-01" }
        }),
        serde_json::json!({
            "direction": "IN",
            "protocol": "SCTP",
            "source_ip": "192.168.10.25",
            "dest_port": 22,
            "target": { "node": "pve-01" }
        }),
        serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "not-an-ip",
            "dest_port": 22,
            "target": { "node": "pve-01" }
        }),
        serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.0/24",
            "dest_port": 22,
            "target": { "node": "pve-01" }
        }),
        serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 70000,
            "target": { "node": "pve-01" }
        }),
        serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 22,
            "target": { "node": "pve-01", "vmid": 100, "nic": "eth0" }
        }),
    ] {
        let resp = h
            .http
            .post(format!("{}/api/firewall/simulate", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&bad_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "expected 400 BAD_REQUEST for {bad_payload}"
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "BAD_REQUEST");
    }

    let sim_post = |payload: serde_json::Value| {
        let http = h.http.clone();
        let url = format!("{}/api/firewall/simulate", h.base_url);
        let cookie = sess.cookie_header.clone();
        let csrf = sess.csrf.clone();
        async move {
            let resp = http
                .post(url)
                .header(reqwest::header::COOKIE, cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .json(&payload)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let text = resp.text().await.unwrap();
            assert!(
                !text.contains("PVEAPIToken") && !text.contains("PVEAuthCookie"),
                "secret leaked in simulate response"
            );
            assert_eq!(status, 200, "simulate failed ({status}): {text}");
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            v["data"].clone()
        }
    };

    // 4. Datacenter firewall disabled by default -> firewall_disabled ACCEPT bypass
    let dc_disabled = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "198.51.100.42",
        "dest_port": 3389,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(dc_disabled["verdict"], "ACCEPT");
    assert_eq!(dc_disabled["reason"], "firewall_disabled");
    assert_eq!(dc_disabled["hops"][0]["stage"], "datacenter_enable");

    // 5. Enable cluster + pve-01 firewalls (using force_override per Anti-Lockout Guard)
    assert_eq!(
        h.http
            .put(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "policy_out": "ACCEPT",
                "force_override": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Node firewall still disabled -> node_enable bypass
    let node_disabled = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "198.51.100.42",
        "dest_port": 3389,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(node_disabled["verdict"], "ACCEPT");
    assert_eq!(node_disabled["reason"], "firewall_disabled");
    assert!(
        node_disabled["hops"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hop| hop["stage"] == "node_enable" && hop["is_terminal"] == true)
    );

    assert_eq!(
        h.http
            .put(format!("{}/api/nodes/pve-01/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "enable": true,
                "force_override": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 6. Guest firewall disabled (qemu/101) -> firewall_disabled at guest_enable
    let guest_disabled = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "198.51.100.42",
        "dest_port": 3389,
        "target": { "node": "pve-01", "vmid": 101, "nic": "net0" }
    }))
    .await;
    assert_eq!(guest_disabled["verdict"], "ACCEPT");
    assert_eq!(guest_disabled["reason"], "firewall_disabled");
    assert!(
        guest_disabled["hops"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hop| hop["stage"] == "guest_enable" && hop["is_terminal"] == true)
    );

    // 7. NIC firewall=0 bypass (qemu/100 net1 has no firewall=1)
    let nic_bypass = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "203.0.113.200",
        "dest_port": 3389,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net1" }
    }))
    .await;
    assert_eq!(nic_bypass["verdict"], "ACCEPT");
    assert_eq!(nic_bypass["reason"], "nic_firewall_disabled");
    assert_eq!(nic_bypass["target"]["nic_firewall"], false);

    // 8. Management IPSet / local_network bypass on Node pve-01 :8007
    let mgmt_bypass = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "192.168.10.25",
        "dest_port": 8007,
        "target": { "node": "pve-01" }
    }))
    .await;
    assert_eq!(mgmt_bypass["verdict"], "ACCEPT");
    assert_eq!(mgmt_bypass["reason"], "management_bypass");

    // 9. ACCEPT by Alias (`local_network` -> qemu/100 :6443 pos 0)
    let alias_hit = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "192.168.10.25",
        "dest_port": 6443,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(alias_hit["verdict"], "ACCEPT");
    assert_eq!(alias_hit["reason"], "rule");
    assert_eq!(alias_hit["winning_rule"]["scope"], "guest");
    assert_eq!(alias_hit["winning_rule"]["pos"], 0);

    // 10. ACCEPT by IPSet (+k8s-trusted /24 & /32) + nomatch=1 exclusion (10.20.0.250 -> default DROP)
    let ipset_24 = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "10.20.0.44",
        "dest_port": 10250,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(ipset_24["verdict"], "ACCEPT");
    assert_eq!(ipset_24["winning_rule"]["pos"], 1);

    let ipset_32 = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "10.99.0.55",
        "dest_port": 6443,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(ipset_32["verdict"], "ACCEPT");
    assert_eq!(ipset_32["winning_rule"]["pos"], 1);

    let ipset_nomatch = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "10.20.0.250",
        "dest_port": 10250,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(ipset_nomatch["verdict"], "DROP");
    assert_eq!(ipset_nomatch["reason"], "default_policy");

    // 11. Security Group expansion: web-tier (:443 ACCEPT pos 2) & ssh-bastion (bastion ACCEPT / other REJECT pos 3)
    let sg_web = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "198.51.100.42",
        "dest_port": 443,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(sg_web["verdict"], "ACCEPT");
    assert_eq!(sg_web["reason"], "rule");
    assert_eq!(sg_web["winning_rule"]["pos"], 2);
    assert_eq!(sg_web["winning_rule"]["group"], "web-tier");

    let sg_ssh_ok = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "10.99.0.10",
        "dest_port": 22,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(sg_ssh_ok["verdict"], "ACCEPT");
    assert_eq!(sg_ssh_ok["winning_rule"]["pos"], 3);
    assert_eq!(sg_ssh_ok["winning_rule"]["group"], "ssh-bastion");

    let sg_ssh_rej = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "198.51.100.10",
        "dest_port": 22,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(sg_ssh_rej["verdict"], "REJECT");
    assert_eq!(sg_ssh_rej["winning_rule"]["pos"], 3);
    assert_eq!(sg_ssh_rej["winning_rule"]["group"], "ssh-bastion");

    // 12. ICMP Ping by Alias (monitoring_srv pos 4), DROP by +blocklist (pos 5) + nomatch=1, REJECT :3389 (pos 6), Default OUT ACCEPT
    let icmp_ok = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "ICMP",
        "source_ip": "192.168.10.25",
        "icmp_type": "echo-request",
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(icmp_ok["verdict"], "ACCEPT");
    assert_eq!(icmp_ok["winning_rule"]["pos"], 4);

    let drop_blk = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "203.0.113.200",
        "dest_port": 8080,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(drop_blk["verdict"], "DROP");
    assert_eq!(drop_blk["reason"], "rule");
    assert_eq!(drop_blk["winning_rule"]["pos"], 5);

    let rej_rdp = sim_post(serde_json::json!({
        "direction": "IN",
        "protocol": "TCP",
        "source_ip": "198.51.100.42",
        "dest_port": 3389,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(rej_rdp["verdict"], "REJECT");
    assert_eq!(rej_rdp["winning_rule"]["pos"], 6);

    let out_default = sim_post(serde_json::json!({
        "direction": "OUT",
        "protocol": "TCP",
        "source_ip": "10.0.0.100",
        "dest_ip": "8.8.8.8",
        "dest_port": 443,
        "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
    }))
    .await;
    assert_eq!(out_default["verdict"], "ACCEPT");
    assert_eq!(out_default["reason"], "default_policy");

    // 13. Multi-cluster fleet routing (X-Cluster-Id: edge-vn -> edge-sgn-01 / qemu/301)
    let mock_fleet = MockPveFleet::spawn(None).await.unwrap();
    let profiles = mock_fleet.cluster_profiles(None);
    let cli_mock = CliArgs::parse_from(["pve-panel", "--mock-pve", "--poll-interval-ms", "250"]);
    let mut cfg = AppConfig::load_from_sources(&cli_mock, &HashMap::new(), Path::new(".")).unwrap();
    cfg.pve_urls = profiles[0].pve_urls.clone();
    cfg.clusters = profiles.clone();

    let primary_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: profiles[0].pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let prod_caps = detect_capabilities(
        &primary_pve,
        &UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        },
    )
    .await
    .unwrap();
    let primary_caps = Arc::new(RwLock::new(Some(prod_caps)));
    let cfg = Arc::new(cfg);
    let auth = AuthManager::new(&cfg, Arc::clone(&primary_pve), Arc::clone(&primary_caps));
    let primary_collector = ClusterCollector::new_for_cluster(
        profiles[0].id.clone(),
        profiles[0].token.clone(),
        Arc::clone(&primary_pve),
        Arc::clone(&auth),
        Duration::from_millis(250),
    );
    let additional: Vec<_> = profiles
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, ClusterSource::Mock))
        .collect();
    let edge_fleet = FleetRegistry::from_profiles_with_primary(
        &cfg,
        Arc::clone(&auth),
        profiles[0].clone(),
        ClusterSource::Mock,
        Arc::clone(&primary_pve),
        Arc::clone(&primary_collector),
        Arc::clone(&primary_caps),
        additional,
    )
    .unwrap();
    edge_fleet.start_all_collectors();

    let edge_app = build_app_router(AppState::from_fleet(
        Arc::clone(&cfg),
        Arc::clone(&primary_pve),
        Arc::clone(&auth),
        Arc::clone(&primary_collector),
        Arc::clone(&primary_caps),
        Arc::clone(&edge_fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));
    let edge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let edge_url = format!("http://{edge_addr}");
    let edge_srv = tokio::spawn(async move {
        let _ = axum::serve(
            edge_listener,
            edge_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let edge_login = h
        .http
        .post(format!("{edge_url}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(edge_login.status(), 200);
    let raw_edge_cookie = edge_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let edge_sid = raw_edge_cookie
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let edge_cookie = format!("{SESSION_COOKIE_NAME}={edge_sid}");
    let edge_login_json: serde_json::Value = edge_login.json().await.unwrap();
    let edge_csrf = edge_login_json["csrf_token"].as_str().unwrap().to_string();

    let edge_sim = h
        .http
        .post(format!("{edge_url}/api/firewall/simulate"))
        .header(reqwest::header::COOKIE, &edge_cookie)
        .header(CSRF_HEADER_NAME, &edge_csrf)
        .header("X-Cluster-Id", "edge-vn")
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "198.51.100.77",
            "dest_port": 443,
            "target": { "node": "edge-sgn-01", "vmid": 301, "nic": "net0" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(edge_sim.status(), 200);
    let edge_sim_json: serde_json::Value = edge_sim.json().await.unwrap();
    assert_eq!(edge_sim_json["data"]["target"]["cluster_id"], "edge-vn");
    assert_eq!(edge_sim_json["data"]["verdict"], "ACCEPT");
    assert_eq!(edge_sim_json["data"]["winning_rule"]["pos"], 0);

    edge_fleet.stop_all_collectors();
    edge_srv.abort();
}

// =============================================================================
// 16. Wave 3 Stage W3-4: Blueprint Studio, Multi-VM Stack Deployer & IaC Exporter
// =============================================================================

#[tokio::test]
async fn qa_16_wave3_stage_w3_4_blueprints_stack_deploy_and_iac_export() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;

    // 1. Embedded /js/views/blueprints.js serves HTTP 200 with strict JS MIME and nosniff
    let js_resp = h
        .http
        .get(format!("{}/js/views/blueprints.js", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), 200);
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );

    // 2. Unauthenticated 401 & CSRF 403 enforcement
    assert_eq!(
        h.http
            .get(format!("{}/api/blueprints", h.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let sess = login_root(&h).await;
    assert_eq!(
        h.http
            .post(format!("{}/api/blueprints", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .json(&serde_json::json!({ "title": "No CSRF" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        h.http
            .delete(format!("{}/api/blueprints/builtin-k3s-stack", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 3. Seeded 4 built-in blueprints & deletion protection (400)
    let list_json: serde_json::Value = h
        .http
        .get(format!("{}/api/blueprints", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_json["data"]["builtin_count"], 4);
    let bps = list_json["data"]["blueprints"].as_array().unwrap();
    assert_eq!(bps.len(), 4);
    for expected_id in [
        "builtin-ubuntu-docker",
        "builtin-alpine-lxc",
        "builtin-k3s-stack",
        "builtin-win11-workstation",
    ] {
        assert!(
            bps.iter()
                .any(|b| b["id"] == expected_id && b["builtin"] == true),
            "missing seeded built-in blueprint {expected_id}"
        );
    }

    let del_builtin = h
        .http
        .delete(format!("{}/api/blueprints/builtin-k3s-stack", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(del_builtin.status(), 400);

    // 4. Capture existing guest qemu/100 -> blueprint (no secret leakage)
    let cap_resp = h
        .http
        .post(format!("{}/api/blueprints", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "id": "captured-k8s-cp",
            "title": "Captured K8s Control Plane",
            "description": "Captured from live qemu/100",
            "capture": { "type": "qemu", "vmid": 100 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cap_resp.status(), 200);
    let cap_text = cap_resp.text().await.unwrap();
    assert!(!cap_text.contains("PVEAPIToken") && !cap_text.contains("PVEAuthCookie"));
    let cap_json: serde_json::Value = serde_json::from_str(&cap_text).unwrap();
    assert_eq!(cap_json["data"]["id"], "captured-k8s-cp");
    assert_eq!(cap_json["data"]["captured_from"]["vmid"], 100);
    assert_eq!(cap_json["data"]["captured_from"]["node"], "pve-01");
    assert_eq!(cap_json["data"]["tiers"][0]["has_cipassword"], true);

    // Duplicate ID -> 409; missing guest capture -> 404; invalid empty title -> 400
    assert_eq!(
        h.http
            .post(format!("{}/api/blueprints", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "id": "captured-k8s-cp",
                "title": "Dup",
                "capture": { "type": "qemu", "vmid": 100 }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    assert_eq!(
        h.http
            .post(format!("{}/api/blueprints", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "title": "Missing Guest",
                "capture": { "type": "qemu", "vmid": 99999 }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        h.http
            .post(format!("{}/api/blueprints", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({ "title": "", "tiers": [] }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // Delete custom captured blueprint -> 200
    assert_eq!(
        h.http
            .delete(format!("{}/api/blueprints/captured-k8s-cp", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 5. Stack preview for 3-Node K3s stack -> sequential VMIDs (104, 105, 106), hostnames, CIDRs, Best Fit pve-02
    let plan_resp: serde_json::Value = h
        .http
        .post(format!(
            "{}/api/blueprints/builtin-k3s-stack/stack-preview",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "count": 3,
            "cidr_start": "192.168.10.210/24",
            "gateway": "192.168.10.1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let planned_instances = plan_resp["data"]["instances"].as_array().unwrap();
    assert_eq!(planned_instances.len(), 3);
    assert_eq!(planned_instances[0]["vmid"], 104);
    assert_eq!(planned_instances[1]["vmid"], 105);
    assert_eq!(planned_instances[2]["vmid"], 106);
    assert_eq!(planned_instances[0]["hostname"], "k3s-node-1");
    assert_eq!(planned_instances[1]["hostname"], "k3s-node-2");
    assert_eq!(planned_instances[2]["hostname"], "k3s-node-3");
    assert_eq!(planned_instances[0]["ip_cidr"], "192.168.10.210/24");
    assert_eq!(planned_instances[2]["ip_cidr"], "192.168.10.212/24");
    assert_eq!(plan_resp["data"]["best_fit_node"], "pve-02");

    // 6. Deploy 3-Node K3s stack onto pve-02 -> creates 3 sequential QEMU VMs + UPIDs
    let deploy_resp = h
        .http
        .post(format!(
            "{}/api/blueprints/builtin-k3s-stack/deploy",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "count": 3,
            "target_node": "pve-02",
            "storage": "local-nvme",
            "bridge": "vmbr0",
            "cidr_start": "192.168.10.210/24",
            "gateway": "192.168.10.1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(deploy_resp.status(), 200);
    let deploy_json: serde_json::Value = deploy_resp.json().await.unwrap();
    assert_eq!(deploy_json["data"]["count"], 3);
    assert_eq!(
        deploy_json["data"]["vmids"],
        serde_json::json!([104, 105, 106])
    );
    assert_eq!(deploy_json["data"]["upids"].as_array().unwrap().len(), 3);

    // Verify all 3 deployed guests exist on pve-02 with exact static ipconfig0
    let vm104_cfg: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-02/guests/qemu/104/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vm104_cfg["data"]["config"]["name"], "k3s-node-1");
    assert_eq!(
        vm104_cfg["data"]["config"]["ipconfig0"],
        "ip=192.168.10.210/24,gw=192.168.10.1"
    );

    // 7. CLI/IaC Exports for QEMU 100, LXC 200, K3s stack & inline secret redaction/reveal
    let exp_qemu_text = h
        .http
        .get(format!("{}/api/export/guest/pve-01/qemu/100", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !exp_qemu_text.contains("PVEAPIToken=") && !exp_qemu_text.contains("PVEAuthCookie="),
        "secret leaked in guest export"
    );
    let exp_qemu: serde_json::Value = serde_json::from_str(&exp_qemu_text).unwrap();
    assert_eq!(exp_qemu["data"]["secrets_revealed"], false);
    assert!(
        exp_qemu["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("qm create 100")
    );
    assert!(
        exp_qemu["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("<REDACTED_PASSWORD>")
    );
    assert!(
        exp_qemu["data"]["formats"]["terraform"]
            .as_str()
            .unwrap()
            .contains("proxmox_virtual_environment_vm")
    );
    assert!(
        exp_qemu["data"]["formats"]["ansible"]
            .as_str()
            .unwrap()
            .contains("community.general.proxmox_kvm")
    );
    assert!(
        exp_qemu["data"]["formats"]["cloud_init"]
            .as_str()
            .unwrap()
            .contains("#cloud-config")
    );

    let exp_qemu_rev: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/export/guest/pve-01/qemu/100?reveal_secrets=true",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp_qemu_rev["data"]["secrets_revealed"], true);
    assert!(
        !exp_qemu_rev["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("<REDACTED_PASSWORD>")
    );

    let exp_lxc: serde_json::Value = h
        .http
        .get(format!("{}/api/export/guest/pve-01/lxc/200", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        exp_lxc["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("pct create 200")
    );
    assert!(
        exp_lxc["data"]["formats"]["terraform"]
            .as_str()
            .unwrap()
            .contains("proxmox_virtual_environment_container")
    );
    assert!(
        exp_lxc["data"]["formats"]["ansible"]
            .as_str()
            .unwrap()
            .contains("community.general.proxmox:")
    );

    // Inline POST export verifies explicit cipassword redacted by default and revealed only on reveal_secrets=true
    let inline_red: serde_json::Value = h
        .http
        .post(format!("{}/api/blueprints/export", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "source": "inline",
            "guest_type": "qemu",
            "vmid": 150,
            "inline_config": {
                "name": "secret-test",
                "ciuser": "ubuntu",
                "cipassword": "MyExplicitCiSecret!2026"
            },
            "reveal_secrets": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !inline_red.to_string().contains("MyExplicitCiSecret!2026")
            && inline_red["data"]["formats"]["cli"]
                .as_str()
                .unwrap()
                .contains("<REDACTED_PASSWORD>")
    );

    let inline_rev: serde_json::Value = h
        .http
        .post(format!("{}/api/blueprints/export", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "source": "inline",
            "guest_type": "qemu",
            "vmid": 150,
            "inline_config": {
                "name": "secret-test",
                "ciuser": "ubuntu",
                "cipassword": "MyExplicitCiSecret!2026"
            },
            "reveal_secrets": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        inline_rev["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("MyExplicitCiSecret!2026")
    );
    assert!(
        inline_rev["data"]["formats"]["cloud_init"]
            .as_str()
            .unwrap()
            .contains("MyExplicitCiSecret!2026")
    );

    let exp_stack: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/export/blueprint/builtin-k3s-stack",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp_stack["data"]["instance_count"], 3);
    assert!(
        exp_stack["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("k3s-node-1")
    );
    assert!(
        exp_stack["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("k3s-node-3")
    );
}

// =============================================================================
// 17. Wave 3 Stage W3-5: Config Time-Machine — Journal, Diff & 1-Click Rollback
// =============================================================================

#[tokio::test]
async fn qa_17_wave3_stage_w3_5_config_time_machine_journal_diff_rollback() {
    let h = spawn_qa_harness(QaHarnessOptions::default()).await;

    // 1. Embedded /js/ui/time-machine.js served with JS MIME & nosniff
    let js_resp = h
        .http
        .get(format!("{}/js/ui/time-machine.js", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), 200);
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap(),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        js_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );

    // 2. Unauthenticated GET & POST restore rejected with 401
    assert_eq!(
        h.http
            .get(format!("{}/api/journal/guest/100", h.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/journal/guest/100/restore/rev-seed-guest-100-03",
                h.base_url
            ))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let sess = login_root(&h).await;

    // 3. POST restore without X-Panel-CSRF rejected with 403
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/journal/guest/100/restore/rev-seed-guest-100-03",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 4. Invalid scope / id -> 400; missing rev_id -> 404
    for bad_path in [
        "/api/journal/invalid_scope/100",
        "/api/journal/guest/notanumber",
        "/api/journal/firewall/badscope",
    ] {
        assert_eq!(
            h.http
                .get(format!("{}{bad_path}", h.base_url))
                .header(reqwest::header::COOKIE, &sess.cookie_header)
                .send()
                .await
                .unwrap()
                .status(),
            400,
            "expected 400 for {bad_path}"
        );
    }
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/journal/guest/100/restore/rev-does-not-exist",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // 5. Seeded journal on VM 100 (>=4 revisions, +, ~, -, cipassword masked, zero plaintext secrets)
    let seeded_guest_resp = h
        .http
        .get(format!("{}/api/journal/guest/100", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap();
    assert_eq!(seeded_guest_resp.status(), 200);
    let seeded_guest_raw = seeded_guest_resp.text().await.unwrap();
    assert!(!seeded_guest_raw.contains("seed-initial-secret-pw"));
    assert!(!seeded_guest_raw.contains("seed-rotated-secret-pw"));
    assert!(!seeded_guest_raw.contains("PVEAPIToken"));
    assert!(!seeded_guest_raw.contains("PVEAuthCookie"));
    let seeded_guest: serde_json::Value = serde_json::from_str(&seeded_guest_raw).unwrap();
    let guest_revs = seeded_guest["data"]["revisions"].as_array().unwrap();
    assert!(
        guest_revs.len() >= 4,
        "expected >=4 seeded VM 100 revisions"
    );
    assert_eq!(guest_revs[0]["rev_id"], "rev-seed-guest-100-04");
    assert_eq!(guest_revs[0]["diff"]["added"]["onboot"], 1);
    assert_eq!(guest_revs[0]["diff"]["modified"]["memory"]["before"], 8192);
    assert_eq!(guest_revs[0]["diff"]["modified"]["memory"]["after"], 12288);
    assert_eq!(
        guest_revs[0]["diff"]["modified"]["cipassword"]["after"],
        "**********"
    );
    assert_eq!(guest_revs[0]["diff"]["removed"]["serial0"], "socket");

    // 6. Mutating VM 100 config automatically records a new revision and masks cipassword
    let cur_cfg: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/100/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cfg_digest = cur_cfg["data"]["digest"].as_str().unwrap().to_string();

    let put_cfg_resp = h
        .http
        .put(format!(
            "{}/api/nodes/pve-01/guests/qemu/100/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "digest": cfg_digest,
            "updates": {
                "memory": 16384,
                "cipassword": "SuperSecretNewPass!2026"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_cfg_resp.status(), 200);

    let after_mut_raw = h
        .http
        .get(format!("{}/api/journal/guest/100", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !after_mut_raw.contains("SuperSecretNewPass!2026"),
        "plaintext cipassword must never appear in journal API response"
    );
    let after_mut: serde_json::Value = serde_json::from_str(&after_mut_raw).unwrap();
    let after_mut_revs = after_mut["data"]["revisions"].as_array().unwrap();
    assert_eq!(after_mut_revs.len(), 5);
    assert_eq!(
        after_mut_revs[0]["diff"]["modified"]["memory"]["before"],
        12288
    );
    assert_eq!(
        after_mut_revs[0]["diff"]["modified"]["memory"]["after"],
        16384
    );
    assert_eq!(
        after_mut_revs[0]["diff"]["modified"]["cipassword"]["after"],
        "**********"
    );
    let latest_digest = after_mut["data"]["current_digest"]
        .as_str()
        .unwrap()
        .to_string();

    // 7. Stale digest on restore rejected with 409 Conflict
    assert_eq!(
        h.http
            .post(format!(
                "{}/api/journal/guest/100/restore/rev-seed-guest-100-03",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "digest": "0000000000000000000000000000000000000000"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    // 8. Valid digest-verified guest restore reverts mock state & appends rollback journal entry
    let restore_guest: serde_json::Value = h
        .http
        .post(format!(
            "{}/api/journal/guest/100/restore/rev-seed-guest-100-03",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "digest": latest_digest }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        restore_guest["data"]["restored_rev_id"],
        "rev-seed-guest-100-03"
    );
    assert_eq!(restore_guest["data"]["changed"], true);

    let restored_cfg: serde_json::Value = h
        .http
        .get(format!(
            "{}/api/nodes/pve-01/guests/qemu/100/config",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(restored_cfg["data"]["config"]["memory"], 8192);
    assert!(
        restored_cfg["data"]["pending_map"].get("memory").is_none(),
        "restoring memory back to active 8192 must clear pending.memory"
    );
    assert!(
        restored_cfg["data"]["pending_map"]["serial0"]["pending"] == "socket"
            || restored_cfg["data"]["config"]["serial0"] == "socket"
    );

    let post_restore_journal: serde_json::Value = h
        .http
        .get(format!("{}/api/journal/guest/100", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post_restore_journal["data"]["count"], 6);
    assert_eq!(
        post_restore_journal["data"]["revisions"][0]["rollback_of"],
        "rev-seed-guest-100-03"
    );

    // 9. Seeded pve-01 network journal (>=4 revs) + mutation + digest-verified rollback
    let seeded_net: serde_json::Value = h
        .http
        .get(format!("{}/api/journal/node_network/pve-01", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(seeded_net["data"]["revisions"].as_array().unwrap().len() >= 4);
    assert_eq!(
        seeded_net["data"]["revisions"][0]["rev_id"],
        "rev-seed-net-pve01-04"
    );

    let net_post = h
        .http
        .post(format!("{}/api/nodes/pve-01/network", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "iface": "vlan88",
            "type": "vlan",
            "vlan-id": 88,
            "vlan-raw-device": "vmbr0",
            "cidr": "192.168.88.11/24",
            "autostart": true,
            "comments": "QA17 Temp VLAN"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(net_post.status(), 200);

    let net_journal_after_add: serde_json::Value = h
        .http
        .get(format!("{}/api/journal/node_network/pve-01", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(net_journal_after_add["data"]["count"], 5);
    assert!(
        net_journal_after_add["data"]["revisions"][0]["diff"]["added"]
            .get("vlan88")
            .is_some()
    );
    let net_digest = net_journal_after_add["data"]["current_digest"]
        .as_str()
        .unwrap()
        .to_string();

    let net_restore: serde_json::Value = h
        .http
        .post(format!(
            "{}/api/journal/node_network/pve-01/restore/rev-seed-net-pve01-04",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "digest": net_digest }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        net_restore["data"]["restored_rev_id"],
        "rev-seed-net-pve01-04"
    );
    assert_eq!(net_restore["data"]["applied"], true);

    let net_live: serde_json::Value = h
        .http
        .get(format!("{}/api/nodes/pve-01/network", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(net_live["has_pending"], false);
    assert!(
        !net_live["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["iface"] == "vlan88"),
        "vlan88 must be removed after network rollback"
    );

    // 10. Firewall rules journal recording + order-preserving rollback
    assert_eq!(
        h.http
            .post(format!("{}/api/cluster/firewall/rules", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "type": "in",
                "action": "ACCEPT",
                "proto": "tcp",
                "dport": "8443",
                "comment": "QA17 Rule One",
                "enable": 1
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let fw_j1: serde_json::Value = h
        .http
        .get(format!("{}/api/journal/firewall/cluster", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fw_j1["data"]["count"], 1);
    let fw_rev1 = fw_j1["data"]["revisions"][0]["rev_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        h.http
            .post(format!("{}/api/cluster/firewall/rules", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CSRF_HEADER_NAME, &sess.csrf)
            .json(&serde_json::json!({
                "type": "in",
                "action": "DROP",
                "proto": "tcp",
                "dport": "9999",
                "comment": "QA17 Rule Two",
                "enable": 1
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let fw_j2: serde_json::Value = h
        .http
        .get(format!("{}/api/journal/firewall/cluster", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fw_j2["data"]["count"], 2);
    let fw_digest = fw_j2["data"]["current_digest"]
        .as_str()
        .unwrap()
        .to_string();

    let fw_restore: serde_json::Value = h
        .http
        .post(format!(
            "{}/api/journal/firewall/cluster/restore/{fw_rev1}",
            h.base_url
        ))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({ "digest": fw_digest }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fw_restore["data"]["restored_rev_id"], fw_rev1);
    assert_eq!(fw_restore["data"]["changed"], true);

    let fw_rules_after: serde_json::Value = h
        .http
        .get(format!("{}/api/cluster/firewall/rules", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rules_arr = fw_rules_after["data"].as_array().unwrap();
    assert!(rules_arr.iter().any(|r| r["comment"] == "QA17 Rule One"));
    assert!(!rules_arr.iter().any(|r| r["comment"] == "QA17 Rule Two"));

    // 11. Multi-cluster journal isolation (unknown cluster -> 404; runtime cluster isolated from prod-dc1)
    assert_eq!(
        h.http
            .get(format!("{}/api/journal/guest/100", h.base_url))
            .header(reqwest::header::COOKIE, &sess.cookie_header)
            .header(CLUSTER_ID_HEADER, "nonexistent-cluster")
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    let add_dr = h
        .http
        .post(format!("{}/api/clusters", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CSRF_HEADER_NAME, &sess.csrf)
        .json(&serde_json::json!({
            "id": "dr-site",
            "name": "DR Site",
            "pve_urls": h.cluster.urls(),
            "token": DEFAULT_MOCK_TOKEN,
            "insecure": true
        }))
        .send()
        .await
        .unwrap();
    assert!(
        add_dr.status().is_success(),
        "expected runtime cluster creation to succeed, got {}",
        add_dr.status()
    );

    let dr_j: serde_json::Value = h
        .http
        .get(format!("{}/api/journal/guest/100", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .header(CLUSTER_ID_HEADER, "dr-site")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dr_j["data"]["cluster"], "dr-site");
    assert_eq!(dr_j["data"]["count"], 0);

    let prod_still: serde_json::Value = h
        .http
        .get(format!("{}/api/journal/guest/100", h.base_url))
        .header(reqwest::header::COOKIE, &sess.cookie_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prod_still["data"]["count"], 6);
}

// =============================================================================
// 18. Wave 3 Stage W3-6: Principal Security, Multi-Cluster Isolation,
//     CSRF/Origin, Redaction, Injection & Lifecycle Regression Audit
// =============================================================================

#[tokio::test]
async fn qa_18_wave3_stage_w3_6_security_isolation_redaction_and_lifecycle_audit() {
    // 1. Multi-cluster Appliance Mode token isolation:
    //    Primary cluster (`cluster-alpha`) owns the Appliance --token; secondary runtime
    //    cluster (`cluster-gamma`) has NO token. Calling /api/auth/status or /api/auth/login
    //    with X-Cluster-Id: cluster-gamma MUST NEVER send cluster-alpha's token to cluster-gamma
    //    or bind the session's Appliance token to cluster-gamma.
    let alpha_token = "root@pam!alpha=11111111-aaaa-bbbb-cccc-111111111111";
    let beta_token = "root@pam!beta=99999999-dddd-eeee-ffff-999999999999";
    let alpha_mock = MockPveCluster::spawn(Some((alpha_token, "root@pam")))
        .await
        .unwrap();
    let beta_mock = MockPveCluster::spawn(Some((beta_token, "root@pam")))
        .await
        .unwrap();
    let gamma_mock = MockPveCluster::spawn(Some((
        "root@pam!gamma-only=77777777-8888-9999-aaaa-bbbbbbbbbbbb",
        "root@pam",
    )))
    .await
    .unwrap();

    let alpha_profile = ClusterProfileConfig {
        id: "cluster-alpha".to_string(),
        name: "Alpha Primary".to_string(),
        pve_urls: alpha_mock.urls(),
        token: Some(ApiTokenConfig::parse(alpha_token).unwrap()),
        insecure: true,
    };
    let beta_profile = ClusterProfileConfig {
        id: "cluster-beta".to_string(),
        name: "Beta Secondary".to_string(),
        pve_urls: beta_mock.urls(),
        token: Some(ApiTokenConfig::parse(beta_token).unwrap()),
        insecure: true,
    };
    let gamma_profile = ClusterProfileConfig {
        id: "cluster-gamma".to_string(),
        name: "Gamma Tokenless".to_string(),
        pve_urls: gamma_mock.urls(),
        token: None,
        insecure: true,
    };

    let cli_app = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--token",
        alpha_token,
        "--panel-password",
        "w36-panel-pass",
        "--poll-interval-ms",
        "250",
    ]);
    let mut app_cfg =
        AppConfig::load_from_sources(&cli_app, &HashMap::new(), Path::new(".")).unwrap();
    app_cfg.pve_urls = alpha_profile.pve_urls.clone();
    app_cfg.clusters = vec![
        alpha_profile.clone(),
        beta_profile.clone(),
        gamma_profile.clone(),
    ];
    let app_cfg = Arc::new(app_cfg);

    let alpha_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: alpha_profile.pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let alpha_caps = Arc::new(RwLock::new(None));
    let app_auth = AuthManager::new(&app_cfg, Arc::clone(&alpha_pve), Arc::clone(&alpha_caps));
    let alpha_collector = ClusterCollector::new_for_cluster(
        alpha_profile.id.clone(),
        alpha_profile.token.clone(),
        Arc::clone(&alpha_pve),
        Arc::clone(&app_auth),
        Duration::from_millis(250),
    );
    let app_fleet = FleetRegistry::from_profiles_with_primary(
        &app_cfg,
        Arc::clone(&app_auth),
        alpha_profile.clone(),
        ClusterSource::Mock,
        Arc::clone(&alpha_pve),
        Arc::clone(&alpha_collector),
        Arc::clone(&alpha_caps),
        vec![
            (beta_profile.clone(), ClusterSource::Mock),
            (gamma_profile.clone(), ClusterSource::Mock),
        ],
    )
    .unwrap();
    app_fleet.start_all_collectors();

    let app_router = build_app_router(AppState::from_fleet(
        Arc::clone(&app_cfg),
        Arc::clone(&alpha_pve),
        Arc::clone(&app_auth),
        Arc::clone(&alpha_collector),
        Arc::clone(&alpha_caps),
        Arc::clone(&app_fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_addr = app_listener.local_addr().unwrap();
    let app_url = format!("http://{app_addr}");
    let app_srv = tokio::spawn(async move {
        let _ = axum::serve(
            app_listener,
            app_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // Login in Appliance Mode with X-Cluster-Id: cluster-gamma (attacker attempt to bind primary token to gamma)
    let app_login = http
        .post(format!("{app_url}/api/auth/login"))
        .header(CLUSTER_ID_HEADER, "cluster-gamma")
        .json(&serde_json::json!({ "password": "w36-panel-pass" }))
        .send()
        .await
        .unwrap();
    assert_eq!(app_login.status(), 200);
    let raw_app_cookie = app_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let app_sid = raw_app_cookie
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let app_cookie = format!("{SESSION_COOKIE_NAME}={app_sid}");
    let app_login_json: serde_json::Value = app_login.json().await.unwrap();
    let app_csrf = app_login_json["csrf_token"].as_str().unwrap().to_string();

    // Accessing cluster-gamma without its own token/ticket MUST return 428 TICKET_REQUIRED
    // (proving cluster-alpha's Appliance token was NOT bound or forwarded to cluster-gamma)
    let gamma_req = http
        .get(format!("{app_url}/api/pve/version"))
        .header(reqwest::header::COOKIE, &app_cookie)
        .header(CLUSTER_ID_HEADER, "cluster-gamma")
        .send()
        .await
        .unwrap();
    assert_eq!(gamma_req.status(), 428);
    let gamma_err: serde_json::Value = gamma_req.json().await.unwrap();
    assert_eq!(gamma_err["error"]["code"], "TICKET_REQUIRED");

    // Primary cluster-alpha & tokenized cluster-beta both work cleanly and detect capabilities lazily
    let alpha_ver = http
        .get(format!("{app_url}/api/pve/version"))
        .header(reqwest::header::COOKIE, &app_cookie)
        .header(CLUSTER_ID_HEADER, "cluster-alpha")
        .send()
        .await
        .unwrap();
    assert_eq!(alpha_ver.status(), 200);
    let beta_overview = http
        .get(format!("{app_url}/api/cluster/overview"))
        .header(reqwest::header::COOKIE, &app_cookie)
        .header(CLUSTER_ID_HEADER, "cluster-beta")
        .send()
        .await
        .unwrap();
    assert_eq!(beta_overview.status(), 200);
    assert!(
        app_fleet
            .get_cluster("cluster-beta")
            .unwrap()
            .capabilities
            .read()
            .await
            .is_some(),
        "lazy capability detection on cluster-beta must populate cluster-beta's capabilities"
    );

    // Runtime cluster URL userinfo credentials rejected without echoing secrets, and malformed JSON -> 400 JSON
    let bad_userinfo = http
        .post(format!("{app_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &app_cookie)
        .header(CSRF_HEADER_NAME, &app_csrf)
        .json(&serde_json::json!({
            "id": "bad-creds",
            "name": "Bad Creds",
            "pve_urls": ["https://root:UrlSecretShouldNeverEcho99@127.0.0.1:8006"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_userinfo.status(), 400);
    let bad_userinfo_text = bad_userinfo.text().await.unwrap();
    assert!(!bad_userinfo_text.contains("UrlSecretShouldNeverEcho99"));
    let bad_userinfo_json: serde_json::Value = serde_json::from_str(&bad_userinfo_text).unwrap();
    assert_eq!(bad_userinfo_json["error"]["code"], "BAD_REQUEST");

    let bad_cluster_json = http
        .post(format!("{app_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &app_cookie)
        .header(CSRF_HEADER_NAME, &app_csrf)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{malformed-json-PVEAPIToken=root@pam!x=SecretMalformed99")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cluster_json.status(), 400);
    let bad_cluster_text = bad_cluster_json.text().await.unwrap();
    assert!(!bad_cluster_text.contains("SecretMalformed99"));
    let bad_cluster_err: serde_json::Value = serde_json::from_str(&bad_cluster_text).unwrap();
    assert_eq!(bad_cluster_err["error"]["code"], "BAD_REQUEST");

    app_fleet.stop_all_collectors();
    app_srv.abort();

    // 2. PassThrough Mode: Cross-Cluster 2FA Isolation + Full Wave 3 CSRF/Origin + Redaction + Injection + Rollback
    let mock_fleet = MockPveFleet::spawn(None).await.unwrap();
    let profiles = mock_fleet.cluster_profiles(None);
    let cli_pt = CliArgs::parse_from(["pve-panel", "--mock-pve", "--poll-interval-ms", "250"]);
    let mut pt_cfg =
        AppConfig::load_from_sources(&cli_pt, &HashMap::new(), Path::new(".")).unwrap();
    pt_cfg.pve_urls = profiles[0].pve_urls.clone();
    pt_cfg.clusters = profiles.clone();
    let pt_cfg = Arc::new(pt_cfg);

    let prod_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: profiles[0].pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let prod_caps = Arc::new(RwLock::new(Some(
        detect_capabilities(
            &prod_pve,
            &UpstreamAuth::ApiToken {
                header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
            },
        )
        .await
        .unwrap(),
    )));
    let pt_auth = AuthManager::new(&pt_cfg, Arc::clone(&prod_pve), Arc::clone(&prod_caps));
    let prod_collector = ClusterCollector::new_for_cluster(
        profiles[0].id.clone(),
        profiles[0].token.clone(),
        Arc::clone(&prod_pve),
        Arc::clone(&pt_auth),
        Duration::from_millis(250),
    );
    let pt_additional: Vec<_> = profiles
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, ClusterSource::Mock))
        .collect();
    let pt_fleet = FleetRegistry::from_profiles_with_primary(
        &pt_cfg,
        Arc::clone(&pt_auth),
        profiles[0].clone(),
        ClusterSource::Mock,
        Arc::clone(&prod_pve),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        pt_additional,
    )
    .unwrap();
    pt_fleet.start_all_collectors();

    let pt_router = build_app_router(AppState::from_fleet(
        Arc::clone(&pt_cfg),
        Arc::clone(&prod_pve),
        Arc::clone(&pt_auth),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        Arc::clone(&pt_fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));
    let pt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pt_addr = pt_listener.local_addr().unwrap();
    let pt_url = format!("http://{pt_addr}");
    let pt_srv = tokio::spawn(async move {
        let _ = axum::serve(
            pt_listener,
            pt_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // 2a. Cross-cluster 2FA isolation: start TFA on prod-dc1, reject attempt with X-Cluster-Id: edge-vn, then succeed on prod-dc1
    let tfa_init: serde_json::Value = http
        .post(format!("{pt_url}/api/auth/login"))
        .header(CLUSTER_ID_HEADER, "prod-dc1")
        .json(&serde_json::json!({
            "username": "ops",
            "realm": "pve",
            "password": DEFAULT_MOCK_TFA_PASSWORD
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tfa_init["tfa_required"], true);
    let tfa_cid = tfa_init["challenge_id"].as_str().unwrap().to_string();

    let tfa_cross = http
        .post(format!("{pt_url}/api/auth/tfa"))
        .header(CLUSTER_ID_HEADER, "edge-vn")
        .json(&serde_json::json!({
            "challenge_id": tfa_cid,
            "code": DEFAULT_MOCK_TFA_CODE
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        tfa_cross.status(),
        400,
        "2FA challenge from prod-dc1 must be rejected on edge-vn"
    );

    let tfa_ok = http
        .post(format!("{pt_url}/api/auth/tfa"))
        .header(CLUSTER_ID_HEADER, "prod-dc1")
        .json(&serde_json::json!({
            "challenge_id": tfa_cid,
            "code": DEFAULT_MOCK_TFA_CODE
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tfa_ok.status(), 200);

    // Login root@pam for Wave 3 CSRF, Origin, redaction, injection & rollback checks
    let login_resp = http
        .post(format!("{pt_url}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let raw_pt_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let pt_sid = raw_pt_cookie
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let pt_cookie = format!("{SESSION_COOKIE_NAME}={pt_sid}");
    let login_json: serde_json::Value = login_resp.json().await.unwrap();
    let pt_csrf = login_json["csrf_token"].as_str().unwrap().to_string();

    // 2b. Complete Wave 3 mutation Auth (401), CSRF (403), and cross-site Origin (403) matrix
    let wave3_mutations = [
        (
            reqwest::Method::POST,
            "/api/clusters",
            serde_json::json!({"id": "c1", "name": "C1", "pve_urls": ["http://127.0.0.1:8006"]}),
        ),
        (
            reqwest::Method::POST,
            "/api/clusters/edge-vn/activate",
            serde_json::json!({}),
        ),
        (
            reqwest::Method::DELETE,
            "/api/clusters/prod-dc1",
            serde_json::json!({}),
        ),
        (
            reqwest::Method::POST,
            "/api/firewall/simulate",
            serde_json::json!({
                "direction": "IN",
                "protocol": "TCP",
                "source_ip": "192.168.10.25",
                "dest_port": 22,
                "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
            }),
        ),
        (
            reqwest::Method::POST,
            "/api/blueprints",
            serde_json::json!({"title": "NoCsrf"}),
        ),
        (
            reqwest::Method::DELETE,
            "/api/blueprints/builtin-k3s-stack",
            serde_json::json!({}),
        ),
        (
            reqwest::Method::POST,
            "/api/blueprints/stack-plan",
            serde_json::json!({"blueprint_id": "builtin-k3s-stack"}),
        ),
        (
            reqwest::Method::POST,
            "/api/blueprints/builtin-k3s-stack/stack-preview",
            serde_json::json!({"count": 3}),
        ),
        (
            reqwest::Method::POST,
            "/api/blueprints/deploy",
            serde_json::json!({"blueprint_id": "builtin-k3s-stack"}),
        ),
        (
            reqwest::Method::POST,
            "/api/blueprints/builtin-k3s-stack/deploy",
            serde_json::json!({"count": 1}),
        ),
        (
            reqwest::Method::POST,
            "/api/blueprints/export",
            serde_json::json!({"source": "inline", "guest_type": "qemu", "vmid": 150}),
        ),
        (
            reqwest::Method::POST,
            "/api/journal/guest/100/restore/rev-seed-guest-100-03",
            serde_json::json!({}),
        ),
    ];

    for (method, path, body) in &wave3_mutations {
        let r_unauth = http
            .request(method.clone(), format!("{pt_url}{path}"))
            .json(body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_unauth.status(),
            401,
            "expected 401 unauthenticated for {method} {path}"
        );

        let r_no_csrf = http
            .request(method.clone(), format!("{pt_url}{path}"))
            .header(reqwest::header::COOKIE, &pt_cookie)
            .json(body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_no_csrf.status(),
            403,
            "expected 403 missing CSRF for {method} {path}"
        );

        let r_cross_origin = http
            .request(method.clone(), format!("{pt_url}{path}"))
            .header(reqwest::header::COOKIE, &pt_cookie)
            .header(CSRF_HEADER_NAME, &pt_csrf)
            .header(reqwest::header::ORIGIN, "https://evil.example.org")
            .json(body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_cross_origin.status(),
            403,
            "expected 403 cross-site Origin for {method} {path}"
        );
    }

    // 2c. IaC Exporter secret redaction & injection hardening (bare PVE tokens NEVER exported even with reveal_secrets=true, target_label sanitized, newlines stripped from comments)
    let bare_tok = "root@pam!neverexport=abcd1234-5678-90ef-ghij-klmnopqrstuv";
    let export_payload = |reveal: bool| {
        serde_json::json!({
            "source": "inline",
            "guest_type": "qemu",
            "vmid": 155,
            "inline_config": {
                "name": format!("web\nrm -rf / # {bare_tok} <img src=x onerror=alert(1)>"),
                "ciuser": "ubuntu",
                "cipassword": "ValidCiPassword!2026",
                "tags": format!("prod;{bare_tok}")
            },
            "reveal_secrets": reveal
        })
    };

    let exp_red_text = http
        .post(format!("{pt_url}/api/blueprints/export"))
        .header(reqwest::header::COOKIE, &pt_cookie)
        .header(CSRF_HEADER_NAME, &pt_csrf)
        .json(&export_payload(false))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!exp_red_text.contains("ValidCiPassword!2026"));
    assert!(!exp_red_text.contains("abcd1234-5678"));
    let exp_red: serde_json::Value = serde_json::from_str(&exp_red_text).unwrap();
    assert!(
        !exp_red["data"]["target_label"]
            .as_str()
            .unwrap()
            .contains("abcd1234-5678")
    );
    assert!(
        !exp_red["data"]["target_label"]
            .as_str()
            .unwrap()
            .contains('\n')
    );
    for fmt_key in ["cli", "terraform", "ansible", "cloud_init"] {
        let txt = exp_red["data"]["formats"][fmt_key].as_str().unwrap();
        assert!(!txt.contains("abcd1234-5678"), "token leaked in {fmt_key}");
        assert!(
            !txt.lines().any(|l| l.trim_start().starts_with("rm -rf")),
            "newline injection broke out of comment in {fmt_key}: {txt}"
        );
    }

    let exp_rev_text = http
        .post(format!("{pt_url}/api/blueprints/export"))
        .header(reqwest::header::COOKIE, &pt_cookie)
        .header(CSRF_HEADER_NAME, &pt_csrf)
        .json(&export_payload(true))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        exp_rev_text.contains("ValidCiPassword!2026"),
        "explicit cipassword should reveal when reveal_secrets=true"
    );
    assert!(
        !exp_rev_text.contains("abcd1234-5678"),
        "bare PVE API token MUST NEVER be exported even when reveal_secrets=true"
    );

    // Even if a PVE API token is stuffed directly into cipassword with reveal_secrets=true, NEVER emit it
    let exp_tok_in_pw_text = http
        .post(format!("{pt_url}/api/blueprints/export"))
        .header(reqwest::header::COOKIE, &pt_cookie)
        .header(CSRF_HEADER_NAME, &pt_csrf)
        .json(&serde_json::json!({
            "source": "inline",
            "guest_type": "qemu",
            "vmid": 156,
            "inline_config": {
                "name": "tok-in-pw",
                "ciuser": "ubuntu",
                "cipassword": bare_tok
            },
            "reveal_secrets": true
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!exp_tok_in_pw_text.contains("abcd1234-5678"));
    assert!(exp_tok_in_pw_text.contains("<REDACTED_PASSWORD>"));

    // 2d. Time-Machine rollback must NEVER write literal "**********" when cipassword was removed from live config
    let cfg_before: serde_json::Value = http
        .get(format!("{pt_url}/api/nodes/pve-01/guests/qemu/100/config"))
        .header(reqwest::header::COOKIE, &pt_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d0 = cfg_before["data"]["digest"].as_str().unwrap().to_string();
    assert_eq!(
        http.put(format!("{pt_url}/api/nodes/pve-01/guests/qemu/100/config"))
            .header(reqwest::header::COOKIE, &pt_cookie)
            .header(CSRF_HEADER_NAME, &pt_csrf)
            .json(&serde_json::json!({
                "digest": d0,
                "delete": "cipassword"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let j_after_del: serde_json::Value = http
        .get(format!("{pt_url}/api/journal/guest/100"))
        .header(reqwest::header::COOKIE, &pt_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d_del = j_after_del["data"]["current_digest"]
        .as_str()
        .unwrap()
        .to_string();

    // Rollback to rev-seed-guest-100-04 (which had cipassword masked as "**********")
    let rb_resp = http
        .post(format!(
            "{pt_url}/api/journal/guest/100/restore/rev-seed-guest-100-04"
        ))
        .header(reqwest::header::COOKIE, &pt_cookie)
        .header(CSRF_HEADER_NAME, &pt_csrf)
        .json(&serde_json::json!({ "digest": d_del }))
        .send()
        .await
        .unwrap();
    assert_eq!(rb_resp.status(), 200);

    let cfg_after_rb: serde_json::Value = http
        .get(format!("{pt_url}/api/nodes/pve-01/guests/qemu/100/config"))
        .header(reqwest::header::COOKIE, &pt_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        cfg_after_rb["data"]["config"].get("cipassword").is_none(),
        "Time-Machine rollback must not write literal ********** back into guest config when cipassword was deleted"
    );

    pt_fleet.stop_all_collectors();
    pt_srv.abort();
}

// =============================================================================
// 19. Wave 3 Stage W3-7: Final Integrated End-to-End Regression Suite
//     (3-Cluster Fleet + SSE/WS + Firewall Packet Tracer + Blueprint Studio/IaC
//      + Config Time-Machine + Complete Wave 1+2+3 Embedded Assets & Redaction)
// =============================================================================

#[tokio::test]
async fn qa_19_wave3_final_multi_cluster_firewall_blueprint_timemachine_e2e() {
    let bp_tmp = TempDirGuard::new("w3_7_blueprints");
    let bp_file = bp_tmp.path().join("blueprints.json");
    let bp_file_str = bp_file.to_string_lossy().to_string();

    let mock_fleet = MockPveFleet::spawn(None)
        .await
        .expect("spawn 3-cluster mock fleet");
    let profiles = mock_fleet.cluster_profiles(None);
    let cli = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--poll-interval-ms",
        "250",
        "--blueprints-file",
        &bp_file_str,
    ]);
    let mut cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), Path::new(".")).unwrap();
    cfg.pve_urls = profiles[0].pve_urls.clone();
    cfg.clusters = profiles.clone();
    let cfg = Arc::new(cfg);

    let prod_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: profiles[0].pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let prod_caps = Arc::new(RwLock::new(Some(
        detect_capabilities(
            &prod_pve,
            &UpstreamAuth::ApiToken {
                header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
            },
        )
        .await
        .unwrap(),
    )));
    let auth = AuthManager::new(&cfg, Arc::clone(&prod_pve), Arc::clone(&prod_caps));
    let prod_collector = ClusterCollector::new_for_cluster(
        profiles[0].id.clone(),
        profiles[0].token.clone(),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Duration::from_millis(250),
    );
    let additional: Vec<_> = profiles
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, ClusterSource::Mock))
        .collect();
    let fleet = FleetRegistry::from_profiles_with_primary(
        &cfg,
        Arc::clone(&auth),
        profiles[0].clone(),
        ClusterSource::Mock,
        Arc::clone(&prod_pve),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        additional,
    )
    .unwrap();
    fleet.start_all_collectors();

    let app = build_app_router(AppState::from_fleet(
        Arc::clone(&cfg),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        Arc::clone(&fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    let test_ci_secret = "W37TopSecret!2026";
    let assert_no_secrets = |label: &str, body: &str| {
        for forbidden in [
            "PVEAPIToken=",
            "PVEAuthCookie=",
            "CSRFPreventionToken=",
            "vncticket=",
            DEFAULT_MOCK_TOKEN,
            MOCK_EDGE_VN_TOKEN,
            MOCK_HOMELAB_GPU_TOKEN,
            "00000000-0000-0000-0000-000000000000",
            "22222222-2222-2222-2222-222222222222",
            "33333333-3333-3333-3333-333333333333",
            test_ci_secret,
            "seed-initial-secret-pw",
            "seed-rotated-secret-pw",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
        ] {
            assert!(
                !body.contains(forbidden),
                "secret '{forbidden}' leaked in {label}"
            );
        }
    };

    // -------------------------------------------------------------------------
    // 1. Embedded Wave 1 + Wave 2 + Wave 3 Assets & MIME / Security Headers
    // -------------------------------------------------------------------------
    for (asset_path, expected_mime, expected_sw_allowed) in [
        ("/", "text/html; charset=utf-8", None),
        ("/index.html", "text/html; charset=utf-8", None),
        ("/css/base.css", "text/css; charset=utf-8", None),
        (
            "/manifest.webmanifest",
            "application/manifest+json; charset=utf-8",
            None,
        ),
        ("/sw.js", "text/javascript; charset=utf-8", Some("/")),
        ("/icons/icon.svg", "image/svg+xml", None),
        ("/vendor/xterm/xterm.css", "text/css; charset=utf-8", None),
        (
            "/vendor/xterm/xterm.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        (
            "/vendor/xterm/addon-fit.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        (
            "/vendor/novnc/core/rfb.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        ("/js/main.js", "text/javascript; charset=utf-8", None),
        ("/js/lib/charts.js", "text/javascript; charset=utf-8", None),
        ("/js/lib/advisor.js", "text/javascript; charset=utf-8", None),
        (
            "/js/ui/topology-map.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        ("/js/ui/treemap.js", "text/javascript; charset=utf-8", None),
        (
            "/js/ui/snapshot-graph.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        (
            "/js/ui/console-dock.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        (
            "/js/ui/snippets-drawer.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        ("/js/ui/what-if.js", "text/javascript; charset=utf-8", None),
        (
            "/js/ui/pwa-notify.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        ("/js/views/tree.js", "text/javascript; charset=utf-8", None),
        ("/js/ui/prism-3d.js", "text/javascript; charset=utf-8", None),
        (
            "/js/ui/fleet-switcher.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        (
            "/js/ui/firewall-sim.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        (
            "/js/views/blueprints.js",
            "text/javascript; charset=utf-8",
            None,
        ),
        (
            "/js/ui/time-machine.js",
            "text/javascript; charset=utf-8",
            None,
        ),
    ] {
        let resp = http
            .get(format!("{base_url}{asset_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "embedded asset failed: {asset_path}");
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            expected_mime,
            "MIME mismatch for {asset_path}"
        );
        assert_eq!(
            resp.headers()
                .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff",
            "nosniff missing for {asset_path}"
        );
        if let Some(sw_scope) = expected_sw_allowed {
            assert_eq!(
                resp.headers()
                    .get("service-worker-allowed")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                sw_scope
            );
            assert_eq!(
                resp.headers()
                    .get(reqwest::header::CACHE_CONTROL)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "no-cache"
            );
        }
        let body = resp.bytes().await.unwrap();
        assert!(!body.is_empty(), "empty embedded asset: {asset_path}");
    }

    // Login root@pam
    let login_resp = http
        .post(format!("{base_url}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let raw_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(raw_cookie.contains("HttpOnly") && raw_cookie.contains("SameSite=Strict"));
    let sid = raw_cookie
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let cookie = format!("{SESSION_COOKIE_NAME}={sid}");
    let login_text = login_resp.text().await.unwrap();
    assert_no_secrets("login", &login_text);
    let login_json: serde_json::Value = serde_json::from_str(&login_text).unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

    // -------------------------------------------------------------------------
    // 2. Multi-Cluster Switching (prod-dc1 <-> edge-vn <-> homelab-gpu),
    //    X-Cluster-Id Override, Distinct Nodes/Guests/Storages & SSE/WS Routing
    // -------------------------------------------------------------------------
    let clusters_text = http
        .get(format!("{base_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("GET /api/clusters", &clusters_text);
    let clusters_json: serde_json::Value = serde_json::from_str(&clusters_text).unwrap();
    assert_eq!(clusters_json["active_cluster_id"], "prod-dc1");
    assert_eq!(clusters_json["clusters"].as_array().unwrap().len(), 3);

    // Switch prod-dc1 -> edge-vn
    assert_eq!(
        http.post(format!("{base_url}/api/clusters/edge-vn/activate"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let edge_snap_text = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("edge-vn snapshot", &edge_snap_text);
    let edge_snap: serde_json::Value = serde_json::from_str(&edge_snap_text).unwrap();
    let edge_res = edge_snap["resources"].as_array().unwrap();
    assert!(edge_res.iter().any(|r| r["id"] == "node/edge-sgn-01"));
    assert!(edge_res.iter().any(|r| r["id"] == "node/edge-han-02"));
    assert!(edge_res.iter().any(|r| r["id"] == "qemu/301"));
    assert!(edge_res.iter().any(|r| r["id"] == "lxc/310"));
    assert!(edge_res.iter().any(|r| r["type"] == "storage"));
    assert!(!edge_res.iter().any(|r| r["id"] == "node/pve-01"));

    // Verify SSE & WS route to edge-vn
    let edge_sse = http
        .get(format!("{base_url}/api/events"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(edge_sse.status(), 200);
    let mut edge_sse_stream = edge_sse.bytes_stream();
    let edge_sse_chunk = tokio::time::timeout(Duration::from_secs(5), edge_sse_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let edge_sse_str = String::from_utf8_lossy(&edge_sse_chunk);
    assert!(edge_sse_str.contains("edge-sgn-01"));
    assert_no_secrets("edge-vn SSE", &edge_sse_str);
    drop(edge_sse_stream);

    let origin = format!("http://{addr}");
    let (mut edge_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        addr,
        &format!("/ws/qemu/edge-sgn-01/301/vnc?csrf={csrf}"),
        Some(&sid),
        Some(&origin),
    ))
    .await
    .expect("connect edge-vn VNC WS");
    let edge_rfb = tokio::time::timeout(Duration::from_secs(5), edge_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        edge_rfb,
        WsMessage::Binary(b"RFB 003.008\n".to_vec().into())
    );
    let _ = edge_ws.close(None).await;

    // Switch edge-vn -> homelab-gpu
    assert_eq!(
        http.post(format!("{base_url}/api/clusters/homelab-gpu/activate"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let gpu_snap_text = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("homelab-gpu snapshot", &gpu_snap_text);
    let gpu_snap: serde_json::Value = serde_json::from_str(&gpu_snap_text).unwrap();
    let gpu_res = gpu_snap["resources"].as_array().unwrap();
    assert!(gpu_res.iter().any(|r| r["id"] == "node/gpu-node-01"));
    assert!(
        gpu_res
            .iter()
            .any(|r| r["id"] == "qemu/401" && r["name"] == "vllm-llama3-70b")
    );
    assert!(gpu_res.iter().any(|r| r["id"] == "lxc/410"));
    assert!(gpu_res.iter().any(|r| r["type"] == "storage"));
    assert!(!gpu_res.iter().any(|r| r["id"] == "node/edge-sgn-01"));

    let gpu_sse = http
        .get(format!("{base_url}/api/events"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(gpu_sse.status(), 200);
    let mut gpu_sse_stream = gpu_sse.bytes_stream();
    let gpu_sse_chunk = tokio::time::timeout(Duration::from_secs(5), gpu_sse_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let gpu_sse_str = String::from_utf8_lossy(&gpu_sse_chunk);
    assert!(gpu_sse_str.contains("gpu-node-01"));
    assert_no_secrets("homelab-gpu SSE", &gpu_sse_str);
    drop(gpu_sse_stream);

    let (mut gpu_ws, _) = tokio_tungstenite::connect_async(build_ws_request(
        addr,
        &format!("/ws/qemu/gpu-node-01/401/vnc?csrf={csrf}"),
        Some(&sid),
        Some(&origin),
    ))
    .await
    .expect("connect homelab-gpu VNC WS");
    let gpu_rfb = tokio::time::timeout(Duration::from_secs(5), gpu_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(gpu_rfb, WsMessage::Binary(b"RFB 003.008\n".to_vec().into()));
    let _ = gpu_ws.close(None).await;

    // X-Cluster-Id: prod-dc1 header override does not mutate active homelab-gpu session
    let override_snap: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/snapshot"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CLUSTER_ID_HEADER, "prod-dc1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        override_snap["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "node/pve-01")
    );
    let still_gpu: serde_json::Value = http
        .get(format!("{base_url}/api/clusters"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_gpu["active_cluster_id"], "homelab-gpu");

    // Switch back to prod-dc1
    assert_eq!(
        http.post(format!("{base_url}/api/clusters/prod-dc1/activate"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // -------------------------------------------------------------------------
    // 3. Firewall Packet Tracer: Auth/CSRF, Alias/IPSet/SG ACCEPT, DROP/REJECT,
    //    Default Policy, NIC firewall=0 Bypass & Cross-Cluster X-Cluster-Id
    // -------------------------------------------------------------------------
    let sim_unauth = http
        .post(format!("{base_url}/api/firewall/simulate"))
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 6443,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sim_unauth.status(), 401);
    assert_no_secrets("sim 401", &sim_unauth.text().await.unwrap());

    let sim_no_csrf = http
        .post(format!("{base_url}/api/firewall/simulate"))
        .header(reqwest::header::COOKIE, &cookie)
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 6443,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sim_no_csrf.status(), 403);
    assert_no_secrets("sim 403", &sim_no_csrf.text().await.unwrap());

    // Enable cluster & pve-01 firewalls
    assert_eq!(
        http.put(format!("{base_url}/api/cluster/firewall/options"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "policy_out": "ACCEPT",
                "force_override": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.put(format!("{base_url}/api/nodes/pve-01/firewall/options"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "force_override": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let run_sim = |cluster_hdr: Option<&str>, payload: serde_json::Value| {
        let http = http.clone();
        let url = format!("{base_url}/api/firewall/simulate");
        let cookie = cookie.clone();
        let csrf = csrf.clone();
        let cid = cluster_hdr.map(str::to_string);
        async move {
            let mut req = http
                .post(url)
                .header(reqwest::header::COOKIE, cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .json(&payload);
            if let Some(c) = cid {
                req = req.header(CLUSTER_ID_HEADER, c);
            }
            let resp = req.send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let txt = resp.text().await.unwrap();
            assert_no_secrets("firewall simulate", &txt);
            let j: serde_json::Value = serde_json::from_str(&txt).unwrap();
            j["data"].clone()
        }
    };

    // ACCEPT via Alias (pos 0), IPSet (pos 1), Security Group (pos 2 & pos 3)
    let fw_alias = run_sim(
        None,
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "192.168.10.25", "dest_port": 6443,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_alias["verdict"], "ACCEPT");
    assert_eq!(fw_alias["winning_rule"]["pos"], 0);
    assert!(fw_alias["hops"].as_array().unwrap().len() >= 5);

    let fw_ipset = run_sim(
        None,
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "10.20.0.44", "dest_port": 10250,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_ipset["verdict"], "ACCEPT");
    assert_eq!(fw_ipset["winning_rule"]["pos"], 1);

    let fw_sg = run_sim(
        None,
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "198.51.100.42", "dest_port": 443,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_sg["verdict"], "ACCEPT");
    assert_eq!(fw_sg["winning_rule"]["pos"], 2);
    assert_eq!(fw_sg["winning_rule"]["group"], "web-tier");

    // DROP via IPSet (+blocklist pos 5) & IPSet nomatch=1 fallthrough to default policy DROP
    let fw_drop = run_sim(
        None,
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "203.0.113.200", "dest_port": 8080,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_drop["verdict"], "DROP");
    assert_eq!(fw_drop["reason"], "rule");
    assert_eq!(fw_drop["winning_rule"]["pos"], 5);

    let fw_default_drop = run_sim(
        None,
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "10.20.0.250", "dest_port": 10250,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_default_drop["verdict"], "DROP");
    assert_eq!(fw_default_drop["reason"], "default_policy");

    // REJECT (RDP pos 6 & ssh-bastion pos 3), OUT default policy ACCEPT, NIC firewall=0 bypass
    let fw_reject = run_sim(
        None,
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "198.51.100.42", "dest_port": 3389,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_reject["verdict"], "REJECT");
    assert_eq!(fw_reject["winning_rule"]["pos"], 6);

    let fw_out_default = run_sim(
        None,
        serde_json::json!({
            "direction": "OUT", "protocol": "TCP", "source_ip": "10.0.0.100", "dest_ip": "8.8.8.8", "dest_port": 443,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_out_default["verdict"], "ACCEPT");
    assert_eq!(fw_out_default["reason"], "default_policy");

    let fw_nic_bypass = run_sim(
        None,
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "203.0.113.200", "dest_port": 3389,
            "target": { "node": "pve-01", "vmid": 100, "nic": "net1" }
        }),
    )
    .await;
    assert_eq!(fw_nic_bypass["verdict"], "ACCEPT");
    assert_eq!(fw_nic_bypass["reason"], "nic_firewall_disabled");

    let fw_edge = run_sim(
        Some("edge-vn"),
        serde_json::json!({
            "direction": "IN", "protocol": "TCP", "source_ip": "198.51.100.77", "dest_port": 443,
            "target": { "node": "edge-sgn-01", "vmid": 301, "nic": "net0" }
        }),
    )
    .await;
    assert_eq!(fw_edge["target"]["cluster_id"], "edge-vn");
    assert_eq!(fw_edge["verdict"], "ACCEPT");
    assert_eq!(fw_edge["winning_rule"]["pos"], 0);

    // -------------------------------------------------------------------------
    // 4. Blueprint Capture + --blueprints-file Scrubbed Persistence +
    //    3-Node Stack Deploy (Sequential VMIDs/Hostnames/CIDRs) + 4-Format IaC
    // -------------------------------------------------------------------------
    let cap_resp = http
        .post(format!("{base_url}/api/blueprints"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "id": "w37-captured-vm100",
            "title": "W3-7 Captured VM 100",
            "description": "End-to-end captured blueprint",
            "capture": { "type": "qemu", "vmid": 100 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cap_resp.status(), 200);
    let cap_text = cap_resp.text().await.unwrap();
    assert_no_secrets("blueprint capture", &cap_text);
    assert!(
        bp_file.exists(),
        "--blueprints-file must be written on custom blueprint save"
    );
    let persisted_bp_raw = std::fs::read_to_string(&bp_file).unwrap();
    assert!(persisted_bp_raw.contains("w37-captured-vm100"));
    assert_no_secrets("persisted blueprints file", &persisted_bp_raw);

    let stack_plan_text = http
        .post(format!(
            "{base_url}/api/blueprints/builtin-k3s-stack/stack-preview"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "count": 3,
            "target_node": "pve-02",
            "cidr_start": "192.168.10.220/24",
            "gateway": "192.168.10.1"
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("stack preview", &stack_plan_text);
    let stack_plan: serde_json::Value = serde_json::from_str(&stack_plan_text).unwrap();
    let plan_items = stack_plan["data"]["instances"].as_array().unwrap();
    assert_eq!(plan_items.len(), 3);
    assert_eq!(plan_items[0]["vmid"], 104);
    assert_eq!(plan_items[1]["vmid"], 105);
    assert_eq!(plan_items[2]["vmid"], 106);
    assert_eq!(plan_items[0]["hostname"], "k3s-node-1");
    assert_eq!(plan_items[2]["hostname"], "k3s-node-3");
    assert_eq!(plan_items[0]["ip_cidr"], "192.168.10.220/24");
    assert_eq!(plan_items[2]["ip_cidr"], "192.168.10.222/24");

    let deploy_text = http
        .post(format!(
            "{base_url}/api/blueprints/builtin-k3s-stack/deploy"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "count": 3,
            "target_node": "pve-02",
            "storage": "local-nvme",
            "bridge": "vmbr0",
            "cidr_start": "192.168.10.220/24",
            "gateway": "192.168.10.1"
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("stack deploy", &deploy_text);
    let deploy_json: serde_json::Value = serde_json::from_str(&deploy_text).unwrap();
    assert_eq!(
        deploy_json["data"]["vmids"],
        serde_json::json!([104, 105, 106])
    );
    assert_eq!(deploy_json["data"]["upids"].as_array().unwrap().len(), 3);

    let vm106_cfg: serde_json::Value = http
        .get(format!(
            "{base_url}/api/nodes/pve-02/guests/qemu/106/config"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vm106_cfg["data"]["config"]["name"], "k3s-node-3");
    assert_eq!(
        vm106_cfg["data"]["config"]["ipconfig0"],
        "ip=192.168.10.222/24,gw=192.168.10.1"
    );

    // 4-Format IaC Export on captured blueprint & live guest with redaction checks
    let exp_bp_text = http
        .get(format!(
            "{base_url}/api/export/blueprint/w37-captured-vm100"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("blueprint export", &exp_bp_text);
    let exp_bp: serde_json::Value = serde_json::from_str(&exp_bp_text).unwrap();
    assert_eq!(exp_bp["data"]["secrets_revealed"], false);
    assert!(
        exp_bp["data"]["formats"]["cli"]
            .as_str()
            .unwrap()
            .contains("<REDACTED_PASSWORD>")
    );
    assert!(
        exp_bp["data"]["formats"]["terraform"]
            .as_str()
            .unwrap()
            .contains("proxmox_virtual_environment_vm")
    );
    assert!(
        exp_bp["data"]["formats"]["ansible"]
            .as_str()
            .unwrap()
            .contains("community.general.proxmox_kvm")
    );
    assert!(
        exp_bp["data"]["formats"]["cloud_init"]
            .as_str()
            .unwrap()
            .contains("#cloud-config")
    );

    // -------------------------------------------------------------------------
    // 5. Config Time-Machine: Guest (+ / ~ / -, cipassword Masked),
    //    Digest-Guarded Rollback, Node Network, Firewall & Cluster Isolation
    // -------------------------------------------------------------------------
    let vm100_before: serde_json::Value = http
        .get(format!(
            "{base_url}/api/nodes/pve-01/guests/qemu/100/config"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let d_before = vm100_before["data"]["digest"].as_str().unwrap().to_string();

    assert_eq!(
        http.put(format!(
            "{base_url}/api/nodes/pve-01/guests/qemu/100/config"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "digest": d_before,
            "updates": {
                "balloon": 2048,
                "memory": 16384,
                "cipassword": test_ci_secret
            },
            "delete": "onboot"
        }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    let j_guest_text = http
        .get(format!("{base_url}/api/journal/guest/100"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("guest journal", &j_guest_text);
    let j_guest: serde_json::Value = serde_json::from_str(&j_guest_text).unwrap();
    let latest_rev = &j_guest["data"]["revisions"][0];
    assert_eq!(latest_rev["diff"]["added"]["balloon"], 2048);
    assert_eq!(latest_rev["diff"]["modified"]["memory"]["after"], 16384);
    assert_eq!(
        latest_rev["diff"]["modified"]["cipassword"]["after"],
        "**********"
    );
    assert!(latest_rev["diff"]["removed"].get("onboot").is_some());
    let j_digest = j_guest["data"]["current_digest"]
        .as_str()
        .unwrap()
        .to_string();

    // Stale digest rejected with 409
    let stale_rb = http
        .post(format!(
            "{base_url}/api/journal/guest/100/restore/rev-seed-guest-100-04"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "digest": "1111111111111111111111111111111111111111"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_rb.status(), 409);
    assert_no_secrets("stale rollback 409", &stale_rb.text().await.unwrap());

    // Valid digest restores rev-seed-guest-100-04 & records rollback revision
    let rb_text = http
        .post(format!(
            "{base_url}/api/journal/guest/100/restore/rev-seed-guest-100-04"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({ "digest": j_digest }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_no_secrets("guest rollback", &rb_text);
    let rb_json: serde_json::Value = serde_json::from_str(&rb_text).unwrap();
    assert_eq!(rb_json["data"]["restored_rev_id"], "rev-seed-guest-100-04");
    assert_eq!(rb_json["data"]["changed"], true);

    let j_after_rb: serde_json::Value = http
        .get(format!("{base_url}/api/journal/guest/100"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        j_after_rb["data"]["revisions"][0]["rollback_of"],
        "rev-seed-guest-100-04"
    );

    // Multi-cluster journal isolation: edge-vn has 0 entries for guest/100
    let j_edge: serde_json::Value = http
        .get(format!("{base_url}/api/journal/guest/100"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CLUSTER_ID_HEADER, "edge-vn")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(j_edge["data"]["cluster"], "edge-vn");
    assert_eq!(j_edge["data"]["count"], 0);

    // Node network & cluster firewall journal verification
    assert_eq!(
        http.post(format!("{base_url}/api/nodes/pve-01/network"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "iface": "vlan77",
                "type": "vlan",
                "vlan-id": 77,
                "vlan-raw-device": "vmbr0",
                "cidr": "192.168.77.11/24",
                "autostart": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let j_net: serde_json::Value = http
        .get(format!("{base_url}/api/journal/node_network/pve-01"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        j_net["data"]["revisions"][0]["diff"]["added"]
            .get("vlan77")
            .is_some()
    );
    let net_digest = j_net["data"]["current_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        http.post(format!(
            "{base_url}/api/journal/node_network/pve-01/restore/rev-seed-net-pve01-04"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({ "digest": net_digest }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    assert_eq!(
        http.post(format!("{base_url}/api/cluster/firewall/rules"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "type": "in",
                "action": "ACCEPT",
                "proto": "tcp",
                "dport": "18443",
                "comment": "QA19 Rule",
                "enable": 1
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let j_fw: serde_json::Value = http
        .get(format!("{base_url}/api/journal/firewall/cluster"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(j_fw["data"]["count"].as_u64().unwrap_or(0) >= 1);

    fleet.stop_all_collectors();
    server.abort();
}

// =============================================================================
// 20. Stage S1 — Layered Config, /api/meta Profile, Custom Ports, Origins & Brand
// =============================================================================

#[tokio::test]
async fn qa_20_stage_s1_config_meta_custom_ports_origins_and_brand() {
    let mock_state = MockPveState::new_with_version(MockVersionConfig::default(), None);
    let cluster = MockPveCluster::spawn_with_state(mock_state)
        .await
        .expect("spawn mock PVE cluster");
    let urls = cluster.urls();
    let active_pve_port = urls[0].port_or_known_default().expect("mock pve port");
    let tmp_data = TempDirGuard::new("qa20-s1-data");

    let cli = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--bind",
        "127.0.0.1",
        "--port",
        "9443",
        "--brand-title",
        "Acme Lab PVE",
        "--data-dir",
        tmp_data.path().to_str().unwrap(),
        "--public-origins",
        "https://pve.acme.internal",
        "--trusted-proxies",
        "10.0.0.0/8,127.0.0.1/32",
        "--ws-keepalive-secs",
        "35",
        "--session-idle-mins",
        "120",
        "--remember-me-days",
        "14",
        "--max-login-failures",
        "6",
        "--login-window-secs",
        "180",
        "--ban-duration-secs",
        "600",
        "--advisor-mem-warn-pct",
        "84",
        "--advisor-storage-warn-pct",
        "78",
        "--advisor-snapshot-age-days",
        "15",
    ]);
    let mut cfg =
        AppConfig::load_from_sources(&cli, &HashMap::new(), Path::new(".")).expect("load S1 cfg");
    cfg.pve_urls = urls.clone();
    assert_eq!(cfg.listen.port(), 9443);

    let pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: urls.clone(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .expect("build PveClient"),
    );
    let probe_auth = UpstreamAuth::ApiToken {
        header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
    };
    let caps = detect_capabilities(&pve, &probe_auth)
        .await
        .expect("detect caps");
    let capabilities: Arc<RwLock<Option<PveCapabilities>>> = Arc::new(RwLock::new(Some(caps)));

    let cfg = Arc::new(cfg);
    let auth = AuthManager::new(&cfg, Arc::clone(&pve), Arc::clone(&capabilities));
    let collector = ClusterCollector::new(
        Arc::clone(&pve),
        Arc::clone(&auth),
        Duration::from_millis(cfg.poll_interval_ms),
    );
    let app = build_app_router(AppState::from_single_cluster(
        cfg,
        Arc::clone(&pve),
        auth,
        collector,
        capabilities,
        WebAssetsConfig { dev_web_dir: None },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // 1. Unauthenticated /api/meta returns all Stage S1 non-secret profile fields
    let meta_resp = http
        .get(format!("{base_url}/api/meta"))
        .send()
        .await
        .unwrap();
    assert_eq!(meta_resp.status(), 200);
    let meta_text = meta_resp.text().await.unwrap();
    assert!(
        !meta_text.contains("PVEAPIToken")
            && !meta_text.contains("proxmox")
            && !meta_text.contains("00000000-0000"),
        "secret leaked into /api/meta"
    );
    let meta: serde_json::Value = serde_json::from_str(&meta_text).unwrap();
    assert_eq!(meta["panel"]["name"], "pve-panel");
    assert_eq!(meta["brand_title"], "Acme Lab PVE");
    assert_eq!(meta["public_mode"], false);
    assert_eq!(meta["profile_label"], "Local / LAN Comfort");
    assert_eq!(meta["tls_enabled"], false);
    assert_eq!(meta["tls_mode"], "disabled");
    assert_eq!(meta["require_tfa"], false);
    assert_eq!(meta["listen"]["host"], "127.0.0.1");
    assert_eq!(meta["listen"]["port"], 9443);
    assert_eq!(meta["listen"]["address"], "127.0.0.1:9443");
    assert_eq!(meta["pve_port"], active_pve_port);
    let mgmt_ports: Vec<u64> = meta["management_ports"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_u64())
        .collect();
    assert!(
        mgmt_ports.contains(&9443),
        "mgmt_ports missing custom 9443: {mgmt_ports:?}"
    );
    assert!(
        mgmt_ports.contains(&u64::from(active_pve_port)),
        "mgmt_ports missing active PVE port {active_pve_port}: {mgmt_ports:?}"
    );
    assert_eq!(
        meta["public_origins"],
        serde_json::json!(["https://pve.acme.internal"])
    );
    assert_eq!(meta["trusted_proxies_count"], 2);
    assert_eq!(meta["ws_keepalive_secs"], 35);
    assert_eq!(meta["session_idle_mins"], 120);
    assert_eq!(meta["remember_me_days"], 14);
    assert_eq!(meta["max_login_failures"], 6);
    assert_eq!(meta["login_window_secs"], 180);
    assert_eq!(meta["ban_duration_secs"], 600);
    assert_eq!(meta["advisor_mem_warn_pct"], 84);
    assert_eq!(meta["advisor_storage_warn_pct"], 78);
    assert_eq!(meta["advisor_snapshot_age_days"], 15);
    assert!(
        meta["data_dir"]
            .as_str()
            .unwrap_or("")
            .contains("qa20-s1-data"),
        "expected safe data_dir label in /api/meta: {}",
        meta["data_dir"]
    );

    // 2. Authenticate and verify --public-origins allowlist on mutating HTTP POST
    let login_resp = http
        .post(format!("{base_url}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_json: serde_json::Value = login_resp.json().await.unwrap();
    let csrf = login_json["csrf_token"].as_str().unwrap().to_string();

    // Listed public origin succeeds on POST /api/firewall/simulate
    let sim_ok = http
        .post(format!("{base_url}/api/firewall/simulate"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(reqwest::header::ORIGIN, "https://pve.acme.internal")
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 9443,
            "target": { "node": "pve-01" },
            "assume_enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sim_ok.status(), 200);
    let sim_body: serde_json::Value = sim_ok.json().await.unwrap();
    assert_eq!(sim_body["data"]["verdict"], "ACCEPT");
    assert_eq!(sim_body["data"]["reason"], "management_bypass");

    // Active PVE port also triggers management_bypass dynamically
    let sim_pve = http
        .post(format!("{base_url}/api/firewall/simulate"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": active_pve_port,
            "target": { "node": "pve-01" },
            "assume_enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sim_pve.status(), 200);
    let sim_pve_body: serde_json::Value = sim_pve.json().await.unwrap();
    assert_eq!(sim_pve_body["data"]["verdict"], "ACCEPT");
    assert_eq!(sim_pve_body["data"]["reason"], "management_bypass");

    // Unlisted cross-origin POST is rejected with 403
    let bad_origin = http
        .post(format!("{base_url}/api/firewall/simulate"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(reqwest::header::ORIGIN, "https://untrusted.example.org")
        .json(&serde_json::json!({
            "direction": "IN",
            "protocol": "TCP",
            "source_ip": "192.168.10.25",
            "dest_port": 9443,
            "target": { "node": "pve-01" },
            "assume_enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), 403);

    // 3. Anti-Lockout check suggests custom panel port 9443 + active PVE port
    let lockout_json: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/firewall/lockout-check"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dport = lockout_json["data"]["suggested_rule"]["dport"]
        .as_str()
        .unwrap_or("");
    assert!(
        dport.contains("9443") && dport.contains(&active_pve_port.to_string()),
        "expected anti-lockout suggested dport to contain 9443 and {active_pve_port}, got '{dport}'"
    );

    server.abort();
}

#[tokio::test]
async fn qa_21_stage_s2_dual_profile_tls_owasp_lockout_remember_and_validators() {
    let cluster = MockPveCluster::spawn(None).await.unwrap();
    let temp_dir = TempDirGuard::new("qa21-s2-tls");

    let assert_owasp_headers =
        |headers: &reqwest::header::HeaderMap, expect_hsts: bool, ctx: &str| {
            assert_eq!(
                headers
                    .get("content-security-policy")
                    .and_then(|v| v.to_str().ok()),
                Some(CSP_HEADER_VALUE),
                "CSP mismatch on {ctx}"
            );
            assert_eq!(
                headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
                Some(X_FRAME_OPTIONS_VALUE),
                "X-Frame-Options mismatch on {ctx}"
            );
            assert_eq!(
                headers
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok()),
                Some(X_CONTENT_TYPE_OPTIONS_VALUE),
                "X-Content-Type-Options mismatch on {ctx}"
            );
            assert_eq!(
                headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
                Some(REFERRER_POLICY_VALUE),
                "Referrer-Policy mismatch on {ctx}"
            );
            let hsts = headers
                .get("strict-transport-security")
                .and_then(|v| v.to_str().ok());
            if expect_hsts {
                assert_eq!(hsts, Some(HSTS_HEADER_VALUE), "expected HSTS on {ctx}");
            } else {
                assert_eq!(hsts, None, "unexpected HSTS on plain HTTP {ctx}");
            }
        };

    // =========================================================================
    // Part A: Public / Internet Fortress over Real TLS 1.3 (`serve_https`)
    // =========================================================================
    let data_dir_str = temp_dir.path().to_string_lossy().to_string();
    let pub_cli = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--public-mode",
        "--data-dir",
        &data_dir_str,
        "--max-login-failures",
        "3",
        "--ban-duration-secs",
        "120",
    ]);
    let mut pub_cfg =
        AppConfig::load_from_sources(&pub_cli, &HashMap::new(), Path::new(".")).unwrap();
    pub_cfg.pve_urls = cluster.urls();
    assert_eq!(pub_cfg.session_idle_mins, 30);

    let resolved_tls = resolve_tls_material(&pub_cfg)
        .unwrap()
        .expect("public_mode must resolve TLS");
    assert_eq!(resolved_tls.mode, TlsMode::AutoGenerated);
    let (cert_path, key_path) = auto_tls_paths(temp_dir.path());
    assert!(cert_path.is_file(), "auto-TLS cert must be persisted");
    assert!(key_path.is_file(), "auto-TLS key must be persisted");
    let cert_pem_bytes = std::fs::read(&cert_path).unwrap();

    // Second resolution must reuse the exact persisted cert bytes
    let reused_tls = resolve_tls_material(&pub_cfg).unwrap().unwrap();
    assert_eq!(reused_tls.mode, TlsMode::AutoGenerated);
    assert_eq!(std::fs::read(&cert_path).unwrap(), cert_pem_bytes);

    let pub_cfg_arc = Arc::new(pub_cfg);
    let pub_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap(),
    );
    let pub_caps = Arc::new(RwLock::new(None));
    let pub_auth = AuthManager::new(&pub_cfg_arc, Arc::clone(&pub_pve), Arc::clone(&pub_caps));
    let pub_collector = ClusterCollector::new(
        Arc::clone(&pub_pve),
        Arc::clone(&pub_auth),
        Duration::from_secs(60),
    );
    let pub_state = AppState::from_single_cluster(
        Arc::clone(&pub_cfg_arc),
        pub_pve,
        pub_auth,
        pub_collector,
        pub_caps,
        WebAssetsConfig { dev_web_dir: None },
    )
    .with_tls_mode(resolved_tls.mode);
    let pub_app = build_app_router(pub_state);

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let tls_server_cfg = Arc::clone(&resolved_tls.server_config);
    let tls_srv = tokio::spawn(async move {
        let _ = serve_https(tls_listener, tls_server_cfg, pub_app, async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // 1. Direct rustls client handshake confirms TLS 1.3 negotiation
    {
        let mut root_store = rustls::RootCertStore::empty();
        let mut reader = std::io::BufReader::new(cert_pem_bytes.as_slice());
        for cert in rustls_pemfile::certs(&mut reader) {
            root_store.add(cert.unwrap()).unwrap();
        }
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            pve_panel::pve::client::ring_crypto_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let tls_stream = connector.connect(server_name, tcp).await.unwrap();
        assert_eq!(
            tls_stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
            "serve_https must negotiate TLS 1.3"
        );
    }

    // 2. Plain HTTP request to the HTTPS port must fail (no accidental dual plain serving)
    let plain_http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let plain_err = plain_http
        .get(format!("http://{tls_addr}/api/meta"))
        .send()
        .await;
    assert!(
        plain_err.is_err(),
        "plain HTTP must fail against HTTPS --public-mode port"
    );

    // 3. HTTPS client trusting our persisted ECDSA P-256 cert verifies /api/meta, static, & 401 OWASP + HSTS headers
    let reqwest_cert = reqwest::Certificate::from_pem(&cert_pem_bytes).unwrap();
    let https_client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest_cert)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let https_base = format!("https://localhost:{}", tls_addr.port());

    let meta_resp = https_client
        .get(format!("{https_base}/api/meta"))
        .send()
        .await
        .unwrap();
    assert_eq!(meta_resp.status(), 200);
    assert_owasp_headers(meta_resp.headers(), true, "HTTPS /api/meta");
    let meta: serde_json::Value = meta_resp.json().await.unwrap();
    assert_eq!(meta["public_mode"], true);
    assert_eq!(meta["profile_label"], "Public / Internet Fortress");
    assert_eq!(meta["tls_enabled"], true);
    assert_eq!(meta["tls_mode"], "auto-generated");
    assert_eq!(meta["session_idle_mins"], 30);

    let root_resp = https_client
        .get(format!("{https_base}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(root_resp.status(), 200);
    assert_owasp_headers(root_resp.headers(), true, "HTTPS static /");

    let unauth_resp = https_client
        .get(format!("{https_base}/api/cluster/snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), 401);
    assert_owasp_headers(unauth_resp.headers(), true, "HTTPS 401 error");

    // 4. Login remember_me=true -> Secure + HttpOnly + SameSite=Strict + Max-Age=604800
    let rem_resp = https_client
        .post(format!("{https_base}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD,
            "remember_me": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rem_resp.status(), 200);
    let rem_cookie = rem_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        rem_cookie.contains("Secure"),
        "HTTPS cookie missing Secure: {rem_cookie}"
    );
    assert!(
        rem_cookie.contains("HttpOnly"),
        "cookie missing HttpOnly: {rem_cookie}"
    );
    assert!(
        rem_cookie.contains("SameSite=Strict"),
        "cookie missing SameSite=Strict: {rem_cookie}"
    );
    assert!(
        rem_cookie.contains("Max-Age=604800"),
        "remember_me=true cookie missing Max-Age=604800: {rem_cookie}"
    );
    let rem_sid = rem_cookie.split(';').next().unwrap().to_string();
    let rem_body: serde_json::Value = rem_resp.json().await.unwrap();
    assert_eq!(rem_body["remember_me"], true);
    let rem_csrf = rem_body["csrf_token"].as_str().unwrap().to_string();

    // 5. Login remember_me=false -> Secure cookie WITHOUT Max-Age
    let sess_resp = https_client
        .post(format!("{https_base}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD,
            "remember_me": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), 200);
    let sess_cookie = sess_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(sess_cookie.contains("Secure"));
    assert!(
        !sess_cookie.contains("Max-Age="),
        "remember_me=false must not set Max-Age: {sess_cookie}"
    );

    // 6. remember_me=true preserved across 2FA login -> /api/auth/tfa
    let tfa_init_resp = https_client
        .post(format!("{https_base}/api/auth/login"))
        .json(&serde_json::json!({
            "username": DEFAULT_MOCK_TFA_USER,
            "password": DEFAULT_MOCK_TFA_PASSWORD,
            "remember_me": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tfa_init_resp.status(), 200);
    let tfa_init: serde_json::Value = tfa_init_resp.json().await.unwrap();
    assert_eq!(tfa_init["tfa_required"], true);
    let challenge_id = tfa_init["challenge_id"].as_str().unwrap().to_string();
    let tfa_done_resp = https_client
        .post(format!("{https_base}/api/auth/tfa"))
        .json(&serde_json::json!({
            "challenge_id": challenge_id,
            "code": DEFAULT_MOCK_TFA_CODE
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tfa_done_resp.status(), 200);
    let tfa_cookie = tfa_done_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        tfa_cookie.contains("Secure") && tfa_cookie.contains("Max-Age=604800"),
        "2FA completion must preserve remember_me Max-Age + Secure: {tfa_cookie}"
    );

    // 7. Real WSS upgrade over TLS 1.3: Origin https:// succeeds (101), Origin http:// rejected (403)
    {
        let mut root_store = rustls::RootCertStore::empty();
        let mut reader = std::io::BufReader::new(cert_pem_bytes.as_slice());
        for cert in rustls_pemfile::certs(&mut reader) {
            root_store.add(cert.unwrap()).unwrap();
        }
        let ws_tls_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                pve_panel::pve::client::ring_crypto_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );
        let ws_connector = tokio_tungstenite::Connector::Rustls(ws_tls_cfg);

        let mut ok_req = format!(
            "wss://localhost:{}/ws/node/pve-01/term?csrf={rem_csrf}",
            tls_addr.port()
        )
        .into_client_request()
        .unwrap();
        ok_req
            .headers_mut()
            .insert(WS_COOKIE, HeaderValue::from_str(&rem_sid).unwrap());
        ok_req.headers_mut().insert(
            WS_ORIGIN,
            HeaderValue::from_str(&format!("https://localhost:{}", tls_addr.port())).unwrap(),
        );
        let (mut wss, resp) = tokio_tungstenite::connect_async_tls_with_config(
            ok_req,
            None,
            false,
            Some(ws_connector.clone()),
        )
        .await
        .expect("WSS upgrade with https Origin must succeed over TLS");
        assert_eq!(resp.status(), 101);
        let _ = wss.close(None).await;

        let mut bad_scheme_req = format!(
            "wss://localhost:{}/ws/node/pve-01/term?csrf={rem_csrf}",
            tls_addr.port()
        )
        .into_client_request()
        .unwrap();
        bad_scheme_req
            .headers_mut()
            .insert(WS_COOKIE, HeaderValue::from_str(&rem_sid).unwrap());
        bad_scheme_req.headers_mut().insert(
            WS_ORIGIN,
            HeaderValue::from_str(&format!("http://localhost:{}", tls_addr.port())).unwrap(),
        );
        let bad_err = tokio_tungstenite::connect_async_tls_with_config(
            bad_scheme_req,
            None,
            false,
            Some(ws_connector),
        )
        .await
        .unwrap_err();
        match bad_err {
            tokio_tungstenite::tungstenite::Error::Http(r) => assert_eq!(r.status(), 403),
            other => panic!("expected 403 on http:// Origin over WSS, got {other:?}"),
        }
    }

    // 8. Public Fortress enforces fail2ban 429 + Retry-After even on loopback
    for attempt in 1..=2 {
        let f = https_client
            .post(format!("{https_base}/api/auth/login"))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": format!("wrong-pub-{attempt}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(f.status(), 401);
    }
    let locked = https_client
        .post(format!("{https_base}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": "wrong-pub-3"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status(), 429);
    assert_owasp_headers(locked.headers(), true, "HTTPS 429 lockout");
    let retry_after: u64 = locked
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert!(retry_after > 0, "expected Retry-After > 0");
    let locked_body: serde_json::Value = locked.json().await.unwrap();
    assert_eq!(locked_body["error"]["code"], "RATE_LIMITED");

    let _ = shutdown_tx.send(());
    let _ = tls_srv.await;

    // =========================================================================
    // Part B: Local Comfort + Trusted vs Untrusted XFP/XFF + --require-tfa + Strict Identifiers
    // =========================================================================
    // B1. Plain HTTP without trusted proxies: spoofed X-Forwarded-Proto is ignored (no HSTS, no Secure cookie)
    let untrusted_cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
    let mut untrusted_cfg =
        AppConfig::load_from_sources(&untrusted_cli, &HashMap::new(), Path::new(".")).unwrap();
    untrusted_cfg.pve_urls = cluster.urls();
    let untrusted_cfg_arc = Arc::new(untrusted_cfg);
    let untrusted_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap(),
    );
    let untrusted_caps = Arc::new(RwLock::new(None));
    let untrusted_auth = AuthManager::new(
        &untrusted_cfg_arc,
        Arc::clone(&untrusted_pve),
        Arc::clone(&untrusted_caps),
    );
    let untrusted_collector = ClusterCollector::new(
        Arc::clone(&untrusted_pve),
        Arc::clone(&untrusted_auth),
        Duration::from_secs(60),
    );
    let untrusted_app = build_app_router(AppState::from_single_cluster(
        untrusted_cfg_arc,
        untrusted_pve,
        untrusted_auth,
        untrusted_collector,
        untrusted_caps,
        WebAssetsConfig { dev_web_dir: None },
    ));
    let untrusted_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let untrusted_addr = untrusted_listener.local_addr().unwrap();
    let untrusted_srv = tokio::spawn(async move {
        let _ = axum::serve(
            untrusted_listener,
            untrusted_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let spoof_meta = plain_http
        .get(format!("http://{untrusted_addr}/api/meta"))
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(spoof_meta.status(), 200);
    assert_owasp_headers(
        spoof_meta.headers(),
        false,
        "plain HTTP with spoofed X-Forwarded-Proto",
    );
    let spoof_login = plain_http
        .post(format!("http://{untrusted_addr}/api/auth/login"))
        .header("X-Forwarded-Proto", "https")
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(spoof_login.status(), 200);
    let spoof_cookie = spoof_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        !spoof_cookie.contains("Secure"),
        "spoofed XFP from untrusted peer must not set Secure cookie: {spoof_cookie}"
    );
    untrusted_srv.abort();

    // B2. Local Comfort WITH trusted proxy 127.0.0.1/32 + --require-tfa
    let local_cli = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--trusted-proxies",
        "127.0.0.1/32",
        "--max-login-failures",
        "3",
        "--ban-duration-secs",
        "120",
        "--require-tfa",
    ]);
    let mut local_cfg =
        AppConfig::load_from_sources(&local_cli, &HashMap::new(), Path::new(".")).unwrap();
    local_cfg.pve_urls = cluster.urls();
    let local_cfg_arc = Arc::new(local_cfg);
    let local_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap(),
    );
    let local_caps = Arc::new(RwLock::new(None));
    let local_auth = AuthManager::new(
        &local_cfg_arc,
        Arc::clone(&local_pve),
        Arc::clone(&local_caps),
    );
    let local_collector = ClusterCollector::new(
        Arc::clone(&local_pve),
        Arc::clone(&local_auth),
        Duration::from_secs(60),
    );
    let local_app = build_app_router(AppState::from_single_cluster(
        local_cfg_arc,
        local_pve,
        local_auth,
        local_collector,
        local_caps,
        WebAssetsConfig { dev_web_dir: None },
    ));
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let local_base = format!("http://{local_addr}");
    let local_srv = tokio::spawn(async move {
        let _ = axum::serve(
            local_listener,
            local_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Trusted proxy sending X-Forwarded-Proto: https -> HSTS active!
    let trusted_xfp_meta = plain_http
        .get(format!("{local_base}/api/meta"))
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(trusted_xfp_meta.status(), 200);
    assert_owasp_headers(
        trusted_xfp_meta.headers(),
        true,
        "Local HTTP behind trusted HTTPS proxy",
    );
    let local_meta: serde_json::Value = trusted_xfp_meta.json().await.unwrap();
    assert_eq!(local_meta["require_tfa"], true);

    // Loopback accidental lockout exemption in Local Comfort (5 failures -> all 401, never 429)
    for i in 1..=5 {
        let f = plain_http
            .post(format!("{local_base}/api/auth/login"))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": format!("loopback-bad-{i}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            f.status(),
            401,
            "loopback must never be locked out in Local Comfort"
        );
    }

    // Remote client via trusted proxy XFF -> locked out on 3rd failure (429), sibling IP still 401
    for i in 1..=2 {
        let f = plain_http
            .post(format!("{local_base}/api/auth/login"))
            .header("X-Forwarded-For", "203.0.113.77")
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": format!("remote-bad-{i}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(f.status(), 401);
    }
    let remote_locked = plain_http
        .post(format!("{local_base}/api/auth/login"))
        .header("X-Forwarded-For", "203.0.113.77")
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": "remote-bad-3"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(remote_locked.status(), 429);
    assert!(remote_locked.headers().get("retry-after").is_some());

    let sibling_ip = plain_http
        .post(format!("{local_base}/api/auth/login"))
        .header("X-Forwarded-For", "203.0.113.78")
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": "wrong"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        sibling_ip.status(),
        401,
        "ban must be isolated per client IP"
    );

    // --require-tfa: non-TFA user root@pam rejected 403; TFA user ops@pve succeeds after /api/auth/tfa
    let no_tfa_login = plain_http
        .post(format!("{local_base}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        no_tfa_login.status(),
        403,
        "--require-tfa must reject non-TFA account login with 403"
    );

    let tfa_ok_init: serde_json::Value = plain_http
        .post(format!("{local_base}/api/auth/login"))
        .json(&serde_json::json!({
            "username": DEFAULT_MOCK_TFA_USER,
            "password": DEFAULT_MOCK_TFA_PASSWORD
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tfa_ok_init["tfa_required"], true);
    let tfa_ok_done = plain_http
        .post(format!("{local_base}/api/auth/tfa"))
        .header("X-Forwarded-Proto", "https")
        .json(&serde_json::json!({
            "challenge_id": tfa_ok_init["challenge_id"].as_str().unwrap(),
            "code": DEFAULT_MOCK_TFA_CODE
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tfa_ok_done.status(), 200);
    let tfa_ok_cookie = tfa_ok_done
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        tfa_ok_cookie.contains("Secure"),
        "trusted proxy XFP=https must set Secure cookie"
    );
    let auth_cookie = tfa_ok_cookie.split(';').next().unwrap().to_string();

    // Strict identifier allowlist enforcement across :node, :storage, :vmid, and X-Cluster-Id
    for bad_path in [
        "/api/nodes/pve%2001/summary",
        "/api/nodes/..%2fetc/summary",
        "/api/nodes/..bad/summary",
        "/api/nodes/pve-01/storage/local$bad/content",
        "/api/rrd/guests/qemu/pve-01/99",
        "/api/pve/nodes/pve;01/status",
    ] {
        let resp = plain_http
            .get(format!("{local_base}{bad_path}"))
            .header(reqwest::header::COOKIE, &auth_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "strict identifier validator must return 400 for {bad_path}"
        );
        assert_owasp_headers(resp.headers(), false, bad_path);
    }

    // Raw TCP check for literal /api/nodes/%2e%2e/summary (bypassing WHATWG URL dot-segment collapse)
    {
        let mut raw_stream = TcpStream::connect(local_addr).await.unwrap();
        let raw_req = format!(
            "GET /api/nodes/%2e%2e/summary HTTP/1.1\r\nHost: {local_addr}\r\nCookie: {auth_cookie}\r\nConnection: close\r\n\r\n"
        );
        raw_stream.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw_buf = Vec::new();
        raw_stream.read_to_end(&mut raw_buf).await.unwrap();
        let raw_resp = String::from_utf8_lossy(&raw_buf);
        assert!(
            raw_resp.starts_with("HTTP/1.1 400"),
            "literal /api/nodes/%2e%2e/summary must return 400, got: {raw_resp}"
        );
        assert!(
            raw_resp
                .to_ascii_lowercase()
                .contains("content-security-policy:"),
            "400 traversal response must still include CSP header"
        );
    }

    for bad_cluster in ["bad/cluster", "bad space", "..", "prod;dc1"] {
        let resp = plain_http
            .get(format!("{local_base}/api/meta"))
            .header(CLUSTER_ID_HEADER, bad_cluster)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "X-Cluster-Id='{bad_cluster}' must be rejected with 400"
        );
        assert_owasp_headers(resp.headers(), false, "invalid X-Cluster-Id");
    }

    local_srv.abort();
}

// =============================================================================
// QA 22 — Stage M2: :8006 & Ecosystem Gap Closures + EN/VI i18n Embedded Assets
// =============================================================================

#[tokio::test]
async fn qa_22_stage_m2_full_8006_and_ecosystem_gap_closures() {
    let data_tmp = TempDirGuard::new("m2_e2e");
    let data_dir_str = data_tmp.path().to_string_lossy().to_string();

    let mock_fleet = MockPveFleet::spawn(None)
        .await
        .expect("spawn 3-cluster mock fleet");
    let profiles = mock_fleet.cluster_profiles(None);
    let cli = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--poll-interval-ms",
        "250",
        "--data-dir",
        &data_dir_str,
    ]);
    let mut cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), Path::new(".")).unwrap();
    cfg.pve_urls = profiles[0].pve_urls.clone();
    cfg.clusters = profiles.clone();
    let cfg = Arc::new(cfg);

    let prod_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: profiles[0].pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let prod_caps = Arc::new(RwLock::new(Some(
        detect_capabilities(
            &prod_pve,
            &UpstreamAuth::ApiToken {
                header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
            },
        )
        .await
        .unwrap(),
    )));
    let auth = AuthManager::new(&cfg, Arc::clone(&prod_pve), Arc::clone(&prod_caps));
    let prod_collector = ClusterCollector::new_for_cluster(
        profiles[0].id.clone(),
        profiles[0].token.clone(),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Duration::from_millis(250),
    );
    let additional: Vec<_> = profiles
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, ClusterSource::Mock))
        .collect();
    let fleet = FleetRegistry::from_profiles_with_primary(
        &cfg,
        Arc::clone(&auth),
        profiles[0].clone(),
        ClusterSource::Mock,
        Arc::clone(&prod_pve),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        additional,
    )
    .unwrap();
    fleet.start_all_collectors();

    let app = build_app_router(AppState::from_fleet(
        Arc::clone(&cfg),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        Arc::clone(&fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    // 1. Embedded Stage M2 i18n assets return 200 with strict MIME & nosniff
    for asset in ["/js/lib/i18n.js", "/js/locales/en.js", "/js/locales/vi.js"] {
        let resp = http.get(format!("{base_url}{asset}")).send().await.unwrap();
        assert_eq!(resp.status(), 200, "embedded i18n asset failed: {asset}");
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            resp.headers()
                .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
    }

    // Login root@pam
    let login_resp = http
        .post(format!("{base_url}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_body: serde_json::Value = login_resp.json().await.unwrap();
    let csrf = login_body["csrf_token"].as_str().unwrap().to_string();

    // 2. QEMU Guest Agent Power Tools (exec, exec-status, >32KiB guard, fstrim, masked set-user-password)
    let exec_resp = http
        .post(format!("{base_url}/api/nodes/pve-01/qemu/100/agent/exec"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({ "command": ["uname", "-a"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), 200);
    let exec_json: serde_json::Value = exec_resp.json().await.unwrap();
    let pid = exec_json["data"]["pid"].as_u64().unwrap();

    let status_resp = http
        .get(format!(
            "{base_url}/api/nodes/pve-01/qemu/100/agent/exec-status?pid={pid}"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), 200);
    let status_json: serde_json::Value = status_resp.json().await.unwrap();
    assert_eq!(status_json["data"]["exited"], 1);
    assert_eq!(status_json["data"]["exitcode"], 0);
    assert!(
        status_json["data"]["out-data"]
            .as_str()
            .unwrap_or("")
            .contains("Linux")
    );

    let big_stdin = "A".repeat(33 * 1024);
    let big_resp = http
        .post(format!("{base_url}/api/nodes/pve-01/qemu/100/agent/exec"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({ "command": ["cat"], "input_data": big_stdin }))
        .send()
        .await
        .unwrap();
    assert_eq!(big_resp.status(), 400, ">32KiB stdin must return 400");

    let no_agent_resp = http
        .post(format!("{base_url}/api/nodes/pve-02/qemu/102/agent/exec"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({ "command": ["uname", "-a"] }))
        .send()
        .await
        .unwrap();
    assert!(
        no_agent_resp.status().is_client_error() || no_agent_resp.status().is_server_error(),
        "VM without running guest agent must fail cleanly"
    );

    let fstrim_resp = http
        .post(format!("{base_url}/api/nodes/pve-01/qemu/100/agent/fstrim"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(fstrim_resp.status(), 200);
    let fstrim_json: serde_json::Value = fstrim_resp.json().await.unwrap();
    assert!(fstrim_json["data"]["result"]["paths"].is_array());

    let pw_secret = "Qa22QgaPassword!Secret";
    let pw_resp = http
        .post(format!(
            "{base_url}/api/nodes/pve-01/qemu/100/agent/set-user-password"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "username": "root",
            "password": pw_secret,
            "crypted": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pw_resp.status(), 200);
    let pw_text = pw_resp.text().await.unwrap();
    assert!(
        !pw_text.contains(pw_secret),
        "password leaked in HTTP response"
    );

    let journal_resp = http
        .get(format!("{base_url}/api/journal/guest/100"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(journal_resp.status(), 200);
    let journal_text = journal_resp.text().await.unwrap();
    assert!(
        !journal_text.contains(pw_secret),
        "password leaked in Time-Machine journal"
    );
    assert!(
        journal_text.contains("QGA Set OS Password"),
        "expected masked QGA password audit entry in journal"
    );

    // 3. SPICE .vv Console Launcher + Raw Proxy Block
    let spice_resp = http
        .post(format!(
            "{base_url}/api/nodes/pve-01/guests/qemu/100/spiceproxy"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(spice_resp.status(), 200);
    assert_eq!(
        spice_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "application/x-virt-viewer; charset=utf-8"
    );
    assert_eq!(
        spice_resp
            .headers()
            .get(reqwest::header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap(),
        "attachment; filename=\"pve-spice-100.vv\""
    );
    assert_eq!(
        spice_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    assert_eq!(
        spice_resp
            .headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    let vv_body = spice_resp.text().await.unwrap();
    assert!(vv_body.starts_with("[virt-viewer]\n"));
    assert!(vv_body.contains("type=spice\n"));
    assert!(vv_body.contains("delete-this-file=1\n"));
    assert!(vv_body.contains("host="));

    let raw_spice = http
        .post(format!(
            "{base_url}/api/pve/nodes/pve-01/qemu/100/spiceproxy"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(
        raw_spice.status(),
        403,
        "raw /api/pve/.../spiceproxy must be blocked"
    );

    // 4. OCI / Docker Registry Pull (8.4.1 ok + stateful vztmpl volume, 8.3.2 edge-vn 400, bad refs 400)
    for bad_ref in [
        "../evil:latest",
        "user:pass@docker.io/library/alpine:3.20",
        "alpine:latest;id",
        "https://docker.io/library/alpine:3.20",
    ] {
        let bad_resp = http
            .post(format!(
                "{base_url}/api/nodes/pve-01/storage/local/oci-pull"
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "reference": bad_ref }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_resp.status(),
            400,
            "invalid OCI ref '{bad_ref}' must return 400"
        );
    }

    let edge_oci = http
        .post(format!(
            "{base_url}/api/nodes/edge-sgn-01/storage/local/oci-pull"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(CLUSTER_ID_HEADER, "edge-vn")
        .json(&serde_json::json!({ "reference": "docker.io/library/alpine:3.20" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        edge_oci.status(),
        400,
        "edge-vn PVE 8.3.2 must reject OCI pull with 400"
    );

    let oci_ok = http
        .post(format!(
            "{base_url}/api/nodes/pve-01/storage/local/oci-pull"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "reference": "docker.io/library/alpine:3.20",
            "filename": "alpine-3.20-oci.tar.zst"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(oci_ok.status(), 200);
    let oci_json: serde_json::Value = oci_ok.json().await.unwrap();
    assert!(
        oci_json["data"]["upid"]
            .as_str()
            .unwrap_or("")
            .starts_with("UPID:pve-01:")
    );

    let tmpl_content: serde_json::Value = http
        .get(format!(
            "{base_url}/api/nodes/pve-01/storage/local/content?content=vztmpl"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        tmpl_content["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["volid"]
                .as_str()
                .unwrap_or("")
                .contains("alpine-3.20-oci.tar.zst")),
        "pulled OCI template must appear in storage content: {tmpl_content}"
    );

    // 5. Cluster PCI & USB Hardware Resource Mappings CRUD
    let pci_list: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/mapping/pci"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        pci_list["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "gpu-compute")
    );

    let usb_list: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/mapping/usb"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        usb_list["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "zigbee-usb")
    );

    assert_eq!(
        http.post(format!("{base_url}/api/cluster/mapping/pci"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "id": "nic-sriov",
                "description": "SR-IOV 10GbE VF",
                "map": ["node=pve-01,path=0000:02:00.0,id=8086:1572"]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.put(format!("{base_url}/api/cluster/mapping/pci/nic-sriov"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "description": "SR-IOV 10GbE VF Updated",
                "map": ["node=pve-01,path=0000:02:00.0,id=8086:1572"]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.delete(format!("{base_url}/api/cluster/mapping/pci/nic-sriov"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 6. Cross-Cluster Fleet remote-migrate (prod-dc1 -> edge-vn + protection=1 guard + zero secret echo)
    let prot_mig = http
        .post(format!(
            "{base_url}/api/nodes/pve-01/guests/qemu/101/remote-migrate"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "target_cluster_id": "edge-vn",
            "target_node": "edge-sgn-01",
            "target_storage": "edge-zfs",
            "target_bridge": "vmbr0",
            "online": true,
            "delete_source": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        prot_mig.status(),
        400,
        "protected VM 101 must be rejected on delete_source=true"
    );

    let rm_resp = http
        .post(format!(
            "{base_url}/api/nodes/pve-01/guests/qemu/100/remote-migrate"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "target_cluster_id": "edge-vn",
            "target_node": "edge-sgn-01",
            "target_storage": "edge-zfs",
            "target_bridge": "vmbr0",
            "online": true,
            "delete_source": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rm_resp.status(), 200);
    let rm_text = rm_resp.text().await.unwrap();
    assert!(!rm_text.contains(MOCK_EDGE_VN_TOKEN));
    assert!(!rm_text.contains("22222222-2222-2222-2222-222222222222"));
    let rm_json: serde_json::Value = serde_json::from_str(&rm_text).unwrap();
    assert!(
        rm_json["data"]["upid"]
            .as_str()
            .unwrap_or("")
            .starts_with("UPID:pve-01:")
    );
    let target_vmid = rm_json["data"]["target_vmid"].as_u64().unwrap();
    let edge_cfg_resp = http
        .get(format!(
            "{base_url}/api/nodes/edge-sgn-01/guests/qemu/{target_vmid}/config"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CLUSTER_ID_HEADER, "edge-vn")
        .send()
        .await
        .unwrap();
    assert_eq!(
        edge_cfg_resp.status(),
        200,
        "migrated VM must exist on target cluster edge-vn"
    );

    // 7. Corosync Join/Create + Default Masking & CSRF-Verified Reveal + Ceph OSD & Pool CRUD
    let coro_nodes: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/config/nodes"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(coro_nodes["data"].as_array().unwrap().len() >= 2);

    let join_masked: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/config/join"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(join_masked["data"]["secrets_masked"], true);
    assert!(
        serde_json::to_string(&join_masked)
            .unwrap()
            .contains("[MASKED]")
    );

    let join_no_csrf = http
        .get(format!("{base_url}/api/cluster/config/join?reveal=1"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(
        join_no_csrf.status(),
        403,
        "?reveal=1 without X-Panel-CSRF must return 403"
    );

    let join_revealed = http
        .get(format!("{base_url}/api/cluster/config/join?reveal=1"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(join_revealed.status(), 200);
    assert_eq!(
        join_revealed
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    let join_rev_json: serde_json::Value = join_revealed.json().await.unwrap();
    assert_eq!(join_rev_json["data"]["secrets_masked"], false);
    assert!(
        !join_rev_json["data"]["serialized_join_info"]
            .as_str()
            .unwrap_or("[MASKED]")
            .contains("[MASKED]")
    );

    // Ceph OSD scrub/out/in + Pool PUT edit + Create/Destroy OSD guard
    assert_eq!(
        http.post(format!("{base_url}/api/nodes/pve-01/ceph/osd/0/scrub"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{base_url}/api/nodes/pve-01/ceph/osd/0/deep-scrub"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.put(format!("{base_url}/api/nodes/pve-01/ceph/pools/ceph-rbd"))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "size": 3, "min_size": 2, "pg_num": 128 }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let created_osd = http
        .post(format!("{base_url}/api/nodes/pve-01/ceph/osd"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({ "dev": "/dev/nvme3n1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_osd.status(), 200);
    // Active up+in OSD 0 cannot be destroyed directly
    let bad_destroy = http
        .delete(format!("{base_url}/api/nodes/pve-01/ceph/osd/0"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_destroy.status(), 400);

    // 8. PBS 4-State Protection Audit & Verify Transition (lxc/201 Unverified -> Verified)
    let audit_before: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/backup/audit"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let summary_before = &audit_before["data"]["summary"];
    assert!(summary_before["verified"].as_u64().unwrap() >= 3);
    assert!(summary_before["unverified"].as_u64().unwrap() >= 1);
    assert!(summary_before["stale"].as_u64().unwrap() >= 1);
    assert!(summary_before["unprotected"].as_u64().unwrap() >= 2);

    let volid_201 = audit_before["data"]["guests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["vmid"] == 201)
        .expect("lxc/201 in audit_before")["newest_volid"]
        .as_str()
        .expect("lxc/201 newest_volid")
        .to_string();
    let verify_resp = http
        .post(format!(
            "{base_url}/api/nodes/pve-01/storage/pbs-backup/verify"
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "volid": volid_201
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), 200);
    let verify_json: serde_json::Value = verify_resp.json().await.unwrap();
    assert!(
        verify_json["upid"]
            .as_str()
            .unwrap_or("")
            .starts_with("UPID:")
    );

    let audit_after: serde_json::Value = http
        .get(format!("{base_url}/api/cluster/backup/audit"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let guest_201 = audit_after["data"]["guests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["vmid"] == 201)
        .expect("lxc/201 in audit");
    assert_eq!(
        guest_201["state"], "Verified",
        "lxc/201 should transition from Unverified -> Verified after PBS verify"
    );

    server.abort();
}

// =============================================================================
// 23. Stage M3 — Schema v2 Migrations, 6h Signed Updater/CVE Banner & Redacted Doctor
// =============================================================================

#[tokio::test]
async fn qa_23_stage_m3_lifecycle_migrations_updater_cve_banner_and_doctor() {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::process::Command;

    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    // 1. Ephemeral Ed25519 keypair + local mock release server returning a signed CVE manifest
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_hex = to_hex(keypair.public_key().as_ref());

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "latest_version": "9.9.9",
        "security_min_version": "9.9.9",
        "cve_ids": ["CVE-2026-99999"],
        "advisory_url": "https://github.com/darkness184/pve-panel/security/advisories/GHSA-m3-e2e",
        "notes_summary": "Urgent security advisory for Stage M3 E2E verification"
    }))
    .unwrap();
    let sig_hex = to_hex(keypair.sign(&manifest_bytes).as_ref());

    let m_clone = manifest_bytes.clone();
    let s_clone = sig_hex.clone();
    let mock_release_router = axum::Router::new()
        .route(
            "/releases/latest",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/releases/tag/v9.9.9")],
                )
            }),
        )
        .route(
            "/releases/download/v9.9.9/release-manifest.json",
            axum::routing::get(move || {
                let body = m_clone.clone();
                async move { (axum::http::StatusCode::OK, body) }
            }),
        )
        .route(
            "/releases/download/v9.9.9/release-manifest.json.sig",
            axum::routing::get(move || {
                let body = s_clone.clone();
                async move { (axum::http::StatusCode::OK, body) }
            }),
        );
    let rel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rel_addr = rel_listener.local_addr().unwrap();
    let rel_server = tokio::spawn(async move {
        let _ = axum::serve(rel_listener, mock_release_router).await;
    });
    let rel_base_url = format!("http://{rel_addr}");

    // 2. Spawn live panel server configured with release_base_url + release_pubkey
    let data_tmp = TempDirGuard::new("qa23_m3_live");
    let data_dir_str = data_tmp.path().to_string_lossy().to_string();

    let mock_fleet = MockPveFleet::spawn(None)
        .await
        .expect("spawn 3-cluster mock fleet");
    let profiles = mock_fleet.cluster_profiles(None);
    let cli = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--poll-interval-ms",
        "250",
        "--data-dir",
        &data_dir_str,
        "--release-base-url",
        &rel_base_url,
        "--release-pubkey",
        &pubkey_hex,
    ]);
    let mut cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), Path::new(".")).unwrap();
    cfg.pve_urls = profiles[0].pve_urls.clone();
    cfg.clusters = profiles.clone();
    let cfg = Arc::new(cfg);

    let prod_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: profiles[0].pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let prod_caps = Arc::new(RwLock::new(Some(
        detect_capabilities(
            &prod_pve,
            &UpstreamAuth::ApiToken {
                header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
            },
        )
        .await
        .unwrap(),
    )));
    let auth = AuthManager::new(&cfg, Arc::clone(&prod_pve), Arc::clone(&prod_caps));
    let prod_collector = ClusterCollector::new_for_cluster(
        profiles[0].id.clone(),
        profiles[0].token.clone(),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Duration::from_millis(250),
    );
    let additional: Vec<_> = profiles
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, ClusterSource::Mock))
        .collect();
    let fleet = FleetRegistry::from_profiles_with_primary(
        &cfg,
        Arc::clone(&auth),
        profiles[0].clone(),
        ClusterSource::Mock,
        Arc::clone(&prod_pve),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        additional,
    )
    .unwrap();
    fleet.start_all_collectors();

    let app = build_app_router(AppState::from_fleet(
        Arc::clone(&cfg),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        Arc::clone(&fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 2a. Unauthenticated requests to /api/system/update and /api/system/diagnostics -> 401
    assert_eq!(
        http.get(format!("{base_url}/api/system/update"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base_url}/api/system/diagnostics"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 2b. Login as root@pam
    let login_resp = http
        .post(format!("{base_url}/api/auth/login"))
        .json(&serde_json::json!({
            "username": "root",
            "realm": "pam",
            "password": DEFAULT_MOCK_PASSWORD,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let login_body: serde_json::Value = login_resp.json().await.unwrap();
    let csrf = login_body["csrf_token"].as_str().unwrap().to_string();

    // 2c. POST /api/system/update/check requires CSRF (403 without, 200 with)
    assert_eq!(
        http.post(format!("{base_url}/api/system/update/check"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    let check_resp = http
        .post(format!("{base_url}/api/system/update/check"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(check_resp.status(), 200);
    assert_eq!(
        check_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let check_json: serde_json::Value = check_resp.json().await.unwrap();
    let check_data = &check_json["data"];
    assert_eq!(check_data["latest_version"], "9.9.9");
    assert_eq!(check_data["update_available"], true);
    assert_eq!(check_data["security_advisory_required"], true);
    assert_eq!(check_data["security_min_version"], "9.9.9");
    assert_eq!(check_data["cve_ids"], serde_json::json!(["CVE-2026-99999"]));
    assert_eq!(check_data["manifest_verified"], true);
    assert_eq!(check_json["latest_version"], "9.9.9");
    assert_eq!(check_json["update_available"], true);
    assert_eq!(check_json["security_required"], true);
    assert_eq!(check_json["checked_at"], check_data["last_checked_at"]);
    assert!(
        check_json["release_url"]
            .as_str()
            .unwrap_or("")
            .ends_with("/releases/tag/v9.9.9")
    );
    assert!(check_json["self_update_writable"].is_boolean());
    assert!(check_json["runtime_mode"].is_string());
    assert!(
        check_json["upgrade_command"]
            .as_str()
            .unwrap_or("")
            .contains("self-update")
    );

    // 2c-i. U21-3 GET /api/system/update exposes top-level + nested data fields
    let status_resp = http
        .get(format!("{base_url}/api/system/update"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), 200);
    assert_eq!(
        status_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let status_json: serde_json::Value = status_resp.json().await.unwrap();
    assert_eq!(status_json["current_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(status_json["latest_version"], "9.9.9");
    assert_eq!(status_json["security_required"], true);
    assert_eq!(status_json["data"]["latest_version"], "9.9.9");
    assert_eq!(status_json["data"]["security_required"], true);
    assert!(
        status_json["release_url"]
            .as_str()
            .unwrap_or("")
            .contains("/releases")
    );

    // 2c-ii. U21-3 manual check is rate-limited to once per 30 seconds
    let limited = http
        .post(format!("{base_url}/api/system/update/check"))
        .header(reqwest::header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), 429);
    assert!(
        limited
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .is_some()
    );

    // 2c-iii. U21-3 apply requires CSRF and admin session
    assert_eq!(
        http.post(format!("{base_url}/api/system/update/apply"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base_url}/api/system/update/apply"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 2d. /api/meta reflects schema v2 + security_advisory_required + CVE fields
    let meta_json: serde_json::Value = http
        .get(format!("{base_url}/api/meta"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta_json["panel"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(meta_json["config_schema_version"], 2);
    assert_eq!(meta_json["security_advisory_required"], true);
    assert_eq!(meta_json["security_min_version"], "9.9.9");
    assert_eq!(meta_json["cve_ids"], serde_json::json!(["CVE-2026-99999"]));
    assert_eq!(
        meta_json["advisory_url"],
        "https://github.com/darkness184/pve-panel/security/advisories/GHSA-m3-e2e"
    );
    assert!(matches!(
        meta_json["runtime_mode"].as_str(),
        Some("Unprivileged LXC" | "Container" | "Host Service")
    ));
    assert!(meta_json["pid"].as_u64().unwrap_or(0) > 0);
    assert!(meta_json.get("rss_memory_bytes").is_some());
    assert!(meta_json["uptime_secs"].is_u64());
    assert_eq!(
        meta_json["self_telemetry"]["runtime_mode"],
        meta_json["runtime_mode"]
    );
    assert_eq!(meta_json["self_telemetry"]["pid"], meta_json["pid"]);
    assert_eq!(
        meta_json["self_telemetry"]["rss_memory_bytes"],
        meta_json["rss_memory_bytes"]
    );

    // 2e. GET /api/system/diagnostics returns redacted JSON with zero secret/IP/hostname leaks
    let diag_resp = http
        .get(format!("{base_url}/api/system/diagnostics"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(diag_resp.status(), 200);
    assert_eq!(
        diag_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let diag_text = diag_resp.text().await.unwrap();
    assert!(!diag_text.contains("PVEAPIToken"));
    assert!(!diag_text.contains("pvep_"));
    assert!(!diag_text.contains("127.0.0.1"));
    assert!(!diag_text.contains("mock-pve.local"));
    let diag_json: serde_json::Value = serde_json::from_str(&diag_text).unwrap();
    let diag_data = &diag_json["data"];
    assert_eq!(diag_data["panel_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(diag_data["config_schema_version"], 2);
    assert!(matches!(
        diag_data["runtime_mode"].as_str(),
        Some("Unprivileged LXC" | "Container" | "Host Service")
    ));
    assert!(diag_data["pid"].as_u64().unwrap_or(0) > 0);
    assert!(diag_data.get("rss_memory_bytes").is_some());
    assert!(diag_data["uptime_secs"].is_u64());
    assert_eq!(
        diag_data["self_telemetry"]["runtime_mode"],
        diag_data["runtime_mode"]
    );
    assert!(!diag_data["clusters"].as_array().unwrap().is_empty());
    assert!(diag_data["mcp_tokens_summary"]["active_by_scope"].is_object());

    // 2f. MCP panel_doctor_and_meta returns real redacted diagnostics + update_status
    let tok_create: serde_json::Value = http
        .post(format!("{base_url}/api/mcp/tokens"))
        .header(reqwest::header::COOKIE, &cookie)
        .header("Origin", &base_url)
        .header(CSRF_HEADER_NAME, &csrf)
        .json(&serde_json::json!({
            "name": "qa23-doctor-reader",
            "scope": "read",
            "allowed_clusters": []
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mcp_secret = tok_create["data"]["token"]
        .as_str()
        .expect("mcp token secret");
    let mcp_init = http
        .post(format!("{base_url}/mcp"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {mcp_secret}"),
        )
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            reqwest::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "qa23", "version": "1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_init.status(), 200);

    let mcp_doc_resp = http
        .post(format!("{base_url}/mcp"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {mcp_secret}"),
        )
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            reqwest::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "panel_doctor_and_meta", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_doc_resp.status(), 200);
    let mcp_doc_text = mcp_doc_resp.text().await.unwrap();
    assert!(!mcp_doc_text.contains(mcp_secret));
    assert!(!mcp_doc_text.contains("127.0.0.1"));
    assert!(mcp_doc_text.contains("CVE-2026-99999"));
    assert!(mcp_doc_text.contains("config_schema_version"));

    server.abort();
    rel_server.abort();

    // 3. Live compiled binary CLI checks: --self-test, config migrate, doctor & doctor --json
    let bin = env!("CARGO_BIN_EXE_pve-panel");
    let cli_tmp = TempDirGuard::new("qa23_m3_cli");
    let cli_dir = cli_tmp.path().to_path_buf();
    let cfg_path = cli_dir.join("config.toml");
    let tok_path = cli_dir.join("token");
    let cli_data_dir = cli_dir.join("data");
    std::fs::create_dir_all(&cli_data_dir).unwrap();
    std::fs::write(&tok_path, "root@pam!qa23=SuperSecretTokenUuid12345678\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let v0_raw = format!(
        "listen = \"127.0.0.1:19807\"\npve_url = \"https://10.88.77.66:8006\"\ntoken_file = {:?}\ndata_dir = {:?}\nbrand_title = \"QA23 Lab\"\n",
        tok_path.to_string_lossy(),
        cli_data_dir.to_string_lossy(),
    );
    std::fs::write(&cfg_path, &v0_raw).unwrap();

    // 3a. --self-test exits 0, prints SELF_TEST_OK, and performs ZERO disk writes (no .v0.bak!)
    let st_out = Command::new(bin)
        .args(["--self-test", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run --self-test");
    assert!(
        st_out.status.success(),
        "--self-test failed: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    assert!(String::from_utf8_lossy(&st_out.stdout).contains("SELF_TEST_OK"));
    assert!(
        !cli_dir.join("config.toml.v0.bak").exists(),
        "--self-test must not write backup files"
    );
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), v0_raw);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let st_bad = Command::new(bin)
            .args(["--self-test", "--config"])
            .arg(&cfg_path)
            .output()
            .expect("run --self-test with permissive token mode");
        assert!(
            !st_bad.status.success(),
            "0o644 token file must be rejected on Unix"
        );
        let st_bad_err = String::from_utf8_lossy(&st_bad.stderr);
        assert!(
            st_bad_err.contains("overly permissive mode 0644"),
            "unexpected stderr for permissive token file: {st_bad_err}"
        );
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3b. config migrate migrates v0 -> v2, creates byte-for-byte .v0.bak, and is idempotent
    let mig1 = Command::new(bin)
        .args(["config", "migrate", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run config migrate");
    assert!(
        mig1.status.success(),
        "config migrate failed: {}",
        String::from_utf8_lossy(&mig1.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(cli_dir.join("config.toml.v0.bak")).unwrap(),
        v0_raw
    );
    let migrated_text = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(migrated_text.contains("schema_version = 2"));
    assert!(migrated_text.contains("pve_urls"));
    assert!(migrated_text.contains("update_check = true"));

    let mig2 = Command::new(bin)
        .args(["config", "migrate", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run idempotent config migrate");
    assert!(mig2.status.success());
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), migrated_text);

    // 3c. Forward schema_version = 99 fails closed with exit != 0
    let fwd_path = cli_dir.join("future.toml");
    std::fs::write(&fwd_path, "schema_version = 99\n").unwrap();
    let mig_fwd = Command::new(bin)
        .args(["config", "migrate", "--config"])
        .arg(&fwd_path)
        .output()
        .expect("run forward config migrate");
    assert!(!mig_fwd.status.success());

    // 3d. doctor --json & text scrub raw IPv4 (10.88.77.66), secrets, and OS user paths
    let doc_json_out = Command::new(bin)
        .args(["doctor", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run doctor --json");
    assert!(
        doc_json_out.status.success(),
        "doctor --json failed: {}",
        String::from_utf8_lossy(&doc_json_out.stderr)
    );
    let doc_json_str = String::from_utf8_lossy(&doc_json_out.stdout);
    assert!(!doc_json_str.contains("10.88.77.66"));
    assert!(!doc_json_str.contains("SuperSecretTokenUuid12345678"));
    assert!(!doc_json_str.contains("PVEAPIToken"));
    let doc_parsed: serde_json::Value = serde_json::from_str(&doc_json_str).unwrap();
    assert_eq!(doc_parsed["config_schema_version"], 2);

    let doc_txt_out = Command::new(bin)
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run doctor text");
    assert!(doc_txt_out.status.success());
    let doc_txt_str = String::from_utf8_lossy(&doc_txt_out.stdout);
    assert!(doc_txt_str.contains("pve-panel doctor"));
    assert!(!doc_txt_str.contains("10.88.77.66"));
    assert!(!doc_txt_str.contains("SuperSecretTokenUuid12345678"));
}

// =============================================================================
// 24. Stage M4 — Live OpenAPI 3.1 Endpoint, Security Headers & Dynamic Brand
// =============================================================================

#[tokio::test]
async fn qa_24_stage_m4_live_openapi_3_1_endpoint_security_and_dynamic_brand() {
    let data_tmp = TempDirGuard::new("qa24_m4_openapi");
    let data_dir_str = data_tmp.path().to_string_lossy().to_string();

    let mock_fleet = MockPveFleet::spawn(None)
        .await
        .expect("spawn 3-cluster mock fleet");
    let profiles = mock_fleet.cluster_profiles(None);
    let cli = CliArgs::parse_from([
        "pve-panel",
        "--mock-pve",
        "--brand-title",
        "Nebula Deck",
        "--data-dir",
        &data_dir_str,
    ]);
    let mut cfg = AppConfig::load_from_sources(&cli, &HashMap::new(), Path::new(".")).unwrap();
    cfg.pve_urls = profiles[0].pve_urls.clone();
    cfg.clusters = profiles.clone();
    let cfg = Arc::new(cfg);

    let prod_pve = Arc::new(
        PveClient::new(PveClientOptions {
            urls: profiles[0].pve_urls.clone(),
            insecure: true,
            use_system_proxy: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            ..Default::default()
        })
        .unwrap(),
    );
    let prod_caps = Arc::new(RwLock::new(Some(
        detect_capabilities(
            &prod_pve,
            &UpstreamAuth::ApiToken {
                header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
            },
        )
        .await
        .unwrap(),
    )));
    let auth = AuthManager::new(&cfg, Arc::clone(&prod_pve), Arc::clone(&prod_caps));
    let prod_collector = ClusterCollector::new_for_cluster(
        profiles[0].id.clone(),
        profiles[0].token.clone(),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Duration::from_millis(500),
    );
    let additional: Vec<_> = profiles
        .iter()
        .skip(1)
        .cloned()
        .map(|p| (p, ClusterSource::Mock))
        .collect();
    let fleet = FleetRegistry::from_profiles_with_primary(
        &cfg,
        Arc::clone(&auth),
        profiles[0].clone(),
        ClusterSource::Mock,
        Arc::clone(&prod_pve),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        additional,
    )
    .unwrap();

    let app = build_app_router(AppState::from_fleet(
        Arc::clone(&cfg),
        Arc::clone(&prod_pve),
        Arc::clone(&auth),
        Arc::clone(&prod_collector),
        Arc::clone(&prod_caps),
        Arc::clone(&fleet),
        WebAssetsConfig { dev_web_dir: None },
        TlsMode::Disabled,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // Unauthenticated GET /api/openapi.json -> 200 JSON with OWASP & cache headers
    let resp = http
        .get(format!("{base_url}/api/openapi.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("application/json")
    );
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        resp.headers()
            .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get(reqwest::header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("SAMEORIGIN")
    );
    assert!(resp.headers().contains_key("content-security-policy"));

    let raw_text = resp.text().await.unwrap();
    for forbidden in [
        "127.0.0.1",
        "8007",
        "8006",
        "PVEAPIToken=",
        DEFAULT_MOCK_TOKEN,
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "unexpected literal '{forbidden}' in live /api/openapi.json"
        );
    }

    let spec: serde_json::Value = serde_json::from_str(&raw_text).expect("valid OpenAPI JSON");
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(spec["info"]["title"], "Nebula Deck API");
    assert_eq!(spec["info"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(spec["servers"][0]["url"], "/");

    assert!(spec["components"]["securitySchemes"]["PanelSessionCookie"].is_object());
    assert!(spec["components"]["securitySchemes"]["PanelCsrfHeader"].is_object());
    assert!(spec["components"]["securitySchemes"]["McpBearerToken"].is_object());

    for required_path in [
        "/api/auth/login",
        "/api/meta",
        "/api/openapi.json",
        "/api/system/diagnostics",
        "/api/system/update",
        "/api/system/update/check",
        "/api/clusters",
        "/api/cluster/snapshot",
        "/api/cluster/backup/audit",
        "/api/cluster/mapping/pci",
        "/api/cluster/mapping/usb",
        "/api/cluster/config/join",
        "/api/nodes/{node}/qemu/{vmid}/agent/exec",
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/spiceproxy",
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/remote-migrate",
        "/api/nodes/{node}/storage/{storage}/oci-pull",
        "/api/nodes/{node}/storage/{storage}/verify",
        "/api/blueprints",
        "/api/journal/{scope}/{id}",
        "/api/firewall/simulate",
        "/api/mcp/tokens",
        "/mcp",
        "/api/events",
        "/ws/qemu/{node}/{vmid}/vnc",
        "/ws/node/{node}/term",
    ] {
        assert!(
            spec["paths"][required_path].is_object(),
            "missing required path in live /api/openapi.json: {required_path}"
        );
    }

    server.abort();
}
