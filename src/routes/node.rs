use crate::auth::{AuthManager, RequireSession};
use crate::error::{AppError, sanitize_json_value, strip_acme_plugin_secrets};
use crate::pve::client::PveClient;
use crate::pve::collector::ClusterCollector;
use crate::pve::compat::{PveCapabilities, PveVersion};
use crate::pve::journal::{
    RecordParams, RevisionJournal, extract_node_network_map, node_network_target,
};
use crate::pve::sensors::{current_unix_secs as sensor_unix_secs, resolve_node_sensors};
use crate::pve::serde_flex::get_flex_bool;
use axum::body::Bytes;
use axum::extract::{FromRef, Path, Query, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct NodeState {
    pub cluster_id: String,
    pub is_mock: bool,
    pub journal: Arc<RevisionJournal>,
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub collector: Arc<ClusterCollector>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
}

impl FromRef<NodeState> for Arc<AuthManager> {
    fn from_ref(state: &NodeState) -> Self {
        Arc::clone(&state.auth)
    }
}

pub fn node_router() -> Router<NodeState> {
    Router::new()
        .route("/api/nodes/{node}/summary", get(handle_node_summary))
        .route("/api/nodes/{node}/sensors", get(handle_node_sensors))
        .route("/api/nodes/{node}/config", put(handle_node_config_put))
        .route("/api/nodes/{node}/power", post(handle_node_power))
        .route("/api/nodes/{node}/bulk", post(handle_node_bulk))
        .route("/api/nodes/{node}/services", get(handle_node_services))
        .route(
            "/api/nodes/{node}/services/{service}/{action}",
            post(handle_node_service_action),
        )
        .route("/api/nodes/{node}/journal", get(handle_node_journal))
        .route(
            "/api/nodes/{node}/dns",
            get(handle_node_dns_get).put(handle_node_dns_put),
        )
        .route(
            "/api/nodes/{node}/hosts",
            get(handle_node_hosts_get).put(handle_node_hosts_put),
        )
        .route(
            "/api/nodes/{node}/time",
            get(handle_node_time_get).put(handle_node_time_put),
        )
        .route(
            "/api/nodes/{node}/hostname",
            get(handle_node_hostname_get).put(handle_node_hostname_put),
        )
        .route(
            "/api/nodes/{node}/network",
            get(handle_node_network_get)
                .post(handle_node_network_post)
                .put(handle_node_network_apply_or_revert)
                .delete(handle_node_network_revert),
        )
        .route(
            "/api/nodes/{node}/network/{iface}",
            put(handle_node_network_iface_put).delete(handle_node_network_iface_delete),
        )
        .route("/api/nodes/{node}/disks", get(handle_node_disks_list))
        .route(
            "/api/nodes/{node}/disks/smart",
            get(handle_node_disks_smart),
        )
        .route(
            "/api/nodes/{node}/disks/initgpt",
            post(handle_node_disks_initgpt),
        )
        .route("/api/nodes/{node}/disks/wipe", post(handle_node_disks_wipe))
        .route(
            "/api/nodes/{node}/disks/lvm",
            get(handle_node_disks_lvm_get).post(handle_node_disks_lvm_post),
        )
        .route(
            "/api/nodes/{node}/disks/lvmthin",
            get(handle_node_disks_lvmthin_get).post(handle_node_disks_lvmthin_post),
        )
        .route(
            "/api/nodes/{node}/disks/directory",
            get(handle_node_disks_dir_get).post(handle_node_disks_dir_post),
        )
        .route(
            "/api/nodes/{node}/disks/zfs",
            get(handle_node_disks_zfs_get).post(handle_node_disks_zfs_post),
        )
        .route(
            "/api/nodes/{node}/disks/zfs/{name}",
            get(handle_node_disks_zfs_detail),
        )
        .route(
            "/api/nodes/{node}/disks/zfs/{name}/scrub",
            post(handle_node_disks_zfs_scrub),
        )
        .route("/api/nodes/{node}/ceph/overview", get(handle_ceph_overview))
        .route(
            "/api/nodes/{node}/ceph/pools",
            post(handle_ceph_pool_create),
        )
        .route(
            "/api/nodes/{node}/ceph/pools/{name}",
            put(handle_ceph_pool_update).delete(handle_ceph_pool_delete),
        )
        .route("/api/nodes/{node}/ceph/osd", post(handle_ceph_osd_create))
        .route(
            "/api/nodes/{node}/ceph/osd/{osdid}",
            delete(handle_ceph_osd_delete),
        )
        .route(
            "/api/nodes/{node}/ceph/osd/{osdid}/{action}",
            post(handle_ceph_osd_action),
        )
        .route("/api/nodes/{node}/ceph/{section}", get(handle_ceph_section))
        .route(
            "/api/nodes/{node}/apt/repositories",
            get(handle_apt_repos_get).put(handle_apt_repos_put),
        )
        .route("/api/nodes/{node}/apt/update", post(handle_apt_update))
        .route("/api/nodes/{node}/apt/packages", get(handle_apt_packages))
        .route("/api/nodes/{node}/apt/versions", get(handle_apt_versions))
        .route("/api/nodes/{node}/apt/upgrade", post(handle_apt_upgrade))
        .route("/api/nodes/{node}/certificates", get(handle_certs_get))
        .route(
            "/api/nodes/{node}/certificates/custom",
            post(handle_certs_custom_upload).delete(handle_certs_custom_delete),
        )
        .route(
            "/api/nodes/{node}/certificates/acme/account",
            post(handle_acme_account_register),
        )
        .route(
            "/api/nodes/{node}/certificates/acme/config",
            put(handle_acme_config_put),
        )
        .route(
            "/api/nodes/{node}/certificates/acme/order",
            post(handle_acme_order),
        )
        .route(
            "/api/nodes/{node}/certificates/acme/renew",
            post(handle_acme_renew),
        )
}

fn validate_segment(seg: &str, label: &str) -> Result<(), AppError> {
    if label != "service" {
        return crate::security::validate_strict_identifier(seg, label).map(|_| ());
    }
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains("..")
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || seg.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(format!("invalid {label}")));
    }
    Ok(())
}

fn encode_seg(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

fn validate_sha1_digest(digest: &str) -> Result<(), AppError> {
    if !(digest.len() == 40 || digest.len() == 64) || !digest.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(AppError::BadRequest(
            "invalid digest: expected 40-character SHA1 or 64-character SHA256 hex digest"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_vmid(vmid: u32) -> Result<(), AppError> {
    crate::security::validate_vmid(vmid).map(|_| ())
}

fn map_digest_conflict(err: AppError) -> AppError {
    match &err {
        AppError::UpstreamStatus {
            status,
            message,
            errors,
        } => {
            let lower = message.to_ascii_lowercase();
            let has_digest_error = errors
                .as_ref()
                .and_then(|e| e.as_object())
                .is_some_and(|obj| obj.contains_key("digest"));
            if *status == StatusCode::CONFLICT
                || has_digest_error
                || lower.contains("digest")
                || lower.contains("checksum")
                || lower.contains("modified by another")
                || lower.contains("detected modified configuration")
                || lower.contains("changed by other")
            {
                return AppError::Conflict(
                    "Configuration was modified concurrently (digest mismatch); reload and retry"
                        .to_string(),
                );
            }
            err
        }
        _ => err,
    }
}

fn validate_mac_address(mac: &str) -> Result<(), AppError> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(AppError::BadRequest(
            "invalid Wake-on-LAN MAC address (expected XX:XX:XX:XX:XX:XX)".to_string(),
        ));
    }
    Ok(())
}

fn validate_cidr(raw: &str) -> Result<(), AppError> {
    let Some((ip_part, prefix_part)) = raw.split_once('/') else {
        return Err(AppError::BadRequest(format!(
            "invalid CIDR '{raw}': expected <ip>/<prefix>"
        )));
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| AppError::BadRequest(format!("invalid IP address in CIDR '{raw}'")))?;
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| AppError::BadRequest(format!("invalid prefix length in CIDR '{raw}'")))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(AppError::BadRequest(format!(
            "CIDR prefix /{prefix} exceeds maximum /{max_prefix}"
        )));
    }
    Ok(())
}

fn validate_ip(raw: &str, label: &str) -> Result<(), AppError> {
    raw.parse::<IpAddr>()
        .map_err(|_| AppError::BadRequest(format!("invalid {label} IP address '{raw}'")))?;
    Ok(())
}

fn validate_hostname(raw: &str) -> Result<(), AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return Err(AppError::BadRequest(
            "invalid hostname: must be an RFC-1123 DNS hostname".to_string(),
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(AppError::BadRequest(
                "invalid hostname: must be an RFC-1123 DNS hostname".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_search_domains(raw: &str) -> Result<(), AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "search domain cannot be empty".to_string(),
        ));
    }
    for part in trimmed.split_whitespace() {
        validate_hostname(part)?;
    }
    Ok(())
}

fn validate_timezone(raw: &str) -> Result<(), AppError> {
    let tz = raw.trim();
    if tz.is_empty()
        || tz.len() > 64
        || tz.starts_with('/')
        || tz.contains("..")
        || !tz
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
    {
        return Err(AppError::BadRequest(
            "invalid IANA timezone identifier".to_string(),
        ));
    }
    Ok(())
}

fn validate_disk_devpath(raw: &str) -> Result<(), AppError> {
    let s = raw.trim();
    if !s.starts_with("/dev/")
        || s.len() <= 5
        || s.contains("..")
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err(AppError::BadRequest(
            "invalid disk device path (expected /dev/...)".to_string(),
        ));
    }
    Ok(())
}

fn validate_pool_name(name: &str, label: &str) -> Result<(), AppError> {
    let s = name.trim();
    if s.is_empty()
        || s.len() > 64
        || !s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::BadRequest(format!(
            "invalid {label}: must start with a letter and contain only [a-zA-Z0-9._-]"
        )));
    }
    Ok(())
}

fn validate_iface_name_for_type(iface: &str, iface_type: &str) -> Result<(), AppError> {
    let s = iface.trim();
    if s.is_empty()
        || s.len() > 20
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(AppError::BadRequest("invalid interface name".to_string()));
    }
    match iface_type {
        "bridge" => {
            let suffix = s.strip_prefix("vmbr").ok_or_else(|| {
                AppError::BadRequest("Linux bridge name must match 'vmbr<N>' (e.g. vmbr2)".into())
            })?;
            let num: u32 = suffix.parse().map_err(|_| {
                AppError::BadRequest("Linux bridge name must match 'vmbr<N>' (e.g. vmbr2)".into())
            })?;
            if num > 4094 {
                return Err(AppError::BadRequest(
                    "bridge index must be between 0 and 4094".into(),
                ));
            }
        }
        "bond" => {
            let suffix = s.strip_prefix("bond").ok_or_else(|| {
                AppError::BadRequest("Linux bond name must match 'bond<N>' (e.g. bond0)".into())
            })?;
            let num: u32 = suffix.parse().map_err(|_| {
                AppError::BadRequest("Linux bond name must match 'bond<N>' (e.g. bond0)".into())
            })?;
            if num > 99 {
                return Err(AppError::BadRequest(
                    "bond index must be between 0 and 99".into(),
                ));
            }
        }
        "vlan" => {
            let ok = if let Some(rest) = s.strip_prefix("vlan") {
                rest.parse::<u16>()
                    .is_ok_and(|vid| (1..=4094).contains(&vid))
            } else if let Some((base, vid_s)) = s.rsplit_once('.') {
                !base.is_empty()
                    && vid_s
                        .parse::<u16>()
                        .is_ok_and(|vid| (1..=4094).contains(&vid))
            } else {
                false
            };
            if !ok {
                return Err(AppError::BadRequest(
                    "Linux VLAN name must be 'vlan<1-4094>' or '<iface>.<1-4094>'".into(),
                ));
            }
        }
        "eth" => {}
        _ => {
            return Err(AppError::BadRequest(
                "interface type must be 'bridge', 'bond', 'vlan', or 'eth'".into(),
            ));
        }
    }
    Ok(())
}

async fn effective_capabilities(state: &NodeState) -> PveCapabilities {
    state
        .capabilities
        .read()
        .await
        .clone()
        .unwrap_or_else(|| PveCapabilities::from_version(PveVersion::parse("8.4.0", "8.4", "")))
}

async fn resolve_node_ip(
    state: &NodeState,
    req_session: &RequireSession,
    node: &str,
) -> Option<String> {
    let snap = state.collector.snapshot().await;
    if let Some(ip) = snap.cluster_status.iter().find_map(|item| {
        if item.get("type").and_then(|v| v.as_str()) == Some("node")
            && item
                .get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(node))
        {
            item.get("ip").and_then(|v| v.as_str()).map(str::to_string)
        } else {
            None
        }
    }) {
        return Some(ip);
    }
    let status: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/status", &req_session.upstream_auth)
        .await
        .unwrap_or_default();
    if let Some(ip) = status.into_iter().find_map(|item| {
        if item.get("type").and_then(|v| v.as_str()) == Some("node")
            && item
                .get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(node))
        {
            item.get("ip").and_then(|v| v.as_str()).map(str::to_string)
        } else {
            None
        }
    }) {
        return Some(ip);
    }
    let resolved = state.pve.resolve_node_url(node, &[]);
    if let Some(host) = resolved.host_str()
        && let Ok(ip) = host.parse::<IpAddr>()
        && !ip.is_loopback()
    {
        return Some(ip.to_canonical().to_string());
    }
    None
}

fn iface_carries_ip(item: &serde_json::Value, mgmt_ip: &str) -> bool {
    let target_canon = mgmt_ip
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
        .unwrap_or_else(|| mgmt_ip.to_string());
    for key in ["address", "address6"] {
        if let Some(addr) = item.get(key).and_then(|v| v.as_str()) {
            let canon = addr
                .parse::<IpAddr>()
                .ok()
                .map(|ip| ip.to_canonical().to_string())
                .unwrap_or_else(|| addr.to_string());
            if canon == target_canon {
                return true;
            }
        }
    }
    for key in ["cidr", "cidr6"] {
        if let Some(cidr) = item.get(key).and_then(|v| v.as_str())
            && let Some((addr, _)) = cidr.split_once('/')
        {
            let canon = addr
                .parse::<IpAddr>()
                .ok()
                .map(|ip| ip.to_canonical().to_string())
                .unwrap_or_else(|| addr.to_string());
            if canon == target_canon {
                return true;
            }
        }
    }
    false
}

fn iface_referenced_as_mgmt_uplink(
    all_ifaces: &[serde_json::Value],
    mgmt_ip: &str,
    candidate_iface: &str,
) -> Option<String> {
    for item in all_ifaces {
        if !iface_carries_ip(item, mgmt_ip) {
            continue;
        }
        let owner = item
            .get("iface")
            .and_then(|v| v.as_str())
            .unwrap_or("management interface");
        for field in ["bridge_ports", "slaves"] {
            if let Some(ports) = item.get(field).and_then(|v| v.as_str())
                && ports.split_whitespace().any(|p| p == candidate_iface)
            {
                return Some(owner.to_string());
            }
        }
    }
    None
}

async fn send_form_pve(
    state: &NodeState,
    method: reqwest::Method,
    path: &str,
    form: &[(String, String)],
    req_session: &RequireSession,
) -> Result<serde_json::Value, AppError> {
    let body = form_urlencoded_bytes(form);
    let env = state
        .pve
        .proxy_pve_request(
            method,
            path,
            Some("application/x-www-form-urlencoded"),
            body,
            &req_session.upstream_auth,
        )
        .await
        .map_err(map_digest_conflict)?;
    Ok(env.get("data").cloned().unwrap_or(serde_json::Value::Null))
}

fn form_urlencoded_bytes(pairs: &[(String, String)]) -> Vec<u8> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish().into_bytes()
}

// ---------------------------------------------------------------------------
// 1. Node Summary, Config, Power & Bulk Guest Operations
// ---------------------------------------------------------------------------

async fn is_single_node_cluster(state: &NodeState) -> bool {
    let snap = state.collector.snapshot().await;
    if snap.standalone {
        return true;
    }
    let node_count = snap
        .resources
        .iter()
        .filter(|r| r.get("type").and_then(|v| v.as_str()) == Some("node"))
        .count();
    node_count == 1
}

async fn handle_node_sensors(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Response, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    // Verify the target node exists and caller has read access upstream.
    let _status: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/status"),
            &req_session.upstream_auth,
        )
        .await?;
    let single_node = is_single_node_cluster(&state).await;
    let sensors = resolve_node_sensors(&node, state.is_mock, single_node, sensor_unix_secs());
    let mut resp = Json(sanitize_json_value(serde_json::json!({
        "data": sensors
    })))
    .into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn handle_node_summary(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let status: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/status"),
            &req_session.upstream_auth,
        )
        .await?;
    let config: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/config"),
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let caps = effective_capabilities(&state).await;

    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/resources?type=vm",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let mut running_vms = 0u32;
    let mut stopped_vms = 0u32;
    let mut running_cts = 0u32;
    let mut stopped_cts = 0u32;
    let mut templates = 0u32;
    for r in resources {
        if r.get("node").and_then(|v| v.as_str()) != Some(node.as_str()) {
            continue;
        }
        if get_flex_bool(&r, "template").unwrap_or(false) {
            templates += 1;
            continue;
        }
        let is_running = r.get("status").and_then(|v| v.as_str()) == Some("running");
        match r.get("type").and_then(|v| v.as_str()) {
            Some("qemu") => {
                if is_running {
                    running_vms += 1;
                } else {
                    stopped_vms += 1;
                }
            }
            Some("lxc") => {
                if is_running {
                    running_cts += 1;
                } else {
                    stopped_cts += 1;
                }
            }
            _ => {}
        }
    }

    let single_node = is_single_node_cluster(&state).await;
    let sensors_snap = resolve_node_sensors(&node, state.is_mock, single_node, sensor_unix_secs());
    let mut data_obj = serde_json::json!({
        "node": node,
        "status": status,
        "config": config,
        "guests": {
            "running_vms": running_vms,
            "stopped_vms": stopped_vms,
            "running_cts": running_cts,
            "stopped_cts": stopped_cts,
            "templates": templates,
            "total": running_vms + stopped_vms + running_cts + stopped_cts
        },
        "compat": {
            "pve_version": caps.version.raw_version,
            "has_ceph": caps.has_ceph,
            "supports_glusterfs": caps.supports_glusterfs,
            "rrd_v2_timeframes": caps.rrd_v2_timeframes
        }
    });
    if sensors_snap.available
        && let Some(obj) = data_obj.as_object_mut()
    {
        obj.insert(
            "sensors".to_string(),
            serde_json::to_value(sensors_snap).unwrap_or(serde_json::Value::Null),
        );
    }

    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": data_obj
    }))))
}

#[derive(Deserialize)]
struct NodeConfigPutPayload {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    wakeonlan: Option<String>,
    #[serde(default)]
    acme: Option<String>,
    #[serde(default)]
    acmedomain0: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_node_config_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<NodeConfigPutPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let mut form = Vec::new();
    if let Some(d) = payload
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".into(), d.to_string()));
    }
    if let Some(desc) = payload.description {
        form.push(("description".into(), desc));
    }
    if let Some(mac) = payload.wakeonlan {
        let trimmed = mac.trim();
        if !trimmed.is_empty() {
            validate_mac_address(trimmed)?;
        }
        form.push(("wakeonlan".into(), trimmed.to_string()));
    }
    if let Some(acme) = payload.acme {
        form.push(("acme".into(), acme.trim().to_string()));
    }
    if let Some(dom) = payload.acmedomain0 {
        form.push(("acmedomain0".into(), dom.trim().to_string()));
    }
    if form.is_empty() {
        return Err(AppError::BadRequest(
            "no node config fields supplied".to_string(),
        ));
    }
    let enc = encode_seg(&node);
    let data = send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc}/config"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize)]
struct NodePowerPayload {
    action: String,
}

async fn handle_node_power(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<NodePowerPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let action = payload.action.trim().to_ascii_lowercase();
    let enc = encode_seg(&node);
    match action.as_str() {
        "reboot" | "shutdown" => {
            let res = send_form_pve(
                &state,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc}/status"),
                &[("command".into(), action.clone())],
                &req_session,
            )
            .await?;
            state.collector.notify_wake();
            Ok(Json(sanitize_json_value(serde_json::json!({
                "data": {
                    "node": node,
                    "action": action,
                    "upid": res
                }
            }))))
        }
        "wakeonlan" => {
            let res = send_form_pve(
                &state,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc}/wakeonlan"),
                &[],
                &req_session,
            )
            .await?;
            state.collector.notify_wake();
            Ok(Json(sanitize_json_value(serde_json::json!({
                "data": {
                    "node": node,
                    "action": "wakeonlan",
                    "mac": res
                }
            }))))
        }
        _ => Err(AppError::BadRequest(
            "action must be 'reboot', 'shutdown', or 'wakeonlan'".to_string(),
        )),
    }
}

#[derive(Deserialize)]
struct NodeBulkPayload {
    action: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    with_local_disks: Option<bool>,
    #[serde(default)]
    maxworkers: Option<u32>,
    #[serde(default)]
    vms: Option<Vec<u32>>,
}

async fn handle_node_bulk(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<NodeBulkPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let action = payload.action.trim().to_ascii_lowercase();
    let enc = encode_seg(&node);
    let mut form = Vec::new();
    if let Some(vms) = &payload.vms
        && !vms.is_empty()
    {
        for &id in vms {
            validate_vmid(id)?;
        }
        let joined = vms.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        form.push(("vms".into(), joined));
    }

    let (upstream, target_out) = match action.as_str() {
        "startall" => {
            if payload.force.unwrap_or(false) {
                form.push(("force".into(), "1".into()));
            }
            (format!("/api2/json/nodes/{enc}/startall"), None)
        }
        "stopall" => {
            if payload.force.unwrap_or(false) {
                form.push(("force-stop".into(), "1".into()));
            }
            (format!("/api2/json/nodes/{enc}/stopall"), None)
        }
        "migrateall" => {
            let target = payload
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest("target node is required for migrateall".to_string())
                })?;
            validate_segment(target, "target node")?;
            if target == node {
                return Err(AppError::BadRequest(
                    "target node must be different from source node".to_string(),
                ));
            }
            form.push(("target".into(), target.to_string()));
            form.push((
                "with-local-disks".into(),
                if payload.with_local_disks.unwrap_or(true) {
                    "1".into()
                } else {
                    "0".into()
                },
            ));
            if let Some(workers) = payload.maxworkers {
                form.push(("maxworkers".into(), workers.clamp(1, 32).to_string()));
            }
            (
                format!("/api2/json/nodes/{enc}/migrateall"),
                Some(target.to_string()),
            )
        }
        _ => {
            return Err(AppError::BadRequest(
                "bulk action must be 'startall', 'stopall', or 'migrateall'".to_string(),
            ));
        }
    };

    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &upstream,
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "node": node,
            "action": action,
            "target": target_out,
            "upid": upid
        }
    }))))
}

// ---------------------------------------------------------------------------
// 2. System: Services, Journal/Syslog, DNS, Hosts, Time & Hostname
// ---------------------------------------------------------------------------

async fn handle_node_services(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let list: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/services"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": list }),
    )))
}

async fn handle_node_service_action(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, service, action)): Path<(String, String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&service, "service")?;
    let act = action.trim().to_ascii_lowercase();
    if !matches!(act.as_str(), "start" | "stop" | "restart" | "reload") {
        return Err(AppError::BadRequest(
            "service action must be 'start', 'stop', 'restart', or 'reload'".to_string(),
        ));
    }
    let enc_node = encode_seg(&node);
    let enc_svc = encode_seg(&service);
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc_node}/services/{enc_svc}/{act}"),
        &[],
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "node": node,
            "service": service,
            "action": act,
            "upid": upid
        }
    }))))
}

#[derive(Deserialize)]
struct NodeJournalQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

async fn handle_node_journal(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Query(query): Query<NodeJournalQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let limit = query.limit.unwrap_or(200).clamp(1, 2000);
    let mut params = vec![format!("limit={limit}")];
    if let Some(svc) = query
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_segment(svc, "service")?;
        params.push(format!("service={}", encode_seg(svc)));
    }
    if let Some(since) = query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        params.push(format!("since={}", encode_seg(since)));
    }
    let syslog_path = format!("/api2/json/nodes/{enc}/syslog?{}", params.join("&"));
    let mut lines: Vec<serde_json::Value> = match state
        .pve
        .get_json::<Vec<serde_json::Value>>(&syslog_path, &req_session.upstream_auth)
        .await
    {
        Ok(items) => items,
        Err(_) => {
            let j_path = format!("/api2/json/nodes/{enc}/journal?lastentries={limit}");
            let raw: Vec<String> = state
                .pve
                .get_json(&j_path, &req_session.upstream_auth)
                .await?;
            raw.into_iter()
                .enumerate()
                .map(|(idx, text)| serde_json::json!({ "n": idx + 1, "t": text }))
                .collect()
        }
    };

    if let Some(needle) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let lower = needle.to_ascii_lowercase();
        lines.retain(|entry| {
            entry
                .get("t")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.to_ascii_lowercase().contains(&lower))
        });
    }
    let total = lines.len();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "lines": lines,
            "total": total
        }
    }))))
}

async fn handle_node_dns_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/dns"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize)]
struct DnsPutPayload {
    search: String,
    #[serde(default)]
    dns1: Option<String>,
    #[serde(default)]
    dns2: Option<String>,
    #[serde(default)]
    dns3: Option<String>,
}

async fn handle_node_dns_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<DnsPutPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let search = payload.search.trim();
    validate_search_domains(search)?;
    let mut form = vec![("search".into(), search.to_string())];
    for (label, opt) in [
        ("dns1", payload.dns1),
        ("dns2", payload.dns2),
        ("dns3", payload.dns3),
    ] {
        if let Some(val) = opt {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                validate_ip(trimmed, label)?;
            }
            form.push((label.into(), trimmed.to_string()));
        }
    }
    let enc = encode_seg(&node);
    send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc}/dns"),
        &form,
        &req_session,
    )
    .await?;
    let refreshed: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/dns"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": refreshed }),
    )))
}

async fn handle_node_hosts_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/hosts"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize)]
struct HostsPutPayload {
    data: String,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_node_hosts_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<HostsPutPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    if payload.data.contains('\0') {
        return Err(AppError::BadRequest(
            "/etc/hosts content contains NUL byte".to_string(),
        ));
    }
    let mut form = vec![("data".into(), payload.data)];
    if let Some(d) = payload
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".into(), d.to_string()));
    }
    let enc = encode_seg(&node);
    send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/hosts"),
        &form,
        &req_session,
    )
    .await?;
    let refreshed: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/hosts"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": refreshed }),
    )))
}

async fn handle_node_time_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/time"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize)]
struct TimePutPayload {
    timezone: String,
}

async fn handle_node_time_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<TimePutPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let tz = payload.timezone.trim();
    validate_timezone(tz)?;
    let enc = encode_seg(&node);
    send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc}/time"),
        &[("timezone".into(), tz.to_string())],
        &req_session,
    )
    .await?;
    let refreshed: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/time"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": refreshed }),
    )))
}

async fn handle_node_hostname_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let dns: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/dns"),
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let hosts: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/hosts"),
            &req_session.upstream_auth,
        )
        .await?;
    let search = dns
        .get("search")
        .and_then(|v| v.as_str())
        .unwrap_or("local");
    let node_ip = resolve_node_ip(&state, &req_session, &node)
        .await
        .unwrap_or_else(|| "127.0.1.1".to_string());
    let hosts_text = hosts.get("data").and_then(|v| v.as_str()).unwrap_or("");
    let fqdn = hosts_text
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            let mut parts = trimmed.split_whitespace();
            if parts.next() == Some(node_ip.as_str()) {
                parts.next().map(str::to_string)
            } else {
                None
            }
        })
        .unwrap_or_else(|| format!("{node}.{search}"));
    let short_name = fqdn.split('.').next().unwrap_or(&node).to_string();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "node": node,
            "hostname": short_name,
            "fqdn": fqdn,
            "search": search,
            "ip": node_ip,
            "digest": hosts.get("digest").cloned().unwrap_or(serde_json::Value::Null)
        }
    }))))
}

#[derive(Deserialize)]
struct HostnamePutPayload {
    hostname: String,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_node_hostname_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<HostnamePutPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let raw_host = payload.hostname.trim();
    validate_hostname(raw_host)?;
    let short_host = raw_host.split('.').next().unwrap_or(raw_host);
    let enc = encode_seg(&node);

    let dns: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/dns"),
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let search = payload
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| dns.get("search").and_then(|v| v.as_str()))
        .unwrap_or("local");
    let fqdn = if raw_host.contains('.') {
        raw_host.to_string()
    } else {
        format!("{short_host}.{search}")
    };

    let hosts: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/hosts"),
            &req_session.upstream_auth,
        )
        .await?;
    let current_text = hosts.get("data").and_then(|v| v.as_str()).unwrap_or("");
    let digest = payload
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| hosts.get("digest").and_then(|v| v.as_str()))
        .unwrap_or("");
    if !digest.is_empty() {
        validate_sha1_digest(digest)?;
    }

    let node_ip = resolve_node_ip(&state, &req_session, &node)
        .await
        .unwrap_or_else(|| "127.0.1.1".to_string());
    let mut updated_lines = Vec::new();
    let mut replaced = false;
    for line in current_text.lines() {
        if !replaced && line.split_whitespace().next() == Some(node_ip.as_str()) {
            updated_lines.push(format!("{node_ip} {fqdn} {short_host}"));
            replaced = true;
        } else {
            updated_lines.push(line.to_string());
        }
    }
    if !replaced {
        updated_lines.push(format!("{node_ip} {fqdn} {short_host}"));
    }
    let mut next_text = updated_lines.join("\n");
    next_text.push('\n');

    let mut form = vec![("data".into(), next_text)];
    if !digest.is_empty() {
        form.push(("digest".into(), digest.to_string()));
    }
    send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/hosts"),
        &form,
        &req_session,
    )
    .await?;

    let refreshed_hosts: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/hosts"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "node": node,
            "hostname": short_host,
            "fqdn": fqdn,
            "search": search,
            "ip": node_ip,
            "digest": refreshed_hosts.get("digest").cloned().unwrap_or(serde_json::Value::Null)
        }
    }))))
}

// ---------------------------------------------------------------------------
// 3. Network CRUD + Pending /etc/network/interfaces Diff + Apply / Revert
// ---------------------------------------------------------------------------

async fn fetch_network_snapshot(
    state: &NodeState,
    req_session: &RequireSession,
    node: &str,
    type_filter: Option<&str>,
) -> Result<serde_json::Value, AppError> {
    let enc = encode_seg(node);
    let upstream = match type_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => format!("/api2/json/nodes/{enc}/network?type={}", encode_seg(t)),
        None => format!("/api2/json/nodes/{enc}/network"),
    };
    let envelope = state
        .pve
        .proxy_pve_request(
            reqwest::Method::GET,
            &upstream,
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    let interfaces = envelope
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let digest = interfaces
        .iter()
        .find_map(|item| item.get("digest").and_then(|d| d.as_str()))
        .map(str::to_string);
    let changes = envelope
        .get("changes")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let has_pending = !changes.trim().is_empty();
    let node_ip = resolve_node_ip(state, req_session, node).await;
    Ok(sanitize_json_value(serde_json::json!({
        "data": interfaces,
        "digest": digest,
        "changes": changes,
        "has_pending": has_pending,
        "management_ip": node_ip
    })))
}

#[derive(Deserialize)]
struct NodeNetworkQuery {
    #[serde(rename = "type", default)]
    iface_type: Option<String>,
}

async fn handle_node_network_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Query(query): Query<NodeNetworkQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let snap =
        fetch_network_snapshot(&state, &req_session, &node, query.iface_type.as_deref()).await?;
    Ok(Json(snap))
}

#[derive(Deserialize)]
struct NetworkCreatePayload {
    iface: String,
    #[serde(rename = "type")]
    iface_type: String,
    #[serde(default)]
    cidr: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    cidr6: Option<String>,
    #[serde(default)]
    gateway6: Option<String>,
    #[serde(default)]
    autostart: Option<bool>,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    bridge_ports: Option<String>,
    #[serde(default)]
    bridge_vlan_aware: Option<bool>,
    #[serde(default)]
    bridge_vids: Option<String>,
    #[serde(default)]
    slaves: Option<String>,
    #[serde(default)]
    bond_mode: Option<String>,
    #[serde(rename = "bond-primary", alias = "bond_primary", default)]
    bond_primary: Option<String>,
    #[serde(default)]
    bond_xmit_hash_policy: Option<String>,
    #[serde(rename = "vlan-id", alias = "vlan_id", default)]
    vlan_id: Option<u16>,
    #[serde(rename = "vlan-raw-device", alias = "vlan_raw_device", default)]
    vlan_raw_device: Option<String>,
    #[serde(default)]
    comments: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_node_network_post(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<NetworkCreatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let iface = payload.iface.trim();
    let iface_type = payload.iface_type.trim();
    validate_iface_name_for_type(iface, iface_type)?;

    let mut form = vec![
        ("iface".into(), iface.to_string()),
        ("type".into(), iface_type.to_string()),
    ];
    if let Some(d) = payload
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".into(), d.to_string()));
    }
    if let Some(c) = payload
        .cidr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_cidr(c)?;
        form.push(("cidr".into(), c.to_string()));
    }
    if let Some(gw) = payload
        .gateway
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ip(gw, "gateway")?;
        form.push(("gateway".into(), gw.to_string()));
    }
    if let Some(c6) = payload
        .cidr6
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_cidr(c6)?;
        form.push(("cidr6".into(), c6.to_string()));
    }
    if let Some(gw6) = payload
        .gateway6
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ip(gw6, "gateway6")?;
        form.push(("gateway6".into(), gw6.to_string()));
    }
    form.push((
        "autostart".into(),
        if payload.autostart.unwrap_or(true) {
            "1".into()
        } else {
            "0".into()
        },
    ));
    if let Some(mtu) = payload.mtu {
        if !(576..=9216).contains(&mtu) {
            return Err(AppError::BadRequest(
                "MTU must be between 576 and 9216".to_string(),
            ));
        }
        form.push(("mtu".into(), mtu.to_string()));
    }
    if let Some(ports) = payload
        .bridge_ports
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("bridge_ports".into(), ports.to_string()));
    }
    if let Some(va) = payload.bridge_vlan_aware {
        form.push((
            "bridge_vlan_aware".into(),
            if va { "1" } else { "0" }.into(),
        ));
    }
    if let Some(vids) = payload
        .bridge_vids
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("bridge_vids".into(), vids.to_string()));
    }
    if let Some(slaves) = payload
        .slaves
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("slaves".into(), slaves.to_string()));
    }
    if let Some(mode) = payload
        .bond_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !matches!(
            mode,
            "balance-rr"
                | "active-backup"
                | "balance-xor"
                | "broadcast"
                | "802.3ad"
                | "balance-tlb"
                | "balance-alb"
        ) {
            return Err(AppError::BadRequest(format!(
                "unsupported bond_mode '{mode}'"
            )));
        }
        form.push(("bond_mode".into(), mode.to_string()));
    }
    if let Some(primary) = payload
        .bond_primary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("bond-primary".into(), primary.to_string()));
    }
    if let Some(policy) = payload
        .bond_xmit_hash_policy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("bond_xmit_hash_policy".into(), policy.to_string()));
    }
    if let Some(vid) = payload.vlan_id {
        if !(1..=4094).contains(&vid) {
            return Err(AppError::BadRequest(
                "vlan-id must be between 1 and 4094".to_string(),
            ));
        }
        form.push(("vlan-id".into(), vid.to_string()));
    }
    if let Some(raw_dev) = payload
        .vlan_raw_device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("vlan-raw-device".into(), raw_dev.to_string()));
    }
    if let Some(comments) = payload
        .comments
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("comments".into(), comments.to_string()));
    }

    let before_snap = fetch_network_snapshot(&state, &req_session, &node, None)
        .await
        .ok();
    let before_map = before_snap
        .as_ref()
        .and_then(|s| s.get("data").and_then(|v| v.as_array()))
        .map(|arr| extract_node_network_map(arr).0)
        .unwrap_or_default();

    let enc = encode_seg(&node);
    send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/network"),
        &form,
        &req_session,
    )
    .await?;

    let snap = fetch_network_snapshot(&state, &req_session, &node, None).await?;
    if let Some(arr) = snap.get("data").and_then(|v| v.as_array()) {
        let (after_map, digest) = extract_node_network_map(arr);
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: node_network_target(&node),
            actor: req_session.session.username.clone(),
            operation: format!("Create Network Interface ({iface})"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(snap))
}

#[derive(Deserialize)]
struct NetworkUpdatePayload {
    digest: String,
    #[serde(rename = "type", default)]
    iface_type: Option<String>,
    #[serde(default)]
    cidr: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    cidr6: Option<String>,
    #[serde(default)]
    gateway6: Option<String>,
    #[serde(default)]
    autostart: Option<bool>,
    #[serde(default)]
    mtu: Option<u32>,
    #[serde(default)]
    bridge_ports: Option<String>,
    #[serde(default)]
    bridge_vlan_aware: Option<bool>,
    #[serde(default)]
    bridge_vids: Option<String>,
    #[serde(default)]
    slaves: Option<String>,
    #[serde(default)]
    bond_mode: Option<String>,
    #[serde(rename = "bond-primary", alias = "bond_primary", default)]
    bond_primary: Option<String>,
    #[serde(default)]
    bond_xmit_hash_policy: Option<String>,
    #[serde(rename = "vlan-id", alias = "vlan_id", default)]
    vlan_id: Option<u16>,
    #[serde(rename = "vlan-raw-device", alias = "vlan_raw_device", default)]
    vlan_raw_device: Option<String>,
    #[serde(default)]
    comments: Option<String>,
    #[serde(default)]
    delete: Option<String>,
    #[serde(default)]
    force: Option<bool>,
}

async fn handle_node_network_iface_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, iface)): Path<(String, String)>,
    Json(payload): Json<NetworkUpdatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&iface, "iface")?;
    let digest = payload.digest.trim();
    validate_sha1_digest(digest)?;

    // Connectivity guard: prevent breaking active management interface connectivity without force=true
    let current_snap = fetch_network_snapshot(&state, &req_session, &node, None).await?;
    let mgmt_ip = current_snap
        .get("management_ip")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let current_iface = current_snap
        .get("data")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|i| i.get("iface").and_then(|n| n.as_str()) == Some(iface.as_str()))
        });
    let is_mgmt_iface = mgmt_ip
        .as_deref()
        .is_some_and(|ip| current_iface.is_some_and(|i| iface_carries_ip(i, ip)));
    if is_mgmt_iface && !payload.force.unwrap_or(false) {
        let mut delete_keys = payload
            .delete
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim);
        if delete_keys.any(|k| {
            matches!(
                k,
                "cidr"
                    | "address"
                    | "cidr6"
                    | "address6"
                    | "gateway"
                    | "gateway6"
                    | "bridge_ports"
                    | "slaves"
            )
        }) {
            return Err(AppError::BadRequest(format!(
                "Refusing to delete critical connectivity properties on active management interface '{iface}' without force=true"
            )));
        }
        if let Some(ref next_cidr) = payload.cidr {
            let trimmed = next_cidr.trim();
            if trimmed.is_empty() {
                return Err(AppError::BadRequest(format!(
                    "Refusing to clear active management IP on '{iface}' without force=true (would break node connectivity)"
                )));
            }
            if let Some(ref ip) = mgmt_ip
                && trimmed.split('/').next() != Some(ip.as_str())
            {
                return Err(AppError::BadRequest(format!(
                    "Refusing to change active management IP on '{iface}' from '{ip}' to '{trimmed}' without force=true"
                )));
            }
        }
        let had_gateway = current_iface
            .and_then(|i| i.get("gateway"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        if had_gateway
            && payload
                .gateway
                .as_deref()
                .is_some_and(|g| g.trim().is_empty())
        {
            return Err(AppError::BadRequest(format!(
                "Refusing to clear default gateway on active management interface '{iface}' without force=true"
            )));
        }
        let had_ports = current_iface
            .and_then(|i| i.get("bridge_ports"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("none"));
        if had_ports
            && payload
                .bridge_ports
                .as_deref()
                .is_some_and(|p| p.trim().is_empty() || p.trim().eq_ignore_ascii_case("none"))
        {
            return Err(AppError::BadRequest(format!(
                "Refusing to clear bridge_ports uplink on active management bridge '{iface}' without force=true"
            )));
        }
        let had_slaves = current_iface
            .and_then(|i| i.get("slaves"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("none"));
        if had_slaves
            && payload
                .slaves
                .as_deref()
                .is_some_and(|s| s.trim().is_empty() || s.trim().eq_ignore_ascii_case("none"))
        {
            return Err(AppError::BadRequest(format!(
                "Refusing to clear bond slaves on active management interface '{iface}' without force=true"
            )));
        }
        if payload.autostart == Some(false) {
            return Err(AppError::BadRequest(format!(
                "Refusing to disable autostart on active management interface '{iface}' without force=true"
            )));
        }
    }

    let mut form = vec![("digest".into(), digest.to_string())];
    let mut delete_list: Vec<String> = payload
        .delete
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    if let Some(t) = payload
        .iface_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("type".into(), t.to_string()));
    } else if let Some(t) = current_iface
        .and_then(|i| i.get("type"))
        .and_then(|v| v.as_str())
    {
        form.push(("type".into(), t.to_string()));
    }
    if let Some(c) = payload.cidr {
        let t = c.trim();
        if t.is_empty() {
            if !delete_list.iter().any(|k| k == "cidr") {
                delete_list.push("cidr".to_string());
            }
        } else {
            validate_cidr(t)?;
            form.push(("cidr".into(), t.to_string()));
        }
    }
    if let Some(gw) = payload.gateway {
        let t = gw.trim();
        if t.is_empty() {
            if !delete_list.iter().any(|k| k == "gateway") {
                delete_list.push("gateway".to_string());
            }
        } else {
            validate_ip(t, "gateway")?;
            form.push(("gateway".into(), t.to_string()));
        }
    }
    if let Some(c6) = payload.cidr6 {
        let t = c6.trim();
        if t.is_empty() {
            if !delete_list.iter().any(|k| k == "cidr6") {
                delete_list.push("cidr6".to_string());
            }
        } else {
            validate_cidr(t)?;
            form.push(("cidr6".into(), t.to_string()));
        }
    }
    if let Some(gw6) = payload.gateway6 {
        let t = gw6.trim();
        if t.is_empty() {
            if !delete_list.iter().any(|k| k == "gateway6") {
                delete_list.push("gateway6".to_string());
            }
        } else {
            validate_ip(t, "gateway6")?;
            form.push(("gateway6".into(), t.to_string()));
        }
    }
    if let Some(auto) = payload.autostart {
        form.push(("autostart".into(), if auto { "1" } else { "0" }.into()));
    }
    if let Some(mtu) = payload.mtu {
        if !(576..=9216).contains(&mtu) {
            return Err(AppError::BadRequest(
                "MTU must be between 576 and 9216".to_string(),
            ));
        }
        form.push(("mtu".into(), mtu.to_string()));
    }
    if let Some(v) = payload.bridge_ports {
        form.push(("bridge_ports".into(), v.trim().to_string()));
    }
    if let Some(va) = payload.bridge_vlan_aware {
        form.push((
            "bridge_vlan_aware".into(),
            if va { "1" } else { "0" }.into(),
        ));
    }
    if let Some(v) = payload.bridge_vids {
        form.push(("bridge_vids".into(), v.trim().to_string()));
    }
    if let Some(v) = payload.slaves {
        form.push(("slaves".into(), v.trim().to_string()));
    }
    if let Some(v) = payload.bond_mode {
        form.push(("bond_mode".into(), v.trim().to_string()));
    }
    if let Some(v) = payload.bond_primary {
        form.push(("bond-primary".into(), v.trim().to_string()));
    }
    if let Some(v) = payload.bond_xmit_hash_policy {
        form.push(("bond_xmit_hash_policy".into(), v.trim().to_string()));
    }
    if let Some(vid) = payload.vlan_id {
        if !(1..=4094).contains(&vid) {
            return Err(AppError::BadRequest(
                "vlan-id must be between 1 and 4094".to_string(),
            ));
        }
        form.push(("vlan-id".into(), vid.to_string()));
    }
    if let Some(v) = payload.vlan_raw_device {
        form.push(("vlan-raw-device".into(), v.trim().to_string()));
    }
    if let Some(v) = payload.comments {
        form.push(("comments".into(), v.trim().to_string()));
    }
    if !delete_list.is_empty() {
        form.push(("delete".into(), delete_list.join(",")));
    }

    let before_map = current_snap
        .get("data")
        .and_then(|v| v.as_array())
        .map(|arr| extract_node_network_map(arr).0)
        .unwrap_or_default();

    let enc_node = encode_seg(&node);
    let enc_iface = encode_seg(&iface);
    send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc_node}/network/{enc_iface}"),
        &form,
        &req_session,
    )
    .await?;

    let snap = fetch_network_snapshot(&state, &req_session, &node, None).await?;
    if let Some(arr) = snap.get("data").and_then(|v| v.as_array()) {
        let (after_map, digest) = extract_node_network_map(arr);
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: node_network_target(&node),
            actor: req_session.session.username.clone(),
            operation: format!("Update Network Interface ({iface})"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(snap))
}

#[derive(Deserialize, Default)]
struct NetworkDeleteQuery {
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    force: Option<bool>,
}

async fn handle_node_network_iface_delete(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, iface)): Path<(String, String)>,
    Query(query): Query<NetworkDeleteQuery>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&iface, "iface")?;
    let body_parsed: NetworkDeleteQuery = if body.is_empty() {
        NetworkDeleteQuery::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::BadRequest("invalid JSON body".to_string()))?
    };
    let digest = query
        .digest
        .as_deref()
        .or(body_parsed.digest.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(d) = digest {
        validate_sha1_digest(d)?;
    }
    let force = query.force.or(body_parsed.force).unwrap_or(false);

    // Guard: never delete physical eth NICs, active management interface, or its uplink bond/vlan without force=true
    let current_snap = fetch_network_snapshot(&state, &req_session, &node, None).await?;
    let mgmt_ip = current_snap
        .get("management_ip")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let all_ifaces = current_snap
        .get("data")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if let Some(item) = all_ifaces
        .iter()
        .find(|i| i.get("iface").and_then(|n| n.as_str()) == Some(iface.as_str()))
    {
        if item.get("type").and_then(|v| v.as_str()) == Some("eth") {
            return Err(AppError::BadRequest(format!(
                "Physical interface '{iface}' cannot be deleted; edit it to clear IP/autostart instead"
            )));
        }
        let is_mgmt = mgmt_ip
            .as_deref()
            .is_some_and(|ip| iface_carries_ip(item, ip));
        if is_mgmt && !force {
            return Err(AppError::BadRequest(format!(
                "Refusing to delete active management interface '{iface}' carrying node IP without force=true"
            )));
        }
        if !force
            && let Some(ref ip) = mgmt_ip
            && let Some(owner) = iface_referenced_as_mgmt_uplink(all_ifaces, ip, &iface)
        {
            return Err(AppError::BadRequest(format!(
                "Refusing to delete interface '{iface}' because it is an uplink for active management interface '{owner}' without force=true"
            )));
        }
    }

    let before_map = extract_node_network_map(all_ifaces).0;

    let enc_node = encode_seg(&node);
    let enc_iface = encode_seg(&iface);
    let upstream = match digest {
        Some(d) => format!(
            "/api2/json/nodes/{enc_node}/network/{enc_iface}?digest={}",
            encode_seg(d)
        ),
        None => format!("/api2/json/nodes/{enc_node}/network/{enc_iface}"),
    };
    state
        .pve
        .proxy_pve_request(
            reqwest::Method::DELETE,
            &upstream,
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await
        .map_err(map_digest_conflict)?;

    let snap = fetch_network_snapshot(&state, &req_session, &node, None).await?;
    if let Some(arr) = snap.get("data").and_then(|v| v.as_array()) {
        let (after_map, post_digest) = extract_node_network_map(arr);
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: node_network_target(&node),
            actor: req_session.session.username.clone(),
            operation: format!("Delete Network Interface ({iface})"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: post_digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(snap))
}

#[derive(Deserialize, Default)]
struct NetworkApplyPayload {
    #[serde(default)]
    action: Option<String>,
}

async fn handle_node_network_apply_or_revert(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let payload: NetworkApplyPayload = if body.is_empty() {
        NetworkApplyPayload::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::BadRequest("invalid JSON body".to_string()))?
    };
    let action = payload
        .action
        .as_deref()
        .unwrap_or("apply")
        .trim()
        .to_ascii_lowercase();
    let enc = encode_seg(&node);

    match action.as_str() {
        "apply" => {
            let upid = send_form_pve(
                &state,
                reqwest::Method::PUT,
                &format!("/api2/json/nodes/{enc}/network"),
                &[],
                &req_session,
            )
            .await?;
            state.collector.notify_wake();
            let refreshed = fetch_network_snapshot(&state, &req_session, &node, None).await?;
            Ok(Json(sanitize_json_value(serde_json::json!({
                "data": {
                    "action": "apply",
                    "applied": true,
                    "upid": upid,
                    "network": refreshed
                }
            }))))
        }
        "revert" => {
            let before_map = fetch_network_snapshot(&state, &req_session, &node, None)
                .await
                .ok()
                .and_then(|s| s.get("data").and_then(|v| v.as_array()).cloned())
                .map(|arr| extract_node_network_map(&arr).0)
                .unwrap_or_default();
            state
                .pve
                .proxy_pve_request(
                    reqwest::Method::DELETE,
                    &format!("/api2/json/nodes/{enc}/network"),
                    None,
                    Vec::new(),
                    &req_session.upstream_auth,
                )
                .await?;
            state.collector.notify_wake();
            let refreshed = fetch_network_snapshot(&state, &req_session, &node, None).await?;
            if let Some(arr) = refreshed.get("data").and_then(|v| v.as_array()) {
                let (after_map, digest) = extract_node_network_map(arr);
                state.journal.record(RecordParams {
                    cluster_id: state.cluster_id.clone(),
                    target: node_network_target(&node),
                    actor: req_session.session.username.clone(),
                    operation: "Revert Pending Network Changes".to_string(),
                    before_raw: before_map,
                    after_raw: after_map,
                    forced_modified_keys: BTreeSet::new(),
                    digest,
                    rollback_of: None,
                    custom_rev_id: None,
                    custom_timestamp_ms: None,
                });
            }
            Ok(Json(sanitize_json_value(serde_json::json!({
                "data": {
                    "action": "revert",
                    "reverted": true,
                    "network": refreshed
                }
            }))))
        }
        _ => Err(AppError::BadRequest(
            "network action must be 'apply' or 'revert'".to_string(),
        )),
    }
}

async fn handle_node_network_revert(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let before_map = fetch_network_snapshot(&state, &req_session, &node, None)
        .await
        .ok()
        .and_then(|s| s.get("data").and_then(|v| v.as_array()).cloned())
        .map(|arr| extract_node_network_map(&arr).0)
        .unwrap_or_default();
    let enc = encode_seg(&node);
    state
        .pve
        .proxy_pve_request(
            reqwest::Method::DELETE,
            &format!("/api2/json/nodes/{enc}/network"),
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    let refreshed = fetch_network_snapshot(&state, &req_session, &node, None).await?;
    if let Some(arr) = refreshed.get("data").and_then(|v| v.as_array()) {
        let (after_map, digest) = extract_node_network_map(arr);
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: node_network_target(&node),
            actor: req_session.session.username.clone(),
            operation: "Revert Pending Network Changes".to_string(),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "action": "revert",
            "reverted": true,
            "network": refreshed
        }
    }))))
}

// ---------------------------------------------------------------------------
// 4. Disks, SMART, GPT/Wipe, LVM, LVM-Thin, Directory, ZFS & Ceph
// ---------------------------------------------------------------------------

async fn handle_node_disks_list(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let disks: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/disks/list"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": disks }),
    )))
}

#[derive(Deserialize)]
struct DiskSmartQuery {
    disk: String,
}

async fn handle_node_disks_smart(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Query(query): Query<DiskSmartQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_disk_devpath(&query.disk)?;
    let enc = encode_seg(&node);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!(
                "/api2/json/nodes/{enc}/disks/smart?disk={}",
                encode_seg(query.disk.trim())
            ),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize)]
struct DiskOpPayload {
    disk: String,
}

async fn handle_node_disks_initgpt(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<DiskOpPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_disk_devpath(&payload.disk)?;
    let enc = encode_seg(&node);
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/disks/initgpt"),
        &[("disk".into(), payload.disk.trim().to_string())],
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "disk": payload.disk.trim(), "upid": upid }
    }))))
}

async fn handle_node_disks_wipe(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<DiskOpPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_disk_devpath(&payload.disk)?;
    let enc = encode_seg(&node);
    let upid = send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc}/disks/wipedisk"),
        &[("disk".into(), payload.disk.trim().to_string())],
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "disk": payload.disk.trim(), "upid": upid }
    }))))
}

async fn handle_node_disks_lvm_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/disks/lvm"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize)]
struct LocalDiskStorageCreatePayload {
    name: String,
    device: String,
    #[serde(default)]
    filesystem: Option<String>,
    #[serde(default)]
    add_storage: Option<bool>,
}

async fn handle_node_disks_lvm_post(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<LocalDiskStorageCreatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_pool_name(&payload.name, "LVM VG name")?;
    validate_disk_devpath(&payload.device)?;
    let enc = encode_seg(&node);
    let form = vec![
        ("name".into(), payload.name.trim().to_string()),
        ("device".into(), payload.device.trim().to_string()),
        (
            "add_storage".into(),
            if payload.add_storage.unwrap_or(true) {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
    ];
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/disks/lvm"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "name": payload.name.trim(), "upid": upid }
    }))))
}

async fn handle_node_disks_lvmthin_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/disks/lvmthin"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

async fn handle_node_disks_lvmthin_post(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<LocalDiskStorageCreatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_pool_name(&payload.name, "LVM-Thin name")?;
    validate_disk_devpath(&payload.device)?;
    let enc = encode_seg(&node);
    let form = vec![
        ("name".into(), payload.name.trim().to_string()),
        ("device".into(), payload.device.trim().to_string()),
        (
            "add_storage".into(),
            if payload.add_storage.unwrap_or(true) {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
    ];
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/disks/lvmthin"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "name": payload.name.trim(), "upid": upid }
    }))))
}

async fn handle_node_disks_dir_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/disks/directory"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

async fn handle_node_disks_dir_post(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<LocalDiskStorageCreatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_pool_name(&payload.name, "directory name")?;
    validate_disk_devpath(&payload.device)?;
    let fs = payload
        .filesystem
        .as_deref()
        .unwrap_or("ext4")
        .trim()
        .to_ascii_lowercase();
    if fs != "ext4" && fs != "xfs" {
        return Err(AppError::BadRequest(
            "filesystem must be 'ext4' or 'xfs'".to_string(),
        ));
    }
    let enc = encode_seg(&node);
    let form = vec![
        ("name".into(), payload.name.trim().to_string()),
        ("device".into(), payload.device.trim().to_string()),
        ("filesystem".into(), fs),
        (
            "add_storage".into(),
            if payload.add_storage.unwrap_or(true) {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
    ];
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/disks/directory"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "name": payload.name.trim(), "upid": upid }
    }))))
}

async fn handle_node_disks_zfs_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let pools: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/disks/zfs"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": pools }),
    )))
}

#[derive(Deserialize)]
struct ZfsCreatePayload {
    name: String,
    raidlevel: String,
    devices: Vec<String>,
    #[serde(default)]
    compression: Option<String>,
    #[serde(default)]
    ashift: Option<u32>,
    #[serde(default)]
    add_storage: Option<bool>,
}

async fn handle_node_disks_zfs_post(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<ZfsCreatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_pool_name(&payload.name, "ZFS pool name")?;
    let raid = payload.raidlevel.trim().to_ascii_lowercase();
    let min_devs = match raid.as_str() {
        "single" => 1,
        "mirror" => 2,
        "raidz" => 3,
        "raid10" | "raidz2" => 4,
        "raidz3" => 5,
        _ => {
            return Err(AppError::BadRequest(
                "raidlevel must be single, mirror, raid10, raidz, raidz2, or raidz3".to_string(),
            ));
        }
    };
    if payload.devices.len() < min_devs
        || (raid == "raid10" && !payload.devices.len().is_multiple_of(2))
    {
        return Err(AppError::BadRequest(format!(
            "raidlevel '{raid}' requires at least {min_devs} unused disks"
        )));
    }
    let mut clean_devs = Vec::with_capacity(payload.devices.len());
    for d in &payload.devices {
        validate_disk_devpath(d)?;
        clean_devs.push(d.trim().to_string());
    }
    let compression = payload
        .compression
        .as_deref()
        .unwrap_or("lz4")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        compression.as_str(),
        "on" | "off" | "lz4" | "lzjb" | "gzip" | "zstd"
    ) {
        return Err(AppError::BadRequest(
            "unsupported ZFS compression algorithm".to_string(),
        ));
    }
    let ashift = payload.ashift.unwrap_or(12);
    if !(9..=16).contains(&ashift) {
        return Err(AppError::BadRequest(
            "ashift must be between 9 and 16".to_string(),
        ));
    }

    let enc = encode_seg(&node);
    let form = vec![
        ("name".into(), payload.name.trim().to_string()),
        ("raidlevel".into(), raid),
        ("devices".into(), clean_devs.join(",")),
        ("compression".into(), compression),
        ("ashift".into(), ashift.to_string()),
        (
            "add_storage".into(),
            if payload.add_storage.unwrap_or(true) {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
    ];
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/disks/zfs"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "name": payload.name.trim(), "upid": upid }
    }))))
}

async fn handle_node_disks_zfs_detail(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, name)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&name, "pool name")?;
    let enc_node = encode_seg(&node);
    let enc_name = encode_seg(&name);
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/disks/zfs/{enc_name}"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

async fn handle_node_disks_zfs_scrub(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, name)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&name, "pool name")?;
    let enc_node = encode_seg(&node);
    let enc_name = encode_seg(&name);
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc_node}/disks/zfs/{enc_name}/scrub"),
        &[],
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "name": name, "upid": upid }
    }))))
}

fn flatten_ceph_osds(raw: &serde_json::Value) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    fn walk(
        node: &serde_json::Value,
        current_host: Option<&str>,
        out: &mut Vec<serde_json::Value>,
    ) {
        if let Some(arr) = node.as_array() {
            for item in arr {
                walk(item, current_host, out);
            }
            return;
        }
        let Some(obj) = node.as_object() else {
            return;
        };
        let ntype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let next_host = if ntype == "host" {
            obj.get("name").and_then(|v| v.as_str())
        } else {
            current_host
        };
        if ntype == "osd" {
            let mut cloned = obj.clone();
            if !cloned.contains_key("host")
                && let Some(h) = next_host
            {
                cloned.insert("host".into(), serde_json::Value::String(h.to_string()));
            }
            out.push(serde_json::Value::Object(cloned));
        }
        if let Some(root) = obj.get("root") {
            walk(root, next_host, out);
        }
        if let Some(children) = obj.get("children") {
            walk(children, next_host, out);
        }
    }
    walk(raw, None, &mut out);
    out
}

fn is_ceph_uninitialized(err: &AppError) -> bool {
    matches!(
        err,
        AppError::UpstreamStatus { status, .. } if matches!(status.as_u16(), 404 | 500 | 501)
    )
}

async fn handle_ceph_overview(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let status = match state
        .pve
        .get_json::<serde_json::Value>(
            &format!("/api2/json/nodes/{enc}/ceph/status"),
            &req_session.upstream_auth,
        )
        .await
    {
        Ok(s) => s,
        Err(ref e) if is_ceph_uninitialized(e) => {
            return Ok(Json(serde_json::json!({
                "data": {
                    "initialized": false,
                    "status": null,
                    "osds": [],
                    "monitors": [],
                    "pools": []
                }
            })));
        }
        Err(e) => return Err(e),
    };
    let osd_raw = state
        .pve
        .get_json::<serde_json::Value>(
            &format!("/api2/json/nodes/{enc}/ceph/osd"),
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let osds = flatten_ceph_osds(&osd_raw);
    let monitors: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/ceph/mon"),
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let pools: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/ceph/pool"),
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();

    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "initialized": true,
            "status": status,
            "osds": osds,
            "monitors": monitors,
            "pools": pools
        }
    }))))
}

async fn handle_ceph_section(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, section)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    if !matches!(section.as_str(), "status" | "osd" | "mon" | "pool") {
        return Err(AppError::BadRequest(
            "ceph section must be status, osd, mon, or pool".to_string(),
        ));
    }
    let enc = encode_seg(&node);
    match state
        .pve
        .get_json::<serde_json::Value>(
            &format!("/api2/json/nodes/{enc}/ceph/{section}"),
            &req_session.upstream_auth,
        )
        .await
    {
        Ok(data) => Ok(Json(sanitize_json_value(serde_json::json!({
            "data": data,
            "initialized": true
        })))),
        Err(ref e) if is_ceph_uninitialized(e) => Ok(Json(serde_json::json!({
            "data": null,
            "initialized": false
        }))),
        Err(e) => Err(e),
    }
}

#[derive(Deserialize)]
struct CephPoolCreatePayload {
    name: String,
    #[serde(default)]
    pg_num: Option<u32>,
    #[serde(default)]
    size: Option<u8>,
    #[serde(default)]
    min_size: Option<u8>,
    #[serde(default)]
    add_storages: Option<bool>,
}

async fn handle_ceph_pool_create(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<CephPoolCreatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let name = payload.name.trim();
    validate_segment(name, "Ceph pool name")?;
    let mut form = vec![("name".to_string(), name.to_string())];
    if let Some(pg) = payload.pg_num {
        if !(8..=4096).contains(&pg) {
            return Err(AppError::BadRequest(
                "pg_num must be between 8 and 4096".to_string(),
            ));
        }
        form.push(("pg_num".to_string(), pg.to_string()));
    }
    if let Some(size) = payload.size {
        if !(1..=7).contains(&size) {
            return Err(AppError::BadRequest(
                "pool size must be between 1 and 7".to_string(),
            ));
        }
        form.push(("size".to_string(), size.to_string()));
    }
    if let Some(min_size) = payload.min_size {
        if !(1..=7).contains(&min_size) {
            return Err(AppError::BadRequest(
                "min_size must be between 1 and 7".to_string(),
            ));
        }
        form.push(("min_size".to_string(), min_size.to_string()));
    }
    if let Some(add_st) = payload.add_storages {
        form.push((
            "add_storages".to_string(),
            if add_st { "1" } else { "0" }.to_string(),
        ));
    }
    let enc = encode_seg(&node);
    let data = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/ceph/pool"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize)]
struct CephPoolUpdatePayload {
    #[serde(default)]
    pg_num: Option<u32>,
    #[serde(default)]
    size: Option<u8>,
    #[serde(default)]
    min_size: Option<u8>,
}

async fn handle_ceph_pool_update(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, name)): Path<(String, String)>,
    Json(payload): Json<CephPoolUpdatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&name, "Ceph pool name")?;
    if let (Some(sz), Some(msz)) = (payload.size, payload.min_size)
        && msz > sz
    {
        return Err(AppError::BadRequest(
            "min_size cannot exceed pool size".to_string(),
        ));
    }
    let mut form = Vec::new();
    if let Some(pg) = payload.pg_num {
        if !(8..=4096).contains(&pg) {
            return Err(AppError::BadRequest(
                "pg_num must be between 8 and 4096".to_string(),
            ));
        }
        form.push(("pg_num".to_string(), pg.to_string()));
    }
    if let Some(size) = payload.size {
        if !(1..=7).contains(&size) {
            return Err(AppError::BadRequest(
                "pool size must be between 1 and 7".to_string(),
            ));
        }
        form.push(("size".to_string(), size.to_string()));
    }
    if let Some(min_size) = payload.min_size {
        if !(1..=7).contains(&min_size) {
            return Err(AppError::BadRequest(
                "min_size must be between 1 and 7".to_string(),
            ));
        }
        form.push(("min_size".to_string(), min_size.to_string()));
    }
    if form.is_empty() {
        return Err(AppError::BadRequest(
            "specify at least one of size, min_size, or pg_num".to_string(),
        ));
    }
    let enc_node = encode_seg(&node);
    let enc_name = encode_seg(&name);
    let data = send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc_node}/ceph/pool/{enc_name}"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

async fn handle_ceph_pool_delete(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, name)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&name, "Ceph pool name")?;
    let enc_node = encode_seg(&node);
    let enc_name = encode_seg(&name);
    let data = state
        .pve
        .proxy_pve_request(
            reqwest::Method::DELETE,
            &format!("/api2/json/nodes/{enc_node}/ceph/pool/{enc_name}?remove_storages=1"),
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(data))
}

#[derive(Deserialize)]
struct CephOsdCreatePayload {
    dev: String,
    #[serde(default, alias = "crush-device-class")]
    device_class: Option<String>,
}

async fn handle_ceph_osd_create(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<CephOsdCreatePayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_disk_devpath(&payload.dev)?;
    let mut form = vec![("dev".to_string(), payload.dev.trim().to_string())];
    if let Some(cls) = payload
        .device_class
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_segment(cls, "device_class")?;
        form.push(("crush-device-class".to_string(), cls.to_string()));
    }
    let enc_node = encode_seg(&node);
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc_node}/ceph/osd"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": { "upid": upid, "dev": payload.dev.trim() } }),
    )))
}

async fn handle_ceph_osd_delete(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, osdid)): Path<(String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    let data = state
        .pve
        .proxy_pve_request(
            reqwest::Method::DELETE,
            &format!("/api2/json/nodes/{enc_node}/ceph/osd/{osdid}?cleanup=1"),
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(data)))
}

async fn handle_ceph_osd_action(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path((node, osdid, action)): Path<(String, u32, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    if !matches!(
        action.as_str(),
        "in" | "out" | "up" | "down" | "scrub" | "deep-scrub"
    ) {
        return Err(AppError::BadRequest(
            "Ceph OSD action must be one of: in, out, up, down, scrub, deep-scrub".to_string(),
        ));
    }
    let enc_node = encode_seg(&node);
    let data = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc_node}/ceph/osd/{osdid}/{action}"),
        &[],
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

// ---------------------------------------------------------------------------
// 5. APT Updates & 1-Click Repo Switcher (Zero Subscription Nag)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RepoAnalysis {
    pve_profile: String,
    ceph_mode: String,
    ceph_codename: String,
    pve_ent_entries: Vec<(String, usize, bool)>,
    pve_nosub_entries: Vec<(String, usize, bool)>,
    ceph_ent_entries: Vec<(String, usize, bool)>,
    ceph_nosub_entries: Vec<(String, usize, bool)>,
}

fn analyze_apt_repos(raw: &serde_json::Value) -> RepoAnalysis {
    let mut ceph_codename = "squid".to_string();
    if let Some(std_repos) = raw.get("standard-repos").and_then(|v| v.as_array()) {
        for r in std_repos {
            if let Some(handle) = r.get("handle").and_then(|v| v.as_str())
                && let Some(rest) = handle.strip_prefix("ceph-")
                && let Some(cn) = rest
                    .strip_suffix("-no-subscription")
                    .or_else(|| rest.strip_suffix("-enterprise"))
                && !cn.is_empty()
            {
                ceph_codename = cn.to_string();
                break;
            }
        }
    }

    let mut pve_ent = Vec::new();
    let mut pve_nosub = Vec::new();
    let mut ceph_ent = Vec::new();
    let mut ceph_nosub = Vec::new();

    if let Some(files) = raw.get("files").and_then(|v| v.as_array()) {
        for f in files {
            let path = f.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let Some(repos) = f.get("repositories").and_then(|v| v.as_array()) else {
                continue;
            };
            for (idx, repo) in repos.iter().enumerate() {
                let enabled = match repo.get("Enabled") {
                    Some(serde_json::Value::Bool(b)) => *b,
                    Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(1) != 0,
                    Some(serde_json::Value::String(s)) => !matches!(
                        s.trim().to_ascii_lowercase().as_str(),
                        "0" | "false" | "no" | "off"
                    ),
                    _ => true,
                };
                let uris: Vec<&str> = repo
                    .get("URIs")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                let comps: Vec<&str> = repo
                    .get("Components")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();

                let is_pve_uri = uris.iter().any(|u| u.contains("/debian/pve"));
                let is_ceph_uri = uris.iter().any(|u| u.contains("/debian/ceph-"));
                if is_pve_uri && comps.contains(&"pve-enterprise") {
                    pve_ent.push((path.to_string(), idx, enabled));
                } else if is_pve_uri && comps.contains(&"pve-no-subscription") {
                    pve_nosub.push((path.to_string(), idx, enabled));
                } else if is_ceph_uri && comps.contains(&"enterprise") {
                    ceph_ent.push((path.to_string(), idx, enabled));
                } else if is_ceph_uri && comps.contains(&"no-subscription") {
                    ceph_nosub.push((path.to_string(), idx, enabled));
                }
            }
        }
    }

    let ent_on = pve_ent.iter().any(|(_, _, en)| *en);
    let nosub_on = pve_nosub.iter().any(|(_, _, en)| *en);
    let pve_profile = match (ent_on, nosub_on) {
        (true, false) => "enterprise",
        (false, true) => "no-subscription",
        (true, true) => "both",
        (false, false) => "none",
    }
    .to_string();

    let ceph_ent_on = ceph_ent.iter().any(|(_, _, en)| *en);
    let ceph_nosub_on = ceph_nosub.iter().any(|(_, _, en)| *en);
    let ceph_mode = match (ceph_ent_on, ceph_nosub_on) {
        (true, false) => "enterprise",
        (false, true) => "no-subscription",
        (true, true) => "both",
        (false, false) => "disabled",
    }
    .to_string();

    RepoAnalysis {
        pve_profile,
        ceph_mode,
        ceph_codename,
        pve_ent_entries: pve_ent,
        pve_nosub_entries: pve_nosub,
        ceph_ent_entries: ceph_ent,
        ceph_nosub_entries: ceph_nosub,
    }
}

async fn fetch_apt_repos_enriched(
    state: &NodeState,
    req_session: &RequireSession,
    node: &str,
) -> Result<(serde_json::Value, RepoAnalysis), AppError> {
    let enc = encode_seg(node);
    let raw: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/apt/repositories"),
            &req_session.upstream_auth,
        )
        .await?;
    let analysis = analyze_apt_repos(&raw);
    let payload = sanitize_json_value(serde_json::json!({
        "data": {
            "digest": raw.get("digest").cloned().unwrap_or(serde_json::Value::Null),
            "files": raw.get("files").cloned().unwrap_or_else(|| serde_json::json!([])),
            "standard_repos": raw.get("standard-repos").cloned().unwrap_or_else(|| serde_json::json!([])),
            "pve_profile": analysis.pve_profile,
            "ceph_mode": analysis.ceph_mode,
            "ceph_codename": analysis.ceph_codename
        }
    }));
    Ok((payload, analysis))
}

async fn handle_apt_repos_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let (payload, _) = fetch_apt_repos_enriched(&state, &req_session, &node).await?;
    Ok(Json(payload))
}

#[derive(Deserialize)]
struct AptReposPutPayload {
    #[serde(default)]
    pve_repo: Option<String>,
    #[serde(default)]
    ceph_repo: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    index: Option<usize>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_apt_repos_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<AptReposPutPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let repos_url = format!("/api2/json/nodes/{enc}/apt/repositories");

    if let Some(d) = payload
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
    }

    // Mode 1: Direct single-entry toggle
    if let (Some(path), Some(index), Some(enabled)) =
        (payload.path.as_deref(), payload.index, payload.enabled)
    {
        let mut form = vec![
            ("path".into(), path.to_string()),
            ("index".into(), index.to_string()),
            ("enabled".into(), if enabled { "1" } else { "0" }.into()),
        ];
        if let Some(d) = payload
            .digest
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            form.push(("digest".into(), d.to_string()));
        }
        send_form_pve(
            &state,
            reqwest::Method::POST,
            &repos_url,
            &form,
            &req_session,
        )
        .await?;
        let (updated, _) = fetch_apt_repos_enriched(&state, &req_session, &node).await?;
        return Ok(Json(updated));
    }

    // Mode 2: 1-Click Repository Profile Switcher (Enterprise <-> No-Subscription <-> Ceph)
    let pve_repo = payload
        .pve_repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let ceph_repo = payload
        .ceph_repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if pve_repo.is_none() && ceph_repo.is_none() {
        return Err(AppError::BadRequest(
            "provide pve_repo/ceph_repo profile or (path, index, enabled) entry toggle".to_string(),
        ));
    }
    if let Some(ref p) = pve_repo
        && !matches!(p.as_str(), "enterprise" | "no-subscription")
    {
        return Err(AppError::BadRequest(
            "pve_repo must be 'enterprise' or 'no-subscription'".to_string(),
        ));
    }
    if let Some(ref c) = ceph_repo
        && !matches!(c.as_str(), "disabled" | "enterprise" | "no-subscription")
    {
        return Err(AppError::BadRequest(
            "ceph_repo must be 'disabled', 'enterprise', or 'no-subscription'".to_string(),
        ));
    }

    let (initial, mut analysis) = fetch_apt_repos_enriched(&state, &req_session, &node).await?;
    let mut current_digest = initial["data"]["digest"].as_str().unwrap_or("").to_string();
    if let Some(provided) = payload
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !current_digest.is_empty()
        && provided != current_digest
    {
        return Err(AppError::Conflict(
            "APT repository configuration changed concurrently (SHA1 digest mismatch)".to_string(),
        ));
    }

    // Ensure required standard repos exist first
    let mut handles_to_add = Vec::new();
    if pve_repo.as_deref() == Some("no-subscription") && analysis.pve_nosub_entries.is_empty() {
        handles_to_add.push("no-subscription".to_string());
    } else if pve_repo.as_deref() == Some("enterprise") && analysis.pve_ent_entries.is_empty() {
        handles_to_add.push("enterprise".to_string());
    }
    if ceph_repo.as_deref() == Some("no-subscription") && analysis.ceph_nosub_entries.is_empty() {
        handles_to_add.push(format!("ceph-{}-no-subscription", analysis.ceph_codename));
    } else if ceph_repo.as_deref() == Some("enterprise") && analysis.ceph_ent_entries.is_empty() {
        handles_to_add.push(format!("ceph-{}-enterprise", analysis.ceph_codename));
    }

    for handle in handles_to_add {
        let mut form = vec![("handle".into(), handle)];
        if !current_digest.is_empty() {
            form.push(("digest".into(), current_digest.clone()));
        }
        send_form_pve(
            &state,
            reqwest::Method::PUT,
            &repos_url,
            &form,
            &req_session,
        )
        .await?;
        let (reloaded, next_analysis) =
            fetch_apt_repos_enriched(&state, &req_session, &node).await?;
        current_digest = reloaded["data"]["digest"]
            .as_str()
            .unwrap_or("")
            .to_string();
        analysis = next_analysis;
    }

    // Build exact enable/disable changes
    let mut toggles: Vec<(String, usize, bool)> = Vec::new();
    if let Some(ref p) = pve_repo {
        let want_ent = p == "enterprise";
        for (path, idx, cur) in &analysis.pve_ent_entries {
            if *cur != want_ent {
                toggles.push((path.clone(), *idx, want_ent));
            }
        }
        for (path, idx, cur) in &analysis.pve_nosub_entries {
            if *cur != !want_ent {
                toggles.push((path.clone(), *idx, !want_ent));
            }
        }
    }
    if let Some(ref c) = ceph_repo {
        let want_ent = c == "enterprise";
        let want_nosub = c == "no-subscription";
        for (path, idx, cur) in &analysis.ceph_ent_entries {
            if *cur != want_ent {
                toggles.push((path.clone(), *idx, want_ent));
            }
        }
        for (path, idx, cur) in &analysis.ceph_nosub_entries {
            if *cur != want_nosub {
                toggles.push((path.clone(), *idx, want_nosub));
            }
        }
    }

    for (path, idx, enabled) in toggles {
        let mut form = vec![
            ("path".into(), path),
            ("index".into(), idx.to_string()),
            ("enabled".into(), if enabled { "1" } else { "0" }.into()),
        ];
        if !current_digest.is_empty() {
            form.push(("digest".into(), current_digest.clone()));
        }
        send_form_pve(
            &state,
            reqwest::Method::POST,
            &repos_url,
            &form,
            &req_session,
        )
        .await?;
        let (reloaded, _) = fetch_apt_repos_enriched(&state, &req_session, &node).await?;
        current_digest = reloaded["data"]["digest"]
            .as_str()
            .unwrap_or("")
            .to_string();
    }

    let (final_payload, _) = fetch_apt_repos_enriched(&state, &req_session, &node).await?;
    Ok(Json(final_payload))
}

async fn handle_apt_update(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/apt/update"),
        &[("notify".into(), "0".into()), ("quiet".into(), "0".into())],
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "node": node, "upid": upid }
    }))))
}

async fn handle_apt_packages(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let pkgs: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/apt/update"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": pkgs }),
    )))
}

async fn handle_apt_versions(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let vers: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/apt/versions"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": vers }),
    )))
}

async fn handle_apt_upgrade(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    match send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/apt/upgrade"),
        &[],
        &req_session,
    )
    .await
    {
        Ok(upid) => {
            state.collector.notify_wake();
            Ok(Json(sanitize_json_value(serde_json::json!({
                "data": {
                    "node": node,
                    "mode": "task",
                    "upid": upid,
                    "shell_command": "pveupgrade"
                }
            }))))
        }
        Err(AppError::UpstreamStatus { status, .. })
            if matches!(status.as_u16(), 404 | 405 | 501) =>
        {
            Ok(Json(serde_json::json!({
                "data": {
                    "node": node,
                    "mode": "console",
                    "upid": null,
                    "shell_tab": "shell",
                    "shell_command": "pveupgrade"
                }
            })))
        }
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// 6. Certificates (Custom PEM Validation + ACME Let's Encrypt Order / Renew)
// ---------------------------------------------------------------------------

fn validate_pem_cert_and_key(certs_pem: &str, key_pem: &str) -> Result<usize, AppError> {
    let mut cert_reader = BufReader::new(certs_pem.as_bytes());
    let mut cert_count = 0usize;
    for item in rustls_pemfile::certs(&mut cert_reader) {
        let der = item.map_err(|_| {
            AppError::BadRequest(
                "Invalid PEM certificate chain: malformed CERTIFICATE block".to_string(),
            )
        })?;
        if der.is_empty() {
            return Err(AppError::BadRequest(
                "Invalid PEM certificate chain: empty certificate DER".to_string(),
            ));
        }
        cert_count += 1;
    }
    if cert_count == 0 {
        return Err(AppError::BadRequest(
            "Certificate PEM must contain at least one valid 'BEGIN CERTIFICATE' block".to_string(),
        ));
    }

    let mut key_reader = BufReader::new(key_pem.as_bytes());
    let parsed_key = rustls_pemfile::private_key(&mut key_reader).map_err(|_| {
        AppError::BadRequest(
            "Invalid private key PEM: failed to parse PKCS#8, RSA, or EC private key".to_string(),
        )
    })?;
    if parsed_key.is_none() {
        return Err(AppError::BadRequest(
            "Private key PEM is required and must contain a valid PRIVATE KEY block".to_string(),
        ));
    }
    Ok(cert_count)
}

async fn handle_certs_get(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    let certs: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/certificates/info"),
            &req_session.upstream_auth,
        )
        .await?;
    let config: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc}/config"),
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let accounts: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/acme/account",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let plugins: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/acme/plugins",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "data": {
            "certificates": sanitize_json_value(serde_json::Value::Array(certs)),
            "acme_config": sanitize_json_value(serde_json::json!({
                "acme": config.get("acme").cloned().unwrap_or(serde_json::Value::Null),
                "acmedomain0": config.get("acmedomain0").cloned().unwrap_or(serde_json::Value::Null),
                "digest": config.get("digest").cloned().unwrap_or(serde_json::Value::Null)
            })),
            "acme_accounts": sanitize_json_value(serde_json::Value::Array(accounts)),
            "acme_plugins": strip_acme_plugin_secrets(serde_json::Value::Array(plugins))
        }
    })))
}

#[derive(Deserialize)]
struct CustomCertUploadPayload {
    certificates: String,
    key: String,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    restart: Option<bool>,
}

async fn handle_certs_custom_upload(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<CustomCertUploadPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let chain_len = validate_pem_cert_and_key(&payload.certificates, &payload.key)?;
    let enc = encode_seg(&node);
    let form = vec![
        (
            "certificates".into(),
            payload.certificates.trim().to_string(),
        ),
        ("key".into(), payload.key.trim().to_string()),
        (
            "force".into(),
            if payload.force.unwrap_or(true) {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
        (
            "restart".into(),
            if payload.restart.unwrap_or(true) {
                "1"
            } else {
                "0"
            }
            .into(),
        ),
    ];
    let cert_info = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/certificates/custom"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "certificate": cert_info,
            "chain_length": chain_len
        }
    }))))
}

async fn handle_certs_custom_delete(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc = encode_seg(&node);
    state
        .pve
        .proxy_pve_request(
            reqwest::Method::DELETE,
            &format!("/api2/json/nodes/{enc}/certificates/custom?restart=1"),
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": { "removed": true } })))
}

#[derive(Deserialize)]
struct AcmeAccountRegisterPayload {
    #[serde(default)]
    name: Option<String>,
    contact: String,
    #[serde(default)]
    directory: Option<String>,
    #[serde(default)]
    tos_accepted: Option<bool>,
}

async fn handle_acme_account_register(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<AcmeAccountRegisterPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let contact = payload.contact.trim();
    if contact.is_empty() || !contact.contains('@') {
        return Err(AppError::BadRequest(
            "valid contact email address is required for ACME registration".to_string(),
        ));
    }
    if !payload.tos_accepted.unwrap_or(true) {
        return Err(AppError::BadRequest(
            "ACME Terms of Service must be accepted".to_string(),
        ));
    }
    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    validate_segment(name, "ACME account name")?;
    let directory = payload
        .directory
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://acme-v02.api.letsencrypt.org/directory");
    if !directory.starts_with("https://") {
        return Err(AppError::BadRequest(
            "ACME directory URL must start with https://".to_string(),
        ));
    }
    let form = vec![
        ("name".into(), name.to_string()),
        ("contact".into(), contact.to_string()),
        ("directory".into(), directory.to_string()),
        (
            "tos_url".into(),
            "https://letsencrypt.org/documents/LE-SA-v1.4-April-3-2024.pdf".into(),
        ),
    ];
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/acme/account",
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "name": name, "upid": upid }
    }))))
}

#[derive(Deserialize)]
struct AcmeConfigPutPayload {
    #[serde(default)]
    account: Option<String>,
    domain: String,
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_acme_config_put(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<AcmeConfigPutPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let domain = payload.domain.trim();
    validate_hostname(domain)?;
    let account = payload
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    validate_segment(account, "ACME account")?;
    let plugin = payload
        .plugin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("standalone");
    validate_segment(plugin, "ACME plugin")?;

    let enc = encode_seg(&node);
    let mut form = vec![
        ("acme".into(), format!("account={account}")),
        ("acmedomain0".into(), format!("{domain},plugin={plugin}")),
    ];
    if let Some(d) = payload
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".into(), d.to_string()));
    } else if let Ok(cfg) = state
        .pve
        .get_json::<serde_json::Value>(
            &format!("/api2/json/nodes/{enc}/config"),
            &req_session.upstream_auth,
        )
        .await
        && let Some(d) = cfg
            .get("digest")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    {
        form.push(("digest".into(), d.to_string()));
    }
    let data = send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc}/config"),
        &form,
        &req_session,
    )
    .await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": data }),
    )))
}

#[derive(Deserialize, Default)]
struct AcmeForcePayload {
    #[serde(default)]
    force: Option<bool>,
}

async fn handle_acme_order(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let payload: AcmeForcePayload = if body.is_empty() {
        AcmeForcePayload::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::BadRequest("invalid JSON body".to_string()))?
    };
    let enc = encode_seg(&node);
    let form = vec![(
        "force".into(),
        if payload.force.unwrap_or(false) {
            "1"
        } else {
            "0"
        }
        .into(),
    )];
    let upid = send_form_pve(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc}/certificates/acme/certificate"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "node": node, "action": "order", "upid": upid }
    }))))
}

async fn handle_acme_renew(
    State(state): State<NodeState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let payload: AcmeForcePayload = if body.is_empty() {
        AcmeForcePayload::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::BadRequest("invalid JSON body".to_string()))?
    };
    let enc = encode_seg(&node);
    let form = vec![(
        "force".into(),
        if payload.force.unwrap_or(false) {
            "1"
        } else {
            "0"
        }
        .into(),
    )];
    let upid = send_form_pve(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc}/certificates/acme/certificate"),
        &form,
        &req_session,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": { "node": node, "action": "renew", "upid": upid }
    }))))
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
    use crate::routes::storage::{StorageState, storage_router};
    use clap::Parser;
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::net::TcpListener;

    // Valid synthetic DER-encoded PEM blocks (non-empty DER wrapped in standard PEM headers)
    // suitable for exercising rustls_pemfile::certs() and rustls_pemfile::private_key().
    const TEST_VALID_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn0testCertDerPayload\n-----END CERTIFICATE-----\n";
    const TEST_VALID_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAuSuperSecretKey1\n-----END PRIVATE KEY-----\n";

    struct NodeTestHarness {
        _cluster: MockPveCluster,
        base_url: String,
        http: reqwest::Client,
        server_handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for NodeTestHarness {
        fn drop(&mut self) {
            self.server_handle.abort();
        }
    }

    async fn spawn_node_harness(version: MockVersionConfig) -> NodeTestHarness {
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
        let mut caps = PveCapabilities::from_version(parsed_ver);
        caps.has_ceph = version.has_ceph;
        caps.has_sdn = version.has_sdn;
        caps.has_ha = version.has_ha;
        let capabilities = Arc::new(RwLock::new(Some(caps)));

        let auth = AuthManager::new(&cfg, Arc::clone(&pve), Arc::clone(&capabilities));
        let collector =
            ClusterCollector::new(Arc::clone(&pve), Arc::clone(&auth), Duration::from_secs(60));

        let node_state = NodeState {
            cluster_id: "prod-dc1".to_string(),
            is_mock: true,
            journal: RevisionJournal::new(),
            pve: Arc::clone(&pve),
            auth: Arc::clone(&auth),
            collector: Arc::clone(&collector),
            capabilities: Arc::clone(&capabilities),
        };
        let storage_state = StorageState::new(
            Arc::clone(&pve),
            Arc::clone(&auth),
            Arc::clone(&collector),
            Arc::clone(&capabilities),
        );

        let app = Router::new()
            .merge(auth_router().with_state(auth))
            .merge(node_router().with_state(node_state))
            .merge(storage_router().with_state(storage_state));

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
        NodeTestHarness {
            _cluster: cluster,
            base_url: format!("http://{addr}"),
            http,
            server_handle,
        }
    }

    async fn login_root(h: &NodeTestHarness) -> (String, String) {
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
        (format!("{SESSION_COOKIE_NAME}={sid}"), csrf)
    }

    #[tokio::test]
    async fn network_crud_pending_diff_digest_connectivity_guard_revert_and_apply() {
        let h = spawn_node_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        let init: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let digest1 = init["digest"].as_str().unwrap().to_string();
        assert_eq!(digest1.len(), 40);
        assert_eq!(init["has_pending"], false);

        // Stage vmbr20, bond0, and vlan20
        let created: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "iface": "vmbr20",
                "type": "bridge",
                "cidr": "10.99.0.1/24",
                "bridge_ports": "eno3",
                "bridge_vlan_aware": true,
                "comments": "App VLAN Bridge",
                "digest": digest1
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created["has_pending"], true);
        let diff = created["changes"].as_str().unwrap();
        assert!(diff.contains("--- /etc/network/interfaces"));
        assert!(diff.contains("+++ /etc/network/interfaces.new"));
        assert!(diff.contains("+auto vmbr20"));
        assert!(diff.contains("+\taddress 10.99.0.1/24"));
        let digest2 = created["digest"].as_str().unwrap().to_string();
        assert_ne!(digest1, digest2);

        // Stage bond1 + vlan20
        let bond_resp = h
            .http
            .post(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "iface": "bond1",
                "type": "bond",
                "slaves": "eno4",
                "bond_mode": "802.3ad",
                "digest": digest2
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bond_resp.status(), 200);
        let bond_json: serde_json::Value = bond_resp.json().await.unwrap();
        let digest3 = bond_json["digest"].as_str().unwrap().to_string();

        let vlan_resp = h
            .http
            .post(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "iface": "vlan20",
                "type": "vlan",
                "vlan-raw-device": "vmbr0",
                "vlan-id": 20,
                "cidr": "10.20.20.11/24",
                "digest": digest3
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(vlan_resp.status(), 200);

        // Stale digest on PUT -> 409 Conflict
        let stale = h
            .http
            .put(format!("{}/api/nodes/pve-01/network/vmbr20", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": digest1,
                "comments": "stale update"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), 409);

        // Connectivity guard: physical eth delete blocked (400) & mgmt vmbr0 delete blocked (400)
        let del_eth = h
            .http
            .delete(format!("{}/api/nodes/pve-01/network/eno1", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_eth.status(), 400);

        let del_mgmt = h
            .http
            .delete(format!("{}/api/nodes/pve-01/network/vmbr0", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_mgmt.status(), 400);

        // Revert pending changes via PUT { action: "revert" }
        let rev: serde_json::Value = h
            .http
            .put(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "action": "revert" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rev["data"]["reverted"], true);
        assert_eq!(rev["data"]["network"]["has_pending"], false);
        assert!(
            !rev["data"]["network"]["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["iface"] == "vmbr20")
        );

        // Re-stage vmbr20 and Apply Configuration -> UPID + active
        let restage = h
            .http
            .post(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "iface": "vmbr20",
                "type": "bridge",
                "cidr": "10.99.0.1/24",
                "autostart": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(restage.status(), 200);

        let applied: serde_json::Value = h
            .http
            .put(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "action": "apply" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(applied["data"]["applied"], true);
        assert!(
            applied["data"]["upid"]
                .as_str()
                .unwrap()
                .starts_with("UPID:pve-01:")
        );
        assert_eq!(applied["data"]["network"]["has_pending"], false);
        let vmbr20 = applied["data"]["network"]["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["iface"] == "vmbr20")
            .expect("vmbr20 should be active after apply");
        assert_eq!(vmbr20["active"], 1);
    }

    #[tokio::test]
    async fn disks_smart_gpt_wipe_zfs_lvm_dir_and_ceph_work_end_to_end() {
        let h = spawn_node_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        let disks: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/disks", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(disks["data"].as_array().unwrap().len() >= 6);

        let smart: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/disks/smart?disk=%2Fdev%2Fnvme0n1",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(smart["data"]["health"], "PASSED");
        assert!(!smart["data"]["attributes"].as_array().unwrap().is_empty());

        // Reject wiping in-use disk
        let bad_wipe = h
            .http
            .post(format!("{}/api/nodes/pve-01/disks/wipe", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "disk": "/dev/nvme0n1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_wipe.status(), 400);

        // Init GPT and wipe unused /dev/sdb
        let gpt_ok: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-01/disks/initgpt", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "disk": "/dev/sdb" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            gpt_ok["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":diskinit:")
        );

        let wipe_ok: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-01/disks/wipe", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "disk": "/dev/sdb" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            wipe_ok["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":wipedisk:")
        );

        // Create ZFS mirror pool across /dev/nvme3n1 and /dev/sda
        let zfs_create: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-01/disks/zfs", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "name": "tank",
                "raidlevel": "mirror",
                "devices": ["/dev/nvme3n1", "/dev/sda"],
                "compression": "zstd",
                "ashift": 12,
                "add_storage": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            zfs_create["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":zfscreate:")
        );

        // ZFS detail + scrub
        let zfs_detail: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/disks/zfs/tank", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(zfs_detail["data"]["state"], "ONLINE");
        assert_eq!(zfs_detail["data"]["compression"], "zstd");

        let scrub: serde_json::Value = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/disks/zfs/tank/scrub",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            scrub["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":zfsscrub:")
        );

        // Verify storage list picked up 'tank'
        let st_list: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/storage", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            st_list["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["storage"] == "tank" && s["type"] == "zfspool")
        );

        // Directory & LVM creation on pve-02 unused disks
        let dir_res = h
            .http
            .post(format!("{}/api/nodes/pve-02/disks/directory", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "name": "scratch-dir",
                "device": "/dev/sda",
                "filesystem": "xfs",
                "add_storage": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dir_res.status(), 200);

        let lvm_res = h
            .http
            .post(format!("{}/api/nodes/pve-02/disks/lvm", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "name": "vg-fast",
                "device": "/dev/sdb",
                "add_storage": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(lvm_res.status(), 200);

        // Ceph overview when initialized
        let ceph: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/ceph/overview", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ceph["data"]["initialized"], true);
        assert_eq!(ceph["data"]["status"]["health"]["status"], "HEALTH_OK");
        assert_eq!(ceph["data"]["osds"].as_array().unwrap().len(), 4);
        assert_eq!(ceph["data"]["monitors"].as_array().unwrap().len(), 2);
        assert_eq!(ceph["data"]["pools"].as_array().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn apt_one_click_repo_switcher_update_upgrade_and_pve9_compat() {
        // Test PVE 8 (.list)
        let h8 = spawn_node_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h8).await;

        let initial: serde_json::Value = h8
            .http
            .get(format!("{}/api/nodes/pve-01/apt/repositories", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(initial["data"]["pve_profile"], "enterprise");
        assert_eq!(initial["data"]["ceph_mode"], "enterprise");
        let digest = initial["data"]["digest"].as_str().unwrap().to_string();

        // 1-Click switch to No-Subscription + Ceph No-Subscription
        let switched: serde_json::Value = h8
            .http
            .put(format!("{}/api/nodes/pve-01/apt/repositories", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "pve_repo": "no-subscription",
                "ceph_repo": "no-subscription",
                "digest": digest
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(switched["data"]["pve_profile"], "no-subscription");
        assert_eq!(switched["data"]["ceph_mode"], "no-subscription");
        let digest2 = switched["data"]["digest"].as_str().unwrap().to_string();
        assert_ne!(digest, digest2);

        // Stale digest rejected with 409 Conflict
        let stale = h8
            .http
            .put(format!("{}/api/nodes/pve-01/apt/repositories", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "pve_repo": "enterprise",
                "digest": digest
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), 409);

        // Disable Ceph repos cleanly
        let no_ceph: serde_json::Value = h8
            .http
            .put(format!("{}/api/nodes/pve-01/apt/repositories", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "ceph_repo": "disabled",
                "digest": digest2
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(no_ceph["data"]["ceph_mode"], "disabled");

        // apt update + packages + upgrade
        let upd: serde_json::Value = h8
            .http
            .post(format!("{}/api/nodes/pve-01/apt/update", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            upd["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":aptupdate:")
        );

        let pkgs: serde_json::Value = h8
            .http
            .get(format!("{}/api/nodes/pve-01/apt/packages", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(pkgs["data"].as_array().unwrap().len() >= 5);

        let upg: serde_json::Value = h8
            .http
            .post(format!("{}/api/nodes/pve-01/apt/upgrade", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            upg["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":aptupgrade:")
        );

        let pkgs_after: serde_json::Value = h8
            .http
            .get(format!("{}/api/nodes/pve-01/apt/packages", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(pkgs_after["data"].as_array().unwrap().is_empty());

        // Test PVE 9.2 (.sources deb822) + has_ceph=false graceful behavior
        let h9 = spawn_node_harness(MockVersionConfig {
            version: "9.2.0".into(),
            release: "9.2".into(),
            has_ceph: false,
            ..Default::default()
        })
        .await;
        let (cookie9, csrf9) = login_root(&h9).await;
        let sw9: serde_json::Value = h9
            .http
            .put(format!("{}/api/nodes/pve-01/apt/repositories", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .header(CSRF_HEADER_NAME, &csrf9)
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
        assert_eq!(sw9["data"]["pve_profile"], "no-subscription");
        assert!(
            sw9["data"]["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["file-type"] == "sources")
        );

        let ceph9: serde_json::Value = h9
            .http
            .get(format!("{}/api/nodes/pve-01/ceph/overview", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ceph9["data"]["initialized"], false);

        let summary9: serde_json::Value = h9
            .http
            .get(format!("{}/api/nodes/pve-01/summary", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(summary9["data"]["compat"]["supports_glusterfs"], false);
    }

    #[tokio::test]
    async fn services_journal_dns_hosts_time_hostname_certs_acme_power_bulk_and_csrf() {
        let h = spawn_node_harness(MockVersionConfig::default()).await;

        // Unauthenticated -> 401
        let unauth = h
            .http
            .get(format!("{}/api/nodes/pve-01/summary", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        let (cookie, csrf) = login_root(&h).await;

        // Missing CSRF -> 403 CSRF_INVALID
        let no_csrf = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/services/chronyd/restart",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403);

        // Restart service -> UPID + journal entry
        let svc_ok: serde_json::Value = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/services/chronyd/restart",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            svc_ok["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":srvrestart:")
        );

        let journal: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/journal?service=systemd&q=chronyd",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(journal["data"]["total"].as_u64().unwrap() >= 1);

        // DNS, Time, Hostname, Hosts (with SHA1 digest)
        let dns_up: serde_json::Value = h
            .http
            .put(format!("{}/api/nodes/pve-01/dns", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "search": "corp.internal",
                "dns1": "1.1.1.1",
                "dns2": "8.8.8.8"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dns_up["data"]["search"], "corp.internal");

        let time_up: serde_json::Value = h
            .http
            .put(format!("{}/api/nodes/pve-01/time", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "timezone": "Asia/Ho_Chi_Minh" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(time_up["data"]["timezone"], "Asia/Ho_Chi_Minh");

        let hosts_get: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/hosts", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let h_digest = hosts_get["data"]["digest"].as_str().unwrap().to_string();
        let hosts_put = h
            .http
            .put(format!("{}/api/nodes/pve-01/hosts", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "data": "127.0.0.1 localhost\n192.168.10.11 pve-01.corp.internal pve-01\n",
                "digest": h_digest
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(hosts_put.status(), 200);

        let stale_hosts = h
            .http
            .put(format!("{}/api/nodes/pve-01/hosts", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "data": "127.0.0.1 localhost\n",
                "digest": h_digest
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_hosts.status(), 409);

        let host_up: serde_json::Value = h
            .http
            .put(format!("{}/api/nodes/pve-01/hostname", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "hostname": "pve-01.lab.local" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(host_up["data"]["fqdn"], "pve-01.lab.local");

        // Certificates: reject bad PEM & never leak secret key
        let bad_cert = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/certificates/custom",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "certificates": "not-a-cert",
                "key": TEST_VALID_KEY_PEM
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_cert.status(), 400);
        let bad_cert_text = bad_cert.text().await.unwrap();
        assert!(!bad_cert_text.contains("SuperSecretKey1"));

        let ok_cert_resp = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/certificates/custom",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "certificates": TEST_VALID_CERT_PEM,
                "key": TEST_VALID_KEY_PEM
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_cert_resp.status(), 200);
        let ok_cert_text = ok_cert_resp.text().await.unwrap();
        assert!(!ok_cert_text.contains("PRIVATE KEY"));
        assert!(!ok_cert_text.contains("SuperSecretKey1"));
        assert!(ok_cert_text.contains("pveproxy-ssl.pem"));

        // ACME register + domain config + order + renew
        let acme_reg: serde_json::Value = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/certificates/acme/account",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "name": "prod-le",
                "contact": "ssl@prod.local",
                "tos_accepted": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            acme_reg["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":acmeregister:")
        );

        let acme_cfg = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/certificates/acme/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "account": "prod-le",
                "domain": "pve-01.example.com",
                "plugin": "standalone"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(acme_cfg.status(), 200);

        let order: serde_json::Value = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/certificates/acme/order",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            order["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":acmeorder:")
        );

        let renew: serde_json::Value = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/certificates/acme/renew",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            renew["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":acmerenew:")
        );

        let certs_after: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/certificates", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            certs_after["data"]["certificates"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["issuer"].as_str().unwrap_or("").contains("Let's Encrypt"))
        );

        // Bulk Ops (migrateall pve-01 -> pve-02, stopall, startall) + Node Power (shutdown, wakeonlan, reboot)
        let mig: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-01/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "action": "migrateall",
                "target": "pve-02",
                "with_local_disks": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            mig["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":migrateall:")
        );

        let stopall: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-02/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "action": "stopall", "force": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            stopall["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":stopall:")
        );

        let startall: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-02/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "action": "startall" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            startall["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":startall:")
        );

        let shutdown: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-02/power", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "action": "shutdown" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            shutdown["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":srvshutdown:")
        );

        let wol: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-02/power", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "action": "wakeonlan" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            wol["data"]["mac"]
                .as_str()
                .unwrap()
                .starts_with("BC:24:11:")
        );

        let reboot: serde_json::Value = h
            .http
            .post(format!("{}/api/nodes/pve-02/power", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "action": "reboot" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            reboot["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":srvreboot:")
        );
    }

    #[tokio::test]
    async fn stage9_node_network_guards_malformed_json_and_ceph_pool_osd_crud() {
        let h = spawn_node_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        let net: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/network", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let digest = net["digest"].as_str().unwrap();

        // 1. Changing active management IP on vmbr0 rejected -> 400
        let change_ip = h
            .http
            .put(format!("{}/api/nodes/pve-01/network/vmbr0", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": digest,
                "type": "bridge",
                "cidr": "10.99.99.99/24",
                "autostart": true,
                "bridge_ports": "eno1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(change_ip.status(), 400);

        // 2. Clearing bridge_ports on management bridge vmbr0 rejected -> 400
        let clear_ports = h
            .http
            .put(format!("{}/api/nodes/pve-01/network/vmbr0", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": digest,
                "type": "bridge",
                "cidr": "192.168.10.11/24",
                "autostart": true,
                "bridge_ports": ""
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(clear_ports.status(), 400);

        // 3. Disabling autostart on management bridge vmbr0 rejected -> 400
        let disable_auto = h
            .http
            .put(format!("{}/api/nodes/pve-01/network/vmbr0", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": digest,
                "type": "bridge",
                "cidr": "192.168.10.11/24",
                "autostart": false,
                "bridge_ports": "eno1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(disable_auto.status(), 400);

        // 4. Malformed JSON body on DELETE /network/{iface} rejected -> 400
        let bad_json = h
            .http
            .delete(format!("{}/api/nodes/pve-01/network/vmbr1", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{not valid json")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_json.status(), 400);

        // 5. Ceph Pool create/delete & OSD mark out/in work end-to-end
        let create_pool = h
            .http
            .post(format!("{}/api/nodes/pve-01/ceph/pools", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "name": "rbd-stage9",
                "size": 3,
                "min_size": 2,
                "pg_num": 64,
                "add_storages": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_pool.status(), 200);

        let osd_out = h
            .http
            .post(format!("{}/api/nodes/pve-01/ceph/osd/0/out", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(osd_out.status(), 200);

        let osd_in = h
            .http
            .post(format!("{}/api/nodes/pve-01/ceph/osd/0/in", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(osd_in.status(), 200);

        let del_pool = h
            .http
            .delete(format!(
                "{}/api/nodes/pve-01/ceph/pools/rbd-stage9",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_pool.status(), 200);
    }

    #[tokio::test]
    async fn r3_node_sensors_route_auth_validation_mock_and_summary_parity() {
        let h = spawn_node_harness(MockVersionConfig::default()).await;

        // 1. Unauthenticated request -> 401
        let unauth = h
            .http
            .get(format!("{}/api/nodes/pve-01/sensors", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        let (cookie, _csrf) = login_root(&h).await;

        // 2. Invalid node identifier -> 400
        let bad_id = h
            .http
            .get(format!("{}/api/nodes/bad%20node/sensors", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_id.status(), 400);

        // 3. Unknown node -> 404 from upstream status check
        let missing_node = h
            .http
            .get(format!("{}/api/nodes/no-such-node/sensors", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_node.status(), 404);

        // 4. Authenticated valid mock node -> 200, Cache-Control: no-store, exact schema
        let resp = h
            .http
            .get(format!("{}/api/nodes/pve-01/sensors", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        let data = &body["data"];
        assert_eq!(data["available"], true);
        assert_eq!(data["hottest_celsius"], 58.5);
        assert_eq!(data["power_watts"], 64.2);
        assert!(data["temperatures"].as_array().unwrap().len() >= 2);
        assert!(data["power_components"].as_array().unwrap().len() >= 2);
        assert!(data["collected_at"].as_u64().unwrap() > 0);

        // 5. Node summary includes optional sensors on mock node
        let summary: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/summary", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(summary["data"]["sensors"]["available"], true);
        assert_eq!(summary["data"]["sensors"]["hottest_celsius"], 58.5);
        assert_eq!(summary["data"]["sensors"]["power_watts"], 64.2);
    }
}
