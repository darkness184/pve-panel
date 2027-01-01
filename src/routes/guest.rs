use crate::auth::{AuthManager, RequireSession};
use crate::error::{AppError, sanitize_json_value, sanitize_secrets};
use crate::pve::client::PveClient;
use crate::pve::collector::ClusterCollector;
use crate::pve::compat::{PveCapabilities, PveVersion};
use crate::pve::journal::{
    RecordParams, RevisionJournal, SECRET_MASK, extract_effective_guest_snapshot,
    fetch_guest_effective_snapshot, guest_target, is_secret_config_key,
};
use crate::pve::serde_flex::{PveGuestConfig, get_flex_u64, value_as_u64};
use axum::extract::{FromRef, Path, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct GuestState {
    pub cluster_id: String,
    pub journal: Arc<RevisionJournal>,
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub collector: Arc<ClusterCollector>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
}

impl FromRef<GuestState> for Arc<AuthManager> {
    fn from_ref(state: &GuestState) -> Self {
        Arc::clone(&state.auth)
    }
}

pub fn guest_router() -> Router<GuestState> {
    Router::new()
        .route("/api/cluster/nextid", get(handle_nextid))
        .route("/api/nodes/{node}/hardware/pci", get(handle_node_pci))
        .route("/api/nodes/{node}/hardware/usb", get(handle_node_usb))
        .route(
            "/api/nodes/{node}/qemu",
            get(handle_list_qemu).post(handle_create_qemu),
        )
        .route(
            "/api/nodes/{node}/lxc",
            get(handle_list_lxc).post(handle_create_lxc),
        )
        .route(
            "/api/nodes/{node}/qemu/{vmid}/cloudinit",
            put(handle_cloudinit_regenerate),
        )
        .route(
            "/api/nodes/{node}/qemu/{vmid}/agent/exec",
            post(handle_qga_exec),
        )
        .route(
            "/api/nodes/{node}/qemu/{vmid}/agent/exec-status",
            get(handle_qga_exec_status),
        )
        .route(
            "/api/nodes/{node}/qemu/{vmid}/agent/fstrim",
            post(handle_qga_fstrim),
        )
        .route(
            "/api/nodes/{node}/qemu/{vmid}/agent/set-user-password",
            post(handle_qga_set_user_password),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/spiceproxy",
            post(handle_guest_spiceproxy),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}",
            delete(handle_destroy_guest),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/status",
            get(handle_guest_status),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/status/{action}",
            post(handle_guest_power),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/interfaces",
            get(handle_guest_interfaces),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/config",
            get(handle_get_guest_config).put(handle_put_guest_config),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/pending",
            get(handle_get_guest_pending),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/pending/revert",
            post(handle_revert_guest_pending),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/disk/resize",
            put(handle_resize_disk),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/disk/move",
            post(handle_move_disk),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots",
            get(handle_list_snapshots).post(handle_create_snapshot),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots/{snapname}",
            delete(handle_delete_snapshot),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots/{snapname}/config",
            get(handle_get_snapshot_config).put(handle_put_snapshot_config),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots/{snapname}/rollback",
            post(handle_rollback_snapshot),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/clone",
            post(handle_clone_guest),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/mass-clone",
            post(handle_mass_clone_guest),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/migrate",
            post(handle_migrate_guest),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/template",
            post(handle_convert_template),
        )
}

fn validate_segment(seg: &str, label: &str) -> Result<(), AppError> {
    crate::security::validate_strict_identifier(seg, label).map(|_| ())
}

fn validate_guest_type(guest_type: &str) -> Result<&'static str, AppError> {
    match guest_type {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        _ => Err(AppError::BadRequest(
            "guest_type must be 'qemu' or 'lxc'".to_string(),
        )),
    }
}

fn validate_vmid(vmid: u32) -> Result<(), AppError> {
    crate::security::validate_vmid(vmid).map(|_| ())
}

fn validate_dns_name(name: &str, label: &str) -> Result<(), AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 63
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(AppError::BadRequest(format!(
            "invalid {label}: must be a valid DNS hostname"
        )));
    }
    Ok(())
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

fn reject_private_key_in_sshkeys(raw: &str) -> Result<(), AppError> {
    let decoded = decode_pve_sshkeys(raw);
    if raw.contains("PRIVATE KEY") || decoded.contains("PRIVATE KEY") {
        return Err(AppError::BadRequest(
            "Refusing to store a PEM private key in the SSH authorized public keys field"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_snapname(snapname: &str) -> Result<(), AppError> {
    if snapname.is_empty()
        || snapname.eq_ignore_ascii_case("current")
        || snapname.len() > 40
        || !snapname
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !snapname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::BadRequest(
            "invalid snapshot name: must start with a letter, max 40 chars, only [a-zA-Z0-9_-], and not 'current'".to_string(),
        ));
    }
    Ok(())
}

fn encode_seg(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

fn encode_pve_sshkeys(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // If already percent-encoded (no whitespace/newlines and contains %20 or %0A), keep as-is
    if !trimmed.chars().any(char::is_whitespace)
        && (trimmed.contains("%20") || trimmed.contains("%0A") || trimmed.contains("%0a"))
    {
        return trimmed.to_string();
    }
    utf8_percent_encode(trimmed, NON_ALPHANUMERIC).to_string()
}

fn decode_pve_sshkeys(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().to_string()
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

fn is_truthy_json(val: Option<&serde_json::Value>) -> bool {
    match val {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(serde_json::Value::String(s)) => {
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        }
        _ => false,
    }
}

fn json_val_to_form_string(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

async fn effective_capabilities(state: &GuestState) -> PveCapabilities {
    state
        .capabilities
        .read()
        .await
        .clone()
        .unwrap_or_else(|| PveCapabilities::from_version(PveVersion::parse("8.4.0", "8.4", "")))
}

#[derive(Deserialize)]
struct NextIdQuery {
    #[serde(default)]
    vmid: Option<u32>,
    #[serde(default)]
    count: Option<u32>,
}

async fn allocate_free_vmids(
    state: &GuestState,
    req_session: &RequireSession,
    start_hint: Option<u32>,
    count: u32,
) -> Result<Vec<u32>, AppError> {
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/resources?type=vm",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let used: HashSet<u32> = resources
        .iter()
        .filter_map(|r| get_flex_u64(r, "vmid").and_then(|n| u32::try_from(n).ok()))
        .collect();

    let base_start = if let Some(hint) = start_hint {
        validate_vmid(hint)?;
        hint
    } else {
        let next_raw: serde_json::Value = state
            .pve
            .get_json("/api2/json/cluster/nextid", &req_session.upstream_auth)
            .await?;
        value_as_u64(&next_raw).unwrap_or(100) as u32
    };

    let mut out = Vec::with_capacity(count as usize);
    let mut candidate = base_start.max(100);
    while out.len() < count as usize && candidate <= 999_999_999 {
        if !used.contains(&candidate) {
            out.push(candidate);
        }
        candidate = candidate.saturating_add(1);
    }
    if out.len() < count as usize {
        return Err(AppError::Conflict(
            "Unable to allocate enough free VMIDs".to_string(),
        ));
    }
    Ok(out)
}

async fn handle_nextid(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Query(query): Query<NextIdQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let count = query.count.unwrap_or(1).clamp(1, 50);
    if count == 1
        && let Some(req_vmid) = query.vmid
    {
        validate_vmid(req_vmid)?;
        let upstream = format!("/api2/json/cluster/nextid?vmid={req_vmid}");
        let raw: serde_json::Value = state
            .pve
            .get_json(&upstream, &req_session.upstream_auth)
            .await?;
        let vmid = raw
            .as_u64()
            .or_else(|| raw.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(req_vmid as u64) as u32;
        return Ok(Json(serde_json::json!({
            "data": {
                "vmid": vmid,
                "vmids": [vmid]
            }
        })));
    }

    let vmids = allocate_free_vmids(&state, &req_session, query.vmid, count).await?;
    let first = vmids[0];
    Ok(Json(serde_json::json!({
        "data": {
            "vmid": first,
            "vmids": vmids
        }
    })))
}

async fn handle_node_pci(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    let devices: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/hardware/pci"),
            &req_session.upstream_auth,
        )
        .await?;

    let mut by_group: HashMap<i64, Vec<(String, String)>> = HashMap::new();
    for dev in &devices {
        if let Some(grp) = dev.get("iommugroup").and_then(|v| v.as_i64()) {
            let id = dev
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = dev
                .get("device_name")
                .and_then(|v| v.as_str())
                .unwrap_or("PCI device")
                .to_string();
            by_group.entry(grp).or_default().push((id, name));
        }
    }

    let enriched: Vec<serde_json::Value> = devices
        .into_iter()
        .map(|mut dev| {
            let id = dev
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let grp = dev.get("iommugroup").and_then(|v| v.as_i64());
            let peers: Vec<serde_json::Value> = grp
                .and_then(|g| by_group.get(&g))
                .map(|list| {
                    list.iter()
                        .filter(|(pid, _)| pid != &id)
                        .map(|(pid, pname)| serde_json::json!({ "id": pid, "device_name": pname }))
                        .collect()
                })
                .unwrap_or_default();
            let shared = !peers.is_empty();
            if let Some(obj) = dev.as_object_mut() {
                obj.insert("iommu_shared".to_string(), serde_json::json!(shared));
                obj.insert("iommu_peers".to_string(), serde_json::Value::Array(peers));
            }
            sanitize_json_value(dev)
        })
        .collect();

    Ok(Json(serde_json::json!({ "data": enriched })))
}

async fn handle_node_usb(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    match state
        .pve
        .get_json::<Vec<serde_json::Value>>(
            &format!("/api2/json/nodes/{enc_node}/hardware/usb"),
            &req_session.upstream_auth,
        )
        .await
    {
        Ok(list) => Ok(Json(serde_json::json!({
            "data": list.into_iter().map(sanitize_json_value).collect::<Vec<_>>()
        }))),
        Err(AppError::UpstreamStatus { status, .. }) if matches!(status.as_u16(), 404 | 501) => {
            Ok(Json(serde_json::json!({ "data": [] })))
        }
        Err(err) => Err(err),
    }
}

async fn handle_list_qemu(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    let list: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/qemu"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({
        "data": list.into_iter().map(sanitize_json_value).collect::<Vec<_>>()
    })))
}

async fn handle_list_lxc(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    let list: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/lxc"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({
        "data": list.into_iter().map(sanitize_json_value).collect::<Vec<_>>()
    })))
}

#[derive(Deserialize, Default)]
struct CreateQemuRequest {
    vmid: u32,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ostype: Option<String>,
    #[serde(default)]
    machine: Option<String>,
    #[serde(default)]
    bios: Option<String>,
    #[serde(default)]
    scsihw: Option<String>,
    #[serde(default)]
    cpu: Option<String>,
    #[serde(default)]
    cores: Option<u32>,
    #[serde(default)]
    sockets: Option<u32>,
    #[serde(default)]
    memory: Option<u64>,
    #[serde(default)]
    win11_preset: Option<bool>,
    #[serde(default)]
    sshkeys: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, serde_json::Value>,
}

async fn handle_create_qemu(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(req): Json<CreateQemuRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(req.vmid)?;
    if let Some(name) = &req.name {
        validate_dns_name(name, "VM name")?;
    }
    if let Some(cores) = req.cores
        && !(1..=256).contains(&cores)
    {
        return Err(AppError::BadRequest(
            "cores must be between 1 and 256".to_string(),
        ));
    }
    if let Some(sockets) = req.sockets
        && !(1..=16).contains(&sockets)
    {
        return Err(AppError::BadRequest(
            "sockets must be between 1 and 16".to_string(),
        ));
    }
    if let Some(mem) = req.memory
        && !(64..=4_194_304).contains(&mem)
    {
        return Err(AppError::BadRequest(
            "memory must be at least 64 MiB".to_string(),
        ));
    }

    let caps = effective_capabilities(&state).await;
    let is_win11 = req.win11_preset.unwrap_or(false) || req.ostype.as_deref() == Some("win11");

    let mut form: Vec<(String, String)> = Vec::new();
    form.push(("vmid".to_string(), req.vmid.to_string()));
    if let Some(name) = req.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("name".to_string(), name.to_string()));
    }
    form.push((
        "ostype".to_string(),
        req.ostype
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(if is_win11 { "win11" } else { "l26" })
            .to_string(),
    ));
    let effective_bios = req
        .bios
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(if is_win11 { "ovmf" } else { "seabios" });
    form.push(("bios".to_string(), effective_bios.to_string()));

    let effective_machine = req
        .machine
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(if is_win11 { "q35" } else { "i440fx" });
    form.push(("machine".to_string(), effective_machine.to_string()));

    form.push((
        "scsihw".to_string(),
        req.scsihw
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&caps.vm_defaults.default_scsi_hw)
            .to_string(),
    ));
    form.push((
        "cpu".to_string(),
        req.cpu
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&caps.vm_defaults.default_cpu_type)
            .to_string(),
    ));
    form.push(("cores".to_string(), req.cores.unwrap_or(2).to_string()));
    form.push(("sockets".to_string(), req.sockets.unwrap_or(1).to_string()));
    form.push(("memory".to_string(), req.memory.unwrap_or(2048).to_string()));

    if let Some(ssh) = req.sshkeys.as_deref().filter(|s| !s.trim().is_empty()) {
        reject_private_key_in_sshkeys(ssh)?;
        form.push(("sshkeys".to_string(), encode_pve_sshkeys(ssh)));
    }

    for (k, v) in req.extra {
        if matches!(k.as_str(), "node" | "win11_preset") {
            continue;
        }
        if let Some(val_str) = json_val_to_form_string(&v)
            && !val_str.is_empty()
        {
            form.push((k, val_str));
        }
    }

    let enc_node = encode_seg(&node);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/qemu"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();

    if let Ok((after_map, digest, _, _)) = fetch_guest_effective_snapshot(
        &state.pve,
        &req_session.upstream_auth,
        &node,
        "qemu",
        req.vmid,
    )
    .await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: guest_target(req.vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Create QEMU VM {}", req.vmid),
            before_raw: BTreeMap::new(),
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }

    Ok(Json(serde_json::json!({
        "data": {
            "upid": sanitize_json_value(upid),
            "vmid": req.vmid,
            "node": node,
            "type": "qemu"
        }
    })))
}

#[derive(Deserialize, Default)]
struct CreateLxcRequest {
    vmid: u32,
    ostemplate: String,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    rootfs: Option<String>,
    #[serde(default)]
    cores: Option<u32>,
    #[serde(default)]
    memory: Option<u64>,
    #[serde(default)]
    swap: Option<u64>,
    #[serde(default)]
    unprivileged: Option<serde_json::Value>,
    #[serde(flatten)]
    extra: HashMap<String, serde_json::Value>,
}

async fn handle_create_lxc(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(req): Json<CreateLxcRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(req.vmid)?;
    let ostemplate = req.ostemplate.trim();
    if ostemplate.is_empty() {
        return Err(AppError::BadRequest(
            "ostemplate (CT Template) is required".to_string(),
        ));
    }
    if let Some(h) = &req.hostname {
        validate_dns_name(h, "container hostname")?;
    }
    if let Some(cores) = req.cores
        && !(1..=512).contains(&cores)
    {
        return Err(AppError::BadRequest(
            "cores must be between 1 and 512".to_string(),
        ));
    }
    if let Some(mem) = req.memory
        && !(16..=4_194_304).contains(&mem)
    {
        return Err(AppError::BadRequest(
            "memory must be at least 16 MiB".to_string(),
        ));
    }
    if let Some(ssh_pub) = req
        .extra
        .get("ssh-public-keys")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        reject_private_key_in_sshkeys(ssh_pub)?;
    }
    let rootfs = req
        .rootfs
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("rootfs storage and size are required".to_string()))?;

    let mut form: Vec<(String, String)> = vec![
        ("vmid".to_string(), req.vmid.to_string()),
        ("ostemplate".to_string(), ostemplate.to_string()),
        ("rootfs".to_string(), rootfs.to_string()),
        ("cores".to_string(), req.cores.unwrap_or(2).to_string()),
        ("memory".to_string(), req.memory.unwrap_or(1024).to_string()),
        ("swap".to_string(), req.swap.unwrap_or(512).to_string()),
        (
            "unprivileged".to_string(),
            if req
                .unprivileged
                .as_ref()
                .map(|v| is_truthy_json(Some(v)))
                .unwrap_or(true)
            {
                "1".to_string()
            } else {
                "0".to_string()
            },
        ),
    ];

    if let Some(h) = req
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("hostname".to_string(), h.to_string()));
    }

    for (k, v) in req.extra {
        if k == "node" {
            continue;
        }
        if let Some(val_str) = json_val_to_form_string(&v)
            && !val_str.is_empty()
        {
            form.push((k, val_str));
        }
    }

    let enc_node = encode_seg(&node);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/lxc"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();

    if let Ok((after_map, digest, _, _)) = fetch_guest_effective_snapshot(
        &state.pve,
        &req_session.upstream_auth,
        &node,
        "lxc",
        req.vmid,
    )
    .await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: guest_target(req.vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Create LXC Container {}", req.vmid),
            before_raw: BTreeMap::new(),
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }

    Ok(Json(serde_json::json!({
        "data": {
            "upid": sanitize_json_value(upid),
            "vmid": req.vmid,
            "node": node,
            "type": "lxc"
        }
    })))
}

async fn handle_guest_status(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let status: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/status/current"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(status) }),
    ))
}

#[derive(Deserialize, Default)]
struct PowerActionRequest {
    #[serde(default)]
    todisk: Option<bool>,
    #[serde(default)]
    timeout: Option<u32>,
}

async fn handle_guest_power(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid, action)): Path<(String, String, u32, String)>,
    body: Option<Json<PowerActionRequest>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;

    if !matches!(
        action.as_str(),
        "start" | "stop" | "shutdown" | "reboot" | "reset" | "suspend" | "resume"
    ) {
        return Err(AppError::BadRequest(format!(
            "unsupported guest power action '{action}'"
        )));
    }
    if action == "reset" && gtype != "qemu" {
        return Err(AppError::BadRequest(
            "hard reset is only supported on QEMU VMs".to_string(),
        ));
    }

    let req = body.map(|Json(v)| v).unwrap_or_default();
    let mut form = Vec::new();
    if action == "suspend" && req.todisk.unwrap_or(false) && gtype == "qemu" {
        form.push(("todisk".to_string(), "1".to_string()));
    }
    if let Some(t) = req.timeout {
        form.push(("timeout".to_string(), t.to_string()));
    }

    let enc_node = encode_seg(&node);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/status/{action}"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();

    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(upid) }),
    ))
}

async fn handle_guest_interfaces(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);

    if gtype == "qemu" {
        match state
            .pve
            .get_json::<serde_json::Value>(
                &format!("/api2/json/nodes/{enc_node}/qemu/{vmid}/agent/network-get-interfaces"),
                &req_session.upstream_auth,
            )
            .await
        {
            Ok(raw) => {
                let list = raw
                    .get("result")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let normalized: Vec<serde_json::Value> = list
                    .into_iter()
                    .map(|iface| {
                        let name = iface
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string();
                        let hwaddr = iface
                            .get("hardware-address")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let mut ipv4 = Vec::new();
                        let mut ipv6 = Vec::new();
                        if let Some(addrs) = iface.get("ip-addresses").and_then(|v| v.as_array()) {
                            for a in addrs {
                                let ip = a.get("ip-address").and_then(|v| v.as_str()).unwrap_or("");
                                let pfx = a.get("prefix").and_then(|v| v.as_u64());
                                let kind = a
                                    .get("ip-address-type")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let formatted = match pfx {
                                    Some(p) => format!("{ip}/{p}"),
                                    None => ip.to_string(),
                                };
                                if kind == "ipv4" {
                                    ipv4.push(formatted);
                                } else if kind == "ipv6" {
                                    ipv6.push(formatted);
                                }
                            }
                        }
                        let loopback = name == "lo";
                        serde_json::json!({
                            "name": name,
                            "hwaddr": hwaddr,
                            "ipv4": ipv4,
                            "ipv6": ipv6,
                            "loopback": loopback
                        })
                    })
                    .collect();
                Ok(Json(serde_json::json!({
                    "data": { "available": true, "interfaces": normalized }
                })))
            }
            Err(_) => Ok(Json(serde_json::json!({
                "data": { "available": false, "interfaces": [] }
            }))),
        }
    } else {
        match state
            .pve
            .get_json::<Vec<serde_json::Value>>(
                &format!("/api2/json/nodes/{enc_node}/lxc/{vmid}/interfaces"),
                &req_session.upstream_auth,
            )
            .await
        {
            Ok(list) => {
                let normalized: Vec<serde_json::Value> = list
                    .into_iter()
                    .map(|iface| {
                        let name = iface
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("eth0")
                            .to_string();
                        let hwaddr = iface
                            .get("hwaddr")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let ipv4: Vec<String> = iface
                            .get("inet")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| vec![s.to_string()])
                            .unwrap_or_default();
                        let ipv6: Vec<String> = iface
                            .get("inet6")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| vec![s.to_string()])
                            .unwrap_or_default();
                        let loopback = name == "lo";
                        serde_json::json!({
                            "name": name,
                            "hwaddr": hwaddr,
                            "ipv4": ipv4,
                            "ipv6": ipv6,
                            "loopback": loopback
                        })
                    })
                    .collect();
                Ok(Json(serde_json::json!({
                    "data": { "available": true, "interfaces": normalized }
                })))
            }
            Err(_) => Ok(Json(serde_json::json!({
                "data": { "available": false, "interfaces": [] }
            }))),
        }
    }
}

async fn fetch_enriched_guest_config(
    state: &GuestState,
    req_session: &RequireSession,
    node: &str,
    gtype: &str,
    vmid: u32,
) -> Result<serde_json::Value, AppError> {
    let enc_node = encode_seg(node);
    let cfg_path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config");
    let pending_path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/pending");

    let (cfg_res, pending_res) = tokio::join!(
        state
            .pve
            .get_json::<PveGuestConfig>(&cfg_path, &req_session.upstream_auth),
        state
            .pve
            .get_json::<Vec<serde_json::Value>>(&pending_path, &req_session.upstream_auth),
    );

    let mut cfg = sanitize_json_value(cfg_res?.into_value());
    let digest = cfg
        .get("digest")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let sshkeys_decoded = cfg.get("sshkeys").and_then(|v| v.as_str()).map(|raw| {
        let decoded = decode_pve_sshkeys(raw);
        sanitize_secrets(&decoded)
    });
    if let Some(obj) = cfg.as_object_mut()
        && let Some(decoded) = sshkeys_decoded
    {
        if decoded.contains("[REDACTED PEM PRIVATE KEY]") {
            obj.insert(
                "sshkeys".to_string(),
                serde_json::json!("[REDACTED PEM PRIVATE KEY]"),
            );
        }
        obj.insert("sshkeys_decoded".to_string(), serde_json::json!(decoded));
    }

    let raw_pending = pending_res.unwrap_or_default();
    let mut pending_diffs = Vec::new();
    let mut pending_map = serde_json::Map::new();

    for row in raw_pending {
        let has_pending = row.get("pending").is_some_and(|v| !v.is_null());
        let has_delete = is_truthy_json(row.get("delete"));
        if has_pending || has_delete {
            let clean_row = sanitize_json_value(row);
            if let Some(key) = clean_row.get("key").and_then(|v| v.as_str()) {
                pending_map.insert(key.to_string(), clean_row.clone());
            }
            pending_diffs.push(clean_row);
        }
    }

    Ok(serde_json::json!({
        "config": cfg,
        "digest": digest,
        "pending": pending_diffs,
        "pending_map": pending_map
    }))
}

async fn handle_get_guest_config(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;

    let data = fetch_enriched_guest_config(&state, &req_session, &node, gtype, vmid).await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_put_guest_config(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;

    let Some(map) = body.as_object() else {
        return Err(AppError::BadRequest(
            "config update payload must be a JSON object".to_string(),
        ));
    };

    let digest = map
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .ok_or_else(|| {
            AppError::BadRequest("missing required 40-character SHA1 'digest'".to_string())
        })?;
    validate_sha1_digest(digest)?;

    let mut payload = serde_json::Map::new();
    payload.insert("digest".to_string(), serde_json::json!(digest));

    if let Some(del) = map.get("delete") {
        let del_str = match del {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(","),
            _ => String::new(),
        };
        if !del_str.is_empty() {
            payload.insert("delete".to_string(), serde_json::json!(del_str));
        }
    }

    if let Some(rev) = map.get("revert") {
        let rev_str = match rev {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(","),
            _ => String::new(),
        };
        if !rev_str.is_empty() {
            payload.insert("revert".to_string(), serde_json::json!(rev_str));
        }
    }

    let source_updates: Vec<(String, serde_json::Value)> =
        if let Some(serde_json::Value::Object(nested)) = map.get("updates") {
            nested.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        } else {
            map.iter()
                .filter(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "digest" | "delete" | "revert" | "updates" | "sshkeys_decoded"
                    )
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

    let before_map =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
            .map(|(m, _, _, _)| m)
            .unwrap_or_default();

    let mut forced_modified_keys = BTreeSet::new();
    let mut touched_keys: Vec<String> = Vec::new();
    if let Some(d) = payload.get("delete").and_then(|v| v.as_str()) {
        for k in d.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            touched_keys.push(k.to_string());
        }
    }
    if let Some(r) = payload.get("revert").and_then(|v| v.as_str()) {
        for k in r.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            touched_keys.push(k.to_string());
        }
    }

    for (k, v) in source_updates {
        if (k == "name" || k == "hostname")
            && let Some(s) = v.as_str()
        {
            validate_dns_name(s, &k)?;
        }
        if (k == "sshkeys" || k == "ssh-public-keys")
            && let Some(s) = v.as_str()
        {
            reject_private_key_in_sshkeys(s)?;
        }
        if is_secret_config_key(&k)
            && v.as_str()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty() && s != SECRET_MASK)
        {
            forced_modified_keys.insert(k.clone());
        }
        touched_keys.push(k.clone());
        if k == "sshkeys" && gtype == "qemu" {
            if let Some(s) = v.as_str() {
                payload.insert(k, serde_json::json!(encode_pve_sshkeys(s)));
            }
            continue;
        }
        payload.insert(k, v);
    }

    let enc_node = encode_seg(&node);
    let upstream = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config");
    let raw_bytes = serde_json::to_vec(&serde_json::Value::Object(payload))
        .map_err(|e| AppError::BadRequest(format!("failed to serialize config payload: {e}")))?;

    state
        .pve
        .proxy_pve_request(
            reqwest::Method::PUT,
            &upstream,
            Some("application/json"),
            raw_bytes,
            &req_session.upstream_auth,
        )
        .await
        .map_err(map_digest_conflict)?;

    state.collector.notify_wake();
    let updated = fetch_enriched_guest_config(&state, &req_session, &node, gtype, vmid).await?;
    let empty_pending = Vec::new();
    let pending_slice = updated
        .get("pending")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty_pending);
    let (after_map, post_digest) = extract_effective_guest_snapshot(
        updated.get("config").unwrap_or(&serde_json::Value::Null),
        pending_slice,
    );
    let final_digest = updated
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or(post_digest);
    let op_label = if touched_keys.is_empty() {
        "Update Guest Config".to_string()
    } else if touched_keys.len() == 1 && touched_keys[0] == "description" {
        "Update Guest Notes (description)".to_string()
    } else {
        let preview: Vec<&str> = touched_keys.iter().take(3).map(String::as_str).collect();
        format!("Update Guest Config ({})", preview.join(", "))
    };
    state.journal.record(RecordParams {
        cluster_id: state.cluster_id.clone(),
        target: guest_target(vmid),
        actor: req_session.session.username.clone(),
        operation: op_label,
        before_raw: before_map,
        after_raw: after_map,
        forced_modified_keys,
        digest: final_digest,
        rollback_of: None,
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });
    Ok(Json(serde_json::json!({ "data": updated })))
}

async fn handle_get_guest_pending(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let rows: Vec<serde_json::Value> = match state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/pending"),
            &req_session.upstream_auth,
        )
        .await
    {
        Ok(list) => list,
        Err(AppError::UpstreamStatus { status, .. })
            if status == StatusCode::NOT_FOUND || status == StatusCode::NOT_IMPLEMENTED =>
        {
            Vec::new()
        }
        Err(err) => return Err(err),
    };
    let diffs: Vec<serde_json::Value> = rows
        .into_iter()
        .filter(|r| {
            r.get("pending").is_some_and(|v| !v.is_null()) || is_truthy_json(r.get("delete"))
        })
        .map(sanitize_json_value)
        .collect();
    Ok(Json(serde_json::json!({ "data": diffs })))
}

#[derive(Deserialize)]
struct RevertPendingRequest {
    keys: Vec<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_revert_guest_pending(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<RevertPendingRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;

    let clean_keys: Vec<String> = req
        .keys
        .into_iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    if clean_keys.is_empty() {
        return Err(AppError::BadRequest(
            "at least one pending key is required to revert".to_string(),
        ));
    }

    let before_map =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
            .map(|(m, _, _, _)| m)
            .unwrap_or_default();

    let mut payload = serde_json::Map::new();
    payload.insert(
        "revert".to_string(),
        serde_json::json!(clean_keys.join(",")),
    );
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        payload.insert("digest".to_string(), serde_json::json!(d));
    }

    let enc_node = encode_seg(&node);
    let bytes = serde_json::to_vec(&serde_json::Value::Object(payload))
        .map_err(|e| AppError::BadRequest(format!("serialization error: {e}")))?;
    state
        .pve
        .proxy_pve_request(
            reqwest::Method::PUT,
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config"),
            Some("application/json"),
            bytes,
            &req_session.upstream_auth,
        )
        .await
        .map_err(map_digest_conflict)?;

    state.collector.notify_wake();
    let updated = fetch_enriched_guest_config(&state, &req_session, &node, gtype, vmid).await?;
    let empty_pending = Vec::new();
    let pending_slice = updated
        .get("pending")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty_pending);
    let (after_map, post_digest) = extract_effective_guest_snapshot(
        updated.get("config").unwrap_or(&serde_json::Value::Null),
        pending_slice,
    );
    let final_digest = updated
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or(post_digest);
    state.journal.record(RecordParams {
        cluster_id: state.cluster_id.clone(),
        target: guest_target(vmid),
        actor: req_session.session.username.clone(),
        operation: format!("Revert Pending Config ({})", clean_keys.join(", ")),
        before_raw: before_map,
        after_raw: after_map,
        forced_modified_keys: BTreeSet::new(),
        digest: final_digest,
        rollback_of: None,
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });
    Ok(Json(serde_json::json!({ "data": updated })))
}

#[derive(Deserialize)]
struct ResizeDiskRequest {
    disk: String,
    size: String,
}

async fn handle_resize_disk(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<ResizeDiskRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;

    let disk = req.disk.trim();
    let size = req.size.trim();
    if disk.is_empty() {
        return Err(AppError::BadRequest("disk is required".to_string()));
    }
    if size.is_empty() || size.starts_with('-') {
        return Err(AppError::BadRequest(
            "invalid resize size: shrinking disks is not supported".to_string(),
        ));
    }

    let before_map =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
            .map(|(m, _, _, _)| m)
            .unwrap_or_default();

    let enc_node = encode_seg(&node);
    let body = serde_json::to_vec(&serde_json::json!({
        "disk": disk,
        "size": size
    }))
    .map_err(|e| AppError::BadRequest(format!("serialization error: {e}")))?;

    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::PUT,
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/resize"),
            Some("application/json"),
            body,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _, _)) =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: guest_target(vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Resize Disk ({disk} {size})"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(resp))
}

#[derive(Deserialize)]
struct MoveDiskRequest {
    disk: String,
    storage: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    delete_source: Option<bool>,
}

async fn handle_move_disk(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<MoveDiskRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;

    let disk = req.disk.trim();
    let storage = req.storage.trim();
    if disk.is_empty() || storage.is_empty() {
        return Err(AppError::BadRequest(
            "disk and target storage are required".to_string(),
        ));
    }
    validate_segment(storage, "target storage")?;

    let enc_node = encode_seg(&node);
    let (upstream, mut form) = if gtype == "qemu" {
        (
            format!("/api2/json/nodes/{enc_node}/qemu/{vmid}/move_disk"),
            vec![
                ("disk".to_string(), disk.to_string()),
                ("storage".to_string(), storage.to_string()),
            ],
        )
    } else {
        (
            format!("/api2/json/nodes/{enc_node}/lxc/{vmid}/move_volume"),
            vec![
                ("volume".to_string(), disk.to_string()),
                ("storage".to_string(), storage.to_string()),
            ],
        )
    };

    if let Some(fmt) = req
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && gtype == "qemu"
    {
        form.push(("format".to_string(), fmt.to_string()));
    }
    if req.delete_source.unwrap_or(true) {
        form.push(("delete".to_string(), "1".to_string()));
    } else {
        form.push(("delete".to_string(), "0".to_string()));
    }

    let before_map =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
            .map(|(m, _, _, _)| m)
            .unwrap_or_default();

    let upid: serde_json::Value = state
        .pve
        .post_form_json(&upstream, &form, &req_session.upstream_auth)
        .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _, _)) =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: guest_target(vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Move Disk ({disk} -> {storage})"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(upid) }),
    ))
}

async fn handle_cloudinit_regenerate(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, vmid)): Path<(String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::PUT,
            &format!("/api2/json/nodes/{enc_node}/qemu/{vmid}/cloudinit"),
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(resp))
}

fn build_snapshot_tree(items: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut children_map: HashMap<Option<String>, Vec<serde_json::Value>> = HashMap::new();
    let names: HashSet<String> = items
        .iter()
        .filter_map(|it| it.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();

    for it in items {
        let parent = it
            .get("parent")
            .and_then(|v| v.as_str())
            .filter(|p| !p.is_empty() && names.contains(*p))
            .map(str::to_string);
        children_map.entry(parent).or_default().push(it.clone());
    }

    for list in children_map.values_mut() {
        list.sort_by(|a, b| {
            let a_cur = a.get("name").and_then(|v| v.as_str()) == Some("current");
            let b_cur = b.get("name").and_then(|v| v.as_str()) == Some("current");
            if a_cur != b_cur {
                return a_cur.cmp(&b_cur);
            }
            let at = get_flex_u64(a, "snaptime").unwrap_or(0);
            let bt = get_flex_u64(b, "snaptime").unwrap_or(0);
            at.cmp(&bt)
        });
    }

    fn build_nodes(
        parent: Option<&str>,
        depth: usize,
        children_map: &HashMap<Option<String>, Vec<serde_json::Value>>,
        visited: &mut HashSet<String>,
    ) -> Vec<serde_json::Value> {
        let key = parent.map(str::to_string);
        let Some(children) = children_map.get(&key) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in children {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if name.is_empty() || !visited.insert(name.clone()) {
                continue;
            }
            let sub = build_nodes(Some(&name), depth + 1, children_map, visited);
            let mut node_obj = item.clone();
            if let Some(obj) = node_obj.as_object_mut() {
                obj.insert("depth".to_string(), serde_json::json!(depth));
                obj.insert("children".to_string(), serde_json::Value::Array(sub));
            }
            out.push(node_obj);
        }
        out
    }

    let mut visited = HashSet::new();
    build_nodes(None, 0, &children_map, &mut visited)
}

async fn handle_list_snapshots(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let raw: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/snapshot"),
            &req_session.upstream_auth,
        )
        .await?;
    let snapshots: Vec<serde_json::Value> = raw.into_iter().map(sanitize_json_value).collect();
    let tree = build_snapshot_tree(&snapshots);
    Ok(Json(serde_json::json!({
        "data": {
            "snapshots": snapshots,
            "tree": tree
        }
    })))
}

#[derive(Deserialize)]
struct CreateSnapshotRequest {
    snapname: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    vmstate: Option<bool>,
}

async fn handle_create_snapshot(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<CreateSnapshotRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let snapname = req.snapname.trim();
    validate_snapname(snapname)?;

    let mut form = vec![("snapname".to_string(), snapname.to_string())];
    if let Some(desc) = req.description.as_deref() {
        form.push(("description".to_string(), desc.to_string()));
    }
    if gtype == "qemu" && req.vmstate.unwrap_or(false) {
        form.push(("vmstate".to_string(), "1".to_string()));
    }

    let enc_node = encode_seg(&node);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/snapshot"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(upid) }),
    ))
}

async fn handle_get_snapshot_config(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid, snapname)): Path<(String, String, u32, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    validate_snapname(&snapname)?;
    let enc_node = encode_seg(&node);
    let enc_snap = encode_seg(&snapname);
    let cfg: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/snapshot/{enc_snap}/config"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(cfg) }),
    ))
}

#[derive(Deserialize)]
struct UpdateSnapshotConfigRequest {
    description: String,
}

async fn handle_put_snapshot_config(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid, snapname)): Path<(String, String, u32, String)>,
    Json(req): Json<UpdateSnapshotConfigRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    validate_snapname(&snapname)?;
    let enc_node = encode_seg(&node);
    let enc_snap = encode_seg(&snapname);
    let bytes = serde_json::to_vec(&serde_json::json!({ "description": req.description }))
        .map_err(|e| AppError::BadRequest(format!("serialization error: {e}")))?;
    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::PUT,
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/snapshot/{enc_snap}/config"),
            Some("application/json"),
            bytes,
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(resp))
}

#[derive(Deserialize, Default)]
struct RollbackSnapshotRequest {
    #[serde(default)]
    start: Option<bool>,
}

async fn handle_rollback_snapshot(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid, snapname)): Path<(String, String, u32, String)>,
    body: Option<Json<RollbackSnapshotRequest>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    validate_snapname(&snapname)?;

    let req = body.map(|Json(v)| v).unwrap_or_default();
    let mut form = Vec::new();
    if req.start.unwrap_or(false) {
        form.push(("start".to_string(), "1".to_string()));
    }
    let before_map =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
            .map(|(m, _, _, _)| m)
            .unwrap_or_default();

    let enc_node = encode_seg(&node);
    let enc_snap = encode_seg(&snapname);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/snapshot/{enc_snap}/rollback"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _, _)) =
        fetch_guest_effective_snapshot(&state.pve, &req_session.upstream_auth, &node, gtype, vmid)
            .await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: guest_target(vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Rollback Snapshot ({snapname})"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest,
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(upid) }),
    ))
}

async fn handle_delete_snapshot(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid, snapname)): Path<(String, String, u32, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    validate_snapname(&snapname)?;
    let enc_node = encode_seg(&node);
    let enc_snap = encode_seg(&snapname);
    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::DELETE,
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/snapshot/{enc_snap}"),
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(resp))
}

#[derive(Deserialize)]
struct CloneGuestRequest {
    newid: u32,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    full: Option<bool>,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    pool: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    snapname: Option<String>,
}

async fn handle_clone_guest(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<CloneGuestRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    validate_vmid(req.newid)?;

    let effective_name = req.name.as_deref().or(req.hostname.as_deref());
    if let Some(n) = effective_name {
        validate_dns_name(n, "clone name")?;
    }

    let mut form = vec![("newid".to_string(), req.newid.to_string())];
    if let Some(n) = effective_name.map(str::trim).filter(|s| !s.is_empty()) {
        form.push((
            if gtype == "qemu" { "name" } else { "hostname" }.to_string(),
            n.to_string(),
        ));
    }
    if let Some(t) = req
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_segment(t, "target node")?;
        form.push(("target".to_string(), t.to_string()));
    }
    if let Some(full) = req.full {
        form.push(("full".to_string(), if full { "1" } else { "0" }.to_string()));
    }
    if let Some(st) = req
        .storage
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_segment(st, "storage")?;
        form.push(("storage".to_string(), st.to_string()));
    }
    if let Some(pool) = req.pool.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_segment(pool, "pool")?;
        form.push(("pool".to_string(), pool.to_string()));
    }
    if let Some(desc) = req.description.as_deref() {
        form.push(("description".to_string(), desc.to_string()));
    }
    if let Some(snap) = req
        .snapname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_snapname(snap)?;
        form.push(("snapname".to_string(), snap.to_string()));
    }

    let enc_node = encode_seg(&node);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/clone"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();

    Ok(Json(serde_json::json!({
        "data": {
            "upid": sanitize_json_value(upid),
            "vmid": req.newid,
            "node": req.target.unwrap_or(node)
        }
    })))
}

#[derive(Deserialize)]
struct MassCloneRequest {
    count: u32,
    name_prefix: String,
    #[serde(default)]
    start_vmid: Option<u32>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    full: Option<bool>,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    pool: Option<String>,
    #[serde(default)]
    start_after_clone: Option<bool>,
}

async fn handle_mass_clone_guest(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<MassCloneRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    if !(1..=50).contains(&req.count) {
        return Err(AppError::BadRequest(
            "mass-clone count must be between 1 and 50".to_string(),
        ));
    }
    let prefix = req.name_prefix.trim();
    if prefix.is_empty() {
        return Err(AppError::BadRequest("name_prefix is required".to_string()));
    }
    if prefix.len() > 59 {
        return Err(AppError::BadRequest(
            "name_prefix must be at most 59 characters so generated names stay within 63 chars"
                .to_string(),
        ));
    }
    validate_dns_name(prefix, "name_prefix")?;
    if let Some(st) = req
        .storage
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_segment(st, "storage")?;
    }
    if let Some(pool) = req.pool.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_segment(pool, "pool")?;
    }

    let target_node = req
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&node)
        .to_string();
    validate_segment(&target_node, "target node")?;

    let allocated = allocate_free_vmids(&state, &req_session, req.start_vmid, req.count).await?;
    let enc_node = encode_seg(&node);
    let enc_target = encode_seg(&target_node);
    let name_key = if gtype == "qemu" { "name" } else { "hostname" };
    let full_val = if req.full.unwrap_or(true) { "1" } else { "0" };

    let mut clones = Vec::with_capacity(allocated.len());
    for (idx, newid) in allocated.into_iter().enumerate() {
        let clone_name = format!("{prefix}-{:02}", idx + 1);
        let mut form = vec![
            ("newid".to_string(), newid.to_string()),
            (name_key.to_string(), clone_name.clone()),
            ("target".to_string(), target_node.clone()),
            ("full".to_string(), full_val.to_string()),
        ];
        if let Some(st) = req
            .storage
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            form.push(("storage".to_string(), st.to_string()));
        }
        if let Some(pool) = req.pool.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            form.push(("pool".to_string(), pool.to_string()));
        }

        let upid: serde_json::Value = state
            .pve
            .post_form_json(
                &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/clone"),
                &form,
                &req_session.upstream_auth,
            )
            .await?;

        let mut start_upid = serde_json::Value::Null;
        if req.start_after_clone.unwrap_or(false)
            && let Ok(su) = state
                .pve
                .post_form_json::<serde_json::Value>(
                    &format!("/api2/json/nodes/{enc_target}/{gtype}/{newid}/status/start"),
                    &[],
                    &req_session.upstream_auth,
                )
                .await
        {
            start_upid = sanitize_json_value(su);
        }

        clones.push(serde_json::json!({
            "vmid": newid,
            "name": clone_name,
            "node": target_node,
            "upid": sanitize_json_value(upid),
            "start_upid": start_upid
        }));
    }

    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": {
            "count": clones.len(),
            "clones": clones
        }
    })))
}

#[derive(Deserialize)]
struct MigrateGuestRequest {
    target: String,
    #[serde(default)]
    online: Option<bool>,
    #[serde(default)]
    with_local_disks: Option<bool>,
}

async fn handle_migrate_guest(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<MigrateGuestRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;

    let target = req.target.trim();
    validate_segment(target, "target node")?;
    if target == node {
        return Err(AppError::BadRequest(
            "target node must differ from current node".to_string(),
        ));
    }

    let mut form = vec![("target".to_string(), target.to_string())];
    if gtype == "qemu" {
        if req.online.unwrap_or(false) {
            form.push(("online".to_string(), "1".to_string()));
        }
        if req.with_local_disks.unwrap_or(true) {
            form.push(("with-local-disks".to_string(), "1".to_string()));
        }
    } else if req.online.unwrap_or(false) {
        form.push(("restart".to_string(), "1".to_string()));
    }

    let enc_node = encode_seg(&node);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/migrate"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();

    Ok(Json(serde_json::json!({
        "data": {
            "upid": sanitize_json_value(upid),
            "target": target,
            "vmid": vmid
        }
    })))
}

async fn handle_convert_template(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let upid: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/template"),
            &[],
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(upid) }),
    ))
}

#[derive(Deserialize, Default)]
struct DestroyGuestQuery {
    #[serde(default)]
    purge: Option<bool>,
    #[serde(default)]
    destroy_unreferenced_disks: Option<bool>,
}

async fn handle_destroy_guest(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Query(query): Query<DestroyGuestQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);

    // Explicit Protection Guard & Running Guard pre-check
    let cfg_path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config");
    let status_path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/status/current");
    let (cfg_res, status_res) = tokio::join!(
        state
            .pve
            .get_json::<serde_json::Value>(&cfg_path, &req_session.upstream_auth),
        state
            .pve
            .get_json::<serde_json::Value>(&status_path, &req_session.upstream_auth),
    );
    let cfg = cfg_res?;
    if is_truthy_json(cfg.get("protection")) {
        return Err(AppError::BadRequest(format!(
            "Guest {vmid} has Protection enabled; disable Protection in Options before destroying"
        )));
    }
    let status = status_res?;
    if status.get("status").and_then(|v| v.as_str()) != Some("stopped") {
        return Err(AppError::BadRequest(format!(
            "Stop guest {vmid} before destroying"
        )));
    }

    let purge = if query.purge.unwrap_or(true) { 1 } else { 0 };
    let destroy_unref = if query.destroy_unreferenced_disks.unwrap_or(true) {
        1
    } else {
        0
    };
    let upstream = format!(
        "/api2/json/nodes/{enc_node}/{gtype}/{vmid}?purge={purge}&destroy-unreferenced-disks={destroy_unref}"
    );
    let resp = state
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
    Ok(Json(resp))
}

// =============================================================================
// Stage M2: QEMU Guest Agent Power Tools & SPICE .vv Launcher
// =============================================================================

const MAX_QGA_INPUT_BYTES: usize = 32 * 1024;
const MAX_QGA_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
struct QgaExecPayload {
    command: Vec<String>,
    #[serde(default, alias = "input-data")]
    input_data: Option<String>,
}

async fn handle_qga_exec(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, vmid)): Path<(String, u32)>,
    Json(payload): Json<QgaExecPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(vmid)?;
    if payload.command.is_empty() || payload.command.len() > 64 {
        return Err(AppError::BadRequest(
            "command must contain between 1 and 64 arguments".to_string(),
        ));
    }
    if payload.command[0].trim().is_empty() {
        return Err(AppError::BadRequest(
            "command[0] executable cannot be empty".to_string(),
        ));
    }
    for arg in &payload.command {
        if arg.len() > 4096 || arg.contains('\0') {
            return Err(AppError::BadRequest(
                "command argument contains NUL byte or exceeds 4096 bytes".to_string(),
            ));
        }
    }
    if let Some(ref input) = payload.input_data
        && input.len() > MAX_QGA_INPUT_BYTES
    {
        return Err(AppError::BadRequest(format!(
            "input_data exceeds maximum {MAX_QGA_INPUT_BYTES} bytes (32 KiB)"
        )));
    }

    let enc_node = encode_seg(&node);
    let mut body = serde_json::json!({ "command": payload.command });
    if let Some(input) = payload.input_data
        && !input.is_empty()
    {
        body["input-data"] = serde_json::Value::String(input);
    }

    let raw_bytes = serde_json::to_vec(&body).map_err(|e| AppError::BadRequest(e.to_string()))?;
    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_node}/qemu/{vmid}/agent/exec"),
            Some("application/json"),
            raw_bytes,
            &req_session.upstream_auth,
        )
        .await?;
    let pid = resp
        .get("data")
        .and_then(|d| d.get("pid"))
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            AppError::Internal("upstream guest agent exec did not return a pid".to_string())
        })?;
    Ok(Json(serde_json::json!({
        "pid": pid,
        "data": { "pid": pid }
    })))
}

#[derive(Deserialize)]
struct QgaExecStatusQuery {
    pid: u64,
}

fn bound_and_scrub_qga_output(raw: &str) -> (String, bool) {
    let scrubbed = sanitize_secrets(raw);
    if scrubbed.len() <= MAX_QGA_OUTPUT_BYTES {
        return (scrubbed, false);
    }
    let mut end = MAX_QGA_OUTPUT_BYTES;
    while end > 0 && !scrubbed.is_char_boundary(end) {
        end -= 1;
    }
    (scrubbed[..end].to_string(), true)
}

async fn handle_qga_exec_status(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<QgaExecStatusQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(vmid)?;
    if query.pid == 0 {
        return Err(AppError::BadRequest("pid must be >= 1".to_string()));
    }
    let enc_node = encode_seg(&node);
    let raw: serde_json::Value = state
        .pve
        .get_json(
            &format!(
                "/api2/json/nodes/{enc_node}/qemu/{vmid}/agent/exec-status?pid={}",
                query.pid
            ),
            &req_session.upstream_auth,
        )
        .await?;
    let exited = raw.get("exited").and_then(|v| v.as_u64()).unwrap_or(0);
    let exitcode = raw.get("exitcode").and_then(|v| v.as_i64());
    let (out_data, out_trunc) =
        bound_and_scrub_qga_output(raw.get("out-data").and_then(|v| v.as_str()).unwrap_or(""));
    let (err_data, err_trunc) =
        bound_and_scrub_qga_output(raw.get("err-data").and_then(|v| v.as_str()).unwrap_or(""));
    Ok(Json(serde_json::json!({
        "data": {
            "exited": exited,
            "exitcode": exitcode,
            "out-data": out_data,
            "err-data": err_data,
            "out-truncated": if out_trunc { 1 } else { 0 },
            "err-truncated": if err_trunc { 1 } else { 0 }
        }
    })))
}

async fn handle_qga_fstrim(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, vmid)): Path<(String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_node}/qemu/{vmid}/agent/fstrim"),
            None,
            Vec::new(),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(resp)))
}

#[derive(Deserialize)]
struct QgaSetPasswordPayload {
    username: String,
    password: String,
    #[serde(default)]
    crypted: Option<bool>,
}

async fn handle_qga_set_user_password(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, vmid)): Path<(String, u32)>,
    Json(payload): Json<QgaSetPasswordPayload>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(vmid)?;
    let username = payload.username.trim();
    if username.is_empty()
        || username.len() > 64
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::BadRequest(
            "username must be 1..64 ASCII identifier characters".to_string(),
        ));
    }
    if payload.password.is_empty()
        || payload.password.len() > 256
        || payload.password.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(
            "password must be 1..256 printable characters".to_string(),
        ));
    }
    let crypted = payload.crypted.unwrap_or(false);
    let enc_node = encode_seg(&node);
    let form = vec![
        ("username".to_string(), username.to_string()),
        ("password".to_string(), payload.password),
        (
            "crypted".to_string(),
            if crypted { "1" } else { "0" }.to_string(),
        ),
    ];
    let _ = state
        .pve
        .post_form_json::<serde_json::Value>(
            &format!("/api2/json/nodes/{enc_node}/qemu/{vmid}/agent/set-user-password"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;

    // Record masked audit entry in Time-Machine journal — NEVER store raw password.
    let mut after_map = BTreeMap::new();
    after_map.insert("qga_user".to_string(), serde_json::json!(username));
    after_map.insert("qga_password".to_string(), serde_json::json!(SECRET_MASK));
    after_map.insert(
        "qga_crypted".to_string(),
        serde_json::json!(if crypted { 1 } else { 0 }),
    );
    let mut forced = BTreeSet::new();
    forced.insert("qga_password".to_string());
    state.journal.record(RecordParams {
        cluster_id: state.cluster_id.clone(),
        target: guest_target(vmid),
        actor: req_session.session.username.clone(),
        operation: format!("QGA Set OS Password ({username})"),
        before_raw: BTreeMap::new(),
        after_raw: after_map,
        forced_modified_keys: forced,
        digest: None,
        rollback_of: None,
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });

    Ok(Json(serde_json::json!({
        "data": {
            "ok": true,
            "username": username,
            "crypted": crypted
        }
    })))
}

#[derive(Deserialize, Default)]
struct SpiceProxyPayload {
    #[serde(default)]
    proxy: Option<String>,
}

fn format_virt_viewer_ini(raw: &serde_json::Value) -> String {
    let mut out = String::from("[virt-viewer]\n");
    let clean_val = |v: &serde_json::Value| -> Option<String> {
        let s = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
            _ => return None,
        };
        let stripped: String = s
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
            .collect();
        if stripped.is_empty() {
            None
        } else {
            Some(stripped)
        }
    };

    let ordered_keys = [
        "type",
        "title",
        "host",
        "port",
        "tls-port",
        "password",
        "proxy",
        "ca",
        "host-subject",
        "toggle-fullscreen",
        "release-cursor",
        "secure-attention",
    ];
    let mut saw_type = false;
    if let Some(map) = raw.as_object() {
        for key in ordered_keys {
            if let Some(val) = map.get(key).and_then(clean_val) {
                if key == "type" {
                    saw_type = true;
                }
                out.push_str(key);
                out.push('=');
                out.push_str(&val);
                out.push('\n');
            }
        }
        for (k, v) in map {
            if ordered_keys.contains(&k.as_str())
                || k == "delete-this-file"
                || k == "pve-port"
                || !k
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                continue;
            }
            if let Some(val) = clean_val(v) {
                out.push_str(k);
                out.push('=');
                out.push_str(&val);
                out.push('\n');
            }
        }
    }
    if !saw_type {
        out.push_str("type=spice\n");
    }
    out.push_str("delete-this-file=1\n");
    out
}

async fn handle_guest_spiceproxy(
    State(state): State<GuestState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    body: Option<Json<SpiceProxyPayload>>,
) -> Result<Response, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let mut form = Vec::new();
    if let Some(Json(payload)) = body
        && let Some(proxy) = payload
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        if proxy.len() > 253
            || !proxy
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        {
            return Err(AppError::BadRequest("invalid SPICE proxy host".to_string()));
        }
        form.push(("proxy".to_string(), proxy.to_string()));
    }
    let raw: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/spiceproxy"),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    let vv_payload = format_virt_viewer_ini(&raw);
    let mut resp = (StatusCode::OK, vv_payload).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-virt-viewer; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"pve-spice-{vmid}.vv\""))
    {
        resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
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
    use crate::routes::proxy::{ProxyState, proxy_router};
    use clap::Parser;
    use std::time::Duration;
    use tokio::net::TcpListener;

    struct TestGuestHarness {
        _cluster: MockPveCluster,
        base_url: String,
        http: reqwest::Client,
        server_handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestGuestHarness {
        fn drop(&mut self) {
            self.server_handle.abort();
        }
    }

    async fn spawn_guest_harness(version: MockVersionConfig) -> TestGuestHarness {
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

        let guest_state = GuestState {
            cluster_id: "prod-dc1".to_string(),
            journal: RevisionJournal::new(),
            pve: Arc::clone(&pve),
            auth: Arc::clone(&auth),
            collector: Arc::clone(&collector),
            capabilities: Arc::clone(&capabilities),
        };
        let proxy_state = ProxyState {
            pve,
            auth: Arc::clone(&auth),
            collector,
            capabilities,
        };

        let app = Router::new()
            .merge(auth_router().with_state(auth))
            .merge(guest_router().with_state(guest_state))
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
        TestGuestHarness {
            _cluster: cluster,
            base_url: format!("http://{addr}"),
            http,
            server_handle,
        }
    }

    async fn login_root(h: &TestGuestHarness) -> (String, String) {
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
    async fn qemu_and_lxc_wizard_creation_validation_and_pve_compat_defaults() {
        // PVE 8.4 harness -> x86-64-v2-AES + BC:24:11 MAC + Win11 OVMF/TPM
        let h8 = spawn_guest_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h8).await;

        // Invalid VMID (<100) rejected with 400
        let bad_vmid = h8
            .http
            .post(format!("{}/api/nodes/pve-01/qemu", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "vmid": 42, "name": "bad-vm" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_vmid.status(), 400);

        // Missing CSRF rejected with 403
        let no_csrf = h8
            .http
            .post(format!("{}/api/nodes/pve-01/qemu", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .json(&serde_json::json!({ "vmid": 104, "name": "win11-test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403);

        // Nextid allocation
        let next: serde_json::Value = h8
            .http
            .get(format!("{}/api/cluster/nextid", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(next["data"]["vmid"], 104);

        // Create Windows 11 VM (auto q35 + ovmf + x86-64-v2-AES + BC:24:11 MAC)
        let create_vm = h8
            .http
            .post(format!("{}/api/nodes/pve-01/qemu", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 104,
                "name": "win11-dev",
                "ostype": "win11",
                "win11_preset": true,
                "efidisk0": "local-nvme:1,efitype=4m,pre-enrolled-keys=1",
                "tpmstate0": "local-nvme:1,version=v2.0",
                "scsi0": "local-nvme:64,discard=on,iothread=1",
                "net0": "virtio,bridge=vmbr0,firewall=1",
                "cores": 4,
                "memory": 4096
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_vm.status(), 200);
        let vm_cfg: serde_json::Value = h8
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/104/config",
                h8.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(vm_cfg["data"]["config"]["bios"], "ovmf");
        assert_eq!(vm_cfg["data"]["config"]["machine"], "q35");
        assert_eq!(vm_cfg["data"]["config"]["cpu"], "x86-64-v2-AES");
        assert_eq!(vm_cfg["data"]["config"]["scsihw"], "virtio-scsi-single");
        assert!(
            vm_cfg["data"]["config"]["net0"]
                .as_str()
                .unwrap()
                .contains("BC:24:11:")
        );
        assert!(
            vm_cfg["data"]["config"]["scsi0"]
                .as_str()
                .unwrap()
                .contains("size=64G")
        );

        // Create LXC: missing ostemplate -> 400
        let bad_lxc = h8
            .http
            .post(format!("{}/api/nodes/pve-01/lxc", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 205,
                "ostemplate": "",
                "rootfs": "local-nvme:8"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_lxc.status(), 400);

        // Create LXC valid (password scrubbed, unprivileged+nesting)
        let create_lxc = h8
            .http
            .post(format!("{}/api/nodes/pve-01/lxc", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 205,
                "hostname": "api-worker",
                "ostemplate": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
                "rootfs": "local-nvme:12",
                "mp0": "local-nvme:20,mp=/var/lib/data,backup=1",
                "unprivileged": 1,
                "features": "nesting=1",
                "password": "ultra-secret-lxc-pass",
                "net0": "name=eth0,bridge=vmbr0,ip=192.168.10.75/24,gw=192.168.10.1",
                "nameserver": "1.1.1.1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_lxc.status(), 200);
        let lxc_cfg_text = h8
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/lxc/205/config",
                h8.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!lxc_cfg_text.contains("ultra-secret-lxc-pass"));
        assert!(lxc_cfg_text.contains("api-worker"));
        assert!(lxc_cfg_text.contains("subvol-205-disk-0"));

        // PVE 7.4 harness -> kvm64 default CPU & 52:54:00 MAC
        let h7 = spawn_guest_harness(MockVersionConfig {
            version: "7.4-19".into(),
            release: "7.4".into(),
            ..Default::default()
        })
        .await;
        let (cookie7, csrf7) = login_root(&h7).await;
        let create_v7 = h7
            .http
            .post(format!("{}/api/nodes/pve-01/qemu", h7.base_url))
            .header(reqwest::header::COOKIE, &cookie7)
            .header(CSRF_HEADER_NAME, &csrf7)
            .json(&serde_json::json!({
                "vmid": 105,
                "name": "legacy-vm",
                "net0": "virtio,bridge=vmbr0"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_v7.status(), 200);
        let cfg7: serde_json::Value = h7
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/105/config",
                h7.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie7)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cfg7["data"]["config"]["cpu"], "kvm64");
        assert!(
            cfg7["data"]["config"]["net0"]
                .as_str()
                .unwrap()
                .contains("52:54:00:")
        );
    }

    #[tokio::test]
    async fn digest_optimistic_lock_pending_diff_and_revert_and_reboot_apply() {
        let h = spawn_guest_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        let initial: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let digest1 = initial["data"]["digest"].as_str().unwrap().to_string();
        assert_eq!(digest1.len(), 40);
        // Seeded pending change on memory (12288)
        assert!(
            initial["data"]["pending"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["key"] == "memory" && r["pending"] == 12288)
        );

        // Malformed digest -> 400
        let bad_digest = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "digest": "not-a-sha1", "cores": 6 }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_digest.status(), 400);

        // Valid digest updates running VM -> stages cores & new hostpci0 into /pending and changes digest
        let upd1 = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": digest1,
                "cores": 6,
                "hostpci0": "0000:01:00.0,pcie=1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(upd1.status(), 200);
        let upd1_json: serde_json::Value = upd1.json().await.unwrap();
        let digest2 = upd1_json["data"]["digest"].as_str().unwrap().to_string();
        assert_ne!(digest1, digest2);
        assert_eq!(upd1_json["data"]["config"]["cores"], 4); // live config unchanged until reboot
        assert_eq!(upd1_json["data"]["pending_map"]["cores"]["pending"], 6);
        assert_eq!(
            upd1_json["data"]["pending_map"]["hostpci0"]["pending"],
            "0000:01:00.0,pcie=1"
        );

        // Stale digest1 -> 409 Conflict
        let stale = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "digest": digest1, "cores": 8 }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), 409);

        // Revert pending `cores`
        let rev = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/pending/revert",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "keys": ["cores"], "digest": digest2 }))
            .send()
            .await
            .unwrap();
        assert_eq!(rev.status(), 200);
        let rev_json: serde_json::Value = rev.json().await.unwrap();
        assert!(rev_json["data"]["pending_map"].get("cores").is_none());
        assert!(rev_json["data"]["pending_map"].get("memory").is_some());

        // Reboot VM 100 -> applies remaining pending changes (memory=12288, hostpci0)
        let reboot = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/status/reboot",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(reboot.status(), 200);

        let after_reboot: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_reboot["data"]["config"]["memory"], 12288);
        assert_eq!(
            after_reboot["data"]["config"]["hostpci0"],
            "0000:01:00.0,pcie=1"
        );
        assert!(
            after_reboot["data"]["pending"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn disk_resize_move_pci_iommu_and_cloudinit_roundtrip() {
        let h = spawn_guest_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        // Enriched PCI IOMMU metadata (Group 14 shared vs Group 22 isolated)
        let pci: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/hardware/pci", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let gpu = pci["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == "0000:01:00.0")
            .unwrap();
        assert_eq!(gpu["iommu_shared"], true);
        assert_eq!(gpu["iommu_peers"].as_array().unwrap().len(), 1);
        let nic = pci["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == "0000:04:00.0")
            .unwrap();
        assert_eq!(nic["iommu_shared"], false);

        // Disk shrink rejected (400)
        let shrink = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/disk/resize",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "disk": "scsi0", "size": "-10G" }))
            .send()
            .await
            .unwrap();
        assert_eq!(shrink.status(), 400);

        // Disk grow +16G preserves discard=on,iothread=1 -> size=80G
        let grow = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/disk/resize",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "disk": "scsi0", "size": "+16G" }))
            .send()
            .await
            .unwrap();
        assert_eq!(grow.status(), 200);

        // Move scsi0 from local-nvme -> ceph-rbd keeping source as unused0
        let mv = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/disk/move",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "disk": "scsi0",
                "storage": "ceph-rbd",
                "delete_source": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mv.status(), 200);

        let cfg_after: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let scsi0 = cfg_after["data"]["config"]["scsi0"].as_str().unwrap();
        assert!(scsi0.starts_with("ceph-rbd:vm-100-disk-0"));
        assert!(scsi0.contains("discard=on"));
        assert!(scsi0.contains("size=80G"));
        assert_eq!(
            cfg_after["data"]["config"]["unused0"],
            "local-nvme:vm-100-disk-0"
        );

        // Cloud-Init update with cipassword (never leaked) & multi-line sshkeys (URL-encoded roundtrip)
        let digest = cfg_after["data"]["digest"].as_str().unwrap();
        let ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ops@prod";
        let ci_resp = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": digest,
                "ciuser": "devops",
                "cipassword": "never-leak-this-ci-secret",
                "sshkeys": ssh_key,
                "ipconfig0": "ip=192.168.10.120/24,gw=192.168.10.1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ci_resp.status(), 200);
        let ci_text = ci_resp.text().await.unwrap();
        assert!(!ci_text.contains("never-leak-this-ci-secret"));
        let ci_json: serde_json::Value = serde_json::from_str(&ci_text).unwrap();
        assert_eq!(ci_json["data"]["config"]["ciuser"], "devops");
        assert_eq!(ci_json["data"]["config"]["sshkeys_decoded"], ssh_key);

        // Regenerate Cloud-Init image
        let regen = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/qemu/100/cloudinit",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(regen.status(), 200);
    }

    #[tokio::test]
    async fn snapshots_tree_rollback_clone_mass_clone_migrate_template_and_protection() {
        let h = spawn_guest_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        // 1. Snapshots: create with vmstate=1, mutate config, rollback restores original
        let snap_create = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/snapshots",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "snapname": "before-test-edit",
                "description": "Live RAM checkpoint",
                "vmstate": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(snap_create.status(), 200);

        let snap_list: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/snapshots",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!snap_list["data"]["tree"].as_array().unwrap().is_empty());

        // Mutate tags live
        let cfg1: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let d1 = cfg1["data"]["digest"].as_str().unwrap();
        let _ = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "digest": d1, "tags": "mutated-tag" }))
            .send()
            .await
            .unwrap();

        // Rollback to before-test-edit restores tags="prod;k8s"
        let rb = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/snapshots/before-test-edit/rollback",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(rb.status(), 200);
        let cfg_rb: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cfg_rb["data"]["config"]["tags"], "prod;k8s");

        // 2. Mass-Clone from template 9000 (3 linked clones)
        let mc = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/9000/mass-clone",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "count": 3,
                "name_prefix": "k8s-worker",
                "target": "pve-02",
                "full": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mc.status(), 200);
        let mc_json: serde_json::Value = mc.json().await.unwrap();
        assert_eq!(mc_json["data"]["count"], 3);
        let clones = mc_json["data"]["clones"].as_array().unwrap();
        assert_eq!(clones[0]["vmid"], 104);
        assert_eq!(clones[1]["vmid"], 105);
        assert_eq!(clones[2]["vmid"], 106);

        // 3. Migrate VM 100 online from pve-01 -> pve-02
        let mig = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/migrate",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "target": "pve-02",
                "online": true,
                "with_local_disks": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mig.status(), 200);
        let moved_status = h
            .http
            .get(format!(
                "{}/api/nodes/pve-02/guests/qemu/100/status",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(moved_status.status(), 200);

        // 4. Convert to Template: running VM 101 rejected (400); stopped VM 103 succeeds
        let tmpl_running = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/101/template",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(tmpl_running.status(), 400);

        let tmpl_ok = h
            .http
            .post(format!(
                "{}/api/nodes/pve-02/guests/qemu/103/template",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(tmpl_ok.status(), 200);

        // Starting a template must fail (400)
        let start_tmpl = h
            .http
            .post(format!(
                "{}/api/nodes/pve-02/guests/qemu/103/status/start",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(start_tmpl.status(), 400);

        // 5. Protection Guard on VM 101 (seeded with protection=1): destroy blocked even after stop
        let _ = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/guests/qemu/101/status/stop",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        let blocked_del = h
            .http
            .delete(format!("{}/api/nodes/pve-01/guests/qemu/101", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_del.status(), 400);

        // Disable protection on 101 -> destroy succeeds
        let cfg101: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/101/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let d101 = cfg101["data"]["digest"].as_str().unwrap();
        let unprot = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/101/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "digest": d101, "protection": 0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(unprot.status(), 200);

        let del_ok = h
            .http
            .delete(format!("{}/api/nodes/pve-01/guests/qemu/101", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_ok.status(), 200);
    }

    #[tokio::test]
    async fn stage9_guest_rejects_pem_private_key_in_sshkeys_and_handles_sha256_digest_and_conflict()
     {
        let h = spawn_guest_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        let cfg: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let digest = cfg["data"]["digest"].as_str().unwrap();

        // 1. Percent-encoded PEM private key in sshkeys must be rejected (400) and never leaked
        let pem_encoded = "-----BEGIN%20OPENSSH%20PRIVATE%20KEY-----%0Ab3BlbnNzaC1rZXktdjE%3D%0A-----END%20OPENSSH%20PRIVATE%20KEY-----";
        let pem_resp = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": digest,
                "sshkeys": pem_encoded
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(pem_resp.status(), 400);
        let pem_text = pem_resp.text().await.unwrap();
        assert!(!pem_text.contains("b3BlbnNzaC1rZXktdjE"));

        // 2. 64-char SHA-256 hex digest passes format validation (reaches upstream -> 409 conflict, not 400)
        let sha256_fake = "a".repeat(64);
        let sha256_resp = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/guests/qemu/100/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "digest": sha256_fake,
                "description": "test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sha256_resp.status(), 409);

        // 3. map_digest_conflict maps PVE "detected modified configuration" & errors.digest -> 409
        let mapped1 = map_digest_conflict(AppError::UpstreamStatus {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "detected modified configuration - file changed by other user".into(),
            errors: None,
        });
        assert_eq!(mapped1.status_code(), StatusCode::CONFLICT);

        let mapped2 = map_digest_conflict(AppError::UpstreamStatus {
            status: StatusCode::BAD_REQUEST,
            message: "Parameter verification failed".into(),
            errors: Some(serde_json::json!({ "digest": "stale" })),
        });
        assert_eq!(mapped2.status_code(), StatusCode::CONFLICT);
    }
}
