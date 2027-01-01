use crate::auth::{AuthManager, RequireSession};
use crate::error::{AppError, sanitize_json_value, sanitize_secrets};
use crate::pve::client::PveClient;
use crate::pve::collector::ClusterCollector;
use crate::pve::compat::{PveCapabilities, PveVersion};
use crate::pve::serde_flex::PveStorageEntry;
use crate::pve::{decode_base64, encode_base64};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, FromRef, Path, Query, State};
use axum::http::header::{
    CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use dashmap::DashMap;
use futures_util::StreamExt;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::{RwLock, watch};
use url::Url;

#[derive(Clone)]
pub struct StorageState {
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub collector: Arc<ClusterCollector>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
    pub active_uploads: Arc<DashMap<String, watch::Sender<bool>>>,
}

impl StorageState {
    pub fn new(
        pve: Arc<PveClient>,
        auth: Arc<AuthManager>,
        collector: Arc<ClusterCollector>,
        capabilities: Arc<RwLock<Option<PveCapabilities>>>,
    ) -> Self {
        Self {
            pve,
            auth,
            collector,
            capabilities,
            active_uploads: Arc::new(DashMap::new()),
        }
    }
}

impl FromRef<StorageState> for Arc<AuthManager> {
    fn from_ref(state: &StorageState) -> Self {
        Arc::clone(&state.auth)
    }
}

pub fn storage_router() -> Router<StorageState> {
    Router::new()
        .route("/api/nodes/{node}/storage", get(handle_list_node_storage))
        .route(
            "/api/nodes/{node}/storage/{storage}/content",
            get(handle_list_storage_content),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/content/{*volume}",
            get(handle_get_volume)
                .put(handle_update_volume)
                .delete(handle_delete_volume),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/upload",
            post(handle_streaming_upload).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/upload/{upload_id}",
            delete(handle_cancel_upload),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/download-url",
            post(handle_download_url),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/oci-pull",
            post(handle_oci_pull),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/verify",
            post(handle_storage_verify),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/file-restore/list",
            get(handle_file_restore_list),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/file-restore/download",
            get(handle_file_restore_download),
        )
        .route(
            "/api/nodes/{node}/storage/{storage}/file-restore/restore",
            post(handle_file_restore_restore),
        )
        .route(
            "/api/nodes/{node}/aplinfo",
            get(handle_list_aplinfo).post(handle_download_aplinfo),
        )
        .route("/api/nodes/{node}/vzdump", post(handle_vzdump))
        .route("/api/nodes/{node}/restore", post(handle_restore_backup))
}

fn validate_segment(seg: &str, label: &str) -> Result<(), AppError> {
    if matches!(label, "node" | "storage" | "content" | "upload_id" | "pool") {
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

fn decode_and_validate_volid(
    raw: &str,
    expected_storage: Option<&str>,
) -> Result<String, AppError> {
    let trimmed = raw.trim().trim_start_matches('/');
    let decoded = percent_decode_str(trimmed)
        .decode_utf8()
        .map_err(|_| AppError::BadRequest("invalid UTF-8 volume identifier".to_string()))?
        .to_string();
    let decoded_pass2 = percent_decode_str(&decoded)
        .decode_utf8()
        .map_err(|_| AppError::BadRequest("invalid UTF-8 volume identifier".to_string()))?;
    if decoded_pass2.contains("..")
        || decoded_pass2.contains('\\')
        || decoded_pass2.contains('\0')
        || decoded_pass2.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(
            "invalid Proxmox volume identifier".to_string(),
        ));
    }
    let Some((vol_storage, rel)) = decoded.split_once(':') else {
        return Err(AppError::BadRequest(
            "invalid Proxmox volume identifier".to_string(),
        ));
    };
    crate::security::validate_strict_identifier(vol_storage, "storage")?;
    if vol_storage.is_empty()
        || rel.is_empty()
        || decoded.contains("..")
        || decoded.contains('\\')
        || decoded.contains('\0')
        || decoded.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(
            "invalid Proxmox volume identifier".to_string(),
        ));
    }
    if let Some(expected) = expected_storage
        && vol_storage != expected
    {
        return Err(AppError::BadRequest(format!(
            "volume identifier '{decoded}' does not belong to storage '{expected}'"
        )));
    }
    Ok(decoded)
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

fn encode_seg(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

fn validate_vmid(vmid: u32) -> Result<(), AppError> {
    crate::security::validate_vmid(vmid).map(|_| ())
}

fn validate_checksum(algo: Option<&str>, checksum: Option<&str>) -> Result<(), AppError> {
    let Some(sum) = checksum.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let alg = algo
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest(
                "checksum-algorithm is required when checksum is provided".to_string(),
            )
        })?
        .to_ascii_lowercase();
    let expected_len = match alg.as_str() {
        "md5" => 32,
        "sha1" => 40,
        "sha256" => 64,
        "sha512" => 128,
        other => {
            return Err(AppError::BadRequest(format!(
                "unsupported checksum-algorithm '{other}' (expected sha256, sha512, sha1, or md5)"
            )));
        }
    };
    if sum.len() != expected_len || !sum.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest(format!(
            "invalid {alg} checksum: expected {expected_len} hexadecimal characters"
        )));
    }
    Ok(())
}

async fn effective_capabilities(state: &StorageState) -> PveCapabilities {
    state
        .capabilities
        .read()
        .await
        .clone()
        .unwrap_or_else(|| PveCapabilities::from_version(PveVersion::parse("8.4.0", "8.4", "")))
}

async fn resolve_node_base(state: &StorageState, node: &str) -> Url {
    let snap = state.collector.snapshot().await;
    state.pve.resolve_node_url(node, &snap.cluster_status)
}

#[derive(Deserialize)]
struct NodeStorageQuery {
    #[serde(default)]
    content: Option<String>,
}

async fn handle_list_node_storage(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Query(query): Query<NodeStorageQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    let content_key = query
        .content
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let upstream = match content_key {
        Some(c) => format!(
            "/api2/json/nodes/{enc_node}/storage?content={}",
            encode_seg(c)
        ),
        None => format!("/api2/json/nodes/{enc_node}/storage"),
    };
    let target_key = format!("storage:{node}:list:{}", content_key.unwrap_or("*"));
    let outcome = state
        .pve
        .probe_secondary_json::<Vec<PveStorageEntry>>(
            &target_key,
            &upstream,
            &req_session.upstream_auth,
        )
        .await?;

    let is_permission_limited = outcome.is_permission_limited();
    let is_degraded = outcome.is_degraded();
    let is_circuit_open = outcome.is_circuit_open();
    let mut list = outcome.into_data_or(Vec::new());

    let caps = effective_capabilities(&state).await;
    if !caps.supports_glusterfs {
        list.retain(|item| {
            !item
                .storage_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("glusterfs"))
        });
    }

    let sanitized: Vec<serde_json::Value> = list
        .into_iter()
        .map(|item| sanitize_json_value(item.into_value()))
        .collect();
    let mut payload = serde_json::json!({
        "data": sanitized,
        "supports_download_url": caps.supports_download_url,
        "supports_glusterfs": caps.supports_glusterfs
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

#[derive(Deserialize)]
struct ContentListQuery {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    vmid: Option<u32>,
}

async fn handle_list_storage_content(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<ContentListQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);

    let mut params = Vec::new();
    let content_key = query
        .content
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(c) = content_key {
        validate_segment(c, "content")?;
        params.push(format!("content={}", encode_seg(c)));
    }
    if let Some(id) = query.vmid {
        validate_vmid(id)?;
        params.push(format!("vmid={id}"));
    }
    let upstream = if params.is_empty() {
        format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/content")
    } else {
        format!(
            "/api2/json/nodes/{enc_node}/storage/{enc_storage}/content?{}",
            params.join("&")
        )
    };
    let vmid_key = query
        .vmid
        .map(|v| v.to_string())
        .unwrap_or_else(|| "*".to_string());
    let target_key = format!(
        "storage:{node}:{storage}:content:{}:{vmid_key}",
        content_key.unwrap_or("*")
    );

    let outcome = state
        .pve
        .probe_secondary_json::<Vec<serde_json::Value>>(
            &target_key,
            &upstream,
            &req_session.upstream_auth,
        )
        .await?;
    let is_permission_limited = outcome.is_permission_limited();
    let is_degraded = outcome.is_degraded();
    let is_circuit_open = outcome.is_circuit_open();
    let list = outcome.into_data_or(Vec::new());
    let sanitized: Vec<serde_json::Value> = list.into_iter().map(sanitize_json_value).collect();

    let mut payload = serde_json::json!({ "data": sanitized });
    if is_permission_limited {
        payload["permission_limited"] = serde_json::json!(true);
    }
    if is_degraded {
        payload["degraded"] = serde_json::json!(true);
        payload["circuit_open"] = serde_json::json!(is_circuit_open);
    }
    Ok(Json(payload))
}

async fn handle_get_volume(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage, raw_volume)): Path<(String, String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let volid = decode_and_validate_volid(&raw_volume, Some(&storage))?;
    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let enc_vol = encode_seg(&volid);
    let upstream = format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/content/{enc_vol}");
    let target_key = format!("storage:{node}:{storage}:vol:{volid}");
    let outcome = state
        .pve
        .probe_secondary_json::<serde_json::Value>(
            &target_key,
            &upstream,
            &req_session.upstream_auth,
        )
        .await?;
    let is_permission_limited = outcome.is_permission_limited();
    let is_degraded = outcome.is_degraded();
    let is_circuit_open = outcome.is_circuit_open();
    let data = outcome.into_data_or(serde_json::Value::Null);
    let mut payload = serde_json::json!({
        "data": sanitize_json_value(data)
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

#[derive(Deserialize, Default)]
struct UpdateVolumeRequest {
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    protected: Option<serde_json::Value>,
}

fn is_truthy_json(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        serde_json::Value::String(s) => {
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        }
        _ => false,
    }
}

async fn handle_update_volume(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage, raw_volume)): Path<(String, String, String)>,
    Json(req): Json<UpdateVolumeRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let volid = decode_and_validate_volid(&raw_volume, Some(&storage))?;

    let mut form: Vec<(String, String)> = Vec::new();
    if let Some(notes) = req.notes {
        if notes.len() > 16 * 1024 {
            return Err(AppError::BadRequest(
                "backup notes exceed 16 KiB limit".to_string(),
            ));
        }
        form.push(("notes".to_string(), notes));
    }
    if let Some(prot) = req.protected {
        form.push((
            "protected".to_string(),
            if is_truthy_json(&prot) { "1" } else { "0" }.to_string(),
        ));
    }
    if form.is_empty() {
        return Err(AppError::BadRequest(
            "at least one of 'notes' or 'protected' must be specified".to_string(),
        ));
    }

    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let enc_vol = encode_seg(&volid);
    let base = resolve_node_base(&state, &node).await;
    let upstream = format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/content/{enc_vol}");
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::PUT,
            &upstream,
            Some(&form),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(envelope))
}

async fn handle_delete_volume(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage, raw_volume)): Path<(String, String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let volid = decode_and_validate_volid(&raw_volume, Some(&storage))?;
    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let enc_vol = encode_seg(&volid);
    let base = resolve_node_base(&state, &node).await;
    let upstream = format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/content/{enc_vol}");
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::DELETE,
            &upstream,
            None,
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(envelope))
}

#[derive(Deserialize, Default)]
struct UploadQuery {
    #[serde(default)]
    upload_id: Option<String>,
}

struct ActiveUploadGuard {
    map: Arc<DashMap<String, watch::Sender<bool>>>,
    id: Option<String>,
}

impl Drop for ActiveUploadGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.map.remove(&id);
        }
    }
}

/// Zero-RAM Streaming Upload (`POST /api/nodes/{node}/storage/{storage}/upload`).
/// Disables Axum's `DefaultBodyLimit` and streams `Body::into_data_stream()` directly into
/// `reqwest::Body::wrap_stream(...)` preserving exact multipart `Content-Type` boundary and
/// optional `Content-Length`, routing directly to `{node}`'s resolved upstream URL, and
/// cancelling upstream immediately on client TCP disconnect or `DELETE .../upload/{upload_id}`.
async fn handle_streaming_upload(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<UploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;

    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let lower_ct = content_type.to_ascii_lowercase();
    if !lower_ct.starts_with("multipart/form-data") || !lower_ct.contains("boundary=") {
        return Err(AppError::BadRequest(
            "upload requires Content-Type: multipart/form-data with boundary".to_string(),
        ));
    }

    let content_length = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let upload_id = query
        .upload_id
        .or_else(|| {
            headers
                .get("x-upload-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(ref uid) = upload_id {
        validate_segment(uid, "upload_id")?;
    }

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let scoped_upload_key = upload_id.as_ref().map(|uid| {
        format!(
            "{}:{}:{}:{}",
            req_session.session.session_id, node, storage, uid
        )
    });
    if let Some(ref key) = scoped_upload_key {
        state.active_uploads.insert(key.clone(), cancel_tx);
    }
    let _guard = ActiveUploadGuard {
        map: Arc::clone(&state.active_uploads),
        id: scoped_upload_key,
    };

    let base = resolve_node_base(&state, &node).await;
    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let upstream_path = format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/upload");

    let data_stream = body.into_data_stream();
    let stream_cancel_rx = cancel_rx.clone();
    let outbound_stream = futures_util::stream::try_unfold(
        (data_stream, stream_cancel_rx),
        |(mut ds, mut crx)| async move {
            if *crx.borrow() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "upload cancelled by client",
                ));
            }
            tokio::select! {
                biased;
                changed = crx.changed() => {
                    if changed.is_ok() && *crx.borrow() {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "upload cancelled by client",
                        ))
                    } else {
                        Ok(None)
                    }
                }
                item = ds.next() => {
                    match item {
                        Some(Ok(chunk)) => Ok(Some((chunk, (ds, crx)))),
                        Some(Err(err)) => Err(std::io::Error::other(sanitize_secrets(&err.to_string()))),
                        None => Ok(None),
                    }
                }
            }
        },
    );

    let req_body = reqwest::Body::wrap_stream(outbound_stream);
    let upstream_fut = state.pve.post_multipart_stream_at_base(
        &base,
        &upstream_path,
        &content_type,
        content_length,
        req_body,
        &req_session.upstream_auth,
    );

    let envelope = tokio::select! {
        res = upstream_fut => res?,
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                return Err(AppError::Conflict("Upload cancelled by user".to_string()));
            }
            return Err(AppError::Conflict("Upload cancelled".to_string()));
        }
    };

    state.collector.notify_wake();
    Ok(Json(envelope))
}

async fn handle_cancel_upload(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage, upload_id)): Path<(String, String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    validate_segment(&upload_id, "upload_id")?;

    let scoped_key = format!(
        "{}:{}:{}:{}",
        req_session.session.session_id, node, storage, upload_id
    );
    let cancelled = if let Some((_, tx)) = state.active_uploads.remove(&scoped_key) {
        let _ = tx.send(true);
        true
    } else {
        false
    };
    Ok(Json(serde_json::json!({
        "data": {
            "upload_id": upload_id,
            "cancelled": cancelled
        }
    })))
}

#[derive(Deserialize)]
struct DownloadUrlRequest {
    url: String,
    filename: String,
    content: String,
    #[serde(default)]
    checksum: Option<String>,
    #[serde(default, alias = "checksum-algorithm")]
    checksum_algorithm: Option<String>,
    #[serde(default, alias = "verify-certificates")]
    verify_certificates: Option<bool>,
}

async fn handle_download_url(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Json(req): Json<DownloadUrlRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;

    let caps = effective_capabilities(&state).await;
    if !caps.supports_download_url {
        return Err(AppError::BadRequest(format!(
            "Direct URL download requires Proxmox VE 8.2+ (cluster is {})",
            caps.version.raw_version
        )));
    }

    let url_trimmed = req.url.trim();
    let parsed_url = Url::parse(url_trimmed)
        .map_err(|_| AppError::BadRequest("invalid download URL".to_string()))?;
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return Err(AppError::BadRequest(
            "download URL must use http:// or https://".to_string(),
        ));
    }

    let filename = req.filename.trim();
    validate_segment(filename, "filename")?;

    let content = req.content.trim().to_ascii_lowercase();
    if !matches!(content.as_str(), "iso" | "vztmpl") {
        return Err(AppError::BadRequest(
            "content must be 'iso' or 'vztmpl'".to_string(),
        ));
    }

    validate_checksum(req.checksum_algorithm.as_deref(), req.checksum.as_deref())?;

    let mut form = vec![
        ("url".to_string(), url_trimmed.to_string()),
        ("filename".to_string(), filename.to_string()),
        ("content".to_string(), content),
    ];
    if let Some(sum) = req
        .checksum
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("checksum".to_string(), sum.to_string()));
        if let Some(alg) = req
            .checksum_algorithm
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            form.push(("checksum-algorithm".to_string(), alg));
        }
    }
    if let Some(verify) = req.verify_certificates {
        form.push((
            "verify-certificates".to_string(),
            if verify { "1" } else { "0" }.to_string(),
        ));
    }

    let base = resolve_node_base(&state, &node).await;
    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let upstream = format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/download-url");
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::POST,
            &upstream,
            Some(&form),
            &req_session.upstream_auth,
        )
        .await
        .map_err(|err| match err {
            AppError::UpstreamStatus { status, .. }
                if status == StatusCode::NOT_FOUND || status == StatusCode::NOT_IMPLEMENTED =>
            {
                AppError::BadRequest(
                    "Selective in-place file restore is not supported by this upstream Proxmox VE host; use Download in the File-Restore browser."
                        .to_string(),
                )
            }
            other => other,
        })?;
    state.collector.notify_wake();
    Ok(Json(envelope))
}

async fn handle_list_aplinfo(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    let list: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/aplinfo"),
            &req_session.upstream_auth,
        )
        .await?;
    let sanitized: Vec<serde_json::Value> = list.into_iter().map(sanitize_json_value).collect();
    Ok(Json(serde_json::json!({ "data": sanitized })))
}

#[derive(Deserialize)]
struct AplDownloadRequest {
    storage: String,
    template: String,
}

async fn handle_download_aplinfo(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(req): Json<AplDownloadRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let storage = req.storage.trim();
    let template = req.template.trim();
    validate_segment(storage, "storage")?;
    validate_segment(template, "template")?;

    let enc_node = encode_seg(&node);
    let form = vec![
        ("storage".to_string(), storage.to_string()),
        ("template".to_string(), template.to_string()),
    ];
    let base = resolve_node_base(&state, &node).await;
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_node}/aplinfo"),
            Some(&form),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(envelope))
}

#[derive(Deserialize)]
struct VzdumpRequest {
    vmid: serde_json::Value,
    storage: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    compress: Option<String>,
    #[serde(default, alias = "notes-template")]
    notes_template: Option<String>,
    #[serde(default)]
    protected: Option<bool>,
    #[serde(default)]
    remove: Option<bool>,
}

async fn handle_vzdump(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(req): Json<VzdumpRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let storage = req.storage.trim();
    validate_segment(storage, "storage")?;

    let vmid_str = match &req.vmid {
        serde_json::Value::Number(n) => {
            let id = n
                .as_u64()
                .ok_or_else(|| AppError::BadRequest("invalid vmid".to_string()))?;
            let id_u32 = u32::try_from(id)
                .map_err(|_| AppError::BadRequest("vmid out of u32 range".to_string()))?;
            validate_vmid(id_u32)?;
            id_u32.to_string()
        }
        serde_json::Value::String(s) => {
            let parts: Vec<String> = s
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let id = p
                        .parse::<u32>()
                        .map_err(|_| AppError::BadRequest(format!("invalid vmid '{p}'")))?;
                    validate_vmid(id)?;
                    Ok(id.to_string())
                })
                .collect::<Result<Vec<_>, AppError>>()?;
            if parts.is_empty() {
                return Err(AppError::BadRequest("vmid is required".to_string()));
            }
            parts.join(",")
        }
        _ => {
            return Err(AppError::BadRequest(
                "vmid must be a number or comma-separated list".to_string(),
            ));
        }
    };

    let mode = req
        .mode
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "snapshot".to_string());
    if !matches!(mode.as_str(), "snapshot" | "suspend" | "stop") {
        return Err(AppError::BadRequest(
            "mode must be 'snapshot', 'suspend', or 'stop'".to_string(),
        ));
    }

    let compress = req
        .compress
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "zstd".to_string());
    if !matches!(compress.as_str(), "0" | "gzip" | "lzo" | "zstd") {
        return Err(AppError::BadRequest(
            "compress must be 'zstd', 'lzo', 'gzip', or '0'".to_string(),
        ));
    }

    let mut form = vec![
        ("vmid".to_string(), vmid_str),
        ("storage".to_string(), storage.to_string()),
        ("mode".to_string(), mode),
        ("compress".to_string(), compress),
    ];
    if let Some(notes) = req
        .notes_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if notes.len() > 16 * 1024 {
            return Err(AppError::BadRequest(
                "notes-template exceeds 16 KiB limit".to_string(),
            ));
        }
        form.push(("notes-template".to_string(), notes.to_string()));
    }
    if let Some(prot) = req.protected {
        form.push((
            "protected".to_string(),
            if prot { "1" } else { "0" }.to_string(),
        ));
    }
    if let Some(rem) = req.remove {
        form.push((
            "remove".to_string(),
            if rem { "1" } else { "0" }.to_string(),
        ));
    }

    let enc_node = encode_seg(&node);
    let base = resolve_node_base(&state, &node).await;
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_node}/vzdump"),
            Some(&form),
            &req_session.upstream_auth,
        )
        .await?;
    state.collector.notify_wake();
    Ok(Json(envelope))
}

#[derive(Deserialize)]
struct RestoreBackupRequest {
    vmid: u32,
    archive: String,
    #[serde(default)]
    guest_type: Option<String>,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    unique: Option<bool>,
    #[serde(default)]
    start: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    bwlimit: Option<u64>,
    #[serde(default)]
    pool: Option<String>,
}

fn infer_guest_type_from_archive(archive: &str) -> &'static str {
    let lower = archive.to_ascii_lowercase();
    if lower.contains("/ct/") || lower.contains("vzdump-lxc-") || lower.contains(".tar") {
        "lxc"
    } else {
        "qemu"
    }
}

async fn handle_restore_backup(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(req): Json<RestoreBackupRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_vmid(req.vmid)?;
    let archive = decode_and_validate_volid(&req.archive, None)?;

    let guest_type = match req
        .guest_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .as_deref()
    {
        Some("qemu") => "qemu",
        Some("lxc") => "lxc",
        Some(_) => {
            return Err(AppError::BadRequest(
                "guest_type must be 'qemu' or 'lxc'".to_string(),
            ));
        }
        None => infer_guest_type_from_archive(&archive),
    };

    let mut form = vec![("vmid".to_string(), req.vmid.to_string())];
    if guest_type == "qemu" {
        form.push(("archive".to_string(), archive));
    } else {
        form.push(("ostemplate".to_string(), archive));
        form.push(("restore".to_string(), "1".to_string()));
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
    if req.force.unwrap_or(false) {
        form.push(("force".to_string(), "1".to_string()));
    }
    if req.unique.unwrap_or(false) {
        form.push(("unique".to_string(), "1".to_string()));
    }
    if req.start.unwrap_or(false) {
        form.push(("start".to_string(), "1".to_string()));
    }
    if let Some(name) = req.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_dns_name(name, "guest name")?;
        validate_segment(name, "guest name")?;
        let field = if guest_type == "qemu" {
            "name"
        } else {
            "hostname"
        };
        form.push((field.to_string(), name.to_string()));
    }
    if let Some(bw) = req.bwlimit
        && bw > 0
    {
        form.push(("bwlimit".to_string(), bw.to_string()));
    }
    if let Some(pool) = req.pool.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_segment(pool, "pool")?;
        form.push(("pool".to_string(), pool.to_string()));
    }

    let enc_node = encode_seg(&node);
    let base = resolve_node_base(&state, &node).await;
    let upstream = format!("/api2/json/nodes/{enc_node}/{guest_type}");
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::POST,
            &upstream,
            Some(&form),
            &req_session.upstream_auth,
        )
        .await
        .map_err(|err| match err {
            AppError::UpstreamStatus { status, .. }
                if status == StatusCode::NOT_FOUND || status == StatusCode::NOT_IMPLEMENTED =>
            {
                AppError::BadRequest(
                    "Selective in-place file restore is not supported by this upstream Proxmox VE host; use Download in the File-Restore browser."
                        .to_string(),
                )
            }
            other => other,
        })?;
    state.collector.notify_wake();

    let upid = envelope
        .get("data")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    Ok(Json(serde_json::json!({
        "data": {
            "upid": sanitize_json_value(upid),
            "vmid": req.vmid,
            "node": node,
            "type": guest_type
        }
    })))
}

#[derive(Deserialize)]
struct FileRestoreBrowserQuery {
    volume: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    filepath: Option<String>,
}

fn resolve_file_restore_path(
    plain_path: Option<&str>,
    b64_filepath: Option<&str>,
) -> Result<(String, String), AppError> {
    let decoded = if let Some(p) = plain_path.map(str::trim).filter(|s| !s.is_empty()) {
        p.to_string()
    } else if let Some(fp) = b64_filepath.map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = decode_base64(fp)
            .map_err(|_| AppError::BadRequest("invalid base64 filepath".to_string()))?;
        String::from_utf8(bytes)
            .map_err(|_| AppError::BadRequest("filepath is not valid UTF-8".to_string()))?
    } else {
        "/".to_string()
    };

    if decoded.contains('\0')
        || decoded.contains('\\')
        || decoded.split('/').any(|s| s == "..")
        || decoded.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(
            "invalid archive file path".to_string(),
        ));
    }
    let normalized = if decoded == "/" || decoded.is_empty() {
        "/".to_string()
    } else if decoded.starts_with('/') {
        decoded.trim_end_matches('/').to_string()
    } else {
        format!("/{}", decoded.trim_end_matches('/'))
    };
    let encoded = encode_base64(normalized.as_bytes());
    Ok((normalized, encoded))
}

async fn handle_file_restore_list(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<FileRestoreBrowserQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let volid = decode_and_validate_volid(&query.volume, Some(&storage))?;
    let (current_path, b64_path) =
        resolve_file_restore_path(query.path.as_deref(), query.filepath.as_deref())?;

    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let upstream = format!(
        "/api2/json/nodes/{enc_node}/storage/{enc_storage}/file-restore/list?volume={}&filepath={}",
        encode_seg(&volid),
        encode_seg(&b64_path)
    );
    let items: Vec<serde_json::Value> = state
        .pve
        .get_json(&upstream, &req_session.upstream_auth)
        .await?;

    let enriched: Vec<serde_json::Value> = items
        .into_iter()
        .map(|mut item| {
            if let Some(obj) = item.as_object_mut()
                && let Some(fp) = obj.get("filepath").and_then(|v| v.as_str())
                && let Ok(bytes) = decode_base64(fp)
                && let Ok(p) = String::from_utf8(bytes)
            {
                obj.insert("path".to_string(), serde_json::Value::String(p));
            }
            sanitize_json_value(item)
        })
        .collect();

    Ok(Json(serde_json::json!({
        "data": enriched,
        "path": current_path,
        "volume": volid
    })))
}

async fn handle_file_restore_download(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<FileRestoreBrowserQuery>,
) -> Result<Response, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let volid = decode_and_validate_volid(&query.volume, Some(&storage))?;
    let (plain_path, b64_path) =
        resolve_file_restore_path(query.path.as_deref(), query.filepath.as_deref())?;

    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let base = resolve_node_base(&state, &node).await;
    let upstream = format!(
        "/api2/json/nodes/{enc_node}/storage/{enc_storage}/file-restore/download?volume={}&filepath={}",
        encode_seg(&volid),
        encode_seg(&b64_path)
    );
    let upstream_resp = state
        .pve
        .get_raw_response(&base, &upstream, &req_session.upstream_auth)
        .await?;

    let filename_raw = plain_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("archive-files.txt");
    let safe_filename: String = filename_raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();

    let stream = upstream_resp
        .bytes_stream()
        .map(|res| res.map_err(|err| std::io::Error::other(sanitize_secrets(&err.to_string()))));
    let mut resp = (StatusCode::OK, Body::from_stream(stream)).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_filename}\"")) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct FileRestoreSelectRequest {
    volume: String,
    paths: Vec<String>,
    #[serde(default)]
    target_vmid: Option<u32>,
    #[serde(default)]
    target_path: Option<String>,
}

async fn handle_file_restore_restore(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Json(req): Json<FileRestoreSelectRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let volid = decode_and_validate_volid(&req.volume, Some(&storage))?;
    if req.paths.is_empty() {
        return Err(AppError::BadRequest(
            "select at least one file or directory to restore".to_string(),
        ));
    }
    let mut clean_paths = Vec::with_capacity(req.paths.len());
    for raw in &req.paths {
        let (norm, _) = resolve_file_restore_path(Some(raw), None)?;
        clean_paths.push(norm);
    }
    if let Some(id) = req.target_vmid {
        validate_vmid(id)?;
    }
    let target_path = if let Some(tp) = req
        .target_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (norm, _) = resolve_file_restore_path(Some(tp), None)?;
        norm
    } else {
        "/".to_string()
    };

    let mut form = vec![
        ("volume".to_string(), volid),
        ("paths".to_string(), clean_paths.join("\n")),
        ("target_path".to_string(), target_path),
    ];
    if let Some(id) = req.target_vmid {
        form.push(("target_vmid".to_string(), id.to_string()));
    }

    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let base = resolve_node_base(&state, &node).await;
    let upstream =
        format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/file-restore/restore");
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::POST,
            &upstream,
            Some(&form),
            &req_session.upstream_auth,
        )
        .await
        .map_err(|err| match err {
            AppError::UpstreamStatus { status, .. }
                if status == StatusCode::NOT_FOUND || status == StatusCode::NOT_IMPLEMENTED =>
            {
                AppError::BadRequest(
                    "Selective in-place file restore is not supported by this upstream Proxmox VE host; use Download in the File-Restore browser."
                        .to_string(),
                )
            }
            other => other,
        })?;
    state.collector.notify_wake();
    Ok(Json(envelope))
}

// =============================================================================
// Stage M2: OCI / Docker Registry Pull (PVE >= 8.4) & PBS Verification
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOciRef {
    pub reference: String,
    pub suggested_filename: String,
}

fn is_valid_oci_host(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > 253 {
        return false;
    }
    let (host, port_opt) = if let Some((h, p)) = seg.rsplit_once(':') {
        (h, Some(p))
    } else {
        (seg, None)
    };
    if let Some(p) = port_opt {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        let Ok(port_num) = p.parse::<u16>() else {
            return false;
        };
        if port_num == 0 {
            return false;
        }
    }
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return false;
        }
    }
    true
}

fn is_valid_oci_repo_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > 128 {
        return false;
    }
    if seg == "." || seg == ".." || seg.contains("..") {
        return false;
    }
    let bytes = seg.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return false;
    }
    seg.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

fn is_valid_oci_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 128 {
        return false;
    }
    let first = tag.as_bytes()[0];
    if !first.is_ascii_alphanumeric() && first != b'_' {
        return false;
    }
    tag.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Strictly validates an OCI / Docker image reference (`[registry[:port]/]repo[:tag][@sha256:<64hex>]`),
/// rejecting path traversal, whitespace/control chars, shell metacharacters, URL schemes,
/// embedded credentials (`user:pass@`), and malformed registry hosts.
pub fn validate_oci_reference(raw: &str) -> Result<ValidatedOciRef, AppError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 255 {
        return Err(AppError::BadRequest(
            "OCI reference must be between 2 and 255 characters".to_string(),
        ));
    }
    if trimmed.contains("..")
        || trimmed.contains("://")
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || !c.is_ascii()
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '\''
                        | '"'
                        | '('
                        | ')'
                        | '<'
                        | '>'
                        | '*'
                        | '!'
                        | '{'
                        | '}'
                        | '['
                        | ']'
                )
        })
    {
        return Err(AppError::BadRequest(
            "OCI reference contains forbidden characters, traversal, or scheme".to_string(),
        ));
    }

    // Separate optional digest (@sha256:<64 lowercase hex>). Any other '@' (e.g. user:pass@host) is rejected.
    let (without_digest, digest_opt) = if let Some(at_idx) = trimmed.find('@') {
        let before = &trimmed[..at_idx];
        let after = &trimmed[at_idx + 1..];
        if after.contains('@') {
            return Err(AppError::BadRequest(
                "OCI reference contains invalid '@' characters".to_string(),
            ));
        }
        let Some(hex_part) = after.strip_prefix("sha256:") else {
            return Err(AppError::BadRequest(
                "OCI reference '@' is only permitted for '@sha256:<64-hex>' digests (embedded credentials are forbidden)".to_string(),
            ));
        };
        if hex_part.len() != 64 || !hex_part.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
            return Err(AppError::BadRequest(
                "OCI sha256 digest must be exactly 64 lowercase hex characters".to_string(),
            ));
        }
        (before, Some(hex_part))
    } else {
        (trimmed, None)
    };

    if without_digest.is_empty() {
        return Err(AppError::BadRequest(
            "OCI repository name cannot be empty".to_string(),
        ));
    }

    // Split optional :tag on the last path segment (after final '/').
    let last_slash = without_digest.rfind('/');
    let (repo_full, tag_opt) = match without_digest.rfind(':') {
        Some(colon_idx) if last_slash.is_none_or(|s| colon_idx > s) => {
            let repo_part = &without_digest[..colon_idx];
            let tag_part = &without_digest[colon_idx + 1..];
            if !is_valid_oci_tag(tag_part) {
                return Err(AppError::BadRequest(format!(
                    "invalid OCI image tag '{tag_part}'"
                )));
            }
            (repo_part, Some(tag_part))
        }
        _ => (without_digest, None),
    };

    let segments: Vec<&str> = repo_full.split('/').collect();
    if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
        return Err(AppError::BadRequest(
            "OCI reference contains empty path segment".to_string(),
        ));
    }

    let first = segments[0];
    let looks_like_registry =
        segments.len() >= 2 && (first.contains('.') || first.contains(':') || first == "localhost");
    let repo_segments = if looks_like_registry {
        if !is_valid_oci_host(first) {
            return Err(AppError::BadRequest(format!(
                "invalid OCI registry host '{first}'"
            )));
        }
        &segments[1..]
    } else {
        if first.contains(':') {
            return Err(AppError::BadRequest(
                "invalid OCI reference syntax".to_string(),
            ));
        }
        &segments[..]
    };

    if repo_segments.is_empty() || repo_segments.len() > 8 {
        return Err(AppError::BadRequest(
            "OCI repository path must contain 1..8 valid segments".to_string(),
        ));
    }
    for seg in repo_segments {
        if !is_valid_oci_repo_segment(seg) {
            return Err(AppError::BadRequest(format!(
                "invalid OCI repository segment '{seg}'"
            )));
        }
    }

    let base_name = repo_segments.last().copied().unwrap_or("oci-image");
    let suffix = if let Some(tag) = tag_opt {
        tag.to_string()
    } else if let Some(d) = digest_opt {
        d[..12].to_string()
    } else {
        "latest".to_string()
    };
    let suggested_filename = format!("{base_name}-{suffix}.tar.zst");

    Ok(ValidatedOciRef {
        reference: trimmed.to_string(),
        suggested_filename,
    })
}

pub fn validate_oci_filename(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 160
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.starts_with('.')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(AppError::BadRequest(
            "filename must contain only ASCII letters, digits, '.', '-', '_'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

#[derive(Deserialize)]
struct OciPullRequest {
    reference: String,
    #[serde(default)]
    filename: Option<String>,
}

async fn handle_oci_pull(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    Json(req): Json<OciPullRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;

    let caps = {
        let guard = state.capabilities.read().await;
        guard.clone()
    }
    .unwrap_or_else(|| PveCapabilities::from_version(PveVersion::parse("8.0.0", "8.0", "")));
    if !caps.supports_oci_registry_pull {
        return Err(AppError::BadRequest(format!(
            "OCI registry pull requires Proxmox VE 8.4 or newer (cluster is {})",
            caps.version.raw_version
        )));
    }

    let validated = validate_oci_reference(&req.reference)?;
    let filename = match req
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => validate_oci_filename(custom)?,
        None => validated.suggested_filename.clone(),
    };

    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let base = resolve_node_base(&state, &node).await;
    let form = vec![
        ("reference".to_string(), validated.reference.clone()),
        ("filename".to_string(), filename.clone()),
    ];
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/oci-registry-pull"),
            Some(&form),
            &req_session.upstream_auth,
        )
        .await?;
    let upid = envelope
        .get("data")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "upid": upid,
        "data": {
            "upid": upid,
            "reference": validated.reference,
            "filename": filename,
            "volid": format!("{storage}:vztmpl/{filename}")
        }
    })))
}

#[derive(Deserialize, Default)]
struct StorageVerifyRequest {
    #[serde(default)]
    volid: Option<String>,
    #[serde(default)]
    vmid: Option<u32>,
}

async fn handle_storage_verify(
    State(state): State<StorageState>,
    req_session: RequireSession,
    Path((node, storage)): Path<(String, String)>,
    body: Option<Json<StorageVerifyRequest>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_segment(&storage, "storage")?;
    let mut form = Vec::new();
    if let Some(Json(req)) = body {
        if let Some(raw_vol) = req
            .volid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let vol = decode_and_validate_volid(raw_vol, Some(&storage))?;
            form.push(("volid".to_string(), vol));
        }
        if let Some(id) = req.vmid {
            validate_vmid(id)?;
            form.push(("vmid".to_string(), id.to_string()));
        }
    }
    let enc_node = encode_seg(&node);
    let enc_storage = encode_seg(&storage);
    let base = resolve_node_base(&state, &node).await;
    let envelope = state
        .pve
        .send_at_base(
            &base,
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_node}/storage/{enc_storage}/verify"),
            Some(&form),
            &req_session.upstream_auth,
        )
        .await?;
    let upid = envelope
        .get("data")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "upid": upid,
        "data": upid
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::routes::auth_router;
    use crate::auth::session::{CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use crate::config::{AppConfig, CliArgs};
    use crate::pve::client::PveClientOptions;
    use crate::pve::mock::{
        DEFAULT_MOCK_PASSWORD, MockPveCluster, MockPveState, MockStorage, MockVersionConfig,
    };
    use crate::routes::guest::{GuestState, guest_router};
    use clap::Parser;
    use sha1::{Digest, Sha1};
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::net::TcpListener;

    struct StorageTestHarness {
        cluster: MockPveCluster,
        base_url: String,
        http: reqwest::Client,
        server_handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for StorageTestHarness {
        fn drop(&mut self) {
            self.server_handle.abort();
        }
    }

    async fn spawn_storage_harness(version: MockVersionConfig) -> StorageTestHarness {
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

        let storage_state = StorageState::new(
            Arc::clone(&pve),
            Arc::clone(&auth),
            Arc::clone(&collector),
            Arc::clone(&capabilities),
        );
        let guest_state = GuestState {
            cluster_id: "prod-dc1".to_string(),
            journal: crate::pve::journal::RevisionJournal::new(),
            pve,
            auth: Arc::clone(&auth),
            collector,
            capabilities,
        };

        let app = Router::new()
            .merge(auth_router().with_state(auth))
            .merge(storage_router().with_state(storage_state))
            .merge(guest_router().with_state(guest_state));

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
        StorageTestHarness {
            cluster,
            base_url: format!("http://{addr}"),
            http,
            server_handle,
        }
    }

    async fn login_root(h: &StorageTestHarness) -> (String, String) {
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
    async fn streaming_upload_preserves_exact_bytes_headers_and_routes_to_target_node() {
        let h = spawn_storage_harness(MockVersionConfig::default()).await;
        let (sid, csrf) = login_root(&h).await;
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={sid}");

        // Generate a deterministic 10 MiB + 733 byte payload (well over Axum's 2 MiB default limit)
        // streamed chunk-by-chunk without buffering the full ISO in memory.
        let total_file_bytes: usize = 10 * 1024 * 1024 + 733;
        let chunk_size: usize = 64 * 1024;
        let boundary = "----PvePanelZeroRamBoundary99887766";
        let preamble = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\niso\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"alpine-zero-ram-test.iso\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let epilogue = format!("\r\n--{boundary}--\r\n");
        let total_content_length = (preamble.len() + total_file_bytes + epilogue.len()) as u64;

        // Compute expected SHA1 incrementally using identical deterministic chunk generator
        let mut expected_hasher = Sha1::new();
        let mut remaining_hash = total_file_bytes;
        let mut seq_hash = 0usize;
        while remaining_hash > 0 {
            let take = remaining_hash.min(chunk_size);
            let mut buf = vec![0u8; take];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((seq_hash.wrapping_mul(31).wrapping_add(i)) & 0xff) as u8;
            }
            expected_hasher.update(&buf);
            remaining_hash -= take;
            seq_hash += 1;
        }
        let expected_sha1 = hex::encode(expected_hasher.finalize());

        // Streamed request body generator
        enum GenPhase {
            Preamble(Option<Vec<u8>>),
            Data { remaining: usize, seq: usize },
            Epilogue(Option<Vec<u8>>),
            Done,
        }
        let body_stream = futures_util::stream::unfold(
            GenPhase::Preamble(Some(preamble.into_bytes())),
            move |phase| {
                let epi_bytes = epilogue.as_bytes().to_vec();
                async move {
                    match phase {
                        GenPhase::Preamble(Some(bytes)) => Some((
                            Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(bytes)),
                            GenPhase::Data {
                                remaining: total_file_bytes,
                                seq: 0,
                            },
                        )),
                        GenPhase::Preamble(None) => None,
                        GenPhase::Data { remaining, seq } if remaining > 0 => {
                            let take = remaining.min(chunk_size);
                            let mut buf = vec![0u8; take];
                            for (i, b) in buf.iter_mut().enumerate() {
                                *b = ((seq.wrapping_mul(31).wrapping_add(i)) & 0xff) as u8;
                            }
                            let next = if remaining > take {
                                GenPhase::Data {
                                    remaining: remaining - take,
                                    seq: seq + 1,
                                }
                            } else {
                                GenPhase::Epilogue(Some(epi_bytes))
                            };
                            Some((Ok(axum::body::Bytes::from(buf)), next))
                        }
                        GenPhase::Data { .. } => None,
                        GenPhase::Epilogue(Some(bytes)) => {
                            Some((Ok(axum::body::Bytes::from(bytes)), GenPhase::Done))
                        }
                        GenPhase::Epilogue(None) | GenPhase::Done => None,
                    }
                }
            },
        );

        let content_type_val = format!("multipart/form-data; boundary={boundary}");
        let resp = h
            .http
            .post(format!(
                "{}/api/nodes/pve-02/storage/local/upload",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(reqwest::header::CONTENT_TYPE, &content_type_val)
            .header(
                reqwest::header::CONTENT_LENGTH,
                total_content_length.to_string(),
            )
            .body(reqwest::Body::wrap_stream(body_stream))
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.unwrap();
        let upid = body["data"].as_str().unwrap();
        assert!(upid.starts_with("UPID:pve-02:"));

        // Assert exact bytes, SHA1, preserved multipart headers, and routing to pve-02!
        let records = h.cluster.state.upload_records();
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(rec.received_by_node, "pve-02");
        assert_eq!(rec.bytes_received, total_file_bytes as u64);
        assert_eq!(rec.sha1, expected_sha1);
        assert_eq!(rec.content_type_header, content_type_val);
        assert_eq!(rec.content_length_header, Some(total_content_length));
        assert_eq!(rec.volid, "local:iso/alpine-zero-ram-test.iso");

        // Verify uploaded ISO appears in pve-02 local storage content
        let list_json: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-02/storage/local/content?content=iso",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let found = list_json["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["volid"] == "local:iso/alpine-zero-ram-test.iso")
            .expect("uploaded ISO must appear in storage content");
        assert_eq!(found["size"], total_file_bytes as u64);
    }

    #[tokio::test]
    async fn streaming_upload_handles_client_disconnect_and_explicit_ui_cancel() {
        let h = spawn_storage_harness(MockVersionConfig::default()).await;
        let (sid, csrf) = login_root(&h).await;
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={sid}");
        let boundary = "----CancelBoundary1234";

        // 1. Mid-stream abrupt disconnect (stream sends first chunk to upstream, then disconnects before closing boundary)
        let broken_preamble = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\niso\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"broken-partial.iso\"\r\n\r\nPARTIAL_BYTES"
        );
        let broken_stream = futures_util::stream::unfold(
            (Some(broken_preamble.into_bytes()), false),
            |(first, errored)| async move {
                if let Some(bytes) = first {
                    return Some((
                        Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(bytes)),
                        (None, false),
                    ));
                }
                if !errored {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    return Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "simulated client disconnect",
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
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(reqwest::Body::wrap_stream(broken_stream))
            .send()
            .await;

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(h.cluster.state.aborted_upload_count() >= 1);
        let content_after_abort: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/storage/local/content?content=iso",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !content_after_abort["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["volid"] == "local:iso/broken-partial.iso"),
            "partial aborted upload must NOT create a corrupt volume"
        );

        // 2. Explicit UI cancellation via DELETE /api/nodes/{node}/storage/{storage}/upload/{upload_id}
        let slow_preamble = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\niso\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"cancelled-ui.iso\"\r\n\r\n"
        );
        let slow_stream = futures_util::stream::unfold(
            (Some(slow_preamble.into_bytes()), 0usize),
            |(first, count)| async move {
                if let Some(bytes) = first {
                    return Some((
                        Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(bytes)),
                        (None, count),
                    ));
                }
                if count >= 40 {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
                Some((
                    Ok(axum::body::Bytes::from(vec![b'X'; 1024])),
                    (None, count + 1),
                ))
            },
        );

        let upload_id = "upl-cancel-test-01";
        let http_clone = h.http.clone();
        let url_clone = format!(
            "{}/api/nodes/pve-01/storage/local/upload?upload_id={upload_id}",
            h.base_url
        );
        let cookie_clone = cookie_hdr.clone();
        let csrf_clone = csrf.clone();
        let upload_task = tokio::spawn(async move {
            http_clone
                .post(url_clone)
                .header(reqwest::header::COOKIE, cookie_clone)
                .header(CSRF_HEADER_NAME, csrf_clone)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(reqwest::Body::wrap_stream(slow_stream))
                .send()
                .await
        });

        tokio::time::sleep(Duration::from_millis(180)).await;
        let cancel_resp = h
            .http
            .delete(format!(
                "{}/api/nodes/pve-01/storage/local/upload/{upload_id}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(cancel_resp.status(), 200);
        let cancel_json: serde_json::Value = cancel_resp.json().await.unwrap();
        assert_eq!(cancel_json["data"]["cancelled"], true);

        let upload_outcome = tokio::time::timeout(Duration::from_secs(3), upload_task)
            .await
            .expect("upload should abort promptly on cancel")
            .unwrap();
        if let Ok(resp) = upload_outcome {
            assert_ne!(resp.status(), 200);
        }
    }

    #[tokio::test]
    async fn download_url_validates_checksum_and_pve_compat_and_filters_glusterfs_on_pve9() {
        // PVE 8.4: supports download-url with SHA256/SHA512 checksums
        let h8 = spawn_storage_harness(MockVersionConfig::default()).await;
        let (sid8, csrf8) = login_root(&h8).await;
        let cookie8 = format!("{SESSION_COOKIE_NAME}={sid8}");

        // Invalid checksum length rejected (400)
        let bad_sum = h8
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h8.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .json(&serde_json::json!({
                "url": "https://mirror.example.org/alpine-3.20.iso",
                "filename": "alpine-3.20.iso",
                "content": "iso",
                "checksum-algorithm": "sha256",
                "checksum": "deadbeef"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sum.status(), 400);

        // Valid SHA256 succeeds
        let sha256 = "a".repeat(64);
        let ok_dl = h8
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h8.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .json(&serde_json::json!({
                "url": "https://mirror.example.org/alpine-3.20.iso",
                "filename": "alpine-3.20.iso",
                "content": "iso",
                "checksum-algorithm": "sha256",
                "checksum": sha256
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_dl.status(), 200);
        let ok_json: serde_json::Value = ok_dl.json().await.unwrap();
        assert!(
            ok_json["data"]
                .as_str()
                .unwrap()
                .starts_with("UPID:pve-01:")
        );

        // PVE 7.4: download-url cleanly gated
        let h7 = spawn_storage_harness(MockVersionConfig {
            version: "7.4-19".into(),
            release: "7.4".into(),
            ..Default::default()
        })
        .await;
        let (sid7, csrf7) = login_root(&h7).await;
        let cookie7 = format!("{SESSION_COOKIE_NAME}={sid7}");
        let blocked_v7 = h7
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h7.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie7)
            .header(CSRF_HEADER_NAME, &csrf7)
            .json(&serde_json::json!({
                "url": "https://mirror.example.org/test.iso",
                "filename": "test.iso",
                "content": "iso"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_v7.status(), 400);

        // PVE 9.0: glusterfs storage excluded from node storage list
        let h9 = spawn_storage_harness(MockVersionConfig {
            version: "9.1.0".into(),
            release: "9.1".into(),
            ..Default::default()
        })
        .await;
        h9.cluster
            .state
            .storages
            .write()
            .unwrap()
            .push(MockStorage {
                storage: "legacy-gluster".into(),
                node: "pve-01".into(),
                storage_type: "glusterfs".into(),
                content: "images,iso".into(),
                status: "available".into(),
                shared: 1,
                total: 1024 * 1024 * 1024,
                used: 0,
            });
        let (sid9, _) = login_root(&h9).await;
        let cookie9 = format!("{SESSION_COOKIE_NAME}={sid9}");
        let st9: serde_json::Value = h9
            .http
            .get(format!("{}/api/nodes/pve-01/storage", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st9["supports_glusterfs"], false);
        assert!(
            !st9["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["storage"] == "legacy-gluster")
        );
    }

    #[tokio::test]
    async fn aplinfo_catalog_and_one_click_template_download_work() {
        let h = spawn_storage_harness(MockVersionConfig::default()).await;
        let (sid, csrf) = login_root(&h).await;
        let cookie = format!("{SESSION_COOKIE_NAME}={sid}");

        let catalog: serde_json::Value = h
            .http
            .get(format!("{}/api/nodes/pve-01/aplinfo", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let arr = catalog["data"].as_array().unwrap();
        assert!(arr.len() >= 10);
        assert!(arr.iter().any(|t| t["section"] == "turnkeylinux"));

        let dl = h
            .http
            .post(format!("{}/api/nodes/pve-01/aplinfo", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "storage": "local",
                "template": "alpine-3.20-default_20240908_amd64.tar.xz"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), 200);
        let dl_json: serde_json::Value = dl.json().await.unwrap();
        assert!(dl_json["data"].as_str().unwrap().contains("apldownload"));

        let content: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/storage/local/content?content=vztmpl",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            content["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["volid"] == "local:vztmpl/alpine-3.20-default_20240908_amd64.tar.xz")
        );
    }

    #[tokio::test]
    async fn vzdump_backup_notes_protected_guard_restore_and_pbs_file_restore_work() {
        let h = spawn_storage_harness(MockVersionConfig::default()).await;
        let (sid, csrf) = login_root(&h).await;
        let cookie = format!("{SESSION_COOKIE_NAME}={sid}");

        // 1. Run vzdump Backup Now for VM 100 -> pbs-backup with notes-template & protected=true
        let bk = h
            .http
            .post(format!("{}/api/nodes/pve-01/vzdump", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 100,
                "storage": "pbs-backup",
                "mode": "snapshot",
                "compress": "zstd",
                "notes-template": "Phase5 backup {{guestname}} ({{vmid}})",
                "protected": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bk.status(), 200);
        let bk_json: serde_json::Value = bk.json().await.unwrap();
        assert!(bk_json["data"].as_str().unwrap().contains("vzdump"));

        // Find newly created backup
        let backups: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/content?content=backup&vmid=100",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let new_vol = backups["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["notes"] == "Phase5 backup k8s-cp-01 (100)")
            .expect("new vzdump backup must appear");
        let volid = new_vol["volid"].as_str().unwrap().to_string();
        let enc_vol = encode_seg(&volid);
        assert_eq!(new_vol["protected"], 1);

        // 2. Delete protected backup -> blocked (400)
        let del_blocked = h
            .http
            .delete(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/content/{enc_vol}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_blocked.status(), 400);

        // 3. Edit notes & toggle protected=false via PUT
        let upd = h
            .http
            .put(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/content/{enc_vol}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "notes": "Updated safe note <script>alert(1)</script>",
                "protected": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(upd.status(), 200);
        let upd_json: serde_json::Value = upd.json().await.unwrap();
        assert_eq!(upd_json["data"]["protected"], 0);
        assert_eq!(
            upd_json["data"]["notes"],
            "Updated safe note <script>alert(1)</script>"
        );

        // 4. PBS File-Restore Browser: list "/", list "/etc", download "/etc/hostname", selective restore
        let list_root: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/file-restore/list?volume={enc_vol}&path=%2F",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            list_root["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["text"] == "etc" && e["type"] == "d")
        );

        let list_etc: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/file-restore/list?volume={enc_vol}&path=%2Fetc",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            list_etc["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["text"] == "hostname" && e["path"] == "/etc/hostname")
        );

        let dl_file = h
            .http
            .get(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/file-restore/download?volume={enc_vol}&path=%2Fetc%2Fhostname",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(dl_file.status(), 200);
        assert_eq!(
            dl_file
                .headers()
                .get(reqwest::header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        let file_text = dl_file.text().await.unwrap();
        assert_eq!(file_text.trim(), "k8s-cp-01");

        let sel_restore = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/file-restore/restore",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "volume": volid,
                "paths": ["/etc/hostname", "/etc/hosts"],
                "target_vmid": 100,
                "target_path": "/tmp/restored"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sel_restore.status(), 200);
        let sel_json: serde_json::Value = sel_restore.json().await.unwrap();
        assert!(
            sel_json["data"]
                .as_str()
                .unwrap()
                .contains("pbs-file-restore")
        );

        // 5. Restore Wizard: restore QEMU backup to new VMID 160 on pve-02
        let restore_new = h
            .http
            .post(format!("{}/api/nodes/pve-02/restore", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 160,
                "archive": volid,
                "storage": "local-nvme",
                "name": "k8s-cp-restored",
                "unique": true,
                "start": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(restore_new.status(), 200);
        let restore_json: serde_json::Value = restore_new.json().await.unwrap();
        assert_eq!(restore_json["data"]["vmid"], 160);
        assert_eq!(restore_json["data"]["type"], "qemu");

        let restored_cfg: serde_json::Value = h
            .http
            .get(format!(
                "{}/api/nodes/pve-02/guests/qemu/160/config",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(restored_cfg["data"]["config"]["name"], "k8s-cp-restored");
        assert!(
            restored_cfg["data"]["config"]["scsi0"]
                .as_str()
                .unwrap()
                .starts_with("local-nvme:vm-160-disk-0")
        );

        // Overwrite existing VMID 160 without force -> 400; with force=true -> 200
        let no_force = h
            .http
            .post(format!("{}/api/nodes/pve-02/restore", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 160,
                "archive": volid,
                "force": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_force.status(), 400);

        let with_force = h
            .http
            .post(format!("{}/api/nodes/pve-02/restore", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 160,
                "archive": volid,
                "force": true,
                "name": "k8s-cp-overwritten"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(with_force.status(), 200);

        // Restore LXC backup to new VMID 260
        let lxc_restore = h
            .http
            .post(format!("{}/api/nodes/pve-01/restore", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vmid": 260,
                "archive": "pbs-backup:backup/ct/200/2026-12-28T01:30:00Z",
                "storage": "local-nvme",
                "name": "edge-proxy-restored"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(lxc_restore.status(), 200);
        let lxc_json: serde_json::Value = lxc_restore.json().await.unwrap();
        assert_eq!(lxc_json["data"]["type"], "lxc");

        // 6. Now that backup is unprotected, DELETE succeeds
        let del_ok = h
            .http
            .delete(format!(
                "{}/api/nodes/pve-01/storage/pbs-backup/content/{enc_vol}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_ok.status(), 200);
    }

    #[tokio::test]
    async fn storage_routes_enforce_session_csrf_and_scrub_secrets() {
        let h = spawn_storage_harness(MockVersionConfig::default()).await;

        // Unauthenticated GET -> 401
        let unauth = h
            .http
            .get(format!("{}/api/nodes/pve-01/storage", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        let (sid, csrf) = login_root(&h).await;
        let cookie = format!("{SESSION_COOKIE_NAME}={sid}");

        // Streaming upload without CSRF -> 403 CSRF_INVALID
        let no_csrf_upload = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/upload",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(
                reqwest::header::CONTENT_TYPE,
                "multipart/form-data; boundary=----B",
            )
            .body("------B--\r\n")
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_upload.status(), 403);
        let err_json: serde_json::Value = no_csrf_upload.json().await.unwrap();
        assert_eq!(err_json["error"]["code"], "CSRF_INVALID");

        // vzdump without CSRF -> 403
        let no_csrf_vzdump = h
            .http
            .post(format!("{}/api/nodes/pve-01/vzdump", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .json(&serde_json::json!({"vmid": 100, "storage": "pbs-backup"}))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_vzdump.status(), 403);

        // Secret scrubbing check on invalid URL containing token/password
        let bad_url = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "url": "ftp://user:password=supersecret@host/file.iso?PVEAPIToken=root@pam!a=toksecret",
                "filename": "file.iso",
                "content": "iso"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_url.status(), 400);
        let raw_text = bad_url.text().await.unwrap();
        assert!(!raw_text.contains("supersecret"));
        assert!(!raw_text.contains("toksecret"));
    }

    #[tokio::test]
    async fn stage9_storage_upload_cancel_isolation_vzdump_bounds_and_unicode_checksum() {
        let h = spawn_storage_harness(MockVersionConfig::default()).await;
        let (sid_a, csrf_a) = login_root(&h).await;
        let (sid_b, csrf_b) = login_root(&h).await;
        let cookie_a = format!("{SESSION_COOKIE_NAME}={sid_a}");
        let cookie_b = format!("{SESSION_COOKIE_NAME}={sid_b}");

        // 1. vzdump vmid > u32::MAX rejected cleanly with 400 (no silent u64->u32 truncation)
        let bad_vmid_overflow = h
            .http
            .post(format!("{}/api/nodes/pve-01/vzdump", h.base_url))
            .header(reqwest::header::COOKIE, &cookie_a)
            .header(CSRF_HEADER_NAME, &csrf_a)
            .json(&serde_json::json!({
                "vmid": (u64::from(u32::MAX)) + 101,
                "storage": "pbs-backup"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_vmid_overflow.status(), 400);

        // 2. Multi-byte Unicode in download-url checksum must NOT panic (returns 400)
        let unicode_cs = h
            .http
            .post(format!(
                "{}/api/nodes/pve-01/storage/local/download-url",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_a)
            .header(CSRF_HEADER_NAME, &csrf_a)
            .json(&serde_json::json!({
                "url": "https://example.com/debian.iso",
                "filename": "debian.iso",
                "content": "iso",
                "checksum-algorithm": "sha256",
                "checksum": "あ".repeat(20)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unicode_cs.status(), 400);

        // 3. Cross-session upload cancel isolation: Session B cannot cancel Session A's upload_id
        let boundary = "----Stage9IsolationBoundary";
        let preamble = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\niso\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"iso-session-a.iso\"\r\n\r\n"
        );
        let epilogue = format!("\r\n--{boundary}--\r\n");
        let stream = futures_util::stream::unfold(
            (
                Some(preamble.into_bytes()),
                0usize,
                Some(epilogue.into_bytes()),
            ),
            |(first, count, last)| async move {
                if let Some(b) = first {
                    return Some((
                        Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(b)),
                        (None, count, last),
                    ));
                }
                if count < 5 {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    return Some((
                        Ok(axum::body::Bytes::from(vec![b'A'; 512])),
                        (None, count + 1, last),
                    ));
                }
                if let Some(e) = last {
                    return Some((Ok(axum::body::Bytes::from(e)), (None, count, None)));
                }
                None
            },
        );

        let upload_id = "upl-cross-session-test";
        let http_clone = h.http.clone();
        let url_clone = format!(
            "{}/api/nodes/pve-01/storage/local/upload?upload_id={upload_id}",
            h.base_url
        );
        let cookie_clone = cookie_a.clone();
        let csrf_clone = csrf_a.clone();
        let upload_task = tokio::spawn(async move {
            http_clone
                .post(url_clone)
                .header(reqwest::header::COOKIE, cookie_clone)
                .header(CSRF_HEADER_NAME, csrf_clone)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(reqwest::Body::wrap_stream(stream))
                .send()
                .await
                .unwrap()
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        // Session B tries to cancel Session A's upload_id -> cancelled=false
        let cancel_b: serde_json::Value = h
            .http
            .delete(format!(
                "{}/api/nodes/pve-01/storage/local/upload/{upload_id}",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie_b)
            .header(CSRF_HEADER_NAME, &csrf_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cancel_b["data"]["cancelled"], false);

        // Session A's upload finishes cleanly with 200
        let upload_resp = upload_task.await.unwrap();
        assert_eq!(upload_resp.status(), 200);
    }
}
