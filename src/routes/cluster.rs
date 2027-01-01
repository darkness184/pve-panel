use crate::auth::{AuthManager, RequireSession, ResolvedClusterAuthContext};
use crate::error::{AppError, sanitize_json_value, strip_acme_plugin_secrets};
use crate::pve::client::{PveClient, UpstreamAuth};
use crate::pve::collector::{ClusterCollector, derive_quorum_status};
use crate::pve::compat::{PveCapabilities, PveVersion};
use crate::pve::firewall_sim::{
    FirewallConfigSnapshot, GuestFirewallSnapshot, SimulateFirewallRawRequest,
    evaluate_firewall_simulation, parse_and_validate_sim_request,
};
use crate::pve::journal::{
    RecordParams, RevisionJournal, fetch_firewall_rules_snapshot, firewall_cluster_target,
    firewall_guest_target, firewall_node_target,
};
use crate::pve::serde_flex::{
    PveClusterResource, PveClusterStatusEntry, PveStorageEntry, get_flex_bool, get_flex_f64,
    get_flex_u64, value_as_bool,
};
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Extension, FromRef, Path, Query, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct ClusterState {
    pub cluster_id: String,
    pub panel_port: u16,
    pub trusted_proxies: Arc<Vec<crate::config::IpNet>>,
    pub journal: Arc<RevisionJournal>,
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub collector: Arc<ClusterCollector>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
}

impl ClusterState {
    fn pve_ports(&self) -> Vec<u16> {
        crate::config::extract_pve_ports(self.pve.urls())
    }

    fn management_ports(&self) -> Vec<u16> {
        crate::config::management_ports_for(self.panel_port, &self.pve_ports())
    }
}

impl FromRef<ClusterState> for Arc<AuthManager> {
    fn from_ref(state: &ClusterState) -> Self {
        Arc::clone(&state.auth)
    }
}

pub fn cluster_router() -> Router<ClusterState> {
    Router::new()
        // Overview, Proactive Health Advisor & Bulk Operations
        .route("/api/cluster/overview", get(handle_cluster_overview))
        .route("/api/cluster/advisor", get(handle_cluster_advisor))
        .route("/api/cluster/bulk", post(handle_cluster_bulk))
        // Storage Plugin CRUD
        .route(
            "/api/cluster/storage",
            get(handle_storage_list).post(handle_storage_create),
        )
        .route(
            "/api/cluster/storage/{storage}",
            get(handle_storage_get)
                .put(handle_storage_update)
                .delete(handle_storage_delete),
        )
        // Backup Jobs, PBS Protection Audit & ZFS Replication
        .route("/api/cluster/backup/audit", get(handle_backup_audit))
        .route(
            "/api/cluster/backup",
            get(handle_backup_list).post(handle_backup_create),
        )
        // Cluster Hardware Resource Mappings (PVE 8.0+)
        .route(
            "/api/cluster/mapping/pci",
            get(handle_mapping_pci_list).post(handle_mapping_pci_create),
        )
        .route(
            "/api/cluster/mapping/pci/{id}",
            get(handle_mapping_pci_get)
                .put(handle_mapping_pci_update)
                .delete(handle_mapping_pci_delete),
        )
        .route(
            "/api/cluster/mapping/usb",
            get(handle_mapping_usb_list).post(handle_mapping_usb_create),
        )
        .route(
            "/api/cluster/mapping/usb/{id}",
            get(handle_mapping_usb_get)
                .put(handle_mapping_usb_update)
                .delete(handle_mapping_usb_delete),
        )
        // Corosync Cluster Config & Join Helper
        .route("/api/cluster/config/nodes", get(handle_corosync_nodes))
        .route("/api/cluster/config", post(handle_corosync_create))
        .route(
            "/api/cluster/config/join",
            get(handle_corosync_join_get).post(handle_corosync_join_post),
        )
        .route(
            "/api/cluster/backup/{id}",
            put(handle_backup_update).delete(handle_backup_delete),
        )
        .route("/api/cluster/backup/{id}/run", post(handle_backup_run_now))
        .route(
            "/api/cluster/replication",
            get(handle_replication_list).post(handle_replication_create),
        )
        .route(
            "/api/cluster/replication/{id}",
            put(handle_replication_update).delete(handle_replication_delete),
        )
        .route(
            "/api/cluster/replication/{id}/run",
            post(handle_replication_run_now),
        )
        // High Availability
        .route("/api/cluster/ha/status", get(handle_ha_overview))
        .route(
            "/api/cluster/ha/resources",
            get(handle_ha_resources_list).post(handle_ha_resource_create),
        )
        .route(
            "/api/cluster/ha/resources/{sid}",
            put(handle_ha_resource_update).delete(handle_ha_resource_delete),
        )
        .route(
            "/api/cluster/ha/groups",
            get(handle_ha_groups_list).post(handle_ha_group_create),
        )
        .route(
            "/api/cluster/ha/groups/{group}",
            put(handle_ha_group_update).delete(handle_ha_group_delete),
        )
        .route(
            "/api/cluster/ha/rules",
            get(handle_ha_rules_list).post(handle_ha_rule_create),
        )
        .route(
            "/api/cluster/ha/rules/{rule}",
            put(handle_ha_rule_update).delete(handle_ha_rule_delete),
        )
        .route(
            "/api/cluster/ha/nodes/{node}/maintenance",
            post(handle_ha_node_maintenance),
        )
        // SDN
        .route(
            "/api/cluster/sdn",
            get(handle_sdn_overview)
                .put(handle_sdn_apply)
                .delete(handle_sdn_revert),
        )
        .route(
            "/api/cluster/sdn/zones",
            get(handle_sdn_zones_list).post(handle_sdn_zone_create),
        )
        .route(
            "/api/cluster/sdn/zones/{zone}",
            put(handle_sdn_zone_update).delete(handle_sdn_zone_delete),
        )
        .route(
            "/api/cluster/sdn/vnets",
            get(handle_sdn_vnets_list).post(handle_sdn_vnet_create),
        )
        .route(
            "/api/cluster/sdn/vnets/{vnet}",
            put(handle_sdn_vnet_update).delete(handle_sdn_vnet_delete),
        )
        .route(
            "/api/cluster/sdn/vnets/{vnet}/subnets",
            get(handle_sdn_subnets_list).post(handle_sdn_subnet_create),
        )
        .route(
            "/api/cluster/sdn/vnets/{vnet}/subnets/{subnet}",
            put(handle_sdn_subnet_update).delete(handle_sdn_subnet_delete),
        )
        .route(
            "/api/cluster/sdn/controllers",
            get(handle_sdn_controllers_list).post(handle_sdn_controller_create),
        )
        .route(
            "/api/cluster/sdn/controllers/{controller}",
            put(handle_sdn_controller_update).delete(handle_sdn_controller_delete),
        )
        .route(
            "/api/cluster/sdn/ipams",
            get(handle_sdn_ipams_list).post(handle_sdn_ipam_create),
        )
        .route(
            "/api/cluster/sdn/ipams/{ipam}",
            put(handle_sdn_ipam_update).delete(handle_sdn_ipam_delete),
        )
        // Firewall (Cluster + Anti-Lockout Guard + Packet Tracer Simulator + Node + Guest)
        .route("/api/firewall/simulate", post(handle_firewall_simulate))
        .route(
            "/api/cluster/firewall/lockout-check",
            get(handle_fw_lockout_check),
        )
        .route(
            "/api/cluster/firewall/options",
            get(handle_cluster_fw_options_get).put(handle_cluster_fw_options_put),
        )
        .route(
            "/api/cluster/firewall/rules",
            get(handle_cluster_fw_rules_list).post(handle_cluster_fw_rule_create),
        )
        .route(
            "/api/cluster/firewall/rules/{pos}",
            put(handle_cluster_fw_rule_update).delete(handle_cluster_fw_rule_delete),
        )
        .route(
            "/api/cluster/firewall/groups",
            get(handle_cluster_fw_groups_list).post(handle_cluster_fw_group_create),
        )
        .route(
            "/api/cluster/firewall/groups/{group}",
            get(handle_cluster_fw_group_rules_list)
                .put(handle_cluster_fw_group_update)
                .delete(handle_cluster_fw_group_delete),
        )
        .route(
            "/api/cluster/firewall/groups/{group}/rules",
            post(handle_cluster_fw_group_rule_create),
        )
        .route(
            "/api/cluster/firewall/groups/{group}/rules/{pos}",
            put(handle_cluster_fw_group_rule_update).delete(handle_cluster_fw_group_rule_delete),
        )
        .route(
            "/api/cluster/firewall/aliases",
            get(handle_cluster_fw_aliases_list).post(handle_cluster_fw_alias_create),
        )
        .route(
            "/api/cluster/firewall/aliases/{name}",
            put(handle_cluster_fw_alias_update).delete(handle_cluster_fw_alias_delete),
        )
        .route(
            "/api/cluster/firewall/ipset",
            get(handle_cluster_fw_ipsets_list).post(handle_cluster_fw_ipset_create),
        )
        .route(
            "/api/cluster/firewall/ipset/{name}",
            delete(handle_cluster_fw_ipset_delete),
        )
        .route(
            "/api/cluster/firewall/ipset/{name}/entries",
            get(handle_cluster_fw_ipset_entries_list).post(handle_cluster_fw_ipset_entry_create),
        )
        .route(
            "/api/cluster/firewall/ipset/{name}/entries/{cidr}",
            put(handle_cluster_fw_ipset_entry_update).delete(handle_cluster_fw_ipset_entry_delete),
        )
        .route(
            "/api/nodes/{node}/firewall/options",
            get(handle_node_fw_options_get).put(handle_node_fw_options_put),
        )
        .route(
            "/api/nodes/{node}/firewall/rules",
            get(handle_node_fw_rules_list).post(handle_node_fw_rule_create),
        )
        .route(
            "/api/nodes/{node}/firewall/rules/{pos}",
            put(handle_node_fw_rule_update).delete(handle_node_fw_rule_delete),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/options",
            get(handle_guest_fw_options_get).put(handle_guest_fw_options_put),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/rules",
            get(handle_guest_fw_rules_list).post(handle_guest_fw_rule_create),
        )
        .route(
            "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/rules/{pos}",
            put(handle_guest_fw_rule_update).delete(handle_guest_fw_rule_delete),
        )
        // Access Control (RBAC)
        .route(
            "/api/access/users",
            get(handle_users_list).post(handle_user_create),
        )
        .route(
            "/api/access/users/{userid}",
            get(handle_user_get)
                .put(handle_user_update)
                .delete(handle_user_delete),
        )
        .route(
            "/api/access/users/{userid}/password",
            put(handle_user_password_put),
        )
        .route("/api/access/tokens", get(handle_all_tokens_list))
        .route(
            "/api/access/users/{userid}/tokens",
            get(handle_user_tokens_list),
        )
        .route(
            "/api/access/users/{userid}/tokens/{tokenid}",
            post(handle_user_token_create)
                .put(handle_user_token_update)
                .delete(handle_user_token_delete),
        )
        .route(
            "/api/access/groups",
            get(handle_groups_list).post(handle_group_create),
        )
        .route(
            "/api/access/groups/{groupid}",
            get(handle_group_get)
                .put(handle_group_update)
                .delete(handle_group_delete),
        )
        .route(
            "/api/pools",
            get(handle_pools_list).post(handle_pool_create),
        )
        .route(
            "/api/pools/{poolid}",
            get(handle_pool_get)
                .put(handle_pool_update)
                .delete(handle_pool_delete),
        )
        .route(
            "/api/access/roles",
            get(handle_roles_list).post(handle_role_create),
        )
        .route(
            "/api/access/roles/{roleid}",
            get(handle_role_get)
                .put(handle_role_update)
                .delete(handle_role_delete),
        )
        .route(
            "/api/access/acl",
            get(handle_acl_list)
                .put(handle_acl_put)
                .delete(handle_acl_delete),
        )
        .route(
            "/api/access/domains",
            get(handle_domains_list).post(handle_domain_create),
        )
        .route(
            "/api/access/domains/{realm}",
            get(handle_domain_get)
                .put(handle_domain_update)
                .delete(handle_domain_delete),
        )
        .route("/api/access/tfa", get(handle_tfa_list))
        .route("/api/access/tfa/{userid}", post(handle_tfa_create))
        .route(
            "/api/access/tfa/{userid}/{id}",
            put(handle_tfa_update).delete(handle_tfa_delete),
        )
        // Notifications (PVE 8.1+) & Datacenter ACME
        .route(
            "/api/cluster/notifications",
            get(handle_notifications_overview),
        )
        .route(
            "/api/cluster/notifications/endpoints/{kind}",
            post(handle_notification_endpoint_create),
        )
        .route(
            "/api/cluster/notifications/endpoints/{kind}/{name}",
            put(handle_notification_endpoint_update).delete(handle_notification_endpoint_delete),
        )
        .route(
            "/api/cluster/notifications/targets/{name}/test",
            post(handle_notification_target_test),
        )
        .route(
            "/api/cluster/notifications/matchers",
            post(handle_notification_matcher_create),
        )
        .route(
            "/api/cluster/notifications/matchers/{name}",
            put(handle_notification_matcher_update).delete(handle_notification_matcher_delete),
        )
        .route("/api/cluster/acme", get(handle_acme_overview))
        .route(
            "/api/cluster/acme/accounts",
            post(handle_acme_account_create),
        )
        .route(
            "/api/cluster/acme/accounts/{name}",
            delete(handle_acme_account_delete),
        )
        .route("/api/cluster/acme/plugins", post(handle_acme_plugin_create))
        .route(
            "/api/cluster/acme/plugins/{id}",
            put(handle_acme_plugin_update).delete(handle_acme_plugin_delete),
        )
}

// =============================================================================
// Shared Validation & Capability Helpers
// =============================================================================

fn validate_segment(seg: &str, label: &str) -> Result<(), AppError> {
    crate::security::validate_strict_identifier(seg, label).map(|_| ())
}

fn validate_id_chars(id: &str, label: &str) -> Result<(), AppError> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
        || id.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(format!("invalid {label}")));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
    {
        return Err(AppError::BadRequest(format!(
            "invalid {label}: contains disallowed characters"
        )));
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

fn validate_ipset_entry_key(raw: &str) -> Result<(), AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest("invalid IPSet cidr".to_string()));
    }
    if validate_ip_or_cidr(trimmed).is_ok() || validate_id_chars(trimmed, "IPSet alias").is_ok() {
        return Ok(());
    }
    Err(AppError::BadRequest("invalid IPSet cidr".to_string()))
}

fn validate_sdn_subnet_id(raw: &str) -> Result<(), AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest("invalid SDN subnet".to_string()));
    }
    if validate_cidr(trimmed).is_ok() || validate_id_chars(trimmed, "SDN subnet").is_ok() {
        return Ok(());
    }
    Err(AppError::BadRequest("invalid SDN subnet".to_string()))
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
                || lower.contains("modified concurrently")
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

async fn get_effective_capabilities(state: &ClusterState, auth: &UpstreamAuth) -> PveCapabilities {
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

fn encode_form_pairs(form: &[(String, String)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in form {
        ser.append_pair(k, v);
    }
    ser.finish()
}

async fn send_pve_form(
    state: &ClusterState,
    method: reqwest::Method,
    path: &str,
    form: &[(String, String)],
    auth: &UpstreamAuth,
) -> Result<serde_json::Value, AppError> {
    let encoded = encode_form_pairs(form);
    let envelope = state
        .pve
        .proxy_pve_request(
            method,
            path,
            Some("application/x-www-form-urlencoded"),
            encoded.into_bytes(),
            auth,
        )
        .await?;
    Ok(envelope
        .get("data")
        .cloned()
        .unwrap_or(serde_json::Value::Null))
}

fn push_opt_str(form: &mut Vec<(String, String)>, key: &str, val: Option<&str>) {
    if let Some(v) = val {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            form.push((key.to_string(), trimmed.to_string()));
        }
    }
}

fn push_opt_bool_pve(form: &mut Vec<(String, String)>, key: &str, val: Option<bool>) {
    if let Some(b) = val {
        form.push((key.to_string(), if b { "1" } else { "0" }.to_string()));
    }
}

fn resolve_effective_client_ips(
    explicit_ip: Option<&str>,
    headers: &HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    trusted_proxies: &[crate::config::IpNet],
) -> (IpAddr, Option<IpAddr>) {
    let peer_ip = connect_info.map(|Extension(ci)| ci.0.ip());
    let actual_ip = crate::security::resolve_client_ip(headers, peer_ip, trusted_proxies);

    let extra_check_ip = explicit_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| raw.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .filter(|ip| *ip != actual_ip);

    (actual_ip, extra_check_ip)
}

fn resolve_client_ip(
    explicit_ip: Option<&str>,
    headers: &HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    trusted_proxies: &[crate::config::IpNet],
) -> IpAddr {
    let (actual_ip, _) =
        resolve_effective_client_ips(explicit_ip, headers, connect_info, trusted_proxies);
    actual_ip
}

// =============================================================================
// 1. Datacenter Overview & Top-N Consumers
// =============================================================================

async fn handle_cluster_overview(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    let status: Vec<serde_json::Value> = state
        .pve
        .get_json::<Vec<PveClusterStatusEntry>>(
            "/api2/json/cluster/status",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| sanitize_json_value(s.into_value()))
        .collect();
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json::<Vec<PveClusterResource>>(
            "/api2/json/cluster/resources",
            &req_session.upstream_auth,
        )
        .await?
        .into_iter()
        .map(|r| sanitize_json_value(r.into_value()))
        .collect();

    let qstatus = derive_quorum_status(&status, &resources);
    let cluster_name = qstatus.cluster_name.clone().unwrap_or_else(|| {
        if qstatus.standalone {
            "standalone".to_string()
        } else {
            "pve-cluster".to_string()
        }
    });
    let quorate = qstatus.quorate;

    let mut total_nodes = 0u64;
    let mut online_nodes = 0u64;
    let mut total_maxcpu = 0u64;
    let mut weighted_cpu = 0.0f64;
    let mut mem_used = 0u64;
    let mut mem_total = 0u64;
    let mut disk_used = 0u64;
    let mut disk_total = 0u64;
    let mut seen_shared_storage = std::collections::HashSet::new();

    let mut running_vms = 0u64;
    let mut total_vms = 0u64;
    let mut running_cts = 0u64;
    let mut total_cts = 0u64;
    let mut templates = 0u64;

    let mut node_rows = Vec::new();
    let mut guest_metrics = Vec::new();

    for res in &resources {
        let rtype = res.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match rtype {
            "node" => {
                total_nodes += 1;
                let st = res.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if st == "online" {
                    online_nodes += 1;
                }
                let mc = get_flex_u64(res, "maxcpu").unwrap_or(0);
                let cpu = get_flex_f64(res, "cpu").unwrap_or(0.0);
                let mu = get_flex_u64(res, "mem").unwrap_or(0);
                let mt = get_flex_u64(res, "maxmem").unwrap_or(0);
                total_maxcpu += mc;
                weighted_cpu += cpu * (mc as f64);
                mem_used += mu;
                mem_total += mt;
                node_rows.push(res.clone());
            }
            "storage" => {
                let shared = get_flex_bool(res, "shared").unwrap_or(false);
                let name = res.get("storage").and_then(|v| v.as_str()).unwrap_or("");
                if shared && !seen_shared_storage.insert(name.to_string()) {
                    continue;
                }
                disk_used += get_flex_u64(res, "disk").unwrap_or(0);
                disk_total += get_flex_u64(res, "maxdisk").unwrap_or(0);
            }
            "qemu" | "lxc" => {
                let is_tmpl = get_flex_bool(res, "template").unwrap_or(false);
                if is_tmpl {
                    templates += 1;
                    continue;
                }
                let st = res.get("status").and_then(|v| v.as_str()).unwrap_or("");
                let running = st == "running";
                if rtype == "qemu" {
                    total_vms += 1;
                    if running {
                        running_vms += 1;
                    }
                } else {
                    total_cts += 1;
                    if running {
                        running_cts += 1;
                    }
                }
                let cpu = get_flex_f64(res, "cpu").unwrap_or(0.0);
                let maxcpu = get_flex_u64(res, "maxcpu").unwrap_or(1);
                let mem = get_flex_u64(res, "mem").unwrap_or(0);
                let maxmem = get_flex_u64(res, "maxmem").unwrap_or(0);
                let mem_ratio = if maxmem > 0 {
                    mem as f64 / maxmem as f64
                } else {
                    0.0
                };
                let diskread = get_flex_u64(res, "diskread").unwrap_or(0);
                let diskwrite = get_flex_u64(res, "diskwrite").unwrap_or(0);
                let netin = get_flex_u64(res, "netin").unwrap_or(0);
                let netout = get_flex_u64(res, "netout").unwrap_or(0);
                let disk_io_bps = diskread.saturating_add(diskwrite);
                let net_io_bps = netin.saturating_add(netout);
                let total_io_bps = disk_io_bps.saturating_add(net_io_bps);
                let vmid = get_flex_u64(res, "vmid").unwrap_or(0);

                guest_metrics.push(serde_json::json!({
                    "id": res.get("id").cloned().unwrap_or_else(|| serde_json::json!(format!("{rtype}/{vmid}"))),
                    "type": rtype,
                    "vmid": vmid,
                    "name": res.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "node": res.get("node").and_then(|v| v.as_str()).unwrap_or(""),
                    "status": st,
                    "cpu": cpu,
                    "maxcpu": maxcpu,
                    "mem": mem,
                    "maxmem": maxmem,
                    "mem_ratio": mem_ratio,
                    "disk_io_bps": disk_io_bps,
                    "net_io_bps": net_io_bps,
                    "total_io_bps": total_io_bps
                }));
            }
            _ => {}
        }
    }

    let mut top_cpu = guest_metrics.clone();
    top_cpu.sort_by(|a, b| {
        let ca = a["cpu"].as_f64().unwrap_or(0.0);
        let cb = b["cpu"].as_f64().unwrap_or(0.0);
        cb.partial_cmp(&ca)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a["vmid"].as_u64().cmp(&b["vmid"].as_u64()))
    });
    top_cpu.truncate(10);

    let mut top_mem = guest_metrics.clone();
    top_mem.sort_by(|a, b| {
        let ma = a["mem"].as_u64().unwrap_or(0);
        let mb = b["mem"].as_u64().unwrap_or(0);
        mb.cmp(&ma)
            .then_with(|| a["vmid"].as_u64().cmp(&b["vmid"].as_u64()))
    });
    top_mem.truncate(10);

    let mut top_io = guest_metrics;
    top_io.sort_by(|a, b| {
        let ia = a["total_io_bps"].as_u64().unwrap_or(0);
        let ib = b["total_io_bps"].as_u64().unwrap_or(0);
        ib.cmp(&ia)
            .then_with(|| a["vmid"].as_u64().cmp(&b["vmid"].as_u64()))
    });
    top_io.truncate(10);

    let cpu_ratio = if total_maxcpu > 0 {
        weighted_cpu / (total_maxcpu as f64)
    } else {
        0.0
    };
    let mem_ratio = if mem_total > 0 {
        mem_used as f64 / mem_total as f64
    } else {
        0.0
    };
    let disk_ratio = if disk_total > 0 {
        disk_used as f64 / disk_total as f64
    } else {
        0.0
    };

    Ok(Json(serde_json::json!({
        "data": {
            "quorum": {
                "cluster_name": cluster_name,
                "quorate": quorate,
                "standalone": qstatus.standalone,
                "label": qstatus.label,
                "variant": qstatus.variant,
                "total_nodes": total_nodes,
                "online_nodes": online_nodes,
                "status_entries": status
            },
            "totals": {
                "cpu_ratio": cpu_ratio,
                "maxcpu": total_maxcpu,
                "mem_used": mem_used,
                "mem_total": mem_total,
                "mem_ratio": mem_ratio,
                "disk_used": disk_used,
                "disk_total": disk_total,
                "disk_ratio": disk_ratio,
                "running_vms": running_vms,
                "total_vms": total_vms,
                "running_cts": running_cts,
                "total_cts": total_cts,
                "templates": templates
            },
            "nodes": node_rows,
            "top_cpu": top_cpu,
            "top_mem": top_mem,
            "top_io": top_io,
            "capabilities": {
                "pve_version": caps.version.raw_version,
                "supports_glusterfs": caps.supports_glusterfs,
                "supports_ha_node_maintenance": caps.supports_ha_node_maintenance,
                "supports_notifications_api": caps.supports_notifications_api,
                "has_sdn": caps.has_sdn,
                "has_ha": caps.has_ha,
                "has_ceph": caps.has_ceph
            }
        }
    })))
}

fn extract_backup_vmid(item: &serde_json::Value) -> Option<u32> {
    if let Some(id) = get_flex_u64(item, "vmid") {
        return u32::try_from(id).ok();
    }
    let volid = item.get("volid").and_then(|v| v.as_str())?;
    for marker in ["vzdump-qemu-", "vzdump-lxc-", "backup/vm/", "backup/ct/"] {
        if let Some((_, rest)) = volid.split_once(marker) {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(id) = digits.parse::<u32>() {
                return Some(id);
            }
        }
    }
    None
}

fn inspect_apt_enterprise_flags(apt_data: &serde_json::Value) -> (bool, bool, bool) {
    let mut pve_enterprise = false;
    let mut ceph_enterprise = false;
    let mut pve_no_sub = false;

    let files = apt_data
        .get("files")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    for file in &files {
        let file_path = file
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let repos = file
            .get("repositories")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for repo in &repos {
            let enabled = match repo.get("Enabled") {
                Some(serde_json::Value::Bool(b)) => *b,
                Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) == 1,
                Some(serde_json::Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
                None => true,
                _ => false,
            };
            if !enabled {
                continue;
            }
            let uris: Vec<String> = repo
                .get("URIs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|u| u.as_str().map(|s| s.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            let comps: Vec<String> = repo
                .get("Components")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| c.as_str().map(|s| s.to_ascii_lowercase()))
                        .collect()
                })
                .unwrap_or_default();

            let is_enterprise_uri = uris.iter().any(|u| u.contains("enterprise.proxmox.com"));
            let is_ceph = file_path.contains("ceph")
                || uris.iter().any(|u| u.contains("ceph"))
                || comps.iter().any(|c| c.contains("ceph"));

            if is_enterprise_uri {
                if is_ceph {
                    ceph_enterprise = true;
                } else {
                    pve_enterprise = true;
                }
            }
            if comps.iter().any(|c| c == "pve-no-subscription")
                || uris
                    .iter()
                    .any(|u| u.contains("download.proxmox.com/debian/pve"))
            {
                pve_no_sub = true;
            }
        }
    }

    (pve_enterprise, ceph_enterprise, pve_no_sub)
}

async fn handle_cluster_advisor(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let auth = req_session.upstream_auth.clone();

    let resources: Vec<serde_json::Value> = {
        let cached = state.collector.snapshot().await.resources;
        if !cached.is_empty() {
            cached
        } else {
            state
                .pve
                .get_json("/api2/json/cluster/resources", &auth)
                .await?
        }
    };

    let mut online_nodes: Vec<String> = Vec::new();
    let mut backup_storages: Vec<(String, String)> = Vec::new();
    let mut seen_shared_backup = std::collections::HashSet::new();
    let mut guest_targets: Vec<(String, String, u32, String)> = Vec::new();

    for res in &resources {
        let rtype = res.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match rtype {
            "node" => {
                let status = res.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if status == "online"
                    && let Some(node) = res.get("node").and_then(|v| v.as_str())
                    && validate_segment(node, "node").is_ok()
                {
                    online_nodes.push(node.to_string());
                }
            }
            "storage" => {
                let status = res.get("status").and_then(|v| v.as_str()).unwrap_or("");
                let content = res.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let has_backup = content
                    .split(',')
                    .any(|c| c.trim().eq_ignore_ascii_case("backup"));
                if status != "available" || !has_backup {
                    continue;
                }
                let Some(node) = res.get("node").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(storage) = res.get("storage").and_then(|v| v.as_str()) else {
                    continue;
                };
                if validate_segment(node, "node").is_err()
                    || validate_segment(storage, "storage").is_err()
                {
                    continue;
                }
                let shared = get_flex_bool(res, "shared").unwrap_or(false);
                if shared && !seen_shared_backup.insert(storage.to_string()) {
                    continue;
                }
                backup_storages.push((node.to_string(), storage.to_string()));
            }
            "qemu" | "lxc" => {
                let is_tmpl = get_flex_bool(res, "template").unwrap_or(false);
                if is_tmpl {
                    continue;
                }
                let Some(node) = res.get("node").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(vmid_u64) = get_flex_u64(res, "vmid") else {
                    continue;
                };
                let Ok(vmid) = u32::try_from(vmid_u64) else {
                    continue;
                };
                if validate_segment(node, "node").is_err() {
                    continue;
                }
                let status = res
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("stopped")
                    .to_string();
                guest_targets.push((node.to_string(), rtype.to_string(), vmid, status));
            }
            _ => {}
        }
    }

    let backup_jobs_fut = async {
        state
            .pve
            .get_json::<Vec<serde_json::Value>>("/api2/json/cluster/backup", &auth)
            .await
            .unwrap_or_default()
    };

    let backup_vols_fut =
        futures_util::future::join_all(backup_storages.into_iter().map(|(node, storage)| {
            let pve = state.pve.clone();
            let auth = auth.clone();
            async move {
                let path = format!(
                    "/api2/json/nodes/{}/storage/{}/content?content=backup",
                    encode_seg(&node),
                    encode_seg(&storage)
                );
                let key = format!("storage:{node}:{storage}:content:backup:*");
                pve.probe_secondary_json::<Vec<serde_json::Value>>(&key, &path, &auth)
                    .await
                    .map(|out| out.into_data_or(Vec::new()))
                    .unwrap_or_default()
            }
        }));

    let guest_probes_fut = futures_util::future::join_all(guest_targets.into_iter().map(
        |(node, gtype, vmid, status)| {
            let pve = state.pve.clone();
            let auth = auth.clone();
            async move {
                let enc_n = encode_seg(&node);
                let snap_path = format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/snapshot");
                let raw_snaps = pve
                    .get_json::<Vec<serde_json::Value>>(&snap_path, &auth)
                    .await
                    .unwrap_or_default();
                let snapshots: Vec<serde_json::Value> = raw_snaps
                    .into_iter()
                    .filter(|s| s.get("name").and_then(|v| v.as_str()) != Some("current"))
                    .map(|s| {
                        serde_json::json!({
                            "name": s.get("name").cloned().unwrap_or(serde_json::Value::Null),
                            "snaptime": s.get("snaptime").cloned().unwrap_or(serde_json::Value::Null),
                            "description": s.get("description").cloned().unwrap_or(serde_json::Value::Null),
                            "vmstate": s.get("vmstate").cloned().unwrap_or(serde_json::Value::Null),
                        })
                    })
                    .collect();

                let (agent_config, agent_available) = if gtype == "qemu" {
                    let cfg_path = format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/config");
                    let cfg_val = pve
                        .get_json::<serde_json::Value>(&cfg_path, &auth)
                        .await
                        .ok();
                    let agent_cfg = cfg_val
                        .as_ref()
                        .and_then(|c| c.get("agent"))
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    let avail = if status == "running" {
                        let ag_path = format!(
                            "/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/network-get-interfaces"
                        );
                        Some(
                            pve.get_json::<serde_json::Value>(&ag_path, &auth)
                                .await
                                .is_ok(),
                        )
                    } else {
                        None
                    };
                    (agent_cfg, avail)
                } else {
                    (serde_json::Value::Null, None)
                };

                serde_json::json!({
                    "id": format!("{gtype}/{vmid}"),
                    "node": node,
                    "type": gtype,
                    "vmid": vmid,
                    "status": status,
                    "snapshots": snapshots,
                    "agent_config": agent_config,
                    "agent_available": agent_available,
                })
            }
        },
    ));

    let node_probes_fut = futures_util::future::join_all(online_nodes.into_iter().map(|node| {
        let pve = state.pve.clone();
        let auth = auth.clone();
        async move {
            let enc_n = encode_seg(&node);
            let apt_path = format!("/api2/json/nodes/{enc_n}/apt/repositories");
            let sub_path = format!("/api2/json/nodes/{enc_n}/subscription");
            let (apt_res, sub_res) = tokio::join!(
                pve.get_json::<serde_json::Value>(&apt_path, &auth),
                pve.get_json::<serde_json::Value>(&sub_path, &auth)
            );
            let (pve_enterprise_enabled, ceph_enterprise_enabled, pve_no_subscription_enabled) =
                apt_res
                    .as_ref()
                    .map(inspect_apt_enterprise_flags)
                    .unwrap_or((false, false, false));
            let subscription_status = sub_res
                .as_ref()
                .ok()
                .and_then(|v| v.get("status"))
                .and_then(|s| s.as_str())
                .unwrap_or("NotFound")
                .to_string();
            let subscription_active = subscription_status.eq_ignore_ascii_case("active");

            serde_json::json!({
                "node": node,
                "pve_enterprise_enabled": pve_enterprise_enabled,
                "ceph_enterprise_enabled": ceph_enterprise_enabled,
                "pve_no_subscription_enabled": pve_no_subscription_enabled,
                "subscription_status": subscription_status,
                "subscription_active": subscription_active,
            })
        }
    }));

    let (backup_jobs, backup_vol_lists, guest_details, node_apt) = tokio::join!(
        backup_jobs_fut,
        backup_vols_fut,
        guest_probes_fut,
        node_probes_fut
    );

    let mut backed_up_set = std::collections::BTreeSet::new();
    for list in backup_vol_lists {
        for item in &list {
            if let Some(vmid) = extract_backup_vmid(item) {
                backed_up_set.insert(vmid);
            }
        }
    }
    let backed_up_vmids: Vec<u32> = backed_up_set.into_iter().collect();

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let payload = sanitize_json_value(serde_json::json!({
        "timestamp": now_unix,
        "backup_jobs": backup_jobs,
        "backed_up_vmids": backed_up_vmids,
        "guest_details": guest_details,
        "node_apt": node_apt,
    }));

    Ok(Json(serde_json::json!({ "data": payload })))
}

// =============================================================================
// 2. Bulk Guest Operations
// =============================================================================

#[derive(Deserialize)]
struct BulkTargetInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    vmid: Option<u32>,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    guest_type: Option<String>,
}

#[derive(Deserialize)]
struct BulkGuestsRequest {
    action: String,
    targets: Vec<BulkTargetInput>,
    #[serde(default)]
    target_node: Option<String>,
    #[serde(default = "default_true")]
    online: bool,
    #[serde(default = "default_true")]
    with_local_disks: bool,
    #[serde(default)]
    snapname: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    vmstate: bool,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    compress: Option<String>,
    #[serde(default)]
    notes_template: Option<String>,
    #[serde(default)]
    protected: bool,
    #[serde(default)]
    tag_mode: Option<String>,
    #[serde(default)]
    tags: Option<serde_json::Value>,
}

fn default_true() -> bool {
    true
}

fn parse_tag_list(val: Option<&serde_json::Value>) -> Result<Vec<String>, AppError> {
    let mut raw = Vec::new();
    match val {
        Some(serde_json::Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    for part in s.split([';', ',', ' ']) {
                        let t = part.trim().to_ascii_lowercase();
                        if !t.is_empty() {
                            raw.push(t);
                        }
                    }
                }
            }
        }
        Some(serde_json::Value::String(s)) => {
            for part in s.split([';', ',', ' ']) {
                let t = part.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    raw.push(t);
                }
            }
        }
        _ => {}
    }
    for t in &raw {
        if !t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(AppError::BadRequest(format!(
                "invalid tag '{t}': use alphanumeric, '-', '_', or '.'"
            )));
        }
    }
    raw.sort();
    raw.dedup();
    Ok(raw)
}

async fn handle_cluster_bulk(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<BulkGuestsRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let action = req.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "start" | "shutdown" | "stop" | "migrate" | "snapshot" | "backup" | "tags"
    ) {
        return Err(AppError::BadRequest(format!(
            "unsupported bulk action '{action}'"
        )));
    }
    if req.targets.is_empty() || req.targets.len() > 100 {
        return Err(AppError::BadRequest(
            "bulk operations require between 1 and 100 target guests".to_string(),
        ));
    }

    // Validate action-specific parameters up front
    if action == "migrate" {
        let target = req.target_node.as_deref().unwrap_or("").trim();
        validate_segment(target, "target_node")?;
    } else if action == "snapshot" {
        let snap = req.snapname.as_deref().unwrap_or("").trim();
        if snap.is_empty()
            || !snap
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err(AppError::BadRequest(
                "valid snapname (alphanumeric, '-', '_') is required for bulk snapshot".to_string(),
            ));
        }
    } else if action == "backup" {
        let st = req.storage.as_deref().unwrap_or("").trim();
        validate_segment(st, "storage")?;
    }
    let parsed_tags = if action == "tags" {
        let list = parse_tag_list(req.tags.as_ref())?;
        let mode = req
            .tag_mode
            .as_deref()
            .unwrap_or("add")
            .trim()
            .to_ascii_lowercase();
        if !matches!(mode.as_str(), "add" | "remove" | "set") {
            return Err(AppError::BadRequest(
                "tag_mode must be 'add', 'remove', or 'set'".to_string(),
            ));
        }
        if mode != "set" && list.is_empty() {
            return Err(AppError::BadRequest(
                "at least one tag is required for add/remove".to_string(),
            ));
        }
        Some((mode, list))
    } else {
        None
    };

    // Resolve authoritative guest metadata from /cluster/resources
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/resources?type=vm",
            &req_session.upstream_auth,
        )
        .await?;
    let mut by_vmid: HashMap<u32, (String, String, bool)> = HashMap::new();
    for r in &resources {
        if let (Some(vmid), Some(node), Some(gtype)) = (
            get_flex_u64(r, "vmid").and_then(|v| u32::try_from(v).ok()),
            r.get("node").and_then(|v| v.as_str()),
            r.get("type").and_then(|v| v.as_str()),
        ) {
            let is_tmpl = get_flex_bool(r, "template").unwrap_or(false);
            by_vmid.insert(vmid, (node.to_string(), gtype.to_string(), is_tmpl));
        }
    }

    let mut resolved = Vec::new();
    for t in &req.targets {
        let vmid_opt = t.vmid.or_else(|| {
            t.id.as_deref()
                .and_then(|s| s.split('/').next_back())
                .and_then(|num| num.parse::<u32>().ok())
        });
        let Some(vmid) = vmid_opt else {
            return Err(AppError::BadRequest(
                "each bulk target must provide 'vmid' or 'id'".to_string(),
            ));
        };
        if let Some((node, gtype, is_tmpl)) = by_vmid.get(&vmid) {
            resolved.push((vmid, node.clone(), gtype.clone(), *is_tmpl));
        } else if let (Some(node), Some(gtype)) = (t.node.as_deref(), t.guest_type.as_deref()) {
            validate_segment(node, "node")?;
            if gtype != "qemu" && gtype != "lxc" {
                return Err(AppError::BadRequest(
                    "guest_type must be 'qemu' or 'lxc'".to_string(),
                ));
            }
            resolved.push((vmid, node.to_string(), gtype.to_string(), false));
        } else {
            return Err(AppError::NotFound(format!("guest VMID {vmid} not found")));
        }
    }

    let mut results = Vec::with_capacity(resolved.len());
    let mut upids = Vec::new();
    let mut succeeded = 0usize;
    let mut failed = 0usize;

    for (vmid, node, gtype, is_tmpl) in resolved {
        let guest_id = format!("{gtype}/{vmid}");
        if is_tmpl && action != "tags" {
            failed += 1;
            results.push(serde_json::json!({
                "id": guest_id,
                "vmid": vmid,
                "node": node,
                "ok": false,
                "upid": null,
                "error": "Skipped template guest"
            }));
            continue;
        }
        let enc_node = encode_seg(&node);
        let outcome: Result<Option<String>, AppError> = match action.as_str() {
            "start" | "shutdown" | "stop" => {
                let path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/status/{action}");
                send_pve_form(
                    &state,
                    reqwest::Method::POST,
                    &path,
                    &[],
                    &req_session.upstream_auth,
                )
                .await
                .map(|v| v.as_str().map(str::to_string))
            }
            "migrate" => {
                let target = req.target_node.as_deref().unwrap_or("").trim();
                if target == node {
                    Err(AppError::BadRequest(format!(
                        "guest {vmid} is already on node '{target}'"
                    )))
                } else {
                    let mut form = vec![("target".to_string(), target.to_string())];
                    if gtype == "qemu" {
                        if req.online {
                            form.push(("online".to_string(), "1".to_string()));
                        }
                        if req.with_local_disks {
                            form.push(("with-local-disks".to_string(), "1".to_string()));
                        }
                    } else if req.online {
                        form.push(("restart".to_string(), "1".to_string()));
                    }
                    let path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/migrate");
                    send_pve_form(
                        &state,
                        reqwest::Method::POST,
                        &path,
                        &form,
                        &req_session.upstream_auth,
                    )
                    .await
                    .map(|v| v.as_str().map(str::to_string))
                }
            }
            "snapshot" => {
                let mut form = vec![(
                    "snapname".to_string(),
                    req.snapname.as_deref().unwrap_or("").trim().to_string(),
                )];
                push_opt_str(&mut form, "description", req.description.as_deref());
                if gtype == "qemu" && req.vmstate {
                    form.push(("vmstate".to_string(), "1".to_string()));
                }
                let path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/snapshot");
                send_pve_form(
                    &state,
                    reqwest::Method::POST,
                    &path,
                    &form,
                    &req_session.upstream_auth,
                )
                .await
                .map(|v| v.as_str().map(str::to_string))
            }
            "backup" => {
                let mut form = vec![
                    ("vmid".to_string(), vmid.to_string()),
                    (
                        "storage".to_string(),
                        req.storage.as_deref().unwrap_or("local").trim().to_string(),
                    ),
                    (
                        "mode".to_string(),
                        req.mode.as_deref().unwrap_or("snapshot").trim().to_string(),
                    ),
                    (
                        "compress".to_string(),
                        req.compress.as_deref().unwrap_or("zstd").trim().to_string(),
                    ),
                ];
                push_opt_str(&mut form, "notes-template", req.notes_template.as_deref());
                if req.protected {
                    form.push(("protected".to_string(), "1".to_string()));
                }
                let path = format!("/api2/json/nodes/{enc_node}/vzdump");
                send_pve_form(
                    &state,
                    reqwest::Method::POST,
                    &path,
                    &form,
                    &req_session.upstream_auth,
                )
                .await
                .map(|v| v.as_str().map(str::to_string))
            }
            "tags" => {
                let Some((mode, incoming)) = parsed_tags.as_ref() else {
                    continue;
                };
                let cfg_path = format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config");
                match state
                    .pve
                    .get_json::<serde_json::Value>(&cfg_path, &req_session.upstream_auth)
                    .await
                {
                    Ok(cfg) => {
                        let existing: Vec<String> = cfg
                            .get("tags")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .split([';', ','])
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect();
                        let mut next: Vec<String> = match mode.as_str() {
                            "set" => incoming.clone(),
                            "remove" => existing
                                .into_iter()
                                .filter(|t| !incoming.contains(t))
                                .collect(),
                            _ => {
                                let mut merged = existing;
                                for t in incoming {
                                    if !merged.contains(t) {
                                        merged.push(t.clone());
                                    }
                                }
                                merged
                            }
                        };
                        next.sort();
                        next.dedup();
                        let mut form = Vec::new();
                        if let Some(d) = cfg.get("digest").and_then(|v| v.as_str()) {
                            form.push(("digest".to_string(), d.to_string()));
                        }
                        if next.is_empty() {
                            form.push(("delete".to_string(), "tags".to_string()));
                        } else {
                            form.push(("tags".to_string(), next.join(";")));
                        }
                        send_pve_form(
                            &state,
                            reqwest::Method::PUT,
                            &cfg_path,
                            &form,
                            &req_session.upstream_auth,
                        )
                        .await
                        .map(|_| None)
                    }
                    Err(e) => Err(e),
                }
            }
            _ => unreachable!(),
        };

        match outcome {
            Ok(upid) => {
                succeeded += 1;
                if let Some(ref u) = upid {
                    upids.push(u.clone());
                }
                results.push(serde_json::json!({
                    "id": guest_id,
                    "vmid": vmid,
                    "node": node,
                    "ok": true,
                    "upid": upid,
                    "error": null
                }));
            }
            Err(err) => {
                failed += 1;
                results.push(serde_json::json!({
                    "id": guest_id,
                    "vmid": vmid,
                    "node": node,
                    "ok": false,
                    "upid": null,
                    "error": err.to_string()
                }));
            }
        }
    }

    state.collector.notify_wake();

    Ok(Json(serde_json::json!({
        "data": {
            "action": action,
            "total": results.len(),
            "succeeded": succeeded,
            "failed": failed,
            "upids": upids,
            "results": results
        }
    })))
}

// =============================================================================
// 3. Storage Plugin CRUD (PVE >= 9 hides & rejects glusterfs)
// =============================================================================

const ALLOWED_STORAGE_TYPES: &[&str] = &[
    "dir",
    "lvm",
    "lvmthin",
    "zfspool",
    "nfs",
    "cifs",
    "pbs",
    "rbd",
    "cephfs",
    "iscsi",
    "glusterfs",
];

#[derive(Deserialize)]
struct StoragePluginUpsertRequest {
    #[serde(default)]
    storage: Option<String>,
    #[serde(rename = "type", default)]
    storage_type: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    nodes: Option<String>,
    #[serde(default)]
    shared: Option<bool>,
    #[serde(default)]
    disable: Option<bool>,
    #[serde(rename = "prune-backups", alias = "prune_backups", default)]
    prune_backups: Option<String>,
    #[serde(default)]
    maxfiles: Option<u32>,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    delete: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

fn validate_storage_plugin_fields(
    storage_type: &str,
    extra: &BTreeMap<String, serde_json::Value>,
) -> Result<(), AppError> {
    let require_field = |key: &str| -> Result<(), AppError> {
        let ok = extra
            .get(key)
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        if !ok {
            return Err(AppError::BadRequest(format!(
                "storage type '{storage_type}' requires '{key}'"
            )));
        }
        Ok(())
    };
    match storage_type {
        "dir" => require_field("path")?,
        "lvm" => require_field("vgname")?,
        "lvmthin" => {
            require_field("vgname")?;
            require_field("thinpool")?;
        }
        "zfspool" => require_field("pool")?,
        "nfs" => {
            require_field("server")?;
            require_field("export")?;
        }
        "cifs" => {
            require_field("server")?;
            require_field("share")?;
        }
        "pbs" => {
            require_field("server")?;
            require_field("datastore")?;
            require_field("username")?;
        }
        "rbd" => require_field("pool")?,
        "iscsi" => {
            require_field("portal")?;
            require_field("target")?;
        }
        "glusterfs" => {
            require_field("server")?;
            require_field("volume")?;
        }
        "cephfs" => {}
        _ => {
            return Err(AppError::BadRequest(format!(
                "unsupported storage type '{storage_type}'"
            )));
        }
    }
    Ok(())
}

async fn handle_storage_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    let raw: Vec<PveStorageEntry> = state
        .pve
        .get_json("/api2/json/storage", &req_session.upstream_auth)
        .await?;
    let items: Vec<serde_json::Value> = raw
        .into_iter()
        .filter(|item| {
            let stype = item.storage_type.as_deref().unwrap_or("");
            caps.supports_glusterfs || !stype.eq_ignore_ascii_case("glusterfs")
        })
        .map(|item| sanitize_json_value(item.into_value()))
        .collect();
    Ok(Json(serde_json::json!({
        "data": items,
        "supported_types": caps.supported_storage_types,
        "supports_glusterfs": caps.supports_glusterfs
    })))
}

async fn handle_storage_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(storage): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&storage, "storage")?;
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    let entry: PveStorageEntry = state
        .pve
        .get_json(
            &format!("/api2/json/storage/{}", encode_seg(&storage)),
            &req_session.upstream_auth,
        )
        .await?;
    let stype = entry.storage_type.as_deref().unwrap_or("");
    if !caps.supports_glusterfs && stype.eq_ignore_ascii_case("glusterfs") {
        return Err(AppError::NotFound(
            "storage type 'glusterfs' was removed in Proxmox VE 9.0".to_string(),
        ));
    }
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(entry.into_value())
    })))
}

async fn handle_storage_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<StoragePluginUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let storage = req.storage.as_deref().unwrap_or("").trim();
    validate_segment(storage, "storage")?;
    let storage_type = req
        .storage_type
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !ALLOWED_STORAGE_TYPES.contains(&storage_type.as_str()) {
        return Err(AppError::BadRequest(format!(
            "unsupported storage plugin type '{storage_type}'"
        )));
    }
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    if storage_type == "glusterfs" && !caps.supports_glusterfs {
        return Err(AppError::BadRequest(format!(
            "Storage plugin 'glusterfs' was removed in Proxmox VE 9.0 (detected PVE {})",
            caps.version.raw_version
        )));
    }
    validate_storage_plugin_fields(&storage_type, &req.extra)?;

    let mut form = vec![
        ("storage".to_string(), storage.to_string()),
        ("type".to_string(), storage_type),
    ];
    push_opt_str(&mut form, "content", req.content.as_deref());
    push_opt_str(&mut form, "nodes", req.nodes.as_deref());
    push_opt_bool_pve(&mut form, "shared", req.shared);
    push_opt_bool_pve(&mut form, "disable", req.disable);
    push_opt_str(&mut form, "prune-backups", req.prune_backups.as_deref());
    if let Some(mf) = req.maxfiles {
        form.push(("maxfiles".to_string(), mf.to_string()));
    }
    for (k, v) in &req.extra {
        if let Some(s) = json_scalar_to_string(v)
            && !s.is_empty()
        {
            form.push((k.clone(), s));
        }
    }

    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/storage",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_storage_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(storage): Path<String>,
    Json(req): Json<StoragePluginUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&storage, "storage")?;
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    if !caps.supports_glusterfs {
        if req
            .storage_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("glusterfs"))
        {
            return Err(AppError::BadRequest(
                "Storage plugin 'glusterfs' was removed in Proxmox VE 9.0".to_string(),
            ));
        }
        if let Ok(existing) = state
            .pve
            .get_json::<serde_json::Value>(
                &format!("/api2/json/storage/{}", encode_seg(&storage)),
                &req_session.upstream_auth,
            )
            .await
            && existing
                .get("type")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case("glusterfs"))
        {
            return Err(AppError::BadRequest(
                "Storage plugin 'glusterfs' was removed in Proxmox VE 9.0".to_string(),
            ));
        }
    }
    let mut form = Vec::new();
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }
    push_opt_str(&mut form, "content", req.content.as_deref());
    if req.nodes.is_some() {
        form.push((
            "nodes".to_string(),
            req.nodes.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    push_opt_bool_pve(&mut form, "shared", req.shared);
    push_opt_bool_pve(&mut form, "disable", req.disable);
    if req.prune_backups.is_some() {
        form.push((
            "prune-backups".to_string(),
            req.prune_backups
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string(),
        ));
    }
    if let Some(mf) = req.maxfiles {
        form.push(("maxfiles".to_string(), mf.to_string()));
    }
    push_opt_str(&mut form, "delete", req.delete.as_deref());
    for (k, v) in &req.extra {
        if let Some(s) = json_scalar_to_string(v) {
            form.push((k.clone(), s));
        }
    }

    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/storage/{}", encode_seg(&storage)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_storage_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(storage): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&storage, "storage")?;
    if storage == "local" {
        return Err(AppError::BadRequest(
            "cannot delete built-in 'local' storage".to_string(),
        ));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/storage/{}", encode_seg(&storage)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

// =============================================================================
// 4. Backup Jobs & ZFS Replication Schedules + Run Now
// =============================================================================

#[derive(Deserialize)]
struct BackupJobUpsertRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    schedule: Option<String>,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    all: Option<bool>,
    #[serde(default)]
    vmid: Option<String>,
    #[serde(default)]
    pool: Option<String>,
    #[serde(default)]
    exclude: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    compress: Option<String>,
    #[serde(rename = "prune-backups", alias = "prune_backups", default)]
    prune_backups: Option<String>,
    #[serde(default)]
    keep_last: Option<u32>,
    #[serde(default)]
    keep_hourly: Option<u32>,
    #[serde(default)]
    keep_daily: Option<u32>,
    #[serde(default)]
    keep_weekly: Option<u32>,
    #[serde(default)]
    keep_monthly: Option<u32>,
    #[serde(default)]
    keep_yearly: Option<u32>,
    #[serde(rename = "notes-template", alias = "notes_template", default)]
    notes_template: Option<String>,
    #[serde(rename = "notification-mode", alias = "notification_mode", default)]
    notification_mode: Option<String>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

fn build_prune_backups_string(req: &BackupJobUpsertRequest) -> Option<String> {
    if let Some(raw) = req
        .prune_backups
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(raw.to_string());
    }
    let mut parts = Vec::new();
    for (k, v) in [
        ("keep-last", req.keep_last),
        ("keep-hourly", req.keep_hourly),
        ("keep-daily", req.keep_daily),
        ("keep-weekly", req.keep_weekly),
        ("keep-monthly", req.keep_monthly),
        ("keep-yearly", req.keep_yearly),
    ] {
        if let Some(n) = v
            && n > 0
        {
            parts.push(format!("{k}={n}"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

fn build_backup_job_form(req: &BackupJobUpsertRequest) -> Vec<(String, String)> {
    let mut form = Vec::new();
    push_opt_str(&mut form, "id", req.id.as_deref());
    push_opt_bool_pve(&mut form, "enabled", req.enabled);
    push_opt_str(&mut form, "schedule", req.schedule.as_deref());
    push_opt_str(&mut form, "storage", req.storage.as_deref());
    if req.node.is_some() {
        form.push((
            "node".to_string(),
            req.node.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    push_opt_bool_pve(&mut form, "all", req.all);
    if req.vmid.is_some() {
        form.push((
            "vmid".to_string(),
            req.vmid.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    if req.pool.is_some() {
        form.push((
            "pool".to_string(),
            req.pool.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    if req.exclude.is_some() {
        form.push((
            "exclude".to_string(),
            req.exclude.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    push_opt_str(&mut form, "mode", req.mode.as_deref());
    push_opt_str(&mut form, "compress", req.compress.as_deref());
    if let Some(pb) = build_prune_backups_string(req) {
        form.push(("prune-backups".to_string(), pb));
    }
    push_opt_str(&mut form, "notes-template", req.notes_template.as_deref());
    push_opt_str(
        &mut form,
        "notification-mode",
        req.notification_mode.as_deref(),
    );
    if req.comment.is_some() {
        form.push((
            "comment".to_string(),
            req.comment.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    form
}

async fn handle_backup_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/backup", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_backup_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<BackupJobUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if req
        .storage
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(AppError::BadRequest(
            "storage is required for a backup job".to_string(),
        ));
    }
    if let Some(ref id) = req.id {
        validate_id_chars(id, "backup job id")?;
    }
    let form = build_backup_job_form(&req);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/backup",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_backup_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    Json(req): Json<BackupJobUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "backup job id")?;
    let mut form = build_backup_job_form(&req);
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/backup/{}", encode_seg(&id)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_backup_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "backup job id")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/backup/{}", encode_seg(&id)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_backup_run_now(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "backup job id")?;
    let job: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/cluster/backup/{}", encode_seg(&id)),
            &req_session.upstream_auth,
        )
        .await?;
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/resources?type=vm",
            &req_session.upstream_auth,
        )
        .await?;

    let storage = job
        .get("storage")
        .and_then(|v| v.as_str())
        .unwrap_or("local");
    let mode = job
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("snapshot");
    let compress = job
        .get("compress")
        .and_then(|v| v.as_str())
        .unwrap_or("zstd");
    let job_node = job
        .get("node")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let sel_mode = job
        .get("selection_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("include");
    let include_ids: Vec<u32> = job
        .get("vmid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .split([',', ' '])
        .filter_map(|s| s.trim().parse::<u32>().ok())
        .collect();
    let exclude_ids: Vec<u32> = job
        .get("exclude")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .split([',', ' '])
        .filter_map(|s| s.trim().parse::<u32>().ok())
        .collect();
    let pool_filter = job
        .get("pool")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let mut targets: Vec<(String, u32)> = Vec::new();
    for r in &resources {
        if get_flex_bool(r, "template").unwrap_or(false) {
            continue;
        }
        let Some(vmid) = get_flex_u64(r, "vmid").and_then(|v| u32::try_from(v).ok()) else {
            continue;
        };
        let Some(node) = r.get("node").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(req_node) = job_node
            && node != req_node
        {
            continue;
        }
        let matches = match sel_mode {
            "all" => true,
            "exclude" => !exclude_ids.contains(&vmid),
            "pool" => {
                pool_filter.is_some_and(|pf| r.get("pool").and_then(|v| v.as_str()) == Some(pf))
            }
            _ => include_ids.is_empty() || include_ids.contains(&vmid),
        };
        if matches {
            targets.push((node.to_string(), vmid));
        }
    }

    if targets.is_empty() {
        return Err(AppError::BadRequest(
            "backup job matched zero non-template guests".to_string(),
        ));
    }

    let mut upids = Vec::new();
    for (node, vmid) in targets {
        let mut form = vec![
            ("vmid".to_string(), vmid.to_string()),
            ("storage".to_string(), storage.to_string()),
            ("mode".to_string(), mode.to_string()),
            ("compress".to_string(), compress.to_string()),
        ];
        if let Some(nt) = job.get("notes-template").and_then(|v| v.as_str()) {
            form.push(("notes-template".to_string(), nt.to_string()));
        }
        if let Some(pb) = job.get("prune-backups").and_then(|v| v.as_str()) {
            form.push(("prune-backups".to_string(), pb.to_string()));
        }
        let data = send_pve_form(
            &state,
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{}/vzdump", encode_seg(&node)),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
        if let Some(u) = data.as_str() {
            upids.push(u.to_string());
        }
    }
    state.collector.notify_wake();

    Ok(Json(serde_json::json!({
        "data": {
            "id": id,
            "upid": upids.first().cloned(),
            "upids": upids
        }
    })))
}

#[derive(Deserialize)]
struct ReplicationJobUpsertRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    schedule: Option<String>,
    #[serde(default)]
    rate: Option<f64>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    disable: Option<bool>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_replication_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/replication", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_replication_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<ReplicationJobUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let id = req.id.as_deref().unwrap_or("").trim();
    let Some((vmid_part, num_part)) = id.split_once('-') else {
        return Err(AppError::BadRequest(
            "replication job id must follow '<vmid>-<jobnum>' (e.g. '100-0')".to_string(),
        ));
    };
    if vmid_part.parse::<u32>().is_err() || num_part.parse::<u32>().is_err() {
        return Err(AppError::BadRequest(
            "replication job id must contain numeric '<vmid>-<jobnum>'".to_string(),
        ));
    }
    let target = req.target.as_deref().unwrap_or("").trim();
    validate_segment(target, "target")?;

    let mut form = vec![
        ("id".to_string(), id.to_string()),
        ("type".to_string(), "local".to_string()),
        ("target".to_string(), target.to_string()),
    ];
    push_opt_str(&mut form, "schedule", req.schedule.as_deref());
    if let Some(rate) = req.rate {
        form.push(("rate".to_string(), rate.to_string()));
    }
    push_opt_str(&mut form, "comment", req.comment.as_deref());
    push_opt_bool_pve(&mut form, "disable", req.disable);

    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/replication",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_replication_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    Json(req): Json<ReplicationJobUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "replication job id")?;
    let mut form = Vec::new();
    push_opt_str(&mut form, "schedule", req.schedule.as_deref());
    if let Some(rate) = req.rate {
        form.push(("rate".to_string(), rate.to_string()));
    }
    if req.comment.is_some() {
        form.push((
            "comment".to_string(),
            req.comment.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    push_opt_bool_pve(&mut form, "disable", req.disable);
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/replication/{}", encode_seg(&id)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_replication_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "replication job id")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/replication/{}", encode_seg(&id)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_replication_run_now(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "replication job id")?;
    let job: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/cluster/replication/{}", encode_seg(&id)),
            &req_session.upstream_auth,
        )
        .await?;
    let source = job
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("pve-01");
    let upid = send_pve_form(
        &state,
        reqwest::Method::POST,
        &format!(
            "/api2/json/nodes/{}/replication/{}/schedule_now",
            encode_seg(source),
            encode_seg(&id)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": { "id": id, "source": source, "upid": upid }
    })))
}

// =============================================================================
// 5. High Availability (with PVE >= 9.3 Node Maintenance Mode gating)
// =============================================================================

async fn handle_ha_overview(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    let status: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/ha/status/current",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/ha/resources",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let groups: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/ha/groups", &req_session.upstream_auth)
        .await
        .unwrap_or_default();
    let rules: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/ha/rules", &req_session.upstream_auth)
        .await
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "data": {
            "has_ha": caps.has_ha,
            "supports_node_maintenance": caps.supports_ha_node_maintenance,
            "pve_version": caps.version.raw_version,
            "status": status,
            "resources": resources,
            "groups": groups,
            "rules": rules
        }
    })))
}

#[derive(Deserialize)]
struct HaResourceUpsertRequest {
    #[serde(default)]
    sid: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    max_restart: Option<u32>,
    #[serde(default)]
    max_relocate: Option<u32>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_ha_resources_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/ha/resources",
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_resource_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<HaResourceUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let sid = req.sid.as_deref().unwrap_or("").trim();
    validate_id_chars(sid, "HA resource sid")?;
    let mut form = vec![("sid".to_string(), sid.to_string())];
    push_opt_str(&mut form, "state", req.state.as_deref());
    push_opt_str(&mut form, "group", req.group.as_deref());
    if let Some(v) = req.max_restart {
        form.push(("max_restart".to_string(), v.to_string()));
    }
    if let Some(v) = req.max_relocate {
        form.push(("max_relocate".to_string(), v.to_string()));
    }
    push_opt_str(&mut form, "comment", req.comment.as_deref());
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/ha/resources",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_resource_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(sid): Path<String>,
    Json(req): Json<HaResourceUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&sid, "HA resource sid")?;
    let mut form = Vec::new();
    push_opt_str(&mut form, "state", req.state.as_deref());
    if req.group.is_some() {
        form.push((
            "group".to_string(),
            req.group.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    if let Some(v) = req.max_restart {
        form.push(("max_restart".to_string(), v.to_string()));
    }
    if let Some(v) = req.max_relocate {
        form.push(("max_relocate".to_string(), v.to_string()));
    }
    if req.comment.is_some() {
        form.push((
            "comment".to_string(),
            req.comment.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/ha/resources/{}", encode_seg(&sid)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_resource_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(sid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&sid, "HA resource sid")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/ha/resources/{}", encode_seg(&sid)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

#[derive(Deserialize)]
struct HaGroupUpsertRequest {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    nodes: Option<String>,
    #[serde(default)]
    restricted: Option<bool>,
    #[serde(default)]
    nofailback: Option<bool>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_ha_groups_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/ha/groups", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_group_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<HaGroupUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let group = req.group.as_deref().unwrap_or("").trim();
    validate_id_chars(group, "HA group")?;
    let nodes = req.nodes.as_deref().unwrap_or("").trim();
    if nodes.is_empty() {
        return Err(AppError::BadRequest(
            "nodes list (e.g. 'pve-01:2,pve-02:1') is required".to_string(),
        ));
    }
    let mut form = vec![
        ("group".to_string(), group.to_string()),
        ("nodes".to_string(), nodes.to_string()),
    ];
    push_opt_bool_pve(&mut form, "restricted", req.restricted);
    push_opt_bool_pve(&mut form, "nofailback", req.nofailback);
    push_opt_str(&mut form, "comment", req.comment.as_deref());
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/ha/groups",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_group_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(group): Path<String>,
    Json(req): Json<HaGroupUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "HA group")?;
    let mut form = Vec::new();
    push_opt_str(&mut form, "nodes", req.nodes.as_deref());
    push_opt_bool_pve(&mut form, "restricted", req.restricted);
    push_opt_bool_pve(&mut form, "nofailback", req.nofailback);
    if req.comment.is_some() {
        form.push((
            "comment".to_string(),
            req.comment.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/ha/groups/{}", encode_seg(&group)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_group_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(group): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "HA group")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/ha/groups/{}", encode_seg(&group)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

#[derive(Deserialize)]
struct HaRuleUpsertRequest {
    #[serde(default)]
    rule: Option<String>,
    #[serde(rename = "type", default)]
    rule_type: Option<String>,
    #[serde(default)]
    resources: Option<String>,
    #[serde(default)]
    nodes: Option<String>,
    #[serde(default)]
    affinity: Option<String>,
    #[serde(default)]
    strict: Option<bool>,
    #[serde(default)]
    disable: Option<bool>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_ha_rules_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/ha/rules", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_rule_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<HaRuleUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let rule = req.rule.as_deref().unwrap_or("").trim();
    validate_id_chars(rule, "HA rule")?;
    let resources = req.resources.as_deref().unwrap_or("").trim();
    if resources.is_empty() {
        return Err(AppError::BadRequest(
            "resources list is required for HA rule".to_string(),
        ));
    }
    let mut form = vec![
        ("rule".to_string(), rule.to_string()),
        ("resources".to_string(), resources.to_string()),
    ];
    push_opt_str(&mut form, "type", req.rule_type.as_deref());
    push_opt_str(&mut form, "nodes", req.nodes.as_deref());
    push_opt_str(&mut form, "affinity", req.affinity.as_deref());
    push_opt_bool_pve(&mut form, "strict", req.strict);
    push_opt_bool_pve(&mut form, "disable", req.disable);
    push_opt_str(&mut form, "comment", req.comment.as_deref());
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/ha/rules",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_rule_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(rule): Path<String>,
    Json(req): Json<HaRuleUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&rule, "HA rule")?;
    let mut form = Vec::new();
    push_opt_str(&mut form, "type", req.rule_type.as_deref());
    push_opt_str(&mut form, "resources", req.resources.as_deref());
    if req.nodes.is_some() {
        form.push((
            "nodes".to_string(),
            req.nodes.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    push_opt_str(&mut form, "affinity", req.affinity.as_deref());
    push_opt_bool_pve(&mut form, "strict", req.strict);
    push_opt_bool_pve(&mut form, "disable", req.disable);
    if req.comment.is_some() {
        form.push((
            "comment".to_string(),
            req.comment.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/ha/rules/{}", encode_seg(&rule)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_ha_rule_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(rule): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&rule, "HA rule")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/ha/rules/{}", encode_seg(&rule)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

#[derive(Deserialize)]
struct HaMaintenanceRequest {
    enable: bool,
}

async fn handle_ha_node_maintenance(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(req): Json<HaMaintenanceRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    if !caps.supports_ha_node_maintenance {
        return Err(AppError::BadRequest(format!(
            "HA Node Maintenance Mode requires Proxmox VE 9.3 or newer (detected PVE {})",
            caps.version.raw_version
        )));
    }
    let form = vec![(
        "enable".to_string(),
        if req.enable { "1" } else { "0" }.to_string(),
    )];
    let upid = send_pve_form(
        &state,
        reqwest::Method::POST,
        &format!(
            "/api2/json/cluster/ha/nodes/{}/maintenance",
            encode_seg(&node)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": {
            "node": node,
            "maintenance": req.enable,
            "upid": upid
        }
    })))
}

// =============================================================================
// 6. SDN (Zones, VNets, Subnets/IPAM, Controllers + Pending Apply)
// =============================================================================

async fn handle_sdn_overview(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    if !caps.has_sdn {
        return Ok(Json(serde_json::json!({
            "data": {
                "has_sdn": false,
                "has_pending": false,
                "pending_count": 0,
                "zones": [],
                "vnets": [],
                "subnets": [],
                "controllers": [],
                "ipams": []
            }
        })));
    }
    if let Ok(mut overview) = state
        .pve
        .get_json::<serde_json::Value>("/api2/json/cluster/sdn", &req_session.upstream_auth)
        .await
        && overview.is_object()
        && overview.get("zones").is_some()
    {
        overview["has_sdn"] = serde_json::json!(true);
        return Ok(Json(serde_json::json!({ "data": overview })));
    }

    // Fallback aggregation against real Proxmox VE clusters where GET /cluster/sdn lists subpaths
    let zones: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/sdn/zones", &req_session.upstream_auth)
        .await
        .unwrap_or_default();
    let vnets: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/sdn/vnets", &req_session.upstream_auth)
        .await
        .unwrap_or_default();
    let mut subnets = Vec::new();
    for v in &vnets {
        if let Some(vname) = v.get("vnet").and_then(|x| x.as_str())
            && let Ok(list) = state
                .pve
                .get_json::<Vec<serde_json::Value>>(
                    &format!("/api2/json/cluster/sdn/vnets/{}/subnets", encode_seg(vname)),
                    &req_session.upstream_auth,
                )
                .await
        {
            subnets.extend(list);
        }
    }
    let controllers: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/sdn/controllers",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let ipams: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/sdn/ipams", &req_session.upstream_auth)
        .await
        .unwrap_or_default();

    let count_pending = |arr: &[serde_json::Value]| -> usize {
        arr.iter()
            .filter(|x| {
                x.get("state")
                    .and_then(|s| s.as_str())
                    .is_some_and(|st| st != "ok" && !st.is_empty())
            })
            .count()
    };
    let pending_count = count_pending(&zones)
        + count_pending(&vnets)
        + count_pending(&subnets)
        + count_pending(&controllers)
        + count_pending(&ipams);

    Ok(Json(serde_json::json!({
        "data": {
            "has_sdn": true,
            "has_pending": pending_count > 0,
            "pending_count": pending_count,
            "zones": zones,
            "vnets": vnets,
            "subnets": subnets,
            "controllers": controllers,
            "ipams": ipams
        }
    })))
}

async fn handle_sdn_apply(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let upid = send_pve_form(
        &state,
        reqwest::Method::PUT,
        "/api2/json/cluster/sdn",
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": { "upid": upid } })))
}

async fn handle_sdn_revert(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        "/api2/json/cluster/sdn",
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_zones_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/sdn/zones", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_zone_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let zone = payload
        .get("zone")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(zone, "SDN zone")?;
    let ztype = payload
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if !matches!(ztype, "simple" | "vlan" | "qinq" | "vxlan" | "evpn") {
        return Err(AppError::BadRequest(
            "SDN zone type must be simple, vlan, qinq, vxlan, or evpn".to_string(),
        ));
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/sdn/zones",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_zone_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(zone): Path<String>,
    Json(mut payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&zone, "SDN zone")?;
    payload.remove("zone");
    payload.remove("type");
    payload.remove("state");
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/sdn/zones/{}", encode_seg(&zone)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_zone_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(zone): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&zone, "SDN zone")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/sdn/zones/{}", encode_seg(&zone)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_vnets_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/sdn/vnets", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_vnet_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let vnet = payload
        .get("vnet")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(vnet, "SDN vnet")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/sdn/vnets",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_vnet_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(vnet): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&vnet, "SDN vnet")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/sdn/vnets/{}", encode_seg(&vnet)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_vnet_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(vnet): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&vnet, "SDN vnet")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/sdn/vnets/{}", encode_seg(&vnet)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_subnets_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(vnet): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&vnet, "SDN vnet")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/cluster/sdn/vnets/{}/subnets", encode_seg(&vnet)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_subnet_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(vnet): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&vnet, "SDN vnet")?;
    let cidr = payload
        .get("subnet")
        .or_else(|| payload.get("cidr"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_cidr(cidr)?;
    let mut form = map_to_form(&payload);
    if !form.iter().any(|(k, _)| k == "subnet") {
        form.push(("subnet".to_string(), cidr.to_string()));
    }
    if !form.iter().any(|(k, _)| k == "type") {
        form.push(("type".to_string(), "subnet".to_string()));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/cluster/sdn/vnets/{}/subnets", encode_seg(&vnet)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_subnet_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((vnet, subnet)): Path<(String, String)>,
    Json(mut payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&vnet, "SDN vnet")?;
    validate_sdn_subnet_id(&subnet)?;
    for ro in [
        "cidr", "mask", "zone", "type", "state", "id", "subnet", "vnet",
    ] {
        payload.remove(ro);
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/cluster/sdn/vnets/{}/subnets/{}",
            encode_seg(&vnet),
            encode_seg(&subnet)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_subnet_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((vnet, subnet)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&vnet, "SDN vnet")?;
    validate_sdn_subnet_id(&subnet)?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/cluster/sdn/vnets/{}/subnets/{}",
            encode_seg(&vnet),
            encode_seg(&subnet)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_controllers_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/sdn/controllers",
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_controller_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ctl = payload
        .get("controller")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(ctl, "SDN controller")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/sdn/controllers",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_controller_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(controller): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&controller, "SDN controller")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/cluster/sdn/controllers/{}",
            encode_seg(&controller)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_controller_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(controller): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&controller, "SDN controller")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/cluster/sdn/controllers/{}",
            encode_seg(&controller)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_ipams_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/sdn/ipams", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_ipam_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ipam = payload
        .get("ipam")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(ipam, "SDN ipam")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/sdn/ipams",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_ipam_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(ipam): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&ipam, "SDN ipam")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/sdn/ipams/{}", encode_seg(&ipam)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_sdn_ipam_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(ipam): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&ipam, "SDN ipam")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/sdn/ipams/{}", encode_seg(&ipam)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

// =============================================================================
// 7. Firewall & Anti-Lockout Guard (Cluster, Node & Guest)
// =============================================================================

#[derive(Debug, Clone)]
struct LockoutEvaluation {
    permitted: bool,
    reason: String,
    matching_rule: Option<serde_json::Value>,
    policy_in: String,
}

fn ip_matches_cidr_or_ip(client_ip: IpAddr, token: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed == "0.0.0.0/0" && client_ip.is_ipv4() {
        return true;
    }
    if trimmed == "::/0" && client_ip.is_ipv6() {
        return true;
    }
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let Ok(net_ip) = ip_str.parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.parse::<u32>() else {
            return false;
        };
        let client_ip = client_ip.to_canonical();
        let net_ip = net_ip.to_canonical();
        match (client_ip, net_ip) {
            (IpAddr::V4(c), IpAddr::V4(n)) if prefix <= 32 => {
                if prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - prefix);
                (u32::from(c) & mask) == (u32::from(n) & mask)
            }
            (IpAddr::V6(c), IpAddr::V6(n)) if prefix <= 128 => {
                if prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - prefix);
                (u128::from(c) & mask) == (u128::from(n) & mask)
            }
            _ => false,
        }
    } else if let Ok(exact) = trimmed.parse::<IpAddr>() {
        exact.to_canonical() == client_ip.to_canonical()
    } else {
        false
    }
}

fn source_matches_client(
    client_ip: IpAddr,
    source: Option<&str>,
    aliases: &HashMap<String, String>,
    ipsets: &HashMap<String, Vec<(String, bool)>>,
) -> bool {
    let client_ip = client_ip.to_canonical();
    let Some(raw) = source.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(ipset_name) = tok.strip_prefix('+') {
            let ipset_key = ipset_name.to_ascii_lowercase();
            if let Some(entries) = ipsets.get(&ipset_key) {
                let mut excluded = false;
                let mut included = false;
                for (cidr, nomatch) in entries {
                    let resolved = aliases
                        .get(&cidr.to_ascii_lowercase())
                        .map(String::as_str)
                        .unwrap_or(cidr);
                    if ip_matches_cidr_or_ip(client_ip, resolved) {
                        if *nomatch {
                            excluded = true;
                        } else {
                            included = true;
                        }
                    }
                }
                if included && !excluded {
                    return true;
                }
            }
        } else if let Some(alias_cidr) = aliases.get(&tok.to_ascii_lowercase()) {
            if ip_matches_cidr_or_ip(client_ip, alias_cidr) {
                return true;
            }
        } else if ip_matches_cidr_or_ip(client_ip, tok) {
            return true;
        }
    }
    false
}

fn rule_covers_mgmt_port(rule: &serde_json::Value, panel_mgmt_port: u16) -> bool {
    // Only evaluate reachability for the active panel web management port.
    // Standard Proxmox macros like HTTPS (443) or SSH (22) do not cover custom panel ports.
    let macro_name = rule
        .get("macro")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if !macro_name.is_empty() {
        return false;
    }
    let proto = rule
        .get("proto")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !proto.is_empty() && proto != "tcp" && proto != "6" {
        return false;
    }
    let dport = rule
        .get("dport")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if dport.is_empty() {
        return true;
    }
    for part in dport.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once(':').or_else(|| part.split_once('-')) {
            if let (Ok(lo), Ok(hi)) = (a.parse::<u16>(), b.parse::<u16>())
                && panel_mgmt_port >= lo
                && panel_mgmt_port <= hi
            {
                return true;
            }
        } else if let Ok(p) = part.parse::<u16>()
            && p == panel_mgmt_port
        {
            return true;
        }
    }
    false
}

fn is_rule_enabled(rule: &serde_json::Value) -> bool {
    match rule.get("enable") {
        Some(serde_json::Value::Number(n)) => n.as_u64() == Some(1),
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
        None => true,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_firewall_rules_for_ip(
    client_ip: IpAddr,
    policy_in: &str,
    rules: &[serde_json::Value],
    groups: &HashMap<String, Vec<serde_json::Value>>,
    aliases: &HashMap<String, String>,
    ipsets: &HashMap<String, Vec<(String, bool)>>,
    panel_mgmt_port: u16,
    mgmt_ports: &[u16],
) -> LockoutEvaluation {
    let mut expanded: Vec<serde_json::Value> = Vec::new();
    for r in rules {
        if !is_rule_enabled(r) {
            continue;
        }
        let rtype = r
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if rtype == "group" {
            if let Some(gname) = r.get("action").and_then(|v| v.as_str())
                && let Some(grules) = groups.get(gname)
            {
                for gr in grules {
                    if is_rule_enabled(gr) {
                        expanded.push(gr.clone());
                    }
                }
            }
        } else {
            expanded.push(r.clone());
        }
    }

    for r in &expanded {
        let rtype = r
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if rtype != "in" {
            continue;
        }
        let source = r.get("source").and_then(|v| v.as_str());
        if !source_matches_client(client_ip, source, aliases, ipsets) {
            continue;
        }
        if !rule_covers_mgmt_port(r, panel_mgmt_port) {
            continue;
        }
        let action = r
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        if action == "ACCEPT" {
            let has_restrictive_sport = r
                .get("sport")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            let has_restrictive_dest = r
                .get("dest")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            if has_restrictive_sport || has_restrictive_dest {
                continue;
            }
            return LockoutEvaluation {
                permitted: true,
                reason: format!(
                    "Client IP {client_ip} is permitted on port {panel_mgmt_port} by an active IN ACCEPT rule."
                ),
                matching_rule: Some(r.clone()),
                policy_in: policy_in.to_string(),
            };
        }
        if action == "DROP" || action == "REJECT" {
            return LockoutEvaluation {
                permitted: false,
                reason: format!(
                    "Client IP {client_ip} is explicitly blocked by an IN {action} rule before any ACCEPT rule."
                ),
                matching_rule: Some(r.clone()),
                policy_in: policy_in.to_string(),
            };
        }
    }

    if policy_in.eq_ignore_ascii_case("ACCEPT") {
        LockoutEvaluation {
            permitted: true,
            reason: format!(
                "Default input policy is ACCEPT and no active IN rule blocks {client_ip}."
            ),
            matching_rule: None,
            policy_in: policy_in.to_string(),
        }
    } else {
        let ports_slash = mgmt_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("/");
        LockoutEvaluation {
            permitted: false,
            reason: format!(
                "Default input policy is {policy_in} and no active IN ACCEPT rule permits {client_ip} on management ports ({ports_slash})."
            ),
            matching_rule: None,
            policy_in: policy_in.to_string(),
        }
    }
}

async fn load_cluster_fw_context(
    state: &ClusterState,
    auth: &UpstreamAuth,
) -> (
    Vec<serde_json::Value>,
    HashMap<String, Vec<serde_json::Value>>,
    HashMap<String, String>,
    HashMap<String, Vec<(String, bool)>>,
) {
    let cluster_rules: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/firewall/rules", auth)
        .await
        .unwrap_or_default();

    let mut groups_map = HashMap::new();
    let groups_list: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/firewall/groups", auth)
        .await
        .unwrap_or_default();
    for g in &groups_list {
        if let Some(gname) = g.get("group").and_then(|v| v.as_str())
            && let Ok(grules) = state
                .pve
                .get_json::<Vec<serde_json::Value>>(
                    &format!("/api2/json/cluster/firewall/groups/{}", encode_seg(gname)),
                    auth,
                )
                .await
        {
            groups_map.insert(gname.to_string(), grules);
        }
    }

    let mut aliases_map = HashMap::new();
    let aliases_list: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/firewall/aliases", auth)
        .await
        .unwrap_or_default();
    for a in &aliases_list {
        if let (Some(name), Some(cidr)) = (
            a.get("name").and_then(|v| v.as_str()),
            a.get("cidr").and_then(|v| v.as_str()),
        ) {
            aliases_map.insert(name.to_ascii_lowercase(), cidr.to_string());
        }
    }

    let mut ipsets_map = HashMap::new();
    let ipsets_list: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/firewall/ipset", auth)
        .await
        .unwrap_or_default();
    for s in &ipsets_list {
        if let Some(sname) = s.get("name").and_then(|v| v.as_str())
            && let Ok(entries) = state
                .pve
                .get_json::<Vec<serde_json::Value>>(
                    &format!("/api2/json/cluster/firewall/ipset/{}", encode_seg(sname)),
                    auth,
                )
                .await
        {
            let parsed: Vec<(String, bool)> = entries
                .iter()
                .filter_map(|e| {
                    let cidr = e.get("cidr")?.as_str()?.to_string();
                    let nomatch = e.get("nomatch").and_then(|v| v.as_u64()).unwrap_or(0) == 1;
                    Some((cidr, nomatch))
                })
                .collect();
            ipsets_map.insert(sname.to_ascii_lowercase(), parsed);
        }
    }

    (cluster_rules, groups_map, aliases_map, ipsets_map)
}

fn suggested_mgmt_rule_json(client_ip: IpAddr, mgmt_ports: &[u16]) -> serde_json::Value {
    let canon = client_ip.to_canonical();
    let prefix = if canon.is_ipv4() { 32 } else { 128 };
    let dport = mgmt_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    serde_json::json!({
        "type": "in",
        "action": "ACCEPT",
        "source": format!("{canon}/{prefix}"),
        "proto": "tcp",
        "dport": dport,
        "enable": true,
        "comment": "Allow management access (Anti-Lockout)"
    })
}

async fn handle_fw_lockout_check(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let client_ip = resolve_client_ip(None, &headers, connect_info, &state.trusted_proxies);
    let mgmt_ports = state.management_ports();
    let opts: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/options",
            &req_session.upstream_auth,
        )
        .await?;
    let policy_in = opts
        .get("policy_in")
        .and_then(|v| v.as_str())
        .unwrap_or("DROP");
    let (rules, groups, aliases, ipsets) =
        load_cluster_fw_context(&state, &req_session.upstream_auth).await;
    let eval = evaluate_firewall_rules_for_ip(
        client_ip,
        policy_in,
        &rules,
        &groups,
        &aliases,
        &ipsets,
        state.panel_port,
        &mgmt_ports,
    );

    Ok(Json(serde_json::json!({
        "data": {
            "client_ip": client_ip.to_string(),
            "enabled": opts.get("enable").and_then(|v| v.as_u64()).unwrap_or(0) == 1,
            "policy_in": eval.policy_in,
            "permitted": eval.permitted,
            "reason": eval.reason,
            "matching_rule": eval.matching_rule,
            "management_ports": mgmt_ports,
            "suggested_rule": suggested_mgmt_rule_json(client_ip, &mgmt_ports)
        }
    })))
}

#[derive(Deserialize)]
struct FirewallOptionsPutRequest {
    #[serde(default)]
    enable: Option<bool>,
    #[serde(default)]
    ebtables: Option<bool>,
    #[serde(default)]
    policy_in: Option<String>,
    #[serde(default)]
    policy_out: Option<String>,
    #[serde(default)]
    policy_forward: Option<String>,
    #[serde(default)]
    log_ratelimit: Option<String>,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    force_override: bool,
    #[serde(default)]
    client_ip: Option<String>,
}

async fn handle_cluster_fw_options_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/options",
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_options_put(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<FirewallOptionsPutRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let current: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/options",
            &req_session.upstream_auth,
        )
        .await?;
    let next_enable = req
        .enable
        .unwrap_or_else(|| current.get("enable").and_then(|v| v.as_u64()).unwrap_or(0) == 1);
    let next_policy_in = req
        .policy_in
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| {
            current
                .get("policy_in")
                .and_then(|v| v.as_str())
                .unwrap_or("DROP")
                .to_string()
        });

    let (actual_ip, extra_check_ip) = resolve_effective_client_ips(
        req.client_ip.as_deref(),
        &headers,
        connect_info,
        &state.trusted_proxies,
    );
    let mgmt_ports = state.management_ports();
    let mut reported_client_ip = actual_ip;
    let mut override_used = false;

    if next_enable {
        let (rules, groups, aliases, ipsets) =
            load_cluster_fw_context(&state, &req_session.upstream_auth).await;
        let eval_actual = evaluate_firewall_rules_for_ip(
            actual_ip,
            &next_policy_in,
            &rules,
            &groups,
            &aliases,
            &ipsets,
            state.panel_port,
            &mgmt_ports,
        );
        let blocking = if !eval_actual.permitted {
            Some((actual_ip, eval_actual))
        } else if let Some(exp_ip) = extra_check_ip {
            let eval_exp = evaluate_firewall_rules_for_ip(
                exp_ip,
                &next_policy_in,
                &rules,
                &groups,
                &aliases,
                &ipsets,
                state.panel_port,
                &mgmt_ports,
            );
            if !eval_exp.permitted {
                Some((exp_ip, eval_exp))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((blocked_ip, eval)) = blocking {
            reported_client_ip = blocked_ip;
            if !req.force_override {
                return Err(AppError::FirewallLockoutRisk {
                    message: format!(
                        "Anti-Lockout Guard: Enabling the cluster firewall with policy_in={} would lock out your client IP ({blocked_ip}). {}",
                        eval.policy_in, eval.reason
                    ),
                    details: serde_json::json!({
                        "scope": "cluster",
                        "target": "datacenter",
                        "client_ip": blocked_ip.to_string(),
                        "policy_in": eval.policy_in,
                        "reason": eval.reason,
                        "management_ports": mgmt_ports,
                        "override_required": true,
                        "override_field": "force_override",
                        "suggested_rule": suggested_mgmt_rule_json(blocked_ip, &mgmt_ports)
                    }),
                });
            }
            override_used = true;
            tracing::warn!(
                user = %req_session.session.username,
                client_ip = %blocked_ip,
                "explicit anti-lockout override used when enabling cluster firewall"
            );
        }
    }

    let mut form = Vec::new();
    push_opt_bool_pve(&mut form, "enable", req.enable);
    push_opt_bool_pve(&mut form, "ebtables", req.ebtables);
    push_opt_str(&mut form, "policy_in", req.policy_in.as_deref());
    push_opt_str(&mut form, "policy_out", req.policy_out.as_deref());
    push_opt_str(&mut form, "policy_forward", req.policy_forward.as_deref());
    if req.log_ratelimit.is_some() {
        form.push((
            "log_ratelimit".to_string(),
            req.log_ratelimit
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string(),
        ));
    }
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }

    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        "/api2/json/cluster/firewall/options",
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();

    Ok(Json(serde_json::json!({
        "data": data,
        "override_used": override_used,
        "client_ip": reported_client_ip.to_string()
    })))
}

async fn handle_cluster_fw_rules_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/rules",
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_rule_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let rules_path = "/api2/json/cluster/firewall/rules";
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        rules_path,
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_cluster_target(),
            actor: req_session.session.username.clone(),
            operation: "Create Cluster Firewall Rule".to_string(),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_rule_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(pos): Path<usize>,
    Json(mut payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    payload.remove("ipversion");
    payload.remove("pos");
    if let Some(d) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
    }
    let rules_path = "/api2/json/cluster/firewall/rules";
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("{rules_path}/{pos}"),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_cluster_target(),
            actor: req_session.session.username.clone(),
            operation: format!("Update Cluster Firewall Rule #{pos}"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_rule_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(pos): Path<usize>,
) -> Result<Json<serde_json::Value>, AppError> {
    let rules_path = "/api2/json/cluster/firewall/rules";
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("{rules_path}/{pos}"),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_cluster_target(),
            actor: req_session.session.username.clone(),
            operation: format!("Delete Cluster Firewall Rule #{pos}"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_groups_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/groups",
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_group_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let g = payload
        .get("group")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(g, "security group")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/firewall/groups",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_group_rules_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(group): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "security group")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/cluster/firewall/groups/{}", encode_seg(&group)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_group_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(group): Path<String>,
    Json(mut payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "security group")?;
    payload.remove("group");
    payload.remove("rule_count");
    if let Some(d) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/firewall/groups/{}", encode_seg(&group)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_group_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(group): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "security group")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/firewall/groups/{}", encode_seg(&group)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_group_rule_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(group): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "security group")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/cluster/firewall/groups/{}", encode_seg(&group)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_group_rule_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((group, pos)): Path<(String, usize)>,
    Json(mut payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "security group")?;
    payload.remove("ipversion");
    payload.remove("pos");
    if let Some(d) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/cluster/firewall/groups/{}/{}",
            encode_seg(&group),
            pos
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_group_rule_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((group, pos)): Path<(String, usize)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&group, "security group")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/cluster/firewall/groups/{}/{}",
            encode_seg(&group),
            pos
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_aliases_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/aliases",
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_alias_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let name = payload
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(name, "alias name")?;
    let cidr = payload
        .get("cidr")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_ip_or_cidr(cidr)?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/firewall/aliases",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_alias_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
    Json(mut payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "alias name")?;
    payload.remove("name");
    payload.remove("ipversion");
    if let Some(cidr) = payload.get("cidr").and_then(|v| v.as_str()) {
        validate_ip_or_cidr(cidr.trim())?;
    }
    if let Some(d) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/firewall/aliases/{}", encode_seg(&name)),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_alias_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "alias name")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/firewall/aliases/{}", encode_seg(&name)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_ipsets_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/ipset",
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_ipset_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let name = payload
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(name, "IPSet name")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/firewall/ipset",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_ipset_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "IPSet name")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/firewall/ipset/{}", encode_seg(&name)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_ipset_entries_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "IPSet name")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/cluster/firewall/ipset/{}", encode_seg(&name)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_ipset_entry_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "IPSet name")?;
    let cidr = payload
        .get("cidr")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if cidr.is_empty() {
        return Err(AppError::BadRequest(
            "IP/CIDR or alias name is required".to_string(),
        ));
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/cluster/firewall/ipset/{}", encode_seg(&name)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_ipset_entry_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((name, cidr)): Path<(String, String)>,
    Json(mut payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "IPSet name")?;
    validate_ipset_entry_key(&cidr)?;
    payload.remove("cidr");
    if let Some(d) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/cluster/firewall/ipset/{}/{}",
            encode_seg(&name),
            encode_seg(&cidr)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_cluster_fw_ipset_entry_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((name, cidr)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "IPSet name")?;
    validate_ipset_entry_key(&cidr)?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/cluster/firewall/ipset/{}/{}",
            encode_seg(&name),
            encode_seg(&cidr)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

// --- Node & Guest Firewall ---

async fn handle_node_fw_options_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{}/firewall/options", encode_seg(&node)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_node_fw_options_put(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(node): Path<String>,
    Json(req): Json<FirewallOptionsPutRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let enc_node = encode_seg(&node);
    let current: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/firewall/options"),
            &req_session.upstream_auth,
        )
        .await?;
    let next_enable = req
        .enable
        .unwrap_or_else(|| current.get("enable").and_then(|v| v.as_u64()).unwrap_or(0) == 1);
    let cluster_opts: serde_json::Value = state
        .pve
        .get_json(
            "/api2/json/cluster/firewall/options",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let next_policy_in = req
        .policy_in
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| {
            cluster_opts
                .get("policy_in")
                .and_then(|v| v.as_str())
                .unwrap_or("DROP")
                .to_string()
        });

    let (actual_ip, extra_check_ip) = resolve_effective_client_ips(
        req.client_ip.as_deref(),
        &headers,
        connect_info,
        &state.trusted_proxies,
    );
    let mgmt_ports = state.management_ports();
    let mut reported_client_ip = actual_ip;
    let mut override_used = false;
    if next_enable {
        let (cluster_rules, groups, aliases, ipsets) =
            load_cluster_fw_context(&state, &req_session.upstream_auth).await;
        let node_rules: Vec<serde_json::Value> = state
            .pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/firewall/rules"),
                &req_session.upstream_auth,
            )
            .await
            .unwrap_or_default();
        let mut combined = cluster_rules;
        combined.extend(node_rules);
        let eval_actual = evaluate_firewall_rules_for_ip(
            actual_ip,
            &next_policy_in,
            &combined,
            &groups,
            &aliases,
            &ipsets,
            state.panel_port,
            &mgmt_ports,
        );
        let blocking = if !eval_actual.permitted {
            Some((actual_ip, eval_actual))
        } else if let Some(exp_ip) = extra_check_ip {
            let eval_exp = evaluate_firewall_rules_for_ip(
                exp_ip,
                &next_policy_in,
                &combined,
                &groups,
                &aliases,
                &ipsets,
                state.panel_port,
                &mgmt_ports,
            );
            if !eval_exp.permitted {
                Some((exp_ip, eval_exp))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((blocked_ip, eval)) = blocking {
            reported_client_ip = blocked_ip;
            if !req.force_override {
                return Err(AppError::FirewallLockoutRisk {
                    message: format!(
                        "Anti-Lockout Guard: Enabling firewall on node '{node}' with policy_in={} would lock out your client IP ({blocked_ip}). {}",
                        eval.policy_in, eval.reason
                    ),
                    details: serde_json::json!({
                        "scope": "node",
                        "target": node,
                        "client_ip": blocked_ip.to_string(),
                        "policy_in": eval.policy_in,
                        "reason": eval.reason,
                        "management_ports": mgmt_ports,
                        "override_required": true,
                        "override_field": "force_override",
                        "suggested_rule": suggested_mgmt_rule_json(blocked_ip, &mgmt_ports)
                    }),
                });
            }
            override_used = true;
            tracing::warn!(
                user = %req_session.session.username,
                node = %node,
                client_ip = %blocked_ip,
                "explicit anti-lockout override used when enabling node firewall"
            );
        }
    }

    // Real Proxmox VE /nodes/{node}/firewall/options does not accept cluster-only
    // policy_in/policy_out/policy_forward/ebtables keys; only forward node-valid keys.
    let mut form = Vec::new();
    push_opt_bool_pve(&mut form, "enable", req.enable);
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }

    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/nodes/{enc_node}/firewall/options"),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();

    Ok(Json(serde_json::json!({
        "data": data,
        "override_used": override_used,
        "client_ip": reported_client_ip.to_string()
    })))
}

async fn handle_node_fw_rules_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(node): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{}/firewall/rules", encode_seg(&node)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_node_fw_rule_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(node): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let rules_path = format!("/api2/json/nodes/{}/firewall/rules", encode_seg(&node));
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        &rules_path,
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_node_target(&node),
            actor: req_session.session.username.clone(),
            operation: format!("Create Node {node} Firewall Rule"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_node_fw_rule_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, pos)): Path<(String, usize)>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let rules_path = format!("/api2/json/nodes/{}/firewall/rules", encode_seg(&node));
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("{rules_path}/{pos}"),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_node_target(&node),
            actor: req_session.session.username.clone(),
            operation: format!("Update Node {node} Firewall Rule #{pos}"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_node_fw_rule_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, pos)): Path<(String, usize)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let rules_path = format!("/api2/json/nodes/{}/firewall/rules", encode_seg(&node));
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("{rules_path}/{pos}"),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_node_target(&node),
            actor: req_session.session.username.clone(),
            operation: format!("Delete Node {node} Firewall Rule #{pos}"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_guest_fw_options_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_guest_type(&guest_type)?;
    crate::security::validate_vmid(vmid)?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!(
                "/api2/json/nodes/{}/{guest_type}/{vmid}/firewall/options",
                encode_seg(&node)
            ),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_guest_fw_options_put(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(req): Json<FirewallOptionsPutRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_guest_type(&guest_type)?;
    crate::security::validate_vmid(vmid)?;
    let mut form = Vec::new();
    push_opt_bool_pve(&mut form, "enable", req.enable);
    push_opt_bool_pve(&mut form, "ebtables", req.ebtables);
    push_opt_str(&mut form, "policy_in", req.policy_in.as_deref());
    push_opt_str(&mut form, "policy_out", req.policy_out.as_deref());
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        form.push(("digest".to_string(), d.to_string()));
    }
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/nodes/{}/{guest_type}/{vmid}/firewall/options",
            encode_seg(&node)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_guest_fw_rules_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_guest_type(&guest_type)?;
    crate::security::validate_vmid(vmid)?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!(
                "/api2/json/nodes/{}/{guest_type}/{vmid}/firewall/rules",
                encode_seg(&node)
            ),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_guest_fw_rule_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_guest_type(&guest_type)?;
    crate::security::validate_vmid(vmid)?;
    let rules_path = format!(
        "/api2/json/nodes/{}/{guest_type}/{vmid}/firewall/rules",
        encode_seg(&node)
    );
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        &rules_path,
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_guest_target(vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Create Guest {vmid} Firewall Rule"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_guest_fw_rule_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid, pos)): Path<(String, String, u32, usize)>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_guest_type(&guest_type)?;
    crate::security::validate_vmid(vmid)?;
    let rules_path = format!(
        "/api2/json/nodes/{}/{guest_type}/{vmid}/firewall/rules",
        encode_seg(&node)
    );
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("{rules_path}/{pos}"),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_guest_target(vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Update Guest {vmid} Firewall Rule #{pos}"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_guest_fw_rule_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid, pos)): Path<(String, String, u32, usize)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    validate_guest_type(&guest_type)?;
    crate::security::validate_vmid(vmid)?;
    let rules_path = format!(
        "/api2/json/nodes/{}/{guest_type}/{vmid}/firewall/rules",
        encode_seg(&node)
    );
    let before_map =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path)
            .await
            .map(|(m, _, _)| m)
            .unwrap_or_default();
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("{rules_path}/{pos}"),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    if let Ok((after_map, digest, _)) =
        fetch_firewall_rules_snapshot(&state.pve, &req_session.upstream_auth, &rules_path).await
    {
        state.journal.record(RecordParams {
            cluster_id: state.cluster_id.clone(),
            target: firewall_guest_target(vmid),
            actor: req_session.session.username.clone(),
            operation: format!("Delete Guest {vmid} Firewall Rule #{pos}"),
            before_raw: before_map,
            after_raw: after_map,
            forced_modified_keys: BTreeSet::new(),
            digest: Some(digest),
            rollback_of: None,
            custom_rev_id: None,
            custom_timestamp_ms: None,
        });
    }
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_firewall_simulate(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    cluster_ctx: Option<Extension<ResolvedClusterAuthContext>>,
    payload: Result<Json<SimulateFirewallRawRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, AppError> {
    let Json(raw_req) = payload.map_err(|rej| {
        AppError::BadRequest(format!("Invalid firewall simulation JSON payload: {rej}"))
    })?;
    let req = parse_and_validate_sim_request(raw_req)?;
    let auth = &req_session.upstream_auth;
    let cluster_id = cluster_ctx
        .map(|Extension(ctx)| ctx.cluster_id)
        .unwrap_or_else(|| "default".to_string());

    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/resources", auth)
        .await?;
    let status_rows: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/status", auth)
        .await
        .unwrap_or_default();

    let node_exists = resources.iter().any(|r| {
        r.get("type").and_then(|v| v.as_str()) == Some("node")
            && r.get("node").and_then(|v| v.as_str()) == Some(req.target.node.as_str())
    });
    if !node_exists {
        return Err(AppError::NotFound(format!(
            "Target node '{}' not found in cluster '{cluster_id}'",
            req.target.node
        )));
    }

    let mut cluster_node_ips: Vec<IpAddr> = Vec::new();
    let mut target_node_ip: Option<IpAddr> = None;
    for row in &status_rows {
        if row.get("type").and_then(|v| v.as_str()) == Some("node")
            && let Some(ip_str) = row.get("ip").and_then(|v| v.as_str())
            && let Ok(ip) = ip_str.trim().parse::<IpAddr>()
        {
            let canon = ip.to_canonical();
            cluster_node_ips.push(canon);
            if row.get("name").and_then(|v| v.as_str()) == Some(req.target.node.as_str()) {
                target_node_ip = Some(canon);
            }
        }
    }

    let enc_node = encode_seg(&req.target.node);
    let cluster_options: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/firewall/options", auth)
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let (cluster_rules, groups, aliases, ipsets) = load_cluster_fw_context(&state, auth).await;

    let node_options: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/firewall/options"),
            auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let node_rules: Vec<serde_json::Value> = state
        .pve
        .get_json(&format!("/api2/json/nodes/{enc_node}/firewall/rules"), auth)
        .await
        .unwrap_or_default();

    let guest_snapshot = if let Some(vmid) = req.target.vmid {
        let matched_guest = resources.iter().find(|r| {
            let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let matches_type = match req.target.guest_type.as_deref() {
                Some(gt) => rtype == gt,
                None => rtype == "qemu" || rtype == "lxc",
            };
            matches_type && r.get("vmid").and_then(|v| v.as_u64()) == Some(u64::from(vmid))
        });
        let Some(g_row) = matched_guest else {
            return Err(AppError::NotFound(format!(
                "Target guest VMID {vmid} not found in cluster '{cluster_id}'"
            )));
        };
        let g_node = g_row
            .get("node")
            .and_then(|v| v.as_str())
            .unwrap_or(req.target.node.as_str());
        if g_node != req.target.node {
            return Err(AppError::BadRequest(format!(
                "Guest VMID {vmid} is hosted on node '{g_node}', not '{}'",
                req.target.node
            )));
        }
        let g_type = g_row
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("qemu")
            .to_string();
        let g_name = g_row
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let g_config: serde_json::Value = state
            .pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{g_type}/{vmid}/config"),
                auth,
            )
            .await?;
        let g_options: serde_json::Value = state
            .pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{g_type}/{vmid}/firewall/options"),
                auth,
            )
            .await
            .unwrap_or_else(|_| serde_json::json!({}));
        let g_rules: Vec<serde_json::Value> = state
            .pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{g_type}/{vmid}/firewall/rules"),
                auth,
            )
            .await
            .unwrap_or_default();

        Some(GuestFirewallSnapshot {
            guest_type: g_type,
            vmid,
            guest_name: g_name,
            options: g_options,
            rules: g_rules,
            config: g_config,
        })
    } else {
        None
    };

    let snapshot = FirewallConfigSnapshot {
        cluster_id,
        node: req.target.node.clone(),
        panel_mgmt_port: state.panel_port,
        pve_mgmt_ports: state.pve_ports(),
        cluster_node_ips,
        target_node_ip,
        cluster_options,
        cluster_rules,
        groups,
        aliases,
        ipsets,
        node_options,
        node_rules,
        guest: guest_snapshot,
    };

    let result = evaluate_firewall_simulation(&snapshot, &req)?;
    let sanitized = sanitize_json_value(serde_json::to_value(result).map_err(|e| {
        AppError::Internal(format!(
            "failed to serialize firewall simulation result: {e}"
        ))
    })?);
    Ok(Json(serde_json::json!({ "data": sanitized })))
}

/// Stage M1 MCP helper: runs the 5-stage `pve-firewall` packet tracer for an MCP tool call.
pub(crate) async fn simulate_firewall_for_mcp(
    cluster_id: &str,
    panel_port: u16,
    pve: &PveClient,
    auth: &UpstreamAuth,
    raw_req: SimulateFirewallRawRequest,
) -> Result<serde_json::Value, AppError> {
    let req = parse_and_validate_sim_request(raw_req)?;
    let resources: Vec<serde_json::Value> =
        pve.get_json("/api2/json/cluster/resources", auth).await?;
    let status_rows: Vec<serde_json::Value> = pve
        .get_json("/api2/json/cluster/status", auth)
        .await
        .unwrap_or_default();

    let node_exists = resources.iter().any(|r| {
        r.get("type").and_then(|v| v.as_str()) == Some("node")
            && r.get("node").and_then(|v| v.as_str()) == Some(req.target.node.as_str())
    });
    if !node_exists {
        return Err(AppError::NotFound(format!(
            "Target node '{}' not found in cluster '{cluster_id}'",
            req.target.node
        )));
    }

    let mut cluster_node_ips: Vec<IpAddr> = Vec::new();
    let mut target_node_ip: Option<IpAddr> = None;
    for row in &status_rows {
        if row.get("type").and_then(|v| v.as_str()) == Some("node")
            && let Some(ip_str) = row.get("ip").and_then(|v| v.as_str())
            && let Ok(ip) = ip_str.trim().parse::<IpAddr>()
        {
            let canon = ip.to_canonical();
            cluster_node_ips.push(canon);
            if row.get("name").and_then(|v| v.as_str()) == Some(req.target.node.as_str()) {
                target_node_ip = Some(canon);
            }
        }
    }

    let enc_node = encode_seg(&req.target.node);
    let cluster_options: serde_json::Value = pve
        .get_json("/api2/json/cluster/firewall/options", auth)
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let (cluster_rules, groups, aliases, ipsets) = load_cluster_fw_context_raw(pve, auth).await;

    let node_options: serde_json::Value = pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/firewall/options"),
            auth,
        )
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let node_rules: Vec<serde_json::Value> = pve
        .get_json(&format!("/api2/json/nodes/{enc_node}/firewall/rules"), auth)
        .await
        .unwrap_or_default();

    let guest_snapshot = if let Some(vmid) = req.target.vmid {
        let matched_guest = resources.iter().find(|r| {
            let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let matches_type = match req.target.guest_type.as_deref() {
                Some(gt) => rtype == gt,
                None => rtype == "qemu" || rtype == "lxc",
            };
            matches_type && r.get("vmid").and_then(|v| v.as_u64()) == Some(u64::from(vmid))
        });
        let Some(g_row) = matched_guest else {
            return Err(AppError::NotFound(format!(
                "Target guest VMID {vmid} not found in cluster '{cluster_id}'"
            )));
        };
        let g_node = g_row
            .get("node")
            .and_then(|v| v.as_str())
            .unwrap_or(req.target.node.as_str());
        if g_node != req.target.node {
            return Err(AppError::BadRequest(format!(
                "Guest VMID {vmid} is hosted on node '{g_node}', not '{}'",
                req.target.node
            )));
        }
        let g_type = g_row
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("qemu")
            .to_string();
        let g_name = g_row
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let g_config: serde_json::Value = pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{g_type}/{vmid}/config"),
                auth,
            )
            .await?;
        let g_options: serde_json::Value = pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{g_type}/{vmid}/firewall/options"),
                auth,
            )
            .await
            .unwrap_or_else(|_| serde_json::json!({}));
        let g_rules: Vec<serde_json::Value> = pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{g_type}/{vmid}/firewall/rules"),
                auth,
            )
            .await
            .unwrap_or_default();

        Some(GuestFirewallSnapshot {
            guest_type: g_type,
            vmid,
            guest_name: g_name,
            options: g_options,
            rules: g_rules,
            config: g_config,
        })
    } else {
        None
    };

    let pve_mgmt_ports = crate::config::extract_pve_ports(pve.urls());
    let snapshot = FirewallConfigSnapshot {
        cluster_id: cluster_id.to_string(),
        node: req.target.node.clone(),
        panel_mgmt_port: panel_port,
        pve_mgmt_ports,
        cluster_node_ips,
        target_node_ip,
        cluster_options,
        cluster_rules,
        groups,
        aliases,
        ipsets,
        node_options,
        node_rules,
        guest: guest_snapshot,
    };
    let result = evaluate_firewall_simulation(&snapshot, &req)?;
    Ok(sanitize_json_value(serde_json::to_value(result).map_err(
        |e| {
            AppError::Internal(format!(
                "failed to serialize firewall simulation result: {e}"
            ))
        },
    )?))
}

async fn load_cluster_fw_context_raw(
    pve: &PveClient,
    auth: &UpstreamAuth,
) -> (
    Vec<serde_json::Value>,
    HashMap<String, Vec<serde_json::Value>>,
    HashMap<String, String>,
    HashMap<String, Vec<(String, bool)>>,
) {
    let cluster_rules: Vec<serde_json::Value> = pve
        .get_json("/api2/json/cluster/firewall/rules", auth)
        .await
        .unwrap_or_default();

    let mut groups_map = HashMap::new();
    let groups_list: Vec<serde_json::Value> = pve
        .get_json("/api2/json/cluster/firewall/groups", auth)
        .await
        .unwrap_or_default();
    for g in &groups_list {
        if let Some(gname) = g.get("group").and_then(|v| v.as_str())
            && let Ok(grules) = pve
                .get_json::<Vec<serde_json::Value>>(
                    &format!("/api2/json/cluster/firewall/groups/{}", encode_seg(gname)),
                    auth,
                )
                .await
        {
            groups_map.insert(gname.to_string(), grules);
        }
    }

    let mut aliases_map = HashMap::new();
    let aliases_list: Vec<serde_json::Value> = pve
        .get_json("/api2/json/cluster/firewall/aliases", auth)
        .await
        .unwrap_or_default();
    for a in &aliases_list {
        if let (Some(name), Some(cidr)) = (
            a.get("name").and_then(|v| v.as_str()),
            a.get("cidr").and_then(|v| v.as_str()),
        ) {
            aliases_map.insert(name.to_ascii_lowercase(), cidr.to_string());
        }
    }

    let mut ipsets_map = HashMap::new();
    let ipsets_list: Vec<serde_json::Value> = pve
        .get_json("/api2/json/cluster/firewall/ipset", auth)
        .await
        .unwrap_or_default();
    for s in &ipsets_list {
        if let Some(sname) = s.get("name").and_then(|v| v.as_str())
            && let Ok(entries) = pve
                .get_json::<Vec<serde_json::Value>>(
                    &format!("/api2/json/cluster/firewall/ipset/{}", encode_seg(sname)),
                    auth,
                )
                .await
        {
            let parsed: Vec<(String, bool)> = entries
                .iter()
                .filter_map(|e| {
                    let cidr = e.get("cidr")?.as_str()?.to_string();
                    let nomatch = e.get("nomatch").and_then(|v| v.as_u64()).unwrap_or(0) == 1;
                    Some((cidr, nomatch))
                })
                .collect();
            ipsets_map.insert(sname.to_ascii_lowercase(), parsed);
        }
    }

    (cluster_rules, groups_map, aliases_map, ipsets_map)
}

/// Stage M1 MCP helper: checks Anti-Lockout Guard before enabling cluster/node firewall.
pub(crate) async fn check_firewall_lockout_for_mcp(
    panel_port: u16,
    pve: &PveClient,
    auth: &UpstreamAuth,
    client_ip: IpAddr,
    policy_in: &str,
    extra_node_rules: Option<&[serde_json::Value]>,
) -> (bool, String, serde_json::Value) {
    let pve_ports = crate::config::extract_pve_ports(pve.urls());
    let mgmt_ports = crate::config::management_ports_for(panel_port, &pve_ports);
    let (mut rules, groups, aliases, ipsets) = load_cluster_fw_context_raw(pve, auth).await;
    if let Some(node_rules) = extra_node_rules {
        rules.extend(node_rules.iter().cloned());
    }
    let eval = evaluate_firewall_rules_for_ip(
        client_ip,
        policy_in,
        &rules,
        &groups,
        &aliases,
        &ipsets,
        panel_port,
        &mgmt_ports,
    );
    (
        eval.permitted,
        eval.reason,
        suggested_mgmt_rule_json(client_ip, &mgmt_ports),
    )
}

/// Stage M5 MCP helper: evaluates Anti-Lockout Guard with a candidate rule inserted
/// at `pos` (Proxmox defaults new rules to position 0) before committing a cluster/node DROP/REJECT rule.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_firewall_lockout_with_candidate_rule_for_mcp(
    panel_port: u16,
    pve: &PveClient,
    auth: &UpstreamAuth,
    client_ip: IpAddr,
    policy_in: &str,
    level: &str,
    candidate_rule: &serde_json::Value,
    existing_node_rules: Option<&[serde_json::Value]>,
) -> (bool, String, serde_json::Value) {
    let pve_ports = crate::config::extract_pve_ports(pve.urls());
    let mgmt_ports = crate::config::management_ports_for(panel_port, &pve_ports);
    let (mut cluster_rules, groups, aliases, ipsets) = load_cluster_fw_context_raw(pve, auth).await;
    let insert_pos = candidate_rule
        .get("pos")
        .and_then(|v| v.as_u64())
        .map(|p| p as usize)
        .unwrap_or(0);
    let mut rules = if level == "cluster" {
        let idx = insert_pos.min(cluster_rules.len());
        cluster_rules.insert(idx, candidate_rule.clone());
        cluster_rules
    } else {
        let mut node_rules = existing_node_rules.unwrap_or(&[]).to_vec();
        let idx = insert_pos.min(node_rules.len());
        node_rules.insert(idx, candidate_rule.clone());
        cluster_rules.extend(node_rules);
        cluster_rules
    };
    if rules.is_empty() {
        rules.push(candidate_rule.clone());
    }
    let eval = evaluate_firewall_rules_for_ip(
        client_ip,
        policy_in,
        &rules,
        &groups,
        &aliases,
        &ipsets,
        panel_port,
        &mgmt_ports,
    );
    (
        eval.permitted,
        eval.reason,
        suggested_mgmt_rule_json(client_ip, &mgmt_ports),
    )
}

// =============================================================================
// 8. Access Control (RBAC), Notifications (8.1+) & Datacenter ACME
// =============================================================================

async fn handle_users_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/access/users", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_user_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(userid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/access/users/{}", encode_seg(&userid)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_user_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let userid = payload
        .get("userid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(userid, "userid")?;
    if !userid.contains('@') {
        return Err(AppError::BadRequest(
            "userid must be formatted as '<name>@<realm>'".to_string(),
        ));
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/access/users",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_user_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(userid): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/access/users/{}", encode_seg(&userid)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_user_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(userid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/access/users/{}", encode_seg(&userid)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

#[derive(Deserialize)]
struct SetPasswordRequest {
    password: String,
}

async fn handle_user_password_put(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(userid): Path<String>,
    Json(req): Json<SetPasswordRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    if req.password.len() < 5 {
        return Err(AppError::BadRequest(
            "password must be at least 5 characters".to_string(),
        ));
    }
    let form = vec![
        ("userid".to_string(), userid),
        ("password".to_string(), req.password),
    ];
    let _ = send_pve_form(
        &state,
        reqwest::Method::PUT,
        "/api2/json/access/password",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": { "updated": true } })))
}

fn strip_token_secret(mut val: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = val.as_object_mut() {
        obj.remove("value");
        obj.remove("secret");
    }
    sanitize_json_value(val)
}

async fn handle_all_tokens_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let users: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/access/users", &req_session.upstream_auth)
        .await?;
    let mut all = Vec::new();
    for u in &users {
        if let Some(uid) = u.get("userid").and_then(|v| v.as_str())
            && let Ok(tokens) = state
                .pve
                .get_json::<Vec<serde_json::Value>>(
                    &format!("/api2/json/access/users/{}/token", encode_seg(uid)),
                    &req_session.upstream_auth,
                )
                .await
        {
            for mut t in tokens {
                t = strip_token_secret(t);
                if let Some(obj) = t.as_object_mut() {
                    let tid = obj
                        .get("tokenid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    obj.insert("userid".into(), serde_json::json!(uid));
                    obj.insert(
                        "full_tokenid".into(),
                        serde_json::json!(format!("{uid}!{tid}")),
                    );
                }
                all.push(t);
            }
        }
    }
    Ok(Json(serde_json::json!({ "data": all })))
}

async fn handle_user_tokens_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(userid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    let tokens: Vec<serde_json::Value> = state
        .pve
        .get_json(
            &format!("/api2/json/access/users/{}/token", encode_seg(&userid)),
            &req_session.upstream_auth,
        )
        .await?;
    let cleaned: Vec<serde_json::Value> = tokens.into_iter().map(strip_token_secret).collect();
    Ok(Json(serde_json::json!({ "data": cleaned })))
}

#[derive(Deserialize)]
struct ApiTokenUpsertRequest {
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    expire: Option<u64>,
    #[serde(default)]
    privsep: Option<bool>,
}

async fn handle_user_token_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((userid, tokenid)): Path<(String, String)>,
    Json(req): Json<ApiTokenUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    validate_id_chars(&tokenid, "tokenid")?;
    let mut form = Vec::new();
    push_opt_str(&mut form, "comment", req.comment.as_deref());
    if let Some(exp) = req.expire {
        form.push(("expire".to_string(), exp.to_string()));
    }
    push_opt_bool_pve(&mut form, "privsep", req.privsep);

    // One-time secret is returned ONLY directly in this POST response and NEVER logged.
    let raw: serde_json::Value = state
        .pve
        .post_form_json(
            &format!(
                "/api2/json/access/users/{}/token/{}",
                encode_seg(&userid),
                encode_seg(&tokenid)
            ),
            &form,
            &req_session.upstream_auth,
        )
        .await?;

    let full_tokenid = raw
        .get("full-tokenid")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{userid}!{tokenid}"));
    let one_time_value = raw
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let info = raw.get("info").cloned().unwrap_or(serde_json::json!({}));

    tracing::info!(
        actor = %req_session.session.username,
        tokenid = %full_tokenid,
        "created Proxmox API token (secret redacted from logs)"
    );

    Ok(Json(serde_json::json!({
        "data": {
            "userid": userid,
            "tokenid": tokenid,
            "full_tokenid": full_tokenid,
            "value": one_time_value,
            "info": strip_token_secret(info)
        }
    })))
}

async fn handle_user_token_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((userid, tokenid)): Path<(String, String)>,
    Json(req): Json<ApiTokenUpsertRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    validate_id_chars(&tokenid, "tokenid")?;
    let mut form = Vec::new();
    if req.comment.is_some() {
        form.push((
            "comment".to_string(),
            req.comment.as_deref().unwrap_or("").trim().to_string(),
        ));
    }
    if let Some(exp) = req.expire {
        form.push(("expire".to_string(), exp.to_string()));
    }
    push_opt_bool_pve(&mut form, "privsep", req.privsep);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/access/users/{}/token/{}",
            encode_seg(&userid),
            encode_seg(&tokenid)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "data": strip_token_secret(data)
    })))
}

async fn handle_user_token_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((userid, tokenid)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    validate_id_chars(&tokenid, "tokenid")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/access/users/{}/token/{}",
            encode_seg(&userid),
            encode_seg(&tokenid)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_groups_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/access/groups", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_group_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(groupid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&groupid, "groupid")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/access/groups/{}", encode_seg(&groupid)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_group_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let groupid = payload
        .get("groupid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(groupid, "groupid")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/access/groups",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_group_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(groupid): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&groupid, "groupid")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/access/groups/{}", encode_seg(&groupid)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_group_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(groupid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&groupid, "groupid")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/access/groups/{}", encode_seg(&groupid)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_pools_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/pools", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_pool_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(poolid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&poolid, "poolid")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/pools/{}", encode_seg(&poolid)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_pool_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let poolid = payload
        .get("poolid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(poolid, "poolid")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/pools",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_pool_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(poolid): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&poolid, "poolid")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/pools/{}", encode_seg(&poolid)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_pool_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(poolid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&poolid, "poolid")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/pools/{}", encode_seg(&poolid)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_roles_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/access/roles", &req_session.upstream_auth)
        .await?;
    let mut available_privs = vec![
        "Sys.Audit",
        "Sys.Console",
        "Sys.Modify",
        "Sys.PowerMgmt",
        "Permissions.Modify",
        "User.Modify",
        "Realm.Allocate",
        "Pool.Allocate",
        "Datastore.Allocate",
        "Datastore.Audit",
        "SDN.Allocate",
        "SDN.Audit",
        "VM.Allocate",
        "VM.Audit",
        "VM.Backup",
        "VM.Clone",
        "VM.Config.CPU",
        "VM.Config.Disk",
        "VM.Config.Memory",
        "VM.Config.Network",
        "VM.Console",
        "VM.Migrate",
        "VM.PowerMgmt",
        "VM.Snapshot",
    ];
    if caps.has_vm_monitor_priv {
        available_privs.push("VM.Monitor");
    } else {
        available_privs.push("VM.GuestAgent.Audit");
        available_privs.push("VM.GuestAgent.FileRead");
        available_privs.push("VM.GuestAgent.FileWrite");
    }
    Ok(Json(serde_json::json!({
        "data": data,
        "available_privileges": available_privs
    })))
}

async fn handle_role_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(roleid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&roleid, "roleid")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/access/roles/{}", encode_seg(&roleid)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_role_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let roleid = payload
        .get("roleid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(roleid, "roleid")?;
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    if !caps.has_vm_monitor_priv
        && payload
            .get("privs")
            .and_then(|v| v.as_str())
            .is_some_and(|p| p.split([',', ' ', ';']).any(|s| s.trim() == "VM.Monitor"))
    {
        return Err(AppError::BadRequest(
            "Privilege 'VM.Monitor' was removed in Proxmox VE 9.0; use Sys.Audit / VM.GuestAgent.*"
                .to_string(),
        ));
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/access/roles",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_role_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(roleid): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&roleid, "roleid")?;
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    if !caps.has_vm_monitor_priv
        && payload
            .get("privs")
            .and_then(|v| v.as_str())
            .is_some_and(|p| p.split([',', ' ', ';']).any(|s| s.trim() == "VM.Monitor"))
    {
        return Err(AppError::BadRequest(
            "Privilege 'VM.Monitor' was removed in Proxmox VE 9.0; use Sys.Audit / VM.GuestAgent.*"
                .to_string(),
        ));
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/access/roles/{}", encode_seg(&roleid)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_role_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(roleid): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&roleid, "roleid")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/access/roles/{}", encode_seg(&roleid)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

#[derive(Deserialize)]
struct AclMutationRequest {
    path: String,
    roles: String,
    #[serde(default)]
    users: Option<String>,
    #[serde(default)]
    groups: Option<String>,
    #[serde(default)]
    tokens: Option<String>,
    #[serde(default)]
    propagate: Option<bool>,
    #[serde(default)]
    delete: Option<bool>,
}

async fn handle_acl_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/access/acl", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_acl_put(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<AclMutationRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    apply_acl_mutation(&state, &req_session, req, false).await
}

async fn handle_acl_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<AclMutationRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    apply_acl_mutation(&state, &req_session, req, true).await
}

async fn apply_acl_mutation(
    state: &ClusterState,
    req_session: &RequireSession,
    req: AclMutationRequest,
    force_delete: bool,
) -> Result<Json<serde_json::Value>, AppError> {
    let path = req.path.trim();
    if !path.starts_with('/') {
        return Err(AppError::BadRequest(
            "ACL path must start with '/' (e.g. '/', '/vms/100', '/pool/production')".to_string(),
        ));
    }
    let roles = req.roles.trim();
    if roles.is_empty() {
        return Err(AppError::BadRequest("ACL roles are required".to_string()));
    }
    let mut form = vec![
        ("path".to_string(), path.to_string()),
        ("roles".to_string(), roles.to_string()),
    ];
    push_opt_str(&mut form, "users", req.users.as_deref());
    push_opt_str(&mut form, "groups", req.groups.as_deref());
    push_opt_str(&mut form, "tokens", req.tokens.as_deref());
    push_opt_bool_pve(&mut form, "propagate", req.propagate);
    if force_delete || req.delete == Some(true) {
        form.push(("delete".to_string(), "1".to_string()));
    }
    let data = send_pve_form(
        state,
        reqwest::Method::PUT,
        "/api2/json/access/acl",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_domains_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/access/domains", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_domain_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(realm): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&realm, "realm")?;
    let data: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/access/domains/{}", encode_seg(&realm)),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_domain_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let realm = payload
        .get("realm")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(realm, "realm")?;
    let rtype = payload
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if !matches!(rtype, "ldap" | "ad" | "openid" | "pam" | "pve") {
        return Err(AppError::BadRequest(
            "realm type must be ldap, ad, openid, pam, or pve".to_string(),
        ));
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/access/domains",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_domain_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(realm): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&realm, "realm")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/access/domains/{}", encode_seg(&realm)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_domain_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(realm): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&realm, "realm")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/access/domains/{}", encode_seg(&realm)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_tfa_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let data: serde_json::Value = state
        .pve
        .get_json("/api2/json/access/tfa", &req_session.upstream_auth)
        .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_tfa_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(userid): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    let form = map_to_form(&payload);
    // One-time TOTP setup URI is returned ONLY on POST creation and never logged.
    let data: serde_json::Value = state
        .pve
        .post_form_json(
            &format!("/api2/json/access/tfa/{}", encode_seg(&userid)),
            &form,
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_tfa_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((userid, id)): Path<(String, String)>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    validate_id_chars(&id, "tfa id")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/access/tfa/{}/{}",
            encode_seg(&userid),
            encode_seg(&id)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_tfa_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((userid, id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&userid, "userid")?;
    validate_id_chars(&id, "tfa id")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/access/tfa/{}/{}",
            encode_seg(&userid),
            encode_seg(&id)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

// --- Notifications (PVE 8.1+ Capability-Gated) ---

fn validate_notification_kind(kind: &str) -> Result<(), AppError> {
    if !matches!(kind, "smtp" | "gotify" | "webhook") {
        return Err(AppError::BadRequest(
            "notification endpoint kind must be 'smtp', 'gotify', or 'webhook'".to_string(),
        ));
    }
    Ok(())
}

async fn require_notifications_capable(
    state: &ClusterState,
    auth: &UpstreamAuth,
) -> Result<(), AppError> {
    let caps = get_effective_capabilities(state, auth).await;
    if !caps.supports_notifications_api {
        return Err(AppError::BadRequest(format!(
            "Notifications API requires Proxmox VE 8.1 or newer (detected PVE {})",
            caps.version.raw_version
        )));
    }
    Ok(())
}

async fn handle_notifications_overview(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let caps = get_effective_capabilities(&state, &req_session.upstream_auth).await;
    if !caps.supports_notifications_api {
        return Ok(Json(serde_json::json!({
            "data": {
                "supported": false,
                "min_version": "8.1",
                "pve_version": caps.version.raw_version,
                "smtp": [],
                "gotify": [],
                "webhook": [],
                "matchers": []
            }
        })));
    }
    let smtp: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/notifications/endpoints/smtp",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let gotify: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/notifications/endpoints/gotify",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let webhook: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/notifications/endpoints/webhook",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();
    let matchers: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/notifications/matchers",
            &req_session.upstream_auth,
        )
        .await
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "data": {
            "supported": true,
            "min_version": "8.1",
            "pve_version": caps.version.raw_version,
            "smtp": sanitize_json_value(serde_json::Value::Array(smtp)),
            "gotify": sanitize_json_value(serde_json::Value::Array(gotify)),
            "webhook": sanitize_json_value(serde_json::Value::Array(webhook)),
            "matchers": matchers
        }
    })))
}

async fn handle_notification_endpoint_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(kind): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_notification_kind(&kind)?;
    require_notifications_capable(&state, &req_session.upstream_auth).await?;
    let name = payload
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(name, "endpoint name")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        &format!("/api2/json/cluster/notifications/endpoints/{kind}"),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_notification_endpoint_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((kind, name)): Path<(String, String)>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_notification_kind(&kind)?;
    validate_id_chars(&name, "endpoint name")?;
    require_notifications_capable(&state, &req_session.upstream_auth).await?;
    if let Some(d) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
    }
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/cluster/notifications/endpoints/{kind}/{}",
            encode_seg(&name)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await
    .map_err(map_digest_conflict)?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(data)
    })))
}

async fn handle_notification_endpoint_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path((kind, name)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_notification_kind(&kind)?;
    validate_id_chars(&name, "endpoint name")?;
    require_notifications_capable(&state, &req_session.upstream_auth).await?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/cluster/notifications/endpoints/{kind}/{}",
            encode_seg(&name)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_notification_target_test(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "target name")?;
    require_notifications_capable(&state, &req_session.upstream_auth).await?;
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        &format!(
            "/api2/json/cluster/notifications/targets/{}/test",
            encode_seg(&name)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_notification_matcher_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_notifications_capable(&state, &req_session.upstream_auth).await?;
    let name = payload
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(name, "matcher name")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/notifications/matchers",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_notification_matcher_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "matcher name")?;
    require_notifications_capable(&state, &req_session.upstream_auth).await?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!(
            "/api2/json/cluster/notifications/matchers/{}",
            encode_seg(&name)
        ),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

async fn handle_notification_matcher_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "matcher name")?;
    require_notifications_capable(&state, &req_session.upstream_auth).await?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/cluster/notifications/matchers/{}",
            encode_seg(&name)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

// --- Datacenter ACME ---

async fn handle_acme_overview(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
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
            "accounts": sanitize_json_value(serde_json::Value::Array(accounts)),
            "plugins": strip_acme_plugin_secrets(serde_json::Value::Array(plugins))
        }
    })))
}

async fn handle_acme_account_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let form = map_to_form(&payload);
    let upid = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/acme/account",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": { "upid": upid } })))
}

async fn handle_acme_account_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&name, "ACME account")?;
    let upid = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/acme/account/{}", encode_seg(&name)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({ "data": { "upid": upid } })))
}

async fn handle_acme_plugin_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let id = payload
        .get("id")
        .or_else(|| payload.get("plugin"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    validate_id_chars(id, "ACME plugin id")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/acme/plugins",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "data": strip_acme_plugin_secrets(data)
    })))
}

async fn handle_acme_plugin_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    Json(payload): Json<BTreeMap<String, serde_json::Value>>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "ACME plugin id")?;
    let form = map_to_form(&payload);
    let data = send_pve_form(
        &state,
        reqwest::Method::PUT,
        &format!("/api2/json/cluster/acme/plugins/{}", encode_seg(&id)),
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "data": strip_acme_plugin_secrets(data)
    })))
}

async fn handle_acme_plugin_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_id_chars(&id, "ACME plugin id")?;
    let data = send_pve_form(
        &state,
        reqwest::Method::DELETE,
        &format!("/api2/json/cluster/acme/plugins/{}", encode_seg(&id)),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

// =============================================================================
// Form Conversion & Network Validators
// =============================================================================

fn validate_guest_type(gt: &str) -> Result<(), AppError> {
    if gt != "qemu" && gt != "lxc" {
        return Err(AppError::BadRequest(
            "guest_type must be 'qemu' or 'lxc'".to_string(),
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
        .map_err(|_| AppError::BadRequest(format!("invalid IP in CIDR '{raw}'")))?;
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| AppError::BadRequest(format!("invalid prefix in CIDR '{raw}'")))?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(AppError::BadRequest(format!(
            "CIDR prefix /{prefix} exceeds /{max_prefix}"
        )));
    }
    Ok(())
}

fn validate_ip_or_cidr(raw: &str) -> Result<(), AppError> {
    if raw.contains('/') {
        validate_cidr(raw)
    } else {
        raw.parse::<IpAddr>()
            .map(|_| ())
            .map_err(|_| AppError::BadRequest(format!("invalid IP or CIDR '{raw}'")))
    }
}

fn json_scalar_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.trim().to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_string()),
        serde_json::Value::Array(arr) => {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            Some(parts.join(","))
        }
        serde_json::Value::Null | serde_json::Value::Object(_) => None,
    }
}

fn map_to_form(map: &BTreeMap<String, serde_json::Value>) -> Vec<(String, String)> {
    let mut form = Vec::new();
    for (k, v) in map {
        if let Some(s) = json_scalar_to_string(v) {
            form.push((k.clone(), s));
        }
    }
    form
}

// =============================================================================
// Stage M2: Cluster PCI/USB Hardware Mappings, Corosync Join/Create, PBS Audit
// =============================================================================

async fn require_hardware_mappings_capable(
    state: &ClusterState,
    auth: &UpstreamAuth,
) -> Result<(), AppError> {
    let caps = get_effective_capabilities(state, auth).await;
    if !caps.supports_hardware_mappings {
        return Err(AppError::BadRequest(format!(
            "Cluster hardware resource mappings require Proxmox VE 8.0 or newer (detected PVE {})",
            caps.version.raw_version
        )));
    }
    Ok(())
}

fn validate_mapping_id(id: &str) -> Result<String, AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed.as_bytes()[0].is_ascii_alphabetic()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(AppError::BadRequest(
            "mapping id must start with a letter and contain 1..64 ASCII letters, digits, '-', '_'"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_mapping_entries(entries: &[String]) -> Result<Vec<String>, AppError> {
    if entries.is_empty() || entries.len() > 64 {
        return Err(AppError::BadRequest(
            "map must contain between 1 and 64 node mapping entries".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        let s = raw.trim();
        if s.is_empty()
            || s.len() > 512
            || s.chars().any(|c| c.is_control())
            || !s.contains("node=")
        {
            return Err(AppError::BadRequest(
                "each mapping entry must be a printable property string containing 'node=<name>'"
                    .to_string(),
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

#[derive(Deserialize)]
struct MappingCreateRequest {
    id: String,
    #[serde(default)]
    description: Option<String>,
    map: Vec<String>,
    #[serde(default)]
    mdev: Option<bool>,
    #[serde(
        default,
        rename = "live-migration-capable",
        alias = "live_migration_capable"
    )]
    live_migration_capable: Option<bool>,
}

#[derive(Deserialize)]
struct MappingUpdateRequest {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    map: Option<Vec<String>>,
    #[serde(default)]
    mdev: Option<bool>,
    #[serde(
        default,
        rename = "live-migration-capable",
        alias = "live_migration_capable"
    )]
    live_migration_capable: Option<bool>,
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_mapping_pci_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_list(&state, &req_session, "pci").await
}

async fn handle_mapping_usb_list(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_list(&state, &req_session, "usb").await
}

async fn handle_mapping_list(
    state: &ClusterState,
    req_session: &RequireSession,
    kind: &str,
) -> Result<Json<serde_json::Value>, AppError> {
    let caps = get_effective_capabilities(state, &req_session.upstream_auth).await;
    if !caps.supports_hardware_mappings {
        return Ok(Json(serde_json::json!({
            "data": [],
            "supported": false,
            "min_version": "8.0",
            "pve_version": caps.version.raw_version
        })));
    }
    let items: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/cluster/mapping/{kind}"),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(items),
        "supported": true,
        "pve_version": caps.version.raw_version
    })))
}

async fn handle_mapping_pci_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_get(&state, &req_session, "pci", &id).await
}

async fn handle_mapping_usb_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_get(&state, &req_session, "usb", &id).await
}

async fn handle_mapping_get(
    state: &ClusterState,
    req_session: &RequireSession,
    kind: &str,
    id: &str,
) -> Result<Json<serde_json::Value>, AppError> {
    require_hardware_mappings_capable(state, &req_session.upstream_auth).await?;
    let valid_id = validate_mapping_id(id)?;
    let item: serde_json::Value = state
        .pve
        .get_json(
            &format!(
                "/api2/json/cluster/mapping/{kind}/{}",
                encode_seg(&valid_id)
            ),
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(
        serde_json::json!({ "data": sanitize_json_value(item) }),
    ))
}

async fn handle_mapping_pci_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<MappingCreateRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_create(&state, &req_session, "pci", req).await
}

async fn handle_mapping_usb_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<MappingCreateRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_create(&state, &req_session, "usb", req).await
}

async fn handle_mapping_create(
    state: &ClusterState,
    req_session: &RequireSession,
    kind: &str,
    req: MappingCreateRequest,
) -> Result<Json<serde_json::Value>, AppError> {
    require_hardware_mappings_capable(state, &req_session.upstream_auth).await?;
    let valid_id = validate_mapping_id(&req.id)?;
    let valid_map = validate_mapping_entries(&req.map)?;
    let mut body = serde_json::json!({
        "id": valid_id,
        "map": valid_map
    });
    if let Some(desc) = req.description.as_deref().map(str::trim) {
        if desc.len() > 256 || desc.chars().any(|c| c.is_control()) {
            return Err(AppError::BadRequest(
                "description must be <= 256 printable characters".to_string(),
            ));
        }
        body["description"] = serde_json::Value::String(desc.to_string());
    }
    if kind == "pci" {
        if let Some(mdev) = req.mdev {
            body["mdev"] = serde_json::json!(if mdev { 1 } else { 0 });
        }
        if let Some(lm) = req.live_migration_capable {
            body["live-migration-capable"] = serde_json::json!(if lm { 1 } else { 0 });
        }
    }
    let raw_bytes = serde_json::to_vec(&body).map_err(|e| AppError::BadRequest(e.to_string()))?;
    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::POST,
            &format!("/api2/json/cluster/mapping/{kind}"),
            Some("application/json"),
            raw_bytes,
            &req_session.upstream_auth,
        )
        .await?;
    Ok(Json(sanitize_json_value(resp)))
}

async fn handle_mapping_pci_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    Json(req): Json<MappingUpdateRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_update(&state, &req_session, "pci", &id, req).await
}

async fn handle_mapping_usb_update(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    Json(req): Json<MappingUpdateRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_update(&state, &req_session, "usb", &id, req).await
}

async fn handle_mapping_update(
    state: &ClusterState,
    req_session: &RequireSession,
    kind: &str,
    id: &str,
    req: MappingUpdateRequest,
) -> Result<Json<serde_json::Value>, AppError> {
    require_hardware_mappings_capable(state, &req_session.upstream_auth).await?;
    let valid_id = validate_mapping_id(id)?;
    let mut body = serde_json::Map::new();
    if let Some(desc) = req.description.as_deref().map(str::trim) {
        if desc.len() > 256 || desc.chars().any(|c| c.is_control()) {
            return Err(AppError::BadRequest(
                "description must be <= 256 printable characters".to_string(),
            ));
        }
        body.insert(
            "description".to_string(),
            serde_json::Value::String(desc.to_string()),
        );
    }
    if let Some(entries) = req.map {
        let valid_map = validate_mapping_entries(&entries)?;
        body.insert("map".to_string(), serde_json::json!(valid_map));
    }
    if kind == "pci" {
        if let Some(mdev) = req.mdev {
            body.insert(
                "mdev".to_string(),
                serde_json::json!(if mdev { 1 } else { 0 }),
            );
        }
        if let Some(lm) = req.live_migration_capable {
            body.insert(
                "live-migration-capable".to_string(),
                serde_json::json!(if lm { 1 } else { 0 }),
            );
        }
    }
    if let Some(d) = req
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_sha1_digest(d)?;
        body.insert(
            "digest".to_string(),
            serde_json::Value::String(d.to_string()),
        );
    }
    let raw_bytes = serde_json::to_vec(&serde_json::Value::Object(body))
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    let resp = state
        .pve
        .proxy_pve_request(
            reqwest::Method::PUT,
            &format!(
                "/api2/json/cluster/mapping/{kind}/{}",
                encode_seg(&valid_id)
            ),
            Some("application/json"),
            raw_bytes,
            &req_session.upstream_auth,
        )
        .await
        .map_err(map_digest_conflict)?;
    Ok(Json(sanitize_json_value(resp)))
}

async fn handle_mapping_pci_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_delete(&state, &req_session, "pci", &id).await
}

async fn handle_mapping_usb_delete(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    handle_mapping_delete(&state, &req_session, "usb", &id).await
}

async fn handle_mapping_delete(
    state: &ClusterState,
    req_session: &RequireSession,
    kind: &str,
    id: &str,
) -> Result<Json<serde_json::Value>, AppError> {
    require_hardware_mappings_capable(state, &req_session.upstream_auth).await?;
    let valid_id = validate_mapping_id(id)?;
    let data = send_pve_form(
        state,
        reqwest::Method::DELETE,
        &format!(
            "/api2/json/cluster/mapping/{kind}/{}",
            encode_seg(&valid_id)
        ),
        &[],
        &req_session.upstream_auth,
    )
    .await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

// --- Corosync Cluster Config & Join Helper ---

async fn handle_corosync_nodes(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let (nodes_res, totem_res) = tokio::join!(
        state.pve.get_json::<serde_json::Value>(
            "/api2/json/cluster/config/nodes",
            &req_session.upstream_auth
        ),
        state.pve.get_json::<serde_json::Value>(
            "/api2/json/cluster/config/totem",
            &req_session.upstream_auth
        )
    );
    let nodes = nodes_res?;
    let totem = totem_res.unwrap_or_else(|_| serde_json::json!({}));
    Ok(Json(serde_json::json!({
        "data": sanitize_json_value(nodes),
        "totem": sanitize_json_value(totem)
    })))
}

#[derive(Deserialize)]
struct CorosyncCreateRequest {
    clustername: String,
    #[serde(default)]
    link0: Option<String>,
    #[serde(default)]
    link1: Option<String>,
    #[serde(default)]
    votes: Option<u32>,
}

async fn handle_corosync_create(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<CorosyncCreateRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let clustername = req.clustername.trim();
    if clustername.is_empty()
        || clustername.len() > 15
        || !clustername
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(AppError::BadRequest(
            "clustername must be 1..15 ASCII letters, digits, or '-'".to_string(),
        ));
    }
    let mut form = vec![("clustername".to_string(), clustername.to_string())];
    if let Some(l0) = req
        .link0
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ip_or_cidr(l0)?;
        form.push(("link0".to_string(), l0.to_string()));
    }
    if let Some(l1) = req
        .link1
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ip_or_cidr(l1)?;
        form.push(("link1".to_string(), l1.to_string()));
    }
    if let Some(v) = req.votes {
        if !(1..=100).contains(&v) {
            return Err(AppError::BadRequest(
                "votes must be between 1 and 100".to_string(),
            ));
        }
        form.push(("votes".to_string(), v.to_string()));
    }
    let upid = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/config",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": { "upid": upid, "clustername": clustername }
    })))
}

#[derive(Deserialize, Default)]
struct CorosyncJoinQuery {
    #[serde(default)]
    reveal: Option<u8>,
}

async fn handle_corosync_join_get(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    uri: axum::http::Uri,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(query): Query<CorosyncJoinQuery>,
) -> Result<Response, AppError> {
    let reveal = query.reveal == Some(1);
    if reveal {
        if headers.contains_key(axum::http::header::ORIGIN) {
            state.auth.verify_request_origin(
                &headers,
                uri.authority().map(|a| a.as_str()),
                connect_info.map(|Extension(ConnectInfo(addr))| addr.ip()),
            )?;
        }
        // Explicit CSRF token check on GET ?reveal=1 so cross-origin/accidental GETs cannot reveal secrets.
        let provided_csrf = headers
            .get(crate::auth::session::CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if provided_csrf.is_empty()
            || !crate::auth::session::constant_time_eq(
                provided_csrf.as_bytes(),
                req_session.session.csrf_token.as_bytes(),
            )
        {
            return Err(AppError::CsrfInvalid);
        }
    }

    let raw: serde_json::Value = state
        .pve
        .get_json("/api2/json/cluster/config/join", &req_session.upstream_auth)
        .await?;

    let payload = if reveal {
        let mut obj = raw.as_object().cloned().unwrap_or_default();
        let join_blob = serde_json::json!({
            "ipAddress": obj.get("ring0_addr").cloned().unwrap_or(serde_json::Value::Null),
            "fingerprint": obj.get("fingerprint").cloned().unwrap_or(serde_json::Value::Null),
            "totem": obj.get("totem").cloned().unwrap_or(serde_json::Value::Null),
            "config_digest": obj.get("config_digest").cloned().unwrap_or(serde_json::Value::Null),
            "preferred_node": obj.get("preferred_node").cloned().unwrap_or(serde_json::Value::Null),
            "authkey": obj.get("authkey").cloned().unwrap_or(serde_json::Value::Null),
        });
        let encoded_join = crate::pve::encode_base64(join_blob.to_string().as_bytes());
        obj.insert(
            "serialized_join_info".to_string(),
            serde_json::Value::String(encoded_join),
        );
        obj.insert("secrets_masked".to_string(), serde_json::Value::Bool(false));
        serde_json::json!({ "data": serde_json::Value::Object(obj) })
    } else {
        let mut sanitized = sanitize_json_value(raw);
        if let Some(obj) = sanitized.as_object_mut() {
            obj.insert(
                "authkey".to_string(),
                serde_json::Value::String("[MASKED]".to_string()),
            );
            obj.insert(
                "serialized_join_info".to_string(),
                serde_json::Value::String("[MASKED]".to_string()),
            );
            obj.insert("secrets_masked".to_string(), serde_json::Value::Bool(true));
        }
        serde_json::json!({ "data": sanitized })
    };

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Deserialize)]
struct CorosyncJoinPostRequest {
    hostname: String,
    fingerprint: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    link0: Option<String>,
    #[serde(default)]
    link1: Option<String>,
    #[serde(default)]
    votes: Option<u32>,
    #[serde(default)]
    force: Option<bool>,
}

async fn handle_corosync_join_post(
    State(state): State<ClusterState>,
    req_session: RequireSession,
    Json(req): Json<CorosyncJoinPostRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let hostname = req.hostname.trim();
    if hostname.is_empty()
        || hostname.len() > 253
        || !hostname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(AppError::BadRequest(
            "invalid cluster peer hostname or IP".to_string(),
        ));
    }
    let fp = req.fingerprint.trim();
    if fp.len() < 16 || fp.len() > 160 || !fp.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
        return Err(AppError::BadRequest(
            "fingerprint must be a colon-separated hex TLS fingerprint".to_string(),
        ));
    }
    let mut form = vec![
        ("hostname".to_string(), hostname.to_string()),
        ("fingerprint".to_string(), fp.to_string()),
    ];
    if let Some(pw) = req.password.as_deref().filter(|s| !s.is_empty()) {
        if pw.len() > 256 || pw.chars().any(|c| c.is_control()) {
            return Err(AppError::BadRequest(
                "invalid cluster join password".to_string(),
            ));
        }
        form.push(("password".to_string(), pw.to_string()));
    }
    if let Some(l0) = req
        .link0
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ip_or_cidr(l0)?;
        form.push(("link0".to_string(), l0.to_string()));
    }
    if let Some(l1) = req
        .link1
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ip_or_cidr(l1)?;
        form.push(("link1".to_string(), l1.to_string()));
    }
    if let Some(v) = req.votes {
        if !(1..=100).contains(&v) {
            return Err(AppError::BadRequest(
                "votes must be between 1 and 100".to_string(),
            ));
        }
        form.push(("votes".to_string(), v.to_string()));
    }
    if req.force == Some(true) {
        form.push(("force".to_string(), "1".to_string()));
    }
    let upid = send_pve_form(
        &state,
        reqwest::Method::POST,
        "/api2/json/cluster/config/join",
        &form,
        &req_session.upstream_auth,
    )
    .await?;
    state.collector.notify_wake();
    Ok(Json(serde_json::json!({
        "data": { "upid": upid, "hostname": hostname }
    })))
}

// --- PBS Backup Verification & 4-State Protection Audit ---

fn guest_matches_backup_job(guest: &serde_json::Value, job: &serde_json::Value) -> bool {
    let enabled = job.get("enabled").and_then(value_as_bool).unwrap_or(true);
    if !enabled {
        return false;
    }
    let vmid = get_flex_u64(guest, "vmid").unwrap_or(0);
    let vmid_str = vmid.to_string();
    if let Some(excl) = job.get("exclude").and_then(|v| v.as_str())
        && excl.split([',', ' ', ';']).any(|x| x.trim() == vmid_str)
    {
        return false;
    }
    if get_flex_bool(job, "all").unwrap_or(false)
        || job.get("selection_mode").and_then(|v| v.as_str()) == Some("all")
    {
        return true;
    }
    if let Some(vmids) = job.get("vmid").and_then(|v| v.as_str())
        && vmids.split([',', ' ', ';']).any(|x| x.trim() == vmid_str)
    {
        return true;
    }
    if let (Some(jpool), Some(gpool)) = (
        job.get("pool").and_then(|v| v.as_str()).map(str::trim),
        guest.get("pool").and_then(|v| v.as_str()).map(str::trim),
    ) && !jpool.is_empty()
        && jpool == gpool
    {
        return true;
    }
    false
}

async fn handle_backup_audit(
    State(state): State<ClusterState>,
    req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json::<Vec<PveClusterResource>>(
            "/api2/json/cluster/resources",
            &req_session.upstream_auth,
        )
        .await?
        .into_iter()
        .map(|r| sanitize_json_value(r.into_value()))
        .collect();

    let mut any_permission_limited = false;
    let mut any_degraded = false;

    let jobs: Vec<serde_json::Value> = match state
        .pve
        .probe_secondary_json::<Vec<serde_json::Value>>(
            "storage:cluster:backup_jobs",
            "/api2/json/cluster/backup",
            &req_session.upstream_auth,
        )
        .await
    {
        Ok(out) => {
            if out.is_permission_limited() {
                any_permission_limited = true;
            }
            if out.is_degraded() {
                any_degraded = true;
            }
            out.into_data_or(Vec::new())
        }
        Err(_) => Vec::new(),
    };

    let mut seen_shared: BTreeSet<String> = BTreeSet::new();
    let mut backup_storages: Vec<(String, String, bool)> = Vec::new();
    for r in &resources {
        if r.get("type").and_then(|v| v.as_str()) != Some("storage") {
            continue;
        }
        let content = r.get("content").and_then(|v| v.as_str()).unwrap_or("");
        if !content.split(',').any(|c| c.trim() == "backup") {
            continue;
        }
        let Some(node) = r.get("node").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(storage) = r.get("storage").and_then(|v| v.as_str()) else {
            continue;
        };
        let shared = get_flex_bool(r, "shared").unwrap_or(false);
        let is_pbs = r.get("plugintype").and_then(|v| v.as_str()) == Some("pbs");
        if shared && !seen_shared.insert(storage.to_string()) {
            continue;
        }
        backup_storages.push((node.to_string(), storage.to_string(), is_pbs));
    }

    let mut per_vmid: HashMap<u64, Vec<serde_json::Value>> = HashMap::new();
    for (node, storage, is_pbs) in &backup_storages {
        let path = format!(
            "/api2/json/nodes/{}/storage/{}/content?content=backup",
            encode_seg(node),
            encode_seg(storage)
        );
        let key = format!("storage:{node}:{storage}:content:backup:*");
        if let Ok(outcome) = state
            .pve
            .probe_secondary_json::<Vec<serde_json::Value>>(&key, &path, &req_session.upstream_auth)
            .await
        {
            if outcome.is_permission_limited() {
                any_permission_limited = true;
            }
            if outcome.is_degraded() {
                any_degraded = true;
            }
            for mut item in outcome.into_data_or(Vec::new()) {
                if let Some(vid) = get_flex_u64(&item, "vmid")
                    .or_else(|| extract_backup_vmid(&item).map(u64::from))
                {
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert("storage".into(), serde_json::json!(storage));
                        obj.insert("node".into(), serde_json::json!(node));
                        obj.insert("is_pbs".into(), serde_json::json!(is_pbs));
                    }
                    per_vmid.entry(vid).or_default().push(item);
                }
            }
        }
    }

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let max_age_secs = 7 * 86_400u64;

    let mut verified_count = 0usize;
    let mut unverified_count = 0usize;
    let mut stale_count = 0usize;
    let mut unprotected_count = 0usize;
    let mut guest_rows = Vec::new();

    for g in &resources {
        let gtype = g.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if gtype != "qemu" && gtype != "lxc" {
            continue;
        }
        if get_flex_bool(g, "template").unwrap_or(false) {
            continue;
        }
        let vmid = get_flex_u64(g, "vmid").unwrap_or(0);
        let name = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let node = g.get("node").and_then(|v| v.as_str()).unwrap_or("");
        let status = g.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let matched_job = jobs.iter().any(|j| guest_matches_backup_job(g, j));

        let backups = per_vmid.get(&vmid).cloned().unwrap_or_default();
        let newest = backups
            .iter()
            .max_by_key(|b| get_flex_u64(b, "ctime").unwrap_or(0));

        let (protection_state, badge_variant, newest_ctime, verify_obj, storage_name, volid) =
            match newest {
                None => {
                    if matched_job {
                        unverified_count += 1;
                        (
                            "Unverified",
                            "warn",
                            None,
                            serde_json::Value::Null,
                            None,
                            None,
                        )
                    } else {
                        unprotected_count += 1;
                        (
                            "Unprotected",
                            "err",
                            None,
                            serde_json::Value::Null,
                            None,
                            None,
                        )
                    }
                }
                Some(b) => {
                    let ctime = get_flex_u64(b, "ctime").unwrap_or(0);
                    let age = now_secs.saturating_sub(ctime);
                    let verification = b
                        .get("verification")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    let vstate = verification
                        .get("state")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let st_name = b
                        .get("storage")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let vid = b.get("volid").and_then(|v| v.as_str()).map(str::to_string);
                    if age > max_age_secs {
                        stale_count += 1;
                        (
                            "Stale > 7d",
                            "warn",
                            Some(ctime),
                            verification,
                            st_name,
                            vid,
                        )
                    } else if vstate == "ok" {
                        verified_count += 1;
                        ("Verified", "ok", Some(ctime), verification, st_name, vid)
                    } else {
                        unverified_count += 1;
                        (
                            "Unverified",
                            "warn",
                            Some(ctime),
                            verification,
                            st_name,
                            vid,
                        )
                    }
                }
            };

        guest_rows.push(serde_json::json!({
            "id": format!("{gtype}/{vmid}"),
            "vmid": vmid,
            "type": gtype,
            "name": name,
            "node": node,
            "status": status,
            "state": protection_state,
            "variant": badge_variant,
            "backup_count": backups.len(),
            "job_covered": matched_job,
            "newest_ctime": newest_ctime,
            "newest_storage": storage_name,
            "newest_volid": volid,
            "verification": verify_obj
        }));
    }

    guest_rows.sort_by_key(|r| get_flex_u64(r, "vmid").unwrap_or(0));

    let mut data_obj = serde_json::json!({
        "max_age_days": 7,
        "summary": {
            "total_guests": guest_rows.len(),
            "verified": verified_count,
            "unverified": unverified_count,
            "stale": stale_count,
            "unprotected": unprotected_count
        },
        "pbs_storages": backup_storages
            .iter()
            .filter(|(_, _, is_pbs)| *is_pbs)
            .map(|(n, s, _)| serde_json::json!({ "node": n, "storage": s }))
            .collect::<Vec<_>>(),
        "guests": guest_rows
    });
    if any_permission_limited {
        data_obj["permission_limited"] = serde_json::json!(true);
    }
    if any_degraded {
        data_obj["degraded"] = serde_json::json!(true);
    }

    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": data_obj
    }))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::routes::auth_router;
    use crate::auth::session::{CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use crate::config::{AppConfig, CliArgs};
    use crate::pve::client::PveClientOptions;
    use crate::pve::compat::detect_capabilities;
    use crate::pve::mock::{
        DEFAULT_MOCK_PASSWORD, DEFAULT_MOCK_TOKEN, MockPveCluster, MockPveState, MockVersionConfig,
    };
    use clap::Parser;
    use std::time::Duration;
    use tokio::net::TcpListener;

    struct ClusterTestHarness {
        cluster: MockPveCluster,
        pve: Arc<PveClient>,
        base_url: String,
        http: reqwest::Client,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for ClusterTestHarness {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn spawn_cluster_harness(version: MockVersionConfig) -> ClusterTestHarness {
        let mock_state = MockPveState::new_with_version(version, None);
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
        let auth_probe = UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        };
        let caps = detect_capabilities(&pve, &auth_probe).await.unwrap();
        let capabilities = Arc::new(RwLock::new(Some(caps)));
        let cfg = Arc::new(cfg);
        let auth = AuthManager::new(&cfg, Arc::clone(&pve), Arc::clone(&capabilities));
        let collector =
            ClusterCollector::new(Arc::clone(&pve), Arc::clone(&auth), Duration::from_secs(60));

        let app = Router::new()
            .merge(auth_router().with_state(Arc::clone(&auth)))
            .merge(cluster_router().with_state(ClusterState {
                cluster_id: "prod-dc1".to_string(),
                panel_port: cfg.listen.port(),
                trusted_proxies: Arc::new(cfg.trusted_proxies.clone()),
                journal: RevisionJournal::new(),
                pve: Arc::clone(&pve),
                auth,
                collector,
                capabilities,
            }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        ClusterTestHarness {
            cluster,
            pve,
            base_url: format!("http://{addr}"),
            http,
            server,
        }
    }

    async fn login_root(h: &ClusterTestHarness) -> (String, String) {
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
    async fn overview_top_n_and_bulk_guest_operations_work_end_to_end() {
        let h = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        // Overview + Top-10 CPU/RAM/IO consumers
        let ov: serde_json::Value = h
            .http
            .get(format!("{}/api/cluster/overview", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ov["data"]["quorum"]["quorate"], true);
        assert_eq!(ov["data"]["quorum"]["total_nodes"], 2);
        assert!(!ov["data"]["top_cpu"].as_array().unwrap().is_empty());
        assert!(!ov["data"]["top_mem"].as_array().unwrap().is_empty());
        assert!(
            ov["data"]["top_io"][0]["total_io_bps"].as_u64().unwrap() > 0,
            "expected live non-zero I/O bps for running guests"
        );

        // Bulk start on stopped VM 103
        let start_res: serde_json::Value = h
            .http
            .post(format!("{}/api/cluster/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "action": "start",
                "targets": [{ "id": "qemu/103" }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(start_res["data"]["succeeded"], 1);
        assert!(!start_res["data"]["upids"].as_array().unwrap().is_empty());

        // Bulk tags add & remove across VM 100 and CT 200
        let tag_add: serde_json::Value = h
            .http
            .post(format!("{}/api/cluster/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "action": "tags",
                "tag_mode": "add",
                "tags": "tier0;phase7",
                "targets": [{ "vmid": 100 }, { "vmid": 200 }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tag_add["data"]["succeeded"], 2);
        {
            let guests = h.cluster.state.guests.read().unwrap();
            let vm100 = guests.iter().find(|g| g.vmid == 100).unwrap();
            assert!(vm100.tags.contains("phase7"));
        }

        // Bulk snapshot + backup + migrate + shutdown + stop
        let snap_res: serde_json::Value = h
            .http
            .post(format!("{}/api/cluster/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "action": "snapshot",
                "snapname": "bulk_test",
                "targets": [{ "vmid": 100 }, { "vmid": 200 }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(snap_res["data"]["succeeded"], 2);

        let bkp_res: serde_json::Value = h
            .http
            .post(format!("{}/api/cluster/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "action": "backup",
                "storage": "pbs-backup",
                "mode": "snapshot",
                "compress": "zstd",
                "targets": [{ "vmid": 100 }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bkp_res["data"]["succeeded"], 1);

        let mig_res: serde_json::Value = h
            .http
            .post(format!("{}/api/cluster/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "action": "migrate",
                "target_node": "pve-02",
                "online": true,
                "targets": [{ "vmid": 100 }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mig_res["data"]["succeeded"], 1);

        let stop_res: serde_json::Value = h
            .http
            .post(format!("{}/api/cluster/bulk", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "action": "stop",
                "targets": [{ "vmid": 103 }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stop_res["data"]["succeeded"], 1);
    }

    #[tokio::test]
    async fn storage_plugin_crud_and_pve9_glusterfs_exclusion() {
        // PVE 8.4 allows glusterfs and standard plugin CRUD
        let h8 = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie8, csrf8) = login_root(&h8).await;

        let create_pbs = h8
            .http
            .post(format!("{}/api/cluster/storage", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .json(&serde_json::json!({
                "storage": "pbs-offsite",
                "type": "pbs",
                "server": "10.10.0.50",
                "datastore": "offsite",
                "username": "backup@pbs",
                "password": "super-secret-pbs-pass",
                "content": "backup",
                "shared": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_pbs.status(), 200);
        let created_text = create_pbs.text().await.unwrap();
        assert!(!created_text.contains("super-secret-pbs-pass"));
        let created_json: serde_json::Value = serde_json::from_str(&created_text).unwrap();
        let digest = created_json["data"]["digest"].as_str().unwrap().to_string();
        assert_eq!(digest.len(), 40);

        // Stale digest rejected with 409 Conflict
        let stale_put = h8
            .http
            .put(format!("{}/api/cluster/storage/pbs-offsite", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .json(&serde_json::json!({
                "content": "backup",
                "disable": true,
                "digest": "0000000000000000000000000000000000000000"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_put.status(), 409);

        // Valid digest succeeds
        let ok_put = h8
            .http
            .put(format!("{}/api/cluster/storage/pbs-offsite", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .json(&serde_json::json!({
                "content": "backup",
                "disable": true,
                "digest": digest
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_put.status(), 200);

        // Delete succeeds
        let del = h8
            .http
            .delete(format!("{}/api/cluster/storage/pbs-offsite", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .send()
            .await
            .unwrap();
        assert_eq!(del.status(), 200);

        // PVE 9.0 hides & rejects glusterfs
        let h9 = spawn_cluster_harness(MockVersionConfig {
            version: "9.0.1".into(),
            release: "9.0".into(),
            ..Default::default()
        })
        .await;
        let (cookie9, csrf9) = login_root(&h9).await;

        let list9: serde_json::Value = h9
            .http
            .get(format!("{}/api/cluster/storage", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list9["supports_glusterfs"], false);
        assert!(
            !list9["supported_types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "glusterfs")
        );

        let rej = h9
            .http
            .post(format!("{}/api/cluster/storage", h9.base_url))
            .header(reqwest::header::COOKIE, &cookie9)
            .header(CSRF_HEADER_NAME, &csrf9)
            .json(&serde_json::json!({
                "storage": "legacy-gluster",
                "type": "glusterfs",
                "server": "192.168.10.50",
                "volume": "gv0"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rej.status(), 400);
    }

    #[tokio::test]
    async fn backup_and_replication_schedules_crud_and_run_now() {
        let h = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        // Backup Job CRUD + Run Now
        let b_create = h
            .http
            .post(format!("{}/api/cluster/backup", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "id": "backup-ci-test",
                "schedule": "03:30",
                "storage": "pbs-backup",
                "vmid": "100",
                "mode": "snapshot",
                "compress": "zstd",
                "keep_last": 2,
                "keep_daily": 7,
                "enabled": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(b_create.status(), 200);
        let b_body: serde_json::Value = b_create.json().await.unwrap();
        assert_eq!(b_body["data"]["prune-backups"], "keep-last=2,keep-daily=7");

        let b_run: serde_json::Value = h
            .http
            .post(format!(
                "{}/api/cluster/backup/backup-ci-test/run",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(b_run["data"]["upid"].as_str().unwrap().starts_with("UPID:"));

        let b_del = h
            .http
            .delete(format!("{}/api/cluster/backup/backup-ci-test", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(b_del.status(), 200);

        // ZFS Replication CRUD + Run Now
        let r_create = h
            .http
            .post(format!("{}/api/cluster/replication", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "id": "101-0",
                "target": "pve-02",
                "schedule": "*/10",
                "rate": 150.0,
                "comment": "DB async replication"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_create.status(), 200);

        let r_run: serde_json::Value = h
            .http
            .post(format!("{}/api/cluster/replication/101-0/run", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            r_run["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":zfssync:")
        );

        let r_del = h
            .http
            .delete(format!("{}/api/cluster/replication/101-0", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(r_del.status(), 200);
    }

    #[tokio::test]
    async fn ha_crud_and_pve93_node_maintenance_gating() {
        // PVE 8.4 rejects HA node maintenance with 400
        let h8 = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie8, csrf8) = login_root(&h8).await;

        let res_add = h8
            .http
            .post(format!("{}/api/cluster/ha/resources", h8.base_url))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .json(&serde_json::json!({
                "sid": "ct:200",
                "state": "started",
                "group": "prefer-pve01",
                "max_restart": 2
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res_add.status(), 200);

        let maint8 = h8
            .http
            .post(format!(
                "{}/api/cluster/ha/nodes/pve-01/maintenance",
                h8.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie8)
            .header(CSRF_HEADER_NAME, &csrf8)
            .json(&serde_json::json!({ "enable": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(maint8.status(), 400);

        // PVE 9.3 supports HA Node Maintenance Mode and relocates HA guests
        let h93 = spawn_cluster_harness(MockVersionConfig {
            version: "9.3.0".into(),
            release: "9.3".into(),
            ..Default::default()
        })
        .await;
        let (cookie93, csrf93) = login_root(&h93).await;

        let maint93 = h93
            .http
            .post(format!(
                "{}/api/cluster/ha/nodes/pve-01/maintenance",
                h93.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie93)
            .header(CSRF_HEADER_NAME, &csrf93)
            .json(&serde_json::json!({ "enable": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(maint93.status(), 200);
        let body93: serde_json::Value = maint93.json().await.unwrap();
        assert_eq!(body93["data"]["maintenance"], true);
        assert!(
            body93["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":hamaintenance:")
        );
        {
            let guests = h93.cluster.state.guests.read().unwrap();
            let vm100 = guests.iter().find(|g| g.vmid == 100).unwrap();
            assert_eq!(vm100.node, "pve-02");
        }
    }

    #[tokio::test]
    async fn sdn_crud_pending_staging_and_apply() {
        let h = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        let z_res = h
            .http
            .post(format!("{}/api/cluster/sdn/zones", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "zone": "vxlanlab",
                "type": "vxlan",
                "peers": "192.168.10.11,192.168.10.12",
                "mtu": 1450
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(z_res.status(), 200);

        let v_res = h
            .http
            .post(format!("{}/api/cluster/sdn/vnets", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "vnet": "labnet",
                "zone": "vxlanlab",
                "tag": 10042,
                "alias": "Lab Overlay"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(v_res.status(), 200);

        let s_res = h
            .http
            .post(format!(
                "{}/api/cluster/sdn/vnets/labnet/subnets",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "subnet": "10.42.0.0/24",
                "gateway": "10.42.0.1",
                "snat": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(s_res.status(), 200);

        // Before Apply: has_pending is true
        let before: serde_json::Value = h
            .http
            .get(format!("{}/api/cluster/sdn", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(before["data"]["has_pending"], true);
        assert!(before["data"]["pending_count"].as_u64().unwrap() >= 3);

        // PUT /api/cluster/sdn commits pending changes and returns UPID
        let apply_res: serde_json::Value = h
            .http
            .put(format!("{}/api/cluster/sdn", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            apply_res["data"]["upid"]
                .as_str()
                .unwrap()
                .contains(":reloadnetworkall:")
        );

        let after: serde_json::Value = h
            .http
            .get(format!("{}/api/cluster/sdn", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after["data"]["has_pending"], false);
        assert_eq!(after["data"]["pending_count"], 0);
    }

    #[tokio::test]
    async fn firewall_anti_lockout_guard_blocks_overrides_and_allows_after_rule() {
        let h = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        // 1. Attempting to enable cluster firewall without an allow rule for 127.0.0.1 MUST fail with 409 FIREWALL_LOCKOUT_RISK
        let blocked = h
            .http
            .put(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), 409);
        let blocked_json: serde_json::Value = blocked.json().await.unwrap();
        assert_eq!(blocked_json["error"]["code"], "FIREWALL_LOCKOUT_RISK");
        assert_eq!(blocked_json["error"]["details"]["client_ip"], "127.0.0.1");
        assert_eq!(
            blocked_json["error"]["details"]["override_field"],
            "force_override"
        );
        assert!(blocked_json["error"]["details"]["suggested_rule"].is_object());

        // Verify firewall stayed disabled
        let opts_after_block: serde_json::Value = h
            .http
            .get(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(opts_after_block["data"]["enable"], 0);

        // 2. Explicit force_override=true succeeds
        let overridden = h
            .http
            .put(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "force_override": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(overridden.status(), 200);
        let ov_json: serde_json::Value = overridden.json().await.unwrap();
        assert_eq!(ov_json["override_used"], true);
        assert_eq!(ov_json["data"]["enable"], 1);

        // 3. Disable, add IPSet entry + enable rule referencing +mgmt-admins, then enable WITHOUT override
        let _ = h
            .http
            .put(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "enable": false }))
            .send()
            .await
            .unwrap();

        let add_ipset_entry = h
            .http
            .post(format!(
                "{}/api/cluster/firewall/ipset/mgmt-admins/entries",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "cidr": "127.0.0.1/32",
                "comment": "Local operator loopback"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(add_ipset_entry.status(), 200);

        // Enable rule pos 1 (+mgmt-admins)
        let en_rule = h
            .http
            .put(format!("{}/api/cluster/firewall/rules/1", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "enable": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(en_rule.status(), 200);

        let clean_enable = h
            .http
            .put(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "force_override": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(clean_enable.status(), 200);
        let clean_json: serde_json::Value = clean_enable.json().await.unwrap();
        assert_eq!(clean_json["override_used"], false);

        // 4. Node firewall Anti-Lockout Guard blocks unknown client_ip unless overridden
        let node_blocked = h
            .http
            .put(format!("{}/api/nodes/pve-01/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "client_ip": "198.51.100.77"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(node_blocked.status(), 409);
        let nb_json: serde_json::Value = node_blocked.json().await.unwrap();
        assert_eq!(nb_json["error"]["code"], "FIREWALL_LOCKOUT_RISK");
        assert_eq!(nb_json["error"]["details"]["scope"], "node");
    }

    #[tokio::test]
    async fn rbac_one_time_api_token_secret_notifications_gating_and_csrf() {
        let h = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        // Unauthenticated request -> 401
        let unauth = h
            .http
            .get(format!("{}/api/access/users", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        // Mutating request without CSRF -> 403 CSRF_INVALID
        let no_csrf = h
            .http
            .post(format!("{}/api/access/groups", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .json(&serde_json::json!({ "groupid": "secops" }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403);

        // Create User -> Create API Token -> verify one-time secret works & never leaks on GET
        let u_create = h
            .http
            .post(format!("{}/api/access/users", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "userid": "ci-bot@pve",
                "password": "initial-bot-password",
                "email": "ci@prod.local"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(u_create.status(), 200);
        assert!(
            !u_create
                .text()
                .await
                .unwrap()
                .contains("initial-bot-password")
        );

        let tok_create: serde_json::Value = h
            .http
            .post(format!(
                "{}/api/access/users/ci-bot@pve/tokens/deploy",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "comment": "Deploy pipeline",
                "privsep": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let one_time_secret = tok_create["data"]["value"].as_str().unwrap().to_string();
        assert!(one_time_secret.len() >= 32);

        // Verify the issued token actually authenticates against upstream mock PVE
        let issued_auth = UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken=ci-bot@pve!deploy={one_time_secret}"),
        };
        let ver: serde_json::Value = h
            .pve
            .get_json("/api2/json/version", &issued_auth)
            .await
            .unwrap();
        assert_eq!(ver["release"], "8.4");

        // Subsequent GET /tokens and GET /users/{u}/tokens MUST NOT contain the secret
        let all_tokens_text = h
            .http
            .get(format!("{}/api/access/tokens", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!all_tokens_text.contains(&one_time_secret));
        assert!(all_tokens_text.contains("ci-bot@pve!deploy"));

        let user_tokens_text = h
            .http
            .get(format!("{}/api/access/users/ci-bot@pve/tokens", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!user_tokens_text.contains(&one_time_secret));

        // Revoking token invalidates upstream auth
        let del_tok = h
            .http
            .delete(format!(
                "{}/api/access/users/ci-bot@pve/tokens/deploy",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_tok.status(), 200);
        assert!(
            h.pve
                .get_json::<serde_json::Value>("/api2/json/version", &issued_auth)
                .await
                .is_err()
        );

        // Pool + Role + ACL + Realm + 2FA CRUD
        assert_eq!(
            h.http
                .post(format!("{}/api/pools", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({ "poolid": "qa-pool", "comment": "QA" }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            h.http
                .post(format!("{}/api/access/roles", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({ "roleid": "BackupOps", "privs": "VM.Audit,VM.Backup" }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            h.http
                .put(format!("{}/api/access/acl", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({
                    "path": "/pool/qa-pool",
                    "users": "ci-bot@pve",
                    "roles": "BackupOps",
                    "propagate": true
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // Notifications on PVE 8.4: Gotify/Webhook CRUD with secret scrubbing + Test
        let gotify_res = h
            .http
            .post(format!(
                "{}/api/cluster/notifications/endpoints/gotify",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "name": "pager-gotify",
                "server": "https://gotify.example.com",
                "token": "top-secret-gotify-token"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(gotify_res.status(), 200);
        assert!(
            !gotify_res
                .text()
                .await
                .unwrap()
                .contains("top-secret-gotify-token")
        );

        let test_send = h
            .http
            .post(format!(
                "{}/api/cluster/notifications/targets/pager-gotify/test",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(test_send.status(), 200);

        // PVE 7.4 gates Notifications API cleanly
        let h7 = spawn_cluster_harness(MockVersionConfig {
            version: "7.4-19".into(),
            release: "7.4".into(),
            has_notifications: false,
            ..Default::default()
        })
        .await;
        let (cookie7, csrf7) = login_root(&h7).await;
        let n7: serde_json::Value = h7
            .http
            .get(format!("{}/api/cluster/notifications", h7.base_url))
            .header(reqwest::header::COOKIE, &cookie7)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(n7["data"]["supported"], false);

        let n7_post = h7
            .http
            .post(format!(
                "{}/api/cluster/notifications/endpoints/smtp",
                h7.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie7)
            .header(CSRF_HEADER_NAME, &csrf7)
            .json(&serde_json::json!({ "name": "blocked", "server": "smtp.local" }))
            .send()
            .await
            .unwrap();
        assert_eq!(n7_post.status(), 400);
    }

    #[tokio::test]
    async fn stage9_anti_lockout_spoofing_port8007_ipv6_ipset_cidr_digest_and_secret_scrubbing() {
        let h = spawn_cluster_harness(MockVersionConfig::default()).await;
        let (cookie, csrf) = login_root(&h).await;

        // 1. Add HTTPS-only & SSH-only rules for 127.0.0.1 — port 8007 is NOT open -> must STILL block (409)!
        assert_eq!(
            h.http
                .post(format!("{}/api/cluster/firewall/rules", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({
                    "type": "in",
                    "action": "ACCEPT",
                    "source": "127.0.0.1/32",
                    "macro": "HTTPS",
                    "enable": true
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            h.http
                .post(format!("{}/api/cluster/firewall/rules", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({
                    "type": "in",
                    "action": "ACCEPT",
                    "source": "127.0.0.1/32",
                    "proto": "tcp",
                    "dport": "22",
                    "enable": true
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        let fw_opts: serde_json::Value = h
            .http
            .get(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let fw_digest = fw_opts["data"]["digest"].as_str().unwrap();

        // Attempt to enable with only HTTPS (443) + SSH (22) -> 409 FIREWALL_LOCKOUT_RISK
        let block_8007 = h
            .http
            .put(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "digest": fw_digest
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(block_8007.status(), 409);

        // Attempt to spoof client_ip to an allowed IP while actual peer 127.0.0.1 is NOT allowed on 8007 -> 409
        assert_eq!(
            h.http
                .post(format!("{}/api/cluster/firewall/rules", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({
                    "type": "in",
                    "action": "ACCEPT",
                    "source": "203.0.113.5/32",
                    "proto": "tcp",
                    "dport": "8006,8007",
                    "enable": true
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let spoof_resp = h
            .http
            .put(format!("{}/api/cluster/firewall/options", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "enable": true,
                "policy_in": "DROP",
                "client_ip": "203.0.113.5",
                "digest": fw_digest
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            spoof_resp.status(),
            409,
            "spoofed client_ip must NOT bypass lockout check for actual peer IP"
        );

        // IPv4-mapped IPv6 ::ffff:127.0.0.1 canonicalizes to match 127.0.0.0/8
        let mapped_ip: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(ip_matches_cidr_or_ip(
            mapped_ip.to_canonical(),
            "127.0.0.0/8"
        ));

        // 2. IPSet CIDR entry POST -> PUT -> DELETE with percent-encoded slash (%2F)
        assert_eq!(
            h.http
                .post(format!("{}/api/cluster/firewall/ipset", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({ "name": "stage9set", "comment": "audit" }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            h.http
                .post(format!(
                    "{}/api/cluster/firewall/ipset/stage9set/entries",
                    h.base_url
                ))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({ "cidr": "198.51.100.77/32", "comment": "initial" }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let put_cidr = h
            .http
            .put(format!(
                "{}/api/cluster/firewall/ipset/stage9set/entries/198.51.100.77%2F32",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "comment": "updated", "nomatch": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_cidr.status(), 200);
        let del_cidr = h
            .http
            .delete(format!(
                "{}/api/cluster/firewall/ipset/stage9set/entries/198.51.100.77%2F32",
                h.base_url
            ))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(del_cidr.status(), 200);

        // 3. Stale digest enforcement -> 409 on Backup, HA, Firewall rule, Notification endpoint
        let stale = "0".repeat(40);
        let backups: serde_json::Value = h
            .http
            .get(format!("{}/api/cluster/backup", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let bkp_id = backups["data"][0]["id"].as_str().unwrap();
        let bkp_conflict = h
            .http
            .put(format!("{}/api/cluster/backup/{bkp_id}", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "schedule": "03:00", "digest": stale }))
            .send()
            .await
            .unwrap();
        assert_eq!(bkp_conflict.status(), 409);

        let fw_conflict = h
            .http
            .put(format!("{}/api/cluster/firewall/rules/0", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({ "comment": "stale", "digest": stale }))
            .send()
            .await
            .unwrap();
        assert_eq!(fw_conflict.status(), 409);

        // 4. Secret scrubbing across ACME plugins, LDAP/OIDC realms, and Webhook headers
        assert_eq!(
            h.http
                .post(format!("{}/api/cluster/acme/plugins", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({
                    "id": "cf-audit",
                    "type": "dns",
                    "api": "cf",
                    "data": "CF_Token=super-secret-cf-token"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let acme_get = h
            .http
            .get(format!("{}/api/cluster/acme", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!acme_get.contains("super-secret-cf-token"));

        assert_eq!(
            h.http
                .post(format!("{}/api/access/domains", h.base_url))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({
                    "realm": "ldap-audit",
                    "type": "ldap",
                    "server1": "ldap.local",
                    "base_dn": "dc=local",
                    "bind_pw": "super-secret-ldap-pw"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let realms_get = h
            .http
            .get(format!("{}/api/access/domains", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!realms_get.contains("super-secret-ldap-pw"));

        assert_eq!(
            h.http
                .post(format!(
                    "{}/api/cluster/notifications/endpoints/webhook",
                    h.base_url
                ))
                .header(reqwest::header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .json(&serde_json::json!({
                    "name": "wh-audit",
                    "url": "https://hooks.local/pve",
                    "secret": "wh-secret-999",
                    "header": "Authorization: Bearer bearer-secret-999"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let notif_get = h
            .http
            .get(format!("{}/api/cluster/notifications", h.base_url))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!notif_get.contains("wh-secret-999"));
        assert!(!notif_get.contains("bearer-secret-999"));
    }
}
