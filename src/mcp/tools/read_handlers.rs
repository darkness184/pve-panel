//! Stage M1: Read-Only & Inspection MCP Tool Handlers (11 tools + shared Fleet/Advisor builders).

use super::{
    encode_seg, is_truthy_json, opt_bool, opt_str, opt_u32, req_str, req_vmid, require_scope,
    resolve_guest_location,
};
use crate::error::sanitize_json_value;
use crate::mcp::tokens::McpScope;
use crate::mcp::{McpCallerContext, McpServer, ToolCallError, now_unix_secs};
use crate::pve::blueprints::export_live_guest_iac_redacted;
use crate::pve::client::UpstreamAuth;
use crate::pve::collector::derive_quorum_status;
use crate::pve::firewall_sim::SimulateFirewallRawRequest;
use crate::pve::fleet::{ClusterRuntime, ClusterSource};
use crate::pve::sensors::resolve_node_sensors;
use crate::pve::serde_flex::{get_flex_bool, get_flex_f64, get_flex_u64};
use crate::routes::cluster::simulate_firewall_for_mcp;
use crate::security::validate_strict_identifier;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(super) async fn tool_cluster_overview(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "cluster_overview")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let caps = server.effective_capabilities(&rt, &auth).await;

    let status: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/status", &auth)
        .await
        .unwrap_or_default();
    let resources: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/resources", &auth)
        .await?;

    let qstatus = derive_quorum_status(&status, &resources);
    let cluster_name = qstatus.cluster_name.unwrap_or_else(|| rt.name.clone());
    let quorate = qstatus.quorate;

    let mut total_nodes = 0u64;
    let mut online_nodes = 0u64;
    let mut total_maxcpu = 0u64;
    let mut weighted_cpu = 0.0f64;
    let mut mem_used = 0u64;
    let mut mem_total = 0u64;
    let mut disk_used = 0u64;
    let mut disk_total = 0u64;
    let mut seen_shared = HashSet::new();
    let mut running_vms = 0u64;
    let mut total_vms = 0u64;
    let mut running_cts = 0u64;
    let mut total_cts = 0u64;
    let mut templates = 0u64;
    let mut nodes = Vec::new();
    let mut guests = Vec::new();

    for res in &resources {
        match res.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "node" => {
                total_nodes += 1;
                if res.get("status").and_then(|v| v.as_str()) == Some("online") {
                    online_nodes += 1;
                }
                let mc = get_flex_u64(res, "maxcpu").unwrap_or(0);
                let cpu = get_flex_f64(res, "cpu").unwrap_or(0.0);
                total_maxcpu += mc;
                weighted_cpu += cpu * (mc as f64);
                mem_used += get_flex_u64(res, "mem").unwrap_or(0);
                mem_total += get_flex_u64(res, "maxmem").unwrap_or(0);
                nodes.push(res.clone());
            }
            "storage" => {
                let shared = get_flex_bool(res, "shared").unwrap_or(false);
                let st_name = res.get("storage").and_then(|v| v.as_str()).unwrap_or("");
                if shared && !seen_shared.insert(st_name.to_string()) {
                    continue;
                }
                disk_used += get_flex_u64(res, "disk").unwrap_or(0);
                disk_total += get_flex_u64(res, "maxdisk").unwrap_or(0);
            }
            rtype @ ("qemu" | "lxc") => {
                if get_flex_bool(res, "template").unwrap_or(false) {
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
                let mem = get_flex_u64(res, "mem").unwrap_or(0);
                let maxmem = get_flex_u64(res, "maxmem").unwrap_or(0);
                let io = get_flex_u64(res, "diskread").unwrap_or(0)
                    + get_flex_u64(res, "diskwrite").unwrap_or(0)
                    + get_flex_u64(res, "netin").unwrap_or(0)
                    + get_flex_u64(res, "netout").unwrap_or(0);
                guests.push(serde_json::json!({
                    "type": rtype,
                    "vmid": get_flex_u64(res, "vmid").unwrap_or(0),
                    "name": res.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "node": res.get("node").and_then(|v| v.as_str()).unwrap_or(""),
                    "status": st,
                    "cpu": cpu,
                    "mem": mem,
                    "maxmem": maxmem,
                    "total_io_bps": io
                }));
            }
            _ => {}
        }
    }

    let mut top_cpu = guests.clone();
    top_cpu.sort_by(|a, b| {
        b["cpu"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["cpu"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    top_cpu.truncate(10);

    let mut top_mem = guests.clone();
    top_mem.sort_by(|a, b| b["mem"].as_u64().cmp(&a["mem"].as_u64()));
    top_mem.truncate(10);

    let mut top_io = guests;
    top_io.sort_by(|a, b| b["total_io_bps"].as_u64().cmp(&a["total_io_bps"].as_u64()));
    top_io.truncate(10);

    let is_mock_cluster = rt.source == ClusterSource::Mock;
    let single_node_cluster = total_nodes == 1;
    let sensors_ts = now_unix_secs();
    for node_entry in &mut nodes {
        if let Some(node_name) = node_entry.get("node").and_then(|v| v.as_str()) {
            let snap =
                resolve_node_sensors(node_name, is_mock_cluster, single_node_cluster, sensors_ts);
            if snap.available
                && let Some(obj) = node_entry.as_object_mut()
            {
                obj.insert(
                    "sensors".to_string(),
                    serde_json::to_value(snap).unwrap_or(serde_json::Value::Null),
                );
            }
        }
    }

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "quorum": {
            "cluster_name": cluster_name,
            "quorate": quorate,
            "standalone": qstatus.standalone,
            "label": qstatus.label,
            "variant": qstatus.variant,
            "total_nodes": total_nodes,
            "online_nodes": online_nodes
        },
        "totals": {
            "cpu_ratio": if total_maxcpu > 0 { weighted_cpu / (total_maxcpu as f64) } else { 0.0 },
            "maxcpu": total_maxcpu,
            "mem_used": mem_used,
            "mem_total": mem_total,
            "mem_ratio": if mem_total > 0 { mem_used as f64 / mem_total as f64 } else { 0.0 },
            "disk_used": disk_used,
            "disk_total": disk_total,
            "disk_ratio": if disk_total > 0 { disk_used as f64 / disk_total as f64 } else { 0.0 },
            "running_vms": running_vms,
            "total_vms": total_vms,
            "running_cts": running_cts,
            "total_cts": total_cts,
            "templates": templates
        },
        "nodes": nodes,
        "top_cpu": top_cpu,
        "top_mem": top_mem,
        "top_io": top_io,
        "capabilities": {
            "pve_version": caps.version.raw_version,
            "has_sdn": caps.has_sdn,
            "has_ceph": caps.has_ceph,
            "has_ha": caps.has_ha,
            "supports_download_url": caps.supports_download_url,
            "supports_notifications_api": caps.supports_notifications_api,
            "supports_ha_node_maintenance": caps.supports_ha_node_maintenance
        }
    }))
}

pub async fn build_fleet_clusters_payload(
    server: &McpServer,
    caller: &McpCallerContext,
) -> serde_json::Value {
    let mut clusters = Vec::new();
    for rt in server.fleet.all_clusters() {
        if !caller.is_cluster_allowed(&rt.id) {
            continue;
        }
        let mut online = false;
        let mut quorate = false;
        let mut standalone = false;
        let mut node_count = 0usize;
        let mut guest_count = 0usize;
        let mut pve_version: Option<String> = rt
            .capabilities
            .read()
            .await
            .as_ref()
            .map(|c| c.version.raw_version.clone());

        if let Ok(auth) = server.resolve_upstream_auth(&rt) {
            if pve_version.is_none() {
                let caps = server.effective_capabilities(&rt, &auth).await;
                pve_version = Some(caps.version.raw_version);
            }
            if let Ok(resources) = rt
                .pve
                .get_json::<Vec<serde_json::Value>>("/api2/json/cluster/resources", &auth)
                .await
            {
                let status = rt
                    .pve
                    .get_json::<Vec<serde_json::Value>>("/api2/json/cluster/status", &auth)
                    .await
                    .unwrap_or_default();
                let qs = derive_quorum_status(&status, &resources);
                online = true;
                quorate = qs.quorate;
                standalone = qs.standalone;
                node_count = resources
                    .iter()
                    .filter(|r| r.get("type").and_then(|v| v.as_str()) == Some("node"))
                    .count();
                guest_count = resources
                    .iter()
                    .filter(|r| {
                        matches!(r.get("type").and_then(|v| v.as_str()), Some("qemu" | "lxc"))
                            && !get_flex_bool(r, "template").unwrap_or(false)
                    })
                    .count();
            }
        }

        let caps_summary = rt.capabilities.read().await.as_ref().map(|c| {
            serde_json::json!({
                "pve_version": c.version.raw_version,
                "has_sdn": c.has_sdn,
                "has_ceph": c.has_ceph,
                "has_ha": c.has_ha,
                "supports_download_url": c.supports_download_url,
                "supports_notifications_api": c.supports_notifications_api
            })
        });

        clusters.push(serde_json::json!({
            "id": rt.id,
            "name": rt.name,
            "source": rt.source,
            "is_default": rt.id == server.fleet.default_cluster_id(),
            "online": online,
            "quorate": quorate,
            "standalone": standalone,
            "pve_version": pve_version,
            "node_count": node_count,
            "guest_count": guest_count,
            "failover": rt.pve.failover_state(),
            "capabilities": caps_summary
        }));
    }

    serde_json::json!({
        "default_cluster_id": server.fleet.default_cluster_id(),
        "count": clusters.len(),
        "clusters": clusters
    })
}

pub(super) async fn tool_list_fleet_clusters(
    server: &McpServer,
    caller: &McpCallerContext,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "list_fleet_clusters")?;
    Ok(build_fleet_clusters_payload(server, caller).await)
}

pub async fn build_cluster_advisor_report(
    server: &McpServer,
    rt: &ClusterRuntime,
    auth: &UpstreamAuth,
    include_placement: bool,
) -> Result<serde_json::Value, ToolCallError> {
    let resources: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/resources", auth)
        .await?;
    let backup_jobs: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/backup", auth)
        .await
        .unwrap_or_default();

    let mem_warn_pct = f64::from(server.config.advisor_mem_warn_pct);
    let storage_warn_pct = f64::from(server.config.advisor_storage_warn_pct);
    let snap_age_days = u64::from(server.config.advisor_snapshot_age_days);
    let now = now_unix_secs();

    let mut findings: Vec<serde_json::Value> = Vec::new();
    let mut node_maxmem: BTreeMap<String, u64> = BTreeMap::new();
    let mut node_alloc_mem: BTreeMap<String, u64> = BTreeMap::new();
    let mut node_cpu_ratio: BTreeMap<String, f64> = BTreeMap::new();
    let mut node_mem_used: BTreeMap<String, u64> = BTreeMap::new();
    let mut online_nodes: Vec<String> = Vec::new();
    let mut backup_storages: Vec<(String, String)> = Vec::new();
    let mut seen_shared = HashSet::new();
    let mut guests: Vec<(String, String, u32, String, String)> = Vec::new();

    for r in &resources {
        match r.get("type").and_then(|v| v.as_str()).unwrap_or("") {
            "node" => {
                if let Some(n) = r.get("node").and_then(|v| v.as_str()) {
                    node_maxmem.insert(
                        n.to_string(),
                        r.get("maxmem").and_then(|v| v.as_u64()).unwrap_or(0),
                    );
                    node_mem_used.insert(
                        n.to_string(),
                        r.get("mem").and_then(|v| v.as_u64()).unwrap_or(0),
                    );
                    node_cpu_ratio.insert(
                        n.to_string(),
                        r.get("cpu").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    );
                    if r.get("status").and_then(|v| v.as_str()) == Some("online") {
                        online_nodes.push(n.to_string());
                    }
                }
            }
            "storage" => {
                let st_name = r.get("storage").and_then(|v| v.as_str()).unwrap_or("");
                let node_name = r.get("node").and_then(|v| v.as_str()).unwrap_or("");
                let shared = r.get("shared").and_then(|v| v.as_u64()).unwrap_or(0) == 1;
                if shared && !seen_shared.insert(st_name.to_string()) {
                    continue;
                }
                let used = r.get("disk").and_then(|v| v.as_u64()).unwrap_or(0);
                let total = r.get("maxdisk").and_then(|v| v.as_u64()).unwrap_or(0);
                if total > 0 {
                    let pct = (used as f64 / total as f64) * 100.0;
                    if pct >= storage_warn_pct {
                        let sev = if pct >= 95.0 { "critical" } else { "warning" };
                        findings.push(serde_json::json!({
                            "severity": sev,
                            "rule": "storage_capacity",
                            "resource": format!("storage/{node_name}/{st_name}"),
                            "message": format!("Storage '{st_name}' on {node_name} is at {:.1}% capacity (threshold {storage_warn_pct}%)", pct),
                            "remediation": "Prune old backups/snapshots, expand pool, or move disks via storage_overview"
                        }));
                    }
                }
                let content = r.get("content").and_then(|v| v.as_str()).unwrap_or("");
                if content
                    .split(',')
                    .any(|c| c.trim().eq_ignore_ascii_case("backup"))
                    && !node_name.is_empty()
                    && !st_name.is_empty()
                {
                    backup_storages.push((node_name.to_string(), st_name.to_string()));
                }
            }
            gtype @ ("qemu" | "lxc") => {
                if r.get("template").and_then(|v| v.as_u64()).unwrap_or(0) == 1 {
                    continue;
                }
                let node = r.get("node").and_then(|v| v.as_str()).unwrap_or("");
                let vmid = r.get("vmid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let status = r
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("stopped");
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if status == "running" {
                    let alloc = r.get("maxmem").and_then(|v| v.as_u64()).unwrap_or(0);
                    *node_alloc_mem.entry(node.to_string()).or_insert(0) += alloc;
                }
                guests.push((
                    node.to_string(),
                    gtype.to_string(),
                    vmid,
                    status.to_string(),
                    name.to_string(),
                ));
            }
            _ => {}
        }
    }

    // Rule 1: Memory Overcommit
    for (node, total) in &node_maxmem {
        if *total == 0 {
            continue;
        }
        let alloc = node_alloc_mem.get(node).copied().unwrap_or(0);
        let pct = (alloc as f64 / *total as f64) * 100.0;
        if pct >= mem_warn_pct {
            let sev = if pct > 100.0 { "critical" } else { "warning" };
            findings.push(serde_json::json!({
                "severity": sev,
                "rule": "memory_overcommit",
                "resource": format!("node/{node}"),
                "message": format!("Node '{node}' running guests allocate {:.1}% of physical RAM (threshold {mem_warn_pct}%)", pct),
                "remediation": "Migrate workloads via clone_or_migrate_guest or reduce guest memory allocation"
            }));
        }
    }

    // Collect backed up VMIDs from storages + active backup jobs
    let mut backed_up_vmids: BTreeSet<u32> = BTreeSet::new();
    for (node, storage) in &backup_storages {
        let path = format!(
            "/api2/json/nodes/{}/storage/{}/content?content=backup",
            encode_seg(node),
            encode_seg(storage)
        );
        let key = format!("storage:{node}:{storage}:content:backup:*");
        if let Ok(outcome) = rt
            .pve
            .probe_secondary_json::<Vec<serde_json::Value>>(&key, &path, auth)
            .await
        {
            for v in &outcome.into_data_or(Vec::new()) {
                if let Some(id) = extract_backup_vmid(v) {
                    backed_up_vmids.insert(id);
                }
            }
        }
    }
    let job_covered_vmids = collect_job_covered_vmids(&backup_jobs, &resources);

    // Rules 2, 3, 4: Unprotected running guests, Aged CoW Snapshots, QEMU Guest Agent mismatch
    for (node, gtype, vmid, status, name) in &guests {
        if status == "running"
            && !backed_up_vmids.contains(vmid)
            && !job_covered_vmids.contains(vmid)
        {
            findings.push(serde_json::json!({
                "severity": "warning",
                "rule": "unprotected_guest",
                "resource": format!("{gtype}/{vmid}"),
                "message": format!("Running guest {gtype}/{vmid} ({name}) has no recent backup and no matching enabled backup job"),
                "remediation": "Run trigger_backup or add guest to a scheduled /cluster/backup job"
            }));
        }
        let enc_n = encode_seg(node);
        if let Ok(snaps) = rt
            .pve
            .get_json::<Vec<serde_json::Value>>(
                &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/snapshot"),
                auth,
            )
            .await
        {
            for s in &snaps {
                let sname = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if sname.is_empty() || sname == "current" {
                    continue;
                }
                let stime = s.get("snaptime").and_then(|v| v.as_u64()).unwrap_or(now);
                let age_days = now.saturating_sub(stime) / 86_400;
                if age_days >= snap_age_days {
                    let sev = if age_days >= 30 {
                        "critical"
                    } else {
                        "warning"
                    };
                    findings.push(serde_json::json!({
                        "severity": sev,
                        "rule": "aged_snapshot",
                        "resource": format!("{gtype}/{vmid}@{sname}"),
                        "message": format!("Snapshot '{sname}' on {gtype}/{vmid} ({name}) is {age_days} days old (threshold {snap_age_days}d)"),
                        "remediation": "Review and remove stale snapshot via manage_snapshots (dry_run=true first)"
                    }));
                }
            }
        }
    }

    // Rule 5: Enterprise repo enabled without active subscription
    for node in &online_nodes {
        let enc_n = encode_seg(node);
        let apt_path = format!("/api2/json/nodes/{enc_n}/apt/repositories");
        let sub_path = format!("/api2/json/nodes/{enc_n}/subscription");
        let (apt_res, sub_res) = tokio::join!(
            rt.pve.get_json::<serde_json::Value>(&apt_path, auth),
            rt.pve.get_json::<serde_json::Value>(&sub_path, auth)
        );
        let sub_active = sub_res
            .ok()
            .and_then(|v| {
                v.get("status")
                    .and_then(|s| s.as_str())
                    .map(|s| s.eq_ignore_ascii_case("active"))
            })
            .unwrap_or(false);
        if !sub_active
            && let Ok(apt_val) = apt_res
            && has_enabled_enterprise_repo(&apt_val)
        {
            findings.push(serde_json::json!({
                "severity": "warning",
                "rule": "enterprise_repo_without_subscription",
                "resource": format!("node/{node}"),
                "message": format!("Node '{node}' has enterprise.proxmox.com repository enabled without an active subscription"),
                "remediation": "Switch to pve-no-subscription in Node -> APT / Updates or attach a valid subscription"
            }));
        }
    }

    let mut out = serde_json::json!({
        "cluster_id": rt.id,
        "thresholds": {
            "memory_warn_pct": server.config.advisor_mem_warn_pct,
            "storage_warn_pct": server.config.advisor_storage_warn_pct,
            "snapshot_age_days": server.config.advisor_snapshot_age_days
        },
        "finding_count": findings.len(),
        "findings": findings
    });

    if include_placement {
        let mut scores: Vec<serde_json::Value> = node_maxmem
            .iter()
            .map(|(node, &maxm)| {
                let used = node_mem_used.get(node).copied().unwrap_or(0);
                let free_ratio = if maxm > 0 {
                    1.0 - (used as f64 / maxm as f64)
                } else {
                    0.0
                };
                let cpu_free = (1.0 - node_cpu_ratio.get(node).copied().unwrap_or(0.0)).max(0.0);
                let score = ((free_ratio * 0.65 + cpu_free * 0.35) * 100.0).round();
                serde_json::json!({
                    "node": node,
                    "placement_score": score,
                    "mem_free_bytes": maxm.saturating_sub(used),
                    "cpu_ratio": node_cpu_ratio.get(node).copied().unwrap_or(0.0)
                })
            })
            .collect();
        scores.sort_by(|a, b| {
            b["placement_score"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["placement_score"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out["node_placement_scores"] = serde_json::Value::Array(scores);
    }

    Ok(out)
}

pub(super) async fn tool_advisor_findings(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "advisor_findings")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let include_placement = opt_bool(args, "include_placement", false)?;
    build_cluster_advisor_report(server, &rt, &auth, include_placement).await
}

pub(super) async fn tool_list_guests(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "list_guests")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let resources: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/resources?type=vm", &auth)
        .await?;

    let node_f = opt_str(args, "node");
    let gtype_f = opt_str(args, "guest_type");
    let status_f = opt_str(args, "status");
    let tag_f = opt_str(args, "tag").map(|s| s.to_ascii_lowercase());
    let pool_f = opt_str(args, "pool");
    let search_f = opt_str(args, "search").map(|s| s.to_ascii_lowercase());
    let include_templates = opt_bool(args, "include_templates", true)?;

    let guests: Vec<serde_json::Value> = resources
        .into_iter()
        .filter(|r| {
            let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if rtype != "qemu" && rtype != "lxc" {
                return false;
            }
            if !include_templates && r.get("template").and_then(|v| v.as_u64()).unwrap_or(0) == 1 {
                return false;
            }
            if let Some(n) = node_f
                && r.get("node").and_then(|v| v.as_str()) != Some(n)
            {
                return false;
            }
            if let Some(gt) = gtype_f
                && rtype != gt
            {
                return false;
            }
            if let Some(st) = status_f
                && r.get("status").and_then(|v| v.as_str()) != Some(st)
            {
                return false;
            }
            if let Some(p) = pool_f
                && r.get("pool").and_then(|v| v.as_str()) != Some(p)
            {
                return false;
            }
            if let Some(ref tag) = tag_f {
                let raw_tags = r
                    .get("tags")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !raw_tags
                    .split([';', ',', ' '])
                    .any(|t| t.trim() == tag.as_str())
                {
                    return false;
                }
            }
            if let Some(ref q) = search_f {
                let name = r
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let vmid_s = r
                    .get("vmid")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.to_string())
                    .unwrap_or_default();
                if !name.contains(q.as_str()) && !vmid_s.contains(q.as_str()) {
                    return false;
                }
            }
            true
        })
        .collect();

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "count": guests.len(),
        "guests": guests
    }))
}

pub(super) async fn tool_inspect_guest(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "inspect_guest")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;
    let (node, gtype, _) = resolve_guest_location(
        &rt,
        &auth,
        vmid,
        opt_str(args, "node"),
        opt_str(args, "guest_type"),
    )
    .await?;
    let enc_n = encode_seg(&node);
    let status_path = format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/status/current");
    let cfg_path = format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/config");
    let pending_path = format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/pending");
    let iface_path = if gtype == "qemu" {
        format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/network-get-interfaces")
    } else {
        format!("/api2/json/nodes/{enc_n}/lxc/{vmid}/interfaces")
    };
    let rrd_path = format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/rrddata?timeframe=hour");

    let rrd_key = format!("rrd:/api2/json/nodes/{enc_n}/{gtype}/{vmid}/rrddata:hour");
    let (status_res, cfg_res, pending_res, iface_res, rrd_res) = tokio::join!(
        rt.pve.get_json::<serde_json::Value>(&status_path, &auth),
        rt.pve.get_json::<serde_json::Value>(&cfg_path, &auth),
        rt.pve
            .get_json::<Vec<serde_json::Value>>(&pending_path, &auth),
        rt.pve.get_json::<serde_json::Value>(&iface_path, &auth),
        rt.pve
            .probe_secondary_json::<Vec<serde_json::Value>>(&rrd_key, &rrd_path, &auth)
    );

    let status = status_res?;
    let config = sanitize_json_value(cfg_res?);
    let pending = pending_res.unwrap_or_default();
    let protection = is_truthy_json(config.get("protection"));
    let digest = config
        .get("digest")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let interfaces = iface_res.ok().map(sanitize_json_value);
    let rrd_latest = rrd_res
        .ok()
        .map(|out| out.into_data_or(Vec::new()))
        .and_then(|mut arr| arr.pop());

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "node": node,
        "guest_type": gtype,
        "vmid": vmid,
        "protection": protection,
        "digest": digest,
        "status": status,
        "config": config,
        "pending": pending,
        "interfaces": interfaces,
        "rrd_latest": rrd_latest,
        "untrusted_guest_output": true
    }))
}

pub(super) async fn tool_export_guest_iac(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "export_guest_iac")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;
    let (node, gtype, _) = resolve_guest_location(
        &rt,
        &auth,
        vmid,
        opt_str(args, "node"),
        opt_str(args, "guest_type"),
    )
    .await?;
    let format = opt_str(args, "format").unwrap_or("all");
    if !matches!(
        format,
        "cli" | "terraform" | "ansible" | "cloud_init" | "all"
    ) {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!(
                "invalid format '{format}': expected cli, terraform, ansible, cloud_init, or all"
            ),
        ));
    }

    // reveal_secrets is hard-forced to false inside export_live_guest_iac_redacted
    let bundle = export_live_guest_iac_redacted(&rt.pve, &auth, &node, &gtype, vmid).await?;
    let payload = if format == "all" {
        serde_json::json!({
            "cluster_id": rt.id,
            "node": node,
            "guest_type": gtype,
            "vmid": vmid,
            "secrets_redacted": true,
            "bundle": bundle
        })
    } else {
        serde_json::json!({
            "cluster_id": rt.id,
            "node": node,
            "guest_type": gtype,
            "vmid": vmid,
            "format": format,
            "secrets_redacted": true,
            "code": bundle.get(format).cloned().unwrap_or(serde_json::Value::Null)
        })
    };
    Ok(payload)
}

pub(super) async fn tool_audit_backup_status(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "audit_backup_status")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let max_age_days = u64::from(opt_u32(args, "max_age_days")?.unwrap_or(7).clamp(1, 365));
    let max_age_secs = max_age_days * 86_400;
    let now = now_unix_secs();

    let resources: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/resources", &auth)
        .await?;
    let jobs: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/backup", &auth)
        .await
        .unwrap_or_default();
    let job_covered = collect_job_covered_vmids(&jobs, &resources);

    let mut seen_shared = HashSet::new();
    let mut backup_volumes: BTreeMap<u32, Vec<serde_json::Value>> = BTreeMap::new();
    for r in &resources {
        if r.get("type").and_then(|v| v.as_str()) != Some("storage") {
            continue;
        }
        let content = r.get("content").and_then(|v| v.as_str()).unwrap_or("");
        if !content
            .split(',')
            .any(|c| c.trim().eq_ignore_ascii_case("backup"))
        {
            continue;
        }
        let Some(node) = r.get("node").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(st) = r.get("storage").and_then(|v| v.as_str()) else {
            continue;
        };
        let shared = get_flex_bool(r, "shared").unwrap_or(false);
        if shared && !seen_shared.insert(st.to_string()) {
            continue;
        }
        let path = format!(
            "/api2/json/nodes/{}/storage/{}/content?content=backup",
            encode_seg(node),
            encode_seg(st)
        );
        let key = format!("storage:{node}:{st}:content:backup:*");
        if let Ok(outcome) = rt
            .pve
            .probe_secondary_json::<Vec<serde_json::Value>>(&key, &path, &auth)
            .await
        {
            for v in outcome.into_data_or(Vec::new()) {
                if let Some(vmid) = extract_backup_vmid(&v) {
                    backup_volumes.entry(vmid).or_default().push(v);
                }
            }
        }
    }

    let mut guest_rows = Vec::new();
    let mut counts = BTreeMap::from([
        ("Verified", 0usize),
        ("Unverified", 0usize),
        ("Stale", 0usize),
        ("Unprotected", 0usize),
    ]);

    for r in &resources {
        let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if (rtype != "qemu" && rtype != "lxc")
            || r.get("template").and_then(|v| v.as_u64()).unwrap_or(0) == 1
        {
            continue;
        }
        let vmid = r.get("vmid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let vols = backup_volumes.get(&vmid);
        let newest = vols.and_then(|list| {
            list.iter()
                .max_by_key(|v| v.get("ctime").and_then(|c| c.as_u64()).unwrap_or(0))
        });

        let (posture, count_key, latest_ctime, verify_state) = match newest {
            None => {
                if job_covered.contains(&vmid) {
                    ("Unverified".to_string(), "Unverified", None, None)
                } else {
                    ("Unprotected".to_string(), "Unprotected", None, None)
                }
            }
            Some(vol) => {
                let ctime = vol.get("ctime").and_then(|c| c.as_u64()).unwrap_or(0);
                let age = now.saturating_sub(ctime);
                let vstate = vol
                    .get("verification")
                    .and_then(|v| v.get("state"))
                    .and_then(|s| s.as_str())
                    .map(str::to_string);
                if age > max_age_secs {
                    (
                        format!("Stale > {max_age_days}d"),
                        "Stale",
                        Some(ctime),
                        vstate,
                    )
                } else if vstate.as_deref() == Some("ok") {
                    ("Verified".to_string(), "Verified", Some(ctime), vstate)
                } else {
                    ("Unverified".to_string(), "Unverified", Some(ctime), vstate)
                }
            }
        };
        *counts.entry(count_key).or_insert(0) += 1;

        guest_rows.push(serde_json::json!({
            "vmid": vmid,
            "guest_type": rtype,
            "name": r.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            "node": r.get("node").and_then(|v| v.as_str()).unwrap_or(""),
            "status": r.get("status").and_then(|v| v.as_str()).unwrap_or(""),
            "posture": posture,
            "backup_count": vols.map(|v| v.len()).unwrap_or(0),
            "latest_backup_ctime": latest_ctime,
            "pbs_verify_state": verify_state,
            "covered_by_job": job_covered.contains(&vmid)
        }));
    }

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "max_age_days": max_age_days,
        "summary": counts,
        "scheduled_job_count": jobs.len(),
        "guests": guest_rows
    }))
}

pub(super) async fn tool_storage_overview(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "storage_overview")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let resources: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/resources", &auth)
        .await?;

    let node_f = opt_str(args, "node");
    if let Some(n) = node_f {
        validate_strict_identifier(n, "node")?;
    }
    let storage_f = opt_str(args, "storage");
    if let Some(s) = storage_f {
        validate_strict_identifier(s, "storage")?;
    }

    let storages: Vec<serde_json::Value> = resources
        .iter()
        .filter(|r| {
            r.get("type").and_then(|v| v.as_str()) == Some("storage")
                && node_f.is_none_or(|n| r.get("node").and_then(|v| v.as_str()) == Some(n))
                && storage_f.is_none_or(|s| r.get("storage").and_then(|v| v.as_str()) == Some(s))
        })
        .cloned()
        .collect();

    let content_listing = if let (Some(node), Some(storage)) = (node_f, storage_f) {
        let mut path = format!(
            "/api2/json/nodes/{}/storage/{}/content",
            encode_seg(node),
            encode_seg(storage)
        );
        if let Some(cf) = opt_str(args, "content") {
            validate_strict_identifier(cf, "content")?;
            path.push_str(&format!("?content={}", encode_seg(cf)));
        }
        Some(
            rt.pve
                .get_json::<Vec<serde_json::Value>>(&path, &auth)
                .await?,
        )
    } else {
        None
    };

    let mut unused_disks = Vec::new();
    if opt_bool(args, "detect_unused_disks", true)? {
        for r in &resources {
            let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if rtype != "qemu" && rtype != "lxc" {
                continue;
            }
            let (Some(n), Some(vmid)) = (
                r.get("node").and_then(|v| v.as_str()),
                r.get("vmid").and_then(|v| v.as_u64()),
            ) else {
                continue;
            };
            if node_f.is_some_and(|nf| nf != n) {
                continue;
            }
            if let Ok(cfg) = rt
                .pve
                .get_json::<serde_json::Value>(
                    &format!("/api2/json/nodes/{}/{rtype}/{vmid}/config", encode_seg(n)),
                    &auth,
                )
                .await
                && let Some(obj) = cfg.as_object()
            {
                for (k, v) in obj {
                    if k.starts_with("unused") {
                        unused_disks.push(serde_json::json!({
                            "node": n,
                            "guest_type": rtype,
                            "vmid": vmid,
                            "key": k,
                            "volume": v
                        }));
                    }
                }
            }
        }
    }

    let templates = if let Some(q) = opt_str(args, "template_search") {
        let target_node = node_f
            .map(str::to_string)
            .or_else(|| {
                resources
                    .iter()
                    .find(|r| r.get("type").and_then(|v| v.as_str()) == Some("node"))
                    .and_then(|r| r.get("node").and_then(|v| v.as_str()).map(str::to_string))
            })
            .unwrap_or_else(|| "pve-01".to_string());
        let q_lower = q.to_ascii_lowercase();
        let all: Vec<serde_json::Value> = rt
            .pve
            .get_json(
                &format!("/api2/json/nodes/{}/aplinfo", encode_seg(&target_node)),
                &auth,
            )
            .await
            .unwrap_or_default();
        Some(
            all.into_iter()
                .filter(|t| {
                    let s = t.to_string().to_ascii_lowercase();
                    s.contains(&q_lower)
                })
                .take(25)
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "storages": storages,
        "content": content_listing,
        "unused_disks": unused_disks,
        "templates": templates
    }))
}

pub(super) async fn tool_simulate_firewall_packet(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "simulate_firewall_packet")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;

    let raw_req: SimulateFirewallRawRequest =
        serde_json::from_value(args.clone()).map_err(|e| {
            ToolCallError::new("BAD_REQUEST", format!("invalid packet tracer input: {e}"))
        })?;
    let result =
        simulate_firewall_for_mcp(&rt.id, server.config.listen.port(), &rt.pve, &auth, raw_req)
            .await?;
    Ok(result)
}

pub(super) async fn tool_node_apt_or_network_status(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "node_apt_or_network_status")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let node = req_str(args, "node")?;
    validate_strict_identifier(node, "node")?;
    let enc = encode_seg(node);
    let status_p = format!("/api2/json/nodes/{enc}/status");
    let svc_p = format!("/api2/json/nodes/{enc}/services");
    let net_p = format!("/api2/json/nodes/{enc}/network");
    let apt_repos_p = format!("/api2/json/nodes/{enc}/apt/repositories");
    let apt_pkgs_p = format!("/api2/json/nodes/{enc}/apt/update");
    let disks_p = format!("/api2/json/nodes/{enc}/disks/list");
    let zfs_p = format!("/api2/json/nodes/{enc}/disks/zfs");
    let ceph_p = format!("/api2/json/nodes/{enc}/ceph/status");

    let (status_r, svc_r, net_r, apt_repos_r, apt_pkgs_r, disks_r, zfs_r, ceph_r) = tokio::join!(
        rt.pve.get_json::<serde_json::Value>(&status_p, &auth),
        rt.pve.get_json::<Vec<serde_json::Value>>(&svc_p, &auth),
        rt.pve
            .proxy_pve_request(reqwest::Method::GET, &net_p, None, Vec::new(), &auth),
        rt.pve.get_json::<serde_json::Value>(&apt_repos_p, &auth),
        rt.pve
            .get_json::<Vec<serde_json::Value>>(&apt_pkgs_p, &auth),
        rt.pve.get_json::<Vec<serde_json::Value>>(&disks_p, &auth),
        rt.pve.get_json::<Vec<serde_json::Value>>(&zfs_p, &auth),
        rt.pve.get_json::<serde_json::Value>(&ceph_p, &auth)
    );

    let status = status_r?;
    let net_env = net_r.unwrap_or_else(|_| serde_json::json!({}));
    let interfaces = net_env
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let net_digest = interfaces
        .iter()
        .find_map(|i| i.get("digest").and_then(|d| d.as_str()))
        .map(str::to_string);
    let pending_diff = net_env
        .get("changes")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "node": node,
        "status": status,
        "services": svc_r.unwrap_or_default(),
        "network": {
            "interfaces": interfaces,
            "digest": net_digest,
            "has_pending": !pending_diff.trim().is_empty(),
            "pending_diff": pending_diff
        },
        "apt": {
            "repositories": apt_repos_r.ok(),
            "upgradable_packages": apt_pkgs_r.unwrap_or_default()
        },
        "storage_health": {
            "disks": disks_r.unwrap_or_default(),
            "zfs_pools": zfs_r.unwrap_or_default(),
            "ceph": ceph_r.ok()
        }
    }))
}

pub(super) async fn tool_panel_doctor_and_meta(
    server: &McpServer,
    caller: &McpCallerContext,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Read, "panel_doctor_and_meta")?;
    let mut cluster_reports = Vec::new();
    for rt in server.fleet.all_clusters() {
        if !caller.is_cluster_allowed(&rt.id) {
            continue;
        }
        let caps = if let Some(c) = rt.capabilities.read().await.clone() {
            Some(c)
        } else if let Ok(auth) = server.resolve_upstream_auth(&rt) {
            Some(server.effective_capabilities(&rt, &auth).await)
        } else {
            None
        };
        cluster_reports.push(serde_json::json!({
            "id": rt.id,
            "name": rt.name,
            "source": rt.source,
            "failover_nodes": rt.pve.urls().len(),
            "capabilities": caps.map(|c| serde_json::json!({
                "pve_version": c.version.raw_version,
                "rrd_v2_timeframes": c.rrd_v2_timeframes,
                "has_sdn": c.has_sdn,
                "has_ceph": c.has_ceph,
                "has_ha": c.has_ha,
                "supports_download_url": c.supports_download_url,
                "supports_oci_registry_pull": c.supports_oci_registry_pull,
                "supports_hardware_mappings": c.supports_hardware_mappings,
                "supports_notifications_api": c.supports_notifications_api,
                "supports_ha_node_maintenance": c.supports_ha_node_maintenance,
                "supports_glusterfs": c.supports_glusterfs
            }))
        }));
    }

    let filter_fn = |cid: &str| caller.is_cluster_allowed(cid);
    let doctor_report = crate::doctor::build_live_diagnostics(
        &server.config,
        &server.fleet,
        &server.tokens,
        &server.updater,
        server.tls_mode,
        Some(&filter_fn),
    )
    .await;
    let doctor_json = crate::doctor::diagnostics_to_redacted_json(&doctor_report)?;

    let payload = serde_json::json!({
        "panel": {
            "name": "pve-panel",
            "version": env!("CARGO_PKG_VERSION"),
            "brand_title": server.config.brand_title,
            "target_os": std::env::consts::OS,
            "target_arch": std::env::consts::ARCH,
            "in_container": doctor_report.in_container,
            "config_schema_version": doctor_report.config_schema_version
        },
        "security_profile": {
            "profile_label": server.config.profile_label(),
            "public_mode": server.config.public_mode,
            "tls_enabled": server.tls_mode.is_enabled(),
            "tls_mode": server.tls_mode.as_str(),
            "tls_cert_days_remaining": doctor_report.tls_cert_days_remaining,
            "require_tfa": server.config.require_tfa,
            "auth_mode": server.auth.mode.as_str(),
            "mock_pve": server.config.mock_pve
        },
        "mcp_tokens_summary": doctor_report.mcp_tokens_summary,
        "update_status": doctor_report.update_status,
        "diagnostics": doctor_json,
        "clusters": cluster_reports,
        "openapi": {
            "path": "/api/openapi.json",
            "openapi": "3.1.0",
            "status": "live"
        }
    });
    Ok(crate::doctor::redact_diagnostics_value(payload))
}

fn extract_backup_vmid(item: &serde_json::Value) -> Option<u32> {
    if let Some(id) = item.get("vmid").and_then(|v| v.as_u64()) {
        return u32::try_from(id).ok();
    }
    if let Some(s) = item.get("vmid").and_then(|v| v.as_str())
        && let Ok(id) = s.trim().parse::<u32>()
    {
        return Some(id);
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

fn collect_job_covered_vmids(
    jobs: &[serde_json::Value],
    resources: &[serde_json::Value],
) -> BTreeSet<u32> {
    let mut covered = BTreeSet::new();
    let all_guests: Vec<(u32, Option<&str>)> = resources
        .iter()
        .filter(|r| {
            matches!(r.get("type").and_then(|v| v.as_str()), Some("qemu" | "lxc"))
                && r.get("template").and_then(|v| v.as_u64()).unwrap_or(0) == 0
        })
        .filter_map(|r| {
            let id = r.get("vmid").and_then(|v| v.as_u64()).map(|n| n as u32)?;
            let pool = r.get("pool").and_then(|v| v.as_str());
            Some((id, pool))
        })
        .collect();

    for job in jobs {
        let enabled = job
            .get("enabled")
            .map(|v| is_truthy_json(Some(v)))
            .unwrap_or(true);
        if !enabled {
            continue;
        }
        let mode = job
            .get("selection_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("include");
        match mode {
            "all" => {
                for (id, _) in &all_guests {
                    covered.insert(*id);
                }
            }
            "pool" => {
                if let Some(p) = job.get("pool").and_then(|v| v.as_str()) {
                    for (id, gp) in &all_guests {
                        if *gp == Some(p) {
                            covered.insert(*id);
                        }
                    }
                }
            }
            "exclude" => {
                let excl: BTreeSet<u32> = job
                    .get("exclude")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .split([',', ';', ' '])
                    .filter_map(|s| s.trim().parse::<u32>().ok())
                    .collect();
                for (id, _) in &all_guests {
                    if !excl.contains(id) {
                        covered.insert(*id);
                    }
                }
            }
            _ => {
                if let Some(list) = job.get("vmid").and_then(|v| v.as_str()) {
                    for tok in list.split([',', ';', ' ']) {
                        if let Ok(id) = tok.trim().parse::<u32>() {
                            covered.insert(id);
                        }
                    }
                }
            }
        }
    }
    covered
}

fn has_enabled_enterprise_repo(apt_data: &serde_json::Value) -> bool {
    let Some(files) = apt_data.get("files").and_then(|v| v.as_array()) else {
        return false;
    };
    for file in files {
        let Some(repos) = file.get("repositories").and_then(|v| v.as_array()) else {
            continue;
        };
        for repo in repos {
            let enabled = repo
                .get("Enabled")
                .map(|v| is_truthy_json(Some(v)))
                .unwrap_or(true);
            if !enabled {
                continue;
            }
            if let Some(uris) = repo.get("URIs").and_then(|v| v.as_array())
                && uris.iter().any(|u| {
                    u.as_str()
                        .is_some_and(|s| s.to_ascii_lowercase().contains("enterprise.proxmox.com"))
                })
            {
                return true;
            }
        }
    }
    false
}
