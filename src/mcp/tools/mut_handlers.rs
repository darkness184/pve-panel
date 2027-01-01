//! Stage M1: Lifecycle, Provisioning, QGA, Snapshot, Time-Machine, Backup, Template,
//! Firewall, Node Network, Hardware Mapping & Task MCP Tool Handlers (17 tools).

use super::{
    build_dry_run_preview, encode_seg, is_dry_run_default_true, is_truthy_json,
    map_upstream_capability_error, opt_bool, opt_bool_opt, opt_str, opt_u32, req_str, req_vmid,
    require_scope, resolve_guest_location, send_pve_form, validate_digest, verify_confirm_token,
};
use crate::error::sanitize_json_value;
use crate::mcp::tokens::McpScope;
use crate::mcp::{McpCallerContext, McpServer, ToolCallError};
use crate::pve::client::UpstreamAuth;
use crate::pve::fleet::ClusterRuntime;
use crate::pve::journal::{
    RecordParams, extract_node_network_map, fetch_firewall_rules_snapshot,
    fetch_guest_effective_snapshot, firewall_cluster_target, firewall_guest_target,
    firewall_node_target, guest_target, node_network_target, parse_journal_target_for_mcp,
    restore_revision_for_mcp,
};
use crate::routes::cluster::{
    check_firewall_lockout_for_mcp, check_firewall_lockout_with_candidate_rule_for_mcp,
};
use crate::security::{validate_strict_identifier, validate_vmid};
use percent_encoding::percent_decode_str;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

// =============================================================================
// #3 remote_migrate_guest (admin, Always dry_run + confirm_token)
// =============================================================================

pub(super) async fn tool_remote_migrate_guest(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Admin, "remote_migrate_guest")?;
    let src_rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let target_cid = req_str(args, "target_cluster_id")?;
    let dst_rt = server.resolve_cluster(caller, Some(target_cid))?;
    if src_rt.id == dst_rt.id {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "target_cluster_id must differ from source cluster_id; use clone_or_migrate_guest for intra-cluster migration",
        ));
    }
    let src_auth = server.resolve_upstream_auth(&src_rt)?;
    let dst_auth = server.resolve_upstream_auth(&dst_rt)?;

    let vmid = req_vmid(args)?;
    let (node, gtype, guest_row) = resolve_guest_location(
        &src_rt,
        &src_auth,
        vmid,
        opt_str(args, "node"),
        opt_str(args, "guest_type"),
    )
    .await?;
    let target_node = req_str(args, "target_node")?;
    let target_storage = req_str(args, "target_storage")?;
    let target_bridge = req_str(args, "target_bridge")?;
    validate_strict_identifier(target_node, "target_node")?;
    validate_strict_identifier(target_storage, "target_storage")?;
    validate_strict_identifier(target_bridge, "target_bridge")?;
    let online = opt_bool(args, "online", true)?;
    let delete_source = opt_bool(args, "delete_source", false)?;

    let enc_n = encode_seg(&node);
    let cfg: serde_json::Value = src_rt
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/config"),
            &src_auth,
        )
        .await?;
    if delete_source && is_truthy_json(cfg.get("protection")) {
        return Err(ToolCallError::new(
            "CONFLICT",
            format!(
                "Guest {gtype}/{vmid} has protection=1; cannot remote_migrate with delete_source=true"
            ),
        ));
    }

    // Verify target node exists on target cluster
    let dst_resources: Vec<serde_json::Value> = dst_rt
        .pve
        .get_json("/api2/json/cluster/resources", &dst_auth)
        .await?;
    if !dst_resources.iter().any(|r| {
        r.get("type").and_then(|v| v.as_str()) == Some("node")
            && r.get("node").and_then(|v| v.as_str()) == Some(target_node)
    }) {
        return Err(ToolCallError::new(
            "NOT_FOUND",
            format!(
                "Target node '{target_node}' not found in cluster '{}'",
                dst_rt.id
            ),
        ));
    }

    if is_dry_run_default_true(args)? {
        let mut warnings = Vec::new();
        if delete_source {
            warnings.push(
                "delete_source=true will remove the guest from the source cluster after migration"
                    .to_string(),
            );
        }
        return build_dry_run_preview(
            server,
            caller,
            "remote_migrate_guest",
            args,
            &src_rt.id,
            serde_json::json!({
                "summary": format!(
                    "Remote migrate {gtype}/{vmid} ({}) from {}:{} to {}:{} (storage={}, bridge={}, online={online}, delete_source={delete_source})",
                    guest_row.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    src_rt.id,
                    node,
                    dst_rt.id,
                    target_node,
                    target_storage,
                    target_bridge
                ),
                "target": format!("{gtype}/{vmid}"),
                "source_cluster": src_rt.id,
                "target_cluster": dst_rt.id,
                "warnings": warnings
            }),
        );
    }

    verify_confirm_token(server, caller, "remote_migrate_guest", args, &src_rt.id)?;

    let target_vmid = opt_u32(args, "target_vmid")?;
    let bwlimit = opt_u32(args, "bwlimit")?.map(u64::from);
    let actor = caller.actor_label();
    let journal = server.fleet.journal();
    let result = crate::pve::fleet::execute_fleet_remote_migrate(
        crate::pve::fleet::RemoteMigrateExecParams {
            source_cluster: &src_rt,
            source_auth: &src_auth,
            target_cluster: &dst_rt,
            target_auth: &dst_auth,
            source_node: &node,
            guest_type: &gtype,
            vmid,
            target_node,
            target_storage,
            target_bridge,
            target_vmid,
            online,
            delete_source,
            bwlimit,
            actor: &actor,
            journal: &journal,
        },
    )
    .await
    .map_err(|e| map_upstream_capability_error(e, "cross-cluster remote_migrate"))?;

    Ok(serde_json::json!({
        "dry_run": false,
        "cluster_id": src_rt.id,
        "target_cluster_id": dst_rt.id,
        "target_node": target_node,
        "vmid": vmid,
        "target_vmid": result.get("target_vmid").cloned().unwrap_or_else(|| serde_json::json!(vmid)),
        "guest_type": gtype,
        "delete_source": delete_source,
        "upid": result.get("upid").cloned().unwrap_or(serde_json::Value::Null)
    }))
}

// =============================================================================
// #7 guest_power (operator; dry_run + confirm_token on stop & reset)
// =============================================================================

pub(super) async fn tool_guest_power(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Operator, "guest_power")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;
    let action = req_str(args, "action")?.to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "start" | "shutdown" | "stop" | "reboot" | "reset" | "suspend" | "resume"
    ) {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid power action '{action}'"),
        ));
    }

    let (node, gtype, guest_row) = resolve_guest_location(
        &rt,
        &auth,
        vmid,
        opt_str(args, "node"),
        opt_str(args, "guest_type"),
    )
    .await?;
    let force = opt_bool(args, "force", false)?;
    let requires_confirm = action == "reset" || action == "stop" || force;
    let explicit_dry_run = opt_bool_opt(args, "dry_run")?;

    if (requires_confirm && is_dry_run_default_true(args)?) || explicit_dry_run == Some(true) {
        let impact = serde_json::json!({
            "summary": format!(
                "Execute power action '{action}' on {gtype}/{vmid} ({}) on node {node}",
                guest_row.get("name").and_then(|v| v.as_str()).unwrap_or("")
            ),
            "target": format!("{gtype}/{vmid}"),
            "current_status": guest_row.get("status").cloned().unwrap_or(serde_json::Value::Null),
            "warnings": if requires_confirm {
                vec![format!("'{action}' forces abrupt power transition and may cause unsaved data loss")]
            } else {
                Vec::<String>::new()
            }
        });
        return build_dry_run_preview(server, caller, "guest_power", args, &rt.id, impact);
    }

    if requires_confirm {
        verify_confirm_token(server, caller, "guest_power", args, &rt.id)?;
    }

    let enc_n = encode_seg(&node);
    let upid = send_pve_form(
        &rt,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/status/{action}"),
        &[],
        &auth,
    )
    .await?;
    rt.collector.notify_wake();
    Ok(serde_json::json!({
        "dry_run": false,
        "cluster_id": rt.id,
        "node": node,
        "guest_type": gtype,
        "vmid": vmid,
        "action": action,
        "upid": upid
    }))
}

// =============================================================================
// #8 clone_or_migrate_guest (operator)
// =============================================================================

pub(super) async fn tool_clone_or_migrate_guest(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Operator, "clone_or_migrate_guest")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;
    let op = req_str(args, "operation")?.to_ascii_lowercase();
    let (node, gtype, guest_row) = resolve_guest_location(
        &rt,
        &auth,
        vmid,
        opt_str(args, "node"),
        opt_str(args, "guest_type"),
    )
    .await?;
    let enc_n = encode_seg(&node);

    match op.as_str() {
        "clone" => {
            let newid = match opt_u32(args, "newid")? {
                Some(id) => {
                    validate_vmid(id)?;
                    id
                }
                None => allocate_next_vmid(&rt, &auth).await?,
            };
            let full = opt_bool(args, "full", true)?;
            let mut form = vec![
                ("newid".into(), newid.to_string()),
                ("full".into(), if full { "1" } else { "0" }.into()),
            ];
            if let Some(name) = opt_str(args, "name") {
                validate_dns_or_guest_name(name, "name")?;
                form.push((
                    if gtype == "qemu" { "name" } else { "hostname" }.into(),
                    name.to_string(),
                ));
            }
            if let Some(st) = opt_str(args, "storage") {
                validate_strict_identifier(st, "storage")?;
                form.push(("storage".into(), st.to_string()));
            }
            if let Some(tn) = opt_str(args, "target_node") {
                validate_strict_identifier(tn, "target_node")?;
                form.push(("target".into(), tn.to_string()));
            }
            let upid = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/clone"),
                &form,
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "operation": "clone",
                "source_vmid": vmid,
                "newid": newid,
                "node": node,
                "guest_type": gtype,
                "upid": upid
            }))
        }
        "migrate" => {
            let target_node = req_str(args, "target_node")?;
            validate_strict_identifier(target_node, "target_node")?;
            if target_node == node {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    format!("Guest {gtype}/{vmid} is already on node '{node}'"),
                ));
            }
            let online = opt_bool(args, "online", true)?;

            // Compute What-If node capacity preview
            let resources: Vec<serde_json::Value> = rt
                .pve
                .get_json("/api2/json/cluster/resources", &auth)
                .await
                .unwrap_or_default();
            let target_row = resources.iter().find(|r| {
                r.get("type").and_then(|v| v.as_str()) == Some("node")
                    && r.get("node").and_then(|v| v.as_str()) == Some(target_node)
            });
            let guest_mem = guest_row
                .get("maxmem")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let what_if = target_row.map(|tr| {
                let t_mem = tr.get("mem").and_then(|v| v.as_u64()).unwrap_or(0);
                let t_max = tr.get("maxmem").and_then(|v| v.as_u64()).unwrap_or(1);
                let projected_pct =
                    ((t_mem.saturating_add(guest_mem)) as f64 / t_max as f64) * 100.0;
                serde_json::json!({
                    "target_node": target_node,
                    "projected_mem_pct": (projected_pct * 10.0).round() / 10.0
                })
            });

            let mut form = vec![("target".into(), target_node.to_string())];
            if gtype == "qemu" {
                form.push(("online".into(), if online { "1" } else { "0" }.into()));
            } else {
                form.push(("restart".into(), if online { "1" } else { "0" }.into()));
            }
            let upid = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/migrate"),
                &form,
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "operation": "migrate",
                "vmid": vmid,
                "from_node": node,
                "target_node": target_node,
                "guest_type": gtype,
                "what_if": what_if,
                "upid": upid
            }))
        }
        other => Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid operation '{other}': expected 'clone' or 'migrate'"),
        )),
    }
}

// =============================================================================
// #9 delete_guest (admin, Always dry_run + confirm_token, honors protection=1)
// =============================================================================

pub(super) async fn tool_delete_guest(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Admin, "delete_guest")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;
    let (node, gtype, guest_row) = resolve_guest_location(
        &rt,
        &auth,
        vmid,
        opt_str(args, "node"),
        opt_str(args, "guest_type"),
    )
    .await?;
    let enc_n = encode_seg(&node);

    let cfg: serde_json::Value = rt
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/config"),
            &auth,
        )
        .await?;
    if is_truthy_json(cfg.get("protection")) {
        return Err(ToolCallError::new(
            "CONFLICT",
            format!(
                "Guest {gtype}/{vmid} is protected (protection=1); disable protection before deleting"
            ),
        ));
    }

    let purge = opt_bool(args, "purge", true)?;
    let destroy_unreferenced = opt_bool(args, "destroy_unreferenced_disks", true)?;
    let status = guest_row
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("stopped");

    if is_dry_run_default_true(args)? {
        let mut warnings = Vec::new();
        if status == "running" {
            warnings.push(
                "Guest is currently running; Proxmox VE requires stopping it before deletion"
                    .to_string(),
            );
        }
        return build_dry_run_preview(
            server,
            caller,
            "delete_guest",
            args,
            &rt.id,
            serde_json::json!({
                "summary": format!(
                    "Permanently destroy {gtype}/{vmid} ({}) on node {node} (purge={purge}, destroy_unreferenced_disks={destroy_unreferenced})",
                    guest_row.get("name").and_then(|v| v.as_str()).unwrap_or("")
                ),
                "target": format!("{gtype}/{vmid}"),
                "status": status,
                "warnings": warnings
            }),
        );
    }

    verify_confirm_token(server, caller, "delete_guest", args, &rt.id)?;

    let mut path = format!(
        "/api2/json/nodes/{enc_n}/{gtype}/{vmid}?purge={}",
        if purge { 1 } else { 0 }
    );
    if destroy_unreferenced {
        path.push_str("&destroy-unreferenced-disks=1");
    }
    let upid = send_pve_form(&rt, reqwest::Method::DELETE, &path, &[], &auth).await?;
    rt.collector.notify_wake();
    Ok(serde_json::json!({
        "dry_run": false,
        "cluster_id": rt.id,
        "node": node,
        "guest_type": gtype,
        "vmid": vmid,
        "deleted": true,
        "upid": upid
    }))
}

// =============================================================================
// #10 update_guest_resources (operator; dry_run + confirm_token on delete/detach)
// =============================================================================

pub(super) async fn tool_update_guest_resources(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Operator, "update_guest_resources")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;
    let digest = req_str(args, "digest")?;
    validate_digest(digest)?;

    let (node, gtype, _) = resolve_guest_location(
        &rt,
        &auth,
        vmid,
        opt_str(args, "node"),
        opt_str(args, "guest_type"),
    )
    .await?;
    let enc_n = encode_seg(&node);

    let (before_map, current_digest, raw_cfg, _) =
        fetch_guest_effective_snapshot(&rt.pve, &auth, &node, &gtype, vmid).await?;
    if current_digest.as_deref() != Some(digest) {
        return Err(ToolCallError::new(
            "CONFLICT",
            "Configuration digest mismatch; call inspect_guest to refresh digest and retry",
        ));
    }

    let delete_str = opt_str(args, "delete").unwrap_or("");
    let delete_keys: Vec<&str> = delete_str
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut touches_privileged_config = false;
    for dk in &delete_keys {
        validate_guest_config_key(dk)?;
        let dk_lower = dk.to_ascii_lowercase();
        if is_forbidden_host_escape_key(&dk_lower) {
            return Err(ToolCallError::new(
                "FORBIDDEN",
                format!(
                    "guest config key '{dk}' (arbitrary host command/LXC hook) cannot be modified via MCP"
                ),
            ));
        }
        if is_privileged_guest_config_key(&dk_lower) {
            touches_privileged_config = true;
        }
    }
    if !delete_keys.is_empty() && is_truthy_json(raw_cfg.get("protection")) {
        return Err(ToolCallError::new(
            "CONFLICT",
            format!(
                "Guest {gtype}/{vmid} has protection=1; disable protection before detaching or deleting devices/config keys"
            ),
        ));
    }

    let changes_obj = match args.get("changes") {
        None | Some(serde_json::Value::Null) => serde_json::Map::new(),
        Some(serde_json::Value::Object(map)) => map.clone(),
        Some(_) => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                "field 'changes' must be a JSON object",
            ));
        }
    };
    if changes_obj.is_empty() && delete_keys.is_empty() {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "Provide at least one key in 'changes' or 'delete'",
        ));
    }

    for (k, v) in &changes_obj {
        let k_lower = k.to_ascii_lowercase();
        if matches!(
            k_lower.as_str(),
            "digest" | "delete" | "revert" | "skiplock" | "force"
        ) {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!(
                    "reserved control field '{k}' is not permitted inside 'changes'; use top-level fields instead"
                ),
            ));
        }
        validate_guest_config_key(k)?;
        if is_forbidden_host_escape_key(&k_lower) {
            return Err(ToolCallError::new(
                "FORBIDDEN",
                format!(
                    "guest config key '{k}' (arbitrary host command/LXC hook) cannot be modified via MCP"
                ),
            ));
        }
        if is_privileged_guest_config_key(&k_lower) {
            touches_privileged_config = true;
        }
        if let Some(s) = v.as_str() {
            if s.contains('\0') {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    format!("field 'changes.{k}' cannot contain NUL bytes"),
                ));
            }
            if k_lower != "description" && (s.contains('\r') || s.contains('\n')) {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    format!("field 'changes.{k}' cannot contain newline characters"),
                ));
            }
            if (k_lower == "rootfs" || k_lower.starts_with("mp"))
                && (s.trim_start().starts_with('/') || s.contains(".."))
            {
                return Err(ToolCallError::new(
                    "FORBIDDEN",
                    format!(
                        "guest config key '{k}' host bind-mount path cannot be configured via MCP; use '<storage>:<volume>' syntax"
                    ),
                ));
            }
        }
    }

    if touches_privileged_config {
        require_scope(
            caller,
            McpScope::Admin,
            "update_guest_resources:privileged_config",
        )?;
    }

    if let Some(ssh) = changes_obj.get("sshkeys").and_then(|v| v.as_str()) {
        let decoded_ssh = percent_decode_str(ssh).decode_utf8_lossy();
        let ssh_upper = ssh.to_ascii_uppercase();
        let decoded_upper = decoded_ssh.to_ascii_uppercase();
        if ssh_upper.contains("PRIVATE KEY")
            || decoded_upper.contains("PRIVATE KEY")
            || ssh_upper.contains("-----BEGIN")
            || decoded_upper.contains("-----BEGIN")
        {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                "Refusing to store a PEM private key in sshkeys",
            ));
        }
    }

    let requires_confirm = !delete_keys.is_empty() || touches_privileged_config;
    let explicit_dry = opt_bool_opt(args, "dry_run")?;
    if (requires_confirm && is_dry_run_default_true(args)?) || explicit_dry == Some(true) {
        return build_dry_run_preview(
            server,
            caller,
            "update_guest_resources",
            args,
            &rt.id,
            serde_json::json!({
                "summary": format!("Update {gtype}/{vmid} config on {node} (delete={delete_str})"),
                "target": format!("{gtype}/{vmid}"),
                "delete_keys": delete_keys,
                "change_keys": changes_obj.keys().collect::<Vec<_>>(),
                "warnings": if requires_confirm {
                    vec!["Detaching disks/devices or modifying protection/passthrough hardware cannot be undone without a backup".to_string()]
                } else {
                    Vec::<String>::new()
                }
            }),
        );
    }

    if requires_confirm {
        verify_confirm_token(server, caller, "update_guest_resources", args, &rt.id)?;
    }

    let mut payload = serde_json::Map::new();
    payload.insert(
        "digest".into(),
        serde_json::Value::String(digest.to_string()),
    );
    for (k, v) in changes_obj {
        if k != "digest" {
            payload.insert(k, v);
        }
    }
    if !delete_keys.is_empty() {
        payload.insert("delete".into(), serde_json::json!(delete_keys.join(",")));
    }

    let raw_bytes = serde_json::to_vec(&serde_json::Value::Object(payload))
        .map_err(|e| ToolCallError::new("BAD_REQUEST", format!("serialization failed: {e}")))?;
    rt.pve
        .proxy_pve_request(
            reqwest::Method::PUT,
            &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/config"),
            Some("application/json"),
            raw_bytes,
            &auth,
        )
        .await?;
    rt.collector.notify_wake();

    let (after_map, new_digest, _, _) =
        fetch_guest_effective_snapshot(&rt.pve, &auth, &node, &gtype, vmid).await?;
    let rev = server.fleet.journal().record(RecordParams {
        cluster_id: rt.id.clone(),
        target: guest_target(vmid),
        actor: caller.actor_label(),
        operation: "MCP Update Guest Resources".to_string(),
        before_raw: before_map,
        after_raw: after_map,
        forced_modified_keys: BTreeSet::new(),
        digest: new_digest.clone(),
        rollback_of: None,
        custom_rev_id: None,
        custom_timestamp_ms: None,
    });

    Ok(serde_json::json!({
        "dry_run": false,
        "cluster_id": rt.id,
        "node": node,
        "guest_type": gtype,
        "vmid": vmid,
        "new_digest": new_digest,
        "journal_rev_id": rev.map(|e| e.rev_id)
    }))
}

// =============================================================================
// #11 create_vm (operator)
// =============================================================================

pub(super) async fn tool_create_vm(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Operator, "create_vm")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let node = req_str(args, "node")?;
    validate_strict_identifier(node, "node")?;
    let name = req_str(args, "name")?;
    validate_dns_or_guest_name(name, "name")?;
    let storage = opt_str(args, "storage").unwrap_or("local-nvme");
    validate_strict_identifier(storage, "storage")?;
    let bridge = opt_str(args, "bridge").unwrap_or("vmbr0");
    validate_strict_identifier(bridge, "bridge")?;

    let vmid = match opt_u32(args, "vmid")? {
        Some(id) => {
            validate_vmid(id)?;
            id
        }
        None => allocate_next_vmid(&rt, &auth).await?,
    };
    let caps = server.effective_capabilities(&rt, &auth).await;
    let cores = opt_u32(args, "cores")?.unwrap_or(2).clamp(1, 256);
    let sockets = opt_u32(args, "sockets")?.unwrap_or(1).clamp(1, 8);
    let memory = opt_u32(args, "memory")?.unwrap_or(2048).max(128);
    let disk_gb = opt_u32(args, "disk_gb")?.unwrap_or(32).max(1);
    let win11 = opt_bool(args, "win11_preset", false)?;
    let ostype = opt_str(args, "ostype").unwrap_or(if win11 { "win11" } else { "l26" });
    if ostype.is_empty()
        || ostype.len() > 16
        || !ostype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ToolCallError::new("BAD_REQUEST", "invalid ostype"));
    }

    let mut form = vec![
        ("vmid".into(), vmid.to_string()),
        ("name".into(), name.to_string()),
        ("cores".into(), cores.to_string()),
        ("sockets".into(), sockets.to_string()),
        ("memory".into(), memory.to_string()),
        ("ostype".into(), ostype.to_string()),
        ("cpu".into(), caps.vm_defaults.default_cpu_type.clone()),
        ("scsihw".into(), caps.vm_defaults.default_scsi_hw.clone()),
        (
            "scsi0".into(),
            format!("{storage}:{disk_gb},discard=on,iothread=1"),
        ),
        ("net0".into(), format!("virtio,bridge={bridge},firewall=1")),
        ("agent".into(), "enabled=1".into()),
    ];
    if win11 {
        form.push(("machine".into(), "q35".into()));
        form.push(("bios".into(), "ovmf".into()));
        form.push((
            "efidisk0".into(),
            format!("{storage}:1,efitype=4m,pre-enrolled-keys=1"),
        ));
        form.push(("tpmstate0".into(), format!("{storage}:1,version=v2.0")));
    }
    if let Some(iso) = opt_str(args, "iso") {
        validate_pve_volid(iso, "iso")?;
        form.push(("ide2".into(), format!("{iso},media=cdrom")));
    }
    if let Some(tags) = opt_str(args, "tags") {
        validate_tags_str(tags)?;
        form.push(("tags".into(), tags.to_string()));
    }
    if opt_bool(args, "start", false)? {
        form.push(("start".into(), "1".into()));
    }

    let upid = send_pve_form(
        &rt,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{}/qemu", encode_seg(node)),
        &form,
        &auth,
    )
    .await?;
    rt.collector.notify_wake();

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "node": node,
        "vmid": vmid,
        "name": name,
        "cpu_type": caps.vm_defaults.default_cpu_type,
        "win11_preset": win11,
        "upid": upid
    }))
}

// =============================================================================
// #12 create_lxc (operator)
// =============================================================================

pub(super) async fn tool_create_lxc(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Operator, "create_lxc")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let node = req_str(args, "node")?;
    validate_strict_identifier(node, "node")?;
    let hostname = req_str(args, "hostname")?;
    validate_dns_or_guest_name(hostname, "hostname")?;
    let storage = opt_str(args, "storage").unwrap_or("local-nvme");
    validate_strict_identifier(storage, "storage")?;
    let bridge = opt_str(args, "bridge").unwrap_or("vmbr0");
    validate_strict_identifier(bridge, "bridge")?;

    let ostemplate = if let Some(oci) = opt_str(args, "oci_reference") {
        let caps = server.effective_capabilities(&rt, &auth).await;
        if !caps.supports_oci_registry_pull {
            return Err(ToolCallError::capability_unsupported(format!(
                "OCI container images require Proxmox VE >= 8.4 (detected {})",
                caps.version.raw_version
            )));
        }
        let validated = crate::routes::storage::validate_oci_reference(oci)?;
        format!("oci:{}", validated.reference)
    } else {
        let tmpl = opt_str(args, "ostemplate").ok_or_else(|| {
            ToolCallError::new(
                "BAD_REQUEST",
                "Either 'ostemplate' or 'oci_reference' is required",
            )
        })?;
        validate_pve_volid(tmpl, "ostemplate")?;
        tmpl.to_string()
    };

    let vmid = match opt_u32(args, "vmid")? {
        Some(id) => {
            validate_vmid(id)?;
            id
        }
        None => allocate_next_vmid(&rt, &auth).await?,
    };
    let cores = opt_u32(args, "cores")?.unwrap_or(2).clamp(1, 256);
    let memory = opt_u32(args, "memory")?.unwrap_or(1024).max(64);
    let swap = opt_u32(args, "swap")?.unwrap_or(512);
    let disk_gb = opt_u32(args, "disk_gb")?.unwrap_or(8).max(1);
    let unprivileged = opt_bool(args, "unprivileged", true)?;
    if !unprivileged {
        require_scope(caller, McpScope::Admin, "create_lxc:privileged")?;
    }
    let ip = opt_str(args, "ip").unwrap_or("dhcp");
    validate_lxc_ip_param(ip)?;

    let mut net0 = format!("name=eth0,bridge={bridge},ip={ip},firewall=1");
    if let Some(gw) = opt_str(args, "gw") {
        gw.parse::<IpAddr>()
            .map_err(|_| ToolCallError::new("BAD_REQUEST", "invalid IP address in 'gw'"))?;
        net0.push_str(&format!(",gw={gw}"));
    }

    if !unprivileged {
        if is_dry_run_default_true(args)? {
            return build_dry_run_preview(
                server,
                caller,
                "create_lxc",
                args,
                &rt.id,
                serde_json::json!({
                    "summary": format!("Create privileged LXC container {vmid} ({hostname}) on node {node} (unprivileged=false)"),
                    "target": format!("lxc/{vmid}"),
                    "warnings": ["Privileged LXC containers share host root UID mapping and carry elevated container-escape risk"]
                }),
            );
        }
        verify_confirm_token(server, caller, "create_lxc", args, &rt.id)?;
    }

    let mut form = vec![
        ("vmid".into(), vmid.to_string()),
        ("hostname".into(), hostname.to_string()),
        ("ostemplate".into(), ostemplate),
        ("cores".into(), cores.to_string()),
        ("memory".into(), memory.to_string()),
        ("swap".into(), swap.to_string()),
        ("rootfs".into(), format!("{storage}:{disk_gb}")),
        ("net0".into(), net0),
        (
            "unprivileged".into(),
            if unprivileged { "1" } else { "0" }.into(),
        ),
        ("features".into(), "nesting=1".into()),
    ];
    if let Some(tags) = opt_str(args, "tags") {
        validate_tags_str(tags)?;
        form.push(("tags".into(), tags.to_string()));
    }
    if opt_bool(args, "start", false)? {
        form.push(("start".into(), "1".into()));
    }

    let upid = send_pve_form(
        &rt,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{}/lxc", encode_seg(node)),
        &form,
        &auth,
    )
    .await?;
    rt.collector.notify_wake();

    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "node": node,
        "vmid": vmid,
        "hostname": hostname,
        "unprivileged": unprivileged,
        "upid": upid
    }))
}

// =============================================================================
// #14 guest_agent_exec (default-off --enable-mcp-guest-exec + admin + Always dry_run + confirm_token)
// =============================================================================

pub const ERR_GUEST_EXEC_DISABLED: &str = "GUEST_EXEC_DISABLED";

pub(super) async fn tool_guest_agent_exec(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Admin, "guest_agent_exec")?;
    if !server.config.enable_mcp_guest_exec {
        return Err(ToolCallError::new(
            ERR_GUEST_EXEC_DISABLED,
            "MCP guest_agent_exec is disabled by default; start pve-panel with --enable-mcp-guest-exec (or PVE_PANEL_ENABLE_MCP_GUEST_EXEC=true / enable_mcp_guest_exec = true) to opt in",
        ));
    }
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;

    let cmd_arr = args
        .get("command")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ToolCallError::new("BAD_REQUEST", "'command' must be a non-empty string array")
        })?;
    if cmd_arr.is_empty() || cmd_arr.len() > 32 {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "'command' must contain between 1 and 32 arguments",
        ));
    }
    let mut command: Vec<String> = Vec::with_capacity(cmd_arr.len());
    let mut total_bytes = 0usize;
    for item in cmd_arr {
        let Some(s) = item.as_str() else {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                "all elements in 'command' must be strings",
            ));
        };
        if s.contains('\0') {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                "'command' cannot contain NUL bytes",
            ));
        }
        total_bytes += s.len();
        command.push(s.to_string());
    }
    if command[0].trim().is_empty() {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "'command[0]' executable cannot be empty",
        ));
    }
    if total_bytes > 4096 {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "'command' exceeds 4096-byte maximum length",
        ));
    }
    let input_data = match args.get("input_data") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                "'input_data' must be a string",
            ));
        }
    };
    if let Some(inp) = input_data
        && inp.len() > 32 * 1024
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "'input_data' exceeds 32 KiB limit",
        ));
    }
    let timeout_secs = u64::from(opt_u32(args, "timeout_secs")?.unwrap_or(15).clamp(1, 30));

    let (node, _, guest_row) =
        resolve_guest_location(&rt, &auth, vmid, opt_str(args, "node"), Some("qemu")).await?;
    if guest_row.get("status").and_then(|v| v.as_str()) != Some("running") {
        return Err(ToolCallError::new(
            "CONFLICT",
            format!("QEMU VM {vmid} must be running to execute Guest Agent commands"),
        ));
    }

    if is_dry_run_default_true(args)? {
        return build_dry_run_preview(
            server,
            caller,
            "guest_agent_exec",
            args,
            &rt.id,
            serde_json::json!({
                "summary": format!("Execute command inside QEMU VM {vmid} on node {node} via QEMU Guest Agent"),
                "target": format!("qemu/{vmid}"),
                "command": command,
                "timeout_secs": timeout_secs,
                "warnings": [
                    "Runs directly inside the guest OS with qemu-guest-agent privileges",
                    "Guest command output is untrusted data (untrusted_guest_output=true)"
                ]
            }),
        );
    }

    verify_confirm_token(server, caller, "guest_agent_exec", args, &rt.id)?;

    let enc_n = encode_seg(&node);
    let mut body = serde_json::json!({ "command": command });
    if let Some(inp) = input_data {
        body["input-data"] = serde_json::Value::String(inp.to_string());
    }
    let raw_bytes =
        serde_json::to_vec(&body).map_err(|e| ToolCallError::new("BAD_REQUEST", e.to_string()))?;
    let exec_env = rt
        .pve
        .proxy_pve_request(
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/exec"),
            Some("application/json"),
            raw_bytes,
            &auth,
        )
        .await
        .map_err(|e| map_upstream_capability_error(e, "QEMU Guest Agent exec"))?;

    let pid = exec_env
        .get("data")
        .and_then(|d| d.get("pid"))
        .and_then(|p| p.as_u64())
        .ok_or_else(|| {
            ToolCallError::capability_unsupported("Upstream QGA exec did not return a process pid")
        })?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut final_status = serde_json::json!({ "exited": 0, "pid": pid });
    loop {
        let st: serde_json::Value = rt
            .pve
            .get_json(
                &format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/exec-status?pid={pid}"),
                &auth,
            )
            .await
            .map_err(|e| map_upstream_capability_error(e, "QEMU Guest Agent exec-status"))?;
        final_status = st.clone();
        if is_truthy_json(st.get("exited")) || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    let mut clean = sanitize_json_value(final_status);
    for field in ["out-data", "err-data"] {
        if let Some(s) = clean.get(field).and_then(|v| v.as_str())
            && s.len() > 65_536
        {
            let mut end = 65_536;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            clean[field] = serde_json::Value::String(format!("{}...[TRUNCATED]", &s[..end]));
        }
    }

    Ok(serde_json::json!({
        "dry_run": false,
        "cluster_id": rt.id,
        "node": node,
        "vmid": vmid,
        "pid": pid,
        "result": clean,
        "untrusted_guest_output": true
    }))
}

// =============================================================================
// #15 guest_agent_maintenance (operator; admin + dry_run for set_user_password)
// =============================================================================

pub(super) async fn tool_guest_agent_maintenance(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let action = req_str(args, "action")?.to_ascii_lowercase();
    let min_scope = match action.as_str() {
        "ping" | "interfaces" | "fsinfo" | "fstrim" => McpScope::Operator,
        "set_user_password" => McpScope::Admin,
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid guest_agent_maintenance action '{other}'"),
            ));
        }
    };
    require_scope(
        caller,
        min_scope,
        &format!("guest_agent_maintenance:{action}"),
    )?;

    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let vmid = req_vmid(args)?;
    let (node, _, _) =
        resolve_guest_location(&rt, &auth, vmid, opt_str(args, "node"), Some("qemu")).await?;
    let enc_n = encode_seg(&node);

    match action.as_str() {
        "interfaces" => {
            let data: serde_json::Value = rt
                .pve
                .get_json(
                    &format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/network-get-interfaces"),
                    &auth,
                )
                .await
                .map_err(|e| map_upstream_capability_error(e, "QGA network-get-interfaces"))?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "vmid": vmid,
                "action": "interfaces",
                "data": data,
                "untrusted_guest_output": true
            }))
        }
        "ping" => {
            let data = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/ping"),
                &[],
                &auth,
            )
            .await
            .map_err(|e| map_upstream_capability_error(e, "QGA ping"))?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "vmid": vmid,
                "action": "ping",
                "data": data
            }))
        }
        "fsinfo" => {
            let data: serde_json::Value = rt
                .pve
                .get_json(
                    &format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/get-fsinfo"),
                    &auth,
                )
                .await
                .map_err(|e| map_upstream_capability_error(e, "QGA get-fsinfo"))?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "vmid": vmid,
                "action": "fsinfo",
                "data": data,
                "untrusted_guest_output": true
            }))
        }
        "fstrim" => {
            let data = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/fstrim"),
                &[],
                &auth,
            )
            .await
            .map_err(|e| map_upstream_capability_error(e, "QGA fstrim"))?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "vmid": vmid,
                "action": "fstrim",
                "data": data
            }))
        }
        "set_user_password" => {
            let username = req_str(args, "username")?;
            let password = req_str(args, "password")?;
            if username.len() > 64
                || username
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "invalid guest OS username",
                ));
            }
            if password.is_empty()
                || password.len() > 512
                || password.chars().any(|c| c.is_control())
            {
                return Err(ToolCallError::new("BAD_REQUEST", "invalid password"));
            }
            let crypted = opt_bool(args, "crypted", false)?;

            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "guest_agent_maintenance",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Reset guest OS password for user '{username}' on qemu/{vmid} (password masked)"),
                        "target": format!("qemu/{vmid}"),
                        "username": username,
                        "warnings": ["Immediately updates guest OS account credentials; password is never logged or echoed"]
                    }),
                );
            }

            verify_confirm_token(server, caller, "guest_agent_maintenance", args, &rt.id)?;

            let form = vec![
                ("username".into(), username.to_string()),
                ("password".into(), password.to_string()),
                ("crypted".into(), if crypted { "1" } else { "0" }.into()),
            ];
            send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/qemu/{vmid}/agent/set-user-password"),
                &form,
                &auth,
            )
            .await
            .map_err(|e| map_upstream_capability_error(e, "QGA set-user-password"))?;

            let mut after_map = std::collections::BTreeMap::new();
            after_map.insert("qga_user".into(), serde_json::json!(username));
            after_map.insert(
                "qga_password".into(),
                serde_json::json!(crate::pve::journal::SECRET_MASK),
            );
            let mut forced = BTreeSet::new();
            forced.insert("qga_password".into());
            server.fleet.journal().record(RecordParams {
                cluster_id: rt.id.clone(),
                target: guest_target(vmid),
                actor: caller.actor_label(),
                operation: format!("MCP QGA Set OS Password ({username})"),
                before_raw: std::collections::BTreeMap::new(),
                after_raw: after_map,
                forced_modified_keys: forced,
                digest: None,
                rollback_of: None,
                custom_rev_id: None,
                custom_timestamp_ms: None,
            });

            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "node": node,
                "vmid": vmid,
                "action": "set_user_password",
                "username": username,
                "updated": true
            }))
        }
        _ => unreachable!(),
    }
}

// =============================================================================
// #16 manage_snapshots (read for list; operator for create/delete/rollback; dry_run on delete & rollback)
// =============================================================================

pub(super) async fn tool_manage_snapshots(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let action = req_str(args, "action")?.to_ascii_lowercase();
    let min_scope = match action.as_str() {
        "list" => McpScope::Read,
        "create" | "delete" | "rollback" => McpScope::Operator,
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid snapshot action '{other}'"),
            ));
        }
    };
    require_scope(caller, min_scope, &format!("manage_snapshots:{action}"))?;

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

    match action.as_str() {
        "list" => {
            let snaps: Vec<serde_json::Value> = rt
                .pve
                .get_json(
                    &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/snapshot"),
                    &auth,
                )
                .await?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "guest_type": gtype,
                "vmid": vmid,
                "snapshots": snaps
            }))
        }
        "create" => {
            let snapname = req_str(args, "snapname")?;
            validate_snapname(snapname)?;
            let mut form = vec![("snapname".into(), snapname.to_string())];
            if let Some(desc) = opt_str(args, "description") {
                form.push(("description".into(), desc.to_string()));
            }
            if gtype == "qemu" && opt_bool(args, "vmstate", false)? {
                form.push(("vmstate".into(), "1".into()));
            }
            let upid = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/snapshot"),
                &form,
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "guest_type": gtype,
                "vmid": vmid,
                "action": "create",
                "snapname": snapname,
                "upid": upid
            }))
        }
        "delete" | "rollback" => {
            let snapname = req_str(args, "snapname")?;
            validate_snapname(snapname)?;
            let snaps: Vec<serde_json::Value> = rt
                .pve
                .get_json(
                    &format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/snapshot"),
                    &auth,
                )
                .await?;
            if !snaps
                .iter()
                .any(|s| s.get("name").and_then(|v| v.as_str()) == Some(snapname))
            {
                return Err(ToolCallError::new(
                    "NOT_FOUND",
                    format!("Snapshot '{snapname}' not found on {gtype}/{vmid}"),
                ));
            }

            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "manage_snapshots",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("{action} snapshot '{snapname}' on {gtype}/{vmid} (node {node})"),
                        "target": format!("{gtype}/{vmid}@{snapname}"),
                        "warnings": if action == "rollback" {
                            vec!["Rolling back discards all disk/RAM changes made since this snapshot".to_string()]
                        } else {
                            vec!["Deleting a snapshot cannot be reversed".to_string()]
                        }
                    }),
                );
            }

            verify_confirm_token(server, caller, "manage_snapshots", args, &rt.id)?;

            let enc_s = encode_seg(snapname);
            let (method, path) = if action == "delete" {
                (
                    reqwest::Method::DELETE,
                    format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/snapshot/{enc_s}"),
                )
            } else {
                (
                    reqwest::Method::POST,
                    format!("/api2/json/nodes/{enc_n}/{gtype}/{vmid}/snapshot/{enc_s}/rollback"),
                )
            };
            let upid = send_pve_form(&rt, method, &path, &[], &auth).await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "node": node,
                "guest_type": gtype,
                "vmid": vmid,
                "action": action,
                "snapname": snapname,
                "upid": upid
            }))
        }
        _ => unreachable!(),
    }
}

// =============================================================================
// #17 timemachine_diff_or_rollback (read for list/diff; admin + dry_run for rollback)
// =============================================================================

pub(super) async fn tool_timemachine_diff_or_rollback(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let action = req_str(args, "action")?.to_ascii_lowercase();
    let min_scope = match action.as_str() {
        "list" | "diff" => McpScope::Read,
        "rollback" => McpScope::Admin,
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid timemachine action '{other}'"),
            ));
        }
    };
    require_scope(
        caller,
        min_scope,
        &format!("timemachine_diff_or_rollback:{action}"),
    )?;

    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let scope = req_str(args, "scope")?;
    let id = req_str(args, "id")?;
    let target = parse_journal_target_for_mcp(scope, id)?;

    match action.as_str() {
        "list" => {
            let entries = server.fleet.journal().list(&rt.id, &target);
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "resource_key": target.resource_key,
                "count": entries.len(),
                "revisions": entries
            }))
        }
        "diff" => {
            let rev_id = req_str(args, "rev_id")?;
            let entry = server
                .fleet
                .journal()
                .get_revision(&rt.id, &target, rev_id)
                .ok_or_else(|| {
                    ToolCallError::new(
                        "NOT_FOUND",
                        format!("Revision '{rev_id}' not found for {}", target.resource_key),
                    )
                })?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "revision": entry
            }))
        }
        "rollback" => {
            let rev_id = req_str(args, "rev_id")?;
            let expected_digest = opt_str(args, "digest").map(str::to_string);
            if let Some(ref d) = expected_digest {
                validate_digest(d)?;
            }
            let entry = server
                .fleet
                .journal()
                .get_revision(&rt.id, &target, rev_id)
                .ok_or_else(|| {
                    ToolCallError::new(
                        "NOT_FOUND",
                        format!("Revision '{rev_id}' not found for {}", target.resource_key),
                    )
                })?;

            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "timemachine_diff_or_rollback",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Roll back {} to revision '{}' ({})", target.resource_key, entry.rev_id, entry.summary),
                        "target": target.resource_key,
                        "rev_id": entry.rev_id,
                        "diff_summary": entry.summary,
                        "warnings": ["Restores prior configuration snapshot (masked secret placeholders are never written upstream)"]
                    }),
                );
            }

            verify_confirm_token(server, caller, "timemachine_diff_or_rollback", args, &rt.id)?;

            let apply_network = opt_bool(args, "apply_network", true)?;
            let force = opt_bool(args, "force", false)?;
            let auth = server.resolve_upstream_auth(&rt)?;
            let restored = restore_revision_for_mcp(
                &rt.id,
                &server.fleet.journal(),
                &rt.pve,
                &server.auth,
                &rt.collector,
                &auth,
                &caller.actor_label(),
                scope,
                id,
                rev_id,
                expected_digest,
                apply_network,
                force,
            )
            .await?;
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "result": restored
            }))
        }
        _ => unreachable!(),
    }
}

// =============================================================================
// #18 trigger_backup (operator)
// =============================================================================

pub(super) async fn tool_trigger_backup(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Operator, "trigger_backup")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;

    if let Some(job_id) = opt_str(args, "job_id") {
        validate_strict_identifier(job_id, "job_id")?;
        let jobs: Vec<serde_json::Value> =
            rt.pve.get_json("/api2/json/cluster/backup", &auth).await?;
        let job = jobs
            .into_iter()
            .find(|j| j.get("id").and_then(|v| v.as_str()) == Some(job_id))
            .ok_or_else(|| {
                ToolCallError::new("NOT_FOUND", format!("Backup job '{job_id}' not found"))
            })?;
        let storage = job
            .get("storage")
            .and_then(|v| v.as_str())
            .unwrap_or("pbs-backup");
        let mode = job
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("snapshot");
        let compress = job
            .get("compress")
            .and_then(|v| v.as_str())
            .unwrap_or("zstd");
        let target_node = job
            .get("node")
            .and_then(|v| v.as_str())
            .or_else(|| opt_str(args, "node"))
            .unwrap_or("pve-01");
        validate_strict_identifier(target_node, "node")?;

        let mut form = vec![
            ("storage".into(), storage.to_string()),
            ("mode".into(), mode.to_string()),
            ("compress".into(), compress.to_string()),
        ];
        if let Some(vmids) = job.get("vmid").and_then(|v| v.as_str())
            && !vmids.trim().is_empty()
        {
            form.push(("vmid".into(), vmids.to_string()));
        } else {
            form.push(("all".into(), "1".into()));
        }
        let upid = send_pve_form(
            &rt,
            reqwest::Method::POST,
            &format!("/api2/json/nodes/{}/vzdump", encode_seg(target_node)),
            &form,
            &auth,
        )
        .await?;
        rt.collector.notify_wake();
        return Ok(serde_json::json!({
            "cluster_id": rt.id,
            "job_id": job_id,
            "node": target_node,
            "storage": storage,
            "upid": upid
        }));
    }

    let vmid = req_vmid(args)?;
    let storage = req_str(args, "storage")?;
    validate_strict_identifier(storage, "storage")?;
    let (node, _, _) =
        resolve_guest_location(&rt, &auth, vmid, opt_str(args, "node"), None).await?;
    let mode = opt_str(args, "mode").unwrap_or("snapshot");
    if !matches!(mode, "snapshot" | "suspend" | "stop") {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "mode must be 'snapshot', 'suspend', or 'stop'",
        ));
    }
    let compress = opt_str(args, "compress").unwrap_or("zstd");
    if !matches!(compress, "zstd" | "gzip" | "lzo" | "0" | "1") {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "compress must be 'zstd', 'gzip', 'lzo', '0', or '1'",
        ));
    }
    let mut form = vec![
        ("vmid".into(), vmid.to_string()),
        ("storage".into(), storage.to_string()),
        ("mode".into(), mode.to_string()),
        ("compress".into(), compress.to_string()),
    ];
    if opt_bool(args, "protected", false)? {
        form.push(("protected".into(), "1".into()));
    }
    if let Some(notes) = opt_str(args, "notes_template") {
        if notes.len() > 512
            || notes
                .chars()
                .any(|c| c == '\0' || (c.is_control() && c != '\n' && c != '\t'))
        {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                "invalid notes_template: exceeds 512 chars or contains control characters",
            ));
        }
        form.push(("notes-template".into(), notes.to_string()));
    }
    let upid = send_pve_form(
        &rt,
        reqwest::Method::POST,
        &format!("/api2/json/nodes/{}/vzdump", encode_seg(&node)),
        &form,
        &auth,
    )
    .await?;
    rt.collector.notify_wake();
    Ok(serde_json::json!({
        "cluster_id": rt.id,
        "node": node,
        "vmid": vmid,
        "storage": storage,
        "upid": upid
    }))
}

// =============================================================================
// #21 pull_storage_template_or_oci (operator)
// =============================================================================

pub(super) async fn tool_pull_storage_template_or_oci(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    require_scope(caller, McpScope::Operator, "pull_storage_template_or_oci")?;
    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let node = req_str(args, "node")?;
    let storage = req_str(args, "storage")?;
    validate_strict_identifier(node, "node")?;
    validate_strict_identifier(storage, "storage")?;
    let mode = req_str(args, "mode")?.to_ascii_lowercase();
    let enc_n = encode_seg(node);
    let enc_s = encode_seg(storage);

    match mode.as_str() {
        "aplinfo" => {
            let template = req_str(args, "template")?;
            validate_download_filename(template, "template")?;
            let upid = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/aplinfo"),
                &[
                    ("storage".into(), storage.to_string()),
                    ("template".into(), template.to_string()),
                ],
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "mode": "aplinfo",
                "node": node,
                "storage": storage,
                "template": template,
                "upid": upid
            }))
        }
        "download_url" => {
            let caps = server.effective_capabilities(&rt, &auth).await;
            if !caps.supports_download_url {
                return Err(ToolCallError::capability_unsupported(format!(
                    "download-url requires Proxmox VE >= 8.2 (detected {})",
                    caps.version.raw_version
                )));
            }
            let url_str = req_str(args, "url")?;
            let filename = req_str(args, "filename")?;
            validate_download_filename(filename, "filename")?;
            let content = opt_str(args, "content").unwrap_or("iso");
            if !matches!(content, "iso" | "vztmpl") {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "content must be 'iso' or 'vztmpl'",
                ));
            }
            let parsed = url::Url::parse(url_str)
                .map_err(|e| ToolCallError::new("BAD_REQUEST", format!("invalid url: {e}")))?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "url scheme must be http or https",
                ));
            }
            if parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
            {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "download url must include a valid host and must not embed user:pass@ credentials",
                ));
            }
            let mut form = vec![
                ("url".into(), url_str.to_string()),
                ("filename".into(), filename.to_string()),
                ("content".into(), content.to_string()),
            ];
            if let Some(sum) = opt_str(args, "checksum") {
                let alg = req_str(args, "checksum_algorithm")?.to_ascii_lowercase();
                let expected_len = match alg.as_str() {
                    "sha256" => 64,
                    "sha512" => 128,
                    "sha1" => 40,
                    "md5" => 32,
                    _ => {
                        return Err(ToolCallError::new(
                            "BAD_REQUEST",
                            "checksum_algorithm must be sha256, sha512, sha1, or md5",
                        ));
                    }
                };
                if sum.len() != expected_len || !sum.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ToolCallError::new(
                        "BAD_REQUEST",
                        format!("invalid {alg} checksum: expected {expected_len} hex characters"),
                    ));
                }
                form.push(("checksum".into(), sum.to_string()));
                form.push(("checksum-algorithm".into(), alg));
            }
            let upid = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/storage/{enc_s}/download-url"),
                &form,
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "mode": "download_url",
                "node": node,
                "storage": storage,
                "filename": filename,
                "upid": upid
            }))
        }
        "oci" => {
            let caps = server.effective_capabilities(&rt, &auth).await;
            if !caps.supports_oci_registry_pull {
                return Err(ToolCallError::capability_unsupported(format!(
                    "OCI registry pull requires Proxmox VE >= 8.4 (detected {})",
                    caps.version.raw_version
                )));
            }
            let oci_ref = req_str(args, "oci_reference")?;
            let validated = crate::routes::storage::validate_oci_reference(oci_ref)?;
            let filename = match opt_str(args, "filename") {
                Some(raw_fname) => crate::routes::storage::validate_oci_filename(raw_fname)?,
                None => validated.suggested_filename.clone(),
            };
            let form = vec![
                ("reference".into(), validated.reference.clone()),
                ("filename".into(), filename.clone()),
            ];
            let upid = send_pve_form(
                &rt,
                reqwest::Method::POST,
                &format!("/api2/json/nodes/{enc_n}/storage/{enc_s}/oci-registry-pull"),
                &form,
                &auth,
            )
            .await
            .map_err(|e| map_upstream_capability_error(e, "OCI registry image pull"))?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "mode": "oci",
                "node": node,
                "storage": storage,
                "oci_reference": validated.reference,
                "filename": filename,
                "upid": upid
            }))
        }
        other => Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid pull mode '{other}': expected aplinfo, download_url, or oci"),
        )),
    }
}

// =============================================================================
// #23 manage_firewall_rules (read/operator/admin + Anti-Lockout + dry_run)
// =============================================================================

pub(super) async fn tool_manage_firewall_rules(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let action = req_str(args, "action")?.to_ascii_lowercase();
    let min_scope = match action.as_str() {
        "list" => McpScope::Read,
        "add_rule" => McpScope::Operator,
        "delete_rule" | "set_options" => McpScope::Admin,
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid firewall action '{other}'"),
            ));
        }
    };
    require_scope(
        caller,
        min_scope,
        &format!("manage_firewall_rules:{action}"),
    )?;

    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let level = req_str(args, "level")?.to_ascii_lowercase();

    let (base_path, journal_target) = match level.as_str() {
        "cluster" => (
            "/api2/json/cluster/firewall".to_string(),
            firewall_cluster_target(),
        ),
        "node" => {
            let node = req_str(args, "node")?;
            validate_strict_identifier(node, "node")?;
            (
                format!("/api2/json/nodes/{}/firewall", encode_seg(node)),
                firewall_node_target(node),
            )
        }
        "guest" => {
            let vmid = req_vmid(args)?;
            let (node, gtype, _) = resolve_guest_location(
                &rt,
                &auth,
                vmid,
                opt_str(args, "node"),
                opt_str(args, "guest_type"),
            )
            .await?;
            (
                format!(
                    "/api2/json/nodes/{}/{gtype}/{vmid}/firewall",
                    encode_seg(&node)
                ),
                firewall_guest_target(vmid),
            )
        }
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid firewall level '{other}': expected cluster, node, or guest"),
            ));
        }
    };

    let rules_path = format!("{base_path}/rules");
    let options_path = format!("{base_path}/options");

    match action.as_str() {
        "list" => {
            let (opts_r, rules_r) = tokio::join!(
                rt.pve.get_json::<serde_json::Value>(&options_path, &auth),
                rt.pve
                    .get_json::<Vec<serde_json::Value>>(&rules_path, &auth)
            );
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "level": level,
                "options": opts_r.unwrap_or_else(|_| serde_json::json!({})),
                "rules": rules_r.unwrap_or_default()
            }))
        }
        "add_rule" => {
            let rule = args
                .get("rule")
                .and_then(|v| v.as_object())
                .ok_or_else(|| {
                    ToolCallError::new("BAD_REQUEST", "add_rule requires 'rule' object")
                })?;
            validate_firewall_form_map(rule, "rule")?;
            let is_block_action = rule
                .get("action")
                .and_then(|v| v.as_str())
                .is_some_and(|a| {
                    matches!(a.trim().to_ascii_uppercase().as_str(), "DROP" | "REJECT")
                });
            let is_privileged_fw_add = (level == "cluster" || level == "node") && is_block_action;
            if is_privileged_fw_add {
                require_scope(
                    caller,
                    McpScope::Admin,
                    "manage_firewall_rules:add_rule:block_action",
                )?;
                let current_opts: serde_json::Value = rt
                    .pve
                    .get_json(&options_path, &auth)
                    .await
                    .unwrap_or_default();
                let force_override = opt_bool(args, "force_override", false)?;
                if is_truthy_json(current_opts.get("enable")) && !force_override {
                    let policy_in = current_opts
                        .get("policy_in")
                        .and_then(|v| v.as_str())
                        .unwrap_or("DROP")
                        .to_ascii_uppercase();
                    let check_ip = caller
                        .client_ip
                        .map(|ip| ip.to_canonical())
                        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                    let existing_node_rules = if level == "node" {
                        rt.pve
                            .get_json::<Vec<serde_json::Value>>(&rules_path, &auth)
                            .await
                            .ok()
                    } else {
                        None
                    };
                    let candidate_val = serde_json::Value::Object(rule.clone());
                    let (permitted, reason, suggested) =
                        check_firewall_lockout_with_candidate_rule_for_mcp(
                            server.config.listen.port(),
                            &rt.pve,
                            &auth,
                            check_ip,
                            &policy_in,
                            &level,
                            &candidate_val,
                            existing_node_rules.as_deref(),
                        )
                        .await;
                    if !permitted {
                        return Err(ToolCallError::new(
                            "FIREWALL_LOCKOUT_RISK",
                            format!(
                                "Anti-Lockout Guard blocked adding {level} DROP/REJECT rule for IP {check_ip}: {reason}"
                            ),
                        )
                        .with_details(serde_json::json!({
                            "client_ip": check_ip.to_string(),
                            "policy_in": policy_in,
                            "suggested_rule": suggested,
                            "override_field": "force_override"
                        })));
                    }
                }
                if is_dry_run_default_true(args)? {
                    return build_dry_run_preview(
                        server,
                        caller,
                        "manage_firewall_rules",
                        args,
                        &rt.id,
                        serde_json::json!({
                            "summary": format!("Add {level} blocking firewall rule"),
                            "target": format!("{level}:rules"),
                            "rule": rule,
                            "warnings": ["Adding a DROP/REJECT rule at cluster or node level immediately alters active packet filtering"]
                        }),
                    );
                }
                verify_confirm_token(server, caller, "manage_firewall_rules", args, &rt.id)?;
            }
            let before_map = fetch_firewall_rules_snapshot(&rt.pve, &auth, &rules_path)
                .await
                .map(|(m, _, _)| m)
                .unwrap_or_default();
            let form = json_obj_to_form(rule);
            let data = send_pve_form(&rt, reqwest::Method::POST, &rules_path, &form, &auth).await?;
            rt.collector.notify_wake();
            if let Ok((after_map, digest, _)) =
                fetch_firewall_rules_snapshot(&rt.pve, &auth, &rules_path).await
            {
                server.fleet.journal().record(RecordParams {
                    cluster_id: rt.id.clone(),
                    target: journal_target,
                    actor: caller.actor_label(),
                    operation: format!("MCP Add Firewall Rule ({level})"),
                    before_raw: before_map,
                    after_raw: after_map,
                    forced_modified_keys: BTreeSet::new(),
                    digest: Some(digest),
                    rollback_of: None,
                    custom_rev_id: None,
                    custom_timestamp_ms: None,
                });
            }
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "level": level,
                "action": "add_rule",
                "data": data
            }))
        }
        "delete_rule" => {
            let pos = opt_u32(args, "pos")?.ok_or_else(|| {
                ToolCallError::new("BAD_REQUEST", "delete_rule requires integer 'pos'")
            })?;
            let rules: Vec<serde_json::Value> = rt.pve.get_json(&rules_path, &auth).await?;
            if (pos as usize) >= rules.len() {
                return Err(ToolCallError::new(
                    "NOT_FOUND",
                    format!("Firewall rule #{pos} not found at {level} level"),
                ));
            }
            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "manage_firewall_rules",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Delete {level} firewall rule #{pos}"),
                        "target": format!("{level}:rule#{pos}"),
                        "rule": rules[pos as usize],
                        "warnings": ["Removing a firewall rule immediately alters active packet filtering"]
                    }),
                );
            }
            verify_confirm_token(server, caller, "manage_firewall_rules", args, &rt.id)?;

            let before_map = fetch_firewall_rules_snapshot(&rt.pve, &auth, &rules_path)
                .await
                .map(|(m, _, _)| m)
                .unwrap_or_default();
            let data = send_pve_form(
                &rt,
                reqwest::Method::DELETE,
                &format!("{rules_path}/{pos}"),
                &[],
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            if let Ok((after_map, digest, _)) =
                fetch_firewall_rules_snapshot(&rt.pve, &auth, &rules_path).await
            {
                server.fleet.journal().record(RecordParams {
                    cluster_id: rt.id.clone(),
                    target: journal_target,
                    actor: caller.actor_label(),
                    operation: format!("MCP Delete Firewall Rule #{pos} ({level})"),
                    before_raw: before_map,
                    after_raw: after_map,
                    forced_modified_keys: BTreeSet::new(),
                    digest: Some(digest),
                    rollback_of: None,
                    custom_rev_id: None,
                    custom_timestamp_ms: None,
                });
            }
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "level": level,
                "action": "delete_rule",
                "pos": pos,
                "data": data
            }))
        }
        "set_options" => {
            let opts = args
                .get("options")
                .and_then(|v| v.as_object())
                .ok_or_else(|| {
                    ToolCallError::new("BAD_REQUEST", "set_options requires 'options' object")
                })?;
            validate_firewall_form_map(opts, "options")?;
            let current: serde_json::Value = rt.pve.get_json(&options_path, &auth).await?;
            let next_enable = opts
                .get("enable")
                .map(|v| is_truthy_json(Some(v)))
                .unwrap_or_else(|| is_truthy_json(current.get("enable")));
            let next_policy_in = opts
                .get("policy_in")
                .and_then(|v| v.as_str())
                .or_else(|| current.get("policy_in").and_then(|v| v.as_str()))
                .unwrap_or("DROP")
                .to_ascii_uppercase();
            let force_override = opt_bool(args, "force_override", false)?;
            let explicit_ip = match opt_str(args, "client_ip") {
                Some(raw_ip) => Some(raw_ip.parse::<IpAddr>().map_err(|_| {
                    ToolCallError::new("BAD_REQUEST", format!("invalid client_ip '{raw_ip}'"))
                })?),
                None => None,
            };

            // Enforce Anti-Lockout Guard on cluster and node firewall enablement.
            // Always verify the real caller peer IP (when present) in addition to any
            // explicit client_ip argument so a caller cannot spoof an allowed IP to bypass lockout.
            if next_enable && (level == "cluster" || level == "node") {
                let mut check_ips: Vec<IpAddr> = Vec::new();
                if let Some(peer) = caller.client_ip {
                    check_ips.push(peer.to_canonical());
                }
                if let Some(explicit) = explicit_ip {
                    let canon = explicit.to_canonical();
                    if !check_ips.contains(&canon) {
                        check_ips.push(canon);
                    }
                }
                if check_ips.is_empty() {
                    check_ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
                }
                let extra_node_rules = if level == "node" {
                    rt.pve
                        .get_json::<Vec<serde_json::Value>>(&rules_path, &auth)
                        .await
                        .ok()
                } else {
                    None
                };
                for check_ip in check_ips {
                    let (permitted, reason, suggested) = check_firewall_lockout_for_mcp(
                        server.config.listen.port(),
                        &rt.pve,
                        &auth,
                        check_ip,
                        &next_policy_in,
                        extra_node_rules.as_deref(),
                    )
                    .await;
                    if !permitted && !force_override {
                        return Err(ToolCallError::new(
                            "FIREWALL_LOCKOUT_RISK",
                            format!(
                                "Anti-Lockout Guard blocked enabling {level} firewall for IP {check_ip}: {reason}"
                            ),
                        )
                        .with_details(serde_json::json!({
                            "client_ip": check_ip.to_string(),
                            "policy_in": next_policy_in,
                            "suggested_rule": suggested,
                            "override_field": "force_override"
                        })));
                    }
                }
            }

            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "manage_firewall_rules",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Update {level} firewall options (enable={next_enable}, policy_in={next_policy_in})"),
                        "target": format!("{level}:options"),
                        "options": opts,
                        "warnings": if force_override {
                            vec!["force_override=true bypasses Anti-Lockout Guard".to_string()]
                        } else {
                            Vec::<String>::new()
                        }
                    }),
                );
            }

            verify_confirm_token(server, caller, "manage_firewall_rules", args, &rt.id)?;

            let form = json_obj_to_form(opts);
            let data =
                send_pve_form(&rt, reqwest::Method::PUT, &options_path, &form, &auth).await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "level": level,
                "action": "set_options",
                "data": data
            }))
        }
        _ => unreachable!(),
    }
}

// =============================================================================
// #25 stage_or_apply_node_network (operator stage; admin + dry_run apply/revert/wipe_disk)
// =============================================================================

pub(super) async fn tool_stage_or_apply_node_network(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let action = req_str(args, "action")?.to_ascii_lowercase();
    let min_scope = match action.as_str() {
        "stage" => McpScope::Operator,
        "apply" | "revert" | "wipe_disk" => McpScope::Admin,
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid node network action '{other}'"),
            ));
        }
    };
    require_scope(
        caller,
        min_scope,
        &format!("stage_or_apply_node_network:{action}"),
    )?;

    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let node = req_str(args, "node")?;
    validate_strict_identifier(node, "node")?;
    let enc = encode_seg(node);

    match action.as_str() {
        "stage" => {
            let iface = req_str(args, "iface")?;
            let iface_type = req_str(args, "iface_type")?;
            validate_strict_identifier(iface, "iface")?;
            if !matches!(iface_type, "bridge" | "bond" | "vlan" | "eth") {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "iface_type must be bridge, bond, vlan, or eth",
                ));
            }
            let net_env = rt
                .pve
                .proxy_pve_request(
                    reqwest::Method::GET,
                    &format!("/api2/json/nodes/{enc}/network"),
                    None,
                    Vec::new(),
                    &auth,
                )
                .await?;
            let existing = net_env
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let (before_map, cur_digest) = extract_node_network_map(&existing);
            let current_iface = existing
                .iter()
                .find(|i| i.get("iface").and_then(|v| v.as_str()) == Some(iface));
            let exists = current_iface.is_some();
            let force = opt_bool(args, "force", false)?;

            if let Some(c) = opt_str(args, "cidr") {
                validate_cidr_param(c)?;
            }
            if let Some(gw) = opt_str(args, "gateway") {
                gw.parse::<IpAddr>()
                    .map_err(|_| ToolCallError::new("BAD_REQUEST", "invalid gateway IP"))?;
            }
            if let Some(ports) = opt_str(args, "bridge_ports") {
                for p in ports.split_whitespace() {
                    validate_strict_identifier(p, "bridge_ports")?;
                }
            }
            if let Some(raw_dev) = opt_str(args, "vlan_raw_device") {
                validate_strict_identifier(raw_dev, "vlan_raw_device")?;
            }
            if let Some(comments) = opt_str(args, "comments")
                && comments.contains('\0')
            {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "comments cannot contain NUL bytes",
                ));
            }

            if exists && let Some(mgmt_ip) = resolve_node_mgmt_ip_for_mcp(&rt, &auth, node).await {
                let is_mgmt = current_iface.is_some_and(|i| iface_carries_ip(i, &mgmt_ip));
                let uplink_owner = iface_referenced_as_mgmt_uplink(&existing, &mgmt_ip, iface);
                if is_mgmt {
                    let preserves_mgmt_ip = opt_str(args, "cidr")
                        .and_then(|c| c.split_once('/').map(|(a, _)| a))
                        .is_some_and(|a| canonical_ip_eq(a, &mgmt_ip));
                    let same_type = current_iface
                        .and_then(|i| i.get("type").and_then(|v| v.as_str()))
                        .is_some_and(|t| t == iface_type);
                    let changes_ports = opt_str(args, "bridge_ports").is_some_and(|new_p| {
                        current_iface.and_then(|i| i.get("bridge_ports").and_then(|v| v.as_str()))
                            != Some(new_p)
                    });
                    if (!preserves_mgmt_ip || !same_type || changes_ports)
                        && !(force && caller.scope == McpScope::Admin)
                    {
                        return Err(ToolCallError::new(
                            "CONFLICT",
                            format!(
                                "Interface '{iface}' carries active management IP {mgmt_ip} on node {node}; altering management networking requires admin scope and force=true"
                            ),
                        ));
                    }
                } else if let Some(owner) = uplink_owner
                    && !(force && caller.scope == McpScope::Admin)
                {
                    return Err(ToolCallError::new(
                        "CONFLICT",
                        format!(
                            "Interface '{iface}' is an active uplink for management interface '{owner}' ({mgmt_ip}) on node {node}; modifying it requires admin scope and force=true"
                        ),
                    ));
                }
            }

            let mut form = vec![("type".into(), iface_type.to_string())];
            if !exists {
                form.push(("iface".into(), iface.to_string()));
            }
            if let Some(d) = opt_str(args, "digest").or(cur_digest.as_deref()) {
                validate_digest(d)?;
                form.push(("digest".into(), d.to_string()));
            }
            for (arg_k, form_k) in [
                ("cidr", "cidr"),
                ("gateway", "gateway"),
                ("bridge_ports", "bridge_ports"),
                ("vlan_raw_device", "vlan-raw-device"),
                ("comments", "comments"),
            ] {
                if let Some(v) = opt_str(args, arg_k) {
                    form.push((form_k.into(), v.to_string()));
                }
            }
            if let Some(va) = opt_bool_opt(args, "bridge_vlan_aware")? {
                form.push((
                    "bridge_vlan_aware".into(),
                    if va { "1" } else { "0" }.into(),
                ));
            }
            if let Some(vid) = opt_u32(args, "vlan_id")? {
                if !(1..=4094).contains(&vid) {
                    return Err(ToolCallError::new(
                        "BAD_REQUEST",
                        "vlan_id must be between 1 and 4094",
                    ));
                }
                form.push(("vlan-id".into(), vid.to_string()));
            }

            let (method, path) = if exists {
                (
                    reqwest::Method::PUT,
                    format!("/api2/json/nodes/{enc}/network/{}", encode_seg(iface)),
                )
            } else {
                (
                    reqwest::Method::POST,
                    format!("/api2/json/nodes/{enc}/network"),
                )
            };
            send_pve_form(&rt, method, &path, &form, &auth).await?;

            let after_env = rt
                .pve
                .proxy_pve_request(
                    reqwest::Method::GET,
                    &format!("/api2/json/nodes/{enc}/network"),
                    None,
                    Vec::new(),
                    &auth,
                )
                .await?;
            let after_arr = after_env
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let (after_map, new_digest) = extract_node_network_map(&after_arr);
            server.fleet.journal().record(RecordParams {
                cluster_id: rt.id.clone(),
                target: node_network_target(node),
                actor: caller.actor_label(),
                operation: format!("MCP Stage Network Interface ({iface})"),
                before_raw: before_map,
                after_raw: after_map,
                forced_modified_keys: BTreeSet::new(),
                digest: new_digest.clone(),
                rollback_of: None,
                custom_rev_id: None,
                custom_timestamp_ms: None,
            });
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "action": "stage",
                "iface": iface,
                "digest": new_digest,
                "pending_diff": after_env.get("changes").cloned().unwrap_or(serde_json::Value::Null)
            }))
        }
        "apply" | "revert" => {
            let net_env = rt
                .pve
                .proxy_pve_request(
                    reqwest::Method::GET,
                    &format!("/api2/json/nodes/{enc}/network"),
                    None,
                    Vec::new(),
                    &auth,
                )
                .await?;
            let existing = net_env
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let pending_diff = net_env
                .get("changes")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let force = opt_bool(args, "force", false)?;
            if action == "apply"
                && !force
                && let Some(mgmt_ip) = resolve_node_mgmt_ip_for_mcp(&rt, &auth, node).await
                && !existing.is_empty()
                && !existing.iter().any(|i| iface_carries_ip(i, &mgmt_ip))
            {
                return Err(ToolCallError::new(
                    "CONFLICT",
                    format!(
                        "Refusing to apply pending network config on node {node}: no interface retains management IP {mgmt_ip} (pass force=true to override)"
                    ),
                ));
            }

            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "stage_or_apply_node_network",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("{action} pending /etc/network/interfaces changes on node {node}"),
                        "target": format!("node/{node}/network"),
                        "has_pending": !pending_diff.trim().is_empty(),
                        "pending_diff": pending_diff,
                        "warnings": if action == "apply" {
                            vec!["Applying network config runs ifreload -a and may interrupt management connectivity if misconfigured".to_string()]
                        } else {
                            vec!["Reverting discards all staged /etc/network/interfaces edits".to_string()]
                        }
                    }),
                );
            }
            verify_confirm_token(server, caller, "stage_or_apply_node_network", args, &rt.id)?;

            let method = if action == "apply" {
                reqwest::Method::PUT
            } else {
                reqwest::Method::DELETE
            };
            let upid = send_pve_form(
                &rt,
                method,
                &format!("/api2/json/nodes/{enc}/network"),
                &[],
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "node": node,
                "action": action,
                "upid": upid
            }))
        }
        "wipe_disk" => {
            let disk = req_str(args, "disk")?;
            let dev_rel = disk.strip_prefix("/dev/").unwrap_or("");
            if dev_rel.is_empty()
                || disk.len() > 128
                || disk.contains("..")
                || disk.contains("//")
                || !dev_rel
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
            {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "disk must be a valid /dev/... block device path",
                ));
            }
            let disks: Vec<serde_json::Value> = rt
                .pve
                .get_json(&format!("/api2/json/nodes/{enc}/disks/list"), &auth)
                .await?;
            let found = disks
                .iter()
                .find(|d| d.get("devpath").and_then(|v| v.as_str()) == Some(disk))
                .ok_or_else(|| {
                    ToolCallError::new(
                        "NOT_FOUND",
                        format!("Disk '{disk}' not found on node {node}"),
                    )
                })?;
            let used = found
                .get("used")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            if !used.eq_ignore_ascii_case("unused") && !used.is_empty() {
                return Err(ToolCallError::new(
                    "CONFLICT",
                    format!("Refusing to wipe disk '{disk}': currently in use ({used})"),
                ));
            }

            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "stage_or_apply_node_network",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Irreversibly wipe unused block device '{disk}' on node {node}"),
                        "target": format!("node/{node}:{disk}"),
                        "disk_info": found,
                        "warnings": ["Wiping a disk destroys all partition tables and filesystem signatures"]
                    }),
                );
            }
            verify_confirm_token(server, caller, "stage_or_apply_node_network", args, &rt.id)?;

            let upid = send_pve_form(
                &rt,
                reqwest::Method::PUT,
                &format!("/api2/json/nodes/{enc}/disks/wipedisk"),
                &[("disk".into(), disk.to_string())],
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "node": node,
                "action": "wipe_disk",
                "disk": disk,
                "upid": upid
            }))
        }
        _ => unreachable!(),
    }
}

// =============================================================================
// #26 list_or_manage_hardware_mappings (read list; admin + dry_run upsert/delete)
// =============================================================================

pub(super) async fn tool_list_or_manage_hardware_mappings(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let kind = req_str(args, "kind")?.to_ascii_lowercase();
    if kind != "pci" && kind != "usb" {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "kind must be 'pci' or 'usb'",
        ));
    }
    let action = req_str(args, "action")?.to_ascii_lowercase();
    let min_scope = match action.as_str() {
        "list" => McpScope::Read,
        "upsert" | "delete" => McpScope::Admin,
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid hardware mapping action '{other}'"),
            ));
        }
    };
    require_scope(
        caller,
        min_scope,
        &format!("list_or_manage_hardware_mappings:{action}"),
    )?;

    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;
    let mapping_base = format!("/api2/json/cluster/mapping/{kind}");

    match action.as_str() {
        "list" => {
            let mappings_res = rt
                .pve
                .get_json::<Vec<serde_json::Value>>(&mapping_base, &auth)
                .await;
            let (mappings, supported) = match mappings_res {
                Ok(list) => (list, true),
                Err(_) => (Vec::new(), false),
            };
            let node_hw = if let Some(node) = opt_str(args, "node") {
                validate_strict_identifier(node, "node")?;
                rt.pve
                    .get_json::<Vec<serde_json::Value>>(
                        &format!("/api2/json/nodes/{}/hardware/{kind}", encode_seg(node)),
                        &auth,
                    )
                    .await
                    .ok()
            } else {
                None
            };
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "kind": kind,
                "cluster_mappings_supported": supported,
                "mappings": mappings,
                "node_hardware": node_hw
            }))
        }
        "upsert" => {
            let id = req_str(args, "id")?;
            validate_strict_identifier(id, "id")?;
            let raw_map_arr = args.get("map").and_then(|v| v.as_array()).ok_or_else(|| {
                ToolCallError::new("BAD_REQUEST", "upsert requires non-empty 'map' array")
            })?;
            if raw_map_arr.is_empty() || raw_map_arr.len() > 64 {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "map must contain between 1 and 64 node mapping entries",
                ));
            }
            let mut maps: Vec<String> = Vec::with_capacity(raw_map_arr.len());
            for item in raw_map_arr {
                let Some(raw_s) = item.as_str() else {
                    return Err(ToolCallError::new(
                        "BAD_REQUEST",
                        "all entries in 'map' must be strings",
                    ));
                };
                let s = raw_s.trim();
                if s.is_empty()
                    || s.len() > 512
                    || s.chars().any(|c| c.is_control())
                    || !s.contains("node=")
                {
                    return Err(ToolCallError::new(
                        "BAD_REQUEST",
                        "each mapping entry must be a printable property string containing 'node=<name>'",
                    ));
                }
                maps.push(s.to_string());
            }
            if let Some(desc) = opt_str(args, "description")
                && (desc.len() > 256 || desc.chars().any(|c| c.is_control()))
            {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    "description must be <= 256 printable characters",
                ));
            }

            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "list_or_manage_hardware_mappings",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Upsert cluster {kind} hardware mapping '{id}'"),
                        "target": format!("mapping/{kind}/{id}"),
                        "map": maps,
                        "warnings": ["Verify IOMMU group isolation before attaching PCI devices to VMs"]
                    }),
                );
            }
            verify_confirm_token(
                server,
                caller,
                "list_or_manage_hardware_mappings",
                args,
                &rt.id,
            )?;

            let caps = server.effective_capabilities(&rt, &auth).await;
            if !caps.supports_hardware_mappings {
                return Err(ToolCallError::capability_unsupported(format!(
                    "Cluster hardware mappings require Proxmox VE >= 8.0 (detected {})",
                    caps.version.raw_version
                )));
            }
            let existing: Vec<serde_json::Value> = rt
                .pve
                .get_json(&mapping_base, &auth)
                .await
                .unwrap_or_default();
            let already_exists = existing
                .iter()
                .any(|item| item.get("id").and_then(|v| v.as_str()) == Some(id));
            let mut body = serde_json::json!({ "map": maps });
            if !already_exists {
                body["id"] = serde_json::Value::String(id.to_string());
            }
            if let Some(desc) = opt_str(args, "description") {
                body["description"] = serde_json::Value::String(desc.to_string());
            }
            let raw_bytes = serde_json::to_vec(&body)
                .map_err(|e| ToolCallError::new("BAD_REQUEST", e.to_string()))?;
            let (method, path) = if already_exists {
                (
                    reqwest::Method::PUT,
                    format!("{mapping_base}/{}", encode_seg(id)),
                )
            } else {
                (reqwest::Method::POST, mapping_base.clone())
            };
            let env = rt
                .pve
                .proxy_pve_request(method, &path, Some("application/json"), raw_bytes, &auth)
                .await
                .map_err(|e| map_upstream_capability_error(e, "cluster hardware mappings"))?;
            let data = env.get("data").cloned().unwrap_or(env);
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "kind": kind,
                "action": "upsert",
                "id": id,
                "data": data
            }))
        }
        "delete" => {
            let id = req_str(args, "id")?;
            validate_strict_identifier(id, "id")?;
            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "list_or_manage_hardware_mappings",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Delete cluster {kind} hardware mapping '{id}'"),
                        "target": format!("mapping/{kind}/{id}"),
                        "warnings": ["VMs referencing this hardware mapping may fail to start"]
                    }),
                );
            }
            verify_confirm_token(
                server,
                caller,
                "list_or_manage_hardware_mappings",
                args,
                &rt.id,
            )?;

            let data = send_pve_form(
                &rt,
                reqwest::Method::DELETE,
                &format!("{mapping_base}/{}", encode_seg(id)),
                &[],
                &auth,
            )
            .await
            .map_err(|e| map_upstream_capability_error(e, "cluster hardware mappings"))?;
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "kind": kind,
                "action": "delete",
                "id": id,
                "data": data
            }))
        }
        _ => unreachable!(),
    }
}

// =============================================================================
// #27 inspect_task_or_events (read list/status/log; operator + dry_run stop_task)
// =============================================================================

pub(super) async fn tool_inspect_task_or_events(
    server: &McpServer,
    caller: &McpCallerContext,
    args: &serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let action = req_str(args, "action")?.to_ascii_lowercase();
    let min_scope = match action.as_str() {
        "list" | "status" | "log" => McpScope::Read,
        "stop_task" => McpScope::Operator,
        other => {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid task action '{other}'"),
            ));
        }
    };
    require_scope(
        caller,
        min_scope,
        &format!("inspect_task_or_events:{action}"),
    )?;

    let rt = server.resolve_cluster(caller, opt_str(args, "cluster_id"))?;
    let auth = server.resolve_upstream_auth(&rt)?;

    match action.as_str() {
        "list" => {
            let mut tasks: Vec<serde_json::Value> =
                rt.pve.get_json("/api2/json/cluster/tasks", &auth).await?;
            let node_f = opt_str(args, "node");
            let vmid_f = opt_u32(args, "vmid")?.map(|n| n.to_string());
            let running_only = opt_bool(args, "running_only", false)?;
            let limit = opt_u32(args, "limit")?.unwrap_or(50).clamp(1, 500) as usize;
            tasks.retain(|t| {
                if let Some(n) = node_f
                    && t.get("node").and_then(|v| v.as_str()) != Some(n)
                {
                    return false;
                }
                if let Some(ref vid) = vmid_f
                    && t.get("id").and_then(|v| v.as_str()) != Some(vid.as_str())
                {
                    return false;
                }
                !(running_only && t.get("endtime").is_some_and(|v| !v.is_null()))
            });
            tasks.truncate(limit);
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "count": tasks.len(),
                "tasks": tasks
            }))
        }
        "status" => {
            let node = req_str(args, "node")?;
            let upid = req_str(args, "upid")?;
            validate_strict_identifier(node, "node")?;
            validate_upid_segment(upid)?;
            let st: serde_json::Value = rt
                .pve
                .get_json(
                    &format!(
                        "/api2/json/nodes/{}/tasks/{}/status",
                        encode_seg(node),
                        encode_seg(upid)
                    ),
                    &auth,
                )
                .await?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "upid": upid,
                "status": st
            }))
        }
        "log" => {
            let node = req_str(args, "node")?;
            let upid = req_str(args, "upid")?;
            validate_strict_identifier(node, "node")?;
            validate_upid_segment(upid)?;
            let limit = opt_u32(args, "limit")?.unwrap_or(200).clamp(1, 500);
            let lines: Vec<serde_json::Value> = rt
                .pve
                .get_json(
                    &format!(
                        "/api2/json/nodes/{}/tasks/{}/log?start=0&limit={limit}",
                        encode_seg(node),
                        encode_seg(upid)
                    ),
                    &auth,
                )
                .await?;
            Ok(serde_json::json!({
                "cluster_id": rt.id,
                "node": node,
                "upid": upid,
                "lines": sanitize_json_value(serde_json::Value::Array(lines)),
                "untrusted_guest_output": true
            }))
        }
        "stop_task" => {
            let node = req_str(args, "node")?;
            let upid = req_str(args, "upid")?;
            validate_strict_identifier(node, "node")?;
            validate_upid_segment(upid)?;
            if is_dry_run_default_true(args)? {
                return build_dry_run_preview(
                    server,
                    caller,
                    "inspect_task_or_events",
                    args,
                    &rt.id,
                    serde_json::json!({
                        "summary": format!("Abort running UPID task '{upid}' on node {node}"),
                        "target": upid,
                        "warnings": ["Stopping an active migration, backup, or disk task may leave partial state"]
                    }),
                );
            }
            verify_confirm_token(server, caller, "inspect_task_or_events", args, &rt.id)?;

            let data = send_pve_form(
                &rt,
                reqwest::Method::DELETE,
                &format!(
                    "/api2/json/nodes/{}/tasks/{}",
                    encode_seg(node),
                    encode_seg(upid)
                ),
                &[],
                &auth,
            )
            .await?;
            rt.collector.notify_wake();
            Ok(serde_json::json!({
                "dry_run": false,
                "cluster_id": rt.id,
                "node": node,
                "upid": upid,
                "stopped": true,
                "data": data
            }))
        }
        _ => unreachable!(),
    }
}

async fn allocate_next_vmid(
    rt: &crate::pve::fleet::ClusterRuntime,
    auth: &crate::pve::client::UpstreamAuth,
) -> Result<u32, ToolCallError> {
    let raw: serde_json::Value = rt.pve.get_json("/api2/json/cluster/nextid", auth).await?;
    let id = raw
        .as_u64()
        .or_else(|| raw.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(100) as u32;
    validate_vmid(id)?;
    Ok(id)
}

fn validate_snapname(name: &str) -> Result<(), ToolCallError> {
    if name.is_empty()
        || name.eq_ignore_ascii_case("current")
        || name.len() > 40
        || !name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "invalid snapname: start with a letter, max 40 chars [a-zA-Z0-9_-], not 'current'",
        ));
    }
    Ok(())
}

fn json_obj_to_form(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<(String, String)> {
    let mut form = Vec::with_capacity(obj.len());
    for (k, v) in obj {
        let s = match v {
            serde_json::Value::Null => continue,
            serde_json::Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        form.push((k.clone(), s));
    }
    form
}

fn validate_guest_config_key(key: &str) -> Result<(), ToolCallError> {
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || key.contains("..")
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid guest config key '{key}'"),
        ));
    }
    Ok(())
}

fn is_forbidden_host_escape_key(key_lower: &str) -> bool {
    key_lower == "args"
        || key_lower == "hookscript"
        || key_lower == "lxc"
        || key_lower.starts_with("lxc.")
}

fn is_privileged_guest_config_key(key_lower: &str) -> bool {
    key_lower == "protection"
        || key_lower == "cipassword"
        || key_lower == "password"
        || key_lower.starts_with("hostpci")
        || key_lower.starts_with("usb")
        || key_lower.starts_with("dev")
}

fn validate_upid_segment(upid: &str) -> Result<(), ToolCallError> {
    if upid.is_empty()
        || upid.len() > 256
        || upid == "."
        || upid == ".."
        || !upid.starts_with("UPID:")
        || upid.contains("..")
        || upid.contains('/')
        || upid.contains('\\')
        || upid.contains('%')
        || upid.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "invalid UPID task identifier",
        ));
    }
    Ok(())
}

fn validate_firewall_form_map(
    obj: &serde_json::Map<String, serde_json::Value>,
    label: &str,
) -> Result<(), ToolCallError> {
    if obj.is_empty() || obj.len() > 32 {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("'{label}' must contain between 1 and 32 fields"),
        ));
    }
    for (k, v) in obj {
        if k.is_empty()
            || k.len() > 64
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || matches!(k.to_ascii_lowercase().as_str(), "digest" | "moveto")
        {
            return Err(ToolCallError::new(
                "BAD_REQUEST",
                format!("invalid field '{k}' in '{label}'"),
            ));
        }
        match v {
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
            serde_json::Value::String(s) => {
                if s.len() > 512 || s.chars().any(|c| c.is_control()) {
                    return Err(ToolCallError::new(
                        "BAD_REQUEST",
                        format!("invalid value for '{label}.{k}'"),
                    ));
                }
            }
            _ => {
                return Err(ToolCallError::new(
                    "BAD_REQUEST",
                    format!("nested objects/arrays are not allowed in '{label}.{k}'"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_dns_or_guest_name(raw: &str, field: &str) -> Result<(), ToolCallError> {
    if raw.is_empty()
        || raw.len() > 63
        || raw.contains("..")
        || !raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !raw
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid {field}: expected 1..63 ASCII [a-zA-Z0-9.-] DNS label"),
        ));
    }
    Ok(())
}

fn validate_pve_volid(raw: &str, field: &str) -> Result<(), ToolCallError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.contains(',')
        || raw.contains(';')
        || raw.contains("..")
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid {field}: forbidden characters or property-string delimiter"),
        ));
    }
    let Some((storage, rest)) = raw.split_once(':') else {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid {field}: expected '<storage>:<volume>' syntax"),
        ));
    };
    validate_strict_identifier(storage, field)?;
    if rest.is_empty()
        || rest.starts_with('/')
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid {field}: malformed volume path"),
        ));
    }
    Ok(())
}

fn validate_tags_str(raw: &str) -> Result<(), ToolCallError> {
    if raw.len() > 256 || raw.chars().any(|c| c.is_control()) {
        return Err(ToolCallError::new("BAD_REQUEST", "invalid tags string"));
    }
    Ok(())
}

fn validate_download_filename(raw: &str, field: &str) -> Result<(), ToolCallError> {
    if raw.is_empty()
        || raw.len() > 255
        || raw.starts_with('.')
        || raw.starts_with('-')
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.contains('\0')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid {field}: path traversal and unsafe characters are forbidden"),
        ));
    }
    Ok(())
}

fn validate_cidr_param(raw: &str) -> Result<(), ToolCallError> {
    let Some((addr, prefix_str)) = raw.split_once('/') else {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "invalid cidr: expected <ip>/<prefix>",
        ));
    };
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| ToolCallError::new("BAD_REQUEST", "invalid IP address in cidr"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| ToolCallError::new("BAD_REQUEST", "invalid prefix length in cidr"))?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid cidr prefix /{prefix}"),
        ));
    }
    Ok(())
}

fn validate_lxc_ip_param(raw: &str) -> Result<(), ToolCallError> {
    if raw.eq_ignore_ascii_case("dhcp") || raw.eq_ignore_ascii_case("manual") {
        return Ok(());
    }
    if raw.contains(',') || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "invalid ip: expected 'dhcp', 'manual', or <ip>/<prefix>",
        ));
    }
    validate_cidr_param(raw)
}

fn canonical_ip_eq(a: &str, b: &str) -> bool {
    let ca = a
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
        .unwrap_or_else(|| a.to_string());
    let cb = b
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
        .unwrap_or_else(|| b.to_string());
    ca == cb
}

fn iface_carries_ip(item: &serde_json::Value, mgmt_ip: &str) -> bool {
    for key in ["address", "address6"] {
        if let Some(addr) = item.get(key).and_then(|v| v.as_str())
            && canonical_ip_eq(addr, mgmt_ip)
        {
            return true;
        }
    }
    for key in ["cidr", "cidr6"] {
        if let Some(cidr) = item.get(key).and_then(|v| v.as_str())
            && let Some((addr, _)) = cidr.split_once('/')
            && canonical_ip_eq(addr, mgmt_ip)
        {
            return true;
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

async fn resolve_node_mgmt_ip_for_mcp(
    rt: &ClusterRuntime,
    auth: &UpstreamAuth,
    node: &str,
) -> Option<String> {
    let snap = rt.collector.snapshot().await;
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
    let status: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/status", auth)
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
    let resolved = rt.pve.resolve_node_url(node, &[]);
    if let Some(host) = resolved.host_str()
        && let Ok(ip) = host.parse::<IpAddr>()
        && !ip.is_loopback()
    {
        return Some(ip.to_canonical().to_string());
    }
    None
}
