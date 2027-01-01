//! Stage M1: Exact 28-Tool Semantic Catalog Across 15 Proxmox VE Domains.

mod mut_handlers;
mod read_handlers;
mod schemas;

use crate::error::AppError;
use crate::mcp::tokens::McpScope;
use crate::mcp::{McpCallerContext, McpServer, ToolCallError};
use crate::pve::client::UpstreamAuth;
use crate::pve::fleet::ClusterRuntime;
use crate::security::{validate_strict_identifier, validate_vmid};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

pub use read_handlers::{build_cluster_advisor_report, build_fleet_clusters_payload};
pub use schemas::list_tool_definitions;

pub const ALL_TOOL_NAMES: [&str; 28] = [
    "cluster_overview",
    "list_fleet_clusters",
    "remote_migrate_guest",
    "advisor_findings",
    "list_guests",
    "inspect_guest",
    "guest_power",
    "clone_or_migrate_guest",
    "delete_guest",
    "update_guest_resources",
    "create_vm",
    "create_lxc",
    "export_guest_iac",
    "guest_agent_exec",
    "guest_agent_maintenance",
    "manage_snapshots",
    "timemachine_diff_or_rollback",
    "trigger_backup",
    "audit_backup_status",
    "storage_overview",
    "pull_storage_template_or_oci",
    "simulate_firewall_packet",
    "manage_firewall_rules",
    "node_apt_or_network_status",
    "stage_or_apply_node_network",
    "list_or_manage_hardware_mappings",
    "inspect_task_or_events",
    "panel_doctor_and_meta",
];

pub fn is_known_tool(name: &str) -> bool {
    ALL_TOOL_NAMES.contains(&name)
}

pub fn is_default_dry_run_tool(name: &str) -> bool {
    matches!(
        name,
        "remote_migrate_guest"
            | "guest_power"
            | "delete_guest"
            | "update_guest_resources"
            | "guest_agent_exec"
            | "guest_agent_maintenance"
            | "manage_snapshots"
            | "timemachine_diff_or_rollback"
            | "manage_firewall_rules"
            | "stage_or_apply_node_network"
            | "list_or_manage_hardware_mappings"
            | "inspect_task_or_events"
    )
}

pub async fn call_tool(
    server: &McpServer,
    caller: &McpCallerContext,
    tool_name: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    match tool_name {
        "cluster_overview" => read_handlers::tool_cluster_overview(server, caller, &args).await,
        "list_fleet_clusters" => read_handlers::tool_list_fleet_clusters(server, caller).await,
        "remote_migrate_guest" => {
            mut_handlers::tool_remote_migrate_guest(server, caller, &args).await
        }
        "advisor_findings" => read_handlers::tool_advisor_findings(server, caller, &args).await,
        "list_guests" => read_handlers::tool_list_guests(server, caller, &args).await,
        "inspect_guest" => read_handlers::tool_inspect_guest(server, caller, &args).await,
        "guest_power" => mut_handlers::tool_guest_power(server, caller, &args).await,
        "clone_or_migrate_guest" => {
            mut_handlers::tool_clone_or_migrate_guest(server, caller, &args).await
        }
        "delete_guest" => mut_handlers::tool_delete_guest(server, caller, &args).await,
        "update_guest_resources" => {
            mut_handlers::tool_update_guest_resources(server, caller, &args).await
        }
        "create_vm" => mut_handlers::tool_create_vm(server, caller, &args).await,
        "create_lxc" => mut_handlers::tool_create_lxc(server, caller, &args).await,
        "export_guest_iac" => read_handlers::tool_export_guest_iac(server, caller, &args).await,
        "guest_agent_exec" => mut_handlers::tool_guest_agent_exec(server, caller, &args).await,
        "guest_agent_maintenance" => {
            mut_handlers::tool_guest_agent_maintenance(server, caller, &args).await
        }
        "manage_snapshots" => mut_handlers::tool_manage_snapshots(server, caller, &args).await,
        "timemachine_diff_or_rollback" => {
            mut_handlers::tool_timemachine_diff_or_rollback(server, caller, &args).await
        }
        "trigger_backup" => mut_handlers::tool_trigger_backup(server, caller, &args).await,
        "audit_backup_status" => {
            read_handlers::tool_audit_backup_status(server, caller, &args).await
        }
        "storage_overview" => read_handlers::tool_storage_overview(server, caller, &args).await,
        "pull_storage_template_or_oci" => {
            mut_handlers::tool_pull_storage_template_or_oci(server, caller, &args).await
        }
        "simulate_firewall_packet" => {
            read_handlers::tool_simulate_firewall_packet(server, caller, &args).await
        }
        "manage_firewall_rules" => {
            mut_handlers::tool_manage_firewall_rules(server, caller, &args).await
        }
        "node_apt_or_network_status" => {
            read_handlers::tool_node_apt_or_network_status(server, caller, &args).await
        }
        "stage_or_apply_node_network" => {
            mut_handlers::tool_stage_or_apply_node_network(server, caller, &args).await
        }
        "list_or_manage_hardware_mappings" => {
            mut_handlers::tool_list_or_manage_hardware_mappings(server, caller, &args).await
        }
        "inspect_task_or_events" => {
            mut_handlers::tool_inspect_task_or_events(server, caller, &args).await
        }
        "panel_doctor_and_meta" => read_handlers::tool_panel_doctor_and_meta(server, caller).await,
        _ => Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("Unknown MCP tool '{tool_name}'"),
        )),
    }
}

pub(super) fn require_scope(
    caller: &McpCallerContext,
    required: McpScope,
    action_desc: &str,
) -> Result<(), ToolCallError> {
    if caller.scope.allows(required) {
        Ok(())
    } else {
        Err(ToolCallError::scope_insufficient(
            required,
            caller.scope,
            action_desc,
        ))
    }
}

/// Checks whether the caller requested a dry-run preview (defaulting to `true` when omitted).
/// Rejects non-boolean non-null values (e.g. `"false"` or `0`) fail-closed with `BAD_REQUEST`.
pub(super) fn is_dry_run_default_true(args: &serde_json::Value) -> Result<bool, ToolCallError> {
    opt_bool(args, "dry_run", true)
}

pub(super) fn opt_bool_opt(
    args: &serde_json::Value,
    key: &str,
) -> Result<Option<bool>, ToolCallError> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("field '{key}' must be a boolean (true or false)"),
        )),
    }
}

pub(super) fn opt_str<'a>(args: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(super) fn req_str<'a>(
    args: &'a serde_json::Value,
    key: &str,
) -> Result<&'a str, ToolCallError> {
    opt_str(args, key).ok_or_else(|| {
        ToolCallError::new(
            "BAD_REQUEST",
            format!("missing required string field '{key}'"),
        )
    })
}

pub(super) fn opt_u32(args: &serde_json::Value, key: &str) -> Result<Option<u32>, ToolCallError> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .map(Some)
            .ok_or_else(|| ToolCallError::new("BAD_REQUEST", format!("invalid integer '{key}'"))),
        Some(serde_json::Value::String(s)) => s
            .trim()
            .parse::<u32>()
            .map(Some)
            .map_err(|_| ToolCallError::new("BAD_REQUEST", format!("invalid integer '{key}'"))),
        _ => Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("field '{key}' must be an integer"),
        )),
    }
}

pub(super) fn req_vmid(args: &serde_json::Value) -> Result<u32, ToolCallError> {
    let id = opt_u32(args, "vmid")?
        .ok_or_else(|| ToolCallError::new("BAD_REQUEST", "missing required integer 'vmid'"))?;
    validate_vmid(id)?;
    Ok(id)
}

pub(super) fn opt_bool(
    args: &serde_json::Value,
    key: &str,
    default: bool,
) -> Result<bool, ToolCallError> {
    Ok(opt_bool_opt(args, key)?.unwrap_or(default))
}

pub(super) fn encode_seg(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

pub(super) fn is_truthy_json(val: Option<&serde_json::Value>) -> bool {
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

pub(super) fn validate_guest_type(raw: &str) -> Result<&'static str, ToolCallError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        other => Err(ToolCallError::new(
            "BAD_REQUEST",
            format!("invalid guest_type '{other}': expected 'qemu' or 'lxc'"),
        )),
    }
}

pub(super) fn validate_digest(raw: &str) -> Result<(), ToolCallError> {
    if !(raw.len() == 40 || raw.len() == 64) || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ToolCallError::new(
            "BAD_REQUEST",
            "invalid digest: expected 40-char SHA1 or 64-char SHA256 hex string",
        ));
    }
    Ok(())
}

/// Resolves `(node, guest_type)` for a VMID from explicit args or `/cluster/resources?type=vm`.
pub(super) async fn resolve_guest_location(
    rt: &ClusterRuntime,
    auth: &UpstreamAuth,
    vmid: u32,
    node_hint: Option<&str>,
    gtype_hint: Option<&str>,
) -> Result<(String, String, serde_json::Value), ToolCallError> {
    if let Some(n) = node_hint {
        validate_strict_identifier(n, "node")?;
    }
    let validated_gtype = gtype_hint.map(validate_guest_type).transpose()?;
    let resources: Vec<serde_json::Value> = rt
        .pve
        .get_json("/api2/json/cluster/resources?type=vm", auth)
        .await?;
    let found = resources.into_iter().find(|r| {
        let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let matches_type = match validated_gtype {
            Some(gt) => rtype == gt,
            None => rtype == "qemu" || rtype == "lxc",
        };
        let matches_vmid = r.get("vmid").and_then(|v| v.as_u64()) == Some(u64::from(vmid));
        let matches_node = match node_hint {
            Some(n) => r.get("node").and_then(|v| v.as_str()) == Some(n),
            None => true,
        };
        matches_type && matches_vmid && matches_node
    });

    let Some(row) = found else {
        return Err(ToolCallError::new(
            "NOT_FOUND",
            format!("Guest VMID {vmid} not found in cluster '{}'", rt.id),
        ));
    };
    let node = row
        .get("node")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let gtype = row
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("qemu")
        .to_string();
    validate_strict_identifier(&node, "node")?;
    Ok((node, gtype, row))
}

fn encode_form_urlencoded(form: &[(String, String)]) -> Vec<u8> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in form {
        ser.append_pair(k, v);
    }
    ser.finish().into_bytes()
}

pub(super) async fn send_pve_form(
    rt: &ClusterRuntime,
    method: reqwest::Method,
    path: &str,
    form: &[(String, String)],
    auth: &UpstreamAuth,
) -> Result<serde_json::Value, AppError> {
    let body = encode_form_urlencoded(form);
    let env = rt
        .pve
        .proxy_pve_request(
            method,
            path,
            Some("application/x-www-form-urlencoded"),
            body,
            auth,
        )
        .await?;
    Ok(env.get("data").cloned().unwrap_or(serde_json::Value::Null))
}

pub(super) fn map_upstream_capability_error(err: AppError, feature: &str) -> ToolCallError {
    match &err {
        AppError::UpstreamStatus { status, .. } if matches!(status.as_u16(), 404 | 501) => {
            ToolCallError::capability_unsupported(format!(
                "Upstream Proxmox VE endpoint for {feature} is not supported on this host/version (HTTP {})",
                status.as_u16()
            ))
        }
        _ => ToolCallError::from(err),
    }
}

/// Builds a standardized dry-run preview envelope with a freshly minted server-bound `confirm_token`.
pub(super) fn build_dry_run_preview(
    server: &McpServer,
    caller: &McpCallerContext,
    tool_name: &str,
    args: &serde_json::Value,
    cluster_id: &str,
    impact_preview: serde_json::Value,
) -> Result<serde_json::Value, ToolCallError> {
    let minted =
        server
            .confirm
            .mint(tool_name, args, &caller.caller_id, caller.scope, cluster_id)?;
    Ok(serde_json::json!({
        "dry_run": true,
        "tool": tool_name,
        "cluster_id": cluster_id,
        "impact_preview": impact_preview,
        "confirm_token": minted.token,
        "expires_in_secs": minted.expires_in_secs
    }))
}

/// Verifies and consumes a single-use `confirm_token` for `dry_run: false` execution.
pub(super) fn verify_confirm_token(
    server: &McpServer,
    caller: &McpCallerContext,
    tool_name: &str,
    args: &serde_json::Value,
    cluster_id: &str,
) -> Result<(), ToolCallError> {
    let tok = match args.get("confirm_token") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Some(_) => {
            return Err(ToolCallError::new(
                crate::mcp::confirm::ERR_CONFIRM_TOKEN_INVALID,
                "field 'confirm_token' must be a string",
            ));
        }
    };
    server.confirm.verify_and_consume(
        tok,
        tool_name,
        args,
        &caller.caller_id,
        caller.scope,
        cluster_id,
    )?;
    Ok(())
}
