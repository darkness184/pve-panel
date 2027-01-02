//! Stage M4: Live OpenAPI 3.1.0 Specification (`GET /api/openapi.json`).
//!
//! Pure `serde_json` OpenAPI 3.1.0 document generator with zero external dependencies,
//! dynamic `brand_title` and `CARGO_PKG_VERSION`, relative server root (`/`), zero
//! hardcoded host/port/IP literals, and accurate security scheme & route coverage
//! across REST, Streamable HTTP `/mcp`, SSE `/api/events`, and `/ws/*` upgrades.

use crate::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

#[derive(Clone, Copy)]
enum AuthPolicy {
    Public,
    SessionRead,
    SessionCsrf,
    McpBearer,
}

impl AuthPolicy {
    fn security_json(self) -> Value {
        match self {
            Self::Public => json!([]),
            Self::SessionRead => json!([{ "PanelSessionCookie": [] }]),
            Self::SessionCsrf => json!([{ "PanelSessionCookie": [], "PanelCsrfHeader": [] }]),
            Self::McpBearer => json!([{ "McpBearerToken": [] }]),
        }
    }
}

struct OpSpec<'a> {
    method: &'a str,
    operation_id: &'a str,
    tag: &'a str,
    summary: &'a str,
    description: &'a str,
    auth: AuthPolicy,
    query_params: Vec<Value>,
    request_body: Option<Value>,
    responses: Value,
}

fn path_params_for(path: &str) -> Vec<Value> {
    let mut params = Vec::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        let name = &after[..end];
        let (schema, desc) = match name {
            "vmid" => (
                json!({ "type": "integer", "minimum": 100, "maximum": 999_999_999 }),
                "Proxmox VE guest numeric VMID",
            ),
            "pos" | "osdid" => (
                json!({ "type": "integer", "minimum": 0 }),
                "Zero-based numeric identifier or rule position",
            ),
            "guest_type" => (
                json!({ "type": "string", "enum": ["qemu", "lxc"] }),
                "Guest type ('qemu' or 'lxc')",
            ),
            "scope" => (
                json!({ "type": "string", "enum": ["guest", "node_network", "firewall"] }),
                "Time-Machine journal scope",
            ),
            "action" => (
                json!({ "type": "string" }),
                "Action name for the target resource",
            ),
            "kind" => (
                json!({ "type": "string" }),
                "Resource or endpoint kind identifier",
            ),
            _ => (
                json!({ "type": "string", "minLength": 1 }),
                "Validated resource path identifier",
            ),
        };
        params.push(json!({
            "name": name,
            "in": "path",
            "required": true,
            "description": desc,
            "schema": schema
        }));
        rest = &after[end + 1..];
    }
    params
}

fn qparam(name: &str, required: bool, schema: Value, description: &str) -> Value {
    json!({
        "name": name,
        "in": "query",
        "required": required,
        "description": description,
        "schema": schema
    })
}

fn json_body(schema: Value, required: bool, description: &str) -> Value {
    json!({
        "required": required,
        "description": description,
        "content": {
            "application/json": {
                "schema": schema
            }
        }
    })
}

fn ok_json_responses(ok_schema: Value, ok_desc: &str, auth: AuthPolicy) -> Value {
    let mut map = Map::new();
    map.insert(
        "200".to_string(),
        json!({
            "description": ok_desc,
            "content": {
                "application/json": {
                    "schema": ok_schema
                }
            }
        }),
    );
    map.insert(
        "400".to_string(),
        json!({
            "description": "Validation or bad request error",
            "content": {
                "application/json": {
                    "schema": { "$ref": "#/components/schemas/ErrorEnvelope" }
                }
            }
        }),
    );
    match auth {
        AuthPolicy::Public => {}
        AuthPolicy::SessionRead => {
            map.insert(
                "401".to_string(),
                json!({
                    "description": "Authentication required (missing or expired pve_panel_sid session cookie)",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/ErrorEnvelope" }
                        }
                    }
                }),
            );
        }
        AuthPolicy::SessionCsrf => {
            map.insert(
                "401".to_string(),
                json!({
                    "description": "Authentication required",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/ErrorEnvelope" }
                        }
                    }
                }),
            );
            map.insert(
                "403".to_string(),
                json!({
                    "description": "Missing/invalid X-Panel-CSRF token, origin mismatch, or forbidden action",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/ErrorEnvelope" }
                        }
                    }
                }),
            );
        }
        AuthPolicy::McpBearer => {
            map.insert(
                "401".to_string(),
                json!({
                    "description": "Missing, invalid, expired, or revoked MCP Bearer API key (WWW-Authenticate: Bearer realm=\"pve-panel-mcp\")",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/McpHttpError" }
                        }
                    }
                }),
            );
            map.insert(
                "429".to_string(),
                json!({
                    "description": "Rate limited by LoginJail after repeated failed MCP auth attempts (Retry-After header set)",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/McpHttpError" }
                        }
                    }
                }),
            );
        }
    }
    Value::Object(map)
}

fn add_op(paths: &mut Map<String, Value>, path: &str, spec: OpSpec<'_>) {
    let entry = paths
        .entry(path.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(path_obj) = entry.as_object_mut() else {
        return;
    };

    let mut params = path_params_for(path);
    params.extend(spec.query_params);

    let mut op = Map::new();
    op.insert("operationId".to_string(), json!(spec.operation_id));
    op.insert("tags".to_string(), json!([spec.tag]));
    op.insert("summary".to_string(), json!(spec.summary));
    op.insert("description".to_string(), json!(spec.description));
    op.insert("security".to_string(), spec.auth.security_json());
    if !params.is_empty() {
        op.insert("parameters".to_string(), Value::Array(params));
    }
    if let Some(body) = spec.request_body {
        op.insert("requestBody".to_string(), body);
    }
    op.insert("responses".to_string(), spec.responses);

    path_obj.insert(spec.method.to_string(), Value::Object(op));
}

fn add_get(
    paths: &mut Map<String, Value>,
    path: &str,
    operation_id: &str,
    tag: &str,
    summary: &str,
    description: &str,
) {
    add_op(
        paths,
        path,
        OpSpec {
            method: "get",
            operation_id,
            tag,
            summary,
            description,
            auth: AuthPolicy::SessionRead,
            query_params: Vec::new(),
            request_body: None,
            responses: ok_json_responses(
                json!({ "$ref": "#/components/schemas/DataEnvelope" }),
                "Successful JSON response",
                AuthPolicy::SessionRead,
            ),
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn add_mut(
    paths: &mut Map<String, Value>,
    path: &str,
    method: &str,
    operation_id: &str,
    tag: &str,
    summary: &str,
    description: &str,
    req_schema: Option<Value>,
    resp_schema: Value,
) {
    let request_body = req_schema.map(|s| json_body(s, true, "JSON request payload"));
    add_op(
        paths,
        path,
        OpSpec {
            method,
            operation_id,
            tag,
            summary,
            description,
            auth: AuthPolicy::SessionCsrf,
            query_params: Vec::new(),
            request_body,
            responses: ok_json_responses(
                resp_schema,
                "Mutation completed or UPID task dispatched",
                AuthPolicy::SessionCsrf,
            ),
        },
    );
}

fn data_ref() -> Value {
    json!({ "$ref": "#/components/schemas/DataEnvelope" })
}

fn upid_ref() -> Value {
    json!({ "$ref": "#/components/schemas/UpidResponse" })
}

fn generic_obj() -> Value {
    json!({ "type": "object", "additionalProperties": true })
}

fn add_system_and_auth_paths(paths: &mut Map<String, Value>) {
    // System & Metadata
    add_op(
        paths,
        "/api/meta",
        OpSpec {
            method: "get",
            operation_id: "getMeta",
            tag: "System",
            summary: "Fetch panel metadata, security profile, PVE capabilities, and update status",
            description: "Unauthenticated discovery endpoint returning non-secret panel branding, active cluster capabilities, TLS/profile posture, and CVE advisory banner metadata.",
            auth: AuthPolicy::Public,
            query_params: Vec::new(),
            request_body: None,
            responses: ok_json_responses(
                json!({ "$ref": "#/components/schemas/MetaResponse" }),
                "Panel metadata",
                AuthPolicy::Public,
            ),
        },
    );
    add_op(
        paths,
        "/api/openapi.json",
        OpSpec {
            method: "get",
            operation_id: "getOpenApiSpec",
            tag: "System",
            summary: "Fetch live OpenAPI 3.1.0 specification document",
            description: "Unauthenticated machine-readable OpenAPI 3.1.0 JSON schema describing all REST, Streamable HTTP MCP, SSE, and WebSocket console endpoints.",
            auth: AuthPolicy::Public,
            query_params: Vec::new(),
            request_body: None,
            responses: ok_json_responses(
                generic_obj(),
                "OpenAPI 3.1.0 JSON document",
                AuthPolicy::Public,
            ),
        },
    );
    add_get(
        paths,
        "/api/system/diagnostics",
        "getSystemDiagnostics",
        "System",
        "Fetch redacted support diagnostics (equivalent to `pve-panel doctor --json`)",
        "Returns 100%-scrubbed panel, TLS, config schema, MCP scope counts, update status, and cluster capability diagnostics with zero raw IPs, hostnames, OS usernames, or secrets.",
    );
    add_get(
        paths,
        "/api/system/update",
        "getSystemUpdateStatus",
        "System",
        "Get cached 6-hour update checker, web update-center fields & security advisory status",
        "Returns top-level and nested `data` fields: current_version, latest_version, update_available, security_required, release_url, checked_at, self_update_writable, runtime_mode, upgrade_command, plus verified CVE advisory metadata.",
    );
    add_mut(
        paths,
        "/api/system/update/check",
        "post",
        "checkSystemUpdates",
        "System",
        "Trigger immediate update check (30-second rate limit)",
        "Forces a fresh check against the configured release redirect/manifest endpoint without polling api.github.com. Limited to once per 30 seconds (HTTP 429 with Retry-After).",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/system/update/apply",
        "post",
        "applySystemUpdate",
        "System",
        "Admin-only 1-click verified atomic self-update and restart",
        "Requires an admin panel session and X-Panel-CSRF. Refuses containers, --no-self-update, or non-writable binary directories. Verifies SHA256SUMS and atomic .prev swap with self-test rollback before clean re-exec.",
        None,
        data_ref(),
    );

    // Authentication
    add_op(
        paths,
        "/api/auth/realms",
        OpSpec {
            method: "get",
            operation_id: "listAuthRealms",
            tag: "Auth",
            summary: "List Proxmox VE authentication realms",
            description: "Returns sanitized realm metadata (`realm`, `type`, `comment`, `default`, `tfa`) for the active cluster.",
            auth: AuthPolicy::Public,
            query_params: Vec::new(),
            request_body: None,
            responses: ok_json_responses(
                generic_obj(),
                "Available Proxmox VE realms",
                AuthPolicy::Public,
            ),
        },
    );
    add_op(
        paths,
        "/api/auth/status",
        OpSpec {
            method: "get",
            operation_id: "getAuthStatus",
            tag: "Auth",
            summary: "Check current browser session authentication status",
            description: "Returns session authentication state, active cluster ID, CSRF token (when authenticated), and upstream PVE ticket availability.",
            auth: AuthPolicy::Public,
            query_params: Vec::new(),
            request_body: None,
            responses: ok_json_responses(
                generic_obj(),
                "Authentication status",
                AuthPolicy::Public,
            ),
        },
    );
    add_op(
        paths,
        "/api/auth/login",
        OpSpec {
            method: "post",
            operation_id: "loginSession",
            tag: "Auth",
            summary: "Authenticate and create a server-side panel session",
            description: "Supports Mode A Pass-Through PVE login (with 2FA challenge support) and Mode B Appliance password login. Enforces same-origin checks and LoginJail rate limiting.",
            auth: AuthPolicy::Public,
            query_params: Vec::new(),
            request_body: Some(json_body(
                json!({ "$ref": "#/components/schemas/LoginRequest" }),
                true,
                "Login credentials and optional remember_me flag",
            )),
            responses: ok_json_responses(
                json!({ "$ref": "#/components/schemas/LoginResponse" }),
                "Authenticated session or 2FA challenge response",
                AuthPolicy::Public,
            ),
        },
    );
    add_op(
        paths,
        "/api/auth/tfa",
        OpSpec {
            method: "post",
            operation_id: "verifyTfaChallenge",
            tag: "Auth",
            summary: "Complete a pending Proxmox VE 2FA/TOTP challenge",
            description: "Submits a TOTP/2FA verification code against a pending challenge_id issued by login or ticket elevation.",
            auth: AuthPolicy::Public,
            query_params: Vec::new(),
            request_body: Some(json_body(
                json!({ "$ref": "#/components/schemas/TfaRequest" }),
                true,
                "2FA challenge ID and verification code",
            )),
            responses: ok_json_responses(
                json!({ "$ref": "#/components/schemas/LoginResponse" }),
                "Verified session response",
                AuthPolicy::Public,
            ),
        },
    );
    add_mut(
        paths,
        "/api/auth/elevate-ticket",
        "post",
        "elevateSessionTicket",
        "Auth",
        "Just-In-Time Proxmox VE ticket elevation for Appliance Mode consoles",
        "Obtains a server-side PVEAuthCookie for termproxy-backed Node/LXC/Serial shells without exposing upstream tickets to the browser.",
        Some(json!({ "$ref": "#/components/schemas/ElevateTicketRequest" })),
        generic_obj(),
    );
    add_mut(
        paths,
        "/api/auth/logout",
        "post",
        "logoutSession",
        "Auth",
        "Terminate the active panel session and clear session cookie",
        "Invalidates the server-side session and removes cluster-scoped session state.",
        None,
        generic_obj(),
    );
}

fn add_fleet_and_events_paths(paths: &mut Map<String, Value>) {
    add_get(
        paths,
        "/api/clusters",
        "listFleetClusters",
        "Fleet",
        "List all registered clusters with live health summaries",
        "Returns configured, mock, and runtime clusters managed by FleetRegistry with redacted URLs and live capacity/quorum summaries.",
    );
    add_mut(
        paths,
        "/api/clusters",
        "post",
        "createRuntimeCluster",
        "Fleet",
        "Register a runtime cluster profile in FleetRegistry",
        "Adds a multi-URL Proxmox VE cluster profile at runtime with optional API token and TLS verification setting.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/clusters/{id}/activate",
        "post",
        "activateFleetCluster",
        "Fleet",
        "Switch the active cluster bound to the current session",
        "Binds subsequent session REST, SSE, and WebSocket requests to the specified cluster ID.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/clusters/{id}",
        "delete",
        "deleteRuntimeCluster",
        "Fleet",
        "Remove a runtime cluster profile",
        "Stops the cluster collector, purges cluster-scoped session tickets, and removes a runtime-added cluster.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/snapshot",
        "getClusterSnapshot",
        "Fleet",
        "Fetch latest cached cluster snapshot (resources, tasks, status)",
        "Returns the single-flight collector snapshot for the active or X-Cluster-Id selected cluster.",
    );
    add_op(
        paths,
        "/api/events",
        OpSpec {
            method: "get",
            operation_id: "streamClusterEvents",
            tag: "Fleet",
            summary: "Subscribe to Server-Sent Events (SSE) live cluster stream",
            description: "Streams initial `snapshot`, minimal keyed `diff`, `failover`, and `health` events over `text/event-stream` with 15s keepalives and `X-Accel-Buffering: no`.",
            auth: AuthPolicy::SessionRead,
            query_params: vec![qparam(
                "cluster",
                false,
                json!({ "type": "string" }),
                "Optional target cluster ID override",
            )],
            request_body: None,
            responses: json!({
                "200": {
                    "description": "Server-Sent Events stream (`event: snapshot`, `event: diff`, `event: failover`, `event: health`)",
                    "content": {
                        "text/event-stream": {
                            "schema": { "type": "string" }
                        }
                    }
                },
                "401": {
                    "description": "Authentication required",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/ErrorEnvelope" }
                        }
                    }
                }
            }),
        },
    );
}

fn add_cluster_and_datacenter_paths(paths: &mut Map<String, Value>) {
    add_get(
        paths,
        "/api/cluster/overview",
        "getClusterOverview",
        "Cluster",
        "Get Datacenter quorum, aggregated gauges, and Top-10 resource consumers",
        "Returns quorum state, CPU/RAM/storage totals, node states, and Top-10 CPU, memory, and I/O guest consumers.",
    );
    add_get(
        paths,
        "/api/cluster/advisor",
        "getClusterAdvisor",
        "Cluster",
        "Get Proactive Health Advisor cluster telemetry",
        "Returns backup job coverage, snapshot ages, guest agent status, and APT repository data for the 5-rule Health Advisor.",
    );
    add_mut(
        paths,
        "/api/cluster/bulk",
        "post",
        "runClusterBulkAction",
        "Cluster",
        "Execute bulk guest operations across selected VMIDs",
        "Supports start, shutdown, stop, migrate, snapshot, backup, and tag operations across up to 100 guests.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/nextid",
        "getClusterNextId",
        "Cluster",
        "Allocate next free Proxmox VE VMID",
        "Queries `/cluster/nextid` for collision-free VM/LXC ID allocation.",
    );

    // Storage Plugin CRUD
    add_get(
        paths,
        "/api/cluster/storage",
        "listClusterStoragePlugins",
        "Cluster",
        "List datacenter storage plugin definitions",
        "Lists cluster storage plugins (automatically hiding `glusterfs` on PVE 9+).",
    );
    add_mut(
        paths,
        "/api/cluster/storage",
        "post",
        "createClusterStoragePlugin",
        "Cluster",
        "Create a datacenter storage plugin",
        "Creates dir, lvm, lvmthin, zfspool, nfs, cifs, pbs, rbd, cephfs, or iscsi storage (blocks glusterfs on PVE 9+).",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/storage/{storage}",
        "getClusterStoragePlugin",
        "Cluster",
        "Get a single storage plugin configuration",
        "Returns sanitized storage plugin config and SHA1 digest.",
    );
    add_mut(
        paths,
        "/api/cluster/storage/{storage}",
        "put",
        "updateClusterStoragePlugin",
        "Cluster",
        "Update a datacenter storage plugin (digest locked)",
        "Updates storage plugin attributes with optimistic digest concurrency verification.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/storage/{storage}",
        "delete",
        "deleteClusterStoragePlugin",
        "Cluster",
        "Delete a datacenter storage plugin",
        "Deletes a non-default storage plugin definition.",
        None,
        data_ref(),
    );

    // Backup Jobs, PBS Protection Audit & Replication
    add_get(
        paths,
        "/api/cluster/backup/audit",
        "getClusterBackupAudit",
        "Cluster",
        "Get 4-state PBS backup verification & protection audit",
        "Classifies every non-template guest into Verified, Unverified, Stale > 7d, or Unprotected using PBS verification metadata and scheduled jobs.",
    );
    add_get(
        paths,
        "/api/cluster/backup",
        "listClusterBackupJobs",
        "Cluster",
        "List scheduled cluster backup jobs",
        "Returns `/cluster/backup` schedules and retention rules.",
    );
    add_mut(
        paths,
        "/api/cluster/backup",
        "post",
        "createClusterBackupJob",
        "Cluster",
        "Create a scheduled backup job",
        "Creates a Proxmox VE scheduled vzdump backup job with prune-backups retention.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/backup/{id}",
        "put",
        "updateClusterBackupJob",
        "Cluster",
        "Update a scheduled backup job",
        "Updates an existing scheduled backup job.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/backup/{id}",
        "delete",
        "deleteClusterBackupJob",
        "Cluster",
        "Delete a scheduled backup job",
        "Removes a scheduled backup job.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/backup/{id}/run",
        "post",
        "runClusterBackupJobNow",
        "Cluster",
        "Trigger immediate execution of a scheduled backup job",
        "Dispatches an immediate vzdump UPID task for the selected backup job.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/cluster/replication",
        "listClusterReplicationJobs",
        "Cluster",
        "List ZFS storage replication jobs",
        "Returns `/cluster/replication` schedules.",
    );
    add_mut(
        paths,
        "/api/cluster/replication",
        "post",
        "createClusterReplicationJob",
        "Cluster",
        "Create a ZFS replication job",
        "Creates a guest storage replication schedule.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/replication/{id}",
        "put",
        "updateClusterReplicationJob",
        "Cluster",
        "Update a ZFS replication job",
        "Updates a ZFS replication job.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/replication/{id}",
        "delete",
        "deleteClusterReplicationJob",
        "Cluster",
        "Delete a ZFS replication job",
        "Deletes a ZFS replication job.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/replication/{id}/run",
        "post",
        "runClusterReplicationJobNow",
        "Cluster",
        "Trigger immediate ZFS replication run",
        "Triggers immediate `zfssync` UPID execution.",
        Some(generic_obj()),
        upid_ref(),
    );

    // Hardware Resource Mappings (M2, PVE 8.0+)
    for (kind, label) in [("pci", "PCI"), ("usb", "USB")] {
        let base = format!("/api/cluster/mapping/{kind}");
        let item = format!("/api/cluster/mapping/{kind}/{{id}}");
        add_get(
            paths,
            &base,
            if kind == "pci" {
                "listClusterPciMappings"
            } else {
                "listClusterUsbMappings"
            },
            "Cluster",
            &format!("List cluster {label} hardware resource mappings (PVE 8.0+)"),
            &format!("Lists datacenter {label} hardware mappings from `/cluster/mapping/{kind}`."),
        );
        add_mut(
            paths,
            &base,
            "post",
            if kind == "pci" {
                "createClusterPciMapping"
            } else {
                "createClusterUsbMapping"
            },
            "Cluster",
            &format!("Create a cluster {label} hardware mapping"),
            &format!("Creates a datacenter {label} hardware mapping across cluster nodes."),
            Some(generic_obj()),
            data_ref(),
        );
        add_get(
            paths,
            &item,
            if kind == "pci" {
                "getClusterPciMapping"
            } else {
                "getClusterUsbMapping"
            },
            "Cluster",
            &format!("Get a cluster {label} hardware mapping"),
            &format!("Fetches a single {label} hardware mapping definition."),
        );
        add_mut(
            paths,
            &item,
            "put",
            if kind == "pci" {
                "updateClusterPciMapping"
            } else {
                "updateClusterUsbMapping"
            },
            "Cluster",
            &format!("Update a cluster {label} hardware mapping"),
            &format!("Updates an existing {label} hardware mapping."),
            Some(generic_obj()),
            data_ref(),
        );
        add_mut(
            paths,
            &item,
            "delete",
            if kind == "pci" {
                "deleteClusterPciMapping"
            } else {
                "deleteClusterUsbMapping"
            },
            "Cluster",
            &format!("Delete a cluster {label} hardware mapping"),
            &format!("Deletes a cluster {label} hardware mapping."),
            None,
            data_ref(),
        );
    }

    // Corosync Cluster Config & Join Helper (M2)
    add_get(
        paths,
        "/api/cluster/config/nodes",
        "listCorosyncNodes",
        "Cluster",
        "List Corosync cluster ring nodes and vote weights",
        "Returns Corosync ring members, node IDs, and ring addresses.",
    );
    add_mut(
        paths,
        "/api/cluster/config",
        "post",
        "createCorosyncCluster",
        "Cluster",
        "Create a new Proxmox VE Corosync cluster",
        "Initializes a new cluster on the active node via `/cluster/config`.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_op(
        paths,
        "/api/cluster/config/join",
        OpSpec {
            method: "get",
            operation_id: "getCorosyncJoinInfo",
            tag: "Cluster",
            summary: "Fetch Corosync cluster join metadata (masked by default)",
            description: "Returns Corosync join metadata with sensitive authkey/join blob masked by default. Passing `?reveal=1` requires an authenticated session plus a valid `X-Panel-CSRF` header and returns `Cache-Control: no-store`.",
            auth: AuthPolicy::SessionRead,
            query_params: vec![qparam(
                "reveal",
                false,
                json!({ "type": "integer", "enum": [0, 1] }),
                "Set to 1 (with X-Panel-CSRF header) to reveal one-time join information",
            )],
            request_body: None,
            responses: ok_json_responses(data_ref(), "Corosync join info", AuthPolicy::SessionRead),
        },
    );
    add_mut(
        paths,
        "/api/cluster/config/join",
        "post",
        "joinCorosyncCluster",
        "Cluster",
        "Join this node into an existing Corosync cluster",
        "Submits cluster join parameters to `/cluster/config/join`.",
        Some(generic_obj()),
        upid_ref(),
    );

    // High Availability
    add_get(
        paths,
        "/api/cluster/ha/status",
        "getClusterHaStatus",
        "Cluster",
        "Get High Availability manager & node status",
        "Returns HA CRM/LRM status, resources, groups, and PVE 9.3+ maintenance capability.",
    );
    add_get(
        paths,
        "/api/cluster/ha/resources",
        "listHaResources",
        "Cluster",
        "List HA managed resources",
        "Returns configured HA VM/CT resources.",
    );
    add_mut(
        paths,
        "/api/cluster/ha/resources",
        "post",
        "createHaResource",
        "Cluster",
        "Add a guest to HA management",
        "Registers a VM or LXC container with Proxmox HA.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/ha/resources/{sid}",
        "put",
        "updateHaResource",
        "Cluster",
        "Update an HA resource",
        "Updates HA resource state, group, max_restart, or max_relocate.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/ha/resources/{sid}",
        "delete",
        "deleteHaResource",
        "Cluster",
        "Remove a resource from HA",
        "Deletes an HA resource entry.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/ha/groups",
        "listHaGroups",
        "Cluster",
        "List HA node groups",
        "Returns HA node groups and priorities.",
    );
    add_mut(
        paths,
        "/api/cluster/ha/groups",
        "post",
        "createHaGroup",
        "Cluster",
        "Create an HA node group",
        "Creates a new HA group.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/ha/groups/{group}",
        "put",
        "updateHaGroup",
        "Cluster",
        "Update an HA node group",
        "Updates an HA group.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/ha/groups/{group}",
        "delete",
        "deleteHaGroup",
        "Cluster",
        "Delete an HA node group",
        "Deletes an HA group.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/ha/rules",
        "listHaRules",
        "Cluster",
        "List HA affinity rules",
        "Returns HA affinity/anti-affinity rules.",
    );
    add_mut(
        paths,
        "/api/cluster/ha/rules",
        "post",
        "createHaRule",
        "Cluster",
        "Create an HA affinity rule",
        "Creates a new HA rule.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/ha/rules/{rule}",
        "put",
        "updateHaRule",
        "Cluster",
        "Update an HA affinity rule",
        "Updates an HA rule.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/ha/rules/{rule}",
        "delete",
        "deleteHaRule",
        "Cluster",
        "Delete an HA affinity rule",
        "Deletes an HA rule.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/ha/nodes/{node}/maintenance",
        "post",
        "setHaNodeMaintenance",
        "Cluster",
        "Enable or disable HA Node Maintenance Mode (PVE 9.3+)",
        "Toggles HA node maintenance evacuation; returns HTTP 400 on Proxmox VE < 9.3.",
        Some(generic_obj()),
        data_ref(),
    );

    // SDN
    add_get(
        paths,
        "/api/cluster/sdn",
        "getClusterSdnOverview",
        "Cluster",
        "Get SDN zones, VNets, subnets, controllers, IPAMs, and pending status",
        "Returns full SDN topology and pending staging indicators.",
    );
    add_mut(
        paths,
        "/api/cluster/sdn",
        "put",
        "applyClusterSdn",
        "Cluster",
        "Apply staged SDN configuration across cluster nodes",
        "Dispatches `reloadnetworkall` UPID task to commit pending SDN edits.",
        None,
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn",
        "delete",
        "revertClusterSdn",
        "Cluster",
        "Revert staged SDN configuration changes",
        "Discards uncommitted SDN changes.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/sdn/zones",
        "listSdnZones",
        "Cluster",
        "List SDN zones",
        "Lists SDN zones (simple, vlan, qinq, vxlan, evpn).",
    );
    add_mut(
        paths,
        "/api/cluster/sdn/zones",
        "post",
        "createSdnZone",
        "Cluster",
        "Create an SDN zone",
        "Stages creation of an SDN zone.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/zones/{zone}",
        "put",
        "updateSdnZone",
        "Cluster",
        "Update an SDN zone",
        "Stages updates to an SDN zone.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/zones/{zone}",
        "delete",
        "deleteSdnZone",
        "Cluster",
        "Delete an SDN zone",
        "Stages removal of an SDN zone.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/sdn/vnets",
        "listSdnVnets",
        "Cluster",
        "List SDN VNets",
        "Lists configured SDN VNets.",
    );
    add_mut(
        paths,
        "/api/cluster/sdn/vnets",
        "post",
        "createSdnVnet",
        "Cluster",
        "Create an SDN VNet",
        "Stages creation of an SDN VNet.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/vnets/{vnet}",
        "put",
        "updateSdnVnet",
        "Cluster",
        "Update an SDN VNet",
        "Stages updates to an SDN VNet.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/vnets/{vnet}",
        "delete",
        "deleteSdnVnet",
        "Cluster",
        "Delete an SDN VNet",
        "Stages removal of an SDN VNet.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/sdn/vnets/{vnet}/subnets",
        "listSdnSubnets",
        "Cluster",
        "List subnets for an SDN VNet",
        "Lists subnets attached to an SDN VNet.",
    );
    add_mut(
        paths,
        "/api/cluster/sdn/vnets/{vnet}/subnets",
        "post",
        "createSdnSubnet",
        "Cluster",
        "Create an SDN subnet",
        "Stages creation of an SDN subnet.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/vnets/{vnet}/subnets/{subnet}",
        "put",
        "updateSdnSubnet",
        "Cluster",
        "Update an SDN subnet",
        "Stages updates to an SDN subnet.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/vnets/{vnet}/subnets/{subnet}",
        "delete",
        "deleteSdnSubnet",
        "Cluster",
        "Delete an SDN subnet",
        "Stages deletion of an SDN subnet.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/sdn/controllers",
        "listSdnControllers",
        "Cluster",
        "List SDN controllers",
        "Lists configured SDN routing controllers.",
    );
    add_mut(
        paths,
        "/api/cluster/sdn/controllers",
        "post",
        "createSdnController",
        "Cluster",
        "Create an SDN controller",
        "Stages creation of an SDN controller.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/controllers/{controller}",
        "put",
        "updateSdnController",
        "Cluster",
        "Update an SDN controller",
        "Stages updates to an SDN controller.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/controllers/{controller}",
        "delete",
        "deleteSdnController",
        "Cluster",
        "Delete an SDN controller",
        "Stages removal of an SDN controller.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/sdn/ipams",
        "listSdnIpams",
        "Cluster",
        "List SDN IPAM plugins",
        "Lists configured SDN IPAM integrations.",
    );
    add_mut(
        paths,
        "/api/cluster/sdn/ipams",
        "post",
        "createSdnIpam",
        "Cluster",
        "Create an SDN IPAM entry",
        "Stages creation of an SDN IPAM plugin.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/ipams/{ipam}",
        "put",
        "updateSdnIpam",
        "Cluster",
        "Update an SDN IPAM entry",
        "Stages updates to an SDN IPAM plugin.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/sdn/ipams/{ipam}",
        "delete",
        "deleteSdnIpam",
        "Cluster",
        "Delete an SDN IPAM entry",
        "Stages removal of an SDN IPAM plugin.",
        None,
        data_ref(),
    );

    // Notifications (PVE 8.1+) & Datacenter ACME
    add_get(
        paths,
        "/api/cluster/notifications",
        "getClusterNotificationsOverview",
        "Cluster",
        "Get notification endpoints and matchers (PVE 8.1+)",
        "Returns SMTP, Gotify, Webhook endpoints and matchers (capability-gated on PVE >= 8.1).",
    );
    add_mut(
        paths,
        "/api/cluster/notifications/endpoints/{kind}",
        "post",
        "createNotificationEndpoint",
        "Cluster",
        "Create a notification endpoint",
        "Creates an SMTP, Gotify, Sendmail, or Webhook notification endpoint.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/notifications/endpoints/{kind}/{name}",
        "put",
        "updateNotificationEndpoint",
        "Cluster",
        "Update a notification endpoint",
        "Updates a notification endpoint.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/notifications/endpoints/{kind}/{name}",
        "delete",
        "deleteNotificationEndpoint",
        "Cluster",
        "Delete a notification endpoint",
        "Deletes a notification endpoint.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/notifications/targets/{name}/test",
        "post",
        "testNotificationTarget",
        "Cluster",
        "Send a test notification to a target",
        "Dispatches a test message to verify notification delivery.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/notifications/matchers",
        "post",
        "createNotificationMatcher",
        "Cluster",
        "Create a notification matcher",
        "Creates a notification routing matcher.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/notifications/matchers/{name}",
        "put",
        "updateNotificationMatcher",
        "Cluster",
        "Update a notification matcher",
        "Updates a notification routing matcher.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/notifications/matchers/{name}",
        "delete",
        "deleteNotificationMatcher",
        "Cluster",
        "Delete a notification matcher",
        "Deletes a notification routing matcher.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/acme",
        "getClusterAcmeOverview",
        "Cluster",
        "Get datacenter ACME accounts and DNS challenge plugins",
        "Returns sanitized datacenter ACME accounts and plugins (credentials stripped).",
    );
    add_mut(
        paths,
        "/api/cluster/acme/accounts",
        "post",
        "createClusterAcmeAccount",
        "Cluster",
        "Register a datacenter ACME account",
        "Registers an ACME account via `/cluster/acme/account`.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/acme/accounts/{name}",
        "delete",
        "deleteClusterAcmeAccount",
        "Cluster",
        "Deactivate/delete a datacenter ACME account",
        "Removes an ACME account.",
        None,
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/acme/plugins",
        "post",
        "createClusterAcmePlugin",
        "Cluster",
        "Create a datacenter ACME DNS challenge plugin",
        "Adds an ACME DNS challenge plugin.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/acme/plugins/{id}",
        "put",
        "updateClusterAcmePlugin",
        "Cluster",
        "Update a datacenter ACME DNS plugin",
        "Updates an ACME DNS plugin.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/acme/plugins/{id}",
        "delete",
        "deleteClusterAcmePlugin",
        "Cluster",
        "Delete a datacenter ACME DNS plugin",
        "Deletes an ACME DNS plugin.",
        None,
        data_ref(),
    );
}

fn add_firewall_and_access_paths(paths: &mut Map<String, Value>) {
    // Firewall Packet Tracer & Anti-Lockout Guard
    add_mut(
        paths,
        "/api/firewall/simulate",
        "post",
        "simulateFirewallPacket",
        "Firewall",
        "Run 5-stage dry-run Proxmox firewall packet trace",
        "Simulates a packet through cluster, node, security group, alias/IPSet, and guest NIC firewall rules with zero upstream mutations.",
        Some(json!({ "$ref": "#/components/schemas/FirewallSimRequest" })),
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/firewall/lockout-check",
        "checkFirewallLockout",
        "Firewall",
        "Evaluate Anti-Lockout Guard status for the caller IP",
        "Checks whether enabling cluster/node firewall with current rules would lock out the active management client IP.",
    );
    add_get(
        paths,
        "/api/cluster/firewall/options",
        "getClusterFirewallOptions",
        "Firewall",
        "Get cluster firewall options",
        "Returns datacenter firewall options.",
    );
    add_mut(
        paths,
        "/api/cluster/firewall/options",
        "put",
        "updateClusterFirewallOptions",
        "Firewall",
        "Update cluster firewall options (enforces Anti-Lockout Guard)",
        "Updates datacenter firewall options; returns HTTP 409 FIREWALL_LOCKOUT_RISK with suggested allow rule unless permitted or `force_override: true`.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/firewall/rules",
        "listClusterFirewallRules",
        "Firewall",
        "List cluster firewall rules",
        "Returns ordered datacenter firewall rules.",
    );
    add_mut(
        paths,
        "/api/cluster/firewall/rules",
        "post",
        "createClusterFirewallRule",
        "Firewall",
        "Add a cluster firewall rule",
        "Creates a datacenter firewall rule and records a Time-Machine revision.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/rules/{pos}",
        "put",
        "updateClusterFirewallRule",
        "Firewall",
        "Update a cluster firewall rule by position",
        "Updates an existing cluster firewall rule and records a Time-Machine revision.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/rules/{pos}",
        "delete",
        "deleteClusterFirewallRule",
        "Firewall",
        "Delete a cluster firewall rule by position",
        "Deletes a cluster firewall rule and records a Time-Machine revision.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/firewall/groups",
        "listFirewallSecurityGroups",
        "Firewall",
        "List firewall security groups",
        "Lists reusable cluster firewall security groups.",
    );
    add_mut(
        paths,
        "/api/cluster/firewall/groups",
        "post",
        "createFirewallSecurityGroup",
        "Firewall",
        "Create a firewall security group",
        "Creates a reusable firewall security group.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/firewall/groups/{group}",
        "listFirewallSecurityGroupRules",
        "Firewall",
        "List rules inside a firewall security group",
        "Lists rules for a specific security group.",
    );
    add_mut(
        paths,
        "/api/cluster/firewall/groups/{group}",
        "put",
        "updateFirewallSecurityGroup",
        "Firewall",
        "Update a firewall security group comment/metadata",
        "Updates security group metadata.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/groups/{group}",
        "delete",
        "deleteFirewallSecurityGroup",
        "Firewall",
        "Delete a firewall security group",
        "Deletes a security group.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/groups/{group}/rules",
        "post",
        "createFirewallSecurityGroupRule",
        "Firewall",
        "Add a rule to a firewall security group",
        "Appends or inserts a rule in a security group.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/groups/{group}/rules/{pos}",
        "put",
        "updateFirewallSecurityGroupRule",
        "Firewall",
        "Update a rule inside a security group",
        "Updates a security group rule by position.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/groups/{group}/rules/{pos}",
        "delete",
        "deleteFirewallSecurityGroupRule",
        "Firewall",
        "Delete a rule inside a security group",
        "Removes a security group rule by position.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/firewall/aliases",
        "listFirewallAliases",
        "Firewall",
        "List cluster firewall IP/CIDR aliases",
        "Lists datacenter firewall aliases.",
    );
    add_mut(
        paths,
        "/api/cluster/firewall/aliases",
        "post",
        "createFirewallAlias",
        "Firewall",
        "Create a firewall alias",
        "Creates an IP/CIDR alias.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/aliases/{name}",
        "put",
        "updateFirewallAlias",
        "Firewall",
        "Update a firewall alias",
        "Updates an IP/CIDR alias.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/aliases/{name}",
        "delete",
        "deleteFirewallAlias",
        "Firewall",
        "Delete a firewall alias",
        "Deletes a firewall alias.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/firewall/ipset",
        "listFirewallIpsets",
        "Firewall",
        "List cluster firewall IPSets",
        "Lists datacenter firewall IPSets.",
    );
    add_mut(
        paths,
        "/api/cluster/firewall/ipset",
        "post",
        "createFirewallIpset",
        "Firewall",
        "Create a firewall IPSet",
        "Creates an IPSet.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/ipset/{name}",
        "delete",
        "deleteFirewallIpset",
        "Firewall",
        "Delete a firewall IPSet",
        "Deletes an IPSet.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/cluster/firewall/ipset/{name}/entries",
        "listFirewallIpsetEntries",
        "Firewall",
        "List CIDR/alias entries in a firewall IPSet",
        "Returns entries in an IPSet.",
    );
    add_mut(
        paths,
        "/api/cluster/firewall/ipset/{name}/entries",
        "post",
        "createFirewallIpsetEntry",
        "Firewall",
        "Add a CIDR/alias entry to an IPSet",
        "Adds an entry (with optional `nomatch`) to an IPSet.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/ipset/{name}/entries/{cidr}",
        "put",
        "updateFirewallIpsetEntry",
        "Firewall",
        "Update an IPSet entry",
        "Updates an IPSet entry.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/cluster/firewall/ipset/{name}/entries/{cidr}",
        "delete",
        "deleteFirewallIpsetEntry",
        "Firewall",
        "Delete an IPSet entry",
        "Deletes an entry from an IPSet.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/firewall/options",
        "getNodeFirewallOptions",
        "Firewall",
        "Get node-level firewall options",
        "Returns host firewall options.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/firewall/options",
        "put",
        "updateNodeFirewallOptions",
        "Firewall",
        "Update node-level firewall options (enforces Anti-Lockout Guard)",
        "Updates host firewall options with Anti-Lockout protection.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/firewall/rules",
        "listNodeFirewallRules",
        "Firewall",
        "List node-level firewall rules",
        "Returns host firewall rules.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/firewall/rules",
        "post",
        "createNodeFirewallRule",
        "Firewall",
        "Add a node-level firewall rule",
        "Adds a host firewall rule and records a Time-Machine revision.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/firewall/rules/{pos}",
        "put",
        "updateNodeFirewallRule",
        "Firewall",
        "Update a node-level firewall rule",
        "Updates a host firewall rule by position.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/firewall/rules/{pos}",
        "delete",
        "deleteNodeFirewallRule",
        "Firewall",
        "Delete a node-level firewall rule",
        "Deletes a host firewall rule by position.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/options",
        "getGuestFirewallOptions",
        "Firewall",
        "Get guest-level firewall options",
        "Returns VM/CT firewall options.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/options",
        "put",
        "updateGuestFirewallOptions",
        "Firewall",
        "Update guest-level firewall options",
        "Updates VM/CT firewall options.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/rules",
        "listGuestFirewallRules",
        "Firewall",
        "List guest-level firewall rules",
        "Returns VM/CT firewall rules.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/rules",
        "post",
        "createGuestFirewallRule",
        "Firewall",
        "Add a guest-level firewall rule",
        "Adds a VM/CT firewall rule and records a Time-Machine revision.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/rules/{pos}",
        "put",
        "updateGuestFirewallRule",
        "Firewall",
        "Update a guest-level firewall rule",
        "Updates a VM/CT firewall rule by position.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/firewall/rules/{pos}",
        "delete",
        "deleteGuestFirewallRule",
        "Firewall",
        "Delete a guest-level firewall rule",
        "Deletes a VM/CT firewall rule by position.",
        None,
        data_ref(),
    );

    // Access Control (RBAC)
    add_get(
        paths,
        "/api/access/users",
        "listAccessUsers",
        "Access",
        "List Proxmox VE users",
        "Lists cluster RBAC users.",
    );
    add_mut(
        paths,
        "/api/access/users",
        "post",
        "createAccessUser",
        "Access",
        "Create a Proxmox VE user",
        "Creates a user in a configured realm.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/users/{userid}",
        "getAccessUser",
        "Access",
        "Get user details",
        "Returns user metadata.",
    );
    add_mut(
        paths,
        "/api/access/users/{userid}",
        "put",
        "updateAccessUser",
        "Access",
        "Update user metadata",
        "Updates user groups, email, comment, enable, or expiry.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/users/{userid}",
        "delete",
        "deleteAccessUser",
        "Access",
        "Delete a user",
        "Deletes an RBAC user.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/users/{userid}/password",
        "put",
        "setAccessUserPassword",
        "Access",
        "Change user password",
        "Updates a user password without echoing or logging credentials.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/tokens",
        "listAllAccessTokens",
        "Access",
        "List all PVE API tokens across users (metadata only)",
        "Returns API token metadata without secret values.",
    );
    add_get(
        paths,
        "/api/access/users/{userid}/tokens",
        "listUserAccessTokens",
        "Access",
        "List PVE API tokens for a user",
        "Returns API tokens owned by a specific user.",
    );
    add_mut(
        paths,
        "/api/access/users/{userid}/tokens/{tokenid}",
        "post",
        "createUserAccessToken",
        "Access",
        "Create a PVE API token (one-time secret response)",
        "Creates a Proxmox VE API token returning its secret value once on creation.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/users/{userid}/tokens/{tokenid}",
        "put",
        "updateUserAccessToken",
        "Access",
        "Update PVE API token metadata",
        "Updates privsep, comment, or expiration of an API token.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/users/{userid}/tokens/{tokenid}",
        "delete",
        "deleteUserAccessToken",
        "Access",
        "Delete a PVE API token",
        "Revokes and removes a Proxmox VE API token.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/groups",
        "listAccessGroups",
        "Access",
        "List RBAC groups",
        "Lists RBAC groups.",
    );
    add_mut(
        paths,
        "/api/access/groups",
        "post",
        "createAccessGroup",
        "Access",
        "Create an RBAC group",
        "Creates a user group.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/groups/{groupid}",
        "getAccessGroup",
        "Access",
        "Get RBAC group details",
        "Returns group members and comment.",
    );
    add_mut(
        paths,
        "/api/access/groups/{groupid}",
        "put",
        "updateAccessGroup",
        "Access",
        "Update an RBAC group",
        "Updates group metadata.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/groups/{groupid}",
        "delete",
        "deleteAccessGroup",
        "Access",
        "Delete an RBAC group",
        "Deletes a group.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/pools",
        "listResourcePools",
        "Access",
        "List resource pools",
        "Lists Proxmox VE resource pools.",
    );
    add_mut(
        paths,
        "/api/pools",
        "post",
        "createResourcePool",
        "Access",
        "Create a resource pool",
        "Creates a resource pool.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/pools/{poolid}",
        "getResourcePool",
        "Access",
        "Get resource pool members",
        "Returns guests and storages assigned to a pool.",
    );
    add_mut(
        paths,
        "/api/pools/{poolid}",
        "put",
        "updateResourcePool",
        "Access",
        "Update resource pool membership",
        "Updates pool comment, VMs, or storage members.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/pools/{poolid}",
        "delete",
        "deleteResourcePool",
        "Access",
        "Delete a resource pool",
        "Deletes a resource pool.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/roles",
        "listAccessRoles",
        "Access",
        "List RBAC roles",
        "Lists Proxmox VE roles and privileges.",
    );
    add_mut(
        paths,
        "/api/access/roles",
        "post",
        "createAccessRole",
        "Access",
        "Create an RBAC role",
        "Creates a custom role (enforces PVE 9 VM.Monitor removal).",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/roles/{roleid}",
        "getAccessRole",
        "Access",
        "Get RBAC role privileges",
        "Returns privileges for a role.",
    );
    add_mut(
        paths,
        "/api/access/roles/{roleid}",
        "put",
        "updateAccessRole",
        "Access",
        "Update RBAC role privileges",
        "Updates role privileges.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/roles/{roleid}",
        "delete",
        "deleteAccessRole",
        "Access",
        "Delete an RBAC role",
        "Deletes a custom role.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/acl",
        "listAccessAcls",
        "Access",
        "List ACL permission bindings",
        "Returns path -> role -> user/group/token ACL entries.",
    );
    add_mut(
        paths,
        "/api/access/acl",
        "put",
        "upsertAccessAcl",
        "Access",
        "Add or update an ACL permission binding",
        "Updates ACL permissions.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/acl",
        "delete",
        "deleteAccessAcl",
        "Access",
        "Delete an ACL permission binding",
        "Removes an ACL permission entry.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/domains",
        "listAccessDomains",
        "Access",
        "List authentication realms (authenticated admin view)",
        "Lists PAM, PVE, LDAP, AD, and OpenID realms.",
    );
    add_mut(
        paths,
        "/api/access/domains",
        "post",
        "createAccessDomain",
        "Access",
        "Create an authentication realm",
        "Adds an external authentication realm.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/domains/{realm}",
        "getAccessDomain",
        "Access",
        "Get authentication realm details",
        "Returns sanitized realm settings.",
    );
    add_mut(
        paths,
        "/api/access/domains/{realm}",
        "put",
        "updateAccessDomain",
        "Access",
        "Update an authentication realm",
        "Updates realm configuration.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/domains/{realm}",
        "delete",
        "deleteAccessDomain",
        "Access",
        "Delete an authentication realm",
        "Removes a realm.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/access/tfa",
        "listAccessTfa",
        "Access",
        "List configured 2FA/TOTP factors",
        "Lists user 2FA metadata without secrets.",
    );
    add_mut(
        paths,
        "/api/access/tfa/{userid}",
        "post",
        "createAccessTfa",
        "Access",
        "Register a 2FA/TOTP factor for a user",
        "Creates a 2FA factor (one-time setup URI on creation only).",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/tfa/{userid}/{id}",
        "put",
        "updateAccessTfa",
        "Access",
        "Update a 2FA factor",
        "Updates 2FA description or enable state.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/access/tfa/{userid}/{id}",
        "delete",
        "deleteAccessTfa",
        "Access",
        "Delete a 2FA factor",
        "Deletes a user's 2FA factor.",
        None,
        data_ref(),
    );
}

fn add_node_paths(paths: &mut Map<String, Value>) {
    add_get(
        paths,
        "/api/nodes/{node}/summary",
        "getNodeSummary",
        "Nodes",
        "Get node hardware, CPU, RAM, kernel, subscription, sensors, and config summary",
        "Returns aggregated node telemetry, optional host thermal/power sensors, and host configuration.",
    );
    add_op(
        paths,
        "/api/nodes/{node}/sensors",
        OpSpec {
            method: "get",
            operation_id: "getNodeSensors",
            tag: "Nodes",
            summary: "Read zero-mod host thermal (°C) and RAPL/AMD wattage (W) sensors",
            description: "Returns normalized Linux sysfs thermal zones, hwmon temperatures, Intel RAPL power deltas, and AMD power readings (or deterministic simulated telemetry under --mock-pve) with Cache-Control: no-store.",
            auth: AuthPolicy::SessionRead,
            query_params: Vec::new(),
            request_body: None,
            responses: ok_json_responses(
                json!({ "$ref": "#/components/schemas/HostSensorsEnvelope" }),
                "Normalized host thermal and power sensor snapshot",
                AuthPolicy::SessionRead,
            ),
        },
    );
    add_mut(
        paths,
        "/api/nodes/{node}/config",
        "put",
        "updateNodeConfig",
        "Nodes",
        "Update node description or Wake-on-LAN MAC (digest locked)",
        "Updates `/nodes/{node}/config` with SHA1 digest validation.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/power",
        "post",
        "executeNodePower",
        "Nodes",
        "Reboot, shut down, or Wake-on-LAN a node",
        "Dispatches node power action (`reboot`, `shutdown`, `wakeonlan`).",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/bulk",
        "post",
        "executeNodeBulkGuests",
        "Nodes",
        "Bulk startall, stopall, or migrateall (evacuate) guests on a node",
        "Dispatches node-wide guest lifecycle UPIDs.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/services",
        "listNodeServices",
        "Nodes",
        "List node systemd services",
        "Lists Proxmox VE and core host services.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/services/{service}/{action}",
        "post",
        "executeNodeServiceAction",
        "Nodes",
        "Start, stop, restart, or reload a node service",
        "Controls a systemd service on the host.",
        None,
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/journal",
        "getNodeJournal",
        "Nodes",
        "Read node systemd journal / syslog entries",
        "Streams filtered journald or syslog lines (scrubbed).",
    );
    add_get(
        paths,
        "/api/nodes/{node}/dns",
        "getNodeDns",
        "Nodes",
        "Get node DNS resolvers",
        "Reads `/etc/resolv.conf` configuration.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/dns",
        "put",
        "updateNodeDns",
        "Nodes",
        "Update node DNS resolvers",
        "Updates search domain and DNS servers.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/hosts",
        "getNodeHosts",
        "Nodes",
        "Get node /etc/hosts file and digest",
        "Reads `/etc/hosts` content with SHA1 digest.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/hosts",
        "put",
        "updateNodeHosts",
        "Nodes",
        "Update node /etc/hosts (digest locked)",
        "Writes `/etc/hosts` with optimistic concurrency lock.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/time",
        "getNodeTime",
        "Nodes",
        "Get node timezone and local clock",
        "Returns node time and timezone.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/time",
        "put",
        "updateNodeTime",
        "Nodes",
        "Update node timezone",
        "Sets host timezone.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/hostname",
        "getNodeHostname",
        "Nodes",
        "Get node hostname",
        "Returns host DNS name.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/hostname",
        "put",
        "updateNodeHostname",
        "Nodes",
        "Update node hostname",
        "Updates host DNS name.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/network",
        "getNodeNetwork",
        "Nodes",
        "Get node network interfaces, digest, and pending /etc/network/interfaces diff",
        "Returns active/staged bridges, bonds, VLANs, NICs, and unified diff preview.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/network",
        "post",
        "createNodeNetworkInterface",
        "Nodes",
        "Stage creation of a bridge, bond, VLAN, or NIC",
        "Stages a new network interface and records a Time-Machine revision.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/network",
        "put",
        "applyNodeNetworkChanges",
        "Nodes",
        "Apply staged /etc/network/interfaces changes (ifreload -a)",
        "Applies staged network edits with management-IP connectivity guard.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/network",
        "delete",
        "revertNodeNetworkChanges",
        "Nodes",
        "Revert all staged network interface edits",
        "Discards pending `/etc/network/interfaces` changes.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/network/{iface}",
        "put",
        "updateNodeNetworkInterface",
        "Nodes",
        "Stage update to an existing network interface",
        "Modifies a bridge, bond, VLAN, or NIC with management-IP guard.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/network/{iface}",
        "delete",
        "deleteNodeNetworkInterface",
        "Nodes",
        "Stage deletion of a network interface",
        "Removes a non-management network interface.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/disks",
        "listNodeDisks",
        "Nodes",
        "List physical block devices on a node",
        "Returns disks, health, wearout, and usage status.",
    );
    add_get(
        paths,
        "/api/nodes/{node}/disks/smart",
        "getNodeDiskSmart",
        "Nodes",
        "Read SMART health telemetry for a disk",
        "Returns SMART attributes for `?disk=/dev/...`.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/disks/initgpt",
        "post",
        "initNodeDiskGpt",
        "Nodes",
        "Initialize GPT partition table on an unused disk",
        "Creates a GPT label on an unused disk.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/disks/wipe",
        "post",
        "wipeNodeDisk",
        "Nodes",
        "Wipe an unused block device",
        "Wipes partition/filesystem signatures on an unused disk.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/disks/lvm",
        "listNodeLvm",
        "Nodes",
        "List LVM volume groups",
        "Lists node LVM VGs.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/disks/lvm",
        "post",
        "createNodeLvm",
        "Nodes",
        "Create an LVM volume group",
        "Creates an LVM VG on an unused disk.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/disks/lvmthin",
        "listNodeLvmThin",
        "Nodes",
        "List LVM-Thin pools",
        "Lists node LVM-Thin pools.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/disks/lvmthin",
        "post",
        "createNodeLvmThin",
        "Nodes",
        "Create an LVM-Thin pool",
        "Creates an LVM-Thin pool.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/disks/directory",
        "listNodeDirectories",
        "Nodes",
        "List directory storages",
        "Lists node directory mounts.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/disks/directory",
        "post",
        "createNodeDirectory",
        "Nodes",
        "Create a directory storage mount",
        "Formats and mounts a directory storage.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/disks/zfs",
        "listNodeZfsPools",
        "Nodes",
        "List ZFS pools on a node",
        "Returns ZFS pools and health state.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/disks/zfs",
        "post",
        "createNodeZfsPool",
        "Nodes",
        "Create a ZFS pool",
        "Creates a ZFS pool with RAID-level device validation, ashift, and compression.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/disks/zfs/{name}",
        "getNodeZfsPoolDetail",
        "Nodes",
        "Get ZFS pool vdev tree & scrub status",
        "Returns detailed ZFS pool status.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/disks/zfs/{name}/scrub",
        "post",
        "scrubNodeZfsPool",
        "Nodes",
        "Start a ZFS pool scrub",
        "Dispatches a ZFS scrub UPID task.",
        None,
        upid_ref(),
    );

    // Ceph (M2 quick actions included)
    add_get(
        paths,
        "/api/nodes/{node}/ceph/overview",
        "getNodeCephOverview",
        "Nodes",
        "Get aggregated Ceph cluster status, OSDs, monitors, and pools",
        "Returns Ceph overview (or `initialized: false` when Ceph is absent).",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/ceph/pools",
        "post",
        "createNodeCephPool",
        "Nodes",
        "Create a Ceph pool",
        "Creates a Ceph pool with size, min_size, and pg_num.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/ceph/pools/{name}",
        "put",
        "updateNodeCephPool",
        "Nodes",
        "Update a Ceph pool (size, min_size, pg_num)",
        "Updates Ceph pool parameters.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/ceph/pools/{name}",
        "delete",
        "deleteNodeCephPool",
        "Nodes",
        "Delete a Ceph pool",
        "Deletes a Ceph pool.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/ceph/osd",
        "post",
        "createNodeCephOsd",
        "Nodes",
        "Create a Ceph OSD on an unused disk",
        "Initializes a new Ceph OSD.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/ceph/osd/{osdid}",
        "delete",
        "deleteNodeCephOsd",
        "Nodes",
        "Destroy a stopped/out Ceph OSD",
        "Destroys a Ceph OSD with active-OSD safety checks.",
        None,
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/ceph/osd/{osdid}/{action}",
        "post",
        "executeNodeCephOsdAction",
        "Nodes",
        "Run Ceph OSD quick action (in, out, up, down, scrub, deep-scrub)",
        "Executes an operational Ceph OSD control action.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/ceph/{section}",
        "getNodeCephSection",
        "Nodes",
        "Get a specific Ceph section (status, osd, mon, pool)",
        "Fetches an individual Ceph status view.",
    );

    // APT & Certificates
    add_get(
        paths,
        "/api/nodes/{node}/apt/repositories",
        "getNodeAptRepositories",
        "Nodes",
        "Get APT repositories across .list and PVE 9 deb822 .sources",
        "Returns APT repository state and digest for the 1-Click Repo Switcher.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/apt/repositories",
        "put",
        "updateNodeAptRepositories",
        "Nodes",
        "Toggle Enterprise / No-Subscription / Ceph APT repositories",
        "Orchestrates native Proxmox APT repository updates with digest locking.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/apt/update",
        "post",
        "runNodeAptUpdate",
        "Nodes",
        "Run apt-get update on a node",
        "Dispatches an APT index refresh UPID task.",
        None,
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/apt/packages",
        "listNodeAptPackages",
        "Nodes",
        "List upgradable APT packages",
        "Returns pending package updates.",
    );
    add_get(
        paths,
        "/api/nodes/{node}/apt/versions",
        "listNodeAptVersions",
        "Nodes",
        "List installed Proxmox VE package versions",
        "Returns `pveversion -v` package version breakdown.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/apt/upgrade",
        "post",
        "runNodeAptUpgrade",
        "Nodes",
        "Trigger APT upgrade task on a node",
        "Dispatches a host package upgrade UPID task.",
        None,
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/certificates",
        "listNodeCertificates",
        "Nodes",
        "List TLS certificates and ACME status on a node",
        "Returns installed certificate metadata (never private keys).",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/certificates/custom",
        "post",
        "uploadNodeCustomCertificate",
        "Nodes",
        "Upload a custom PEM certificate chain and private key",
        "Validates PEM chain/key via rustls-pemfile without logging private keys.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/certificates/custom",
        "delete",
        "deleteNodeCustomCertificate",
        "Nodes",
        "Remove custom certificate and restore self-signed PVE cert",
        "Deletes custom node TLS certificate.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/certificates/acme/account",
        "post",
        "registerNodeAcmeAccount",
        "Nodes",
        "Register an ACME account from node certificates view",
        "Registers an ACME account.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/certificates/acme/config",
        "put",
        "updateNodeAcmeConfig",
        "Nodes",
        "Update node ACME domain configuration",
        "Updates ACME domains and plugin bindings.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/certificates/acme/order",
        "post",
        "orderNodeAcmeCertificate",
        "Nodes",
        "Order a new Let's Encrypt / ACME certificate",
        "Dispatches ACME certificate order UPID.",
        None,
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/certificates/acme/renew",
        "post",
        "renewNodeAcmeCertificate",
        "Nodes",
        "Renew node ACME certificate",
        "Dispatches ACME certificate renewal UPID.",
        None,
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/hardware/pci",
        "listNodePciDevices",
        "Nodes",
        "List node PCI devices with enriched IOMMU shared-group peers",
        "Returns PCI devices annotated with IOMMU group peer warnings for safe GPU passthrough.",
    );
    add_get(
        paths,
        "/api/nodes/{node}/hardware/usb",
        "listNodeUsbDevices",
        "Nodes",
        "List node USB devices",
        "Returns host USB devices available for passthrough.",
    );
}

fn add_guest_paths(paths: &mut Map<String, Value>) {
    add_get(
        paths,
        "/api/nodes/{node}/qemu",
        "listNodeQemuVms",
        "Guests",
        "List QEMU VMs on a node",
        "Returns QEMU virtual machines on the specified node.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/qemu",
        "post",
        "createNodeQemuVm",
        "Guests",
        "Create a QEMU VM (PVE 6-9 compat defaults & Win11 preset)",
        "Creates a QEMU VM with version-aware CPU/MAC/SCSI defaults.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/lxc",
        "listNodeLxcContainers",
        "Guests",
        "List LXC containers on a node",
        "Returns LXC containers on the specified node.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/lxc",
        "post",
        "createNodeLxcContainer",
        "Guests",
        "Create an LXC container (CT template or PVE >= 8.4 OCI image)",
        "Creates an unprivileged or privileged LXC container.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/qemu/{vmid}/cloudinit",
        "put",
        "regenerateGuestCloudInit",
        "Guests",
        "Regenerate QEMU Cloud-Init ISO image",
        "Rebuilds the Cloud-Init configuration drive for a VM.",
        None,
        data_ref(),
    );

    // M2 QEMU Guest Agent Power Tools
    add_mut(
        paths,
        "/api/nodes/{node}/qemu/{vmid}/agent/exec",
        "post",
        "executeGuestAgentCommand",
        "Guests",
        "Execute a command array inside a running QEMU VM via Guest Agent",
        "Invokes QGA `agent/exec` with argv array and bounded input_data (<= 32 KiB); returns `{ pid }`.",
        Some(json!({ "$ref": "#/components/schemas/QgaExecRequest" })),
        data_ref(),
    );
    add_op(
        paths,
        "/api/nodes/{node}/qemu/{vmid}/agent/exec-status",
        OpSpec {
            method: "get",
            operation_id: "getGuestAgentExecStatus",
            tag: "Guests",
            summary: "Poll QEMU Guest Agent command execution status and scrubbed output",
            description: "Fetches exit status and secret-scrubbed stdout/stderr for a QGA exec PID.",
            auth: AuthPolicy::SessionRead,
            query_params: vec![qparam(
                "pid",
                true,
                json!({ "type": "integer", "minimum": 1 }),
                "Guest process ID returned by agent/exec",
            )],
            request_body: None,
            responses: ok_json_responses(
                data_ref(),
                "QGA execution status",
                AuthPolicy::SessionRead,
            ),
        },
    );
    add_mut(
        paths,
        "/api/nodes/{node}/qemu/{vmid}/agent/fstrim",
        "post",
        "trimGuestAgentFilesystems",
        "Guests",
        "Run filesystem TRIM inside a running QEMU VM via Guest Agent",
        "Invokes QGA `agent/fstrim` to reclaim thin-provisioned storage blocks.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/qemu/{vmid}/agent/set-user-password",
        "post",
        "setGuestAgentUserPassword",
        "Guests",
        "Reset a guest OS user password via QEMU Guest Agent",
        "Updates guest OS user credentials without logging/echoing the password and records a masked Time-Machine revision.",
        Some(json!({ "$ref": "#/components/schemas/QgaSetPasswordRequest" })),
        data_ref(),
    );

    // M2 SPICE .vv & Cross-Cluster Fleet remote_migrate
    add_op(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/spiceproxy",
        OpSpec {
            method: "post",
            operation_id: "downloadGuestSpiceVv",
            tag: "Guests",
            summary: "Generate and download a Virt-Viewer SPICE (.vv) console launcher",
            description: "Requests a one-time upstream SPICE ticket and streams a `[virt-viewer]` `.vv` file (`Content-Type: application/x-virt-viewer`, `Cache-Control: no-store`, `delete-this-file=1`).",
            auth: AuthPolicy::SessionCsrf,
            query_params: Vec::new(),
            request_body: None,
            responses: json!({
                "200": {
                    "description": "Virt-Viewer SPICE launcher file",
                    "content": {
                        "application/x-virt-viewer": {
                            "schema": { "type": "string" }
                        }
                    }
                },
                "401": {
                    "description": "Authentication required",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                },
                "403": {
                    "description": "Missing or invalid X-Panel-CSRF header",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                }
            }),
        },
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/remote-migrate",
        "post",
        "remoteMigrateGuest",
        "Guests",
        "Cross-cluster remote_migrate a guest to another FleetRegistry cluster",
        "Resolves target cluster URL and credentials strictly server-side (never exposing target tokens to the browser) and honors `protection=1` when `delete_source=true`.",
        Some(json!({ "$ref": "#/components/schemas/RemoteMigrateRequest" })),
        upid_ref(),
    );

    // Core Guest Lifecycle, Config, Pending, Disks, Snapshots, Clone/Migrate
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}",
        "delete",
        "destroyGuest",
        "Guests",
        "Destroy a QEMU VM or LXC container",
        "Deletes a stopped, unprotected guest (`protection=1` returns 409 Conflict).",
        None,
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/status",
        "getGuestStatus",
        "Guests",
        "Get live guest runtime status",
        "Returns current CPU, memory, uptime, QMP/LXC status, and HA state.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/status/{action}",
        "post",
        "executeGuestPowerAction",
        "Guests",
        "Execute guest power transition (start, shutdown, stop, reboot, reset, suspend, resume)",
        "Dispatches a power-state UPID task for the guest.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/interfaces",
        "getGuestNetworkInterfaces",
        "Guests",
        "Get live guest IP addresses (via QGA or LXC interfaces)",
        "Returns active guest network interfaces and IP addresses.",
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/config",
        "getGuestConfig",
        "Guests",
        "Get secret-scrubbed guest configuration and SHA1 digest",
        "Returns guest config (`cipassword` masked) and optimistic concurrency digest.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/config",
        "put",
        "updateGuestConfig",
        "Guests",
        "Update guest hardware, Cloud-Init, or options (digest locked)",
        "Enforces SHA1 digest locking, lossless PropString handling, and records a Time-Machine revision.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/pending",
        "getGuestPendingConfig",
        "Guests",
        "Get guest /pending reboot-staged configuration diffs",
        "Returns active vs pending values for running guests.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/pending/revert",
        "post",
        "revertGuestPendingConfig",
        "Guests",
        "Revert one or more pending guest configuration keys",
        "Reverts staged pending changes before guest reboot.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/disk/resize",
        "put",
        "resizeGuestDisk",
        "Guests",
        "Online grow a guest disk or mountpoint",
        "Grows a guest disk/rootfs (rejects shrink).",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/disk/move",
        "post",
        "moveGuestDisk",
        "Guests",
        "Move a guest disk/volume to another storage pool",
        "Dispatches `move_disk`/`move_volume` UPID task.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots",
        "listGuestSnapshots",
        "Guests",
        "List guest snapshots and parent lineage",
        "Returns snapshot tree entries up to `current`.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots",
        "post",
        "createGuestSnapshot",
        "Guests",
        "Take a guest snapshot",
        "Creates a snapshot (with optional QEMU `vmstate` RAM capture).",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots/{snapname}",
        "delete",
        "deleteGuestSnapshot",
        "Guests",
        "Delete a guest snapshot",
        "Deletes the named snapshot.",
        None,
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots/{snapname}/config",
        "getGuestSnapshotConfig",
        "Guests",
        "Get snapshot metadata/description",
        "Returns snapshot config metadata.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots/{snapname}/config",
        "put",
        "updateGuestSnapshotConfig",
        "Guests",
        "Update snapshot description",
        "Updates snapshot metadata.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/snapshots/{snapname}/rollback",
        "post",
        "rollbackGuestSnapshot",
        "Guests",
        "Roll back a guest to a named snapshot",
        "Restores guest disk/state to the named snapshot.",
        None,
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/clone",
        "post",
        "cloneGuest",
        "Guests",
        "Clone a guest or template (full or linked)",
        "Dispatches single clone UPID task.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/mass-clone",
        "post",
        "massCloneGuest",
        "Guests",
        "Mass-clone 1..=50 guest instances sequentially",
        "Allocates collision-free VMIDs and clones N guests.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/migrate",
        "post",
        "migrateGuest",
        "Guests",
        "Migrate a guest to another node in the same cluster",
        "Dispatches online or offline intra-cluster migration UPID.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/guests/{guest_type}/{vmid}/template",
        "post",
        "convertGuestToTemplate",
        "Guests",
        "Convert a stopped guest into a reusable template",
        "Converts a VM or LXC container into a Proxmox template.",
        None,
        data_ref(),
    );
}

fn add_storage_tasks_proxy_blueprints_mcp_ws_paths(paths: &mut Map<String, Value>) {
    // Storage Browser, Streaming Upload, Download-URL, OCI Pull, Verify, PBS File-Restore, Backups
    add_get(
        paths,
        "/api/nodes/{node}/storage",
        "listNodeStorage",
        "Storage",
        "List storage pools visible to a node",
        "Returns node-local and shared storages (excluding glusterfs on PVE 9+).",
    );
    add_get(
        paths,
        "/api/nodes/{node}/storage/{storage}/content",
        "listStorageContent",
        "Storage",
        "List volumes, ISOs, CT templates, and backups in a storage pool",
        "Lists storage volumes with optional `?content=` and `?vmid=` filtering and PBS verification metadata.",
    );
    add_get(
        paths,
        "/api/nodes/{node}/storage/{storage}/content/{volume}",
        "getStorageVolume",
        "Storage",
        "Get volume metadata",
        "Returns metadata for a Proxmox volume ID.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/storage/{storage}/content/{volume}",
        "put",
        "updateStorageVolume",
        "Storage",
        "Update volume notes or protected flag",
        "Updates backup/volume notes and protection status.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/storage/{storage}/content/{volume}",
        "delete",
        "deleteStorageVolume",
        "Storage",
        "Delete an unprotected storage volume",
        "Deletes a volume (blocks if protected).",
        None,
        upid_ref(),
    );
    add_op(
        paths,
        "/api/nodes/{node}/storage/{storage}/upload",
        OpSpec {
            method: "post",
            operation_id: "uploadStorageFileStream",
            tag: "Storage",
            summary: "Zero-RAM streaming multipart ISO/template upload",
            description: "Streams multipart uploads directly to the target node without buffering files in RAM (`DefaultBodyLimit::disable()`).",
            auth: AuthPolicy::SessionCsrf,
            query_params: Vec::new(),
            request_body: Some(json!({
                "required": true,
                "description": "Multipart ISO or CT template upload stream",
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "content": { "type": "string", "enum": ["iso", "vztmpl"] },
                                "filename": { "type": "string", "format": "binary" }
                            }
                        }
                    }
                }
            })),
            responses: ok_json_responses(
                upid_ref(),
                "Upload accepted and UPID returned",
                AuthPolicy::SessionCsrf,
            ),
        },
    );
    add_mut(
        paths,
        "/api/nodes/{node}/storage/{storage}/upload/{upload_id}",
        "delete",
        "cancelStorageUpload",
        "Storage",
        "Cancel an active streaming upload",
        "Signals immediate upstream stream cancellation for an in-flight upload.",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/storage/{storage}/download-url",
        "post",
        "downloadStorageFromUrl",
        "Storage",
        "Download ISO or CT template from HTTP(S) URL with checksum (PVE 8.2+)",
        "Validates URL and SHA256/SHA512/SHA1/MD5 checksum and dispatches upstream download-url UPID.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/storage/{storage}/oci-pull",
        "post",
        "pullStorageOciImage",
        "Storage",
        "Pull an OCI / Docker registry image as a CT template (PVE 8.4+)",
        "Validates OCI reference syntax (rejecting traversal/credentials) and returns HTTP 400 on PVE < 8.4.",
        Some(json!({ "$ref": "#/components/schemas/OciPullRequest" })),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/storage/{storage}/verify",
        "post",
        "verifyStorageBackups",
        "Storage",
        "Trigger PBS backup verification job",
        "Triggers verification for a backup volume or PBS datastore and returns UPID.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/storage/{storage}/file-restore/list",
        "listPbsFileRestore",
        "Storage",
        "Browse files inside a PBS backup archive",
        "Lists directory entries inside a Proxmox Backup Server archive.",
    );
    add_op(
        paths,
        "/api/nodes/{node}/storage/{storage}/file-restore/download",
        OpSpec {
            method: "get",
            operation_id: "downloadPbsFileRestore",
            tag: "Storage",
            summary: "Stream-download a single file from a PBS backup archive",
            description: "Streams file content as `application/octet-stream` with `Content-Disposition: attachment` and `nosniff`.",
            auth: AuthPolicy::SessionRead,
            query_params: vec![
                qparam(
                    "volume",
                    true,
                    json!({ "type": "string" }),
                    "PBS backup volume ID",
                ),
                qparam(
                    "filepath",
                    true,
                    json!({ "type": "string" }),
                    "Base64-encoded archive path",
                ),
            ],
            request_body: None,
            responses: json!({
                "200": {
                    "description": "Binary file stream",
                    "content": { "application/octet-stream": { "schema": { "type": "string", "format": "binary" } } }
                },
                "401": {
                    "description": "Authentication required",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                }
            }),
        },
    );
    add_mut(
        paths,
        "/api/nodes/{node}/storage/{storage}/file-restore/restore",
        "post",
        "restorePbsSelectedFile",
        "Storage",
        "Restore selected file(s) from a PBS backup",
        "Dispatches selective PBS file restore.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/nodes/{node}/aplinfo",
        "listAplinfoTemplates",
        "Storage",
        "List Official Proxmox & TurnKey Linux CT template catalog",
        "Returns `/aplinfo` container templates.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/aplinfo",
        "post",
        "downloadAplinfoTemplate",
        "Storage",
        "Download a CT template from /aplinfo catalog",
        "Dispatches a CT template download UPID.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/vzdump",
        "post",
        "triggerNodeVzdump",
        "Storage",
        "Run immediate vzdump backup",
        "Starts an immediate backup UPID task with mode, compression, notes-template, and protected flag.",
        Some(generic_obj()),
        upid_ref(),
    );
    add_mut(
        paths,
        "/api/nodes/{node}/restore",
        "post",
        "restoreGuestBackup",
        "Storage",
        "Restore a QEMU VM or LXC container from backup archive",
        "Restores an archive with target storage, VMID, unique MACs, force overwrite, and start options.",
        Some(generic_obj()),
        upid_ref(),
    );

    // Tasks, RRD & Smart Proxy
    add_get(
        paths,
        "/api/nodes/{node}/tasks/{upid}/log",
        "getTaskLog",
        "Tasks",
        "Get paginated UPID task log lines",
        "Fetches scrubbed task log lines (`?start=0&limit=500`).",
    );
    add_get(
        paths,
        "/api/nodes/{node}/tasks/{upid}/status",
        "getTaskStatus",
        "Tasks",
        "Get UPID task running/exit status",
        "Returns current execution status and exitstatus.",
    );
    add_mut(
        paths,
        "/api/nodes/{node}/tasks/{upid}",
        "delete",
        "stopTask",
        "Tasks",
        "Abort a running UPID task",
        "Requests cancellation of an in-progress UPID task.",
        None,
        data_ref(),
    );
    add_get(
        paths,
        "/api/rrd/nodes/{node}",
        "getNodeRrd",
        "Tasks",
        "Get PVE 6-9 compat-adapted node RRD metrics",
        "Adapts UI timeframes (`1H`/`24H`/`7D`/`30D`/`1Y`) across PVE 6-8 and PVE 9+ RRDv2.",
    );
    add_get(
        paths,
        "/api/rrd/guests/{guest_type}/{node}/{vmid}",
        "getGuestRrd",
        "Tasks",
        "Get PVE 6-9 compat-adapted guest RRD metrics",
        "Returns compat-adapted CPU, RAM, disk, and network RRD points for a VM or LXC.",
    );
    add_get(
        paths,
        "/api/rrd/storage/{node}/{storage}",
        "getStorageRrd",
        "Tasks",
        "Get PVE 6-9 compat-adapted storage RRD metrics",
        "Returns compat-adapted storage usage RRD series.",
    );
    for (prefix, id_prefix) in [
        ("/api/pve/{path}", "proxyPve"),
        ("/api2/json/{path}", "proxyApi2"),
    ] {
        add_get(
            paths,
            prefix,
            &format!("{id_prefix}Get"),
            "Proxy",
            "Smart-proxy GET to upstream Proxmox VE API",
            "Authenticated smart proxy enforcing strict path validation, PVE 6-9 compat guards, and blocking sensitive ticket/console/raw-firewall bypasses.",
        );
        add_mut(
            paths,
            prefix,
            "post",
            &format!("{id_prefix}Post"),
            "Proxy",
            "Smart-proxy POST to upstream Proxmox VE API",
            "Authenticated CSRF-protected POST proxy to Proxmox VE.",
            Some(generic_obj()),
            data_ref(),
        );
        add_mut(
            paths,
            prefix,
            "put",
            &format!("{id_prefix}Put"),
            "Proxy",
            "Smart-proxy PUT to upstream Proxmox VE API",
            "Authenticated CSRF-protected PUT proxy to Proxmox VE.",
            Some(generic_obj()),
            data_ref(),
        );
        add_mut(
            paths,
            prefix,
            "delete",
            &format!("{id_prefix}Delete"),
            "Proxy",
            "Smart-proxy DELETE to upstream Proxmox VE API",
            "Authenticated CSRF-protected DELETE proxy to Proxmox VE.",
            None,
            data_ref(),
        );
    }

    // Blueprints, IaC Export & Config Time-Machine
    add_get(
        paths,
        "/api/blueprints",
        "listBlueprints",
        "Blueprints",
        "List built-in and custom workload blueprints",
        "Returns 4 built-in blueprints plus captured/custom blueprints.",
    );
    add_mut(
        paths,
        "/api/blueprints",
        "post",
        "createBlueprint",
        "Blueprints",
        "Create or capture a workload blueprint",
        "Creates a custom blueprint or captures an existing QEMU/LXC guest (secrets scrubbed).",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/blueprints/stack-plan",
        "post",
        "planBlueprintStack",
        "Blueprints",
        "Preview multi-VM stack allocation and What-If placement",
        "Computes sequential VMIDs, hostnames, CIDRs, and Best-Fit node placement.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/blueprints/deploy",
        "post",
        "deployBlueprintStack",
        "Blueprints",
        "Deploy a single or multi-tier blueprint stack",
        "Sequentially creates all instances in a blueprint stack and returns VMIDs + UPIDs.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/blueprints/export",
        "post",
        "exportIacPost",
        "Blueprints",
        "Export Proxmox CLI, Terraform, Ansible, and Cloud-Init YAML",
        "Generates 4-format IaC bundles with passwords redacted by default.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/blueprints/{id}",
        "getBlueprint",
        "Blueprints",
        "Get a single blueprint definition",
        "Fetches blueprint metadata and tiers.",
    );
    add_mut(
        paths,
        "/api/blueprints/{id}",
        "delete",
        "deleteBlueprint",
        "Blueprints",
        "Delete a custom blueprint",
        "Deletes a user-created blueprint (built-in blueprints are protected).",
        None,
        data_ref(),
    );
    add_mut(
        paths,
        "/api/blueprints/{id}/stack-preview",
        "post",
        "previewBlueprintById",
        "Blueprints",
        "Preview stack deployment for a specific blueprint ID",
        "Computes stack allocation and What-If impact for the named blueprint.",
        Some(generic_obj()),
        data_ref(),
    );
    add_mut(
        paths,
        "/api/blueprints/{id}/deploy",
        "post",
        "deployBlueprintById",
        "Blueprints",
        "Deploy a specific blueprint ID",
        "Provisions instances defined by the named blueprint.",
        Some(generic_obj()),
        data_ref(),
    );
    add_get(
        paths,
        "/api/export/guest/{node}/{guest_type}/{vmid}",
        "exportLiveGuestIac",
        "Blueprints",
        "Export 4-format IaC bundle for an existing guest",
        "Generates Proxmox CLI, Terraform, Ansible, and Cloud-Init YAML for a live VM or CT.",
    );
    add_get(
        paths,
        "/api/export/blueprint/{id}",
        "exportBlueprintIac",
        "Blueprints",
        "Export 4-format IaC bundle for a blueprint",
        "Generates Proxmox CLI, Terraform, Ansible, and Cloud-Init YAML for a blueprint.",
    );
    add_get(
        paths,
        "/api/journal/{scope}/{id}",
        "listTimeMachineRevisions",
        "TimeMachine",
        "List Config Time-Machine revisions and masked diffs",
        "Returns up to 100 chronological config revisions for a guest, node network, or firewall target.",
    );
    add_mut(
        paths,
        "/api/journal/{scope}/{id}/restore/{rev_id}",
        "post",
        "restoreTimeMachineRevision",
        "TimeMachine",
        "Roll back configuration to a recorded Time-Machine revision",
        "Executes a digest-verified rollback (never writing masked secret placeholders upstream).",
        Some(generic_obj()),
        data_ref(),
    );

    // MCP UI Token Management & Streamable HTTP /mcp
    add_get(
        paths,
        "/api/mcp/tokens",
        "listMcpTokens",
        "MCP",
        "List MCP Bearer API key metadata and scope counts",
        "Returns token metadata (id, name, prefix, scope, expiry, revoked) without plaintext secrets or SHA-256 hashes.",
    );
    add_op(
        paths,
        "/api/mcp/tokens",
        OpSpec {
            method: "post",
            operation_id: "createMcpToken",
            tag: "MCP",
            summary: "Create a scoped MCP Bearer API key (one-time plaintext return)",
            description: "Mints a `pvep_<id8>_<secret43>` key, stores only its SHA-256 hash in `mcp_tokens.json`, and returns the plaintext token once.",
            auth: AuthPolicy::SessionCsrf,
            query_params: Vec::new(),
            request_body: Some(json_body(
                json!({ "$ref": "#/components/schemas/CreateMcpTokenRequest" }),
                true,
                "MCP API key label, scope, optional expiry days, and optional cluster allowlist",
            )),
            responses: json!({
                "201": {
                    "description": "Created MCP key with one-time plaintext token",
                    "content": { "application/json": { "schema": data_ref() } }
                },
                "400": {
                    "description": "Invalid key parameters",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                },
                "401": {
                    "description": "Authentication required",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                },
                "403": {
                    "description": "Missing or invalid X-Panel-CSRF header",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                }
            }),
        },
    );
    add_mut(
        paths,
        "/api/mcp/tokens/{id}",
        "delete",
        "revokeMcpToken",
        "MCP",
        "Revoke an MCP Bearer API key",
        "Immediately revokes the key so subsequent `/mcp` calls return HTTP 401.",
        None,
        data_ref(),
    );
    add_op(
        paths,
        "/mcp",
        OpSpec {
            method: "post",
            operation_id: "mcpJsonRpcPost",
            tag: "MCP",
            summary: "Streamable HTTP MCP JSON-RPC 2.0 endpoint (2025-03-26 / 2024-11-05)",
            description: "Authenticates strictly via `Authorization: Bearer pvep_...` (browser cookies and Appliance auto-mint are ignored). Dispatches `initialize`, `ping`, `tools/list`, `tools/call` (28 tools), `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, and `prompts/get`.",
            auth: AuthPolicy::McpBearer,
            query_params: Vec::new(),
            request_body: Some(json_body(
                json!({ "$ref": "#/components/schemas/McpJsonRpcRequest" }),
                true,
                "Single JSON-RPC 2.0 request object or batch array (<= 32 items, <= 1 MiB)",
            )),
            responses: json!({
                "200": {
                    "description": "JSON-RPC 2.0 response object/batch (or text/event-stream when requested)",
                    "content": {
                        "application/json": { "schema": { "$ref": "#/components/schemas/McpJsonRpcResponse" } },
                        "text/event-stream": { "schema": { "type": "string" } }
                    }
                },
                "202": { "description": "JSON-RPC notification accepted (no body)" },
                "401": {
                    "description": "Invalid or missing MCP Bearer token",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/McpHttpError" } } }
                },
                "429": {
                    "description": "Rate limited by LoginJail",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/McpHttpError" } } }
                }
            }),
        },
    );
    add_op(
        paths,
        "/mcp",
        OpSpec {
            method: "get",
            operation_id: "mcpStreamableGet",
            tag: "MCP",
            summary: "MCP status descriptor or authenticated SSE keepalive stream",
            description: "Returns JSON transport/scope metadata or opens a `text/event-stream` keepalive channel (`X-Accel-Buffering: no`) when `Accept: text/event-stream` is sent.",
            auth: AuthPolicy::McpBearer,
            query_params: Vec::new(),
            request_body: None,
            responses: ok_json_responses(
                generic_obj(),
                "MCP descriptor JSON or SSE stream",
                AuthPolicy::McpBearer,
            ),
        },
    );
    add_op(
        paths,
        "/mcp",
        OpSpec {
            method: "delete",
            operation_id: "mcpSessionTeardown",
            tag: "MCP",
            summary: "Terminate an authenticated Streamable HTTP MCP session",
            description: "Returns HTTP 204 No Content after Bearer authentication.",
            auth: AuthPolicy::McpBearer,
            query_params: Vec::new(),
            request_body: None,
            responses: json!({
                "204": { "description": "MCP session closed" },
                "401": {
                    "description": "Invalid or missing MCP Bearer token",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/McpHttpError" } } }
                }
            }),
        },
    );

    // WebSocket Console Upgrade Descriptors
    let ws_common_query = vec![
        qparam(
            "csrf",
            false,
            json!({ "type": "string" }),
            "Panel CSRF token (alternative to X-Panel-CSRF header for browser WebSocket upgrades)",
        ),
        qparam(
            "cluster",
            false,
            json!({ "type": "string" }),
            "Optional target cluster ID override",
        ),
    ];
    for (ws_path, op_id, summary, desc, extra_q) in [
        (
            "/ws/qemu/{node}/{vmid}/vnc",
            "wsQemuVncUpgrade",
            "WebSocket upgrade: Atomic QEMU noVNC binary RFB 3.8 bridge",
            "Performs atomic upstream `vncproxy` -> `vncwebsocket` handshake server-side and bridges binary RFB frames.",
            Vec::new(),
        ),
        (
            "/ws/node/{node}/term",
            "wsNodeTermUpgrade",
            "WebSocket upgrade: Node Host Shell (`pve-xtermjs` adapter)",
            "Translates browser JSON `input`/`resize` frames into Proxmox `pve-xtermjs` UTF-8 byte-length frames. Closes with code 4401 (`TICKET_REQUIRED`) when Appliance Mode needs JIT ticket elevation.",
            Vec::new(),
        ),
        (
            "/ws/lxc/{node}/{vmid}/term",
            "wsLxcTermUpgrade",
            "WebSocket upgrade: LXC Container Console (`pve-xtermjs` adapter)",
            "Bridges LXC container PTY console with UTF-8 byte-length framing and periodic keepalives.",
            Vec::new(),
        ),
        (
            "/ws/qemu/{node}/{vmid}/term",
            "wsQemuSerialTermUpgrade",
            "WebSocket upgrade: QEMU Serial Terminal (`pve-xtermjs` adapter)",
            "Bridges QEMU serial console (`serial0`..`serial3`) over `pve-xtermjs`.",
            vec![qparam(
                "serial",
                false,
                json!({ "type": "string", "enum": ["serial0", "serial1", "serial2", "serial3"] }),
                "Optional QEMU serial device name (default: serial0)",
            )],
        ),
    ] {
        let mut q = ws_common_query.clone();
        q.extend(extra_q);
        add_op(
            paths,
            ws_path,
            OpSpec {
                method: "get",
                operation_id: op_id,
                tag: "WebSockets",
                summary,
                description: desc,
                auth: AuthPolicy::SessionCsrf,
                query_params: q,
                request_body: None,
                responses: json!({
                    "101": { "description": "Switching Protocols (WebSocket upgraded)" },
                    "401": {
                        "description": "Authentication required",
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                    },
                    "403": {
                        "description": "Invalid CSRF token or cross-origin CSWSH attempt blocked",
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                    }
                }),
            },
        );
    }
}

fn build_components() -> Value {
    json!({
        "securitySchemes": {
            "PanelSessionCookie": {
                "type": "apiKey",
                "in": "cookie",
                "name": "pve_panel_sid",
                "description": "Server-side panel session cookie (HttpOnly; SameSite=Strict; Secure over HTTPS / Public Fortress)."
            },
            "PanelCsrfHeader": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Panel-CSRF",
                "description": "Constant-time verified anti-CSRF token returned by /api/auth/login or /api/auth/status. Required alongside same-origin Origin/Host on all mutating session calls and /ws/* upgrades."
            },
            "McpBearerToken": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "pvep_<id8>_<secret43>",
                "description": "Scoped MCP API key (scopes: read < operator < admin) exclusively for Streamable HTTP /mcp. Stored as SHA-256 hash in mcp_tokens.json; browser session cookies are strictly ignored on /mcp."
            }
        },
        "schemas": {
            "ErrorBody": {
                "type": "object",
                "required": ["code", "message", "status"],
                "properties": {
                    "code": { "type": "string" },
                    "message": { "type": "string" },
                    "status": { "type": "integer" },
                    "details": { "type": ["object", "array", "string", "null"] }
                }
            },
            "ErrorEnvelope": {
                "type": "object",
                "required": ["error"],
                "properties": {
                    "error": { "$ref": "#/components/schemas/ErrorBody" }
                }
            },
            "McpHttpError": {
                "type": "object",
                "required": ["code", "message"],
                "properties": {
                    "code": { "type": "string" },
                    "message": { "type": "string" }
                }
            },
            "DataEnvelope": {
                "type": "object",
                "properties": {
                    "data": {}
                },
                "additionalProperties": true
            },
            "UpidResponse": {
                "type": "object",
                "properties": {
                    "data": { "type": ["string", "object"] },
                    "upid": { "type": "string" }
                },
                "additionalProperties": true
            },
            "MetaResponse": {
                "type": "object",
                "required": ["panel", "mode", "mock_pve", "brand_title", "public_mode", "profile_label", "config_schema_version"],
                "properties": {
                    "panel": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "version": { "type": "string" }
                        }
                    },
                    "mode": { "type": "string", "enum": ["passthrough", "appliance"] },
                    "mock_pve": { "type": "boolean" },
                    "brand_title": { "type": "string" },
                    "public_mode": { "type": "boolean" },
                    "profile_label": { "type": "string" },
                    "tls_enabled": { "type": "boolean" },
                    "tls_mode": { "type": "string" },
                    "require_tfa": { "type": "boolean" },
                    "config_schema_version": { "type": "integer" },
                    "security_advisory_required": { "type": "boolean" },
                    "update_status": { "type": "object", "additionalProperties": true },
                    "runtime_mode": {
                        "type": "string",
                        "enum": ["Unprivileged LXC", "Container", "Host Service"]
                    },
                    "pid": { "type": "integer", "minimum": 1 },
                    "rss_memory_bytes": { "type": ["integer", "null"], "minimum": 0 },
                    "uptime_secs": { "type": "integer", "minimum": 0 },
                    "self_telemetry": {
                        "type": "object",
                        "required": ["runtime_mode", "pid", "rss_memory_bytes", "uptime_secs"],
                        "properties": {
                            "runtime_mode": {
                                "type": "string",
                                "enum": ["Unprivileged LXC", "Container", "Host Service"]
                            },
                            "pid": { "type": "integer", "minimum": 1 },
                            "rss_memory_bytes": { "type": ["integer", "null"], "minimum": 0 },
                            "uptime_secs": { "type": "integer", "minimum": 0 }
                        }
                    }
                },
                "additionalProperties": true
            },
            "LoginRequest": {
                "type": "object",
                "properties": {
                    "username": { "type": "string" },
                    "realm": { "type": "string" },
                    "password": { "type": "string", "format": "password" },
                    "remember_me": { "type": "boolean", "default": false }
                }
            },
            "LoginResponse": {
                "type": "object",
                "required": ["authenticated", "tfa_required", "mode"],
                "properties": {
                    "authenticated": { "type": "boolean" },
                    "tfa_required": { "type": "boolean" },
                    "mode": { "type": "string" },
                    "remember_me": { "type": "boolean" },
                    "username": { "type": "string" },
                    "csrf_token": { "type": "string" },
                    "challenge_id": { "type": "string" },
                    "has_ticket": { "type": "boolean" }
                }
            },
            "TfaRequest": {
                "type": "object",
                "required": ["challenge_id", "code"],
                "properties": {
                    "challenge_id": { "type": "string" },
                    "code": { "type": "string" }
                }
            },
            "ElevateTicketRequest": {
                "type": "object",
                "required": ["username", "password"],
                "properties": {
                    "username": { "type": "string" },
                    "realm": { "type": "string" },
                    "password": { "type": "string", "format": "password" },
                    "totp": { "type": "string" }
                }
            },
            "CreateMcpTokenRequest": {
                "type": "object",
                "required": ["name", "scope"],
                "properties": {
                    "name": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "scope": { "type": "string", "enum": ["read", "operator", "admin"] },
                    "expires_days": { "type": "integer", "minimum": 1, "maximum": 3650 },
                    "allowed_clusters": { "type": "array", "items": { "type": "string" } }
                }
            },
            "McpJsonRpcRequest": {
                "type": "object",
                "required": ["jsonrpc", "method"],
                "properties": {
                    "jsonrpc": { "type": "string", "const": "2.0" },
                    "id": { "type": ["string", "integer", "null"] },
                    "method": { "type": "string" },
                    "params": { "type": "object", "additionalProperties": true }
                }
            },
            "McpJsonRpcResponse": {
                "type": "object",
                "required": ["jsonrpc", "id"],
                "properties": {
                    "jsonrpc": { "type": "string", "const": "2.0" },
                    "id": { "type": ["string", "integer", "null"] },
                    "result": { "type": "object", "additionalProperties": true },
                    "error": { "type": "object", "additionalProperties": true }
                }
            },
            "FirewallSimRequest": {
                "type": "object",
                "required": ["direction", "protocol", "source_ip", "target"],
                "properties": {
                    "direction": { "type": "string", "enum": ["IN", "OUT"] },
                    "protocol": { "type": "string", "enum": ["TCP", "UDP", "ICMP"] },
                    "source_ip": { "type": "string" },
                    "dest_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "icmp_type": { "type": "string" },
                    "assume_enabled": { "type": "boolean", "default": true },
                    "target": {
                        "type": "object",
                        "required": ["node"],
                        "properties": {
                            "node": { "type": "string" },
                            "vmid": { "type": "integer" },
                            "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                            "nic": { "type": "string" }
                        }
                    }
                }
            },
            "RemoteMigrateRequest": {
                "type": "object",
                "required": ["target_cluster_id", "target_node", "target_storage", "target_bridge"],
                "properties": {
                    "target_cluster_id": { "type": "string" },
                    "target_node": { "type": "string" },
                    "target_storage": { "type": "string" },
                    "target_bridge": { "type": "string" },
                    "target_vmid": { "type": "integer", "minimum": 100 },
                    "online": { "type": "boolean", "default": true },
                    "delete_source": { "type": "boolean", "default": false }
                }
            },
            "QgaExecRequest": {
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "input_data": { "type": "string" }
                }
            },
            "QgaSetPasswordRequest": {
                "type": "object",
                "required": ["username", "password"],
                "properties": {
                    "username": { "type": "string" },
                    "password": { "type": "string", "format": "password" },
                    "crypted": { "type": "boolean", "default": false }
                }
            },
            "OciPullRequest": {
                "type": "object",
                "required": ["reference"],
                "properties": {
                    "reference": { "type": "string" },
                    "filename": { "type": "string" }
                }
            },
            "TemperatureReading": {
                "type": "object",
                "required": ["label", "celsius", "source"],
                "properties": {
                    "label": { "type": "string", "maxLength": 64 },
                    "celsius": { "type": "number", "minimum": -50.0, "maximum": 200.0 },
                    "source": { "type": "string", "maxLength": 48 }
                }
            },
            "PowerComponentReading": {
                "type": "object",
                "required": ["label", "watts", "source"],
                "properties": {
                    "label": { "type": "string", "maxLength": 64 },
                    "watts": { "type": "number", "minimum": 0.0 },
                    "source": { "type": "string", "maxLength": 48 }
                }
            },
            "HostSensorsSnapshot": {
                "type": "object",
                "required": ["available", "temperatures", "power_components", "collected_at"],
                "properties": {
                    "available": { "type": "boolean" },
                    "hottest_celsius": { "type": ["number", "null"] },
                    "temperatures": {
                        "type": "array",
                        "items": { "$ref": "#/components/schemas/TemperatureReading" }
                    },
                    "power_watts": { "type": ["number", "null"] },
                    "power_components": {
                        "type": "array",
                        "items": { "$ref": "#/components/schemas/PowerComponentReading" }
                    },
                    "collected_at": { "type": "integer", "minimum": 0 }
                }
            },
            "HostSensorsEnvelope": {
                "type": "object",
                "required": ["data"],
                "properties": {
                    "data": { "$ref": "#/components/schemas/HostSensorsSnapshot" }
                }
            }
        }
    })
}

/// Builds the live OpenAPI 3.1.0 JSON document using the configured runtime `brand_title`
/// and compile-time `CARGO_PKG_VERSION`, with zero hardcoded host/port/IP literals.
pub fn build_openapi_document(brand_title: &str) -> Value {
    let trimmed = brand_title.trim();
    let brand = if trimmed.is_empty() {
        crate::config::DEFAULT_BRAND_TITLE
    } else {
        trimmed
    };

    let mut paths = Map::new();
    add_system_and_auth_paths(&mut paths);
    add_fleet_and_events_paths(&mut paths);
    add_cluster_and_datacenter_paths(&mut paths);
    add_firewall_and_access_paths(&mut paths);
    add_node_paths(&mut paths);
    add_guest_paths(&mut paths);
    add_storage_tasks_proxy_blueprints_mcp_ws_paths(&mut paths);

    json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
        "info": {
            "title": format!("{brand} API"),
            "summary": format!("Control-plane REST, Streamable HTTP MCP, SSE, and WebSocket API for {brand}"),
            "description": format!(
                "{brand} is a single-binary Rust Proxmox VE control plane (PVE 6.x-9.x). \
                 REST endpoints authenticate via server-side `pve_panel_sid` session cookies plus \
                 constant-time `X-Panel-CSRF` and same-origin verification on mutations; \
                 Streamable HTTP `/mcp` authenticates exclusively via scoped `Authorization: Bearer` \
                 MCP API keys (`read`, `operator`, `admin`) and strictly ignores browser session cookies."
            ),
            "version": env!("CARGO_PKG_VERSION"),
            "license": {
                "name": "MIT",
                "identifier": "MIT"
            }
        },
        "servers": [
            {
                "url": "/",
                "description": "Relative root of the active panel origin (HTTP or native TLS 1.3 HTTPS)"
            }
        ],
        "tags": [
            { "name": "System", "description": "Discovery metadata, live OpenAPI 3.1 schema, update checker, and redacted diagnostics" },
            { "name": "Auth", "description": "Hybrid Authentication (Mode A Pass-Through + 2FA, Mode B Appliance + JIT ticket elevation)" },
            { "name": "Fleet", "description": "Multi-cluster FleetRegistry management, cluster snapshots, and SSE live event stream" },
            { "name": "Cluster", "description": "Datacenter overview, advisor, storage plugins, backup/PBS audit, hardware mappings, Corosync, HA, SDN, notifications, and ACME" },
            { "name": "Firewall", "description": "Cluster/node/guest firewall CRUD, Anti-Lockout Guard, and 5-stage dry-run packet tracer" },
            { "name": "Access", "description": "Proxmox VE RBAC users, API tokens, groups, pools, roles, ACLs, realms, and 2FA" },
            { "name": "Nodes", "description": "Node host administration: network pending diff/apply, disks/ZFS/Ceph, 1-Click APT Repo Switcher, services, and certs" },
            { "name": "Guests", "description": "QEMU VM & LXC lifecycle, hardware/digest/pending, snapshots, QGA exec/fstrim/password, SPICE .vv, and cross-cluster remote-migrate" },
            { "name": "Storage", "description": "Storage content browser, zero-RAM streaming upload, download-url, PVE 8.4+ OCI pull, PBS verify, file-restore, and vzdump" },
            { "name": "Tasks", "description": "UPID task status/logs/stop and PVE 6-9 compat-adapted RRD telemetry" },
            { "name": "Proxy", "description": "Guardrailed Proxmox VE smart proxy" },
            { "name": "Blueprints", "description": "Blueprint Studio, multi-VM stack deployer, and 4-format CLI/IaC exporter" },
            { "name": "TimeMachine", "description": "100-revision Config Time-Machine journal and digest-locked rollback" },
            { "name": "MCP", "description": "Native Model Context Protocol Streamable HTTP /mcp transport and UI key management" },
            { "name": "WebSockets", "description": "Atomic server-side noVNC binary RFB and Rust pve-xtermjs console upgrade descriptors" }
        ],
        "paths": Value::Object(paths),
        "components": build_components()
    })
}

/// Unauthenticated `GET /api/openapi.json` Axum handler.
pub async fn handle_openapi(State(state): State<AppState>) -> Response {
    let doc = build_openapi_document(&state.config.brand_title);
    let mut resp = Json(doc).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn collect_refs(val: &Value, out: &mut Vec<String>) {
        match val {
            Value::Object(map) => {
                if let Some(r) = map.get("$ref").and_then(Value::as_str) {
                    out.push(r.to_string());
                }
                for v in map.values() {
                    collect_refs(v, out);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    collect_refs(item, out);
                }
            }
            _ => {}
        }
    }

    fn resolve_json_pointer<'a>(root: &'a Value, ptr: &str) -> Option<&'a Value> {
        let stripped = ptr.strip_prefix("#/")?;
        let mut cur = root;
        for seg in stripped.split('/') {
            let unescaped = seg.replace("~1", "/").replace("~0", "~");
            cur = cur.get(&unescaped)?;
        }
        Some(cur)
    }

    #[test]
    fn m4_openapi_3_1_schema_coverage_refs_params_and_zero_hardcode() {
        let doc = build_openapi_document("Custom Control Deck");
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["info"]["title"], "Custom Control Deck API");
        assert_eq!(doc["info"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(doc["servers"][0]["url"], "/");

        // Fallback default brand title when empty
        let default_doc = build_openapi_document("   ");
        assert_eq!(
            default_doc["info"]["title"],
            format!("{} API", crate::config::DEFAULT_BRAND_TITLE)
        );

        // Security schemes
        let schemes = doc["components"]["securitySchemes"]
            .as_object()
            .expect("securitySchemes object");
        assert_eq!(schemes["PanelSessionCookie"]["type"], "apiKey");
        assert_eq!(schemes["PanelSessionCookie"]["in"], "cookie");
        assert_eq!(schemes["PanelSessionCookie"]["name"], "pve_panel_sid");
        assert_eq!(schemes["PanelCsrfHeader"]["type"], "apiKey");
        assert_eq!(schemes["PanelCsrfHeader"]["in"], "header");
        assert_eq!(schemes["PanelCsrfHeader"]["name"], "X-Panel-CSRF");
        assert_eq!(schemes["McpBearerToken"]["type"], "http");
        assert_eq!(schemes["McpBearerToken"]["scheme"], "bearer");

        // Required route families & methods (Core + M1 + M2 + M3 + WS/SSE)
        let paths = doc["paths"].as_object().expect("paths object");
        for (path, methods) in [
            ("/api/meta", vec!["get"]),
            ("/api/openapi.json", vec!["get"]),
            ("/api/auth/realms", vec!["get"]),
            ("/api/auth/status", vec!["get"]),
            ("/api/auth/login", vec!["post"]),
            ("/api/auth/tfa", vec!["post"]),
            ("/api/auth/elevate-ticket", vec!["post"]),
            ("/api/auth/logout", vec!["post"]),
            ("/api/system/diagnostics", vec!["get"]),
            ("/api/system/update", vec!["get"]),
            ("/api/system/update/check", vec!["post"]),
            ("/api/system/update/apply", vec!["post"]),
            ("/api/clusters", vec!["get", "post"]),
            ("/api/cluster/snapshot", vec!["get"]),
            ("/api/cluster/backup/audit", vec!["get"]),
            ("/api/cluster/mapping/pci", vec!["get", "post"]),
            ("/api/cluster/mapping/usb", vec!["get", "post"]),
            ("/api/cluster/config/nodes", vec!["get"]),
            ("/api/cluster/config/join", vec!["get", "post"]),
            ("/api/firewall/simulate", vec!["post"]),
            ("/api/nodes/{node}/sensors", vec!["get"]),
            ("/api/nodes/{node}/qemu/{vmid}/agent/exec", vec!["post"]),
            (
                "/api/nodes/{node}/qemu/{vmid}/agent/exec-status",
                vec!["get"],
            ),
            ("/api/nodes/{node}/qemu/{vmid}/agent/fstrim", vec!["post"]),
            (
                "/api/nodes/{node}/qemu/{vmid}/agent/set-user-password",
                vec!["post"],
            ),
            (
                "/api/nodes/{node}/guests/{guest_type}/{vmid}/spiceproxy",
                vec!["post"],
            ),
            (
                "/api/nodes/{node}/guests/{guest_type}/{vmid}/remote-migrate",
                vec!["post"],
            ),
            ("/api/nodes/{node}/storage/{storage}/upload", vec!["post"]),
            ("/api/nodes/{node}/storage/{storage}/oci-pull", vec!["post"]),
            ("/api/nodes/{node}/storage/{storage}/verify", vec!["post"]),
            ("/api/nodes/{node}/ceph/osd/{osdid}/{action}", vec!["post"]),
            ("/api/blueprints", vec!["get", "post"]),
            ("/api/journal/{scope}/{id}", vec!["get"]),
            ("/api/journal/{scope}/{id}/restore/{rev_id}", vec!["post"]),
            ("/api/mcp/tokens", vec!["get", "post"]),
            ("/api/mcp/tokens/{id}", vec!["delete"]),
            ("/mcp", vec!["post", "get", "delete"]),
            ("/api/events", vec!["get"]),
            ("/ws/qemu/{node}/{vmid}/vnc", vec!["get"]),
            ("/ws/node/{node}/term", vec!["get"]),
            ("/ws/lxc/{node}/{vmid}/term", vec!["get"]),
            ("/ws/qemu/{node}/{vmid}/term", vec!["get"]),
        ] {
            let item = paths
                .get(path)
                .unwrap_or_else(|| panic!("missing OpenAPI path '{path}'"))
                .as_object()
                .expect("path item object");
            for m in methods {
                assert!(
                    item.contains_key(m),
                    "missing method '{m}' on OpenAPI path '{path}'"
                );
            }
        }

        // Exact security isolation checks
        assert_eq!(paths["/api/meta"]["get"]["security"], json!([]));
        assert_eq!(paths["/api/openapi.json"]["get"]["security"], json!([]));
        assert_eq!(paths["/api/auth/login"]["post"]["security"], json!([]));
        assert_eq!(
            paths["/api/system/diagnostics"]["get"]["security"],
            json!([{ "PanelSessionCookie": [] }])
        );
        assert_eq!(
            paths["/api/mcp/tokens"]["post"]["security"],
            json!([{ "PanelSessionCookie": [], "PanelCsrfHeader": [] }])
        );
        for m in ["post", "get", "delete"] {
            assert_eq!(
                paths["/mcp"][m]["security"],
                json!([{ "McpBearerToken": [] }])
            );
        }

        // Verify unique operationIds & complete required path parameters across ALL paths
        let mut seen_op_ids = HashSet::new();
        for (path, item_val) in paths {
            let mut template_vars = Vec::new();
            let mut rest = path.as_str();
            while let Some(s) = rest.find('{') {
                let after = &rest[s + 1..];
                let e = after.find('}').expect("closing brace in path template");
                template_vars.push(&after[..e]);
                rest = &after[e + 1..];
            }

            let item = item_val.as_object().expect("path item object");
            for (method, op_val) in item {
                let op = op_val.as_object().expect("operation object");
                let op_id = op
                    .get("operationId")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("missing operationId on {method} {path}"));
                assert!(
                    seen_op_ids.insert(op_id.to_string()),
                    "duplicate operationId '{op_id}' on {method} {path}"
                );
                assert!(
                    op.get("responses")
                        .and_then(Value::as_object)
                        .is_some_and(|r| !r.is_empty()),
                    "missing responses on {method} {path}"
                );

                let params = op
                    .get("parameters")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for var in &template_vars {
                    let matched = params.iter().any(|p| {
                        p.get("name").and_then(Value::as_str) == Some(*var)
                            && p.get("in").and_then(Value::as_str) == Some("path")
                            && p.get("required").and_then(Value::as_bool) == Some(true)
                    });
                    assert!(
                        matched,
                        "missing required path parameter '{var}' on {method} {path}"
                    );
                }
            }
        }

        // Verify every $ref pointer resolves cleanly
        let mut refs = Vec::new();
        collect_refs(&doc, &mut refs);
        assert!(!refs.is_empty());
        for r in refs {
            assert!(
                resolve_json_pointer(&doc, &r).is_some(),
                "unresolved OpenAPI $ref pointer: {r}"
            );
        }

        // Zero hardcoded host/port/IP or secret leaks in serialized document
        let serialized = serde_json::to_string(&doc).expect("serialize openapi");
        for forbidden in [
            "127.0.0.1",
            "8007",
            "8006",
            "PANEL_MGMT_PORT",
            "PVEAPIToken=",
            "PVEAuthCookie=",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "forbidden literal '{forbidden}' found in OpenAPI output"
            );
        }
    }
}
