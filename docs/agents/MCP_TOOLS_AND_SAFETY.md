# `pve-panel` MCP Tools, Resources, Prompts & Safety Reference

Authoritative technical reference for the native Rust MCP server in `src/mcp/` covering all **28 tools**, **4 resources** (+ 2 URI templates), **4 prompts**, authentication isolation, the ephemeral HMAC-SHA256 `dry_run` + `confirm_token` protocol, secret redaction, and wire-level JSON-RPC 2.0 examples.

---

## 1. Protocol & Transport Contract

- **Protocol Versions:** `2025-03-26` (primary) and `2024-11-05` (backward-compatible), negotiated via `initialize` and echoed in the HTTP `Mcp-Protocol-Version` response header.
- **Frame & Batch Bounds:** Maximum JSON-RPC payload is **1 MiB (`1_048_576` bytes)**; JSON-RPC batch arrays are capped at **32 items**.
- **Streamable HTTP (`/mcp`):**
  - `POST /mcp`: Requires `Authorization: Bearer pvep_<id8>_<secret43>` and `Content-Type: application/json`. Dispatches `initialize`, `notifications/initialized` (`202 Accepted`), `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, and `prompts/get`. Returns `application/json` (or `text/event-stream` when `Accept: text/event-stream` is preferred).
  - `GET /mcp`: Authenticated only. Returns JSON descriptor (`serverInfo`, `protocolVersion`, `transport: "streamable-http"`, `scope`, `read_only`, `allowed_clusters`) or opens an SSE keepalive stream (`X-Accel-Buffering: no`, 15s keepalive) when `Accept` includes `text/event-stream`.
  - `DELETE /mcp`: Authenticated session teardown (`204 No Content`).
  - **Strict Auth Isolation:** `/mcp` explicitly ignores `Cookie: pve_panel_sid=...` and never auto-mints Appliance Mode sessions. Missing/invalid/revoked/expired tokens return `401 Unauthorized` with `WWW-Authenticate: Bearer realm="pve-panel-mcp"` and increment `LoginJail` (`429 Too Many Requests` + `Retry-After`).
- **Local `stdio` (`pve-panel mcp stdio`):**
  - Reads newline-delimited UTF-8 JSON-RPC 2.0 frames from `stdin` (bounded 1 MiB reader) and writes compact single-line JSON-RPC responses strictly to `stdout`.
  - All `tracing` logs are routed exclusively to `stderr` (`init_tracing_stderr`).
  - Scope resolution (`resolve_stdio_caller`):
    - `--read-only` **always** hard-caps effective scope to `read` (even if `--scope admin --allow-admin-stdio` is passed).
    - Default scope without flags is `operator`.
    - `admin` scope requires explicit `--allow-admin-stdio` (fails closed at startup otherwise).
    - `--cluster <id>` pins the session and restricts `allowed_clusters` to `[<id>]`.

---

## 2. Dry-Run & Ephemeral HMAC-SHA256 `confirm_token` Protocol

Every destructive or high-impact tool/action defaults to **`dry_run: true`** when `dry_run` is omitted or `true`:

1. **Preview Phase (`dry_run: true` or omitted):**
   - Executes **zero** upstream Proxmox VE mutations.
   - Validates target existence, `protection=1`, SHA1/SHA256 `digest`, Anti-Lockout Guard, and unused-disk guards up front (if blocked, returns an error and **never** mints a `confirm_token`).
   - Returns:
     ```json
     {
       "dry_run": true,
       "tool": "delete_guest",
       "cluster_id": "prod-dc1",
       "impact_preview": {
         "summary": "Permanently destroy qemu/103 (...) on node pve-02 ...",
         "target": "qemu/103",
         "warnings": []
       },
       "confirm_token": "pvec1.<base64url_payload>.<base64url_hmac_sha256>",
       "expires_in_secs": 300
     }
     ```
2. **Cryptographic Binding (`src/mcp/confirm.rs`):**
   - Signed with a per-process ephemeral 256-bit OS CSPRNG `ring::hmac::Key` (`HMAC_SHA256`).
   - Payload binds all 8 fields:
     - `v`: `"v1"`
     - `tool`: exact MCP tool name
     - `args_sha256`: SHA-256 hex digest over canonical sorted-key JSON of `arguments` with top-level `dry_run` and `confirm_token` stripped
     - `caller_id`: authenticated token ID (`tok_<id8>`) or stdio identity (`stdio:<scope>`)
     - `caller_scope`: `"operator"` or `"admin"`
     - `cluster_id`: resolved target cluster ID
     - `exp`: Unix epoch expiry (`now + 300s`)
     - `nonce`: 16-byte CSPRNG hex nonce (32 hex chars)
3. **Confirmed Execution Phase (`dry_run: false` + `confirm_token`):**
   - Verified in constant time via `ring::hmac::verify`.
   - Rejects missing token (`CONFIRMATION_REQUIRED`), tampered signature or mismatched tool/arguments/caller/scope/cluster (`CONFIRM_TOKEN_INVALID`), expired TTL (`CONFIRM_TOKEN_EXPIRED`), or second use of an already-consumed nonce (`CONFIRM_TOKEN_REPLAYED`).
   - `read` scope and `stdio --read-only` **never** mint `confirm_token`s and fail immediately with `SCOPE_INSUFFICIENT`.

---

## 3. Complete 28-Tool Catalog (15 Domains)

Every tool accepts optional `cluster_id` (defaulting to the caller's pinned cluster or fleet default, validated against `token.allowed_clusters`).

| # | Tool Name | Domain | Min Scope | `dry_run` + `confirm_token` | Summary |
| --- | --- | --- | --- | --- | --- |
| 1 | `cluster_overview` | 1. Cluster & Quorum | `read` | No | Quorum, node states, CPU/RAM/Storage totals, Top-10 CPU/RAM/I/O consumers, capabilities. |
| 2 | `list_fleet_clusters` | 2. Multi-Cluster Fleet | `read` | No | Permitted `FleetRegistry` clusters (`id`, `name`, `source`, health, PVE version, counts). |
| 3 | `remote_migrate_guest` | 2. Multi-Cluster Fleet | `admin` | **Always** | Cross-cluster `remote_migrate` across `FleetRegistry` clusters; blocks `delete_source=true` if `protection=1`. |
| 4 | `advisor_findings` | 3. Health Advisor | `read` | No | 5-rule Proactive Health Advisor findings + optional node placement scoring (`include_placement`). |
| 5 | `list_guests` | 4. Guest Inventory | `read` | No | Filterable QEMU/LXC inventory (`node`, `guest_type`, `status`, `tag`, `pool`, `search`, `include_templates`). |
| 6 | `inspect_guest` | 4. Guest Inventory | `read` | No | Guest status, scrubbed config + `digest`, `/pending` diff, interfaces, `protection`, latest RRD (`untrusted_guest_output: true`). |
| 7 | `guest_power` | 5. Guest Lifecycle | `operator` | On `stop` & `reset` (or explicit `dry_run: true`) | Power transition (`start`, `shutdown`, `stop`, `reboot`, `reset`, `suspend`, `resume`) -> `{ upid }`. |
| 8 | `clone_or_migrate_guest` | 5. Guest Lifecycle | `operator` | No | `operation: "clone"` (full/linked, auto `nextid`) or `"migrate"` (intra-cluster with What-If projected RAM %). |
| 9 | `delete_guest` | 5. Guest Lifecycle | `admin` | **Always** | Destroy QEMU/LXC (`purge`, `destroy_unreferenced_disks`); blocks if `protection=1`. |
| 10 | `update_guest_resources` | 6. Guest Config | `operator` | When `delete` is non-empty (or explicit `dry_run: true`) | Update guest config with SHA1/SHA256 `digest` lock + Time-Machine journal recording. |
| 11 | `create_vm` | 7. Provisioning & IaC | `operator` | No | Create QEMU VM with PVE 6–9 compat defaults (`nextid`, VirtIO SCSI single, optional `win11_preset` OVMF+TPM 2.0). |
| 12 | `create_lxc` | 7. Provisioning & IaC | `operator` | No | Create unprivileged LXC from `ostemplate` or PVE >= 8.4 `oci_reference`. |
| 13 | `export_guest_iac` | 7. Provisioning & IaC | `read` | No | Export `cli`, `terraform`, `ansible`, `cloud_init`, or `all` (`secrets_redacted: true`, `reveal_secrets` hard-forced `false`). |
| 14 | `guest_agent_exec` | 8. QEMU Guest Agent | `admin` + `--enable-mcp-guest-exec` | **Always** | **Disabled by default (`GUEST_EXEC_DISABLED`).** When opted in via `--enable-mcp-guest-exec`, runs `command: string[]` (1..=32 args, <= 4096 B) + optional `input_data` (<= 32 KiB) via QGA `exec` + `exec-status` poll (`timeout_secs <= 30`, output <= 64 KiB, scrubbed & fenced inside `<untrusted_pve_telemetry>`). |
| 15 | `guest_agent_maintenance` | 8. QEMU Guest Agent | `operator` (`admin` for `set_user_password`) | On `set_user_password` | `ping`, `interfaces`, `fsinfo`, `fstrim` (`operator`); `set_user_password` (`admin`, never logged/echoed, masked journal entry). |
| 16 | `manage_snapshots` | 9. Snapshots & Time-Machine | `read` (`list`), `operator` (`create`/`delete`/`rollback`) | On `delete` & `rollback` | List, create (`snapname`, `description?`, `vmstate?`), delete, or rollback guest snapshots. |
| 17 | `timemachine_diff_or_rollback` | 9. Snapshots & Time-Machine | `read` (`list`/`diff`), `admin` (`rollback`) | On `rollback` | Inspect masked revision journal (`scope`: `guest` \| `node_network` \| `firewall`) or execute digest-locked rollback. |
| 18 | `trigger_backup` | 10. Backups & PBS | `operator` | No | Run `vzdump` for a `vmid` + `storage` (`mode`, `compress`, `protected`, `notes_template`) or trigger existing scheduled `job_id`. |
| 19 | `audit_backup_status` | 10. Backups & PBS | `read` | No | Classify every guest into `Verified`, `Unverified`, `Stale > Nd`, or `Unprotected` with PBS verification state (`max_age_days`, default `7`). |
| 20 | `storage_overview` | 11. Storage & Templates | `read` | No | Storage capacity, optional volume content listing, `unused*` orphan disk detection, and `/aplinfo` template search. |
| 21 | `pull_storage_template_or_oci` | 11. Storage & Templates | `operator` | No | Pull via `mode: "aplinfo"` (CT catalog), `"download_url"` (PVE >= 8.2, optional checksum), or `"oci"` (PVE >= 8.4). |
| 22 | `simulate_firewall_packet` | 12. Firewall & Security | `read` | No | 5-stage `pve-firewall` dry-run packet tracer (`direction`, `protocol`, `source_ip`, `dest_port?`, `icmp_type?`, `assume_enabled`, `target`). |
| 23 | `manage_firewall_rules` | 12. Firewall & Security | `read` (`list`), `operator` (`add_rule`), `admin` (`delete_rule`/`set_options`) | On `delete_rule` & `set_options` | List/add/delete rules or update options at `cluster`/`node`/`guest` level; enforces Anti-Lockout Guard (`FIREWALL_LOCKOUT_RISK`). |
| 24 | `node_apt_or_network_status` | 13. Node Host & APT | `read` | No | Node status, systemd services, network interfaces + `digest` + `pending_diff`, APT repos/updates, disks/ZFS/Ceph health. |
| 25 | `stage_or_apply_node_network` | 13. Node Host & APT | `operator` (`stage`), `admin` (`apply`/`revert`/`wipe_disk`) | On `apply`, `revert`, `wipe_disk` | Stage bridge/bond/VLAN/NIC edits, apply (`ifreload -a`) or revert pending network changes, or wipe an unused `/dev/...` disk. |
| 26 | `list_or_manage_hardware_mappings` | 14. Hardware Mappings, HA & Ceph | `read` (`list`), `admin` (`upsert`/`delete`) | On `upsert` & `delete` | List cluster `pci`/`usb` hardware mappings + optional node IOMMU hardware inventory, or upsert/delete cluster mappings (PVE >= 8.0). |
| 27 | `inspect_task_or_events` | 15. Tasks & Governance | `read` (`list`/`status`/`log`), `operator` (`stop_task`) | On `stop_task` | List recent cluster tasks, inspect UPID status or scrubbed log tail (`untrusted_guest_output: true`), or abort a running UPID. |
| 28 | `panel_doctor_and_meta` | 15. Tasks & Governance | `read` | No | Redacted `doctor` diagnostics, security profile, TLS days remaining, config schema version, update/CVE status, PVE capabilities, and `/api/openapi.json` pointer. |

### Key Parameter Contracts (Selected High-Impact Tools)

- **`remote_migrate_guest`:** Required `vmid`, `target_cluster_id`, `target_node`, `target_storage`, `target_bridge`; optional `cluster_id`, `node`, `guest_type`, `target_vmid`, `online` (default `true`), `delete_source` (default `false`), `bwlimit`, `dry_run` (default `true`), `confirm_token`.
- **`update_guest_resources`:** Required `vmid`, `digest` (40-char SHA1 or 64-char SHA256 from `inspect_guest`); optional `changes` (object), `delete` (comma-separated keys), `dry_run`, `confirm_token`. Rejects PEM private keys inside `sshkeys`.
- **`guest_agent_exec`:** **Disabled by default** (`GUEST_EXEC_DISABLED` across both `stdio` and `/mcp`, even for `admin` keys) unless `pve-panel` is explicitly started with `--enable-mcp-guest-exec` (`PVE_PANEL_ENABLE_MCP_GUEST_EXEC=true` / `enable_mcp_guest_exec = true`). Required `vmid`, `command` (array of 1..=32 strings, no NUL bytes, total <= 4096 B); optional `input_data` (<= 32 KiB), `timeout_secs` (1..=30, default 15), `dry_run`, `confirm_token`.
- **`manage_firewall_rules`:** Required `level` (`cluster` | `node` | `guest`), `action` (`list` | `add_rule` | `delete_rule` | `set_options`); optional `node`, `guest_type`, `vmid`, `pos`, `rule`, `options`, `force_override` (default `false`), `client_ip`, `dry_run`, `confirm_token`.
- **`stage_or_apply_node_network`:** Required `node`, `action` (`stage` | `apply` | `revert` | `wipe_disk`); `stage` requires `iface`, `iface_type` (`bridge` | `bond` | `vlan` | `eth`) and optional `cidr`, `gateway`, `bridge_ports`, `bridge_vlan_aware`, `vlan_id`, `vlan_raw_device`, `comments`, `digest`; `wipe_disk` requires unused `/dev/...` `disk`.

---

## 4. Admin-Only Operations & Redaction Rules

### Admin-Only Operations (`scope = admin`)
1. `remote_migrate_guest`
2. `delete_guest`
3. `guest_agent_exec`
4. `guest_agent_maintenance` (`action: "set_user_password"`)
5. `timemachine_diff_or_rollback` (`action: "rollback"`)
6. `manage_firewall_rules` (`action: "delete_rule"` or `"set_options"`)
7. `stage_or_apply_node_network` (`action: "apply"`, `"revert"`, or `"wipe_disk"`)
8. `list_or_manage_hardware_mappings` (`action: "upsert"` or `"delete"`)

### Secret Redaction & Prompt-Injection Hygiene
- Every tool response, error message, and resource payload passes through `src/error.rs::sanitize_json_value` / `sanitize_secrets` (and `src/doctor.rs::redact_diagnostics_value` for `panel_doctor_and_meta`).
- Scrubbed credential classes include `PVEAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, `PVE:` / `PVEVNC:` / `PVESPICE:` tickets, `pvep_<id8>_<secret43>` MCP keys, `Authorization: Bearer ...`, `cipassword`, `password`, `ssh-public-keys`, Corosync `authkey`/`ring0_key`/`join_ticket`, `otpauth://` URIs, URL `user:pass@` userinfo, and PEM private key blocks.
- All untrusted guest/host-originated telemetry across `tools/call`, `resources/read`, and `prompts/get` (VM/CT names, Markdown notes/descriptions, raw config lines, custom status labels, task logs, node/storage/pool/user names, firewall comments, QGA `out-data`/`err-data`, and host sensor labels) is wrapped inside `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>` with embedded closing/opening tags neutralized to `[ESCAPED_TELEMETRY_TAG]` (`src/mcp/untrusted.rs`), in addition to `"untrusted_guest_output": true`. Panel-authored keys, schemas, status codes, tokens, and prompt instructions stay strictly outside the fence.

---

## 5. MCP Resources (4 + 2 URI Templates) & Prompts (4)

### Resources (`resources/list` & `resources/read`)

| URI | MIME Type | Contents |
| --- | --- | --- |
| `pve://clusters` | `application/json` | Fleet cluster inventory, quorum, PVE versions, failover status, capability flags (redacted). |
| `pve://advisor` | `application/json` | Active 5-rule Proactive Health Advisor findings across all caller-permitted clusters. |
| `pve://topology` | `application/json` | 5-layer `nic` -> `bond` -> `bridge`/`sdn_vnet` -> `vlan` -> `guest` adjacency graph. |
| `pve://docs/playbook` | `text/markdown` | Embedded Proxmox VE safe-operations playbook for AI agents. |

### Resource Templates (`resources/templates/list`)
- `pve://advisor/{cluster_id}` (`application/json`) — Advisor findings + placement scores for a single cluster.
- `pve://topology/{cluster_id}` (`application/json`) — 5-layer network/SDN graph for a single cluster.

### Prompts (`prompts/list` & `prompts/get`)

| Prompt Name | Arguments | Workflow |
| --- | --- | --- |
| `diagnose-cluster-health` | `cluster_id?` | Triage via `cluster_overview` -> `advisor_findings` -> `node_apt_or_network_status` -> `inspect_task_or_events`. |
| `rightsize-workloads` | `cluster_id?`, `cpu_low_pct?` (default `15`), `mem_high_pct?` (default `85`) | Audit over-provisioned / memory-pressured guests and draft a safe `digest`-locked resize plan. |
| `audit-backup-coverage` | `cluster_id?`, `max_age_days?` (default `7`) | Surface `Unprotected`, `Stale`, and `Unverified` guests with a `trigger_backup` plan. |
| `troubleshoot-guest-network` | `cluster_id?`, **`vmid`** (required), `dest_ip?`, `dest_port?` | Combine `inspect_guest`, `pve://topology`, `node_apt_or_network_status`, and `simulate_firewall_packet`. |

---

## 6. Error Codes

### Tool-Level Errors (`CallToolResult.isError = true`, `structuredContent.error.code`)
- `SCOPE_INSUFFICIENT` — Token or `stdio` scope/cluster allowlist lacks permission.
- `GUEST_EXEC_DISABLED` — `guest_agent_exec` is disabled by default; operator must explicitly opt in with `--enable-mcp-guest-exec` (`PVE_PANEL_ENABLE_MCP_GUEST_EXEC=true` / `enable_mcp_guest_exec = true`).
- `CONFIRMATION_REQUIRED` — `dry_run: false` sent without a server-issued `confirm_token`.
- `CONFIRM_TOKEN_INVALID` — Malformed token, invalid HMAC signature, or mismatch in tool/args/caller/scope/cluster.
- `CONFIRM_TOKEN_EXPIRED` — Token exceeded its 300-second TTL; re-run with `dry_run: true`.
- `CONFIRM_TOKEN_REPLAYED` — Single-use nonce was already consumed.
- `CAPABILITY_UNSUPPORTED` — Requested feature requires a newer Proxmox VE version (e.g., OCI pull on PVE < 8.4, hardware mappings on PVE < 8.0).
- `FIREWALL_LOCKOUT_RISK` — Anti-Lockout Guard blocked enabling cluster/node firewall (`details.suggested_rule` provided).
- `CONFLICT` — Stale SHA1 `digest`, `protection=1`, running guest on delete, or disk currently in use.
- `NOT_FOUND`, `BAD_REQUEST`, `UNAUTHORIZED`, `UPSTREAM_ERROR`.

### JSON-RPC 2.0 Protocol Errors (`error.code`)
- `-32700` Parse error, `-32600` Invalid Request (e.g., frame > 1 MiB or batch > 32), `-32601` Method not found, `-32602` Invalid params (e.g., unknown tool name), `-32603` Internal error.

---

## 7. Copy-Pasteable JSON-RPC 2.0 Examples

### 1. Initialize Handshake
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2025-03-26",
    "capabilities": {},
    "clientInfo": { "name": "example-agent", "version": "1.0.0" }
  }
}
```

### 2. List All 28 Tools
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/list",
  "params": {}
}
```

### 3. Step A — Dry-Run Preview (`delete_guest` defaults to `dry_run: true`)
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "delete_guest",
    "arguments": {
      "cluster_id": "prod-dc1",
      "vmid": 103,
      "purge": true
    }
  }
}
```

Response (`structuredContent`):
```json
{
  "dry_run": true,
  "tool": "delete_guest",
  "cluster_id": "prod-dc1",
  "impact_preview": {
    "summary": "Permanently destroy qemu/103 (win11-dev) on node pve-02 (purge=true, destroy_unreferenced_disks=true)",
    "target": "qemu/103",
    "status": "stopped",
    "warnings": []
  },
  "confirm_token": "pvec1.<base64url_payload>.<base64url_hmac>",
  "expires_in_secs": 300
}
```

### 4. Step B — Confirmed Execution (`dry_run: false` + exact arguments + `confirm_token`)
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "tools/call",
  "params": {
    "name": "delete_guest",
    "arguments": {
      "cluster_id": "prod-dc1",
      "vmid": 103,
      "purge": true,
      "dry_run": false,
      "confirm_token": "pvec1.<base64url_payload>.<base64url_hmac>"
    }
  }
}
```

For Proxmox VE operational best practices and red flags, read [`PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md`](PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md).
