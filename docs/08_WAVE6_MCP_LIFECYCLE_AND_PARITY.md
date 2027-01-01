# 08 — Wave 6 Specification: Native MCP Server, `:8006` Gap Closure & AdGuard-Style Lifecycle (`M0`–`M6`)

Authoritative architecture, wire-protocol, security, and acceptance specification for **Wave 6 (`M0`–`M6`)** of `pve-panel`, building on baseline commit `a91c818` (Waves 1–5 complete, `152` Rust tests, `20` frontend unit sections, `101` browser screens, `115` Wave 4 geometry checks). Every stage agent MUST implement directly against these contracts without inventing conflicting CLI flags, routes, JSON schemas, or security rules.

---

## 1. Global Invariants & Non-Goals

### Non-Negotiable Codebase Invariants
1. **Single Binary + Zero-Build Vanilla ES Modules:** Rust (`edition = "2024"`, `axum 0.8`, `tokio`, `reqwest 0.12`, `tokio-tungstenite 0.26`, `tokio-rustls 0.26`, `rcgen 0.13`, `rust-embed 8`) + pure Vanilla ES Modules (`web/js/**`, `web/js/locales/*.js`). NEVER introduce `npm`, `package.json`, `node_modules`, bundlers, TypeScript, or external CDNs. Every new frontend file MUST be registered in `src/web_assets.rs` (`embedded_web_assets_complete_module_graph_and_mime_audit`).
2. **Zero-Hardcode Runtime Enforcement (`src/lib.rs::s1_zero_hardcode_runtime_and_frontend_audit`):**
   - Runtime Rust files (`src/**/*.rs`, outside `src/config.rs`, before `#[cfg(test)]`) MUST NEVER contain `"8007"`, `"8006"`, or `"PANEL_MGMT_PORT"` on non-comment lines (import `DEFAULT_PORT`, `DEFAULT_PVE_PORT`, etc. from `crate::config`).
   - First-party frontend files (`web/index.html`, `web/sw.js`, `web/manifest.webmanifest`, `web/css/base.css`, `web/js/**/*.js`) MUST NEVER contain `"8007"`, `"8006"`, `"http://127.0.0.1"`, `"https://127.0.0.1"`, `"ws://127.0.0.1"`, or `"wss://127.0.0.1"` on non-comment lines (derive endpoints from `window.location` or `/api/meta`).
3. **Pure-Rust TLS & MIT-Compatible Supply Chain:**
   - Zero `openssl`, `openssl-sys`, `aws-lc-rs`, `aws-lc-sys`, or `native-tls` crates in `Cargo.lock`.
   - Reuse `ring` (`digest::SHA256`, `hmac::HMAC_SHA256`, `signature::ED25519`, `constant_time::verify_slices_are_equal`) already in `Cargo.lock` or add only MIT-compatible pure-Rust crates (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Unicode-3.0`).
   - Keep `.no_proxy()` default on all `reqwest::ClientBuilder` instances (including update checker and self-updater) unless `--use-system-proxy` is set.
4. **Regression, Leak & Wave 4 Calm Geometry Floor:**
   - Preserve all **152** existing Rust tests (`125` lib unit + `21` `qa_e2e` + `6` `security_verification`), **20** pure-Node frontend unit sections (`scripts/test-stage10-ux.mjs`), **101+** browser screens, **118+** overflow checks, and all **115** Wave 4 calm geometry checks across `1366x768`, `1920x1080`, and `390x844`.
   - Maintain `#topbar` 3-column grid (`height <= 52px`), `#ctrlk-trigger` centered (`<= 1.5px` offset), zero duplicate counts (`/\b(\d+)\s+\1\b/`), `<= 8` single-row desktop `.ws-tabs` with hidden native scrollbars (add new Datacenter views as `.ws-subtabs` under existing primary groups), and `0` leak deltas across 50-switch & 60-cycle multi-cluster PiP audits.
5. **Full `--mock-pve` Parity, Pure-DOM XSS Safety, Secret Redaction & Clean Hygiene:**
   - Every new route, MCP tool, gap-closure screen, and diagnostic MUST work offline end-to-end against `--mock-pve` (`prod-dc1`, `edge-vn`, `homelab-gpu`).
   - Zero `TODO`/`FIXME`/`todo!()`/`unimplemented!()`, zero unsafe DOM sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`), and 100% secret/PII scrubbing via `src/error.rs` across HTTP, MCP, logs, and diagnostics.
   - Terminate all background `pve-panel.exe` processes after every QA/smoke run (`0` lingering processes) and leave zero temp directories or `nul` files in the repo.

### Explicit Non-Goals
- No external database/Redis state store (JSON/TOML files under `--data-dir` with atomic write + `0600` Unix mode).
- No unconfirmed destructive LLM tool execution (`dry_run: true` default + server-bound HMAC `confirm_token` is mandatory).
- No in-browser JavaScript SPICE protocol renderer (native `.vv` Virt-Viewer launcher download only).
- No unauthenticated `api.github.com` polling in the update checker (GitHub redirect resolution & static manifests/Atom only).

---

## 2. Stage-Gate Roadmap (`M0`–`M6`) & Module Layout

| Stage | Scope | Primary Files / Modules | Verification Gate |
| --- | --- | --- | --- |
| **M0** | Persist Wave 6 spec, update `AGENTS.md` & `PROGRESS.md` | `docs/08_WAVE6_MCP_LIFECYCLE_AND_PARITY.md`, `AGENTS.md`, `PROGRESS.md` | UTF-8 LF clean, `git diff --check`, zero code changes |
| **M1** | Native MCP server (`stdio` + `/mcp`), scoped tokens, 28 tools, 4 resources, 4 prompts, dry-run HMAC `confirm_token`, `mcp setup` | `src/mcp/*`, `src/config.rs`, `src/error.rs`, `src/lib.rs`, `src/main.rs`, `web/js/ui/settings-modal.js`, `web/js/views/datacenter.js` | `fmt`/`clippy`/`cargo test`, stdio JSON-RPC & `/mcp` Bearer/dry-run/token E2E + UI modal check |
| **M2** | `:8006` & ecosystem gap closures (QGA, SPICE `.vv`, OCI pull, PCI/USB mappings, Fleet `remote_migrate`, Corosync/Ceph, PBS badges, `en`/`vi` i18n) | `src/routes/{guest,storage,cluster,node}.rs`, `src/pve/{compat,fleet,mock}.rs`, `src/web_assets.rs`, `web/js/lib/i18n.js`, `web/js/locales/{en,vi}.js`, `web/js/views/*` | `fmt`/`clippy`/`cargo test`, `node --check`, `test-stage10-ux.mjs`, headless Edge QA preserving 115 Wave 4 checks |
| **M3** | `schema_version = 2` migrations, 6h update checker, `self-update` + `--self-test`, community-scripts preservation, `doctor` + Settings diagnostics | `src/config.rs`, `src/updater.rs`, `src/doctor.rs`, `src/lib.rs`, `src/main.rs`, `deploy/community-scripts/*`, `web/js/ui/settings-modal.js` | Migration `.bak` + rollback tests, mock-HTTP update/self-update/rollback tests, `ShellCheck`, PII-free `doctor` assertions |
| **M4** | Live `/api/openapi.json`, `docs/agents/*`, `llms.txt`/`llms-full.txt`, security-audit CI, dependabot, governance templates, flagship README | `src/openapi.rs`, `docs/agents/*`, `llms.txt`, `llms-full.txt`, `scripts/build-llms-full.mjs`, `.github/*`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `README.md` | OpenAPI 3.1 schema validation test, `llms-full.txt` freshness check, YAML/ShellCheck/README link checks |
| **M5** | Independent white-box red-team audit of Wave 6 (MCP, QGA, updater, redaction) | `tests/security_verification.rs`, `SECURITY_AUDIT_REPORT.md` + targeted remediations | All new adversarial `sec_07`+ live-binary pentests green, `0` open findings |
| **M6** | Final Wave 6 QA, custom-port `18090` 3-viewport Edge QA, locked release build, standalone `18091`/`18092`/MCP/doctor smokes | `scripts/qa-browser.mjs`, `QA_AUDIT_REPORT.md`, `PROGRESS.md` | `fmt`/`clippy`/`cargo test --locked`, `cargo build --release --locked`, out-of-repo standalone smokes, `0` lingering procs |

### CLI Grammar (`src/config.rs` & `src/main.rs`)
Add `#[command(subcommand)] pub command: Option<CliCommand>` plus root flags `--self-test`, `--no-update-check`, and `--no-self-update` to `CliArgs` while preserving 100% compatibility with root server invocation (`pve-panel --mock-pve --port 18090 ...`):

```text
pve-panel [SERVER_FLAGS...] [--self-test] [--no-update-check] [--no-self-update]
pve-panel mcp stdio [--read-only] [--cluster <id>]
pve-panel mcp token create --name <label> --scope <read|operator|admin> [--expires-days <N>] [--clusters <c1,c2>]
pve-panel mcp token list [--json]
pve-panel mcp token revoke <id-or-prefix>
pve-panel mcp setup <claude-code|claude-desktop|cursor|codex|antigravity|opencode> \
    [--print | --write] [--transport <http|stdio>] [--url <url>] [--config-out <path>]
pve-panel self-update [--check] [--yes] [--channel <stable|beta>] [--repo <owner/repo>] [--release-base-url <url>]
pve-panel doctor [--json]
pve-panel config migrate [--dry-run]
```

---

## 3. Stage M1 — Native MCP Server (`src/mcp/`)

### 3.1 Module Layout
- `src/mcp/mod.rs` — MCP JSON-RPC 2.0 wire types (`JsonRpcRequest`, `JsonRpcResponse`, `JsonRpcError`), protocol negotiation (`2025-03-26` primary, `2024-11-05` backward-compatible), core `McpServer` dispatcher.
- `src/mcp/tokens.rs` — `McpScope` (`Read < Operator < Admin`), atomic `McpTokenStore` (`<data_dir>/mcp_tokens.json`), key generation/hashing/constant-time verification.
- `src/mcp/confirm.rs` — Ephemeral CSPRNG 256-bit HMAC-SHA256 `ConfirmTokenManager`, canonical target-arg hashing, single-use replay table (`DashMap`), TTL purge.
- `src/mcp/stdio.rs` — `pve-panel mcp stdio [--read-only]` newline-delimited UTF-8 JSON-RPC loop over `tokio::io::stdin()`/`stdout()`.
- `src/mcp/http.rs` — Streamable HTTP `/mcp` (`POST`, `GET`, `DELETE`) and human-session management endpoints `/api/mcp/tokens` (`GET`, `POST`) and `/api/mcp/tokens/{id}` (`DELETE`).
- `src/mcp/tools.rs` — All 28 tools across 15 domains, JSON Schemas, scope & `dry_run` enforcement, secret-scrubbed outputs.
- `src/mcp/resources.rs` & `src/mcp/prompts.rs` — 4 MCP resources and 4 MCP prompts.
- `src/mcp/setup.rs` — Client config generator & non-destructive merger for 6 AI clients.

### 3.2 Dual Transports & Strict Log Isolation
1. **Local `stdio` (`pve-panel mcp stdio [--read-only] [--cluster <id>]`):**
   - Reads newline-delimited JSON-RPC 2.0 messages from `stdin` (max frame `1 MiB`) and writes single-line JSON-RPC 2.0 responses to `stdout`.
   - **Stderr-Only Logging Invariant:** `init_tracing` MUST direct `tracing_subscriber::fmt().with_writer(std::io::stderr)` before any startup event so `stdout` NEVER emits non-JSON-RPC bytes.
   - `--read-only` hard-caps the effective session scope to `McpScope::Read` regardless of config or environment variables. Default `stdio` scope when `--read-only` is omitted is `McpScope::Operator` (or `Admin` only if `--allow-admin-stdio` / explicit config opted in — default least privilege: `Operator`, with `--read-only` forcing `Read` and `--scope <read|operator|admin>` explicit override capped by `--read-only`).
   - Reuses the same `AppConfig`, `--mock-pve`, and `FleetRegistry` bootstrap as the HTTP server (without binding a TCP listener).
2. **Streamable HTTP (`/mcp`, mounted directly in `build_app_router`):**
   - **`POST /mcp`** (`Content-Type: application/json`, max body `1 MiB`): Dispatches `initialize`, `notifications/initialized` (`202 Accepted`), `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`. Returns `application/json` (or `text/event-stream` when requested for streaming responses) with `Mcp-Protocol-Version` header.
   - **`GET /mcp`**: Authenticated only. If `Accept` includes `text/event-stream`, returns SSE keepalive/notification stream (`text/event-stream`, `X-Accel-Buffering: no`, 15s keepalive); otherwise returns JSON status descriptor `{ serverInfo, protocolVersion, transport: "streamable-http", scope, read_only, allowed_clusters }`.
   - **`DELETE /mcp`**: Authenticated session teardown (`204 No Content`).

### 3.3 Scoped MCP API Key Lifecycle & Auth Isolation
- **Scopes:** `read` (read-only inspection, simulation, redacted export, doctor) < `operator` (non-destructive lifecycle, create, clone/migrate, backup, snapshot create, stage network, template/OCI pull) < `admin` (destructive deletes, rollbacks, `guest_agent_exec`, OS password reset, `remote_migrate`, network apply/wipe, firewall policy/delete, hardware mappings).
- **Token Wire Format:** `pvep_<id8>_<secret43>` (`id8` = 8 lowercase alphanumeric chars for lookup/display; `secret43` = 256-bit CSPRNG base64url no-pad). Add `pvep_` token pattern redaction to `src/error.rs::sanitize_secrets` and `sanitize_json_value`.
- **Atomic Persistence (`<data_dir>/mcp_tokens.json`):** Written via sibling temp file + `sync_all()` + atomic `rename()` (`0600` on Unix). Stores ONLY metadata and hex `SHA-256(secret43)`:
  ```json
  {
    "version": 1,
    "tokens": [
      {
        "id": "tok_a1b2c3d4",
        "name": "claude-ops",
        "prefix": "a1b2c3d4",
        "secret_sha256": "<64-hex>",
        "scope": "operator",
        "allowed_clusters": [],
        "created_at": "2026-12-30T12:00:00Z",
        "expires_at": null,
        "last_used_at": null,
        "created_by": "root@pam",
        "revoked": false
      }
    ]
  }
  ```
- **One-Time Plaintext Exposure:** Returned ONCE from `pve-panel mcp token create` (CLI) or `POST /api/mcp/tokens` (UI one-time copy modal in **Settings Modal** and **Datacenter -> Security -> Access Control**, scrubbed from DOM on close). Never logged, never returned on `GET` or `list`.
- **Strict Bearer Isolation on `/mcp`:**
  - `/mcp` authenticates **exclusively** via `Authorization: Bearer pvep_<id8>_<secret43>` verified with `ring::constant_time::verify_slices_are_equal` against `SHA-256(secret43)` while checking `!revoked` and expiry.
  - `/mcp` MUST IGNORE `pve_panel_sid` cookies (preventing browser CSRF from invoking MCP) and MUST NEVER auto-mint in loopback Appliance Mode (`401 Unauthorized` + `WWW-Authenticate: Bearer realm="pve-panel-mcp"`).
  - Invalid Bearer attempts increment `LoginJail` (`429 RATE_LIMITED` + `Retry-After`) and emit structured secret-free audit events: `MCP_AUTH_OK`, `MCP_AUTH_FAIL`, `MCP_TOOL_CALL`.
- **UI Management Endpoints (`/api/mcp/tokens`, `/api/mcp/tokens/{id}`):** Protected by `RequirePanelSession` + constant-time `X-Panel-CSRF` + same-origin check (`401`/`403` when unauthenticated or missing CSRF).

### 3.4 Exact 28-Tool Catalog Across 15 Domains

Every tool accepts an optional `cluster_id` (defaulting to active/primary cluster and validated against `token.allowed_clusters` + `validate_cluster_id`), scrubs all responses/errors through `sanitize_json_value`/`sanitize_secrets`, and tags untrusted guest/log text fields structurally (`untrusted_guest_output: true` where applicable).

| # | Tool Name | Domain | Min Scope | `dry_run` + `confirm_token` | Contract Summary & Key Inputs/Outputs |
| --- | --- | --- | --- | --- | --- |
| 1 | `cluster_overview` | 1. Cluster & Quorum | `read` | No | Quorum, node states, aggregated CPU/RAM/Storage gauges, Top-10 consumers. |
| 2 | `list_fleet_clusters` | 2. Multi-Cluster Fleet | `read` | No | All registered `FleetRegistry` clusters (`id`, `name`, `source`, health, PVE version, node/guest counts). |
| 3 | `remote_migrate_guest` | 2. Multi-Cluster Fleet | `admin` | **Always** | Cross-cluster `remote_migrate` (`node`, `guest_type`, `vmid`, `target_cluster_id`, `target_node`, `target_storage`, `target_bridge`, `online`, `delete_source`). Honors `protection=1`. |
| 4 | `advisor_findings` | 3. Health Advisor | `read` | No | 5-rule Proactive Advisor findings (`severity`, `rule`, `resource`, `remediation`) + optional node placement scores. |
| 5 | `list_guests` | 4. Guest Inventory | `read` | No | Filterable QEMU/LXC inventory (`node?`, `guest_type?`, `status?`, `tag?`, `pool?`, `search?`). |
| 6 | `inspect_guest` | 4. Guest Inventory | `read` | No | Full guest status, scrubbed config (`cipassword` masked), `/pending` diff, interfaces, `protection`, RRD summary. |
| 7 | `guest_power` | 5. Guest Lifecycle | `operator` | On `reset` or `stop` (`force=true`) | Power transition (`start`, `shutdown`, `stop`, `reboot`, `reset`, `suspend`, `resume`) -> `{ upid }`. |
| 8 | `clone_or_migrate_guest` | 5. Guest Lifecycle | `operator` | No | Single clone (`full`/`linked`, `newid?`, `name?`) or intra-cluster migrate (`target_node`, `online`) with What-If summary -> `{ upid }`. |
| 9 | `delete_guest` | 5. Guest Lifecycle | `admin` | **Always** | Destroy QEMU/LXC (`purge?`, `destroy_unreferenced_disks?`); blocks if `protection=1`. |
| 10 | `update_guest_resources` | 6. Guest Config | `operator` | On disk detach/`delete` | Edit CPU/RAM/NIC/disk/options with SHA1 `digest` lock + automatic Time-Machine journal recording. |
| 11 | `create_vm` | 7. Provisioning & IaC | `operator` | No | Create QEMU VM using PVE 6–9 compat defaults (`nextid`, Win11 OVMF+TPM preset, VirtIO SCSI single) -> `{ vmid, upid }`. |
| 12 | `create_lxc` | 7. Provisioning & IaC | `operator` | No | Create unprivileged LXC from CT template or PVE >= 8.4 OCI image -> `{ vmid, upid }`. |
| 13 | `export_guest_iac` | 7. Provisioning & IaC | `read` | No | Export `cli`, `terraform`, `ansible`, or `cloud_init` (`reveal_secrets` hard-forced `false` in MCP). |
| 14 | `guest_agent_exec` | 8. QEMU Guest Agent | `admin` | **Always** | Execute `command: string[]` (+ optional bounded `input_data`) via QGA `exec` + `exec-status` poll (bounded timeout `<= 30s`, output `<= 64 KiB`, secret-scrubbed). |
| 15 | `guest_agent_maintenance` | 8. QEMU Guest Agent | `operator` (`admin` for password) | On `set_user_password` | Actions: `ping`, `interfaces`, `fsinfo`, `fstrim` (`operator`); `set_user_password` (`admin` + `dry_run`, password never echoed/logged). |
| 16 | `manage_snapshots` | 9. Snapshots & Time-Machine | `read` (`list`), `operator` (`create`/`delete`/`rollback`) | On `delete` & `rollback` | Actions: `list`, `create` (`snapname`, `description?`, `vmstate?`), `delete`, `rollback`. |
| 17 | `timemachine_diff_or_rollback` | 9. Snapshots & Time-Machine | `read` (`list`/`diff`), `admin` (`rollback`) | On `rollback` | Inspect masked revision journal (`scope`: `guest`/`node_network`/`firewall`, `id`) or execute `digest`-verified rollback. |
| 18 | `trigger_backup` | 10. Backups & PBS | `operator` | No | Run `vzdump` for a guest (`storage`, `mode`, `compress`, `protected?`) or trigger scheduled backup job `id` -> `{ upid }`. |
| 19 | `audit_backup_status` | 10. Backups & PBS | `read` | No | Per-guest Pulse-style backup posture (`Verified`, `Unverified`, `Stale > 7d`, `Unprotected`) + PBS verify status. |
| 20 | `storage_overview` | 11. Storage & Templates | `read` | No | Storage capacity, content listing, orphan/`unused*` disk detection, and `/aplinfo` template search. |
| 21 | `pull_storage_template_or_oci` | 11. Storage & Templates | `operator` | No | Download `/aplinfo` CT template, SHA-checksum `download-url`, or PVE >= 8.4 OCI image -> `{ upid }`. |
| 22 | `simulate_firewall_packet` | 12. Firewall & Security | `read` | No | Run 5-stage `pve-firewall` dry-run packet tracer (`direction`, `protocol`, `source_ip`, `target`, `dest_port`, `nic?`, `assume_enabled?`). |
| 23 | `manage_firewall_rules` | 12. Firewall & Security | `read` (`list`), `operator` (`add_rule`), `admin` (`delete_rule`/`set_options`) | On `delete_rule` & `set_options` | List/add/delete cluster/node/guest firewall rules or toggle options (enforces Anti-Lockout Guard). |
| 24 | `node_apt_or_network_status` | 13. Node Host & APT | `read` | No | Node summary, systemd services, pending `/etc/network/interfaces` diff, APT repos & upgradable packages, ZFS/SMART/Ceph health. |
| 25 | `stage_or_apply_node_network` | 13. Node Host & APT | `operator` (`stage`), `admin` (`apply`/`revert`/`wipe_disk`) | On `apply`, `revert`, `wipe_disk` | Stage bridge/VLAN edit or apply/revert `/etc/network/interfaces` (with management-IP guard) or wipe unused disk. |
| 26 | `list_or_manage_hardware_mappings` | 14. Hardware Mappings, HA & Ceph | `read` (`list`), `admin` (`upsert`/`delete`) | On `upsert` & `delete` | Manage cluster PCI/USB hardware mappings (`/cluster/mapping/{pci|usb}`) with IOMMU peer safety check. |
| 27 | `inspect_task_or_events` | 15. Tasks & Governance | `read` (`list`/`status`/`log`), `operator` (`stop_task`) | On `stop_task` | List recent cluster tasks, inspect UPID status/log tail (scrubbed), or stop a running UPID task. |
| 28 | `panel_doctor_and_meta` | 15. Tasks & Governance | `read` | No | Redacted `doctor` diagnostics, PVE 6–9 capability flags, config schema/update status, and `/api/openapi.json` pointer. |

### 3.5 MCP Resources & Prompts
- **Resources (4):**
  1. `pve://clusters` (`application/json`) — Fleet cluster inventory, quorum, PVE versions, and capability flags (redacted).
  2. `pve://advisor` (`application/json`) — Active Proactive Health Advisor findings across clusters.
  3. `pve://topology` (`application/json`) — Network/SDN/Bond/Bridge/VLAN/Guest adjacency graph.
  4. `pve://docs/playbook` (`text/markdown`) — Embedded safe-operations Proxmox VE domain guide for agents.
- **Prompts (4):**
  1. `diagnose-cluster-health` (`cluster_id?`) — Step-by-step triage using `cluster_overview`, `advisor_findings`, `node_apt_or_network_status`, and `inspect_task_or_events`.
  2. `rightsize-workloads` (`cluster_id?`, `cpu_low_pct?`, `mem_high_pct?`) — Identifies over-provisioned and memory-pressured guests with safe resize plan.
  3. `audit-backup-coverage` (`cluster_id?`, `max_age_days?`) — Surfaces `Unprotected`, `Stale > 7d`, and `Unverified` guests with `trigger_backup` remediation plan.
  4. `troubleshoot-guest-network` (`cluster_id?`, `vmid`, `dest_ip?`, `dest_port?`) — Combines `inspect_guest`, `pve://topology`, and `simulate_firewall_packet`.

### 3.6 Dry-Run Safety Protocol (`confirm_token`)
1. **Default Safe Preview:** Every destructive tool/action listed in Section 3.4 defaults to `dry_run: true` when `dry_run` is omitted or `true`. It MUST execute **zero upstream mutations**, validate existence/guards (`protection=1`, Anti-Lockout Guard, SHA1 `digest`, management-IP guard), and return:
   ```json
   {
     "dry_run": true,
     "tool": "delete_guest",
     "cluster_id": "prod-dc1",
     "impact_preview": { "summary": "...", "target": "qemu/103", "warnings": [] },
     "confirm_token": "pvec1.<base64url_payload>.<base64url_hmac_sha256>",
     "expires_in_secs": 300
   }
   ```
2. **Cryptographic Binding:** Per-process ephemeral 256-bit OS CSPRNG HMAC key (`ring::hmac::Key`). Canonical payload binds:
   `v1 | tool_name | sha256(canonical_sorted_json(args_without_dry_run_and_confirm_token)) | caller_id | caller_scope | cluster_id | exp_unix_secs | nonce16`.
3. **Verification & Single-Use Replay Protection:** Executing with `dry_run: false` requires `confirm_token`:
   - Verified in constant time (`ring::constant_time::verify_slices_are_equal`).
   - Rejects any mismatch in tool name, target arguments, cluster, caller identity/scope, expired timestamp (`now > exp`), or already-consumed nonce (bounded `DashMap` with TTL eviction).
   - Error codes: `CONFIRMATION_REQUIRED`, `CONFIRM_TOKEN_INVALID`, `CONFIRM_TOKEN_EXPIRED`, `CONFIRM_TOKEN_REPLAYED`, `SCOPE_INSUFFICIENT`.
   - `read` scope and `stdio --read-only` NEVER mint `confirm_token`s and NEVER execute mutations.

### 3.7 `pve-panel mcp setup <target>` Client Integration Matrix
- Default mode `--print` prints the exact configuration snippet without writing disk.
- `--write` reads existing target file (creating parent dirs if absent), writes `<target>.bak` if modifying an existing file, performs non-destructive JSON/TOML merge updating **only** the `pve-panel` entry, and saves atomically. `--config-out <path>` overrides the default target path for deterministic testing.
- **Zero Plaintext Secrets on Disk:** Generated HTTP configs ALWAYS reference `${PVE_PANEL_URL}` / `${PVE_PANEL_MCP_TOKEN}` (or `{env:...}` / `bearer_token_env_var` per client syntax) and print `export` / PowerShell `$env:` instructions; never write raw secrets to disk.

| Target | Default Config Path (OS-Aware) | Format & Merge Key | Secret Reference Pattern |
| --- | --- | --- | --- |
| `claude-code` | `~/.claude.json` (or `.mcp.json` via `--config-out`) | JSON `mcpServers["pve-panel"]` | `url: "${PVE_PANEL_URL}/mcp"`, `Authorization: "Bearer ${PVE_PANEL_MCP_TOKEN}"` |
| `claude-desktop` | Win: `%APPDATA%\Claude\claude_desktop_config.json`; macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`; Linux: `~/.config/Claude/claude_desktop_config.json` | JSON `mcpServers["pve-panel"]` | Default `stdio` (`command: "pve-panel"`, `args: ["mcp", "stdio"]`) or `--transport http` w/ env refs |
| `cursor` | `~/.cursor/mcp.json` | JSON `mcpServers["pve-panel"]` | `url: "${PVE_PANEL_URL}/mcp"`, `Authorization: "Bearer ${PVE_PANEL_MCP_TOKEN}"` |
| `codex` | `~/.codex/config.toml` | TOML `[mcp_servers.pve-panel]` | `url = "..."` + `bearer_token_env_var = "PVE_PANEL_MCP_TOKEN"` (or `stdio` `command`/`args`) |
| `antigravity` | `~/.gemini/antigravity/mcp_config.json` | JSON `mcpServers["pve-panel"]` | `serverUrl: "${PVE_PANEL_URL}/mcp"`, `Authorization: "Bearer ${PVE_PANEL_MCP_TOKEN}"` |
| `opencode` | `~/.config/opencode/opencode.json` | JSON `mcp["pve-panel"]` | `type: "remote"`, `url: "{env:PVE_PANEL_URL}/mcp"`, `Authorization: "Bearer {env:PVE_PANEL_MCP_TOKEN}"` |

---

## 4. Stage M2 — `:8006` & Ecosystem Gap Closures

All M2 routes enforce `RequireSession` + constant-time `X-Panel-CSRF` + same-origin checks + strict identifier validation (`src/security.rs`) + full `--mock-pve` stateful parity, and preserve Wave 4's `<= 8` primary desktop tab constraint.

| Gap Area | Backend Routes & Capability Gates | Frontend UI & `--mock-pve` Contract |
| --- | --- | --- |
| **1. QEMU Guest Agent Extended Ops** | `POST /api/nodes/{node}/qemu/{vmid}/agent/exec` (`command: Vec<String>`, optional `input_data <= 32 KiB` -> `{ pid }`); `GET .../agent/exec-status?pid=<u64>` (`exited`, `exitcode`, `out-data`, `err-data`, secret-scrubbed); `POST .../agent/fstrim`; `POST .../agent/set-user-password` (`username`, `password`, `crypted`; password never logged/echoed, masked journal event). | Guest Summary -> **Guest Agent** action menu/modals (`Run Command`, `Trim Filesystems`, `Set OS Password` w/ confirmation). Mock executes realistic commands (`uname -a`, `ip addr`, `df -h`, error codes), trims mock volumes, and records masked password reset. |
| **2. SPICE `.vv` Console Launcher** | `POST /api/nodes/{node}/guests/{guest_type}/{vmid}/spiceproxy` -> calls upstream `spiceproxy`, returns `[virt-viewer]` `.vv` file (`Content-Type: application/x-virt-viewer; charset=utf-8`, `Content-Disposition: attachment; filename="pve-spice-<vmid>.vv"`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `delete-this-file=1`). Raw `/api/pve/.../spiceproxy` remains blocked in `proxy.rs`; `PVESPICE:` tickets scrubbed from logs/errors. | Guest Console toolbar dropdown (`noVNC Display` \| `Serial Terminal` \| `Download SPICE (.vv)`). Mock generates valid `[virt-viewer]` payload with `PVESPICE:...` one-time ticket. |
| **3. OCI / Docker Registry Image Pull (PVE >= 8.4)** | Add `supports_oci_registry_pull: bool` (`version.at_least(8, 4)`) to `PveCapabilities`. `POST /api/nodes/{node}/storage/{storage}/oci-pull` (`reference`, `filename?`) validating OCI reference syntax (rejecting traversal, whitespace, shell metachars, embedded credentials), returning `400` on PVE `< 8.4`, returning `{ upid }`. | Storage `CT Templates` tab -> `"Pull OCI / Docker Image"` modal + 5-Step Create LXC Wizard Step 2 source switcher (`CT Template` \| `OCI Registry Image`, gated on `supports_oci_registry_pull`). Mock creates `vztmpl` OCI image volume on `prod-dc1` (8.4.1) & `homelab-gpu` (9.0.1); rejected on PVE 6.4/7.4 compat tests. |
| **4. Cluster PCI / USB Hardware Resource Mappings** | `GET`/`POST /api/cluster/mapping/pci`, `GET`/`PUT`/`DELETE /api/cluster/mapping/pci/{id}`, `GET`/`POST /api/cluster/mapping/usb`, `GET`/`PUT`/`DELETE /api/cluster/mapping/usb/{id}` (wrapping `/api2/json/cluster/mapping/{pci\|usb}`, PVE >= 8.0 aware). | **Datacenter -> System -> `Resource Mappings` (`mappings`)** sub-tab (preserves 8 primary tabs) + Guest Hardware Add PCI/USB picker toggle (`Mapped Resource` vs `Raw Device`). Mock seeds `gpu-compute` (PCI) & `zigbee-usb` (USB). |
| **5. Cross-Cluster Fleet `remote_migrate`** | `POST /api/nodes/{node}/guests/{guest_type}/{vmid}/remote-migrate` (`target_cluster_id`, `target_node`, `target_storage`, `target_bridge`, `target_vmid?`, `online`, `delete_source`). Resolves target cluster URL + server-side token/ticket via `FleetRegistry` (target token NEVER exposed to browser); enforces `protection=1` when `delete_source=true`. | Migrate Wizard mode toggle (`Same-Cluster Node` \| `Cross-Cluster Fleet`) with target cluster/node/storage/bridge pickers & U6 What-If preview. Mock transfers/clones guest live between `prod-dc1`, `edge-vn`, and `homelab-gpu`. |
| **6. Corosync Cluster Join/Create & Ceph Quick Actions** | `GET /api/cluster/config/nodes`, `POST /api/cluster/config` (create), `GET`/`POST /api/cluster/config/join` (`GET` masks join authkey/ticket by default; explicit `reveal=1` requires authenticated session + CSRF/confirmation and never logs secrets). Extend `src/routes/node.rs` Ceph OSD (`in`/`out`/`up`/`down`/`scrub`/`deep-scrub`/create/destroy) & Pool (`create`/edit `size,min_size,pg_num`/`delete`) actions. | **Datacenter -> System -> `Cluster & Compat`** gains Corosync Ring & Join Info/Create Helper panel (1-click copy with DOM scrub). **Node -> Ceph** gains OSD & Pool quick-action toolbar with confirmations. Mock simulates cluster join metadata & stateful Ceph OSD/Pool edits. |
| **7. Pulse-Style PBS Backup Verification & Protection Badges** | Enrich backup listings & `GET /api/cluster/backup/audit` with PBS `verification` (`state`, `upid`, `last_verify`) and add `POST /api/nodes/{node}/storage/{storage}/verify` -> `{ upid }`. Classification: **`Verified`** (green, `<= 7d` & `state=="ok"`), **`Unverified`** (amber, `<= 7d` & unverified/failed), **`Stale > 7d`** (amber/orange, newest `> 7d`), **`Unprotected`** (red, 0 backups & no matching active job). | Badges rendered across Datacenter Backup & Replication, Storage Backups tab, Guest Backup tab, and Health Advisor. Mock seeds `pbs-backup` with all 4 states across `qemu/100..103` & `lxc/200..202`. |
| **8. Zero-Dependency Localization (`en` + `vi`)** | Register `js/lib/i18n.js`, `js/locales/en.js`, `js/locales/vi.js` in `src/web_assets.rs` module-graph & MIME audit. | Pure ES module `web/js/lib/i18n.js` (`t(key, vars)`, `{param}` interpolation, `en` fallback, `<html lang>` sync) persisted in `prefs.js` (`locale`, default `"en"`). Language selector in Settings Modal & Login screen; adding a new language requires only one file `web/js/locales/<code>.js` + `LOCALES` entry. |

---

## 5. Stage M3 — AdGuard-Style Lifecycle, Schema v2, Self-Update & `doctor`

### 5.1 `config.toml` Schema Versioning (`schema_version = 2`) & Ordered Migrations
- Constant in `src/config.rs`: `pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 2;`.
- Legacy files without `schema_version` parse as `0`. Ordered pure migration pipeline:
  - `v0 -> v1`: normalizes legacy singular `pve_url` -> `pve_urls = [...]`, sets `schema_version = 1`, preserves all Wave 1–5 keys and `[[clusters]]`.
  - `v1 -> v2`: sets `schema_version = 2`, adds default Wave 6 lifecycle keys (`update_check = true`, `update_channel = "stable"`, `self_update_enabled = true`) only when absent; preserves all user keys, custom ports, TLS paths, and profiles untouched.
- **Forward-Compatibility Fail-Closed:** If `file.schema_version > CURRENT_CONFIG_SCHEMA_VERSION`, abort with `AppError::Config` advising upgrade or `.bak` restore (never silently downgrade).
- **Safe Atomic Rewrite & Read-Only Fallback:**
  1. Before rewriting an existing older `config.toml`, copy the original byte-for-byte to `<config>.v<old>.bak` (e.g. `config.toml.v1.bak`, mode `0600` on Unix; if that file already exists, write `<config>.v<old>.<YYYYMMDDTHHMMSSZ>.bak`).
  2. Write migrated TOML to a same-directory temp file, call `sync_all()`, and atomically `rename()` over `<config>`.
  3. Emit one clean secret-free `INFO` log (`config schema migrated from v<old> to v2; backup written`).
  4. If the config directory is read-only (e.g. `systemd` `ProtectSystem=strict` + `ReadOnlyPaths=/etc/pve-panel`), apply the migration in memory, log a single `WARN` suggesting `sudo pve-panel config migrate --config /etc/pve-panel/config.toml`, and continue startup cleanly without crashing.

### 5.2 Zero-API-Burn 6-Hour Update Checker & Security Advisory Banner (`src/updater.rs`)
- Configurable via `update_check` (`--no-update-check` / `PVE_PANEL_NO_UPDATE_CHECK`), `update_channel` (`"stable"` | `"beta"`), `update_repo` (default `"darkness184/pve-panel"`, overridable via `PVE_PANEL_REPO`), and `self_update_enabled` (`--no-self-update`). Disabled by default when `--mock-pve` is active unless explicitly overridden with a local test URL.
- **Zero GitHub API Rate-Limit Burn:**
  - `stable`: HTTP `HEAD` (fallback `GET`) with `reqwest::redirect::Policy::none()` to `https://github.com/<repo>/releases/latest` -> parse version tag from `301`/`302` `Location: .../releases/tag/vX.Y.Z`.
  - `beta`: fetch lightweight static `https://github.com/<repo>/releases.atom` (or static release manifest asset) -> parse latest prerelease/stable tag — **never calls `api.github.com`**.
- **Optional Signed Release Manifest & CVE Banner:** Optionally fetches `release-manifest.json` (+ optional Ed25519 signature verified with `ring::signature::ED25519` when a release pubkey is configured) containing `{ latest_version, security_min_version, cve_ids, advisory_url, notes_summary }`.
  - When `security_min_version > current_version`: expose `security_advisory_required: true` in `/api/meta` / `GET /api/system/update` and render a prominent **Security Update Required** banner at the top of `#workspace-main` (never inflating `#topbar` `> 52px`).
  - For normal updates: render a quiet indicator in Settings Modal & User Menu (preserving Wave 4 topbar centering & zero duplicate counts).
- **6-Hour Cache & Container Detection:** Cached in memory + `<data_dir>/update_check_cache.json` for `21_600s` (6 hours). Automatically sets `self_update_supported: false` (hiding in-place replacement UI) when `/.dockerenv` or `/run/.containerenv` exists or `--no-self-update` is set.

### 5.3 Verified In-Place `self-update` & `--self-test`
- **`pve-panel --self-test`:** Runs offline in `< 2s` with zero network/port/disk side effects: verifies `ring` crypto provider, config validation (if `--config` supplied), embedded `rust-embed` asset manifest (`index.html`, `js/main.js`), and prints `SELF_TEST_OK` (`exit 0`).
- **`pve-panel self-update [--check] [--yes] [--channel stable|beta] [--repo <owner/repo>] [--release-base-url <url>]`:**
  1. Resolves target version & platform asset (`pve-panel-x86_64-unknown-linux-musl`, `pve-panel-aarch64-unknown-linux-musl`, `pve-panel-x86_64-pc-windows-gnu.exe`). If `--check`, prints current vs target version and exits `0`.
  2. Rejects any asset name containing `/`, `\`, `..`, NUL, or path traversal (Zip-Slip / path-traversal defense).
  3. Downloads `SHA256SUMS` and target binary into same-filesystem staging path `<bin_dir>/.pve-panel.update.<pid>.tmp` (streaming directly to disk, bounded size `<= 128 MiB`), verifies exact SHA-256 hex digest in constant time via `ring::digest::SHA256` (aborting and deleting temp file on mismatch).
  4. Marks staged binary executable (`0755` on Unix) and executes `<staged> --self-test` BEFORE touching the live binary.
  5. Saves current binary to `<live_bin>.prev` (on Windows, renames running `.exe` -> `.exe.prev`, then renames staged `.exe` -> `.exe`), NEVER touching `config.toml`, `token_file`, TLS certs, or `data_dir`.
  6. Runs `<live_bin> --self-test` post-swap; on failure, automatically rolls back `<live_bin>.prev` -> `<live_bin>` and exits non-zero.

### 5.4 Community-Scripts `update_script()` Config Preservation
- Harden `deploy/community-scripts/ct/pve-panel.sh`, `install/pve-panel-install.sh`, and `tools/pve/pve-panel.sh`:
  - `--update` / `update_script()` MUST NEVER overwrite `/etc/pve-panel/config.toml`, `/etc/pve-panel/token`, `/etc/pve-panel/pve-panel.env`, custom TLS cert/key files, custom ports/bind IPs, `[[clusters]]`, or `/var/lib/pve-panel/`.
  - After `SHA256SUMS` verification & atomic binary swap (keeping `.prev`), run `pve-panel --self-test` and `pve-panel config migrate --config /etc/pve-panel/config.toml` (creating `.bak` if schema `< 2`), restart `pve-panel.service`, and roll back to `.prev` if `systemctl is-active` fails.

### 5.5 `pve-panel doctor` & Settings "Copy Redacted Diagnostics" (`src/doctor.rs`)
- CLI: `pve-panel doctor [--json]` and authenticated API: `GET /api/system/diagnostics` + Settings Modal **"Copy Redacted Diagnostics"** button.
- Report fields: `panel_version`, `target_os`, `target_arch`, `in_container`, `config_schema_version`, `profile_label`, `public_mode`, `tls_mode`, `tls_cert_days_remaining`, `data_dir_writable`, `token_file_mode_ok`, `mcp_tokens_summary` (counts by scope only — never names/prefixes/secrets), `update_status`, and per-cluster reachability + PVE version + capability flags (`sdn`, `ceph`, `ha`, `notifications`, `oci_pull`, `ha_maintenance`).
- **100% Aggressive Scrubbing Invariant:** Before returning or printing, run a dedicated `redact_diagnostics` pass scrubbing ALL IPv4 addresses (`<IPV4_REDACTED>`), IPv6 addresses (`<IPV6_REDACTED>`), hostnames/FQDNs in URLs (`https://<HOST_REDACTED>:<port>`), OS usernames in paths (`~` / `<USER_REDACTED>`), and all secrets via `src/error.rs::sanitize_secrets` (`PVEAPIToken`, `pvep_*`, `PVEAuthCookie`, `CSRFPreventionToken`, `PVE:`/`PVEVNC:`/`PVESPICE:`, passwords, PEM keys).

---

## 6. Stage M4 — OpenAPI 3.1, Agent Docs, `llms-full.txt`, Supply-Chain CI & Governance

1. **Live OpenAPI 3.1 (`GET /api/openapi.json`, `src/openapi.rs`):**
   - Serves valid OpenAPI `3.1.0` JSON (`Content-Type: application/json`, `Cache-Control: no-cache`) covering all REST paths (`auth`, `meta`, `system/diagnostics`, `system/update`, `clusters`, `cluster/*`, `node/*`, `guest/*`, `storage/*`, `blueprints/*`, `journal/*`, `firewall/simulate`, `mcp/tokens`), Streamable HTTP `/mcp`, SSE `/api/events`, and `/ws/*` upgrade descriptors.
   - Declares security schemes: `PanelSessionCookie` (`apiKey` in `cookie` `pve_panel_sid`) + `PanelCsrfHeader` (`apiKey` in `header` `X-Panel-CSRF`), and `McpBearerToken` (`http` `bearer`, scopes `read`/`operator`/`admin`). Uses dynamic `brand_title` and `CARGO_PKG_VERSION` with zero hardcoded ports/URLs.
2. **Agent Documentation Suite & `llms*.txt`:**
   - `docs/agents/README.md` — 6-client MCP setup quickstart, HTTP vs `stdio` guide, scope least-privilege guide.
   - `docs/agents/MCP_TOOLS_AND_SAFETY.md` — Complete 28-tool, 4-resource, 4-prompt schema & dry-run `confirm_token` contract.
   - `docs/agents/PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md` — Proxmox VE 6–9 agent safety playbook (quorum, SHA1 `digest`, `/pending`, ZFS/LVM-Thin/Ceph, CoW snapshot age, Anti-Lockout Guard, HA evacuation, Time-Machine rollback).
   - Updated root `llms.txt` + deterministic generator `scripts/build-llms-full.mjs` producing root `llms-full.txt` (verified up-to-date in CI).
3. **Supply-Chain Security CI & Community Governance:**
   - `.github/workflows/security-audit.yml`: weekly cron + PR trigger running `cargo audit`, forbidden native-TLS crate check (`openssl`/`aws-lc-rs`/`native-tls`), MIT-compatible license check, and `ShellCheck` on all shell scripts (strict LF, zero tabs).
   - `.github/dependabot.yml`: weekly grouped updates for `cargo` and `github-actions` (zero `npm` entries).
   - `.github/ISSUE_TEMPLATE/{bug_report.yml,feature_request.yml,config.yml}` (routing security reports to private GitHub Security Advisories) and `.github/PULL_REQUEST_TEMPLATE.md`.
   - `CHANGELOG.md` (Keep-a-Changelog covering Waves 1–6, explicit `v0/v1 -> v2` schema migration & `.bak`/`.prev` rollback docs).
   - `CONTRIBUTING.md` (zero-Node/pure-Rust rules, `--mock-pve` parity, 1-file locale guide, MCP safety rules, local QA gates).
   - `SECURITY.md` (add Coordinated Vulnerability Disclosure SLA table — 72h ack, 7d triage, Critical/High hotfix SLA <= 7d + `security_min_version` advisory banner policy — and MCP Bearer / `confirm_token` threat model).
   - `README.md` (add honest comparison matrix vs stock Proxmox `:8006` / Proxmox Datacenter Manager / Pulse, Native MCP Server showcase, 1-line Community-Scripts install command, and supported languages badge/list `English` + `Tiếng Việt`).

---

## 7. Stage M5 — Independent White-Box Red-Team Audit (Wave 6)

Adversarial white-box audit of all Wave 6 attack surfaces, adding live-binary & integration tests (`sec_07`+) to `tests/security_verification.rs` and appending the Wave 6 (Stage M5) section to `SECURITY_AUDIT_REPORT.md` (preserving all Stage S3 history):

1. **MCP Prompt-Injection & Confused-Deputy Resistance:** Seed malicious strings inside guest names, notes, firewall comments, and QGA `exec` output; verify tool responses keep data isolated, never auto-trigger mutations, and never bypass `confirm_token`.
2. **`read` Scope, `--read-only` & Auth Isolation:** Exhaustively invoke mutating/admin tools with a `read` Bearer token and `stdio --read-only` -> `SCOPE_INSUFFICIENT` (`0` upstream mutations, `0` minted `confirm_token`s). Verify `/mcp` rejects `pve_panel_sid` browser cookies (`401`), unauthenticated loopback Appliance requests (`401`), revoked/expired tokens (`401`), and triggers `LoginJail` (`429`).
3. **`confirm_token` Binding, Replay & Expiry:** Verify a token issued for `vmid=100` fails for `vmid=101`, fails for a different tool name, fails for a different caller token/scope, fails on second use (`CONFIRM_TOKEN_REPLAYED`), and fails after expiry (`CONFIRM_TOKEN_EXPIRED`).
4. **`guest_agent_exec` & OS Password Reset Gate:** Require `admin` scope + two-step `dry_run: true` -> `confirm_token` -> `dry_run: false`; reject `read`/`operator`; verify zero password echo in logs, responses, or Time-Machine journal.
5. **Secret & PII Redaction Audit:** Confirm zero leakage of `PVEAPIToken`, `pvep_*`, `PVEAuthCookie`, `CSRFPreventionToken`, `PVESPICE:`, Corosync join authkeys, passwords, PEM keys, or raw IPv4/IPv6/hostnames across MCP responses, OpenAPI JSON, and `doctor` CLI/API output.
6. **Updater Zip-Slip, Checksum Tamper & Config Preservation:** Test against a local mock release HTTP server: reject tampered binary checksum, reject path-traversal asset names (`../evil`), reject failing `--self-test` binary with automatic `.prev` rollback, and assert byte-for-byte unchanged `config.toml` & `token_file`.

---

## 8. Stage M6 — Final Wave 6 QA, Standalone Release Smokes & Acceptance Gates

All gates MUST pass with zero warnings, zero failures, and zero lingering processes:

1. **Rust, JS, Shell & Docs Gates:**
   - `cargo fmt --all -- --check` (exit `0`), `cargo clippy --all-targets -- -D warnings` (exit `0`), `cargo test --locked` (all **152** existing + all M1–M5 unit/E2E/security tests green).
   - `node --check` on every JS/MJS/locale file (`0` failed), `node scripts/test-stage10-ux.mjs` (all 20 existing + M1–M4 sections green), `llms-full.txt` freshness check, `bash -n` + `shellcheck -x -S style` on all shell scripts, YAML validation on all `.github/workflows/*.yml` and `.github/dependabot.yml`.
2. **Custom-Port Headless Microsoft Edge QA (`127.0.0.1:18090`, `--mock-pve`, `--brand-title "Proxmox Deck"`):**
   - Runs across **`1366x768`**, **`1920x1080`**, and **`390x844`**, retaining all **115** Wave 4 calm geometry checks + **101+** screens + new Wave 6 UI checks (MCP key one-time copy modal, QGA `exec`/`fstrim`, SPICE `.vv` download, OCI pull modal, PCI/USB Resource Mappings, Cross-Cluster Remote Migrate, PBS verification badges, `en` <-> `vi` i18n switch, Copy Redacted Diagnostics) with **`0` console/page/HTTP/network/overflow errors** and **`0` leak deltas** on 50-switch & 60-cycle multi-cluster PiP stress audits.
3. **Locked Release Build & Out-of-Repo Standalone Smokes (`cargo build --release --locked`):**
   - Stage standalone `pve-panel.exe` alone in a disposable temp directory outside the repository (zero `web/`, zero `target/`) and verify:
     - **Local Comfort HTTP (`127.0.0.1:18091`):** `/api/meta`, `/api/openapi.json`, login, SSE, WS console, Streamable HTTP `/mcp` (`read`/`operator`/`admin` + `dry_run`/`confirm_token` execution).
     - **Public Fortress HTTPS (`127.0.0.1:18092`, TLS 1.3):** auto-TLS cert persistence, HSTS, plain HTTP rejection, authenticated `/mcp` over TLS 1.3.
     - **Native CLI Subcommands:** `pve-panel mcp stdio --mock-pve --read-only` JSON-RPC handshake (`initialize` -> `tools/list` -> `cluster_overview` -> blocked `delete_guest` + clean stderr-only logs), `pve-panel mcp setup claude-code --print`, `pve-panel doctor --json` (zero IP/hostname/secret leak), and `pve-panel --self-test` (`SELF_TEST_OK`, exit `0`).
4. **Hygiene & Audit Closure:**
   - Kill all background `pve-panel.exe` processes (`0` remaining), remove disposable temp directories, verify `git diff --check` clean, and update `QA_AUDIT_REPORT.md` (Wave 6 section) and `PROGRESS.md` (`M6` complete).
