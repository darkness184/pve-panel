# Connecting AI Agents to `pve-panel` MCP (30-Second Quickstart)

`pve-panel` embeds a **native zero-SDK Rust Model Context Protocol (MCP) server** (`2025-03-26` primary, `2024-11-05` backward-compatible) supporting both **Streamable HTTP (`/mcp`)** and **local `stdio` (`pve-panel mcp stdio`)**. Every destructive or high-impact operation defaults to `dry_run: true` and requires a short-lived, server-issued HMAC-SHA256 `confirm_token`.

---

## 1. 30-Second Quickstart (Streamable HTTP `/mcp`)

### Step 1 — Mint a Least-Privilege Scoped API Key

Create a scoped key via CLI (secret is printed **once**; only its SHA-256 hash is stored in `<data_dir>/mcp_tokens.json` with `0600` permissions on Unix):

```bash
# Monitoring & triage only (recommended first key)
pve-panel mcp token create --name agent-read --scope read --expires-days 90

# Day-2 lifecycle (start/stop, create/clone/migrate, backups, snapshots, stage network)
pve-panel mcp token create --name agent-ops --scope operator --expires-days 90

# Full admin (adds delete, rollback, guest_agent_exec, OS password reset, remote_migrate, network apply)
pve-panel mcp token create --name agent-admin --scope admin --expires-days 30 --clusters prod-dc1
```

You can also create and revoke keys in the Panel UI under **Settings (`Ctrl+,`) -> MCP API Keys** or **Datacenter -> Security -> Access Control -> `MCP Keys`**.

### Step 2 — Export Environment Variables (Never Commit Raw Secrets)

Generated client configs **never write plaintext tokens to disk** — they reference environment variables:

```bash
# bash / zsh
export PVE_PANEL_URL="https://pve.example.com:8443"   # or http://127.0.0.1:8007 for local demo
export PVE_PANEL_MCP_TOKEN="pvep_<id8>_<secret43>"
```

```powershell
# PowerShell
$env:PVE_PANEL_URL = "https://pve.example.com:8443"
$env:PVE_PANEL_MCP_TOKEN = "pvep_<id8>_<secret43>"
```

### Step 3 — Connect Your AI Client

`pve-panel mcp setup <target>` defaults to `--print` (zero disk writes). Pass `--write` to atomically merge **only** the `pve-panel` entry while creating a `<config>.bak` backup of any existing file.

#### Claude Code
```bash
# Preview snippet (default ~/.claude.json, or project .mcp.json via --config-out)
pve-panel mcp setup claude-code --print

# Non-destructive merge into ~/.claude.json
pve-panel mcp setup claude-code --write
```

#### Antigravity (`agy`)
```bash
# Merges serverUrl + Bearer env ref into ~/.gemini/antigravity/mcp_config.json
pve-panel mcp setup antigravity --print
pve-panel mcp setup antigravity --write
```

#### Cursor
```bash
# Merges into ~/.cursor/mcp.json
pve-panel mcp setup cursor --print
pve-panel mcp setup cursor --write
```

#### Codex
```bash
# Merges TOML [mcp_servers.pve-panel] with bearer_token_env_var into ~/.codex/config.toml
pve-panel mcp setup codex --print
pve-panel mcp setup codex --write
```

#### Windsurf
Windsurf reads the standard `mcpServers` JSON format at `~/.codeium/windsurf/mcp_config.json`. Reuse the `cursor` template with `--config-out`:

```bash
pve-panel mcp setup cursor --config-out ~/.codeium/windsurf/mcp_config.json --write
```

Generated entry:
```json
{
  "mcpServers": {
    "pve-panel": {
      "url": "${PVE_PANEL_URL}/mcp",
      "headers": {
        "Authorization": "Bearer ${PVE_PANEL_MCP_TOKEN}"
      }
    }
  }
}
```

#### Open WebUI
Open WebUI supports both **External MCP Servers (Streamable HTTP)** and **OpenAPI 3.1 Tool Servers**:
- **Native MCP (Recommended):** Add an MCP Streamable HTTP connection pointing to `${PVE_PANEL_URL}/mcp` with `Authorization: Bearer ${PVE_PANEL_MCP_TOKEN}` (select a `read` or `operator` key).
- **OpenAPI 3.1 Discovery:** Point Open WebUI's OpenAPI inspector at `${PVE_PANEL_URL}/api/openapi.json` (unauthenticated schema endpoint). Note that REST `/api/*` endpoints use browser session cookies + `X-Panel-CSRF`, whereas `/mcp` uses Bearer tokens exclusively.

#### Claude Desktop & OpenCode
```bash
# Claude Desktop (defaults to local stdio; pass --transport http for remote /mcp)
pve-panel mcp setup claude-desktop --print
pve-panel mcp setup claude-desktop --transport stdio --read-only --write

# OpenCode (~/.config/opencode/opencode.json using {env:PVE_PANEL_URL}/mcp syntax)
pve-panel mcp setup opencode --print
pve-panel mcp setup opencode --write
```

---

## 2. `pve-panel mcp setup` CLI Reference

```text
pve-panel mcp setup <claude-code|claude-desktop|cursor|codex|antigravity|opencode> \
    [--print | --write] \
    [--transport <http|stdio>] \
    [--url <url>] \
    [--config-out <path>] \
    [--read-only] \
    [--cluster <cluster_id>]
```

| Target | Default Transport | Default Config Path | Merge Root Key | Secret Reference |
| --- | --- | --- | --- | --- |
| `claude-code` | `http` | `~/.claude.json` | `mcpServers["pve-panel"]` | `${PVE_PANEL_URL}/mcp`, `Bearer ${PVE_PANEL_MCP_TOKEN}` |
| `claude-desktop` | `stdio` | OS Claude Desktop config path | `mcpServers["pve-panel"]` | Local `pve-panel mcp stdio` (or `--transport http`) |
| `cursor` | `http` | `~/.cursor/mcp.json` | `mcpServers["pve-panel"]` | `${PVE_PANEL_URL}/mcp`, `Bearer ${PVE_PANEL_MCP_TOKEN}` |
| `codex` | `http` | `~/.codex/config.toml` | `[mcp_servers.pve-panel]` | `bearer_token_env_var = "PVE_PANEL_MCP_TOKEN"` |
| `antigravity` | `http` | `~/.gemini/antigravity/mcp_config.json` | `mcpServers["pve-panel"]` | `serverUrl: "${PVE_PANEL_URL}/mcp"`, `Bearer ${PVE_PANEL_MCP_TOKEN}` |
| `opencode` | `http` | `~/.config/opencode/opencode.json` | `mcp["pve-panel"]` | `{env:PVE_PANEL_URL}/mcp`, `Bearer {env:PVE_PANEL_MCP_TOKEN}` |

---

## 3. Streamable HTTP (`/mcp`) vs. Local `stdio`

| Characteristic | Streamable HTTP (`/mcp`) | Local `stdio` (`pve-panel mcp stdio`) |
| --- | --- | --- |
| **Best For** | Remote operators, shared clusters, Public Fortress TLS 1.3, IDE/WebUI agents | Local single-user workstation, offline `--mock-pve` testing, air-gapped CLI agents |
| **Authentication** | Strict `Authorization: Bearer pvep_<id8>_<secret43>` (ignores `pve_panel_sid` cookies and Appliance auto-mint; `LoginJail` `429` protected) | Local OS process privilege; uses `config.toml` / `PVE_PANEL_*` / `--mock-pve` |
| **Scope Control** | Per-key `read`, `operator`, or `admin` + optional `allowed_clusters` & expiry | Default `operator`; `--read-only` hard-caps to `read`; `admin` requires `--allow-admin-stdio` |
| **Log Isolation** | Standard structured `tracing` logs (`MCP_AUTH_OK`, `MCP_AUTH_FAIL`, `MCP_TOOL_CALL`) | **Strict `stderr`-only logs**; `stdout` emits strictly newline-delimited JSON-RPC 2.0 |
| **Offline Demo** | Run `pve-panel --mock-pve`, create a key, connect to `http://127.0.0.1:8007/mcp` | `pve-panel mcp stdio --mock-pve --read-only` (no TCP listener needed) |

---

## 4. Scoped Key Management & Least Privilege

| Scope | Capabilities | Recommended Use |
| --- | --- | --- |
| **`read`** | All read/inspection tools, Health Advisor, Firewall Packet Tracer (`simulate_firewall_packet`), redacted IaC export, Time-Machine `list`/`diff`, `panel_doctor_and_meta`, all 4 resources & 4 prompts. **Never mints `confirm_token`s or executes mutations.** | Always-on monitoring, triage bots, incident diagnosis, capacity audits |
| **`operator`** | Everything in `read`, plus non-destructive day-2 lifecycle: `guest_power` (`start`/`shutdown`/`reboot`/`suspend`/`resume`, and `stop`/`reset` with `confirm_token`), `create_vm`, `create_lxc`, `clone_or_migrate_guest`, `update_guest_resources`, `manage_snapshots`, `trigger_backup`, `pull_storage_template_or_oci`, `manage_firewall_rules:add_rule`, `stage_or_apply_node_network:stage`, `guest_agent_maintenance` (`ping`/`interfaces`/`fsinfo`/`fstrim`), `inspect_task_or_events:stop_task`. | Interactive SRE copilots performing standard provisioning and maintenance |
| **`admin`** | Everything in `operator`, plus high-impact/destructive operations (all gated behind `dry_run: true` + HMAC `confirm_token`): `delete_guest`, `remote_migrate_guest`, `guest_agent_exec` (also disabled by default unless `--enable-mcp-guest-exec` is set), `guest_agent_maintenance:set_user_password`, `timemachine_diff_or_rollback:rollback`, `manage_firewall_rules` (`delete_rule`/`set_options`), `stage_or_apply_node_network` (`apply`/`revert`/`wipe_disk`), `list_or_manage_hardware_mappings` (`upsert`/`delete`). | Short-lived (`--expires-days 1..30`) break-glass or human-supervised change windows |

Manage keys at any time:
```bash
pve-panel mcp token list
pve-panel mcp token list --json
pve-panel mcp token revoke tok_<id8>
```

---

## 5. Next Documentation

- **[`MCP_TOOLS_AND_SAFETY.md`](MCP_TOOLS_AND_SAFETY.md)** — Complete 28-tool, 4-resource, 4-prompt schema reference, HMAC `confirm_token` lifecycle, redaction rules, error codes, and JSON-RPC examples.
- **[`PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md`](PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md)** — Proxmox VE 6–9 domain safety playbook (quorum, SHA1 `digest`, UPID tasks, `/pending`, ZFS/Ceph/CoW snapshots, Anti-Lockout Guard, Time-Machine rollback).
- **[`docs/08_WAVE6_MCP_LIFECYCLE_AND_PARITY.md`](../08_WAVE6_MCP_LIFECYCLE_AND_PARITY.md)** — Authoritative Wave 6 architecture and wire-protocol specification.
- **[`SECURITY.md`](../../SECURITY.md)** — Coordinated Vulnerability Disclosure SLAs, threat model, and production hardening.
- **[`README.md`](../../README.md)** — Full installation, deployment profiles, and CLI/config reference.
- **Live OpenAPI 3.1.0 Schema:** `GET /api/openapi.json` on any running `pve-panel` instance.
