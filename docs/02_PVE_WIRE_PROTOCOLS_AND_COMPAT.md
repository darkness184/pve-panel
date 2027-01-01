# 02 — Proxmox Wire Protocols, Console Bridges & PVE 6–9 Compatibility

## 1. Startup Version & Capability Detection (`src/pve/compat.rs`)
Query `/api2/json/version`, `/api2/json/access/permissions`, and probe optional endpoints (`404/501` -> false): `/cluster/sdn/vnets`, `/cluster/notifications/endpoints/smtp`, `/cluster/ceph/status`, `/cluster/ha/status/current`.

### PVE 6.x–9.x Differences to Handle
- **RRD Timeframes (`.../rrddata`):** PVE 6–8 uses `hour|day|week|month|year`; PVE 9+ uses `day|month|year|decade`. Adapt UI chart queries (`1H/24H/30D/1Y`) automatically based on `version.major >= 9`.
- **VM Defaults:** Default CPU `x86-64-v2-AES` on PVE >= 8 (`kvm64` on <= 7). Let PVE generate MAC (`BC:24:11` on 8.1+).
- **Privileges & Storage:** PVE 9 removes `VM.Monitor` (uses `Sys.Audit` + `VM.GuestAgent.*`) and drops `glusterfs` storage plugin. PVE 9.3 adds HA Node Maintenance Mode; PVE 8.2+ supports `download-url` & OVA/ESXi import.

## 2. Atomic WebSocket Console Bridges (`src/pve/ws_proxy.rs`)
Proxmox `vncticket` expires in **10–40 seconds**; handshake must run atomically on WS upgrade.

### Bridge A: QEMU `noVNC` (`GET /ws/qemu/:node/:vmid/vnc`)
1. `POST /api2/json/nodes/{node}/qemu/{vmid}/vncproxy` (`websocket=1`).
2. Percent-encode `ticket` (all non-alphanumeric chars).
3. Connect `wss://<host>:8006/api2/json/nodes/{node}/qemu/{vmid}/vncwebsocket?port={port}&vncticket={encoded}` with Token or Cookie.
4. Bridge binary RFB frames bidirectionally.

### Bridge B: LXC, Node & Serial Shell `pve-xtermjs` Adapter (Choice 2A)
Endpoints: `/ws/lxc/:node/:vmid/term`, `/ws/node/:node/term`, `/ws/qemu/:node/:vmid/term`.
- Requires `PVEAuthCookie` + `CSRFPreventionToken`. If absent, close WS with code `4401` (`TICKET_REQUIRED`) so UI opens Ticket Elevation modal.
- **Rust State Machine:**
  1. `POST .../termproxy` -> `{ user, port, ticket }`.
  2. Connect upstream `.../vncwebsocket?port={port}&vncticket={encoded}` with `Cookie: PVEAuthCookie=...`.
  3. Send text `{user}:{ticket}\n` -> wait for `"OK"` bytes, strip `"OK"`, forward remaining banner bytes to browser.
  4. Browser sends JSON text frames:
     - `{"type":"input","data":"..."}` -> Rust computes `byte_len = data.as_bytes().len()` (UTF-8 bytes!) and sends `0:{byte_len}:{data}` to PVE.
     - `{"type":"resize","cols":120,"rows":36}` -> Rust sends `1:{cols}:{rows}:` to PVE.
  5. Rust sends `"2"` every 25s as keepalive. Upstream PTY output forwards directly to browser `xterm.js`.

## 3. Config `digest`, `/pending` Diff & Property-String Codec
- **Optimistic Locking:** Pass 40-char SHA1 `digest` on all config `PUT` mutations; pass `delete=<key>` to detach/remove items.
- **Pending Changes:** Merge `GET /nodes/{node}/qemu/{vmid}/pending` into Hardware view, showing amber `"Pending Reboot"` diffs and `revert=<key>` action.
- **Property-String Codec (`propstring.rs` & `pve-propstring.js`):** Losslessly parse and serialize comma-separated PVE strings (e.g. `local-lvm:vm-100-disk-0,discard=on,iothread=1,size=32G` or `virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=10`), preserving unknown keys untouched.
