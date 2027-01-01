# 05 — Wave 2 Specification: Super-Operator Frontend Upgrades (U1–U8)

All 8 upgrades MUST adhere to Zero-Build Vanilla ES Modules, XSS-safe DOM construction, surgical DOM updates, Light/Dark + Compact/Comfortable theme compatibility, and full `--mock-pve` support.

## U1 — Interactive Network & SDN Topology Map (`web/js/ui/topology-map.js`)
- Provide an interactive `<svg>` topology tab in both **Datacenter -> Topology** (cluster-wide) and **Node -> Network -> Topology**.
- Automatically build a layered graph from `/nodes/{node}/network`, `/cluster/sdn/*` (when enabled), and guest `net0..n` property strings (`pve-propstring.js`):
  `Physical NICs (eth/eno/enp)` -> `Bonds` -> `Linux Bridges (vmbr*) & SDN VNets` -> `VLAN Tags` -> `Attached QEMU VMs & LXC CTs`.
- Features: Mouse-wheel zoom & drag pan, "Fit to Screen" button, animated dashed flow lines scaled by guest/node RX+TX network activity, status badges (`running`/`stopped`/`pending`), hover path highlighting (highlights upstream bridge/NIC and downstream guests), and click-on-node quick inspector drawer/modal to open the exact Guest or Network editor.
- Ensure `--mock-pve` exposes realistic multi-NIC, bond0, vmbr0/vmbr1, VLAN-tagged guests, and SDN VNet attachments so the topology graph renders richly out of the box.

## U2 — Storage Capacity Squarified Treemap & Git-Style Snapshot Graph
1. **Storage Treemap (`web/js/ui/treemap.js` integrated into `storage.js` Summary/Volumes):**
   - Zero-dependency Squarified Treemap visualizing storage usage proportional to byte size, grouped/colored by content category (`VM Disks`, `CT Volumes`, `Backups`, `ISOs/Templates`, `Free Space`) and highlighting **Orphan / Unreferenced Volumes** (volumes whose VMID no longer exists in `/cluster/resources` or detached `unused*` disks) with an amber/red hatch badge.
   - Hover shows exact volume ID, guest name, format, and size; clicking opens volume details / delete / restore actions.
2. **Git-Style Interactive Snapshot DAG (`web/js/ui/snapshot-graph.js` integrated into `guest.js` Snapshots tab):**
   - Reconstruct parent-child branches using each snapshot's `parent` field up to `current` (`YOU ARE HERE / HEAD` live state).
   - Render a sleek `<svg>` commit-tree rail alongside snapshot rows showing branching history (e.g., rolling back to an earlier snapshot and taking a new branch), `vmstate` (RAM included) badge, relative + absolute timestamp, and 1-click Rollback / Take Snapshot / Delete actions.

## U3 — Multi-Console Power Workspace: Floating PiP + 2x2 Split Grid + Broadcast (`web/js/ui/console-dock.js`)
1. **Persistent Floating Picture-in-Picture (PiP) Console:**
   - Add a **"Detach to PiP"** button on every QEMU `noVNC`, LXC `xterm.js`, and Node Shell console toolbar.
   - Moving a console to PiP reparents the live DOM container into `#pip-console-root` (outside `#workspace-main`) so navigating across ANY Datacenter, Node, Storage, or Firewall tab NEVER closes or resets the active WebSocket!
   - PiP window supports drag-by-header, corner resize (auto-triggering `fitAddon.fit()` / `noVNC` scale), minimize-to-bottom-pill, quick `Ctrl+Alt+Del` / `Paste as Keystrokes`, and "Dock back to Workspace".
2. **Multi-Console Split Grid (1x2 / 2x2) & Broadcast Input:**
   - Add a top-level **"Multi-Console"** workspace launcher (accessible from Top Bar and `Ctrl+K`: `grid` / `multiconsole`).
   - Supports 1, 2, or 4 simultaneous independent console panes (any mix of Node Shells, LXC terminals, and QEMU `noVNC` screens) with a quick resource selector per pane.
   - **Broadcast Input Mode:** Toggle button **"Broadcast Keystrokes"** (highlights all participating panes with a prominent amber warning border + badge) that multiplexes keyboard input simultaneously to all checked terminal/VNC panes in the grid!

## U4 — Command Snippets & 1-Click Playbook Drawer (`web/js/ui/snippets-drawer.js`)
- Slide-out drawer inside Console & Multi-Console toolbars (plus `Ctrl+K` integration).
- Ships with 8+ curated built-in operator snippets (`Install & Enable qemu-guest-agent`, `System Resource & Load Triage`, `Check Listening Ports (ss -tulpn)`, `Disk & ZFS/LVM Space Check`, `Recent Systemd Errors (journalctl -p 3 -xb)`, `Tail APT/DPKG Logs`, `Flush DNS & Check Routes`, `Docker Containers Health`) plus full user CRUD (`Create / Edit / Delete / Export JSON / Import JSON` persisted in `localStorage`).
- Supports dynamic template variables (`{{vmid}}`, `{{name}}`, `{{node}}`, `{{ip}}`) interpolated from the active target before execution.
- 1-click **"Send to Active Console"** (sends via JSON `input` frame for `xterm.js` or Auto-Typer queue for `noVNC`, with optional confirmation toggle before appending `\r`).

## U5 — Proactive Cluster Health & Misconfiguration Advisor (`web/js/lib/advisor.js`)
- Client-side + `/api/*` rule engine evaluating cluster health and surfacing an **Advisor Health Pill** on the Top Bar + a dedicated **Advisor Insights Card/Tab** on Datacenter & Node Summary:
  1. **Memory Overcommit Danger:** Sum of running guests' `maxmem` on a node > 90% (Warning) or > 100% (Critical) of node physical `maxmem` (OOM Killer risk).
  2. **Unprotected Running Guests:** Running VMs/LXCs not matched by any enabled `/cluster/backup` schedule AND having zero backups in storage.
  3. **Aged CoW Snapshots:** Any guest snapshot older than 14 days (`snaptime < now - 14d`) warning about ZFS/LVM-thin/qcow2 CoW delta growth.
  4. **QEMU Guest Agent Mismatch:** QEMU config has `agent` enabled (`1`), VM is `running`, yet guest agent ping/network interfaces report unavailable — includes a 1-click button to open Console with the `Install qemu-guest-agent` snippet ready!
  5. **Storage Capacity & Enterprise Repo Nag Check:** Storage usage > 85% or active unauthenticated PVE Enterprise repo enabled without subscription.
- Each finding includes severity badge (`Critical`/`Warning`/`Info`), clear explanation, **1-Click Action / Fix Jump**, and `Dismiss / Snooze` state in `localStorage`.
- Seed `--mock-pve` initial state with realistic conditions (e.g., 1 aged snapshot > 20 days, 1 unprotected VM, 1 VM with Guest Agent mismatch) so Advisor rules are exercised and verifiable immediately.

## U6 — "What-If" Placement & Capacity Simulator (`web/js/ui/what-if.js`)
- Embed live **Before -> After** impact bars inside **Create VM**, **Create LXC**, **Clone / Mass-Clone**, and **Migrate** wizards.
- As user changes Target Node, RAM, Cores, Copy Count (`N` in Mass-Clone), or Target Storage, dynamically render candidate nodes with stacked progress bars:
  `Current Allocation %` (solid) + `+Projected Delta %` (striped accent) = `Projected Total %`.
- Automatically badge the lowest-pressure valid node as **`★ Best Fit`** and show an inline warning banner if projected Node RAM or Target Storage exceeds `90%` (amber) or `100%` (red).

## U7 — Synced Crosshair Telemetry Charts & Tree Micro-Bars
1. **Synced Time-Scrubber Charts (`web/js/lib/charts.js`):**
   - Charts sharing a `syncGroup` ID broadcast hover cursor timestamps (`CustomEvent` / callback bus). Hovering `14:20` on the CPU chart draws a synchronized vertical hairline + floating metric readout tooltip across CPU, Memory, Network I/O, and Disk I/O charts simultaneously!
2. **Resource Tree Inline Micro-Bars (`web/js/views/tree.js`):**
   - Each running Node, QEMU VM, and LXC row in the Left Resource Tree displays ultra-compact, tabular-aligned CPU & RAM micro-meters (color-coded green `<70%`, amber `70-89%`, red `>=90%`) updated surgically via `data-id` during SSE ticks without resetting tree scroll or focus.

## U8 — Native-Grade PWA, Dynamic Canvas Favicon & Background UPID Notifications (`web/js/ui/pwa-notify.js`)
1. **Installable Web App:** Serve `web/manifest.webmanifest`, clean SVG app icons (`web/icons/icon.svg`), and `web/sw.js` (Service Worker caching ONLY static `/css/*`, `/js/*`, `/vendor/*`, `/icons/*` assets with stale-while-revalidate, strictly NEVER intercepting or caching `/api/*`, `/ws/*`, or `/api/events`).
2. **Dynamic Status Favicon:** Draw a crisp 32x32 `<canvas>` favicon dynamically reflecting live panel state (`green` dot = healthy, `amber` pulsing dot = task running or advisor warning, `red` dot = SSE disconnected or critical alert).
3. **Opt-In Desktop Task Notifications:** Add a Bell toggle in the Top Bar. When enabled by user click (`Notification.requestPermission()`), watch tracked/user-initiated `UPID` tasks in the background and trigger an OS Notification (plus subtle optional toast) when tasks like Backup, Restore, Migrate, or ISO Download finish or fail.
