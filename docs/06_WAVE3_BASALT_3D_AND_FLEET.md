# 06 — Wave 3 Specification: Basalt 3D Twin, Multi-Cluster Fleet & DevSecOps Studio

All Wave 3 modules MUST maintain Zero-Build Vanilla ES Modules, XSS-safe DOM rendering, surgical DOM updates, Light/Dark + Compact/Comfortable theme support, strict memory/RAF cleanup, and full stateful `--mock-pve` parity.

## W3-1 — Basalt-Inspired 3D Prism Datacenter Matrix (`web/js/ui/prism-3d.js`)
Inspired by `jesdga95/basalt`'s `serve/web` Experts Map (`XMAP`), render the Proxmox infrastructure as a living 60 FPS 3D hardware twin using a pure zero-dependency HTML5 `<canvas>` isometric/perspective projection engine (zero DOM churn):
1. **3D Basalt Geometry:**
   - Render each Cluster Node as a chiseled polygonal **Basalt Island Platform**, and each QEMU VM, LXC Container, and Storage pool on that node as a **3D Hexagonal/Octagonal Basalt Prism Column**.
   - Metric Mode Switcher: `Allocated Capacity (RAM/vCPU)` | `Live CPU Load` | `Memory Pressure` | `Disk + Net I/O Heatmap`.
2. **Impulse Luminescence & Exponential Decay (`DECAY = 0.85`):**
   - Spring-interpolate prism heights smoothly. Drive top-cap & bevel neon glow from live telemetry activity (CPU spikes, Disk R/W, Net RX/TX), decaying smoothly by `0.85` per animation frame with dirty-threshold sleeping so idle scenes consume minimal GPU/CPU.
   - **Strict Lifecycle Rule:** Immediately pause/cancel `requestAnimationFrame` when switching away from the 3D view or when `document.hidden === true`, resuming cleanly on return.
3. **3D Particle Energy Arcs:**
   - Draw glowing parabolic 3D particle arcs streaming between source guest prism and target node/storage whenever a live migration, replication, or `vzdump` backup `UPID` task is running (include a `"Trigger Demo Migration/Backup Pulse"` button in `--mock-pve` mode).
4. **Interactive Camera & Direct 3D Operations:**
   - Orbit drag (`360°` yaw + pitch tilt), wheel zoom, `Fit Scene`, and `Auto-Rotate` toggle.
   - Precise 2D-to-3D prism hit-testing: hover displays floating HUD telemetry card; click opens quick inspector (**Start/Stop**, **Jump to Guest**, **Open Floating PiP Console**).
   - **3D Drag-to-Migrate:** Dragging a guest prism from one Node platform and dropping it onto another Node platform launches the **Migrate Wizard** pre-populated with that guest and target node (showing What-If capacity bars)!
   - Accessible via **Datacenter -> 3D Matrix**, Node Summary mini-toggle, and `Ctrl+K` (`3d` / `matrix`).

## W3-2 — Multi-Cluster Fleet Switcher & Galaxy Overview (`src/pve/`, `web/js/ui/fleet-switcher.js`)
1. **Backend Multi-Cluster Registry:**
   - Extend `src/config.rs` to accept `[[clusters]]` profiles (`id`, `name`, `pve_urls`, `token`, `insecure`) while remaining 100% backward-compatible with single-cluster `--pve-urls` CLI/TOML configs.
   - Expose `/api/clusters` (`GET` list with live health summary, `POST` add runtime cluster profile, `POST /:id/activate` switch active cluster context for session, `DELETE /:id` remove runtime profile) and support `X-Cluster-Id` / session-bound active cluster routing cleanly across REST, SSE `/api/events`, and WebSocket consoles.
   - In `--mock-pve` mode, pre-seed **3 realistic independent clusters**:
     - `prod-dc1` ("Production DC-1", 2 nodes `pve-01`, `pve-02` — default active)
     - `edge-vn` ("Vietnam Edge Cluster", 2 nodes `edge-sgn-01`, `edge-han-02` with distinct VMs/CTs/storages)
     - `homelab-gpu` ("AI GPU Lab", 1 high-core node `gpu-node-01` with GPU passthrough VMs)
2. **Frontend Fleet Switcher & Galaxy View:**
   - Add a **Cluster Switcher Pill** in the Top Bar showing active cluster badge + instant dropdown switcher + `"Manage Clusters"` modal + **"🌐 All Clusters (Fleet Galaxy)"** unified overview.
   - **Fleet Galaxy View:** Aggregates total nodes, quorum health, VMs/CTs, CPU/RAM/Storage gauges, cross-cluster Advisor alerts, Top-N global consumers, and renders **all clusters simultaneously as separate archipelagos inside the 3D Basalt Matrix**!

## W3-3 — Visual Firewall Packet Tracer / Dry-Run Simulator (`src/routes/cluster.rs`, `web/js/ui/firewall-sim.js`)
- Backend endpoint `POST /api/firewall/simulate` + frontend interactive **Packet Tracer** panel inside Datacenter, Node, and Guest Firewall views (and `Ctrl+K` `trace`):
  - Inputs: `Direction (IN | OUT)`, `Protocol (TCP | UDP | ICMP)`, `Source IP`, `Target (Node or Guest VMID + NIC)`, `Dest Port` + 1-click presets (`SSH :22`, `HTTPS :443`, `PVE :8006`, `RDP :3389`, `ICMP Ping`).
  - Evaluates the packet accurately across Proxmox's real firewall evaluation chain:
    1. Firewall enabled check (Datacenter `enable` -> Node `enable` -> Guest Firewall `enable` + NIC `firewall=1` property flag).
    2. Management IPSet / Anti-lockout implicit rules.
    3. Security Group expansions (`GROUP-...`), Alias resolution, and IPSet CIDR matching (`/24`, `/32`, ranges).
    4. Ordered rule evaluation (`ACCEPT`, `DROP`, `REJECT`) down to Default Input/Output Policy.
  - UI renders a clear step-by-step hop pipeline highlighting every evaluated stage and the **exact matching rule #** (green `ACCEPT` / red `DROP` or `REJECT`), with 1-click **"Jump to Winning Rule"** and **"Quick-Create Allow Rule"** buttons.

## W3-4 — Blueprint Studio, Multi-VM Stack Deployer & CLI/IaC Exporter (`web/js/views/blueprints.js`)
1. **Blueprint Library & Capture:**
   - Capture any existing QEMU VM or LXC Container into a reusable parameterized Blueprint (`Save as Blueprint` action on Guest header), persisted via backend `/api/blueprints` (in-memory + optional JSON file) & pre-seeded with 4 battle-tested built-in blueprints: `Ubuntu Cloud-Init Docker Host`, `Lightweight Alpine Microservice LXC`, `3-Node K3s Kubernetes Stack (1 Server + 2 Agents)`, and `Windows 11 OVMF + TPM 2.0 Workstation`.
2. **Multi-Guest Stack Deployer:**
   - Deploy 1 guest or a linked multi-tier stack in one wizard: auto-allocates sequential `VMID`s from `/cluster/nextid`, sequential hostnames (`k3s-node-1..3`), and optional sequential static CIDR IPs, previewing aggregate Node/Storage impact via the **What-If Simulator (`U6`)**.
3. **1-Click CLI & IaC Code Exporter (Available on EVERY existing Guest AND Blueprint):**
   - Generates clean, copy-ready, syntax-highlighted provisioning code in 4 tabs (automatically redacting sensitive `cipassword` values with `<REDACTED_PASSWORD>` variable placeholders unless explicitly toggled):
     - **`Proxmox CLI`** (`qm create ...` / `pct create ...` with exact `--scsi0`, `--net0`, `--ide2` flags)
     - **`Terraform`** (`bpg/proxmox` `proxmox_virtual_environment_vm` / `container` HCL)
     - **`Ansible`** (`community.general.proxmox_kvm` / `proxmox` YAML playbook)
     - **`Cloud-Init YAML`** (`#cloud-config` user-data & network-config)

## W3-5 — Config Time-Machine: Revision Journal, Diff & 1-Click Rollback (`src/pve/journal.rs`, `web/js/ui/time-machine.js`)
- Maintain a bounded ring-buffer revision journal (`max 100 entries per resource`) in `src/pve/journal.rs` exposed via `GET /api/journal/:scope/:id` and `POST /api/journal/:scope/:id/restore/:rev_id`.
- Automatically record a revision snapshot (timestamp, actor, cluster, operation label, key-level before/after map with secret fields like `cipassword` masked on read) whenever Guest config (`hardware`/`options`/`cloudinit`), Node network, or Firewall rules are mutated through `pve-panel` (pre-seed 4 realistic historical revisions on mock VM `100` and `pve-01` network in `--mock-pve`).
- Render a **"Time-Machine"** drawer/tab on Guest Hardware/Options and Node Network showing the chronological revision timeline, **Side-by-Side Diff** (`+ added` green, `~ modified` amber, `- deleted` red), and **1-Click Rollback to This Revision** (executing a `digest`-verified config update).
