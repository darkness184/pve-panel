# pve-panel

A fast, single-binary Rust web control panel that **100% replaces Proxmox VE's `:8006` ExtJS UI** across **Proxmox VE 6.x, 7.x, 8.x, and 9.x** — with zero Node.js build steps, pure-Rust native **TLS 1.3** (`rustls` + `ring`, zero OpenSSL), embedded Vanilla ES Modules (`rust-embed`), a **native Rust MCP server (`stdio` + `/mcp`)**, live **OpenAPI 3.1 (`GET /api/openapi.json`)**, dual security profiles (**Local / LAN Comfort** vs. **Public / Internet Fortress**), multi-cluster fleet management, a 60 FPS **Living Stellar Cosmos** WebGL2/Canvas2D 3D twin, live **Panel Self-Resource Footprint** telemetry, and a built-in stateful **3-cluster simulator (`--mock-pve`)**.

**Supported UI Languages:** `English (en)` · `Tiếng Việt (vi)` — zero-dependency runtime switcher on the Login screen and Settings Modal (`Ctrl+,`); adding a new language requires a single file (`web/js/locales/<code>.js`, see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

---

## Highlights

- **Single Native Binary, Zero Build Chain:** Rust backend (`axum`, `tokio`, `reqwest`, `tokio-tungstenite`, `tokio-rustls`, `rust-embed`) embedding pure Vanilla ES Modules (`web/`), `xterm.js`, and `noVNC`. Zero `npm`, `node_modules`, `vite`, OpenSSL, or CMake dependencies.
- **Complete `:8006` Parity + Operator Pain-Point Killers:** Full Datacenter, Node, QEMU VM, LXC Container, Storage, Backup/PBS File-Restore, HA, SDN, Firewall (with **Anti-Lockout Guard**), RBAC, Notifications, **1-Click APT Repo Switcher** (`.list` & PVE 9 deb822 `.sources`), **noVNC Clipboard Auto-Typer**, and **Zero-RAM Streaming Uploads**.
- **Dual Security Profiles & Audited Hardening (Stages S1–S3):** Zero-hardcode 4-layer config engine + Runtime Settings Modal (`Ctrl+,`), opt-in **Public / Internet Fortress** (`--public-mode` forcing TLS 1.3, HSTS, `Secure` cookies, 30-min default idle, strict fail2ban `429` jail, `--require-tfa`, `--token-file` `0600`), universal OWASP headers, and an independent white-box AppSec pentest audit (`9/9` findings fixed, `0` open).
- **Super-Operator & DevSecOps Tooling (Waves 2–4 & v0.2.0):** Interactive Network/SDN Topology Map, Squarified Storage Treemap w/ Orphan Detection, Git-Style Snapshot DAG, Floating PiP + 2x2 Multi-Console Broadcast, Command Snippets, Proactive Health Advisor, What-If Placement Simulator, Synced Crosshair RRD Charts, PWA/Canvas Favicon, **Living Stellar Cosmos 3D Engine** (WebGL2 HDR ACES + High-FX Canvas2D fallback, Reactor Suns, orbiting guests, snapshot moonlets, stopped asteroids, storage capacity arcs, live I/O & UPID beams, Basalt Cyber-Grid lens switcher, inertial orbit, right/middle/Shift-left/touch pan, stationary right-click Radial Actions Menu, wheel zoom-to-cursor, Fly-To Target Lock HUD, Theater Fullscreen, `H` HUD toggle), **Multi-Cluster Fleet & Galaxy**, **Visual Firewall Packet Tracer**, **Blueprint Studio & 4-Format IaC Exporter**, **Config Time-Machine**, and **Panel Self-Resource Footprint** telemetry (`runtime_mode`, `pid`, Linux `/proc/self/statm` RSS, `uptime_secs`).
- **Production Linux Packaging & Multi-Arch CI (Stage S4, Wave 7 R2 & v0.2.0):** Standalone Proxmox VE 8/9 unprivileged LXC provisioner ([`deploy/create-lxc.sh`](deploy/create-lxc.sh) — `1 vCPU / 256 MiB RAM / 2 GiB rootfs / tags=pve-panel` with host service migration & `trusted_proxies`/`public_origins` preservation), Community-Scripts catalog JSON ([`deploy/community-scripts/json/pve-panel.json`](deploy/community-scripts/json/pve-panel.json)) + CT wrapper + standalone installer + PVE host tool (all `SHA256SUMS`-verified with `--update` rollback and `--uninstall`), hardened `systemd` units (bare-metal full sandbox + unprivileged-LXC-safe static `pvepanel:pvepanel` unit eliminating `status=226/NAMESPACE`), `fail2ban` filter + all-ports jail, and GitHub Actions CI + 3-target release matrix (`x86_64`/`aarch64` musl + `x86_64-pc-windows-gnu`).
- **Real Proxmox Hardware Armor, 2026 CVE Shields & Host Sensors (Wave 7 `R0`–`R4`):** Perl `serde_flex` deserialization armor (`"1"`/`"0"`/`null` tolerance), portless public `:443` domain & `wss://` support, standalone `1/1 Quorate (Standalone)` single-node quorum, bounded/circuit-broken secondary probes (`4s` / `Semaphore(2)` / `45s` / quiet `403`), `CatchPanicLayer` sanitized JSON `500` recovery, `5s` inbound/outbound TLS handshake timeouts, MCP `<untrusted_pve_telemetry>` prompt-injection fencing & default-off `--enable-mcp-guest-exec` gate, zero-mod Linux sysfs thermal °C & Intel RAPL / AMD wattage host sensors (`GET /api/nodes/{node}/sensors`), and a 1-click `pveum` token setup command wizard (`PVEAuditor` / `Operator` / `Admin`) in both Pre-login and Add Cluster modals.

---

## Feature Matrix

| Domain | Capabilities |
| --- | --- |
| **Core `:8006` Parity (Datacenter & Node)** | Quorum & Top-10 CPU/RAM/I/O consumers, multi-select Bulk Ops, Storage Plugins CRUD (`glusterfs` hidden/blocked on PVE 9+), Backup & ZFS Replication + Run Now, HA + PVE 9.3+ Node Maintenance, SDN Zones/VNets/Subnets/Controllers + Apply/Revert, Firewall + **Anti-Lockout Guard**, full RBAC (Users, 1-time API Tokens, Groups, Pools, Roles, ACLs, Realms, 2FA/TOTP), PVE 8.1+ Notifications & ACME; Node Network CRUD + `/etc/network/interfaces` Pending Diff + Apply/Revert, Disks/SMART/ZFS/LVM/Ceph, Services/Journal/DNS/Hosts/Time, **Zero-Nag 1-Click APT Repo Switcher**, Custom PEM & ACME certs. |
| **QEMU, LXC, Consoles & Storage** | 6-Step Create VM Wizard (auto Windows 11 `q35` + OVMF UEFI + TPM 2.0 preset) & 5-Step Create LXC Wizard, Single & Mass-Clone (`1..=50`), Live/Offline Migrate, Hardware editor w/ PCI/GPU IOMMU Group badges, lossless `PropString` codec, SHA1 `digest` locking (`409 Conflict`), amber `/pending` diffs, Cloud-Init, Boot Order, Branching Snapshot Tree; Atomic **noVNC** w/ **Clipboard Auto-Typer ("Paste as Keystrokes")** & Rust **`pve-xtermjs`** UTF-8 adapter; **Zero-RAM Streaming Upload**, `download-url` checksums, Official/TurnKey `/aplinfo` CT Catalog, `vzdump` Backup/Restore & **PBS File-Restore Browser**. |
| **Wave 2 — Super-Operator (`U1`–`U8`)** | **U1** 5-layer `<svg>` Network/SDN Topology Map; **U2** Squarified Storage Treemap w/ Orphan `unused*` badges & Git-style Snapshot DAG; **U3** Floating PiP Console (zero WS drop across 50+ view switches) + `1x1`/`1x2`/`2x2` Multi-Console Grid + Broadcast Keystrokes; **U4** Command Snippets Drawer (10 built-ins + CRUD/JSON + `{{vars}}`); **U5** 5-Rule Proactive Cluster Health Advisor; **U6** Live Before->After What-If Capacity Simulator (`Best Fit`); **U7** Synced Crosshair RRD Charts & Tree Micro-Bars; **U8** Installable PWA, Static-Only SW, Dynamic Canvas Favicon & UPID Desktop Notifications. |
| **Wave 3 — 3D Twin & Fleet (`W3-1`–`W3-5`)** | **W3-1** 60 FPS `<canvas>` Basalt 3D Prism Datacenter Matrix (4 metric modes, `DECAY = 0.85` glow, UPID particle arcs, 3D Drag-to-Migrate, strict RAF pause/unmount); **W3-2** `[[clusters]]` Multi-Cluster Fleet Switcher & 3-Archipelago Fleet Galaxy; **W3-3** 5-Stage Visual Firewall Packet Tracer (`POST /api/firewall/simulate`, 5 presets, Jump to Winning Rule & Quick-Create Allow Rule); **W3-4** Blueprint Studio, Multi-VM Stack Deployer & 4-Tab IaC Exporter (`Proxmox CLI`, `Terraform`, `Ansible`, `Cloud-Init YAML`); **W3-5** 100-Rev Config Time-Machine w/ masked diffs & digest-locked 1-click rollback. |
| **Wave 4 & Security Hardening (`W4`, `S1`–`S5`)** | Decluttered 48px 3-column Top Bar, `<= 8` grouped single-row desktop tabs, 6-column Top-10 grid, mobile slide-over drawer (`390x844` zero overflow); **S1** Zero-Hardcode Config Engine & Runtime Settings Modal (`Ctrl+,`, live Advisor/Console/Appearance sync); **S2** Dual Profiles & Pure-Rust Native TLS 1.3; **S3** White-Box AppSec Pentest Audit (`9/9` fixed, `6` live-binary pentests); **S4** `systemd`, `fail2ban`, Community-Scripts installers & Multi-Arch Release CI; **S5** Custom-Port / Dual-Profile Standalone Release Binary QA. |
| **Wave 6 — MCP, :8006 Gaps, Lifecycle, Audit & Release (`M1`–`M6`)** | Native zero-SDK Rust MCP server (`stdio` + `/mcp`, scoped `pvep_` keys, 28 tools, 4 resources, 4 prompts, HMAC `dry_run`/`confirm_token`, 6-client `mcp setup`); QGA `exec`/`fstrim`/password, SPICE `.vv`, PVE 8.4+ OCI pull, PCI/USB mappings, Fleet `remote_migrate`, Corosync/Ceph, PBS 4-state audit, `en`/`vi` i18n; `schema_version = 2` TOML migrations w/ `.bak`, 6h zero-API-burn signed update checker + CVE banner, `SHA256SUMS` atomic `self-update` + `--self-test` w/ `.prev` rollback, redacted `doctor`; live **OpenAPI 3.1** (`/api/openapi.json`), AI Agent Docs (`docs/agents/*`), `llms-full.txt`, `cargo audit` supply-chain CI, M5 red-team audit (`13/13` fixed), and M6 standalone release QA. |
| **Wave 7 — Real Hardware Armor, CVE Shields & Sensors (`R0`–`R4`)** | Real Proxmox Perl `serde_flex` armor, portless `:443` domains & `wss://`, standalone `1/1 Quorate (Standalone)` single-node quorum, bounded/circuit-broken secondary probes (`4s`/`Semaphore(2)`/`45s`/quiet `403`); `CatchPanicLayer` sanitized JSON `500` recovery, `5s` inbound/outbound TLS handshake timeouts, HTTP `Upgrade` & real TCP `ConnectInfo` loopback hardening, MCP `<untrusted_pve_telemetry>` fencing, default-off `--enable-mcp-guest-exec` gate (`GUEST_EXEC_DISABLED`), static `pvepanel:pvepanel` unprivileged LXC `systemd` unit; zero-mod Linux sysfs °C/W host sensors (`GET /api/nodes/{node}/sensors`, OpenAPI `215` paths) + EN/VI Node badges, 1-click `pveum` token wizard (`auditor`/`operator`/`admin`), and dual-locale EN+VI release QA. |

---

## Honest Comparison: `pve-panel` vs. Stock `:8006` vs. PDM vs. Pulse

Each tool serves a distinct niche in the Proxmox ecosystem. Here is an honest side-by-side comparison (including where stock `:8006`, Proxmox Datacenter Manager, or Pulse remain better choices):

| Capability | `pve-panel` | Stock Proxmox VE (`:8006`) | Proxmox Datacenter Manager (PDM) | Pulse |
| --- | --- | --- | --- | --- |
| **Primary Role** | Full day-1/day-2 single + multi-cluster control plane + native AI MCP server | Official built-in single-cluster management UI | Official multi-cluster fleet overview & remote migration control plane | Lightweight real-time monitoring, alerting & PBS backup dashboard |
| **Deployment Footprint** | Single static Rust binary (`~31 MiB` w/ panic unwind), embedded UI, zero Node.js/DB | Pre-installed Perl `pveproxy` + ExtJS on every PVE host | Official Rust/Yew Debian appliance/package | Go/TypeScript monitoring container/service |
| **Full Day-2 `:8006` Config Parity** | **Yes** (VM/LXC wizards, Hardware/`PropString`, Cloud-Init, ZFS/Ceph, SDN, HA, RBAC, APT, ACME, QGA, SPICE `.vv`, OCI pull, PCI/USB mappings) | **Yes** (authoritative upstream; receives day-0 bleeding-edge flags first) | Partial (fleet-oriented; delegates deep per-node/guest editing back to `:8006`) | No (monitoring/read-oriented) |
| **Multi-Cluster Fleet & `remote_migrate`** | **Yes** (`[[clusters]]`, Fleet Galaxy, cross-cluster `remote_migrate`) | Single-cluster UI (CLI/API only for remote migrate) | **Yes** (first-party Proxmox multi-cluster & PBS roadmap) | Multi-instance monitoring only (no migrations) |
| **Consoles & Productivity** | `noVNC` + **Clipboard Auto-Typer**, `pve-xtermjs` UTF-8 shell, SPICE `.vv`, **Floating PiP + `2x2` Broadcast Grid**, Snippets, `Ctrl+K` | `noVNC`, `xterm.js`, SPICE `.vv` (single-window/popup; no PiP, broadcast, auto-typer, or `Ctrl+K`) | Remote console links | No built-in consoles |
| **Native AI Agent MCP & OpenAPI 3.1** | **Yes** (`stdio` + `/mcp`, 28 tools, 4 resources, 4 prompts, HMAC `dry_run`/`confirm_token`, `mcp setup`, `/api/openapi.json`) | No native MCP (Perl JSON API only) | No native MCP | Optional / monitoring-focused |
| **DevSecOps & Visual Diagnostics** | **5-Stage Firewall Packet Tracer**, Anti-Lockout Guard, Blueprint Studio + 4-Format IaC Exporter, 100-Rev Config Time-Machine, What-If Simulator, 60 FPS Basalt 3D Twin | Standard tables/forms & RRD charts | Fleet health & task views | Rich real-time dashboards & threshold views |
| **Long-Term Alerting & Host Agents** | PVE RRD charts, 5-rule Health Advisor, PBS 4-state audit, PVE 8.1+ notifications (**no external TSDB or Docker/host monitoring agents**) | PVE RRD + PVE 8.1+ notifications | Fleet metrics aggregation | **Pulse strength:** dedicated historical alerting, webhook/Prometheus integrations, Docker/host agents |
| **Commercial Support & License** | Community **MIT** open-source (use raw `/api/pve/*` proxy or Raw Config tab for unmodeled upstream flags) | **Official Proxmox GmbH** commercial subscription support | **Official Proxmox** project | Community open-source |

---

## Quick Start

### 1. Instant Local Demo (`--mock-pve` — Zero Proxmox Host Required)

Launch the built-in stateful **3-cluster simulator** (`prod-dc1`, `edge-vn`, `homelab-gpu` with 5 nodes, live metrics, interactive mock shell & RFB VNC server, firewall rules, blueprints, and Time-Machine revisions):

```bash
cargo run -- --mock-pve --listen 127.0.0.1:8007
```

Open **`http://127.0.0.1:8007`**:
- **Standard Login (Mode A):** username `root` / realm `pam` / password `proxmox`
- **2FA / TOTP Demo Account:** username `ops` / realm `pve` / password `ops2fa` / TOTP code `123456`

### 2. Verified Release Binary Install (Linux & Windows)

Release tags (`v*`) built by [`.github/workflows/release.yml`](.github/workflows/release.yml) publish four assets:

| Target Platform | Release Asset Filename | Notes |
| --- | --- | --- |
| Linux `x86_64` (Debian/Ubuntu/PVE/Alpine) | `pve-panel-x86_64-unknown-linux-musl` | Fully static musl binary, embedded `web/` |
| Linux `aarch64` / ARM64 | `pve-panel-aarch64-unknown-linux-musl` | Fully static musl binary, embedded `web/` |
| Windows `x86_64` | `pve-panel-x86_64-pc-windows-gnu.exe` | Standalone `.exe`, pure-Rust TLS |
| Checksum Manifest | `SHA256SUMS` | Deterministic SHA-256 digests for all 3 binaries |

Download and verify against `SHA256SUMS` (override `PVE_PANEL_REPO` only for your fork/mirror):

```bash
export PVE_PANEL_REPO="darkness184/pve-panel"   # Override for a fork or mirror
ASSET="pve-panel-x86_64-unknown-linux-musl"
BASE="https://github.com/${PVE_PANEL_REPO}/releases/latest/download"

curl -fsSL -o "${ASSET}" "${BASE}/${ASSET}"
curl -fsSL -o SHA256SUMS "${BASE}/SHA256SUMS"
grep "  ${ASSET}$" SHA256SUMS | sha256sum -c --strict -

sudo install -m 0755 "${ASSET}" /usr/local/bin/pve-panel
```

### 3. Proxmox VE Deployment Options (Isolated LXC vs. Host Sidecar)

All deployment scripts verify `SHA256SUMS`, prompt safely via `/dev/tty` for **Local / LAN Comfort** vs. **Public / Internet Fortress (TLS 1.3)**, write a `0600` `/etc/pve-panel/config.toml` (`schema_version = 2`), configure `systemd`, and preserve all config/tokens/TLS/data on `--update`.

#### Option 1: Isolated Unprivileged LXC Container (Recommended)

Run directly on any **Proxmox VE 8 or 9 host** to provision a dedicated, isolated, unprivileged Debian 12 LXC container (`unprivileged=1`, `cores=1`, `memory=256 MiB`, `swap=0`, `rootfs=2G`, `onboot=1`, `tags=pve-panel`). Automatically discovers the host `vmbr0` IP, configures `https://<host>:8006` + Proxmox Root CA, verifies `SHA256SUMS` inside the CT, and — if a legacy host `pve-panel.service` is detected — offers to migrate `trusted_proxies`/`public_origins`/settings and remove the host service:

```bash
# Standalone Proxmox VE 8/9 host provisioner (no external build.func required)
curl -fsSL "https://raw.githubusercontent.com/${PVE_PANEL_REPO:-darkness184/pve-panel}/main/deploy/create-lxc.sh" | bash

# Or from a local checkout:
bash deploy/create-lxc.sh
```

Already have an existing Debian/Ubuntu LXC container (or using `community-scripts/ProxmoxVE` with [`deploy/community-scripts/ct/pve-panel.sh`](deploy/community-scripts/ct/pve-panel.sh) and [`deploy/community-scripts/json/pve-panel.json`](deploy/community-scripts/json/pve-panel.json))? Run the standalone installer inside the CT:

```bash
curl -fsSL "https://raw.githubusercontent.com/${PVE_PANEL_REPO:-darkness184/pve-panel}/main/deploy/community-scripts/install/pve-panel-install.sh" | sudo PVE_PANEL_REPO="${PVE_PANEL_REPO:-darkness184/pve-panel}" bash
```

#### Option 2: Direct Proxmox VE Host Sidecar Service

Install `pve-panel` natively on a Proxmox VE 6/7/8/9 hypervisor node as a hardened `systemd` sidecar service (automatically copies `/etc/pve/pve-root-ca.pem` for strict upstream TLS against `https://127.0.0.1:8006`):

```bash
curl -fsSL "https://raw.githubusercontent.com/${PVE_PANEL_REPO:-darkness184/pve-panel}/main/deploy/community-scripts/tools/pve/pve-panel.sh" | sudo PVE_PANEL_REPO="${PVE_PANEL_REPO:-darkness184/pve-panel}" bash

# Or from a local checkout:
PVE_PANEL_REPO="darkness184/pve-panel" sudo -E bash deploy/community-scripts/tools/pve/pve-panel.sh
```

#### Option 1 vs. Option 2 Tradeoff

| Dimension | Option 1: Isolated Unprivileged LXC (Recommended) | Option 2: Host Sidecar Service |
| --- | --- | --- |
| **Hypervisor Hygiene & Blast Radius** | **Best** — zero files added to the PVE rootfs; unprivileged UID namespace isolation (`pvepanel:pvepanel`) | Runs directly on the PVE host OS under hardened `systemd` (`ProtectSystem=strict`) |
| **Snapshots, Backups & Migration** | Native Proxmox CT snapshots, `vzdump`/PBS backups, and easy move between cluster nodes | Manual backup of `/etc/pve-panel/` and `/var/lib/pve-panel/` |
| **Resource Footprint** | Minimal (`1 vCPU`, `256 MiB` RAM cap, `2 GiB` rootfs; live RSS shown in **Settings -> Panel Self-Resource Footprint**) | Minimal (`~15–30 MiB` RSS; live RSS shown in **Settings -> Panel Self-Resource Footprint**) |
| **Bare-Metal Linux Sysfs °C / Wattage Host Sensors** | **Not available inside LXC** (unprivileged containers do not expose host `/sys/class/hwmon` / RAPL counters; PVE API metrics still work 100%) | **Enabled automatically** — zero-mod host CPU/NVMe °C thermal and Intel RAPL / AMD power wattage badges + Stellar Cosmos Reactor Sun thermal telemetry |

- Inspect any script safely without root or network: `bash deploy/create-lxc.sh --help` or `bash deploy/community-scripts/install/pve-panel-install.sh --help`.
- See [`deploy/community-scripts/SUBMISSION_GUIDE.md`](deploy/community-scripts/SUBMISSION_GUIDE.md) for upstream `community-scripts/ProxmoxVE` mapping (`ct/pve-panel.sh`, `install/pve-panel-install.sh`, `json/pve-panel.json`, `tools/pve/pve-panel.sh`), non-interactive env vars, and pre-submission QA checks.

### 4. Build From Source & Live Frontend Development

```bash
# Production single binary (all web/ assets embedded via rust-embed, zero runtime web/ folder needed)
cargo build --release

# Live frontend development (serve ./web from disk; refresh browser without recompiling Rust)
cargo run -- --mock-pve --listen 127.0.0.1:8007 --dev-web-dir ./web
```

### 5. Production `systemd` & `fail2ban` Deployment

- Hardened unit: [`deploy/systemd/pve-panel.service`](deploy/systemd/pve-panel.service) -> `/etc/systemd/system/pve-panel.service` (`User=pve-panel`, `ProtectSystem=strict`, `ReadOnlyPaths=/etc/pve-panel`, `ReadWritePaths=/var/lib/pve-panel /var/log/pve-panel`, `UMask=0077`, config-driven bind/port).
- Optional Fail2Ban defense-in-depth (complements the built-in in-memory HTTP `429` `LoginJail` with kernel-level `nftables`/`iptables` bans):
  - [`deploy/fail2ban/pve-panel.conf`](deploy/fail2ban/pve-panel.conf) -> `/etc/fail2ban/filter.d/pve-panel.conf` (matches `AUTH_FAIL` & `AUTH_LOCKOUT` structured logs, non-greedy spoof-safe regex)
  - [`deploy/fail2ban/jail.d/pve-panel.conf`](deploy/fail2ban/jail.d/pve-panel.conf) -> `/etc/fail2ban/jail.d/pve-panel.conf` (all-ports banaction so custom `config.toml` ports need no edits; `ignoreip = 127.0.0.1/8 ::1`)
- Reverse-proxy templates (Nginx/Caddy with WebSockets, SSE `X-Accel-Buffering: no`, and unbuffered uploads) and cross-compilation notes live in [`scripts/DEPLOYMENT.md`](scripts/DEPLOYMENT.md).
- Behind Cloudflare Tunnel/edge: add the local proxy (for example `--trusted-proxies 127.0.0.1/32,::1/128`) to `trusted_proxies`; the panel prefers a single valid `CF-Connecting-IP` over `X-Forwarded-For` for audit/rate-limiting and never grants loopback exemptions to forwarded external clients. Cloudflare's proxy caps browser uploads at 100 MB — use the built-in **Download from URL** action for larger ISO/CT template files (the UI shows this guidance on HTTP `413`).

---

## Deployment Profiles: Local Comfort vs. Public Fortress

| Setting | Local / LAN Comfort (Default) | Public / Internet Fortress (`--public-mode`) |
| --- | --- | --- |
| **Transport / TLS** | Plain HTTP by default (opt-in TLS 1.3 via `--auto-tls` or `--tls-cert`/`--tls-key`) | **Always native TLS 1.3** (`explicit` > Proxmox PEM reuse > persisted ECDSA P-256 in `<data_dir>/tls/`) |
| **Cookies & HSTS** | `HttpOnly; SameSite=Strict` (+ `Secure` & HSTS when HTTPS / trusted-proxy HTTPS) | **Always `Secure; HttpOnly; SameSite=Strict`** + **`Strict-Transport-Security`** |
| **Default Idle Timeout** | `480` minutes | `30` minutes (explicit `--session-idle-mins` honored) |
| **Remember-Me Default** | Checked (`remember_me_days = 7`) | Unchecked (opt-in; server idle expiry always enforced) |
| **Passwordless Appliance Auto-Entry** | Loopback only (DNS-rebinding guarded) | **Strictly disabled** |
| **Built-In Fail2ban (`429`)** | Non-loopback clients; loopback exempt | **All client IPs including loopback** |
| **`--public-origins` Scheme** | `http://` or `https://` | **`https://` only** (`http://` rejected at startup) |

### Copy-Ready CLI Recipes

```bash
# Local / LAN Comfort — Mode A Pass-Through PVE Login (multi-operator recommended)
pve-panel \
  --bind 127.0.0.1 --port 8007 \
  --pve-urls https://pve-01.lan:8006,https://pve-02.lan:8006 \
  --ca-cert /etc/pve-panel/pve-root-ca.pem

# Public / Internet Fortress — Native TLS 1.3, Explicit Certs, Mandatory 2FA
pve-panel \
  --public-mode --require-tfa \
  --bind 0.0.0.0 --port 8443 \
  --tls-cert /etc/pve-panel/tls/fullchain.pem \
  --tls-key /etc/pve-panel/tls/privkey.pem \
  --public-origins https://pve.example.com:8443 \
  --pve-urls https://10.10.0.11:8006,https://10.10.0.12:8006 \
  --ca-cert /etc/pve-panel/pve-root-ca.pem

# Mode B Appliance behind a Trusted Reverse Proxy (0600 token file + panel password)
pve-panel \
  --bind 127.0.0.1 --port 8007 \
  --trusted-proxies 127.0.0.1/32,::1/128 \
  --public-origins https://pve.example.com \
  --token-file /etc/pve-panel/token \
  --panel-password "replace-with-strong-password" \
  --pve-urls https://10.10.0.11:8006
```

Review the full production hardening checklist and security policy in [`SECURITY.md`](SECURITY.md).

---

## Configuration & CLI Reference

Strict 4-layer precedence: **`Defaults (src/config.rs) -> config.toml -> PVE_PANEL_* Env Vars -> CLI Flags`**.

Within each layer, `listen` sets IP+port, `bind` overrides IP, and `port` overrides port. See [`config.example.toml`](config.example.toml) for a complete commented template.

| CLI Flag | Env Var (`PVE_PANEL_*`) | `config.toml` Key | Default | Purpose |
| --- | --- | --- | --- | --- |
| `--config <PATH>` | `PVE_PANEL_CONFIG` | *(n/a)* | `./config.toml` | TOML configuration file path |
| `--listen <IP:PORT>` | `PVE_PANEL_LISTEN` | `listen` | `127.0.0.1:8007` | Full listen socket address |
| `--bind <IP>` / `--port <PORT>` | `PVE_PANEL_BIND` / `PVE_PANEL_PORT` | `bind` / `port` | `127.0.0.1` / `8007` | Separate bind IP and TCP port (`1..=65535`) |
| `--brand-title <TITLE>` | `PVE_PANEL_BRAND_TITLE` | `brand_title` | `PVE Panel` | Custom XSS-safe UI brand title (`1..=64` chars) |
| `--data-dir <PATH>` | `PVE_PANEL_DATA_DIR` | `data_dir` | `./data` | Persistent data dir (e.g., auto-TLS certs) |
| `--public-mode` | `PVE_PANEL_PUBLIC_MODE` | `public_mode` | `false` | Enable Public / Internet Fortress profile |
| `--auto-tls` | `PVE_PANEL_AUTO_TLS` | `auto_tls` | `false` | Auto-generate/reuse ECDSA P-256 TLS 1.3 cert |
| `--tls-cert` & `--tls-key` | `PVE_PANEL_TLS_CERT` / `..._KEY` | `tls_cert` / `tls_key` | *(none)* | Explicit PEM cert chain & private key pair |
| `--require-tfa` | `PVE_PANEL_REQUIRE_TFA` | `require_tfa` | `false` | Fail-closed PVE 2FA enforcement (blocks tokens) |
| `--pve-urls <U1,U2>` (`--pve-url`) | `PVE_PANEL_PVE_URLS` | `pve_urls` (`pve_url`) | `https://127.0.0.1:8006` | Ordered Proxmox VE failover node URLs |
| `--token <ID=SECRET>` | `PVE_PANEL_TOKEN` | `token` | *(none)* | Mode B API token (`USER@REALM!TOKENID=SECRET`) |
| `--token-file <PATH>` | `PVE_PANEL_TOKEN_FILE` | `token_file` | *(none)* | Read Mode B token from file (Unix `0600` enforced) |
| `--panel-password <SECRET>` | `PVE_PANEL_PANEL_PASSWORD` | `panel_password` | *(none)* | Panel login password in Mode B Appliance Mode |
| `--public-origins <O1,O2>` | `PVE_PANEL_PUBLIC_ORIGINS` | `public_origins` | *(same-origin)* | Allowed external browser origins (`https://` in public mode) |
| `--trusted-proxies <CIDR,...>` | `PVE_PANEL_TRUSTED_PROXIES` | `trusted_proxies` | *(none)* | Reverse-proxy IP/CIDR allowlist for `CF-Connecting-IP`, XFF & XFP |
| `--session-idle-mins <M>` | `PVE_PANEL_SESSION_IDLE_MINS` | `session_idle_mins` | `480` (`30` public) | Server-side session idle expiry in minutes |
| `--remember-me-days <D>` | `PVE_PANEL_REMEMBER_ME_DAYS` | `remember_me_days` | `7` | Persistent cookie & session lifetime (days) |
| `--max-login-failures` / `--login-window-secs` / `--ban-duration-secs` | `PVE_PANEL_MAX_LOGIN_FAILURES` / `..._WINDOW_SECS` / `..._BAN_DURATION_SECS` | matching keys | `5` / `300` / `900` | Built-in `LoginJail` (`429` + `Retry-After`) tuning |
| `--advisor-mem-warn-pct` / `--advisor-storage-warn-pct` / `--advisor-snapshot-age-days` | `PVE_PANEL_ADVISOR_*` | matching keys | `90` / `85` / `30` | Proactive Health Advisor default warning thresholds |
| `--insecure` / `--ca-cert <PATH>` | `PVE_PANEL_INSECURE` / `..._CA_CERT` | `insecure` / `ca_cert` | `false` / *(none)* | Upstream Proxmox VE TLS verification |
| `--use-system-proxy` | `PVE_PANEL_USE_SYSTEM_PROXY` | `use_system_proxy` | `false` | Opt-in to OS HTTP proxy (`.no_proxy()` by default) |
| `--poll-interval-ms` / `--ws-keepalive-secs` | `PVE_PANEL_POLL_INTERVAL_MS` / `..._KEEPALIVE_SECS` | matching keys | `2500` / `25` | SSE collector poll interval & WS keepalive |
| `--allow-unauthenticated-lan` | `PVE_PANEL_ALLOW_UNAUTHENTICATED_LAN` | `allow_unauthenticated_lan` | `false` | Acknowledge unauthenticated non-loopback Mode B |
| `--blueprints-file <PATH>` | `PVE_PANEL_BLUEPRINTS_FILE` | `blueprints_file` | *(none)* | Optional scrubbed JSON persistence for blueprints |
| `--dev-web-dir <PATH>` / `--mock-pve` | `PVE_PANEL_DEV_WEB_DIR` / `..._MOCK_PVE` | `dev_web_dir` / `mock_pve` | *(none)* / `false` | Live disk frontend assets / 3-cluster simulator |
| `--log-level <FILTER>` | `PVE_PANEL_LOG_LEVEL` / `RUST_LOG` | `log_level` | `info` | `tracing` log filter directive |
| `--no-update-check` / `--update-channel` / `--repo` | `PVE_PANEL_UPDATE_CHECK` / `..._CHANNEL` / `..._REPO` | `update_check` / `update_channel` / `update_repo` | `true` / `stable` / `darkness184/pve-panel` | Rate-limit-free 6h update checker & release channel |
| `--no-self-update` / `--release-base-url` / `--release-pubkey` | `PVE_PANEL_SELF_UPDATE_ENABLED` / `..._RELEASE_BASE_URL` / `..._RELEASE_PUBKEY` | matching keys | `true` / *(none)* / *(none)* | In-place `self-update`, static mirror URL & Ed25519 manifest key |
| `--enable-mcp-guest-exec` | `PVE_PANEL_ENABLE_MCP_GUEST_EXEC` | `enable_mcp_guest_exec` | `false` | Opt-in gate enabling MCP `guest_agent_exec` (`GUEST_EXEC_DISABLED` by default) |
| *(TOML only)* | *(n/a)* | `schema_version` / `[[clusters]]` | `2` / *(from `pve_urls`)* | Versioned config schema (`v0`/`v1` auto-migrated with `.bak`) & fleet profiles |

---

## Architecture & Security Overview

```text
Browser (Zero-Build Vanilla ES Modules + xterm.js + noVNC + Basalt 3D Canvas)
   │  HTTPS TLS 1.3 (ALPN h2/1.1) or Local HTTP  |  SSE (/api/events)  |  WS (/ws/*)
   ▼
pve-panel (Single Rust Binary, rust-embed Web Assets, Pure-Rust rustls + ring)
   ├── OWASP & Audit Middleware (src/security.rs): CSP, XFO, nosniff, Referrer-Policy,
   │     conditional HSTS, 3-pass traversal guard, Guard 3 extractor scrubbing,
   │     trusted-proxy XFF/XFP, structured AUTH_OK/AUTH_FAIL/AUTH_LOCKOUT/MUTATION logs
   ├── Hybrid Auth 1C & LoginJail (src/auth/): HttpOnly SameSite=Strict (+Secure) cookie,
   │     constant-time X-Panel-CSRF, scheme-aware Origin + HTTP/2 :authority + DNS-rebinding
   │     guards, Mode A (PVE login + 2FA + 90m renewal) & Mode B (Appliance + JIT 4401)
   ├── Multi-Cluster FleetRegistry (src/pve/fleet.rs): Per-cluster credential isolation
   ├── Single-Flight SSE Hub (src/pve/collector.rs): Minimal keyed SnapshotDiff deltas
   ├── Multi-URL Failover Client (src/pve/client.rs): Ordered node ring, .no_proxy() default
   ├── Atomic WS Console Bridges (src/pve/ws_proxy.rs): Binary RFB + Rust pve-xtermjs
   ├── Zero-RAM Streaming Upload (src/routes/storage.rs): Body stream -> target node URL
   └── PVE 6.x–9.x Compat, Firewall Tracer, Blueprint/IaC & 100-Rev Time-Machine
   │
   ▼  HTTPS (:8006, rustls pure-Rust TLS, zero OpenSSL)
Proxmox VE Cluster Nodes (or built-in --mock-pve 3-cluster simulator)
```

---

## Native MCP Server & 1-Command Agent Setup

`pve-panel` includes a built-in native Rust **Model Context Protocol (MCP)** server (`2025-03-26` + `2024-11-05`) exposing **28 semantic Proxmox VE tools** across 15 domains, **4 resources** (`pve://clusters`, `pve://advisor`, `pve://topology`, `pve://docs/playbook`), and **4 prompts** with ephemeral HMAC-SHA256 `dry_run` + `confirm_token` safety gating for destructive actions:

```bash
# 1. Create a scoped MCP Bearer API key (read | operator | admin) — secret printed once, SHA-256 hash stored in <data_dir>/mcp_tokens.json
pve-panel mcp token create --name claude-prod --scope operator --expires-days 90
pve-panel mcp token list
pve-panel mcp token revoke <id-or-prefix>

# 2. Generate or non-destructively merge client config for 6 AI clients (zero plaintext secrets on disk)
#    Targets: claude-code | claude-desktop | cursor | codex | antigravity | opencode
pve-panel mcp setup claude-code --print                                # Default: print only, zero disk writes
pve-panel mcp setup cursor --transport http --url https://pve.example.com:8443/mcp --write

# 3. Local stdio transport (stderr-only logs; default operator scope, --read-only caps to read)
pve-panel mcp stdio --mock-pve --read-only
```

Streamable HTTP `/mcp` authenticates **strictly** via `Authorization: Bearer pvep_...` (ignoring browser session cookies and Appliance Mode auto-mint, protected by `LoginJail` `429` + `Retry-After`). All guest/host/sensor telemetry returned by MCP tools, resources, and prompts is fenced in `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>` with breakout-tag neutralization, and `guest_agent_exec` is disabled by default (`GUEST_EXEC_DISABLED`) unless `--enable-mcp-guest-exec` is explicitly configured. Keys can also be created and revoked in the Panel UI under **Settings (`Ctrl+,`)** and **Datacenter -> Security -> Access Control -> `MCP Keys`**.

- **AI Agent Quickstart (Claude Code, Antigravity `agy`, Cursor, Codex, Windsurf, Open WebUI):** [`docs/agents/README.md`](docs/agents/README.md)
- **Complete 28-Tool, 4-Resource, 4-Prompt & `confirm_token` Reference:** [`docs/agents/MCP_TOOLS_AND_SAFETY.md`](docs/agents/MCP_TOOLS_AND_SAFETY.md)
- **Proxmox VE 6–9 Agent Safety Playbook:** [`docs/agents/PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md`](docs/agents/PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md)
- **Live OpenAPI 3.1.0 Schema:** `GET /api/openapi.json` (unauthenticated, dynamic `brand_title` & version, zero hardcoded hosts/ports)
- **Consolidated LLM Context:** [`llms.txt`](llms.txt) & [`llms-full.txt`](llms-full.txt) (rebuilt deterministically with `node scripts/build-llms-full.mjs`)

---

## `Ctrl+K` Command Palette & 1-Click APT Repo Switcher

- **Command Palette (`Ctrl+K` / `Cmd+K`, `?` for help, `Ctrl+,` for Settings Modal):** Fuzzy jump across Datacenter, Nodes, VMs, CTs, Storages, Pools, and Tags, plus direct/slash commands: `start`/`stop`/`shutdown`/`reboot <vmid>`, `console <vmid|node>`, `snap <vmid> [name]`, `migrate <vmid> <node>`, `new vm`, `new ct`, `top`, `repos [node]`, `topology [node]`, `3d` / `matrix [node]`, `galaxy` / `fleet`, `cluster <id|manage>`, `grid [1x1|1x2|2x2]`, `snippets`, `advisor`, `trace [vmid|node|dc]`, `blueprints`, `stack deploy [id]`, `export iac [vmid]`, `timemachine [vmid|node]`, `settings`, `density`, `#<tag>`, and `pool <name>`.
- **1-Click APT Repo Switcher (Node -> APT / Updates):** Zero-nag Enterprise <-> No-Subscription <-> Ceph switching across both PVE 7/8 `.list` and PVE 9+ deb822 `.sources` formats with SHA1 `digest` locking, `apt update`, upgradable package listing, and upgrade task/shell launch.

---

## Operations: Maintenance, Updates, Migrations, Diagnostics & Uninstall

- **Backup:** Back up `/etc/pve-panel/config.toml` (plus `/etc/pve-panel/token` and custom TLS certs if configured) and `/var/lib/pve-panel/` (persisted auto-TLS certs, `mcp_tokens.json`, and optional `blueprints.json`). Sessions live in memory and regenerate cleanly on restart.
- **Schema v2 Config Migrations & Offline Self-Test:**
  ```bash
  pve-panel --self-test --config /etc/pve-panel/config.toml             # Fast offline crypto/config/asset check (0 disk writes)
  pve-panel config migrate --config /etc/pve-panel/config.toml --dry-run
  sudo pve-panel config migrate --config /etc/pve-panel/config.toml     # Creates .v<old>.bak + atomic rewrite to schema_version = 2
  ```
- **Verified In-Place Update (CLI `self-update` or Community-Scripts, with Automatic `.prev` Rollback):**
  ```bash
  pve-panel self-update --check                                         # Rate-limit-free check (zero disk writes)
  sudo pve-panel self-update --yes                                      # SHA256SUMS + pre/post --self-test + atomic .prev swap/rollback
  sudo /usr/local/sbin/pve-panel-install --update                       # Community-Scripts CT/Linux wrapper (preserves config/TLS/tokens/data)
  # PVE host tool installs use: sudo /usr/local/sbin/pve-panel-host-tool --update
  ```
  Both paths verify `SHA256SUMS`, run `--self-test` before and after swapping, preserve `/etc/pve-panel/config.toml`, tokens, `pve-panel.env`, custom TLS certs, `[[clusters]]`, and `/var/lib/pve-panel/`, and automatically restore `.prev` if verification or service startup fails.
- **Redacted Diagnostics (`doctor` CLI & Settings UI):**
  ```bash
  pve-panel doctor --config /etc/pve-panel/config.toml                  # Human-readable support report (0 secrets, 0 raw IPs/hostnames)
  pve-panel doctor --json --config /etc/pve-panel/config.toml           # Machine-readable redacted JSON (also in Settings -> Copy Redacted Diagnostics)
  ```
- **Uninstall:**
  ```bash
  sudo /usr/local/sbin/pve-panel-install --uninstall           # Keeps /etc/pve-panel & /var/lib/pve-panel
  sudo /usr/local/sbin/pve-panel-install --uninstall --purge   # Removes config, tokens, certs & data
  ```

---

## Testing, QA & Security Verification

All verification runs locally against `--mock-pve` with **zero `npm` dependencies**:

```bash
# Rust formatting, strict Clippy, and all 226 tests (183 unit + 9 MCP integration + 24 E2E + 10 live-binary pentests)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

# Frontend pure-Node unit tests (26 sections), llms-full.txt freshness & dual-locale EN+VI headless Microsoft Edge CDP browser QA
node scripts/test-stage10-ux.mjs
node scripts/build-llms-full.mjs --check
node scripts/qa-browser.mjs --dev
node scripts/qa-browser.mjs --port 18090 --brand-title "Proxmox Deck" --binary ./target/release/pve-panel.exe --locales en,vi
```

| Quality / Security Gate | Verified Metric |
| --- | --- |
| **Rust Test Suite (`cargo test --locked`)** | **226 / 226 PASS** (`183` unit + `9` `mcp_integration` + `24` `qa_e2e` + `10` live-binary `security_verification`) |
| **JS / MJS Syntax (`node --check`)** | **100 / 100 PASS** (`46` first-party + `54` vendored `xterm.js`/`noVNC`) |
| **Frontend Pure-Node Unit Suite** | **26 / 26 sections PASS** (`scripts/test-stage10-ux.mjs`) |
| **Dual-Locale Headless Edge Browser QA (`en` & `vi`, `1366x768`, `1920x1080`, `390x844`)** | **107** screens, **72** actions & XSS/Wave 6/Wave 7/v0.2.0 Stellar Cosmos probes, **127** overflow checks, **116** Wave 4 geometry checks per locale, **`0` errors**, **`0` leaks** (50-switch & 60-cycle multi-cluster PiP audits) |
| **AppSec Red-Team Audits & 2026 CVE Shields (S3 + M5 + R2)** | **22 / 22 findings fixed (`S3-F01`–`S3-F09` + `M5-F01`–`M5-F13`), `0` open** + Wave 7 `R2` shields (`sec_10`, `mcp_09`, [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md)) |

---

## Documentation Index

- [`docs/01_ARCHITECTURE_AND_SECURITY.md`](docs/01_ARCHITECTURE_AND_SECURITY.md) — Layered config, Hybrid Auth 1C, Multi-URL Failover 3B, SSE Hub, Zero-RAM Streaming Upload
- [`docs/02_PVE_WIRE_PROTOCOLS_AND_COMPAT.md`](docs/02_PVE_WIRE_PROTOCOLS_AND_COMPAT.md) — PVE 6–9 compat matrix, `pve-xtermjs` 2A, `noVNC`, `digest`, `/pending`, `PropString`
- [`docs/03_FULL_8006_PARITY_AND_UI_SPEC.md`](docs/03_FULL_8006_PARITY_AND_UI_SPEC.md) — Complete `:8006` parity, declarative UI engine, Auto-Typer, Anti-Lockout Guard, Repo Switcher, `Ctrl+K`
- [`docs/04_IMPLEMENTATION_PHASES.md`](docs/04_IMPLEMENTATION_PHASES.md) — Phased implementation roadmap & verification gates
- [`docs/05_WAVE2_SUPER_OPERATOR_UI.md`](docs/05_WAVE2_SUPER_OPERATOR_UI.md) — Wave 2 Super-Operator upgrades (`U1`–`U8`)
- [`docs/06_WAVE3_BASALT_3D_AND_FLEET.md`](docs/06_WAVE3_BASALT_3D_AND_FLEET.md) — Wave 3 Basalt 3D matrix, multi-cluster fleet, firewall tracer, blueprints/IaC, Time-Machine
- [`docs/08_WAVE6_MCP_LIFECYCLE_AND_PARITY.md`](docs/08_WAVE6_MCP_LIFECYCLE_AND_PARITY.md) — Wave 6 Native MCP server, `:8006` gap closures, AdGuard-style lifecycle, OpenAPI 3.1 & QA gates
- [`docs/09_WAVE7_REAL_HARDWARE_AND_SENSORS.md`](docs/09_WAVE7_REAL_HARDWARE_AND_SENSORS.md) — Wave 7 Real Proxmox Perl flex-serde armor, portless `:443`, standalone quorum, 2026 CVE shields, unprivileged LXC unit, zero-mod Linux sysfs °C/W sensors & 1-click `pveum` wizard
- [`docs/agents/README.md`](docs/agents/README.md), [`docs/agents/MCP_TOOLS_AND_SAFETY.md`](docs/agents/MCP_TOOLS_AND_SAFETY.md), [`docs/agents/PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md`](docs/agents/PROXMOX_DOMAIN_GUIDE_FOR_AGENTS.md) — Complete AI agent quickstart, 28-tool/safety contract & Proxmox VE domain playbook
- [`CHANGELOG.md`](CHANGELOG.md) & [`CONTRIBUTING.md`](CONTRIBUTING.md) — Keep-a-Changelog release history (incl. `v0`/`v1` -> `v2` migration & rollback) & contributor/locale/MCP guidelines
- [`SECURITY.md`](SECURITY.md) & [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) — CVD SLAs, MCP/updater threat model, hardening checklist & Stage S3 + Wave 6 M5 AppSec/MCP audit report
- [`QA_AUDIT_REPORT.md`](QA_AUDIT_REPORT.md) & [`PROGRESS.md`](PROGRESS.md) — Complete QA/leak/geometry audit evidence & implementation log
- [`deploy/community-scripts/SUBMISSION_GUIDE.md`](deploy/community-scripts/SUBMISSION_GUIDE.md) & [`scripts/DEPLOYMENT.md`](scripts/DEPLOYMENT.md) — Community-Scripts submission, `systemd`, `fail2ban`, reverse proxies & cross-compilation
- [`config.example.toml`](config.example.toml), [`llms.txt`](llms.txt), [`llms-full.txt`](llms-full.txt), and live `GET /api/openapi.json` — Configuration template, curated & consolidated LLM docs, and OpenAPI 3.1 schema

---

## License

Released under the **MIT License** — see [`LICENSE`](LICENSE).
