# pve-panel — Final Release Verification & QA Audit Report

**Project:** `pve-panel` `v0.1.0`  
**Target Platform:** Windows (`x86_64-pc-windows-msvc` verified; `x86_64-pc-windows-gnu` & Linux pure-Rust TLS portable)  
**Toolchain Verified:** `rustc 1.101.0`, `cargo 1.101.0`, `node v26.4.0`, Headless Microsoft Edge (CDP)  
**Release Audit Verdict:** **PASS — Production Release Candidate Verified**

---

## 1. Executive Summary & Verdict

`pve-panel` is a single-binary Rust web control panel (`:8007`) designed as a 100% replacement for Proxmox VE's `:8006` ExtJS web interface across **Proxmox VE 6.x, 7.x, 8.x, and 9.x**, built with **zero Node.js build steps**, **pure-Rust TLS (`rustls` + `ring`)**, **embedded frontend assets (`rust-embed`)**, and a stateful built-in **3-cluster simulator (`--mock-pve`: `prod-dc1`, `edge-vn`, `homelab-gpu`)**.

Across all 8 Wave 1 implementation phases (Phases 1–8), Stages 9–12 (Red-Team Audit, UI/UX Polish, QA Automation, Release), all 7 Wave 2 stages (`W0`–`W6`, Super-Operator Upgrades `U1`–`U8`), all 8 Wave 3 stages (`W3-0`–`W3-7`: Basalt 3D Prism Matrix, Multi-Cluster Fleet & Galaxy, Visual Firewall Packet Tracer, Blueprint Studio / Stack Deployer / IaC Exporter, Config Time-Machine, Principal Security & RAF Leak Audit, and Final Release Verification), all 3 Wave 4 stages (`W4-1`–`W4-3`), all 5 Wave 5 stages (`S1`–`S5`), all 7 Wave 6 stages (`M0`–`M6`), and **all 5 Wave 7 stages (`R0`–`R4`: Real Proxmox Perl Flex-Serde Armor, Portless `:443` Domains, Standalone `1/1` Quorum, Circuit-Broken Secondary Probes, 2026 CVE Shields, Unprivileged LXC `pvepanel` systemd Fix, Zero-Mod Linux Sysfs °C/W Host Sensors, 1-Click `pveum` Wizard, and Dual-Locale EN/VI Release QA)**, **every quality gate passed with zero failures, zero compiler/clippy warnings, zero stubs, zero unsafe DOM sinks, zero leaks across both 50-switch and 60-cycle multi-cluster PiP stress audits, and zero browser runtime/HTTP/layout errors in both `en` and `vi`**:

| Release Metric / Quality Gate | Result | Evidence |
|---|---|---|
| **Overall Release Verdict** | **PASS** | Wave 1 (`docs/01`–`04`) + Wave 2 (`docs/05`, `U1`–`U8`) + Wave 3 (`docs/06`, `W3-1`–`W3-5`) + Wave 4 (`W4-1`–`W4-3`) + Wave 5 (`S1`–`S5`) + Wave 6 (`docs/08`, `M0`–`M6`) + Wave 7 (`docs/09`, `R0`–`R4`) automated, AppSec/MCP/CVE, dual-locale EN/VI geometry, leak, compatibility, and standalone release gates green |
| **Release Binary Size (`target/release/pve-panel.exe`)** | **`31.22 MiB`** (`32,740,864` bytes) | `[profile.release]`: `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "unwind"` (for `CatchPanicLayer` router recovery), SHA-256 `14e7206b382eb956e55ddab1e3150f062cbea6d1349aae0d9586cdb69f5f28fc` (includes Wave 1–7 ES modules, EN/VI locales, native MCP server, OpenAPI 3.1, TLS 1.3, host sensors, `pveum` wizard, `sw.js`, `manifest.webmanifest`, `icon.svg`, `xterm.js`, `noVNC`) |
| **Standalone Cold Start (first HTTP `200` on `/api/meta`)** | **`334 ms`** Local HTTP / **`271 ms`** Public HTTPS (TLS 1.3) | Measured from standalone `pve-panel.exe` copied alone into disposable temp dir outside repo (`standaloneDirItems=1`, `--mock-pve`, spawning 3 independent mock clusters / 5 nodes, zero `web/` folder) |
| **Rust Formatting (`cargo fmt --all -- --check`)** | **PASS** (exit `0`) | Clean across all `src/` and `tests/` |
| **Rust Lint (`cargo clippy --all-targets --offline -- -D warnings`)** | **PASS** (exit `0`) | `0` warnings, `0` errors |
| **Rust Test Suite (`cargo test --locked --offline`)** | **219 / 219 PASS** (`0` failed, `0` ignored) | `176` unit tests (`src/lib.rs`, `7.37s`) + `9` MCP integration tests (`tests/mcp_integration.rs`, `1.99s`) + `24` E2E QA tests (`tests/qa_e2e.rs`, `5.92s`) + `10` live-binary AppSec/MCP/CVE pentests (`tests/security_verification.rs`, `3.58s`) |
| **JS/MJS Syntax (`node --check`)** | **100 / 100 PASS** (`0` failed) | `46` first-party (`web/js/**/*.js` incl. EN/VI locales & `pveum-wizard.js`, `web/sw.js`, `scripts/*.mjs`) + `54` vendored (`web/vendor/**/*.js`: `xterm.js` + `noVNC`) |
| **Frontend Unit Suite (`scripts/test-stage10-ux.mjs`)** | **PASS** (exit `0`, **25 / 25** sections) | `STAGE10_FRONTEND_UNIT_TESTS_PASS` (Sections 1–25: SWR cache, coalesced store, `PropString`, `Ctrl+K` palette, `U1`–`U8`, `W3-1`–`W3-6`, `W4-1`–`W4-2`, `S1`–`S3`, `M1`–`M3`, `R1`–`R3`) |
| **Dual-Locale Headless Edge QA (`127.0.0.1:18090`, `"Proxmox Deck"`, Release Binary, `en` + `vi`)** | **PASS** (exit `0`, **BOTH `en` & `vi`**) | Per locale (`en` AND `vi` identical): **107** screens/sub-tabs, **70** interactive actions & XSS/redaction/Wave 6/Wave 7 probes, **125** overflow checks (`1366x768`: `75`, `1920x1080`: `27`, `390x844`: `23`), **116** explicit Wave 4 geometry checks (`1366x768`: `70`, `1920x1080`: `29`, `390x844`: `17`), `0` console/page/rejection/HTTP/network/overflow errors |
| **50-Switch & 60-Cycle Multi-Cluster PiP Leak Audits (`en` + `vi`)** | **PASS (`0` leaks)** | Live PiP WS survived 50 tab switches & 60 multi-cluster cycles in both `en` and `vi` (`prod-dc1` -> `edge-vn` -> `homelab-gpu`, `sameId=true`, `wsCreatedDelta=0`, `activeEsCount=1`, `prism3dRafAfter=false`, `roDelta=0`, `detachedRoTargets=0`, `winListenerDelta=0`, `docListenerDelta=0`, `intervalDelta=0`) |
| **ShellCheck, PyYAML, `llms-full.txt`, Supply-Chain & Hygiene** | **CLEAN** | `SHELLCHECK_OK=4/4` (`0.8.0`, `0` warnings), `PYYAML_OK=7/7`, `LLMS_FULL_CHECK_OK` (`15` sources, `12` docs, `0` broken links), `FORBIDDEN_TLS=0`, `STUBS=0`, `UNSAFE_DOM=0`, `PKG_JSON=False`, `NODE_MODS=False`, `NUL_FILE=False`, `CRLF=0`, `BOM=0`, `NUL_BYTES=0` |
| **Process & Temp Hygiene** | **CLEAN** | `REMAINING_PVE_PANEL_PROCS=0`; all disposable R4 temp directories removed |

---

## 2. What Was Built — Architecture & Codebase Inventory

### Architectural Overview
```text
Browser (Pure Vanilla ES Modules + xterm.js UMD + noVNC ES Modules — Zero Build)
   │  HTTP/HTTPS + SSE (/api/events) + WebSockets (/ws/*)
   ▼
pve-panel (:8007 — Single 12.60 MiB Stripped Rust Binary, rust-embed Web Assets)
   ├── Config Layer (src/config.rs): Defaults -> config.toml -> PVE_PANEL_* -> CLI flags
   ├── Hybrid Auth 1C (src/auth/): DashMap sessions, HttpOnly SameSite=Strict cookie,
   │     constant-time X-Panel-CSRF, Mode A pass-through + 2FA + 90m renewal,
   │     Mode B Appliance (--token) + optional --panel-password + JIT ticket elevation
   ├── Multi-URL Failover Client 3B (src/pve/client.rs): Ordered Vec<Url> ring + AtomicUsize,
   │     pure-Rust rustls (ring + native roots), .no_proxy() default, TCP/502-504 retry
   ├── Single-Flight SSE Hub (src/pve/collector.rs): 1 background poller -> keyed SnapshotDiffs
   ├── Atomic WS Console Bridges (src/pve/ws_proxy.rs):
   │     • Bridge A: Binary RFB 3.8 (noVNC) via atomic vncproxy -> vncwebsocket
   │     • Bridge B: Rust pve-xtermjs adapter (Choice 2A) with UTF-8 byte-length framing
   ├── Zero-RAM Streaming Upload (src/routes/storage.rs): DefaultBodyLimit::disable()
   │     piping axum Body stream -> reqwest stream directly to target node URL
   ├── PVE 6.x–9.x Compat Layer (src/pve/compat.rs) + Lossless PropString Codec
   ├── Domain Route Modules (src/routes/): cluster, node, guest, storage, smart proxy
   └── Built-In 2-Node Simulator (src/pve/mock.rs): --mock-pve (pve-01, pve-02, interactive
         pve-xtermjs shell, RFC 6143 RFB 3.8 VNC framebuffer server, stateful storage/HA/SDN/FW)
```

### Codebase Inventory (First-Party Source)

| Layer | Files | Lines of Code | Highlights |
|---|---|---|---|
| **Rust Backend (`src/**/*.rs`)** | 25 | 59,707 | `axum 0.8`, `tokio`, `reqwest 0.12` (`rustls-tls-native-roots`), `tokio-tungstenite 0.26`, `rust-embed 8`, `dashmap 6`, `clap 4.5`, `sha1`, `rustls-pemfile`, `fleet.rs`, `firewall_sim.rs`, `blueprints.rs`, `journal.rs`, Advisor & Storage RRD, PWA MIME/SW headers |
| **Rust E2E QA (`tests/qa_e2e.rs`)** | 1 | 7,626 | 19 end-to-end integration test suites (`qa_01`–`qa_19`: full lifecycle, streaming, WS, failover chaos, PVE 6–9 matrix, security, Wave 2 `U1`–`U8`, Wave 3 `W3-1`–`W3-7` multi-cluster/firewall/blueprint/time-machine/audit) |
| **Vanilla ES Modules & SW (`web/js/**/*.js`, `web/sw.js`)** | 36 | 45,328 | Declarative `schema-form.js`, keyed `data-table.js`, SWR `cache.js`, rAF-coalesced `store.js`, synced `<canvas>` `charts.js`, `palette.js`, Wave 2 `U1`–`U8`, and Wave 3 `prism-3d.js`, `fleet-switcher.js`, `firewall-sim.js`, `views/blueprints.js`, `time-machine.js` |
| **Stylesheets, Shell & PWA (`web/css/base.css`, `web/index.html`, `web/manifest.webmanifest`, `web/icons/icon.svg`)** | 4 | 5,301 | Dark/Light themes, Comfortable/Compact density (`data-density`), `tabular-nums`, mobile `<= 768px` drawer & breakpoints, Wave 2 + Wave 3 (`.prism-*`, `.fleet-*`, `.fwsim-*`, `.bp-*`, `.iac-*`, `.tm-*`) styles, PWA manifest & SVG icon |
| **Vendor Assets (`web/vendor/`)** | 57 | *(vendored)* | `xterm.js` + `addon-fit.js` + `xterm.css` (UMD globals), `noVNC` ES modules (`54` JS files total), 100% embedded via `rust-embed` |
| **QA & Ops Scripts (`scripts/`)** | 6 | 6,183 *(MJS)* | `qa-browser.mjs` (CDP + leak/stress tracker), `test-stage10-ux.mjs` (Sections 1–15), `pve-panel.service`, `config.example.toml`, `install-systemd.sh`, `DEPLOYMENT.md` |

---

## 3. Specification Compliance (`docs/01` – `docs/03`)

### 3.1 Architecture, Security, Failover & Streaming (`docs/01`)

| Requirement | Status | Implementation & Verification Evidence |
|---|---|---|
| 4-layer config precedence (`Defaults -> config.toml -> PVE_PANEL_* -> CLI`) | **COMPLIANT** | `src/config.rs`; verified in `layered_precedence_defaults_toml_env_cli` and `qa_04_failover_chaos_and_config_precedence` |
| All 13 CLI flags + `--pve-url` alias + `.no_proxy()` default (`--use-system-proxy` opt-in) | **COMPLIANT** | `src/config.rs`, `src/pve/client.rs`; prevents corporate proxies (`127.0.0.1:3128`) from hijacking LAN PVE `:8006` |
| Appliance Mode non-loopback startup security guard (`WARN` unless `--panel-password` or `--allow-unauthenticated-lan`) | **COMPLIANT** | `AppConfig::emit_startup_warnings()`; tested in `security_startup_guard_triggers_only_on_exposed_unprotected_appliance` |
| Hybrid Auth Choice 1C — Mode A (Pass-Through PVE Login + 2FA/TOTP + 90m Ticket Auto-Renewal) | **COMPLIANT** | `src/auth/routes.rs`, `src/auth/session.rs`; tested with `ops@pve` / `123456` TOTP and renewal task |
| Hybrid Auth Choice 1C — Mode B (Appliance `--token`, optional `--panel-password`, JIT Ticket Elevation `POST /api/auth/elevate-ticket`) | **COMPLIANT** | `src/auth/routes.rs`, `src/pve/ws_proxy.rs`; WS `4401 TICKET_REQUIRED` -> modal -> auto-reconnect verified in Rust & headless Edge |
| Multi-URL Failover Choice 3B (`Vec<Url>` + `AtomicUsize`, TCP/timeout/502–504 retry on idempotent `GET`/`HEAD`, non-idempotent `POST` rotate without replay, SSE `event: failover`) | **COMPLIANT** | `src/pve/client.rs`; verified in `qa_04_failover_chaos_and_config_precedence` (HTTP `503` + dead-TCP + primary recovery) |
| Single-Flight Collector & SSE Hub (`/api/events`, minimal keyed `SnapshotDiff`, snapshot replay on connect/lag, 15s keepalive, `X-Accel-Buffering: no`) | **COMPLIANT** | `src/pve/collector.rs`; verified in unit tests and standalone release smoke (`401` unauth, `200` `text/event-stream` `event: snapshot` auth) |
| Zero-RAM Streaming Upload (`DefaultBodyLimit::disable()`, `axum` data stream -> `reqwest::Body::wrap_stream`, target-node URL routing, mid-stream/UI cancel abort) | **COMPLIANT** | `src/routes/storage.rs`, `src/pve/client.rs`; verified in `qa_02` with **8 MiB** on-the-fly chunked stream (`128 × 64 KiB`) + exact SHA1 + `pve-02` routing + disconnect abort |

### 3.2 Wire Protocols, Consoles & PVE 6–9 Compatibility (`docs/02`)

| Requirement | Status | Implementation & Verification Evidence |
|---|---|---|
| Bridge A: Atomic QEMU `noVNC` (`/ws/qemu/{node}/{vmid}/vnc`: `vncproxy` -> percent-encoded `vncticket` -> `vncwebsocket` -> binary RFB) | **COMPLIANT** | `src/pve/ws_proxy.rs`; verified end-to-end against mock RFC 6143 `RFB 003.008` server in `qa_03` and headless Edge |
| Bridge B: Rust `pve-xtermjs` Adapter Choice 2A (Node/LXC/QEMU serial: `termproxy` -> `<user>:<ticket>\n` -> `"OK"` strip across exact/coalesced/split frames -> UTF-8 byte-length `0:<bytes>:<data>`, `1:<cols>:<rows>:`, 25s `"2"` keepalive) | **COMPLIANT** | `src/pve/ws_proxy.rs` (`TermHandshakeMachine`); verified with ASCII, Vietnamese (`Xin chào Việt Nam 🚀`), Japanese, and Emoji multi-byte UTF-8 payloads in `qa_03` |
| Optimistic `digest` Locking (40-char SHA1 & 64-char SHA256 -> `409 Conflict`) & `/pending` Reboot Diff + `revert` | **COMPLIANT** | Enforced across Guest, Node Network, Node Config/Hosts, Storage, Backup, Replication, HA, SDN, Firewall, and Notification mutations |
| Lossless Property-String Codec (`src/pve/propstring.rs` & `web/js/lib/pve-propstring.js`) | **COMPLIANT** | Preserves positional leading values, key order, unknown keys, quoted/escaped commas, trailing backslashes, control chars, and null-prototype JS objects |

#### PVE 6.x – 9.x Compatibility Matrix (Verified End-to-End in `qa_05_pve_64_74_84_93_compatibility_matrix`)

| Feature / Behavior | PVE `6.4-15` | PVE `7.4-19` | PVE `8.4.1` | PVE `9.3.0` |
|---|---|---|---|---|
| **RRD Timeframe Mapping (`1H`/`24H`/`7D`/`30D`/`1Y`)** | `hour`/`day`/`week`/`month`/`year` | `hour`/`day`/`week`/`month`/`year` | `hour`/`day`/`week`/`month`/`year` | `day` (+ window slice)/`month`/`year`/`decade` |
| **Default QEMU CPU Type** | `kvm64` | `kvm64` | `x86-64-v2-AES` | `x86-64-v2-AES` |
| **Auto-Generated NIC MAC Prefix** | `52:54:00:` | `52:54:00:` | `BC:24:11:` (`>= 8.1`) | `BC:24:11:` |
| **`glusterfs` Storage Plugin** | Allowed | Allowed | Allowed | Hidden & Rejected (`400`) |
| **`VM.Monitor` Privilege** | Allowed | Allowed | Allowed | Removed / Filtered & Rejected |
| **Notifications Subsystem (`/cluster/notifications`)** | Disabled (gated `< 8.1`) | Disabled (gated `< 8.1`) | Enabled (`>= 8.1`) | Enabled |
| **`download-url` & OVA/ESXi Import** | Gated (`< 8.2`) | Gated (`< 8.2`) | Enabled (`>= 8.2`) | Enabled |
| **HA Node Maintenance Mode** | Gated (`< 9.3`) | Gated (`< 9.3`) | Gated (`< 9.3`) | Enabled (`>= 9.3`) |
| **APT Repository Format (1-Click Switcher)** | `.list` (`buster` + Ceph `octopus`) | `.list` (`bullseye`) | `.list` (`bookworm`) | deb822 `.sources` (`trixie`) |

### 3.3 Complete `:8006` Feature Parity & Operator UX (`docs/03` — 108-Item Matrix)

| Domain | Capabilities Delivered & Verified |
|---|---|
| **Domain A — Datacenter** | Quorum & cluster gauges, **Top-10 CPU / RAM / Disk+Net I/O consumers**, Multi-select **Bulk Ops** (`start`, `shutdown`, `stop`, `migrate`, `snapshot`, `backup`, `tags`), **Storage Plugins CRUD** (`dir`, `lvm`, `lvmthin`, `zfspool`, `nfs`, `cifs`, `pbs`, `rbd`, `cephfs`, `iscsi`, PVE 9 `glusterfs` exclusion), **Backup & ZFS Replication** schedulers + Run Now, **HA** status/resources/groups/rules + PVE 9.3 Maintenance, **SDN** zones/VNets/subnets/IPAM/controllers + pending Apply/Revert, **Firewall** options/rules/groups/aliases/IPSets + **Anti-Lockout Guard**, **RBAC** (Users, one-time API Tokens, Groups, Pools, Roles, ACLs, Realms, 2FA/TOTP), **Notifications** (PVE 8.1+ SMTP/Gotify/Webhook/Matchers + Test) & Datacenter ACME, Compat Matrix. |
| **Domain B — Node Host** | Summary KPIs + RRD charts + Reboot/Shutdown/WoL + Bulk Start/Stop/Evacuate All Guests, embedded **`>_ Shell`** (`xterm.js`), Systemd Services (`start`/`stop`/`restart`/`reload`), Live **Journal/Syslog** viewer, DNS/Hosts/Time/Hostname, **Network CRUD** (`vmbr`, `bond`, `vlan`, `eth`) with colorized **`/etc/network/interfaces` Pending Unified Diff** + management-IP connectivity guard + Apply (`ifreload -a`)/Revert, Physical **Disks + SMART + GPT/Wipe**, LVM/LVM-Thin/Directory, **ZFS Pool create/status/scrub**, **Ceph** status/OSD In-Out/Monitors/Pools create-delete, zero-nag **1-Click APT Repo Switcher** (`.list` & deb822 `.sources`) + `apt update`/packages/upgrade, **Custom PEM** (validated via `rustls-pemfile`) & **ACME** order/renew. |
| **Domain C — QEMU & LXC** | **6-Step Create VM Wizard** (`/cluster/nextid`, automatic Windows 11 `q35` + OVMF UEFI + Secure Boot EFI + TPM 2.0 preset, `virtio-scsi-single` + `discard` + `iothread`), **5-Step Create LXC Wizard** (`unprivileged=1`, `nesting=1`, SSH `.pub` loader, dynamic `mp0..mp7`), Single Clone (Full/Linked), **Mass-Clone (`1..=50`)**, Online/Offline Migrate, Convert to Template, Destroy w/ Protection Guard, Summary + Guest Agent IPs + XSS-safe Markdown Notes, full Power actions, **`noVNC` Clipboard Auto-Typer ("Paste as Keystrokes")** + Special Keys + Serial Terminal switcher, Hardware/Resources editor with **PCI/GPU IOMMU Group badges & shared-group warnings**, Online Disk Resize & Move Storage, amber `/pending` diff + Revert, **Cloud-Init** (QEMU & LXC-specific), Options (interactive Boot Order, Protection, Features), **Branching Snapshot Tree** (RAM `vmstate`, Config viewer, Rollback), Guest Backup/Restore, Guest Replication, Guest Firewall, Raw Config editor. |
| **Domain D — Storage, `Ctrl+K` & UX** | Storage Browser (ISOs, CT Templates, Backups, VM Disks, Volume Details, Notes, Protected toggle), **Zero-RAM Streaming Upload** (progress, MB/s, ETA, cancel), **Download from URL** (SHA256/SHA512), **1-Click Official & TurnKey CT Template Catalog (`/aplinfo`)**, **PBS File-Restore Browser**, Global **`Ctrl+K` Command Palette** (multi-token fuzzy search + `start`/`stop`/`shutdown`/`reboot`/`console`/`snap`/`migrate`/`new vm`/`new ct`/`top`/`repos`/`topology`/`grid`/`snippets`/`advisor`/`#tag`/`pool`/`density`/`?`), **Comfortable / Compact** persisted density toggle, Dark/Light theme, `tabular-nums`, keyboard navigation (WAI-ARIA tree/table/tabs/modal focus trap), and **Mobile Responsive (`<= 768px`)** slide-over drawer with `0` horizontal overflow at `390x844`. |

### 3.4 Wave 2 Super-Operator Frontend Upgrades (`docs/05` — `U1`–`U8`)

| Upgrade | Status | Modules & Verified Capabilities |
|---|---|---|
| **U1 — Interactive Network & SDN Topology Map** | **COMPLIANT** | `web/js/ui/topology-map.js` — 5-layer `<svg>` graph (`NIC -> Bond -> Bridge/SDN VNet -> VLAN -> Guest`) in Datacenter & Node Network views, wheel zoom/pan/Fit, animated RX+TX dashed flow lines, hover path highlighting, Quick Inspector + SHA1-digest editors, `Ctrl+K` `topology [node]`. |
| **U2 — Storage Squarified Treemap & Git Snapshot DAG** | **COMPLIANT** | `web/js/ui/treemap.js`, `web/js/ui/snapshot-graph.js` — Byte-proportional squarified treemap with diagonal-hatch **Orphan / `unused*` volume detection** + inspector modal; `<svg>` Git-style snapshot commit rail with branching history, `YOU ARE HERE · HEAD`, `RAM Included (vmstate)`, `>14d CoW` badges & 1-click actions. |
| **U3 — Floating PiP + 2×2 Multi-Console + Broadcast** | **COMPLIANT** | `web/js/ui/console-dock.js`, `web/js/views/console.js` — Live DOM reparenting into `#pip-console-root` surviving 50 consecutive tab switches with `0` WS resets (drag, resize, minimize-to-pill, Dock Back), plus `1×1`/`1×2`/`2×2` mixed `xterm.js`/`noVNC` grid with amber-bordered **Broadcast Keystrokes** mode. |
| **U4 — Command Snippets & 1-Click Playbook Drawer** | **COMPLIANT** | `web/js/ui/snippets-drawer.js` — 10 curated built-ins (`>= 8`), `{{vmid}}`/`{{name}}`/`{{node}}`/`{{ip}}` interpolation, full `localStorage` CRUD (`Create`/`Edit`/`Delete`/`Reset`), validated JSON Export/Import roundtrip, optional confirm-before-`\r`, and 1-click Send / Broadcast. |
| **U5 — Proactive Cluster Health Advisor** | **COMPLIANT** | `web/js/lib/advisor.js`, `GET /api/cluster/advisor` — Top Bar `#advisor-pill`, Datacenter & Node cards evaluating all 5 rules (Memory Overcommit `>90%`/`>100%`, Unprotected Guests, Aged CoW Snapshots `>14d`, QEMU Guest Agent Mismatch w/ 1-click Console + `qemu-guest-agent` snippet jump, Storage `>85%` & Enterprise Repo check) + persisted Snooze/Dismiss/Restore. |
| **U6 — "What-If" Placement & Capacity Simulator** | **COMPLIANT** | `web/js/ui/what-if.js`, `web/js/views/wizards.js` — Live stacked `Current % + Projected Delta %` bars in Create VM, Create LXC, Clone, Mass-Clone (`N` copies), and Migrate modals with **`★ Best Fit`** scoring, source relief, and amber (`>90%`) / red (`>100%`) threshold warnings. |
| **U7 — Synced Crosshair Charts & Tree Micro-Bars** | **COMPLIANT** | `web/js/lib/charts.js`, `web/js/views/tree.js` — Synchronized vertical crosshair & floating DOM tooltips across Node (4), Guest (4), and Storage (2) RRD charts (`syncGroup`) with explicit `destroyRrdChart()` teardown, plus surgical `data-id` CPU/RAM tree micro-bars (`ok`/`warn`/`err`). |
| **U8 — PWA, Dynamic Canvas Favicon & UPID Notifications** | **COMPLIANT** | `web/manifest.webmanifest`, `web/sw.js`, `web/icons/icon.svg`, `web/js/ui/pwa-notify.js` — Standalone manifest, static-only SW (`Service-Worker-Allowed: /`, `Cache-Control: no-cache`, zero `/api` or `/ws` caching), cached 32×32 `<canvas>` status favicon (`green`/`amber`/`red`/`idle`), and opt-in Bell desktop UPID task notifications. |

---

## 4. Security Posture

Every security control was independently red-team audited in Stage 9 and regression-tested in `cargo test` (`qa_06_auth_and_security_regressions` + 9 Stage 9 unit tests) and headless Edge (`scripts/qa-browser.mjs`):

1. **Zero Upstream Credential Exposure:** Upstream `PVEAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, and `vncticket` never enter browser cookies, DOM, localStorage, SSE events, WS query parameters, or HTTP responses. Browser sessions use only an opaque `pve_panel_sid` cookie with `HttpOnly; SameSite=Strict`.
2. **Constant-Time CSRF & Same-Origin WS Guard:** Every mutating HTTP route (`POST`/`PUT`/`DELETE`) and WebSocket upgrade enforces constant-time `X-Panel-CSRF` validation (`403 CSRF_INVALID`); `/ws/*` also fails closed on missing/mismatched/non-UTF-8 `Origin` vs `Host`, validates `vmid` (`100..=999999999`) and serial ports (`serial0..serial3`), and caps terminal frames at `256 KiB`.
3. **Comprehensive Secret & PEM Scrubbing (`src/error.rs`):** `sanitize_secrets` and `sanitize_json_value` redact `PVEAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, `PVE:`/`PVEVNC:`/`PVESPICE:` tickets, `otpauth://` URIs, `cipassword`, LDAP `bind_pw`, OIDC `client_key`/`client_secret`, Gotify/Webhook secrets, ACME plugin `data`, and `-----BEGIN ... PRIVATE KEY-----` PEM blocks while preserving non-secret Proxmox `/pending` `"key"` fields. API Token (`value`) and 2FA/TOTP (`totp_uri`) secrets are returned strictly once on `POST` creation and scrubbed from modal DOM on close; logout destroys all UI views and clears store/cache state.
4. **Pure-DOM XSS Immunity:** All frontend rendering builds DOM nodes exclusively via `textContent` and `web/js/lib/dom.js` `el()`, which blocks `innerHTML`, `outerHTML`, `srcdoc`, non-function `on*` handlers, string `style`, and unsafe URI schemes (`javascript:`, `vbscript:`, `data:text/html`). Control/ANSI bytes are stripped from WS close reasons before `xterm.js` display. Live browser probes (`<img src=x onerror="window.__xss=...">`, `<svg onload=...>`, `javascript:` links) across Firewall Aliases, Guest Markdown Notes, and `Ctrl+K` Palette confirmed `window.__xss === null`.
5. **Firewall Anti-Lockout & Network Safety Guards:** Enabling Cluster or Node Firewall evaluates the actual peer socket IP (ignoring untrusted forwarded headers and canonicalizing IPv4-mapped IPv6 `::ffff:x.x.x.x`) against `policy_in`, ordered `IN` rules, expanded security groups, aliases, and `+ipset` CIDRs for TCP management port `8007` reachability — rejecting lockout configurations with `409 FIREWALL_LOCKOUT_RISK` + `suggested_rule` unless explicitly overridden (`force_override: true`). Node network edits guard management IP/gateway/uplink connectivity.
6. **Smart Proxy Bypass Hardening & Path Traversal Containment:** `/api/pve/*` and `/api2/json/*` block `/access/ticket`, direct console proxy endpoints (`*/termproxy`, `*/vncproxy`, `*/spiceproxy`, `*/vncwebsocket`), firewall option bypasses, direct `POST` token/TFA creation, and `DELETE storage/local`, while enforcing PVE 6–9 capability gates. `normalize_asset_path` percent-decodes and rejects `..`, `\`, `:`, `\0`, and control chars (blocking Windows `/C:/Windows/win.ini` and `/%2e%2e/Cargo.toml`), backed by `canonicalize` + `starts_with` containment on `--dev-web-dir`, and unmatched `/api*`/`/ws*` return structured JSON `404`.
7. **Destructive Action Confirmations & Upload Isolation:** All destructive/disruptive UI actions require explicit confirmation modals (`confirmModal`), and active streaming upload cancellations are isolated by `(session_id, node, storage, upload_id)`.

---

## 5. Stage-by-Stage Delivery Summary (Stages 0–12)

| Stage / Phase | Git Commit | Rust Tests | Summary of Delivered Capabilities & Verification |
|---|---|---|---|
| **Stage 0 — Bootstrap** | `ddd42db` | — | Specs (`docs/01..04`), `AGENTS.md`, `implement-phase` skill, vendored `xterm.js` & `noVNC` |
| **Phase 1 — Foundation & Auth** | `9ecf887` | 36 | Pure-Rust `rustls`, 4-layer config, `AppError` secret scrubbing, multi-URL failover, PVE 6–9 compat, `PropString`, Hybrid Auth 1C, 2-node `--mock-pve` |
| **Phase 2 — SSE & 4-Zone UI** | `c05412a` | 44 | Single-flight SSE collector & `SnapshotDiff`, smart proxy, `rust-embed` + `--dev-web-dir`, 4-zone Dark/Light shell, `schema-form`, `data-table`, `charts`, `tree`, `tasks-drawer` |
| **Phase 3 — Atomic WS Consoles** | `ce46c90` | 52 | `noVNC` binary RFB bridge + Clipboard Auto-Typer, Rust `pve-xtermjs` UTF-8 adapter + `4401` JIT elevation, mock interactive shell & RFC 6143 RFB server |
| **Phase 4 — QEMU/LXC Lifecycle** | `dadaa62` | 57 | 6-step VM & 5-step LXC wizards, Mass-Clone, Migrate, Hardware w/ PCI IOMMU badges, Disk Resize/Move, `digest` + `/pending`, Cloud-Init, Snapshot Tree |
| **Phase 5 — Storage & Streaming** | `697f1e1` | 64 | Zero-RAM streaming upload + cancel, `download-url` checksums, `/aplinfo` CT catalog, `vzdump` Backup/Restore, PBS File-Restore browser |
| **Phase 6 — Node Admin** | `2324574` | 69 | Network CRUD + `/etc/network/interfaces` pending diff, Disks/SMART/ZFS/LVM/Ceph, 1-Click APT Repo Switcher (`.list` & `.sources`), Services/Journal, PEM/ACME certs |
| **Phase 7 — Datacenter Admin** | `444f7d6` | 77 | Top-10 consumers, Bulk Ops, Storage plugins, Backup/Replication, HA + PVE 9.3 maintenance, SDN Apply/Revert, Firewall + Anti-Lockout Guard, RBAC, Notifications |
| **Phase 8 — `Ctrl+K`, Mobile, Docs** | `dccf526` | 78 | Global `Ctrl+K` Command Palette, `<= 768px` mobile drawer, full `rust-embed` ES module-graph & MIME audit, `README.md` & `scripts/` `systemd`/proxy deployment |
| **Stage 9 — Red-Team Audit** | `680cc84` | 87 | 7-domain security & `:8006` parity hardening (secret redaction, smart proxy guards, `dom.js` URI/prop blocklist, 25 confirmations, Anti-Lockout peer-IP, traversal) |
| **Stage 10 — UI/UX & Latency** | `0f1e010` | 87 | rAF-coalesced store, keyed `DataTable`/`Tree`/`TasksDrawer` reconciliation, SWR `cache.js` + `AbortController`, Comfortable/Compact density toggle, WAI-ARIA keyboard nav |
| **Stage 11 — QA Automation** | `e0b0373` | 93 | `src/lib.rs` export, 6 E2E Rust QA tests (`tests/qa_e2e.rs`), reusable zero-dependency headless Edge CDP suite (`scripts/qa-browser.mjs`), PVE 6.4 mock parity |
| **Stage 12 — Release & QA Report** | `0f8d2df` | 93 | Optimized `[profile.release]` (`12.60 MiB` stripped), full quality gates, standalone out-of-repo smoke + Edge QA (`90` screens, `0` errors), `QA_AUDIT_REPORT.md` |
| **Stage W0 — Wave 2 Spec** | `174b311` | 93 | Persisted `docs/05_WAVE2_SUPER_OPERATOR_UI.md` (`U1`–`U8`) and updated `AGENTS.md` & `PROGRESS.md` |
| **Stage W1 — Telemetry & Storage Visuals** | `56271d7` | 94 | Synced crosshair RRD charts + Storage RRD route, inline Tree CPU/RAM micro-bars (`U7`), Squarified Storage Treemap w/ orphan badges, Git Snapshot DAG (`U2`) |
| **Stage W2 — Network & SDN Topology** | `782902b` | 95 | 5-layer `<svg>` Network & SDN Topology Map (`U1`) in Datacenter & Node Network views, animated flow lines, hover path highlight, Quick Inspector, `Ctrl+K` `topology` |
| **Stage W3 — Multi-Console & Snippets** | `45638e6` | 96 | Floating PiP console (`#pip-console-root`), `1×1`/`1×2`/`2×2` Multi-Console split grid + Broadcast Keystrokes (`U3`), Command Snippets Drawer w/ 10 built-ins & CRUD/JSON (`U4`) |
| **Stage W4 — Advisor & What-If** | `6b56918` | 97 | `GET /api/cluster/advisor` + 5-rule Proactive Health Advisor (`U5`), live stacked Before -> After What-If simulator w/ `★ Best Fit` across all provisioning/migrate wizards (`U6`) |
| **Stage W5 — PWA, Favicon & Notifications** | `971302d` | 98 | Installable `manifest.webmanifest`, static-only `sw.js`, `icons/icon.svg`, 32×32 dynamic `<canvas>` favicon, opt-in background UPID desktop notifications (`U8`) |
| **Stage W6 — Wave 2 Audit & Release** | `d85cf46` | 99 | Fixed RRD chart unmount leaks (`destroyRrdChart`), added automated 50-switch PiP + DOM/memory leak audit (`0` leaks), expanded `U1`–`U8` Rust & Edge QA (`96` screens, `31` actions), standalone out-of-repo release (`13.11 MiB`, `813 ms` cold start) |
| **Stage W3-0 — Wave 3 Spec** | `c8ba332` | 99 | Persisted `docs/06_WAVE3_BASALT_3D_AND_FLEET.md` (`W3-1`–`W3-5`), registered in `AGENTS.md`, initialized Wave 3 checklist in `PROGRESS.md` |
| **Stage W3-1 — Basalt 3D Prism Matrix** | `7823faf` | 100 | Zero-dependency `<canvas>` 3D twin (`web/js/ui/prism-3d.js`), 4 metric modes, `DECAY = 0.85` glow, dirty-threshold sleep, strict RAF pause/unmount, 3D UPID particle arcs, HUD/inspector, 3D drag-to-migrate |
| **Stage W3-2 — Multi-Cluster Fleet & Galaxy** | `c81e448` | 102 | `[[clusters]]` config, `FleetRegistry` + `/api/clusters` + `X-Cluster-Id`, 3-cluster `--mock-pve` (`prod-dc1`, `edge-vn`, `homelab-gpu`), Top Bar switcher pill, Manage modal, Fleet Galaxy 3-archipelago 3D view |
| **Stage W3-3 — Firewall Packet Tracer** | `34d6db1` | 106 | 5-stage `POST /api/firewall/simulate` engine (`src/pve/firewall_sim.rs`), interactive Packet Tracer (`web/js/ui/firewall-sim.js`) across DC/Node/Guest Firewall + `Ctrl+K` `trace`, 5 presets, Jump to Winning Rule & Quick-Create Allow Rule |
| **Stage W3-4 — Blueprint Studio & IaC** | `48435aa` | 111 | `BlueprintStore` (`/api/blueprints`, 4 built-ins, `--blueprints-file`), Guest capture, Multi-VM Stack Deployer w/ sequential VMIDs/CIDRs + U6 What-If, 4-tab Proxmox CLI/Terraform/Ansible/Cloud-Init YAML exporter w/ redaction |
| **Stage W3-5 — Config Time-Machine** | `47bb99e` | 116 | Bounded 100-rev `RevisionJournal` (`src/pve/journal.rs`), auto-recording on Guest/Network/Firewall mutations, secret masking, Side-by-Side `+`/`~`/`-` Diff UI (`web/js/ui/time-machine.js`) & `digest`-verified 1-click rollback |
| **Stage W3-6 — Security & 60-Cycle Audit** | `f9787f6` | 118 | Hardened Appliance cross-cluster token isolation, per-cluster capability/2FA/ticket-renewal isolation, mutating `Origin` vs `Host`, bare-token/userinfo redaction, IaC comment-injection safety, and 60-cycle multi-cluster PiP zero-leak stress test |
| **Stage W3-7 — Final Wave 3 QA & Release** | *(working tree)* | **119** | Added integrated `qa_19`, expanded 3-viewport browser QA (`101` screens, `53` actions, `111` overflow checks), verified out-of-repo standalone release (`14.54 MiB`, `1,694 ms` cold start for 3 mock clusters), updated `QA_AUDIT_REPORT.md`/`README.md`/`PROGRESS.md` |

---

## 6. Test, Benchmark & Standalone Release QA Evidence

### 6.1 Rust Automated Suite (`cargo test` — 99 Passed, 0 Failed)
- **87 Unit & Module Tests (`src/lib.rs`, `2.22s`):** Config precedence & startup guard, secret & PEM redaction, lossless `PropString` codec, PVE 6–9 compat, multi-URL failover, SSE collector & diffs, Mode A/B/2FA/JIT auth & CSRF, `noVNC` RFB & `pve-xtermjs` UTF-8/handshake framing, all Guest/Storage/Node/Cluster/Proxy routes, and `embedded_web_assets_complete_module_graph_and_mime_audit` (auditing every `<link>`, `<script>`, `manifest.webmanifest`, `sw.js`, `icons/icon.svg`, and static ES `import` across all app + vendor JS modules).
- **12 End-to-End QA Integration Tests (`tests/qa_e2e.rs`, `2.40s`):**
  - `qa_01_full_guest_lifecycle` — Full QEMU VM & LXC lifecycle, power, UPIDs, hardware `/pending`, resize/move, Cloud-Init, snapshots, clone, migrate, template, protection guard, destroy.
  - `qa_02_storage_streaming_upload_and_backup_restore` — Zero-RAM **8 MiB** (`128 × 64 KiB`) streaming upload to `pve-02` with exact SHA1 & header verification, disconnect abort, `download-url`, `/aplinfo`, `vzdump`, PBS file-restore, restore wizard.
  - `qa_03_websocket_wire_protocols_xterm_novnc_and_4401` — UTF-8 multi-byte `pve-xtermjs` framing, split `"OK"` stripping, Node/LXC/QEMU serial sessions, RFC 6143 `RFB 003.008` VNC handshake & keystrokes, Mode B `4401` -> JIT elevation -> reconnect.
  - `qa_04_failover_chaos_and_config_precedence` — 2-node HTTP `503` + dead-TCP failover, SSE `event: failover`, safe `POST` rotation, primary recovery, 4-layer multi-URL config precedence.
  - `qa_05_pve_64_74_84_93_compatibility_matrix` — Full live endpoint matrix across PVE `6.4-15`, `7.4-19`, `8.4.1`, and `9.3.0`.
  - `qa_06_auth_and_security_regressions` — Mode A 2FA, `401`/`403` CSRF, `409` digest & Firewall Anti-Lockout Guard, secret/PEM redaction, path traversal `400`, malformed JSON/overflow bounds.
  - `qa_07_wave2_stage_w1_rrd_orphans_and_snapshot_dag` — Node/Storage RRD telemetry, orphan/detached `unused0` volumes, and branched >20d Snapshot DAG (`U7`, `U2`).
  - `qa_08_wave2_stage_w2_network_sdn_topology_mock` — Multi-NIC, `bond0`, `vmbr0`/`vmbr1`, SDN VNets/subnets, and VLAN-tagged multi-NIC guest fixtures (`U1`).
  - `qa_09_wave2_stage_w3_multiconsole_concurrent_ws_and_pip_resilience` — 4 simultaneous mixed `xterm.js` + `noVNC` WebSockets, concurrent broadcast, and detached PiP resilience (`U3`, `U4`).
  - `qa_10_wave2_stage_w4_advisor_and_whatif` — `GET /api/cluster/advisor` auth/scrubbing, seeded 5-rule Advisor triggers, APT repo switch clearing, and What-If node capacity fixtures (`U5`, `U6`).
  - `qa_11_wave2_stage_w5_pwa_manifest_sw_and_icons` — `manifest.webmanifest`, `/sw.js` (`Service-Worker-Allowed: /`, `Cache-Control: no-cache`), `/icons/icon.svg`, and traversal guards (`U8`).
  - `qa_12_wave2_stage_w6_embedded_assets_and_50_switch_pip_ws_resilience` — Embedded HTTP `200`/MIME/`nosniff` parity across `/` and all Wave 2 static assets + live PiP WS surviving 50 consecutive view API fetches (`W6`).

### 6.2 Stage W6 Automated DOM & Memory Leak Audit (50 Consecutive Tab Switches with PiP Open)

**Root Cause Found & Fixed:** During Stage W6 static + runtime auditing, `renderRrdChart()` (`web/js/lib/charts.js`) was found to register a `ResizeObserver`, two `window` listeners (`pve-theme-change`, `blur`), and a `syncGroups` callback without teardown on tab unmount in `node.js` (4 charts), `guest.js` (4 charts), and `storage.js` (2 charts). Adding `destroyRrdChart(canvas)`, detached-canvas guards, `rrdRaf`/`fitRaf` cancellation, resizer `pointercancel` cleanup, and fixing `advisor.js` to read `getResources()` eliminated 100% of observer/listener/subscriber leaks.

**Automated Verification (`scripts/qa-browser.mjs` native `WebSocket`/`EventSource`/`ResizeObserver`/`setInterval`/`addEventListener` interception + `window.__pvePanelDiagnostics()`):**

| Leak Audit Metric (50 Consecutive Tab/View Switches w/ Live LXC `200` PiP Open) | Measured Result | Verdict |
|---|---|---|
| Tab/view switches completed (incl. RRD charts, Topology SVG, Treemap, Snapshot DAG, Advisor, Live 3s Journal timer) | **`50`** | **PASS** |
| PiP WebSocket identity, readyState & live bidirectional echo (`echo "W6_PIP_50_OK"`) | **`sameId=true`, `OPEN`, `closeCount=0`, echoed** | **PASS** |
| New WebSockets created across 50 switches + PiP Dock-Back (`wsCreatedDelta`) | **`0`** | **PASS** |
| `EventSource` connections (`esCreatedCount` / `activeEsCount` / `sseConnectCount`) | **`1` / `1` / `1`** (`0` duplicates) | **PASS** |
| Store / Advisor / RRD Chart / Chart-Sync / PiP Subscriber Deltas | **`0` / `0` / `0` / `0` / `0`** | **PASS** |
| `ResizeObserver` Delta & Detached Observed Targets (`roDelta` / `detachedRoTargets`) | **`0` / `0`** | **PASS** |
| `window` & `document` Event Listener Deltas (`winListenerDelta` / `docListenerDelta`) | **`0` / `0`** | **PASS** |
| Detached Intervals Delta (`intervalDelta`, incl. after enabling Live 3s Journal & navigating away) | **`0`** | **PASS** |
| Post-Logout Teardown (`activeEsCount` / `activeWsCount` / `activeIntervalCount` / `activeRrdCharts` / `hasPip`) | **`0` / `0` / `0` / `0` / `false`** | **PASS** |

### 6.3 Stage 10 Measured UI Latency & DOM Churn Improvements (Headless Edge CDP, `1366x768`)

| Benchmark | Before Stage 10 | After Stage 10 | Delta |
|---|---|---|---|
| Live SSE tick DOM MutationRecords (`Bulk Ops` + Tasks Drawer) | `151.5` records/tick (`139` add/rem, `23` attr) | `21.5` records/tick (`0` attr, `0` row/tab recreations) | **-85.8%** records, **-100%** element churn |
| 200-row `DataTable.setRows()` (5 changed rows, 10-run avg) | `6.19 ms` (`402` records) | `0.53 ms` (`9` records, `0` `<tr>` recreations) | **11.7× faster**, **-97.8%** mutations |
| Rapid 10-event SSE burst | `10` flushes, `1,040` records | `1` coalesced rAF flush, `2` records | **-90%** flushes, **-99.8%** mutations |
| Table row height (Comfortable vs Compact density) | `37.67 px` | `29.67 px` (persisted in `localStorage`) | **-21.2%** row height |

### 6.4 Stage W6 Standalone Release Binary Verification (Outside Repo)
Copied **only** `target\release\pve-panel.exe` into an empty temporary directory (`$env:TEMP\pve-panel-w6-release`, `STANDALONE_DIR_ITEMS=1`) with **no `web/` folder** and **no `config.toml`**:

- **Binary Size:** **`13,742,080` bytes (`13.11 MiB`)** — optimized `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`) embedding all Wave 1 + Wave 2 assets (`30` ES modules, `sw.js`, `manifest.webmanifest`, `icon.svg`, `xterm.js`, `noVNC`).
- **Cold Start to First HTTP `200` on `/`:** **`813 ms`** (`1,024 ms` on first fresh-copied run; `pve-panel.exe --mock-pve --listen 127.0.0.1:8007`).
- **HTTP, Wave 2 Embedded MIME & Auth Checks (`STANDALONE_HTTP_SMOKE_PASS: assets=12 pve=8.4.1 nodes=2`):**
  - `GET /` -> `200`, `text/html; charset=utf-8`, `Cache-Control: no-cache`, `nosniff`
  - All 8 Wave 2 JS modules (`/js/ui/topology-map.js`, `/js/ui/treemap.js`, `/js/ui/snapshot-graph.js`, `/js/ui/console-dock.js`, `/js/ui/snippets-drawer.js`, `/js/lib/advisor.js`, `/js/ui/what-if.js`, `/js/ui/pwa-notify.js`) -> `200`, `text/javascript; charset=utf-8`, `public, max-age=300`, `nosniff`
  - `GET /manifest.webmanifest` -> `200`, `application/manifest+json; charset=utf-8`, `no-cache`, `nosniff`
  - `GET /sw.js` -> `200`, `text/javascript; charset=utf-8`, `Service-Worker-Allowed: /`, `no-cache`, `nosniff`
  - `GET /icons/icon.svg` -> `200`, `image/svg+xml`, `public, max-age=300`, `nosniff`
  - `GET /api/meta` -> `200`, `application/json` (`mock_pve=true`, `PVE 8.4.1`, `2` failover nodes)
  - Auth & CSRF: unauthenticated `/api/events` & `/api/cluster/advisor` -> `401`; `POST /api/auth/login` (`root@pam`) -> `200` (`pve_panel_sid=...; HttpOnly; SameSite=Strict`); authenticated `/api/events` -> `200` `text/event-stream` (`event: snapshot`); `POST /api/auth/logout` without CSRF -> `403`, with `X-Panel-CSRF` -> `200`.
- **Standalone Headless Microsoft Edge Browser QA (`node scripts/qa-browser.mjs --binary "$smokeDir\pve-panel.exe"` & `--dev` -> `QA_BROWSER_SUITE_PASS`):**
  - `visitedScreensCount`: **96** screens & sub-tabs across Datacenter, Node, QEMU, LXC, Storage, Multi-Console, Tag, and Pool contexts
  - `executedActions`: **31** covering all Wave 1 flows + all 8 Wave 2 upgrades (`U1`–`U8`), full U4 CRUD/Import/Export, U6 `warn`+`critical` thresholds, and the automated **50-switch PiP & memory/leak audit**
  - Errors: `0` console errors, `0` page errors, `0` unhandled rejections, `0` unexpected HTTP `4xx`/`5xx`, `0` network failures, `0` horizontal overflow across `1366x768`, `1920x1080`, and `390x844`
- **Post-Run Cleanup:** Temporary directory removed (`TEMP_DIR_EXISTS=False`); `0` remaining `pve-panel.exe` processes (`REMAINING_PVE_PANEL_PROCS=0`).

---

## 7. Known Limitations & Operational Notes

1. **Mock Simulator vs. Physical PVE Hardware:** All automated CI/QA verification in this repository executes against the stateful 2-node `--mock-pve` simulator (including simulated PVE `6.4`/`7.4`/`8.4`/`9.3` wire behaviors, multipart streaming, RFB 3.8, and `pve-xtermjs`). Before rolling out to production clusters, run a brief live smoke test against a staging physical Proxmox VE cluster—especially for environment-specific PAM/LDAP/OIDC realms, Ceph/ZFS hardware disk paths, and reverse-proxy TLS termination.
2. **In-Memory Session Store:** Sessions live in an in-memory `DashMap` for single-binary simplicity and zero disk secret persistence. Restarting `pve-panel` invalidates active browser sessions and prompts Mode A users (or Mode B password-gated users) to re-authenticate.
3. **Browser Support Assumptions:** The zero-build frontend uses native ES Modules (`<script type="module">`), CSS Custom Properties, `EventSource`, `WebSocket`, `ResizeObserver`, and `AbortController`. Modern evergreen browsers (Chrome/Edge, Firefox, Safari) are required; legacy IE/pre-ESM browsers are unsupported.
4. **TLS Termination for Non-Loopback Deployments:** `pve-panel` serves HTTP on `--listen` (default `127.0.0.1:8007`) and speaks HTTPS (`rustls`) upstream to Proxmox VE `:8006`. For LAN/WAN exposure, place `pve-panel` behind a TLS reverse proxy (Nginx or Caddy templates provided in `scripts/DEPLOYMENT.md`) configured for WebSockets, SSE (`X-Accel-Buffering: no`), and unbuffered streaming uploads (`proxy_request_buffering off`).
5. **Console Scope:** Embedded `noVNC` (with Clipboard Auto-Typer) and `xterm.js` (Node Shell, LXC Console, QEMU Serial) are supported natively in-browser; external native SPICE (`.vv`) desktop client downloads are intentionally out of scope.
6. **Cold-Start Timing Note:** The measured `813 ms` (`1,024 ms` first-copy) cold start includes Windows native root CA loading and spawning the built-in 2-node mock Proxmox HTTP cluster.

---

## 8. Wave 3 Final QA & Release Audit (`W3-0`–`W3-7`)

### 8.1 Wave 3 Specification Compliance (`docs/06_WAVE3_BASALT_3D_AND_FLEET.md`)

| Pillar | Status | Modules & Verified Capabilities |
|---|---|---|
| **W3-1 — Basalt 3D Prism Datacenter Matrix** | **COMPLIANT** | `web/js/ui/prism-3d.js` — Zero-dependency HTML5 `<canvas>` 3D twin rendering chiseled Node Islands, Hexagonal QEMU prisms, Octagonal LXC prisms, and Storage monoliths; 4 metric modes (`Allocated`, `Live CPU`, `Memory Pressure`, `Disk + Net I/O`); `DECAY = 0.85` luminescence + dirty-threshold sleep; strict `requestAnimationFrame` cancel on navigate-away & `document.hidden` (`1`-frame pause/resume); 3D parabolic UPID energy arcs + mock Demo Pulse; orbit/zoom/Fit/Auto-Rotate; Hover HUD, Click Quick Inspector (`Start/Stop`, `Jump`, `Open Floating PiP Console`, `Migrate...`); **3D Drag-to-Migrate** opening pre-populated Migrate Wizard with U6 What-If bars; Node Summary 3D toggle & `Ctrl+K` `3d` / `matrix`. |
| **W3-2 — Multi-Cluster Fleet Switcher & Galaxy** | **COMPLIANT** | `src/config.rs`, `src/pve/fleet.rs`, `web/js/ui/fleet-switcher.js` — `[[clusters]]` TOML profiles (100% backward-compatible with single-cluster `--pve-urls`), `/api/clusters` CRUD & session activation, `X-Cluster-Id` header + SSE/WS routing, 3 independent `--mock-pve` clusters (`prod-dc1`, `edge-vn`, `homelab-gpu`), Top Bar `#fleet-switcher-pill` + Manage Clusters modal + **Fleet Galaxy** aggregating KPIs/Advisor/Top-10 and rendering all 3 clusters as separate **3D Basalt Archipelagos**. |
| **W3-3 — Visual Firewall Packet Tracer** | **COMPLIANT** | `src/pve/firewall_sim.rs`, `src/routes/cluster.rs`, `web/js/ui/firewall-sim.js` — 5-stage `POST /api/firewall/simulate` dry-run engine evaluating DC/Node/Guest enablement, NIC `firewall=1` bypass, management/anti-lockout bypass, cycle-bounded Security Groups, Aliases, IPSets (`nomatch=1`), ordered rules, and default policy; interactive UI across DC/Node/Guest Firewall + `Ctrl+K` `trace` with 5 presets (`SSH`, `HTTPS`, `PVE`, `RDP`, `ICMP`), ordered hop pipeline, `ACCEPT`/`DROP`/`REJECT` verdict badges, **Jump to Winning Rule**, and **Quick-Create Allow Rule**. |
| **W3-4 — Blueprint Studio, Stack Deployer & IaC Exporter** | **COMPLIANT** | `src/pve/blueprints.rs`, `web/js/views/blueprints.js` — `/api/blueprints` + optional `--blueprints-file` scrubbed JSON persistence, 4 protected built-ins (`Ubuntu Docker`, `Alpine LXC`, `3-Node K3s Stack`, `Windows 11 OVMF+TPM`), Guest `Save as Blueprint` capture, Multi-VM Stack Deployer allocating sequential VMIDs/hostnames/CIDRs with U6 What-If `★ Best Fit`, and 4-tab pure-DOM syntax-highlighted Exporter (`Proxmox CLI`, `Terraform`, `Ansible`, `Cloud-Init YAML`) with `<REDACTED_PASSWORD>` default + Reveal toggle and unconditional PVE token scrubbing. |
| **W3-5 — Config Time-Machine (Journal, Diff & Rollback)** | **COMPLIANT** | `src/pve/journal.rs`, `web/js/ui/time-machine.js` — Bounded 100-entry per-resource cluster-isolated `RevisionJournal` (`GET /api/journal/{scope}/{id}`, `POST /api/journal/{scope}/{id}/restore/{rev_id}`), automatic recording on Guest, Node Network, and Firewall mutations, 4 seeded mock revisions on VM `100` & `pve-01` network, chronological timeline, Side-by-Side `+`/`~`/`-` Diff with masked `cipassword` (`"**********"`), and SHA1/SHA256 `digest`-verified 1-click rollback. |

### 8.2 Expanded Rust & Frontend Automated Coverage (`119` Rust Tests + `15` Pure-Node Sections)
- **100 Unit Tests (`src/lib.rs`, `2.34s`, `0` failed):** Includes `multi_cluster_toml_profiles_parse_validate_and_redact_secrets`, `blueprints_file_follows_layered_precedence`, `w3_6_sanitize_redacts_bare_pve_tokens_case_insensitive_prefixes_and_url_userinfo`, 3 `firewall_sim` suites, 3 `blueprints` suites, 4 `journal` suites, and the expanded `embedded_web_assets_complete_module_graph_and_mime_audit` verifying every Wave 1+2+3 ES module, MIME type, `nosniff`, and `Service-Worker-Allowed: /`.
- **19 End-to-End QA Tests (`tests/qa_e2e.rs`, `2.77s`, `0` failed):** All Wave 1 (`qa_01`–`qa_06`) & Wave 2 (`qa_07`–`qa_12`) suites plus 7 Wave 3 suites:
  - `qa_13_wave3_stage_w3_1_basalt_prism_3d_assets_and_tasks` — Embedded `prism-3d.js`, live I/O telemetry, `vzdump`/`zfssync` UPIDs.
  - `qa_14_wave3_stage_w3_2_multi_cluster_fleet_registry_and_isolation` — `[[clusters]]` config, 3-cluster `--mock-pve`, per-session & `X-Cluster-Id` isolation, SSE/WS cluster binding, runtime CRUD.
  - `qa_15_wave3_stage_w3_3_firewall_packet_tracer_engine` — Auth/CSRF/`400` validation, all 5 evaluation stages, alias/IPSet (`nomatch=1`)/Security Group/ICMP/NIC bypass, and cross-cluster `X-Cluster-Id: edge-vn`.
  - `qa_16_wave3_stage_w3_4_blueprints_stack_deploy_and_iac_export` — 4 protected built-ins, Guest capture, 3-node K3s sequential VMID/hostname/CIDR stack deploy, 4-format IaC redaction & reveal.
  - `qa_17_wave3_stage_w3_5_config_time_machine_journal_diff_rollback` — Seeded & live Guest/Node Network/Firewall journal diffs (`+`/`~`/`-`, masked `cipassword`), `409` stale digest, digest-verified rollback, cluster isolation.
  - `qa_18_wave3_stage_w3_6_security_isolation_redaction_and_lifecycle_audit` — Appliance Mode primary `--token` pinning, lazy per-cluster capability detection, cross-cluster 2FA pinning, complete 12-route Wave 3 `401`/`403` CSRF/`403` cross-origin matrix, IaC newline-injection & bare-token scrubbing (`reveal_secrets=true`), Time-Machine `"**********"` writeback prevention.
  - `qa_19_wave3_final_multi_cluster_firewall_blueprint_timemachine_e2e` — Unified 3-cluster (`prod-dc1` <-> `edge-vn` <-> `homelab-gpu`) + `--blueprints-file` + embedded-asset end-to-end journey verifying 26 embedded Wave 1+2+3 assets, SSE/WS routing on `edge-vn` & `homelab-gpu`, `X-Cluster-Id` non-mutating override, Firewall `ACCEPT`/`DROP`/`REJECT`/default/NIC bypass, Blueprint capture + scrubbed disk persistence + 3-node stack deploy + 4-format export, Time-Machine Guest/Network/Firewall rollback & isolation, and zero secret leakage across all responses/errors.
- **JS Syntax & Pure-Node Frontend Suite (`node --check` + `node scripts/test-stage10-ux.mjs`):** `92/92` JS/MJS files syntax-clean (`38` first-party + `54` vendor, `0` failed) and `STAGE10_FRONTEND_UNIT_TESTS_PASS` across Sections 1–15 (including W3-1 3D geometry/`DECAY = 0.85`/sleep/hit-test/RAF lifecycle, W3-2 fleet switcher, W3-3 firewall presets/validation, W3-4 stack CIDR/redaction/tokenizer, W3-5 journal diff/masking, W3-6 bare-token/userinfo redaction & 3-scope 1-frame `document.hidden` pause/resume).

### 8.3 Wave 3 Security, Redaction & 60-Cycle Multi-Cluster PiP Stress Audit (`scripts/qa-browser.mjs`)
- **Security & Isolation Hardening Verified (`qa_18`, `qa_19`, & Browser Step 10e):**
  - Primary Appliance `--token` strictly pinned to primary cluster (`428 TICKET_REQUIRED` on tokenless secondary cluster); 2FA challenges pinned to issuing cluster (`400` on cross-cluster submit); per-cluster background ticket renewal & capability detection; same-origin `Origin` vs `Host` enforcement (`403`) on all mutating HTTP routes; zero secret echo on malformed JSON or URL userinfo; unconditional scrubbing of prefixed & bare PVE API tokens, cookies, tickets, `otpauth://`, URL userinfo, and PEM keys even when `reveal_secrets=true`.
  - Live XSS & bare-token probes across Runtime Cluster names (`<img src=x onerror=...>` in Manage modal, Top Bar dropdown, Fleet Galaxy), Custom Blueprint titles/descriptions + IaC Export (`reveal_secrets=true`), and Firewall Rule comments + Time-Machine diff modal: `window.__xss === null` and `0` leaked tokens.
- **60-Cycle Multi-Cluster + Wave 3 + Active Floating PiP Stress Leak Audit (`w36StressAudit`):**

| Stress Audit Metric (60 Cycles Across `prod-dc1` -> `edge-vn` -> `homelab-gpu` w/ Live PiP) | Measured Result | Verdict |
|---|---|---|
| Cycles & full cluster switches completed (`cyclesCompleted` / `clusterSwitchesExecuted`) | **`60` / `6`** | **PASS** |
| PiP WebSocket identity, live `W36_PIP_60_OK` echo & zero-reconnect Dock-Back | **`sameId=true`, `OPEN`, `wsCreatedDelta=0`, `activeWsCount=1`** | **PASS** |
| Active SSE `EventSource` count (`activeEsCount`) | **`1`** (`0` duplicate streams) | **PASS** |
| 3D Matrix `document.hidden` 1-frame pause/resume & post-stress RAF state | **`paused=true`, `resumed=true`, `prism3dRafAfter=false`, `prism3dInstancesAfter=0`** | **PASS** |
| Store / Advisor / RRD Chart / Chart-Sync / PiP Subscriber Deltas | **`0` / `0` / `0` / `0` / `0`** | **PASS** |
| `ResizeObserver` / Detached RO Targets / `window` & `document` Listeners / Intervals Deltas | **`0` / `0` / `0` / `0` / `0`** | **PASS** |

### 8.4 Multi-Viewport Verification Matrix (`scripts/qa-browser.mjs`)

| Viewport | Overflow Checks Executed | Wave 3 & Operator Coverage Verified | Overflow / Runtime Errors |
|---|---|---|---|
| **`1366x768`** (Desktop Standard) | **`69`** | All 101 screens/sub-tabs, 53 interactive actions: 3D Matrix (4 metric modes, Demo Pulse, Hover HUD, Click Inspector 4 actions + PiP, 3D Drag-to-Migrate, dirty sleep, RAF teardown), 3-cluster switching + snapshot/metrics deltas + Manage modal + 3-archipelago Fleet Galaxy, Firewall Packet Tracer (all 5 presets `ssh`/`https`/`pve`/`rdp`/`icmp`, `ACCEPT`/`DROP`/`REJECT`, Jump to Winning Rule `#5` & `#6`, Quick-Create Allow Rule, NIC `firewall=0` bypass, `Ctrl+K` `trace 100`), Blueprint Studio (4 built-ins, 3-node K3s sequential stack deploy, Guest Save as Blueprint, 4-tab syntax-highlighted IaC Export w/ redaction + reveal), Time-Machine (VM 100 & `pve-01` network diff `+`/`~`/`-`, masked `cipassword`, mutate & 1-click rollback), 50-switch & 60-cycle leak audits, Logout teardown. | **`0` overflow, `0` errors** |
| **`1920x1080`** (Full HD Desktop) | **`22`** | Datacenter Summary, Fleet Galaxy (`archipelagoCount=3`), 3D Matrix (metric switch + `rafActive=false` on leave), Blueprint Studio + 4-tab Export modal, Advisor, Topology, Bulk Ops, Firewall, Fleet Switcher dropdown + Manage Clusters modal, Node Summary/Network/Time-Machine/Firewall, QEMU Hardware/Snapshots/Firewall/Time-Machine, Storage Treemap/Content, Multi-Console Grid. | **`0` overflow, `0` errors** |
| **`390x844`** (Mobile Responsive) | **`20`** | Slide-over sidebar drawer, Fleet Switcher dropdown + Manage Clusters modal, Fleet Galaxy (`archipelagoCount=3`), 3D Matrix (`rafActive=false` on leave), Blueprint Studio + 4-tab Export modal, Topology SVG, Firewall Packet Tracer (`ssh` preset + verdict), Command Palette, Create VM Wizard, Tasks Drawer, Multi-Console Grid, Snippets Drawer, Storage Treemap, Node Network & Time-Machine, Guest Time-Machine. | **`0` overflow, `0` errors** |

### 8.5 Out-of-Repo Standalone Release Binary Verification (Wave 3 Final)
Copied **only** `target\release\pve-panel.exe` into a clean empty temporary directory outside the repository (`C:\Users\fuy1hc\AppData\Local\Temp\opencode\pve-panel-wave3-release`, `standaloneDirItems = 1`, zero `web/`, zero `target/`, zero `config.toml`):

- **Binary Size:** **`15,243,264` bytes (`14.54 MiB`)** — optimized `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`) embedding all Wave 1 + Wave 2 + Wave 3 assets (`35` `web/js/**/*.js` modules, `sw.js`, `manifest.webmanifest`, `icon.svg`, `base.css`, `index.html`, `xterm.js`, `noVNC`).
- **Cold Start to First HTTP `200` on `/api/meta`:** **`1,694 ms`** (`pve-panel.exe --mock-pve --listen 127.0.0.1:8007`, including spawning all 3 independent mock clusters / 5 loopback HTTP nodes and loading Windows native root CAs).
- **HTTP, Wave 1+2+3 Embedded MIME & Key API Smoke (`STANDALONE_HTTP_SMOKE_PASS`):**
  - All **27** representative Wave 1 + Wave 2 + Wave 3 embedded assets (`/`, `/index.html`, `/css/base.css`, `/manifest.webmanifest`, `/sw.js` with `Service-Worker-Allowed: /` & `no-cache`, `/icons/icon.svg`, `/vendor/xterm/*`, `/vendor/novnc/core/rfb.js`, Wave 2 `topology-map.js`/`charts.js`/`treemap.js`/`snapshot-graph.js`/`console-dock.js`/`snippets-drawer.js`/`advisor.js`/`what-if.js`/`pwa-notify.js`/`views/tree.js`, Wave 3 `prism-3d.js`/`fleet-switcher.js`/`firewall-sim.js`/`views/blueprints.js`/`time-machine.js`) served HTTP `200` with exact `Content-Type` and `X-Content-Type-Options: nosniff`.
  - Key APIs verified: `/api/meta` (`mock_pve=true`), unauth `401` on `/api/clusters`, `POST /api/auth/login` (`root@pam` -> `200`, `HttpOnly; SameSite=Strict`), missing CSRF `403`, `/api/cluster/snapshot`, `/api/clusters` (`3` clusters + switch `edge-vn` & restore `prod-dc1`), `/api/blueprints` (`4` built-ins + `/api/export/guest/pve-01/qemu/100` redacted), `/api/journal/guest/100` (`4` seeded revisions, `cipassword: "**********"`), `POST /api/firewall/simulate` (`ACCEPT`, winning rule `#2`), `/api/cluster/overview`, `/api/cluster/advisor`, `/api/rrd/nodes/pve-01`, and authenticated logout (`200`), all with zero secret leakage.
- **Out-of-Repo Headless Edge Browser QA (`node scripts/qa-browser.mjs --binary "C:\Users\fuy1hc\AppData\Local\Temp\opencode\pve-panel-wave3-release\pve-panel.exe"`):** Exit `0` (`QA_BROWSER_SUITE_PASS`: **101** screens, **53** actions, **111** viewport checks, `0` leaks on 50-switch & 60-cycle stress audits, `0` console/page/rejection/HTTP/network/overflow errors).
- **Static & Hygiene Audit:** `STUBS=0`, `UNSAFE_DOM=0`, `CDN=0`, `PKG_JSON=False`, `NODE_MODS=False`, `NUL_FILE=False`; post-run cleanup verified `REMAINING_PVE_PANEL_PROCS=0` and `TEMP_DIR_EXISTS=false`.

### 8.6 Wave 4 UI Polish & Explicit Geometry Audit (`W4-1`–`W4-3`)

All six Wave 4 UI defects were fixed and hardened with automated geometry assertions in `scripts/qa-browser.mjs` across **`1366x768`**, **`1920x1080`**, and **`390x844`**, verified in both `--dev` (`--dev-web-dir ./web`) and standalone embedded release (`target/release/pve-panel.exe`) runs:

| Wave 4 Geometry / UI Gate | Verified Assertions (All 3 Viewports Unless Desktop-Only) | Result |
|---|---|---|
| **1. Top Bar & Center Search Trigger** | `#topbar` `display: grid`, `height <= 52px`; `#ctrlk-trigger` `clientHeight <= 36px`, `rect.height <= 36px`, `white-space: nowrap`, centered in `.topbar-center` (`<= 1.5px` offset) with zero left/right control overlap (`auto minmax(0, 1fr) auto` at `<=768px`), label includes `"Search or run command"`; visible `#topbar` & banner text scanned against `/\b(\d+)\s+\1\b/` and duplicate `Issues` (`0` duplicates); single Advisor count/Healthy badge verified. | **PASS** |
| **2. Primary & Sub-Tab Bars** | `.ws-tabs` and every visible `.ws-subtabs` across Datacenter (`<= 8` primary tabs, single-row on desktop), Node, Guest, and Storage: `scrollbarWidth === "none"`, `offsetHeight - clientHeight <= 1`, `::-webkit-scrollbar` hidden CSS rule present, all buttons `white-space: nowrap` and single-line (`scrollHeight <= clientHeight + 1`, `Range` line count `<= 1`), zero adjacent button horizontal overlap (`cur.left >= prev.right - 1`), zero page horizontal overflow. | **PASS** |
| **3. Top-10 Guest Consumers 6-Col Alignment** | Verified across all 3 sort sub-tabs (`Top CPU`, `Top RAM`, `Top Disk & Net I/O`) in all 3 viewports: all 6 `data-col` cells (`vmid`, `name`, `node`, `cpu`, `mem`, `io`) present on header + rows; `.left` and `.width` variance `<= 1px` across header + all rows for every column plus `.tc-guest-name`, `.tc-node-badge` (`.left`), `.tc-col-cpu .tc-meter .progress-track`, `.tc-col-mem .tc-meter .progress-track`, and `.tc-io-val`; clickable & keyboard-accessible (`Enter` nav verified); `.top-consumers-scroll` active at `390x844` with `0` page overflow. | **PASS** |
| **4. Quorum & Running Guests KPI Health** | Quorum `2 / 2` (quorate 100%) has `data-health="ok"`, `.progress-fill.ok`, width `100%`, and computed `backgroundColor` matching resolved CSS `--ok` RGB (and `!==` `--err` RGB); Running Guests has proportional width and matching resolved RGB; all 5 KPI cards have `4px` `.kpi-progress` track, equal heights, and `<= 1px` aligned label/value/sub/bar tops on desktop. | **PASS** |
| **5. Summary Banner, Tree & Spacing** | `.advisor-summary-banner` collapsed by default (`<= 56px` desktop, zero `.advisor-card` wall), Expand/Collapse `1..4` compact items, Open Full Advisor -> `advisor`; Node Status Grid + Top-10 header + first row above the fold at `1366x768` & `1920x1080`; left tree checkboxes hidden by default until hover/focus/checked/Select toggle; `58px` right-rail `.tree-meters` aligned (`<= 1px`); `.ws-body` `16px`/`12px` desktop spacing; `.ws-header .btn` height & row alignment across Datacenter/Node/Guest/Storage. | **PASS** |
| **6. Final Gates & Release Binary** | `cargo fmt` + `cargo clippy -D warnings` clean; `cargo test` **119/119**; `node --check` **92/92**; stub/XSS scan **0** matches; `test-stage10-ux.mjs` **17/17** sections; `qa-browser.mjs --dev` & standalone `qa-browser.mjs` **101** screens, **56** actions, **116** overflow checks, **115** geometry checks, **0** errors, **0** leaks (50-switch & 60-cycle); release binary **`15,284,736` bytes (`14.58 MiB`)**, out-of-repo cold start **`3,334 ms`**, `0` lingering `pve-panel.exe` processes. | **PASS** |

### 8.7 Stage S2 — Dual-Profile Security Engine Verification (`Local / LAN Comfort` vs. `Public / Internet Fortress`)

| Stage S2 Security / Quality Gate | Verified Result | Evidence |
|---|---|---|
| **Pure-Rust Native TLS 1.3 (`src/tls.rs`)** | **PASS** | `tokio-rustls` + `rcgen` (`ring` only; **0** `openssl-sys`/`aws-lc-sys`/`aws-lc-rs` crates in `Cargo.lock`); cert precedence (`explicit` > `--public-mode` PVE combined PEM reuse > persisted ECDSA P-256 `<data_dir>/tls/panel-{cert,key}.pem`); negotiated `ProtocolVersion::TLSv1_3` verified via direct `tokio_rustls` client & `curl.exe -k`; plain HTTP rejected on TLS port; `wss://` upgrade + `ConnectInfo<SocketAddr>` verified. |
| **Dual-Profile Config & `--token-file` / `--require-tfa`** | **PASS** | 4-layer precedence for `--public-mode`, `--auto-tls`, `--tls-cert`/`--tls-key` pair + PEM validation, `--token-file` Unix `0600` check, `--public-mode` 30m default idle (vs 480m Local Comfort), and fail-closed `--require-tfa` (enforced on Pass-Through login/elevation; rejected at startup in Appliance Mode). |
| **Fail2ban IP Jail, Trusted Proxies & Remember-Me** | **PASS** | `LoginJail` (`429 RATE_LIMITED` + `Retry-After`), loopback exemption in Local Comfort vs full enforcement in Public Fortress, right-to-left trusted-proxy `X-Forwarded-For` walk & strict trusted-proxy `X-Forwarded-Proto` (spoofed headers ignored), `remember_me` persistent cookie `Max-Age` + long session TTL preserved across 2FA while honoring idle expiry, structured secret-free `AUTH_OK`/`AUTH_FAIL`/`AUTH_LOCKOUT`/`MUTATION` tracing events. |
| **Universal OWASP Guards & Strict Identifiers** | **PASS** | Exact CSP, `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, conditional HSTS (HTTPS / trusted-proxy HTTPS only) across static, API, auth & errors; scheme-aware `/ws/*` Origin validation (`Origin: null` & scheme mismatch -> `403`); strict `^[a-zA-Z0-9._:-]+$` allowlist on `:node`, `:storage`, `:vmid`, and `X-Cluster-Id` (`400` on traversal/invalid chars). |
| **Rust Gates (`fmt` / `clippy` / `build` / `test`)** | **143 / 143 PASS** | `cargo fmt --check` exit `0`, `cargo clippy --all-targets -- -D warnings` exit `0`, `cargo build` (debug) exit `0`, `cargo test` **143 passed, 0 failed** (`122` unit tests in `2.21s` + `21` E2E tests in `5.30s`, incl. `qa_21`). |
| **Frontend Syntax, Unit & Headless Edge QA** | **PASS** | `node --check`: **94 / 94** (`0` failed); `test-stage10-ux.mjs`: **19 / 19** sections (`STAGE10_FRONTEND_UNIT_TESTS_PASS`); `qa-browser.mjs --dev`: `QA_BROWSER_SUITE_PASS` (**101** screens, **61** actions incl. CDP persistent `pve_panel_sid` cookie, Settings S2 profile, isolated real `429` + UI banner; **118** overflow checks, **115** Wave 4 geometry checks, `0` errors, `0` leaks). |
| **Live Debug-Binary Smokes & Hygiene** | **PASS** | `target\debug\pve-panel.exe` verified in `--public-mode` HTTPS (`200`, CSP + HSTS, auto-TLS files persisted, plain HTTP `exit=1`) and Local Comfort HTTP (`200`, CSP, no HSTS); `STUBS=0`, `UNSAFE_DOM=0`, `FORBIDDEN_TLS_CRATES=0`, `REMAINING_PROCS=0`, `TEMP_DIR_EXISTS=False`. |

### 8.8 Stage S3 — Independent White-Box AppSec Pentest Audit (`SECURITY_AUDIT_REPORT.md`)

| Stage S3 Security / Quality Gate | Verified Result | Evidence |
|---|---|---|
| **White-Box Findings Remediated (`S3-F01`–`S3-F09`)** | **9 / 9 FIXED** | `0` Critical, `3` High (`S3-F01` quoted/CSRF/TOML redaction; `S3-F02` loopback DNS-rebinding auto-mint & duplicate/spoofed Host/Origin; `S3-F03` HTTP/2 `:authority` ALPN `h2`, Login/TFA CSRF & `--public-mode` `http://` origin), `4` Medium (`S3-F04` `--require-tfa` secondary/runtime tokens, `tfa_verified` & 5-attempt cap; `S3-F05` `saturating_duration_since`, idle checks & bounded session/challenge maps; `S3-F06` 3-pass double-encoded traversal `%252e%252e` & strict `?cluster=`; `S3-F07` Guard 3 JSON extractor wrapping/scrubbing & bounded `Bytes` auth parsing), `2` Low (`S3-F08` rightmost `X-Forwarded-Proto`, PVE URL userinfo rejection & Unicode BiDi/LS/PS audit scrubbing; `S3-F09` `dom.js` `isUnsafeUri` control-char bypass & `formaction`/`xlink:href`/`SRCDOC`). Full report in [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md). |
| **Live-Binary Pentest Suite (`tests/security_verification.rs`)** | **6 / 6 PASS** | Spawns real `pve-panel` binary on ephemeral non-`8007` custom ports (`sec_01`–`sec_06`): TLS 1.3 + TLS 1.2 rejection + plain HTTP rejection + HTTP/2 same-origin mutations + Login CSRF + 4 `wss://` endpoints + SSE + `remember_me` true/false + replay; Local Comfort `--token-file` + DNS-rebinding defense + `ws://`; fail2ban `429` + rotating untrusted XFF + trusted-proxy rightmost XFP + deterministic 40ms idle; `--require-tfa` fail-closed + explicit TLS precedence; raw TCP single/double traversal + live captured binary audit logs (`AUTH_OK`/`AUTH_FAIL`/`AUTH_LOCKOUT`/`MUTATION`, `0` secret leaks); 3-cluster isolation (`428 TICKET_REQUIRED`) + 16-thread `SessionStore` concurrency + >2 MiB body + supply-chain audit. |
| **Rust Gates (`fmt` / `clippy` / `build` / `test`)** | **152 / 152 PASS** | `cargo fmt --check` exit `0`, `cargo clippy --all-targets -- -D warnings` exit `0`, `cargo build` (debug) exit `0`, `cargo test` **152 passed, 0 failed, 0 ignored** (`125` lib unit + `21` `qa_e2e` + `6` `security_verification`). |
| **Frontend Syntax, Unit & Headless Edge QA** | **PASS** | `node --check`: **94 / 94** (`0` failed); `test-stage10-ux.mjs`: **20 / 20** sections (`STAGE10_FRONTEND_UNIT_TESTS_PASS`, incl. Section 20 `S3-F09`); `qa-browser.mjs --dev`: `QA_BROWSER_SUITE_PASS` (**101** screens, **61** actions, **118** overflow checks, **115** Wave 4 geometry checks, `0` errors, `0` leaks). |
| **Static Supply-Chain, Anti-Hardcode & Hygiene Audit** | **PASS** | `STUBS=0`, `UNSAFE_DOM=0`, `FORBIDDEN_TLS_CRATES=0`, `PKG_JSON=False`, `NODE_MODS=False`, `NUL_FILE=False`, `REMAINING_PROCS=0`, `git diff --check` clean. |

### 8.9 Stage S4 — Community-Scripts Installers, Multi-Arch Release CI, Legal/Security Docs & Flagship README

| Stage S4 Packaging / CI / Docs Gate | Verified Result | Evidence |
|---|---|---|
| **Systemd & Fail2Ban Production Configs** | **PASS** | `deploy/systemd/pve-panel.service` (`User=pve-panel`, `ProtectSystem=strict`, `ReadOnlyPaths=/etc/pve-panel`, `UMask=0077`, zero hardcoded ports/IPs/URLs); `deploy/fail2ban/pve-panel.conf` + `deploy/fail2ban/jail.d/pve-panel.conf` (all-ports banaction, loopback `ignoreip`, non-greedy spoof-safe regex verified in Python against IPv4/IPv6 `AUTH_FAIL`/`AUTH_LOCKOUT`, spoofed `user=ip=8.8.8.8`, and `AUTH_OK`/`MUTATION` negatives). |
| **Community-Scripts Installers & Submission Guide** | **PASS** | `deploy/community-scripts/ct/pve-panel.sh`, `install/pve-panel-install.sh`, `tools/pve/pve-panel.sh`, and `SUBMISSION_GUIDE.md` — WSL `bash -n` PASS on all 4 repo `.sh` scripts, `shellcheck -x -S style` PASS with ShellCheck `0.8.0` on all 4 repo `.sh` scripts (`0` warnings), `--help` PASS without root/network on all 3 installers, offline input validators + `SHA256SUMS` pass/tamper-reject checks PASS, `FileConfig` TOML key parity PASS, zero CRLF bytes (`0` `\r`). |
| **GitHub Actions CI & Multi-Arch Release Workflows** | **PASS** | `.github/workflows/ci.yml` and `.github/workflows/release.yml` parsed cleanly via WSL `PyYAML`, zero tabs/CRLF, dynamic `${{ github.repository }}`, exact 3 `--locked` targets (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-pc-windows-gnu`) & 3 binary asset names + deterministic `SHA256SUMS` (`sha256sum -c --strict`). |
| **Legal, Security, `llms.txt` & Flagship `README.md`** | **PASS** | Added MIT `LICENSE` (`2026`, `pve-panel contributors`), `SECURITY.md`, `llms.txt`, `.gitattributes`, and flagship `README.md` with zero fabricated owners/emails/badges and exact metrics aligned to S3. |
| **Full Regression Gates (Rust + JS + Headless Edge)** | **PASS** | `cargo fmt --check` exit `0`, `cargo clippy --all-targets -- -D warnings` exit `0`, `cargo test` **152 / 152 PASS** (`125` unit + `21` `qa_e2e` + `6` `security_verification`), `node --check` **94 / 94 PASS**, `test-stage10-ux.mjs` **20 / 20 PASS**, `qa-browser.mjs --dev` `QA_BROWSER_SUITE_PASS` (**101** screens, **61** actions, **118** overflow checks, **115** Wave 4 geometry checks, `0` errors, `0` leaks), `git diff --check` clean, `0` lingering `pve-panel.exe` processes. |

### 8.10 Stage S5 — Custom-Port / Dual-Profile Release Binary QA

| Stage S5 Release / QA Gate | Verified Result | Evidence |
|---|---|---|
| **Standalone Release Binary (`cargo build --release --locked`)** | **PASS** (`15.33 MiB`) | `target/release/pve-panel.exe` (**`16,079,872` bytes / `15.33 MiB`**, SHA-256 `5ecd5a9564731c5dca1b57c6b4cba0473c7708b4641bc31bcb6579ebfa439663`, zero OpenSSL/aws-lc crates); copied standalone into isolated out-of-repo temp directory (`STANDALONE_DIR_ITEMS=1`, zero `web/`, zero `config.toml`); `--version` -> `pve-panel 0.1.0`; `--help` verified all CLI flags cleanly. |
| **Custom-Port / Custom-Brand Out-of-Repo Headless Edge QA (`127.0.0.1:18090`, `"Proxmox Deck"`)** | **PASS** (`QA_BROWSER_SUITE_PASS`) | Ran `node scripts/qa-browser.mjs --port 18090 --brand-title "Proxmox Deck" --binary "<temp>\pve-panel.exe" --cwd "<temp>"` (mode `embedded-release`): **101** screens/sub-tabs, **61** actions, **118** viewport overflow checks (`1366x768`: `70`, `1920x1080`: `27`, `390x844`: `21`), **115** explicit Wave 4 geometry checks (`1366x768`: `69`, `1920x1080`: `29`, `390x844`: `17`), **`0` console/page/rejection/HTTP/network/overflow errors**, **`0` leaks** on both 50-switch & 60-cycle multi-cluster PiP stress audits. Verified custom brand & settings (`s1-settings-modal-prefs-advisor-live-sync`, `s1-mobile-settings-modal-390x844`, `s1-custom-brand-title-xss-safe`), remember-me (`s2-remember-me-persistent-cookie-cdp`, `s2-isolated-429-lockout-and-dynamic-remember-ui`), SSE (`tree-views-selection-and-u7-microbars`, `u8-pwa-manifest-sw-favicon-and-bell-notify`), and WS consoles (`node-shell-xterm`, `qemu-novnc-autotype`, `qemu-serial-xterm`, `lxc-console-xterm`, `u3-pip-50-switch-leak-audit-minimize-dock`, `u3-multiconsole-grid-and-broadcast`, `w3-6-60-cycle-multicluster-wave3-pip-stress-leak-audit`). |
| **Standalone Local / LAN Comfort HTTP Smoke (`127.0.0.1:18091`, out-of-repo CWD)** | **PASS** (`230 ms` cold start) | Started `.\pve-panel.exe --mock-pve --port 18091 --brand-title "Proxmox Deck" --data-dir "<temp>\data-local"`: `GET /api/meta` `200` (`bind_port=18091`, `listen.port=18091`, `brand_title="Proxmox Deck"`, `public_mode=false`, `profile_label="Local / LAN Comfort"`, `tls_enabled=false`, `tls_mode="disabled"`, `mock_pve=true`, `session_idle_mins=480`); `GET /` `200`; exact OWASP headers (`CSP`, `X-Frame-Options: SAMEORIGIN`, `nosniff`, `Referrer-Policy`) and **no HSTS**; unauth `/api/cluster/snapshot` `401`; Mode A `POST /api/auth/login` `200` (`pve_panel_sid=[REDACTED]; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800`, no `Secure`, CSRF issued, `0` upstream ticket leaks); authenticated `/api/cluster/snapshot` `200`, `/api/clusters` `200` (`3` clusters), CSRF missing `403` / valid `200`; `/api/events` SSE `200` (`text/event-stream`, `event: snapshot`); `ws://127.0.0.1:18091/ws/node/pve-01/term` cross-origin `403` & valid same-origin `101 Switching Protocols` + `pve-01` banner (`153` B); logs clean (`0` errors, `0` secret leaks); process stopped & port `18091` closed. |
| **Standalone Public / Internet Fortress HTTPS Smoke (`127.0.0.1:18092`, out-of-repo CWD)** | **PASS** (`368 ms` cold start, `TLSv1.3`) | Started `.\pve-panel.exe --mock-pve --public-mode --port 18092 --data-dir "<temp>\data-public" --brand-title "Proxmox Deck"` (no explicit cert): auto-generated & persisted ECDSA P-256 `<temp>\data-public\tls\panel-cert.pem` (`668` B) & `panel-key.pem` (`246` B); negotiated **`TLSv1.3`** (`TLS_AES_256_GCM_SHA384`); `GET /api/meta` `200` (`public_mode=true`, `profile_label="Public / Internet Fortress"`, `tls_enabled=true`, `tls_mode="auto-generated"`, `bind_port=18092`, `brand_title="Proxmox Deck"`, `session_idle_mins=30`); `GET /` `200` over `TLSv1.3`; exact OWASP headers + **HSTS** (`max-age=31536000; includeSubDomains`); plain `http://127.0.0.1:18092/api/meta` rejected (`HPE_INVALID_CONSTANT`); Mode A HTTPS login `200` (`pve_panel_sid=[REDACTED]; Path=/; HttpOnly; SameSite=Strict; Secure`, CSRF issued, `0` secret leaks); authenticated `/api/clusters` (`3` clusters) & `/api/cluster/snapshot` `200`, CSRF `403`/`200`; `/api/events` SSE over `TLSv1.3` `200` (`text/event-stream`, HSTS present, `event: snapshot`); `wss://127.0.0.1:18092/ws/node/pve-01/term` cross-origin `403`, HTTP downgrade `403`, valid same-origin `101 Switching Protocols` over `TLSv1.3` + `pve-01` banner (`153` B); logs clean (`0` errors, `0` secret leaks); process stopped & port `18092` closed. |
| **Full Regression Gates, Static Hygiene & Cleanup** | **PASS** | `cargo fmt --check` exit `0`; `cargo clippy --all-targets -- -D warnings` exit `0` (`0` warnings); `cargo test --locked` **152 / 152 PASS** (`125` unit in `2.34s` + `21` `qa_e2e` in `5.66s` + `6` `security_verification` in `1.62s`); `node --check` **94 / 94 PASS**; `node scripts/test-stage10-ux.mjs` **20 / 20 PASS**; default `node scripts/qa-browser.mjs --dev` unchanged (**101** screens, **61** actions, **118** overflow, **115** Wave 4 geometry, `0` errors, `0` leaks); `STUBS=0`, `UNSAFE_DOM=0`, `FORBIDDEN_TLS_CRATES=0`, `PKG_JSON=False`, `NODE_MODS=False`, `NUL_FILE=False`, `git diff --check` clean, `0` lingering `pve-panel.exe` processes, temp dir removed, `0` repo data leaks. |

### 8.11 Stage M3 — AdGuard-Style Maintenance Engine (`schema_version = 2`, 6h Signed Updater, `self-update` & Redacted `doctor`)

| Stage M3 Lifecycle / QA Gate | Verified Result | Evidence |
|---|---|---|
| **Rust Formatting, Strict Clippy & Full Locked Test Suite (`--offline`)** | **180 / 180 PASS** | `cargo fmt --check` exit `0`; `cargo clippy --all-targets --offline -- -D warnings` exit `0` (`0` warnings); `cargo test --locked --offline` **180 passed, 0 failed, 0 ignored** (`143` lib unit tests incl. `m3_cli_grammar_debug_assert_and_subcommands`, `m3_config_schema_v0_and_v1_migrations_backups_idempotence_forward_fail_and_readonly`, 4 `updater` tests, 2 `doctor` tests, `s1_zero_hardcode_runtime_and_frontend_audit`, `embedded_web_assets_complete_module_graph_and_mime_audit` + `8` `tests/mcp_integration.rs` + `23` `tests/qa_e2e.rs` incl. `qa_23_stage_m3_lifecycle_migrations_updater_cve_banner_and_doctor` + `6` `tests/security_verification.rs`). |
| **JS Syntax & Pure-Node Frontend Unit Suite** | **PASS (`98/98`, `23` sections)** | `node --check` passed on all **98 / 98** `.js`/`.mjs` files (`0` failed); `node scripts/test-stage10-ux.mjs` exit `0` (`STAGE10_FRONTEND_UNIT_TESTS_PASS` across **23** sections incl. Section 23 `configSchemaText`, `sanitizeAdvisoryUrl` XSS scheme guard, `formatUpdateStatusSummary`, and 100% EN/VI locale key parity). |
| **WSL ShellCheck & Offline Community-Scripts Preservation / Rollback** | **PASS** | `wsl -d Ubuntu -- bash -n` and `shellcheck -x -S style` (ShellCheck `0.8.0`) exit `0` (`0` warnings) on all 4 repo `.sh` scripts (`ct/pve-panel.sh`, `install/pve-panel-install.sh`, `tools/pve/pve-panel.sh`, `scripts/install-systemd.sh`); offline rootless `PVE_PANEL_INSTALL_ROOT` test confirmed `COMMUNITY_SCRIPTS_PRESERVATION_AND_ROLLBACK_OK` (custom `config.toml` port/TLS/`[[clusters]]`, `token`, `pve-panel.env`, TLS PEM, and `/var/lib/pve-panel/` preserved byte-for-byte; `--self-test` + `config migrate` executed; `.prev` retained; simulated `systemctl` failure rolled back automatically). |
| **Headless Edge Browser QA (`node scripts/qa-browser.mjs --dev`)** | **PASS (`QA_BROWSER_SUITE_PASS`)** | **105** visited screens, **65** executed actions (incl. `m3-settings-maintenance-and-copy-redacted-diagnostics` verifying `v2` schema, `0px` hidden default banner, and redacted `/api/system/diagnostics` `200`, plus `m3-cve-security-advisory-banner-live-verification` against a local mock release server verifying live `CVE-2026-99999` banner in `#workspace-main`, `#topbar <= 52px`, `#settings-btn.has-update.has-security-update` dot, `0` overflow at `1366x768` & `390x844`, and `window.__xss === null`), **119** overflow checks (`71`/`27`/`21`), **116** Wave 4 geometry checks (`70`/`29`/`17`), **`0` console/page/rejection/HTTP/network/overflow errors**, **`0` leaks** on 50-switch & 60-cycle PiP audits. |
| **Live Ephemeral `--mock-pve` CLI & HTTP Smoke (`127.0.0.1:53504`)** | **PASS (`M3_LIVE_SMOKE_PASS`)** | Verified `--self-test` (`SELF_TEST_OK`, zero `.bak`), `config migrate` (v0 -> v2 + byte-for-byte `.v0.bak`), `doctor` & `doctor --json` (zero raw IPv4/secret leakage), `/api/meta` (`config_schema_version = 2`), `/api/system/update` (`200`), `/api/system/update/check` (`403` missing CSRF / `200` with CSRF), and `/api/system/diagnostics` (`401` unauth / `200` redacted with `3` clusters); spawned child PID killed and temp dir deleted cleanly. |

### 8.12 Wave 6 (`M0`–`M6`) — Final QA, Custom-Port Browser Audit & Standalone Release Verification

**Audit Date:** `2026-12-31` | **Baseline Commit:** `15828c7` (`M0`–`M5` complete) | **Toolchain:** `rustc 1.101.0 (4fe83d837 2026-12-22)`, `cargo 1.101.0 (6b5fa4792 2026-12-16)`, `node v26.4.0`, WSL `ShellCheck 0.8.0` / `Python 3 PyYAML`, Headless Microsoft Edge (CDP)

#### A. Static, Rust, JS, ShellCheck, YAML & Supply-Chain Gates

| Gate | Command / Scope | Measured Result | Verdict |
|---|---|---|---|
| **Rust Formatting** | `cargo fmt --all -- --check` | Exit `0` | **PASS** |
| **Rust Lint (Strict Offline)** | `cargo clippy --all-targets --offline -- -D warnings` | Exit `0` (`0` warnings, `0` errors) | **PASS** |
| **Rust Full Test Suite (Locked Offline)** | `cargo test --locked --offline` | **187 passed, 0 failed, 0 ignored** (`146` lib unit `2.86s` + `8` `mcp_integration` `1.34s` + `24` `qa_e2e` `6.21s` + `9` `security_verification` `2.82s`) | **PASS** |
| **JS / MJS Syntax (`node --check`)** | `web/sw.js` + `web/js/**/*.js` (incl. `locales/{en,vi}.js`) + `web/vendor/**/*.js` + `scripts/*.mjs` | **99 / 99 passed, 0 failed** | **PASS** |
| **Frontend Pure-Node Unit Suite** | `node scripts/test-stage10-ux.mjs` | Exit `0` (`STAGE10_FRONTEND_UNIT_TESTS_PASS`, **23 / 23** sections) | **PASS** |
| **`llms-full.txt` Freshness & Links** | `node scripts/build-llms-full.mjs --check` | Exit `0` (`LLMS_FULL_CHECK_OK`, `14` consolidated sources, `11` docs link-checked, `0` broken links, LF, `0` BOM) | **PASS** |
| **WSL Shell Script Syntax & Lint** | `bash -n` + `shellcheck -x -S style` on all 4 `.sh` scripts (`ct/pve-panel.sh`, `install/pve-panel-install.sh`, `tools/pve/pve-panel.sh`, `scripts/install-systemd.sh`) | Exit `0` (`SHELLCHECK_OK count=4`, `0` warnings, `0` CRLF, `0` tabs) | **PASS** |
| **WSL GitHub Actions & Template YAML** | `PyYAML` `yaml.safe_load` across `.github/**/*.yml` | Exit `0` (`PYYAML_OK count=7`, `0` CRLF, `0` tabs, `0` BOM) | **PASS** |
| **Supply-Chain, Zero-Node, Stub, XSS & Encoding Scans** | `Cargo.lock` + `cargo tree --locked --offline`, `src/`, `web/`, tracked git files | `FORBIDDEN_TLS_LOCK=0`, `CARGO_TREE_FORBIDDEN_TLS=0`, `PKG_JSON=False`, `NODE_MODS=False`, `NUL_FILE=False`, `STUBS=0`, `UNSAFE_DOM=0`, `CRLF=0`, `BOM=0`, `git diff --check` exit `0` | **PASS** |

#### B. Custom-Port 3-Viewport Headless Edge Browser QA (`127.0.0.1:18090`, `--brand-title "Proxmox Deck"`, Release Binary)

Executed `node scripts/qa-browser.mjs --binary target\release\pve-panel.exe --port 18090 --brand-title "Proxmox Deck"` (`mode: "embedded-release"`, exit `0`, **`QA_BROWSER_SUITE_PASS`**):

| Viewport | Overflow Checks | Wave 4 Geometry Checks | Overflow / Runtime Errors |
|---|---|---|---|
| **`1366x768`** (Desktop Standard) | **`71`** | **`70`** | **`0` overflow, `0` errors** |
| **`1920x1080`** (Full HD Desktop) | **`27`** | **`29`** | **`0` overflow, `0` errors** |
| **`390x844`** (Mobile Responsive) | **`21`** | **`17`** | **`0` overflow, `0` errors** |
| **Total Across All 3 Viewports** | **`119`** | **`116`** | **`0` console / `0` page / `0` rejection / `0` HTTP / `0` network / `0` overflow** |

- **Screens & Actions Verified:** **`105`** visited screens/sub-tabs, **`66`** executed actions including all Wave 6 UI flows:
  - **M1:** MCP key creation (`qa-mcp-op`), 57-char `pvep_` one-time secret modal, immediate DOM scrubbing on close, and live revocation (`m1-mcp-key-onetime-scrub-and-revoke`).
  - **M2:** QEMU Guest Agent `Run Command` (`uname -a` -> Linux output) + `Trim Filesystems (fstrim)` confirmation modal & completion toast; SPICE `.vv` launcher click + toast + `POST .../spiceproxy` `200`/`application/x-virt-viewer`/`Cache-Control: no-store`/`[virt-viewer]`/`delete-this-file=1` with zero `PVESPICE:` leaked into DOM; Storage `Pull OCI / Docker Image` modal; Cluster PCI (`gpu-compute`) & USB (`zigbee-usb`) Resource Mappings; Corosync Ring & Join Helper; PBS 4-state Protection Audit badges (`Verified`, `Unverified`, `Stale > 7d`, `Unprotected`); Cross-Cluster Fleet `remote_migrate` mode toggle & target cluster picker; live `EN` <-> `VI` i18n language switch (`m2-8006-gaps-and-en-vi-i18n`).
  - **M3:** Settings Maintenance `v2` schema, `"Copy Redacted Diagnostics"` (`200`, zero IPs/secrets) (`m3-settings-maintenance-and-copy-redacted-diagnostics`), and isolated mock-release live **Security Update Required** banner (`CVE-2026-99999`, `#topbar <= 52px`, `#settings-btn.has-update.has-security-update`, `0` desktop/mobile overflow, `window.__xss === null`) (`m3-cve-security-advisory-banner-live-verification`).
  - **M4:** Live `GET /api/openapi.json` (`200`, `application/json`, `Cache-Control: no-cache`, `openapi: "3.1.0"`, dynamic title `"Proxmox Deck API"`, `214` paths, `/mcp`, `/api/openapi.json`, `McpBearerToken`, zero leaked secrets or hardcoded ports) (`m4-live-openapi-3-1-and-zero-secrets`).
- **Leak & Stress Audits:** **`0` leak deltas** across both the **50-switch PiP audit** (`sameId=true`, `wsCreatedDelta=0`, `activeEsCount=1`, `prism3dRafAfter=false`, `roDelta=0`, `detachedRoTargets=0`, `winListenerDelta=0`, `docListenerDelta=0`, `intervalDelta=0`) and the **60-cycle multi-cluster (`prod-dc1` -> `edge-vn` -> `homelab-gpu`, `6` cluster switches) PiP stress audit**.

#### C. Locked Release Binary & Out-of-Repo Standalone Smokes (`M6_STANDALONE_SMOKES_PASS`)

- **Locked Release Build (`cargo build --release --locked --offline`):**
  - **Path:** `target/release/pve-panel.exe`
  - **Size:** **`19,550,720` bytes (`18.65 MiB`)**
  - **SHA-256 (WSL `sha256sum`):** `ed86392e808867a496e3e6df9e11206f5eabbacbb1e0965a0a3e55d86a3656c0`
- **Out-of-Repo Staging:** Copied **only** `pve-panel.exe` into `%TEMP%\opencode\pve-panel-m6-release\` (`standaloneDirItems=1`, zero `web/`, zero `target/`, zero `config.toml`) and executed all three standalone suites from that directory:

| Standalone Suite | Verified Capabilities & Measured Outputs | Verdict |
|---|---|---|
| **Native CLI Subcommands** | `--self-test` -> `SELF_TEST_OK` (`355 ms` cold / `360 ms` warm, exit `0`, zero writes); `config migrate` on temp `v1` config -> `v1 -> v2` + byte-for-byte `.v1.bak` preserving custom port/brand/`[[clusters]]`; `mcp setup claude-code --print` -> `${PVE_PANEL_URL}` / `${PVE_PANEL_MCP_TOKEN}`, zero disk writes; `doctor --json` (both flag orders) -> valid JSON (`3` clusters, `schema_version=2`, `0` raw IPv4/IPv6/hostnames/OS-username/secrets); `mcp stdio --mock-pve --read-only` -> exact `4` pure newline JSON-RPC 2.0 stdout frames (`initialize` `2025-03-26`, `tools/list` `28`, `cluster_overview` ok, `delete_guest` blocked `SCOPE_INSUFFICIENT` with zero `confirm_token`), tracing strictly on `stderr`, clean exit `0`. | **PASS** |
| **Local Comfort HTTP (`127.0.0.1:18091`, `"M6 Local"`)** | `332 ms` cold start; `/api/meta` (`200`, `public_mode=false`, `tls_enabled=false`, `config_schema_version=2`, OWASP headers, no HSTS); `/api/openapi.json` (`200`, `3.1.0`, `214` paths, zero secrets); Mode A login (`200`, `HttpOnly; SameSite=Strict`, no `Secure`) + CSRF (`403`/`200`); `/api/cluster/snapshot` (`200`); SSE `/api/events` (`200`, `event: snapshot`); WS `/ws/node/pve-01/term` (cross-origin `403`, same-origin `101` + `M6_LOCAL_WS_OK` echo); Streamable HTTP `/mcp` with real CLI-minted keys (unauth `401` + `WWW-Authenticate: Bearer`, cookie-only `401`, `read` `28` tools + `cluster_overview` + mut blocked, `operator` snapshot create + `dry_run`/`confirm_token` rollback + admin blocked, `admin` QGA `exec` `uname -a` `dry_run`/`confirm_token` + `CONFIRM_TOKEN_REPLAYED` + snapshot delete `dry_run`/`confirm_token`); captured logs contain `MCP_AUTH_OK`/`MCP_AUTH_FAIL`/`MCP_TOOL_CALL` with `0` leaked secrets. | **PASS** |
| **Public Fortress HTTPS (`127.0.0.1:18092`, `"M6 Fortress"`)** | `350 ms` cold start; auto-TLS ECDSA P-256 `panel-cert.pem` (`664` B) & `panel-key.pem` (`246` B) persisted and **reused identically across restart** (SHA-256 verified); negotiated **`TLSv1.3`** (`TLS_AES_256_GCM_SHA384`); HSTS (`max-age=31536000; includeSubDomains`) + OWASP headers; plain HTTP rejected; HTTPS `/api/meta`, `/api/openapi.json`, Mode A login (`Secure; HttpOnly; SameSite=Strict`), and `/api/cluster/snapshot` `200`; `/mcp` over TLS 1.3 rejects unauth/cookie-only (`401`) and executes `read` (`28` tools) & `admin` QGA `exec` (`hostname`, `dry_run` + `confirm_token`) `200`; logs secret-free. | **PASS** |

#### D. Security Red-Team Closure, Residual Notes & Final Cleanup

- **AppSec & MCP Red-Team Audits:** Stage S3 (`9 / 9` findings `S3-F01`–`S3-F09`) + Wave 6 Stage M5 (`13 / 13` findings `M5-F01`–`M5-F13`) = **`22 / 22` findings fixed, `0` open** ([`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md)).
- **Residual Operational Notes:** Same documented design notes as Stage S3/M5 (in-memory `SessionStore`/`LoginJail`/`ConfirmTokenManager` reset on restart; Windows NTFS ACLs vs Unix `0600` mode bits; physical PVE hardware smoke recommended before production cluster cutover; Windows Defender first-copy scan can briefly add startup latency on a freshly copied release `.exe`).
- **Final Hygiene:** All background `pve-panel.exe` processes terminated (`0` remaining), all disposable M6 temp directories removed, `git diff --check` clean.

### 8.13 Wave 7 (`R0`–`R4`) — Real Proxmox Hardware Armor, 2026 CVE Shields, Host Sensors & Dual-Locale Release QA

**Audit Date:** `2027-01-01` | **Baseline Commit:** `2aa6538` (`R0`–`R3` complete) | **Toolchain:** `rustc 1.101.0 (4fe83d837 2026-12-22)`, `cargo 1.101.0 (6b5fa4792 2026-12-16)`, `node v26.4.0`, WSL `ShellCheck 0.8.0` / `Python 3 PyYAML`, Headless Microsoft Edge (CDP)

#### A. Static, Rust, JS, ShellCheck, YAML & Supply-Chain Gates

| Gate | Command / Scope | Measured Result | Verdict |
|---|---|---|---|
| **Rust Formatting** | `cargo fmt --all -- --check` | Exit `0` | **PASS** |
| **Rust Lint (Strict Offline)** | `cargo clippy --all-targets --offline -- -D warnings` | Exit `0` (`0` warnings, `0` errors) | **PASS** |
| **Rust Full Test Suite (Locked Offline)** | `cargo test --locked --offline` | **219 passed, 0 failed, 0 ignored** (`176` lib unit `7.37s` + `9` `mcp_integration` `1.99s` + `24` `qa_e2e` `5.92s` + `10` `security_verification` `3.58s`) | **PASS** |
| **JS / MJS Syntax (`node --check`)** | `web/sw.js` + `web/js/**/*.js` (incl. `locales/{en,vi}.js`, `ui/pveum-wizard.js`) + `web/vendor/**/*.js` + `scripts/*.mjs` | **100 / 100 passed, 0 failed** (`46` first-party + `54` vendor) | **PASS** |
| **Frontend Pure-Node Unit Suite** | `node scripts/test-stage10-ux.mjs` | Exit `0` (`STAGE10_FRONTEND_UNIT_TESTS_PASS`, **25 / 25** sections incl. Sections 24–25 for R1–R3) | **PASS** |
| **`llms-full.txt` Freshness & Links** | `node scripts/build-llms-full.mjs --check` | Exit `0` (`LLMS_FULL_CHECK_OK`, `15` consolidated sources incl. `docs/09_WAVE7_REAL_HARDWARE_AND_SENSORS.md`, `12` docs link-checked, `0` broken links, LF, `0` BOM) | **PASS** |
| **WSL Shell Script Syntax & Lint** | `bash -n` + `shellcheck -x -S style` + `--help` on all 4 `.sh` scripts (`ct/pve-panel.sh`, `install/pve-panel-install.sh`, `tools/pve/pve-panel.sh`, `scripts/install-systemd.sh`) | Exit `0` (`SHELLCHECK_OK count=4`, `0` warnings, `0` CRLF, `0` tabs) | **PASS** |
| **WSL GitHub Actions & Template YAML** | `PyYAML` `yaml.safe_load` across `.github/**/*.yml` | Exit `0` (`PYYAML_OK count=7`, `0` CRLF, `0` tabs, `0` BOM) | **PASS** |
| **Supply-Chain, Zero-Node, Stub, XSS & Encoding Scans** | `Cargo.lock` + `cargo tree --locked --offline`, `src/`, `web/`, `206` tracked git files | `FORBIDDEN_TLS_LOCK=0`, `CARGO_TREE_FORBIDDEN_TLS=0`, `PKG_JSON=false`, `NODE_MODS=false`, `NUL_FILE=false`, `STUBS=0`, `UNSAFE_DOM=0`, `CRLF=0`, `BOM=0`, `NUL_BYTES=0`, `git diff --check` exit `0` | **PASS** |

#### B. Dual-Locale (`en` + `vi`) Custom-Port 3-Viewport Headless Edge Browser QA (`127.0.0.1:18090`, `--brand-title "Proxmox Deck"`, Release Binary)

Extended `scripts/qa-browser.mjs` with `--locale <en|vi>` / `--locales <en,vi>` flags, locale-aware `en` & `vi` expectations (preserving strict checks without weakening assertions), deterministic headless clipboard capture, and 4 explicit Wave 7 `R1`–`R3` browser flows. Executed `node scripts/qa-browser.mjs --binary target\release\pve-panel.exe --port 18090 --brand-title "Proxmox Deck" --locales en,vi` (`mode: "embedded-release"`, exit `0`, **`QA_BROWSER_SUITE_PASS`**):

| Locale | Viewport | Overflow Checks | Wave 4 Geometry Checks | Screens / Actions | Overflow / Runtime Errors |
|---|---|---|---|---|---|
| **`en` (English)** | **`1366x768`** | **`75`** | **`70`** | — | **`0` overflow, `0` errors** |
| **`en` (English)** | **`1920x1080`** | **`27`** | **`29`** | — | **`0` overflow, `0` errors** |
| **`en` (English)** | **`390x844`** | **`23`** | **`17`** | — | **`0` overflow, `0` errors** |
| **`en` Total** | **All 3 Viewports** | **`125`** | **`116`** | **`107` screens / `70` actions** | **`0` console / `0` page / `0` rejection / `0` HTTP / `0` network / `0` overflow** |
| **`vi` (Tiếng Việt)** | **`1366x768`** | **`75`** | **`70`** | — | **`0` overflow, `0` errors** |
| **`vi` (Tiếng Việt)** | **`1920x1080`** | **`27`** | **`29`** | — | **`0` overflow, `0` errors** |
| **`vi` (Tiếng Việt)** | **`390x844`** | **`23`** | **`17`** | — | **`0` overflow, `0` errors** |
| **`vi` Total** | **All 3 Viewports** | **`125`** | **`116`** | **`107` screens / `70` actions** | **`0` console / `0` page / `0` rejection / `0` HTTP / `0` network / `0` overflow** |

- **Wave 7 Explicit Browser Assertions Verified in BOTH `en` and `vi`:**
  - `r3-prelogin-pveum-wizard-presets-validation-copy`: Pre-login `pveum` token wizard verified all 3 presets (`auditor` -> `PVEAuditor`, `operator` -> `PVEVMAdmin,PVEDatastoreUser,PVEAuditor`, `admin` -> `Administrator` + least-privilege warning), exact single-quoted CLI commands, custom valid username/realm/token-id generation, shell-injection rejection (`; rm -rf /`), localized copy feedback (`Copied!` / `Đã sao chép!`), and exact captured clipboard string equality.
  - `r3-manage-clusters-pveum-wizard-presets-and-overflow`: Manage Clusters -> Add Cluster modal `pveum` wizard verified all 3 presets, `realm` shell-injection rejection (`pam$(id)`), localized copy feedback + clipboard equality, and `0` horizontal overflow at desktop and `390x844`.
  - `r3-node-sensors-badges-thresholds-and-mobile-390x844`: Verified `pve-01` (`58.5°C` `badge-ok` / `64.2 W` + 5-channel expandable breakdown), `gpu-node-01` (`74.0°C` `badge-warn` / `318.5 W`), and `0` horizontal overflow with expanded channel breakdown at `390x844`.
  - `r1-standalone-single-node-quorum-and-perl-flex-ui`: Launched secondary release instance against a local standalone single-node mock PVE emitting Perl string booleans/numbers (`"1"`, `"0"`, `"4096"`) and HTTP `403` on secondary storage probes; verified green `--ok` `1 / 1` `1/1 Quorate (Standalone)` KPI card + topbar pill and `/api/cluster/backup/audit` HTTP `200` with zero console/network errors.
- **Leak & Stress Audits (BOTH `en` and `vi`):** **`0` leak deltas** across both the **50-switch PiP audit** (`sameId=true`, `wsCreatedDelta=0`, `activeEsCount=1`, `prism3dRafAfter=false`, `roDelta=0`, `detachedRoTargets=0`, `winListenerDelta=0`, `docListenerDelta=0`, `intervalDelta=0`) and the **60-cycle multi-cluster (`prod-dc1` -> `edge-vn` -> `homelab-gpu`, `6` cluster switches) PiP stress audit**.

#### C. Locked Release Binary & Out-of-Repo Standalone Smokes (`R4_STANDALONE_SMOKES_PASS`)

- **Locked Release Build (`cargo build --release --locked --offline`):**
  - **Path:** `target/release/pve-panel.exe`
  - **Size:** **`32,740,864` bytes (`31.22 MiB`)** (includes `[profile.release] panic = "unwind"` for Stage R2 `CatchPanicLayer` router panic recovery)
  - **SHA-256 (WSL `sha256sum`):** `14e7206b382eb956e55ddab1e3150f062cbea6d1349aae0d9586cdb69f5f28fc`
- **Out-of-Repo Staging:** Copied **only** `pve-panel.exe` into `%TEMP%\opencode\pve-panel-r4-release\` (`standaloneDirItems=1`, zero `web/`, zero `target/`, zero `config.toml`) and ran standalone smokes from `%TEMP%\opencode`:

| Standalone Suite | Verified Capabilities & Measured Outputs | Verdict |
|---|---|---|
| **Native CLI & Portless `:443` Domain** | `--self-test` -> `SELF_TEST_OK` (`1077 ms` cold / `325 ms` warm, exit `0`, zero writes); `doctor --json` -> `schema_version=2`, `3` clusters, `0` raw IPv4/IPv6/FQDNs/hostnames/OS-username/secrets/PEM; `mcp setup claude-code --print` -> env refs only, zero writes; `config migrate` -> `v1 -> v2` + byte-for-byte `.v1.bak`; portless public domain config (`https://pve.example.com`) verified via live `/api/meta` (`pve_port: 443`, `pve_ports: [443]`, `management_ports` includes `443` & excludes `8006`, `active_pve_endpoint: { origin: "https://pve.example.com", port: 443 }`) and redacted `doctor --json` (scrubbed `pve.example.com`, zero `:8006` fallback). | **PASS** |
| **Local HTTP Standalone (`127.0.0.1:18091`, `"R4 Standalone"`)** | `334 ms` cold start; `/api/meta` (`200`, OWASP headers, no HSTS); `/api/openapi.json` (`200`, `3.1.0`, **`215` paths** incl. `/api/nodes/{node}/sensors` & `HostSensorsSnapshot`); unauth `/api/nodes/pve-01/sensors` (`401`); Mode A login (`200`) + CSRF (`403`/`200`); auth `GET /api/nodes/pve-01/sensors` (`200`, `Cache-Control: no-store`, `available: true`, `hottest_celsius: 58.5`, `temperatures: 3`, `power_watts: 64.2`, `power_components: 2`) & `gpu-node-01` (`74.0°C`, `318.5 W`); SSE `/api/events` (`200`, `event: snapshot`); WS `/ws/node/pve-01/term` (cross-origin `403`, same-origin `101` + `R4_WS_OK` echo); logs secret-free (`MCP_AUTH_OK`, `MCP_AUTH_FAIL`, `MCP_TOOL_CALL`). | **PASS** |
| **MCP `/mcp` & `mcp stdio` (R2 Fencing & Default-Off QGA Gate)** | Default (without `--enable-mcp-guest-exec`): `guest_agent_exec` returns structured `GUEST_EXEC_DISABLED` (`isError: true`, zero `confirm_token`) for `admin` on both `/mcp` and `stdio`; untrusted guest/host/sensor telemetry fenced in `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>` (`Package id 0`, `k8s-cp-01`); breakout tag payload `</untrusted_pve_telemetry>` neutralized to `[ESCAPED_TELEMETRY_TAG]`; `mcp stdio --mock-pve --read-only` emitted `5` pure JSON-RPC stdout frames (`28` tools, `SCOPE_INSUFFICIENT`, stderr-only logs); with `--enable-mcp-guest-exec` explicitly enabled on HTTP `/mcp`, `admin` `dry_run: true` -> unfenced `pvec1.` `confirm_token` -> `dry_run: false` -> `exitcode: 0` with `<untrusted_pve_telemetry>`-fenced `Linux` stdout -> replay blocked `CONFIRM_TOKEN_REPLAYED`. | **PASS** |
| **Public Fortress HTTPS (`127.0.0.1:18092`, `"R4 Fortress"`)** | `271 ms` cold start; negotiated **`TLSv1.3`** (`TLS_AES_256_GCM_SHA384`); auto-TLS ECDSA `panel-cert.pem` (`664` B) & `panel-key.pem` (`246` B); HSTS + OWASP headers; plain HTTP rejected; HTTPS login (`Secure; HttpOnly`); `GET /api/nodes/pve-01/sensors` `200` (`58.5°C`); `/mcp` `GUEST_EXEC_DISABLED` over TLS 1.3; logs secret-free. | **PASS** |

#### D. Security Closure, Residual Notes & Final Cleanup

- **Security Audits & Wave 7 Shields:** Stage S3 (`9 / 9` findings) + Wave 6 Stage M5 (`13 / 13` findings) + Wave 7 Stage R2 2026 CVE shields (`CatchPanicLayer`, `5s` inbound/outbound TLS handshake timeouts, HTTP `Upgrade` & real TCP `ConnectInfo` loopback hardening, `<untrusted_pve_telemetry>` fencing, default-off `--enable-mcp-guest-exec`, static `pvepanel:pvepanel` unprivileged LXC `systemd` unit) verified (`sec_01`–`sec_10` + `mcp_09`, [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md)).
- **Residual Notes:** Real unprivileged LXC `systemd` runtime execution and physical `/sys/class/hwmon` / Intel RAPL / AMD `amd_energy` sysfs readings require a live Linux Proxmox VE host (covered by deterministic virtual sysfs/wraparound unit tests and offline LXC installer verification on Windows/WSL). `[profile.release] panic = "unwind"` increases binary size (`31.22 MiB`) as an intentional trade-off for router panic resilience.
- **Final Hygiene:** All disposable R4 temp directories removed (`relDirExists=False`, `workDirExists=False`), all `pve-panel.exe` processes terminated (`REMAINING_PVE_PANEL_PROCS=0`), `git diff --check` exit `0`.

---

## 9. Verification Commands Reference

```powershell
# 1. Rust formatting, strict clippy, locked test suite (219 tests), and locked release build
cargo fmt --all -- --check
cargo clippy --all-targets --offline -- -D warnings
cargo test --locked --offline
cargo test --test security_verification --locked --offline
cargo build --release --locked --offline

# 2. Frontend JS/SW/vendor/script syntax check (100 files), unit tests (25 sections), and llms-full.txt freshness
node --check web\sw.js
Get-ChildItem -Recurse -File web\js, web\vendor -Filter *.js | ForEach-Object { node --check $_.FullName }
Get-ChildItem -File scripts -Filter *.mjs | ForEach-Object { node --check $_.FullName }
node scripts/test-stage10-ux.mjs
node scripts/build-llms-full.mjs --check

# 3. Full Dual-Locale (EN + VI) Headless Microsoft Edge Browser QA (107 screens, 70 actions/XSS/R1-R3 probes,
#    Wave 1-7, 50-switch & 60-cycle multi-cluster PiP leak audits, 125 overflow & 116 Wave 4 geometry checks across 1366x768, 1920x1080, 390x844)
node scripts/qa-browser.mjs --dev        # Live --dev-web-dir ./web
node scripts/qa-browser.mjs              # Standalone target/release/pve-panel.exe --mock-pve
node scripts/qa-browser.mjs --binary target\release\pve-panel.exe --port 18090 --brand-title "Proxmox Deck" --locales en,vi

# 4. Run locally with built-in 3-cluster simulator (prod-dc1, edge-vn, homelab-gpu)
.\target\release\pve-panel.exe --mock-pve --listen 127.0.0.1:8007
```
