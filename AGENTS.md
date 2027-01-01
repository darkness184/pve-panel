---
description: "Core project charter and architecture invariants for pve-panel (Single-binary Rust + Zero-Build Proxmox VE :8006 replacement)."
---
# pve-panel — Agent Operating Charter

You are building **`pve-panel`**, a fast, single-binary Rust web control panel (`:8007`) that **100% replaces Proxmox VE's `:8006` ExtJS UI** across PVE 6.x, 7.x, 8.x, and 9.x.

## Non-Negotiable Rules
1. **Single Binary + Zero-Node Build:** Rust backend (`axum`, `tokio`, `reqwest`, `tokio-tungstenite`, `rust-embed`) + Pure Vanilla ES Modules frontend (`web/`). NEVER introduce `npm`, `node_modules`, `vite`, `webpack`, or TypeScript build steps.
2. **Cross-Platform Portability (Windows Dev + Linux/Windows Prod):**
   - Use pure-Rust TLS (`rustls-tls-native-roots`) so compilation on Windows (`x86_64-pc-windows-gnu`) never requires OpenSSL.
   - Normalize `rust-embed` asset paths to forward slashes (`/`).
   - Guard Unix-only signals (`SIGTERM`) behind `#[cfg(unix)]`.
   - Default `reqwest::ClientBuilder` to `.no_proxy()` unless `--use-system-proxy` is passed so corporate proxies (`127.0.0.1:3128`) never intercept local/LAN Proxmox API traffic.
3. **Built-in `--mock-pve` Simulator (CRITICAL):** Maintain a rich in-process Proxmox VE cluster simulator (`src/pve/mock.rs`) enabled via `--mock-pve`. Every feature added in any phase MUST work end-to-end against `--mock-pve` so UI screens, wizards, and consoles can be verified locally at `http://127.0.0.1:8007` without a physical Proxmox host.
4. **Zero Stubs:** Never leave `TODO` placeholders in routes or UI views. Track completed phases in `PROGRESS.md`.

## Authoritative Specifications
- `docs/01_ARCHITECTURE_AND_SECURITY.md` — Config, Hybrid Auth (1C), Multi-URL Failover (3B), SSE Hub, Zero-RAM Streaming Upload.
- `docs/02_PVE_WIRE_PROTOCOLS_AND_COMPAT.md` — PVE 6–9 compat matrix, `pve-xtermjs` adapter (2A), `noVNC` bridge, `digest` locking, `/pending` diff, Property-String codec.
- `docs/03_FULL_8006_PARITY_AND_UI_SPEC.md` — Complete `:8006` feature parity (4C), Declarative `schema-form.js` & `data-table.js` engine, Clipboard Auto-Typer, Anti-Lockout Guard, Repo Switcher, `Ctrl+K`.
- `docs/04_IMPLEMENTATION_PHASES.md` — 8 sequential implementation phases and verification gates.
- `docs/05_WAVE2_SUPER_OPERATOR_UI.md` — Wave 2 Super-Operator Frontend Upgrades (U1–U8): topology map, treemap/snapshot DAG, PiP/multi-console/snippets, advisor, what-if simulator, synced charts/tree micro-bars, PWA/favicon/notifications.
- `docs/06_WAVE3_BASALT_3D_AND_FLEET.md` — Wave 3: Basalt 3D matrix, multi-cluster fleet, firewall packet tracer, blueprint studio/IaC exporter, and config time-machine.
- `docs/08_WAVE6_MCP_LIFECYCLE_AND_PARITY.md` — Wave 6 (`M0`–`M6`): Native MCP server (`stdio` + Streamable HTTP `/mcp`, scoped keys, 28 tools, dry-run HMAC `confirm_token`, `mcp setup`), `:8006`/ecosystem gap closures (QGA `exec`/`fstrim`/password, SPICE `.vv`, PVE 8.4+ OCI pull, PCI/USB mappings, Fleet `remote_migrate`, Corosync/Ceph, PBS verify badges, `en`/`vi` i18n), `schema_version = 2` migrations, 6h update checker/`self-update`/`doctor`, OpenAPI 3.1, agent docs, and red-team/release QA invariants.
- `docs/09_WAVE7_REAL_HARDWARE_AND_SENSORS.md` — Wave 7 (`R0`–`R4`): Real Proxmox VE Perl flex-serde armor, portless public `:443` domain support, standalone single-node quorum, bounded/circuit-broken secondary probes (`4s`/`Semaphore(2)`/`45s`/quiet `403`), 2026 CVE shields (`CatchPanicLayer`, `5s` inbound/outbound TLS timeouts, upgrade/loopback/path hardening, MCP `<untrusted_pve_telemetry>` fencing, `--enable-mcp-guest-exec` default-off gate, unprivileged LXC `pvepanel` systemd unit), zero-mod Linux sysfs °C/W host sensors, 1-click `pveum` token wizard, and final EN/VI release QA.
