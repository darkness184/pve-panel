# Changelog

All notable changes to **`pve-panel`** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [0.2.1] - 2027-01-02

### Added & Improved — v0.2.1: Volumetric 3D Spiral Galaxy, Full-Viewport Fleet Galaxy, Cluster Switcher Fix & Humane Login Cooldown
- **Living 3D Volumetric Logarithmic Spiral Galaxy (`web/js/ui/prism-3d.js`):**
  - Replaced the flat 2D star/nebula backdrop with a real 3D world-coordinate logarithmic spiral galaxy particle field (`generateSpiralGalaxyField`, `10,400` particles with Gaussian disc thickness): warm luminous galactic core transitioning smoothly into cyan/indigo/violet spiral arms, subtle dark dust lanes, and an outer 3D stellar halo.
  - Added GPU-accelerated WebGL2 point-sprite VBO shader (cached per seed key, normal-alpha dust pass + additive ACES-tone-mapped star pass) with smooth strided 3D-projected Canvas2D fallback for GPU-less environments.
  - Added continuous differential Keplerian angular rotation across spiral arms, dust lanes, rotating Node Reactor Sun corona filaments, and precessing QEMU planetary rings for true 3D parallax when orbiting, right-drag panning, or zooming.
- **Full-Viewport Above-the-Fold Fleet Galaxy & 3D Matrix Layout (`web/js/ui/fleet-switcher.js`, `web/js/ui/workspace.js`, `web/js/views/datacenter.js`, `web/css/base.css`):**
  - Refactored Fleet Galaxy so the 3D Cosmos Canvas occupies the immediate primary viewport (`height: calc(100vh - 156px); max-height: calc(100vh - 116px); min-height: 520px`, `canvas.top < 140`, visible height `>= 75%` at `1366x768` and `1920x1080`) with zero scrolling required and aspect-aware bounding-sphere `fitScene()` on mount and resize.
  - Overlaid a sleek translucent top HUD bar inside the 3D viewport showing compact Fleet KPIs and a segmented mode switch (**✦ Galaxy 3D** | **▤ Fleet Details & Table**) so detailed cluster cards, Cross-Cluster Advisor, and Top-10 Global Consumers are 1 click away without pushing the 3D universe off-screen.
- **Cluster Switcher Mutual-Exclusion Highlight Fix (`web/js/ui/fleet-switcher.js`, `web/css/base.css`):**
  - Fixed the double-orange highlight bug where selecting **All Clusters (Fleet Galaxy)** kept the previously selected individual cluster highlighted. Enforced strict mutually exclusive `.cluster-item.active` selection styling (`document.querySelectorAll('.cluster-item.active').length === 1`) across both the Top Bar Cluster Switcher dropdown and the Manage Clusters modal, and ensured clicking any individual cluster from Fleet Galaxy navigates cleanly back to that cluster's Datacenter Summary.
- **Humane Progressive Login Cooldown, Realm Hint & `pve-panel auth unlock` (`src/auth/jail.rs`, `src/config.rs`, `src/main.rs`, `web/js/views/login.js`, `web/js/main.js`, `web/index.html`):**
  - Replaced instant 5-typo 15-minute lockout with progressive cooldown tiers (`max_login_failures = 15` default): attempts `1–5` have `0s` delay; attempts `6–7` apply a `15s` cooldown; attempts `8–14` apply a `60s` cooldown; sustained brute-force (`>= 15` failures) triggers the `900s` hard ban.
  - Added a live second-by-second countdown (`Retry in 14s...`) directly on the Login UI on HTTP `429` (`Retry-After`) with strict interval cleanup, plus an inline EN/VI hint with a 1-click **Switch to PAM** button when typing `root` with realm `pve`.
  - Added `pve-panel auth unlock [--ip <IP>] [--all] [--json]` CLI subcommand writing `<data_dir>/auth_unlock.json` (`0600`) so admins can clear active cooldowns/bans live without restarting the server.
- **Web Software Update Center (`U21-3`, `src/updater.rs`, `src/lib.rs`, `src/openapi.rs`, `web/js/ui/update-center.js`, `web/js/ui/settings-modal.js`):**
  - Added `GET /api/system/update` flat + nested update-center payload (`security_required`, `checked_at`, `release_url`, `runtime_mode`, `self_update_writable`, `upgrade_command`), rate-limited manual `POST /api/system/update/check` (once per 30s, HTTP `429` + `Retry-After`), and admin-only CSRF-protected `POST /api/system/update/apply` with verified SHA256SUMS, atomic `.prev` swap, self-test rollback, and clean re-exec restart.
  - Added Top Bar `⬆ vX.Y.Z` update pill (red pulsing security state), one-time toast with Dismiss / per-version `Skip vX.Y.Z` snooze, Software Update Modal (`vCurrent → vLatest`, release notes, runtime mode, command copy, 1-click Update & Restart with reconnect polling), and Settings version status + Check for Updates / Open Software Update controls in EN/VI.
- **Crisp Human-First `README.md`:**
  - Rewrote root `README.md` into a scannable ~90-line guide (Hero + social preview + badges, 6-bullet Why `pve-panel?`, 30-Second Install for Isolated LXC / Host Sidecar / 1-line `self-update`, minimal 8-line `config.toml` + `pve-panel mcp setup`, and 5-link docs footer) while keeping deep technical references in `docs/` and `llms-full.txt`.

---

## [0.2.0] - 2027-01-02

### Added — v0.2.0: Living Stellar Cosmos 3D Engine, Standalone LXC Creator & Self-Telemetry
- **Living Stellar Cosmos 3D Engine (`web/js/ui/prism-3d.js`, `web/css/base.css`):**
  - Promoted **Living Stellar Cosmos** (`lens = "cosmos"`) to the default 3D Datacenter Matrix & Fleet Galaxy engine with instant **Stellar Cosmos** / **Basalt Cyber-Grid** (`lens = "basalt"`) lens switching while maintaining 100% zero-build Vanilla ES Modules and `--mock-pve` parity.
  - Added zero-dependency **WebGL2 HDR-style accelerated pipeline** (ACES tone-mapped FBM volumetric nebula clouds, multi-scale spectral starfield, additive HDR plasma point sprites) with automatic **High-FX Canvas2D fallback**.
  - Added **Node Reactor Suns** dynamically colored/pulsed by live CPU load and Linux sysfs thermal °C / wattage host sensors, **Keplerian orbiting QEMU/LXC guests**, **VM Snapshot Moonlets**, **outer-belt stopped Asteroids**, **Storage Capacity Arcs**, live **Disk + Net I/O plasma beams**, and **UPID / Demo Pulse** migration, replication, and backup hyper-beams.
  - Added full operator camera & ergonomics: **inertial orbit**, **right-drag / middle-drag / Shift+left-drag / 2-finger-touch pan**, browser `contextmenu` suppression **only on right-drag**, stationary right-click **Radial Actions Menu**, **wheel zoom-to-cursor**, **double-click / `Enter` Fly-To target lock** with live **Target Lock HUD** and `Esc`/Fit reset, native + CSS **Theater Fullscreen**, **`H` HUD toggle**, dirty-threshold idle sleep, and strict RAF / WebGL2 GPU buffer / shader / VAO / ResizeObserver / listener cleanup on unmount and `visibilitychange`.
- **Standalone Proxmox VE 8/9 Unprivileged LXC Provisioner & Community-Scripts Alignment (`deploy/create-lxc.sh`, `deploy/community-scripts/json/pve-panel.json`):**
  - Added ShellCheck `-x -S style` and strict `bash -u` / `-c` / stdin-pipe safe **`deploy/create-lxc.sh`** standalone PVE 8/9 host provisioner: detects existing host `pve-panel.service` and offers migration/removal via TTY-safe prompts, discovers `vmbr0` IPv4 to configure `https://<host>:8006` + Proxmox Root CA, resolves CT ID via `pvesh get /cluster/nextid` (or `var_ctid`), fetches Debian 12 template via `pveam`, provisions `unprivileged=1 cores=1 memory=256 swap=0 rootfs=2G onboot=1 tags=pve-panel`, downloads and strictly verifies `SHA256SUMS` + `--self-test` inside the CT, preserves `trusted_proxies` and `public_origins`, starts static `pvepanel:pvepanel` service, and prints exact CT ID and LXC URL.
  - Added aligned Community-Scripts catalog metadata (`deploy/community-scripts/json/pve-panel.json`), aligned `deploy/community-scripts/ct/pve-panel.sh` (`1 vCPU / 256 MiB / 2 GiB`) and `deploy/community-scripts/install/pve-panel-install.sh` (`trusted_proxies`/`public_origins`/`ca_cert`), updated CI/security-audit shell & JSON gates, and documented **Option 1: Isolated Unprivileged LXC (Recommended)** vs. **Option 2: Host Sidecar Service** and the bare-metal sysfs °C/W sensor tradeoff in `README.md` and `SUBMISSION_GUIDE.md`.
- **Panel Self-Resource Footprint Telemetry (`src/telemetry.rs`, `/api/meta`, `doctor`, UI):**
  - Added pure-Rust zero-`unsafe` self-telemetry reporting `runtime_mode` (`Unprivileged LXC` / `Container` / `Host Service`), `pid`, Linux `/proc/self/statm` (`AT_PAGESZ`) `rss_memory_bytes`, and monotonic `uptime_secs` in `GET /api/meta`, `GET /api/system/diagnostics`, `pve-panel doctor`, and OpenAPI 3.1.
  - Displayed **Panel Self-Resource Footprint** across Settings Modal (`Ctrl+,`), Datacenter -> System -> `Cluster & Compat`, Login meta strip, and User Menu with 100% EN/VI localization.

### Added — Wave 7: Real Proxmox Hardware Armor, 2026 CVE Shields, Host Sensors & 1-Click `pveum` Wizard (`R0`–`R4`)
- **Real Proxmox Perl Armor, Portless `:443` Domains & Probe Resilience (`R1`):**
  - Added `src/pve/serde_flex.rs` (`flex_bool`, `flex_u64`, `flex_f64`, Value helpers, and 6 typed DTOs with `#[serde(flatten)]` preservation) tolerating Proxmox Perl stringified booleans/numbers (`"1"`, `"0"`, `"4096"`, `null`) across resources, status, tasks, guest configs, storage, RRD, realms, and WS ticket ports.
  - Added portless public `:443` / `:80` / `wss://` / IPv6-bracket support via `Url::port_or_known_default()` (`https://pve.example.com` derives port `443` with zero `:8006` fallback).
  - Added standalone single-node quorum derivation (`1/1 Quorate (Standalone)` in healthy green `--ok` when online) across Rust backend and JS frontend while preserving strict multi-node cluster quorum.
  - Added bounded/circuit-broken `SecondaryProbeGate` (`src/pve/probe.rs`: `4s` timeout, `Semaphore(2)`, `45s` cooldown, single-probe Half-Open recovery, quiet `debug`-only `403` handling) for secondary RRD and storage/backup audit probes.
- **2026 CVE Shields & Unprivileged LXC `systemd` Fix (`R2`):**
  - Added `tower-http 0.6` (`catch-panic`, `[profile.release] panic = "unwind"`) `CatchPanicLayer` returning sanitized JSON `500` (`INTERNAL_ERROR`) with OWASP headers and secret-scrubbed logs without terminating the server.
  - Enforced `5s` inbound and outbound TLS handshake/connect timeouts across `src/tls.rs`, `src/pve/client.rs`, `src/pve/ws_proxy.rs`, and `src/updater.rs`.
  - Hardened HTTP `Upgrade` (`HTTP2-Settings`/`h2c`/non-`/ws/*` rejected `400` pre-dispatch), real TCP `ConnectInfo` loopback checks (`is_direct_loopback_peer` across XFF, Appliance auto-mint, `LoginJail`, and loopback DNS-rebinding), strict opaque ASCII session cookie parsing, and 6-pass fail-closed URI/asset traversal decoding (`sec_10`).
  - Added `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>` MCP prompt-injection fencing with fixed-point breakout tag neutralization (`[ESCAPED_TELEMETRY_TAG]`, `src/mcp/untrusted.rs`) and default-off 4-layer `--enable-mcp-guest-exec` gate (`GUEST_EXEC_DISABLED`, `mcp_09`).
  - Fixed unprivileged LXC `status=226/NAMESPACE` startup failures in `deploy/community-scripts/install/pve-panel-install.sh` using static `pvepanel:pvepanel` system user/group without namespace/mount directives while retaining full bare-metal sandboxing in `deploy/systemd/pve-panel.service`.
- **Zero-Mod Linux Sysfs °C/W Host Sensors & 1-Click `pveum` Wizard (`R3`):**
  - Added pure-Rust Linux sysfs thermal °C (`thermal_zone*` + `hwmon`) and power wattage (Intel RAPL `energy_uj` delta/wraparound with sub-plane deduplication + AMD `power*_average`/`amd_energy`) reader (`src/pve/sensors.rs`), authenticated `GET /api/nodes/{node}/sensors` (`Cache-Control: no-store`, OpenAPI `215` paths), optional `sensors` in node summary/snapshot & MCP `cluster_overview`, deterministic `--mock-pve` per-node telemetry, and compact EN/VI threshold badges (`<70°C` ok, `70–84°C` warn, `>=85°C` err) with mobile-safe breakdown.
  - Added 1-click `pveum` API token setup command wizard (`web/js/ui/pveum-wizard.js`) mounted in both the Pre-login helper and Manage Clusters -> Add Cluster modal with `auditor`, `operator`, and `admin` presets, strict shell-injection rejection, single-quoted CLI copy, and 100% EN/VI localization.
- **Final Dual-Locale Regression & Standalone Release QA (`R4`):**
  - Extended `scripts/qa-browser.mjs` with `--locales en,vi` and 4 explicit Wave 7 browser actions; verified `219/219` Rust tests, `100/100` JS syntax, `25/25` frontend unit sections, `4/4` WSL ShellCheck, `7/7` PyYAML, full EN & VI headless Edge QA on `127.0.0.1:18090` (`107` screens, `70` actions, `125` overflow, `116` Wave 4 geometry checks, `0` errors/leaks), and out-of-repo standalone release binary smokes (`31.22 MiB`, CLI, `:443`, HTTP/sensors/OpenAPI `215`, MCP default `GUEST_EXEC_DISABLED` + `<untrusted_pve_telemetry>` + `--enable-mcp-guest-exec`, Public Fortress `TLSv1.3`).

### Added — Wave 6: Native MCP Server, `:8006` Gap Closures, AdGuard-Style Lifecycle, Agent Docs & Release Audit (`M0`–`M6`)
- **Native Zero-SDK Rust MCP Server (`M1`, `src/mcp/`):**
  - Dual transports: local newline-delimited JSON-RPC 2.0 `stdio` (`pve-panel mcp stdio [--read-only] [--cluster <id>]`, strict stderr-only tracing) and authenticated Streamable HTTP `/mcp` (`POST`/`GET`/`DELETE`, `2025-03-26` + `2024-11-05`, SSE keepalive with `X-Accel-Buffering: no`).
  - Scoped Bearer API keys (`pvep_<id8>_<secret43>`, `read < operator < admin`, optional expiry & cluster allowlist) persisted atomically as SHA-256 hashes in `<data_dir>/mcp_tokens.json` (`0600` on Unix) via CLI (`pve-panel mcp token create|list|revoke`) and Panel UI one-time copy modals (**Settings** & **Access Control -> `MCP Keys`**).
  - Exact **28 semantic Proxmox VE tools** across 15 domains, **4 resources** (`pve://clusters`, `pve://advisor`, `pve://topology`, `pve://docs/playbook` + 2 cluster templates), and **4 SRE prompts**.
  - Ephemeral per-process 256-bit HMAC-SHA256 `dry_run: true` + `confirm_token` (`pvec1.<payload>.<hmac>`, 300s TTL, single-use replay protection, bound to tool/canonical args/caller/scope/cluster).
  - 1-command client setup (`pve-panel mcp setup <claude-code|claude-desktop|cursor|codex|antigravity|opencode>`) with default zero-write `--print` and non-destructive `--write` (`.bak` backup, env-var references only, zero plaintext secrets on disk).
- **`:8006` & Ecosystem Gap Closures + EN/VI Localization (`M2`):**
  - QEMU Guest Agent extended operations (`agent/exec`, `agent/exec-status`, `agent/fstrim`, masked `agent/set-user-password`) in REST, MCP, `--mock-pve`, and Guest Summary UI.
  - Virt-Viewer SPICE `.vv` launcher (`POST /api/nodes/{node}/guests/{guest_type}/{vmid}/spiceproxy`, `application/x-virt-viewer`, `Cache-Control: no-store`, `delete-this-file=1`, `PVESPICE:` redaction).
  - PVE 8.4+ OCI / Docker Registry image pull (`POST /api/nodes/{node}/storage/{storage}/oci-pull`), Storage CT Templates modal, and Create LXC Wizard OCI source switcher.
  - Cluster PCI/USB Hardware Resource Mappings (`/api/cluster/mapping/{pci|usb}*`, Datacenter -> System -> `Resource Mappings`, and Guest Hardware mapped-resource picker).
  - Cross-Cluster Fleet `remote_migrate` (`POST /api/nodes/{node}/guests/{guest_type}/{vmid}/remote-migrate` with server-side credential resolution and `protection=1` enforcement).
  - Corosync Cluster Ring & Join/Create Helper (default masked authkey, CSRF-gated `?reveal=1`) and Node Ceph OSD (`in`/`out`/`up`/`down`/`scrub`/`deep-scrub`/create/destroy) & Pool quick actions.
  - Pulse-style PBS 4-state Backup Protection & Verification Audit (`Verified`, `Unverified`, `Stale > 7d`, `Unprotected`) + `POST .../storage/{storage}/verify`.
  - Zero-dependency runtime localization (`web/js/lib/i18n.js`, `English` + `Tiếng Việt` with 100% key parity and 1-file contributor extensibility).
- **AdGuard-Style Lifecycle, Schema v2 Migrations, Self-Update & `doctor` (`M3`):**
  - Versioned `config.toml` (`schema_version = 2`) with ordered pure migrations (`v0 -> v1 -> v2`), fail-closed forward-version guard (`schema_version > 2`), byte-for-byte `.v<old>.bak` (`0600`) backup, atomic temp+sync+rename rewrite, read-only fallback warning, and `pve-panel config migrate [--dry-run]`.
  - Rate-limit-free 6-hour update checker (`HEAD`/`GET` GitHub redirect for `stable`, `releases.atom` for `beta`, zero `api.github.com` polling), optional Ed25519-signed `release-manifest.json` (`ring::signature::ED25519`), and XSS-safe **Security Update Required** banner when `security_min_version > current_version`.
  - Offline `pve-panel --self-test` (`SELF_TEST_OK`) and `SHA256SUMS`-verified atomic `pve-panel self-update [--check] [--yes]` with Zip-Slip path rejection, pre/post `--self-test`, `.prev` binary preservation, and automatic rollback on failure.
  - Hardened Community-Scripts `update_script()` / `--update` preserving `/etc/pve-panel/config.toml`, tokens, `pve-panel.env`, custom TLS certs, custom ports, `[[clusters]]`, and `/var/lib/pve-panel/`.
  - 100%-redacted `pve-panel doctor [--json]`, `GET /api/system/diagnostics`, and Settings **"Copy Redacted Diagnostics"** button scrubbing all IPv4/IPv6 addresses, URL hostnames, OS user paths, and secrets.
- **OpenAPI 3.1, AI Agent Technical Documentation & Supply-Chain Governance (`M4`):**
  - Live unauthenticated OpenAPI 3.1.0 schema endpoint (`GET /api/openapi.json`, `src/openapi.rs`) with dynamic `brand_title` & version, relative `/` server root, `PanelSessionCookie`/`PanelCsrfHeader`/`McpBearerToken` security schemes, and full REST/MCP/SSE/WS coverage.
  - AI Agent Documentation Suite (`docs/agents/{README,MCP_TOOLS_AND_SAFETY,PROXMOX_DOMAIN_GUIDE_FOR_AGENTS}.md`), refreshed `llms.txt`, and deterministic zero-dep generator `scripts/build-llms-full.mjs` producing `llms-full.txt` (verified in CI via `--check`).
  - Supply-chain & governance files: `.github/workflows/security-audit.yml` (`cargo audit`, pure-Rust TLS check, MIT-compatible license gate, `ShellCheck`), `.github/dependabot.yml` (`cargo` + `github-actions` only), GitHub Issue/PR templates, `CHANGELOG.md`, `CONTRIBUTING.md`, updated `SECURITY.md` CVD SLAs, and flagship `README.md` comparison matrix.
- **Wave 6 Red-Team Hardening & Final Standalone Release Verification (`M5`–`M6`):**
  - Independent white-box AppSec & MCP red-team audit remediating **13/13** findings (`M5-F01`–`M5-F13`, `0` open) across MCP confused-deputy/scope/host-escape/`confirm_token`/transport/prompt defenses, smart-proxy Corosync/QGA isolation, updater redirect/signature/cache integrity, idempotent secret/PII redaction, and Community-Scripts/Fail2Ban hardening, locked in by `sec_07`–`sec_09` (`187/187` Rust tests).
  - Final Stage M6 verification across custom-port `18090` 3-viewport headless Edge QA (`105` screens, `66` actions, `119` overflow & `116` Wave 4 geometry checks, `0` errors/leaks) and out-of-repo standalone release smokes (`18091` Local HTTP + WS + `/mcp`, `18092` Public Fortress TLS 1.3 + `/mcp`, CLI `mcp stdio --read-only`, `mcp setup`, `doctor --json`, `--self-test`, `config migrate`).

---

## [0.1.0] - 2026-12-30

### Added — Waves 1–5 Baseline
- **Wave 1 (Phases 1–8 — Full `:8006` Replacement):** Single-binary Rust (`axum 0.8`, `tokio`, `reqwest`, `tokio-tungstenite`, `rust-embed`) + zero-build Vanilla ES Modules (`web/`), PVE 6.x–9.x compatibility matrix, Hybrid Auth 1C (Mode A pass-through + 2FA + 90m renewal; Mode B Appliance + JIT `4401` ticket elevation), ordered multi-URL failover ring (`.no_proxy()` default), single-flight SSE hub, atomic `noVNC` (with Clipboard Auto-Typer) & Rust `pve-xtermjs` UTF-8 console bridges, zero-RAM streaming multipart uploads, 6-step Create VM & 5-step Create LXC wizards, lossless `PropString` codec, SHA1 `digest` locking & `/pending` diffs, PBS File-Restore browser, 1-Click APT Repo Switcher (`.list` & PVE 9 deb822 `.sources`), Anti-Lockout Guard, `Ctrl+K` Command Palette, and mobile-responsive drawer (`390x844`).
- **Wave 2 (`U1`–`U8` — Super-Operator Frontend):** Interactive 5-layer `<svg>` Network/SDN Topology Map, Squarified Storage Treemap with orphan detection, Git-style Snapshot DAG, Floating PiP + `2x2` Multi-Console Broadcast Grid, Command Snippets Drawer, 5-Rule Proactive Health Advisor, live Before->After What-If Placement Simulator, synced crosshair RRD charts + tree micro-bars, and PWA + dynamic canvas favicon + desktop UPID notifications.
- **Wave 3 (`W3-1`–`W3-7` — 3D Twin & DevSecOps Studio):** 60 FPS `<canvas>` Basalt 3D Prism Datacenter Matrix (with UPID energy arcs & 3D drag-to-migrate), `[[clusters]]` Multi-Cluster Fleet Switcher & 3-Archipelago Fleet Galaxy, 5-Stage Visual Firewall Packet Tracer (`POST /api/firewall/simulate`), Blueprint Studio / Multi-VM Stack Deployer / 4-Format IaC Exporter (`Proxmox CLI`, `Terraform`, `Ansible`, `Cloud-Init YAML`), and 100-revision Config Time-Machine with masked diffs and 1-click rollback.
- **Wave 4 (`W4-1`–`W4-3` — Calm Operator Geometry):** 48px 3-column Top Bar, `<= 8` grouped single-row desktop `.ws-tabs` with `.ws-subtabs`, symmetric 5-card KPI row, collapsible Summary Advisor banner, strict 6-column Top-10 grid, hover/select-mode tree checkboxes, and 115+ automated 3-viewport geometry checks.
- **Wave 5 (`S1`–`S5` — Security Hardening & Packaging):** Zero-hardcode 4-layer config engine + Runtime Settings Modal (`Ctrl+,`), dual security profiles (**Local / LAN Comfort** vs. **Public / Internet Fortress** with pure-Rust native **TLS 1.3** via `tokio-rustls` + `rcgen`), universal OWASP/HSTS middleware, `LoginJail` (`429` + `Retry-After`), trusted-proxy XFF/XFP resolution, independent Stage S3 White-Box AppSec audit (`9/9` findings `S3-F01`–`S3-F09` remediated, live-binary `tests/security_verification.rs`), hardened `systemd`/`fail2ban`/Proxmox VE Community-Scripts installers, and 3-target multi-arch GitHub Release CI.

---

## Upgrade, `schema_version` (`v0`/`v1` -> `v2`) Migration & Rollback Procedure

### Automatic Config Schema Migration
- Legacy `config.toml` files without `schema_version` (`v0`) or with `schema_version = 1` are migrated automatically in order (`v0 -> v1` normalizes `pve_url` -> `pve_urls`; `v1 -> v2` stamps `schema_version = 2` and adds default `update_check`, `update_channel`, and `self_update_enabled` keys when absent without touching ports, TLS paths, tokens, or `[[clusters]]`).
- Before rewriting, `pve-panel` copies the original byte-for-byte to `<config>.v<old>.bak` (`0600` on Unix; timestamped suffix on collision) and replaces `<config>` via temp file + `sync_all()` + atomic `rename()`.
- Under read-only `systemd` hardening (`ProtectSystem=strict` + `ReadOnlyPaths=/etc/pve-panel`), startup applies the migration in memory and logs a `WARN` recommending:
  ```bash
  pve-panel config migrate --config /etc/pve-panel/config.toml --dry-run
  sudo pve-panel config migrate --config /etc/pve-panel/config.toml
  ```
- Files with `schema_version > 2` fail closed to prevent silent downgrades.

### Verified Binary Upgrade & Rollback
1. **Upgrade:**
   ```bash
   sudo pve-panel self-update --yes
   # Or via Community-Scripts wrapper:
   sudo /usr/local/sbin/pve-panel-install --update
   ```
   Both paths verify `SHA256SUMS`, run `--self-test` before and after replacing the binary, preserve `/etc/pve-panel/` and `/var/lib/pve-panel/`, keep the previous binary at `/usr/local/bin/pve-panel.prev`, and roll back automatically if `--self-test` or `systemctl restart` fails.
2. **Manual Rollback (Binary + Config):**
   ```bash
   sudo systemctl stop pve-panel.service
   sudo cp -pf /usr/local/bin/pve-panel.prev /usr/local/bin/pve-panel
   sudo chmod 0755 /usr/local/bin/pve-panel
   # Optional: restore pre-migration config backup if rolling back to a v0/v1 binary:
   # sudo cp -pf /etc/pve-panel/config.toml.v1.bak /etc/pve-panel/config.toml
   sudo pve-panel --self-test --config /etc/pve-panel/config.toml
   sudo systemctl start pve-panel.service
   ```
