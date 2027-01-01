# 01 — System Architecture, Security, Failover & Streaming

## 1. Layered Configuration (`src/config.rs`)
Precedence: **Defaults -> `config.toml` (`--config`) -> Env Vars (`PVE_PANEL_*`) -> CLI Flags (`clap`)**.
- `--listen <IP:PORT>` (default `127.0.0.1:8007`)
- `--pve-urls <URL1,URL2,...>` (comma-separated cluster nodes for failover; alias `--pve-url`)
- `--token <USER@REALM!TOKENID=UUID>` (optional; enables Appliance Mode)
- `--panel-password <SECRET>` (optional password protecting `:8007` in Appliance Mode)
- `--insecure` (accept self-signed TLS), `--ca-cert <PATH>`, `--use-system-proxy` (default false; `.no_proxy()` by default)
- `--dev-web-dir <PATH>` (live disk assets instead of `rust-embed`)
- `--mock-pve` (run built-in realistic 2-node Proxmox 8.4/9.2 cluster simulator)
- `--poll-interval-ms <MS>` (default `2500`)

**Security Startup Guard:** If `--token` is set and `--listen` is non-loopback without `--panel-password`, log a clear `WARN` banner (or require `--allow-unauthenticated-lan`).

## 2. Hybrid Authentication (Choice 1C — `src/auth/`)
Never expose upstream `PVEAPIToken` or `PVEAuthCookie` to browser JS. Store upstream credentials in an encrypted/server-side session map (`DashMap<SessionId, PanelSession>`) keyed by `HttpOnly; SameSite=Strict` cookie `pve_panel_sid` + `X-Panel-CSRF` token.
- **Mode A (Pass-Through PVE Login — default when `--token` omitted):**
  - Fetch realms via `GET /api2/json/access/domains`.
  - Authenticate via `POST /api2/json/access/ticket` -> handles both standard login and 2FA/TOTP step (`PVE:!tfa!...` challenge -> `POST /api/auth/tfa`).
  - Background task auto-renews active PVE tickets every 90 minutes (before 2h expiry).
- **Mode B (Pre-Configured Appliance Mode — when `--token` provided):**
  - Optional `--panel-password` gate for `:8007`.
  - Uses `Authorization: PVEAPIToken=...` for REST & QEMU `vncproxy`.
  - **Just-In-Time Ticket Elevation (`POST /api/auth/elevate-ticket`):** Since Proxmox `termproxy` rejects `!` in API Tokens, opening Node Shell or LXC Console prompts once for PVE username/password to cache a `PVEAuthCookie` in the session for 2 hours.

## 3. Multi-Node Failover Client (Choice 3B — `src/pve/client.rs`)
- Ordered URL ring (`Vec<Url>`) + `AtomicUsize` active node index.
- On TCP error/timeout or HTTP `502/503/504`, rotate to `(idx + 1) % len`, retry idempotent `GET` once, and publish failover node state via SSE.

## 4. Single-Flight Collector & SSE Hub (`src/pve/collector.rs`)
- One background task polls `/cluster/resources`, `/cluster/tasks`, and `/cluster/status` every `poll_interval_ms`, updating `Arc<RwLock<ClusterSnapshot>>` and broadcasting diffs over `GET /api/events` (SSE) so multiple browser tabs never hammer Perl `pveproxy`.

## 5. Zero-RAM Upload Streaming (`src/routes/storage.rs`)
- Disable `DefaultBodyLimit` on `POST /api/nodes/:node/storage/:storage/upload`.
- Pipe `axum::body::Body::into_data_stream()` directly into `reqwest::Body::wrap_stream(...)` preserving `Content-Type` multipart boundary and `Content-Length`. Route directly to `{node}`'s resolved URL when possible.
