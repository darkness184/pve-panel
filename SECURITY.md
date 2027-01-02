# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `0.2.x` | Yes | Active development & security fixes |
| `0.1.x` | Maintenance | Upgrade to `0.2.x` recommended |
| `< 0.1.0` | No | Pre-release snapshots |

---

## Reporting a Vulnerability

**Do not open public issues with exploit payloads, proof-of-concept attack scripts, or unredacted credentials.**

To report a security vulnerability privately:

1. Use the repository's **GitHub Security Advisories** workflow (**Security -> Advisories -> Report a vulnerability**) on the published repository, or use the private security contact configured by the repository maintainer.
2. Include as much actionable detail as possible:
   - Affected component (`src/`, `web/`, `deploy/`, or `.github/workflows/`) and commit/tag
   - Active security profile (`Local / LAN Comfort` vs. `--public-mode` / `Public / Internet Fortress`) and redacted `pve-panel doctor` output (never raw secrets)
   - Minimal reproduction steps and observed vs. expected behavior
   - Impact assessment (e.g., auth bypass, MCP scope escalation, `confirm_token` bypass, secret leakage, XSS, CSRF/CSWSH, path traversal, updater tampering)

### Coordinated Vulnerability Disclosure (CVD) SLA & Advisory Policy

| Milestone | Target SLA | Policy |
| --- | --- | --- |
| **Initial Acknowledgement** | **`<= 72 hours`** | Private receipt confirmation and reporter contact channel. |
| **Triage & Severity Classification** | **`<= 7 days`** | Reproduce, classify CVSS severity (`Critical`/`High`/`Medium`/`Low`), identify affected profiles/transports. |
| **Critical / High Fix & Hotfix Release** | **`<= 7 days`** | Ship patched release with automated regression tests (`tests/security_verification.rs` / `tests/mcp_integration.rs`). |
| **Medium / Low Fix Target** | **`<= 30 days`** | Shipped in next scheduled maintenance release with regression tests. |
| **In-App Security Advisory Banner** | **Immediate on release** | For Critical/High advisories, maintainers publish a signed `release-manifest.json` (`ring::signature::ED25519`) setting `security_min_version`, `cve_ids`, and `advisory_url`. Running instances (6h zero-API-burn check) display a non-dismissible **Security Update Required** banner in `#workspace-main` without polling `api.github.com`. |
| **Public Disclosure** | **Coordinated post-patch** | Advisory published via GitHub Security Advisories after patched binaries and `SHA256SUMS` are available. |

---

## Scope

### In Scope
- Rust backend (`src/`), including configuration & `schema_version = 2` migrations (`src/config.rs`), TLS 1.3 engine (`src/tls.rs`), authentication/session/2FA/jail (`src/auth/`), OWASP middleware (`src/security.rs`), proxy/console WebSocket bridges, multi-cluster isolation, live OpenAPI 3.1 (`src/openapi.rs`), native MCP server (`src/mcp/`), update checker & `self-update` (`src/updater.rs`), redacted `doctor` (`src/doctor.rs`), and secret redaction (`src/error.rs`)
- Embedded Vanilla ES Module frontend (`web/`), including DOM sanitization (`web/js/lib/dom.js`), i18n interpolation (`web/js/lib/i18n.js`), Service Worker (`web/sw.js`), and console/IaC/Time-Machine/MCP key modal redaction
- Production deployment artifacts (`deploy/systemd/`, `deploy/fail2ban/`, `deploy/community-scripts/`) and CI/release/supply-chain workflows (`.github/workflows/`)

### Out of Scope
- Host OS kernel, container runtime, or hypervisor compromise
- Vulnerabilities inside upstream Proxmox VE (`pveproxy`, `pvedaemon`, `pve-cluster`)
- Volumetric L3/L4 network DDoS attacks
- Misconfigured external reverse proxies or firewalls outside `pve-panel`

---

## Security Profiles & Defaults

`pve-panel` supports two explicit security profiles configured via `public_mode` (`--public-mode` / `PVE_PANEL_PUBLIC_MODE`):

| Security Control | Local / LAN Comfort (`public_mode = false`, default) | Public / Internet Fortress (`public_mode = true`) |
| --- | --- | --- |
| **Transport / TLS** | Plain HTTP by default; opt-in native **TLS 1.3** via `--auto-tls` or `--tls-cert`/`--tls-key` | **Mandatory native TLS 1.3** (`rustls` + `ring`, zero OpenSSL); plain HTTP & TLS 1.2 rejected |
| **Certificate Resolution** | Explicit `--tls-cert`/`--tls-key` > `--auto-tls` persisted ECDSA P-256 | Explicit `--tls-cert`/`--tls-key` > readable Proxmox combined PEM (`/etc/pve/local/pveproxy-ssl.pem`, `pve-ssl.pem`) > persisted ECDSA P-256 in `<data_dir>/tls/` (`0600` on Unix) |
| **Session Cookies** | `HttpOnly; SameSite=Strict` (+ `Secure` over HTTPS / trusted-proxy HTTPS) | **Always `Secure; HttpOnly; SameSite=Strict`** |
| **HSTS Header** | Sent only on native HTTPS or trusted-proxy rightmost `X-Forwarded-Proto: https` | **Always sent** (`max-age=31536000; includeSubDomains`) |
| **Default Session Idle** | `480` minutes (override with `--session-idle-mins`) | `30` minutes (override with `--session-idle-mins`) |
| **Remember-Me Default** | Checked (`remember_me_days = 7`; server idle expiry still enforced) | Unchecked by default (opt-in; server idle expiry still enforced) |
| **Passwordless Auto-Entry** | Loopback only (guarded against DNS rebinding via `Host`/`:authority` & `Origin`) | **Strictly disabled** (even on loopback) |
| **Built-In Fail2ban (`429`)** | Progressive cooldown (`1–5: 0s`, `6–7: 15s`, `8–14: 60s`, `>=15: 900s` ban) for non-loopback peers; loopback exempt; live `pve-panel auth unlock` | **Progressive cooldown & hard ban enforced for all client IPs including loopback**; live `pve-panel auth unlock` |
| **`--public-origins`** | Normalized `http://` or `https://` allowlist | **Strictly `https://` only** (`http://` rejected at startup) |
| **Anti-CSRF & CSWSH** | Constant-time `X-Panel-CSRF` + scheme-aware `Origin` vs `Host`/`:authority` on HTTP mutations, login/TFA, and all `/ws/*` upgrades | Same strict enforcement over TLS 1.3 / ALPN `h2` |
| **OWASP Headers** | Universal CSP (`default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:`), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin` | Same + mandatory HSTS |

---

## Wave 6 Threat Model: Native MCP Server, `confirm_token`, QGA & Self-Updater

1. **Strict `/mcp` Bearer Isolation (Anti-CSRF / Anti-Auto-Mint):**
   - Streamable HTTP `/mcp` authenticates **exclusively** via `Authorization: Bearer pvep_<id8>_<secret43>` verified in constant time against hex `SHA-256(secret43)` stored in `0600` `<data_dir>/mcp_tokens.json`.
   - `/mcp` **ignores** `pve_panel_sid` browser cookies (preventing browser CSRF from calling AI tools) and **never** auto-mints Appliance Mode sessions even on loopback (`401 Unauthorized` + `WWW-Authenticate: Bearer realm="pve-panel-mcp"`). Failed attempts feed `LoginJail` (`429 RATE_LIMITED` + `Retry-After`) and emit secret-free `MCP_AUTH_FAIL`/`MCP_AUTH_OK`/`MCP_TOOL_CALL` audit logs.
2. **Least-Privilege Scopes & `stdio` Guardrails:**
   - Keys enforce `read < operator < admin` plus optional `allowed_clusters` and expiration timestamps.
   - `pve-panel mcp stdio` defaults to `operator`, hard-caps to `read` under `--read-only`, requires explicit `--allow-admin-stdio` for `admin`, and routes all logs to `stderr`.
3. **Ephemeral HMAC-SHA256 `confirm_token` & Indirect Prompt-Injection Defense:**
   - Destructive/high-impact tools default to `dry_run: true` (zero upstream mutations) and mint a short-lived (`300s`), single-use `pvec1.<payload>.<hmac>` token bound to `tool`, canonical sorted argument SHA-256, `caller_id`, `caller_scope`, `cluster_id`, `exp`, and a 128-bit CSPRNG nonce.
   - All untrusted Proxmox guest/host-originated telemetry across MCP `tools/call`, `resources/read`, and `prompts/get` (VM/CT names, Markdown notes/descriptions, raw configs, task logs, node/storage/pool/user names, firewall comments, host sensor labels, and QGA `out-data`/`err-data`) is wrapped inside `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>` (`src/mcp/untrusted.rs`) with case-insensitive whitespace/attribute breakout tag neutralization (`[ESCAPED_TELEMETRY_TAG]`), alongside `"untrusted_guest_output": true`. Panel-authored keys, schemas, status codes, tokens, and prompt instructions remain strictly outside the fence.
   - Hard server guards (`protection=1`, SHA1 `digest`, Anti-Lockout Guard, `reveal_secrets = false` in MCP IaC) remain enforced independently of LLM intent.
4. **QEMU Guest Agent (`--enable-mcp-guest-exec` Default Off), SPICE `.vv` & Cross-Cluster `remote_migrate`:**
   - MCP `guest_agent_exec` is **disabled by default** (`enable_mcp_guest_exec = false` / `GUEST_EXEC_DISABLED` across both `stdio` and `/mcp`, even for `admin` scope) and executes zero dry-run previews or upstream calls unless explicitly enabled via `--enable-mcp-guest-exec` (or `PVE_PANEL_ENABLE_MCP_GUEST_EXEC=true` / `enable_mcp_guest_exec = true`). When enabled, `admin` scope + two-step `confirm_token` + argv arrays + bounded timeouts (`<= 30s`) + output caps (`<= 64 KiB`) + `<untrusted_pve_telemetry>` fencing remain mandatory.
   - `set_user_password` requires `admin` scope + two-step `confirm_token` (or authenticated session + CSRF in UI) and never logs/echoes passwords.
   - SPICE `.vv` responses carry `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `delete-this-file=1`; raw `/api/pve/.../spiceproxy` remains blocked and `PVESPICE:` tickets are scrubbed.
   - Cross-cluster `remote_migrate` resolves target credentials strictly server-side inside `FleetRegistry` and never sends target cluster tokens to browsers.
5. **2026 CVE Shields (Panic Isolation, `5s` TLS Handshake Bounds & Real-Peer Loopback):**
   - The outermost HTTP router is wrapped in `tower_http::catch_panic::CatchPanicLayer` (with `[profile.release] panic = "unwind"`), returning sanitized `500` JSON (`{"error":{"code":"INTERNAL_ERROR","message":"internal server error"}}`) without backtraces, paths, or secrets while keeping the server healthy for subsequent requests.
   - Inbound (`src/tls.rs`) and outbound (`src/pve/client.rs`, `src/pve/ws_proxy.rs`, `src/updater.rs`) TLS handshakes enforce a strict `5s` timeout so stalled TCP peers cannot pin sockets or Tokio tasks.
   - Cleartext HTTP/2 upgrade (`Upgrade: h2c`, `HTTP2-Settings`) and non-`/ws/*` upgrades are rejected (`400`) prior to dispatch; all loopback-only privileges (Appliance auto-mint, Local Comfort `LoginJail` exemption, loopback DNS-rebinding guard) verify the real TCP `ConnectInfo<SocketAddr>` peer IP directly. Only a direct peer listed in `trusted_proxies` may supply a single valid `CF-Connecting-IP` (Cloudflare edge / local Tunnel), with `X-Forwarded-For` as fallback; forwarded external client IPs never inherit raw loopback auto-mint or `LoginJail` exemptions, and spoofed `X-Forwarded-For` / `X-Real-IP` / `Forwarded` / `Host` headers are ignored.
6. **Verified Self-Update & Redacted Diagnostics:**
   - `pve-panel self-update` rejects Zip-Slip/traversal asset names, streams bounded binaries (`<= 128 MiB`), verifies `SHA256SUMS` in constant time, runs `--self-test` before and after atomic `.prev` swap, and rolls back automatically on failure without touching `config.toml`, tokens, TLS certs, or `data_dir`.
   - `pve-panel doctor` and `GET /api/system/diagnostics` aggressively scrub all IPv4/IPv6 addresses, URL hostnames, OS user paths, and credentials before returning or printing.

---

## Production Hardening Checklist

1. **Enable Public Fortress (`public_mode = true`)** whenever exposing `pve-panel` beyond a trusted LAN or loopback interface.
2. **Use CA-Signed / ACME Certificates:** Supply `--tls-cert` and `--tls-key` (owned by `pve-panel`, key `0600`) rather than relying on the self-signed auto-TLS fallback on internet-facing hosts.
3. **Prefer Pass-Through Auth + `--require-tfa`:** Mode A delegates authentication to native Proxmox VE realms (`pam`, `pve`, `ldap`, `ad`, `openid`) with 90-minute ticket auto-renewal. Enabling `--require-tfa` fails closed unless a Proxmox VE 2FA/TOTP challenge is completed (and blocks API tokens at startup).
4. **Scope MCP Keys Tightly:** Default AI agents to `--scope read` (or time-limited `--scope operator --expires-days 90 --clusters <id>`); keep `admin` keys short-lived and never store plaintext `pvep_*` keys in client config files (use `pve-panel mcp setup`, which references `${PVE_PANEL_MCP_TOKEN}`).
5. **Protect Appliance Tokens with `--token-file` (`0600`):** Avoid passing tokens in shell history or process arguments; store tokens in a `0600` owner-only file (`token_file = "/etc/pve-panel/token"`) scoped to a least-privilege Proxmox VE role with Privilege Separation enabled, and always set `panel_password` on non-loopback binds.
6. **Configure `--trusted-proxies` Explicitly:** Only list exact reverse-proxy IP/CIDR addresses (e.g., `127.0.0.1/32`, `::1/128`). `pve-panel` ignores `X-Forwarded-For` and `X-Forwarded-Proto` from untrusted peers, walks `X-Forwarded-For` right-to-left, and inspects the rightmost `X-Forwarded-Proto` hop.
7. **Verify Upstream Proxmox TLS:** Prefer `ca_cert = "/etc/pve-panel/pve-root-ca.pem"` over `insecure = true`.
8. **Layer Host Fail2Ban & Systemd Hardening:** Run under `deploy/systemd/pve-panel.service` (`ProtectSystem=strict`, `NoNewPrivileges=true`, `ReadOnlyPaths=/etc/pve-panel`) and deploy `deploy/fail2ban/pve-panel.conf` + `deploy/fail2ban/jail.d/pve-panel.conf` for L3/L4 firewall bans on `AUTH_FAIL` and `AUTH_LOCKOUT` events.
9. **Verify Release Artifacts:** Always validate downloaded binaries against `SHA256SUMS` using `sha256sum -c --strict SHA256SUMS` (or `pve-panel self-update`).

---

## Secrets Handling

- Upstream Proxmox credentials (`PVEAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, `vncticket`, `PVESPICE:`) are stored exclusively in server-side memory and never sent to browsers, DOM, `localStorage`, SSE payloads, OpenAPI JSON, or WebSocket URLs.
- Structured error envelopes, MCP responses, `doctor` diagnostics, and `tracing` audit logs (`AUTH_OK`, `AUTH_FAIL`, `AUTH_LOCKOUT`, `MUTATION`, `MCP_AUTH_OK`, `MCP_AUTH_FAIL`, `MCP_TOOL_CALL`) scrub tokens, `pvep_*` keys, passwords, quoted secrets, CSRF tokens, `otpauth://` URIs, Corosync authkeys, URL userinfo, and PEM private key blocks via `src/error.rs`, `src/security.rs`, and `src/doctor.rs`.
- Never commit `config.toml`, API tokens, `mcp_tokens.json`, TLS private keys, or environment files containing secrets to source control.

---

## Independent Security Audit & Residual Limitations

An independent Stage S3 white-box AppSec pentest audit identified **9 findings** (`S3-F01`–`S3-F09`: `0` Critical, `3` High, `4` Medium, `2` Low). All 9 findings were remediated and locked down with automated regression tests (`tests/security_verification.rs` `sec_01`–`sec_06` plus unit and frontend tests). Weekly supply-chain checks run in [`.github/workflows/security-audit.yml`](.github/workflows/security-audit.yml).

See [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) for the complete vulnerability register, security control verification matrix, and accepted residual operational limitations.
