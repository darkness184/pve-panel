# pve-panel — Independent White-Box Application Security Audit Report (Stage S3)

## 1. Audit Metadata & Executive Summary

| Field | Value |
| --- | --- |
| **Audit Date** | `2026-12-30` |
| **Target Project** | `pve-panel` `v0.1.0` (Single-Binary Rust + Zero-Build Vanilla ES Modules Proxmox VE `:8006` Replacement) |
| **Audit Baseline Commit** | `3a54365` (Stage S2 Dual-Profile Security Engine, on top of S1 `7101307` and Wave 4 `b29b552`) |
| **Auditor Role** | Independent White-Box Application Security Audit |
| **Test Environment** | Windows `x86_64`, Rust (`rustc`/`cargo`, pure-Rust `rustls` + `ring`), Node.js (syntax + pure-Node unit tests), Headless Microsoft Edge CDP (`1366x768`, `1920x1080`, `390x844`) |
| **In-Scope** | Rust backend (`src/**`), Vanilla ES Module frontend (`web/**`), configuration & secret-file handling (`src/config.rs`, `src/tls.rs`), authentication/session/2FA/jail (`src/auth/**`), OWASP middleware & path/identifier guards (`src/security.rs`, `src/web_assets.rs`, `src/routes/**`), multi-cluster fleet & WebSocket/SSE bridges (`src/pve/**`), and `Cargo.lock` cryptographic supply chain |
| **Out-of-Scope** | Host OS kernel/hypervisor compromise, volumetric L3/L4 network DDoS, upstream Proxmox VE (`pveproxy`/`pvedaemon`) zero-days, physical console access, and external reverse-proxy misconfiguration outside `pve-panel` |

### Executive Verdict

During adversarial white-box source inspection and custom-port live-binary penetration testing of Stage S1/S2, **9 genuine security findings** were identified (`0` Critical, **`3` High**, **`4` Medium**, **`2` Low**). **All 9 findings (`S3-F01`–`S3-F09`) were remediated in `src/` and `web/js/lib/dom.js` and covered by automated unit, frontend, and live-binary regression tests.**

- **Remaining Open Critical / High / Medium / Low Findings:** **`0`**
- **Automated Verification Result:** **152 / 152** Rust tests PASS (`125` unit + `21` `qa_e2e` + `6` live-binary `security_verification`), **94 / 94** JS/MJS syntax checks PASS, **20 / 20** pure-Node frontend unit sections PASS, and **Headless Edge Browser QA** PASS (`101` screens, `61` actions, `118` overflow checks, `115` Wave 4 geometry checks, `0` console/HTTP/network/overflow errors, `0` leak deltas).
- **Accepted Residual Operational Limitations:** Documented transparently in Section 6 (in-memory per-instance lockout/session store, Windows lack of Unix `0600` mode bits, self-signed auto-TLS browser trust warning, `--require-tfa` dependency on upstream Proxmox realm 2FA, TLS 1.3-only client compatibility, and `style-src 'unsafe-inline'` CSP note).

---

## 2. Architecture, Trust Boundaries & Security Profiles

### 2.1 Trust Boundaries

```text
[Untrusted Browser / Client]
   │  HTTP/1.1 or HTTP/2 over TLS 1.3 (Public Fortress) / HTTP or TLS 1.3 (Local Comfort)
   │  Boundary B1: owasp_and_audit_middleware (OWASP headers, conditional HSTS,
   │               3-pass raw URI traversal guard, ?cluster= validation,
   │               Guard 3 non-JSON extractor wrapping & secret scrubbing)
   ▼
[pve-panel Single Binary]
   │  Boundary B2: Auth & Anti-CSRF / CSWSH
   │    - HttpOnly; SameSite=Strict (+ Secure on HTTPS/Public) pve_panel_sid cookie
   │    - Constant-time X-Panel-CSRF on all HTTP mutations and /ws/* upgrades
   │    - Scheme-aware Origin + Host/:authority + loopback DNS-rebinding checks
   │    - LoginJail sliding-window fail2ban (429 + Retry-After) + trusted-proxy XFF/XFP
   │    - Bounded in-memory SessionStore (tfa_verified enforcement, idle + absolute TTL)
   │  Boundary B3: FleetRegistry Multi-Cluster Isolation
   │    - Strict per-cluster token & ticket scoping (no cross-cluster credential reuse)
   ▼
[Upstream Proxmox VE Nodes (:8006) or Built-In --mock-pve 3-Cluster Simulator]
      Pure-Rust rustls (ring), .no_proxy() default, server-side PVEAuthCookie/PVEAPIToken only
```

### 2.2 Dual-Profile Comparison

| Control | Local / LAN Comfort (Default) | Public / Internet Fortress (`--public-mode`) |
| --- | --- | --- |
| **Transport / TLS** | Plain HTTP by default; opt-in native TLS 1.3 via `--auto-tls` or `--tls-cert`/`--tls-key` | **Always native TLS 1.3** (`explicit` > PVE combined PEM reuse > auto-generated ECDSA P-256 persisted in `<data_dir>/tls/`); TLS 1.2 and plain HTTP rejected |
| **Session Cookie `Secure`** | Absent on plain HTTP; set on native TLS or trusted-proxy HTTPS | **Always `Secure; HttpOnly; SameSite=Strict`** |
| **HSTS Header** | Emitted only on HTTPS / trusted-proxy rightmost `X-Forwarded-Proto: https` | **Always emitted** (`max-age=31536000; includeSubDomains`) |
| **Default Idle Timeout** | `480` minutes (explicit `--session-idle-mins` honored) | `30` minutes (explicit `--session-idle-mins` honored) |
| **Remember-Me Default** | Checked by default (`Max-Age = remember_me_days * 86400`; idle expiry still enforced) | Unchecked by default (`Max-Age` omitted unless user opts in; idle expiry still enforced) |
| **Passwordless Appliance Auto-Mint** | Loopback only (guarded against DNS rebinding via `Host`/`:authority` & `Origin` checks), or LAN with `--allow-unauthenticated-lan` | **Strictly disabled** (even on loopback; requires `--panel-password` or Pass-Through login) |
| **Fail2ban IP Jail (`429`)** | Enforced for non-loopback clients; loopback exempt to prevent local dev lockouts | **Enforced for all client IPs including loopback** |
| **`--public-origins` Scheme** | Normalized `http://` or `https://` allowlist | **Strictly `https://` only** (`http://` rejected at startup and runtime) |
| **`--require-tfa`** | Optional; when enabled, rejects API tokens (primary, `[[clusters]]`, runtime) and requires `PVE:!tfa!` completion | Supported & recommended; fail-closed at startup and across session/cluster/WS/elevation layers |

---

## 3. Audit Methodology

1. **White-Box Source Audit:** Line-by-line review of `src/error.rs`, `src/config.rs`, `src/tls.rs`, `src/security.rs`, `src/web_assets.rs`, `src/auth/{mod.rs,routes.rs,session.rs,jail.rs}`, `src/pve/{ws_proxy.rs,fleet.rs,client.rs,collector.rs,blueprints.rs,journal.rs,firewall_sim.rs}`, `src/routes/{proxy.rs,storage.rs,node.rs,guest.rs,cluster.rs}`, `src/lib.rs`, `src/main.rs`, `web/index.html`, `web/sw.js`, and `web/js/**`.
2. **Independent Live-Binary Penetration Testing (`tests/security_verification.rs`):** Spawns the compiled `pve-panel` binary on ephemeral non-`8007` custom ports across Public Fortress, Local Comfort, Trusted Proxy, and `--require-tfa` profiles, testing TLS 1.2 rejection, TLS 1.3 + ALPN `h2`, HTTP/2 same-origin mutations, Login CSRF, DNS rebinding, WSS across all 4 console endpoints, SSE, rotating spoofed `X-Forwarded-For`, multi-hop `X-Forwarded-Proto`, raw TCP single/double-encoded traversals, malformed JSON secret redaction, live captured stdout/stderr audit logs, 3-cluster isolation, oversized >2 MiB bodies, and 16-thread concurrency stress.
3. **Frontend & Browser Security QA:** Pure-Node DOM/URI scheme bypass tests (`scripts/test-stage10-ux.mjs` Section 20) and full Headless Microsoft Edge CDP suite (`scripts/qa-browser.mjs --dev`) including XSS probes across `--brand-title`, runtime cluster names, blueprints, firewall comments, aliases, guest notes, and `Ctrl+K`.
4. **Static, Anti-Hardcode & Supply-Chain Verification:** Automated checks across `src/`, `tests/`, `web/`, `scripts/`, and `Cargo.lock` confirming zero stubs, zero unsafe DOM sinks (`innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`), zero hardcoded ports/origins outside `src/config.rs` defaults, zero `package.json`/`node_modules`, and zero `openssl`/`openssl-sys`/`aws-lc-rs`/`aws-lc-sys`/`native-tls` crates.

---

## 4. Vulnerability Findings & Remediation Register (`S3-F01`–`S3-F09`)

### Summary Table

| ID | Severity | Component | Title | Status | Regression Test(s) |
| --- | --- | --- | --- | --- | --- |
| **S3-F01** | **High** | `src/error.rs` | Quoted secret bypass in `redact_after_prefix` & missing CSRF/TOML redaction prefixes | **Fixed & Verified** | `error::tests::s3_sanitize_redacts_quoted_secrets_csrf_panel_password_and_extractor_echoes`, `sec_05` |
| **S3-F02** | **High** | `src/auth/{mod.rs,routes.rs}`, `src/pve/ws_proxy.rs` | DNS-rebinding auto-mint on loopback Appliance `GET /api/auth/status` & duplicate/spoofed `Host`/`Origin` bypass | **Fixed & Verified** | `sec_01`, `sec_02` |
| **S3-F03** | **High** | `src/tls.rs`, `src/auth/{mod.rs,routes.rs}`, `src/config.rs` | HTTP/2 `:authority` same-origin rejection over ALPN `h2`, Login/TFA CSRF gap, and `http://` in `--public-origins` under `--public-mode` | **Fixed & Verified** | `sec_01`, `sec_04`, `config::tests::s2_tls_pair_validation_token_file_perms_precedence_and_require_tfa_appliance` |
| **S3-F04** | **Medium** | `src/config.rs`, `src/auth/{session.rs,mod.rs,routes.rs}`, `src/pve/{fleet.rs,ws_proxy.rs}` | `--require-tfa` gaps on secondary/runtime cluster tokens, missing `tfa_verified` enforcement, unlimited TFA challenge retries & missing jail accounting | **Fixed & Verified** | `sec_04`, `auth::session::tests::s3_idle_check_never_panics_on_future_last_seen_and_tfa_flag_enforced`, `config::tests::s2_tls_pair_validation_token_file_perms_precedence_and_require_tfa_appliance` |
| **S3-F05** | **Medium** | `src/auth/session.rs` | Unchecked `Instant::duration_since` panic risk under concurrency (`panic = "abort"`), missing idle check on ticket grant/renewal, and unbounded session/challenge maps | **Fixed & Verified** | `auth::session::tests::s3_idle_check_never_panics_on_future_last_seen_and_tfa_flag_enforced`, `sec_06` |
| **S3-F06** | **Medium** | `src/security.rs`, `src/web_assets.rs`, `src/routes/{proxy.rs,storage.rs}`, `src/pve/fleet.rs` | Double-encoded path traversal (`%252e%252e`, `%252f`, `%255c`, `%2500`) & unvalidated `?cluster=` / lossy UTF-8 query decoding | **Fixed & Verified** | `security::tests::s3_xfp_uses_rightmost_hop_double_encoded_traversal_blocked_and_unicode_audit_scrubbed`, `sec_05` |
| **S3-F07** | **Medium** | `src/security.rs`, `src/error.rs`, `src/auth/routes.rs`, `src/routes/node.rs` | Axum `Json<T>` extractor plain-text `422` secret echo & raw `{e}` ACME JSON error formatting | **Fixed & Verified** | `error::tests::s3_sanitize_redacts_quoted_secrets_csrf_panel_password_and_extractor_echoes`, `sec_05` |
| **S3-F08** | **Low** | `src/security.rs`, `src/config.rs` | Leftmost `X-Forwarded-Proto` hop trust, embedded userinfo in PVE URLs / raw `Debug` URLs, and Unicode line/BiDi log-injection characters | **Fixed & Verified** | `security::tests::s3_xfp_uses_rightmost_hop_double_encoded_traversal_blocked_and_unicode_audit_scrubbed`, `sec_03`, `config::tests::s2_tls_pair_validation_token_file_perms_precedence_and_require_tfa_appliance` |
| **S3-F09** | **Low** | `web/js/lib/dom.js` | WHATWG ASCII control-character URI scheme bypass (`java\tscript:`), uncovered `formaction`/`xlink:href`, and case-sensitive blocked DOM props | **Fixed & Verified** | `scripts/test-stage10-ux.mjs` Section 20 |

### Technical Details of Remediations

- **`S3-F01` (High — Secret Redaction Bypass):** `redact_after_prefix` previously stopped at the first `"` or `'` immediately after `=` (skip length `0`), transforming `password="MySecret"` into `password=[REDACTED]"MySecret"` and leaking the quoted secret. Fixed via `compute_secret_value_skip` consuming full `"..."`, `'...'`, and `\"...\"` values; added `x-panel-csrf:`, `x-panel-csrf=`, `csrf_token=`, `tfa-challenge=`, `tfa_ticket=`, `panel_password=`, `panel-password=` prefixes, JSON keys, and TOML spaced-assignment (`key = "val"`) redaction.
- **`S3-F02` (High — DNS Rebinding & Header Smuggling):** Passwordless loopback Appliance auto-mint on `GET /api/auth/status` did not verify `Host` or `Origin`, permitting DNS rebinding (`rebind.attacker.example -> 127.0.0.1`) to mint an authenticated session cookie. Additionally, `is_request_origin_allowed_with_scheme` did not reject duplicate `Origin`/`Host` headers, `Host` vs `:authority` mismatches, or spoofed non-loopback `Host: evil.example` + `Origin: https://evil.example` pairs against a loopback listener. Fixed via `AuthManager::verify_request_origin`, `AuthManager::can_auto_mint_for_request`, `is_loopback_host_name`, and `is_request_origin_allowed_full`.
- **`S3-F03` (High — HTTP/2 `:authority`, Login CSRF & Public Origin Downgrade):** `serve_https` advertises ALPN `h2`, where modern browsers transmit `:authority` instead of `Host`, causing same-origin mutations over HTTP/2 to fail `403`. Conversely, `POST /api/auth/login` and `POST /api/auth/tfa` skipped `Origin` validation (enabling Login CSRF), and `--public-mode` accepted plain `http://` entries in `--public-origins`. Fixed by populating `Host` from `uri.authority()` in `src/tls.rs`, supporting `uri_authority` in `is_request_origin_allowed_full`, enforcing `verify_request_origin` on `/api/auth/login` and `/api/auth/tfa`, and rejecting `http://` `--public-origins` when `public_mode == true`.
- **`S3-F04` (Medium — `--require-tfa` Completeness & Brute-Force Cap):** `--require-tfa` startup validation only inspected top-level `token`, missing secondary `[[clusters]]` tokens and runtime `POST /api/clusters` tokens. `PanelSession`/`ElevatedTicket` lacked an explicit `tfa_verified: bool` check; inline `totp` elevation did not verify `!ticket.is_empty() && !ticket.starts_with("PVE:!tfa!")`; `require_tfa_not_satisfied` did not feed `LoginJail`; and `PendingTfaChallenge` had no per-challenge retry cap. Fixed across `src/config.rs`, `src/auth/{session.rs,mod.rs,routes.rs}`, `src/pve/fleet.rs`, and `src/pve/ws_proxy.rs` (including `MAX_TFA_CHALLENGE_ATTEMPTS = 5` burning the challenge on exhaustion or lockout).
- **`S3-F05` (Medium — Session Panic & Unbounded Maps):** Four `now.duration_since(...)` calls in `src/auth/session.rs` could panic (aborting the release binary via `panic = "abort"`) if a concurrent `get_valid` updated `last_seen_at` after `now` was captured. `set_cluster_ticket` and `collect_due_ticket_renewals` checked only absolute expiry, not idle expiry, and `sessions`/`tfa_challenges` had no upper cap between 60s purge ticks. Fixed with `saturating_duration_since`, `is_expired_with_idle`, and bounded eviction (`MAX_ACTIVE_SESSIONS = 8_192`, `MAX_PENDING_TFA_CHALLENGES = 4_096`).
- **`S3-F06` (Medium — Double-Encoded Traversal & Query Isolation):** Single-pass percent decoding allowed `%252e%252e`, `%252f`, `%255c`, and `%2500` past raw URI / static asset / storage volid / proxy segment checks; malformed `?cluster=` on standard API routes was ignored and `fleet.rs` decoded query values with lossy UTF-8. Fixed with 3-pass iterative percent decoding in `validate_raw_api_uri_path` and `normalize_asset_path`, rejecting `%` in `proxy.rs::validate_path_segment`, second decode pass in `storage.rs::decode_and_validate_volid`, middleware-wide `validate_cluster_query_if_present`, and strict UTF-8 decoding in `fleet.rs`.
- **`S3-F07` (Medium — Extractor Rejection Secret Echo):** Axum's default `Json<T>` rejection returned plain-text `422` echoing malformed field values (including passwords/tokens), and `src/routes/node.rs` ACME handlers formatted `{e}` directly. Fixed via Guard 3 in `owasp_and_audit_middleware` wrapping & scrubbing non-JSON API/WS `4xx`/`5xx` responses through `sanitize_extractor_rejection` into structured JSON `ErrorEnvelope`, bounded `Bytes` parsing (`MAX_AUTH_BODY_BYTES = 64 KiB`) in `src/auth/routes.rs`, and scrubbed error messages in `src/routes/node.rs`.
- **`S3-F08` (Low — Proxy Hop, URL Userinfo & Unicode Log Hygiene):** `is_https_request` read the leftmost `X-Forwarded-Proto` token (spoofable before a proxy appends the real scheme) instead of the rightmost trusted hop; `parse_pve_urls` accepted embedded `user:pass@` credentials and `AppConfig`/`ClusterProfileConfig` `Debug` logged raw URLs; `sanitize_audit_field` left Unicode Line/Paragraph Separators (`\u{2028}`, `\u{2029}`) and BiDi overrides intact. All three fixed in `src/security.rs` and `src/config.rs`.
- **`S3-F09` (Low — Frontend DOM URI & Attribute Sanitization):** `web/js/lib/dom.js` `el()` checked `UNSAFE_URI_RE` without stripping WHATWG ASCII control/whitespace characters (`java\tscript:`, `java\r\nscript:`), did not guard `formaction` or `xlink:href`, and matched `BLOCKED_DOM_PROPS` case-sensitively (`SRCDOC`, `INNERHTML`). Fixed via exported `isUnsafeUri(val)` and case-insensitive `BLOCKED_DOM_PROPS` / `URI_ATTRS` enforcement.

---

## 5. Security Control Verification Matrix

| Security Control Domain | Verification Method & Test Name(s) | Result |
| --- | --- | --- |
| **Dual-Profile Defaults & Precedence** (`Local Comfort` vs `Public Fortress`, idle `480` vs `30`, explicit override) | `config::tests::s2_public_mode_idle_override_profile_label_and_layering`, `qa_21`, `sec_01`, `sec_02`, `sec_03` | **PASS** |
| **Native TLS 1.3-Only, TLS 1.2 Rejection, Plain HTTP Rejection, ALPN `h2`, Cert Precedence & Persistence** | `tls::tests::s2_*`, `qa_21`, `sec_01`, `sec_04` | **PASS** |
| **Session Cookies (`HttpOnly`, `SameSite=Strict`, `Secure`, `remember_me` `Max-Age=604800` vs ephemeral)** | `auth::session::tests::session_cookie_attributes_are_httponly_and_samesite_strict`, `qa_21`, `sec_01`, `sec_02`, browser `s2-remember-me-persistent-cookie-cdp` | **PASS** |
| **Deterministic Idle Expiry (even w/ `remember_me: true`) & Logout / Single-Use 2FA Replay Revocation** | `auth::session::tests::s2_session_remember_me_long_ttl_still_enforces_idle_expiry`, `sec_01`, `sec_03` | **PASS** |
| **`--require-tfa` Startup & Runtime Fail-Closed (Primary/Secondary/Runtime Tokens, `tfa_verified`, 5-Attempt Cap)** | `config::tests::s2_tls_pair_validation_...`, `auth::session::tests::s3_idle_check_...`, `sec_04` | **PASS** |
| **HTTP/2 `:authority` & HTTP/1.1 Anti-CSRF, Login/TFA Origin Checks & DNS-Rebinding Auto-Mint Defense** | `sec_01`, `sec_02`, `qa_06`, `qa_18` | **PASS** |
| **CSWSH Defense Across All 4 `/ws/*` Console Endpoints (Dynamic Port, Same-Origin, `Origin: null`, Bad CSRF)** | `pve::ws_proxy::tests::s1_ws_allows_configured_public_origin_and_rejects_unlisted`, `qa_03`, `qa_21`, `sec_01`, `sec_02` | **PASS** |
| **Fail2ban Sliding-Window Lockout (`429 RATE_LIMITED` + `Retry-After`) & Loopback Policy** | `auth::jail::tests::s2_jail_*`, `sec_03`, `sec_05`, browser `s2-isolated-429-lockout-and-dynamic-remember-ui` | **PASS** |
| **Trusted-Proxy `X-Forwarded-For` & Rightmost `X-Forwarded-Proto` Spoof Resistance** | `security::tests::s2_client_ip_and_xfp_*`, `security::tests::s3_xfp_uses_rightmost_hop_*`, `sec_03` | **PASS** |
| **Universal Non-Duplicated OWASP Headers (`CSP`, `XFO`, `nosniff`, `Referrer-Policy`) & Conditional HSTS** | `security::tests::s2_owasp_headers_*`, `qa_21`, `sec_01`, `sec_02`, `sec_03`, browser QA (`0` CSP violations) | **PASS** |
| **Single- & Double-Encoded Traversal (`%2e%2e`, `%252e%252e`, `%252f`, `%255c`, `%2500`) & Strict Identifiers** | `security::tests::s2_strict_identifier_*`, `security::tests::s3_xfp_uses_rightmost_hop_*`, `web_assets::tests::*`, `sec_05` | **PASS** |
| **Multi-Cluster Credential & Session Isolation (3 Independent Clusters, `428 TICKET_REQUIRED`)** | `qa_14`, `qa_18`, `qa_19`, `sec_06` | **PASS** |
| **XSS Prevention (DOM Sink Hardening, URI Control-Char Blocking, `--brand-title` & Guest/Cluster/Blueprint/Firewall Probes)** | `scripts/test-stage10-ux.mjs` Section 20, `sec_01`, `sec_06`, `qa-browser.mjs` (6 live XSS probes, `window.__xss === null`) | **PASS** |
| **Secret, Quoted-Secret, PEM & Extractor-Error Redaction + Live Binary Audit Logs (`AUTH_OK`/`AUTH_FAIL`/`AUTH_LOCKOUT`/`MUTATION`)** | `error::tests::s3_sanitize_*`, `security::tests::s2_audit_events_*`, `sec_05` | **PASS** |
| **Concurrency Stability (16-Thread `SessionStore` + 24-Task `LoginJail`), Oversized Body Handling & Supply Chain** | `tests::s1_zero_hardcode_runtime_and_frontend_audit`, `sec_06` | **PASS** |

---

## 6. Accepted Residual Limitations & Operational Recommendations

### Accepted Residual Limitations (By Design)
1. **In-Memory `LoginJail` and `SessionStore`:** Active sessions and fail2ban lockouts live in process memory (`DashMap`). They reset on process restart and are not replicated across horizontally scaled instances. (`pve-panel` is architected as a single-binary control plane; multi-replica deployments should front it with an external edge rate-limiter/WAF.)
2. **Windows File Permission Semantics:** On Unix/Linux, `--token-file` and auto-generated `<data_dir>/tls/panel-key.pem` enforce owner-only `0600` (`mode & 0o077 == 0`) permissions. Windows NTFS does not expose POSIX mode bits; operators running on Windows should restrict NTFS ACLs on `--data-dir` and `--token-file` to the service account.
3. **Self-Signed Auto-TLS Browser Warnings:** When `--public-mode` falls back to auto-generated ECDSA P-256 certificates (when neither `--tls-cert`/`--tls-key` nor readable Proxmox PEMs are present), browsers display a self-signed certificate warning, and HSTS pins HTTPS on that host/port. Replace with a CA-signed or ACME-issued certificate via `--tls-cert` and `--tls-key` for internet-facing deployments.
4. **`--require-tfa` Depends on Proxmox VE Realm 2FA:** `pve-panel` intentionally stores no local password or TOTP database. `--require-tfa` verifies that upstream Proxmox VE issued and completed a `PVE:!tfa!` challenge (and fails closed in API-token Appliance Mode). Operators must configure TOTP/WebAuthn on each Proxmox VE user account.
5. **TLS 1.3-Only Policy:** `serve_https` intentionally negotiates TLS 1.3 only (`&[&rustls::version::TLS13]`). Legacy TLS 1.2 clients are rejected by design.
6. **CSP `style-src 'self' 'unsafe-inline'`:** Retained for dynamic runtime CSS variables and inline layout sizing across charts, treemap, topology, and console overlays; `default-src 'self'` strictly blocks all inline scripts (`script-src` inherits `'self'`, zero `unsafe-inline` or `unsafe-eval`).

### Prioritized Hardening Recommendations
1. **P1 — Production Certificate Automation:** Supply CA-signed / Let's Encrypt certificates via `--tls-cert` and `--tls-key` (or run directly on a Proxmox node with ACME-managed `/etc/pve/local/pveproxy-ssl.pem`) for public deployments.
2. **P1 — Central Audit Log Shipping:** Forward `pve-panel`'s structured `AUTH_OK`, `AUTH_FAIL`, `AUTH_LOCKOUT`, and `MUTATION` `tracing` logs from `systemd`/`journald` to an external SIEM or log collector.
3. **P2 — Least-Privilege Proxmox API Tokens:** When using Mode B Appliance Mode, scope `--token-file` tokens to dedicated non-root PVE roles with `Privilege Separation` enabled rather than full `root@pam`.
4. **P2 — Edge Rate Limiting for Multi-Replica / Public Setups:** Pair `--trusted-proxies <proxy-cidr>` with reverse-proxy connection/request rate limiting when exposing `pve-panel` over the public internet.
5. **P3 — Optional Persistent/Shared Lockout Store:** Consider an optional SQLite/file-backed lockout journal in a future release if restart-persistent bans are required on standalone public hosts.

---

## 7. Verification Commands & Final Measured Metrics

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo build
cargo test
node --check web\sw.js  # + all web\js\*.js, web\vendor\*.js, scripts\*.mjs (94 files)
node scripts/test-stage10-ux.mjs
node scripts/qa-browser.mjs --dev
git diff --check
```

| Verification Gate | Measured Result | Verdict |
| --- | --- | --- |
| **`cargo fmt --check`** | Exit `0` | **PASS** |
| **`cargo clippy --all-targets -- -D warnings`** | Exit `0` (`0` warnings, `0` errors) | **PASS** |
| **`cargo build` (debug)** | Exit `0` (`cargo build --release` deferred to Stage S5) | **PASS** |
| **`cargo test` (Full Suite)** | **152 passed, 0 failed, 0 ignored** (`125` lib unit + `21` `qa_e2e` + `6` live-binary `security_verification`) | **PASS** |
| **JS / MJS Syntax (`node --check`)** | **94 / 94 passed, 0 failed** (`40` first-party + `54` vendor) | **PASS** |
| **Frontend Unit Tests (`scripts/test-stage10-ux.mjs`)** | **20 / 20 sections PASS** (`STAGE10_FRONTEND_UNIT_TESTS_PASS`, incl. Section 20 `S3-F09`) | **PASS** |
| **Headless Edge Browser QA (`scripts/qa-browser.mjs --dev`)** | **`QA_BROWSER_SUITE_PASS`** — **101** screens, **61** actions, **118** overflow checks (`1366x768`: `70`, `1920x1080`: `27`, `390x844`: `21`), **115** Wave 4 geometry checks (`69`/`29`/`17`), `0` console/page/rejection/HTTP/network/overflow errors, `0` leak deltas (50-switch & 60-cycle PiP audits) | **PASS** |
| **Static Stub / Unsafe DOM / Supply-Chain / Hygiene Audit** | `STUBS=0`, `UNSAFE_DOM=0`, `FORBIDDEN_TLS_CRATES=0` (pure-Rust `rustls` + `ring`), `PKG_JSON=False`, `NODE_MODS=False`, `NUL_FILE=False`, `REMAINING_PROCS=0`, `git diff --check` clean | **PASS** |

---

# Wave 6 (Stage M5) — Independent White-Box AppSec & MCP Safety Red-Team Audit

## 8. Wave 6 Audit Metadata & Executive Summary

| Field | Value |
| --- | --- |
| **Audit Date** | `2026-12-31` |
| **Target Project** | `pve-panel` `v0.1.0` — Wave 6 (`M0`–`M4`: Native MCP Server, `:8006` Gap Closures, Schema v2 Migrations, 6h Signed Update Checker / `self-update`, Redacted `doctor`, OpenAPI 3.1) |
| **Audit Baseline Commit** | `33b1369` (Stages `M0`–`M4` committed) |
| **Auditor Role** | Independent Principal Security Auditor (Adversarial White-Box AppSec & MCP Safety Red-Team) |
| **Test Environment** | Windows `x86_64` + WSL Linux (ShellCheck `0.8.0` / Bash / Python PyYAML), Rust (`rustc`/`cargo`, pure-Rust `rustls` + `ring`), Node.js, Headless Microsoft Edge CDP (`1366x768`, `1920x1080`, `390x844`) |
| **In-Scope** | `src/mcp/**` (`mod`, `http`, `stdio`, `tokens`, `confirm`, `resources`, `prompts`, `setup`, `tools/{mod,schemas,read_handlers,mut_handlers}`), `src/updater.rs`, `src/doctor.rs`, `src/config.rs` migrations, `src/error.rs`, `src/security.rs`, `src/routes/{proxy,guest,storage,cluster,node}.rs`, `src/pve/{fleet,journal,mock}.rs`, `deploy/community-scripts/**`, `deploy/fail2ban/pve-panel.conf`, and `web/js/ui/mcp-tokens.js` |
| **Out-of-Scope** | Host OS kernel/hypervisor compromise, volumetric L3/L4 DDoS, upstream Proxmox VE zero-days, physical console access, and external reverse-proxy misconfigurations |

### Wave 6 Executive Verdict

During adversarial white-box source review and live-binary red-team testing across all Wave 6 MCP, M2 route, updater, config-migration, installer, and `doctor` surfaces, **13 genuine security findings** were identified (**`4` High**, **`7` Medium**, **`2` Low**). **All 13 findings (`M5-F01`–`M5-F13`) were remediated in production code and locked down with automated unit, integration, WSL offline installer, and live-binary security verification tests (`sec_07`–`sec_09`).**

- **Remaining Open Critical / High / Medium / Low Findings:** **`0`**
- **Automated Verification Result:** **187 / 187** Rust tests PASS (`146` lib unit + `8` `mcp_integration` + `24` `qa_e2e` + `9` `security_verification` incl. `sec_07`–`sec_09`), **99 / 99** JS/MJS syntax checks PASS, **23 / 23** frontend unit sections PASS, **Headless Edge Browser QA** PASS (`105` screens, `65` actions, `119` overflow checks, `116` Wave 4 geometry checks, `0` errors, `0` leak deltas), **WSL ShellCheck `0.8.0` (`-x -S style`) + `bash -n` + Fail2Ban Regex + Offline Community-Scripts Preservation/Rollback** PASS, and **Live `--mock-pve` Adversarial Smoke** PASS.

---

## 9. Wave 6 Vulnerability Findings & Remediation Register (`M5-F01`–`M5-F13`)

### Summary Table

| ID | Severity | Component | Title | Status | Regression Test(s) |
| --- | --- | --- | --- | --- | --- |
| **M5-F01** | **High** | `src/mcp/mod.rs` | Confused-deputy human session ticket borrowing & `--require-tfa` gap in `McpServer::resolve_upstream_auth` | **Fixed & Verified** | `sec_08`, `mcp_01`–`mcp_08` |
| **M5-F02** | **High** | `src/mcp/tools/mut_handlers.rs` | Uppercase `delete` key host-escape bypass, missing `delete` privileged-key checks, LXC host bind-mount escape (`/etc`), and `operator` privileged LXC creation (`unprivileged=false`) | **Fixed & Verified** | `sec_07` |
| **M5-F03** | **High** | `src/routes/proxy.rs`, `src/routes/cluster.rs` | Smart-proxy `/api/pve/cluster/config/join` bypass leaking raw Corosync `authkey`, unscrubbed `/api/pve/.../agent/*` output, and missing `Origin` check on `?reveal=1` | **Fixed & Verified** | `sec_09`, live smoke |
| **M5-F04** | **High** | `src/updater.rs` | Updater redirect host/scheme-downgrade gap, unsigned beta fallback manifest, `update_check_cache.json` poisoning (future timestamps & unverified cached advisories), tag/SHA256SUMS validation, and predictable staging filename | **Fixed & Verified** | `sec_09`, `updater::tests::*` |
| **M5-F05** | **Medium** | `src/mcp/tools/mod.rs` | JSON type-confusion bypass on `dry_run` (`"false"`, `0`, `1`) and non-string `confirm_token` | **Fixed & Verified** | `sec_07`, `sec_08` |
| **M5-F06** | **Medium** | `src/mcp/confirm.rs` | Unbounded replay table DoS cap, non-canonical base64url HMAC/payload malleability, and `DashMap::len()` inside `Entry::Vacant` self-deadlock hazard | **Fixed & Verified** | `mcp::confirm::tests::*`, `sec_08` |
| **M5-F07** | **Medium** | `src/mcp/http.rs`, `src/mcp/tokens.rs` | Missing cross-origin `Origin` validation on `/mcp` (`POST`/`GET`/`DELETE`) and unknown-prefix timing oracle in `McpTokenStore::verify_bearer` | **Fixed & Verified** | `sec_08`, `mcp::tokens::tests::*` |
| **M5-F08** | **Medium** | `src/mcp/tools/mut_handlers.rs`, `src/routes/cluster.rs` | `manage_firewall_rules:add_rule` cluster/node `DROP`/`REJECT` Anti-Lockout bypass, unvalidated `upid` segment traversal, and MCP handler parameter validation (`guest_power`, QGA `exec`/`password`, `trigger_backup`, `wipe_disk`, hardware mappings) | **Fixed & Verified** | `sec_07`, `sec_08` |
| **M5-F09** | **Medium** | `src/mcp/prompts.rs`, `src/mcp/mod.rs` | Prompt parameter injection (`cpu_low_pct`, `max_age_days`, `dest_ip`, `dest_port`), missing `allowed_clusters` enforcement on `prompts/get`, and missing defense-in-depth `sanitize_json_value` on `resources/read` & `prompts/get` | **Fixed & Verified** | `sec_07`, `mcp_02` |
| **M5-F10** | **Medium** | `src/doctor.rs`, `src/error.rs` | Bare FQDN & JSON-escaped OS user-path leaks in `doctor` diagnostics, plus generalized `Authorization:` (`Basic`/`Digest`/`Token`/custom) & `serialized_join_info`/`qga_password` redaction | **Fixed & Verified** | `error::tests::m5_sanitize_*`, `doctor::tests::*`, `sec_09` |
| **M5-F11** | **Low** | `src/config.rs` | Symlinked `config.toml` overwrite hazard during `schema_version` atomic migration | **Fixed & Verified** | `config::tests::m3_config_schema_*` |
| **M5-F12** | **Low** | `deploy/community-scripts/**`, `deploy/fail2ban/pve-panel.conf`, `src/routes/storage.rs` | Installer `PVE_PANEL_VERSION` `..` traversal, `SHA256SUMS` `*filename`/duplicate parsing, Fail2Ban `MCP_AUTH_FAIL`/`MCP_TOOL_CALL` filter sync across standalone & embedded filters, and leading `-` OCI filename option-injection guard | **Fixed & Verified** | WSL `m5_wsl_checks.sh` (ShellCheck + Fail2Ban + offline `--update`), `routes::storage::tests::*` |
| **M5-F13** | **Medium** | `src/error.rs` | Non-idempotent bare PVE token redaction (`redact_bare_pve_api_tokens` treating `]` as delimiter, turning `ops@pve!ci=[REDACTED]` into `[REDACTED]]` on repeated passes) | **Fixed & Verified** | `sec_09` (3-pass idempotence check) |

### Technical Details of Key Wave 6 Remediations

- **`M5-F01` (High — MCP Confused Deputy & `--require-tfa`):** `McpServer::resolve_upstream_auth` previously fell back to `first_valid_session_for_cluster`, allowing an unattended MCP API key to borrow a human browser session's `PVEAuthCookie` ticket, and did not block unattended MCP tokens when `--require-tfa` was enabled. Removed the browser-session fallback entirely and enforced fail-closed `403 FORBIDDEN` when `auth.require_tfa` is true.
- **`M5-F02` (High — MCP Guest Config Escape & Privileged LXC Escalation):** In `tool_update_guest_resources`, `delete` keys were checked without lowercasing (`"ARGS"` / `"HookScript"` bypassed `is_forbidden_host_escape_key`) and bypassed `is_privileged_guest_config_key` (`hostpci*`, `usb*`, `dev*`, `protection`). Added lowercased checks for both forbidden host-escape and privileged keys on `delete`, added `cipassword`/`password` to `is_privileged_guest_config_key`, blocked LXC host directory bind-mounts (`rootfs`/`mp*` starting with `/` or containing `..`) with `FORBIDDEN`, and gated `create_lxc` with `unprivileged: false` behind `McpScope::Admin` + `dry_run`/`confirm_token`.
- **`M5-F03` (High — M2 Smart-Proxy Corosync & QGA Bypass):** `GET /api/pve/cluster/config/join` bypassed `/api/cluster/config/join`'s `[MASKED]` default, `X-Panel-CSRF` `?reveal=1` requirement, and `Cache-Control: no-store`. Blocked `cluster/config/join` in `src/routes/proxy.rs::build_safe_upstream_path` (`403 Forbidden`), added `sanitize_json_value` scrubbing to smart-proxy `/nodes/{node}/qemu/{vmid}/agent/*` responses, and added same-origin `Origin` verification to `/api/cluster/config/join?reveal=1` when an `Origin` header is present.
- **`M5-F04` (High — Updater Redirect, Manifest Signature & Cache Integrity):** Added `validate_redirect_url_against_base` blocking HTTPS->HTTP downgrades, `api.github.com`, embedded credentials, and untrusted third-party redirect hosts (allowing only the configured host or `*.githubusercontent.com` for `github.com`); enforced Ed25519 signature verification on beta fallback manifests; hardened `load_cache_best_effort` against future-dated timestamps and unverified cached advisories when `release_pubkey` is pinned; rejected leading `.`/`-` in `validate_release_tag`; validated every non-comment line in `parse_sha256sums_for_asset`; and added CSPRNG hex nonces to `.pve-panel.update.<pid>.<nonce>.tmp` staging paths.
- **`M5-F06` (Medium — `confirm_token` Replay Cap, Canonical Encoding & Lock Ordering):** Enforced canonical unpadded base64url encoding on both payload and 32-byte HMAC tag, enforced `MAX_CONSUMED_NONCES_HARD_CAP = 16_384`, and evaluated `consumed_nonces.len()` / expiration pruning strictly *before* `DashMap::entry()` acquires its shard write lock (preventing a single-thread self-deadlock).
- **`M5-F08` (Medium — Firewall `add_rule` Lockout & `upid` Validation):** Added `check_firewall_lockout_with_candidate_rule_for_mcp` in `src/routes/cluster.rs` and enforced `Admin` + Anti-Lockout Guard + `dry_run`/`confirm_token` on cluster/node `DROP`/`REJECT` `add_rule` calls; added `validate_firewall_form_map`, `validate_upid_segment`, `guest_power` `force` confirmation, `guest_agent_exec` non-empty `command[0]` + strict string `input_data`, `set_user_password` control-char rejection, `trigger_backup` mode/compress/notes validation, strict `/dev/` path validation on `wipe_disk`, and hardware-mapping `map`/`description` validation.
- **`M5-F10` & `M5-F13` (Medium — Redaction Completeness & Multi-Pass Idempotence):** Added `redact_bare_fqdns_in_text`, JSON-escaped backslash OS user-path scrubbing, and explicit `<USER_REDACTED>` idempotence in `src/doctor.rs`; added scheme-aware `Authorization:` (`Basic`/`Digest`/`Token`/`ApiKey`/`Negotiate` + whitespace-bounded post-pass for custom schemes) and `serialized_join_info`/`qga_password` redaction in `src/error.rs`; and fixed `redact_bare_pve_api_tokens` to skip already-redacted `[REDACTED...]` tokens so multi-pass redaction is strictly idempotent (`pass1 == pass2 == pass3`).

---

## 10. Wave 6 Adversarial Audit Matrix & Evidence

| Audit Domain | Controls & Adversarial Scenarios Verified | Evidence / Test(s) | Verdict |
| --- | --- | --- | --- |
| **28-Tool Scope & Schema Parity** | All 28 tools verified against `docs/agents/MCP_TOOLS_AND_SAFETY.md` and handler `require_scope` before any upstream/mock mutation; `read` token & `stdio --read-only` (even with `--scope admin --allow-admin-stdio` + env override) blocked with `SCOPE_INSUFFICIENT` across all 17 mutating/mixed tools, case/whitespace/batch/forged-token tricks | `sec_07`, `mcp_02`, `mcp_03`, `mcp_07` | **PASS** |
| **Dry-Run & HMAC `confirm_token` Binding** | Destructive tools default `dry_run: true` with zero upstream mutation; `dry_run` `"false"`/`0`/`1` & non-string `confirm_token` rejected; canonical SHA-256 args binding rejects cross-tool, cross-vmid, extra/modified nested args, cross-caller, cross-scope, cross-cluster, non-canonical base64, tampered HMAC, expired TTL (`>300s`), and single-use replay; `read` scope never mints tokens | `mcp::confirm::tests::*`, `sec_08`, `mcp_04` | **PASS** |
| **QGA `exec` & `set_user_password` Safety** | Strictly `admin` + `dry_run`/`confirm_token`; command `1..=32` non-empty executable `<=4096B`; `input_data` string `<=32 KiB`; timeout `1..=30s`; stdout/stderr bounded & scrubbed + `untrusted_guest_output: true`; password rejects control chars and never echoes in preview, exec response, Time-Machine journal, or logs | `sec_07`, `sec_08`, `mcp_05`, live smoke | **PASS** |
| **HTTP `/mcp` & `/api/mcp/tokens*` Isolation** | Strictly `Authorization: Bearer pvep_*` only; browser `pve_panel_sid` cookies and loopback Appliance auto-mint rejected (`401` + `WWW-Authenticate: Bearer`); duplicate/malformed/revoked/expired tokens rejected uniformly; cross-origin `Origin` blocked (`403`); `--public-mode` brute-force triggers `429` `LoginJail` + `Retry-After` with secret-free `MCP_AUTH_OK`/`MCP_AUTH_FAIL`/`MCP_TOOL_CALL` logs; `--require-tfa` blocks unattended MCP upstream execution (`FORBIDDEN`); `/api/mcp/tokens*` enforces session + CSRF + same-origin + hash-only `0600` persistence | `sec_08`, `mcp_01`, `mcp_06`, `mcp_08`, live smoke | **PASS** |
| **`stdio` Transport Purity & Caps** | `stdout` strictly pure JSON-RPC 2.0 even under `--log-level debug` (all logs to `stderr`); malformed JSON (`-32700`), >1 MiB frame (`-32600` with clean recovery), 33-item batch (`-32600`), silent notifications, and `--read-only` override verified on real compiled binary | `sec_07`, `sec_08`, `mcp_07`, live smoke | **PASS** |
| **Prompt Injection & Secret/PII Redaction Matrix** | Malicious instructions in guest notes/QGA stay structured (`untrusted_guest_output: true`, zero auto-mutation); `prompts/get` rejects injected args & enforces `allowed_clusters`; MCP outputs/resources/prompts/errors & `doctor` (`--json`, text, `/api/system/diagnostics`) scrub all tokens, cookies, tickets (`PVE:`/`PVEVNC:`/`PVESPICE:`), `cipassword`, `authkey`, `serialized_join_info`, `Authorization`, PEM keys, URL userinfo, IPv4, IPv6+zone, URL & bare FQDNs, and OS user paths with 3-pass idempotence (`pass1 == pass2 == pass3`) | `sec_07`, `sec_09`, `error::tests::*`, `doctor::tests::*`, `qa_23` | **PASS** |
| **M2 Route Secret Isolation** | Raw `/api/pve/cluster/config/join` & `/api/pve/.../spiceproxy` blocked (`403`); `/api/cluster/config/join` defaults `[MASKED]` and enforces `X-Panel-CSRF` + `Origin` + `Cache-Control: no-store` on `?reveal=1`; SPICE `.vv` enforces `no-store` + `nosniff` + `attachment`; smart-proxy `/agent/*` scrubbed; OCI reference & hardware mapping validators verified | `sec_09`, `qa_22`, live smoke | **PASS** |
| **Updater, Signed Manifest & Cache Tamper Safety** | Zip-Slip/traversal asset & tag names rejected; `api.github.com`, HTTPS->HTTP downgrade, embedded creds & untrusted redirect hosts blocked; `SHA256SUMS` missing/duplicate/extra-column/malformed/tampered binary rejected with staging `.tmp` cleanup; Ed25519 bad signature & poisoned future/unverified cache rejected; `security_min_version` SemVer ordering verified; container/`--no-self-update`/`--no-update-check` enforced; post-swap `--self-test` failure rolls back `.prev` and preserves `config.toml`, `pve.token`, TLS keys & `data_dir` byte-for-byte | `sec_09`, `updater::tests::*`, `qa_23` | **PASS** |
| **Config Schema v2 Migration & Community-Scripts** | `.v<old>.bak` (`0600` Unix), forward-version fail-closed, read-only fallback, symlink refusal; Community-Scripts `--update` ShellCheck `-x -S style` clean (`0` warnings, LF, `0` tabs), rejects `PVE_PANEL_VERSION` `..` & tampered/duplicate `SHA256SUMS`, rolls back `.prev` on failed `systemctl`, and preserves config/token/env/TLS/data byte-for-byte | `config::tests::m3_config_schema_*`, WSL `m5_wsl_checks.sh`, `qa_23` | **PASS** |

---

## 11. Wave 6 Accepted Residual Limitations

1. **Ephemeral In-Memory `ConfirmTokenManager` Key & Nonce Table:** `confirm_token` HMAC keys and single-use consumed nonces live in process memory (`ring::hmac::Key` + `DashMap`, hard-capped at `16_384` entries with `300s` TTL). A process restart invalidates pending preview tokens by design.
2. **Optional Ed25519 Manifest Pinning (`--release-pubkey`):** `release-manifest.json` Ed25519 signature verification is fail-closed whenever `release_pubkey` is configured; operators using custom release mirrors should pin `--release-pubkey` alongside HTTPS to prevent mirror tampering.
3. **`guest_agent_exec` Guest OS Privilege Boundary:** Once an `admin`-scoped MCP caller completes `dry_run: true` + `confirm_token` verification, commands execute inside the guest VM with `qemu-guest-agent`'s OS privileges. Restrict `admin` keys strictly to trusted operators/workflows and use `read` or `operator` keys by default.
4. **Windows NTFS ACLs vs. POSIX `0600`:** As in Stage S3, POSIX `0600` mode enforcement on `<data_dir>/mcp_tokens.json`, `.bak` backups, and `update_check_cache.json` applies on Unix/Linux; Windows operators should lock down `--data-dir` and `config.toml` via NTFS ACLs.

---

## 12. Wave 6 Verification Commands & Final Measured Metrics

```powershell
cargo fmt --check
cargo clippy --all-targets --offline -- -D warnings
cargo test --locked --offline
node --check <all 99 .js/.mjs files under web/ and scripts/>
node scripts/test-stage10-ux.mjs
node scripts/qa-browser.mjs --dev
node scripts/build-llms-full.mjs --check
wsl bash <ShellCheck -x -S style + bash -n + PyYAML + Fail2Ban regex + offline Community-Scripts --update>
git diff --check
```

| Verification Gate | Measured Result | Verdict |
| --- | --- | --- |
| **`cargo fmt --check`** | Exit `0` | **PASS** |
| **`cargo clippy --all-targets --offline -- -D warnings`** | Exit `0` (`0` warnings, `0` errors) | **PASS** |
| **`cargo test --locked --offline` (Full Suite)** | **187 passed, 0 failed, 0 ignored** (`146` lib unit + `8` `mcp_integration` + `24` `qa_e2e` + `9` `security_verification` incl. `sec_07`–`sec_09`) | **PASS** |
| **JS / MJS Syntax (`node --check`)** | **99 / 99 passed, 0 failed** | **PASS** |
| **Frontend Unit Tests (`scripts/test-stage10-ux.mjs`)** | **23 / 23 sections PASS** (`STAGE10_FRONTEND_UNIT_TESTS_PASS`) | **PASS** |
| **Headless Edge Browser QA (`scripts/qa-browser.mjs --dev`)** | **`QA_BROWSER_SUITE_PASS`** — **105** screens, **65** actions, **119** overflow checks (`71`/`27`/`21`), **116** Wave 4 geometry checks (`70`/`29`/`17`), `0` console/page/rejection/HTTP/network/overflow errors, `0` leak deltas (50-switch & 60-cycle stress audits) | **PASS** |
| **WSL ShellCheck, PyYAML, Fail2Ban & Offline Installer** | `SHELLCHECK_OK` (`4` `.sh` scripts, `0` warnings, LF, `0` tabs), `PYYAML_OK` (`7` `.github/**/*.yml` files), `FAIL2BAN_REGEX_OK` (`3` filters verified), `COMMUNITY_SCRIPTS_PRESERVATION_AND_ROLLBACK_OK` | **PASS** |
| **`llms-full.txt` Freshness & Relative Links** | `LLMS_FULL_CHECK_OK` (`14` sources, `150,374` bytes, `11` docs link-checked, `0` broken links) | **PASS** |
| **Live `--mock-pve` Adversarial Smoke (Ephemeral Port)** | `M5_LIVE_ADVERSARIAL_SMOKE_PASS` (`port=64914`: `/mcp` cookie `401`, cross-origin `403`, `read` `SCOPE_INSUFFICIENT`, `admin` QGA `exec` dry-run+confirm, `/api/pve/cluster/config/join` `403`, `/api/cluster/config/join` `[MASKED]` & CSRF `?reveal=1`, `stdio --read-only` pure JSON, `doctor --json` redacted; spawned PID & temp dir cleaned up) | **PASS** |
| **Static Hygiene, Supply-Chain & Encoding Audit** | `STUBS=0`, `UNSAFE_DOM=0`, `FORBIDDEN_TLS_CRATES=0`, `PKG_JSON=False`, `NODE_MODS=False`, `NUL_FILE=False`, `CRLF=0`, `BOM=0`, `git diff --check` clean | **PASS** |

---

# Wave 7 (Stage R2 / R4) — 2026 CVE Shields, Untrusted Telemetry Fencing & Unprivileged LXC Hardening Verification

**Verification Date:** `2027-01-01` | **Scope:** Wave 7 (`docs/09_WAVE7_REAL_HARDWARE_AND_SENSORS.md`, Stages `R1`–`R4`) — `tower-http` `CatchPanicLayer` router recovery, `5s` inbound/outbound TLS handshake timeouts, HTTP `Upgrade`/real-TCP-loopback/opaque-cookie/6-pass-traversal defenses, MCP `<untrusted_pve_telemetry>` prompt-injection fencing, default-off `--enable-mcp-guest-exec` gate, unprivileged LXC `pvepanel` `systemd` unit hardening, R1 secondary probe circuit-breaker & quiet `403` isolation, and R3 sensor/wizard input validation.

---

## 13. Wave 7 Security Shield Summary

| Shield ID | Surface / File(s) | Hardening Implemented | Verification Evidence | Verdict |
| --- | --- | --- | --- | --- |
| **R2-S01** | `Cargo.toml`, `src/lib.rs` (`build_app_router`) | `tower-http 0.6` (`catch-panic`, pure Rust, MIT) + `[profile.release] panic = "unwind"`; `CatchPanicLayer::custom(handle_router_panic)` returns sanitized HTTP `500` JSON `{"error":{"code":"INTERNAL_ERROR","message":"internal server error"}}` with full OWASP headers, secret-scrubbed server log, and zero process crash | `lib::tests::*catch_panic*`, `sec_10_r2_cve_shields_upgrade_loopback_traversal_panic_and_lxc_systemd_audit` | **PASS** |
| **R2-S02** | `src/tls.rs`, `src/pve/client.rs`, `src/pve/ws_proxy.rs`, `src/updater.rs` | Strict `5s` TLS handshake/connect timeouts across inbound HTTPS acceptor (`TLS_HANDSHAKE_TIMEOUT`), outbound PVE HTTP & streaming upload clients (`OUTBOUND_TLS_HANDSHAKE_TIMEOUT`), upstream WS TLS bridges (`WS_UPSTREAM_TLS_TIMEOUT`), and updater probe/download clients (`UPDATER_CONNECT_TIMEOUT`) | Stalled raw-TCP listener/peer timeout unit tests in `tls.rs`, `client.rs`, `ws_proxy.rs`, `updater.rs` | **PASS** |
| **R2-S03** | `src/security.rs`, `src/web_assets.rs`, `src/auth/{jail,mod,routes,session}.rs`, `src/mcp/http.rs` | Guard 0 blocks `HTTP2-Settings`, `Upgrade: h2c` / non-`websocket`, and non-`/ws/*` upgrades with `400` pre-dispatch while keeping `/ws/*` auth/origin/CSRF enforced; real TCP `ConnectInfo<SocketAddr>::ip().to_canonical().is_loopback()` (`is_direct_loopback_peer`) enforced across XFF resolution, Appliance auto-mint, `LoginJail`, and loopback DNS-rebinding (even on `0.0.0.0`); strict opaque ASCII `[A-Za-z0-9_-]` (`<= 128`) session cookie parsing; 6-pass fail-closed URI/asset percent-decode traversal checks | `sec_10_r2_cve_shields_upgrade_loopback_traversal_panic_and_lxc_systemd_audit`, `security::tests::*`, `auth::*` unit tests | **PASS** |
| **R2-S04** | `src/mcp/untrusted.rs`, `src/mcp/{mod,resources,prompts}.rs`, `src/mcp/tools/read_handlers.rs` | Fixed-point `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>` fencing around all guest-, host-, and sensor-originated strings across MCP `tools/call`, `resources/read`, and `prompts/get` with case-insensitive whitespace/attribute breakout tag neutralization (`[ESCAPED_TELEMETRY_TAG]`), keeping panel keys, schemas, status codes, `confirm_token`, `digest`, `upid`, and `cluster_id` cleanly unfenced | `mcp::untrusted::tests::*`, `mcp_09_r2_guest_exec_default_disabled_and_telemetry_fencing`, standalone `R4_STANDALONE_SMOKES_PASS` | **PASS** |
| **R2-S05** | `src/config.rs`, `src/mcp/tools/{mut_handlers,schemas}.rs` | 4-layer default-off gate `enable_mcp_guest_exec = false` (`PVE_PANEL_ENABLE_MCP_GUEST_EXEC`, `--enable-mcp-guest-exec`); blocks `guest_agent_exec` with `GUEST_EXEC_DISABLED` immediately after `Admin` scope check (before `dry_run` or `confirm_token` minting) on both `/mcp` and `stdio`; explicit opt-in preserves `Admin` + `dry_run` + single-use `confirm_token` + `<untrusted_pve_telemetry>` output fencing | `mcp_09_r2_guest_exec_default_disabled_and_telemetry_fencing`, standalone HTTP/HTTPS/`stdio` `R4_STANDALONE_SMOKES_PASS` | **PASS** |
| **R2-S06** | `deploy/community-scripts/install/pve-panel-install.sh`, `deploy/systemd/pve-panel.service`, `deploy/community-scripts/SUBMISSION_GUIDE.md` | LXC/standalone installer uses static `pvepanel:pvepanel` system user/group (no `DynamicUser=yes`), `0755`/`0750`/`0600` ownerships + upgrade healing, and an unprivileged-LXC-safe unit (`NoNewPrivileges=true`, `UMask=0077`, zero `status=226/NAMESPACE` mount/namespace directives); bare-metal `deploy/systemd/pve-panel.service` retains full `ProtectSystem=strict` / namespace sandboxing | `sec_10`, WSL `shellcheck -x -S style` (`4/4`, `0` warnings), offline `PVE_PANEL_INSTALL_ROOT` installer & rollback tests | **PASS** |
| **R1-S01** | `src/pve/probe.rs`, `src/pve/client.rs`, `src/routes/{proxy,storage,cluster}.rs` | Bounded `SecondaryProbeGate` (`4s` timeout, `Semaphore(2)`, `45s` per-target cooldown, single-probe Half-Open stampede protection) prevents slow/failing secondary storage or RRD targets from starving primary auth/collector paths; HTTP `403` permission errors log quietly at `debug` without tripping the circuit breaker or exposing upstream secrets | `pve::probe::tests::*`, `r1-standalone-single-node-quorum-and-perl-flex-ui` browser check (`403` secondary probe -> `/api/cluster/backup/audit` `200`) | **PASS** |
| **R3-S01** | `src/pve/sensors.rs`, `src/routes/node.rs`, `web/js/ui/pveum-wizard.js` | Authenticated `GET /api/nodes/{node}/sensors` (`RequireSession`, strict node ID validation, `Cache-Control: no-store`), bounded/sanitized sysfs sensor labels (`<= 64` chars, control chars stripped, fenced in MCP), and strict regex shell-injection rejection in `pveum-wizard.js` (zero trimming, rejects spaces/quotes/shell metacharacters/control chars, single-quoted CLI output, zero secret persistence) | `pve::sensors::tests::*`, `scripts/test-stage10-ux.mjs` Section 25, EN & VI `qa-browser.mjs` (`r3-prelogin-pveum-wizard-*`, `r3-manage-clusters-pveum-wizard-*`), standalone `R4_STANDALONE_SMOKES_PASS` | **PASS** |

---

## 14. Wave 7 Adversarial Verification Matrix & Standalone Evidence

| Verification Scenario | Observed Behavior & Exact Evidence | Verdict |
| --- | --- | --- |
| **Router Panic Recovery (`CatchPanicLayer`)** | Deliberate panic in route handler intercepted by `CatchPanicLayer` -> HTTP `500`, `Content-Type: application/json`, OWASP headers present, exact body `{"error":{"code":"INTERNAL_ERROR","message":"internal server error"}}` with zero stack trace or secret leakage, followed by healthy `200` on next request (`sec_10`) | **PASS** |
| **Stalled TLS Handshake Timeout (`5s`)** | Inbound `tokio-rustls` acceptor and outbound PVE/WS/updater clients abort cleanly when raw TCP peers stall mid-handshake within bounded `5s` timeout (`tls.rs`, `client.rs`, `ws_proxy.rs`, `updater.rs` unit tests) | **PASS** |
| **HTTP Upgrade Smuggling & Spoofed Loopback** | `HTTP2-Settings` / `Upgrade: h2c` / `Upgrade: websocket` on `/api/meta` rejected `400` pre-dispatch; unauthenticated `/ws/*` rejected `401`/`403`; spoofed `X-Forwarded-For: 127.0.0.1` from untrusted non-loopback peer cannot trigger loopback Appliance auto-mint, bypass `LoginJail`, or bypass DNS-rebinding origin checks; malformed/overlong cookies rejected; 6-pass double/triple percent-encoded traversal blocked (`sec_10`) | **PASS** |
| **MCP Default-Off `guest_agent_exec` & Telemetry Breakout** | Standalone release binary (`18091` HTTP, `18092` TLS 1.3, and `mcp stdio`) rejects `admin` `guest_agent_exec` with `GUEST_EXEC_DISABLED` (`isError: true`, zero `confirm_token`) when `--enable-mcp-guest-exec` is omitted; guest/host/sensor strings (`Package id 0`, `k8s-cp-01`) wrapped in `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>`; injected `</untrusted_pve_telemetry>` breakout tag neutralized to `[ESCAPED_TELEMETRY_TAG]`; with `--enable-mcp-guest-exec` explicitly passed, `admin` `dry_run: true` mints unfenced `pvec1.` `confirm_token`, `dry_run: false` returns fenced `Linux` stdout, and token replay returns `CONFIRM_TOKEN_REPLAYED` (`mcp_09`, `R4_STANDALONE_SMOKES_PASS`) | **PASS** |
| **Unprivileged LXC Unit Audit** | Static `pvepanel:pvepanel` user/group and zero `DynamicUser` / `ProtectSystem` / `ProtectHome` / `PrivateDevices` / `PrivateTmp` / `ProtectKernel*` / `ReadOnlyPaths` / `ReadWritePaths` directives verified in `deploy/community-scripts/install/pve-panel-install.sh`, while `deploy/systemd/pve-panel.service` retains full bare-metal sandboxing (`sec_10`, WSL ShellCheck `4/4`) | **PASS** |

---

## 15. Wave 7 Accepted Residual Risks

1. **Unprivileged Proxmox VE LXC `systemd` Runtime Validation:** Static unit inspection, WSL ShellCheck (`-x -S style`), and offline `PVE_PANEL_INSTALL_ROOT` fresh-install/update/rollback tests verified the unprivileged LXC `pvepanel` unit on Windows/WSL, but final `systemctl start` verification inside a live unprivileged Proxmox VE LXC container (`unprivileged=1`) requires a real Linux Proxmox VE host.
2. **Visible `<untrusted_pve_telemetry>` Delimiters in MCP Responses:** Untrusted PVE strings (guest notes, VM/node names, QGA output, sensor labels) are wrapped in `<untrusted_pve_telemetry>...</untrusted_pve_telemetry>` by design so downstream LLM/MCP clients receive explicit data/instruction boundaries. Structured panel keys, canonical status codes, `confirm_token`, `digest`, `upid`, and `cluster_id` remain outside the wrapper.
3. **`--enable-mcp-guest-exec` Opt-In Responsibility:** Keeping `enable_mcp_guest_exec = false` by default eliminates arbitrary guest OS command execution via compromised MCP keys unless an operator explicitly enables the flag; operators who enable it must still restrict `admin` MCP keys strictly to trusted workflows.
4. **Release Binary Size Trade-Off (`panic = "unwind"`):** Enabling `panic = "unwind"` in `[profile.release]` so `CatchPanicLayer` can catch handler panics in production release binaries increases `pve-panel.exe` from `18.65 MiB` to `31.22 MiB` (accepted security/availability trade-off).

---

## 16. Wave 7 Verification Commands & Final Measured Metrics

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --offline -- -D warnings
cargo test --locked --offline
cargo build --release --locked --offline
node scripts/test-stage10-ux.mjs
node scripts/build-llms-full.mjs --check
node scripts/qa-browser.mjs --binary target\release\pve-panel.exe --port 18090 --brand-title "Proxmox Deck" --locales en,vi
git diff --check
```

| Verification Gate | Measured Result | Verdict |
| --- | --- | --- |
| **`cargo fmt --all -- --check` & `cargo clippy --all-targets --offline -- -D warnings`** | Exit `0` (`0` warnings, `0` errors) | **PASS** |
| **`cargo test --locked --offline`** | **219 passed, 0 failed, 0 ignored** (`176` lib unit + `9` `mcp_integration` incl. `mcp_09` + `24` `qa_e2e` + `10` `security_verification` incl. `sec_10`) | **PASS** |
| **JS / MJS Syntax (`node --check`) & Frontend Unit Tests** | **100 / 100 PASS** (`46` first-party + `54` vendor); **25 / 25** sections PASS (`STAGE10_FRONTEND_UNIT_TESTS_PASS`) | **PASS** |
| **Dual-Locale Headless Edge QA (`18090`, Release Binary, `en` + `vi`)** | **`QA_BROWSER_SUITE_PASS`** in **both `en` & `vi`**: **107** screens, **70** actions, **125** overflow (`75`/`27`/`23`), **116** Wave 4 geometry (`70`/`29`/`17`), `0` errors, `0` leaks (50-switch & 60-cycle PiP audits) | **PASS** |
| **Out-of-Repo Standalone Release Smokes (`R4_STANDALONE_SMOKES_PASS`)** | `target/release/pve-panel.exe` (`32,740,864` B / `31.22 MiB`, SHA-256 `14e7206b382eb956e55ddab1e3150f062cbea6d1349aae0d9586cdb69f5f28fc`): CLI (`--self-test`, `doctor --json`, `mcp setup`, `config migrate`), portless `:443` `https://pve.example.com`, `18091` Local HTTP + OpenAPI `215` paths + sensors + SSE/WS, `/mcp` & `stdio` default `GUEST_EXEC_DISABLED` + `<untrusted_pve_telemetry>` + breakout neutralization + `--enable-mcp-guest-exec` gate-on, `18092` Public Fortress `TLSv1.3` | **PASS** |
| **WSL ShellCheck, PyYAML, `llms-full.txt` & Static Hygiene** | `SHELLCHECK_OK=4/4`, `PYYAML_OK=7/7`, `LLMS_FULL_CHECK_OK` (`15` sources, `12` docs), `STUBS=0`, `UNSAFE_DOM=0`, `FORBIDDEN_TLS=0`, `PKG_JSON=false`, `NODE_MODS=false`, `CRLF=0`, `BOM=0`, `NUL_BYTES=0`, `REMAINING_PVE_PANEL_PROCS=0`, `git diff --check` clean | **PASS** |
