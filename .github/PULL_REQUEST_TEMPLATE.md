## Summary

<!-- Describe what this PR changes, why, and link any related issue or stage. -->

---

## Architecture & Security Checklist

- [ ] **Single-Binary Pure Rust + Zero-Node Build:** No `npm`, `package.json`, `node_modules`, bundlers, TypeScript, or external CDNs introduced.
- [ ] **Pure-Rust TLS & MIT-Compatible Supply Chain:** Zero `openssl`, `openssl-sys`, `aws-lc-rs`, `aws-lc-sys`, or `native-tls` crates in `Cargo.lock`; all `reqwest` clients default to `.no_proxy()`.
- [ ] **Zero-Hardcode Strictness:** No hardcoded `8007`, `8006`, `PANEL_MGMT_PORT`, or loopback URLs in runtime `src/` or first-party `web/` (`s1_zero_hardcode_runtime_and_frontend_audit` passes).
- [ ] **Pure-DOM XSS Safety & Calm Geometry:** Zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`; new `web/js/**` files registered in `src/web_assets.rs`; Wave 4 `#topbar <= 52px` and `<= 8` desktop `.ws-tabs` preserved.
- [ ] **`--mock-pve` Stateful Parity:** Every new route, UI screen, or MCP tool works end-to-end offline against `--mock-pve`.
- [ ] **Localization (`en` + `vi`):** Any new user-facing UI keys added to both `web/js/locales/en.js` and `web/js/locales/vi.js` with 100% key parity.
- [ ] **MCP Safety & Secret Redaction (if touching `src/mcp/` or secrets):** Least-privilege scope (`read`/`operator`/`admin`), `dry_run: true` default + HMAC `confirm_token` on destructive/high-impact ops, `untrusted_guest_output: true` on guest data, and `src/error.rs` redaction verified.
- [ ] **OpenAPI & Agent Docs Freshness (if touching routes or docs):** `src/openapi.rs` updated and `node scripts/build-llms-full.mjs --check` passes.
- [ ] **Zero Secrets & Zero Stubs:** No `TODO`/`FIXME`/`todo!()`, no credentials, and no lingering `pve-panel` processes or temp files.

---

## Local Verification Gates Run

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `node --check` on all JS/MJS files + `node scripts/test-stage10-ux.mjs`
- [ ] `node scripts/qa-browser.mjs --dev` (zero console/HTTP/overflow errors, 115+ Wave 4 geometry checks, zero leaks)
- [ ] `node scripts/build-llms-full.mjs --check`
- [ ] `bash -n` + `shellcheck -x -S style` on modified `.sh` scripts (if applicable)
