# Contributing to `pve-panel`

Thank you for helping build a faster, safer, zero-build replacement for Proxmox VE's `:8006` UI. Every contribution MUST uphold the core invariants below so `pve-panel` stays a single auditable Rust binary that runs identically on Linux and Windows.

---

## 1. Non-Negotiable Architecture Rules

1. **Single Binary + Zero-Node Build:**
   - Backend: Rust (`edition = "2024"`, `axum 0.8`, `tokio`, `reqwest 0.12`, `tokio-tungstenite 0.26`, `tokio-rustls 0.26`, `rcgen 0.13`, `ring 0.17`, `rust-embed 8`).
   - Frontend: Pure Vanilla ES Modules under `web/` (`web/index.html`, `web/css/base.css`, `web/js/**`, `web/sw.js`, `web/manifest.webmanifest`).
   - **NEVER** introduce `npm`, `package.json`, `node_modules`, `vite`, `webpack`, TypeScript, or external CDNs. Node.js is used **only** as an optional dev/CI runtime for syntax checks (`node --check`), pure-Node unit tests, `scripts/build-llms-full.mjs`, and headless Edge CDP QA.
   - Every new file under `web/js/**` MUST be registered in `src/web_assets.rs` (`embedded_web_assets_complete_module_graph_and_mime_audit`).
2. **Pure-Rust TLS & MIT-Compatible Supply Chain:**
   - **NEVER** add `openssl`, `openssl-sys`, `aws-lc-rs`, `aws-lc-sys`, or `native-tls` (verified automatically by `s1_zero_hardcode_runtime_and_frontend_audit` and `.github/workflows/security-audit.yml`).
   - All direct dependencies must use MIT-compatible permissive licenses (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Unicode-3.0`, `Zlib`, `CC0-1.0`).
   - All `reqwest::ClientBuilder` instances MUST default to `.no_proxy()` unless `--use-system-proxy` is configured.
   - Guard Unix-only APIs (`SIGTERM`, POSIX `0600` mode checks) behind `#[cfg(unix)]` so Windows builds stay clean.
3. **Zero-Hardcode Strictness (`s1_zero_hardcode_runtime_and_frontend_audit`):**
   - Runtime Rust code (`src/**/*.rs`, outside `src/config.rs`, before `#[cfg(test)]`) MUST NEVER contain literal `"8007"`, `"8006"`, or `"PANEL_MGMT_PORT"` on non-comment lines. Import constants from `crate::config`.
   - First-party frontend files (`web/index.html`, `web/sw.js`, `web/manifest.webmanifest`, `web/css/base.css`, `web/js/**/*.js`) MUST NEVER contain `"8007"`, `"8006"`, `"http://127.0.0.1"`, `"https://127.0.0.1"`, `"ws://127.0.0.1"`, or `"wss://127.0.0.1"`. Derive URLs from `window.location` or `/api/meta`.
4. **Mandatory `--mock-pve` Stateful Parity:**
   - Every new REST route, UI workflow, wizard, or MCP tool MUST work offline end-to-end against `src/pve/mock.rs` (`prod-dc1` PVE 8.4.1, `edge-vn` PVE 8.3.2, `homelab-gpu` PVE 9.0.1).
5. **Pure-DOM XSS Safety & Wave 4 Calm Geometry:**
   - Build all DOM nodes with `web/js/lib/dom.js` (`el()`, `textContent`, `isUnsafeUri()`). **NEVER** use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`.
   - Preserve Wave 4 layout floors across `1366x768`, `1920x1080`, and `390x844`: `#topbar` 3-column grid (`height <= 52px`), `#ctrlk-trigger` centered (`<= 1.5px` offset), `<= 8` single-row desktop `.ws-tabs` (add new views as `.ws-subtabs`), zero duplicate counts, and zero leak deltas on 50-switch & 60-cycle multi-cluster PiP audits.
6. **Zero Stubs & Zero Secrets:**
   - Never leave `TODO`, `FIXME`, `todo!()`, or `unimplemented!()` placeholders in code or routes.
   - Never commit `config.toml`, API tokens, `pvep_*` MCP keys, cookies, or TLS private keys.

---

## 2. Adding a New Language (1-File Locale Guide)

`pve-panel` uses a zero-dependency ES module localization engine (`web/js/lib/i18n.js`) shipping with `English` (`en`) and `Tiếng Việt` (`vi`):

1. **Create `web/js/locales/<code>.js`** (for example `web/js/locales/de.js`):
   - Copy the exact key structure from `web/js/locales/en.js` and export `export const <CODE>_MESSAGES = Object.freeze({ ... });` with 100% key parity (preserve `{param}` interpolation placeholders; never embed HTML).
2. **Register in `web/js/lib/i18n.js`:**
   - Import `<CODE>_MESSAGES` from `../locales/<code>.js` and add one entry to `LOCALES`:
     ```js
     de: { code: "de", label: "German", nativeLabel: "Deutsch", messages: DE_MESSAGES },
     ```
3. **Register in Embedded Asset Audit (`src/web_assets.rs` & `src/lib.rs`):**
   - Add `"js/locales/<code>.js"` to `embedded_web_assets_contains_phase2_shell_primitives_and_vendor` in `src/web_assets.rs` and `app_router_serves_meta_and_embedded_web_assets_end_to_end` in `src/lib.rs`.
4. **Verify:**
   - Add key-parity assertions in `scripts/test-stage10-ux.mjs` and run `node --check web/js/locales/<code>.js`, `node scripts/test-stage10-ux.mjs`, and `cargo test --locked`.

---

## 3. MCP Tool Safety Rules

When adding or modifying tools in `src/mcp/tools/`:
- **Least-Privilege Scope:** Choose the narrowest minimum scope (`read` for inspection/simulation, `operator` for non-destructive lifecycle, `admin` for deletes/rollbacks/QGA exec/OS password/remote migrate/network apply/firewall policy).
- **Mandatory Two-Step Confirmation:** Every destructive or high-impact tool/action MUST default to `dry_run: true` (performing zero upstream mutations) and require a server-bound single-use HMAC-SHA256 `confirm_token` (`build_dry_run_preview` + `verify_confirm_token`) for `dry_run: false`.
- **Prompt-Injection & Secret Scrubbing:** Tag any guest-controlled output (`inspect_guest`, QGA stdout/stderr, UPID logs) with `"untrusted_guest_output": true`, route all outputs/errors through `src/error.rs::sanitize_json_value`/`sanitize_secrets`, and never echo passwords or tokens.
- **Keep Docs & OpenAPI Synced:** Update `src/openapi.rs`, `docs/agents/MCP_TOOLS_AND_SAFETY.md`, and run `node scripts/build-llms-full.mjs` so `llms-full.txt` stays up to date.

---

## 4. Local Verification Gates

Run all applicable gates before opening a Pull Request:

```bash
# 1. Rust formatting, strict Clippy, and full test suite (unit + MCP + E2E + AppSec pentests)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

# 2. Frontend JS/MJS syntax & pure-Node unit tests
node scripts/test-stage10-ux.mjs

# 3. Headless Microsoft Edge CDP browser QA (3 viewports + Wave 4 geometry + zero-leak PiP audits)
node scripts/qa-browser.mjs --dev

# 4. Consolidated AI documentation freshness & relative markdown link check
node scripts/build-llms-full.mjs --check

# 5. Shell scripts (Linux / WSL)
bash -n deploy/community-scripts/ct/pve-panel.sh \
  deploy/community-scripts/install/pve-panel-install.sh \
  deploy/community-scripts/tools/pve/pve-panel.sh \
  scripts/install-systemd.sh
shellcheck -x -S style \
  deploy/community-scripts/ct/pve-panel.sh \
  deploy/community-scripts/install/pve-panel-install.sh \
  deploy/community-scripts/tools/pve/pve-panel.sh \
  scripts/install-systemd.sh

# 6. Diff hygiene
git diff --check
```

---

## 5. Commit & Pull Request Guidelines

- Use Conventional Commits (`feat(mcp): ...`, `fix(storage): ...`, `docs(agents): ...`, `ci(security): ...`).
- Keep PRs focused, complete the checklist in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md), and report exact test/QA outputs in the PR description.
- Ensure all spawned test `pve-panel` processes and temp directories are cleaned up before finishing.
