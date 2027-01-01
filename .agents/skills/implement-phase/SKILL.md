---
name: implement-phase
description: "Executes a numbered phase from docs/04_IMPLEMENTATION_PHASES.md end-to-end with --mock-pve parity, tests, and live browser verification."
---
# Implement Phase Workflow

When asked to execute Phase `N`:
1. **Load Context:** Read `PROGRESS.md` (create if missing), Phase `N` in `docs/04_IMPLEMENTATION_PHASES.md`, and relevant sections in `docs/01_*.md`–`docs/03_*.md`.
2. **Implement Backend + Mock + Frontend:** Build all Rust routes (`src/`), extend `src/pve/mock.rs` (`--mock-pve` realistic 2-node cluster `pve-01` & `pve-02` with live metrics, VMs, LXCs, storages, tasks, and interactive mock terminal/VNC), and wire all frontend views (`web/`).
3. **Compile & Test Gate:** Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` until 100% clean.
4. **Live Smoke Test:** Run `cargo run -- --mock-pve --listen 127.0.0.1:8007 --dev-web-dir ./web` in background, verify endpoints/UI in the browser tool (`http://127.0.0.1:8007`) confirming zero JS console errors, then terminate the background server cleanly.
5. **Update Progress:** Record completed deliverables and verification results in `PROGRESS.md`.
