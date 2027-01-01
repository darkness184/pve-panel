---
trigger: glob
globs: "src/**/*.rs,Cargo.toml,tests/**/*.rs"
description: "Rust backend standards, Proxmox wire protocol safety, and Windows/Linux portability."
---
# Rust Backend Rules (`src/`)

1. **Defensive PVE Deserialization:** Proxmox schemas vary across 6.x–9.x. Always use `#[serde(default)]`, `Option<T>`, and `#[serde(flatten)] pub extra: HashMap<String, serde_json::Value>` on dynamic PVE payloads so unknown hardware/config keys survive edits untouched.
2. **Zero-RAM Upload Streaming:** On `/api/nodes/:node/storage/:storage/upload`, disable Axum's `DefaultBodyLimit` and stream `axum::body::Body::into_data_stream()` directly into `reqwest::Body::wrap_stream(...)`. Never buffer full ISO/backup uploads in RAM.
3. **`pve-xtermjs` UTF-8 Byte Framing:** When framing terminal input `0:<len>:<data>`, `<len>` MUST be `data.as_bytes().len()` (UTF-8 byte length, NOT char count). Send `"2"` every 25s for keepalive.
4. **Corporate Proxy Safety:** Build upstream PVE `reqwest::Client` with `.no_proxy()` by default (overridable via `--use-system-proxy`).
5. **Quality Gate:** Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` after every backend change.
