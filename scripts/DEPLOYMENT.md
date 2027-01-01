# pve-panel Deployment & Cross-Compilation Guide

`pve-panel` compiles to a single self-contained native executable with all frontend assets (`web/`) embedded via `rust-embed` and pure-Rust TLS via `rustls` (no OpenSSL, no Node.js runtime, no external web directory required in production).

---

## 1. Linux `systemd` Deployment

### Quick Install
```bash
# On the Linux host (Debian / Ubuntu / Proxmox host / dedicated LXC)
cargo build --release
sudo ./scripts/install-systemd.sh target/release/pve-panel
```

### Manual Steps
1. Create a dedicated system user:
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin pve-panel
   ```
2. Install the binary and configuration:
   ```bash
   sudo install -m 0755 target/release/pve-panel /usr/local/bin/pve-panel
   sudo install -d -m 0750 -o root -g pve-panel /etc/pve-panel
   sudo install -m 0640 -o root -g pve-panel scripts/config.example.toml /etc/pve-panel/config.toml
   ```
3. Optional: copy your cluster's Proxmox Root CA for strict TLS verification (`insecure = false`):
   ```bash
   sudo install -m 0640 -o root -g pve-panel /etc/pve/pve-root-ca.pem /etc/pve-panel/pve-root-ca.pem
   ```
4. Install and start the hardened `systemd` unit:
   ```bash
   sudo install -m 0644 scripts/pve-panel.service /etc/systemd/system/pve-panel.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now pve-panel
   sudo journalctl -u pve-panel -f
   ```

---

## 2. TLS Reverse Proxy Configuration

When serving `pve-panel` over HTTPS via Nginx or Caddy, ensure **WebSockets** (`/ws/*`), **SSE** (`/api/events`), and **Zero-RAM Streaming Uploads** (`/api/nodes/*/storage/*/upload`) are never buffered.

### Nginx
```nginx
server {
    listen 443 ssl http2;
    server_name pve.example.com;

    ssl_certificate     /etc/ssl/certs/pve.example.com.pem;
    ssl_certificate_key /etc/ssl/private/pve.example.com.key;

    # Allow multi-GiB ISO / backup streaming uploads without disk/RAM buffering
    client_max_body_size 0;
    proxy_request_buffering off;

    location / {
        proxy_pass http://127.0.0.1:8007;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket consoles (noVNC + xterm.js)
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";

        # Disable response buffering for SSE (/api/events)
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### Caddy
```caddyfile
pve.example.com {
    reverse_proxy 127.0.0.1:8007 {
        flush_interval -1
    }
}
```

---

## 3. Cross-Compilation (Windows <-> Linux)

Because `pve-panel` uses `rustls` + `ring` (zero OpenSSL) and guards Unix `SIGTERM` behind `#[cfg(unix)]`, cross-compilation is straightforward:

### Native Windows Release Build
```powershell
# Default MSVC or GNU toolchain on Windows:
cargo build --release
# Output: target\release\pve-panel.exe
```

### Native Linux Release Build (glibc or static musl)
```bash
# Dynamic glibc binary (Debian/Ubuntu/PVE hosts)
cargo build --release

# Fully static Linux binary (runs on any x86_64 Linux / Alpine / PVE host)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

### Cross-Compile Linux from Windows (using `cargo-zigbuild` or `cross`)
```powershell
# Option A: cargo-zigbuild (no Docker required; needs Zig installed)
rustup target add x86_64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl

# Option B: cross (containerized toolchain)
cross build --release --target x86_64-unknown-linux-musl
```

### Cross-Compile Windows from Linux
```bash
rustup target add x86_64-pc-windows-gnu
# Install mingw-w64 (Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64)
cargo build --release --target x86_64-pc-windows-gnu
```
