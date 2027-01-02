# pve-panel

**A fast, single-binary Rust control panel that replaces Proxmox VE's `:8006` ExtJS UI across PVE 6.x–9.x — zero Node.js, native TLS 1.3, Living 3D Stellar Cosmos, Multi-Cluster Fleet, and a built-in AI MCP server.**

[![CI](https://github.com/darkness184/pve-panel/actions/workflows/ci.yml/badge.svg)](https://github.com/darkness184/pve-panel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/darkness184/pve-panel?sort=semver)](https://github.com/darkness184/pve-panel/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

![pve-panel preview](docs/assets/social-preview.png)

## Why `pve-panel`?

- **Single ~15 MB Rust Binary:** Zero Node.js, zero `npm`, pure-Rust TLS 1.3 (`rustls` + `ring`), and embedded Vanilla ES Modules (`< 30 MiB` RSS).
- **Zero Proxmox Host File Edits:** Connects cleanly over the Proxmox HTTPS API — deploy in an isolated unprivileged LXC or as a lightweight sidecar without touching `/usr/share/pve-manager`.
- **Living 3D Volumetric Spiral Galaxy & Multi-Cluster Fleet:** Real 3D WebGL2/Canvas2D logarithmic spiral galaxy with Keplerian orbital motion, Node Reactor Suns (CPU + Linux °C/W sensors), and unified multi-cluster Fleet Galaxy.
- **PiP + 2×2 Broadcast Consoles:** Atomic `noVNC` + UTF-8 `xterm.js` bridges with **Clipboard Auto-Typer**, floating Picture-in-Picture windows, split-grid broadcast typing, and Command Snippets.
- **Firewall Packet Tracer & Config Time-Machine:** 5-stage visual Proxmox firewall dry-run simulator, Anti-Lockout Guard, Blueprint/IaC exporter (CLI/Terraform/Ansible/Cloud-Init), and 100-revision config rollback.
- **Native AI MCP Server:** Built-in zero-SDK Rust MCP (`stdio` + Streamable HTTP `/mcp`) with 28 Proxmox tools, scoped `pvep_*` keys, HMAC-SHA256 `dry_run`/`confirm_token` safety, and prompt-injection fencing.

## 30-Second Install

### (a) Proxmox Isolated Unprivileged LXC *(Recommended)*

Run on any Proxmox VE 8/9 host shell to create a dedicated `1 vCPU / 256 MiB / 2 GiB` Debian 12 LXC, verify `SHA256SUMS`, trust the Proxmox Root CA, and start on `:8007`:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/darkness184/pve-panel/main/deploy/create-lxc.sh)"
```

### (b) Host Sidecar or Standalone Binary *(Enables bare-metal sysfs °C/W sensors)*

```bash
# Proxmox VE host / Debian / Ubuntu systemd sidecar
bash -c "$(curl -fsSL https://raw.githubusercontent.com/darkness184/pve-panel/main/deploy/community-scripts/install/pve-panel-install.sh)"

# Or try instantly anywhere with the built-in 3-cluster simulator (no Proxmox host needed)
./pve-panel --mock-pve --listen 127.0.0.1:8007
# Open http://127.0.0.1:8007  (demo login: root / pam / proxmox)
```

Pre-built static binaries (`linux-amd64`, `linux-arm64`, `windows-amd64`) and `SHA256SUMS` are published on [GitHub Releases](https://github.com/darkness184/pve-panel/releases/latest).

### (c) 1-Line Upgrade

```bash
pve-panel self-update --yes
```

Downloads the latest release, verifies `SHA256SUMS`, runs `--self-test`, and swaps atomically with `.prev` rollback. The web UI also surfaces updates via the Top Bar `⬆ vX.Y.Z` pill, one-time toast, Settings status, and Software Update Modal with 1-click Update & Restart.

## Deployment Modes at a Glance

| Mode | Footprint | Host Isolation | Bare-Metal °C/W Sensors | Best For |
| --- | --- | --- | --- | --- |
| **Isolated Unprivileged LXC** (`create-lxc.sh`) | `1 vCPU / 256 MiB / 2 GiB` | Strict (`unprivileged=1`) | Via Proxmox API | Production Proxmox VE 8/9 clusters *(Recommended)* |
| **Host Sidecar** (`pve-panel-install.sh`) | `< 30 MiB` RSS | Sandboxed `systemd` unit | Direct `/sys` thermal & RAPL W | Homelabs & nodes wanting live °C/W telemetry |
| **Local Simulator** (`--mock-pve`) | Single binary | Zero host changes | Simulated per-node sensors | Instant demos, UI testing, and AI MCP evaluation |

## Quick Configuration & AI MCP Setup

Create `/etc/pve-panel/config.toml` (see [config.example.toml](config.example.toml) for all options):

```toml
schema_version = 2
listen = "0.0.0.0:8007"
public_mode = true                           # Mandatory TLS 1.3, HSTS, Secure cookies
pve_urls = ["https://192.168.1.10:8006"]     # Failover list; supports portless :443 domains
ca_cert = "/etc/pve-panel/pve-root-ca.pem"   # Prefer Proxmox Root CA over insecure = true
public_origins = ["https://pve.example.com"] # Required behind Cloudflare / reverse proxy
trusted_proxies = ["127.0.0.1/32"]           # Forwarded client IP trust boundary
max_login_failures = 15                      # Progressive cooldown: 1-5 free, 6-7 15s, 8-14 60s, >=15 900s
```

Connect Claude Code, Cursor, Codex, Antigravity, Claude Desktop, or OpenCode in one command:

```bash
pve-panel mcp setup claude-code --print
```

Useful admin & AI CLI helpers:

```bash
pve-panel mcp token create --name ops --scope operator --expires-days 90
pve-panel doctor                 # 100%-redacted health, TLS, update & self-telemetry report
pve-panel auth unlock --all      # Clear active login cooldowns / IP bans live without restart
pve-panel config migrate --dry-run
```

## Documentation

- **[Architecture & Dual Security Profiles](docs/01_ARCHITECTURE_AND_SECURITY.md)** — Hybrid auth, failover ring, SSE hub, zero-RAM uploads, and Local Comfort vs. Public Fortress.
- **[Security Policy & Reverse-Proxy / Cloudflare Guide](SECURITY.md)** — TLS 1.3, CVE shields, progressive login cooldown, and [Nginx/Caddy proxy templates](scripts/DEPLOYMENT.md).
- **[AI Agent & MCP Server Guide](docs/agents/README.md)** — Setup for 6 AI clients, [28 MCP tools & `confirm_token` safety](docs/agents/MCP_TOOLS_AND_SAFETY.md), and [consolidated `llms-full.txt`](llms-full.txt).
- **[Proxmox VE Deployment & Changelog](CHANGELOG.md)** — Release history, `schema_version = 2` migrations, and [Community-Scripts guide](deploy/community-scripts/SUBMISSION_GUIDE.md).
- **[Contributing](CONTRIBUTING.md)** — Zero-Node build rules, `--mock-pve` parity, adding locales, and local verification gates.
