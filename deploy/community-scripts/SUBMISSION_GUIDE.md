# Proxmox VE Community-Scripts Submission & Deployment Guide

This guide documents how `pve-panel`'s installer scripts map to the upstream `community-scripts/ProxmoxVE` repository layout, how operators customize and verify them, and what maintainers must prepare before opening an upstream PR.

---

## 1. Upstream Repository File Mapping (`community-scripts/ProxmoxVE`)

| This Repository Path | Upstream `community-scripts/ProxmoxVE` Path | Target Environment |
| --- | --- | --- |
| `deploy/community-scripts/ct/pve-panel.sh` | `ct/pve-panel.sh` | Proxmox VE host -> creates an unprivileged Debian 12 LXC container running `pve-panel` |
| `deploy/community-scripts/install/pve-panel-install.sh` | `install/pve-panel-install.sh` | Runs inside the LXC container (or standalone on any Debian/Ubuntu Linux host) |
| `deploy/community-scripts/tools/pve/pve-panel.sh` | `tools/pve/pve-panel.sh` | Proxmox VE host tool -> installs `pve-panel` directly on the PVE node (no LXC needed) |
| `deploy/systemd/pve-panel.service` | *(embedded in installers; reference unit)* | Installed to `/etc/systemd/system/pve-panel.service` |
| `deploy/fail2ban/pve-panel.conf` | *(embedded in installers; optional)* | Installed to `/etc/fail2ban/filter.d/pve-panel.conf` when `/etc/fail2ban` exists |
| `deploy/fail2ban/jail.d/pve-panel.conf` | *(embedded in installers; optional)* | Installed to `/etc/fail2ban/jail.d/pve-panel.conf` when `/etc/fail2ban` exists |

### Choosing Between CT Script vs. PVE Host Tool
- **LXC Container (`ct/pve-panel.sh` + `install/pve-panel-install.sh`):** Recommended when you want OS-level isolation (`var_unprivileged=1`, 2 vCPU, 512 MiB RAM, 4 GiB disk, Debian 12), easy container snapshots/backups, and zero files added to the hypervisor root filesystem.
- **Proxmox VE Host Tool (`tools/pve/pve-panel.sh`):** Recommended for single-node homelabs or lightweight management directly on a Proxmox VE 6/7/8/9 host. It automatically copies the public `/etc/pve/pve-root-ca.pem` into `/etc/pve-panel/pve-root-ca.pem` so upstream `https://127.0.0.1:8006` verifies with strict TLS (`insecure = false`) out of the box.

---

## 2. Upstream Repository Slug (`PVE_PANEL_REPO`)

All installers default to the canonical repository (`darkness184/pve-panel`) and centralize a single user-overridable variable:

```bash
PVE_PANEL_REPO="${PVE_PANEL_REPO:-darkness184/pve-panel}"
PVE_PANEL_RELEASE_BASE_URL="${PVE_PANEL_RELEASE_BASE_URL:-https://github.com/${PVE_PANEL_REPO}/releases}"
```

- **Before submitting a PR to `community-scripts/ProxmoxVE`:** Verify the canonical repository hosts the required signed/checksummed `v*` release assets listed in Section 5.
- **For forks, staging tests, or private mirrors:** Operators can override `PVE_PANEL_REPO` or `PVE_PANEL_RELEASE_BASE_URL` at runtime without editing the scripts:
  ```bash
  PVE_PANEL_REPO="my-org/pve-panel" PVE_PANEL_VERSION="v0.1.0" sudo -E bash deploy/community-scripts/install/pve-panel-install.sh
  ```

---

## 3. Metadata & Configuration Variables

### LXC Container Metadata (`ct/pve-panel.sh`)

| Variable | Default | Description |
| --- | --- | --- |
| `APP` | `pve-panel` | Application display name |
| `var_tags` | `proxmox;panel;management;rust` | Proxmox container tags |
| `var_cpu` | `2` | Allocated vCPU cores |
| `var_ram` | `512` | Allocated RAM (MiB) |
| `var_disk` | `4` | Root disk size (GiB) |
| `var_os` | `debian` | Base container OS |
| `var_version` | `12` | Debian release |
| `var_unprivileged` | `1` | Unprivileged LXC container |

### Application Variables (Shared Across CT Wrapper, Standalone Installer & PVE Host Tool)

| Variable | Default | Description |
| --- | --- | --- |
| `var_profile` | `local` | Security profile: `local` (**Local / LAN Comfort**, HTTP default, 480m idle) or `public` (**Public / Internet Fortress**, native TLS 1.3 HTTPS, HSTS, Secure cookies, 30m idle) |
| `var_public_mode` | `false` | Boolean alias for `var_profile` (`true` -> `public`, `false` -> `local`) |
| `var_pve_url` | `https://127.0.0.1:8006` (host) / detected host IP (CT) | Upstream Proxmox VE URL (`http://` or `https://`; embedded `user:pass@` rejected) |
| `var_bind` | `0.0.0.0` | Listen IP address written to `/etc/pve-panel/config.toml` |
| `var_port` | `8007` | Listen TCP port (`1..65535`) written to `/etc/pve-panel/config.toml` |
| `var_insecure` | `false` | Set `true` only if upstream Proxmox TLS cannot be verified via `ca_cert` |
| `var_token` / `PVE_PANEL_TOKEN` | *(empty)* | Optional Mode B API token (`USER@REALM!TOKENID=SECRET`); written `0600` to `/etc/pve-panel/token` |
| `var_panel_password` | *(empty)* | Optional Mode B panel password; written to `0600` `/etc/pve-panel/config.toml` |
| `PVE_PANEL_TLS_CERT` / `PVE_PANEL_TLS_KEY` | *(empty)* | Optional explicit PEM cert chain + private key pair (must provide both) |
| `PVE_PANEL_NONINTERACTIVE` | `0` | Set to `1` to bypass TTY prompts and consume environment defaults |
| `PVE_PANEL_BINARY` / `PVE_PANEL_SHA256SUMS` | *(empty)* | Offline/local testing hook (both required; SHA-256 verification is still strictly enforced) |

---

## 4. Usage Examples (Interactive, Non-Interactive, Update & Uninstall)

### Interactive Install (Prompts for Local Comfort vs. Public Fortress)
```bash
sudo bash deploy/community-scripts/install/pve-panel-install.sh
# Or directly on a Proxmox VE host:
sudo bash deploy/community-scripts/tools/pve/pve-panel.sh
```

### Non-Interactive Local / LAN Comfort Install
```bash
PVE_PANEL_NONINTERACTIVE=1 \
PVE_PANEL_REPO="darkness184/pve-panel" \
var_profile=local \
var_pve_url="https://192.168.1.10:8006" \
var_bind="0.0.0.0" \
var_port="8007" \
sudo -E bash deploy/community-scripts/install/pve-panel-install.sh
```

### Non-Interactive Public / Internet Fortress (Native TLS 1.3 HTTPS)
```bash
PVE_PANEL_NONINTERACTIVE=1 \
PVE_PANEL_REPO="darkness184/pve-panel" \
var_profile=public \
var_pve_url="https://127.0.0.1:8006" \
var_bind="0.0.0.0" \
var_port="8443" \
sudo -E bash deploy/community-scripts/tools/pve/pve-panel.sh
```

### Verified In-Place Update (Preserves Config & Auto-Rolls Back on Failure)
```bash
sudo /usr/local/sbin/pve-panel-install --update
# Or pin a specific release tag:
PVE_PANEL_VERSION="v0.1.0" sudo -E /usr/local/sbin/pve-panel-install --update
```

### Uninstall & Optional Purge
```bash
# Remove binary, systemd service, and fail2ban files; preserve /etc/pve-panel and /var/lib/pve-panel:
sudo /usr/local/sbin/pve-panel-install --uninstall

# Remove everything including configuration, token file, TLS certs, and data directory:
sudo /usr/local/sbin/pve-panel-install --uninstall --purge --yes
```

---

## 5. GitHub Release Prerequisites

Before submitting to `community-scripts/ProxmoxVE`, ensure the repository has at least one published tag matching `v*` (built by `.github/workflows/release.yml`) containing all four release assets:

1. `pve-panel-x86_64-unknown-linux-musl`
2. `pve-panel-aarch64-unknown-linux-musl`
3. `pve-panel-x86_64-pc-windows-gnu.exe`
4. `SHA256SUMS` (standard `sha256sum` format `<64-hex>  <asset-filename>`)

---

## 6. Local Verification & Pre-Submission Checklist

### Static & Offline Checks
- [ ] `bash -n deploy/community-scripts/ct/pve-panel.sh`
- [ ] `bash -n deploy/community-scripts/install/pve-panel-install.sh`
- [ ] `bash -n deploy/community-scripts/tools/pve/pve-panel.sh`
- [ ] `shellcheck -x -S style deploy/community-scripts/ct/pve-panel.sh deploy/community-scripts/install/pve-panel-install.sh deploy/community-scripts/tools/pve/pve-panel.sh`
- [ ] Verify `--help` exits `0` without root or network on all 3 scripts
- [ ] Verify zero CRLF (`\r\n`) line endings in `.sh`, `.service`, `.conf`, and `.yml` files
- [ ] Offline checksum check: verify `PVE_PANEL_BINARY` + `PVE_PANEL_SHA256SUMS` passes on valid digest and fails closed on tampered binary

### Live Proxmox VE 8 / 9 Smoke Checks
- [ ] LXC CT install via `ct/pve-panel.sh` + `install/pve-panel-install.sh` (Debian 12 unprivileged CT)
- [ ] PVE host install via `tools/pve/pve-panel.sh` (verify `/etc/pve-panel/pve-root-ca.pem` copy & strict upstream TLS)
- [ ] Local / LAN Comfort profile (`public_mode = false`): HTTP `200` on `/api/meta`, CSP present, HSTS absent
- [ ] Public / Internet Fortress profile (`public_mode = true`): TLS 1.3 HTTPS `200`, HSTS + `Secure` cookie present, plain HTTP rejected
- [ ] Verify `--update` replaces binary, preserves `/etc/pve-panel/config.toml`, and rolls back cleanly if a broken binary is simulated
- [ ] Verify `--uninstall` preserves `/etc/pve-panel/config.toml` and `--uninstall --purge` removes all state cleanly

### Upstream PR Notes (`community-scripts/ProxmoxVE`)
- [ ] Confirm default `PVE_PANEL_REPO` in all 3 scripts remains `darkness184/pve-panel`
- [ ] Add upstream catalog metadata JSON (`frontend/public/json/pve-panel.json` or current upstream schema) per `community-scripts/ProxmoxVE` contribution guidelines
- [ ] Confirm `ct/pve-panel.sh` wires upstream `source <(curl ...)` ONLY if required by `community-scripts/ProxmoxVE` maintainers' template policy (our standalone repo copy intentionally avoids unverified remote `curl | bash` and supports `COMMUNITY_SCRIPTS_BUILD_FUNC`)

---

## 7. Security Notes
- **Mandatory Checksum Verification:** Every download verifies the exact 64-character hex digest in `SHA256SUMS` with `sha256sum -c --strict -` before replacing `/usr/local/bin/pve-panel`. Missing, duplicate, or mismatched digests abort immediately.
- **Least-Privilege Permissions & LXC vs. Bare-Metal `systemd` Units:**
  - **Unprivileged LXC / Standalone Installer (`install/pve-panel-install.sh`):** Creates static system user/group `pvepanel:pvepanel` (never `DynamicUser=yes`), sets `/usr/local/bin/pve-panel` `0755 root:root`, `/etc/pve-panel` `0750 root:pvepanel`, `config.toml`/`token`/`pve-panel.env` `0600 pvepanel:pvepanel` (satisfying `src/config.rs`'s owner-only `mode & 0o077 == 0` guard), and `/var/lib/pve-panel` & `/var/log/pve-panel` `0750 pvepanel:pvepanel`. The generated unit keeps `NoNewPrivileges=true` and `UMask=0077` while intentionally omitting mount/user-namespace directives so unprivileged Proxmox LXC containers start cleanly without `status=226/NAMESPACE`.
  - **Bare-Metal / VM Reference Unit (`deploy/systemd/pve-panel.service`):** Retains full namespace sandboxing (`ProtectSystem=strict`, `PrivateTmp=true`, `ReadOnlyPaths=/etc/pve-panel`, `RestrictNamespaces=true`, etc.) with static user `pve-panel` (never `DynamicUser=yes`).
- **No Secret Leakage:** Tokens and passwords are read silently (`read -r -s`), never printed to stdout/stderr, and never passed as process CLI arguments.
- **Defense-in-Depth Rate Limiting:** `pve-panel` enforces an internal sliding-window IP `LoginJail` (`HTTP 429 RATE_LIMITED` + `Retry-After`). When `/etc/fail2ban` is present, installers automatically deploy the companion filter and all-ports jail (`deploy/fail2ban/`) for kernel-level `nftables`/`iptables` blocking.
