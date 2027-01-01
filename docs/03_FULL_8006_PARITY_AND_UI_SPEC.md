# 03 — Complete `:8006` Replacement & Zero-Build UI Specification

## 1. Layout & Reusable UI Engine (`web/`)
- **4-Zone Layout:** Compact Top Bar (`44px`, cluster status, node failover badge, `Ctrl+K` trigger, user menu, theme toggle) -> Resizable Left Resource Tree (`Server View`, `Tag View`, `Pool View` + multi-select checkboxes) -> Context-Tabbed Main Workspace -> Collapsible Bottom UPID Task Drawer (with live log viewer & Stop Task).
- **Core Primitives:**
  - `schema-form.js`: Declarative JSON-schema form/modal renderer (`text`, `number`, `select`, `checkbox`, `cidr`, `storage-picker`, `node-picker`, `bridge-picker`, `iso-picker`, `pci-picker`, `propstring-group`, Basic/Advanced toggle).
  - `data-table.js`: Sortable, filterable, multi-select table with toolbar actions.
  - `charts.js`: Zero-dependency HTML5 `<canvas>` sparklines & RRD charts.

## 2. Full `:8006` Feature Parity + Pain-Point Killers (Choice 4C)

### Domain A — Datacenter
1. **Overview & Top-N Consumers:** Quorum health, cluster CPU/RAM/Storage gauges, Top-10 CPU/RAM/IO guest hogs.
2. **Bulk Operations Table:** Multi-select Bulk Start, Shutdown, Stop, Migrate, Snapshot, Backup, Tag assignment.
3. **Storage Plugins (`/cluster/storage`):** Full CRUD for `dir`, `lvm`, `lvmthin`, `zfspool`, `nfs`, `cifs`, `pbs`, `rbd`, `cephfs`, `iscsi` (hide `glusterfs` on PVE >= 9).
4. **Backup Jobs (`/cluster/backup`) & ZFS Replication (`/cluster/replication`):** Full scheduler CRUD, retention `keep-*`, Run Now.
5. **High Availability (`/cluster/ha/*`):** Status, Resources, Groups/Rules, Node Maintenance toggle (PVE 9.3+).
6. **SDN (`/cluster/sdn/*`):** Zones, VNets, Subnets/IPAM, Controllers + Pending Apply (`PUT /cluster/sdn`).
7. **Firewall (`/cluster/firewall/*`):** Options (**with Anti-Lockout Guard** warning if enabling firewall without allowing current client/management IP), Rules, Security Groups, Aliases, IPSets.
8. **Access Control (`/access/*`, `/pools`) & Notifications:** Users, API Tokens (1-time secret copy modal), Groups, Pools, Roles, ACL Permissions, Realms, 2FA/TOTP, and SMTP/Gotify/Webhook Notifications (PVE 8.1+) + ACME.

### Domain B — Node Host (`/nodes/{node}/*`)
1. **Summary:** Live + RRD charts, Reboot/Shutdown/WoL, Bulk Start/Stop/Evacuate All Guests.
2. **Shell:** Embedded `xterm.js` via `/ws/node/:node/term`.
3. **System & Network:** Services start/restart + Journal/Syslog live viewer; DNS/Hosts/Time; **Network (`vmbr`, `bond`, `vlan`) CRUD with `/etc/network/interfaces` Pending Diff Preview + Apply/Revert**.
4. **Disks & Local Storage:** Physical Disks + SMART modal + GPT/Wipe; LVM, LVM-Thin, Directory, **ZFS Pool create/scrub/status**; **Ceph** status/OSD/Monitor/Pool overview.
5. **APT Updates & 1-Click Repo Switcher:** Zero subscription nag! Toggle **Enterprise <-> No-Subscription <-> Ceph** repos cleanly via `/apt/repositories`, `apt update`, view upgradable packages, and launch upgrade shell.
6. **Certificates:** Custom PEM upload + ACME Let's Encrypt order/renew.

### Domain C — QEMU VM & LXC Container (`/nodes/{node}/{qemu|lxc}/{vmid}/*`)
1. **Guided Wizards:**
   - **6-Step Create VM Wizard:** General (`/cluster/nextid`), OS/ISO (Windows 11 auto-enables OVMF UEFI + TPM 2.0), System, Disks (`VirtIO SCSI single` + `discard` + `iothread`), CPU/RAM, Network.
   - **5-Step Create LXC Wizard:** General (unprivileged + nesting + SSH key), CT Template picker, Rootfs/Mountpoints, CPU/RAM/Swap, Network CIDR/DHCP & DNS.
   - **Clone, Mass-Clone (N instances), Migrate (Online/Offline), Convert to Template.**
2. **Summary & Power:** Live charts, Guest Agent IPs, Markdown Notes, Start/Shutdown/Stop/Reboot/Reset/Pause/Hibernate.
3. **Console (`console.js`):** `noVNC` with **"Paste as Keystrokes (Auto-Type)"** button (sends characters via `rfb.sendKey` so clipboard paste works without Guest Agent/SPICE!), Special Keys (`Ctrl+Alt+Del`), Fullscreen/Scale; `xterm.js` for LXC & Serial.
4. **Hardware / Resources + Raw Editor:** Add/Edit/Remove Disk, NIC, ISO, EFI, TPM, USB, **PCI/GPU Passthrough (showing IOMMU Group badge & shared-group warning)**, Resize Disk, Move Storage, `digest` lock, `/pending` diff + Revert, and Raw `key: value` tab.
5. **Cloud-Init, Options (Boot order, Protection), Snapshots (Tree + RAM state + Rollback), Guest Backup/Restore, Replication, Guest Firewall.**

### Domain D — Storage Content Browser & `Ctrl+K` Palette
- Browse/Delete ISOs, CT Templates (**with 1-Click Official/TurnKey Template Catalog via `/aplinfo`**), Backups (Notes, Protected toggle, Restore modal, PBS file-restore browser), VM Disks.
- **Zero-RAM Upload** (progress bar, MB/s, ETA, cancel) + **Download from URL** (with SHA256/512 checksum).
- **Global `Ctrl+K` Palette:** Instant fuzzy jump + commands (`start/stop/reboot/console/snap/migrate <vmid>`, `new vm`, `new ct`, `top`, `repos`).
