//! Stage M1: JSON Schemas and MCP Tool Definitions for all 28 semantic tools.

fn tool_def(
    name: &str,
    description: &str,
    min_scope: &str,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    input_schema: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "description": format!("[min_scope={min_scope}] {description}"),
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": false
        }
    })
}

pub fn list_tool_definitions() -> Vec<serde_json::Value> {
    vec![
        // 1. Cluster & Quorum
        tool_def(
            "cluster_overview",
            "Inspect cluster quorum, node states, aggregated CPU/RAM/storage gauges, and Top-10 resource consumers.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string", "description": "Optional target cluster ID" }
                }
            }),
        ),
        // 2. Multi-Cluster Fleet
        tool_def(
            "list_fleet_clusters",
            "List all registered Proxmox VE clusters permitted for this caller with health, PVE version, and node/guest counts.",
            "read",
            true,
            false,
            true,
            serde_json::json!({ "type": "object", "properties": {} }),
        ),
        // 3. Multi-Cluster Fleet — remote migrate
        tool_def(
            "remote_migrate_guest",
            "Cross-cluster remote_migrate a QEMU/LXC guest to another FleetRegistry cluster. Always defaults to dry_run=true and requires confirm_token; honors protection=1.",
            "admin",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid", "target_cluster_id", "target_node", "target_storage", "target_bridge"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "target_cluster_id": { "type": "string" },
                    "target_node": { "type": "string" },
                    "target_storage": { "type": "string" },
                    "target_bridge": { "type": "string" },
                    "online": { "type": "boolean", "default": true },
                    "delete_source": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 4. Health Advisor
        tool_def(
            "advisor_findings",
            "Evaluate 5-rule Proactive Health Advisor findings (memory overcommit, storage capacity, aged CoW snapshots, unprotected guests, enterprise repo without subscription) plus optional node placement scores.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "include_placement": { "type": "boolean", "default": false }
                }
            }),
        ),
        // 5. Guest Inventory
        tool_def(
            "list_guests",
            "List and filter QEMU VMs and LXC containers across the cluster.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "status": { "type": "string", "enum": ["running", "stopped", "paused"] },
                    "tag": { "type": "string" },
                    "pool": { "type": "string" },
                    "search": { "type": "string" },
                    "include_templates": { "type": "boolean", "default": true }
                }
            }),
        ),
        // 6. Guest Inventory
        tool_def(
            "inspect_guest",
            "Inspect full guest status, secret-scrubbed config (with digest), /pending diff, network interfaces, protection flag, and RRD summary.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "required": ["vmid"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 }
                }
            }),
        ),
        // 7. Guest Lifecycle
        tool_def(
            "guest_power",
            "Transition guest power state (start, shutdown, stop, reboot, reset, suspend, resume). Destructive actions (stop, reset) default to dry_run=true and require confirm_token.",
            "operator",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid", "action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "action": { "type": "string", "enum": ["start", "shutdown", "stop", "reboot", "reset", "suspend", "resume"] },
                    "force": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 8. Guest Lifecycle
        tool_def(
            "clone_or_migrate_guest",
            "Clone a QEMU/LXC guest or template (full/linked) or migrate intra-cluster with What-If node capacity summary.",
            "operator",
            false,
            false,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid", "operation"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "operation": { "type": "string", "enum": ["clone", "migrate"] },
                    "newid": { "type": "integer", "minimum": 100 },
                    "name": { "type": "string" },
                    "full": { "type": "boolean", "default": true },
                    "storage": { "type": "string" },
                    "target_node": { "type": "string" },
                    "online": { "type": "boolean", "default": true }
                }
            }),
        ),
        // 9. Guest Lifecycle
        tool_def(
            "delete_guest",
            "Destroy a QEMU VM or LXC container. Always defaults to dry_run=true and requires confirm_token; blocks if protection=1.",
            "admin",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "purge": { "type": "boolean", "default": true },
                    "destroy_unreferenced_disks": { "type": "boolean", "default": true },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 10. Guest Config
        tool_def(
            "update_guest_resources",
            "Update guest CPU/RAM/NIC/disk/options with SHA1 digest optimistic lock and Time-Machine journal recording. Disk detach/delete defaults to dry_run=true + confirm_token.",
            "operator",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid", "digest"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "digest": { "type": "string", "description": "40-char SHA1 or 64-char SHA256 digest from inspect_guest" },
                    "changes": { "type": "object", "description": "Key-value guest config fields to update" },
                    "delete": { "type": "string", "description": "Comma-separated keys to delete/detach (requires dry_run confirmation)" },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 11. Provisioning & IaC
        tool_def(
            "create_vm",
            "Create a QEMU VM using PVE 6-9 compat defaults (auto nextid, VirtIO SCSI single, optional Win11 OVMF+TPM preset).",
            "operator",
            false,
            false,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["node", "name"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "name": { "type": "string" },
                    "cores": { "type": "integer", "default": 2, "minimum": 1 },
                    "sockets": { "type": "integer", "default": 1, "minimum": 1 },
                    "memory": { "type": "integer", "default": 2048, "minimum": 128 },
                    "storage": { "type": "string", "default": "local-nvme" },
                    "disk_gb": { "type": "integer", "default": 32, "minimum": 1 },
                    "bridge": { "type": "string", "default": "vmbr0" },
                    "ostype": { "type": "string", "default": "l26" },
                    "iso": { "type": "string" },
                    "win11_preset": { "type": "boolean", "default": false },
                    "start": { "type": "boolean", "default": false },
                    "tags": { "type": "string" }
                }
            }),
        ),
        // 12. Provisioning & IaC
        tool_def(
            "create_lxc",
            "Create an unprivileged LXC container from a CT template or PVE >= 8.4 OCI image.",
            "operator",
            false,
            false,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["node", "hostname"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "hostname": { "type": "string" },
                    "ostemplate": { "type": "string" },
                    "oci_reference": { "type": "string" },
                    "storage": { "type": "string", "default": "local-nvme" },
                    "disk_gb": { "type": "integer", "default": 8, "minimum": 1 },
                    "cores": { "type": "integer", "default": 2, "minimum": 1 },
                    "memory": { "type": "integer", "default": 1024, "minimum": 64 },
                    "swap": { "type": "integer", "default": 512, "minimum": 0 },
                    "bridge": { "type": "string", "default": "vmbr0" },
                    "ip": { "type": "string", "default": "dhcp" },
                    "gw": { "type": "string" },
                    "unprivileged": { "type": "boolean", "default": true },
                    "start": { "type": "boolean", "default": false },
                    "tags": { "type": "string" }
                }
            }),
        ),
        // 13. Provisioning & IaC
        tool_def(
            "export_guest_iac",
            "Export a live guest as cli, terraform, ansible, cloud_init, or all formats (secrets always redacted).",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "required": ["vmid"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "format": { "type": "string", "enum": ["cli", "terraform", "ansible", "cloud_init", "all"], "default": "all" }
                }
            }),
        ),
        // 14. QEMU Guest Agent
        tool_def(
            "guest_agent_exec",
            "Execute a command array inside a running QEMU VM via QEMU Guest Agent (timeout <= 30s, output <= 64 KiB, scrubbed & telemetry-fenced). Disabled by default (GUEST_EXEC_DISABLED); requires --enable-mcp-guest-exec + admin scope + dry_run=true + confirm_token.",
            "admin",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid", "command"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "input_data": { "type": "string" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 30, "default": 15 },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 15. QEMU Guest Agent
        tool_def(
            "guest_agent_maintenance",
            "Run QEMU Guest Agent maintenance: ping, interfaces, fsinfo, fstrim (operator) or set_user_password (admin + dry_run/confirm_token).",
            "operator",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid", "action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "action": { "type": "string", "enum": ["ping", "interfaces", "fsinfo", "fstrim", "set_user_password"] },
                    "username": { "type": "string" },
                    "password": { "type": "string" },
                    "crypted": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 16. Snapshots & Time-Machine
        tool_def(
            "manage_snapshots",
            "List (read), create (operator), delete (operator + dry_run/confirm_token), or rollback (operator + dry_run/confirm_token) guest snapshots.",
            "read",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["vmid", "action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "action": { "type": "string", "enum": ["list", "create", "delete", "rollback"] },
                    "snapname": { "type": "string" },
                    "description": { "type": "string" },
                    "vmstate": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 17. Snapshots & Time-Machine
        tool_def(
            "timemachine_diff_or_rollback",
            "Inspect secret-masked Config Time-Machine revisions (list/diff: read) or execute digest-verified rollback (admin + dry_run/confirm_token).",
            "read",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["scope", "id", "action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "scope": { "type": "string", "enum": ["guest", "node_network", "firewall"] },
                    "id": { "type": "string", "description": "Guest VMID, node name, or firewall target (cluster, node:<name>, guest:<vmid>)" },
                    "action": { "type": "string", "enum": ["list", "diff", "rollback"] },
                    "rev_id": { "type": "string" },
                    "digest": { "type": "string" },
                    "apply_network": { "type": "boolean", "default": true },
                    "force": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 18. Backups & PBS
        tool_def(
            "trigger_backup",
            "Run immediate vzdump backup for a guest or trigger an existing scheduled cluster backup job.",
            "operator",
            false,
            false,
            false,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "job_id": { "type": "string", "description": "Existing scheduled /cluster/backup job ID to run" },
                    "node": { "type": "string" },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "storage": { "type": "string" },
                    "mode": { "type": "string", "enum": ["snapshot", "suspend", "stop"], "default": "snapshot" },
                    "compress": { "type": "string", "enum": ["zstd", "gzip", "lzo", "0"], "default": "zstd" },
                    "protected": { "type": "boolean", "default": false },
                    "notes_template": { "type": "string" }
                }
            }),
        ),
        // 19. Backups & PBS
        tool_def(
            "audit_backup_status",
            "Compute per-guest backup protection posture (Verified, Unverified, Stale > Nd, Unprotected) and PBS verification status.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "max_age_days": { "type": "integer", "minimum": 1, "maximum": 365, "default": 7 }
                }
            }),
        ),
        // 20. Storage & Templates
        tool_def(
            "storage_overview",
            "Inspect cluster/node storage capacity, optional volume content listing, orphan/unused* disk detection, and /aplinfo template search.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "storage": { "type": "string" },
                    "content": { "type": "string" },
                    "template_search": { "type": "string" },
                    "detect_unused_disks": { "type": "boolean", "default": true }
                }
            }),
        ),
        // 21. Storage & Templates
        tool_def(
            "pull_storage_template_or_oci",
            "Download an /aplinfo CT template, SHA-verified download-url ISO/template, or PVE >= 8.4 OCI image into storage.",
            "operator",
            false,
            false,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["node", "storage", "mode"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "storage": { "type": "string" },
                    "mode": { "type": "string", "enum": ["aplinfo", "download_url", "oci"] },
                    "template": { "type": "string" },
                    "url": { "type": "string" },
                    "filename": { "type": "string" },
                    "content": { "type": "string", "enum": ["iso", "vztmpl"], "default": "iso" },
                    "checksum": { "type": "string" },
                    "checksum_algorithm": { "type": "string", "enum": ["sha256", "sha512", "sha1", "md5"] },
                    "oci_reference": { "type": "string" }
                }
            }),
        ),
        // 22. Firewall & Security
        tool_def(
            "simulate_firewall_packet",
            "Run the 5-stage pve-firewall dry-run packet tracer against a node or guest NIC.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "required": ["direction", "protocol", "source_ip", "target"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "direction": { "type": "string", "enum": ["IN", "OUT"] },
                    "protocol": { "type": "string", "enum": ["TCP", "UDP", "ICMP"] },
                    "source_ip": { "type": "string" },
                    "dest_ip": { "type": "string" },
                    "dest_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "source_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "icmp_type": { "type": "string" },
                    "assume_enabled": { "type": "boolean", "default": true },
                    "target": {
                        "type": "object",
                        "required": ["node"],
                        "properties": {
                            "node": { "type": "string" },
                            "vmid": { "type": "integer" },
                            "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                            "nic": { "type": "string" }
                        }
                    }
                }
            }),
        ),
        // 23. Firewall & Security
        tool_def(
            "manage_firewall_rules",
            "List (read), add_rule (operator), delete_rule (admin + dry_run/confirm_token), or set_options (admin + Anti-Lockout Guard + dry_run/confirm_token) on cluster/node/guest firewall.",
            "read",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["level", "action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "level": { "type": "string", "enum": ["cluster", "node", "guest"] },
                    "node": { "type": "string" },
                    "guest_type": { "type": "string", "enum": ["qemu", "lxc"] },
                    "vmid": { "type": "integer", "minimum": 100 },
                    "action": { "type": "string", "enum": ["list", "add_rule", "delete_rule", "set_options"] },
                    "pos": { "type": "integer", "minimum": 0 },
                    "rule": { "type": "object" },
                    "options": { "type": "object" },
                    "force_override": { "type": "boolean", "default": false },
                    "client_ip": { "type": "string" },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 24. Node Host & APT
        tool_def(
            "node_apt_or_network_status",
            "Inspect node summary, systemd services, pending /etc/network/interfaces diff, APT repositories & upgradable packages, ZFS/SMART disks, and Ceph health.",
            "read",
            true,
            false,
            true,
            serde_json::json!({
                "type": "object",
                "required": ["node"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" }
                }
            }),
        ),
        // 25. Node Host & APT
        tool_def(
            "stage_or_apply_node_network",
            "Stage a bridge/VLAN/bond edit (operator), apply or revert /etc/network/interfaces (admin + dry_run/confirm_token), or wipe an unused disk (admin + dry_run/confirm_token).",
            "operator",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["node", "action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "node": { "type": "string" },
                    "action": { "type": "string", "enum": ["stage", "apply", "revert", "wipe_disk"] },
                    "iface": { "type": "string" },
                    "iface_type": { "type": "string", "enum": ["bridge", "bond", "vlan", "eth"] },
                    "cidr": { "type": "string" },
                    "gateway": { "type": "string" },
                    "bridge_ports": { "type": "string" },
                    "bridge_vlan_aware": { "type": "boolean" },
                    "vlan_id": { "type": "integer", "minimum": 1, "maximum": 4094 },
                    "vlan_raw_device": { "type": "string" },
                    "comments": { "type": "string" },
                    "digest": { "type": "string" },
                    "disk": { "type": "string", "description": "Unused block device path (/dev/...) for wipe_disk" },
                    "force": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 26. Hardware Mappings, HA & Ceph
        tool_def(
            "list_or_manage_hardware_mappings",
            "List cluster PCI/USB hardware mappings + node PCI/USB IOMMU inventory (read) or upsert/delete cluster mappings (admin + dry_run/confirm_token).",
            "read",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["kind", "action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["pci", "usb"] },
                    "action": { "type": "string", "enum": ["list", "upsert", "delete"] },
                    "id": { "type": "string" },
                    "map": { "type": "array", "items": { "type": "string" } },
                    "description": { "type": "string" },
                    "node": { "type": "string" },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 27. Tasks & Governance
        tool_def(
            "inspect_task_or_events",
            "List recent cluster UPID tasks, inspect UPID status/log tail (read, scrubbed), or stop a running UPID task (operator + dry_run/confirm_token).",
            "read",
            false,
            true,
            false,
            serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "cluster_id": { "type": "string" },
                    "action": { "type": "string", "enum": ["list", "status", "log", "stop_task"] },
                    "node": { "type": "string" },
                    "upid": { "type": "string" },
                    "vmid": { "type": "integer" },
                    "running_only": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }),
        ),
        // 28. Tasks & Governance
        tool_def(
            "panel_doctor_and_meta",
            "Return redacted panel diagnostics, security profile, TLS mode, PVE 6-9 capability flags, and MCP token summary counts (zero secrets/PII).",
            "read",
            true,
            false,
            true,
            serde_json::json!({ "type": "object", "properties": {} }),
        ),
    ]
}
