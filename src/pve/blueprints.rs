//! Wave 3 (W3-4): Blueprint Studio, Multi-VM Stack Deployer & 4-Format CLI/IaC Exporter.
//!
//! - Thread-safe `BlueprintStore` seeded with 4 battle-tested built-in blueprints plus
//!   runtime/captured custom blueprints and optional JSON file persistence (`--blueprints-file`).
//! - Never persists or leaks plaintext passwords, PVE API tokens, cookies, tickets, or PEM keys.
//! - Multi-guest stack allocation planner (sequential VMIDs from `/cluster/nextid` skipping used
//!   IDs, sequential hostnames, optional sequential static IPv4 CIDRs, aggregate CPU/RAM/disk
//!   impact + U6 What-If Best-Fit node placement) and sequential stack deployer.
//! - Deterministic 4-format CLI & IaC Exporter (`Proxmox CLI`, `Terraform`, `Ansible`,
//!   `Cloud-Init YAML`) for ANY existing guest or blueprint, redacting sensitive password fields
//!   with `<REDACTED_PASSWORD>` by default unless `reveal_secrets=true` is explicitly requested.

use crate::auth::{AuthManager, RequireSession};
use crate::error::{
    AppError, redact_bare_pve_api_tokens, redact_url_userinfo, sanitize_json_value,
    sanitize_secrets,
};
use crate::pve::client::PveClient;
use crate::pve::collector::ClusterCollector;
use crate::pve::compat::{PveCapabilities, PveVersion};
use crate::pve::propstring::PropString;
use axum::body::Bytes;
use axum::extract::{FromRef, Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

pub const REDACTED_PASSWORD_PLACEHOLDER: &str = "<REDACTED_PASSWORD>";
const MAX_CUSTOM_BLUEPRINTS: usize = 256;
const MAX_STACK_COUNT: u32 = 32;
const MIB_BYTES: u64 = 1024 * 1024;
const GIB_BYTES: u64 = 1024 * 1024 * 1024;

// =============================================================================
// 1. Blueprint Data Models
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlueprintVariable {
    pub name: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub default_value: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapturedSourceMeta {
    pub cluster_id: String,
    pub node: String,
    pub guest_type: String,
    pub vmid: u32,
    #[serde(default)]
    pub source_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BlueprintTier {
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default)]
    pub label: String,
    pub guest_type: String, // "qemu" | "lxc"
    #[serde(default = "default_one_u32")]
    pub default_count: u32,
    #[serde(default)]
    pub hostname_prefix: Option<String>,
    #[serde(default = "default_cores")]
    pub cores: u32,
    #[serde(default = "default_one_u32")]
    pub sockets: u32,
    #[serde(default = "default_memory_mib")]
    pub memory_mib: u64,
    #[serde(default)]
    pub swap_mib: Option<u64>,
    #[serde(default = "default_disk_gib")]
    pub disk_gib: u64,
    #[serde(default = "default_ostype")]
    pub ostype: String,
    #[serde(default)]
    pub cpu: Option<String>,
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub bios: Option<String>,
    #[serde(default)]
    pub scsihw: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub boot: Option<String>,
    #[serde(default)]
    pub ostemplate: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub unprivileged: Option<bool>,
    #[serde(default)]
    pub features: Option<String>,
    #[serde(default)]
    pub disks: BTreeMap<String, String>,
    #[serde(default)]
    pub nets: BTreeMap<String, String>,
    #[serde(default)]
    pub ciuser: Option<String>,
    #[serde(default)]
    pub has_cipassword: bool,
    #[serde(default)]
    pub ipconfig0: Option<String>,
    #[serde(default)]
    pub nameserver: Option<String>,
    #[serde(default)]
    pub searchdomain: Option<String>,
    #[serde(default)]
    pub sshkeys: Option<String>,
    #[serde(default)]
    pub onboot: bool,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub cloud_init_packages: Vec<String>,
    #[serde(default)]
    pub cloud_init_runcmd: Vec<String>,
    #[serde(default)]
    pub extra_config: BTreeMap<String, serde_json::Value>,
}

fn default_role() -> String {
    "node".to_string()
}

fn default_one_u32() -> u32 {
    1
}

fn default_cores() -> u32 {
    2
}

fn default_memory_mib() -> u64 {
    2048
}

fn default_disk_gib() -> u64 {
    32
}

fn default_ostype() -> String {
    "l26".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Blueprint {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_kind")]
    pub kind: String, // "single" | "stack"
    #[serde(default)]
    pub builtin: bool,
    #[serde(default = "default_hostname_prefix")]
    pub hostname_prefix: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub variables: Vec<BlueprintVariable>,
    #[serde(default)]
    pub tiers: Vec<BlueprintTier>,
    #[serde(default)]
    pub captured_from: Option<CapturedSourceMeta>,
    #[serde(default)]
    pub created_at: u64,
}

fn default_category() -> String {
    "Custom Workloads".to_string()
}

fn default_kind() -> String {
    "single".to_string()
}

fn default_hostname_prefix() -> String {
    "node".to_string()
}

impl Blueprint {
    pub fn default_total_instances(&self) -> u32 {
        let sum: u32 = self
            .tiers
            .iter()
            .map(|t| t.default_count.max(1))
            .fold(0u32, |acc, n| acc.saturating_add(n));
        sum.max(1)
    }

    pub fn default_var(&self, name: &str, fallback: &str) -> String {
        self.variables
            .iter()
            .find(|v| v.name == name && !v.secret && !v.default_value.trim().is_empty())
            .map(|v| v.default_value.trim().to_string())
            .unwrap_or_else(|| fallback.to_string())
    }
}

// =============================================================================
// 2. Built-in Seed Library (4 Battle-Tested Blueprints)
// =============================================================================

pub fn seeded_builtin_blueprints() -> Vec<Blueprint> {
    let ubuntu_docker = Blueprint {
        id: "builtin-ubuntu-docker".to_string(),
        title: "Ubuntu Cloud-Init Docker Host".to_string(),
        description: "Production-ready Ubuntu 24.04 QEMU VM with Cloud-Init, VirtIO-SCSI discard/iothread, QEMU Guest Agent, and Docker Engine + Compose bootstrap.".to_string(),
        category: "Containers & DevOps".to_string(),
        kind: "single".to_string(),
        builtin: true,
        hostname_prefix: "docker-host".to_string(),
        tags: vec!["ubuntu".into(), "docker".into(), "cloud-init".into()],
        variables: vec![
            BlueprintVariable {
                name: "storage".into(),
                label: "Target Storage".into(),
                default_value: "local-nvme".into(),
                description: "Storage pool for OS disk & Cloud-Init drive".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "bridge".into(),
                label: "Network Bridge".into(),
                default_value: "vmbr0".into(),
                description: "Linux/SDN bridge for primary VirtIO NIC".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "ci_user".into(),
                label: "Cloud-Init User".into(),
                default_value: "ubuntu".into(),
                description: "Primary sudo user provisioned by Cloud-Init".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "ci_password".into(),
                label: "Cloud-Init Password".into(),
                default_value: String::new(),
                description: "Runtime secret (redacted in exports by default)".into(),
                secret: true,
            },
        ],
        tiers: vec![BlueprintTier {
            role: "docker-host".into(),
            label: "Ubuntu Docker Host".into(),
            guest_type: "qemu".into(),
            default_count: 1,
            hostname_prefix: Some("docker-host".into()),
            cores: 4,
            sockets: 1,
            memory_mib: 8192,
            swap_mib: None,
            disk_gib: 64,
            ostype: "l26".into(),
            cpu: Some("x86-64-v2-AES".into()),
            machine: Some("q35".into()),
            bios: Some("seabios".into()),
            scsihw: Some("virtio-scsi-single".into()),
            agent: Some("enabled=1,fstrim_cloned_disks=1".into()),
            boot: Some("order=scsi0;ide2;net0".into()),
            ostemplate: None,
            arch: None,
            unprivileged: None,
            features: None,
            disks: BTreeMap::from([
                (
                    "scsi0".into(),
                    "{{storage}}:64,discard=on,iothread=1,ssd=1".into(),
                ),
                ("ide2".into(), "{{storage}}:cloudinit,media=cdrom".into()),
            ]),
            nets: BTreeMap::from([("net0".into(), "virtio,bridge={{bridge}},firewall=1".into())]),
            ciuser: Some("ubuntu".into()),
            has_cipassword: true,
            ipconfig0: Some("ip=dhcp".into()),
            nameserver: Some("1.1.1.1 8.8.8.8".into()),
            searchdomain: Some("prod.local".into()),
            sshkeys: None,
            onboot: true,
            tags: Some("ubuntu;docker;cloud-init".into()),
            cloud_init_packages: vec![
                "docker.io".into(),
                "docker-compose-v2".into(),
                "qemu-guest-agent".into(),
                "curl".into(),
                "ca-certificates".into(),
            ],
            cloud_init_runcmd: vec![
                "systemctl enable --now qemu-guest-agent".into(),
                "systemctl enable --now docker".into(),
                "usermod -aG docker ubuntu".into(),
            ],
            extra_config: BTreeMap::new(),
        }],
        captured_from: None,
        created_at: 1_735_000_000,
    };

    let alpine_lxc = Blueprint {
        id: "builtin-alpine-lxc".to_string(),
        title: "Lightweight Alpine Microservice LXC".to_string(),
        description: "Minimal unprivileged Alpine Linux 3.20 container template with nesting + keyctl enabled for fast, low-memory edge microservices.".to_string(),
        category: "Microservices & Edge".to_string(),
        kind: "single".to_string(),
        builtin: true,
        hostname_prefix: "alpine-svc".to_string(),
        tags: vec!["alpine".into(), "lxc".into(), "microservice".into()],
        variables: vec![
            BlueprintVariable {
                name: "storage".into(),
                label: "Rootfs Storage".into(),
                default_value: "local-nvme".into(),
                description: "Storage pool supporting rootdir subvolumes".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "bridge".into(),
                label: "Network Bridge".into(),
                default_value: "vmbr0".into(),
                description: "Bridge attached to container eth0".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "root_password".into(),
                label: "Container Root Password".into(),
                default_value: String::new(),
                description: "Runtime secret (redacted in exports by default)".into(),
                secret: true,
            },
        ],
        tiers: vec![BlueprintTier {
            role: "microservice".into(),
            label: "Alpine Microservice CT".into(),
            guest_type: "lxc".into(),
            default_count: 1,
            hostname_prefix: Some("alpine-svc".into()),
            cores: 2,
            sockets: 1,
            memory_mib: 1024,
            swap_mib: Some(256),
            disk_gib: 8,
            ostype: "alpine".into(),
            cpu: None,
            machine: None,
            bios: None,
            scsihw: None,
            agent: None,
            boot: None,
            ostemplate: Some("local:vztmpl/alpine-3.20-default_20240908_amd64.tar.xz".into()),
            arch: Some("amd64".into()),
            unprivileged: Some(true),
            features: Some("nesting=1,keyctl=1".into()),
            disks: BTreeMap::from([("rootfs".into(), "{{storage}}:8".into())]),
            nets: BTreeMap::from([(
                "net0".into(),
                "name=eth0,bridge={{bridge}},ip=dhcp,firewall=1".into(),
            )]),
            ciuser: Some("root".into()),
            has_cipassword: true,
            ipconfig0: None,
            nameserver: Some("1.1.1.1".into()),
            searchdomain: Some("prod.local".into()),
            sshkeys: None,
            onboot: true,
            tags: Some("alpine;lxc;microservice".into()),
            cloud_init_packages: vec!["curl".into(), "ca-certificates".into(), "openssh".into()],
            cloud_init_runcmd: vec!["rc-update add sshd default".into()],
            extra_config: BTreeMap::new(),
        }],
        captured_from: None,
        created_at: 1_735_000_001,
    };

    let k3s_stack = Blueprint {
        id: "builtin-k3s-stack".to_string(),
        title: "3-Node K3s Kubernetes Stack (1 Server + 2 Agents)".to_string(),
        description: "Multi-tier Kubernetes cluster deploying 1 control-plane server and 2 worker agents with sequential VMIDs, k3s-node-1..3 hostnames, and optional static CIDR allocation.".to_string(),
        category: "Kubernetes & Clusters".to_string(),
        kind: "stack".to_string(),
        builtin: true,
        hostname_prefix: "k3s-node".to_string(),
        tags: vec!["k8s".into(), "k3s".into(), "stack".into()],
        variables: vec![
            BlueprintVariable {
                name: "storage".into(),
                label: "Cluster Storage".into(),
                default_value: "local-nvme".into(),
                description: "Storage pool for all K3s server and agent disks".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "bridge".into(),
                label: "Cluster Bridge".into(),
                default_value: "vmbr0".into(),
                description: "Bridge shared across K3s cluster nodes".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "ci_password".into(),
                label: "Node Cloud-Init Password".into(),
                default_value: String::new(),
                description: "Runtime secret (redacted in exports by default)".into(),
                secret: true,
            },
        ],
        tiers: vec![
            BlueprintTier {
                role: "k3s-server".into(),
                label: "K3s Control-Plane Server".into(),
                guest_type: "qemu".into(),
                default_count: 1,
                hostname_prefix: Some("k3s-node".into()),
                cores: 4,
                sockets: 1,
                memory_mib: 4096,
                swap_mib: None,
                disk_gib: 40,
                ostype: "l26".into(),
                cpu: Some("x86-64-v2-AES".into()),
                machine: Some("q35".into()),
                bios: Some("seabios".into()),
                scsihw: Some("virtio-scsi-single".into()),
                agent: Some("enabled=1,fstrim_cloned_disks=1".into()),
                boot: Some("order=scsi0;ide2;net0".into()),
                ostemplate: None,
                arch: None,
                unprivileged: None,
                features: None,
                disks: BTreeMap::from([
                    (
                        "scsi0".into(),
                        "{{storage}}:40,discard=on,iothread=1,ssd=1".into(),
                    ),
                    ("ide2".into(), "{{storage}}:cloudinit,media=cdrom".into()),
                ]),
                nets: BTreeMap::from([("net0".into(), "virtio,bridge={{bridge}},firewall=1".into())]),
                ciuser: Some("ubuntu".into()),
                has_cipassword: true,
                ipconfig0: Some("ip=dhcp".into()),
                nameserver: Some("1.1.1.1 8.8.8.8".into()),
                searchdomain: Some("k3s.local".into()),
                sshkeys: None,
                onboot: true,
                tags: Some("k8s;k3s;k3s-server".into()),
                cloud_init_packages: vec![
                    "qemu-guest-agent".into(),
                    "curl".into(),
                    "open-iscsi".into(),
                ],
                cloud_init_runcmd: vec![
                    "systemctl enable --now qemu-guest-agent".into(),
                    "curl -sfL https://get.k3s.io | sh -s - server --cluster-init".into(),
                ],
                extra_config: BTreeMap::new(),
            },
            BlueprintTier {
                role: "k3s-agent".into(),
                label: "K3s Worker Agent".into(),
                guest_type: "qemu".into(),
                default_count: 2,
                hostname_prefix: Some("k3s-node".into()),
                cores: 2,
                sockets: 1,
                memory_mib: 4096,
                swap_mib: None,
                disk_gib: 32,
                ostype: "l26".into(),
                cpu: Some("x86-64-v2-AES".into()),
                machine: Some("q35".into()),
                bios: Some("seabios".into()),
                scsihw: Some("virtio-scsi-single".into()),
                agent: Some("enabled=1,fstrim_cloned_disks=1".into()),
                boot: Some("order=scsi0;ide2;net0".into()),
                ostemplate: None,
                arch: None,
                unprivileged: None,
                features: None,
                disks: BTreeMap::from([
                    (
                        "scsi0".into(),
                        "{{storage}}:32,discard=on,iothread=1,ssd=1".into(),
                    ),
                    ("ide2".into(), "{{storage}}:cloudinit,media=cdrom".into()),
                ]),
                nets: BTreeMap::from([("net0".into(), "virtio,bridge={{bridge}},firewall=1".into())]),
                ciuser: Some("ubuntu".into()),
                has_cipassword: true,
                ipconfig0: Some("ip=dhcp".into()),
                nameserver: Some("1.1.1.1 8.8.8.8".into()),
                searchdomain: Some("k3s.local".into()),
                sshkeys: None,
                onboot: true,
                tags: Some("k8s;k3s;k3s-agent".into()),
                cloud_init_packages: vec![
                    "qemu-guest-agent".into(),
                    "curl".into(),
                    "open-iscsi".into(),
                ],
                cloud_init_runcmd: vec![
                    "systemctl enable --now qemu-guest-agent".into(),
                    "curl -sfL https://get.k3s.io | K3S_URL=https://k3s-node-1:6443 sh -s - agent"
                        .into(),
                ],
                extra_config: BTreeMap::new(),
            },
        ],
        captured_from: None,
        created_at: 1_735_000_002,
    };

    let win11_ws = Blueprint {
        id: "builtin-win11-workstation".to_string(),
        title: "Windows 11 OVMF + TPM 2.0 Workstation".to_string(),
        description: "Secure-Boot compliant Windows 11 QEMU desktop with Q35 chipset, OVMF UEFI, 4MB pre-enrolled EFI disk, TPM 2.0 state volume, VirtIO-SCSI SSD, and VirtIO driver ISO.".to_string(),
        category: "Desktop & VDI".to_string(),
        kind: "single".to_string(),
        builtin: true,
        hostname_prefix: "win11-ws".to_string(),
        tags: vec!["win11".into(), "ovmf".into(), "tpm2".into()],
        variables: vec![
            BlueprintVariable {
                name: "storage".into(),
                label: "VM Disk Storage".into(),
                default_value: "local-nvme".into(),
                description: "Storage pool for OS disk, EFI disk, and TPM 2.0 state".into(),
                secret: false,
            },
            BlueprintVariable {
                name: "bridge".into(),
                label: "Network Bridge".into(),
                default_value: "vmbr0".into(),
                description: "Primary workstation network bridge".into(),
                secret: false,
            },
        ],
        tiers: vec![BlueprintTier {
            role: "workstation".into(),
            label: "Windows 11 Workstation".into(),
            guest_type: "qemu".into(),
            default_count: 1,
            hostname_prefix: Some("win11-ws".into()),
            cores: 6,
            sockets: 1,
            memory_mib: 8192,
            swap_mib: None,
            disk_gib: 64,
            ostype: "win11".into(),
            cpu: Some("x86-64-v2-AES".into()),
            machine: Some("q35".into()),
            bios: Some("ovmf".into()),
            scsihw: Some("virtio-scsi-single".into()),
            agent: Some("enabled=1,fstrim_cloned_disks=1".into()),
            boot: Some("order=scsi0;ide2;net0".into()),
            ostemplate: None,
            arch: None,
            unprivileged: None,
            features: None,
            disks: BTreeMap::from([
                (
                    "efidisk0".into(),
                    "{{storage}}:1,efitype=4m,pre-enrolled-keys=1".into(),
                ),
                ("tpmstate0".into(), "{{storage}}:1,version=v2.0".into()),
                (
                    "scsi0".into(),
                    "{{storage}}:64,discard=on,iothread=1,ssd=1".into(),
                ),
                (
                    "ide2".into(),
                    "nas-iso:iso/Win11_24H2_English_x64.iso,media=cdrom".into(),
                ),
                (
                    "ide0".into(),
                    "nas-iso:iso/virtio-win-0.1.266.iso,media=cdrom".into(),
                ),
            ]),
            nets: BTreeMap::from([("net0".into(), "virtio,bridge={{bridge}},firewall=1".into())]),
            ciuser: None,
            has_cipassword: false,
            ipconfig0: None,
            nameserver: None,
            searchdomain: None,
            sshkeys: None,
            onboot: false,
            tags: Some("desktop;win11;tpm2".into()),
            cloud_init_packages: Vec::new(),
            cloud_init_runcmd: Vec::new(),
            extra_config: BTreeMap::new(),
        }],
        captured_from: None,
        created_at: 1_735_000_003,
    };

    vec![ubuntu_docker, alpine_lxc, k3s_stack, win11_ws]
}

// =============================================================================
// 3. Thread-Safe BlueprintStore (+ Optional Secret-Scrubbed JSON Persistence)
// =============================================================================

pub struct BlueprintStore {
    builtins: Vec<Blueprint>,
    custom: StdRwLock<Vec<Blueprint>>,
    persistence_path: Option<PathBuf>,
}

impl BlueprintStore {
    pub fn in_memory() -> Arc<Self> {
        Self::from_optional_file(None)
    }

    pub fn from_optional_file(persistence_path: Option<PathBuf>) -> Arc<Self> {
        let builtins = seeded_builtin_blueprints();
        let builtin_ids: HashSet<String> = builtins.iter().map(|b| b.id.clone()).collect();
        let mut loaded_custom = Vec::new();

        if let Some(ref path) = persistence_path
            && path.is_file()
        {
            match std::fs::read_to_string(path) {
                Ok(raw) => match serde_json::from_str::<Vec<Blueprint>>(&raw) {
                    Ok(items) => {
                        for mut bp in items {
                            if builtin_ids.contains(&bp.id) {
                                continue;
                            }
                            bp.builtin = false;
                            scrub_blueprint_for_storage(&mut bp);
                            if !loaded_custom.iter().any(|x: &Blueprint| x.id == bp.id) {
                                loaded_custom.push(bp);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "failed to parse blueprints JSON file; starting with built-ins only"
                        );
                    }
                },
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "failed to read blueprints JSON file; starting with built-ins only"
                    );
                }
            }
        }

        Arc::new(Self {
            builtins,
            custom: StdRwLock::new(loaded_custom),
            persistence_path,
        })
    }

    pub fn list(&self) -> Vec<Blueprint> {
        let custom = self.custom.read().unwrap();
        let mut all = Vec::with_capacity(self.builtins.len() + custom.len());
        all.extend(self.builtins.iter().cloned());
        all.extend(custom.iter().cloned());
        all
    }

    pub fn builtin_count(&self) -> usize {
        self.builtins.len()
    }

    pub fn custom_count(&self) -> usize {
        self.custom.read().unwrap().len()
    }

    pub fn get(&self, id: &str) -> Option<Blueprint> {
        if let Some(b) = self.builtins.iter().find(|b| b.id == id) {
            return Some(b.clone());
        }
        self.custom
            .read()
            .unwrap()
            .iter()
            .find(|b| b.id == id)
            .cloned()
    }

    pub fn insert_custom(&self, mut bp: Blueprint) -> Result<Blueprint, AppError> {
        bp.builtin = false;
        scrub_blueprint_for_storage(&mut bp);
        validate_blueprint_id(&bp.id)?;
        validate_blueprint_body(&bp)?;

        let snapshot_to_save = {
            let mut guard = self.custom.write().unwrap();
            if self.builtins.iter().any(|b| b.id == bp.id) || guard.iter().any(|b| b.id == bp.id) {
                return Err(AppError::Conflict(format!(
                    "Blueprint with id '{}' already exists",
                    bp.id
                )));
            }
            if guard.len() >= MAX_CUSTOM_BLUEPRINTS {
                return Err(AppError::BadRequest(format!(
                    "maximum custom blueprints ({MAX_CUSTOM_BLUEPRINTS}) reached"
                )));
            }
            guard.push(bp.clone());
            guard.clone()
        };

        self.persist_custom(&snapshot_to_save)?;
        Ok(bp)
    }

    pub fn delete_custom(&self, id: &str) -> Result<Blueprint, AppError> {
        let clean_id = validate_blueprint_id(id)?;
        if self.builtins.iter().any(|b| b.id == clean_id) {
            return Err(AppError::BadRequest(format!(
                "Built-in blueprint '{clean_id}' is protected and cannot be deleted"
            )));
        }

        let (removed, snapshot_to_save) = {
            let mut guard = self.custom.write().unwrap();
            let Some(pos) = guard.iter().position(|b| b.id == clean_id) else {
                return Err(AppError::NotFound(format!(
                    "Blueprint '{clean_id}' not found"
                )));
            };
            let removed = guard.remove(pos);
            (removed, guard.clone())
        };

        self.persist_custom(&snapshot_to_save)?;
        Ok(removed)
    }

    fn persist_custom(&self, custom: &[Blueprint]) -> Result<(), AppError> {
        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::Internal(format!(
                    "failed to create blueprints directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
        let mut safe_list: Vec<Blueprint> = custom.to_vec();
        for bp in &mut safe_list {
            scrub_blueprint_for_storage(bp);
        }
        let json = serde_json::to_string_pretty(&safe_list)
            .map_err(|e| AppError::Internal(format!("failed to serialize blueprints: {e}")))?;
        let tmp_path = path.with_extension("json.tmp");
        std::fs::write(&tmp_path, &json).map_err(|e| {
            AppError::Internal(format!(
                "failed to write blueprints temp file '{}': {e}",
                tmp_path.display()
            ))
        })?;
        if std::fs::rename(&tmp_path, path).is_err() {
            // Windows fallback when destination already exists
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp_path, path)
                .or_else(|_| std::fs::write(path, &json))
                .map_err(|e| {
                    AppError::Internal(format!(
                        "failed to persist blueprints file '{}': {e}",
                        path.display()
                    ))
                })?;
        }
        Ok(())
    }
}

fn scrub_blueprint_for_storage(bp: &mut Blueprint) {
    bp.title = sanitize_single_line(&sanitize_secrets(bp.title.trim()));
    bp.description = sanitize_secrets(bp.description.trim());
    bp.category = sanitize_single_line(&sanitize_secrets(bp.category.trim()));
    for tag in &mut bp.tags {
        *tag = sanitize_single_line(&sanitize_secrets(tag.trim()));
    }
    bp.tags.retain(|t| !t.is_empty());
    for v in &mut bp.variables {
        v.label = sanitize_single_line(&sanitize_secrets(&v.label));
        v.description = sanitize_secrets(&v.description);
        if v.secret
            || is_secret_var_name(&v.name)
            || crate::pve::journal::is_secret_config_key(&v.name)
        {
            v.secret = true;
            v.default_value.clear();
        } else {
            v.default_value = sanitize_secrets(&v.default_value);
        }
    }
    for tier in &mut bp.tiers {
        tier.role = sanitize_single_line(&sanitize_secrets(tier.role.trim()));
        tier.extra_config
            .retain(|k, _| !crate::pve::journal::is_secret_config_key(k));
        for val in tier.extra_config.values_mut() {
            *val = sanitize_json_value(val.clone());
        }
        for dv in tier.disks.values_mut() {
            *dv = sanitize_secrets(dv);
        }
        for nv in tier.nets.values_mut() {
            *nv = sanitize_secrets(nv);
        }
        if let Some(ref mut u) = tier.ciuser {
            *u = sanitize_secrets(u);
        }
        if let Some(ref mut ip0) = tier.ipconfig0 {
            *ip0 = sanitize_secrets(ip0);
        }
        if let Some(ref mut ns) = tier.nameserver {
            *ns = sanitize_secrets(ns);
        }
        if let Some(ref mut sd) = tier.searchdomain {
            *sd = sanitize_secrets(sd);
        }
        if let Some(ref mut ssh) = tier.sshkeys {
            *ssh = scrub_never_export_secrets(ssh);
        }
        if let Some(ref mut tags) = tier.tags {
            *tags = sanitize_secrets(tags);
        }
        for pkg in &mut tier.cloud_init_packages {
            *pkg = sanitize_secrets(pkg);
        }
        for cmd in &mut tier.cloud_init_runcmd {
            *cmd = sanitize_secrets(cmd);
        }
    }
}

fn is_secret_var_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("pass")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("private_key")
}

fn is_valid_export_disk_key(k: &str) -> bool {
    if matches!(k, "efidisk0" | "tpmstate0" | "rootfs") {
        return true;
    }
    for (prefix, max_idx) in [
        ("scsi", 30u16),
        ("virtio", 15),
        ("sata", 5),
        ("ide", 3),
        ("mp", 255),
    ] {
        if let Some(rest) = k.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
            && rest.parse::<u16>().is_ok_and(|idx| idx <= max_idx)
        {
            return true;
        }
    }
    false
}

fn is_valid_export_net_key(k: &str) -> bool {
    if let Some(rest) = k.strip_prefix("net")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
        && rest.parse::<u16>().is_ok_and(|idx| idx <= 31)
    {
        return true;
    }
    false
}

fn validate_variable_name(raw: &str) -> Result<(), AppError> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(AppError::BadRequest(
            "blueprint variable name cannot be empty".to_string(),
        ));
    };
    if trimmed.len() > 64
        || !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(AppError::BadRequest(format!(
            "invalid blueprint variable name '{}'",
            sanitize_single_line(&sanitize_secrets(trimmed))
        )));
    }
    Ok(())
}

fn sanitize_single_line(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Strips credentials that MUST NEVER be exported in any IaC format or label even when
/// `reveal_secrets == true` (Proxmox API tokens including bare `USER@REALM!TOKEN=SECRET`,
/// PVEAuthCookie, CSRFPreventionToken, PVE/PVEVNC/PVESPICE tickets, `otpauth://`,
/// URL userinfo, and PEM private keys).
fn scrub_never_export_secrets(raw: &str) -> String {
    let mut out = redact_url_userinfo(raw);
    out = redact_bare_pve_api_tokens(&out);
    let lower = out.to_ascii_lowercase();
    if lower.contains("pveapitoken=")
        || lower.contains("pveauthcookie=")
        || lower.contains("pveticket=")
        || lower.contains("csrfpreventiontoken")
        || lower.contains("vncticket=")
        || lower.contains("pve_panel_sid=")
        || lower.contains("otpauth://")
        || lower.contains("-----begin")
        || out.contains("PVE:")
        || out.contains("PVEVNC:")
        || out.contains("PVESPICE:")
    {
        out = sanitize_secrets(&out);
    }
    out
}

// =============================================================================
// 4. Validation & Helper Utilities
// =============================================================================

pub fn validate_blueprint_id(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(AppError::BadRequest(
            "blueprint id must be 1..=64 ASCII characters".to_string(),
        ));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(AppError::BadRequest(
            "blueprint id cannot be empty".to_string(),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(AppError::BadRequest(
            "blueprint id must start with an ASCII letter or digit".to_string(),
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
        return Err(AppError::BadRequest(
            "blueprint id may only contain ASCII letters, digits, '-' and '_'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_segment(seg: &str, label: &str) -> Result<(), AppError> {
    crate::security::validate_strict_identifier(seg, label).map(|_| ())
}

fn validate_guest_type(guest_type: &str) -> Result<&'static str, AppError> {
    match guest_type {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        _ => Err(AppError::BadRequest(
            "guest_type must be 'qemu' or 'lxc'".to_string(),
        )),
    }
}

fn validate_vmid(vmid: u32) -> Result<(), AppError> {
    crate::security::validate_vmid(vmid).map(|_| ())
}

pub fn validate_hostname_prefix(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err(AppError::BadRequest(
            "hostname_prefix must be 1..=48 characters".to_string(),
        ));
    }
    if trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(AppError::BadRequest(
            "hostname_prefix may only contain ASCII letters, digits, and interior hyphens"
                .to_string(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_blueprint_body(bp: &Blueprint) -> Result<(), AppError> {
    let title = bp.title.trim();
    if title.is_empty() || title.len() > 120 || title.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest(
            "blueprint title must be 1..=120 printable characters".to_string(),
        ));
    }
    if bp.description.len() > 2000 {
        return Err(AppError::BadRequest(
            "blueprint description must be <= 2000 characters".to_string(),
        ));
    }
    validate_hostname_prefix(&bp.hostname_prefix)?;
    for v in &bp.variables {
        validate_variable_name(&v.name)?;
    }
    if bp.tiers.is_empty() || bp.tiers.len() > 16 {
        return Err(AppError::BadRequest(
            "blueprint must define between 1 and 16 tiers".to_string(),
        ));
    }
    for (idx, tier) in bp.tiers.iter().enumerate() {
        validate_guest_type(&tier.guest_type)?;
        for dk in tier.disks.keys() {
            if !is_valid_export_disk_key(dk) {
                return Err(AppError::BadRequest(format!(
                    "tier #{idx} has invalid disk key '{dk}'"
                )));
            }
        }
        for nk in tier.nets.keys() {
            if !is_valid_export_net_key(nk) {
                return Err(AppError::BadRequest(format!(
                    "tier #{idx} has invalid network key '{nk}'"
                )));
            }
        }
        if !(1..=256).contains(&tier.cores) {
            return Err(AppError::BadRequest(format!(
                "tier #{idx} cores must be between 1 and 256"
            )));
        }
        if !(1..=16).contains(&tier.sockets) {
            return Err(AppError::BadRequest(format!(
                "tier #{idx} sockets must be between 1 and 16"
            )));
        }
        if !(16..=4_194_304).contains(&tier.memory_mib) {
            return Err(AppError::BadRequest(format!(
                "tier #{idx} memory_mib must be between 16 and 4194304"
            )));
        }
        if !(1..=65_536).contains(&tier.disk_gib) {
            return Err(AppError::BadRequest(format!(
                "tier #{idx} disk_gib must be between 1 and 65536"
            )));
        }
        if let Some(ref ssh) = tier.sshkeys
            && (ssh.contains("PRIVATE KEY")
                || percent_decode_str(ssh)
                    .decode_utf8_lossy()
                    .contains("PRIVATE KEY"))
        {
            return Err(AppError::BadRequest(
                "Refusing to store a PEM private key in blueprint sshkeys".to_string(),
            ));
        }
    }
    Ok(())
}

fn slugify_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "custom-bp".to_string()
    } else {
        trimmed
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_735_000_000)
}

fn encode_seg(raw: &str) -> String {
    utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string()
}

fn encode_pve_sshkeys(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if !trimmed.chars().any(char::is_whitespace)
        && (trimmed.contains("%20") || trimmed.contains("%0A") || trimmed.contains("%0a"))
    {
        return trimmed.to_string();
    }
    utf8_percent_encode(trimmed, NON_ALPHANUMERIC).to_string()
}

fn parse_size_gib(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(num) = upper.strip_suffix('T') {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .map(|t| t.saturating_mul(1024));
    }
    if let Some(num) = upper.strip_suffix('G') {
        return num.trim().parse::<u64>().ok();
    }
    if let Some(num) = upper.strip_suffix('M') {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .map(|m| m.div_ceil(1024).max(1));
    }
    upper.parse::<u64>().ok()
}

fn val_as_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    match v {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn val_as_bool(v: Option<&serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(serde_json::Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        _ => false,
    }
}

fn is_qemu_disk_key(k: &str) -> bool {
    for prefix in ["scsi", "virtio", "sata", "ide"] {
        if let Some(rest) = k.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn is_lxc_vol_key(k: &str) -> bool {
    if k == "rootfs" {
        return true;
    }
    if let Some(rest) = k.strip_prefix("mp")
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}

fn is_net_key(k: &str) -> bool {
    if let Some(rest) = k.strip_prefix("net")
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}

fn is_cdrom_or_cloudinit(raw: &str) -> bool {
    raw.contains("media=cdrom") || raw.contains("cloudinit")
}

// =============================================================================
// 5. Guest Config Capture -> Parameterized Blueprint
// =============================================================================

#[allow(clippy::too_many_arguments)]
pub fn capture_guest_config_to_blueprint(
    id: String,
    title: String,
    description: String,
    category: String,
    hostname_prefix_override: Option<String>,
    tags_override: Option<Vec<String>>,
    cluster_id: &str,
    node: &str,
    guest_type: &str,
    vmid: u32,
    raw_cfg: &serde_json::Value,
) -> Result<Blueprint, AppError> {
    let gtype = validate_guest_type(guest_type)?;
    let obj = raw_cfg
        .as_object()
        .ok_or_else(|| AppError::BadRequest("guest config payload is not a JSON object".into()))?;

    let source_name = obj
        .get("name")
        .or_else(|| obj.get("hostname"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if gtype == "qemu" { "vm" } else { "ct" })
        .to_string();

    let default_prefix = slugify_id(&source_name);
    let hostname_prefix = match hostname_prefix_override {
        Some(ref raw) if !raw.trim().is_empty() => validate_hostname_prefix(raw)?,
        _ => validate_hostname_prefix(&default_prefix).unwrap_or_else(|_| "guest".to_string()),
    };

    let cores = val_as_u64(obj.get("cores")).unwrap_or(2).clamp(1, 256) as u32;
    let sockets = val_as_u64(obj.get("sockets")).unwrap_or(1).clamp(1, 16) as u32;
    let memory_mib = val_as_u64(obj.get("memory"))
        .unwrap_or(if gtype == "qemu" { 2048 } else { 1024 })
        .clamp(16, 4_194_304);
    let swap_mib = if gtype == "lxc" {
        Some(val_as_u64(obj.get("swap")).unwrap_or(512))
    } else {
        None
    };

    let mut detected_storage = "local-nvme".to_string();
    let mut detected_bridge = "vmbr0".to_string();
    let mut total_disk_gib = 0u64;
    let mut disks = BTreeMap::new();
    let mut nets = BTreeMap::new();
    let mut extra_config = BTreeMap::new();

    for (k, v) in obj {
        if matches!(
            k.as_str(),
            "digest"
                | "name"
                | "hostname"
                | "cores"
                | "sockets"
                | "memory"
                | "swap"
                | "ostype"
                | "cpu"
                | "machine"
                | "bios"
                | "scsihw"
                | "agent"
                | "boot"
                | "ostemplate"
                | "arch"
                | "unprivileged"
                | "features"
                | "ciuser"
                | "cipassword"
                | "password"
                | "ipconfig0"
                | "nameserver"
                | "searchdomain"
                | "sshkeys"
                | "sshkeys_decoded"
                | "onboot"
                | "tags"
                | "protection"
                | "template"
                | "description"
        ) || k.starts_with("unused")
        {
            continue;
        }

        if let Some(raw_str) = v.as_str() {
            if (gtype == "qemu" && (is_qemu_disk_key(k) || k == "efidisk0" || k == "tpmstate0"))
                || (gtype == "lxc" && is_lxc_vol_key(k))
            {
                let mut ps = PropString::parse(raw_str);
                if raw_str.contains("cloudinit") {
                    if let Some(lead) = ps.leading()
                        && let Some((st, _)) = lead.split_once(':')
                        && !st.is_empty()
                        && st != "none"
                    {
                        detected_storage = st.to_string();
                    }
                    disks.insert(k.clone(), "{{storage}}:cloudinit,media=cdrom".to_string());
                    continue;
                }
                if is_cdrom_or_cloudinit(raw_str) {
                    disks.insert(k.clone(), raw_str.to_string());
                    continue;
                }
                if let Some(lead) = ps.leading()
                    && let Some((st, vol_or_sz)) = lead.split_once(':')
                    && !st.is_empty()
                    && st != "none"
                {
                    detected_storage = st.to_string();
                    let sz_gib = ps
                        .get("size")
                        .and_then(parse_size_gib)
                        .or_else(|| parse_size_gib(vol_or_sz))
                        .unwrap_or(if k == "efidisk0" || k == "tpmstate0" {
                            1
                        } else if gtype == "qemu" {
                            32
                        } else {
                            8
                        });
                    if k != "efidisk0" && k != "tpmstate0" {
                        total_disk_gib = total_disk_gib.saturating_add(sz_gib);
                    }
                    ps.remove("size");
                    ps.set_leading(format!("{{{{storage}}}}:{sz_gib}"));
                    disks.insert(k.clone(), ps.to_string());
                    continue;
                }
                disks.insert(k.clone(), raw_str.to_string());
                continue;
            }

            if is_net_key(k) {
                let mut ps = PropString::parse(raw_str);
                if let Some(br) = ps.get("bridge")
                    && !br.trim().is_empty()
                {
                    detected_bridge = br.trim().to_string();
                    ps.set("bridge", "{{bridge}}");
                }
                if gtype == "lxc" {
                    ps.remove("hwaddr");
                    ps.set("ip", "dhcp");
                    ps.remove("gw");
                } else {
                    for model in ["virtio", "e1000", "rtl8139", "vmxnet3"] {
                        if ps.contains_key(model) {
                            ps.remove(model);
                            ps.set_leading(model);
                            break;
                        }
                    }
                }
                nets.insert(k.clone(), ps.to_string());
                continue;
            }
        }

        extra_config.insert(k.clone(), sanitize_json_value(v.clone()));
    }

    if total_disk_gib == 0 {
        total_disk_gib = if gtype == "qemu" { 32 } else { 8 };
    }

    let sshkeys = obj
        .get("sshkeys")
        .and_then(|v| v.as_str())
        .map(|s| sanitize_secrets(&percent_decode_str(s).decode_utf8_lossy()))
        .filter(|s| !s.trim().is_empty());

    let has_cipassword = obj.contains_key("cipassword") || gtype == "lxc";
    let ostype = obj
        .get("ostype")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if gtype == "qemu" {
                "l26".into()
            } else {
                "debian".into()
            }
        });
    let ostemplate = if gtype == "lxc" {
        Some(
            obj.get("ostemplate")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst".to_string()
                }),
        )
    } else {
        None
    };

    let raw_tags = obj
        .get("tags")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tags = tags_override.unwrap_or_else(|| {
        raw_tags
            .split([';', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    });

    let mut variables = vec![
        BlueprintVariable {
            name: "storage".into(),
            label: "Target Storage".into(),
            default_value: detected_storage,
            description: "Storage pool for provisioned guest disks".into(),
            secret: false,
        },
        BlueprintVariable {
            name: "bridge".into(),
            label: "Network Bridge".into(),
            default_value: detected_bridge,
            description: "Primary bridge for guest NICs".into(),
            secret: false,
        },
    ];
    if let Some(ciuser) = obj
        .get("ciuser")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        variables.push(BlueprintVariable {
            name: "ci_user".into(),
            label: "Cloud-Init User".into(),
            default_value: ciuser.to_string(),
            description: "Primary guest user".into(),
            secret: false,
        });
    }
    if has_cipassword {
        variables.push(BlueprintVariable {
            name: "ci_password".into(),
            label: if gtype == "qemu" {
                "Cloud-Init Password".into()
            } else {
                "Root Password".into()
            },
            default_value: String::new(),
            description: "Runtime secret (redacted in exports by default)".into(),
            secret: true,
        });
    }

    let tier = BlueprintTier {
        role: gtype.to_string(),
        label: source_name.clone(),
        guest_type: gtype.to_string(),
        default_count: 1,
        hostname_prefix: Some(hostname_prefix.clone()),
        cores,
        sockets,
        memory_mib,
        swap_mib,
        disk_gib: total_disk_gib,
        ostype,
        cpu: obj.get("cpu").and_then(|v| v.as_str()).map(str::to_string),
        machine: obj
            .get("machine")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        bios: obj.get("bios").and_then(|v| v.as_str()).map(str::to_string),
        scsihw: obj
            .get("scsihw")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        agent: obj
            .get("agent")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        boot: obj.get("boot").and_then(|v| v.as_str()).map(str::to_string),
        ostemplate,
        arch: obj.get("arch").and_then(|v| v.as_str()).map(str::to_string),
        unprivileged: if gtype == "lxc" {
            Some(
                obj.get("unprivileged")
                    .map(|v| val_as_bool(Some(v)))
                    .unwrap_or(true),
            )
        } else {
            None
        },
        features: obj
            .get("features")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        disks,
        nets,
        ciuser: obj
            .get("ciuser")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        has_cipassword,
        ipconfig0: obj
            .get("ipconfig0")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        nameserver: obj
            .get("nameserver")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        searchdomain: obj
            .get("searchdomain")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        sshkeys,
        onboot: val_as_bool(obj.get("onboot")),
        tags: if tags.is_empty() {
            None
        } else {
            Some(tags.join(";"))
        },
        cloud_init_packages: Vec::new(),
        cloud_init_runcmd: Vec::new(),
        extra_config,
    };

    Ok(Blueprint {
        id,
        title,
        description,
        category,
        kind: "single".to_string(),
        builtin: false,
        hostname_prefix,
        tags,
        variables,
        tiers: vec![tier],
        captured_from: Some(CapturedSourceMeta {
            cluster_id: cluster_id.to_string(),
            node: node.to_string(),
            guest_type: gtype.to_string(),
            vmid,
            source_name,
        }),
        created_at: current_unix_secs(),
    })
}

// =============================================================================
// 6. Stack Allocation Planner (VMIDs, Hostnames, Sequential CIDRs & What-If)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackPlanInstance {
    pub index: u32,
    pub role: String,
    pub label: String,
    pub guest_type: String,
    pub vmid: u32,
    pub hostname: String,
    pub target_node: String,
    pub storage: String,
    pub bridge: String,
    pub ip_cidr: Option<String>,
    pub gateway: Option<String>,
    pub cores: u32,
    pub sockets: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    #[serde(skip)]
    pub tier: BlueprintTier,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackAggregateImpact {
    pub instance_count: u32,
    pub total_cores: u32,
    pub total_memory_mib: u64,
    pub total_memory_bytes: u64,
    pub total_disk_gib: u64,
    pub total_disk_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePlacementCandidate {
    pub node: String,
    pub status: String,
    pub current_mem_pct: f64,
    pub projected_mem_pct: f64,
    pub current_cores: u64,
    pub projected_cores: u64,
    pub max_cores: u64,
    pub storage_projected_pct: Option<f64>,
    pub is_valid_fit: bool,
    pub is_best_fit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackPlanResponse {
    pub cluster_id: String,
    pub blueprint_id: String,
    pub blueprint_title: String,
    pub target_node: String,
    pub best_fit_node: Option<String>,
    pub storage: String,
    pub bridge: String,
    pub start_vmid: u32,
    pub hostname_prefix: String,
    pub instances: Vec<StackPlanInstance>,
    pub aggregate: StackAggregateImpact,
    pub node_candidates: Vec<NodePlacementCandidate>,
}

pub fn allocate_sequential_vmids(
    start: u32,
    count: u32,
    used: &HashSet<u32>,
) -> Result<Vec<u32>, AppError> {
    if count == 0 || count > MAX_STACK_COUNT {
        return Err(AppError::BadRequest(format!(
            "stack count must be between 1 and {MAX_STACK_COUNT}"
        )));
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut candidate = start.max(100);
    while out.len() < count as usize && candidate <= 999_999_999 {
        if !used.contains(&candidate) {
            out.push(candidate);
        }
        if candidate == 999_999_999 {
            break;
        }
        candidate += 1;
    }
    if out.len() < count as usize {
        return Err(AppError::Conflict(
            "Unable to allocate enough free sequential VMIDs".to_string(),
        ));
    }
    Ok(out)
}

pub fn allocate_sequential_cidrs(
    cidr_start: &str,
    count: u32,
    gateway: Option<&str>,
) -> Result<(Vec<String>, Option<String>), AppError> {
    let trimmed = cidr_start.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
        AppError::BadRequest(
            "cidr_start must be valid IPv4 CIDR notation (e.g. 192.168.10.210/24)".to_string(),
        )
    })?;
    let base_ip: Ipv4Addr = ip_str
        .trim()
        .parse()
        .map_err(|_| AppError::BadRequest(format!("invalid IPv4 address in CIDR '{trimmed}'")))?;
    let prefix: u32 = prefix_str
        .trim()
        .parse()
        .map_err(|_| AppError::BadRequest(format!("invalid prefix length in CIDR '{trimmed}'")))?;
    if !(8..=32).contains(&prefix) {
        return Err(AppError::BadRequest(
            "IPv4 CIDR prefix length must be between /8 and /32".to_string(),
        ));
    }
    if prefix == 32 && count > 1 {
        return Err(AppError::BadRequest(
            "cannot allocate multiple sequential IPs from a /32 CIDR".to_string(),
        ));
    }

    let gw_ip: Option<Ipv4Addr> = match gateway.map(str::trim).filter(|s| !s.is_empty()) {
        Some(g) => Some(
            g.parse::<Ipv4Addr>()
                .map_err(|_| AppError::BadRequest(format!("invalid IPv4 gateway '{g}'")))?,
        ),
        None => None,
    };

    let mask: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let base_u32 = u32::from(base_ip);
    let network = base_u32 & mask;
    let broadcast = network | !mask;

    let mut out = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let next_u32 = base_u32.checked_add(idx).ok_or_else(|| {
            AppError::BadRequest("sequential IPv4 allocation overflowed IPv4 space".to_string())
        })?;
        if (next_u32 & mask) != network {
            return Err(AppError::BadRequest(format!(
                "sequential IP allocation from '{trimmed}' for {count} guests exceeds subnet bounds"
            )));
        }
        if prefix <= 30 && (next_u32 == network || next_u32 == broadcast) {
            return Err(AppError::BadRequest(format!(
                "allocated IP '{}' hits network or broadcast address of /{prefix}",
                Ipv4Addr::from(next_u32)
            )));
        }
        let ip = Ipv4Addr::from(next_u32);
        if gw_ip == Some(ip) {
            return Err(AppError::BadRequest(format!(
                "allocated IP '{ip}' collides with gateway '{ip}'"
            )));
        }
        out.push(format!("{ip}/{prefix}"));
    }

    Ok((out, gw_ip.map(|g| g.to_string())))
}

fn expand_tiers_for_count(
    bp: &Blueprint,
    requested_count: Option<u32>,
) -> Result<Vec<BlueprintTier>, AppError> {
    if bp.tiers.is_empty() {
        return Err(AppError::BadRequest("blueprint has no tiers".to_string()));
    }
    let count = requested_count.unwrap_or_else(|| bp.default_total_instances());
    if !(1..=MAX_STACK_COUNT).contains(&count) {
        return Err(AppError::BadRequest(format!(
            "stack count must be between 1 and {MAX_STACK_COUNT}"
        )));
    }
    let mut expanded = Vec::with_capacity(count as usize);
    if bp.tiers.len() == 1 {
        for _ in 0..count {
            expanded.push(bp.tiers[0].clone());
        }
        return Ok(expanded);
    }

    // Multi-tier stack (e.g. 1 K3s Server + N-1 K3s Agents)
    if requested_count.is_none() {
        for tier in &bp.tiers {
            for _ in 0..tier.default_count.max(1) {
                expanded.push(tier.clone());
            }
        }
        expanded.truncate(MAX_STACK_COUNT as usize);
        return Ok(expanded);
    }

    // Custom count on multi-tier stack: 1 primary (tier 0) + remainder distributed across secondary tier(s)
    expanded.push(bp.tiers[0].clone());
    let secondary = &bp.tiers[1..];
    for i in 0..(count - 1) as usize {
        expanded.push(secondary[i % secondary.len()].clone());
    }
    Ok(expanded)
}

#[allow(clippy::too_many_arguments)]
pub fn compute_stack_plan_pure(
    cluster_id: &str,
    bp: &Blueprint,
    count_override: Option<u32>,
    start_vmid: u32,
    used_vmids: &HashSet<u32>,
    hostname_prefix_override: Option<&str>,
    target_node_override: Option<&str>,
    storage_override: Option<&str>,
    bridge_override: Option<&str>,
    cidr_start: Option<&str>,
    gateway: Option<&str>,
    cluster_resources: &[serde_json::Value],
) -> Result<StackPlanResponse, AppError> {
    let tiers = expand_tiers_for_count(bp, count_override)?;
    let count = tiers.len() as u32;

    let prefix = match hostname_prefix_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => validate_hostname_prefix(raw)?,
        None => validate_hostname_prefix(&bp.hostname_prefix)?,
    };

    let vmids = allocate_sequential_vmids(start_vmid, count, used_vmids)?;
    let (cidrs, resolved_gw) = match cidr_start.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => {
            let (ips, gw) = allocate_sequential_cidrs(c, count, gateway)?;
            (Some(ips), gw)
        }
        None => (None, None),
    };

    let default_storage = bp.default_var("storage", "local-nvme");
    let storage = storage_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(default_storage);
    validate_segment(&storage, "storage")?;

    let default_bridge = bp.default_var("bridge", "vmbr0");
    let bridge = bridge_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(default_bridge);
    validate_segment(&bridge, "bridge")?;

    let mut total_cores = 0u32;
    let mut total_memory_mib = 0u64;
    let mut total_disk_gib = 0u64;
    for t in &tiers {
        total_cores = total_cores.saturating_add(t.cores.saturating_mul(t.sockets.max(1)));
        total_memory_mib = total_memory_mib.saturating_add(t.memory_mib);
        total_disk_gib = total_disk_gib.saturating_add(t.disk_gib);
    }
    let aggregate = StackAggregateImpact {
        instance_count: count,
        total_cores,
        total_memory_mib,
        total_memory_bytes: total_memory_mib.saturating_mul(MIB_BYTES),
        total_disk_gib,
        total_disk_bytes: total_disk_gib.saturating_mul(GIB_BYTES),
    };

    let (node_candidates, best_fit_node) = evaluate_node_candidates(
        cluster_resources,
        aggregate.total_memory_bytes,
        aggregate.total_cores as u64,
        aggregate.total_disk_bytes,
        &storage,
    );

    let target_node = match target_node_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(n) => {
            validate_segment(n, "target_node")?;
            n.to_string()
        }
        None => best_fit_node
            .clone()
            .or_else(|| node_candidates.first().map(|c| c.node.clone()))
            .unwrap_or_else(|| "pve-01".to_string()),
    };

    let use_numeric_suffix = count > 1 || bp.kind == "stack";
    let mut instances = Vec::with_capacity(tiers.len());
    for (i, tier) in tiers.into_iter().enumerate() {
        let num = (i as u32) + 1;
        let hostname = if use_numeric_suffix {
            format!("{prefix}-{num}")
        } else {
            prefix.clone()
        };
        if hostname.len() > 63 {
            return Err(AppError::BadRequest(format!(
                "generated hostname '{hostname}' exceeds 63 characters"
            )));
        }
        instances.push(StackPlanInstance {
            index: num,
            role: tier.role.clone(),
            label: if tier.label.is_empty() {
                tier.role.clone()
            } else {
                tier.label.clone()
            },
            guest_type: tier.guest_type.clone(),
            vmid: vmids[i],
            hostname,
            target_node: target_node.clone(),
            storage: storage.clone(),
            bridge: bridge.clone(),
            ip_cidr: cidrs.as_ref().map(|list| list[i].clone()),
            gateway: resolved_gw.clone(),
            cores: tier.cores,
            sockets: tier.sockets,
            memory_mib: tier.memory_mib,
            disk_gib: tier.disk_gib,
            tier,
        });
    }

    Ok(StackPlanResponse {
        cluster_id: cluster_id.to_string(),
        blueprint_id: bp.id.clone(),
        blueprint_title: bp.title.clone(),
        target_node,
        best_fit_node,
        storage,
        bridge,
        start_vmid: vmids[0],
        hostname_prefix: prefix,
        instances,
        aggregate,
        node_candidates,
    })
}

fn evaluate_node_candidates(
    resources: &[serde_json::Value],
    delta_mem_bytes: u64,
    delta_cores: u64,
    delta_disk_bytes: u64,
    target_storage: &str,
) -> (Vec<NodePlacementCandidate>, Option<String>) {
    let mut base_by_node: HashMap<String, (u64, u64)> = HashMap::new();
    for r in resources {
        let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(rtype, "qemu" | "lxc") {
            continue;
        }
        if val_as_bool(r.get("template")) {
            continue;
        }
        if r.get("status").and_then(|v| v.as_str()) != Some("running") {
            continue;
        }
        if let Some(node) = r.get("node").and_then(|v| v.as_str()) {
            let entry = base_by_node.entry(node.to_string()).or_insert((0, 0));
            entry.0 = entry
                .0
                .saturating_add(val_as_u64(r.get("maxmem")).unwrap_or(0));
            entry.1 = entry
                .1
                .saturating_add(val_as_u64(r.get("maxcpu")).unwrap_or(0));
        }
    }

    let mut scored: Vec<(f64, NodePlacementCandidate)> = Vec::new();
    for r in resources {
        if r.get("type").and_then(|v| v.as_str()) != Some("node") {
            continue;
        }
        let Some(node_name) = r.get("node").and_then(|v| v.as_str()) else {
            continue;
        };
        let status = r
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("online")
            .to_string();
        let max_mem = val_as_u64(r.get("maxmem")).unwrap_or(0);
        let max_cores = val_as_u64(r.get("maxcpu")).unwrap_or(0);
        let (cur_mem, cur_cores) = base_by_node.get(node_name).copied().unwrap_or((0, 0));
        let proj_mem = cur_mem.saturating_add(delta_mem_bytes);
        let proj_cores = cur_cores.saturating_add(delta_cores);

        let cur_mem_pct = if max_mem > 0 {
            (cur_mem as f64 / max_mem as f64) * 100.0
        } else {
            0.0
        };
        let proj_mem_pct = if max_mem > 0 {
            (proj_mem as f64 / max_mem as f64) * 100.0
        } else {
            0.0
        };
        let proj_cpu_pct = if max_cores > 0 {
            (proj_cores as f64 / max_cores as f64) * 100.0
        } else {
            0.0
        };

        let storage_row = resources
            .iter()
            .find(|s| {
                s.get("type").and_then(|v| v.as_str()) == Some("storage")
                    && s.get("storage").and_then(|v| v.as_str()) == Some(target_storage)
                    && s.get("node").and_then(|v| v.as_str()) == Some(node_name)
            })
            .or_else(|| {
                resources.iter().find(|s| {
                    s.get("type").and_then(|v| v.as_str()) == Some("storage")
                        && s.get("storage").and_then(|v| v.as_str()) == Some(target_storage)
                        && val_as_bool(s.get("shared"))
                })
            });
        let storage_projected_pct = storage_row.and_then(|sr| {
            let total = val_as_u64(sr.get("maxdisk")).unwrap_or(0);
            let used = val_as_u64(sr.get("disk")).unwrap_or(0);
            if total > 0 {
                Some(((used.saturating_add(delta_disk_bytes)) as f64 / total as f64) * 100.0)
            } else {
                None
            }
        });

        let storage_fits = storage_projected_pct.is_none_or(|pct| pct <= 100.0);
        let is_valid_fit =
            status == "online" && max_mem > 0 && proj_mem_pct <= 100.0 && storage_fits;
        let score = (proj_mem_pct / 100.0) * 0.7
            + (proj_cpu_pct / 100.0).min(2.5) * 0.2
            + (storage_projected_pct.unwrap_or(0.0) / 100.0) * 0.1;

        scored.push((
            score,
            NodePlacementCandidate {
                node: node_name.to_string(),
                status,
                current_mem_pct: (cur_mem_pct * 10.0).round() / 10.0,
                projected_mem_pct: (proj_mem_pct * 10.0).round() / 10.0,
                current_cores: cur_cores,
                projected_cores: proj_cores,
                max_cores,
                storage_projected_pct: storage_projected_pct.map(|p| (p * 10.0).round() / 10.0),
                is_valid_fit,
                is_best_fit: false,
            },
        ));
    }

    let best_fit_node = scored
        .iter()
        .filter(|(_, c)| c.is_valid_fit)
        .min_by(|(sa, ca), (sb, cb)| {
            sa.partial_cmp(sb)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| ca.node.cmp(&cb.node))
        })
        .map(|(_, c)| c.node.clone());

    let mut candidates: Vec<NodePlacementCandidate> = scored
        .into_iter()
        .map(|(_, mut c)| {
            c.is_best_fit = best_fit_node.as_deref() == Some(c.node.as_str());
            c
        })
        .collect();
    candidates.sort_by(|a, b| a.node.cmp(&b.node));
    (candidates, best_fit_node)
}

fn substitute_placeholders(raw: &str, storage: &str, bridge: &str) -> String {
    raw.replace("{{storage}}", storage)
        .replace("{{bridge}}", bridge)
}

// =============================================================================
// 7. 4-Format Deterministic CLI & IaC Exporter
// =============================================================================

#[derive(Debug, Clone)]
pub struct ExportInstanceSpec {
    pub vmid: u32,
    pub node: String,
    pub guest_type: String, // "qemu" | "lxc"
    pub name: String,
    pub role: String,
    pub cores: u32,
    pub sockets: u32,
    pub memory_mib: u64,
    pub swap_mib: Option<u64>,
    pub ostype: String,
    pub cpu: Option<String>,
    pub machine: Option<String>,
    pub bios: Option<String>,
    pub scsihw: Option<String>,
    pub agent: Option<String>,
    pub boot: Option<String>,
    pub ostemplate: Option<String>,
    pub arch: Option<String>,
    pub unprivileged: Option<bool>,
    pub features: Option<String>,
    pub disks: BTreeMap<String, String>,
    pub nets: BTreeMap<String, String>,
    pub ciuser: Option<String>,
    pub cipassword_raw: Option<String>,
    pub has_password_secret: bool,
    pub ipconfig0: Option<String>,
    pub nameserver: Option<String>,
    pub searchdomain: Option<String>,
    pub sshkeys: Option<String>,
    pub onboot: bool,
    pub tags: Option<String>,
    pub cloud_init_packages: Vec<String>,
    pub cloud_init_runcmd: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ExportBundleInput {
    pub target_label: String,
    pub source_kind: String, // "guest" | "blueprint" | "inline"
    pub instances: Vec<ExportInstanceSpec>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IacFormats {
    pub cli: String,
    pub terraform: String,
    pub ansible: String,
    pub cloud_init: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IacExportBundle {
    pub target_label: String,
    pub source_kind: String,
    pub guest_type: String,
    pub instance_count: usize,
    pub has_secrets: bool,
    pub secrets_revealed: bool,
    pub secrets_masked_by_upstream: bool,
    pub secret_notice: String,
    pub formats: IacFormats,
}

fn is_masked_or_placeholder_secret(val: &str) -> bool {
    let t = val.trim();
    t.is_empty()
        || t == "**********"
        || t == "[REDACTED]"
        || t == REDACTED_PASSWORD_PLACEHOLDER
        || t.chars().all(|c| c == '*')
}

/// Resolves the password string to emit in each format, enforcing:
/// 1. `reveal_secrets == false` -> ALWAYS `<REDACTED_PASSWORD>`.
/// 2. `reveal_secrets == true` + explicit non-masked password -> emits scrubbed value (NEVER PVE API tokens/tickets).
/// 3. `reveal_secrets == true` + upstream masked `"**********"` or blueprint without plaintext -> emits runtime variable placeholder (`${CI_PASSWORD}`, `var.ci_password`, `{{ ci_password }}`).
fn resolve_secret_values(
    inst: &ExportInstanceSpec,
    reveal_secrets: bool,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
) {
    if !inst.has_password_secret && inst.cipassword_raw.is_none() {
        return (None, None, None, None, false);
    }
    if !reveal_secrets {
        let red = REDACTED_PASSWORD_PLACEHOLDER.to_string();
        return (
            Some(format!("'{red}'")),
            Some(format!("\"{red}\"")),
            Some(format!("\"{red}\"")),
            Some(format!("\"{red}\"")),
            false,
        );
    }
    if let Some(ref raw) = inst.cipassword_raw
        && !is_masked_or_placeholder_secret(raw)
    {
        // Even when reveal_secrets=true, NEVER allow PVE API tokens, cookies, tickets, or PEM keys
        let safe = sanitize_pve_auth_only(raw);
        let cli_q = shell_single_quote(&safe);
        let hcl_q = json_escape_str(&safe);
        let yaml_q = json_escape_str(&safe);
        return (
            Some(cli_q),
            Some(hcl_q),
            Some(yaml_q.clone()),
            Some(yaml_q),
            false,
        );
    }
    // Upstream PVE masks cipassword as ********** or blueprint stores no plaintext secret
    (
        Some("\"${CI_PASSWORD}\"".to_string()),
        Some("var.ci_password".to_string()),
        Some("\"{{ ci_password }}\"".to_string()),
        Some("\"${CI_PASSWORD}\"".to_string()),
        true,
    )
}

fn sanitize_pve_auth_only(raw: &str) -> String {
    let scrubbed = scrub_never_export_secrets(raw);
    if scrubbed != raw {
        return REDACTED_PASSWORD_PLACEHOLDER.to_string();
    }
    scrubbed
}

fn scrub_export_field(raw: &str, reveal_secrets: bool) -> String {
    if reveal_secrets {
        scrub_never_export_secrets(raw)
    } else {
        sanitize_secrets(raw)
    }
}

fn scrub_export_opt(raw: &Option<String>, reveal_secrets: bool) -> Option<String> {
    raw.as_deref()
        .map(|s| scrub_export_field(s, reveal_secrets))
}

fn scrub_export_bundle_input(input: &ExportBundleInput, reveal_secrets: bool) -> ExportBundleInput {
    let instances = input
        .instances
        .iter()
        .map(|inst| {
            let disks = inst
                .disks
                .iter()
                .filter(|(k, _)| is_valid_export_disk_key(k))
                .map(|(k, v)| (k.clone(), scrub_export_field(v, reveal_secrets)))
                .collect();
            let nets = inst
                .nets
                .iter()
                .filter(|(k, _)| is_valid_export_net_key(k))
                .map(|(k, v)| (k.clone(), scrub_export_field(v, reveal_secrets)))
                .collect();
            ExportInstanceSpec {
                vmid: inst.vmid,
                node: sanitize_single_line(&scrub_export_field(&inst.node, reveal_secrets)),
                guest_type: inst.guest_type.clone(),
                name: sanitize_single_line(&scrub_export_field(&inst.name, reveal_secrets)),
                role: sanitize_single_line(&scrub_export_field(&inst.role, reveal_secrets)),
                cores: inst.cores,
                sockets: inst.sockets,
                memory_mib: inst.memory_mib,
                swap_mib: inst.swap_mib,
                ostype: sanitize_single_line(&scrub_export_field(&inst.ostype, reveal_secrets)),
                cpu: scrub_export_opt(&inst.cpu, reveal_secrets),
                machine: scrub_export_opt(&inst.machine, reveal_secrets),
                bios: scrub_export_opt(&inst.bios, reveal_secrets),
                scsihw: scrub_export_opt(&inst.scsihw, reveal_secrets),
                agent: scrub_export_opt(&inst.agent, reveal_secrets),
                boot: scrub_export_opt(&inst.boot, reveal_secrets),
                ostemplate: scrub_export_opt(&inst.ostemplate, reveal_secrets),
                arch: scrub_export_opt(&inst.arch, reveal_secrets),
                unprivileged: inst.unprivileged,
                features: scrub_export_opt(&inst.features, reveal_secrets),
                disks,
                nets,
                ciuser: scrub_export_opt(&inst.ciuser, reveal_secrets),
                cipassword_raw: inst.cipassword_raw.clone(),
                has_password_secret: inst.has_password_secret,
                ipconfig0: scrub_export_opt(&inst.ipconfig0, reveal_secrets),
                nameserver: scrub_export_opt(&inst.nameserver, reveal_secrets),
                searchdomain: scrub_export_opt(&inst.searchdomain, reveal_secrets),
                sshkeys: inst.sshkeys.as_deref().map(scrub_never_export_secrets),
                onboot: inst.onboot,
                tags: scrub_export_opt(&inst.tags, reveal_secrets),
                cloud_init_packages: inst
                    .cloud_init_packages
                    .iter()
                    .map(|p| scrub_export_field(p, reveal_secrets))
                    .collect(),
                cloud_init_runcmd: inst
                    .cloud_init_runcmd
                    .iter()
                    .map(|c| scrub_export_field(c, reveal_secrets))
                    .collect(),
            }
        })
        .collect();

    ExportBundleInput {
        target_label: sanitize_single_line(&sanitize_secrets(&input.target_label)),
        source_kind: input.source_kind.clone(),
        instances,
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn json_escape_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn tf_resource_slug(name: &str, vmid: u32) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let clean = out.trim_matches('_');
    if clean.is_empty() || clean.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("guest_{vmid}")
    } else {
        format!("{clean}_{vmid}")
    }
}

pub fn generate_iac_bundle(input: &ExportBundleInput, reveal_secrets: bool) -> IacExportBundle {
    let clean_input = scrub_export_bundle_input(input, reveal_secrets);
    let input = &clean_input;

    let has_secrets = input
        .instances
        .iter()
        .any(|i| i.has_password_secret || i.cipassword_raw.is_some());

    let mut any_upstream_masked = false;
    for inst in &input.instances {
        let (_, _, _, _, masked) = resolve_secret_values(inst, reveal_secrets);
        if masked {
            any_upstream_masked = true;
        }
    }

    let cli = render_proxmox_cli(input, reveal_secrets);
    let terraform = render_terraform_hcl(input, reveal_secrets, has_secrets, any_upstream_masked);
    let ansible = render_ansible_yaml(input, reveal_secrets, has_secrets, any_upstream_masked);
    let cloud_init = render_cloud_init_yaml(input, reveal_secrets, any_upstream_masked);

    let guest_type = if input.instances.len() > 1 {
        "stack".to_string()
    } else {
        input
            .instances
            .first()
            .map(|i| i.guest_type.clone())
            .unwrap_or_else(|| "qemu".to_string())
    };

    let secret_notice = if !has_secrets {
        "No password/secret fields detected. Proxmox API tokens and session tickets are never included.".to_string()
    } else if !reveal_secrets {
        format!(
            "Secrets redacted by default ({REDACTED_PASSWORD_PLACEHOLDER}). Toggle 'Reveal secrets' to switch to runtime variables/values. PVE API tokens and tickets are never exported."
        )
    } else if any_upstream_masked {
        "Reveal secrets enabled: upstream Proxmox VE / Blueprint store never exposes plaintext cipassword (masked as **********); runtime variable placeholders (${CI_PASSWORD} / var.ci_password / {{ ci_password }}) are emitted instead. PVE API tokens are never exported.".to_string()
    } else {
        "Reveal secrets enabled: provided password values are shown in snippets below. PVE API tokens and session tickets remain excluded.".to_string()
    };

    IacExportBundle {
        target_label: input.target_label.clone(),
        source_kind: input.source_kind.clone(),
        guest_type,
        instance_count: input.instances.len(),
        has_secrets,
        secrets_revealed: reveal_secrets,
        secrets_masked_by_upstream: any_upstream_masked,
        secret_notice,
        formats: IacFormats {
            cli,
            terraform,
            ansible,
            cloud_init,
        },
    }
}

fn render_proxmox_cli(input: &ExportBundleInput, reveal_secrets: bool) -> String {
    let mut out = String::new();
    out.push_str("#!/usr/bin/env bash\n");
    out.push_str("set -euo pipefail\n");
    out.push_str(&format!(
        "# Proxmox VE CLI Provisioning — {}\n",
        sanitize_single_line(&sanitize_secrets(&input.target_label))
    ));
    if !reveal_secrets {
        out.push_str(&format!(
            "# Sensitive passwords redacted as {REDACTED_PASSWORD_PLACEHOLDER}\n"
        ));
    }
    out.push('\n');

    let total = input.instances.len();
    for (idx, inst) in input.instances.iter().enumerate() {
        if total > 1 {
            out.push_str(&format!(
                "# [{}/{}] {} ({}, node {})\n",
                idx + 1,
                total,
                sanitize_single_line(&inst.name),
                sanitize_single_line(&inst.role),
                sanitize_single_line(&inst.node)
            ));
        }
        let (cli_pw, _, _, _, upstream_masked) = resolve_secret_values(inst, reveal_secrets);
        if upstream_masked && reveal_secrets {
            out.push_str(
                "# Note: Proxmox VE masks stored passwords as **********; export CI_PASSWORD before running.\n",
            );
        }

        let mut flags: Vec<String> = Vec::new();
        if inst.guest_type == "qemu" {
            flags.push(format!("--name {}", shell_single_quote(&inst.name)));
            flags.push(format!("--ostype {}", shell_single_quote(&inst.ostype)));
            if let Some(ref bios) = inst.bios {
                flags.push(format!("--bios {}", shell_single_quote(bios)));
            }
            if let Some(ref machine) = inst.machine {
                flags.push(format!("--machine {}", shell_single_quote(machine)));
            }
            if let Some(ref cpu) = inst.cpu {
                flags.push(format!("--cpu {}", shell_single_quote(cpu)));
            }
            flags.push(format!("--sockets {}", inst.sockets));
            flags.push(format!("--cores {}", inst.cores));
            flags.push(format!("--memory {}", inst.memory_mib));
            if let Some(ref scsihw) = inst.scsihw {
                flags.push(format!("--scsihw {}", shell_single_quote(scsihw)));
            }
            for (dk, dv) in &inst.disks {
                flags.push(format!("--{dk} {}", shell_single_quote(dv)));
            }
            for (nk, nv) in &inst.nets {
                flags.push(format!("--{nk} {}", shell_single_quote(nv)));
            }
            if let Some(ref boot) = inst.boot {
                flags.push(format!("--boot {}", shell_single_quote(boot)));
            }
            if let Some(ref agent) = inst.agent {
                flags.push(format!("--agent {}", shell_single_quote(agent)));
            }
            if let Some(ref ciuser) = inst.ciuser {
                flags.push(format!("--ciuser {}", shell_single_quote(ciuser)));
            }
            if let Some(pw) = cli_pw {
                flags.push(format!("--cipassword {pw}"));
            }
            if let Some(ref ip0) = inst.ipconfig0 {
                flags.push(format!("--ipconfig0 {}", shell_single_quote(ip0)));
            }
            if let Some(ref ns) = inst.nameserver {
                flags.push(format!("--nameserver {}", shell_single_quote(ns)));
            }
            if let Some(ref sd) = inst.searchdomain {
                flags.push(format!("--searchdomain {}", shell_single_quote(sd)));
            }
            if let Some(ref ssh) = inst.sshkeys
                && !ssh.trim().is_empty()
            {
                flags.push(format!(
                    "--sshkeys {}",
                    shell_single_quote(&encode_pve_sshkeys(ssh))
                ));
            }
            if inst.onboot {
                flags.push("--onboot 1".to_string());
            }
            if let Some(ref tags) = inst.tags
                && !tags.trim().is_empty()
            {
                flags.push(format!("--tags {}", shell_single_quote(tags)));
            }

            out.push_str(&format!("qm create {} \\\n", inst.vmid));
            for (fi, flag) in flags.iter().enumerate() {
                if fi + 1 < flags.len() {
                    out.push_str(&format!("  {flag} \\\n"));
                } else {
                    out.push_str(&format!("  {flag}\n"));
                }
            }
        } else {
            let tmpl = inst
                .ostemplate
                .as_deref()
                .unwrap_or("local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst");
            flags.push(format!("--hostname {}", shell_single_quote(&inst.name)));
            flags.push(format!("--ostype {}", shell_single_quote(&inst.ostype)));
            if let Some(ref arch) = inst.arch {
                flags.push(format!("--arch {}", shell_single_quote(arch)));
            }
            flags.push(format!("--cores {}", inst.cores));
            flags.push(format!("--memory {}", inst.memory_mib));
            if let Some(swap) = inst.swap_mib {
                flags.push(format!("--swap {swap}"));
            }
            if inst.unprivileged.unwrap_or(true) {
                flags.push("--unprivileged 1".to_string());
            }
            if let Some(ref feat) = inst.features {
                flags.push(format!("--features {}", shell_single_quote(feat)));
            }
            for (dk, dv) in &inst.disks {
                flags.push(format!("--{dk} {}", shell_single_quote(dv)));
            }
            for (nk, nv) in &inst.nets {
                flags.push(format!("--{nk} {}", shell_single_quote(nv)));
            }
            if let Some(ref ns) = inst.nameserver {
                flags.push(format!("--nameserver {}", shell_single_quote(ns)));
            }
            if let Some(ref sd) = inst.searchdomain {
                flags.push(format!("--searchdomain {}", shell_single_quote(sd)));
            }
            if let Some(pw) = cli_pw {
                flags.push(format!("--password {pw}"));
            }
            if inst.onboot {
                flags.push("--onboot 1".to_string());
            }
            if let Some(ref tags) = inst.tags
                && !tags.trim().is_empty()
            {
                flags.push(format!("--tags {}", shell_single_quote(tags)));
            }

            out.push_str(&format!(
                "pct create {} {} \\\n",
                inst.vmid,
                shell_single_quote(tmpl)
            ));
            for (fi, flag) in flags.iter().enumerate() {
                if fi + 1 < flags.len() {
                    out.push_str(&format!("  {flag} \\\n"));
                } else {
                    out.push_str(&format!("  {flag}\n"));
                }
            }
        }
        out.push('\n');
    }
    out.trim_end().to_string() + "\n"
}

fn render_terraform_hcl(
    input: &ExportBundleInput,
    reveal_secrets: bool,
    has_secrets: bool,
    any_upstream_masked: bool,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Terraform (bpg/proxmox) — {}\n",
        sanitize_secrets(&input.target_label)
    ));
    out.push_str(
        r#"terraform {
  required_version = ">= 1.6.0"
  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "~> 0.66"
    }
  }
}

variable "pve_endpoint" {
  type        = string
  description = "Proxmox VE API endpoint URL (e.g. https://pve-01.example.internal/)"
}

variable "pve_api_token" {
  type        = string
  sensitive   = true
  description = "Proxmox VE API token (USER@REALM!TOKENID=SECRET) — supply via TF_VAR_pve_api_token"
}
"#,
    );
    if has_secrets {
        out.push_str("\nvariable \"ci_password\" {\n");
        out.push_str("  type        = string\n");
        out.push_str("  sensitive   = true\n");
        if !reveal_secrets {
            out.push_str(&format!(
                "  default     = \"{REDACTED_PASSWORD_PLACEHOLDER}\"\n"
            ));
        } else if any_upstream_masked {
            out.push_str(
                "  description = \"Supply guest password via TF_VAR_ci_password (upstream PVE masks cipassword as **********)\"\n",
            );
        }
        out.push_str("}\n");
    }
    out.push_str(
        r#"
provider "proxmox" {
  endpoint  = var.pve_endpoint
  api_token = var.pve_api_token
  insecure  = true
}
"#,
    );

    for inst in &input.instances {
        let slug = tf_resource_slug(&inst.name, inst.vmid);
        let (_, hcl_pw, _, _, _) = resolve_secret_values(inst, reveal_secrets);
        out.push('\n');

        if inst.guest_type == "qemu" {
            out.push_str(&format!(
                "resource \"proxmox_virtual_environment_vm\" \"{slug}\" {{\n"
            ));
            out.push_str(&format!(
                "  name          = {}\n",
                json_escape_str(&inst.name)
            ));
            out.push_str(&format!(
                "  node_name     = {}\n",
                json_escape_str(&inst.node)
            ));
            out.push_str(&format!("  vm_id         = {}\n", inst.vmid));
            out.push_str(&format!("  on_boot       = {}\n", inst.onboot));
            if let Some(ref bios) = inst.bios {
                out.push_str(&format!("  bios          = {}\n", json_escape_str(bios)));
            }
            if let Some(ref machine) = inst.machine {
                out.push_str(&format!("  machine       = {}\n", json_escape_str(machine)));
            }
            if let Some(ref scsihw) = inst.scsihw {
                out.push_str(&format!("  scsi_hardware = {}\n", json_escape_str(scsihw)));
            }
            if let Some(ref tags) = inst.tags {
                let tag_list: Vec<String> = tags
                    .split([';', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(json_escape_str)
                    .collect();
                if !tag_list.is_empty() {
                    out.push_str(&format!("  tags          = [{}]\n", tag_list.join(", ")));
                }
            }
            out.push_str(&format!(
                "\n  operating_system {{\n    type = {}\n  }}\n",
                json_escape_str(&inst.ostype)
            ));
            out.push_str(&format!(
                "\n  cpu {{\n    cores   = {}\n    sockets = {}\n    type    = {}\n  }}\n",
                inst.cores,
                inst.sockets,
                json_escape_str(inst.cpu.as_deref().unwrap_or("x86-64-v2-AES"))
            ));
            out.push_str(&format!(
                "\n  memory {{\n    dedicated = {}\n  }}\n",
                inst.memory_mib
            ));
            if inst.agent.is_some() {
                out.push_str("\n  agent {\n    enabled = true\n  }\n");
            }

            let mut ci_datastore: Option<String> = None;
            for (dk, dv) in &inst.disks {
                let ps = PropString::parse(dv);
                let leading = ps.leading().unwrap_or("");
                let ds = leading.split(':').next().unwrap_or("local-nvme");
                if dv.contains("cloudinit") {
                    ci_datastore = Some(ds.to_string());
                    continue;
                }
                if dk == "efidisk0" {
                    let pre = ps
                        .get("pre-enrolled-keys")
                        .map(|v| v == "1" || v == "true")
                        .unwrap_or(true);
                    out.push_str(&format!(
                        "\n  efi_disk {{\n    datastore_id      = {}\n    type              = \"4m\"\n    pre_enrolled_keys = {}\n  }}\n",
                        json_escape_str(ds),
                        pre
                    ));
                    continue;
                }
                if dk == "tpmstate0" {
                    let ver = ps.get("version").unwrap_or("v2.0");
                    out.push_str(&format!(
                        "\n  tpm_state {{\n    datastore_id = {}\n    version      = {}\n  }}\n",
                        json_escape_str(ds),
                        json_escape_str(ver)
                    ));
                    continue;
                }
                if is_cdrom_or_cloudinit(dv) {
                    if !leading.is_empty() && leading != "none" {
                        out.push_str(&format!(
                            "\n  cdrom {{\n    interface = {}\n    file_id   = {}\n  }}\n",
                            json_escape_str(dk),
                            json_escape_str(leading)
                        ));
                    }
                    continue;
                }
                let size_gib = ps
                    .get("size")
                    .and_then(parse_size_gib)
                    .or_else(|| leading.split_once(':').and_then(|(_, r)| parse_size_gib(r)))
                    .unwrap_or(32);
                let discard = if ps.get("discard") == Some("on") {
                    "on"
                } else {
                    "ignore"
                };
                let iothread = ps.get("iothread") == Some("1");
                let ssd = ps.get("ssd") == Some("1");
                out.push_str(&format!(
                    "\n  disk {{\n    datastore_id = {}\n    interface    = {}\n    size         = {}\n    discard      = {}\n    iothread     = {}\n    ssd          = {}\n  }}\n",
                    json_escape_str(ds),
                    json_escape_str(dk),
                    size_gib,
                    json_escape_str(discard),
                    iothread,
                    ssd
                ));
            }

            for nv in inst.nets.values() {
                let ps = PropString::parse(nv);
                let bridge = ps.get("bridge").unwrap_or("vmbr0");
                let model = ["virtio", "e1000", "rtl8139", "vmxnet3"]
                    .iter()
                    .copied()
                    .find(|m| ps.contains_key(m) || ps.leading() == Some(*m))
                    .unwrap_or("virtio");
                let fw = ps.get("firewall") == Some("1");
                out.push_str("\n  network_device {\n");
                out.push_str(&format!("    bridge   = {}\n", json_escape_str(bridge)));
                out.push_str(&format!("    model    = {}\n", json_escape_str(model)));
                out.push_str(&format!("    firewall = {fw}\n"));
                if let Some(tag) = ps.get("tag")
                    && let Ok(vid) = tag.parse::<u16>()
                {
                    out.push_str(&format!("    vlan_id  = {vid}\n"));
                }
                out.push_str("  }\n");
            }

            if ci_datastore.is_some()
                || inst.ciuser.is_some()
                || inst.ipconfig0.is_some()
                || hcl_pw.is_some()
            {
                out.push_str("\n  initialization {\n");
                if let Some(ds) = ci_datastore {
                    out.push_str(&format!("    datastore_id = {}\n", json_escape_str(&ds)));
                }
                if let Some(ref ip0) = inst.ipconfig0 {
                    let ps = PropString::parse(ip0);
                    let addr = ps.get("ip").unwrap_or("dhcp");
                    let gw = ps.get("gw");
                    out.push_str("    ip_config {\n      ipv4 {\n");
                    out.push_str(&format!("        address = {}\n", json_escape_str(addr)));
                    if let Some(g) = gw {
                        out.push_str(&format!("        gateway = {}\n", json_escape_str(g)));
                    }
                    out.push_str("      }\n    }\n");
                }
                if inst.nameserver.is_some() || inst.searchdomain.is_some() {
                    out.push_str("    dns {\n");
                    if let Some(ref sd) = inst.searchdomain {
                        out.push_str(&format!("      domain  = {}\n", json_escape_str(sd)));
                    }
                    if let Some(ref ns) = inst.nameserver {
                        let servers: Vec<String> =
                            ns.split_whitespace().map(json_escape_str).collect();
                        out.push_str(&format!("      servers = [{}]\n", servers.join(", ")));
                    }
                    out.push_str("    }\n");
                }
                if inst.ciuser.is_some() || hcl_pw.is_some() || inst.sshkeys.is_some() {
                    out.push_str("    user_account {\n");
                    if let Some(ref u) = inst.ciuser {
                        out.push_str(&format!("      username = {}\n", json_escape_str(u)));
                    }
                    if let Some(pw) = hcl_pw {
                        out.push_str(&format!("      password = {pw}\n"));
                    }
                    if let Some(ref ssh) = inst.sshkeys
                        && !ssh.trim().is_empty()
                    {
                        let keys: Vec<String> = ssh
                            .lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .map(json_escape_str)
                            .collect();
                        if !keys.is_empty() {
                            out.push_str(&format!("      keys     = [{}]\n", keys.join(", ")));
                        }
                    }
                    out.push_str("    }\n");
                }
                out.push_str("  }\n");
            }
            out.push_str("}\n");
        } else {
            // LXC Container (`proxmox_virtual_environment_container`)
            let tmpl = inst
                .ostemplate
                .as_deref()
                .unwrap_or("local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst");
            out.push_str(&format!(
                "resource \"proxmox_virtual_environment_container\" \"{slug}\" {{\n"
            ));
            out.push_str(&format!(
                "  node_name     = {}\n",
                json_escape_str(&inst.node)
            ));
            out.push_str(&format!("  vm_id         = {}\n", inst.vmid));
            out.push_str(&format!(
                "  unprivileged  = {}\n",
                inst.unprivileged.unwrap_or(true)
            ));
            out.push_str(&format!("  start_on_boot = {}\n", inst.onboot));
            if inst
                .features
                .as_deref()
                .is_some_and(|f| f.contains("nesting=1"))
            {
                out.push_str("\n  features {\n    nesting = true\n  }\n");
            }
            out.push_str(&format!(
                "\n  cpu {{\n    cores        = {}\n    architecture = {}\n  }}\n",
                inst.cores,
                json_escape_str(inst.arch.as_deref().unwrap_or("amd64"))
            ));
            out.push_str(&format!(
                "\n  memory {{\n    dedicated = {}\n    swap      = {}\n  }}\n",
                inst.memory_mib,
                inst.swap_mib.unwrap_or(512)
            ));
            out.push_str(&format!(
                "\n  operating_system {{\n    template_file_id = {}\n    type             = {}\n  }}\n",
                json_escape_str(tmpl),
                json_escape_str(&inst.ostype)
            ));
            if let Some(rootfs) = inst.disks.get("rootfs") {
                let ps = PropString::parse(rootfs);
                let leading = ps.leading().unwrap_or("local-nvme:8");
                let ds = leading.split(':').next().unwrap_or("local-nvme");
                let size_gib = ps
                    .get("size")
                    .and_then(parse_size_gib)
                    .or_else(|| leading.split_once(':').and_then(|(_, r)| parse_size_gib(r)))
                    .unwrap_or(8);
                out.push_str(&format!(
                    "\n  disk {{\n    datastore_id = {}\n    size         = {}\n  }}\n",
                    json_escape_str(ds),
                    size_gib
                ));
            }
            let mut lxc_ip = None;
            let mut lxc_gw = None;
            for nv in inst.nets.values() {
                let ps = PropString::parse(nv);
                let name = ps.get("name").unwrap_or("eth0");
                let bridge = ps.get("bridge").unwrap_or("vmbr0");
                let fw = ps.get("firewall") == Some("1");
                if lxc_ip.is_none() {
                    lxc_ip = ps.get("ip").map(str::to_string);
                    lxc_gw = ps.get("gw").map(str::to_string);
                }
                out.push_str("\n  network_interface {\n");
                out.push_str(&format!("    name     = {}\n", json_escape_str(name)));
                out.push_str(&format!("    bridge   = {}\n", json_escape_str(bridge)));
                out.push_str(&format!("    firewall = {fw}\n"));
                if let Some(tag) = ps.get("tag")
                    && let Ok(vid) = tag.parse::<u16>()
                {
                    out.push_str(&format!("    vlan_id  = {vid}\n"));
                }
                out.push_str("  }\n");
            }
            out.push_str("\n  initialization {\n");
            out.push_str(&format!("    hostname = {}\n", json_escape_str(&inst.name)));
            out.push_str("    ip_config {\n      ipv4 {\n");
            out.push_str(&format!(
                "        address = {}\n",
                json_escape_str(lxc_ip.as_deref().unwrap_or("dhcp"))
            ));
            if let Some(ref g) = lxc_gw {
                out.push_str(&format!("        gateway = {}\n", json_escape_str(g)));
            }
            out.push_str("      }\n    }\n");
            if let Some(pw) = hcl_pw {
                out.push_str(&format!(
                    "    user_account {{\n      password = {pw}\n    }}\n"
                ));
            }
            out.push_str("  }\n}\n");
        }
    }

    out
}

fn render_ansible_yaml(
    input: &ExportBundleInput,
    reveal_secrets: bool,
    has_secrets: bool,
    any_upstream_masked: bool,
) -> String {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!(
        "# Ansible Playbook — {}\n",
        sanitize_single_line(&sanitize_secrets(&input.target_label))
    ));
    out.push_str(&format!(
        "- name: {}\n",
        json_escape_str(&format!(
            "Provision {} on Proxmox VE",
            sanitize_single_line(&sanitize_secrets(&input.target_label))
        ))
    ));
    out.push_str("  hosts: localhost\n");
    out.push_str("  connection: local\n");
    out.push_str("  gather_facts: false\n");
    out.push_str("  vars:\n");
    out.push_str(
        "    pve_api_host: \"{{ lookup('env', 'PVE_API_HOST') | default('pve-01.example.internal', true) }}\"\n",
    );
    out.push_str(
        "    pve_api_user: \"{{ lookup('env', 'PVE_API_USER') | default('root@pam', true) }}\"\n",
    );
    out.push_str("    pve_api_token_id: \"{{ lookup('env', 'PVE_API_TOKEN_ID') | default('panel', true) }}\"\n");
    out.push_str("    pve_api_token_secret: \"{{ lookup('env', 'PVE_API_TOKEN_SECRET') }}\"\n");
    if has_secrets {
        if !reveal_secrets {
            out.push_str(&format!(
                "    ci_password: \"{REDACTED_PASSWORD_PLACEHOLDER}\"\n"
            ));
        } else if any_upstream_masked {
            out.push_str(
                "    ci_password: \"{{ lookup('env', 'CI_PASSWORD') }}\" # upstream PVE masks stored password as **********\n",
            );
        }
    }
    out.push_str("  tasks:\n");

    for inst in &input.instances {
        let (_, _, yaml_pw, _, _) = resolve_secret_values(inst, reveal_secrets);
        if inst.guest_type == "qemu" {
            out.push_str(&format!(
                "    - name: {}\n",
                json_escape_str(&format!(
                    "Ensure QEMU VM {} ({}) exists",
                    inst.vmid,
                    sanitize_single_line(&inst.name)
                ))
            ));
            out.push_str("      community.general.proxmox_kvm:\n");
            out.push_str("        api_host: \"{{ pve_api_host }}\"\n");
            out.push_str("        api_user: \"{{ pve_api_user }}\"\n");
            out.push_str("        api_token_id: \"{{ pve_api_token_id }}\"\n");
            out.push_str("        api_token_secret: \"{{ pve_api_token_secret }}\"\n");
            out.push_str("        validate_certs: false\n");
            out.push_str(&format!("        node: {}\n", json_escape_str(&inst.node)));
            out.push_str(&format!("        vmid: {}\n", inst.vmid));
            out.push_str(&format!("        name: {}\n", json_escape_str(&inst.name)));
            out.push_str(&format!(
                "        ostype: {}\n",
                json_escape_str(&inst.ostype)
            ));
            out.push_str(&format!("        cores: {}\n", inst.cores));
            out.push_str(&format!("        sockets: {}\n", inst.sockets));
            out.push_str(&format!("        memory: {}\n", inst.memory_mib));
            if let Some(ref cpu) = inst.cpu {
                out.push_str(&format!("        cpu: {}\n", json_escape_str(cpu)));
            }
            if let Some(ref scsihw) = inst.scsihw {
                out.push_str(&format!("        scsihw: {}\n", json_escape_str(scsihw)));
            }
            if let Some(ref bios) = inst.bios {
                out.push_str(&format!("        bios: {}\n", json_escape_str(bios)));
            }
            if let Some(ref machine) = inst.machine {
                out.push_str(&format!("        machine: {}\n", json_escape_str(machine)));
            }
            let scsi_disks: Vec<_> = inst
                .disks
                .iter()
                .filter(|(k, _)| k.starts_with("scsi"))
                .collect();
            if !scsi_disks.is_empty() {
                out.push_str("        scsi:\n");
                for (k, v) in scsi_disks {
                    out.push_str(&format!("          {k}: {}\n", json_escape_str(v)));
                }
            }
            let ide_disks: Vec<_> = inst
                .disks
                .iter()
                .filter(|(k, _)| k.starts_with("ide"))
                .collect();
            if !ide_disks.is_empty() {
                out.push_str("        ide:\n");
                for (k, v) in ide_disks {
                    out.push_str(&format!("          {k}: {}\n", json_escape_str(v)));
                }
            }
            if let Some(efi) = inst.disks.get("efidisk0") {
                out.push_str(&format!("        efidisk0: {}\n", json_escape_str(efi)));
            }
            if let Some(tpm) = inst.disks.get("tpmstate0") {
                out.push_str(&format!("        tpmstate0: {}\n", json_escape_str(tpm)));
            }
            if !inst.nets.is_empty() {
                out.push_str("        net:\n");
                for (k, v) in &inst.nets {
                    out.push_str(&format!("          {k}: {}\n", json_escape_str(v)));
                }
            }
            if let Some(ref ciuser) = inst.ciuser {
                out.push_str(&format!("        ciuser: {}\n", json_escape_str(ciuser)));
            }
            if let Some(pw) = yaml_pw {
                out.push_str(&format!("        cipassword: {pw}\n"));
            }
            if let Some(ref ip0) = inst.ipconfig0 {
                out.push_str("        ipconfig:\n");
                out.push_str(&format!("          ipconfig0: {}\n", json_escape_str(ip0)));
            }
            if let Some(ref ns) = inst.nameserver {
                out.push_str(&format!("        nameservers: {}\n", json_escape_str(ns)));
            }
            if let Some(ref sd) = inst.searchdomain {
                out.push_str(&format!("        searchdomains: {}\n", json_escape_str(sd)));
            }
            if let Some(ref tags) = inst.tags
                && !tags.trim().is_empty()
            {
                out.push_str(&format!("        tags: {}\n", json_escape_str(tags)));
            }
            out.push_str(&format!("        onboot: {}\n", inst.onboot));
            out.push_str("        state: present\n");
        } else {
            let tmpl = inst
                .ostemplate
                .as_deref()
                .unwrap_or("local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst");
            out.push_str(&format!(
                "    - name: {}\n",
                json_escape_str(&format!(
                    "Ensure LXC Container {} ({}) exists",
                    inst.vmid,
                    sanitize_single_line(&inst.name)
                ))
            ));
            out.push_str("      community.general.proxmox:\n");
            out.push_str("        api_host: \"{{ pve_api_host }}\"\n");
            out.push_str("        api_user: \"{{ pve_api_user }}\"\n");
            out.push_str("        api_token_id: \"{{ pve_api_token_id }}\"\n");
            out.push_str("        api_token_secret: \"{{ pve_api_token_secret }}\"\n");
            out.push_str("        validate_certs: false\n");
            out.push_str(&format!("        node: {}\n", json_escape_str(&inst.node)));
            out.push_str(&format!("        vmid: {}\n", inst.vmid));
            out.push_str(&format!(
                "        hostname: {}\n",
                json_escape_str(&inst.name)
            ));
            out.push_str(&format!("        ostemplate: {}\n", json_escape_str(tmpl)));
            out.push_str(&format!("        cores: {}\n", inst.cores));
            out.push_str(&format!("        memory: {}\n", inst.memory_mib));
            if let Some(swap) = inst.swap_mib {
                out.push_str(&format!("        swap: {swap}\n"));
            }
            out.push_str(&format!(
                "        unprivileged: {}\n",
                inst.unprivileged.unwrap_or(true)
            ));
            if let Some(rootfs) = inst.disks.get("rootfs") {
                out.push_str(&format!("        disk: {}\n", json_escape_str(rootfs)));
            }
            if !inst.nets.is_empty() {
                out.push_str("        netif:\n");
                for (k, v) in &inst.nets {
                    out.push_str(&format!("          {k}: {}\n", json_escape_str(v)));
                }
            }
            if let Some(pw) = yaml_pw {
                out.push_str(&format!("        password: {pw}\n"));
            }
            if let Some(ref ns) = inst.nameserver {
                out.push_str(&format!("        nameserver: {}\n", json_escape_str(ns)));
            }
            if let Some(ref sd) = inst.searchdomain {
                out.push_str(&format!("        searchdomain: {}\n", json_escape_str(sd)));
            }
            if let Some(ref tags) = inst.tags
                && !tags.trim().is_empty()
            {
                out.push_str(&format!("        tags: {}\n", json_escape_str(tags)));
            }
            out.push_str(&format!("        onboot: {}\n", inst.onboot));
            out.push_str("        state: present\n");
        }
    }

    out
}

fn render_cloud_init_yaml(
    input: &ExportBundleInput,
    reveal_secrets: bool,
    any_upstream_masked: bool,
) -> String {
    let mut out = String::new();
    let total = input.instances.len();

    for (idx, inst) in input.instances.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n---\n");
        }
        out.push_str("#cloud-config\n");
        if inst.guest_type == "lxc" {
            out.push_str(&format!(
                "# LXC Container {} ({}) — Cloud-Init Equivalent Bootstrap & Network Config\n",
                inst.vmid,
                sanitize_single_line(&inst.name)
            ));
        } else {
            out.push_str(&format!(
                "# QEMU VM {} ({}) — Cloud-Init user-data ({}/{})\n",
                inst.vmid,
                sanitize_single_line(&inst.name),
                idx + 1,
                total
            ));
        }
        if any_upstream_masked && reveal_secrets {
            out.push_str("# Note: upstream Proxmox VE masks cipassword as **********; substitute ${CI_PASSWORD} at deploy time.\n");
        }

        let (_, _, _, ci_pw, _) = resolve_secret_values(inst, reveal_secrets);
        out.push_str(&format!("hostname: {}\n", json_escape_str(&inst.name)));
        if let Some(ref sd) = inst.searchdomain
            && !sd.trim().is_empty()
        {
            out.push_str(&format!(
                "fqdn: {}\n",
                json_escape_str(&format!("{}.{}", inst.name, sd.trim()))
            ));
        }
        out.push_str("manage_etc_hosts: true\n");

        let ci_user = inst
            .ciuser
            .as_deref()
            .unwrap_or(if inst.guest_type == "lxc" {
                "root"
            } else {
                "ubuntu"
            });
        out.push_str("users:\n");
        out.push_str(&format!("  - name: {}\n", json_escape_str(ci_user)));
        out.push_str("    sudo: ALL=(ALL) NOPASSWD:ALL\n");
        out.push_str("    shell: /bin/bash\n");
        if let Some(ref ssh) = inst.sshkeys
            && !ssh.trim().is_empty()
        {
            out.push_str("    ssh_authorized_keys:\n");
            for line in ssh.lines().map(str::trim).filter(|l| !l.is_empty()) {
                out.push_str(&format!("      - {}\n", json_escape_str(line)));
            }
        }
        if let Some(pw) = ci_pw {
            out.push_str("ssh_pwauth: true\n");
            out.push_str("chpasswd:\n");
            out.push_str("  expire: false\n");
            out.push_str("  users:\n");
            out.push_str(&format!("    - name: {}\n", json_escape_str(ci_user)));
            out.push_str(&format!("      password: {pw}\n"));
            out.push_str("      type: text\n");
        }

        out.push_str("package_update: true\n");
        if !inst.cloud_init_packages.is_empty() {
            out.push_str("packages:\n");
            for pkg in &inst.cloud_init_packages {
                out.push_str(&format!("  - {}\n", json_escape_str(pkg)));
            }
        } else if inst.guest_type == "qemu" && inst.ostype != "win11" {
            out.push_str("packages:\n  - \"qemu-guest-agent\"\n");
        }
        if !inst.cloud_init_runcmd.is_empty() {
            out.push_str("runcmd:\n");
            for cmd in &inst.cloud_init_runcmd {
                out.push_str(&format!("  - {}\n", json_escape_str(cmd)));
            }
        }

        // Document 2: network-config (Cloud-Init v2)
        out.push_str("\n---\n");
        out.push_str(&format!(
            "# network-config (Cloud-Init v2) — {} (VMID {})\n",
            sanitize_single_line(&inst.name),
            inst.vmid
        ));
        out.push_str("network:\n");
        out.push_str("  version: 2\n");
        out.push_str("  ethernets:\n");
        out.push_str("    eth0:\n");

        let (ip_opt, gw_opt) = if let Some(ref ip0) = inst.ipconfig0 {
            let ps = PropString::parse(ip0);
            (
                ps.get("ip").map(str::to_string),
                ps.get("gw").map(str::to_string),
            )
        } else if let Some(net0) = inst.nets.get("net0") {
            let ps = PropString::parse(net0);
            (
                ps.get("ip").map(str::to_string),
                ps.get("gw").map(str::to_string),
            )
        } else {
            (None, None)
        };

        if let Some(ip) = ip_opt
            && !ip.eq_ignore_ascii_case("dhcp")
        {
            out.push_str("      dhcp4: false\n");
            out.push_str("      addresses:\n");
            out.push_str(&format!("        - {}\n", json_escape_str(&ip)));
            if let Some(gw) = gw_opt {
                out.push_str("      routes:\n");
                out.push_str("        - to: default\n");
                out.push_str(&format!("          via: {}\n", json_escape_str(&gw)));
            }
        } else {
            out.push_str("      dhcp4: true\n");
        }

        if inst.nameserver.is_some() || inst.searchdomain.is_some() {
            out.push_str("      nameservers:\n");
            if let Some(ref sd) = inst.searchdomain
                && !sd.trim().is_empty()
            {
                out.push_str(&format!(
                    "        search: [{}]\n",
                    json_escape_str(sd.trim())
                ));
            }
            if let Some(ref ns) = inst.nameserver {
                let addrs: Vec<String> = ns.split_whitespace().map(json_escape_str).collect();
                if !addrs.is_empty() {
                    out.push_str(&format!("        addresses: [{}]\n", addrs.join(", ")));
                }
            }
        }
    }

    out
}

fn export_spec_from_live_guest(
    node: &str,
    guest_type: &str,
    vmid: u32,
    raw_cfg: &serde_json::Value,
    secret_overrides: Option<&HashMap<String, String>>,
) -> ExportBundleInput {
    let empty_map = serde_json::Map::new();
    let obj = raw_cfg.as_object().unwrap_or(&empty_map);
    let name = obj
        .get("name")
        .or_else(|| obj.get("hostname"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{guest_type}-{vmid}"));

    let mut disks = BTreeMap::new();
    let mut nets = BTreeMap::new();
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            if (guest_type == "qemu"
                && (is_qemu_disk_key(k) || k == "efidisk0" || k == "tpmstate0"))
                || (guest_type == "lxc" && is_lxc_vol_key(k))
            {
                disks.insert(k.clone(), s.to_string());
            } else if is_net_key(k) {
                nets.insert(k.clone(), s.to_string());
            }
        }
    }

    let sshkeys = obj
        .get("sshkeys")
        .and_then(|v| v.as_str())
        .map(|s| sanitize_secrets(&percent_decode_str(s).decode_utf8_lossy()))
        .filter(|s| !s.trim().is_empty());

    let override_pw = secret_overrides
        .and_then(|m| {
            m.get("cipassword")
                .or_else(|| m.get("ci_password"))
                .or_else(|| m.get("password"))
        })
        .cloned();
    let raw_pw = override_pw.or_else(|| {
        obj.get("cipassword")
            .or_else(|| obj.get("password"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
    });
    let has_ci_drive = disks.values().any(|v| v.contains("cloudinit"));
    let has_password_secret =
        raw_pw.is_some() || obj.contains_key("ciuser") || has_ci_drive || guest_type == "lxc";

    let inst = ExportInstanceSpec {
        vmid,
        node: node.to_string(),
        guest_type: guest_type.to_string(),
        name: name.clone(),
        role: guest_type.to_string(),
        cores: val_as_u64(obj.get("cores")).unwrap_or(2) as u32,
        sockets: val_as_u64(obj.get("sockets")).unwrap_or(1) as u32,
        memory_mib: val_as_u64(obj.get("memory")).unwrap_or(2048),
        swap_mib: if guest_type == "lxc" {
            Some(val_as_u64(obj.get("swap")).unwrap_or(512))
        } else {
            None
        },
        ostype: obj
            .get("ostype")
            .and_then(|v| v.as_str())
            .unwrap_or(if guest_type == "qemu" {
                "l26"
            } else {
                "debian"
            })
            .to_string(),
        cpu: obj.get("cpu").and_then(|v| v.as_str()).map(str::to_string),
        machine: obj
            .get("machine")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        bios: obj.get("bios").and_then(|v| v.as_str()).map(str::to_string),
        scsihw: obj
            .get("scsihw")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        agent: obj
            .get("agent")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        boot: obj.get("boot").and_then(|v| v.as_str()).map(str::to_string),
        ostemplate: obj
            .get("ostemplate")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        arch: obj.get("arch").and_then(|v| v.as_str()).map(str::to_string),
        unprivileged: if guest_type == "lxc" {
            Some(
                obj.get("unprivileged")
                    .map(|v| val_as_bool(Some(v)))
                    .unwrap_or(true),
            )
        } else {
            None
        },
        features: obj
            .get("features")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        disks,
        nets,
        ciuser: obj
            .get("ciuser")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        cipassword_raw: raw_pw,
        has_password_secret,
        ipconfig0: obj
            .get("ipconfig0")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        nameserver: obj
            .get("nameserver")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        searchdomain: obj
            .get("searchdomain")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        sshkeys,
        onboot: val_as_bool(obj.get("onboot")),
        tags: obj.get("tags").and_then(|v| v.as_str()).map(str::to_string),
        cloud_init_packages: Vec::new(),
        cloud_init_runcmd: Vec::new(),
    };

    ExportBundleInput {
        target_label: format!("{} {vmid} ({name})", guest_type.to_uppercase()),
        source_kind: "guest".to_string(),
        instances: vec![inst],
    }
}

fn export_spec_from_stack_plan(
    plan: &StackPlanResponse,
    secret_overrides: Option<&HashMap<String, String>>,
) -> ExportBundleInput {
    let override_pw = secret_overrides
        .and_then(|m| {
            m.get("cipassword")
                .or_else(|| m.get("ci_password"))
                .or_else(|| m.get("root_password"))
                .or_else(|| m.get("password"))
        })
        .cloned();

    let instances = plan
        .instances
        .iter()
        .map(|pi| {
            let t = &pi.tier;
            let disks: BTreeMap<String, String> = t
                .disks
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        substitute_placeholders(v, &pi.storage, &pi.bridge),
                    )
                })
                .collect();
            let mut nets: BTreeMap<String, String> = t
                .nets
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        substitute_placeholders(v, &pi.storage, &pi.bridge),
                    )
                })
                .collect();
            let mut ipconfig0 = t.ipconfig0.clone();

            if let Some(ref ip_cidr) = pi.ip_cidr {
                if pi.guest_type == "qemu" {
                    let mut val = format!("ip={ip_cidr}");
                    if let Some(ref gw) = pi.gateway {
                        val.push_str(&format!(",gw={gw}"));
                    }
                    ipconfig0 = Some(val);
                } else if let Some(net0) = nets.get_mut("net0") {
                    let mut ps = PropString::parse(net0);
                    ps.set("ip", ip_cidr.clone());
                    if let Some(ref gw) = pi.gateway {
                        ps.set("gw", gw.clone());
                    }
                    *net0 = ps.to_string();
                }
            }

            ExportInstanceSpec {
                vmid: pi.vmid,
                node: pi.target_node.clone(),
                guest_type: pi.guest_type.clone(),
                name: pi.hostname.clone(),
                role: pi.role.clone(),
                cores: t.cores,
                sockets: t.sockets,
                memory_mib: t.memory_mib,
                swap_mib: t.swap_mib,
                ostype: t.ostype.clone(),
                cpu: t.cpu.clone(),
                machine: t.machine.clone(),
                bios: t.bios.clone(),
                scsihw: t.scsihw.clone(),
                agent: t.agent.clone(),
                boot: t.boot.clone(),
                ostemplate: t.ostemplate.clone(),
                arch: t.arch.clone(),
                unprivileged: t.unprivileged,
                features: t.features.clone(),
                disks,
                nets,
                ciuser: t.ciuser.clone(),
                cipassword_raw: override_pw.clone(),
                has_password_secret: t.has_cipassword || override_pw.is_some(),
                ipconfig0,
                nameserver: t.nameserver.clone(),
                searchdomain: t.searchdomain.clone(),
                sshkeys: t.sshkeys.clone(),
                onboot: t.onboot,
                tags: t.tags.clone(),
                cloud_init_packages: t.cloud_init_packages.clone(),
                cloud_init_runcmd: t.cloud_init_runcmd.clone(),
            }
        })
        .collect();

    ExportBundleInput {
        target_label: plan.blueprint_title.clone(),
        source_kind: "blueprint".to_string(),
        instances,
    }
}

// =============================================================================
// 8. Axum Cluster-Scoped Router & HTTP Handlers
// =============================================================================

#[derive(Clone)]
pub struct BlueprintRouteState {
    pub cluster_id: String,
    pub blueprints: Arc<BlueprintStore>,
    pub pve: Arc<PveClient>,
    pub auth: Arc<AuthManager>,
    pub collector: Arc<ClusterCollector>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
}

impl FromRef<BlueprintRouteState> for Arc<AuthManager> {
    fn from_ref(state: &BlueprintRouteState) -> Self {
        Arc::clone(&state.auth)
    }
}

pub fn blueprints_router() -> Router<BlueprintRouteState> {
    Router::new()
        .route(
            "/api/blueprints",
            get(handle_list_blueprints).post(handle_create_blueprint),
        )
        .route("/api/blueprints/stack-plan", post(handle_stack_plan))
        .route("/api/blueprints/deploy", post(handle_stack_deploy_body))
        .route("/api/blueprints/export", post(handle_export_post))
        .route(
            "/api/blueprints/{id}",
            get(handle_get_blueprint).delete(handle_delete_blueprint),
        )
        .route(
            "/api/blueprints/{id}/stack-preview",
            post(handle_stack_preview_by_id),
        )
        .route("/api/blueprints/{id}/deploy", post(handle_deploy_by_id))
        .route(
            "/api/export/guest/{node}/{guest_type}/{vmid}",
            get(handle_export_guest_get),
        )
        .route(
            "/api/export/blueprint/{id}",
            get(handle_export_blueprint_get),
        )
}

#[derive(Debug, Deserialize)]
struct CaptureGuestSpec {
    #[serde(alias = "type")]
    guest_type: String,
    vmid: u32,
    #[serde(default)]
    node: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct CreateBlueprintRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    hostname_prefix: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    variables: Option<Vec<BlueprintVariable>>,
    #[serde(default)]
    tiers: Option<Vec<BlueprintTier>>,
    #[serde(default)]
    capture: Option<CaptureGuestSpec>,
    #[serde(default)]
    clone_from_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct StackPlanRequest {
    #[serde(default)]
    blueprint_id: Option<String>,
    #[serde(default)]
    capture: Option<CaptureGuestSpec>,
    #[serde(default)]
    count: Option<u32>,
    #[serde(default)]
    start_vmid: Option<u32>,
    #[serde(default)]
    hostname_prefix: Option<String>,
    #[serde(default)]
    target_node: Option<String>,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    bridge: Option<String>,
    #[serde(default)]
    cidr_start: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    vlan_tag: Option<u16>,
    #[serde(default)]
    start_after_create: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
struct ExportQuery {
    #[serde(default)]
    reveal_secrets: Option<bool>,
    #[serde(default)]
    show_secrets: Option<bool>,
    #[serde(default)]
    count: Option<u32>,
    #[serde(default)]
    start_vmid: Option<u32>,
    #[serde(default)]
    target_node: Option<String>,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    bridge: Option<String>,
    #[serde(default)]
    cidr_start: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ExportPostRequest {
    #[serde(default)]
    source: String, // "guest" | "blueprint" | "inline"
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    guest_type: Option<String>,
    #[serde(default)]
    vmid: Option<u32>,
    #[serde(default)]
    blueprint_id: Option<String>,
    #[serde(default)]
    count: Option<u32>,
    #[serde(default)]
    start_vmid: Option<u32>,
    #[serde(default)]
    target_node: Option<String>,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    bridge: Option<String>,
    #[serde(default)]
    cidr_start: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    reveal_secrets: Option<bool>,
    #[serde(default)]
    show_secrets: Option<bool>,
    #[serde(default)]
    secret_overrides: Option<HashMap<String, String>>,
    #[serde(default)]
    inline_config: Option<serde_json::Value>,
}

async fn resolve_guest_node(
    state: &BlueprintRouteState,
    req_session: &RequireSession,
    guest_type: &str,
    vmid: u32,
    hint_node: Option<&str>,
) -> Result<String, AppError> {
    if let Some(n) = hint_node.map(str::trim).filter(|s| !s.is_empty()) {
        validate_segment(n, "node")?;
        return Ok(n.to_string());
    }
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json(
            "/api2/json/cluster/resources?type=vm",
            &req_session.upstream_auth,
        )
        .await?;
    resources
        .iter()
        .find(|r| {
            r.get("type").and_then(|v| v.as_str()) == Some(guest_type)
                && val_as_u64(r.get("vmid")) == Some(vmid as u64)
        })
        .and_then(|r| r.get("node").and_then(|v| v.as_str()))
        .map(str::to_string)
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "Guest {guest_type}/{vmid} not found in cluster '{}'",
                state.cluster_id
            ))
        })
}

async fn fetch_nextid_and_resources(
    state: &BlueprintRouteState,
    req_session: &RequireSession,
    start_hint: Option<u32>,
) -> Result<(u32, HashSet<u32>, Vec<serde_json::Value>), AppError> {
    let resources: Vec<serde_json::Value> = state
        .pve
        .get_json("/api2/json/cluster/resources", &req_session.upstream_auth)
        .await?;
    let used: HashSet<u32> = resources
        .iter()
        .filter(|r| matches!(r.get("type").and_then(|v| v.as_str()), Some("qemu" | "lxc")))
        .filter_map(|r| val_as_u64(r.get("vmid")).map(|n| n as u32))
        .collect();

    let start_vmid = if let Some(hint) = start_hint {
        validate_vmid(hint)?;
        hint
    } else {
        let next_raw: serde_json::Value = state
            .pve
            .get_json("/api2/json/cluster/nextid", &req_session.upstream_auth)
            .await?;
        next_raw
            .as_u64()
            .or_else(|| next_raw.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(100) as u32
    };
    Ok((start_vmid, used, resources))
}

async fn resolve_blueprint_for_plan(
    state: &BlueprintRouteState,
    req_session: &RequireSession,
    blueprint_id: Option<&str>,
    capture: Option<&CaptureGuestSpec>,
) -> Result<Blueprint, AppError> {
    if let Some(bp_id) = blueprint_id.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_id = validate_blueprint_id(bp_id)?;
        return state
            .blueprints
            .get(&valid_id)
            .ok_or_else(|| AppError::NotFound(format!("Blueprint '{valid_id}' not found")));
    }
    if let Some(cap) = capture {
        let gtype = validate_guest_type(&cap.guest_type)?;
        validate_vmid(cap.vmid)?;
        let node =
            resolve_guest_node(state, req_session, gtype, cap.vmid, cap.node.as_deref()).await?;
        let enc_node = encode_seg(&node);
        let raw_cfg: serde_json::Value = state
            .pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{gtype}/{}/config", cap.vmid),
                &req_session.upstream_auth,
            )
            .await?;
        return capture_guest_config_to_blueprint(
            format!("ephemeral-{gtype}-{}", cap.vmid),
            format!("Captured {} {}", gtype.to_uppercase(), cap.vmid),
            format!("Ephemeral stack source from {gtype}/{} on {node}", cap.vmid),
            "Captured Workloads".to_string(),
            None,
            None,
            &state.cluster_id,
            &node,
            gtype,
            cap.vmid,
            &raw_cfg,
        );
    }
    Err(AppError::BadRequest(
        "Either blueprint_id or capture source is required".to_string(),
    ))
}

async fn handle_list_blueprints(
    State(state): State<BlueprintRouteState>,
    _req_session: RequireSession,
) -> Result<Json<serde_json::Value>, AppError> {
    let list = state.blueprints.list();
    let payload = sanitize_json_value(serde_json::json!({
        "data": {
            "cluster_id": state.cluster_id,
            "builtin_count": state.blueprints.builtin_count(),
            "custom_count": state.blueprints.custom_count(),
            "blueprints": list
        }
    }));
    Ok(Json(payload))
}

async fn handle_get_blueprint(
    State(state): State<BlueprintRouteState>,
    _req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let valid_id = validate_blueprint_id(&id)?;
    let bp = state
        .blueprints
        .get(&valid_id)
        .ok_or_else(|| AppError::NotFound(format!("Blueprint '{valid_id}' not found")))?;
    Ok(Json(sanitize_json_value(serde_json::json!({ "data": bp }))))
}

fn parse_json_body<T: serde::de::DeserializeOwned>(
    body: &Bytes,
    label: &str,
) -> Result<T, AppError> {
    serde_json::from_slice(body)
        .map_err(|_| AppError::BadRequest(format!("invalid JSON payload for {label}")))
}

async fn handle_create_blueprint(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let req: CreateBlueprintRequest = parse_json_body(&body, "blueprint")?;
    let generated_id = match req.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => validate_blueprint_id(explicit)?,
        None => {
            let base = slugify_id(if req.title.trim().is_empty() {
                "custom-blueprint"
            } else {
                &req.title
            });
            let mut candidate = format!("bp-{base}");
            if state.blueprints.get(&candidate).is_some() {
                candidate = format!("bp-{base}-{}", current_unix_secs() % 100_000);
            }
            let mut suffix = 2u32;
            while state.blueprints.get(&candidate).is_some() {
                candidate = format!("bp-{base}-{suffix}");
                suffix += 1;
            }
            candidate
        }
    };

    let bp = if let Some(cap) = req.capture {
        let gtype = validate_guest_type(&cap.guest_type)?;
        validate_vmid(cap.vmid)?;
        let node =
            resolve_guest_node(&state, &req_session, gtype, cap.vmid, cap.node.as_deref()).await?;
        let enc_node = encode_seg(&node);
        let raw_cfg: serde_json::Value = state
            .pve
            .get_json(
                &format!("/api2/json/nodes/{enc_node}/{gtype}/{}/config", cap.vmid),
                &req_session.upstream_auth,
            )
            .await?;
        let default_title = raw_cfg
            .get("name")
            .or_else(|| raw_cfg.get("hostname"))
            .and_then(|v| v.as_str())
            .map(|n| format!("{n} Blueprint"))
            .unwrap_or_else(|| format!("{} {} Blueprint", gtype.to_uppercase(), cap.vmid));
        let title = if req.title.trim().is_empty() {
            default_title
        } else {
            req.title.trim().to_string()
        };
        let description = if req.description.trim().is_empty() {
            format!("Captured from {gtype}/{} on {node}", cap.vmid)
        } else {
            req.description.trim().to_string()
        };
        let category = req
            .category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Captured Workloads")
            .to_string();
        let mut captured = capture_guest_config_to_blueprint(
            generated_id,
            title,
            description,
            category,
            req.hostname_prefix,
            req.tags,
            &state.cluster_id,
            &node,
            gtype,
            cap.vmid,
            &raw_cfg,
        )?;
        if let Some(vars) = req.variables
            && !vars.is_empty()
        {
            captured.variables = vars;
        }
        captured
    } else if let Some(ref clone_id) = req.clone_from_id {
        let valid_src = validate_blueprint_id(clone_id)?;
        let mut src = state.blueprints.get(&valid_src).ok_or_else(|| {
            AppError::NotFound(format!("Source blueprint '{valid_src}' not found"))
        })?;
        src.id = generated_id;
        src.builtin = false;
        src.created_at = current_unix_secs();
        if !req.title.trim().is_empty() {
            src.title = req.title.trim().to_string();
        } else {
            src.title = format!("{} (Copy)", src.title);
        }
        if !req.description.trim().is_empty() {
            src.description = req.description.trim().to_string();
        }
        if let Some(cat) = req
            .category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            src.category = cat.to_string();
        }
        if let Some(pfx) = req
            .hostname_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            src.hostname_prefix = validate_hostname_prefix(pfx)?;
        }
        if let Some(tags) = req.tags {
            src.tags = tags;
        }
        src
    } else {
        let tiers = req.tiers.unwrap_or_default();
        if tiers.is_empty() {
            return Err(AppError::BadRequest(
                "Blueprint creation requires 'capture', 'clone_from_id', or non-empty 'tiers'"
                    .to_string(),
            ));
        }
        let kind =
            if tiers.len() > 1 || tiers.iter().map(|t| t.default_count.max(1)).sum::<u32>() > 1 {
                "stack".to_string()
            } else {
                "single".to_string()
            };
        let hostname_prefix = match req
            .hostname_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(p) => validate_hostname_prefix(p)?,
            None => validate_hostname_prefix(&slugify_id(&req.title))
                .unwrap_or_else(|_| "node".to_string()),
        };
        let variables = req.variables.unwrap_or_else(|| {
            vec![
                BlueprintVariable {
                    name: "storage".into(),
                    label: "Target Storage".into(),
                    default_value: "local-nvme".into(),
                    description: "Storage pool for guest disks".into(),
                    secret: false,
                },
                BlueprintVariable {
                    name: "bridge".into(),
                    label: "Network Bridge".into(),
                    default_value: "vmbr0".into(),
                    description: "Primary network bridge".into(),
                    secret: false,
                },
            ]
        });
        Blueprint {
            id: generated_id,
            title: req.title.trim().to_string(),
            description: req.description.trim().to_string(),
            category: req
                .category
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Custom Workloads")
                .to_string(),
            kind,
            builtin: false,
            hostname_prefix,
            tags: req.tags.unwrap_or_default(),
            variables,
            tiers,
            captured_from: None,
            created_at: current_unix_secs(),
        }
    };

    let saved = state.blueprints.insert_custom(bp)?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": saved }),
    )))
}

async fn handle_delete_blueprint(
    State(state): State<BlueprintRouteState>,
    _req_session: RequireSession,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let removed = state.blueprints.delete_custom(&id)?;
    Ok(Json(serde_json::json!({
        "data": { "deleted": removed.id }
    })))
}

async fn build_stack_plan_for_request(
    state: &BlueprintRouteState,
    req_session: &RequireSession,
    path_id: Option<String>,
    req: &StackPlanRequest,
) -> Result<StackPlanResponse, AppError> {
    let bp_id = path_id.as_deref().or(req.blueprint_id.as_deref());
    let bp = resolve_blueprint_for_plan(state, req_session, bp_id, req.capture.as_ref()).await?;
    let (start_vmid, used_vmids, resources) =
        fetch_nextid_and_resources(state, req_session, req.start_vmid).await?;

    compute_stack_plan_pure(
        &state.cluster_id,
        &bp,
        req.count,
        start_vmid,
        &used_vmids,
        req.hostname_prefix.as_deref(),
        req.target_node.as_deref(),
        req.storage.as_deref(),
        req.bridge.as_deref(),
        req.cidr_start.as_deref(),
        req.gateway.as_deref(),
        &resources,
    )
}

async fn handle_stack_plan(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let req: StackPlanRequest = parse_json_body(&body, "stack plan")?;
    let plan = build_stack_plan_for_request(&state, &req_session, None, &req).await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": plan }),
    )))
}

async fn handle_stack_preview_by_id(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let req: StackPlanRequest = parse_json_body(&body, "stack preview")?;
    let plan = build_stack_plan_for_request(&state, &req_session, Some(id), &req).await?;
    Ok(Json(sanitize_json_value(
        serde_json::json!({ "data": plan }),
    )))
}

async fn execute_stack_deploy(
    state: &BlueprintRouteState,
    req_session: &RequireSession,
    path_id: Option<String>,
    req: StackPlanRequest,
) -> Result<Json<serde_json::Value>, AppError> {
    let plan = build_stack_plan_for_request(state, req_session, path_id, &req).await?;

    if !plan.node_candidates.is_empty()
        && !plan
            .node_candidates
            .iter()
            .any(|n| n.node == plan.target_node)
    {
        return Err(AppError::BadRequest(format!(
            "target_node '{}' does not exist in cluster '{}'",
            plan.target_node, state.cluster_id
        )));
    }

    let caps =
        state.capabilities.read().await.clone().unwrap_or_else(|| {
            PveCapabilities::from_version(PveVersion::parse("8.4.0", "8.4", ""))
        });
    let start_after = req.start_after_create.unwrap_or(false);
    let vlan_tag = req.vlan_tag;

    let mut created = Vec::with_capacity(plan.instances.len());
    let mut created_vmids = Vec::with_capacity(plan.instances.len());
    let mut created_upids = Vec::with_capacity(plan.instances.len());

    for inst in &plan.instances {
        let enc_node = encode_seg(&inst.target_node);
        let t = &inst.tier;
        let mut form: Vec<(String, String)> = vec![
            ("vmid".to_string(), inst.vmid.to_string()),
            ("cores".to_string(), t.cores.to_string()),
            ("memory".to_string(), t.memory_mib.to_string()),
            ("ostype".to_string(), t.ostype.clone()),
        ];
        if t.onboot {
            form.push(("onboot".to_string(), "1".to_string()));
        }
        if let Some(ref tags) = t.tags
            && !tags.trim().is_empty()
        {
            form.push(("tags".to_string(), tags.clone()));
        }
        if start_after {
            form.push(("start".to_string(), "1".to_string()));
        }

        let upstream_path = if inst.guest_type == "qemu" {
            form.push(("name".to_string(), inst.hostname.clone()));
            form.push(("sockets".to_string(), t.sockets.to_string()));
            form.push((
                "cpu".to_string(),
                t.cpu
                    .clone()
                    .unwrap_or_else(|| caps.vm_defaults.default_cpu_type.clone()),
            ));
            form.push((
                "scsihw".to_string(),
                t.scsihw
                    .clone()
                    .unwrap_or_else(|| caps.vm_defaults.default_scsi_hw.clone()),
            ));
            if let Some(ref bios) = t.bios {
                form.push(("bios".to_string(), bios.clone()));
            }
            if let Some(ref machine) = t.machine {
                form.push(("machine".to_string(), machine.clone()));
            }
            if let Some(ref agent) = t.agent {
                form.push(("agent".to_string(), agent.clone()));
            }
            if let Some(ref boot) = t.boot {
                form.push(("boot".to_string(), boot.clone()));
            }
            for (dk, dv) in &t.disks {
                form.push((
                    dk.clone(),
                    substitute_placeholders(dv, &inst.storage, &inst.bridge),
                ));
            }
            if t.disks.is_empty() {
                form.push((
                    "scsi0".to_string(),
                    format!("{}:{},discard=on,iothread=1", inst.storage, t.disk_gib),
                ));
            }
            for (nk, nv) in &t.nets {
                let mut resolved = substitute_placeholders(nv, &inst.storage, &inst.bridge);
                if let Some(vtag) = vlan_tag {
                    let mut ps = PropString::parse(&resolved);
                    ps.set("tag", vtag.to_string());
                    resolved = ps.to_string();
                }
                form.push((nk.clone(), resolved));
            }
            if let Some(ref ciuser) = t.ciuser {
                form.push(("ciuser".to_string(), ciuser.clone()));
            }
            if let Some(ref ip_cidr) = inst.ip_cidr {
                let mut ipcfg = format!("ip={ip_cidr}");
                if let Some(ref gw) = inst.gateway {
                    ipcfg.push_str(&format!(",gw={gw}"));
                }
                form.push(("ipconfig0".to_string(), ipcfg));
            } else if let Some(ref ip0) = t.ipconfig0 {
                form.push(("ipconfig0".to_string(), ip0.clone()));
            }
            if let Some(ref ns) = t.nameserver {
                form.push(("nameserver".to_string(), ns.clone()));
            }
            if let Some(ref sd) = t.searchdomain {
                form.push(("searchdomain".to_string(), sd.clone()));
            }
            if let Some(ref ssh) = t.sshkeys
                && !ssh.trim().is_empty()
            {
                form.push(("sshkeys".to_string(), encode_pve_sshkeys(ssh)));
            }
            format!("/api2/json/nodes/{enc_node}/qemu")
        } else {
            form.push(("hostname".to_string(), inst.hostname.clone()));
            form.push((
                "ostemplate".to_string(),
                t.ostemplate.clone().unwrap_or_else(|| {
                    "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst".into()
                }),
            ));
            form.push(("swap".to_string(), t.swap_mib.unwrap_or(512).to_string()));
            form.push((
                "unprivileged".to_string(),
                if t.unprivileged.unwrap_or(true) {
                    "1".to_string()
                } else {
                    "0".to_string()
                },
            ));
            if let Some(ref arch) = t.arch {
                form.push(("arch".to_string(), arch.clone()));
            }
            if let Some(ref feat) = t.features {
                form.push(("features".to_string(), feat.clone()));
            }
            let rootfs = t
                .disks
                .get("rootfs")
                .map(|r| substitute_placeholders(r, &inst.storage, &inst.bridge))
                .unwrap_or_else(|| format!("{}:{}", inst.storage, t.disk_gib));
            form.push(("rootfs".to_string(), rootfs));
            for (dk, dv) in &t.disks {
                if dk != "rootfs" {
                    form.push((
                        dk.clone(),
                        substitute_placeholders(dv, &inst.storage, &inst.bridge),
                    ));
                }
            }
            for (nk, nv) in &t.nets {
                let mut resolved = substitute_placeholders(nv, &inst.storage, &inst.bridge);
                let mut ps = PropString::parse(&resolved);
                if nk == "net0"
                    && let Some(ref ip_cidr) = inst.ip_cidr
                {
                    ps.set("ip", ip_cidr.clone());
                    if let Some(ref gw) = inst.gateway {
                        ps.set("gw", gw.clone());
                    }
                }
                if let Some(vtag) = vlan_tag {
                    ps.set("tag", vtag.to_string());
                }
                resolved = ps.to_string();
                form.push((nk.clone(), resolved));
            }
            if let Some(ref ns) = t.nameserver {
                form.push(("nameserver".to_string(), ns.clone()));
            }
            if let Some(ref sd) = t.searchdomain {
                form.push(("searchdomain".to_string(), sd.clone()));
            }
            format!("/api2/json/nodes/{enc_node}/lxc")
        };

        let upid_val: serde_json::Value = match state
            .pve
            .post_form_json(&upstream_path, &form, &req_session.upstream_auth)
            .await
        {
            Ok(v) => v,
            Err(err) => {
                state.collector.notify_wake();
                let created_str = if created_vmids.is_empty() {
                    "none".to_string()
                } else {
                    created_vmids
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                return Err(AppError::BadRequest(format!(
                    "Stack deployment failed at instance #{} ({} / VMID {}): {} (already created VMIDs: {})",
                    inst.index,
                    inst.hostname,
                    inst.vmid,
                    sanitize_secrets(&err.to_string()),
                    created_str
                )));
            }
        };

        let upid_str = upid_val.as_str().unwrap_or("").to_string();
        created_vmids.push(inst.vmid);
        if !upid_str.is_empty() {
            created_upids.push(upid_str.clone());
        }
        created.push(serde_json::json!({
            "index": inst.index,
            "vmid": inst.vmid,
            "hostname": inst.hostname,
            "guest_type": inst.guest_type,
            "node": inst.target_node,
            "role": inst.role,
            "ip_cidr": inst.ip_cidr,
            "upid": upid_str
        }));
    }

    state.collector.notify_wake();
    Ok(Json(sanitize_json_value(serde_json::json!({
        "data": {
            "cluster_id": state.cluster_id,
            "blueprint_id": plan.blueprint_id,
            "blueprint_title": plan.blueprint_title,
            "count": created.len(),
            "vmids": created_vmids,
            "upids": created_upids,
            "created": created,
            "aggregate": plan.aggregate
        }
    }))))
}

async fn handle_deploy_by_id(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let req: StackPlanRequest = parse_json_body(&body, "stack deploy")?;
    execute_stack_deploy(&state, &req_session, Some(id), req).await
}

async fn handle_stack_deploy_body(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let req: StackPlanRequest = parse_json_body(&body, "stack deploy")?;
    execute_stack_deploy(&state, &req_session, None, req).await
}

async fn handle_export_guest_get(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    Path((node, guest_type, vmid)): Path<(String, String, u32)>,
    Query(query): Query<ExportQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    validate_segment(&node, "node")?;
    let gtype = validate_guest_type(&guest_type)?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(&node);
    let raw_cfg: serde_json::Value = state
        .pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config"),
            &req_session.upstream_auth,
        )
        .await?;
    let reveal = query.reveal_secrets.or(query.show_secrets).unwrap_or(false);
    let spec = export_spec_from_live_guest(&node, gtype, vmid, &raw_cfg, None);
    let bundle = generate_iac_bundle(&spec, reveal);
    Ok(Json(serde_json::json!({ "data": bundle })))
}

async fn handle_export_blueprint_get(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    Path(id): Path<String>,
    Query(query): Query<ExportQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let reveal = query.reveal_secrets.or(query.show_secrets).unwrap_or(false);
    let plan_req = StackPlanRequest {
        blueprint_id: Some(id.clone()),
        count: query.count,
        start_vmid: query.start_vmid,
        target_node: query.target_node,
        storage: query.storage,
        bridge: query.bridge,
        cidr_start: query.cidr_start,
        gateway: query.gateway,
        ..Default::default()
    };
    let plan = build_stack_plan_for_request(&state, &req_session, Some(id), &plan_req).await?;
    let spec = export_spec_from_stack_plan(&plan, None);
    let bundle = generate_iac_bundle(&spec, reveal);
    Ok(Json(serde_json::json!({ "data": bundle })))
}

async fn handle_export_post(
    State(state): State<BlueprintRouteState>,
    req_session: RequireSession,
    body: Bytes,
) -> Result<Json<serde_json::Value>, AppError> {
    let req: ExportPostRequest = parse_json_body(&body, "IaC export")?;
    let reveal = req.reveal_secrets.or(req.show_secrets).unwrap_or(false);
    let source = if req.source.trim().is_empty() {
        if req.blueprint_id.is_some() {
            "blueprint"
        } else if req.inline_config.is_some() {
            "inline"
        } else {
            "guest"
        }
    } else {
        req.source.trim()
    };

    let spec = match source {
        "guest" => {
            let gtype = validate_guest_type(req.guest_type.as_deref().unwrap_or(""))?;
            let vmid = req
                .vmid
                .ok_or_else(|| AppError::BadRequest("vmid is required for guest export".into()))?;
            validate_vmid(vmid)?;
            let node =
                resolve_guest_node(&state, &req_session, gtype, vmid, req.node.as_deref()).await?;
            let enc_node = encode_seg(&node);
            let raw_cfg: serde_json::Value = state
                .pve
                .get_json(
                    &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config"),
                    &req_session.upstream_auth,
                )
                .await?;
            export_spec_from_live_guest(&node, gtype, vmid, &raw_cfg, req.secret_overrides.as_ref())
        }
        "blueprint" => {
            let bp_id = req.blueprint_id.clone().ok_or_else(|| {
                AppError::BadRequest("blueprint_id is required for blueprint export".into())
            })?;
            let plan_req = StackPlanRequest {
                blueprint_id: Some(bp_id.clone()),
                count: req.count,
                start_vmid: req.start_vmid,
                target_node: req.target_node.clone(),
                storage: req.storage.clone(),
                bridge: req.bridge.clone(),
                cidr_start: req.cidr_start.clone(),
                gateway: req.gateway.clone(),
                ..Default::default()
            };
            let plan =
                build_stack_plan_for_request(&state, &req_session, Some(bp_id), &plan_req).await?;
            export_spec_from_stack_plan(&plan, req.secret_overrides.as_ref())
        }
        "inline" => {
            let gtype = validate_guest_type(req.guest_type.as_deref().unwrap_or("qemu"))?;
            let vmid = req.vmid.unwrap_or(100);
            validate_vmid(vmid)?;
            let node = req.node.as_deref().unwrap_or("pve-01");
            validate_segment(node, "node")?;
            let cfg = req.inline_config.unwrap_or_else(|| serde_json::json!({}));
            export_spec_from_live_guest(node, gtype, vmid, &cfg, req.secret_overrides.as_ref())
        }
        other => {
            return Err(AppError::BadRequest(format!(
                "unsupported export source '{other}'; expected 'guest', 'blueprint', or 'inline'"
            )));
        }
    };

    let bundle = generate_iac_bundle(&spec, reveal);
    Ok(Json(serde_json::json!({ "data": bundle })))
}

/// Stage M1 MCP helper: exports a live guest as IaC with `reveal_secrets` hard-forced to `false`.
pub(crate) async fn export_live_guest_iac_redacted(
    pve: &PveClient,
    auth: &crate::pve::client::UpstreamAuth,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Result<serde_json::Value, AppError> {
    let gtype = validate_guest_type(guest_type)?;
    validate_segment(node, "node")?;
    validate_vmid(vmid)?;
    let enc_node = encode_seg(node);
    let raw_cfg: serde_json::Value = pve
        .get_json(
            &format!("/api2/json/nodes/{enc_node}/{gtype}/{vmid}/config"),
            auth,
        )
        .await?;
    let spec = export_spec_from_live_guest(node, gtype, vmid, &raw_cfg, None);
    let bundle = generate_iac_bundle(&spec, false);
    serde_json::to_value(bundle)
        .map_err(|e| AppError::Internal(format!("failed to serialize IaC bundle: {e}")))
}

// =============================================================================
// 9. Rust Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cluster_resources() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({
                "type": "node", "node": "pve-01", "status": "online",
                "maxcpu": 32, "maxmem": 44 * GIB_BYTES
            }),
            serde_json::json!({
                "type": "node", "node": "pve-02", "status": "online",
                "maxcpu": 32, "maxmem": 128 * GIB_BYTES
            }),
            serde_json::json!({
                "type": "qemu", "node": "pve-01", "vmid": 100, "status": "running",
                "maxcpu": 4, "maxmem": 8 * GIB_BYTES
            }),
            serde_json::json!({
                "type": "qemu", "node": "pve-01", "vmid": 101, "status": "running",
                "maxcpu": 8, "maxmem": 32 * GIB_BYTES
            }),
            serde_json::json!({
                "type": "storage", "node": "pve-01", "storage": "local-nvme", "shared": 0,
                "disk": 710 * GIB_BYTES, "maxdisk": 2048 * GIB_BYTES
            }),
            serde_json::json!({
                "type": "storage", "node": "pve-02", "storage": "local-nvme", "shared": 0,
                "disk": 500 * GIB_BYTES, "maxdisk": 2048 * GIB_BYTES
            }),
        ]
    }

    #[test]
    fn seeded_builtins_and_json_persistence_protect_builtins_and_scrub_secrets() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("pve_panel_bp_test_{nanos}.json"));

        let store = BlueprintStore::from_optional_file(Some(path.clone()));
        let list = store.list();
        assert_eq!(store.builtin_count(), 4);
        assert_eq!(list.len(), 4);
        assert!(list.iter().any(|b| b.id == "builtin-ubuntu-docker"));
        assert!(list.iter().any(|b| b.id == "builtin-alpine-lxc"));
        assert!(list.iter().any(|b| b.id == "builtin-k3s-stack"));
        assert!(list.iter().any(|b| b.id == "builtin-win11-workstation"));

        // Built-ins protected from deletion
        let del_err = store.delete_custom("builtin-k3s-stack").unwrap_err();
        assert_eq!(del_err.status_code(), axum::http::StatusCode::BAD_REQUEST);

        // Capture a guest with a plaintext cipassword -> never persisted to disk
        let raw_cfg = serde_json::json!({
            "name": "app-vm",
            "cores": 4,
            "memory": 4096,
            "ostype": "l26",
            "scsi0": "local-nvme:vm-100-disk-0,discard=on,size=64G",
            "ide2": "local-nvme:vm-100-cloudinit,media=cdrom",
            "net0": "virtio=BC:24:11:10:01:00,bridge=vmbr0,firewall=1",
            "ciuser": "ubuntu",
            "cipassword": "UltraSecretNeverPersist!"
        });
        let captured = capture_guest_config_to_blueprint(
            "custom-app".into(),
            "Captured App".into(),
            "Captured desc".into(),
            "Captured Workloads".into(),
            None,
            None,
            "prod-dc1",
            "pve-01",
            "qemu",
            100,
            &raw_cfg,
        )
        .unwrap();
        store.insert_custom(captured).unwrap();

        let disk_text = std::fs::read_to_string(&path).unwrap();
        assert!(!disk_text.contains("UltraSecretNeverPersist!"));
        assert!(disk_text.contains("custom-app"));

        // Reload in new store instance
        let reloaded = BlueprintStore::from_optional_file(Some(path.clone()));
        assert_eq!(reloaded.list().len(), 5);
        assert!(reloaded.get("custom-app").is_some());

        reloaded.delete_custom("custom-app").unwrap();
        assert_eq!(reloaded.list().len(), 4);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn stack_allocation_skips_used_vmids_and_steps_hostnames_and_cidrs() {
        let store = BlueprintStore::in_memory();
        let k3s = store.get("builtin-k3s-stack").unwrap();
        let used: HashSet<u32> = [100, 101, 102, 103, 105, 9000].into_iter().collect();

        let plan = compute_stack_plan_pure(
            "prod-dc1",
            &k3s,
            Some(3),
            104,
            &used,
            None,
            None,
            Some("local-nvme"),
            Some("vmbr0"),
            Some("192.168.10.210/24"),
            Some("192.168.10.1"),
            &sample_cluster_resources(),
        )
        .unwrap();

        assert_eq!(plan.instances.len(), 3);
        // 105 is used -> must skip 105 and allocate 104, 106, 107!
        let vmids: Vec<u32> = plan.instances.iter().map(|i| i.vmid).collect();
        assert_eq!(vmids, vec![104, 106, 107]);

        let hostnames: Vec<&str> = plan.instances.iter().map(|i| i.hostname.as_str()).collect();
        assert_eq!(hostnames, vec!["k3s-node-1", "k3s-node-2", "k3s-node-3"]);

        let ips: Vec<&str> = plan
            .instances
            .iter()
            .map(|i| i.ip_cidr.as_deref().unwrap())
            .collect();
        assert_eq!(
            ips,
            vec![
                "192.168.10.210/24",
                "192.168.10.211/24",
                "192.168.10.212/24"
            ]
        );

        // 1 server (4 cores, 4096 MiB, 40 GiB) + 2 agents (2*2 cores, 2*4096 MiB, 2*32 GiB)
        assert_eq!(plan.aggregate.total_cores, 8);
        assert_eq!(plan.aggregate.total_memory_mib, 12288);
        assert_eq!(plan.aggregate.total_disk_gib, 104);
        assert_eq!(plan.best_fit_node.as_deref(), Some("pve-02"));

        // Subnet overflow & gateway collision must error cleanly (400)
        assert!(allocate_sequential_cidrs("192.168.10.254/24", 2, None).is_err());
        assert!(allocate_sequential_cidrs("192.168.10.1/24", 2, Some("192.168.10.1")).is_err());
    }

    #[test]
    fn iac_exporter_syntax_and_secret_redaction_across_4_formats() {
        // 1. QEMU with explicit cipassword -> redacted by default, revealed only on flag, never leaks PVE token
        let qemu_cfg = serde_json::json!({
            "name": "k8s-cp-01",
            "ostype": "l26",
            "bios": "ovmf",
            "machine": "q35",
            "cores": 4,
            "sockets": 1,
            "memory": 8192,
            "cpu": "x86-64-v2-AES",
            "scsihw": "virtio-scsi-single",
            "scsi0": "local-nvme:vm-100-disk-0,discard=on,iothread=1,size=64G",
            "ide2": "local-nvme:vm-100-cloudinit,media=cdrom",
            "efidisk0": "local-nvme:vm-100-efi,efitype=4m,pre-enrolled-keys=1",
            "tpmstate0": "local-nvme:vm-100-tpm,version=v2.0",
            "net0": "virtio=BC:24:11:10:01:00,bridge=vmbr0,tag=20,firewall=1",
            "ciuser": "ubuntu",
            "cipassword": "SuperSecretCiPass!99",
            "ipconfig0": "ip=192.168.10.100/24,gw=192.168.10.1",
            "nameserver": "1.1.1.1 8.8.8.8",
            "searchdomain": "prod.local",
            "sshkeys": "ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAITest%20ops@prod"
        });
        let spec = export_spec_from_live_guest("pve-01", "qemu", 100, &qemu_cfg, None);

        let redacted = generate_iac_bundle(&spec, false);
        assert!(redacted.has_secrets);
        assert!(!redacted.secrets_revealed);

        // CLI checks
        assert!(redacted.formats.cli.contains("qm create 100"));
        assert!(redacted.formats.cli.contains("--scsi0"));
        assert!(redacted.formats.cli.contains("--ide2"));
        assert!(redacted.formats.cli.contains("--net0"));
        assert!(redacted.formats.cli.contains("--efidisk0"));
        assert!(redacted.formats.cli.contains("--tpmstate0"));
        assert!(
            redacted
                .formats
                .cli
                .contains("--cipassword '<REDACTED_PASSWORD>'")
        );
        assert!(!redacted.formats.cli.contains("SuperSecretCiPass!99"));

        // Terraform checks
        assert!(redacted.formats.terraform.contains("bpg/proxmox"));
        assert!(
            redacted
                .formats
                .terraform
                .contains("proxmox_virtual_environment_vm")
        );
        assert!(redacted.formats.terraform.contains("var.pve_api_token"));
        assert!(redacted.formats.terraform.contains("<REDACTED_PASSWORD>"));
        assert!(!redacted.formats.terraform.contains("SuperSecretCiPass!99"));

        // Ansible checks
        assert!(
            redacted
                .formats
                .ansible
                .contains("community.general.proxmox_kvm")
        );
        assert!(redacted.formats.ansible.contains("<REDACTED_PASSWORD>"));
        assert!(!redacted.formats.ansible.contains("SuperSecretCiPass!99"));

        // Cloud-Init checks
        assert!(redacted.formats.cloud_init.contains("#cloud-config"));
        assert!(redacted.formats.cloud_init.contains("network:"));
        assert!(redacted.formats.cloud_init.contains("192.168.10.100/24"));
        assert!(redacted.formats.cloud_init.contains("<REDACTED_PASSWORD>"));
        assert!(!redacted.formats.cloud_init.contains("SuperSecretCiPass!99"));

        // Explicit reveal_secrets=true includes real cipassword
        let revealed = generate_iac_bundle(&spec, true);
        assert!(revealed.secrets_revealed);
        assert!(revealed.formats.cli.contains("SuperSecretCiPass!99"));
        assert!(revealed.formats.terraform.contains("SuperSecretCiPass!99"));
        assert!(revealed.formats.ansible.contains("SuperSecretCiPass!99"));
        assert!(revealed.formats.cloud_init.contains("SuperSecretCiPass!99"));

        // PVE API tokens / tickets NEVER leak even with reveal_secrets=true
        let leaky_cfg = serde_json::json!({
            "name": "bad-token-vm",
            "cipassword": "PVEAPIToken=root@pam!panel=deadbeef-secret"
        });
        let leaky_spec = export_spec_from_live_guest("pve-01", "qemu", 109, &leaky_cfg, None);
        let leaky_out = generate_iac_bundle(&leaky_spec, true);
        assert!(!leaky_out.formats.cli.contains("deadbeef-secret"));
        assert!(!leaky_out.formats.terraform.contains("deadbeef-secret"));

        // 2. LXC container checks
        let lxc_cfg = serde_json::json!({
            "hostname": "edge-proxy",
            "ostype": "debian",
            "ostemplate": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
            "cores": 2,
            "memory": 2048,
            "swap": 512,
            "unprivileged": 1,
            "rootfs": "local-nvme:subvol-200-disk-0,size=16G",
            "net0": "name=eth0,bridge=vmbr0,ip=192.168.10.50/24,gw=192.168.10.1,firewall=1"
        });
        let lxc_spec = export_spec_from_live_guest("pve-01", "lxc", 200, &lxc_cfg, None);
        let lxc_out = generate_iac_bundle(&lxc_spec, false);
        assert!(lxc_out.formats.cli.contains("pct create 200"));
        assert!(lxc_out.formats.cli.contains("--rootfs"));
        assert!(
            lxc_out
                .formats
                .terraform
                .contains("proxmox_virtual_environment_container")
        );
        assert!(
            lxc_out
                .formats
                .ansible
                .contains("community.general.proxmox:")
        );
        assert!(lxc_out.formats.cloud_init.contains("#cloud-config"));
        assert!(lxc_out.formats.cloud_init.contains("192.168.10.50/24"));

        // 3. 3-Node K3s stack export includes all 3 instances
        let store = BlueprintStore::in_memory();
        let k3s = store.get("builtin-k3s-stack").unwrap();
        let plan = compute_stack_plan_pure(
            "prod-dc1",
            &k3s,
            Some(3),
            104,
            &HashSet::new(),
            None,
            Some("pve-02"),
            None,
            None,
            Some("10.20.0.10/24"),
            Some("10.20.0.1"),
            &sample_cluster_resources(),
        )
        .unwrap();
        let k3s_bundle = generate_iac_bundle(&export_spec_from_stack_plan(&plan, None), false);
        assert_eq!(k3s_bundle.instance_count, 3);
        assert!(k3s_bundle.formats.cli.contains("qm create 104"));
        assert!(k3s_bundle.formats.cli.contains("qm create 105"));
        assert!(k3s_bundle.formats.cli.contains("qm create 106"));
        assert!(k3s_bundle.formats.terraform.contains("k3s_node_1_104"));
        assert!(k3s_bundle.formats.terraform.contains("k3s_node_3_106"));
        assert!(k3s_bundle.formats.ansible.contains("k3s-node-1"));
        assert!(k3s_bundle.formats.ansible.contains("k3s-node-3"));
        assert!(k3s_bundle.formats.cloud_init.contains("10.20.0.12/24"));
    }
}
