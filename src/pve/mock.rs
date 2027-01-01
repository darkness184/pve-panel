use crate::config::{
    ApiTokenConfig, ClusterProfileConfig, DEFAULT_PORT, DEFAULT_PVE_PORT, DEFAULT_SSH_PORT,
};
use crate::pve::propstring::PropString;
use crate::pve::{decode_base64, encode_base64};
use axum::body::{Body, Bytes};
use axum::extract::DefaultBodyLimit;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Form, Json, Router};
use futures_util::{SinkExt, StreamExt};
use percent_encoding::percent_decode_str;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

pub const DEFAULT_MOCK_USER: &str = "root@pam";
pub const DEFAULT_MOCK_PASSWORD: &str = "proxmox";
pub const DEFAULT_MOCK_TFA_USER: &str = "ops@pve";
pub const DEFAULT_MOCK_TFA_PASSWORD: &str = "ops2fa";
pub const DEFAULT_MOCK_TFA_CODE: &str = "123456";
pub const DEFAULT_MOCK_RECOVERY_CODE: &str = "recovery-0001";
pub const DEFAULT_MOCK_TOKEN: &str = "root@pam!panel=00000000-0000-0000-0000-000000000000";
pub const MOCK_EDGE_VN_TOKEN: &str = "root@pam!edge-vn=22222222-2222-2222-2222-222222222222";
pub const MOCK_HOMELAB_GPU_TOKEN: &str =
    "root@pam!homelab-gpu=33333333-3333-3333-3333-333333333333";

#[derive(Debug, Clone)]
pub struct MockUser {
    pub userid: String,
    pub password: String,
    pub realm: String,
    pub enable: u8,
    pub expire: u64,
    pub firstname: String,
    pub lastname: String,
    pub email: String,
    pub comment: String,
    pub groups: Vec<String>,
    pub tfa_code: Option<String>,
    pub recovery_code: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MockTicket {
    pub username: String,
    pub ticket: String,
    pub csrf_token: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct MockTfaPending {
    pub username: String,
    pub tfa_ticket: String,
    pub csrf_token: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockNodeInfo {
    pub node: String,
    pub status: String,
    pub ip: String,
    pub maxcpu: u32,
    pub maxmem: u64,
    pub maxdisk: u64,
    pub disk: u64,
    pub base_cpu: f64,
    pub base_mem_ratio: f64,
    pub uptime_base: u64,
    pub pveversion: String,
    pub kversion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockSnapshot {
    pub name: String,
    pub snaptime: u64,
    pub description: String,
    pub vmstate: u8,
    pub parent: Option<String>,
    pub saved_config: BTreeMap<String, serde_json::Value>,
    pub saved_maxcpu: u32,
    pub saved_maxmem: u64,
    pub saved_maxdisk: u64,
    pub saved_tags: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockGuest {
    pub vmid: u32,
    pub guest_type: String, // "qemu" or "lxc"
    pub node: String,
    pub name: String,
    pub status: String,
    pub template: u8,
    pub maxcpu: u32,
    pub maxmem: u64,
    pub maxdisk: u64,
    pub base_cpu: f64,
    pub base_mem_ratio: f64,
    pub uptime_base: u64,
    pub tags: String,
    pub pool: Option<String>,
    pub config: BTreeMap<String, serde_json::Value>,
    pub pending: BTreeMap<String, serde_json::Value>,
    pub pending_delete: BTreeSet<String>,
    pub snapshots: Vec<MockSnapshot>,
    pub current_snapshot_parent: Option<String>,
    #[serde(default = "default_agent_running")]
    pub agent_running: bool,
}

fn default_agent_running() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockStorage {
    pub storage: String,
    pub node: String,
    pub storage_type: String,
    pub content: String,
    pub status: String,
    pub shared: u8,
    pub total: u64,
    pub used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockFileEntry {
    pub path: String,
    pub parent: String,
    pub name: String,
    pub entry_type: String, // "d" or "f"
    pub size: u64,
    pub mtime: u64,
    pub content_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockBackupPayload {
    pub guest_type: String,
    pub vmid: u32,
    pub name: String,
    pub maxcpu: u32,
    pub maxmem: u64,
    pub maxdisk: u64,
    pub tags: String,
    pub config: BTreeMap<String, serde_json::Value>,
    pub files: Vec<MockFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockStorageVolume {
    pub storage: String,
    /// `None` for shared storages (visible across all nodes), `Some(node)` for node-local storage.
    pub node: Option<String>,
    pub volid: String,
    pub content: String,
    pub format: String,
    pub size: u64,
    pub ctime: u64,
    pub vmid: Option<u32>,
    pub notes: Option<String>,
    pub protected: u8,
    pub sha1: Option<String>,
    pub verification: Option<serde_json::Value>,
    pub backup_payload: Option<MockBackupPayload>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct MockUploadRecord {
    pub received_by_node: String,
    pub path_node: String,
    pub storage: String,
    pub volid: String,
    pub filename: String,
    pub content: String,
    pub bytes_received: u64,
    pub sha1: String,
    pub content_type_header: String,
    pub content_length_header: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockTask {
    pub upid: String,
    pub node: String,
    pub pid: u32,
    pub pstart: u64,
    pub starttime: u64,
    pub endtime: Option<u64>,
    pub task_type: String,
    pub id: String,
    pub user: String,
    pub status: String,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MockVersionConfig {
    pub version: String,
    pub release: String,
    pub repoid: String,
    pub has_sdn: bool,
    pub has_ceph: bool,
    pub has_ha: bool,
    pub has_notifications: bool,
}

impl Default for MockVersionConfig {
    fn default() -> Self {
        Self {
            version: "8.4.1".to_string(),
            release: "8.4".to_string(),
            repoid: "2a5fa54a8503f96d".to_string(),
            has_sdn: true,
            has_ceph: true,
            has_ha: true,
            has_notifications: true,
        }
    }
}

#[derive(Debug, Clone)]
pub enum MockConsoleKind {
    NodeShell {
        node: String,
    },
    LxcTerm {
        node: String,
        vmid: u32,
        hostname: String,
    },
    QemuTerm {
        node: String,
        vmid: u32,
        name: String,
    },
    QemuVnc {
        node: String,
        vmid: u32,
        name: String,
    },
}

impl MockConsoleKind {
    fn is_termproxy(&self) -> bool {
        !matches!(self, Self::QemuVnc { .. })
    }

    fn matches_target(&self, expected_kind: &str, node: &str, vmid: Option<u32>) -> bool {
        match self {
            Self::NodeShell { node: n } => expected_kind == "node" && n == node && vmid.is_none(),
            Self::LxcTerm {
                node: n, vmid: id, ..
            } => expected_kind == "lxc" && n == node && vmid == Some(*id),
            Self::QemuTerm {
                node: n, vmid: id, ..
            }
            | Self::QemuVnc {
                node: n, vmid: id, ..
            } => expected_kind == "qemu" && n == node && vmid == Some(*id),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MockConsoleTicket {
    pub port: u16,
    pub ticket: String,
    pub user: String,
    pub kind: MockConsoleKind,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockNodeConfig {
    pub description: String,
    pub wakeonlan: String,
    pub acme: String,
    pub acmedomain0: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockService {
    pub service: String,
    pub name: String,
    pub desc: String,
    pub state: String,
    pub unit_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockJournalEntry {
    pub service: String,
    pub timestamp: u64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockDnsConfig {
    pub search: String,
    pub dns1: String,
    pub dns2: String,
    pub dns3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MockNetIface {
    pub iface: String,
    pub iface_type: String, // "eth" | "bridge" | "bond" | "vlan"
    pub active: u8,
    pub autostart: u8,
    pub method: String, // "static" | "manual" | "dhcp"
    pub cidr: Option<String>,
    pub address: Option<String>,
    pub gateway: Option<String>,
    pub cidr6: Option<String>,
    pub gateway6: Option<String>,
    pub mtu: Option<u32>,
    pub bridge_ports: Option<String>,
    pub bridge_vlan_aware: Option<u8>,
    pub bridge_vids: Option<String>,
    pub slaves: Option<String>,
    pub bond_mode: Option<String>,
    pub bond_primary: Option<String>,
    pub bond_xmit_hash_policy: Option<String>,
    pub vlan_id: Option<u16>,
    pub vlan_raw_device: Option<String>,
    pub comments: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MockNodeNetworkState {
    pub active: Vec<MockNetIface>,
    pub pending: Option<Vec<MockNetIface>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockPhysicalDisk {
    pub devpath: String,
    pub model: String,
    pub serial: String,
    pub vendor: String,
    pub size: u64,
    pub disk_type: String, // "nvme" | "ssd" | "hdd"
    pub used: String,      // "unused" | "LVM" | "LVM-Thin" | "ZFS" | "Ceph OSD" | "ext4" | "xfs"
    pub gpt: u8,
    pub health: String,
    pub wearout: u8,
    pub rpm: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockLvmVg {
    pub name: String,
    pub size: u64,
    pub free: u64,
    pub lvcount: u32,
    pub device: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockLvmThin {
    pub lv: String,
    pub vg: String,
    pub lv_size: u64,
    pub used: u64,
    pub metadata_size: u64,
    pub metadata_used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockDirectoryStorage {
    pub path: String,
    pub device: String,
    pub filesystem: String,
    pub unitfile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockZfsPool {
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    pub frag: u32,
    pub dedup: f64,
    pub health: String,
    pub raidlevel: String,
    pub compression: String,
    pub ashift: u32,
    pub devices: Vec<String>,
    pub scan: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockAptRepoEntry {
    pub types: Vec<String>,
    pub uris: Vec<String>,
    pub suites: Vec<String>,
    pub components: Vec<String>,
    pub enabled: bool,
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockAptRepoFile {
    pub path: String,
    pub file_type: String, // "list" | "sources"
    pub repositories: Vec<MockAptRepoEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockAptPackage {
    pub package: String,
    pub title: String,
    pub version: String,
    pub old_version: String,
    pub arch: String,
    pub section: String,
    pub priority: String,
    pub origin: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockAptState {
    pub suite: String,
    pub ceph_codename: String,
    pub files: Vec<MockAptRepoFile>,
    pub upgradable: Vec<MockAptPackage>,
    pub versions: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockCertInfo {
    pub filename: String,
    pub subject: String,
    pub issuer: String,
    pub fingerprint: String,
    pub notbefore: u64,
    pub notafter: u64,
    pub san: Vec<String>,
    pub public_key_type: String,
    pub public_key_bits: u32,
    pub custom: bool,
    pub acme: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockAcmeAccount {
    pub name: String,
    pub contact: String,
    pub directory: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockAcmePlugin {
    pub id: String,
    pub plugin_type: String,
    pub api: Option<String>,
    pub validation_delay: u32,
    pub disable: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockStoragePluginConfig {
    pub storage: String,
    pub storage_type: String,
    pub content: String,
    pub nodes: Option<String>,
    pub shared: u8,
    pub disable: u8,
    pub prune_backups: Option<String>,
    pub maxfiles: Option<u32>,
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockBackupJob {
    pub id: String,
    pub enabled: u8,
    pub schedule: String,
    pub storage: String,
    pub node: Option<String>,
    pub selection_mode: String, // "include" | "all" | "pool" | "exclude"
    pub vmid: Option<String>,
    pub pool: Option<String>,
    pub exclude: Option<String>,
    pub mode: String,
    pub compress: String,
    pub prune_backups: String,
    pub notes_template: Option<String>,
    pub notification_mode: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockReplicationJob {
    pub id: String,
    pub guest: u32,
    pub vmtype: String,
    pub source: String,
    pub target: String,
    pub schedule: String,
    pub rate: Option<f64>,
    pub comment: Option<String>,
    pub disable: u8,
    pub last_sync: u64,
    pub next_sync: u64,
    pub duration: f64,
    pub fail_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockHaResource {
    pub sid: String,
    pub state: String,
    pub group: Option<String>,
    pub max_restart: u32,
    pub max_relocate: u32,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockHaGroup {
    pub group: String,
    pub nodes: String,
    pub restricted: u8,
    pub nofailback: u8,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockHaRule {
    pub rule: String,
    pub rule_type: String, // "node-affinity" | "resource-affinity"
    pub resources: String,
    pub nodes: Option<String>,
    pub affinity: String, // "positive" | "negative"
    pub strict: u8,
    pub disable: u8,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockSdnZone {
    pub zone: String,
    pub zone_type: String, // "simple" | "vlan" | "qinq" | "vxlan" | "evpn"
    pub bridge: Option<String>,
    pub mtu: Option<u32>,
    pub nodes: Option<String>,
    pub ipam: Option<String>,
    pub peers: Option<String>,
    pub controller: Option<String>,
    pub vrf_vxlan: Option<u32>,
    pub tag: Option<u32>,
    pub state: String, // "ok" | "new" | "changed" | "deleted"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockSdnVnet {
    pub vnet: String,
    pub zone: String,
    pub tag: Option<u32>,
    pub vlanaware: u8,
    pub alias: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockSdnSubnet {
    pub subnet: String,
    pub cidr: String,
    pub vnet: String,
    pub zone: String,
    pub gateway: Option<String>,
    pub snat: u8,
    pub dhcp_range: Option<String>,
    pub dnszoneprefix: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockSdnController {
    pub controller: String,
    pub controller_type: String, // "evpn" | "bgp" | "isis" | "faucet"
    pub asn: Option<u32>,
    pub peers: Option<String>,
    pub node: Option<String>,
    pub ebgp: u8,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockSdnIpam {
    pub ipam: String,
    pub ipam_type: String, // "pve" | "netbox" | "phpipam"
    pub url: Option<String>,
    pub section: Option<u32>,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct MockSdnActiveSnapshot {
    pub zones: Vec<MockSdnZone>,
    pub vnets: Vec<MockSdnVnet>,
    pub subnets: Vec<MockSdnSubnet>,
    pub controllers: Vec<MockSdnController>,
    pub ipams: Vec<MockSdnIpam>,
}

#[derive(Debug, Clone)]
pub struct MockSdnState {
    pub zones: Vec<MockSdnZone>,
    pub vnets: Vec<MockSdnVnet>,
    pub subnets: Vec<MockSdnSubnet>,
    pub controllers: Vec<MockSdnController>,
    pub ipams: Vec<MockSdnIpam>,
    pub has_pending: bool,
    pub active_snapshot: MockSdnActiveSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockFirewallOptions {
    pub enable: u8,
    pub ebtables: u8,
    pub policy_in: String,
    pub policy_out: String,
    pub policy_forward: String,
    pub log_ratelimit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockFirewallRule {
    pub enable: u8,
    pub rule_type: String, // "in" | "out" | "group" | "forward"
    pub action: String,    // "ACCEPT" | "DROP" | "REJECT" | <security group>
    pub source: Option<String>,
    pub dest: Option<String>,
    pub proto: Option<String>,
    pub dport: Option<String>,
    pub sport: Option<String>,
    pub iface: Option<String>,
    pub macro_name: Option<String>,
    pub log: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockFirewallGroup {
    pub group: String,
    pub comment: Option<String>,
    pub rules: Vec<MockFirewallRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockFirewallAlias {
    pub name: String,
    pub cidr: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockFirewallIpsetEntry {
    pub cidr: String,
    pub nomatch: u8,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockFirewallIpset {
    pub name: String,
    pub comment: Option<String>,
    pub entries: Vec<MockFirewallIpsetEntry>,
}

#[derive(Debug, Clone)]
pub struct MockScopedFirewall {
    pub options: MockFirewallOptions,
    pub rules: Vec<MockFirewallRule>,
}

#[derive(Debug, Clone)]
pub struct MockFirewallState {
    pub cluster_options: MockFirewallOptions,
    pub cluster_rules: Vec<MockFirewallRule>,
    pub groups: Vec<MockFirewallGroup>,
    pub aliases: Vec<MockFirewallAlias>,
    pub ipsets: Vec<MockFirewallIpset>,
    pub node_firewalls: HashMap<String, MockScopedFirewall>,
    pub guest_firewalls: HashMap<String, MockScopedFirewall>,
}

#[derive(Debug, Clone)]
pub struct MockApiTokenMeta {
    pub userid: String,
    pub tokenid: String,
    pub comment: Option<String>,
    pub expire: u64,
    pub privsep: u8,
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockGroup {
    pub groupid: String,
    pub comment: String,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockRole {
    pub roleid: String,
    pub privs: Vec<String>,
    pub special: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockAclEntry {
    pub path: String,
    pub ugid: String,
    pub acl_type: String, // "user" | "group" | "token"
    pub roleid: String,
    pub propagate: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockRealm {
    pub realm: String,
    pub realm_type: String, // "pam" | "pve" | "ldap" | "ad" | "openid"
    pub comment: String,
    pub default: u8,
    pub tfa: Option<String>,
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockTfaEntry {
    pub id: String,
    pub userid: String,
    pub tfa_type: String, // "totp" | "recovery"
    pub description: String,
    pub created: u64,
    pub enable: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockNotificationEndpoint {
    pub name: String,
    pub kind: String, // "smtp" | "gotify" | "webhook"
    pub comment: Option<String>,
    pub disable: u8,
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockNotificationMatcher {
    pub name: String,
    pub comment: Option<String>,
    pub disable: u8,
    pub mode: String, // "all" | "any"
    pub target: Vec<String>,
    pub match_severity: Option<String>,
    pub match_field: Option<String>,
    pub invert_match: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockQgaExecRecord {
    pub exited: u8,
    pub exitcode: i64,
    pub out_data: String,
    pub err_data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockHardwareMapping {
    pub id: String,
    pub description: String,
    pub map: Vec<String>,
    pub mdev: u8,
    pub live_migration_capable: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockCephOsdEntry {
    pub id: u32,
    pub host: String,
    pub status: String, // "up" | "down"
    pub in_cluster: u8, // 1 | 0
    pub device_class: String,
    pub dev_path: String,
    pub total_space: u64,
    pub bytes_used: u64,
    pub commit_latency_ms: u32,
    pub apply_latency_ms: u32,
    pub last_scrub: Option<u64>,
    pub last_deep_scrub: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockCorosyncNode {
    pub name: String,
    pub nodeid: u32,
    pub quorum_votes: u32,
    pub ring0_addr: String,
    pub ring1_addr: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MockCorosyncState {
    pub cluster_name: String,
    pub config_version: u32,
    pub preferred_node: String,
    pub fingerprint: String,
    pub authkey: String,
    pub nodes: Vec<MockCorosyncNode>,
}

pub struct MockPveState {
    pub cluster_name: String,
    pub version: MockVersionConfig,
    pub started_at: Instant,
    pub users: RwLock<HashMap<String, MockUser>>,
    pub api_tokens: RwLock<HashMap<String, String>>, // "user@realm!tokenid=secret" -> userid
    pub tickets: RwLock<HashMap<String, MockTicket>>,
    pub tfa_pending: RwLock<HashMap<String, MockTfaPending>>,
    pub nodes: RwLock<Vec<MockNodeInfo>>,
    pub guests: RwLock<Vec<MockGuest>>,
    pub storages: RwLock<Vec<MockStorage>>,
    pub storage_volumes: RwLock<Vec<MockStorageVolume>>,
    pub upload_records: RwLock<Vec<MockUploadRecord>>,
    pub aborted_uploads: AtomicU64,
    pub tasks: RwLock<Vec<MockTask>>,
    pub pools: RwLock<Vec<serde_json::Value>>,
    pub next_console_port: AtomicU16,
    pub console_tickets: RwLock<HashMap<u16, MockConsoleTicket>>,
    pub vnc_recorded_keys: RwLock<HashMap<u32, Vec<(u32, bool)>>>,
    pub node_configs: RwLock<HashMap<String, MockNodeConfig>>,
    pub node_services: RwLock<HashMap<String, Vec<MockService>>>,
    pub node_journals: RwLock<HashMap<String, Vec<MockJournalEntry>>>,
    pub node_dns: RwLock<HashMap<String, MockDnsConfig>>,
    pub node_hosts: RwLock<HashMap<String, String>>,
    pub node_timezones: RwLock<HashMap<String, String>>,
    pub node_networks: RwLock<HashMap<String, MockNodeNetworkState>>,
    pub node_disks: RwLock<HashMap<String, Vec<MockPhysicalDisk>>>,
    pub node_lvm: RwLock<HashMap<String, Vec<MockLvmVg>>>,
    pub node_lvmthin: RwLock<HashMap<String, Vec<MockLvmThin>>>,
    pub node_directories: RwLock<HashMap<String, Vec<MockDirectoryStorage>>>,
    pub node_zfs: RwLock<HashMap<String, Vec<MockZfsPool>>>,
    pub node_apt: RwLock<HashMap<String, MockAptState>>,
    pub node_certs: RwLock<HashMap<String, Vec<MockCertInfo>>>,
    pub acme_accounts: RwLock<Vec<MockAcmeAccount>>,
    pub acme_plugins: RwLock<Vec<MockAcmePlugin>>,
    pub storage_configs: RwLock<Vec<MockStoragePluginConfig>>,
    pub backup_jobs: RwLock<Vec<MockBackupJob>>,
    pub replication_jobs: RwLock<Vec<MockReplicationJob>>,
    pub ha_resources: RwLock<Vec<MockHaResource>>,
    pub ha_groups: RwLock<Vec<MockHaGroup>>,
    pub ha_rules: RwLock<Vec<MockHaRule>>,
    pub ha_maintenance_nodes: RwLock<BTreeSet<String>>,
    pub sdn: RwLock<MockSdnState>,
    pub firewall: RwLock<MockFirewallState>,
    pub token_metas: RwLock<Vec<MockApiTokenMeta>>,
    pub groups: RwLock<Vec<MockGroup>>,
    pub roles: RwLock<Vec<MockRole>>,
    pub acls: RwLock<Vec<MockAclEntry>>,
    pub realms: RwLock<Vec<MockRealm>>,
    pub tfa_entries: RwLock<Vec<MockTfaEntry>>,
    pub notification_endpoints: RwLock<Vec<MockNotificationEndpoint>>,
    pub notification_matchers: RwLock<Vec<MockNotificationMatcher>>,
    pub ceph_pools: RwLock<Vec<serde_json::Value>>,
    pub ceph_osd_in: RwLock<HashMap<u32, u8>>,
    pub ceph_osds: RwLock<Vec<MockCephOsdEntry>>,
    pub next_qga_pid: AtomicU64,
    pub qga_execs: RwLock<HashMap<(u32, u64), MockQgaExecRecord>>,
    pub qga_last_fstrim: RwLock<HashMap<u32, u64>>,
    pub qga_password_resets: RwLock<HashMap<u32, Vec<serde_json::Value>>>,
    pub pci_mappings: RwLock<Vec<MockHardwareMapping>>,
    pub usb_mappings: RwLock<Vec<MockHardwareMapping>>,
    pub corosync: RwLock<MockCorosyncState>,
}

impl MockPveState {
    pub fn new_default(extra_token: Option<(&str, &str)>) -> Arc<Self> {
        Self::new_with_version(MockVersionConfig::default(), extra_token)
    }

    /// Seeds the independent "Vietnam Edge Cluster" (`edge-vn`) with 2 nodes
    /// (`edge-sgn-01`, `edge-han-02`), distinct guests, storages, SDN, HA, firewall, and
    /// an isolated API token (`MOCK_EDGE_VN_TOKEN` only — rejects other clusters' tokens).
    pub fn new_edge_vn() -> Arc<Self> {
        let now_unix = current_unix_secs();
        let version = MockVersionConfig {
            version: "8.3.2".to_string(),
            release: "8.3".to_string(),
            repoid: "e19d4c2b90a12f10".to_string(),
            has_sdn: true,
            has_ceph: false,
            has_ha: true,
            has_notifications: true,
        };
        let nodes = vec![
            MockNodeInfo {
                node: "edge-sgn-01".to_string(),
                status: "online".to_string(),
                ip: "10.84.1.11".to_string(),
                maxcpu: 24,
                maxmem: 64 * GIB,
                maxdisk: 1500 * GIB,
                disk: 480 * GIB,
                base_cpu: 0.31,
                base_mem_ratio: 0.54,
                uptime_base: 29 * 86_400 + 7_410,
                pveversion: format!("pve-manager/{}/{}", version.version, version.repoid),
                kversion: "Linux 6.8.12-5-pve #1 SMP PREEMPT_DYNAMIC".to_string(),
            },
            MockNodeInfo {
                node: "edge-han-02".to_string(),
                status: "online".to_string(),
                ip: "10.84.2.12".to_string(),
                maxcpu: 24,
                maxmem: 64 * GIB,
                maxdisk: 1500 * GIB,
                disk: 420 * GIB,
                base_cpu: 0.27,
                base_mem_ratio: 0.48,
                uptime_base: 31 * 86_400 + 2_190,
                pveversion: format!("pve-manager/{}/{}", version.version, version.repoid),
                kversion: "Linux 6.8.12-5-pve #1 SMP PREEMPT_DYNAMIC".to_string(),
            },
        ];

        let guests = vec![
            MockGuest {
                vmid: 301,
                guest_type: "qemu".into(),
                node: "edge-sgn-01".into(),
                name: "sgn-api-gw".into(),
                status: "running".into(),
                template: 0,
                maxcpu: 4,
                maxmem: 12 * GIB,
                maxdisk: 80 * GIB,
                base_cpu: 0.34,
                base_mem_ratio: 0.62,
                uptime_base: 14 * 86_400 + 3_200,
                tags: "edge;prod;vn".into(),
                pool: Some("vn-edge".into()),
                config: BTreeMap::from([
                    ("name".into(), serde_json::json!("sgn-api-gw")),
                    ("cores".into(), serde_json::json!(4)),
                    ("sockets".into(), serde_json::json!(1)),
                    ("memory".into(), serde_json::json!(12288)),
                    ("cpu".into(), serde_json::json!("x86-64-v2-AES")),
                    ("ostype".into(), serde_json::json!("l26")),
                    ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                    (
                        "scsi0".into(),
                        serde_json::json!("edge-zfs:vm-301-disk-0,size=80G,discard=on,iothread=1"),
                    ),
                    (
                        "net0".into(),
                        serde_json::json!("virtio=BC:24:11:84:01:01,bridge=vmbr0,firewall=1"),
                    ),
                    ("agent".into(), serde_json::json!("1")),
                    ("onboot".into(), serde_json::json!(1)),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: true,
            },
            MockGuest {
                vmid: 302,
                guest_type: "qemu".into(),
                node: "edge-han-02".into(),
                name: "han-timeseries-db".into(),
                status: "running".into(),
                template: 0,
                maxcpu: 8,
                maxmem: 24 * GIB,
                maxdisk: 300 * GIB,
                base_cpu: 0.46,
                base_mem_ratio: 0.71,
                uptime_base: 21 * 86_400 + 910,
                tags: "edge;db;vn".into(),
                pool: Some("vn-edge".into()),
                config: BTreeMap::from([
                    ("name".into(), serde_json::json!("han-timeseries-db")),
                    ("cores".into(), serde_json::json!(8)),
                    ("sockets".into(), serde_json::json!(1)),
                    ("memory".into(), serde_json::json!(24576)),
                    ("cpu".into(), serde_json::json!("x86-64-v2-AES")),
                    ("ostype".into(), serde_json::json!("l26")),
                    ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                    (
                        "scsi0".into(),
                        serde_json::json!("edge-zfs:vm-302-disk-0,size=300G,discard=on,iothread=1"),
                    ),
                    (
                        "net0".into(),
                        serde_json::json!("virtio=BC:24:11:84:02:02,bridge=vmbr0,firewall=1"),
                    ),
                    ("agent".into(), serde_json::json!("1")),
                    ("onboot".into(), serde_json::json!(1)),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: true,
            },
            MockGuest {
                vmid: 310,
                guest_type: "lxc".into(),
                node: "edge-sgn-01".into(),
                name: "sgn-cdn-cache".into(),
                status: "running".into(),
                template: 0,
                maxcpu: 4,
                maxmem: 8 * GIB,
                maxdisk: 64 * GIB,
                base_cpu: 0.28,
                base_mem_ratio: 0.58,
                uptime_base: 19 * 86_400 + 4_400,
                tags: "edge;cdn;vn".into(),
                pool: Some("vn-edge".into()),
                config: BTreeMap::from([
                    ("hostname".into(), serde_json::json!("sgn-cdn-cache")),
                    ("cores".into(), serde_json::json!(4)),
                    ("memory".into(), serde_json::json!(8192)),
                    ("swap".into(), serde_json::json!(1024)),
                    ("ostype".into(), serde_json::json!("debian")),
                    ("unprivileged".into(), serde_json::json!(1)),
                    (
                        "rootfs".into(),
                        serde_json::json!("edge-zfs:subvol-310-disk-0,size=64G"),
                    ),
                    (
                        "net0".into(),
                        serde_json::json!(
                            "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:84:01:10,ip=10.84.1.50/24,gw=10.84.1.1"
                        ),
                    ),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: true,
            },
            MockGuest {
                vmid: 311,
                guest_type: "lxc".into(),
                node: "edge-han-02".into(),
                name: "han-wireguard-hub".into(),
                status: "running".into(),
                template: 0,
                maxcpu: 2,
                maxmem: 4 * GIB,
                maxdisk: 16 * GIB,
                base_cpu: 0.14,
                base_mem_ratio: 0.35,
                uptime_base: 28 * 86_400 + 1_120,
                tags: "edge;vpn;vn".into(),
                pool: Some("vn-edge".into()),
                config: BTreeMap::from([
                    ("hostname".into(), serde_json::json!("han-wireguard-hub")),
                    ("cores".into(), serde_json::json!(2)),
                    ("memory".into(), serde_json::json!(4096)),
                    ("swap".into(), serde_json::json!(512)),
                    ("ostype".into(), serde_json::json!("alpine")),
                    ("unprivileged".into(), serde_json::json!(1)),
                    (
                        "rootfs".into(),
                        serde_json::json!("edge-zfs:subvol-311-disk-0,size=16G"),
                    ),
                    (
                        "net0".into(),
                        serde_json::json!(
                            "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:84:02:11,ip=10.84.2.50/24,gw=10.84.2.1"
                        ),
                    ),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: true,
            },
            MockGuest {
                vmid: 312,
                guest_type: "lxc".into(),
                node: "edge-sgn-01".into(),
                name: "sgn-mqtt-broker".into(),
                status: "stopped".into(),
                template: 0,
                maxcpu: 2,
                maxmem: 4 * GIB,
                maxdisk: 24 * GIB,
                base_cpu: 0.0,
                base_mem_ratio: 0.0,
                uptime_base: 0,
                tags: "edge;iot".into(),
                pool: Some("vn-edge".into()),
                config: BTreeMap::from([
                    ("hostname".into(), serde_json::json!("sgn-mqtt-broker")),
                    ("cores".into(), serde_json::json!(2)),
                    ("memory".into(), serde_json::json!(4096)),
                    ("ostype".into(), serde_json::json!("debian")),
                    ("unprivileged".into(), serde_json::json!(1)),
                    (
                        "rootfs".into(),
                        serde_json::json!("edge-zfs:subvol-312-disk-0,size=24G"),
                    ),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: true,
            },
        ];

        let mut storages = Vec::new();
        for node in ["edge-sgn-01", "edge-han-02"] {
            storages.push(MockStorage {
                storage: "local".into(),
                node: node.into(),
                storage_type: "dir".into(),
                content: "iso,vztmpl,backup".into(),
                status: "available".into(),
                shared: 0,
                total: 250 * GIB,
                used: 74 * GIB,
            });
            storages.push(MockStorage {
                storage: "edge-zfs".into(),
                node: node.into(),
                storage_type: "zfspool".into(),
                content: "images,rootdir".into(),
                status: "available".into(),
                shared: 0,
                total: 2 * TIB,
                used: 610 * GIB,
            });
            storages.push(MockStorage {
                storage: "vn-pbs".into(),
                node: node.into(),
                storage_type: "pbs".into(),
                content: "backup".into(),
                status: "available".into(),
                shared: 1,
                total: 8 * TIB,
                used: 3 * TIB,
            });
        }

        let storage_configs = vec![
            MockStoragePluginConfig {
                storage: "local".into(),
                storage_type: "dir".into(),
                content: "iso,vztmpl,backup".into(),
                nodes: None,
                shared: 0,
                disable: 0,
                prune_backups: None,
                maxfiles: None,
                extra: BTreeMap::from([("path".into(), serde_json::json!("/var/lib/vz"))]),
            },
            MockStoragePluginConfig {
                storage: "edge-zfs".into(),
                storage_type: "zfspool".into(),
                content: "images,rootdir".into(),
                nodes: None,
                shared: 0,
                disable: 0,
                prune_backups: None,
                maxfiles: None,
                extra: BTreeMap::from([("pool".into(), serde_json::json!("edge-pool"))]),
            },
            MockStoragePluginConfig {
                storage: "vn-pbs".into(),
                storage_type: "pbs".into(),
                content: "backup".into(),
                nodes: None,
                shared: 1,
                disable: 0,
                prune_backups: Some("keep-daily=7,keep-weekly=4".into()),
                maxfiles: None,
                extra: BTreeMap::from([
                    ("server".into(), serde_json::json!("10.84.0.200")),
                    ("datastore".into(), serde_json::json!("vn-edge")),
                ]),
            },
        ];

        let tasks = vec![MockTask {
            upid: format!(
                "UPID:edge-sgn-01:0000A100:00412000:{:08X}:qmstart:301:root@pam:",
                now_unix.saturating_sub(1800)
            ),
            node: "edge-sgn-01".into(),
            pid: 41216,
            pstart: 4_268_032,
            starttime: now_unix.saturating_sub(1800),
            endtime: Some(now_unix.saturating_sub(1795)),
            task_type: "qmstart".into(),
            id: "301".into(),
            user: "root@pam".into(),
            status: "OK".into(),
            logs: vec!["Starting sgn-api-gw (VM 301)...".into(), "TASK OK".into()],
        }];

        let pools = vec![serde_json::json!({
            "poolid": "vn-edge",
            "comment": "Vietnam PoP edge services",
            "members": ["qemu/301", "qemu/302", "lxc/310", "lxc/311", "lxc/312"]
        })];

        let backup_jobs = vec![MockBackupJob {
            id: "backup-vn-nightly".into(),
            enabled: 1,
            schedule: "03:00".into(),
            storage: "vn-pbs".into(),
            node: None,
            selection_mode: "include".into(),
            vmid: Some("301,302,310".into()),
            pool: None,
            exclude: None,
            mode: "snapshot".into(),
            compress: "zstd".into(),
            prune_backups: "keep-daily=7,keep-weekly=4".into(),
            notes_template: Some("{{guestname}}".into()),
            notification_mode: Some("auto".into()),
            comment: Some("Vietnam PoP nightly backup".into()),
        }];

        let replication_jobs = vec![MockReplicationJob {
            id: "301-0".into(),
            guest: 301,
            vmtype: "qemu".into(),
            source: "edge-sgn-01".into(),
            target: "edge-han-02".into(),
            schedule: "*/15".into(),
            rate: Some(120.0),
            comment: Some("SGN -> HAN API GW replication".into()),
            disable: 0,
            last_sync: now_unix.saturating_sub(240),
            next_sync: now_unix + 660,
            duration: 9.4,
            fail_count: 0,
        }];

        let ha_resources = vec![MockHaResource {
            sid: "vm:301".into(),
            state: "started".into(),
            group: Some("vn-ha-primary".into()),
            max_restart: 2,
            max_relocate: 2,
            comment: Some("Edge API Gateway HA".into()),
        }];
        let ha_groups = vec![MockHaGroup {
            group: "vn-ha-primary".into(),
            nodes: "edge-sgn-01:2,edge-han-02:1".into(),
            restricted: 0,
            nofailback: 0,
            comment: Some("Prefer SGN PoP with HAN failover".into()),
        }];

        let state = Self::build_custom_scenario(
            "edge-vn-01".to_string(),
            version,
            MOCK_EDGE_VN_TOKEN,
            "edge-vn",
            nodes,
            guests,
            storages,
            storage_configs,
            tasks,
            pools,
            backup_jobs,
            replication_jobs,
            ha_resources,
            ha_groups,
            now_unix,
        );
        {
            let mut fw = state.firewall.write().unwrap();
            fw.cluster_options.enable = 1;
            if let Some(nf) = fw.node_firewalls.get_mut("edge-sgn-01") {
                nf.options.enable = 1;
            }
        }
        state
    }

    /// Seeds the independent "AI GPU Lab" (`homelab-gpu`) with 1 high-core node
    /// (`gpu-node-01`), GPU passthrough VMs, high NVMe model pool usage, and an isolated
    /// API token (`MOCK_HOMELAB_GPU_TOKEN` only — rejects other clusters' tokens).
    pub fn new_homelab_gpu() -> Arc<Self> {
        let now_unix = current_unix_secs();
        let version = MockVersionConfig {
            version: "9.0.1".to_string(),
            release: "9.0".to_string(),
            repoid: "f88c219a4b003e21".to_string(),
            has_sdn: false,
            has_ceph: false,
            has_ha: false,
            has_notifications: true,
        };
        let nodes = vec![MockNodeInfo {
            node: "gpu-node-01".to_string(),
            status: "online".to_string(),
            ip: "192.168.50.10".to_string(),
            maxcpu: 64,
            maxmem: 256 * GIB,
            maxdisk: 4000 * GIB,
            disk: 2100 * GIB,
            base_cpu: 0.64,
            base_mem_ratio: 0.72,
            uptime_base: 17 * 86_400 + 18_540,
            pveversion: format!("pve-manager/{}/{}", version.version, version.repoid),
            kversion: "Linux 6.14.5-1-pve #1 SMP PREEMPT_DYNAMIC".to_string(),
        }];

        let guests = vec![
            MockGuest {
                vmid: 401,
                guest_type: "qemu".into(),
                node: "gpu-node-01".into(),
                name: "vllm-llama3-70b".into(),
                status: "running".into(),
                template: 0,
                maxcpu: 24,
                maxmem: 96 * GIB,
                maxdisk: 600 * GIB,
                base_cpu: 0.78,
                base_mem_ratio: 0.86,
                uptime_base: 11 * 86_400 + 4_100,
                tags: "ai;gpu;llm".into(),
                pool: Some("ai-inference".into()),
                config: BTreeMap::from([
                    ("name".into(), serde_json::json!("vllm-llama3-70b")),
                    ("cores".into(), serde_json::json!(24)),
                    ("sockets".into(), serde_json::json!(1)),
                    ("memory".into(), serde_json::json!(98304)),
                    ("cpu".into(), serde_json::json!("host")),
                    ("machine".into(), serde_json::json!("q35")),
                    ("bios".into(), serde_json::json!("ovmf")),
                    ("ostype".into(), serde_json::json!("l26")),
                    ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                    (
                        "scsi0".into(),
                        serde_json::json!(
                            "nvme-models:vm-401-disk-0,size=600G,discard=on,iothread=1"
                        ),
                    ),
                    (
                        "hostpci0".into(),
                        serde_json::json!("0000:41:00.0,pcie=1,x-vga=1"),
                    ),
                    ("hostpci1".into(), serde_json::json!("0000:81:00.0,pcie=1")),
                    (
                        "net0".into(),
                        serde_json::json!("virtio=BC:24:11:50:04:01,bridge=vmbr0,firewall=1"),
                    ),
                    ("agent".into(), serde_json::json!("1")),
                    ("onboot".into(), serde_json::json!(1)),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: true,
            },
            MockGuest {
                vmid: 402,
                guest_type: "qemu".into(),
                node: "gpu-node-01".into(),
                name: "comfyui-sdxl-worker".into(),
                status: "running".into(),
                template: 0,
                maxcpu: 16,
                maxmem: 64 * GIB,
                maxdisk: 400 * GIB,
                base_cpu: 0.52,
                base_mem_ratio: 0.69,
                uptime_base: 8 * 86_400 + 2_250,
                tags: "ai;gpu;diffusion".into(),
                pool: Some("ai-inference".into()),
                config: BTreeMap::from([
                    ("name".into(), serde_json::json!("comfyui-sdxl-worker")),
                    ("cores".into(), serde_json::json!(16)),
                    ("sockets".into(), serde_json::json!(1)),
                    ("memory".into(), serde_json::json!(65536)),
                    ("cpu".into(), serde_json::json!("host")),
                    ("machine".into(), serde_json::json!("q35")),
                    ("ostype".into(), serde_json::json!("l26")),
                    ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                    (
                        "scsi0".into(),
                        serde_json::json!(
                            "nvme-models:vm-402-disk-0,size=400G,discard=on,iothread=1"
                        ),
                    ),
                    ("hostpci0".into(), serde_json::json!("0000:c1:00.0,pcie=1")),
                    (
                        "net0".into(),
                        serde_json::json!("virtio=BC:24:11:50:04:02,bridge=vmbr0,firewall=1"),
                    ),
                    ("agent".into(), serde_json::json!("1")),
                    ("onboot".into(), serde_json::json!(1)),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: false,
            },
            MockGuest {
                vmid: 410,
                guest_type: "lxc".into(),
                node: "gpu-node-01".into(),
                name: "qdrant-vector-db".into(),
                status: "running".into(),
                template: 0,
                maxcpu: 8,
                maxmem: 32 * GIB,
                maxdisk: 250 * GIB,
                base_cpu: 0.22,
                base_mem_ratio: 0.61,
                uptime_base: 15 * 86_400 + 6_300,
                tags: "ai;vectordb".into(),
                pool: Some("ai-inference".into()),
                config: BTreeMap::from([
                    ("hostname".into(), serde_json::json!("qdrant-vector-db")),
                    ("cores".into(), serde_json::json!(8)),
                    ("memory".into(), serde_json::json!(32768)),
                    ("swap".into(), serde_json::json!(2048)),
                    ("ostype".into(), serde_json::json!("ubuntu")),
                    ("unprivileged".into(), serde_json::json!(1)),
                    (
                        "rootfs".into(),
                        serde_json::json!("nvme-models:subvol-410-disk-0,size=250G"),
                    ),
                    (
                        "net0".into(),
                        serde_json::json!(
                            "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:50:04:10,ip=192.168.50.41/24,gw=192.168.50.1"
                        ),
                    ),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: true,
            },
            MockGuest {
                vmid: 490,
                guest_type: "qemu".into(),
                node: "gpu-node-01".into(),
                name: "cuda-ubuntu24-tmpl".into(),
                status: "stopped".into(),
                template: 1,
                maxcpu: 8,
                maxmem: 16 * GIB,
                maxdisk: 100 * GIB,
                base_cpu: 0.0,
                base_mem_ratio: 0.0,
                uptime_base: 0,
                tags: "ai;template".into(),
                pool: Some("ai-inference".into()),
                config: BTreeMap::from([
                    ("name".into(), serde_json::json!("cuda-ubuntu24-tmpl")),
                    ("template".into(), serde_json::json!(1)),
                    ("cores".into(), serde_json::json!(8)),
                    ("memory".into(), serde_json::json!(16384)),
                    ("ostype".into(), serde_json::json!("l26")),
                    (
                        "scsi0".into(),
                        serde_json::json!("nvme-models:base-490-disk-0,size=100G"),
                    ),
                ]),
                pending: BTreeMap::new(),
                pending_delete: BTreeSet::new(),
                snapshots: Vec::new(),
                current_snapshot_parent: None,
                agent_running: false,
            },
        ];

        let storages = vec![
            MockStorage {
                storage: "local".into(),
                node: "gpu-node-01".into(),
                storage_type: "dir".into(),
                content: "iso,vztmpl,backup".into(),
                status: "available".into(),
                shared: 0,
                total: 500 * GIB,
                used: 140 * GIB,
            },
            MockStorage {
                storage: "nvme-models".into(),
                node: "gpu-node-01".into(),
                storage_type: "zfspool".into(),
                content: "images,rootdir".into(),
                status: "available".into(),
                shared: 0,
                total: 4 * TIB,
                used: 3650 * GIB,
            },
            MockStorage {
                storage: "nas-datasets".into(),
                node: "gpu-node-01".into(),
                storage_type: "nfs".into(),
                content: "iso,vztmpl,backup".into(),
                status: "available".into(),
                shared: 1,
                total: 12 * TIB,
                used: 5 * TIB,
            },
        ];

        let storage_configs = vec![
            MockStoragePluginConfig {
                storage: "local".into(),
                storage_type: "dir".into(),
                content: "iso,vztmpl,backup".into(),
                nodes: None,
                shared: 0,
                disable: 0,
                prune_backups: None,
                maxfiles: None,
                extra: BTreeMap::from([("path".into(), serde_json::json!("/var/lib/vz"))]),
            },
            MockStoragePluginConfig {
                storage: "nvme-models".into(),
                storage_type: "zfspool".into(),
                content: "images,rootdir".into(),
                nodes: None,
                shared: 0,
                disable: 0,
                prune_backups: None,
                maxfiles: None,
                extra: BTreeMap::from([("pool".into(), serde_json::json!("nvme-models"))]),
            },
            MockStoragePluginConfig {
                storage: "nas-datasets".into(),
                storage_type: "nfs".into(),
                content: "iso,vztmpl,backup".into(),
                nodes: None,
                shared: 1,
                disable: 0,
                prune_backups: Some("keep-last=3".into()),
                maxfiles: None,
                extra: BTreeMap::from([
                    ("server".into(), serde_json::json!("192.168.50.5")),
                    ("export".into(), serde_json::json!("/exports/ai-datasets")),
                ]),
            },
        ];

        let tasks = vec![MockTask {
            upid: format!(
                "UPID:gpu-node-01:0000F200:00612000:{:08X}:qmstart:401:root@pam:",
                now_unix.saturating_sub(900)
            ),
            node: "gpu-node-01".into(),
            pid: 61952,
            pstart: 6_365_184,
            starttime: now_unix.saturating_sub(900),
            endtime: Some(now_unix.saturating_sub(894)),
            task_type: "qmstart".into(),
            id: "401".into(),
            user: "root@pam".into(),
            status: "OK".into(),
            logs: vec![
                "Attaching NVIDIA H100 PCIe 80GB (0000:41:00.0, 0000:81:00.0)...".into(),
                "Starting vllm-llama3-70b (VM 401)...".into(),
                "TASK OK".into(),
            ],
        }];

        let pools = vec![serde_json::json!({
            "poolid": "ai-inference",
            "comment": "GPU passthrough LLM & diffusion workloads",
            "members": ["qemu/401", "qemu/402", "lxc/410", "qemu/490"]
        })];

        let backup_jobs = vec![MockBackupJob {
            id: "backup-gpu-weekly".into(),
            enabled: 1,
            schedule: "sun 04:00".into(),
            storage: "nas-datasets".into(),
            node: None,
            selection_mode: "include".into(),
            vmid: Some("401,410".into()),
            pool: None,
            exclude: None,
            mode: "snapshot".into(),
            compress: "zstd".into(),
            prune_backups: "keep-weekly=4".into(),
            notes_template: Some("{{guestname}}".into()),
            notification_mode: Some("auto".into()),
            comment: Some("Weekly GPU lab config backup".into()),
        }];

        Self::build_custom_scenario(
            "homelab-gpu-01".to_string(),
            version,
            MOCK_HOMELAB_GPU_TOKEN,
            "homelab-gpu",
            nodes,
            guests,
            storages,
            storage_configs,
            tasks,
            pools,
            backup_jobs,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            now_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_custom_scenario(
        cluster_name: String,
        version: MockVersionConfig,
        cluster_token: &str,
        token_name: &str,
        nodes: Vec<MockNodeInfo>,
        guests: Vec<MockGuest>,
        storages: Vec<MockStorage>,
        storage_configs: Vec<MockStoragePluginConfig>,
        tasks: Vec<MockTask>,
        pools: Vec<serde_json::Value>,
        backup_jobs: Vec<MockBackupJob>,
        replication_jobs: Vec<MockReplicationJob>,
        ha_resources: Vec<MockHaResource>,
        ha_groups: Vec<MockHaGroup>,
        now_unix: u64,
    ) -> Arc<Self> {
        let mut users = HashMap::new();
        users.insert(
            DEFAULT_MOCK_USER.to_string(),
            MockUser {
                userid: DEFAULT_MOCK_USER.to_string(),
                password: DEFAULT_MOCK_PASSWORD.to_string(),
                realm: "pam".to_string(),
                enable: 1,
                expire: 0,
                firstname: "Cluster".to_string(),
                lastname: "Admin".to_string(),
                email: format!("root@{cluster_name}.local"),
                comment: "Built-in superuser".to_string(),
                groups: vec!["ops-admins".to_string()],
                tfa_code: None,
                recovery_code: None,
            },
        );
        let mut api_tokens = HashMap::new();
        api_tokens.insert(cluster_token.to_string(), DEFAULT_MOCK_USER.to_string());
        let secret_part = cluster_token
            .split_once('=')
            .map(|(_, s)| s.to_string())
            .unwrap_or_default();
        let token_metas = vec![MockApiTokenMeta {
            userid: DEFAULT_MOCK_USER.to_string(),
            tokenid: token_name.to_string(),
            comment: Some(format!("Isolated mock API token for {cluster_name}")),
            expire: 0,
            privsep: 0,
            secret: secret_part,
        }];

        let mut storage_volumes = Vec::new();
        for n in &nodes {
            storage_volumes.push(MockStorageVolume {
                storage: "local".into(),
                node: Some(n.node.clone()),
                volid: "local:iso/ubuntu-24.04.2-live-server-amd64.iso".into(),
                content: "iso".into(),
                format: "iso".into(),
                size: 2_780_000_000,
                ctime: now_unix.saturating_sub(86_400 * 5),
                vmid: None,
                notes: None,
                protected: 0,
                sha1: None,
                verification: None,
                backup_payload: None,
            });
        }

        let is_pve9_plus = parse_version_major(&version.version) >= 9;
        let node_configs = seed_mock_node_configs(&nodes);
        let node_services = seed_mock_node_services(&nodes);
        let node_journals = seed_mock_node_journals(&nodes, now_unix);
        let node_dns = seed_mock_node_dns(&nodes);
        let node_hosts = seed_mock_node_hosts(&nodes);
        let node_timezones = seed_mock_node_timezones(&nodes);
        let node_networks = seed_mock_node_networks(&nodes);
        let node_disks = seed_mock_node_disks(&nodes);
        let node_lvm = seed_mock_node_lvm(&nodes);
        let node_lvmthin = seed_mock_node_lvmthin(&nodes);
        let node_directories = seed_mock_node_directories(&nodes);
        let node_zfs = seed_mock_node_zfs(&nodes);
        let node_apt = seed_mock_node_apt(&nodes, &version);
        let node_certs = seed_mock_node_certs(&nodes, now_unix);
        let firewall = seed_mock_firewall_state(&nodes, &guests);
        let sdn = seed_mock_sdn_state();
        let groups = seed_mock_groups();
        let roles = seed_mock_roles(is_pve9_plus);
        let acls = seed_mock_acls();
        let realms = seed_mock_realms();
        let tfa_entries = seed_mock_tfa_entries(now_unix);
        let notification_endpoints = seed_mock_notification_endpoints();
        let notification_matchers = seed_mock_notification_matchers();
        let pci_mappings = seed_mock_pci_mappings(&nodes);
        let usb_mappings = seed_mock_usb_mappings(&nodes);
        let corosync = seed_mock_corosync(&cluster_name, &nodes);
        let ceph_osds = if version.has_ceph {
            seed_mock_ceph_osds(&nodes)
        } else {
            Vec::new()
        };

        Arc::new(Self {
            cluster_name: cluster_name.clone(),
            version,
            started_at: Instant::now(),
            users: RwLock::new(users),
            api_tokens: RwLock::new(api_tokens),
            tickets: RwLock::new(HashMap::new()),
            tfa_pending: RwLock::new(HashMap::new()),
            nodes: RwLock::new(nodes),
            guests: RwLock::new(guests),
            storages: RwLock::new(storages),
            storage_volumes: RwLock::new(storage_volumes),
            upload_records: RwLock::new(Vec::new()),
            aborted_uploads: AtomicU64::new(0),
            tasks: RwLock::new(tasks),
            pools: RwLock::new(pools),
            next_console_port: AtomicU16::new(6100),
            console_tickets: RwLock::new(HashMap::new()),
            vnc_recorded_keys: RwLock::new(HashMap::new()),
            node_configs: RwLock::new(node_configs),
            node_services: RwLock::new(node_services),
            node_journals: RwLock::new(node_journals),
            node_dns: RwLock::new(node_dns),
            node_hosts: RwLock::new(node_hosts),
            node_timezones: RwLock::new(node_timezones),
            node_networks: RwLock::new(node_networks),
            node_disks: RwLock::new(node_disks),
            node_lvm: RwLock::new(node_lvm),
            node_lvmthin: RwLock::new(node_lvmthin),
            node_directories: RwLock::new(node_directories),
            node_zfs: RwLock::new(node_zfs),
            node_apt: RwLock::new(node_apt),
            node_certs: RwLock::new(node_certs),
            acme_accounts: RwLock::new(vec![MockAcmeAccount {
                name: "default".to_string(),
                contact: format!("mailto:ops@{cluster_name}.local"),
                directory: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
                status: "valid".to_string(),
            }]),
            acme_plugins: RwLock::new(vec![MockAcmePlugin {
                id: "standalone".to_string(),
                plugin_type: "standalone".to_string(),
                api: None,
                validation_delay: 0,
                disable: 0,
            }]),
            storage_configs: RwLock::new(storage_configs),
            backup_jobs: RwLock::new(backup_jobs),
            replication_jobs: RwLock::new(replication_jobs),
            ha_resources: RwLock::new(ha_resources),
            ha_groups: RwLock::new(ha_groups),
            ha_rules: RwLock::new(Vec::new()),
            ha_maintenance_nodes: RwLock::new(BTreeSet::new()),
            sdn: RwLock::new(sdn),
            firewall: RwLock::new(firewall),
            token_metas: RwLock::new(token_metas),
            groups: RwLock::new(groups),
            roles: RwLock::new(roles),
            acls: RwLock::new(acls),
            realms: RwLock::new(realms),
            tfa_entries: RwLock::new(tfa_entries),
            notification_endpoints: RwLock::new(notification_endpoints),
            notification_matchers: RwLock::new(notification_matchers),
            ceph_pools: RwLock::new(Vec::new()),
            ceph_osd_in: RwLock::new(HashMap::new()),
            ceph_osds: RwLock::new(ceph_osds),
            next_qga_pid: AtomicU64::new(4100),
            qga_execs: RwLock::new(HashMap::new()),
            qga_last_fstrim: RwLock::new(HashMap::new()),
            qga_password_resets: RwLock::new(HashMap::new()),
            pci_mappings: RwLock::new(pci_mappings),
            usb_mappings: RwLock::new(usb_mappings),
            corosync: RwLock::new(corosync),
        })
    }

    pub fn new_with_version(
        version: MockVersionConfig,
        extra_token: Option<(&str, &str)>,
    ) -> Arc<Self> {
        let now_unix = current_unix_secs();

        let mut users = HashMap::new();
        users.insert(
            DEFAULT_MOCK_USER.to_string(),
            MockUser {
                userid: DEFAULT_MOCK_USER.to_string(),
                password: DEFAULT_MOCK_PASSWORD.to_string(),
                realm: "pam".to_string(),
                enable: 1,
                expire: 0,
                firstname: "Cluster".to_string(),
                lastname: "Admin".to_string(),
                email: "root@prod-dc-01.local".to_string(),
                comment: "Built-in superuser".to_string(),
                groups: vec!["ops-admins".to_string()],
                tfa_code: None,
                recovery_code: None,
            },
        );
        users.insert(
            DEFAULT_MOCK_TFA_USER.to_string(),
            MockUser {
                userid: DEFAULT_MOCK_TFA_USER.to_string(),
                password: DEFAULT_MOCK_TFA_PASSWORD.to_string(),
                realm: "pve".to_string(),
                enable: 1,
                expire: 0,
                firstname: "SRE".to_string(),
                lastname: "Operator".to_string(),
                email: "ops@prod-dc-01.local".to_string(),
                comment: "2FA-protected SRE operator".to_string(),
                groups: vec!["ops-admins".to_string()],
                tfa_code: Some(DEFAULT_MOCK_TFA_CODE.to_string()),
                recovery_code: Some(DEFAULT_MOCK_RECOVERY_CODE.to_string()),
            },
        );

        let mut api_tokens = HashMap::new();
        api_tokens.insert(
            DEFAULT_MOCK_TOKEN.to_string(),
            DEFAULT_MOCK_USER.to_string(),
        );
        let mut token_metas = vec![MockApiTokenMeta {
            userid: DEFAULT_MOCK_USER.to_string(),
            tokenid: "panel".to_string(),
            comment: Some("Default pve-panel simulator API token".to_string()),
            expire: 0,
            privsep: 0,
            secret: "00000000-0000-0000-0000-000000000000".to_string(),
        }];
        if let Some((raw_token, user)) = extra_token {
            api_tokens.insert(raw_token.to_string(), user.to_string());
            if let Some((lhs, secret)) = raw_token.split_once('=')
                && let Some((uid, tid)) = lhs.split_once('!')
                && !token_metas
                    .iter()
                    .any(|t| t.userid == uid && t.tokenid == tid)
            {
                token_metas.push(MockApiTokenMeta {
                    userid: uid.to_string(),
                    tokenid: tid.to_string(),
                    comment: Some("CLI-configured appliance token".to_string()),
                    expire: 0,
                    privsep: 0,
                    secret: secret.to_string(),
                });
            }
        }

        let nodes = vec![
            MockNodeInfo {
                node: "pve-01".to_string(),
                status: "online".to_string(),
                ip: "192.168.10.11".to_string(),
                maxcpu: 32,
                maxmem: 44 * GIB,
                maxdisk: 2000 * GIB,
                disk: 640 * GIB,
                base_cpu: 0.24,
                base_mem_ratio: 0.46,
                uptime_base: 48 * 86_400 + 11_320,
                pveversion: format!("pve-manager/{}/{}", version.version, version.repoid),
                kversion: "Linux 6.8.12-8-pve #1 SMP PREEMPT_DYNAMIC".to_string(),
            },
            MockNodeInfo {
                node: "pve-02".to_string(),
                status: "online".to_string(),
                ip: "192.168.10.12".to_string(),
                maxcpu: 32,
                maxmem: 128 * GIB,
                maxdisk: 2000 * GIB,
                disk: 510 * GIB,
                base_cpu: 0.19,
                base_mem_ratio: 0.39,
                uptime_base: 42 * 86_400 + 4_910,
                pveversion: format!("pve-manager/{}/{}", version.version, version.repoid),
                kversion: "Linux 6.8.12-8-pve #1 SMP PREEMPT_DYNAMIC".to_string(),
            },
        ];

        let guests = seed_mock_guests(now_unix);
        let storages = seed_mock_storages();
        let storage_volumes = seed_mock_storage_volumes(&guests, now_unix);
        let tasks = seed_mock_tasks(now_unix);
        let pools = vec![
            serde_json::json!({
                "poolid": "production",
                "comment": "Production workloads",
                "members": ["qemu/100", "qemu/101", "lxc/200", "lxc/201"]
            }),
            serde_json::json!({
                "poolid": "staging",
                "comment": "Staging & CI workloads",
                "members": ["qemu/102", "qemu/103"]
            }),
        ];

        let node_configs = seed_mock_node_configs(&nodes);
        let node_services = seed_mock_node_services(&nodes);
        let node_journals = seed_mock_node_journals(&nodes, now_unix);
        let node_dns = seed_mock_node_dns(&nodes);
        let node_hosts = seed_mock_node_hosts(&nodes);
        let node_timezones = seed_mock_node_timezones(&nodes);
        let node_networks = seed_mock_node_networks(&nodes);
        let node_disks = seed_mock_node_disks(&nodes);
        let node_lvm = seed_mock_node_lvm(&nodes);
        let node_lvmthin = seed_mock_node_lvmthin(&nodes);
        let node_directories = seed_mock_node_directories(&nodes);
        let node_zfs = seed_mock_node_zfs(&nodes);
        let node_apt = seed_mock_node_apt(&nodes, &version);
        let node_certs = seed_mock_node_certs(&nodes, now_unix);
        let acme_accounts = vec![MockAcmeAccount {
            name: "default".to_string(),
            contact: "mailto:ops@prod-dc-01.local".to_string(),
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            status: "valid".to_string(),
        }];
        let acme_plugins = vec![
            MockAcmePlugin {
                id: "standalone".to_string(),
                plugin_type: "standalone".to_string(),
                api: None,
                validation_delay: 0,
                disable: 0,
            },
            MockAcmePlugin {
                id: "cloudflare".to_string(),
                plugin_type: "dns".to_string(),
                api: Some("cf".to_string()),
                validation_delay: 30,
                disable: 0,
            },
        ];
        let is_pve9_plus = parse_version_major(&version.version) >= 9;
        let storage_configs = seed_mock_storage_configs();
        let backup_jobs = seed_mock_backup_jobs();
        let replication_jobs = seed_mock_replication_jobs(now_unix);
        let ha_resources = seed_mock_ha_resources();
        let ha_groups = seed_mock_ha_groups();
        let ha_rules = seed_mock_ha_rules();
        let sdn = seed_mock_sdn_state();
        let firewall = seed_mock_firewall_state(&nodes, &guests);
        let groups = seed_mock_groups();
        let roles = seed_mock_roles(is_pve9_plus);
        let acls = seed_mock_acls();
        let realms = seed_mock_realms();
        let tfa_entries = seed_mock_tfa_entries(now_unix);
        let notification_endpoints = seed_mock_notification_endpoints();
        let notification_matchers = seed_mock_notification_matchers();
        let pci_mappings = seed_mock_pci_mappings(&nodes);
        let usb_mappings = seed_mock_usb_mappings(&nodes);
        let corosync = seed_mock_corosync("prod-dc-01", &nodes);
        let ceph_osds = seed_mock_ceph_osds(&nodes);

        Arc::new(Self {
            cluster_name: "prod-dc-01".to_string(),
            version,
            started_at: Instant::now(),
            users: RwLock::new(users),
            api_tokens: RwLock::new(api_tokens),
            tickets: RwLock::new(HashMap::new()),
            tfa_pending: RwLock::new(HashMap::new()),
            nodes: RwLock::new(nodes),
            guests: RwLock::new(guests),
            storages: RwLock::new(storages),
            storage_volumes: RwLock::new(storage_volumes),
            upload_records: RwLock::new(Vec::new()),
            aborted_uploads: AtomicU64::new(0),
            tasks: RwLock::new(tasks),
            pools: RwLock::new(pools),
            next_console_port: AtomicU16::new(5900),
            console_tickets: RwLock::new(HashMap::new()),
            vnc_recorded_keys: RwLock::new(HashMap::new()),
            node_configs: RwLock::new(node_configs),
            node_services: RwLock::new(node_services),
            node_journals: RwLock::new(node_journals),
            node_dns: RwLock::new(node_dns),
            node_hosts: RwLock::new(node_hosts),
            node_timezones: RwLock::new(node_timezones),
            node_networks: RwLock::new(node_networks),
            node_disks: RwLock::new(node_disks),
            node_lvm: RwLock::new(node_lvm),
            node_lvmthin: RwLock::new(node_lvmthin),
            node_directories: RwLock::new(node_directories),
            node_zfs: RwLock::new(node_zfs),
            node_apt: RwLock::new(node_apt),
            node_certs: RwLock::new(node_certs),
            acme_accounts: RwLock::new(acme_accounts),
            acme_plugins: RwLock::new(acme_plugins),
            storage_configs: RwLock::new(storage_configs),
            backup_jobs: RwLock::new(backup_jobs),
            replication_jobs: RwLock::new(replication_jobs),
            ha_resources: RwLock::new(ha_resources),
            ha_groups: RwLock::new(ha_groups),
            ha_rules: RwLock::new(ha_rules),
            ha_maintenance_nodes: RwLock::new(BTreeSet::new()),
            sdn: RwLock::new(sdn),
            firewall: RwLock::new(firewall),
            token_metas: RwLock::new(token_metas),
            groups: RwLock::new(groups),
            roles: RwLock::new(roles),
            acls: RwLock::new(acls),
            realms: RwLock::new(realms),
            tfa_entries: RwLock::new(tfa_entries),
            notification_endpoints: RwLock::new(notification_endpoints),
            notification_matchers: RwLock::new(notification_matchers),
            ceph_pools: RwLock::new(vec![
                serde_json::json!({
                    "pool": 1,
                    "pool_name": "ceph-rbd",
                    "size": 3,
                    "min_size": 2,
                    "pg_num": 64,
                    "bytes_used": 3400 * GIB,
                    "percent_used": 0.212,
                    "crush_rule_name": "replicated_rule",
                    "type": "replicated"
                }),
                serde_json::json!({
                    "pool": 2,
                    "pool_name": "cephfs_data",
                    "size": 3,
                    "min_size": 2,
                    "pg_num": 32,
                    "bytes_used": 580 * GIB,
                    "percent_used": 0.036,
                    "crush_rule_name": "replicated_rule",
                    "type": "replicated"
                }),
                serde_json::json!({
                    "pool": 3,
                    "pool_name": "cephfs_metadata",
                    "size": 3,
                    "min_size": 2,
                    "pg_num": 32,
                    "bytes_used": 18 * GIB,
                    "percent_used": 0.001,
                    "crush_rule_name": "replicated_rule",
                    "type": "replicated"
                }),
            ]),
            ceph_osd_in: RwLock::new(HashMap::from([(0, 1), (1, 1), (2, 1), (3, 1)])),
            ceph_osds: RwLock::new(ceph_osds),
            next_qga_pid: AtomicU64::new(4100),
            qga_execs: RwLock::new(HashMap::new()),
            qga_last_fstrim: RwLock::new(HashMap::new()),
            qga_password_resets: RwLock::new(HashMap::new()),
            pci_mappings: RwLock::new(pci_mappings),
            usb_mappings: RwLock::new(usb_mappings),
            corosync: RwLock::new(corosync),
        })
    }

    #[allow(dead_code)]
    pub fn compute_config_digest(config: &BTreeMap<String, serde_json::Value>) -> String {
        let mut hasher = Sha1::new();
        for (k, v) in config {
            hasher.update(k.as_bytes());
            hasher.update(b":");
            hasher.update(v.to_string().as_bytes());
            hasher.update(b"\n");
        }
        hex::encode(hasher.finalize())
    }

    pub fn compute_guest_digest(g: &MockGuest) -> String {
        let mut hasher = Sha1::new();
        for (k, v) in &g.config {
            hasher.update(k.as_bytes());
            hasher.update(b":");
            hasher.update(v.to_string().as_bytes());
            hasher.update(b"\n");
        }
        if !g.pending.is_empty() || !g.pending_delete.is_empty() {
            hasher.update(b"[PENDING]\n");
            for (k, v) in &g.pending {
                hasher.update(k.as_bytes());
                hasher.update(b":");
                hasher.update(v.to_string().as_bytes());
                hasher.update(b"\n");
            }
            for k in &g.pending_delete {
                hasher.update(b"delete:");
                hasher.update(k.as_bytes());
                hasher.update(b"\n");
            }
        }
        hex::encode(hasher.finalize())
    }

    fn version_pair(&self) -> (u32, u32) {
        let mut parts = self
            .version
            .version
            .split(['.', '-', '_', '+'])
            .filter(|s| !s.is_empty())
            .map(|p| {
                let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse::<u32>().unwrap_or(0)
            });
        let major = parts.next().unwrap_or(8);
        let minor = parts.next().unwrap_or(0);
        (major, minor)
    }

    fn generate_mac(&self) -> String {
        let mut rnd = [0u8; 3];
        rand::rng().fill_bytes(&mut rnd);
        let (major, minor) = self.version_pair();
        if (major, minor) >= (8, 1) {
            format!("BC:24:11:{:02X}:{:02X}:{:02X}", rnd[0], rnd[1], rnd[2])
        } else {
            format!("52:54:00:{:02X}:{:02X}:{:02X}", rnd[0], rnd[1], rnd[2])
        }
    }

    fn default_cpu_type(&self) -> &'static str {
        let (major, _) = self.version_pair();
        if major >= 8 { "x86-64-v2-AES" } else { "kvm64" }
    }

    fn record_task(
        &self,
        node: &str,
        task_type: &str,
        id: &str,
        user: &str,
        logs: Vec<String>,
    ) -> String {
        let now = current_unix_secs();
        let mut rnd = [0u8; 2];
        rand::rng().fill_bytes(&mut rnd);
        let pid = 40_000u32 + u16::from_be_bytes(rnd) as u32;
        let upid = format!("UPID:{node}:{pid:08X}:0050A000:{now:08X}:{task_type}:{id}:{user}:");
        let task = MockTask {
            upid: upid.clone(),
            node: node.to_string(),
            pid,
            pstart: 5_283_840,
            starttime: now,
            endtime: Some(now + 1),
            task_type: task_type.to_string(),
            id: id.to_string(),
            user: user.to_string(),
            status: "OK".to_string(),
            logs,
        };
        self.tasks.write().unwrap().insert(0, task);
        upid
    }

    fn verify_auth(&self, headers: &HeaderMap, method: &Method) -> Result<String, Response> {
        if let Some(auth_hdr) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            && let Some(raw_tok) = auth_hdr.strip_prefix("PVEAPIToken=")
        {
            let tokens = self.api_tokens.read().unwrap();
            if let Some(user) = tokens.get(raw_tok.trim()) {
                return Ok(user.clone());
            }
            return Err(pve_error(StatusCode::UNAUTHORIZED, "invalid API token"));
        }

        if let Some(cookie_hdr) = headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            && let Some(raw_cookie) = extract_cookie(cookie_hdr, "PVEAuthCookie")
        {
            let decoded = percent_decode_str(&raw_cookie)
                .decode_utf8_lossy()
                .to_string();
            let tickets = self.tickets.read().unwrap();
            if let Some(entry) = tickets.get(&decoded) {
                if Instant::now() > entry.expires_at {
                    return Err(pve_error(StatusCode::UNAUTHORIZED, "ticket expired"));
                }
                if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
                    let provided_csrf = headers
                        .get("CSRFPreventionToken")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if provided_csrf != entry.csrf_token {
                        return Err(pve_error(
                            StatusCode::UNAUTHORIZED,
                            "CSRFPreventionToken invalid",
                        ));
                    }
                }
                return Ok(entry.username.clone());
            }
        }

        Err(pve_error(
            StatusCode::UNAUTHORIZED,
            "No ticket or API token provided",
        ))
    }

    fn issue_ticket(&self, username: &str) -> MockTicket {
        let mut rnd = [0u8; 16];
        rand::rng().fill_bytes(&mut rnd);
        let ts = current_unix_secs();
        let ticket = format!("PVE:{username}:{ts:08X}::{}", hex::encode(rnd));

        let mut csrf_rnd = [0u8; 12];
        rand::rng().fill_bytes(&mut csrf_rnd);
        let csrf_token = format!("{ts:08X}:{}", hex::encode(csrf_rnd));

        let entry = MockTicket {
            username: username.to_string(),
            ticket: ticket.clone(),
            csrf_token,
            expires_at: Instant::now() + std::time::Duration::from_secs(7200),
        };
        self.tickets.write().unwrap().insert(ticket, entry.clone());
        entry
    }

    /// Requires a real `PVEAuthCookie` ticket (+ `CSRFPreventionToken` on non-GET).
    /// Matches real Proxmox VE `termproxy`, which rejects API tokens (`!`).
    fn verify_ticket_only_auth(
        &self,
        headers: &HeaderMap,
        method: &Method,
    ) -> Result<String, Response> {
        if headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("PVEAPIToken="))
        {
            return Err(pve_error(
                StatusCode::FORBIDDEN,
                "API tokens are not allowed for termproxy",
            ));
        }
        self.verify_auth(headers, method)
    }

    fn issue_console_ticket(&self, user: &str, kind: MockConsoleKind) -> MockConsoleTicket {
        let raw_port = self.next_console_port.fetch_add(1, Ordering::AcqRel);
        let port = 5900 + (raw_port.wrapping_sub(5900) % 1000);
        let mut rnd = [0u8; 16];
        rand::rng().fill_bytes(&mut rnd);
        let ts = current_unix_secs();
        // Deliberately include ':', '/', '+', '=' so percent-encoding is exercised end-to-end.
        let ticket = format!(
            "PVEVNC:{ts:08X}::{}/{}+==",
            hex::encode(&rnd[..8]),
            hex::encode(&rnd[8..])
        );
        let entry = MockConsoleTicket {
            port,
            ticket,
            user: user.to_string(),
            kind,
            expires_at: Instant::now() + std::time::Duration::from_secs(40),
        };
        let mut map = self.console_tickets.write().unwrap();
        let now = Instant::now();
        map.retain(|_, v| now <= v.expires_at);
        map.insert(port, entry.clone());
        entry
    }

    fn consume_console_ticket(
        &self,
        port: u16,
        vncticket: &str,
        expected_kind: &str,
        node: &str,
        vmid: Option<u32>,
    ) -> Option<MockConsoleTicket> {
        let mut map = self.console_tickets.write().unwrap();
        let entry = map.get(&port)?;
        if Instant::now() > entry.expires_at
            || entry.ticket != vncticket
            || !entry.kind.matches_target(expected_kind, node, vmid)
        {
            return None;
        }
        map.remove(&port)
    }

    fn record_vnc_key(&self, vmid: u32, keysym: u32, down: bool) {
        let mut map = self.vnc_recorded_keys.write().unwrap();
        let list = map.entry(vmid).or_default();
        if list.len() < 4096 {
            list.push((keysym, down));
        }
    }

    pub fn recorded_vnc_keys(&self, vmid: u32) -> Vec<(u32, bool)> {
        self.vnc_recorded_keys
            .read()
            .unwrap()
            .get(&vmid)
            .cloned()
            .unwrap_or_default()
    }

    pub fn upload_records(&self) -> Vec<MockUploadRecord> {
        self.upload_records.read().unwrap().clone()
    }

    pub fn aborted_upload_count(&self) -> u64 {
        self.aborted_uploads.load(Ordering::Acquire)
    }

    fn adjust_storage_used(&self, node: &str, storage: &str, delta: i64) {
        let mut storages = self.storages.write().unwrap();
        let is_shared = storages
            .iter()
            .find(|s| s.storage == storage && s.node == node)
            .map(|s| s.shared == 1)
            .unwrap_or(false);
        for st in storages.iter_mut() {
            if st.storage == storage && (is_shared || st.node == node) {
                if delta >= 0 {
                    st.used = st.used.saturating_add(delta as u64).min(st.total);
                } else {
                    st.used = st.used.saturating_sub(delta.unsigned_abs());
                }
            }
        }
    }
}

#[derive(Clone)]
struct MockNodeRouterState {
    shared: Arc<MockPveState>,
    fault_status: Arc<AtomicU16>,
    node_name: String,
}

/// Running in-process 2-node mock Proxmox VE cluster (`pve-01` & `pve-02`) bound on
/// ephemeral loopback TCP ports so `PveClient` exercises real HTTP + failover.
pub struct MockPveCluster {
    #[allow(dead_code)]
    pub state: Arc<MockPveState>,
    urls: Vec<Url>,
    faults: Vec<Arc<AtomicU16>>,
    handles: Vec<JoinHandle<()>>,
}

impl MockPveCluster {
    pub async fn spawn(extra_token: Option<(&str, &str)>) -> Result<Self, std::io::Error> {
        let state = MockPveState::new_default(extra_token);
        Self::spawn_with_state(state).await
    }

    pub async fn spawn_with_state(state: Arc<MockPveState>) -> Result<Self, std::io::Error> {
        let node_names: Vec<String> = {
            let nodes = state.nodes.read().unwrap();
            if nodes.is_empty() {
                vec!["pve-01".to_string()]
            } else {
                nodes.iter().map(|n| n.node.clone()).collect()
            }
        };
        let mut urls = Vec::with_capacity(node_names.len());
        let mut faults = Vec::with_capacity(node_names.len());
        let mut handles = Vec::with_capacity(node_names.len());

        for node_name in node_names {
            let fault = Arc::new(AtomicU16::new(0));
            let router = build_mock_node_router(MockNodeRouterState {
                shared: state.clone(),
                fault_status: fault.clone(),
                node_name,
            });
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let addr = listener.local_addr()?;
            urls.push(Url::parse(&format!("http://{addr}")).expect("valid mock URL"));
            faults.push(fault);
            handles.push(tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            }));
        }

        Ok(Self {
            state,
            urls,
            faults,
            handles,
        })
    }

    pub fn urls(&self) -> Vec<Url> {
        self.urls.clone()
    }

    /// Injects or clears a simulated HTTP error status (e.g. `Some(503)`) on a mock node.
    pub fn set_node_fault(&self, node_index: usize, status: Option<u16>) {
        if let Some(slot) = self.faults.get(node_index) {
            slot.store(status.unwrap_or(0), Ordering::Release);
        }
    }
}

/// Multi-cluster in-process `--mock-pve` fleet spawning 3 completely independent clusters:
/// - `prod-dc1` ("Production DC-1", 2 nodes `pve-01`, `pve-02` — default active)
/// - `edge-vn` ("Vietnam Edge Cluster", 2 nodes `edge-sgn-01`, `edge-han-02`)
/// - `homelab-gpu` ("AI GPU Lab", 1 high-core node `gpu-node-01`)
pub struct MockPveFleet {
    pub prod_dc1: MockPveCluster,
    pub edge_vn: MockPveCluster,
    pub homelab_gpu: MockPveCluster,
}

impl MockPveFleet {
    pub async fn spawn(extra_prod_token: Option<(&str, &str)>) -> Result<Self, std::io::Error> {
        let (prod_dc1, edge_vn, homelab_gpu) = tokio::try_join!(
            MockPveCluster::spawn(extra_prod_token),
            MockPveCluster::spawn_with_state(MockPveState::new_edge_vn()),
            MockPveCluster::spawn_with_state(MockPveState::new_homelab_gpu()),
        )?;
        Ok(Self {
            prod_dc1,
            edge_vn,
            homelab_gpu,
        })
    }

    pub fn cluster_profiles(
        &self,
        prod_token: Option<ApiTokenConfig>,
    ) -> Vec<ClusterProfileConfig> {
        vec![
            ClusterProfileConfig {
                id: "prod-dc1".to_string(),
                name: "Production DC-1".to_string(),
                pve_urls: self.prod_dc1.urls(),
                token: prod_token,
                insecure: true,
            },
            ClusterProfileConfig {
                id: "edge-vn".to_string(),
                name: "Vietnam Edge Cluster".to_string(),
                pve_urls: self.edge_vn.urls(),
                token: Some(ApiTokenConfig::parse(MOCK_EDGE_VN_TOKEN).expect("valid edge token")),
                insecure: true,
            },
            ClusterProfileConfig {
                id: "homelab-gpu".to_string(),
                name: "AI GPU Lab".to_string(),
                pve_urls: self.homelab_gpu.urls(),
                token: Some(
                    ApiTokenConfig::parse(MOCK_HOMELAB_GPU_TOKEN).expect("valid gpu token"),
                ),
                insecure: true,
            },
        ]
    }
}

impl Drop for MockPveCluster {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

fn build_mock_node_router(node_state: MockNodeRouterState) -> Router {
    Router::new()
        .route(
            "/api2/json/access/domains",
            get(handle_domains).post(handle_domains_create),
        )
        .route(
            "/api2/json/access/domains/{realm}",
            get(handle_domain_get)
                .put(handle_domain_update)
                .delete(handle_domain_delete),
        )
        .route("/api2/json/access/ticket", post(handle_ticket))
        .route("/api2/json/access/permissions", get(handle_permissions))
        .route(
            "/api2/json/access/users",
            get(handle_users).post(handle_user_create),
        )
        .route(
            "/api2/json/access/users/{userid}",
            get(handle_user_get)
                .put(handle_user_update)
                .delete(handle_user_delete),
        )
        .route(
            "/api2/json/access/users/{userid}/token",
            get(handle_user_tokens_list),
        )
        .route(
            "/api2/json/access/users/{userid}/token/{tokenid}",
            get(handle_user_token_get)
                .post(handle_user_token_create)
                .put(handle_user_token_update)
                .delete(handle_user_token_delete),
        )
        .route("/api2/json/access/password", put(handle_user_password_put))
        .route(
            "/api2/json/access/groups",
            get(handle_groups_list).post(handle_group_create),
        )
        .route(
            "/api2/json/access/groups/{groupid}",
            get(handle_group_get)
                .put(handle_group_update)
                .delete(handle_group_delete),
        )
        .route(
            "/api2/json/access/roles",
            get(handle_roles_list).post(handle_role_create),
        )
        .route(
            "/api2/json/access/roles/{roleid}",
            get(handle_role_get)
                .put(handle_role_update)
                .delete(handle_role_delete),
        )
        .route(
            "/api2/json/access/acl",
            get(handle_acl_list).put(handle_acl_update),
        )
        .route("/api2/json/access/tfa", get(handle_tfa_list_all))
        .route(
            "/api2/json/access/tfa/{userid}",
            get(handle_tfa_list_user).post(handle_tfa_create),
        )
        .route(
            "/api2/json/access/tfa/{userid}/{id}",
            put(handle_tfa_update).delete(handle_tfa_delete),
        )
        .route("/api2/json/version", get(handle_version))
        .route("/api2/json/cluster/status", get(handle_cluster_status))
        .route(
            "/api2/json/cluster/resources",
            get(handle_cluster_resources),
        )
        .route("/api2/json/cluster/tasks", get(handle_cluster_tasks))
        .route(
            "/api2/json/storage",
            get(handle_cluster_storage).post(handle_storage_plugin_create),
        )
        .route(
            "/api2/json/storage/{storage}",
            get(handle_storage_plugin_get)
                .put(handle_storage_plugin_update)
                .delete(handle_storage_plugin_delete),
        )
        .route(
            "/api2/json/cluster/storage",
            get(handle_cluster_storage).post(handle_storage_plugin_create),
        )
        .route(
            "/api2/json/cluster/storage/{storage}",
            get(handle_storage_plugin_get)
                .put(handle_storage_plugin_update)
                .delete(handle_storage_plugin_delete),
        )
        .route("/api2/json/cluster/nextid", get(handle_cluster_nextid))
        .route(
            "/api2/json/cluster/backup",
            get(handle_backup_jobs_list).post(handle_backup_job_create),
        )
        .route(
            "/api2/json/cluster/backup/{id}",
            get(handle_backup_job_get)
                .put(handle_backup_job_update)
                .delete(handle_backup_job_delete),
        )
        .route(
            "/api2/json/cluster/replication",
            get(handle_replication_jobs_list).post(handle_replication_job_create),
        )
        .route(
            "/api2/json/cluster/replication/{id}",
            get(handle_replication_job_get)
                .put(handle_replication_job_update)
                .delete(handle_replication_job_delete),
        )
        .route(
            "/api2/json/nodes/{node}/replication/{id}/schedule_now",
            post(handle_replication_schedule_now),
        )
        .route(
            "/api2/json/cluster/sdn",
            get(handle_sdn_overview)
                .put(handle_sdn_apply)
                .delete(handle_sdn_revert),
        )
        .route(
            "/api2/json/cluster/sdn/zones",
            get(handle_sdn_zones_list).post(handle_sdn_zone_create),
        )
        .route(
            "/api2/json/cluster/sdn/zones/{zone}",
            get(handle_sdn_zone_get)
                .put(handle_sdn_zone_update)
                .delete(handle_sdn_zone_delete),
        )
        .route(
            "/api2/json/cluster/sdn/vnets",
            get(handle_sdn_vnets).post(handle_sdn_vnet_create),
        )
        .route(
            "/api2/json/cluster/sdn/vnets/{vnet}",
            get(handle_sdn_vnet_get)
                .put(handle_sdn_vnet_update)
                .delete(handle_sdn_vnet_delete),
        )
        .route(
            "/api2/json/cluster/sdn/vnets/{vnet}/subnets",
            get(handle_sdn_subnets_list).post(handle_sdn_subnet_create),
        )
        .route(
            "/api2/json/cluster/sdn/vnets/{vnet}/subnets/{subnet}",
            put(handle_sdn_subnet_update).delete(handle_sdn_subnet_delete),
        )
        .route(
            "/api2/json/cluster/sdn/controllers",
            get(handle_sdn_controllers_list).post(handle_sdn_controller_create),
        )
        .route(
            "/api2/json/cluster/sdn/controllers/{controller}",
            put(handle_sdn_controller_update).delete(handle_sdn_controller_delete),
        )
        .route(
            "/api2/json/cluster/sdn/ipams",
            get(handle_sdn_ipams_list).post(handle_sdn_ipam_create),
        )
        .route(
            "/api2/json/cluster/sdn/ipams/{ipam}",
            put(handle_sdn_ipam_update).delete(handle_sdn_ipam_delete),
        )
        .route(
            "/api2/json/cluster/notifications/endpoints/smtp",
            get(handle_notifications_smtp).post(handle_notifications_smtp_create),
        )
        .route(
            "/api2/json/cluster/notifications/endpoints/smtp/{name}",
            get(handle_notifications_smtp_get)
                .put(handle_notifications_smtp_update)
                .delete(handle_notifications_smtp_delete),
        )
        .route(
            "/api2/json/cluster/notifications/endpoints/gotify",
            get(handle_notifications_gotify_list).post(handle_notifications_gotify_create),
        )
        .route(
            "/api2/json/cluster/notifications/endpoints/gotify/{name}",
            get(handle_notifications_gotify_get)
                .put(handle_notifications_gotify_update)
                .delete(handle_notifications_gotify_delete),
        )
        .route(
            "/api2/json/cluster/notifications/endpoints/webhook",
            get(handle_notifications_webhook_list).post(handle_notifications_webhook_create),
        )
        .route(
            "/api2/json/cluster/notifications/endpoints/webhook/{name}",
            get(handle_notifications_webhook_get)
                .put(handle_notifications_webhook_update)
                .delete(handle_notifications_webhook_delete),
        )
        .route(
            "/api2/json/cluster/notifications/matchers",
            get(handle_notifications_matchers_list).post(handle_notifications_matcher_create),
        )
        .route(
            "/api2/json/cluster/notifications/matchers/{name}",
            get(handle_notifications_matcher_get)
                .put(handle_notifications_matcher_update)
                .delete(handle_notifications_matcher_delete),
        )
        .route(
            "/api2/json/cluster/notifications/targets/{name}/test",
            post(handle_notifications_target_test),
        )
        .route(
            "/api2/json/cluster/config/nodes",
            get(handle_cluster_config_nodes),
        )
        .route(
            "/api2/json/cluster/config",
            post(handle_cluster_config_create),
        )
        .route(
            "/api2/json/cluster/config/join",
            get(handle_cluster_config_join_get).post(handle_cluster_config_join_post),
        )
        .route(
            "/api2/json/cluster/config/totem",
            get(handle_cluster_config_totem),
        )
        .route(
            "/api2/json/cluster/mapping/pci",
            get(handle_cluster_mapping_pci_list).post(handle_cluster_mapping_pci_create),
        )
        .route(
            "/api2/json/cluster/mapping/pci/{id}",
            get(handle_cluster_mapping_pci_get)
                .put(handle_cluster_mapping_pci_update)
                .delete(handle_cluster_mapping_pci_delete),
        )
        .route(
            "/api2/json/cluster/mapping/usb",
            get(handle_cluster_mapping_usb_list).post(handle_cluster_mapping_usb_create),
        )
        .route(
            "/api2/json/cluster/mapping/usb/{id}",
            get(handle_cluster_mapping_usb_get)
                .put(handle_cluster_mapping_usb_update)
                .delete(handle_cluster_mapping_usb_delete),
        )
        .route("/api2/json/cluster/ceph/status", get(handle_ceph_status))
        .route(
            "/api2/json/cluster/ha/status/current",
            get(handle_ha_status),
        )
        .route(
            "/api2/json/cluster/ha/resources",
            get(handle_ha_resources_list).post(handle_ha_resource_create),
        )
        .route(
            "/api2/json/cluster/ha/resources/{sid}",
            get(handle_ha_resource_get)
                .put(handle_ha_resource_update)
                .delete(handle_ha_resource_delete),
        )
        .route(
            "/api2/json/cluster/ha/groups",
            get(handle_ha_groups_list).post(handle_ha_group_create),
        )
        .route(
            "/api2/json/cluster/ha/groups/{group}",
            get(handle_ha_group_get)
                .put(handle_ha_group_update)
                .delete(handle_ha_group_delete),
        )
        .route(
            "/api2/json/cluster/ha/rules",
            get(handle_ha_rules_list).post(handle_ha_rule_create),
        )
        .route(
            "/api2/json/cluster/ha/rules/{rule}",
            get(handle_ha_rule_get)
                .put(handle_ha_rule_update)
                .delete(handle_ha_rule_delete),
        )
        .route(
            "/api2/json/cluster/ha/nodes/{node}/maintenance",
            post(handle_ha_node_maintenance),
        )
        .route(
            "/api2/json/cluster/firewall/options",
            get(handle_cluster_fw_options_get).put(handle_cluster_fw_options_put),
        )
        .route(
            "/api2/json/cluster/firewall/rules",
            get(handle_cluster_fw_rules_list).post(handle_cluster_fw_rule_create),
        )
        .route(
            "/api2/json/cluster/firewall/rules/{pos}",
            get(handle_cluster_fw_rule_get)
                .put(handle_cluster_fw_rule_update)
                .delete(handle_cluster_fw_rule_delete),
        )
        .route(
            "/api2/json/cluster/firewall/groups",
            get(handle_cluster_fw_groups_list).post(handle_cluster_fw_group_create),
        )
        .route(
            "/api2/json/cluster/firewall/groups/{group}",
            get(handle_cluster_fw_group_rules_list)
                .post(handle_cluster_fw_group_rule_create)
                .put(handle_cluster_fw_group_update)
                .delete(handle_cluster_fw_group_delete),
        )
        .route(
            "/api2/json/cluster/firewall/groups/{group}/{pos}",
            put(handle_cluster_fw_group_rule_update).delete(handle_cluster_fw_group_rule_delete),
        )
        .route(
            "/api2/json/cluster/firewall/aliases",
            get(handle_cluster_fw_aliases_list).post(handle_cluster_fw_alias_create),
        )
        .route(
            "/api2/json/cluster/firewall/aliases/{name}",
            put(handle_cluster_fw_alias_update).delete(handle_cluster_fw_alias_delete),
        )
        .route(
            "/api2/json/cluster/firewall/ipset",
            get(handle_cluster_fw_ipsets_list).post(handle_cluster_fw_ipset_create),
        )
        .route(
            "/api2/json/cluster/firewall/ipset/{name}",
            get(handle_cluster_fw_ipset_entries_list)
                .post(handle_cluster_fw_ipset_entry_create)
                .delete(handle_cluster_fw_ipset_delete),
        )
        .route(
            "/api2/json/cluster/firewall/ipset/{name}/{cidr}",
            put(handle_cluster_fw_ipset_entry_update).delete(handle_cluster_fw_ipset_entry_delete),
        )
        .route(
            "/api2/json/nodes/{node}/firewall/options",
            get(handle_node_fw_options_get).put(handle_node_fw_options_put),
        )
        .route(
            "/api2/json/nodes/{node}/firewall/rules",
            get(handle_node_fw_rules_list).post(handle_node_fw_rule_create),
        )
        .route(
            "/api2/json/nodes/{node}/firewall/rules/{pos}",
            put(handle_node_fw_rule_update).delete(handle_node_fw_rule_delete),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/firewall/options",
            get(handle_qemu_fw_options_get).put(handle_qemu_fw_options_put),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/firewall/rules",
            get(handle_qemu_fw_rules_list).post(handle_qemu_fw_rule_create),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/firewall/rules/{pos}",
            put(handle_qemu_fw_rule_update).delete(handle_qemu_fw_rule_delete),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/firewall/options",
            get(handle_lxc_fw_options_get).put(handle_lxc_fw_options_put),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/firewall/rules",
            get(handle_lxc_fw_rules_list).post(handle_lxc_fw_rule_create),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/firewall/rules/{pos}",
            put(handle_lxc_fw_rule_update).delete(handle_lxc_fw_rule_delete),
        )
        .route(
            "/api2/json/cluster/acme/account",
            get(handle_acme_accounts_list).post(handle_acme_account_register),
        )
        .route(
            "/api2/json/cluster/acme/account/{name}",
            get(handle_acme_account_get).delete(handle_acme_account_delete),
        )
        .route(
            "/api2/json/cluster/acme/plugins",
            get(handle_acme_plugins_list).post(handle_acme_plugin_create),
        )
        .route(
            "/api2/json/cluster/acme/plugins/{id}",
            put(handle_acme_plugin_update).delete(handle_acme_plugin_delete),
        )
        .route(
            "/api2/json/pools",
            get(handle_pools).post(handle_pool_create),
        )
        .route(
            "/api2/json/pools/{poolid}",
            get(handle_pool_get)
                .put(handle_pool_update)
                .delete(handle_pool_delete),
        )
        .route("/api2/json/nodes", get(handle_nodes))
        .route(
            "/api2/json/nodes/{node}/status",
            get(handle_node_status).post(handle_node_power_command),
        )
        .route(
            "/api2/json/nodes/{node}/config",
            get(handle_node_config_get).put(handle_node_config_put),
        )
        .route(
            "/api2/json/nodes/{node}/wakeonlan",
            post(handle_node_wakeonlan),
        )
        .route(
            "/api2/json/nodes/{node}/startall",
            post(handle_node_startall),
        )
        .route("/api2/json/nodes/{node}/stopall", post(handle_node_stopall))
        .route(
            "/api2/json/nodes/{node}/migrateall",
            post(handle_node_migrateall),
        )
        .route(
            "/api2/json/nodes/{node}/services",
            get(handle_node_services_list),
        )
        .route(
            "/api2/json/nodes/{node}/services/{service}/{action}",
            post(handle_node_service_action),
        )
        .route("/api2/json/nodes/{node}/syslog", get(handle_node_syslog))
        .route("/api2/json/nodes/{node}/journal", get(handle_node_journal))
        .route(
            "/api2/json/nodes/{node}/dns",
            get(handle_node_dns_get).put(handle_node_dns_put),
        )
        .route(
            "/api2/json/nodes/{node}/hosts",
            get(handle_node_hosts_get).post(handle_node_hosts_post),
        )
        .route(
            "/api2/json/nodes/{node}/time",
            get(handle_node_time_get).put(handle_node_time_put),
        )
        .route(
            "/api2/json/nodes/{node}/termproxy",
            post(handle_node_termproxy),
        )
        .route(
            "/api2/json/nodes/{node}/vncwebsocket",
            get(handle_node_vncwebsocket),
        )
        .route("/api2/json/nodes/{node}/rrddata", get(handle_node_rrddata))
        .route(
            "/api2/json/nodes/{node}/network",
            get(handle_node_network)
                .post(handle_node_network_create)
                .put(handle_node_network_apply)
                .delete(handle_node_network_revert),
        )
        .route(
            "/api2/json/nodes/{node}/network/{iface}",
            put(handle_node_network_update).delete(handle_node_network_delete),
        )
        .route(
            "/api2/json/nodes/{node}/disks/list",
            get(handle_node_disks_list),
        )
        .route(
            "/api2/json/nodes/{node}/disks/smart",
            get(handle_node_disks_smart),
        )
        .route(
            "/api2/json/nodes/{node}/disks/initgpt",
            post(handle_node_disks_initgpt),
        )
        .route(
            "/api2/json/nodes/{node}/disks/wipedisk",
            put(handle_node_disks_wipedisk),
        )
        .route(
            "/api2/json/nodes/{node}/disks/lvm",
            get(handle_node_disks_lvm_list).post(handle_node_disks_lvm_create),
        )
        .route(
            "/api2/json/nodes/{node}/disks/lvmthin",
            get(handle_node_disks_lvmthin_list).post(handle_node_disks_lvmthin_create),
        )
        .route(
            "/api2/json/nodes/{node}/disks/directory",
            get(handle_node_disks_dir_list).post(handle_node_disks_dir_create),
        )
        .route(
            "/api2/json/nodes/{node}/disks/zfs",
            get(handle_node_disks_zfs_list).post(handle_node_disks_zfs_create),
        )
        .route(
            "/api2/json/nodes/{node}/disks/zfs/{name}",
            get(handle_node_disks_zfs_detail),
        )
        .route(
            "/api2/json/nodes/{node}/disks/zfs/{name}/scrub",
            post(handle_node_disks_zfs_scrub),
        )
        .route(
            "/api2/json/nodes/{node}/ceph/status",
            get(handle_node_ceph_status),
        )
        .route(
            "/api2/json/nodes/{node}/ceph/osd",
            get(handle_node_ceph_osd).post(handle_node_ceph_osd_create),
        )
        .route(
            "/api2/json/nodes/{node}/ceph/osd/{osdid}",
            delete(handle_node_ceph_osd_delete),
        )
        .route(
            "/api2/json/nodes/{node}/ceph/osd/{osdid}/{action}",
            post(handle_node_ceph_osd_action),
        )
        .route(
            "/api2/json/nodes/{node}/ceph/mon",
            get(handle_node_ceph_mon),
        )
        .route(
            "/api2/json/nodes/{node}/ceph/pool",
            get(handle_node_ceph_pool).post(handle_node_ceph_pool_create),
        )
        .route(
            "/api2/json/nodes/{node}/ceph/pool/{name}",
            put(handle_node_ceph_pool_update).delete(handle_node_ceph_pool_delete),
        )
        .route(
            "/api2/json/nodes/{node}/apt/repositories",
            get(handle_node_apt_repos_get)
                .put(handle_node_apt_repos_add)
                .post(handle_node_apt_repos_change),
        )
        .route(
            "/api2/json/nodes/{node}/apt/update",
            get(handle_node_apt_packages).post(handle_node_apt_update),
        )
        .route(
            "/api2/json/nodes/{node}/apt/versions",
            get(handle_node_apt_versions),
        )
        .route(
            "/api2/json/nodes/{node}/apt/upgrade",
            post(handle_node_apt_upgrade),
        )
        .route(
            "/api2/json/nodes/{node}/subscription",
            get(handle_node_subscription),
        )
        .route(
            "/api2/json/nodes/{node}/certificates/info",
            get(handle_node_certs_info),
        )
        .route(
            "/api2/json/nodes/{node}/certificates/custom",
            post(handle_node_certs_custom_upload).delete(handle_node_certs_custom_delete),
        )
        .route(
            "/api2/json/nodes/{node}/certificates/acme/certificate",
            post(handle_node_certs_acme_order).put(handle_node_certs_acme_renew),
        )
        .route(
            "/api2/json/nodes/{node}/hardware/pci",
            get(handle_node_hardware_pci),
        )
        .route(
            "/api2/json/nodes/{node}/hardware/usb",
            get(handle_node_hardware_usb),
        )
        .route("/api2/json/nodes/{node}/tasks", get(handle_node_tasks))
        .route(
            "/api2/json/nodes/{node}/tasks/{upid}",
            delete(handle_task_stop),
        )
        .route(
            "/api2/json/nodes/{node}/tasks/{upid}/status",
            get(handle_task_status),
        )
        .route(
            "/api2/json/nodes/{node}/tasks/{upid}/log",
            get(handle_task_log),
        )
        .route("/api2/json/nodes/{node}/storage", get(handle_node_storage))
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/rrddata",
            get(handle_storage_rrddata),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/content",
            get(handle_node_storage_content),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/content/{*volume}",
            get(handle_node_storage_volume_get)
                .put(handle_node_storage_volume_put)
                .delete(handle_node_storage_volume_delete),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/upload",
            post(handle_node_storage_upload).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/download-url",
            post(handle_node_storage_download_url),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/oci-registry-pull",
            post(handle_node_storage_oci_pull),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/verify",
            post(handle_node_storage_verify),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/file-restore/list",
            get(handle_node_storage_file_restore_list),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/file-restore/download",
            get(handle_node_storage_file_restore_download),
        )
        .route(
            "/api2/json/nodes/{node}/storage/{storage}/file-restore/restore",
            post(handle_node_storage_file_restore_restore),
        )
        .route(
            "/api2/json/nodes/{node}/aplinfo",
            get(handle_node_aplinfo_list).post(handle_node_aplinfo_download),
        )
        .route("/api2/json/nodes/{node}/vzdump", post(handle_node_vzdump))
        .route(
            "/api2/json/nodes/{node}/qemu",
            get(handle_node_qemu).post(handle_qemu_create),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}",
            delete(handle_qemu_destroy),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/status/current",
            get(handle_qemu_status),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/status/{action}",
            post(handle_qemu_power_action),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/rrddata",
            get(handle_qemu_rrddata),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/config",
            get(handle_qemu_config)
                .put(handle_qemu_config_update)
                .post(handle_qemu_config_update),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/pending",
            get(handle_qemu_pending),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/resize",
            put(handle_qemu_resize),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/move_disk",
            post(handle_qemu_move_disk),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/cloudinit",
            put(handle_qemu_cloudinit_regenerate),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces",
            get(handle_qemu_agent_interfaces),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/agent/ping",
            post(handle_qemu_agent_ping),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/agent/get-fsinfo",
            get(handle_qemu_agent_fsinfo),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/agent/exec",
            post(handle_qemu_agent_exec),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/agent/exec-status",
            get(handle_qemu_agent_exec_status),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/agent/fstrim",
            post(handle_qemu_agent_fstrim),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/agent/set-user-password",
            post(handle_qemu_agent_set_user_password),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/snapshot",
            get(handle_qemu_snapshots_list).post(handle_qemu_snapshot_create),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/config",
            get(handle_qemu_snapshot_config_get).put(handle_qemu_snapshot_config_put),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback",
            post(handle_qemu_snapshot_rollback),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/snapshot/{snapname}",
            delete(handle_qemu_snapshot_delete),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/clone",
            post(handle_qemu_clone),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/migrate",
            post(handle_qemu_migrate),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/remote_migrate",
            post(handle_qemu_remote_migrate),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/template",
            post(handle_qemu_template),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/vncproxy",
            post(handle_qemu_vncproxy),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/spiceproxy",
            post(handle_qemu_spiceproxy),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/termproxy",
            post(handle_qemu_termproxy),
        )
        .route(
            "/api2/json/nodes/{node}/qemu/{vmid}/vncwebsocket",
            get(handle_qemu_vncwebsocket),
        )
        .route(
            "/api2/json/nodes/{node}/lxc",
            get(handle_node_lxc).post(handle_lxc_create),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}",
            delete(handle_lxc_destroy),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/status/current",
            get(handle_lxc_status),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/status/{action}",
            post(handle_lxc_power_action),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/rrddata",
            get(handle_lxc_rrddata),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/config",
            get(handle_lxc_config)
                .put(handle_lxc_config_update)
                .post(handle_lxc_config_update),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/pending",
            get(handle_lxc_pending),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/resize",
            put(handle_lxc_resize),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/move_volume",
            post(handle_lxc_move_volume),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/interfaces",
            get(handle_lxc_interfaces),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/snapshot",
            get(handle_lxc_snapshots_list).post(handle_lxc_snapshot_create),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/snapshot/{snapname}/config",
            get(handle_lxc_snapshot_config_get).put(handle_lxc_snapshot_config_put),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/snapshot/{snapname}/rollback",
            post(handle_lxc_snapshot_rollback),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/snapshot/{snapname}",
            delete(handle_lxc_snapshot_delete),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/clone",
            post(handle_lxc_clone),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/migrate",
            post(handle_lxc_migrate),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/remote_migrate",
            post(handle_lxc_remote_migrate),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/template",
            post(handle_lxc_template),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/spiceproxy",
            post(handle_lxc_spiceproxy),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/termproxy",
            post(handle_lxc_termproxy),
        )
        .route(
            "/api2/json/nodes/{node}/lxc/{vmid}/vncwebsocket",
            get(handle_lxc_vncwebsocket),
        )
        .with_state(node_state)
}

fn check_fault(state: &MockNodeRouterState) -> Option<Response> {
    let code = state.fault_status.load(Ordering::Acquire);
    if code == 0 {
        return None;
    }
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    Some(pve_error(
        status,
        &format!("simulated upstream fault HTTP {code}"),
    ))
}

fn pve_ok(data: serde_json::Value) -> Response {
    (StatusCode::OK, Json(serde_json::json!({ "data": data }))).into_response()
}

fn pve_error(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "data": null, "message": msg })),
    )
        .into_response()
}

async fn handle_domains(State(ns): State<MockNodeRouterState>) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .realms
        .read()
        .unwrap()
        .iter()
        .map(realm_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

#[derive(Deserialize)]
struct TicketForm {
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    realm: Option<String>,
    #[serde(rename = "tfa-challenge", default)]
    tfa_challenge: Option<String>,
}

async fn handle_ticket(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    Form(form): Form<TicketForm>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }

    let full_username = if form.username.contains('@') {
        form.username.clone()
    } else {
        let realm = form.realm.as_deref().unwrap_or("pam");
        format!("{}@{realm}", form.username)
    };

    // Case 1: Completing 2FA/TOTP challenge
    if let Some(challenge_ticket) = form.tfa_challenge.as_deref().filter(|s| !s.is_empty()) {
        let pending = ns
            .shared
            .tfa_pending
            .write()
            .unwrap()
            .remove(challenge_ticket);
        let Some(pending) = pending else {
            return pve_error(StatusCode::UNAUTHORIZED, "invalid or expired TFA challenge");
        };
        if Instant::now() > pending.expires_at
            || pending.username != full_username
            || pending.tfa_ticket != challenge_ticket
        {
            return pve_error(
                StatusCode::UNAUTHORIZED,
                "TFA challenge expired or user mismatch",
            );
        }
        if let Some(provided_csrf) = headers
            .get("CSRFPreventionToken")
            .and_then(|v| v.to_str().ok())
            && !provided_csrf.is_empty()
            && provided_csrf != pending.csrf_token
        {
            ns.shared
                .tfa_pending
                .write()
                .unwrap()
                .insert(challenge_ticket.to_string(), pending);
            return pve_error(StatusCode::UNAUTHORIZED, "CSRFPreventionToken invalid");
        }

        let users = ns.shared.users.read().unwrap();
        let Some(user) = users.get(&full_username) else {
            return pve_error(StatusCode::UNAUTHORIZED, "authentication failure");
        };

        let raw_code = form.password.trim();
        let valid_totp = user
            .tfa_code
            .as_deref()
            .is_some_and(|expected| raw_code == expected || raw_code == format!("totp:{expected}"));
        let valid_recovery = user.recovery_code.as_deref().is_some_and(|expected| {
            raw_code == expected || raw_code == format!("recovery:{expected}")
        });

        if !valid_totp && !valid_recovery {
            // Re-insert so the user can retry within the 5-minute window
            ns.shared
                .tfa_pending
                .write()
                .unwrap()
                .insert(challenge_ticket.to_string(), pending);
            return pve_error(StatusCode::UNAUTHORIZED, "invalid TOTP verification code");
        }

        let issued = ns.shared.issue_ticket(&full_username);
        return pve_ok(serde_json::json!({
            "username": issued.username,
            "ticket": issued.ticket,
            "CSRFPreventionToken": issued.csrf_token,
            "cap": default_caps_json()
        }));
    }

    // Case 2: Proxmox native ticket renewal (password is an active PVE:... ticket)
    if form.password.starts_with("PVE:") && !form.password.starts_with("PVE:!tfa!") {
        let valid = {
            let tickets = ns.shared.tickets.read().unwrap();
            tickets
                .get(&form.password)
                .is_some_and(|t| t.username == full_username && Instant::now() <= t.expires_at)
        };
        if !valid {
            return pve_error(
                StatusCode::UNAUTHORIZED,
                "ticket renewal rejected: invalid or expired ticket",
            );
        }
        let issued = ns.shared.issue_ticket(&full_username);
        return pve_ok(serde_json::json!({
            "username": issued.username,
            "ticket": issued.ticket,
            "CSRFPreventionToken": issued.csrf_token,
            "cap": default_caps_json()
        }));
    }

    // Case 3: Standard username + password login
    let user_opt = ns.shared.users.read().unwrap().get(&full_username).cloned();
    let Some(user) = user_opt else {
        return pve_error(StatusCode::UNAUTHORIZED, "authentication failure");
    };
    if user.password != form.password {
        return pve_error(StatusCode::UNAUTHORIZED, "authentication failure");
    }

    if user.tfa_code.is_some() {
        let mut rnd = [0u8; 16];
        rand::rng().fill_bytes(&mut rnd);
        let tfa_ticket = format!("PVE:!tfa!{full_username}:{}", hex::encode(rnd));
        let csrf_token = format!("{:08X}:{}", current_unix_secs(), hex::encode(&rnd[..8]));
        ns.shared.tfa_pending.write().unwrap().insert(
            tfa_ticket.clone(),
            MockTfaPending {
                username: full_username.clone(),
                tfa_ticket: tfa_ticket.clone(),
                csrf_token: csrf_token.clone(),
                expires_at: Instant::now() + std::time::Duration::from_secs(300),
            },
        );
        return pve_ok(serde_json::json!({
            "username": full_username,
            "ticket": tfa_ticket,
            "CSRFPreventionToken": csrf_token,
            "tfa-challenge": "{\"totp\":true,\"recovery\":[0,1]}"
        }));
    }

    let issued = ns.shared.issue_ticket(&full_username);
    pve_ok(serde_json::json!({
        "username": issued.username,
        "ticket": issued.ticket,
        "CSRFPreventionToken": issued.csrf_token,
        "cap": default_caps_json()
    }))
}

async fn handle_version(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    pve_ok(serde_json::json!({
        "version": ns.shared.version.version,
        "release": ns.shared.version.release,
        "repoid": ns.shared.version.repoid
    }))
}

async fn handle_permissions(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    pve_ok(serde_json::json!({
        "/": {
            "Sys.Audit": 1,
            "Sys.Console": 1,
            "Sys.Modify": 1,
            "VM.Allocate": 1,
            "VM.Audit": 1,
            "VM.Backup": 1,
            "VM.Clone": 1,
            "VM.Config.Disk": 1,
            "VM.Config.HWType": 1,
            "VM.Config.Network": 1,
            "VM.Console": 1,
            "VM.PowerMgmt": 1,
            "Datastore.Allocate": 1,
            "Datastore.Audit": 1,
            "SDN.Allocate": 1,
            "SDN.Audit": 1
        }
    }))
}

async fn handle_users(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let tfa_all = ns.shared.tfa_entries.read().unwrap();
    let mut list: Vec<serde_json::Value> = ns
        .shared
        .users
        .read()
        .unwrap()
        .values()
        .map(|u| {
            let has_tfa = u.tfa_code.is_some()
                || tfa_all
                    .iter()
                    .any(|e| e.userid == u.userid && e.enable == 1);
            user_to_json(u, has_tfa)
        })
        .collect();
    list.sort_by(|a, b| a["userid"].as_str().cmp(&b["userid"].as_str()));
    pve_ok(serde_json::Value::Array(list))
}

async fn handle_cluster_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let nodes = ns.shared.nodes.read().unwrap();
    let mut items = vec![serde_json::json!({
        "id": "cluster",
        "type": "cluster",
        "name": ns.shared.cluster_name,
        "quorate": 1,
        "nodes": nodes.len(),
        "version": 4
    })];
    for (idx, n) in nodes.iter().enumerate() {
        items.push(serde_json::json!({
            "id": format!("node/{}", n.node),
            "type": "node",
            "name": n.node,
            "nodeid": idx + 1,
            "online": if n.status == "online" { 1 } else { 0 },
            "local": if idx == 0 { 1 } else { 0 },
            "ip": n.ip
        }));
    }
    pve_ok(serde_json::Value::Array(items))
}

#[derive(Deserialize)]
struct ResourcesQuery {
    #[serde(rename = "type")]
    resource_type: Option<String>,
}

async fn handle_cluster_resources(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Query(query): Query<ResourcesQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let elapsed = ns.shared.started_at.elapsed().as_secs_f64();
    let filter = query.resource_type.as_deref();
    let mut items = Vec::new();

    if filter.is_none() || filter == Some("node") {
        for (i, n) in ns.shared.nodes.read().unwrap().iter().enumerate() {
            let cpu = live_jitter(n.base_cpu, elapsed, i as f64);
            let mem =
                ((n.maxmem as f64) * live_jitter(n.base_mem_ratio, elapsed * 0.3, i as f64)) as u64;
            items.push(serde_json::json!({
                "id": format!("node/{}", n.node),
                "type": "node",
                "node": n.node,
                "status": n.status,
                "cpu": cpu,
                "maxcpu": n.maxcpu,
                "mem": mem,
                "maxmem": n.maxmem,
                "disk": n.disk,
                "maxdisk": n.maxdisk,
                "uptime": n.uptime_base + elapsed as u64
            }));
        }
    }

    if filter.is_none() || filter == Some("vm") {
        for g in ns.shared.guests.read().unwrap().iter() {
            let running = g.status == "running";
            let cpu = if running {
                live_jitter(g.base_cpu, elapsed, g.vmid as f64)
            } else {
                0.0
            };
            let mem = if running {
                ((g.maxmem as f64) * live_jitter(g.base_mem_ratio, elapsed * 0.25, g.vmid as f64))
                    as u64
            } else {
                0
            };
            let (diskread, diskwrite, netin, netout) = if running {
                let scale = (g.maxcpu as f64).max(1.0) * (0.4 + g.base_cpu * 2.5);
                let wave = ((elapsed * 0.15 + g.vmid as f64).sin().abs()) + 0.5;
                (
                    (scale * wave * 4_200_000.0) as u64,
                    (scale * wave * 2_800_000.0) as u64,
                    (scale * wave * 6_500_000.0) as u64,
                    (scale * wave * 3_900_000.0) as u64,
                )
            } else {
                (0, 0, 0, 0)
            };
            items.push(serde_json::json!({
                "id": format!("{}/{}", g.guest_type, g.vmid),
                "type": g.guest_type,
                "vmid": g.vmid,
                "name": g.name,
                "node": g.node,
                "status": g.status,
                "template": g.template,
                "cpu": cpu,
                "maxcpu": g.maxcpu,
                "mem": mem,
                "maxmem": g.maxmem,
                "disk": if running { g.maxdisk / 3 } else { g.maxdisk / 4 },
                "maxdisk": g.maxdisk,
                "diskread": diskread,
                "diskwrite": diskwrite,
                "netin": netin,
                "netout": netout,
                "uptime": if running { g.uptime_base + elapsed as u64 } else { 0 },
                "tags": g.tags,
                "pool": g.pool
            }));
        }
    }

    if filter.is_none() || filter == Some("storage") {
        let hide_glusterfs = ns.shared.version_pair().0 >= 9;
        for s in ns.shared.storages.read().unwrap().iter() {
            if hide_glusterfs && s.storage_type.eq_ignore_ascii_case("glusterfs") {
                continue;
            }
            items.push(serde_json::json!({
                "id": format!("storage/{}/{}", s.node, s.storage),
                "type": "storage",
                "storage": s.storage,
                "node": s.node,
                "plugintype": s.storage_type,
                "content": s.content,
                "status": s.status,
                "shared": s.shared,
                "disk": s.used,
                "maxdisk": s.total
            }));
        }
    }

    if filter.is_none() || filter == Some("pool") {
        for p in ns.shared.pools.read().unwrap().iter() {
            if let Some(poolid) = p.get("poolid").and_then(|v| v.as_str()) {
                items.push(serde_json::json!({
                    "id": format!("pool/{poolid}"),
                    "type": "pool",
                    "pool": poolid,
                    "comment": p.get("comment").cloned().unwrap_or(serde_json::Value::Null)
                }));
            }
        }
    }

    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_tasks(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .tasks
        .read()
        .unwrap()
        .iter()
        .map(task_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_storage(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let hide_glusterfs = ns.shared.version_pair().0 >= 9;
    let items: Vec<serde_json::Value> = ns
        .shared
        .storage_configs
        .read()
        .unwrap()
        .iter()
        .filter(|s| !(hide_glusterfs && s.storage_type.eq_ignore_ascii_case("glusterfs")))
        .map(storage_plugin_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

#[derive(Deserialize)]
struct NextIdQuery {
    #[serde(default)]
    vmid: Option<u32>,
}

async fn handle_cluster_nextid(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Query(query): Query<NextIdQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let used: std::collections::HashSet<u32> = guests.iter().map(|g| g.vmid).collect();
    if let Some(req_id) = query.vmid {
        if !(100..=999_999_999).contains(&req_id) {
            return pve_error(StatusCode::BAD_REQUEST, "vmid must be >= 100");
        }
        if used.contains(&req_id) {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("VM {req_id} already exists"),
            );
        }
        return pve_ok(serde_json::json!(req_id.to_string()));
    }
    let next = (100..999_999).find(|id| !used.contains(id)).unwrap_or(100);
    pve_ok(serde_json::json!(next.to_string()))
}

async fn handle_sdn_vnets(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns.shared.version.has_sdn {
        return pve_error(StatusCode::NOT_IMPLEMENTED, "SDN not enabled");
    }
    let sdn = ns.shared.sdn.read().unwrap();
    let items: Vec<serde_json::Value> = sdn.vnets.iter().map(sdn_vnet_to_json).collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_notifications_smtp(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    handle_notifications_list_kind(ns, headers, method, "smtp")
}

async fn handle_ceph_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    pve_ok(serde_json::json!({
        "health": { "status": "HEALTH_OK" },
        "osdmap": { "num_osds": 8, "num_up_osds": 8, "num_in_osds": 8 },
        "pgmap": { "num_pgs": 128, "bytes_total": 16 * TIB, "bytes_used": 4 * TIB }
    }))
}

async fn handle_ha_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns.shared.version.has_ha {
        return pve_error(StatusCode::NOT_FOUND, "HA manager not available");
    }
    let nodes = ns.shared.nodes.read().unwrap();
    let maint = ns.shared.ha_maintenance_nodes.read().unwrap();
    let guests = ns.shared.guests.read().unwrap();
    let resources = ns.shared.ha_resources.read().unwrap();
    let primary_node = nodes
        .first()
        .map(|n| n.node.clone())
        .unwrap_or_else(|| "pve-01".to_string());
    let mut items = vec![
        serde_json::json!({
            "id": "quorum",
            "type": "quorum",
            "node": primary_node,
            "status": "OK",
            "quorate": 1
        }),
        serde_json::json!({
            "id": "master",
            "type": "master",
            "node": primary_node,
            "status": format!("{primary_node} (active, master)"),
            "crm_state": "active"
        }),
    ];
    for n in nodes.iter() {
        let in_maint = maint.contains(&n.node);
        let lrm_state = if in_maint {
            "maintenance mode"
        } else if n.status == "online" {
            "active"
        } else {
            "offline"
        };
        items.push(serde_json::json!({
            "id": format!("lrm:{}", n.node),
            "type": "lrm",
            "node": n.node,
            "status": format!("{} ({lrm_state})", n.node),
            "lrm_state": lrm_state,
            "maintenance": if in_maint { 1 } else { 0 }
        }));
    }
    for r in resources.iter() {
        let guest_node = r
            .sid
            .split_once(':')
            .and_then(|(_, id)| id.parse::<u32>().ok())
            .and_then(|vmid| guests.iter().find(|g| g.vmid == vmid))
            .map(|g| g.node.clone())
            .unwrap_or_else(|| primary_node.clone());
        items.push(serde_json::json!({
            "id": format!("service:{}", r.sid),
            "type": "service",
            "sid": r.sid,
            "node": guest_node,
            "state": r.state,
            "group": r.group,
            "status": format!("{} ({guest_node}, {})", r.sid, r.state)
        }));
    }
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_pools(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    pve_ok(serde_json::Value::Array(
        ns.shared.pools.read().unwrap().clone(),
    ))
}

async fn handle_nodes(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let elapsed = ns.shared.started_at.elapsed().as_secs_f64();
    let list: Vec<serde_json::Value> = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, n)| {
            serde_json::json!({
                "node": n.node,
                "status": n.status,
                "cpu": live_jitter(n.base_cpu, elapsed, i as f64),
                "maxcpu": n.maxcpu,
                "mem": ((n.maxmem as f64) * live_jitter(n.base_mem_ratio, elapsed * 0.3, i as f64)) as u64,
                "maxmem": n.maxmem,
                "disk": n.disk,
                "maxdisk": n.maxdisk,
                "uptime": n.uptime_base + elapsed as u64
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(list))
}

async fn handle_node_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let elapsed = ns.shared.started_at.elapsed().as_secs_f64();
    let nodes = ns.shared.nodes.read().unwrap();
    let Some(n) = nodes.iter().find(|item| item.node == node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let cpu = live_jitter(n.base_cpu, elapsed, 0.5);
    let mem_used = ((n.maxmem as f64) * live_jitter(n.base_mem_ratio, elapsed * 0.2, 0.5)) as u64;
    pve_ok(serde_json::json!({
        "cpu": cpu,
        "cpuinfo": {
            "cpus": n.maxcpu,
            "cores": n.maxcpu / 2,
            "sockets": 1,
            "model": "AMD EPYC 7543P 32-Core Processor"
        },
        "memory": {
            "total": n.maxmem,
            "used": mem_used,
            "free": n.maxmem.saturating_sub(mem_used)
        },
        "swap": {
            "total": 8 * GIB,
            "used": 128 * 1024 * 1024,
            "free": 8 * GIB - 128 * 1024 * 1024
        },
        "rootfs": {
            "total": n.maxdisk,
            "used": n.disk,
            "avail": n.maxdisk.saturating_sub(n.disk)
        },
        "boot-info": {
            "mode": "efi",
            "secureboot": 1
        },
        "loadavg": ["1.42", "1.38", "1.29"],
        "uptime": if n.status == "online" { n.uptime_base + elapsed as u64 } else { 0 },
        "pveversion": n.pveversion,
        "kversion": n.kversion
    }))
}

#[derive(Deserialize)]
struct RrdQuery {
    #[serde(default = "default_rrd_tf")]
    timeframe: String,
}

fn default_rrd_tf() -> String {
    "hour".to_string()
}

async fn handle_node_rrddata(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    Query(query): Query<RrdQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let nodes = ns.shared.nodes.read().unwrap();
    let Some(n) = nodes.iter().find(|item| item.node == node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let step_secs: u64 = match query.timeframe.as_str() {
        "hour" => 60,
        "day" => 1800,
        "week" => 10_800,
        "month" => 43_200,
        "year" => 86_400 * 7,
        "decade" => 86_400 * 60,
        _ => 300,
    };
    let now = current_unix_secs();
    let points = 24u64;
    let mut series = Vec::with_capacity(points as usize);
    for idx in 0..points {
        let t = now.saturating_sub((points - 1 - idx) * step_secs);
        let cpu = live_jitter(n.base_cpu, idx as f64 * 12.0, 1.0);
        let memused =
            ((n.maxmem as f64) * live_jitter(n.base_mem_ratio, idx as f64 * 4.0, 2.0)) as u64;
        series.push(serde_json::json!({
            "time": t,
            "cpu": cpu,
            "memtotal": n.maxmem,
            "memused": memused,
            "roottotal": n.maxdisk,
            "rootused": n.disk,
            "netin": 12_500_000.0 + (idx as f64 * 350_000.0).sin().abs() * 8_000_000.0,
            "netout": 9_200_000.0 + (idx as f64 * 250_000.0).cos().abs() * 5_000_000.0,
            "diskread": 18_000_000.0 + (idx as f64 * 0.55).sin().abs() * 14_000_000.0,
            "diskwrite": 11_500_000.0 + (idx as f64 * 0.42).cos().abs() * 9_500_000.0,
            "iowait": 0.015 + (idx as f64 * 0.4).sin().abs() * 0.02
        }));
    }
    pve_ok(serde_json::Value::Array(series))
}

async fn handle_storage_rrddata(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<RrdQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let Some(st) = find_mock_storage(&ns.shared, &node, &storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };
    let step_secs: u64 = match query.timeframe.as_str() {
        "hour" => 60,
        "day" => 1800,
        "week" => 10_800,
        "month" => 43_200,
        "year" => 86_400 * 7,
        "decade" => 86_400 * 60,
        _ => 300,
    };
    let now = current_unix_secs();
    let points = 24u64;
    let total = st.total.max(1);
    let base_ratio = (st.used as f64 / total as f64).clamp(0.02, 0.96);
    let mut series = Vec::with_capacity(points as usize);
    for idx in 0..points {
        let t = now.saturating_sub((points - 1 - idx) * step_secs);
        let drift = ((idx as f64 / (points - 1) as f64) - 0.5) * 0.035;
        let ripple = (idx as f64 * 0.45).sin() * 0.008;
        let ratio = (base_ratio + drift + ripple).clamp(0.01, 0.99);
        let used = ((total as f64) * ratio) as u64;
        series.push(serde_json::json!({
            "time": t,
            "total": st.total,
            "used": used,
            "avail": st.total.saturating_sub(used)
        }));
    }
    pve_ok(serde_json::Value::Array(series))
}

async fn handle_node_tasks(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .tasks
        .read()
        .unwrap()
        .iter()
        .filter(|t| t.node == node)
        .map(task_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

#[derive(Deserialize)]
struct StorageListQuery {
    #[serde(default)]
    content: Option<String>,
}

async fn handle_node_storage(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    Query(query): Query<StorageListQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let required: Vec<String> = query
        .content
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let hide_glusterfs = ns.shared.version_pair().0 >= 9;
    let items: Vec<serde_json::Value> = ns
        .shared
        .storages
        .read()
        .unwrap()
        .iter()
        .filter(|s| {
            if s.node != node {
                return false;
            }
            if hide_glusterfs && s.storage_type.eq_ignore_ascii_case("glusterfs") {
                return false;
            }
            if required.is_empty() {
                return true;
            }
            let supported: Vec<&str> = s.content.split(',').map(str::trim).collect();
            required.iter().any(|req| supported.contains(&req.as_str()))
        })
        .map(|s| {
            serde_json::json!({
                "storage": s.storage,
                "type": s.storage_type,
                "content": s.content,
                "active": 1,
                "enabled": 1,
                "shared": s.shared,
                "total": s.total,
                "used": s.used,
                "avail": s.total.saturating_sub(s.used)
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

#[derive(Deserialize)]
struct NetworkQuery {
    #[serde(rename = "type", default)]
    iface_type: Option<String>,
}

fn sha1_hex(input: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn node_config_digest(cfg: &MockNodeConfig) -> String {
    sha1_hex(&format!(
        "description:{}\nwakeonlan:{}\nacme:{}\nacmedomain0:{}\n",
        cfg.description, cfg.wakeonlan, cfg.acme, cfg.acmedomain0
    ))
}

fn append_node_journal(state: &MockPveState, node: &str, service: &str, msg: String) {
    let now = current_unix_secs();
    let mut journals = state.node_journals.write().unwrap();
    let list = journals.entry(node.to_string()).or_default();
    list.push(MockJournalEntry {
        service: service.to_string(),
        timestamp: now,
        text: format!(
            "Dec 28 {:02}:{:02}:{:02} {node} {service}: {msg}",
            (now / 3600) % 24,
            (now / 60) % 60,
            now % 60
        ),
    });
    if list.len() > 2000 {
        let drop_n = list.len() - 2000;
        list.drain(..drop_n);
    }
}

fn render_interfaces_file(ifaces: &[MockNetIface]) -> String {
    let mut out = String::from(
        "# network interface settings; autogenerated\n# Please do NOT modify this file directly, unless you know what\n# you're doing.\n\nauto lo\niface lo inet loopback\n",
    );
    let mut sorted = ifaces.to_vec();
    sorted.sort_by(|a, b| {
        let rank = |t: &str| match t {
            "eth" => 0,
            "bond" => 1,
            "vlan" => 2,
            "bridge" => 3,
            _ => 4,
        };
        rank(&a.iface_type)
            .cmp(&rank(&b.iface_type))
            .then_with(|| a.iface.cmp(&b.iface))
    });
    for iface in &sorted {
        out.push('\n');
        if iface.autostart != 0 {
            out.push_str(&format!("auto {}\n", iface.iface));
        }
        let method = if iface.cidr.as_deref().is_some_and(|c| !c.is_empty()) {
            "static"
        } else if !iface.method.is_empty() {
            iface.method.as_str()
        } else {
            "manual"
        };
        out.push_str(&format!("iface {} inet {method}\n", iface.iface));
        if let Some(cidr) = iface.cidr.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(&format!("\taddress {cidr}\n"));
        }
        if let Some(gw) = iface.gateway.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(&format!("\tgateway {gw}\n"));
        }
        if let Some(mtu) = iface.mtu {
            out.push_str(&format!("\tmtu {mtu}\n"));
        }
        if iface.iface_type == "bridge" {
            let ports = iface.bridge_ports.as_deref().unwrap_or("none");
            out.push_str(&format!("\tbridge-ports {ports}\n"));
            out.push_str("\tbridge-stp off\n\tbridge-fd 0\n");
            if iface.bridge_vlan_aware == Some(1) {
                out.push_str("\tbridge-vlan-aware yes\n");
                let vids = iface.bridge_vids.as_deref().unwrap_or("2-4094");
                out.push_str(&format!("\tbridge-vids {vids}\n"));
            }
        } else if iface.iface_type == "bond" {
            let slaves = iface.slaves.as_deref().unwrap_or("none");
            let mode = iface.bond_mode.as_deref().unwrap_or("active-backup");
            out.push_str(&format!("\tbond-slaves {slaves}\n"));
            out.push_str("\tbond-miimon 100\n");
            out.push_str(&format!("\tbond-mode {mode}\n"));
            if let Some(primary) = iface.bond_primary.as_deref().filter(|s| !s.is_empty()) {
                out.push_str(&format!("\tbond-primary {primary}\n"));
            }
            if let Some(policy) = iface
                .bond_xmit_hash_policy
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                out.push_str(&format!("\tbond-xmit-hash-policy {policy}\n"));
            }
        } else if iface.iface_type == "vlan" {
            if let Some(raw_dev) = iface.vlan_raw_device.as_deref().filter(|s| !s.is_empty()) {
                out.push_str(&format!("\tvlan-raw-device {raw_dev}\n"));
            }
            if let Some(vid) = iface.vlan_id {
                out.push_str(&format!("\tvlan-id {vid}\n"));
            }
        }
        if let Some(c) = iface.comments.as_deref().filter(|s| !s.trim().is_empty()) {
            for line in c.lines() {
                out.push_str(&format!("#{line}\n"));
            }
        }
    }
    out
}

fn compute_unified_diff(old: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let m = a.len();
    let n = b.len();
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            if a[i] == b[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(('-', a[i]));
            i += 1;
        } else {
            ops.push(('+', b[j]));
            j += 1;
        }
    }
    while i < m {
        ops.push(('-', a[i]));
        i += 1;
    }
    while j < n {
        ops.push(('+', b[j]));
        j += 1;
    }

    let mut out = String::from("--- /etc/network/interfaces\n+++ /etc/network/interfaces.new\n");
    out.push_str(&format!("@@ -1,{m} +1,{n} @@\n"));
    let total = ops.len();
    let mut keep = vec![false; total];
    for (idx, (tag, _)) in ops.iter().enumerate() {
        if *tag != ' ' {
            let start = idx.saturating_sub(2);
            let end = (idx + 3).min(total);
            for slot in &mut keep[start..end] {
                *slot = true;
            }
        }
    }
    for (idx, (tag, line)) in ops.iter().enumerate() {
        if keep[idx] {
            out.push(*tag);
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn network_state_digest(net: &MockNodeNetworkState) -> String {
    let effective = net.pending.as_ref().unwrap_or(&net.active);
    sha1_hex(&render_interfaces_file(effective))
}

fn net_iface_to_json(
    iface: &MockNetIface,
    digest: &str,
    is_pending_mod: bool,
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("iface".into(), serde_json::json!(iface.iface));
    obj.insert("type".into(), serde_json::json!(iface.iface_type));
    obj.insert("active".into(), serde_json::json!(iface.active));
    obj.insert("autostart".into(), serde_json::json!(iface.autostart));
    obj.insert("method".into(), serde_json::json!(iface.method));
    obj.insert("digest".into(), serde_json::json!(digest));
    if is_pending_mod {
        obj.insert("pending".into(), serde_json::json!(1));
    }
    if let Some(v) = &iface.cidr {
        obj.insert("cidr".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.address {
        obj.insert("address".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.gateway {
        obj.insert("gateway".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.cidr6 {
        obj.insert("cidr6".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.gateway6 {
        obj.insert("gateway6".into(), serde_json::json!(v));
    }
    if let Some(v) = iface.mtu {
        obj.insert("mtu".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.bridge_ports {
        obj.insert("bridge_ports".into(), serde_json::json!(v));
    }
    if let Some(v) = iface.bridge_vlan_aware {
        obj.insert("bridge_vlan_aware".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.bridge_vids {
        obj.insert("bridge_vids".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.slaves {
        obj.insert("slaves".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.bond_mode {
        obj.insert("bond_mode".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.bond_primary {
        obj.insert("bond-primary".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.bond_xmit_hash_policy {
        obj.insert("bond_xmit_hash_policy".into(), serde_json::json!(v));
    }
    if let Some(v) = iface.vlan_id {
        obj.insert("vlan-id".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.vlan_raw_device {
        obj.insert("vlan-raw-device".into(), serde_json::json!(v));
    }
    if let Some(v) = &iface.comments {
        obj.insert("comments".into(), serde_json::json!(v));
    }
    serde_json::Value::Object(obj)
}

fn validate_mock_cidr(cidr: &str) -> bool {
    let Some((ip_part, prefix_part)) = cidr.split_once('/') else {
        return false;
    };
    if let Ok(ip) = ip_part.parse::<std::net::IpAddr>() {
        let Ok(prefix) = prefix_part.parse::<u8>() else {
            return false;
        };
        match ip {
            std::net::IpAddr::V4(_) => prefix <= 32,
            std::net::IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        false
    }
}

fn apt_state_digest(apt: &MockAptState) -> String {
    let serialized = serde_json::to_string(&apt.files).unwrap_or_default();
    sha1_hex(&serialized)
}

fn apt_standard_repos_json(apt: &MockAptState) -> Vec<serde_json::Value> {
    let find_status = |uri_sub: &str, comp: &str| -> serde_json::Value {
        for f in &apt.files {
            for r in &f.repositories {
                if r.uris.iter().any(|u| u.contains(uri_sub))
                    && r.components.iter().any(|c| c == comp)
                {
                    return serde_json::json!(if r.enabled { 1 } else { 0 });
                }
            }
        }
        serde_json::Value::Null
    };
    let ceph = &apt.ceph_codename;
    vec![
        serde_json::json!({
            "handle": "enterprise",
            "name": "PVE Enterprise Repository",
            "status": find_status("enterprise.proxmox.com/debian/pve", "pve-enterprise")
        }),
        serde_json::json!({
            "handle": "no-subscription",
            "name": "PVE No-Subscription Repository",
            "status": find_status("download.proxmox.com/debian/pve", "pve-no-subscription")
        }),
        serde_json::json!({
            "handle": "test",
            "name": "PVE Test Repository",
            "status": find_status("download.proxmox.com/debian/pve", "pvetest")
        }),
        serde_json::json!({
            "handle": format!("ceph-{ceph}-enterprise"),
            "name": format!("Ceph {} Enterprise Repository", ceph),
            "status": find_status(&format!("enterprise.proxmox.com/debian/ceph-{ceph}"), "enterprise")
        }),
        serde_json::json!({
            "handle": format!("ceph-{ceph}-no-subscription"),
            "name": format!("Ceph {} No-Subscription Repository", ceph),
            "status": find_status(&format!("download.proxmox.com/debian/ceph-{ceph}"), "no-subscription")
        }),
    ]
}

fn apt_files_json(apt: &MockAptState) -> Vec<serde_json::Value> {
    apt.files
        .iter()
        .map(|f| {
            let repos: Vec<serde_json::Value> = f
                .repositories
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "Types": r.types,
                        "URIs": r.uris,
                        "Suites": r.suites,
                        "Components": r.components,
                        "Enabled": r.enabled,
                        "Comment": r.comment
                    })
                })
                .collect();
            serde_json::json!({
                "path": f.path,
                "file-type": f.file_type,
                "repositories": repos
            })
        })
        .collect()
}

fn seed_mock_node_configs(nodes: &[MockNodeInfo]) -> HashMap<String, MockNodeConfig> {
    let mut map = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        map.insert(
            n.node.clone(),
            MockNodeConfig {
                description: format!("Production hypervisor node {} ({})", n.node, n.ip),
                wakeonlan: format!("BC:24:11:00:00:{:02X}", idx + 1),
                acme: "account=default".to_string(),
                acmedomain0: format!("{}.prod.local,plugin=standalone", n.node),
            },
        );
    }
    map
}

fn seed_mock_node_services(nodes: &[MockNodeInfo]) -> HashMap<String, Vec<MockService>> {
    let mut map = HashMap::new();
    for n in nodes {
        map.insert(
            n.node.clone(),
            vec![
                MockService {
                    service: "pveproxy".into(),
                    name: "pveproxy".into(),
                    desc: "PVE API Proxy Server".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "pvedaemon".into(),
                    name: "pvedaemon".into(),
                    desc: "PVE API Daemon".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "pvestatd".into(),
                    name: "pvestatd".into(),
                    desc: "PVE Status Daemon".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "pve-cluster".into(),
                    name: "pve-cluster".into(),
                    desc: "The Proxmox VE Cluster Filesystem".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "corosync".into(),
                    name: "corosync".into(),
                    desc: "Corosync Cluster Engine".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "pve-firewall".into(),
                    name: "pve-firewall".into(),
                    desc: "Proxmox VE Firewall".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "pvescheduler".into(),
                    name: "pvescheduler".into(),
                    desc: "Proxmox VE Scheduler".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "sshd".into(),
                    name: "ssh".into(),
                    desc: "OpenBSD Secure Shell server".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "chronyd".into(),
                    name: "chrony".into(),
                    desc: "chrony, an NTP client/server".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "zfs-zed".into(),
                    name: "zfs-zed".into(),
                    desc: "ZFS Event Daemon".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
                MockService {
                    service: "ceph-mon".into(),
                    name: "ceph-mon".into(),
                    desc: "Ceph Cluster Monitor Daemon".into(),
                    state: "running".into(),
                    unit_state: "enabled".into(),
                },
            ],
        );
    }
    map
}

fn seed_mock_node_journals(
    nodes: &[MockNodeInfo],
    now: u64,
) -> HashMap<String, Vec<MockJournalEntry>> {
    let mut map = HashMap::new();
    for n in nodes {
        let entries = vec![
            (
                "kernel",
                "Linux version 6.8.12-8-pve (build@proxmox) #1 SMP PREEMPT_DYNAMIC".to_string(),
            ),
            ("systemd", "Reached target Multi-User System.".to_string()),
            (
                "corosync",
                "TOTEM: A new membership (192.168.10.11:44) was formed. Members: 2".to_string(),
            ),
            (
                "pve-cluster",
                "Cluster prod-dc-01 is quorate (2/2 nodes online).".to_string(),
            ),
            (
                "pvedaemon",
                "starting 3 worker(s) for API task processing".to_string(),
            ),
            (
                "pveproxy",
                format!("starting 3 worker(s) listening on [::]:{DEFAULT_PVE_PORT}"),
            ),
            (
                "pvestatd",
                "status update completed in 0.14s (RRD v1/v2 metrics synced)".to_string(),
            ),
            (
                "chronyd",
                "Selected source 162.159.200.1 (time.cloudflare.com) stratum 3".to_string(),
            ),
            (
                "zfs-zed",
                "Pool 'local-nvme' health is ONLINE, 0 checksum errors".to_string(),
            ),
            (
                "ceph-mon",
                "Cluster health is HEALTH_OK (2 mons, 4 osds up/in, 128 PGs active+clean)"
                    .to_string(),
            ),
            (
                "pvescheduler",
                "Next scheduled vzdump job in 03:12:00".to_string(),
            ),
            (
                "sshd",
                format!("Server listening on 0.0.0.0 port {DEFAULT_SSH_PORT}."),
            ),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (svc, msg))| {
            let ts = now.saturating_sub((12 - i as u64) * 90);
            MockJournalEntry {
                service: svc.to_string(),
                timestamp: ts,
                text: format!(
                    "Dec 28 {:02}:{:02}:{:02} {} {svc}[{}]: {msg}",
                    (ts / 3600) % 24,
                    (ts / 60) % 60,
                    ts % 60,
                    n.node,
                    1100 + i * 37
                ),
            }
        })
        .collect();
        map.insert(n.node.clone(), entries);
    }
    map
}

fn seed_mock_node_dns(nodes: &[MockNodeInfo]) -> HashMap<String, MockDnsConfig> {
    let mut map = HashMap::new();
    for n in nodes {
        map.insert(
            n.node.clone(),
            MockDnsConfig {
                search: "prod.local".to_string(),
                dns1: "1.1.1.1".to_string(),
                dns2: "9.9.9.9".to_string(),
                dns3: String::new(),
            },
        );
    }
    map
}

fn seed_mock_node_hosts(nodes: &[MockNodeInfo]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let peer_lines: String = nodes
        .iter()
        .map(|p| format!("{} {}.prod.local {}\n", p.ip, p.node, p.node))
        .collect();
    for n in nodes {
        let hosts = format!(
            "127.0.0.1 localhost.localdomain localhost\n{} {}.prod.local {}\n{peer_lines}\n# The following lines are desirable for IPv6 capable hosts\n::1 ip6-localhost ip6-loopback\n",
            n.ip, n.node, n.node
        );
        map.insert(n.node.clone(), hosts);
    }
    map
}

fn seed_mock_node_timezones(nodes: &[MockNodeInfo]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for n in nodes {
        map.insert(n.node.clone(), "UTC".to_string());
    }
    map
}

fn seed_mock_node_networks(nodes: &[MockNodeInfo]) -> HashMap<String, MockNodeNetworkState> {
    let mut map = HashMap::new();
    for n in nodes {
        let octet = n.ip.rsplit('.').next().unwrap_or("11");
        let active = vec![
            MockNetIface {
                iface: "eno1".into(),
                iface_type: "eth".into(),
                active: 1,
                autostart: 1,
                method: "manual".into(),
                cidr: None,
                address: None,
                gateway: None,
                cidr6: None,
                gateway6: None,
                mtu: Some(1500),
                bridge_ports: None,
                bridge_vlan_aware: None,
                bridge_vids: None,
                slaves: None,
                bond_mode: None,
                bond_primary: None,
                bond_xmit_hash_policy: None,
                vlan_id: None,
                vlan_raw_device: None,
                comments: Some("10GbE LACP Trunk Member A".into()),
            },
            MockNetIface {
                iface: "eno2".into(),
                iface_type: "eth".into(),
                active: 1,
                autostart: 1,
                method: "manual".into(),
                cidr: None,
                address: None,
                gateway: None,
                cidr6: None,
                gateway6: None,
                mtu: Some(1500),
                bridge_ports: None,
                bridge_vlan_aware: None,
                bridge_vids: None,
                slaves: None,
                bond_mode: None,
                bond_primary: None,
                bond_xmit_hash_policy: None,
                vlan_id: None,
                vlan_raw_device: None,
                comments: Some("10GbE LACP Trunk Member B".into()),
            },
            MockNetIface {
                iface: "eno3".into(),
                iface_type: "eth".into(),
                active: 1,
                autostart: 1,
                method: "manual".into(),
                cidr: None,
                address: None,
                gateway: None,
                cidr6: None,
                gateway6: None,
                mtu: Some(9000),
                bridge_ports: None,
                bridge_vlan_aware: None,
                bridge_vids: None,
                slaves: None,
                bond_mode: None,
                bond_primary: None,
                bond_xmit_hash_policy: None,
                vlan_id: None,
                vlan_raw_device: None,
                comments: Some("25GbE Ceph & Storage NIC".into()),
            },
            MockNetIface {
                iface: "eno4".into(),
                iface_type: "eth".into(),
                active: 1,
                autostart: 0,
                method: "manual".into(),
                cidr: None,
                address: None,
                gateway: None,
                cidr6: None,
                gateway6: None,
                mtu: None,
                bridge_ports: None,
                bridge_vlan_aware: None,
                bridge_vids: None,
                slaves: None,
                bond_mode: None,
                bond_primary: None,
                bond_xmit_hash_policy: None,
                vlan_id: None,
                vlan_raw_device: None,
                comments: Some("25GbE Spare NIC".into()),
            },
            MockNetIface {
                iface: "bond0".into(),
                iface_type: "bond".into(),
                active: 1,
                autostart: 1,
                method: "manual".into(),
                cidr: None,
                address: None,
                gateway: None,
                cidr6: None,
                gateway6: None,
                mtu: Some(1500),
                bridge_ports: None,
                bridge_vlan_aware: None,
                bridge_vids: None,
                slaves: Some("eno1 eno2".into()),
                bond_mode: Some("802.3ad".into()),
                bond_primary: None,
                bond_xmit_hash_policy: Some("layer2+3".into()),
                vlan_id: None,
                vlan_raw_device: None,
                comments: Some("LACP 802.3ad Uplink Bond (eno1 + eno2)".into()),
            },
            MockNetIface {
                iface: "vmbr0".into(),
                iface_type: "bridge".into(),
                active: 1,
                autostart: 1,
                method: "static".into(),
                cidr: Some(format!("{}/24", n.ip)),
                address: Some(n.ip.clone()),
                gateway: Some("192.168.10.1".into()),
                cidr6: None,
                gateway6: None,
                mtu: None,
                bridge_ports: Some("bond0".into()),
                bridge_vlan_aware: Some(1),
                bridge_vids: Some("2-4094".into()),
                slaves: None,
                bond_mode: None,
                bond_primary: None,
                bond_xmit_hash_policy: None,
                vlan_id: None,
                vlan_raw_device: None,
                comments: Some("Management & Production VLAN Trunk (over bond0)".into()),
            },
            MockNetIface {
                iface: "vmbr1".into(),
                iface_type: "bridge".into(),
                active: 1,
                autostart: 1,
                method: "static".into(),
                cidr: Some(format!("10.20.0.{octet}/24")),
                address: Some(format!("10.20.0.{octet}")),
                gateway: None,
                cidr6: None,
                gateway6: None,
                mtu: Some(9000),
                bridge_ports: Some("eno3".into()),
                bridge_vlan_aware: Some(1),
                bridge_vids: Some("10-200".into()),
                slaves: None,
                bond_mode: None,
                bond_primary: None,
                bond_xmit_hash_policy: None,
                vlan_id: None,
                vlan_raw_device: None,
                comments: Some("Ceph & Storage Replication Bridge".into()),
            },
        ];
        map.insert(
            n.node.clone(),
            MockNodeNetworkState {
                active,
                pending: None,
            },
        );
    }
    map
}

fn seed_mock_node_disks(nodes: &[MockNodeInfo]) -> HashMap<String, Vec<MockPhysicalDisk>> {
    let mut map = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        let tag = idx + 1;
        map.insert(
            n.node.clone(),
            vec![
                MockPhysicalDisk {
                    devpath: "/dev/nvme0n1".into(),
                    model: "SAMSUNG MZVL2512HCJQ-00B00".into(),
                    serial: format!("S64GNE0R80{tag}001"),
                    vendor: "Samsung".into(),
                    size: 512 * GIB,
                    disk_type: "nvme".into(),
                    used: "LVM".into(),
                    gpt: 1,
                    health: "PASSED".into(),
                    wearout: 99,
                    rpm: 0,
                },
                MockPhysicalDisk {
                    devpath: "/dev/nvme1n1".into(),
                    model: "SAMSUNG MZQL21T9HCJR-00A07".into(),
                    serial: format!("S64GNE0R80{tag}002"),
                    vendor: "Samsung".into(),
                    size: 2 * TIB,
                    disk_type: "nvme".into(),
                    used: "ZFS".into(),
                    gpt: 1,
                    health: "PASSED".into(),
                    wearout: 97,
                    rpm: 0,
                },
                MockPhysicalDisk {
                    devpath: "/dev/nvme2n1".into(),
                    model: "Micron_7450_MTFDKCB3T8TFR".into(),
                    serial: format!("23454A10F{tag}03"),
                    vendor: "Micron".into(),
                    size: 4 * TIB,
                    disk_type: "nvme".into(),
                    used: "Ceph OSD".into(),
                    gpt: 1,
                    health: "PASSED".into(),
                    wearout: 96,
                    rpm: 0,
                },
                MockPhysicalDisk {
                    devpath: "/dev/nvme3n1".into(),
                    model: "INTEL SSDPF2KX019T1".into(),
                    serial: format!("PHAX23100{tag}04"),
                    vendor: "Intel".into(),
                    size: 1920 * GIB,
                    disk_type: "nvme".into(),
                    used: "unused".into(),
                    gpt: 0,
                    health: "PASSED".into(),
                    wearout: 100,
                    rpm: 0,
                },
                MockPhysicalDisk {
                    devpath: "/dev/sda".into(),
                    model: "KINGSTON SEDC600M3840G".into(),
                    serial: format!("50026B7686{tag}005"),
                    vendor: "Kingston".into(),
                    size: 3840 * GIB,
                    disk_type: "ssd".into(),
                    used: "unused".into(),
                    gpt: 0,
                    health: "PASSED".into(),
                    wearout: 100,
                    rpm: 0,
                },
                MockPhysicalDisk {
                    devpath: "/dev/sdb".into(),
                    model: "KINGSTON SEDC600M3840G".into(),
                    serial: format!("50026B7686{tag}006"),
                    vendor: "Kingston".into(),
                    size: 3840 * GIB,
                    disk_type: "ssd".into(),
                    used: "unused".into(),
                    gpt: 0,
                    health: "PASSED".into(),
                    wearout: 100,
                    rpm: 0,
                },
            ],
        );
    }
    map
}

fn seed_mock_node_lvm(nodes: &[MockNodeInfo]) -> HashMap<String, Vec<MockLvmVg>> {
    let mut map = HashMap::new();
    for n in nodes {
        map.insert(
            n.node.clone(),
            vec![MockLvmVg {
                name: "pve".into(),
                size: 510 * GIB,
                free: 64 * GIB,
                lvcount: 3,
                device: "/dev/nvme0n1p3".into(),
            }],
        );
    }
    map
}

fn seed_mock_node_lvmthin(nodes: &[MockNodeInfo]) -> HashMap<String, Vec<MockLvmThin>> {
    let mut map = HashMap::new();
    for n in nodes {
        map.insert(
            n.node.clone(),
            vec![MockLvmThin {
                lv: "data".into(),
                vg: "pve".into(),
                lv_size: 320 * GIB,
                used: 96 * GIB,
                metadata_size: 4 * GIB,
                metadata_used: 380 * 1024 * 1024,
            }],
        );
    }
    map
}

fn seed_mock_node_directories(
    nodes: &[MockNodeInfo],
) -> HashMap<String, Vec<MockDirectoryStorage>> {
    let mut map = HashMap::new();
    for n in nodes {
        map.insert(
            n.node.clone(),
            vec![MockDirectoryStorage {
                path: "/var/lib/vz".into(),
                device: "/dev/mapper/pve-root".into(),
                filesystem: "ext4".into(),
                unitfile: "local-fs.target".into(),
            }],
        );
    }
    map
}

fn seed_mock_node_zfs(nodes: &[MockNodeInfo]) -> HashMap<String, Vec<MockZfsPool>> {
    let mut map = HashMap::new();
    for n in nodes {
        map.insert(
            n.node.clone(),
            vec![MockZfsPool {
                name: "local-nvme".into(),
                size: 2 * TIB,
                alloc: 710 * GIB,
                free: 2 * TIB - 710 * GIB,
                frag: 12,
                dedup: 1.0,
                health: "ONLINE".into(),
                raidlevel: "single".into(),
                compression: "lz4".into(),
                ashift: 12,
                devices: vec!["/dev/nvme1n1".into()],
                scan: "scrub repaired 0B in 00:04:12 with 0 errors on Sun Dec 27 02:00:01 2026"
                    .into(),
            }],
        );
    }
    map
}

fn seed_mock_node_apt(
    nodes: &[MockNodeInfo],
    version: &MockVersionConfig,
) -> HashMap<String, MockAptState> {
    let major: u32 = version
        .version
        .split('.')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let (suite, security_suite, ceph_codename, file_type, pve_ent_path, ceph_path) = if major >= 9 {
        (
            "trixie".to_string(),
            "trixie-security".to_string(),
            "squid".to_string(),
            "sources".to_string(),
            "/etc/apt/sources.list.d/pve-enterprise.sources".to_string(),
            "/etc/apt/sources.list.d/ceph.sources".to_string(),
        )
    } else if major == 7 {
        (
            "bullseye".to_string(),
            "bullseye-security".to_string(),
            "quincy".to_string(),
            "list".to_string(),
            "/etc/apt/sources.list.d/pve-enterprise.list".to_string(),
            "/etc/apt/sources.list.d/ceph.list".to_string(),
        )
    } else if major <= 6 {
        (
            "buster".to_string(),
            "buster/updates".to_string(),
            "octopus".to_string(),
            "list".to_string(),
            "/etc/apt/sources.list.d/pve-enterprise.list".to_string(),
            "/etc/apt/sources.list.d/ceph.list".to_string(),
        )
    } else {
        (
            "bookworm".to_string(),
            "bookworm-security".to_string(),
            "squid".to_string(),
            "list".to_string(),
            "/etc/apt/sources.list.d/pve-enterprise.list".to_string(),
            "/etc/apt/sources.list.d/ceph.list".to_string(),
        )
    };

    let mut map = HashMap::new();
    for n in nodes {
        let files = vec![
            MockAptRepoFile {
                path: "/etc/apt/sources.list".into(),
                file_type: "list".into(),
                repositories: vec![
                    MockAptRepoEntry {
                        types: vec!["deb".into()],
                        uris: vec!["http://deb.debian.org/debian".into()],
                        suites: vec![suite.clone()],
                        components: vec!["main".into(), "contrib".into()],
                        enabled: true,
                        comment: "Debian Base".into(),
                    },
                    MockAptRepoEntry {
                        types: vec!["deb".into()],
                        uris: vec!["http://deb.debian.org/debian".into()],
                        suites: vec![format!("{suite}-updates")],
                        components: vec!["main".into(), "contrib".into()],
                        enabled: true,
                        comment: "Debian Updates".into(),
                    },
                    MockAptRepoEntry {
                        types: vec!["deb".into()],
                        uris: vec!["http://security.debian.org/debian-security".into()],
                        suites: vec![security_suite.clone()],
                        components: vec!["main".into(), "contrib".into()],
                        enabled: true,
                        comment: "Debian Security".into(),
                    },
                ],
            },
            MockAptRepoFile {
                path: pve_ent_path.clone(),
                file_type: file_type.clone(),
                repositories: vec![MockAptRepoEntry {
                    types: vec!["deb".into()],
                    uris: vec!["https://enterprise.proxmox.com/debian/pve".into()],
                    suites: vec![suite.clone()],
                    components: vec!["pve-enterprise".into()],
                    enabled: true,
                    comment: "Proxmox VE Enterprise Repository".into(),
                }],
            },
            MockAptRepoFile {
                path: ceph_path.clone(),
                file_type: file_type.clone(),
                repositories: vec![MockAptRepoEntry {
                    types: vec!["deb".into()],
                    uris: vec![format!(
                        "https://enterprise.proxmox.com/debian/ceph-{ceph_codename}"
                    )],
                    suites: vec![suite.clone()],
                    components: vec!["enterprise".into()],
                    enabled: true,
                    comment: format!("Ceph {ceph_codename} Enterprise Repository"),
                }],
            },
        ];

        let upgradable = vec![
            MockAptPackage {
                package: "pve-manager".into(),
                title: "Proxmox Virtual Environment Management Tools".into(),
                version: format!("{}-2", version.version),
                old_version: format!("{}-1", version.version),
                arch: "amd64".into(),
                section: "admin".into(),
                priority: "optional".into(),
                origin: "Proxmox".into(),
                description: "Web UI, pvedaemon, pveproxy, and node management tools.".into(),
            },
            MockAptPackage {
                package: "qemu-server".into(),
                title: "QEMU Server Tools".into(),
                version: "8.3.9".into(),
                old_version: "8.3.7".into(),
                arch: "amd64".into(),
                section: "admin".into(),
                priority: "optional".into(),
                origin: "Proxmox".into(),
                description: "QEMU/KVM VM lifecycle and live migration tooling.".into(),
            },
            MockAptPackage {
                package: "pve-qemu-kvm".into(),
                title: "Full virtualization on x86 hardware".into(),
                version: "9.2.0-5".into(),
                old_version: "9.2.0-3".into(),
                arch: "amd64".into(),
                section: "admin".into(),
                priority: "optional".into(),
                origin: "Proxmox".into(),
                description: "Proxmox VE patched QEMU/KVM hypervisor binary.".into(),
            },
            MockAptPackage {
                package: "pve-container".into(),
                title: "Proxmox VE Container management tool".into(),
                version: "5.2.5".into(),
                old_version: "5.2.4".into(),
                arch: "all".into(),
                section: "admin".into(),
                priority: "optional".into(),
                origin: "Proxmox".into(),
                description: "LXC unprivileged container integration for Proxmox VE.".into(),
            },
            MockAptPackage {
                package: "libpve-storage-perl".into(),
                title: "Proxmox VE storage management library".into(),
                version: "8.3.4".into(),
                old_version: "8.3.3".into(),
                arch: "all".into(),
                section: "perl".into(),
                priority: "optional".into(),
                origin: "Proxmox".into(),
                description: "Storage plugins for ZFS, LVM-Thin, Ceph RBD, NFS, and PBS.".into(),
            },
            MockAptPackage {
                package: "zfsutils-linux".into(),
                title: "OpenZFS command-line utilities".into(),
                version: "2.2.7-pve2".into(),
                old_version: "2.2.7-pve1".into(),
                arch: "amd64".into(),
                section: "contrib/admin".into(),
                priority: "optional".into(),
                origin: "Proxmox".into(),
                description: "OpenZFS pool administration, scrubbing, and replication tools."
                    .into(),
            },
        ];

        let versions = vec![
            serde_json::json!({ "Package": "proxmox-ve", "Version": version.version, "RunningKernel": "6.8.12-8-pve" }),
            serde_json::json!({ "Package": "pve-manager", "Version": format!("{}-1", version.version) }),
            serde_json::json!({ "Package": "qemu-server", "Version": "8.3.7" }),
            serde_json::json!({ "Package": "pve-qemu-kvm", "Version": "9.2.0-3" }),
            serde_json::json!({ "Package": "pve-container", "Version": "5.2.4" }),
            serde_json::json!({ "Package": "libpve-storage-perl", "Version": "8.3.3" }),
            serde_json::json!({ "Package": "corosync", "Version": "3.1.9-pve1" }),
            serde_json::json!({ "Package": "zfsutils-linux", "Version": "2.2.7-pve1" }),
            serde_json::json!({ "Package": "ceph-common", "Version": "18.2.4-pve3" }),
        ];

        map.insert(
            n.node.clone(),
            MockAptState {
                suite: suite.clone(),
                ceph_codename: ceph_codename.clone(),
                files,
                upgradable,
                versions,
            },
        );
    }
    map
}

fn seed_mock_node_certs(nodes: &[MockNodeInfo], now: u64) -> HashMap<String, Vec<MockCertInfo>> {
    let mut map = HashMap::new();
    for n in nodes {
        let ca_fp = sha1_hex(&format!("pve-root-ca-{}", n.node));
        let ssl_fp = sha1_hex(&format!("pve-ssl-{}-{}", n.node, n.ip));
        map.insert(
            n.node.clone(),
            vec![
                MockCertInfo {
                    filename: "pve-root-ca.pem".into(),
                    subject:
                        "/CN=Proxmox Virtual Environment/OU=prod-dc-01/O=PVE Cluster Manager CA"
                            .into(),
                    issuer:
                        "/CN=Proxmox Virtual Environment/OU=prod-dc-01/O=PVE Cluster Manager CA"
                            .into(),
                    fingerprint: format_colon_fingerprint(&ca_fp),
                    notbefore: now.saturating_sub(86_400 * 180),
                    notafter: now + 86_400 * 365 * 9,
                    san: vec![],
                    public_key_type: "rsaEncryption".into(),
                    public_key_bits: 4096,
                    custom: false,
                    acme: false,
                },
                MockCertInfo {
                    filename: "pve-ssl.pem".into(),
                    subject: format!(
                        "/OU=PVE Cluster Node/O=Proxmox Virtual Environment/CN={}.prod.local",
                        n.node
                    ),
                    issuer:
                        "/CN=Proxmox Virtual Environment/OU=prod-dc-01/O=PVE Cluster Manager CA"
                            .into(),
                    fingerprint: format_colon_fingerprint(&ssl_fp),
                    notbefore: now.saturating_sub(86_400 * 90),
                    notafter: now + 86_400 * 640,
                    san: vec![
                        n.node.clone(),
                        format!("{}.prod.local", n.node),
                        n.ip.clone(),
                    ],
                    public_key_type: "rsaEncryption".into(),
                    public_key_bits: 2048,
                    custom: false,
                    acme: false,
                },
            ],
        );
    }
    map
}

fn format_colon_fingerprint(hex_str: &str) -> String {
    hex_str
        .to_ascii_uppercase()
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join(":")
}

fn cert_to_json(c: &MockCertInfo) -> serde_json::Value {
    serde_json::json!({
        "filename": c.filename,
        "subject": c.subject,
        "issuer": c.issuer,
        "fingerprint": c.fingerprint,
        "notbefore": c.notbefore,
        "notafter": c.notafter,
        "san": c.san,
        "public-key-type": c.public_key_type,
        "public-key-bits": c.public_key_bits,
        "custom": c.custom,
        "acme": c.acme
    })
}

async fn handle_node_config_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let configs = ns.shared.node_configs.read().unwrap();
    let Some(cfg) = configs.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    pve_ok(serde_json::json!({
        "description": cfg.description,
        "wakeonlan": cfg.wakeonlan,
        "acme": cfg.acme,
        "acmedomain0": cfg.acmedomain0,
        "digest": node_config_digest(cfg)
    }))
}

async fn handle_node_config_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut configs = ns.shared.node_configs.write().unwrap();
    let Some(cfg) = configs.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(provided) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let current = node_config_digest(cfg);
        if provided != current {
            return pve_error(StatusCode::CONFLICT, "node config digest mismatch");
        }
    }
    if let Some(v) = payload.get("description").and_then(|v| v.as_str()) {
        cfg.description = v.to_string();
    }
    if let Some(v) = payload.get("wakeonlan").and_then(|v| v.as_str()) {
        cfg.wakeonlan = v.to_string();
    }
    if let Some(v) = payload.get("acme").and_then(|v| v.as_str()) {
        cfg.acme = v.to_string();
    }
    if let Some(v) = payload.get("acmedomain0").and_then(|v| v.as_str()) {
        cfg.acmedomain0 = v.to_string();
    }
    pve_ok(serde_json::json!({
        "description": cfg.description,
        "wakeonlan": cfg.wakeonlan,
        "acme": cfg.acme,
        "acmedomain0": cfg.acmedomain0,
        "digest": node_config_digest(cfg)
    }))
}

async fn handle_node_power_command(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let command = payload
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if command != "reboot" && command != "shutdown" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "command must be 'reboot' or 'shutdown'",
        );
    }

    {
        let mut nodes = ns.shared.nodes.write().unwrap();
        let Some(n) = nodes.iter_mut().find(|item| item.node == node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        if command == "reboot" {
            n.status = "online".to_string();
            n.uptime_base = 5;
        } else {
            n.status = "offline".to_string();
            n.uptime_base = 0;
        }
    }

    if command == "reboot" {
        if let Some(net) = ns.shared.node_networks.write().unwrap().get_mut(&node)
            && let Some(mut staged) = net.pending.take()
        {
            for iface in &mut staged {
                iface.active = iface.autostart;
            }
            net.active = staged;
        }
        append_node_journal(
            &ns.shared,
            &node,
            "systemd",
            "Node reboot completed cleanly; all services started.".into(),
        );
        let upid = ns.shared.record_task(
            &node,
            "srvreboot",
            "",
            &user,
            vec![
                format!("Rebooting Proxmox VE node {node}..."),
                "Stopping guests cleanly and restarting kernel...".into(),
                "TASK OK".into(),
            ],
        );
        pve_ok(serde_json::Value::String(upid))
    } else {
        {
            let mut guests = ns.shared.guests.write().unwrap();
            for g in guests.iter_mut().filter(|g| g.node == node) {
                if g.status == "running" {
                    g.status = "stopped".to_string();
                }
            }
        }
        append_node_journal(
            &ns.shared,
            &node,
            "systemd",
            "Node shutdown initiated by operator.".into(),
        );
        let upid = ns.shared.record_task(
            &node,
            "srvshutdown",
            "",
            &user,
            vec![
                format!("Shutting down Proxmox VE node {node}..."),
                "Stopped all running guests on node.".into(),
                "TASK OK".into(),
            ],
        );
        pve_ok(serde_json::Value::String(upid))
    }
}

async fn handle_node_wakeonlan(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let mac = {
        let configs = ns.shared.node_configs.read().unwrap();
        let Some(cfg) = configs.get(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        if cfg.wakeonlan.trim().is_empty() {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "No Wake-on-LAN MAC address configured for this node",
            );
        }
        cfg.wakeonlan.clone()
    };
    {
        let mut nodes = ns.shared.nodes.write().unwrap();
        if let Some(n) = nodes.iter_mut().find(|item| item.node == node) {
            n.status = "online".to_string();
            if n.uptime_base == 0 {
                n.uptime_base = 12;
            }
        }
    }
    append_node_journal(
        &ns.shared,
        &node,
        "pvedaemon",
        format!("Sent Wake-on-LAN magic packet to {mac}"),
    );
    let _upid = ns.shared.record_task(
        &node,
        "wakeonlan",
        "",
        &user,
        vec![
            format!("Sending Wake-on-LAN magic packet to {node} ({mac})..."),
            "Node reported online.".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(mac))
}

fn parse_vmid_filter(
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Option<BTreeSet<u32>> {
    let raw = payload.get("vms")?.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    let set: BTreeSet<u32> = raw
        .split(',')
        .filter_map(|s| s.trim().parse::<u32>().ok())
        .collect();
    if set.is_empty() { None } else { Some(set) }
}

async fn handle_node_startall(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    let payload = parse_pve_payload(&body);
    let filter = parse_vmid_filter(&payload);
    let mut started = Vec::new();
    {
        let mut guests = ns.shared.guests.write().unwrap();
        for g in guests.iter_mut() {
            if g.node != node || g.template == 1 {
                continue;
            }
            if let Some(ref set) = filter
                && !set.contains(&g.vmid)
            {
                continue;
            }
            if g.status != "running" {
                let pending_items: Vec<(String, serde_json::Value)> = g
                    .pending
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (k, v) in pending_items {
                    g.config.insert(k, v);
                }
                for dk in &g.pending_delete {
                    g.config.remove(dk);
                }
                g.pending.clear();
                g.pending_delete.clear();
                recalculate_guest_summary_from_config(g);
                g.status = "running".to_string();
                started.push(format!("{}/{} ({})", g.guest_type, g.vmid, g.name));
            }
        }
    }
    let mut logs = vec![format!("Starting all eligible guests on node {node}...")];
    if started.is_empty() {
        logs.push("All eligible guests are already running.".into());
    } else {
        for s in &started {
            logs.push(format!("Started {s}"));
        }
    }
    logs.push("TASK OK".into());
    let upid = ns.shared.record_task(&node, "startall", "", &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_stopall(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    let payload = parse_pve_payload(&body);
    let filter = parse_vmid_filter(&payload);
    let mut stopped = Vec::new();
    {
        let mut guests = ns.shared.guests.write().unwrap();
        for g in guests.iter_mut() {
            if g.node != node || g.template == 1 {
                continue;
            }
            if let Some(ref set) = filter
                && !set.contains(&g.vmid)
            {
                continue;
            }
            if g.status == "running" || g.status == "paused" {
                g.status = "stopped".to_string();
                stopped.push(format!("{}/{} ({})", g.guest_type, g.vmid, g.name));
            }
        }
    }
    let mut logs = vec![format!("Stopping all running guests on node {node}...")];
    if stopped.is_empty() {
        logs.push("No running guests to stop.".into());
    } else {
        for s in &stopped {
            logs.push(format!("Stopped {s}"));
        }
    }
    logs.push("TASK OK".into());
    let upid = ns.shared.record_task(&node, "stopall", "", &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_migrateall(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let target = payload
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if target.is_empty() || target == node {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "target must be a different cluster node",
        );
    }
    {
        let nodes = ns.shared.nodes.read().unwrap();
        if !nodes.iter().any(|n| n.node == node) {
            return pve_error(StatusCode::NOT_FOUND, "source node not found");
        }
        if !nodes
            .iter()
            .any(|n| n.node == target && n.status == "online")
        {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("target node '{target}' not found or offline"),
            );
        }
    }
    let filter = parse_vmid_filter(&payload);
    let mut moved = Vec::new();
    {
        let mut guests = ns.shared.guests.write().unwrap();
        for g in guests.iter_mut() {
            if g.node != node || g.template == 1 {
                continue;
            }
            if let Some(ref set) = filter
                && !set.contains(&g.vmid)
            {
                continue;
            }
            g.node = target.clone();
            moved.push(format!("{}/{} ({})", g.guest_type, g.vmid, g.name));
        }
    }
    let mut logs = vec![format!(
        "Evacuating guests from {node} to {target} (bulk migrateall)..."
    )];
    if moved.is_empty() {
        logs.push("No eligible guests found to migrate.".into());
    } else {
        for m in &moved {
            logs.push(format!("Migrated {m} -> {target}"));
        }
    }
    logs.push("TASK OK".into());
    append_node_journal(
        &ns.shared,
        &node,
        "pvedaemon",
        format!("Evacuated {} guest(s) to {target}", moved.len()),
    );
    let upid = ns
        .shared
        .record_task(&node, "migrateall", &target, &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_services_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_services.read().unwrap();
    let Some(svcs) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let items: Vec<serde_json::Value> = svcs
        .iter()
        .map(|s| {
            serde_json::json!({
                "service": s.service,
                "name": s.name,
                "desc": s.desc,
                "state": s.state,
                "unit-state": s.unit_state,
                "active-state": if s.state == "running" { "active" } else { "inactive" }
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_node_service_action(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, service, action)): Path<(String, String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !matches!(action.as_str(), "start" | "stop" | "restart" | "reload") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "service action must be start, stop, restart, or reload",
        );
    }
    {
        let mut map = ns.shared.node_services.write().unwrap();
        let Some(svcs) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(svc) = svcs
            .iter_mut()
            .find(|s| s.service == service || s.name == service)
        else {
            return pve_error(StatusCode::NOT_FOUND, "service not found");
        };
        svc.state = match action.as_str() {
            "stop" => "stopped".to_string(),
            _ => "running".to_string(),
        };
    }
    append_node_journal(
        &ns.shared,
        &node,
        "systemd",
        format!("Service {service} {action} completed."),
    );
    let task_type = format!("srv{action}");
    let upid = ns.shared.record_task(
        &node,
        &task_type,
        &service,
        &user,
        vec![
            format!("systemctl {action} {service}.service"),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

#[derive(Deserialize)]
struct SyslogQuery {
    #[serde(default)]
    start: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    service: Option<String>,
}

async fn handle_node_syslog(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    Query(query): Query<SyslogQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_journals.read().unwrap();
    let Some(entries) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let svc_filter = query
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let filtered: Vec<&MockJournalEntry> = entries
        .iter()
        .filter(|e| svc_filter.is_none_or(|f| e.service.eq_ignore_ascii_case(f)))
        .collect();
    let start = query.start.unwrap_or(0);
    let limit = query.limit.unwrap_or(200).min(2000);
    let slice: Vec<serde_json::Value> = filtered
        .into_iter()
        .skip(start)
        .take(limit)
        .enumerate()
        .map(|(idx, e)| serde_json::json!({ "n": start + idx + 1, "t": e.text }))
        .collect();
    pve_ok(serde_json::Value::Array(slice))
}

#[derive(Deserialize)]
struct JournalQuery {
    #[serde(default)]
    lastentries: Option<usize>,
}

async fn handle_node_journal(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    Query(query): Query<JournalQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_journals.read().unwrap();
    let Some(entries) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let n = query.lastentries.unwrap_or(200).min(2000);
    let start = entries.len().saturating_sub(n);
    let lines: Vec<serde_json::Value> = entries[start..]
        .iter()
        .map(|e| serde_json::Value::String(e.text.clone()))
        .collect();
    pve_ok(serde_json::Value::Array(lines))
}

async fn handle_node_dns_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_dns.read().unwrap();
    let Some(dns) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    pve_ok(serde_json::json!({
        "search": dns.search,
        "dns1": dns.dns1,
        "dns2": dns.dns2,
        "dns3": dns.dns3
    }))
}

async fn handle_node_dns_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut map = ns.shared.node_dns.write().unwrap();
    let Some(dns) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(v) = payload.get("search").and_then(|v| v.as_str()) {
        dns.search = v.trim().to_string();
    }
    if let Some(v) = payload.get("dns1").and_then(|v| v.as_str()) {
        dns.dns1 = v.trim().to_string();
    }
    if let Some(v) = payload.get("dns2").and_then(|v| v.as_str()) {
        dns.dns2 = v.trim().to_string();
    }
    if let Some(v) = payload.get("dns3").and_then(|v| v.as_str()) {
        dns.dns3 = v.trim().to_string();
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_hosts_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_hosts.read().unwrap();
    let Some(data) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    pve_ok(serde_json::json!({
        "data": data,
        "digest": sha1_hex(data)
    }))
}

async fn handle_node_hosts_post(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(new_data) = payload.get("data").and_then(|v| v.as_str()) else {
        return pve_error(StatusCode::BAD_REQUEST, "missing 'data' field");
    };
    let mut map = ns.shared.node_hosts.write().unwrap();
    let Some(cur) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(provided) = payload
        .get("digest")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let current_digest = sha1_hex(cur);
        if provided != current_digest {
            return pve_error(StatusCode::CONFLICT, "/etc/hosts digest mismatch");
        }
    }
    *cur = new_data.to_string();
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_time_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_timezones.read().unwrap();
    let Some(tz) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let now = current_unix_secs();
    pve_ok(serde_json::json!({
        "timezone": tz,
        "time": now,
        "localtime": now
    }))
}

async fn handle_node_time_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(tz) = payload
        .get("timezone")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return pve_error(StatusCode::BAD_REQUEST, "timezone is required");
    };
    let mut map = ns.shared.node_timezones.write().unwrap();
    let Some(cur) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    *cur = tz.to_string();
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_network(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    Query(query): Query<NetworkQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_networks.read().unwrap();
    let Some(net) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let digest = network_state_digest(net);
    let active_txt = render_interfaces_file(&net.active);
    let changes = net.pending.as_ref().and_then(|p| {
        let diff = compute_unified_diff(&active_txt, &render_interfaces_file(p));
        if diff.is_empty() { None } else { Some(diff) }
    });
    let effective = net.pending.as_ref().unwrap_or(&net.active);
    let mut ifaces: Vec<serde_json::Value> = effective
        .iter()
        .map(|item| {
            let is_mod = net.pending.is_some()
                && net.active.iter().find(|a| a.iface == item.iface) != Some(item);
            net_iface_to_json(item, &digest, is_mod)
        })
        .collect();
    if let Some(filter) = query.iface_type.as_deref() {
        if filter == "any_bridge" || filter == "bridge" {
            ifaces.retain(|i| i["type"] == "bridge" || i["type"] == "OVSBridge");
        } else if !filter.is_empty() {
            ifaces.retain(|i| i["type"] == filter);
        }
    }
    let mut envelope = serde_json::json!({ "data": ifaces });
    if let Some(diff) = changes {
        envelope["changes"] = serde_json::Value::String(diff);
    }
    (StatusCode::OK, Json(envelope)).into_response()
}

fn opt_nonempty_str(
    payload: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    payload
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn opt_u32_val(payload: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<u32> {
    payload.get(key).and_then(|v| match v {
        serde_json::Value::Number(n) => n.as_u64().and_then(|u| u32::try_from(u).ok()),
        serde_json::Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    })
}

async fn handle_node_network_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(iface_name) = opt_nonempty_str(&payload, "iface") else {
        return pve_error(StatusCode::BAD_REQUEST, "iface is required");
    };
    let Some(iface_type) = opt_nonempty_str(&payload, "type") else {
        return pve_error(StatusCode::BAD_REQUEST, "type is required");
    };
    if !matches!(iface_type.as_str(), "bridge" | "bond" | "vlan" | "eth") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "unsupported interface type (expected bridge, bond, vlan, or eth)",
        );
    }

    let cidr = opt_nonempty_str(&payload, "cidr");
    if let Some(ref c) = cidr
        && !validate_mock_cidr(c)
    {
        return pve_error(StatusCode::BAD_REQUEST, "invalid CIDR address");
    }
    let address = cidr
        .as_deref()
        .and_then(|c| c.split_once('/').map(|(ip, _)| ip.to_string()));
    let gateway = opt_nonempty_str(&payload, "gateway");
    if let Some(ref gw) = gateway
        && gw.parse::<std::net::IpAddr>().is_err()
    {
        return pve_error(StatusCode::BAD_REQUEST, "invalid gateway IP address");
    }

    let mut map = ns.shared.node_networks.write().unwrap();
    let Some(net) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(provided) = opt_nonempty_str(&payload, "digest") {
        let cur_digest = network_state_digest(net);
        if provided != cur_digest {
            return pve_error(StatusCode::CONFLICT, "network config digest mismatch");
        }
    }

    let staged = net.pending.get_or_insert_with(|| net.active.clone());
    if staged.iter().any(|i| i.iface == iface_name) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("interface '{iface_name}' already exists"),
        );
    }

    let existing_names: BTreeSet<String> = staged.iter().map(|i| i.iface.clone()).collect();
    let bridge_ports = opt_nonempty_str(&payload, "bridge_ports");
    if let Some(ref ports) = bridge_ports {
        for p in ports.split_whitespace() {
            let base = p.split('.').next().unwrap_or(p);
            if p != "none" && !existing_names.contains(base) {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("bridge port '{p}' does not exist on {node}"),
                );
            }
        }
    }
    let slaves = opt_nonempty_str(&payload, "slaves");
    if let Some(ref sl) = slaves {
        for s in sl.split_whitespace() {
            if !existing_names.contains(s) {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("bond slave '{s}' does not exist on {node}"),
                );
            }
        }
    }
    let vlan_raw_device = opt_nonempty_str(&payload, "vlan-raw-device");
    if iface_type == "vlan"
        && let Some(ref raw_dev) = vlan_raw_device
        && !existing_names.contains(raw_dev)
    {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("vlan-raw-device '{raw_dev}' does not exist on {node}"),
        );
    }

    let autostart = if payload.contains_key("autostart") {
        if is_truthy_val(payload.get("autostart")) {
            1
        } else {
            0
        }
    } else {
        1
    };
    let vlan_id = opt_u32_val(&payload, "vlan-id").and_then(|v| u16::try_from(v).ok());
    let new_iface = MockNetIface {
        iface: iface_name,
        iface_type: iface_type.clone(),
        active: 0,
        autostart,
        method: if cidr.is_some() {
            "static".to_string()
        } else {
            "manual".to_string()
        },
        cidr,
        address,
        gateway,
        cidr6: opt_nonempty_str(&payload, "cidr6"),
        gateway6: opt_nonempty_str(&payload, "gateway6"),
        mtu: opt_u32_val(&payload, "mtu"),
        bridge_ports,
        bridge_vlan_aware: if iface_type == "bridge" {
            Some(if is_truthy_val(payload.get("bridge_vlan_aware")) {
                1
            } else {
                0
            })
        } else {
            None
        },
        bridge_vids: opt_nonempty_str(&payload, "bridge_vids"),
        slaves,
        bond_mode: opt_nonempty_str(&payload, "bond_mode"),
        bond_primary: opt_nonempty_str(&payload, "bond-primary"),
        bond_xmit_hash_policy: opt_nonempty_str(&payload, "bond_xmit_hash_policy"),
        vlan_id,
        vlan_raw_device,
        comments: opt_nonempty_str(&payload, "comments"),
    };
    staged.push(new_iface);
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_network_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, iface_name)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut map = ns.shared.node_networks.write().unwrap();
    let Some(net) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(provided) = opt_nonempty_str(&payload, "digest") {
        let cur_digest = network_state_digest(net);
        if provided != cur_digest {
            return pve_error(StatusCode::CONFLICT, "network config digest mismatch");
        }
    }
    let staged = net.pending.get_or_insert_with(|| net.active.clone());
    let Some(iface) = staged.iter_mut().find(|i| i.iface == iface_name) else {
        return pve_error(StatusCode::NOT_FOUND, "network interface not found");
    };

    if let Some(del_str) = opt_nonempty_str(&payload, "delete") {
        for key in del_str.split(',').map(str::trim) {
            match key {
                "cidr" | "address" => {
                    iface.cidr = None;
                    iface.address = None;
                    iface.method = "manual".to_string();
                }
                "gateway" => iface.gateway = None,
                "cidr6" => iface.cidr6 = None,
                "gateway6" => iface.gateway6 = None,
                "mtu" => iface.mtu = None,
                "bridge_ports" => iface.bridge_ports = None,
                "bridge_vids" => iface.bridge_vids = None,
                "slaves" => iface.slaves = None,
                "bond-primary" => iface.bond_primary = None,
                "bond_xmit_hash_policy" => iface.bond_xmit_hash_policy = None,
                "comments" => iface.comments = None,
                _ => {}
            }
        }
    }

    if let Some(v) = payload.get("cidr").and_then(|v| v.as_str()) {
        let t = v.trim();
        if t.is_empty() {
            iface.cidr = None;
            iface.address = None;
            iface.method = "manual".to_string();
        } else {
            if !validate_mock_cidr(t) {
                return pve_error(StatusCode::BAD_REQUEST, "invalid CIDR address");
            }
            iface.cidr = Some(t.to_string());
            iface.address = t.split_once('/').map(|(ip, _)| ip.to_string());
            iface.method = "static".to_string();
        }
    }
    if let Some(v) = payload.get("gateway").and_then(|v| v.as_str()) {
        let t = v.trim();
        if t.is_empty() {
            iface.gateway = None;
        } else if t.parse::<std::net::IpAddr>().is_err() {
            return pve_error(StatusCode::BAD_REQUEST, "invalid gateway IP address");
        } else {
            iface.gateway = Some(t.to_string());
        }
    }
    if payload.contains_key("autostart") {
        iface.autostart = if is_truthy_val(payload.get("autostart")) {
            1
        } else {
            0
        };
    }
    if let Some(mtu) = opt_u32_val(&payload, "mtu") {
        iface.mtu = Some(mtu);
    }
    if let Some(v) = payload.get("bridge_ports").and_then(|v| v.as_str()) {
        let t = v.trim();
        iface.bridge_ports = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    if payload.contains_key("bridge_vlan_aware") {
        iface.bridge_vlan_aware = Some(if is_truthy_val(payload.get("bridge_vlan_aware")) {
            1
        } else {
            0
        });
    }
    if let Some(v) = payload.get("bridge_vids").and_then(|v| v.as_str()) {
        let t = v.trim();
        iface.bridge_vids = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    if let Some(v) = payload.get("slaves").and_then(|v| v.as_str()) {
        let t = v.trim();
        iface.slaves = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    if let Some(v) = opt_nonempty_str(&payload, "bond_mode") {
        iface.bond_mode = Some(v);
    }
    if let Some(v) = payload.get("bond-primary").and_then(|v| v.as_str()) {
        let t = v.trim();
        iface.bond_primary = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    if let Some(v) = payload
        .get("bond_xmit_hash_policy")
        .and_then(|v| v.as_str())
    {
        let t = v.trim();
        iface.bond_xmit_hash_policy = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    if let Some(vid) = opt_u32_val(&payload, "vlan-id").and_then(|v| u16::try_from(v).ok()) {
        iface.vlan_id = Some(vid);
    }
    if let Some(v) = opt_nonempty_str(&payload, "vlan-raw-device") {
        iface.vlan_raw_device = Some(v);
    }
    if let Some(v) = payload.get("comments").and_then(|v| v.as_str()) {
        let t = v.trim();
        iface.comments = if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }

    pve_ok(serde_json::Value::Null)
}

#[derive(Deserialize)]
struct DigestQuery {
    #[serde(default)]
    digest: Option<String>,
}

async fn handle_node_network_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, iface_name)): Path<(String, String)>,
    Query(query): Query<DigestQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut map = ns.shared.node_networks.write().unwrap();
    let Some(net) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(provided) = query.digest.as_deref().filter(|s| !s.is_empty()) {
        let cur_digest = network_state_digest(net);
        if provided != cur_digest {
            return pve_error(StatusCode::CONFLICT, "network config digest mismatch");
        }
    }
    let staged = net.pending.get_or_insert_with(|| net.active.clone());
    let Some(pos) = staged.iter().position(|i| i.iface == iface_name) else {
        return pve_error(StatusCode::NOT_FOUND, "network interface not found");
    };
    if staged[pos].iface_type == "eth" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot delete physical network interface",
        );
    }
    for other in staged.iter() {
        if other.iface == iface_name {
            continue;
        }
        let referenced = other
            .bridge_ports
            .as_deref()
            .is_some_and(|p| p.split_whitespace().any(|tok| tok == iface_name))
            || other
                .slaves
                .as_deref()
                .is_some_and(|s| s.split_whitespace().any(|tok| tok == iface_name))
            || other.vlan_raw_device.as_deref() == Some(iface_name.as_str());
        if referenced {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!(
                    "interface '{iface_name}' is referenced by '{}'",
                    other.iface
                ),
            );
        }
    }
    staged.remove(pos);
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_network_apply(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let applied_count = {
        let mut map = ns.shared.node_networks.write().unwrap();
        let Some(net) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        if let Some(mut staged) = net.pending.take() {
            for iface in &mut staged {
                iface.active = iface.autostart;
            }
            let count = staged.len();
            net.active = staged;
            count
        } else {
            net.active.len()
        }
    };
    append_node_journal(
        &ns.shared,
        &node,
        "ifreload",
        format!("Applied /etc/network/interfaces.new ({applied_count} interfaces reloaded)."),
    );
    let upid = ns.shared.record_task(
        &node,
        "srvreload",
        "networking",
        &user,
        vec![
            format!("Applying pending network configuration on {node} (ifreload -a)..."),
            format!("Reloaded {applied_count} interfaces without dropping management link."),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_network_revert(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut map = ns.shared.node_networks.write().unwrap();
    let Some(net) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    net.pending = None;
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_disks_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_disks.read().unwrap();
    let Some(disks) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let items: Vec<serde_json::Value> = disks
        .iter()
        .map(|d| {
            serde_json::json!({
                "devpath": d.devpath,
                "model": d.model,
                "serial": d.serial,
                "vendor": d.vendor,
                "size": d.size,
                "type": d.disk_type,
                "used": d.used,
                "gpt": d.gpt,
                "health": d.health,
                "wearout": d.wearout,
                "rpm": d.rpm
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

#[derive(Deserialize)]
struct SmartQuery {
    disk: String,
}

async fn handle_node_disks_smart(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    Query(query): Query<SmartQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_disks.read().unwrap();
    let Some(disks) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let Some(d) = disks.iter().find(|d| d.devpath == query.disk) else {
        return pve_error(StatusCode::NOT_FOUND, "disk not found on node");
    };
    let temp_c = if d.disk_type == "nvme" { 38 } else { 31 };
    let used_pct = 100u8.saturating_sub(d.wearout);
    let attrs = vec![
        serde_json::json!({ "id": "1", "name": "Critical_Warning", "value": 100, "worst": 100, "threshold": 0, "raw": "0x00", "fail": "-" }),
        serde_json::json!({ "id": "2", "name": "Temperature_Celsius", "value": 100 - temp_c, "worst": 55, "threshold": 0, "raw": format!("{temp_c} C"), "fail": "-" }),
        serde_json::json!({ "id": "3", "name": "Available_Spare", "value": d.wearout, "worst": d.wearout, "threshold": 10, "raw": format!("{}%", d.wearout), "fail": "-" }),
        serde_json::json!({ "id": "5", "name": "Percentage_Used", "value": 100 - used_pct, "worst": 100 - used_pct, "threshold": 0, "raw": format!("{used_pct}%"), "fail": "-" }),
        serde_json::json!({ "id": "9", "name": "Power_On_Hours", "value": 99, "worst": 99, "threshold": 0, "raw": "4128", "fail": "-" }),
        serde_json::json!({ "id": "12", "name": "Power_Cycle_Count", "value": 100, "worst": 100, "threshold": 0, "raw": "24", "fail": "-" }),
        serde_json::json!({ "id": "14", "name": "Media_and_Data_Integrity_Errors", "value": 100, "worst": 100, "threshold": 0, "raw": "0", "fail": "-" }),
    ];
    let text = format!(
        "Model Number: {}\nSerial Number: {}\nSMART overall-health self-assessment test result: {}\nTemperature: {} Celsius\nAvailable Spare: {}%\nPercentage Used: {}%\nPower On Hours: 4,128\nMedia and Data Integrity Errors: 0\n",
        d.model, d.serial, d.health, temp_c, d.wearout, used_pct
    );
    pve_ok(serde_json::json!({
        "health": d.health,
        "type": if d.disk_type == "nvme" { "text" } else { "ata" },
        "text": text,
        "attributes": attrs
    }))
}

async fn handle_node_disks_initgpt(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(disk_path) = opt_nonempty_str(&payload, "disk") else {
        return pve_error(StatusCode::BAD_REQUEST, "disk is required");
    };
    {
        let mut map = ns.shared.node_disks.write().unwrap();
        let Some(disks) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(d) = disks.iter_mut().find(|d| d.devpath == disk_path) else {
            return pve_error(StatusCode::NOT_FOUND, "disk not found");
        };
        if d.used != "unused" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("disk '{disk_path}' is already in use by {}", d.used),
            );
        }
        d.gpt = 1;
    }
    let upid = ns.shared.record_task(
        &node,
        "diskinit",
        &disk_path,
        &user,
        vec![
            format!("Initializing GPT partition table on {disk_path} ({node})..."),
            "sgdisk -Z / written protective MBR + GPT header".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_disks_wipedisk(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(disk_path) = opt_nonempty_str(&payload, "disk") else {
        return pve_error(StatusCode::BAD_REQUEST, "disk is required");
    };
    {
        let mut map = ns.shared.node_disks.write().unwrap();
        let Some(disks) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(d) = disks.iter_mut().find(|d| d.devpath == disk_path) else {
            return pve_error(StatusCode::NOT_FOUND, "disk not found");
        };
        if d.used != "unused" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("cannot wipe disk '{disk_path}': in use by {}", d.used),
            );
        }
        d.gpt = 0;
    }
    let upid = ns.shared.record_task(
        &node,
        "wipedisk",
        &disk_path,
        &user,
        vec![
            format!("Wiping partition table and filesystem signatures on {disk_path}..."),
            "wipefs --all completed cleanly".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_disks_lvm_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_lvm.read().unwrap();
    let Some(vgs) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let children: Vec<serde_json::Value> = vgs
        .iter()
        .map(|vg| {
            serde_json::json!({
                "name": vg.name,
                "size": vg.size,
                "free": vg.free,
                "lvcount": vg.lvcount,
                "leaf": 0,
                "children": [
                    { "name": vg.device, "size": vg.size, "free": vg.free, "leaf": 1 }
                ]
            })
        })
        .collect();
    pve_ok(serde_json::json!({ "leaf": 0, "children": children }))
}

async fn handle_node_disks_lvm_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "name is required");
    };
    let Some(device) = opt_nonempty_str(&payload, "device") else {
        return pve_error(StatusCode::BAD_REQUEST, "device is required");
    };
    let add_storage = payload
        .get("add_storage")
        .map(|v| is_truthy_val(Some(v)))
        .unwrap_or(true);

    let disk_size = {
        let mut dmap = ns.shared.node_disks.write().unwrap();
        let Some(disks) = dmap.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(d) = disks.iter_mut().find(|d| d.devpath == device) else {
            return pve_error(StatusCode::NOT_FOUND, "disk not found");
        };
        if d.used != "unused" {
            return pve_error(StatusCode::BAD_REQUEST, "disk is not unused");
        }
        d.used = "LVM".to_string();
        d.gpt = 1;
        d.size
    };

    {
        let mut lmap = ns.shared.node_lvm.write().unwrap();
        let list = lmap.entry(node.clone()).or_default();
        if list.iter().any(|v| v.name == name) {
            return pve_error(StatusCode::BAD_REQUEST, "LVM volume group already exists");
        }
        list.push(MockLvmVg {
            name: name.clone(),
            size: disk_size,
            free: disk_size,
            lvcount: 0,
            device: device.clone(),
        });
    }
    if add_storage {
        ns.shared.storages.write().unwrap().push(MockStorage {
            storage: name.clone(),
            node: node.clone(),
            storage_type: "lvm".into(),
            content: "images,rootdir".into(),
            status: "available".into(),
            shared: 0,
            total: disk_size,
            used: 0,
        });
    }
    let upid = ns.shared.record_task(
        &node,
        "lvmcreate",
        &name,
        &user,
        vec![
            format!("Creating LVM Volume Group '{name}' on {device}..."),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_disks_lvmthin_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_lvmthin.read().unwrap();
    let Some(list) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    pve_ok(serde_json::json!(list))
}

async fn handle_node_disks_lvmthin_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "name is required");
    };
    let Some(device) = opt_nonempty_str(&payload, "device") else {
        return pve_error(StatusCode::BAD_REQUEST, "device is required");
    };
    let add_storage = payload
        .get("add_storage")
        .map(|v| is_truthy_val(Some(v)))
        .unwrap_or(true);

    let disk_size = {
        let mut dmap = ns.shared.node_disks.write().unwrap();
        let Some(disks) = dmap.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(d) = disks.iter_mut().find(|d| d.devpath == device) else {
            return pve_error(StatusCode::NOT_FOUND, "disk not found");
        };
        if d.used != "unused" {
            return pve_error(StatusCode::BAD_REQUEST, "disk is not unused");
        }
        d.used = "LVM-Thin".to_string();
        d.gpt = 1;
        d.size
    };

    ns.shared
        .node_lvmthin
        .write()
        .unwrap()
        .entry(node.clone())
        .or_default()
        .push(MockLvmThin {
            lv: name.clone(),
            vg: name.clone(),
            lv_size: disk_size,
            used: 0,
            metadata_size: 4 * GIB,
            metadata_used: 16 * 1024 * 1024,
        });
    if add_storage {
        ns.shared.storages.write().unwrap().push(MockStorage {
            storage: name.clone(),
            node: node.clone(),
            storage_type: "lvmthin".into(),
            content: "images,rootdir".into(),
            status: "available".into(),
            shared: 0,
            total: disk_size,
            used: 0,
        });
    }
    let upid = ns.shared.record_task(
        &node,
        "lvmthincreate",
        &name,
        &user,
        vec![
            format!("Creating LVM-Thin pool '{name}' on {device}..."),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_disks_dir_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_directories.read().unwrap();
    let Some(list) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    pve_ok(serde_json::json!(list))
}

async fn handle_node_disks_dir_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "name is required");
    };
    let Some(device) = opt_nonempty_str(&payload, "device") else {
        return pve_error(StatusCode::BAD_REQUEST, "device is required");
    };
    let filesystem = opt_nonempty_str(&payload, "filesystem").unwrap_or_else(|| "ext4".into());
    if filesystem != "ext4" && filesystem != "xfs" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "filesystem must be 'ext4' or 'xfs'",
        );
    }
    let add_storage = payload
        .get("add_storage")
        .map(|v| is_truthy_val(Some(v)))
        .unwrap_or(true);

    let disk_size = {
        let mut dmap = ns.shared.node_disks.write().unwrap();
        let Some(disks) = dmap.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(d) = disks.iter_mut().find(|d| d.devpath == device) else {
            return pve_error(StatusCode::NOT_FOUND, "disk not found");
        };
        if d.used != "unused" {
            return pve_error(StatusCode::BAD_REQUEST, "disk is not unused");
        }
        d.used = filesystem.clone();
        d.gpt = 1;
        d.size
    };
    let mount_path = format!("/mnt/pve/{name}");
    ns.shared
        .node_directories
        .write()
        .unwrap()
        .entry(node.clone())
        .or_default()
        .push(MockDirectoryStorage {
            path: mount_path.clone(),
            device: format!("{device}1"),
            filesystem: filesystem.clone(),
            unitfile: format!("mnt-pve-{name}.mount"),
        });
    if add_storage {
        ns.shared.storages.write().unwrap().push(MockStorage {
            storage: name.clone(),
            node: node.clone(),
            storage_type: "dir".into(),
            content: "iso,vztmpl,backup,images,rootdir".into(),
            status: "available".into(),
            shared: 0,
            total: disk_size,
            used: 0,
        });
    }
    let upid = ns.shared.record_task(
        &node,
        "dircreate",
        &name,
        &user,
        vec![
            format!("Formatting {device} as {filesystem} and mounting {mount_path}..."),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_disks_zfs_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_zfs.read().unwrap();
    let Some(pools) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let items: Vec<serde_json::Value> = pools
        .iter()
        .map(|p| {
            serde_json::json!({
                "name": p.name,
                "size": p.size,
                "alloc": p.alloc,
                "free": p.free,
                "frag": p.frag,
                "dedup": p.dedup,
                "health": p.health,
                "raidlevel": p.raidlevel,
                "compression": p.compression,
                "ashift": p.ashift,
                "scan": p.scan
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_node_disks_zfs_detail(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, pool_name)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_zfs.read().unwrap();
    let Some(pools) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let Some(p) = pools.iter().find(|p| p.name == pool_name) else {
        return pve_error(StatusCode::NOT_FOUND, "ZFS pool not found");
    };
    let leaf_nodes: Vec<serde_json::Value> = p
        .devices
        .iter()
        .map(|dev| {
            serde_json::json!({
                "name": dev,
                "state": "ONLINE",
                "read": 0,
                "write": 0,
                "cksum": 0,
                "leaf": 1
            })
        })
        .collect();
    let children = if p.raidlevel == "single" {
        leaf_nodes
    } else {
        vec![serde_json::json!({
            "name": format!("{}-0", p.raidlevel),
            "state": "ONLINE",
            "read": 0,
            "write": 0,
            "cksum": 0,
            "leaf": 0,
            "children": leaf_nodes
        })]
    };
    pve_ok(serde_json::json!({
        "name": p.name,
        "state": p.health,
        "status": "Pool is healthy and online.",
        "action": "",
        "scan": p.scan,
        "errors": "No known data errors",
        "size": p.size,
        "alloc": p.alloc,
        "free": p.free,
        "compression": p.compression,
        "ashift": p.ashift,
        "raidlevel": p.raidlevel,
        "children": children
    }))
}

async fn handle_node_disks_zfs_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "pool name is required");
    };
    let raidlevel = opt_nonempty_str(&payload, "raidlevel").unwrap_or_else(|| "single".into());
    let devices_raw = opt_nonempty_str(&payload, "devices").unwrap_or_default();
    let devices: Vec<String> = devices_raw
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let min_devs = match raidlevel.as_str() {
        "single" => 1,
        "mirror" => 2,
        "raidz" => 3,
        "raid10" | "raidz2" => 4,
        "raidz3" => 5,
        _ => return pve_error(StatusCode::BAD_REQUEST, "invalid ZFS raidlevel"),
    };
    if devices.len() < min_devs || (raidlevel == "raid10" && !devices.len().is_multiple_of(2)) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("raidlevel '{raidlevel}' requires at least {min_devs} unused disks"),
        );
    }
    let compression = opt_nonempty_str(&payload, "compression").unwrap_or_else(|| "lz4".into());
    let ashift = opt_u32_val(&payload, "ashift").unwrap_or(12);
    let add_storage = payload
        .get("add_storage")
        .map(|v| is_truthy_val(Some(v)))
        .unwrap_or(true);

    {
        let zmap = ns.shared.node_zfs.read().unwrap();
        if zmap
            .get(&node)
            .is_some_and(|list| list.iter().any(|p| p.name == name))
        {
            return pve_error(StatusCode::BAD_REQUEST, "ZFS pool already exists");
        }
    }

    let usable_size = {
        let mut dmap = ns.shared.node_disks.write().unwrap();
        let Some(disks) = dmap.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let mut sizes = Vec::new();
        for dev in &devices {
            let Some(d) = disks.iter().find(|d| d.devpath == *dev) else {
                return pve_error(StatusCode::NOT_FOUND, &format!("disk '{dev}' not found"));
            };
            if d.used != "unused" {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("disk '{dev}' is already in use by {}", d.used),
                );
            }
            sizes.push(d.size);
        }
        for dev in &devices {
            if let Some(d) = disks.iter_mut().find(|d| d.devpath == *dev) {
                d.used = "ZFS".to_string();
                d.gpt = 1;
            }
        }
        let min_sz = sizes.iter().copied().min().unwrap_or(GIB);
        match raidlevel.as_str() {
            "single" => sizes.iter().sum(),
            "mirror" => min_sz,
            "raid10" => min_sz * (sizes.len() as u64 / 2),
            "raidz" => min_sz * (sizes.len() as u64 - 1),
            "raidz2" => min_sz * (sizes.len() as u64 - 2),
            "raidz3" => min_sz * (sizes.len() as u64 - 3),
            _ => min_sz,
        }
    };

    ns.shared
        .node_zfs
        .write()
        .unwrap()
        .entry(node.clone())
        .or_default()
        .push(MockZfsPool {
            name: name.clone(),
            size: usable_size,
            alloc: 16 * 1024 * 1024,
            free: usable_size.saturating_sub(16 * 1024 * 1024),
            frag: 0,
            dedup: 1.0,
            health: "ONLINE".into(),
            raidlevel: raidlevel.clone(),
            compression: compression.clone(),
            ashift,
            devices: devices.clone(),
            scan: "none requested".into(),
        });
    if add_storage {
        ns.shared.storages.write().unwrap().push(MockStorage {
            storage: name.clone(),
            node: node.clone(),
            storage_type: "zfspool".into(),
            content: "images,rootdir".into(),
            status: "available".into(),
            shared: 0,
            total: usable_size,
            used: 16 * 1024 * 1024,
        });
    }
    append_node_journal(
        &ns.shared,
        &node,
        "zfs-zed",
        format!(
            "Created ZFS pool '{name}' ({raidlevel}, ashift={ashift}, compression={compression}) on {}",
            devices.join(", ")
        ),
    );
    let upid = ns.shared.record_task(
        &node,
        "zfscreate",
        &name,
        &user,
        vec![
            format!(
                "zpool create -o ashift={ashift} -O compression={compression} {name} {} {}",
                if raidlevel == "single" {
                    ""
                } else {
                    &raidlevel
                },
                devices.join(" ")
            ),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_disks_zfs_scrub(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, pool_name)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let now = current_unix_secs();
    {
        let mut map = ns.shared.node_zfs.write().unwrap();
        let Some(pools) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(p) = pools.iter_mut().find(|p| p.name == pool_name) else {
            return pve_error(StatusCode::NOT_FOUND, "ZFS pool not found");
        };
        p.scan = format!("scrub repaired 0B in 00:00:03 with 0 errors on timestamp {now}");
    }
    append_node_journal(
        &ns.shared,
        &node,
        "zfs-zed",
        format!("Scrub completed on ZFS pool '{pool_name}' with 0 errors."),
    );
    let upid = ns.shared.record_task(
        &node,
        "zfsscrub",
        &pool_name,
        &user,
        vec![
            format!("Starting zpool scrub on '{pool_name}' ({node})..."),
            "Scrub repaired 0B with 0 checksum errors.".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_ceph_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let quorum_names: Vec<String> = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .map(|n| n.node.clone())
        .collect();
    let num_mons = quorum_names.len();
    let osds = ns.shared.ceph_osds.read().unwrap();
    let num_osds = osds.len();
    let num_up_osds = osds.iter().filter(|o| o.status == "up").count();
    let num_in_osds = osds.iter().filter(|o| o.in_cluster == 1).count();
    let health_status = if num_osds == 0 || num_up_osds < num_osds || num_in_osds < num_osds {
        "HEALTH_WARN"
    } else {
        "HEALTH_OK"
    };
    let bytes_total: u64 = osds.iter().map(|o| o.total_space).sum();
    let bytes_used: u64 = osds.iter().map(|o| o.bytes_used).sum();
    let bytes_avail = bytes_total.saturating_sub(bytes_used);
    let num_pgs: u64 = ns
        .shared
        .ceph_pools
        .read()
        .unwrap()
        .iter()
        .filter_map(|p| p.get("pg_num").and_then(|v| v.as_u64()))
        .sum();
    pve_ok(serde_json::json!({
        "health": { "status": health_status, "checks": {} },
        "quorum_names": quorum_names,
        "monmap": { "num_mons": num_mons },
        "osdmap": { "num_osds": num_osds, "num_up_osds": num_up_osds, "num_in_osds": num_in_osds },
        "pgmap": {
            "num_pgs": num_pgs.max(128),
            "bytes_total": bytes_total.max(16 * TIB),
            "bytes_used": bytes_used,
            "bytes_avail": bytes_avail,
            "read_bytes_sec": 142_000_000u64,
            "write_bytes_sec": 88_500_000u64,
            "read_op_per_sec": 3420,
            "write_op_per_sec": 2110,
            "pgs_by_state": [{ "state_name": "active+clean", "count": num_pgs.max(128) }]
        }
    }))
}

async fn handle_node_ceph_osd(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let osds = ns.shared.ceph_osds.read().unwrap();
    let nodes = ns.shared.nodes.read().unwrap();
    let mut host_children = Vec::new();
    for (idx, n) in nodes.iter().enumerate() {
        let children: Vec<serde_json::Value> = osds
            .iter()
            .filter(|o| o.host == n.node)
            .map(|o| {
                serde_json::json!({
                    "id": o.id,
                    "name": format!("osd.{}", o.id),
                    "host": o.host,
                    "status": o.status,
                    "in": o.in_cluster,
                    "device_class": o.device_class,
                    "total_space": o.total_space,
                    "bytes_used": o.bytes_used,
                    "commit_latency_ms": o.commit_latency_ms,
                    "apply_latency_ms": o.apply_latency_ms,
                    "dev_path": o.dev_path,
                    "last_scrub": o.last_scrub,
                    "last_deep_scrub": o.last_deep_scrub,
                    "type": "osd"
                })
            })
            .collect();
        host_children.push(serde_json::json!({
            "id": -3 - (idx as i32 * 2),
            "name": n.node,
            "type": "host",
            "children": children
        }));
    }
    pve_ok(serde_json::json!({
        "root": {
            "id": -1,
            "name": "default",
            "type": "root",
            "children": host_children
        }
    }))
}

async fn handle_node_ceph_osd_action(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, osdid, action)): Path<(String, u32, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    if !matches!(
        action.as_str(),
        "in" | "out" | "up" | "down" | "scrub" | "deep-scrub"
    ) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "action must be one of: in, out, up, down, scrub, deep-scrub",
        );
    }
    let now = current_unix_secs();
    let (in_val, status_val) = {
        let mut osds = ns.shared.ceph_osds.write().unwrap();
        let Some(entry) = osds.iter_mut().find(|o| o.id == osdid) else {
            return pve_error(StatusCode::NOT_FOUND, "Ceph OSD not found");
        };
        match action.as_str() {
            "in" => entry.in_cluster = 1,
            "out" => entry.in_cluster = 0,
            "up" => entry.status = "up".to_string(),
            "down" => entry.status = "down".to_string(),
            "scrub" => entry.last_scrub = Some(now),
            "deep-scrub" => entry.last_deep_scrub = Some(now),
            _ => {}
        }
        ns.shared
            .ceph_osd_in
            .write()
            .unwrap()
            .insert(osdid, entry.in_cluster);
        (entry.in_cluster, entry.status.clone())
    };
    let upid = ns.shared.record_task(
        &node,
        "cephosd",
        &format!("osd.{osdid}"),
        &user,
        vec![
            format!("Executed Ceph OSD action '{action}' on osd.{osdid}"),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::json!({
        "node": node,
        "osdid": osdid,
        "action": action,
        "in": in_val,
        "status": status_val,
        "upid": upid
    }))
}

async fn handle_node_ceph_osd_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let payload = parse_pve_payload(&body);
    let Some(dev) = opt_nonempty_str(&payload, "dev") else {
        return pve_error(StatusCode::BAD_REQUEST, "disk device 'dev' is required");
    };
    let device_class = opt_nonempty_str(&payload, "crush-device-class")
        .or_else(|| opt_nonempty_str(&payload, "device_class"))
        .unwrap_or_else(|| "nvme".to_string());
    let disk_size = {
        let mut disks_map = ns.shared.node_disks.write().unwrap();
        let Some(disks) = disks_map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let Some(disk) = disks.iter_mut().find(|d| d.devpath == dev) else {
            return pve_error(StatusCode::BAD_REQUEST, "disk not found on node");
        };
        if disk.used != "unused" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("disk '{dev}' is already in use ({})", disk.used),
            );
        }
        disk.used = "Ceph OSD".to_string();
        disk.gpt = 1;
        disk.size
    };
    let new_id = {
        let mut osds = ns.shared.ceph_osds.write().unwrap();
        let next = osds.iter().map(|o| o.id).max().map_or(0, |m| m + 1);
        osds.push(MockCephOsdEntry {
            id: next,
            host: node.clone(),
            status: "up".to_string(),
            in_cluster: 1,
            device_class,
            dev_path: dev.clone(),
            total_space: disk_size.max(2 * TIB),
            bytes_used: 0,
            commit_latency_ms: 1,
            apply_latency_ms: 1,
            last_scrub: None,
            last_deep_scrub: None,
        });
        ns.shared.ceph_osd_in.write().unwrap().insert(next, 1);
        next
    };
    let upid = ns.shared.record_task(
        &node,
        "cephcreateosd",
        &format!("osd.{new_id}"),
        &user,
        vec![
            format!("Created Ceph osd.{new_id} on {node}:{dev}"),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_ceph_osd_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, osdid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let removed = {
        let mut osds = ns.shared.ceph_osds.write().unwrap();
        if osds.len() <= 1 {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "cannot destroy the last remaining Ceph OSD",
            );
        }
        let Some(pos) = osds.iter().position(|o| o.id == osdid) else {
            return pve_error(StatusCode::NOT_FOUND, "Ceph OSD not found");
        };
        if osds[pos].in_cluster == 1 || osds[pos].status == "up" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "OSD must be marked out and stopped (down) before destroying",
            );
        }
        let entry = osds.remove(pos);
        ns.shared.ceph_osd_in.write().unwrap().remove(&osdid);
        entry
    };
    if let Some(disks) = ns.shared.node_disks.write().unwrap().get_mut(&removed.host)
        && let Some(d) = disks
            .iter_mut()
            .find(|d| d.devpath == removed.dev_path && d.used == "Ceph OSD")
    {
        d.used = "unused".to_string();
    }
    let upid = ns.shared.record_task(
        &node,
        "cephdestroyosd",
        &format!("osd.{osdid}"),
        &user,
        vec![
            format!("Destroyed Ceph osd.{osdid} ({})", removed.dev_path),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_ceph_pool_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, name)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let payload = parse_pve_payload(&body);
    let mut pools = ns.shared.ceph_pools.write().unwrap();
    let Some(pool) = pools
        .iter_mut()
        .find(|p| p.get("pool_name").and_then(|v| v.as_str()) == Some(name.as_str()))
    else {
        return pve_error(StatusCode::NOT_FOUND, "Ceph pool not found");
    };
    if let Some(sz) = opt_u32_val(&payload, "size") {
        pool["size"] = serde_json::json!(sz);
    }
    if let Some(msz) = opt_u32_val(&payload, "min_size") {
        pool["min_size"] = serde_json::json!(msz);
    }
    if let Some(pg) = opt_u32_val(&payload, "pg_num") {
        pool["pg_num"] = serde_json::json!(pg);
    }
    let updated = pool.clone();
    drop(pools);
    let _ = ns.shared.record_task(
        &node,
        "cephsetpool",
        &name,
        &user,
        vec![format!("Updated Ceph pool '{name}'"), "TASK OK".into()],
    );
    pve_ok(updated)
}

async fn handle_node_ceph_mon(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let mons: Vec<serde_json::Value> = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(idx, n)| {
            serde_json::json!({
                "name": n.node,
                "host": n.node,
                "addr": format!("{}:3300/0", n.ip),
                "quorum": 1,
                "state": if idx == 0 { "leader" } else { "peon" },
                "ceph_version_short": "18.2.4"
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(mons))
}

async fn handle_node_ceph_pool(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let pools = ns.shared.ceph_pools.read().unwrap().clone();
    pve_ok(serde_json::Value::Array(pools))
}

async fn handle_node_ceph_pool_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "Ceph pool name is required");
    };
    let mut pools = ns.shared.ceph_pools.write().unwrap();
    if pools
        .iter()
        .any(|p| p.get("pool_name").and_then(|v| v.as_str()) == Some(name.as_str()))
    {
        return pve_error(StatusCode::BAD_REQUEST, "Ceph pool already exists");
    }
    let next_id = pools.len() as u64 + 1;
    let size = opt_u32_val(&payload, "size").unwrap_or(3);
    let min_size = opt_u32_val(&payload, "min_size").unwrap_or(2);
    let pg_num = opt_u32_val(&payload, "pg_num").unwrap_or(32);
    pools.push(serde_json::json!({
        "pool": next_id,
        "pool_name": name,
        "size": size,
        "min_size": min_size,
        "pg_num": pg_num,
        "bytes_used": 0,
        "percent_used": 0.0,
        "crush_rule_name": "replicated_rule",
        "type": "replicated"
    }));
    let upid = ns.shared.record_task(
        &node,
        "cephcreatepool",
        &name,
        &user,
        vec![format!("Created Ceph pool '{name}'"), "TASK OK".into()],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_ceph_pool_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, name)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns.shared.version.has_ceph {
        return pve_error(StatusCode::INTERNAL_SERVER_ERROR, "ceph not initialized");
    }
    let mut pools = ns.shared.ceph_pools.write().unwrap();
    let before = pools.len();
    pools.retain(|p| p.get("pool_name").and_then(|v| v.as_str()) != Some(name.as_str()));
    if pools.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "Ceph pool not found");
    }
    let upid = ns.shared.record_task(
        &node,
        "cephdestroypool",
        &name,
        &user,
        vec![format!("Removed Ceph pool '{name}'"), "TASK OK".into()],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_apt_repos_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_apt.read().unwrap();
    let Some(apt) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    pve_ok(serde_json::json!({
        "digest": apt_state_digest(apt),
        "files": apt_files_json(apt),
        "standard-repos": apt_standard_repos_json(apt),
        "infos": [],
        "errors": []
    }))
}

async fn handle_node_apt_repos_add(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(handle) = opt_nonempty_str(&payload, "handle") else {
        return pve_error(StatusCode::BAD_REQUEST, "handle is required");
    };
    let mut map = ns.shared.node_apt.write().unwrap();
    let Some(apt) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(provided) = opt_nonempty_str(&payload, "digest") {
        let cur = apt_state_digest(apt);
        if provided != cur {
            return pve_error(StatusCode::CONFLICT, "APT repositories digest mismatch");
        }
    }

    let is_deb822 = apt.files.iter().any(|f| f.file_type == "sources");
    let ext = if is_deb822 { "sources" } else { "list" };
    let ftype = if is_deb822 { "sources" } else { "list" };
    let suite = apt.suite.clone();
    let ceph = apt.ceph_codename.clone();

    let (target_path, uri, component, comment) = if handle == "enterprise" {
        (
            format!("/etc/apt/sources.list.d/pve-enterprise.{ext}"),
            "https://enterprise.proxmox.com/debian/pve".to_string(),
            "pve-enterprise".to_string(),
            "Proxmox VE Enterprise Repository".to_string(),
        )
    } else if handle == "no-subscription" {
        (
            format!("/etc/apt/sources.list.d/pve-no-subscription.{ext}"),
            "http://download.proxmox.com/debian/pve".to_string(),
            "pve-no-subscription".to_string(),
            "Proxmox VE No-Subscription Repository".to_string(),
        )
    } else if handle == "test" {
        (
            format!("/etc/apt/sources.list.d/pve-test.{ext}"),
            "http://download.proxmox.com/debian/pve".to_string(),
            "pvetest".to_string(),
            "Proxmox VE Test Repository".to_string(),
        )
    } else if let Some(rest) = handle.strip_prefix("ceph-") {
        if let Some(codename) = rest.strip_suffix("-no-subscription") {
            let cn = if codename.is_empty() {
                ceph.as_str()
            } else {
                codename
            };
            (
                format!("/etc/apt/sources.list.d/ceph.{ext}"),
                format!("http://download.proxmox.com/debian/ceph-{cn}"),
                "no-subscription".to_string(),
                format!("Ceph {cn} No-Subscription Repository"),
            )
        } else if let Some(codename) = rest.strip_suffix("-enterprise") {
            let cn = if codename.is_empty() {
                ceph.as_str()
            } else {
                codename
            };
            (
                format!("/etc/apt/sources.list.d/ceph.{ext}"),
                format!("https://enterprise.proxmox.com/debian/ceph-{cn}"),
                "enterprise".to_string(),
                format!("Ceph {cn} Enterprise Repository"),
            )
        } else {
            return pve_error(StatusCode::BAD_REQUEST, "unknown Ceph repository handle");
        }
    } else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("unknown repository handle '{handle}'"),
        );
    };

    let already_exists = apt.files.iter().any(|f| {
        f.repositories.iter().any(|r| {
            r.uris.iter().any(|u| u == &uri) && r.components.iter().any(|c| c == &component)
        })
    });
    if !already_exists {
        let entry = MockAptRepoEntry {
            types: vec!["deb".into()],
            uris: vec![uri],
            suites: vec![suite],
            components: vec![component],
            enabled: true,
            comment,
        };
        if let Some(file) = apt.files.iter_mut().find(|f| f.path == target_path) {
            file.repositories.push(entry);
        } else {
            apt.files.push(MockAptRepoFile {
                path: target_path,
                file_type: ftype.to_string(),
                repositories: vec![entry],
            });
        }
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_apt_repos_change(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(path) = opt_nonempty_str(&payload, "path") else {
        return pve_error(StatusCode::BAD_REQUEST, "path is required");
    };
    let Some(index) = opt_u32_val(&payload, "index").map(|v| v as usize) else {
        return pve_error(StatusCode::BAD_REQUEST, "index is required");
    };
    let enabled = is_truthy_val(payload.get("enabled"));

    let mut map = ns.shared.node_apt.write().unwrap();
    let Some(apt) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    if let Some(provided) = opt_nonempty_str(&payload, "digest") {
        let cur = apt_state_digest(apt);
        if provided != cur {
            return pve_error(StatusCode::CONFLICT, "APT repositories digest mismatch");
        }
    }
    let Some(file) = apt.files.iter_mut().find(|f| f.path == path) else {
        return pve_error(StatusCode::NOT_FOUND, "repository file not found");
    };
    let Some(repo) = file.repositories.get_mut(index) else {
        return pve_error(StatusCode::NOT_FOUND, "repository index out of bounds");
    };
    repo.enabled = enabled;
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_apt_packages(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_apt.read().unwrap();
    let Some(apt) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let list: Vec<serde_json::Value> = apt
        .upgradable
        .iter()
        .map(|p| {
            serde_json::json!({
                "Package": p.package,
                "Title": p.title,
                "Version": p.version,
                "OldVersion": p.old_version,
                "Arch": p.arch,
                "Section": p.section,
                "Priority": p.priority,
                "Origin": p.origin,
                "Description": p.description
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(list))
}

async fn handle_node_apt_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let (enabled_uris, pkg_count) = {
        let map = ns.shared.node_apt.read().unwrap();
        let Some(apt) = map.get(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let mut uris = Vec::new();
        for f in &apt.files {
            for r in &f.repositories {
                if r.enabled {
                    for u in &r.uris {
                        uris.push(format!("{u} ({})", r.components.join(" ")));
                    }
                }
            }
        }
        (uris, apt.upgradable.len())
    };
    let mut logs = vec![format!("starting apt-get update on {node}")];
    for u in enabled_uris {
        logs.push(format!("Hit: {u}"));
    }
    logs.push(format!(
        "Reading package lists... Done ({pkg_count} packages can be upgraded)."
    ));
    logs.push("TASK OK".into());
    append_node_journal(
        &ns.shared,
        &node,
        "pvedaemon",
        format!("APT package index refreshed ({pkg_count} upgradable)."),
    );
    let upid = ns.shared.record_task(&node, "aptupdate", "", &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_apt_versions(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_apt.read().unwrap();
    let Some(apt) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    pve_ok(serde_json::Value::Array(apt.versions.clone()))
}

async fn handle_node_subscription(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let exists = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node);
    if !exists {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    pve_ok(serde_json::json!({
        "status": "NotFound",
        "message": "There is no subscription key",
        "serverid": format!("mock-{node}"),
        "url": "https://www.proxmox.com/en/proxmox-virtual-environment/pricing"
    }))
}

async fn handle_node_apt_upgrade(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let upgraded_names = {
        let mut map = ns.shared.node_apt.write().unwrap();
        let Some(apt) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let mut names = Vec::new();
        for pkg in apt.upgradable.drain(..) {
            names.push(format!(
                "{} ({} -> {})",
                pkg.package, pkg.old_version, pkg.version
            ));
            if let Some(ver_row) = apt
                .versions
                .iter_mut()
                .find(|v| v.get("Package").and_then(|p| p.as_str()) == Some(&pkg.package))
            {
                ver_row["Version"] = serde_json::Value::String(pkg.version);
            }
        }
        names
    };
    let mut logs = vec![format!("Running apt-get dist-upgrade on {node}...")];
    if upgraded_names.is_empty() {
        logs.push("0 upgraded, 0 newly installed, 0 to remove.".into());
    } else {
        for item in &upgraded_names {
            logs.push(format!("Unpacking & setting up {item}"));
        }
    }
    logs.push("TASK OK".into());
    append_node_journal(
        &ns.shared,
        &node,
        "pvedaemon",
        format!(
            "APT upgrade finished ({} packages updated).",
            upgraded_names.len()
        ),
    );
    let upid = ns.shared.record_task(&node, "aptupgrade", "", &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_certs_info(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let map = ns.shared.node_certs.read().unwrap();
    let Some(certs) = map.get(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    let items: Vec<serde_json::Value> = certs.iter().map(cert_to_json).collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_node_certs_custom_upload(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(certs_pem) = opt_nonempty_str(&payload, "certificates") else {
        return pve_error(StatusCode::BAD_REQUEST, "certificates PEM is required");
    };
    if !certs_pem.contains("BEGIN CERTIFICATE") {
        return pve_error(StatusCode::BAD_REQUEST, "invalid PEM certificate chain");
    }
    let fp = format_colon_fingerprint(&sha1_hex(&certs_pem));
    let now = current_unix_secs();
    let new_cert = MockCertInfo {
        filename: "pveproxy-ssl.pem".into(),
        subject: format!("/CN={node}.custom.local/O=Custom Uploaded Certificate"),
        issuer: "/CN=Custom Enterprise CA/O=Custom PKI".into(),
        fingerprint: fp,
        notbefore: now.saturating_sub(3600),
        notafter: now + 86_400 * 365,
        san: vec![format!("{node}.custom.local"), format!("{node}.prod.local")],
        public_key_type: "rsaEncryption".into(),
        public_key_bits: 2048,
        custom: true,
        acme: false,
    };
    {
        let mut map = ns.shared.node_certs.write().unwrap();
        let Some(certs) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        certs.retain(|c| c.filename != "pveproxy-ssl.pem");
        certs.push(new_cert.clone());
    }
    append_node_journal(
        &ns.shared,
        &node,
        "pveproxy",
        "Installed custom TLS certificate (pveproxy-ssl.pem) and reloaded proxy.".into(),
    );
    pve_ok(cert_to_json(&new_cert))
}

async fn handle_node_certs_custom_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut map = ns.shared.node_certs.write().unwrap();
    let Some(certs) = map.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    };
    certs.retain(|c| c.filename != "pveproxy-ssl.pem");
    pve_ok(serde_json::Value::Null)
}

async fn handle_acme_accounts_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let list = ns.shared.acme_accounts.read().unwrap().clone();
    pve_ok(serde_json::json!(list))
}

async fn handle_acme_account_register(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let name = opt_nonempty_str(&payload, "name").unwrap_or_else(|| "default".into());
    let Some(contact) = opt_nonempty_str(&payload, "contact") else {
        return pve_error(StatusCode::BAD_REQUEST, "contact email is required");
    };
    let directory = opt_nonempty_str(&payload, "directory")
        .unwrap_or_else(|| "https://acme-v02.api.letsencrypt.org/directory".into());
    let formatted_contact = if contact.starts_with("mailto:") {
        contact
    } else {
        format!("mailto:{contact}")
    };
    {
        let mut accounts = ns.shared.acme_accounts.write().unwrap();
        accounts.retain(|a| a.name != name);
        accounts.push(MockAcmeAccount {
            name: name.clone(),
            contact: formatted_contact.clone(),
            directory: directory.clone(),
            status: "valid".into(),
        });
    }
    let upid = ns.shared.record_task(
        &ns.node_name,
        "acmeregister",
        &name,
        &user,
        vec![
            format!("Registering ACME account '{name}' ({formatted_contact}) at {directory}..."),
            "Account registered and Terms of Service accepted.".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_acme_plugins_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .acme_plugins
        .read()
        .unwrap()
        .iter()
        .map(|p| {
            serde_json::json!({
                "plugin": p.id,
                "type": p.plugin_type,
                "api": p.api,
                "validation-delay": p.validation_delay,
                "disable": p.disable
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_node_certs_acme_order(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    issue_or_renew_acme_cert(ns, headers, method, node, false)
}

async fn handle_node_certs_acme_renew(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    issue_or_renew_acme_cert(ns, headers, method, node, true)
}

fn issue_or_renew_acme_cert(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: String,
    is_renew: bool,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if ns.shared.acme_accounts.read().unwrap().is_empty() {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "no ACME account registered; register an ACME account first",
        );
    }
    let domain = {
        let configs = ns.shared.node_configs.read().unwrap();
        let Some(cfg) = configs.get(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        let raw = cfg.acmedomain0.split(',').next().unwrap_or("").trim();
        if raw.is_empty() {
            format!("{node}.prod.local")
        } else {
            raw.to_string()
        }
    };

    let now = current_unix_secs();
    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let fp = format_colon_fingerprint(&sha1_hex(&format!(
        "acme-{node}-{domain}-{now}-{}",
        hex::encode(rnd)
    )));
    let cert = MockCertInfo {
        filename: "pveproxy-ssl.pem".into(),
        subject: format!("/CN={domain}"),
        issuer: "/C=US/O=Let's Encrypt/CN=R11".into(),
        fingerprint: fp,
        notbefore: now.saturating_sub(300),
        notafter: now + 86_400 * 90,
        san: vec![domain.clone()],
        public_key_type: "id-ecPublicKey".into(),
        public_key_bits: 256,
        custom: true,
        acme: true,
    };
    {
        let mut map = ns.shared.node_certs.write().unwrap();
        let Some(certs) = map.get_mut(&node) else {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        };
        certs.retain(|c| c.filename != "pveproxy-ssl.pem");
        certs.push(cert);
    }
    let verb = if is_renew { "acmerenew" } else { "acmeorder" };
    let verb_label = if is_renew { "Renewing" } else { "Ordering" };
    append_node_journal(
        &ns.shared,
        &node,
        "pveproxy",
        format!("{verb_label} Let's Encrypt ACME certificate for {domain} succeeded."),
    );
    let upid = ns.shared.record_task(
        &node,
        verb,
        &domain,
        &user,
        vec![
            format!("{verb_label} ACME Let's Encrypt certificate for {domain}..."),
            "Placing ACME order and completing HTTP-01/DNS-01 challenge...".into(),
            "Certificate issued by Let's Encrypt (R11) and installed to pveproxy-ssl.pem.".into(),
            "Reloading pveproxy.service...".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_hardware_pci(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    if node == "gpu-node-01" {
        return pve_ok(serde_json::json!([
            {
                "id": "0000:41:00.0",
                "class": "0x030200",
                "vendor": "0x10de",
                "device": "0x2331",
                "vendor_name": "NVIDIA Corporation",
                "device_name": "GH100 [H100 PCIe 80GB]",
                "iommugroup": 21,
                "mdev": 1
            },
            {
                "id": "0000:81:00.0",
                "class": "0x030200",
                "vendor": "0x10de",
                "device": "0x2331",
                "vendor_name": "NVIDIA Corporation",
                "device_name": "GH100 [H100 PCIe 80GB]",
                "iommugroup": 22,
                "mdev": 1
            },
            {
                "id": "0000:c1:00.0",
                "class": "0x030000",
                "vendor": "0x10de",
                "device": "0x2684",
                "vendor_name": "NVIDIA Corporation",
                "device_name": "AD102 [GeForce RTX 4090 24GB]",
                "iommugroup": 23,
                "mdev": 0
            },
            {
                "id": "0000:04:00.0",
                "class": "0x020000",
                "vendor": "0x15b3",
                "device": "0x101d",
                "vendor_name": "Mellanox Technologies",
                "device_name": "ConnectX-6 Dx 100GbE",
                "iommugroup": 11,
                "mdev": 0
            }
        ]));
    }
    pve_ok(serde_json::json!([
        {
            "id": "0000:01:00.0",
            "class": "0x030000",
            "vendor": "0x10de",
            "device": "0x27b0",
            "vendor_name": "NVIDIA Corporation",
            "device_name": "AD104GL [RTX 4000 SFF Ada Generation]",
            "iommugroup": 14,
            "mdev": 1
        },
        {
            "id": "0000:01:00.1",
            "class": "0x040300",
            "vendor": "0x10de",
            "device": "0x22bc",
            "vendor_name": "NVIDIA Corporation",
            "device_name": "AD104 High Definition Audio Controller",
            "iommugroup": 14,
            "mdev": 0
        },
        {
            "id": "0000:04:00.0",
            "class": "0x020000",
            "vendor": "0x8086",
            "device": "0x1572",
            "vendor_name": "Intel Corporation",
            "device_name": "Ethernet Controller X710 for 10GbE SFP+",
            "iommugroup": 22,
            "mdev": 0
        },
        {
            "id": "0000:05:00.0",
            "class": "0x010802",
            "vendor": "0x144d",
            "device": "0xa80a",
            "vendor_name": "Samsung Electronics Co Ltd",
            "device_name": "NVMe SSD Controller PM9A3",
            "iommugroup": 25,
            "mdev": 0
        }
    ]))
}

async fn handle_node_hardware_usb(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    pve_ok(serde_json::json!([
        {
            "busnum": 1,
            "devnum": 3,
            "port": "1-2",
            "vendid": "1050",
            "prodid": "0407",
            "manufacturer": "Yubico",
            "product": "YubiKey 5C NFC OTP+FIDO+CCID",
            "speed": "12"
        },
        {
            "busnum": 2,
            "devnum": 2,
            "port": "2-1",
            "vendid": "18d1",
            "prodid": "9302",
            "manufacturer": "Google Inc.",
            "product": "Coral USB Accelerator (Edge TPU)",
            "speed": "5000"
        },
        {
            "busnum": 1,
            "devnum": 4,
            "port": "1-4",
            "vendid": "10c4",
            "prodid": "ea60",
            "manufacturer": "Silicon Labs",
            "product": "CP2102N Zigbee 3.0 USB Dongle Plus",
            "speed": "12"
        }
    ]))
}

#[derive(Deserialize)]
struct StorageContentQuery {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    vmid: Option<u32>,
}

fn find_mock_storage(state: &MockPveState, node: &str, storage: &str) -> Option<MockStorage> {
    state
        .storages
        .read()
        .unwrap()
        .iter()
        .find(|s| s.node == node && s.storage == storage)
        .cloned()
}

fn storage_supports_content(st: &MockStorage, content: &str) -> bool {
    st.content
        .split(',')
        .map(str::trim)
        .any(|c| c.eq_ignore_ascii_case(content))
}

fn volume_to_json(v: &MockStorageVolume) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("volid".into(), serde_json::json!(v.volid));
    obj.insert("content".into(), serde_json::json!(v.content));
    obj.insert("format".into(), serde_json::json!(v.format));
    obj.insert("size".into(), serde_json::json!(v.size));
    obj.insert("ctime".into(), serde_json::json!(v.ctime));
    if let Some(vmid) = v.vmid {
        obj.insert("vmid".into(), serde_json::json!(vmid));
    }
    if let Some(notes) = &v.notes {
        obj.insert("notes".into(), serde_json::json!(notes));
    }
    if v.content == "backup" || v.protected != 0 {
        obj.insert("protected".into(), serde_json::json!(v.protected));
    }
    if let Some(sha1) = &v.sha1 {
        obj.insert("sha1".into(), serde_json::json!(sha1));
    }
    if let Some(ver) = &v.verification {
        obj.insert("verification".into(), ver.clone());
    }
    serde_json::Value::Object(obj)
}

fn decode_volume_param(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('/');
    percent_decode_str(trimmed).decode_utf8_lossy().to_string()
}

fn volume_matches_node_storage(v: &MockStorageVolume, node: &str, storage: &str) -> bool {
    v.storage == storage && (v.node.is_none() || v.node.as_deref() == Some(node))
}

fn collect_live_guest_disk_volumes(
    state: &MockPveState,
    node: &str,
    storage: &str,
    is_shared: bool,
) -> Vec<MockStorageVolume> {
    let now = current_unix_secs();
    let prefix = format!("{storage}:");
    let mut out = Vec::new();
    for g in state.guests.read().unwrap().iter() {
        if !is_shared && g.node != node {
            continue;
        }
        for (k, val) in &g.config {
            let is_disk = (g.guest_type == "qemu"
                && (is_qemu_disk_key(k) || k.starts_with("unused"))
                && !is_cdrom_or_cloudinit_val(val))
                || (g.guest_type == "lxc" && is_lxc_volume_key(k));
            if !is_disk {
                continue;
            }
            let Some(raw) = val.as_str() else {
                continue;
            };
            let ps = PropString::parse(raw);
            let Some(volid) = ps.leading() else {
                continue;
            };
            if !volid.starts_with(&prefix) {
                continue;
            }
            let size = ps
                .get("size")
                .and_then(parse_size_bytes)
                .unwrap_or(16 * GIB);
            let (content, format) = if g.guest_type == "lxc" {
                ("rootdir".to_string(), "subvol".to_string())
            } else {
                ("images".to_string(), "raw".to_string())
            };
            out.push(MockStorageVolume {
                storage: storage.to_string(),
                node: if is_shared {
                    None
                } else {
                    Some(g.node.clone())
                },
                volid: volid.to_string(),
                content,
                format,
                size,
                ctime: now.saturating_sub(86_400 * 14),
                vmid: Some(g.vmid),
                notes: None,
                protected: 0,
                sha1: None,
                verification: None,
                backup_payload: None,
            });
        }
    }
    out
}

async fn handle_node_storage_content(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<StorageContentQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let Some(st) = find_mock_storage(&ns.shared, &node, &storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };

    let mut seen = BTreeSet::new();
    let mut volumes = Vec::new();
    for v in ns.shared.storage_volumes.read().unwrap().iter() {
        if volume_matches_node_storage(v, &node, &storage) && seen.insert(v.volid.clone()) {
            volumes.push(v.clone());
        }
    }
    if storage_supports_content(&st, "images") || storage_supports_content(&st, "rootdir") {
        for v in collect_live_guest_disk_volumes(&ns.shared, &node, &storage, st.shared == 1) {
            if seen.insert(v.volid.clone()) {
                volumes.push(v);
            }
        }
    }

    if let Some(filter) = query.content.as_deref().filter(|s| !s.trim().is_empty()) {
        volumes.retain(|v| v.content == filter);
    }
    if let Some(vmid_filter) = query.vmid {
        volumes.retain(|v| v.vmid == Some(vmid_filter));
    }
    volumes.sort_by(|a, b| b.ctime.cmp(&a.ctime).then_with(|| a.volid.cmp(&b.volid)));

    let items: Vec<serde_json::Value> = volumes.iter().map(volume_to_json).collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_node_storage_volume_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage, raw_volume)): Path<(String, String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let Some(st) = find_mock_storage(&ns.shared, &node, &storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };
    let volid = decode_volume_param(&raw_volume);
    if let Some(v) = ns
        .shared
        .storage_volumes
        .read()
        .unwrap()
        .iter()
        .find(|v| volume_matches_node_storage(v, &node, &storage) && v.volid == volid)
    {
        return pve_ok(volume_to_json(v));
    }
    if let Some(v) = collect_live_guest_disk_volumes(&ns.shared, &node, &storage, st.shared == 1)
        .into_iter()
        .find(|v| v.volid == volid)
    {
        return pve_ok(volume_to_json(&v));
    }
    pve_error(StatusCode::NOT_FOUND, "volume not found")
}

async fn handle_node_storage_volume_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage, raw_volume)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if find_mock_storage(&ns.shared, &node, &storage).is_none() {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    }
    let volid = decode_volume_param(&raw_volume);
    let payload = parse_pve_payload(&body);
    let mut vols = ns.shared.storage_volumes.write().unwrap();
    let Some(v) = vols
        .iter_mut()
        .find(|v| volume_matches_node_storage(v, &node, &storage) && v.volid == volid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "volume not found");
    };
    if let Some(notes_val) = payload.get("notes") {
        let notes_str = notes_val.as_str().unwrap_or("").to_string();
        v.notes = if notes_str.is_empty() {
            None
        } else {
            Some(notes_str)
        };
    }
    if let Some(prot_val) = payload.get("protected") {
        v.protected = if is_truthy_val(Some(prot_val)) { 1 } else { 0 };
    }
    pve_ok(volume_to_json(v))
}

async fn handle_node_storage_volume_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage, raw_volume)): Path<(String, String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if find_mock_storage(&ns.shared, &node, &storage).is_none() {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    }
    let volid = decode_volume_param(&raw_volume);

    // Block deleting actively attached guest disks
    for g in ns.shared.guests.read().unwrap().iter() {
        for (k, val) in &g.config {
            if !k.starts_with("unused")
                && let Some(raw) = val.as_str()
                && PropString::parse(raw).leading() == Some(volid.as_str())
            {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "volume '{volid}' is still attached to {}/{}",
                        g.guest_type, g.vmid
                    ),
                );
            }
        }
    }

    let mut removed_size: Option<u64> = None;
    {
        let mut vols = ns.shared.storage_volumes.write().unwrap();
        if let Some(pos) = vols
            .iter()
            .position(|v| volume_matches_node_storage(v, &node, &storage) && v.volid == volid)
        {
            if vols[pos].protected != 0 {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("cannot delete protected volume '{volid}'; disable protection first"),
                );
            }
            removed_size = Some(vols[pos].size);
            vols.remove(pos);
        }
    }

    // Also detach/remove any matching `unused*` guest references so detached disks delete cleanly
    {
        let mut guests = ns.shared.guests.write().unwrap();
        for g in guests.iter_mut() {
            let unused_keys: Vec<String> = g
                .config
                .iter()
                .filter_map(|(k, val)| {
                    if k.starts_with("unused")
                        && val.as_str().is_some_and(|raw| {
                            PropString::parse(raw).leading() == Some(volid.as_str())
                        })
                    {
                        Some(k.clone())
                    } else {
                        None
                    }
                })
                .collect();
            for k in unused_keys {
                if let Some(val) = g.config.remove(&k)
                    && removed_size.is_none()
                {
                    let parsed = val
                        .as_str()
                        .and_then(|raw| {
                            PropString::parse(raw)
                                .get("size")
                                .and_then(parse_size_bytes)
                        })
                        .unwrap_or(16 * GIB);
                    removed_size = Some(parsed);
                }
            }
        }
    }

    let Some(removed_size) = removed_size else {
        return pve_error(StatusCode::NOT_FOUND, "volume not found");
    };

    ns.shared
        .adjust_storage_used(&node, &storage, -(removed_size.min(i64::MAX as u64) as i64));

    let upid = ns.shared.record_task(
        &node,
        "imgdel",
        &storage,
        &user,
        vec![
            format!("Removing volume '{volid}' from storage '{storage}' on {node}..."),
            format!("Freed {removed_size} bytes"),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

#[derive(Debug)]
struct StreamedMultipartResult {
    fields: HashMap<String, String>,
    filename: Option<String>,
    bytes_received: u64,
    sha1_hex: String,
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    if !content_type
        .to_ascii_lowercase()
        .contains("multipart/form-data")
    {
        return None;
    }
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some(rest) = trimmed
            .strip_prefix("boundary=")
            .or_else(|| trimmed.strip_prefix("BOUNDARY="))
        {
            let b = rest.trim().trim_matches('"').trim();
            if !b.is_empty() && b.len() <= 128 {
                return Some(b.to_string());
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_content_disposition(headers_text: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut filename = None;
    for line in headers_text.lines() {
        if line
            .to_ascii_lowercase()
            .starts_with("content-disposition:")
        {
            for part in line.split(';').skip(1) {
                let p = part.trim();
                if let Some(val) = p.strip_prefix("name=") {
                    name = Some(val.trim().trim_matches('"').to_string());
                } else if let Some(val) = p.strip_prefix("filename=") {
                    filename = Some(val.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    (name, filename)
}

/// Incrementally parses a `multipart/form-data` upload stream using O(1) bounded memory
/// (rolling buffer of at most `boundary.len() + 8` bytes between chunks), computing exact
/// file byte count and streaming SHA1 without buffering the uploaded file in RAM.
async fn parse_multipart_upload_stream(
    body: Body,
    boundary: &str,
) -> Result<StreamedMultipartResult, (StatusCode, String)> {
    enum ParseState {
        Preamble,
        Headers,
        FieldBody(String),
        FileBody,
        Done,
    }

    let first_delim = format!("--{boundary}\r\n").into_bytes();
    let part_delim = format!("\r\n--{boundary}").into_bytes();

    let mut state = ParseState::Preamble;
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut filename: Option<String> = None;
    let mut file_bytes: u64 = 0;
    let mut hasher = Sha1::new();
    let mut field_acc: Vec<u8> = Vec::new();
    let mut stream = body.into_data_stream();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("upload stream interrupted: {e}"),
            )
        })?;
        if matches!(state, ParseState::Done) {
            continue;
        }
        buf.extend_from_slice(&chunk);

        loop {
            match &mut state {
                ParseState::Preamble => {
                    if let Some(pos) = find_subslice(&buf, &first_delim) {
                        buf.drain(..pos + first_delim.len());
                        state = ParseState::Headers;
                        continue;
                    }
                    if buf.len() > 16 * 1024 {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "multipart preamble exceeded limit".to_string(),
                        ));
                    }
                    break;
                }
                ParseState::Headers => {
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                        let header_str = String::from_utf8_lossy(&buf[..pos]).to_string();
                        buf.drain(..pos + 4);
                        let (field_name, file_name) = parse_content_disposition(&header_str);
                        if let Some(fname) = file_name {
                            filename = Some(fname);
                            state = ParseState::FileBody;
                        } else if let Some(name) = field_name {
                            field_acc.clear();
                            state = ParseState::FieldBody(name);
                        } else {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "multipart part missing Content-Disposition name".to_string(),
                            ));
                        }
                        continue;
                    }
                    if buf.len() > 16 * 1024 {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "multipart part headers exceeded limit".to_string(),
                        ));
                    }
                    break;
                }
                ParseState::FieldBody(name) => {
                    if let Some(pos) = find_subslice(&buf, &part_delim) {
                        let after_delim = pos + part_delim.len();
                        if buf.len() < after_delim + 2 {
                            break;
                        }
                        field_acc.extend_from_slice(&buf[..pos]);
                        let val = String::from_utf8_lossy(&field_acc).trim().to_string();
                        let key = name.clone();
                        let suffix = [buf[after_delim], buf[after_delim + 1]];
                        buf.drain(..after_delim + 2);
                        fields.insert(key, val);
                        if suffix == *b"--" {
                            state = ParseState::Done;
                            break;
                        } else if suffix == *b"\r\n" {
                            state = ParseState::Headers;
                            continue;
                        } else {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "malformed multipart boundary delimiter".to_string(),
                            ));
                        }
                    } else {
                        let keep = part_delim.len() + 4;
                        if buf.len() > keep {
                            let flush = buf.len() - keep;
                            field_acc.extend_from_slice(&buf[..flush]);
                            buf.drain(..flush);
                            if field_acc.len() > 16 * 1024 {
                                return Err((
                                    StatusCode::BAD_REQUEST,
                                    "multipart form field too large".to_string(),
                                ));
                            }
                        }
                        break;
                    }
                }
                ParseState::FileBody => {
                    if let Some(pos) = find_subslice(&buf, &part_delim) {
                        let after_delim = pos + part_delim.len();
                        if buf.len() < after_delim + 2 {
                            break;
                        }
                        hasher.update(&buf[..pos]);
                        file_bytes = file_bytes.saturating_add(pos as u64);
                        let suffix = [buf[after_delim], buf[after_delim + 1]];
                        buf.drain(..after_delim + 2);
                        if suffix == *b"--" {
                            state = ParseState::Done;
                            break;
                        } else if suffix == *b"\r\n" {
                            state = ParseState::Headers;
                            continue;
                        } else {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "malformed multipart closing delimiter".to_string(),
                            ));
                        }
                    } else {
                        let keep = part_delim.len() + 4;
                        if buf.len() > keep {
                            let flush = buf.len() - keep;
                            hasher.update(&buf[..flush]);
                            file_bytes = file_bytes.saturating_add(flush as u64);
                            buf.drain(..flush);
                        }
                        break;
                    }
                }
                ParseState::Done => break,
            }
        }
    }

    if !matches!(state, ParseState::Done) {
        return Err((
            StatusCode::BAD_REQUEST,
            "incomplete multipart upload stream (client disconnected before closing boundary)"
                .to_string(),
        ));
    }

    Ok(StreamedMultipartResult {
        fields,
        filename,
        bytes_received: file_bytes,
        sha1_hex: hex::encode(hasher.finalize()),
    })
}

fn sanitize_upload_filename(raw: &str) -> Result<String, String> {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.contains("..")
        || base.contains('\0')
        || base.chars().any(|c| c.is_control())
    {
        return Err("invalid upload filename".to_string());
    }
    Ok(base)
}

fn infer_volume_format(content: &str, filename: &str) -> String {
    let lower = filename.to_ascii_lowercase();
    match content {
        "iso" => "iso".to_string(),
        "vztmpl" => {
            if lower.ends_with(".tar.zst") {
                "tzst".to_string()
            } else if lower.ends_with(".tar.xz") {
                "txz".to_string()
            } else {
                "tgz".to_string()
            }
        }
        "backup" => {
            if lower.ends_with(".vma.zst") {
                "vma.zst".to_string()
            } else if lower.ends_with(".vma.gz") {
                "vma.gz".to_string()
            } else if lower.ends_with(".tar.zst") {
                "tar.zst".to_string()
            } else if lower.ends_with(".tar.gz") {
                "tar.gz".to_string()
            } else {
                "vma".to_string()
            }
        }
        _ => "raw".to_string(),
    }
}

fn validate_checksum_spec(algo: Option<&str>, checksum: Option<&str>) -> Result<(), String> {
    let Some(sum) = checksum.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let alg = algo
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "checksum-algorithm is required when checksum is provided".to_string())?
        .to_ascii_lowercase();
    let expected_len = match alg.as_str() {
        "md5" => 32,
        "sha1" => 40,
        "sha256" => 64,
        "sha512" => 128,
        other => {
            return Err(format!(
                "unsupported checksum-algorithm '{other}' (expected sha256, sha512, sha1, or md5)"
            ));
        }
    };
    if sum.len() != expected_len || !sum.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid {alg} checksum: expected {expected_len} hexadecimal characters"
        ));
    }
    Ok(())
}

async fn handle_node_storage_upload(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    body: Body,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let Some(st) = find_mock_storage(&ns.shared, &node, &storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };

    let content_type_hdr = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let Some(boundary) = extract_multipart_boundary(&content_type_hdr) else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "Content-Type must be multipart/form-data with boundary",
        );
    };
    let content_length_hdr = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    struct AbortOnDrop {
        shared: Arc<MockPveState>,
        completed: bool,
    }
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            if !self.completed {
                self.shared.aborted_uploads.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    let mut abort_guard = AbortOnDrop {
        shared: Arc::clone(&ns.shared),
        completed: false,
    };

    let parsed = match parse_multipart_upload_stream(body, &boundary).await {
        Ok(res) => res,
        Err((status, msg)) => {
            return pve_error(status, &msg);
        }
    };
    abort_guard.completed = true;

    let raw_filename = match parsed.filename.as_deref() {
        Some(f) => f,
        None => {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "multipart upload missing 'filename' file part",
            );
        }
    };
    let filename = match sanitize_upload_filename(raw_filename) {
        Ok(f) => f,
        Err(e) => return pve_error(StatusCode::BAD_REQUEST, &e),
    };
    let content = parsed
        .fields
        .get("content")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "iso".to_string());
    if !matches!(
        content.as_str(),
        "iso" | "vztmpl" | "backup" | "snippets" | "import"
    ) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("unsupported upload content type '{content}'"),
        );
    }
    if !storage_supports_content(&st, &content) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("storage '{storage}' does not support content type '{content}'"),
        );
    }

    let checksum_val = parsed.fields.get("checksum").map(String::as_str);
    let checksum_algo = parsed.fields.get("checksum-algorithm").map(String::as_str);
    if let Err(e) = validate_checksum_spec(checksum_algo, checksum_val) {
        return pve_error(StatusCode::BAD_REQUEST, &e);
    }
    if checksum_algo.is_some_and(|a| a.eq_ignore_ascii_case("sha1"))
        && let Some(expected_sha1) = checksum_val
        && !expected_sha1.eq_ignore_ascii_case(&parsed.sha1_hex)
    {
        return pve_error(StatusCode::BAD_REQUEST, "SHA1 checksum verification failed");
    }

    let volid = format!("{storage}:{content}/{filename}");
    let format = infer_volume_format(&content, &filename);
    let now = current_unix_secs();

    let new_vol = MockStorageVolume {
        storage: storage.clone(),
        node: if st.shared == 1 {
            None
        } else {
            Some(node.clone())
        },
        volid: volid.clone(),
        content: content.clone(),
        format,
        size: parsed.bytes_received,
        ctime: now,
        vmid: None,
        notes: None,
        protected: 0,
        sha1: Some(parsed.sha1_hex.clone()),
        verification: None,
        backup_payload: None,
    };

    {
        let mut vols = ns.shared.storage_volumes.write().unwrap();
        vols.retain(|v| !(volume_matches_node_storage(v, &node, &storage) && v.volid == volid));
        vols.push(new_vol);
    }
    ns.shared.adjust_storage_used(
        &node,
        &storage,
        parsed.bytes_received.min(i64::MAX as u64) as i64,
    );
    ns.shared
        .upload_records
        .write()
        .unwrap()
        .push(MockUploadRecord {
            received_by_node: ns.node_name.clone(),
            path_node: node.clone(),
            storage: storage.clone(),
            volid: volid.clone(),
            filename: filename.clone(),
            content: content.clone(),
            bytes_received: parsed.bytes_received,
            sha1: parsed.sha1_hex.clone(),
            content_type_header: content_type_hdr,
            content_length_header: content_length_hdr,
        });

    let upid = ns.shared.record_task(
        &node,
        "imgcopy",
        &storage,
        &user,
        vec![
            format!("Starting zero-RAM streaming upload of '{filename}' ({content}) to {storage} on {node}..."),
            format!(
                "Received {} bytes cleanly (SHA1: {})",
                parsed.bytes_received, parsed.sha1_hex
            ),
            format!("Registered volume '{volid}'"),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_storage_download_url(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if ns.shared.version_pair() < (8, 2) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "download-url requires Proxmox VE 8.2 or newer",
        );
    }
    let Some(st) = find_mock_storage(&ns.shared, &node, &storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };
    let payload = parse_pve_payload(&body);
    let url_str = payload
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let raw_filename = payload
        .get("filename")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let content = payload
        .get("content")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if url_str.is_empty() || (!url_str.starts_with("http://") && !url_str.starts_with("https://")) {
        return pve_error(StatusCode::BAD_REQUEST, "valid http(s) url is required");
    }
    let filename = match sanitize_upload_filename(raw_filename) {
        Ok(f) => f,
        Err(e) => return pve_error(StatusCode::BAD_REQUEST, &e),
    };
    if !matches!(content.as_str(), "iso" | "vztmpl") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "download-url content must be 'iso' or 'vztmpl'",
        );
    }
    if !storage_supports_content(&st, &content) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("storage '{storage}' does not support content '{content}'"),
        );
    }

    let checksum = payload.get("checksum").and_then(|v| v.as_str());
    let checksum_algo = payload.get("checksum-algorithm").and_then(|v| v.as_str());
    if let Err(e) = validate_checksum_spec(checksum_algo, checksum) {
        return pve_error(StatusCode::BAD_REQUEST, &e);
    }

    let volid = format!("{storage}:{content}/{filename}");
    let format = infer_volume_format(&content, &filename);
    let simulated_size = if content == "iso" {
        720 * 1024 * 1024u64
    } else {
        135 * 1024 * 1024u64
    };
    let now = current_unix_secs();

    {
        let mut vols = ns.shared.storage_volumes.write().unwrap();
        vols.retain(|v| !(volume_matches_node_storage(v, &node, &storage) && v.volid == volid));
        vols.push(MockStorageVolume {
            storage: storage.clone(),
            node: if st.shared == 1 {
                None
            } else {
                Some(node.clone())
            },
            volid: volid.clone(),
            content: content.clone(),
            format,
            size: simulated_size,
            ctime: now,
            vmid: None,
            notes: None,
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: None,
        });
    }
    ns.shared
        .adjust_storage_used(&node, &storage, simulated_size as i64);

    let mut logs = vec![
        format!("downloading {url_str} to {volid}"),
        format!("100% ({simulated_size} bytes) downloaded cleanly"),
    ];
    if let (Some(alg), Some(sum)) = (checksum_algo, checksum)
        && !sum.trim().is_empty()
    {
        let preview: String = sum.trim().chars().take(16).collect();
        logs.push(format!(
            "checksum verified ({}): {} OK",
            alg.to_ascii_lowercase(),
            preview
        ));
    }
    logs.push("TASK OK".to_string());

    let upid = ns
        .shared
        .record_task(&node, "download", &storage, &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

fn mock_aplinfo_catalog() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({
            "template": "debian-12-standard_12.7-1_amd64.tar.zst",
            "package": "debian-12-standard",
            "version": "12.7-1",
            "type": "lxc",
            "os": "debian-12",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "Debian 12 (Bookworm) standard",
            "description": "Minimal Debian 12 Bookworm standard LXC container template.",
            "infopage": "https://www.debian.org/",
            "size": 124_000_000u64,
            "sha512sum": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        }),
        serde_json::json!({
            "template": "debian-13-standard_13.0-1_amd64.tar.zst",
            "package": "debian-13-standard",
            "version": "13.0-1",
            "type": "lxc",
            "os": "debian-13",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "Debian 13 (Trixie) standard",
            "description": "Debian 13 Trixie standard LXC container template.",
            "infopage": "https://www.debian.org/",
            "size": 132_000_000u64,
            "sha512sum": "b1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f91"
        }),
        serde_json::json!({
            "template": "ubuntu-24.04-standard_24.04-2_amd64.tar.zst",
            "package": "ubuntu-24.04-standard",
            "version": "24.04-2",
            "type": "lxc",
            "os": "ubuntu-24.04",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "Ubuntu 24.04 LTS (Noble Numbat) standard",
            "description": "Ubuntu 24.04 LTS standard LXC template with systemd and cloud tools.",
            "infopage": "https://ubuntu.com/",
            "size": 141_000_000u64,
            "sha512sum": "c1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f92"
        }),
        serde_json::json!({
            "template": "ubuntu-22.04-standard_22.04-1_amd64.tar.zst",
            "package": "ubuntu-22.04-standard",
            "version": "22.04-1",
            "type": "lxc",
            "os": "ubuntu-22.04",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "Ubuntu 22.04 LTS (Jammy Jellyfish) standard",
            "description": "Ubuntu 22.04 LTS standard LXC container template.",
            "infopage": "https://ubuntu.com/",
            "size": 134_000_000u64,
            "sha512sum": "d1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f93"
        }),
        serde_json::json!({
            "template": "alpine-3.20-default_20240908_amd64.tar.xz",
            "package": "alpine-3.20-default",
            "version": "20240908",
            "type": "lxc",
            "os": "alpine-3.20",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "Alpine Linux 3.20 minimal",
            "description": "Ultra-lightweight musl + BusyBox Alpine Linux 3.20 container template.",
            "infopage": "https://alpinelinux.org/",
            "size": 3_400_000u64,
            "sha512sum": "e1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f94"
        }),
        serde_json::json!({
            "template": "rockylinux-9-default_20240912_amd64.tar.xz",
            "package": "rockylinux-9-default",
            "version": "20240912",
            "type": "lxc",
            "os": "rockylinux-9",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "Rocky Linux 9 default",
            "description": "Enterprise RHEL-compatible Rocky Linux 9 container template.",
            "infopage": "https://rockylinux.org/",
            "size": 118_000_000u64,
            "sha512sum": "f1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f95"
        }),
        serde_json::json!({
            "template": "almalinux-9-default_20240911_amd64.tar.xz",
            "package": "almalinux-9-default",
            "version": "20240911",
            "type": "lxc",
            "os": "almalinux-9",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "AlmaLinux 9 default",
            "description": "Community enterprise AlmaLinux 9 LXC template.",
            "infopage": "https://almalinux.org/",
            "size": 115_000_000u64,
            "sha512sum": "01b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f96"
        }),
        serde_json::json!({
            "template": "fedora-41-default_20241118_amd64.tar.xz",
            "package": "fedora-41-default",
            "version": "20241118",
            "type": "lxc",
            "os": "fedora-41",
            "section": "system",
            "source": "Proxmox Official",
            "headline": "Fedora 41 default",
            "description": "Fedora 41 Workstation/Server minimal LXC container template.",
            "infopage": "https://fedoraproject.org/",
            "size": 129_000_000u64,
            "sha512sum": "11b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f97"
        }),
        serde_json::json!({
            "template": "debian-12-turnkey-nextcloud_18.1-1_amd64.tar.gz",
            "package": "turnkey-nextcloud",
            "version": "18.1-1",
            "type": "lxc",
            "os": "debian-12",
            "section": "turnkeylinux",
            "source": "TurnKey Linux",
            "headline": "TurnKey Nextcloud — Self-hosted file sync & collaboration",
            "description": "Preconfigured Nextcloud appliance with Apache, PHP-FPM, MariaDB, and Redis.",
            "infopage": "https://www.turnkeylinux.org/nextcloud",
            "size": 412_000_000u64,
            "sha512sum": "21b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f98"
        }),
        serde_json::json!({
            "template": "debian-12-turnkey-wordpress_18.1-1_amd64.tar.gz",
            "package": "turnkey-wordpress",
            "version": "18.1-1",
            "type": "lxc",
            "os": "debian-12",
            "section": "turnkeylinux",
            "source": "TurnKey Linux",
            "headline": "TurnKey WordPress — Ready-to-run CMS appliance",
            "description": "TurnKey Linux WordPress stack with automatic security updates and WP-CLI.",
            "infopage": "https://www.turnkeylinux.org/wordpress",
            "size": 348_000_000u64,
            "sha512sum": "31b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f99"
        }),
        serde_json::json!({
            "template": "debian-12-turnkey-gitea_18.0-1_amd64.tar.gz",
            "package": "turnkey-gitea",
            "version": "18.0-1",
            "type": "lxc",
            "os": "debian-12",
            "section": "turnkeylinux",
            "source": "TurnKey Linux",
            "headline": "TurnKey Gitea — Lightweight Git hosting",
            "description": "Self-hosted Git service with Actions runner compatibility and SSH/HTTPS.",
            "infopage": "https://www.turnkeylinux.org/gitea",
            "size": 276_000_000u64,
            "sha512sum": "41b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9a"
        }),
        serde_json::json!({
            "template": "debian-12-turnkey-postgresql_18.1-1_amd64.tar.gz",
            "package": "turnkey-postgresql",
            "version": "18.1-1",
            "type": "lxc",
            "os": "debian-12",
            "section": "turnkeylinux",
            "source": "TurnKey Linux",
            "headline": "TurnKey PostgreSQL — Database server appliance",
            "description": "Preconfigured PostgreSQL 16 database appliance with Adminer web UI.",
            "infopage": "https://www.turnkeylinux.org/postgresql",
            "size": 295_000_000u64,
            "sha512sum": "51b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9b"
        }),
    ]
}

async fn handle_node_aplinfo_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    pve_ok(serde_json::Value::Array(mock_aplinfo_catalog()))
}

async fn handle_node_aplinfo_download(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let storage = payload
        .get("storage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let template = payload
        .get("template")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");

    if storage.is_empty() || template.is_empty() {
        return pve_error(StatusCode::BAD_REQUEST, "storage and template are required");
    }
    let Some(st) = find_mock_storage(&ns.shared, &node, storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };
    if !storage_supports_content(&st, "vztmpl") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("storage '{storage}' does not support CT templates (vztmpl)"),
        );
    }

    let catalog = mock_aplinfo_catalog();
    let Some(entry) = catalog
        .iter()
        .find(|item| item.get("template").and_then(|v| v.as_str()) == Some(template))
    else {
        return pve_error(
            StatusCode::NOT_FOUND,
            &format!("template '{template}' not found in /aplinfo catalog"),
        );
    };

    let size = entry
        .get("size")
        .and_then(|v| v.as_u64())
        .unwrap_or(120 * 1024 * 1024);
    let volid = format!("{storage}:vztmpl/{template}");
    let format = infer_volume_format("vztmpl", template);
    let now = current_unix_secs();

    {
        let mut vols = ns.shared.storage_volumes.write().unwrap();
        vols.retain(|v| !(volume_matches_node_storage(v, &node, storage) && v.volid == volid));
        vols.push(MockStorageVolume {
            storage: storage.to_string(),
            node: if st.shared == 1 {
                None
            } else {
                Some(node.clone())
            },
            volid: volid.clone(),
            content: "vztmpl".to_string(),
            format,
            size,
            ctime: now,
            vmid: None,
            notes: None,
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: None,
        });
    }
    ns.shared.adjust_storage_used(&node, storage, size as i64);

    let upid = ns.shared.record_task(
        &node,
        "apldownload",
        storage,
        &user,
        vec![
            format!("downloading template '{template}' to storage '{storage}' on {node}..."),
            format!("verified SHA512 digest cleanly ({size} bytes)"),
            format!("installed '{volid}'"),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

fn build_backup_file_tree(guest: &MockGuest, ctime: u64) -> Vec<MockFileEntry> {
    let conf_lines: String = guest
        .config
        .iter()
        .map(|(k, v)| {
            let rendered = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            format!("{k}: {rendered}\n")
        })
        .collect();
    let conf_name = if guest.guest_type == "qemu" {
        "qemu-server.conf"
    } else {
        "pct.conf"
    };
    let hostname_bytes = format!("{}\n", guest.name).into_bytes();
    let hosts_bytes = format!(
        "127.0.0.1 localhost\n127.0.1.1 {0} {0}.prod.local\n",
        guest.name
    )
    .into_bytes();
    let syslog_bytes = format!(
        "Dec 28 01:00:00 {} systemd[1]: Reached target Multi-User System.\nDec 28 01:00:04 {} pve-backup[412]: fs-freeze completed cleanly\n",
        guest.name, guest.name
    )
    .into_bytes();

    let mut entries = vec![
        MockFileEntry {
            path: "/etc".into(),
            parent: "/".into(),
            name: "etc".into(),
            entry_type: "d".into(),
            size: 4096,
            mtime: ctime,
            content_bytes: Vec::new(),
        },
        MockFileEntry {
            path: "/var".into(),
            parent: "/".into(),
            name: "var".into(),
            entry_type: "d".into(),
            size: 4096,
            mtime: ctime,
            content_bytes: Vec::new(),
        },
        MockFileEntry {
            path: format!("/{conf_name}"),
            parent: "/".into(),
            name: conf_name.into(),
            entry_type: "f".into(),
            size: conf_lines.len() as u64,
            mtime: ctime,
            content_bytes: conf_lines.into_bytes(),
        },
        MockFileEntry {
            path: "/etc/hostname".into(),
            parent: "/etc".into(),
            name: "hostname".into(),
            entry_type: "f".into(),
            size: hostname_bytes.len() as u64,
            mtime: ctime,
            content_bytes: hostname_bytes,
        },
        MockFileEntry {
            path: "/etc/hosts".into(),
            parent: "/etc".into(),
            name: "hosts".into(),
            entry_type: "f".into(),
            size: hosts_bytes.len() as u64,
            mtime: ctime,
            content_bytes: hosts_bytes,
        },
        MockFileEntry {
            path: "/var/log".into(),
            parent: "/var".into(),
            name: "log".into(),
            entry_type: "d".into(),
            size: 4096,
            mtime: ctime,
            content_bytes: Vec::new(),
        },
        MockFileEntry {
            path: "/var/log/syslog".into(),
            parent: "/var/log".into(),
            name: "syslog".into(),
            entry_type: "f".into(),
            size: syslog_bytes.len() as u64,
            mtime: ctime,
            content_bytes: syslog_bytes,
        },
    ];

    if guest.guest_type == "lxc" {
        let nginx_cfg = format!(
            "server {{\n  listen 443 ssl;\n  server_name {}.prod.local;\n  proxy_pass http://127.0.0.1:8080;\n}}\n",
            guest.name
        )
        .into_bytes();
        entries.push(MockFileEntry {
            path: "/etc/nginx".into(),
            parent: "/etc".into(),
            name: "nginx".into(),
            entry_type: "d".into(),
            size: 4096,
            mtime: ctime,
            content_bytes: Vec::new(),
        });
        entries.push(MockFileEntry {
            path: "/etc/nginx/nginx.conf".into(),
            parent: "/etc/nginx".into(),
            name: "nginx.conf".into(),
            entry_type: "f".into(),
            size: nginx_cfg.len() as u64,
            mtime: ctime,
            content_bytes: nginx_cfg,
        });
    } else if guest.vmid == 101 || guest.name.contains("pg") {
        let pg_ver = b"16\n".to_vec();
        entries.push(MockFileEntry {
            path: "/var/lib".into(),
            parent: "/var".into(),
            name: "lib".into(),
            entry_type: "d".into(),
            size: 4096,
            mtime: ctime,
            content_bytes: Vec::new(),
        });
        entries.push(MockFileEntry {
            path: "/var/lib/postgresql".into(),
            parent: "/var/lib".into(),
            name: "postgresql".into(),
            entry_type: "d".into(),
            size: 4096,
            mtime: ctime,
            content_bytes: Vec::new(),
        });
        entries.push(MockFileEntry {
            path: "/var/lib/postgresql/PG_VERSION".into(),
            parent: "/var/lib/postgresql".into(),
            name: "PG_VERSION".into(),
            entry_type: "f".into(),
            size: pg_ver.len() as u64,
            mtime: ctime,
            content_bytes: pg_ver,
        });
    } else {
        let k8s_info = format!(
            "cluster: prod-dc-01\nnode: {}\ncontrol-plane: {}\n",
            guest.node, guest.name
        )
        .into_bytes();
        entries.push(MockFileEntry {
            path: "/etc/kubernetes".into(),
            parent: "/etc".into(),
            name: "kubernetes".into(),
            entry_type: "d".into(),
            size: 4096,
            mtime: ctime,
            content_bytes: Vec::new(),
        });
        entries.push(MockFileEntry {
            path: "/etc/kubernetes/cluster-info.yaml".into(),
            parent: "/etc/kubernetes".into(),
            name: "cluster-info.yaml".into(),
            entry_type: "f".into(),
            size: k8s_info.len() as u64,
            mtime: ctime,
            content_bytes: k8s_info,
        });
    }

    entries
}

fn expand_backup_notes_template(template: &str, guest: &MockGuest, cluster_name: &str) -> String {
    template
        .replace("{{guestname}}", &guest.name)
        .replace("{{vmid}}", &guest.vmid.to_string())
        .replace("{{node}}", &guest.node)
        .replace("{{cluster}}", cluster_name)
}

async fn handle_node_vzdump(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let storage = payload
        .get("storage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if storage.is_empty() {
        return pve_error(StatusCode::BAD_REQUEST, "backup storage is required");
    }
    let Some(st) = find_mock_storage(&ns.shared, &node, storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };
    if !storage_supports_content(&st, "backup") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("storage '{storage}' does not support backups"),
        );
    }

    let raw_vmid = payload
        .get("vmid")
        .map(|v| match v {
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let mut target_vmids: Vec<u32> = Vec::new();
    for part in raw_vmid.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match part.parse::<u32>() {
            Ok(id) => target_vmids.push(id),
            Err(_) => {
                return pve_error(StatusCode::BAD_REQUEST, &format!("invalid vmid '{part}'"));
            }
        }
    }
    if target_vmids.is_empty() {
        return pve_error(StatusCode::BAD_REQUEST, "at least one vmid is required");
    }

    let mode = payload
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("snapshot")
        .to_string();
    let compress = payload
        .get("compress")
        .and_then(|v| v.as_str())
        .unwrap_or("zstd")
        .to_string();
    let notes_template = payload
        .get("notes-template")
        .or_else(|| payload.get("notes"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let protected: u8 = if is_truthy_val(payload.get("protected")) {
        1
    } else {
        0
    };

    let matched_guests: Vec<MockGuest> = {
        let guests = ns.shared.guests.read().unwrap();
        let mut found = Vec::new();
        for id in &target_vmids {
            let Some(g) = guests.iter().find(|g| g.vmid == *id && g.node == node) else {
                return pve_error(
                    StatusCode::NOT_FOUND,
                    &format!("guest {id} not found on node {node}"),
                );
            };
            found.push(g.clone());
        }
        found
    };

    let now = current_unix_secs();
    let mut logs = vec![format!(
        "INFO: starting new backup job: vzdump {} --storage {storage} --mode {mode} --compress {compress}",
        target_vmids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    )];

    for (idx, g) in matched_guests.iter().enumerate() {
        let ctime = now.saturating_add(idx as u64);
        let backup_size = (g.maxdisk / 4).max(256 * 1024 * 1024);
        let (volid, format, verification) = if st.storage_type == "pbs" {
            let pbs_kind = if g.guest_type == "qemu" { "vm" } else { "ct" };
            let secs_mod = ctime % 86_400;
            let hh = secs_mod / 3600;
            let mm = (secs_mod % 3600) / 60;
            let ss = secs_mod % 60;
            let ts = format!("2026-12-28T{hh:02}:{mm:02}:{ss:02}Z");
            (
                format!("{storage}:backup/{pbs_kind}/{}/{ts}", g.vmid),
                format!("pbs-{pbs_kind}"),
                Some(serde_json::json!({ "state": "ok" })),
            )
        } else {
            let ext = match (g.guest_type.as_str(), compress.as_str()) {
                ("qemu", "gzip") => "vma.gz",
                ("qemu", "lzo") => "vma.lzo",
                ("qemu", "0") => "vma",
                ("qemu", _) => "vma.zst",
                (_, "gzip") => "tar.gz",
                (_, "lzo") => "tar.lzo",
                (_, "0") => "tar",
                (_, _) => "tar.zst",
            };
            (
                format!(
                    "{storage}:backup/vzdump-{}-{}-{ctime}.{ext}",
                    g.guest_type, g.vmid
                ),
                ext.to_string(),
                None,
            )
        };

        let expanded_notes = notes_template
            .as_deref()
            .map(|tpl| expand_backup_notes_template(tpl, g, &ns.shared.cluster_name));
        let files = build_backup_file_tree(g, ctime);
        let backup_payload = MockBackupPayload {
            guest_type: g.guest_type.clone(),
            vmid: g.vmid,
            name: g.name.clone(),
            maxcpu: g.maxcpu,
            maxmem: g.maxmem,
            maxdisk: g.maxdisk,
            tags: g.tags.clone(),
            config: g.config.clone(),
            files,
        };

        let vol = MockStorageVolume {
            storage: storage.to_string(),
            node: if st.shared == 1 {
                None
            } else {
                Some(node.clone())
            },
            volid: volid.clone(),
            content: "backup".to_string(),
            format,
            size: backup_size,
            ctime,
            vmid: Some(g.vmid),
            notes: expanded_notes,
            protected,
            sha1: None,
            verification,
            backup_payload: Some(backup_payload),
        };
        ns.shared.storage_volumes.write().unwrap().push(vol);
        ns.shared
            .adjust_storage_used(&node, storage, backup_size.min(i64::MAX as u64) as i64);

        logs.push(format!(
            "INFO: Starting Backup of {} {} ({}) [mode={mode}]",
            g.guest_type.to_uppercase(),
            g.vmid,
            g.name
        ));
        logs.push(format!("INFO: creating backup archive '{volid}'"));
        if protected == 1 {
            logs.push("INFO: marked backup archive as protected".to_string());
        }
        logs.push(format!(
            "INFO: Finished Backup of {} {}",
            g.guest_type, g.vmid
        ));
    }
    logs.push("TASK OK".to_string());

    let task_id = if target_vmids.len() == 1 {
        target_vmids[0].to_string()
    } else {
        storage.to_string()
    };
    let upid = ns
        .shared
        .record_task(&node, "vzdump", &task_id, &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

#[derive(Deserialize)]
struct FileRestoreQuery {
    volume: String,
    #[serde(default)]
    filepath: Option<String>,
}

fn normalize_archive_path(raw_b64: Option<&str>) -> Result<String, Response> {
    let Some(encoded) = raw_b64.filter(|s| !s.trim().is_empty()) else {
        return Ok("/".to_string());
    };
    let bytes = decode_base64(encoded)
        .map_err(|_| pve_error(StatusCode::BAD_REQUEST, "invalid base64 filepath"))?;
    let path_str = String::from_utf8(bytes)
        .map_err(|_| pve_error(StatusCode::BAD_REQUEST, "filepath is not valid UTF-8"))?;
    if path_str.contains('\0') || path_str.contains('\\') || path_str.split('/').any(|s| s == "..")
    {
        return Err(pve_error(
            StatusCode::BAD_REQUEST,
            "invalid archive filepath",
        ));
    }
    let trimmed = path_str.trim();
    if trimmed.is_empty() || trimmed == "/" {
        Ok("/".to_string())
    } else {
        let with_slash = if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        };
        Ok(with_slash.trim_end_matches('/').to_string())
    }
}

async fn handle_node_storage_file_restore_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<FileRestoreQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if find_mock_storage(&ns.shared, &node, &storage).is_none() {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    }
    let dir_path = match normalize_archive_path(query.filepath.as_deref()) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let vols = ns.shared.storage_volumes.read().unwrap();
    let Some(vol) = vols
        .iter()
        .find(|v| volume_matches_node_storage(v, &node, &storage) && v.volid == query.volume)
    else {
        return pve_error(StatusCode::NOT_FOUND, "backup volume not found");
    };
    if vol.content != "backup" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "file-restore is only available on backup archives",
        );
    }

    let entries = vol
        .backup_payload
        .as_ref()
        .map(|p| p.files.clone())
        .unwrap_or_default();
    let mut children: Vec<serde_json::Value> = entries
        .into_iter()
        .filter(|e| e.parent == dir_path)
        .map(|e| {
            let is_dir = e.entry_type == "d";
            serde_json::json!({
                "filepath": encode_base64(e.path.as_bytes()),
                "text": e.name,
                "type": e.entry_type,
                "leaf": if is_dir { 0 } else { 1 },
                "size": e.size,
                "mtime": e.mtime
            })
        })
        .collect();
    children.sort_by(|a, b| {
        let ad = a["type"] == "d";
        let bd = b["type"] == "d";
        bd.cmp(&ad)
            .then_with(|| a["text"].as_str().cmp(&b["text"].as_str()))
    });
    pve_ok(serde_json::Value::Array(children))
}

async fn handle_node_storage_file_restore_download(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    Query(query): Query<FileRestoreQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if find_mock_storage(&ns.shared, &node, &storage).is_none() {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    }
    let target_path = match normalize_archive_path(query.filepath.as_deref()) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let vols = ns.shared.storage_volumes.read().unwrap();
    let Some(vol) = vols
        .iter()
        .find(|v| volume_matches_node_storage(v, &node, &storage) && v.volid == query.volume)
    else {
        return pve_error(StatusCode::NOT_FOUND, "backup volume not found");
    };
    let Some(payload) = &vol.backup_payload else {
        return pve_error(
            StatusCode::NOT_FOUND,
            "archive has no indexed files for file-restore",
        );
    };

    if target_path == "/" {
        let manifest: String = payload
            .files
            .iter()
            .map(|f| format!("{}\t{}\t{}\n", f.entry_type, f.size, f.path))
            .collect();
        let mut resp = (StatusCode::OK, manifest.into_bytes()).into_response();
        resp.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        return resp;
    }

    let Some(entry) = payload.files.iter().find(|f| f.path == target_path) else {
        return pve_error(StatusCode::NOT_FOUND, "file not found in backup archive");
    };
    let bytes = if entry.entry_type == "d" {
        let prefix = format!("{target_path}/");
        let listing: String = payload
            .files
            .iter()
            .filter(|f| f.path.starts_with(&prefix))
            .map(|f| format!("{}\t{}\t{}\n", f.entry_type, f.size, f.path))
            .collect();
        listing.into_bytes()
    } else {
        entry.content_bytes.clone()
    };

    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

async fn handle_node_storage_file_restore_restore(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if find_mock_storage(&ns.shared, &node, &storage).is_none() {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    }
    let payload = parse_pve_payload(&body);
    let volume = payload
        .get("volume")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let raw_paths = payload
        .get("paths")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let target_vmid = payload
        .get("target_vmid")
        .and_then(|v| val_as_u64(Some(v)))
        .map(|n| n as u32);
    let target_path = payload
        .get("target_path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/");

    let paths: Vec<String> = raw_paths
        .split('\n')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if volume.is_empty() || paths.is_empty() {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "volume and at least one archive path are required",
        );
    }

    let vols = ns.shared.storage_volumes.read().unwrap();
    let Some(vol) = vols
        .iter()
        .find(|v| volume_matches_node_storage(v, &node, &storage) && v.volid == volume)
    else {
        return pve_error(StatusCode::NOT_FOUND, "backup volume not found");
    };
    let Some(bp) = &vol.backup_payload else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "backup archive has no browsable files",
        );
    };
    for p in &paths {
        if p != "/" && !bp.files.iter().any(|f| f.path == *p) {
            return pve_error(
                StatusCode::NOT_FOUND,
                &format!("path '{p}' not found in backup archive"),
            );
        }
    }
    let resolved_vmid = target_vmid.or(vol.vmid).unwrap_or(bp.vmid);
    drop(vols);

    let mut logs = vec![format!(
        "Starting PBS file-restore from '{volume}' -> guest {resolved_vmid} (dest: {target_path})"
    )];
    for p in &paths {
        logs.push(format!("Restored archive path: {p}"));
    }
    logs.push("TASK OK".to_string());

    let upid = ns.shared.record_task(
        &node,
        "pbs-file-restore",
        &resolved_vmid.to_string(),
        &user,
        logs,
    );
    pve_ok(serde_json::Value::String(upid))
}

#[derive(Deserialize)]
struct TaskLogQuery {
    #[serde(default)]
    start: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn handle_task_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, upid)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded_upid = percent_decode_str(&upid).decode_utf8_lossy().to_string();
    let tasks = ns.shared.tasks.read().unwrap();
    let Some(t) = tasks
        .iter()
        .find(|t| t.node == node && (t.upid == upid || t.upid == decoded_upid))
    else {
        return pve_error(StatusCode::NOT_FOUND, "task UPID not found");
    };
    let mut obj = serde_json::json!({
        "upid": t.upid,
        "node": t.node,
        "pid": t.pid,
        "pstart": t.pstart,
        "starttime": t.starttime,
        "type": t.task_type,
        "id": t.id,
        "user": t.user,
        "status": if t.endtime.is_none() { "running" } else { "stopped" }
    });
    if let Some(end) = t.endtime {
        obj["endtime"] = serde_json::json!(end);
        obj["exitstatus"] = serde_json::json!(if t.status.is_empty() { "OK" } else { &t.status });
    }
    pve_ok(obj)
}

async fn handle_task_log(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, upid)): Path<(String, String)>,
    Query(query): Query<TaskLogQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded_upid = percent_decode_str(&upid).decode_utf8_lossy().to_string();
    let tasks = ns.shared.tasks.read().unwrap();
    let Some(t) = tasks
        .iter()
        .find(|t| t.node == node && (t.upid == upid || t.upid == decoded_upid))
    else {
        return pve_error(StatusCode::NOT_FOUND, "task UPID not found");
    };
    let mut lines = t.logs.clone();
    if t.endtime.is_none() {
        let ticks = (ns.shared.started_at.elapsed().as_secs() / 2).min(36) as usize;
        for step in 1..=ticks {
            let pct = (step * 2).min(96);
            lines.push(format!(
                "INFO: transferred {:.1} GiB / 18.0 GiB ({pct}%) — streaming blocks to pbs-backup",
                (pct as f64 / 100.0) * 18.0
            ));
        }
    }
    let start = query.start.unwrap_or(0);
    let limit = query.limit.unwrap_or(500).min(2000);
    let slice: Vec<serde_json::Value> = lines
        .into_iter()
        .enumerate()
        .skip(start)
        .take(limit)
        .map(|(idx, text)| {
            serde_json::json!({
                "n": idx + 1,
                "t": text
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(slice))
}

async fn handle_task_stop(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, upid)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded_upid = percent_decode_str(&upid).decode_utf8_lossy().to_string();
    let mut tasks = ns.shared.tasks.write().unwrap();
    let Some(t) = tasks
        .iter_mut()
        .find(|t| t.node == node && (t.upid == upid || t.upid == decoded_upid))
    else {
        return pve_error(StatusCode::NOT_FOUND, "task UPID not found");
    };
    if t.endtime.is_none() {
        t.endtime = Some(current_unix_secs());
        t.status = "WARNINGS: task aborted by user".to_string();
        t.logs
            .push("TASK ERROR: task aborted by user (SIGTERM)".to_string());
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_node_qemu(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    handle_node_guests(ns, headers, method, &node, "qemu")
}

async fn handle_node_lxc(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    handle_node_guests(ns, headers, method, &node, "lxc")
}

fn handle_node_guests(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let elapsed = ns.shared.started_at.elapsed().as_secs_f64();
    let items: Vec<serde_json::Value> = ns
        .shared
        .guests
        .read()
        .unwrap()
        .iter()
        .filter(|g| g.node == node && g.guest_type == guest_type)
        .map(|g| guest_status_json(g, elapsed))
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_qemu_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_status(ns, headers, method, &node, "qemu", vmid)
}

async fn handle_lxc_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_status(ns, headers, method, &node, "lxc", vmid)
}

fn handle_guest_status(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let elapsed = ns.shared.started_at.elapsed().as_secs_f64();
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest not found");
    };
    pve_ok(guest_status_json(g, elapsed))
}

async fn handle_qemu_config(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_config(ns, headers, method, &node, "qemu", vmid)
}

async fn handle_lxc_config(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_config(ns, headers, method, &node, "lxc", vmid)
}

async fn handle_qemu_power_action(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, action)): Path<(String, u32, String)>,
    body: Bytes,
) -> Response {
    handle_guest_power_action(ns, headers, method, (&node, "qemu", vmid), &action, body)
}

async fn handle_lxc_power_action(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, action)): Path<(String, u32, String)>,
    body: Bytes,
) -> Response {
    handle_guest_power_action(ns, headers, method, (&node, "lxc", vmid), &action, body)
}

fn parse_pve_payload(body: &Bytes) -> serde_json::Map<String, serde_json::Value> {
    if body.is_empty() {
        return serde_json::Map::new();
    }
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(body) {
        return map;
    }
    url::form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), serde_json::Value::String(v.into_owned())))
        .collect()
}

fn is_truthy_val(v: Option<&serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(serde_json::Value::String(s)) => {
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        }
        _ => false,
    }
}

fn val_as_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    match v {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn is_qemu_disk_key(k: &str) -> bool {
    (k.starts_with("scsi") && k != "scsihw" && k[4..].chars().all(|c| c.is_ascii_digit()))
        || (k.starts_with("virtio") && k[6..].chars().all(|c| c.is_ascii_digit()))
        || (k.starts_with("sata") && k[4..].chars().all(|c| c.is_ascii_digit()))
        || (k.starts_with("ide") && k[3..].chars().all(|c| c.is_ascii_digit()))
}

fn is_lxc_volume_key(k: &str) -> bool {
    k == "rootfs" || (k.starts_with("mp") && k[2..].chars().all(|c| c.is_ascii_digit()))
}

fn is_cdrom_or_cloudinit_val(v: &serde_json::Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.contains("media=cdrom") || s.contains("cloudinit"))
}

fn is_live_qemu_key(k: &str, v: Option<&serde_json::Value>) -> bool {
    if matches!(
        k,
        "name"
            | "description"
            | "tags"
            | "onboot"
            | "protection"
            | "startup"
            | "tablet"
            | "ciuser"
            | "cipassword"
            | "ciupgrade"
            | "sshkeys"
            | "nameserver"
            | "searchdomain"
            | "cicustom"
    ) || k.starts_with("ipconfig")
    {
        return true;
    }
    if let Some(val) = v
        && is_qemu_disk_key(k)
        && is_cdrom_or_cloudinit_val(val)
    {
        return true;
    }
    false
}

fn parse_size_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let last = s.chars().last()?;
    let (num_str, mult): (&str, u64) = match last.to_ascii_uppercase() {
        'K' => (&s[..s.len() - 1], 1024),
        'M' => (&s[..s.len() - 1], 1024 * 1024),
        'G' => (&s[..s.len() - 1], GIB),
        'T' => (&s[..s.len() - 1], TIB),
        '0'..='9' => (s, GIB),
        _ => return None,
    };
    let n: u64 = num_str.trim().parse().ok()?;
    n.checked_mul(mult)
}

fn format_size_gib(bytes: u64) -> String {
    if bytes.is_multiple_of(GIB) && bytes >= GIB {
        format!("{}G", bytes / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{}M", bytes / (1024 * 1024))
    } else {
        format!("{bytes}")
    }
}

fn next_disk_index(config: &BTreeMap<String, serde_json::Value>, vmid: u32) -> u32 {
    let mut max_idx: Option<u32> = None;
    let marker = format!("-{vmid}-disk-");
    for v in config.values() {
        if let Some(s) = v.as_str()
            && let Some(pos) = s.find(&marker)
        {
            let rest = &s[pos + marker.len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u32>() {
                max_idx = Some(max_idx.map_or(n, |cur| cur.max(n)));
            }
        }
    }
    max_idx.map_or(0, |n| n + 1)
}

fn next_unused_key(config: &BTreeMap<String, serde_json::Value>) -> String {
    for idx in 0..32u32 {
        let key = format!("unused{idx}");
        if !config.contains_key(&key) {
            return key;
        }
    }
    "unused32".to_string()
}

fn normalize_hardware_value(
    shared: &MockPveState,
    guest_type: &str,
    vmid: u32,
    key: &str,
    val: serde_json::Value,
    existing_cfg: &BTreeMap<String, serde_json::Value>,
) -> serde_json::Value {
    if key == "cipassword" {
        if val.as_str().is_some_and(|s| !s.trim().is_empty()) {
            return serde_json::Value::String("**********".to_string());
        }
        return val;
    }

    let Some(raw) = val.as_str() else {
        return val;
    };

    // Auto-generate MAC on net* if missing
    if key.starts_with("net") && key[3..].chars().all(|c| c.is_ascii_digit()) {
        let mut ps = PropString::parse(raw);
        if guest_type == "qemu" {
            let has_model_mac = ["virtio", "e1000", "vmxnet3", "rtl8139", "e1000e"]
                .iter()
                .any(|m| ps.contains_key(m));
            if !has_model_mac {
                let model = ps
                    .leading()
                    .map(str::to_string)
                    .or_else(|| ps.remove("model"))
                    .unwrap_or_else(|| "virtio".to_string());
                if ps.leading().is_some() {
                    ps.clear_leading();
                }
                let mac = shared.generate_mac();
                let mut rebuilt = PropString::parse(&format!("{model}={mac}"));
                for (ek, ev) in ps.iter_kv() {
                    rebuilt.set(ek, ev);
                }
                return serde_json::Value::String(rebuilt.to_string());
            }
        } else if !ps.contains_key("hwaddr") {
            ps.set("hwaddr", shared.generate_mac());
            return serde_json::Value::String(ps.to_string());
        }
        return serde_json::Value::String(ps.to_string());
    }

    // Normalize QEMU/LXC disk creation syntax: `<storage>:<size_gib>,...` or `<storage>:cloudinit`
    if (guest_type == "qemu" && (is_qemu_disk_key(key) || key == "efidisk0" || key == "tpmstate0"))
        || (guest_type == "lxc" && is_lxc_volume_key(key))
    {
        let mut ps = PropString::parse(raw);
        if let Some(leading) = ps.leading().map(str::to_string)
            && let Some((storage, spec)) = leading.split_once(':')
        {
            if spec == "cloudinit" {
                ps.set_leading(format!("{storage}:vm-{vmid}-cloudinit"));
                if !ps.contains_key("media") {
                    ps.set("media", "cdrom");
                }
                return serde_json::Value::String(ps.to_string());
            }
            if let Ok(size_gib) = spec.parse::<u64>() {
                let disk_idx = next_disk_index(existing_cfg, vmid);
                let vol_prefix = if guest_type == "lxc" {
                    format!("subvol-{vmid}-disk-{disk_idx}")
                } else {
                    format!("vm-{vmid}-disk-{disk_idx}")
                };
                ps.set_leading(format!("{storage}:{vol_prefix}"));
                if key == "efidisk0" || key == "tpmstate0" {
                    if !ps.contains_key("size") {
                        ps.set("size", "4M");
                    }
                } else {
                    ps.set("size", format!("{size_gib}G"));
                }
                return serde_json::Value::String(ps.to_string());
            }
        }
        return serde_json::Value::String(ps.to_string());
    }

    val
}

fn recalculate_guest_summary_from_config(g: &mut MockGuest) {
    if let Some(n) = g
        .config
        .get("name")
        .or_else(|| g.config.get("hostname"))
        .and_then(|v| v.as_str())
    {
        g.name = n.to_string();
    }
    if let Some(t) = g.config.get("tags").and_then(|v| v.as_str()) {
        g.tags = t.to_string();
    }
    let sockets = val_as_u64(g.config.get("sockets")).unwrap_or(1).max(1);
    if let Some(cores) = val_as_u64(g.config.get("cores")) {
        g.maxcpu = (cores * sockets).max(1) as u32;
    }
    if let Some(mem_mib) = val_as_u64(g.config.get("memory")) {
        g.maxmem = mem_mib * 1024 * 1024;
    }
    let mut disk_bytes: u64 = 0;
    for (k, v) in &g.config {
        if ((g.guest_type == "qemu" && is_qemu_disk_key(k) && !is_cdrom_or_cloudinit_val(v))
            || (g.guest_type == "lxc" && is_lxc_volume_key(k)))
            && let Some(raw) = v.as_str()
        {
            let ps = PropString::parse(raw);
            if let Some(sz) = ps.get("size").and_then(parse_size_bytes) {
                disk_bytes = disk_bytes.saturating_add(sz);
            }
        }
    }
    if disk_bytes > 0 {
        g.maxdisk = disk_bytes;
    }
}

fn apply_pending_changes(g: &mut MockGuest) {
    let deletes: Vec<String> = g.pending_delete.iter().cloned().collect();
    g.pending_delete.clear();
    for key in deletes {
        if g.guest_type == "qemu"
            && is_qemu_disk_key(&key)
            && let Some(old_val) = g.config.get(&key).cloned()
            && !is_cdrom_or_cloudinit_val(&old_val)
            && let Some(raw) = old_val.as_str()
        {
            let ps = PropString::parse(raw);
            if let Some(volid) = ps.leading() {
                let unused_k = next_unused_key(&g.config);
                g.config
                    .insert(unused_k, serde_json::Value::String(volid.to_string()));
            }
        }
        g.config.remove(&key);
    }

    let pending_items: Vec<(String, serde_json::Value)> = g
        .pending
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    g.pending.clear();
    for (k, v) in pending_items {
        g.config.insert(k, v);
    }
    recalculate_guest_summary_from_config(g);
}

fn handle_guest_power_action(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    target: (&str, &str, u32),
    action: &str,
    body: Bytes,
) -> Response {
    let (node, guest_type, vmid) = target;
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let todisk = is_truthy_val(payload.get("todisk"));

    if action == "reset" && guest_type != "qemu" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "hard reset is only supported on QEMU VMs",
        );
    }

    let (new_status, task_prefix, apply_pending_now, requires_running) = match action {
        "start" => (
            "running",
            if guest_type == "qemu" {
                "qmstart"
            } else {
                "vzstart"
            },
            true,
            false,
        ),
        "stop" => (
            "stopped",
            if guest_type == "qemu" {
                "qmstop"
            } else {
                "vzstop"
            },
            true,
            false,
        ),
        "shutdown" => (
            "stopped",
            if guest_type == "qemu" {
                "qmshutdown"
            } else {
                "vzshutdown"
            },
            true,
            false,
        ),
        "reboot" => (
            "running",
            if guest_type == "qemu" {
                "qmreboot"
            } else {
                "vzreboot"
            },
            true,
            true,
        ),
        "reset" => ("running", "qmreset", true, true),
        "suspend" => (
            if todisk && guest_type == "qemu" {
                "stopped"
            } else {
                "paused"
            },
            if guest_type == "qemu" {
                "qmsuspend"
            } else {
                "vzsuspend"
            },
            false,
            true,
        ),
        "resume" => (
            "running",
            if guest_type == "qemu" {
                "qmresume"
            } else {
                "vzresume"
            },
            false,
            false,
        ),
        _ => return pve_error(StatusCode::BAD_REQUEST, "unsupported guest power action"),
    };

    let (guest_name, pending_applied_count) = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        if g.template == 1 {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "cannot execute power actions on a template; clone it first",
            );
        }
        if requires_running && g.status != "running" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("guest {vmid} is not running (status={})", g.status),
            );
        }
        if action == "resume" && g.status != "paused" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("guest {vmid} is not paused (status={})", g.status),
            );
        }

        let applied = if apply_pending_now {
            let cnt = g.pending.len() + g.pending_delete.len();
            if cnt > 0 {
                apply_pending_changes(g);
            }
            cnt
        } else {
            0
        };

        g.status = new_status.to_string();
        if new_status == "running" {
            if g.base_cpu == 0.0 {
                g.base_cpu = 0.14;
                g.base_mem_ratio = 0.36;
            }
            if matches!(action, "start" | "reboot" | "reset") {
                g.uptime_base = 1;
            }
        }
        (g.name.clone(), applied)
    };

    let mut logs = vec![format!(
        "Executing {action}{} on {guest_type}/{vmid} ({guest_name}) on {node}...",
        if todisk { " (hibernate to disk)" } else { "" }
    )];
    if pending_applied_count > 0 {
        logs.push(format!(
            "Applied {pending_applied_count} pending hardware configuration change(s)"
        ));
    }
    logs.push(format!("Guest {vmid} transitioned to state: {new_status}"));
    logs.push("TASK OK".to_string());

    let upid = ns
        .shared
        .record_task(node, task_prefix, &vmid.to_string(), &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_rrddata(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<RrdQuery>,
) -> Response {
    handle_guest_rrddata(ns, headers, method, &node, "qemu", vmid, &query.timeframe)
}

async fn handle_lxc_rrddata(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<RrdQuery>,
) -> Response {
    handle_guest_rrddata(ns, headers, method, &node, "lxc", vmid, &query.timeframe)
}

fn handle_guest_rrddata(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    timeframe: &str,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest not found");
    };
    let step_secs: u64 = match timeframe {
        "hour" => 60,
        "day" => 1800,
        "week" => 10_800,
        "month" => 43_200,
        "year" => 86_400 * 7,
        "decade" => 86_400 * 60,
        _ => 300,
    };
    let now = current_unix_secs();
    let points = 24u64;
    let running = g.status == "running";
    let mut series = Vec::with_capacity(points as usize);
    for idx in 0..points {
        let t = now.saturating_sub((points - 1 - idx) * step_secs);
        let cpu = if running {
            live_jitter(g.base_cpu, idx as f64 * 9.0, g.vmid as f64)
        } else {
            0.0
        };
        let mem = if running {
            ((g.maxmem as f64) * live_jitter(g.base_mem_ratio, idx as f64 * 3.0, g.vmid as f64))
                as u64
        } else {
            0
        };
        series.push(serde_json::json!({
            "time": t,
            "cpu": cpu,
            "maxcpu": g.maxcpu,
            "mem": mem,
            "maxmem": g.maxmem,
            "netin": if running { 2_400_000.0 + (idx as f64 * 0.7).sin().abs() * 1_600_000.0 } else { 0.0 },
            "netout": if running { 1_800_000.0 + (idx as f64 * 0.5).cos().abs() * 1_100_000.0 } else { 0.0 },
            "diskread": if running { 4_200_000.0 + (idx as f64 * 0.6).sin().abs() * 2_000_000.0 } else { 0.0 },
            "diskwrite": if running { 2_100_000.0 + (idx as f64 * 0.4).cos().abs() * 1_500_000.0 } else { 0.0 }
        }));
    }
    pve_ok(serde_json::Value::Array(series))
}

async fn handle_qemu_config_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_config_update(ns, headers, method, &node, "qemu", vmid, body)
}

async fn handle_lxc_config_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_config_update(ns, headers, method, &node, "lxc", vmid, body)
}

fn handle_guest_config_update(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let updates = parse_pve_payload(&body);
    if updates.is_empty() {
        return pve_error(StatusCode::BAD_REQUEST, "invalid config update payload");
    }

    let mut guests = ns.shared.guests.write().unwrap();
    let Some(g) = guests
        .iter_mut()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest config not found");
    };

    if let Some(provided_digest) = updates.get("digest").and_then(|v| v.as_str()) {
        if provided_digest.len() != 40 || !provided_digest.chars().all(|c| c.is_ascii_hexdigit()) {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "invalid digest format: expected 40-char SHA1 hex",
            );
        }
        let expected = MockPveState::compute_guest_digest(g);
        if !provided_digest.eq_ignore_ascii_case(&expected) {
            return pve_error(
                StatusCode::CONFLICT,
                "configuration digest mismatch; reload before saving",
            );
        }
    }

    // Revert pending changes
    if let Some(revert_keys) = updates.get("revert").and_then(|v| v.as_str()) {
        for key in revert_keys
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            g.pending.remove(key);
            g.pending_delete.remove(key);
        }
    }

    let protected = is_truthy_val(g.config.get("protection"));
    let is_running_qemu = g.guest_type == "qemu" && g.status == "running";

    // Delete / detach keys
    if let Some(delete_keys) = updates.get("delete").and_then(|v| v.as_str()) {
        for key in delete_keys
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            let is_disk_like = is_qemu_disk_key(key)
                || is_lxc_volume_key(key)
                || key.starts_with("unused")
                || key == "efidisk0"
                || key == "tpmstate0";
            if protected && is_disk_like {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("protection mode is enabled; cannot remove disk '{key}'"),
                );
            }

            if is_running_qemu && !is_live_qemu_key(key, g.config.get(key)) {
                if !g.config.contains_key(key) {
                    g.pending.remove(key);
                } else {
                    g.pending.remove(key);
                    g.pending_delete.insert(key.to_string());
                }
                continue;
            }

            if g.guest_type == "qemu"
                && is_qemu_disk_key(key)
                && let Some(old_val) = g.config.get(key).cloned()
                && !is_cdrom_or_cloudinit_val(&old_val)
                && let Some(raw) = old_val.as_str()
            {
                let ps = PropString::parse(raw);
                if let Some(volid) = ps.leading() {
                    let unused_k = next_unused_key(&g.config);
                    g.config
                        .insert(unused_k, serde_json::Value::String(volid.to_string()));
                }
            }
            g.config.remove(key);
            g.pending.remove(key);
            g.pending_delete.remove(key);
        }
    }

    for (k, v) in updates {
        if k == "digest" || k == "delete" || k == "revert" {
            continue;
        }
        if k == "password" {
            // Write-only LXC root password; never store plaintext in config
            continue;
        }
        if k == "cipassword" && v.as_str().is_some_and(|s| s.trim().is_empty()) {
            continue;
        }

        let normalized = normalize_hardware_value(&ns.shared, guest_type, vmid, &k, v, &g.config);

        if is_running_qemu && !is_live_qemu_key(&k, Some(&normalized)) {
            g.pending_delete.remove(&k);
            if g.config.get(&k) == Some(&normalized) {
                g.pending.remove(&k);
            } else {
                g.pending.insert(k, normalized);
            }
        } else {
            g.config.insert(k.clone(), normalized);
            g.pending.remove(&k);
            g.pending_delete.remove(&k);
        }
    }

    recalculate_guest_summary_from_config(g);
    pve_ok(serde_json::Value::Null)
}

fn handle_guest_config(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest config not found");
    };
    let mut map = serde_json::Map::new();
    for (k, v) in &g.config {
        if k == "cipassword" {
            map.insert(k.clone(), serde_json::json!("**********"));
        } else if (is_qemu_disk_key(k) || k.starts_with("net") || is_lxc_volume_key(k))
            && let Some(raw) = v.as_str()
        {
            let ps = PropString::parse(raw);
            map.insert(k.clone(), serde_json::Value::String(ps.to_string()));
        } else {
            map.insert(k.clone(), v.clone());
        }
    }
    map.insert(
        "digest".to_string(),
        serde_json::Value::String(MockPveState::compute_guest_digest(g)),
    );
    pve_ok(serde_json::Value::Object(map))
}

async fn handle_qemu_pending(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_pending(ns, headers, method, &node, "qemu", vmid)
}

async fn handle_lxc_pending(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_pending(ns, headers, method, &node, "lxc", vmid)
}

fn handle_guest_pending(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest not found");
    };
    let mut rows = Vec::new();
    for (k, v) in &g.config {
        let mut row = serde_json::Map::new();
        row.insert("key".to_string(), serde_json::Value::String(k.clone()));
        let safe_val = if k == "cipassword" {
            serde_json::json!("**********")
        } else {
            v.clone()
        };
        row.insert("value".to_string(), safe_val);
        if let Some(pending_val) = g.pending.get(k) {
            row.insert("pending".to_string(), pending_val.clone());
        }
        if g.pending_delete.contains(k) {
            row.insert("delete".to_string(), serde_json::json!(1));
        }
        rows.push(serde_json::Value::Object(row));
    }
    // Include newly added pending keys not yet in active config
    for (k, pv) in &g.pending {
        if !g.config.contains_key(k) {
            let mut row = serde_json::Map::new();
            row.insert("key".to_string(), serde_json::Value::String(k.clone()));
            row.insert("pending".to_string(), pv.clone());
            rows.push(serde_json::Value::Object(row));
        }
    }
    pve_ok(serde_json::Value::Array(rows))
}

async fn handle_qemu_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    handle_guest_create(ns, headers, method, &node, "qemu", body)
}

async fn handle_lxc_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    handle_guest_create(ns, headers, method, &node, "lxc", body)
}

fn handle_guest_create(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node)
    {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }

    let payload = parse_pve_payload(&body);
    let Some(vmid_u64) = val_as_u64(payload.get("vmid")) else {
        return pve_error(StatusCode::BAD_REQUEST, "missing or invalid vmid");
    };
    if !(100..=999_999_999).contains(&vmid_u64) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "vmid must be between 100 and 999999999",
        );
    }
    let vmid = vmid_u64 as u32;

    let archive_volid = if guest_type == "qemu" {
        payload
            .get("archive")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else if is_truthy_val(payload.get("restore")) {
        payload
            .get("ostemplate")
            .or_else(|| payload.get("archive"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        None
    };
    let is_restore = archive_volid.is_some();
    let force_overwrite = is_truthy_val(payload.get("force"));
    let unique_macs = is_truthy_val(payload.get("unique"));
    let target_storage = payload
        .get("storage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if guest_type == "lxc" && !is_restore {
        let ostemplate = payload
            .get("ostemplate")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if ostemplate.is_empty() {
            return pve_error(StatusCode::BAD_REQUEST, "LXC creation requires ostemplate");
        }
    }

    let restored_backup_payload = if let Some(ref volid) = archive_volid {
        let vols = ns.shared.storage_volumes.read().unwrap();
        let Some(vol) = vols.iter().find(|v| {
            v.volid == *volid
                && v.content == "backup"
                && (v.node.is_none() || v.node.as_deref() == Some(node))
        }) else {
            return pve_error(
                StatusCode::NOT_FOUND,
                &format!("backup archive '{volid}' not found on node {node}"),
            );
        };
        vol.backup_payload.clone()
    } else {
        None
    };

    if let Some(ref storage_name) = target_storage
        && find_mock_storage(&ns.shared, node, storage_name).is_none()
    {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("target storage '{storage_name}' not found on node {node}"),
        );
    }

    {
        let mut guests = ns.shared.guests.write().unwrap();
        if let Some(pos) = guests.iter().position(|g| g.vmid == vmid) {
            if !is_restore || !force_overwrite {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("VM/CT {vmid} already exists"),
                );
            }
            let existing = &guests[pos];
            if existing.status != "stopped" {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("cannot overwrite running guest {vmid}; stop it first"),
                );
            }
            if is_truthy_val(existing.config.get("protection")) {
                return pve_error(
                    StatusCode::BAD_REQUEST,
                    &format!("cannot overwrite protected guest {vmid}"),
                );
            }
            guests.remove(pos);
        }
    }

    let start_after = is_truthy_val(payload.get("start"));
    let pool = payload
        .get("pool")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut config = BTreeMap::new();
    if let Some(bp) = restored_backup_payload.as_ref() {
        let mut disk_idx = 0u32;
        for (k, v) in &bp.config {
            let mut val = v.clone();
            if let Some(raw) = val.as_str() {
                let is_disk = (guest_type == "qemu"
                    && (is_qemu_disk_key(k) || k == "efidisk0" || k == "tpmstate0")
                    && !is_cdrom_or_cloudinit_val(&val))
                    || (guest_type == "lxc" && is_lxc_volume_key(k));
                if is_disk {
                    let mut ps = PropString::parse(raw);
                    let orig_storage = ps
                        .leading()
                        .and_then(|l| l.split_once(':'))
                        .map(|(s, _)| s.to_string())
                        .unwrap_or_else(|| "local-nvme".to_string());
                    let chosen_storage = target_storage.as_deref().unwrap_or(&orig_storage);
                    let vol_name = if guest_type == "lxc" {
                        format!("subvol-{vmid}-disk-{disk_idx}")
                    } else {
                        format!("vm-{vmid}-disk-{disk_idx}")
                    };
                    disk_idx += 1;
                    ps.set_leading(format!("{chosen_storage}:{vol_name}"));
                    val = serde_json::Value::String(ps.to_string());
                } else if k.starts_with("net") && (unique_macs || vmid != bp.vmid) {
                    let mut ps = PropString::parse(raw);
                    let fresh_mac = ns.shared.generate_mac();
                    if guest_type == "lxc" {
                        ps.set("hwaddr", fresh_mac);
                    } else {
                        for model in ["virtio", "e1000", "rtl8139", "vmxnet3"] {
                            if ps.contains_key(model) {
                                ps.set(model, fresh_mac.clone());
                                break;
                            }
                        }
                    }
                    val = serde_json::Value::String(ps.to_string());
                }
            }
            config.insert(k.clone(), val);
        }
        config.remove("protection");
        config.remove("template");
    }

    for (k, v) in payload {
        if matches!(
            k.as_str(),
            "vmid"
                | "start"
                | "pool"
                | "password"
                | "node"
                | "archive"
                | "restore"
                | "force"
                | "unique"
                | "storage"
                | "bwlimit"
        ) {
            continue;
        }
        if is_restore && k == "ostemplate" {
            continue;
        }
        if k == "ssh-public-keys" {
            // Store SSH public keys cleanly under sshkeys for LXC visibility without leaking secrets in errors
            if let Some(s) = v.as_str()
                && !s.trim().is_empty()
            {
                config.insert("sshkeys".to_string(), serde_json::json!(s.trim()));
            }
            continue;
        }
        let normalized = normalize_hardware_value(&ns.shared, guest_type, vmid, &k, v, &config);
        config.insert(k, normalized);
    }

    if is_restore && guest_type == "qemu" && !config.keys().any(|k| is_qemu_disk_key(k)) {
        let st = target_storage.as_deref().unwrap_or("local-nvme");
        config.insert(
            "scsi0".to_string(),
            serde_json::json!(format!(
                "{st}:vm-{vmid}-disk-0,discard=on,iothread=1,size=32G"
            )),
        );
    }
    if is_restore && guest_type == "lxc" && !config.contains_key("rootfs") {
        let st = target_storage.as_deref().unwrap_or("local-nvme");
        config.insert(
            "rootfs".to_string(),
            serde_json::json!(format!("{st}:subvol-{vmid}-disk-0,size=16G")),
        );
    }

    if guest_type == "qemu" {
        config
            .entry("name".to_string())
            .or_insert_with(|| serde_json::json!(format!("vm-{vmid}")));
        config
            .entry("cores".to_string())
            .or_insert_with(|| serde_json::json!(2));
        config
            .entry("sockets".to_string())
            .or_insert_with(|| serde_json::json!(1));
        config
            .entry("memory".to_string())
            .or_insert_with(|| serde_json::json!(2048));
        config
            .entry("cpu".to_string())
            .or_insert_with(|| serde_json::json!(ns.shared.default_cpu_type()));
        config
            .entry("scsihw".to_string())
            .or_insert_with(|| serde_json::json!("virtio-scsi-single"));
        config
            .entry("ostype".to_string())
            .or_insert_with(|| serde_json::json!("l26"));
    } else {
        config
            .entry("hostname".to_string())
            .or_insert_with(|| serde_json::json!(format!("ct-{vmid}")));
        config
            .entry("cores".to_string())
            .or_insert_with(|| serde_json::json!(1));
        config
            .entry("memory".to_string())
            .or_insert_with(|| serde_json::json!(512));
        config
            .entry("swap".to_string())
            .or_insert_with(|| serde_json::json!(512));
        config
            .entry("unprivileged".to_string())
            .or_insert_with(|| serde_json::json!(1));
        config
            .entry("arch".to_string())
            .or_insert_with(|| serde_json::json!("amd64"));
        config
            .entry("ostype".to_string())
            .or_insert_with(|| serde_json::json!("debian"));
    }

    let guest_name = config
        .get("name")
        .or_else(|| config.get("hostname"))
        .and_then(|v| v.as_str())
        .unwrap_or("guest")
        .to_string();

    let mut guest = MockGuest {
        vmid,
        guest_type: guest_type.to_string(),
        node: node.to_string(),
        name: guest_name.clone(),
        status: if start_after {
            "running".to_string()
        } else {
            "stopped".to_string()
        },
        template: 0,
        maxcpu: 2,
        maxmem: 2 * GIB,
        maxdisk: if guest_type == "qemu" {
            32 * GIB
        } else {
            8 * GIB
        },
        base_cpu: if start_after { 0.12 } else { 0.0 },
        base_mem_ratio: if start_after { 0.30 } else { 0.0 },
        uptime_base: if start_after { 1 } else { 0 },
        tags: config
            .get("tags")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        pool: pool.clone(),
        config,
        pending: BTreeMap::new(),
        pending_delete: BTreeSet::new(),
        snapshots: Vec::new(),
        current_snapshot_parent: None,
        agent_running: true,
    };
    recalculate_guest_summary_from_config(&mut guest);

    ns.shared.guests.write().unwrap().push(guest);
    if let Some(pool_name) = pool {
        let member_id = format!("{guest_type}/{vmid}");
        let mut pools = ns.shared.pools.write().unwrap();
        if let Some(p) = pools
            .iter_mut()
            .find(|p| p.get("poolid").and_then(|v| v.as_str()) == Some(pool_name.as_str()))
            && let Some(arr) = p.get_mut("members").and_then(|v| v.as_array_mut())
            && !arr.iter().any(|m| m.as_str() == Some(member_id.as_str()))
        {
            arr.push(serde_json::Value::String(member_id));
        }
    }

    let (task_type, task_logs) = if let Some(ref archive) = archive_volid {
        let tt = if guest_type == "qemu" {
            "qmrestore"
        } else {
            "vzrestore"
        };
        (
            tt,
            vec![
                format!(
                    "Restoring {guest_type}/{vmid} ({guest_name}) on {node} from '{archive}'..."
                ),
                format!(
                    "Target storage: {}",
                    target_storage.as_deref().unwrap_or("original")
                ),
                if start_after {
                    format!("Starting restored {guest_type}/{vmid}...")
                } else {
                    format!("Restored {guest_type}/{vmid} in stopped state")
                },
                "TASK OK".to_string(),
            ],
        )
    } else {
        let tt = if guest_type == "qemu" {
            "qmcreate"
        } else {
            "vzcreate"
        };
        (
            tt,
            vec![
                format!("Creating {guest_type} {vmid} ({guest_name}) on {node}..."),
                "Allocating virtual storage volumes...".to_string(),
                if start_after {
                    format!("Starting newly created {guest_type}/{vmid}...")
                } else {
                    format!("Created {guest_type}/{vmid} in stopped state")
                },
                "TASK OK".to_string(),
            ],
        )
    };
    let upid = ns
        .shared
        .record_task(node, task_type, &vmid.to_string(), &user, task_logs);
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_destroy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_destroy(ns, headers, method, &node, "qemu", vmid)
}

async fn handle_lxc_destroy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_destroy(ns, headers, method, &node, "lxc", vmid)
}

fn handle_guest_destroy(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let removed_name = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(pos) = guests
            .iter()
            .position(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        let g = &guests[pos];
        if is_truthy_val(g.config.get("protection")) {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("can't remove {guest_type} {vmid} - protection mode is enabled"),
            );
        }
        if g.status != "stopped" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("cannot destroy running {guest_type} {vmid}; stop it first"),
            );
        }
        let name = g.name.clone();
        guests.remove(pos);
        name
    };

    let member_id = format!("{guest_type}/{vmid}");
    for p in ns.shared.pools.write().unwrap().iter_mut() {
        if let Some(arr) = p.get_mut("members").and_then(|v| v.as_array_mut()) {
            arr.retain(|m| m.as_str() != Some(member_id.as_str()));
        }
    }

    let task_type = if guest_type == "qemu" {
        "qmdestroy"
    } else {
        "vzdestroy"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!("Destroying {guest_type}/{vmid} ({removed_name}) on {node}..."),
            "Removing allocated disks and configuration...".to_string(),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_resize(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_resize(ns, headers, method, &node, "qemu", vmid, body)
}

async fn handle_lxc_resize(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_resize(ns, headers, method, &node, "lxc", vmid, body)
}

fn handle_guest_resize(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let payload = parse_pve_payload(&body);
    let Some(disk) = payload.get("disk").and_then(|v| v.as_str()).map(str::trim) else {
        return pve_error(StatusCode::BAD_REQUEST, "missing disk parameter");
    };
    let Some(size_spec) = payload.get("size").and_then(|v| v.as_str()).map(str::trim) else {
        return pve_error(StatusCode::BAD_REQUEST, "missing size parameter");
    };
    if size_spec.starts_with('-') {
        return pve_error(StatusCode::BAD_REQUEST, "shrinking disks is not supported");
    }

    let new_size_label = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        let Some(raw) = g
            .config
            .get(disk)
            .and_then(|v| v.as_str())
            .map(str::to_string)
        else {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("disk '{disk}' not found on {guest_type}/{vmid}"),
            );
        };
        let mut ps = PropString::parse(&raw);
        let cur_bytes = ps
            .get("size")
            .and_then(parse_size_bytes)
            .unwrap_or(16 * GIB);
        let next_bytes = if let Some(delta_str) = size_spec.strip_prefix('+') {
            let Some(delta) = parse_size_bytes(delta_str) else {
                return pve_error(StatusCode::BAD_REQUEST, "invalid resize delta");
            };
            if delta == 0 {
                return pve_error(StatusCode::BAD_REQUEST, "resize delta must be > 0");
            }
            cur_bytes.saturating_add(delta)
        } else {
            let Some(target) = parse_size_bytes(size_spec) else {
                return pve_error(StatusCode::BAD_REQUEST, "invalid target size");
            };
            if target < cur_bytes {
                return pve_error(StatusCode::BAD_REQUEST, "shrinking disks is not supported");
            }
            target
        };

        let formatted = format_size_gib(next_bytes);
        ps.set("size", formatted.clone());
        g.config
            .insert(disk.to_string(), serde_json::Value::String(ps.to_string()));
        recalculate_guest_summary_from_config(g);
        formatted
    };

    let task_type = if guest_type == "qemu" {
        "qmresize"
    } else {
        "vzresize"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!("Resizing {disk} on {guest_type}/{vmid} to {new_size_label}..."),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_move_disk(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_move_disk(ns, headers, method, &node, "qemu", vmid, body)
}

async fn handle_lxc_move_volume(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_move_disk(ns, headers, method, &node, "lxc", vmid, body)
}

fn handle_guest_move_disk(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let payload = parse_pve_payload(&body);
    let disk_key = payload
        .get("disk")
        .or_else(|| payload.get("volume"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let target_storage = payload
        .get("storage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if disk_key.is_empty() || target_storage.is_empty() {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "disk/volume and storage are required",
        );
    }
    let delete_source = is_truthy_val(payload.get("delete"));

    let storage_exists = ns
        .shared
        .storages
        .read()
        .unwrap()
        .iter()
        .any(|s| s.node == node && s.storage == target_storage);
    if !storage_exists {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("target storage '{target_storage}' not found on {node}"),
        );
    }

    let (old_vol, new_vol) = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        let Some(raw) = g
            .config
            .get(disk_key)
            .and_then(|v| v.as_str())
            .map(str::to_string)
        else {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("disk '{disk_key}' not found"),
            );
        };
        let mut ps = PropString::parse(&raw);
        let old_leading = ps.leading().unwrap_or("").to_string();
        let vol_suffix = old_leading
            .split_once(':')
            .map(|(_, rest)| rest)
            .unwrap_or("vm-disk-0");
        let new_leading = format!("{target_storage}:{vol_suffix}");
        ps.set_leading(new_leading.clone());
        g.config.insert(
            disk_key.to_string(),
            serde_json::Value::String(ps.to_string()),
        );
        if !delete_source && !old_leading.is_empty() && old_leading != new_leading {
            let unused_k = next_unused_key(&g.config);
            g.config
                .insert(unused_k, serde_json::Value::String(old_leading.clone()));
        }
        (old_leading, new_leading)
    };

    let task_type = if guest_type == "qemu" {
        "qmmove"
    } else {
        "vzmove"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!("Moving {disk_key} ({old_vol}) -> {new_vol} on {node}..."),
            "drive mirror completed (100%)".to_string(),
            if delete_source {
                format!("Removed source volume {old_vol}")
            } else {
                format!("Kept source volume {old_vol} as unused disk")
            },
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_cloudinit_regenerate(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let exists = ns
        .shared
        .guests
        .read()
        .unwrap()
        .iter()
        .any(|g| g.node == node && g.guest_type == "qemu" && g.vmid == vmid);
    if !exists {
        return pve_error(StatusCode::NOT_FOUND, "QEMU VM not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_qemu_agent_interfaces(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == "qemu" && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "QEMU VM not found");
    };
    let agent_enabled = g.config.get("agent").is_some_and(|v| {
        is_truthy_val(Some(v))
            || v.as_str()
                .is_some_and(|s| s.contains("1") || s.contains("enabled=1"))
    });
    if g.status != "running" || !agent_enabled || !g.agent_running {
        return pve_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "QEMU guest agent is not running",
        );
    }

    let ip_from_ci = g
        .config
        .get("ipconfig0")
        .and_then(|v| v.as_str())
        .and_then(|s| PropString::parse(s).get("ip").map(str::to_string))
        .filter(|s| s.contains('/'));
    let (ipv4, prefix) = if let Some(cidr) = ip_from_ci {
        let mut parts = cidr.split('/');
        let addr = parts.next().unwrap_or("192.168.10.100").to_string();
        let pfx = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(24);
        (addr, pfx)
    } else {
        (format!("192.168.10.{}", 20 + (vmid % 200)), 24)
    };
    let mac = g
        .config
        .get("net0")
        .and_then(|v| v.as_str())
        .and_then(|s| {
            let ps = PropString::parse(s);
            ["virtio", "e1000", "vmxnet3", "rtl8139"]
                .iter()
                .find_map(|m| ps.get(m).map(str::to_string))
        })
        .unwrap_or_else(|| "BC:24:11:10:01:00".to_string());

    pve_ok(serde_json::json!({
        "result": [
            {
                "name": "lo",
                "hardware-address": "00:00:00:00:00:00",
                "ip-addresses": [
                    { "ip-address": "127.0.0.1", "ip-address-type": "ipv4", "prefix": 8 },
                    { "ip-address": "::1", "ip-address-type": "ipv6", "prefix": 128 }
                ]
            },
            {
                "name": "eth0",
                "hardware-address": mac,
                "ip-addresses": [
                    { "ip-address": ipv4, "ip-address-type": "ipv4", "prefix": prefix },
                    { "ip-address": format!("fe80::2411:ff:fe10:{vmid:04x}"), "ip-address-type": "ipv6", "prefix": 64 }
                ]
            }
        ]
    }))
}

async fn handle_lxc_interfaces(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == "lxc" && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "LXC container not found");
    };
    if g.status != "running" {
        return pve_error(StatusCode::BAD_REQUEST, "container is not running");
    }

    let net0_ps = g
        .config
        .get("net0")
        .and_then(|v| v.as_str())
        .map(PropString::parse)
        .unwrap_or_default();
    let ifname = net0_ps.get("name").unwrap_or("eth0").to_string();
    let inet = net0_ps
        .get("ip")
        .filter(|s| s.contains('/'))
        .map(str::to_string)
        .unwrap_or_else(|| format!("192.168.10.{}/24", 50 + (vmid % 180)));
    let hwaddr = net0_ps
        .get("hwaddr")
        .unwrap_or("BC:24:11:20:02:00")
        .to_string();

    pve_ok(serde_json::json!([
        {
            "name": "lo",
            "hwaddr": "00:00:00:00:00:00",
            "inet": "127.0.0.1/8",
            "inet6": "::1/128"
        },
        {
            "name": ifname,
            "hwaddr": hwaddr,
            "inet": inet,
            "inet6": format!("fe80::2411:ff:fe20:{vmid:04x}/64")
        }
    ]))
}

async fn handle_qemu_snapshots_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_snapshots_list(ns, headers, method, &node, "qemu", vmid)
}

async fn handle_lxc_snapshots_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_snapshots_list(ns, headers, method, &node, "lxc", vmid)
}

fn handle_guest_snapshots_list(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest not found");
    };

    let mut items: Vec<serde_json::Value> = g
        .snapshots
        .iter()
        .map(|s| {
            let mut obj = serde_json::json!({
                "name": s.name,
                "snaptime": s.snaptime,
                "description": s.description,
                "vmstate": s.vmstate,
            });
            if let Some(parent) = &s.parent {
                obj["parent"] = serde_json::Value::String(parent.clone());
            }
            obj
        })
        .collect();

    let mut cur = serde_json::json!({
        "name": "current",
        "description": "You are here!",
        "running": if g.status == "running" { 1 } else { 0 },
        "digest": MockPveState::compute_guest_digest(g),
    });
    if let Some(parent) = &g.current_snapshot_parent {
        cur["parent"] = serde_json::Value::String(parent.clone());
    }
    items.push(cur);
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_qemu_snapshot_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_snapshot_create(ns, headers, method, &node, "qemu", vmid, body)
}

async fn handle_lxc_snapshot_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_snapshot_create(ns, headers, method, &node, "lxc", vmid, body)
}

fn handle_guest_snapshot_create(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let snapname = payload
        .get("snapname")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if snapname.is_empty()
        || snapname.eq_ignore_ascii_case("current")
        || snapname.len() > 40
        || !snapname
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !snapname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "invalid snapshot name (must start with a letter and contain only [a-zA-Z0-9_-])",
        );
    }
    let description = payload
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let req_vmstate = guest_type == "qemu" && is_truthy_val(payload.get("vmstate"));

    let saved_vmstate = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        if g.snapshots.iter().any(|s| s.name == snapname) {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("snapshot '{snapname}' already exists"),
            );
        }
        let vmstate_flag = if req_vmstate && g.status == "running" {
            1
        } else {
            0
        };
        let snap = MockSnapshot {
            name: snapname.to_string(),
            snaptime: current_unix_secs(),
            description,
            vmstate: vmstate_flag,
            parent: g.current_snapshot_parent.clone(),
            saved_config: g.config.clone(),
            saved_maxcpu: g.maxcpu,
            saved_maxmem: g.maxmem,
            saved_maxdisk: g.maxdisk,
            saved_tags: g.tags.clone(),
        };
        g.snapshots.push(snap);
        g.current_snapshot_parent = Some(snapname.to_string());
        vmstate_flag
    };

    let task_type = if guest_type == "qemu" {
        "qmsnapshot"
    } else {
        "vzsnapshot"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!(
                "Creating snapshot '{snapname}' for {guest_type}/{vmid} (vmstate={saved_vmstate})..."
            ),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_snapshot_config_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
) -> Response {
    handle_guest_snapshot_config_get(ns, headers, method, &node, "qemu", vmid, &snapname)
}

async fn handle_lxc_snapshot_config_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
) -> Response {
    handle_guest_snapshot_config_get(ns, headers, method, &node, "lxc", vmid, &snapname)
}

fn handle_guest_snapshot_config_get(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    snapname: &str,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let guests = ns.shared.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest not found");
    };
    let Some(snap) = g.snapshots.iter().find(|s| s.name == snapname) else {
        return pve_error(StatusCode::NOT_FOUND, "snapshot not found");
    };
    pve_ok(serde_json::json!({
        "description": snap.description,
        "snaptime": snap.snaptime,
        "vmstate": snap.vmstate
    }))
}

async fn handle_qemu_snapshot_config_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
    body: Bytes,
) -> Response {
    handle_guest_snapshot_config_put(ns, headers, method, (&node, "qemu", vmid), &snapname, body)
}

async fn handle_lxc_snapshot_config_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
    body: Bytes,
) -> Response {
    handle_guest_snapshot_config_put(ns, headers, method, (&node, "lxc", vmid), &snapname, body)
}

fn handle_guest_snapshot_config_put(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    target: (&str, &str, u32),
    snapname: &str,
    body: Bytes,
) -> Response {
    let (node, guest_type, vmid) = target;
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut guests = ns.shared.guests.write().unwrap();
    let Some(g) = guests
        .iter_mut()
        .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "guest not found");
    };
    let Some(snap) = g.snapshots.iter_mut().find(|s| s.name == snapname) else {
        return pve_error(StatusCode::NOT_FOUND, "snapshot not found");
    };
    if let Some(desc) = payload.get("description").and_then(|v| v.as_str()) {
        snap.description = desc.to_string();
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_qemu_snapshot_rollback(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
    body: Bytes,
) -> Response {
    handle_guest_snapshot_rollback(ns, headers, method, (&node, "qemu", vmid), &snapname, body)
}

async fn handle_lxc_snapshot_rollback(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
    body: Bytes,
) -> Response {
    handle_guest_snapshot_rollback(ns, headers, method, (&node, "lxc", vmid), &snapname, body)
}

fn handle_guest_snapshot_rollback(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    target: (&str, &str, u32),
    snapname: &str,
    body: Bytes,
) -> Response {
    let (node, guest_type, vmid) = target;
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let force_start = is_truthy_val(payload.get("start"));

    let restored_status = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        let Some(snap) = g.snapshots.iter().find(|s| s.name == snapname).cloned() else {
            return pve_error(StatusCode::NOT_FOUND, "snapshot not found");
        };
        g.config = snap.saved_config;
        g.pending.clear();
        g.pending_delete.clear();
        g.maxcpu = snap.saved_maxcpu;
        g.maxmem = snap.saved_maxmem;
        g.maxdisk = snap.saved_maxdisk;
        g.tags = snap.saved_tags;
        recalculate_guest_summary_from_config(g);
        g.status = if snap.vmstate == 1 || force_start {
            "running".to_string()
        } else {
            "stopped".to_string()
        };
        g.current_snapshot_parent = Some(snap.name);
        g.status.clone()
    };

    let task_type = if guest_type == "qemu" {
        "qmrollback"
    } else {
        "vzrollback"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!("Rolling back {guest_type}/{vmid} to snapshot '{snapname}'..."),
            format!("Restored configuration and guest state ({restored_status})"),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_snapshot_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
) -> Response {
    handle_guest_snapshot_delete(ns, headers, method, &node, "qemu", vmid, &snapname)
}

async fn handle_lxc_snapshot_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid, snapname)): Path<(String, u32, String)>,
) -> Response {
    handle_guest_snapshot_delete(ns, headers, method, &node, "lxc", vmid, &snapname)
}

fn handle_guest_snapshot_delete(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    snapname: &str,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        let Some(pos) = g.snapshots.iter().position(|s| s.name == snapname) else {
            return pve_error(StatusCode::NOT_FOUND, "snapshot not found");
        };
        let deleted_parent = g.snapshots[pos].parent.clone();
        g.snapshots.remove(pos);
        for child in &mut g.snapshots {
            if child.parent.as_deref() == Some(snapname) {
                child.parent = deleted_parent.clone();
            }
        }
        if g.current_snapshot_parent.as_deref() == Some(snapname) {
            g.current_snapshot_parent = deleted_parent;
        }
    }

    let task_type = if guest_type == "qemu" {
        "qmdelsnapshot"
    } else {
        "vzdelsnapshot"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!("Deleting snapshot '{snapname}' on {guest_type}/{vmid}..."),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_clone(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_clone(ns, headers, method, &node, "qemu", vmid, body)
}

async fn handle_lxc_clone(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_clone(ns, headers, method, &node, "lxc", vmid, body)
}

fn handle_guest_clone(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(newid_u64) = val_as_u64(payload.get("newid")) else {
        return pve_error(StatusCode::BAD_REQUEST, "missing or invalid newid");
    };
    if !(100..=999_999_999).contains(&newid_u64) {
        return pve_error(StatusCode::BAD_REQUEST, "newid must be >= 100");
    }
    let newid = newid_u64 as u32;
    let target_node = payload
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node)
        .to_string();
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == target_node)
    {
        return pve_error(StatusCode::BAD_REQUEST, "target node not found");
    }

    let full_clone = payload
        .get("full")
        .map(|v| is_truthy_val(Some(v)))
        .unwrap_or(true);
    let target_storage = payload
        .get("storage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let pool = payload
        .get("pool")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let clone_name = {
        let mut guests = ns.shared.guests.write().unwrap();
        if guests.iter().any(|g| g.vmid == newid) {
            return pve_error(
                StatusCode::CONFLICT,
                &format!("target VM/CT ID {newid} already exists"),
            );
        }
        let Some(src) = guests
            .iter()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
            .cloned()
        else {
            return pve_error(StatusCode::NOT_FOUND, "source guest not found");
        };
        if !full_clone && src.template != 1 {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "linked clone requires source guest to be a template",
            );
        }

        let new_name = payload
            .get("name")
            .or_else(|| payload.get("hostname"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}-clone-{newid}", src.name));

        let mut cloned_cfg = src.config.clone();
        cloned_cfg.remove("template");
        cloned_cfg.remove("protection");
        let name_key = if guest_type == "qemu" {
            "name"
        } else {
            "hostname"
        };
        cloned_cfg.insert(name_key.to_string(), serde_json::json!(new_name));
        if let Some(desc) = payload.get("description").and_then(|v| v.as_str()) {
            cloned_cfg.insert("description".to_string(), serde_json::json!(desc));
        }

        // Rewrite disk volids & regenerate fresh NIC MACs
        let keys: Vec<String> = cloned_cfg.keys().cloned().collect();
        for k in keys {
            if let Some(raw) = cloned_cfg
                .get(&k)
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                if k.starts_with("net") && k[3..].chars().all(|c| c.is_ascii_digit()) {
                    let mut ps = PropString::parse(&raw);
                    let fresh_mac = ns.shared.generate_mac();
                    if guest_type == "qemu" {
                        for m in ["virtio", "e1000", "vmxnet3", "rtl8139", "e1000e"] {
                            if ps.contains_key(m) {
                                ps.set(m, fresh_mac.clone());
                                break;
                            }
                        }
                    } else {
                        ps.set("hwaddr", fresh_mac);
                    }
                    cloned_cfg.insert(k, serde_json::Value::String(ps.to_string()));
                } else if (guest_type == "qemu"
                    && (is_qemu_disk_key(&k) || k == "efidisk0" || k == "tpmstate0"))
                    || (guest_type == "lxc" && is_lxc_volume_key(&k))
                {
                    let mut ps = PropString::parse(&raw);
                    if let Some(lead) = ps.leading().map(str::to_string)
                        && let Some((st, vol)) = lead.split_once(':')
                        && !vol.starts_with("iso/")
                        && vol != "none"
                    {
                        let effective_st = target_storage.as_deref().unwrap_or(st);
                        let rewritten_vol = vol
                            .replace(&format!("vm-{vmid}-"), &format!("vm-{newid}-"))
                            .replace(&format!("base-{vmid}-"), &format!("vm-{newid}-"))
                            .replace(&format!("subvol-{vmid}-"), &format!("subvol-{newid}-"));
                        let final_vol = if !full_clone {
                            format!("base-{vmid}-disk-0/{rewritten_vol}")
                        } else {
                            rewritten_vol
                        };
                        ps.set_leading(format!("{effective_st}:{final_vol}"));
                        cloned_cfg.insert(k, serde_json::Value::String(ps.to_string()));
                    }
                }
            }
        }

        let mut cloned = MockGuest {
            vmid: newid,
            guest_type: guest_type.to_string(),
            node: target_node.clone(),
            name: new_name.clone(),
            status: "stopped".to_string(),
            template: 0,
            maxcpu: src.maxcpu,
            maxmem: src.maxmem,
            maxdisk: src.maxdisk,
            base_cpu: 0.0,
            base_mem_ratio: 0.0,
            uptime_base: 0,
            tags: src.tags.clone(),
            pool: pool.clone().or(src.pool),
            config: cloned_cfg,
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: Vec::new(),
            current_snapshot_parent: None,
            agent_running: true,
        };
        recalculate_guest_summary_from_config(&mut cloned);
        guests.push(cloned);
        new_name
    };

    if let Some(pool_name) = pool {
        let member_id = format!("{guest_type}/{newid}");
        let mut pools = ns.shared.pools.write().unwrap();
        if let Some(p) = pools
            .iter_mut()
            .find(|p| p.get("poolid").and_then(|v| v.as_str()) == Some(pool_name.as_str()))
            && let Some(arr) = p.get_mut("members").and_then(|v| v.as_array_mut())
            && !arr.iter().any(|m| m.as_str() == Some(member_id.as_str()))
        {
            arr.push(serde_json::Value::String(member_id));
        }
    }

    let task_type = if guest_type == "qemu" {
        "qmclone"
    } else {
        "vzclone"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!(
                "Cloning {guest_type}/{vmid} -> {newid} ({clone_name}) on {target_node} (full={full_clone})..."
            ),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_migrate(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_migrate(ns, headers, method, &node, "qemu", vmid, body)
}

async fn handle_lxc_migrate(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_migrate(ns, headers, method, &node, "lxc", vmid, body)
}

fn handle_guest_migrate(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let target = payload
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if target.is_empty() {
        return pve_error(StatusCode::BAD_REQUEST, "missing target node");
    }
    if target == node {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "target node must be different from current node",
        );
    }
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == target)
    {
        return pve_error(StatusCode::NOT_FOUND, "target node not found");
    }

    let online = is_truthy_val(payload.get("online")) || is_truthy_val(payload.get("restart"));

    let guest_name = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        if g.status == "running" && !online {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "guest is running; enable Online / Restart Migration or stop it first",
            );
        }
        g.node = target.to_string();
        g.name.clone()
    };

    let task_type = if guest_type == "qemu" {
        "qmmigrate"
    } else {
        "vzmigrate"
    };
    let mode_label = if online { "online" } else { "offline" };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!(
                "Starting {mode_label} migration of {guest_type}/{vmid} ({guest_name}): {node} -> {target}"
            ),
            "Syncing local storage volumes & state...".to_string(),
            format!("Migration completed: {guest_type}/{vmid} is now hosted on {target}"),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_template(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_template(ns, headers, method, &node, "qemu", vmid)
}

async fn handle_lxc_template(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_template(ns, headers, method, &node, "lxc", vmid)
}

fn handle_guest_template(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    let guest_name = {
        let mut guests = ns.shared.guests.write().unwrap();
        let Some(g) = guests
            .iter_mut()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        if g.template == 1 {
            return pve_error(StatusCode::BAD_REQUEST, "guest is already a template");
        }
        if g.status != "stopped" {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "cannot convert running guest to template; stop it first",
            );
        }
        g.template = 1;
        g.config
            .insert("template".to_string(), serde_json::json!(1));
        g.name.clone()
    };

    let task_type = if guest_type == "qemu" {
        "qmtemplate"
    } else {
        "vztemplate"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!("Converting {guest_type}/{vmid} ({guest_name}) to base template..."),
            "TASK OK".to_string(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

fn guest_status_json(g: &MockGuest, elapsed: f64) -> serde_json::Value {
    let running = g.status == "running";
    serde_json::json!({
        "vmid": g.vmid,
        "name": g.name,
        "status": g.status,
        "template": g.template,
        "cpus": g.maxcpu,
        "cpu": if running { live_jitter(g.base_cpu, elapsed, g.vmid as f64) } else { 0.0 },
        "mem": if running { ((g.maxmem as f64) * live_jitter(g.base_mem_ratio, elapsed * 0.25, g.vmid as f64)) as u64 } else { 0 },
        "maxmem": g.maxmem,
        "disk": if running { g.maxdisk / 3 } else { g.maxdisk / 4 },
        "maxdisk": g.maxdisk,
        "uptime": if running { g.uptime_base + elapsed as u64 } else { 0 },
        "tags": g.tags
    })
}

fn task_to_json(t: &MockTask) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("upid".into(), serde_json::json!(t.upid));
    map.insert("node".into(), serde_json::json!(t.node));
    map.insert("pid".into(), serde_json::json!(t.pid));
    map.insert("pstart".into(), serde_json::json!(t.pstart));
    map.insert("starttime".into(), serde_json::json!(t.starttime));
    if let Some(end) = t.endtime {
        map.insert("endtime".into(), serde_json::json!(end));
    }
    map.insert("type".into(), serde_json::json!(t.task_type));
    map.insert("id".into(), serde_json::json!(t.id));
    map.insert("user".into(), serde_json::json!(t.user));
    if !t.status.is_empty() {
        map.insert("status".into(), serde_json::json!(t.status));
    }
    serde_json::Value::Object(map)
}

fn default_caps_json() -> serde_json::Value {
    serde_json::json!({
        "nodes": { "Sys.Audit": 1, "Sys.Console": 1, "Sys.Modify": 1 },
        "vms": { "VM.Audit": 1, "VM.Console": 1, "VM.PowerMgmt": 1, "VM.Config.Disk": 1 },
        "storage": { "Datastore.Audit": 1, "Datastore.Allocate": 1 },
        "access": { "User.Modify": 1, "Permissions.Modify": 1 }
    })
}

fn extract_cookie(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn live_jitter(base: f64, elapsed_secs: f64, phase: f64) -> f64 {
    let delta = ((elapsed_secs * 0.2 + phase).sin()) * 0.04;
    (base + delta).clamp(0.01, 0.98)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

const GIB: u64 = 1024 * 1024 * 1024;
const TIB: u64 = 1024 * GIB;

fn seed_mock_guests(now_unix: u64) -> Vec<MockGuest> {
    let vm100_config = BTreeMap::from([
        ("name".into(), serde_json::json!("k8s-cp-01")),
        ("ostype".into(), serde_json::json!("l26")),
        ("bios".into(), serde_json::json!("seabios")),
        ("cores".into(), serde_json::json!(4)),
        ("sockets".into(), serde_json::json!(1)),
        ("memory".into(), serde_json::json!(8192)),
        ("cpu".into(), serde_json::json!("x86-64-v2-AES")),
        ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
        (
            "scsi0".into(),
            serde_json::json!("local-nvme:vm-100-disk-0,discard=on,iothread=1,size=64G"),
        ),
        (
            "ide2".into(),
            serde_json::json!("local-nvme:vm-100-cloudinit,media=cdrom"),
        ),
        (
            "net0".into(),
            serde_json::json!("virtio=BC:24:11:10:01:00,bridge=vmbr0,tag=20,firewall=1"),
        ),
        (
            "net1".into(),
            serde_json::json!("virtio=BC:24:11:10:11:00,bridge=vmbr1,tag=100,mtu=9000"),
        ),
        ("ciuser".into(), serde_json::json!("ubuntu")),
        ("cipassword".into(), serde_json::json!("**********")),
        (
            "ipconfig0".into(),
            serde_json::json!("ip=192.168.10.100/24,gw=192.168.10.1"),
        ),
        ("nameserver".into(), serde_json::json!("1.1.1.1 8.8.8.8")),
        ("searchdomain".into(), serde_json::json!("prod.local")),
        ("agent".into(), serde_json::json!("1")),
        ("onboot".into(), serde_json::json!(1)),
        ("boot".into(), serde_json::json!("order=scsi0;ide2;net0")),
        ("tags".into(), serde_json::json!("prod;k8s")),
        (
            "description".into(),
            serde_json::json!(
                "# Kubernetes Control Plane 01\n\n- Primary `etcd` + API node\n- Managed via **pve-panel**"
            ),
        ),
    ]);
    let mut vm100_snap0_cfg = vm100_config.clone();
    vm100_snap0_cfg.insert("memory".into(), serde_json::json!(4096));
    let mut vm100_snap1_cfg = vm100_config.clone();
    vm100_snap1_cfg.insert("memory".into(), serde_json::json!(6144));
    let mut vm100_branch_cfg = vm100_config.clone();
    vm100_branch_cfg.insert("tags".into(), serde_json::json!("prod;k8s;cilium-test"));

    let ct200_config = BTreeMap::from([
        ("hostname".into(), serde_json::json!("edge-proxy")),
        ("ostype".into(), serde_json::json!("debian")),
        ("arch".into(), serde_json::json!("amd64")),
        ("cores".into(), serde_json::json!(2)),
        ("memory".into(), serde_json::json!(2048)),
        ("swap".into(), serde_json::json!(512)),
        ("unprivileged".into(), serde_json::json!(1)),
        ("features".into(), serde_json::json!("nesting=1")),
        ("onboot".into(), serde_json::json!(1)),
        ("nameserver".into(), serde_json::json!("1.1.1.1")),
        ("searchdomain".into(), serde_json::json!("prod.local")),
        (
            "rootfs".into(),
            serde_json::json!("local-nvme:subvol-200-disk-0,size=16G"),
        ),
        (
            "net0".into(),
            serde_json::json!(
                "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:20:02:00,ip=192.168.10.50/24,gw=192.168.10.1,firewall=1"
            ),
        ),
        (
            "net1".into(),
            serde_json::json!("name=eth1,bridge=prodnet,hwaddr=BC:24:11:20:12:00,ip=10.20.0.50/24"),
        ),
        (
            "description".into(),
            serde_json::json!("# Edge Reverse Proxy\n\nIngress TLS termination container."),
        ),
    ]);

    vec![
        MockGuest {
            vmid: 100,
            guest_type: "qemu".into(),
            node: "pve-01".into(),
            name: "k8s-cp-01".into(),
            status: "running".into(),
            template: 0,
            maxcpu: 4,
            maxmem: 8 * GIB,
            maxdisk: 64 * GIB,
            base_cpu: 0.31,
            base_mem_ratio: 0.62,
            uptime_base: 14 * 86_400 + 2_400,
            tags: "prod;k8s".into(),
            pool: Some("production".into()),
            config: vm100_config.clone(),
            pending: BTreeMap::from([("memory".into(), serde_json::json!(12288))]),
            pending_delete: BTreeSet::new(),
            snapshots: vec![
                MockSnapshot {
                    name: "bootstrap-k8s-1-30".into(),
                    snaptime: now_unix.saturating_sub(86_400 * 25),
                    description: "Initial Kubernetes 1.30 control-plane baseline".into(),
                    vmstate: 0,
                    parent: None,
                    saved_config: vm100_snap0_cfg,
                    saved_maxcpu: 4,
                    saved_maxmem: 4 * GIB,
                    saved_maxdisk: 64 * GIB,
                    saved_tags: "prod;k8s".into(),
                },
                MockSnapshot {
                    name: "exp-cilium-ebpf".into(),
                    snaptime: now_unix.saturating_sub(86_400 * 16),
                    description: "Experimental Cilium eBPF kube-proxy replacement branch".into(),
                    vmstate: 1,
                    parent: Some("bootstrap-k8s-1-30".into()),
                    saved_config: vm100_branch_cfg,
                    saved_maxcpu: 4,
                    saved_maxmem: 8 * GIB,
                    saved_maxdisk: 64 * GIB,
                    saved_tags: "prod;k8s;cilium-test".into(),
                },
                MockSnapshot {
                    name: "clean-k8s-1-31".into(),
                    snaptime: now_unix.saturating_sub(86_400 * 7),
                    description: "Clean Kubernetes 1.31 cluster bootstrap".into(),
                    vmstate: 0,
                    parent: Some("bootstrap-k8s-1-30".into()),
                    saved_config: vm100_snap1_cfg,
                    saved_maxcpu: 4,
                    saved_maxmem: 6 * GIB,
                    saved_maxdisk: 64 * GIB,
                    saved_tags: "prod;k8s".into(),
                },
                MockSnapshot {
                    name: "pre-etcd-upgrade".into(),
                    snaptime: now_unix.saturating_sub(86_400),
                    description: "Live RAM snapshot before etcd 3.5.17 upgrade".into(),
                    vmstate: 1,
                    parent: Some("clean-k8s-1-31".into()),
                    saved_config: vm100_config,
                    saved_maxcpu: 4,
                    saved_maxmem: 8 * GIB,
                    saved_maxdisk: 64 * GIB,
                    saved_tags: "prod;k8s".into(),
                },
            ],
            current_snapshot_parent: Some("pre-etcd-upgrade".into()),
            agent_running: true,
        },
        MockGuest {
            vmid: 101,
            guest_type: "qemu".into(),
            node: "pve-01".into(),
            name: "pg-primary".into(),
            status: "running".into(),
            template: 0,
            maxcpu: 8,
            maxmem: 32 * GIB,
            maxdisk: 500 * GIB,
            base_cpu: 0.44,
            base_mem_ratio: 0.74,
            uptime_base: 31 * 86_400,
            tags: "prod;db".into(),
            pool: Some("production".into()),
            config: BTreeMap::from([
                ("name".into(), serde_json::json!("pg-primary")),
                ("ostype".into(), serde_json::json!("l26")),
                ("cores".into(), serde_json::json!(8)),
                ("sockets".into(), serde_json::json!(1)),
                ("memory".into(), serde_json::json!(32768)),
                ("cpu".into(), serde_json::json!("x86-64-v2-AES")),
                ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                ("agent".into(), serde_json::json!("1")),
                ("protection".into(), serde_json::json!(1)),
                (
                    "scsi0".into(),
                    serde_json::json!("ceph-rbd:vm-101-disk-0,discard=on,iothread=1,size=500G"),
                ),
                (
                    "net0".into(),
                    serde_json::json!("virtio=BC:24:11:10:01:01,bridge=prodnet,firewall=1"),
                ),
                (
                    "net1".into(),
                    serde_json::json!("virtio=BC:24:11:10:11:01,bridge=vmbr1,tag=100,mtu=9000"),
                ),
                ("tags".into(), serde_json::json!("prod;db")),
            ]),
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: Vec::new(),
            current_snapshot_parent: None,
            agent_running: true,
        },
        MockGuest {
            vmid: 102,
            guest_type: "qemu".into(),
            node: "pve-02".into(),
            name: "win11-ws".into(),
            status: "running".into(),
            template: 0,
            maxcpu: 6,
            maxmem: 16 * GIB,
            maxdisk: 128 * GIB,
            base_cpu: 0.18,
            base_mem_ratio: 0.55,
            uptime_base: 3 * 86_400 + 800,
            tags: "desktop;win11".into(),
            pool: Some("staging".into()),
            config: BTreeMap::from([
                ("name".into(), serde_json::json!("win11-ws")),
                ("ostype".into(), serde_json::json!("win11")),
                ("bios".into(), serde_json::json!("ovmf")),
                ("machine".into(), serde_json::json!("pc-q35-9.0")),
                ("cores".into(), serde_json::json!(6)),
                ("sockets".into(), serde_json::json!(1)),
                ("memory".into(), serde_json::json!(16384)),
                ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                ("agent".into(), serde_json::json!("1,fstrim_cloned_disks=1")),
                (
                    "efidisk0".into(),
                    serde_json::json!("local-nvme:vm-102-disk-0,efitype=4m,pre-enrolled-keys=1"),
                ),
                (
                    "tpmstate0".into(),
                    serde_json::json!("local-nvme:vm-102-disk-1,version=v2.0"),
                ),
                (
                    "scsi0".into(),
                    serde_json::json!("local-nvme:vm-102-disk-2,discard=on,iothread=1,size=128G"),
                ),
                (
                    "unused0".into(),
                    serde_json::json!("ceph-rbd:vm-102-disk-9"),
                ),
                (
                    "net0".into(),
                    serde_json::json!("virtio=BC:24:11:10:01:02,bridge=vmbr0,tag=30"),
                ),
                (
                    "net1".into(),
                    serde_json::json!("e1000=BC:24:11:10:11:02,bridge=devnet"),
                ),
            ]),
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: Vec::new(),
            current_snapshot_parent: None,
            agent_running: false,
        },
        MockGuest {
            vmid: 103,
            guest_type: "qemu".into(),
            node: "pve-02".into(),
            name: "ci-runner-01".into(),
            status: "stopped".into(),
            template: 0,
            maxcpu: 4,
            maxmem: 8 * GIB,
            maxdisk: 80 * GIB,
            base_cpu: 0.0,
            base_mem_ratio: 0.0,
            uptime_base: 0,
            tags: "ci;dev".into(),
            pool: Some("staging".into()),
            config: BTreeMap::from([
                ("name".into(), serde_json::json!("ci-runner-01")),
                ("ostype".into(), serde_json::json!("l26")),
                ("cores".into(), serde_json::json!(4)),
                ("sockets".into(), serde_json::json!(1)),
                ("memory".into(), serde_json::json!(8192)),
                ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                (
                    "scsi0".into(),
                    serde_json::json!("local-nvme:vm-103-disk-0,discard=on,iothread=1,size=80G"),
                ),
                (
                    "net0".into(),
                    serde_json::json!("virtio=BC:24:11:10:01:03,bridge=devnet,firewall=1"),
                ),
                (
                    "net1".into(),
                    serde_json::json!("virtio=BC:24:11:10:11:03,bridge=vmbr1,tag=50"),
                ),
            ]),
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: Vec::new(),
            current_snapshot_parent: None,
            agent_running: true,
        },
        MockGuest {
            vmid: 9000,
            guest_type: "qemu".into(),
            node: "pve-01".into(),
            name: "ubuntu-2404-cloudinit-tmpl".into(),
            status: "stopped".into(),
            template: 1,
            maxcpu: 2,
            maxmem: 2 * GIB,
            maxdisk: 10 * GIB,
            base_cpu: 0.0,
            base_mem_ratio: 0.0,
            uptime_base: 0,
            tags: "template;ubuntu".into(),
            pool: None,
            config: BTreeMap::from([
                (
                    "name".into(),
                    serde_json::json!("ubuntu-2404-cloudinit-tmpl"),
                ),
                ("template".into(), serde_json::json!(1)),
                ("ostype".into(), serde_json::json!("l26")),
                ("cores".into(), serde_json::json!(2)),
                ("sockets".into(), serde_json::json!(1)),
                ("memory".into(), serde_json::json!(2048)),
                ("scsihw".into(), serde_json::json!("virtio-scsi-single")),
                (
                    "scsi0".into(),
                    serde_json::json!("local-nvme:base-9000-disk-0,discard=on,iothread=1,size=10G"),
                ),
                (
                    "ide2".into(),
                    serde_json::json!("local-nvme:vm-9000-cloudinit,media=cdrom"),
                ),
                (
                    "net0".into(),
                    serde_json::json!("virtio=BC:24:11:90:00:00,bridge=vmbr0"),
                ),
            ]),
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: Vec::new(),
            current_snapshot_parent: None,
            agent_running: true,
        },
        MockGuest {
            vmid: 200,
            guest_type: "lxc".into(),
            node: "pve-01".into(),
            name: "edge-proxy".into(),
            status: "running".into(),
            template: 0,
            maxcpu: 2,
            maxmem: 2 * GIB,
            maxdisk: 16 * GIB,
            base_cpu: 0.12,
            base_mem_ratio: 0.34,
            uptime_base: 26 * 86_400,
            tags: "prod;edge".into(),
            pool: Some("production".into()),
            config: ct200_config.clone(),
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: vec![
                MockSnapshot {
                    name: "baseline-nginx".into(),
                    snaptime: now_unix.saturating_sub(86_400 * 22),
                    description: "Initial hardened nginx reverse proxy".into(),
                    vmstate: 0,
                    parent: None,
                    saved_config: ct200_config.clone(),
                    saved_maxcpu: 2,
                    saved_maxmem: 2 * GIB,
                    saved_maxdisk: 16 * GIB,
                    saved_tags: "prod;edge".into(),
                },
                MockSnapshot {
                    name: "canary-http3-quic".into(),
                    snaptime: now_unix.saturating_sub(86_400 * 9),
                    description: "HTTP/3 QUIC experimental listener test".into(),
                    vmstate: 0,
                    parent: Some("baseline-nginx".into()),
                    saved_config: ct200_config.clone(),
                    saved_maxcpu: 2,
                    saved_maxmem: 2 * GIB,
                    saved_maxdisk: 16 * GIB,
                    saved_tags: "prod;edge;http3".into(),
                },
                MockSnapshot {
                    name: "tls13-hardened".into(),
                    snaptime: now_unix.saturating_sub(86_400 * 2),
                    description: "Production TLS 1.3 cipher hardening".into(),
                    vmstate: 0,
                    parent: Some("baseline-nginx".into()),
                    saved_config: ct200_config,
                    saved_maxcpu: 2,
                    saved_maxmem: 2 * GIB,
                    saved_maxdisk: 16 * GIB,
                    saved_tags: "prod;edge".into(),
                },
            ],
            current_snapshot_parent: Some("tls13-hardened".into()),
            agent_running: true,
        },
        MockGuest {
            vmid: 201,
            guest_type: "lxc".into(),
            node: "pve-02".into(),
            name: "redis-cache".into(),
            status: "running".into(),
            template: 0,
            maxcpu: 2,
            maxmem: 4 * GIB,
            maxdisk: 16 * GIB,
            base_cpu: 0.09,
            base_mem_ratio: 0.48,
            uptime_base: 21 * 86_400,
            tags: "prod;cache".into(),
            pool: Some("production".into()),
            config: BTreeMap::from([
                ("hostname".into(), serde_json::json!("redis-cache")),
                ("ostype".into(), serde_json::json!("debian")),
                ("arch".into(), serde_json::json!("amd64")),
                ("cores".into(), serde_json::json!(2)),
                ("memory".into(), serde_json::json!(4096)),
                ("swap".into(), serde_json::json!(512)),
                ("unprivileged".into(), serde_json::json!(1)),
                (
                    "rootfs".into(),
                    serde_json::json!("local-nvme:subvol-201-disk-0,size=16G"),
                ),
                (
                    "net0".into(),
                    serde_json::json!(
                        "name=eth0,bridge=prodnet,hwaddr=BC:24:11:20:02:01,ip=10.20.0.51/24,gw=10.20.0.1"
                    ),
                ),
                (
                    "net1".into(),
                    serde_json::json!(
                        "name=eth1,bridge=vmbr1,tag=100,hwaddr=BC:24:11:20:12:01,ip=10.20.100.51/24"
                    ),
                ),
            ]),
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: Vec::new(),
            current_snapshot_parent: None,
            agent_running: true,
        },
        MockGuest {
            vmid: 202,
            guest_type: "lxc".into(),
            node: "pve-02".into(),
            name: "metrics-stack".into(),
            status: "running".into(),
            template: 0,
            maxcpu: 4,
            maxmem: 8 * GIB,
            maxdisk: 64 * GIB,
            base_cpu: 0.22,
            base_mem_ratio: 0.58,
            uptime_base: 19 * 86_400,
            tags: "ops;monitoring".into(),
            pool: None,
            config: BTreeMap::from([
                ("hostname".into(), serde_json::json!("metrics-stack")),
                ("ostype".into(), serde_json::json!("debian")),
                ("arch".into(), serde_json::json!("amd64")),
                ("cores".into(), serde_json::json!(4)),
                ("memory".into(), serde_json::json!(8192)),
                ("swap".into(), serde_json::json!(1024)),
                ("unprivileged".into(), serde_json::json!(1)),
                (
                    "rootfs".into(),
                    serde_json::json!("local-nvme:subvol-202-disk-0,size=64G"),
                ),
                (
                    "net0".into(),
                    serde_json::json!(
                        "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:20:02:02,ip=192.168.10.52/24,gw=192.168.10.1"
                    ),
                ),
                (
                    "net1".into(),
                    serde_json::json!(
                        "name=eth1,bridge=vmbr1,hwaddr=BC:24:11:20:12:02,ip=10.20.0.52/24"
                    ),
                ),
            ]),
            pending: BTreeMap::new(),
            pending_delete: BTreeSet::new(),
            snapshots: Vec::new(),
            current_snapshot_parent: None,
            agent_running: true,
        },
    ]
}

fn seed_mock_storages() -> Vec<MockStorage> {
    let mut list = Vec::new();
    for node in ["pve-01", "pve-02"] {
        list.push(MockStorage {
            storage: "local".into(),
            node: node.into(),
            storage_type: "dir".into(),
            content: "iso,vztmpl,backup".into(),
            status: "available".into(),
            shared: 0,
            total: 200 * GIB,
            used: 62 * GIB,
        });
        list.push(MockStorage {
            storage: "local-nvme".into(),
            node: node.into(),
            storage_type: "zfspool".into(),
            content: "images,rootdir".into(),
            status: "available".into(),
            shared: 0,
            total: 2 * TIB,
            used: 710 * GIB,
        });
        list.push(MockStorage {
            storage: "ceph-rbd".into(),
            node: node.into(),
            storage_type: "rbd".into(),
            content: "images,rootdir".into(),
            status: "available".into(),
            shared: 1,
            total: 16 * TIB,
            used: 4 * TIB,
        });
        list.push(MockStorage {
            storage: "pbs-backup".into(),
            node: node.into(),
            storage_type: "pbs".into(),
            content: "backup".into(),
            status: "available".into(),
            shared: 1,
            total: 24 * TIB,
            used: 21 * TIB,
        });
        list.push(MockStorage {
            storage: "nas-iso".into(),
            node: node.into(),
            storage_type: "nfs".into(),
            content: "iso,vztmpl".into(),
            status: "available".into(),
            shared: 1,
            total: 4 * TIB,
            used: 920 * GIB,
        });
    }
    list
}

fn seed_mock_storage_volumes(guests: &[MockGuest], now: u64) -> Vec<MockStorageVolume> {
    let mut vols = Vec::new();
    let find_guest = |id: u32| guests.iter().find(|g| g.vmid == id);

    for node in ["pve-01", "pve-02"] {
        vols.push(MockStorageVolume {
            storage: "local".into(),
            node: Some(node.into()),
            volid: "local:iso/debian-12.9.0-amd64-netinst.iso".into(),
            content: "iso".into(),
            format: "iso".into(),
            size: 660_000_000,
            ctime: now.saturating_sub(86_400 * 14),
            vmid: None,
            notes: None,
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: None,
        });
        vols.push(MockStorageVolume {
            storage: "local".into(),
            node: Some(node.into()),
            volid: "local:iso/ubuntu-24.04.2-live-server-amd64.iso".into(),
            content: "iso".into(),
            format: "iso".into(),
            size: 2_780_000_000,
            ctime: now.saturating_sub(86_400 * 7),
            vmid: None,
            notes: None,
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: None,
        });
        vols.push(MockStorageVolume {
            storage: "local".into(),
            node: Some(node.into()),
            volid: "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst".into(),
            content: "vztmpl".into(),
            format: "tzst".into(),
            size: 124_000_000,
            ctime: now.saturating_sub(86_400 * 10),
            vmid: None,
            notes: None,
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: None,
        });
        vols.push(MockStorageVolume {
            storage: "local".into(),
            node: Some(node.into()),
            volid: "local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst".into(),
            content: "vztmpl".into(),
            format: "tzst".into(),
            size: 141_000_000,
            ctime: now.saturating_sub(86_400 * 6),
            vmid: None,
            notes: None,
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: None,
        });
    }

    if let Some(ct200) = find_guest(200) {
        let ctime = now.saturating_sub(7200);
        vols.push(MockStorageVolume {
            storage: "local".into(),
            node: Some("pve-01".into()),
            volid: "local:backup/vzdump-lxc-200-2026_12_28-02_00_00.tar.zst".into(),
            content: "backup".into(),
            format: "tar.zst".into(),
            size: 420 * 1024 * 1024,
            ctime,
            vmid: Some(200),
            notes: Some("Local pre-upgrade container archive".into()),
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: Some(MockBackupPayload {
                guest_type: ct200.guest_type.clone(),
                vmid: ct200.vmid,
                name: ct200.name.clone(),
                maxcpu: ct200.maxcpu,
                maxmem: ct200.maxmem,
                maxdisk: ct200.maxdisk,
                tags: ct200.tags.clone(),
                config: ct200.config.clone(),
                files: build_backup_file_tree(ct200, ctime),
            }),
        });
    }

    // Shared NAS ISO storage
    vols.push(MockStorageVolume {
        storage: "nas-iso".into(),
        node: None,
        volid: "nas-iso:iso/Win11_24H2_English_x64.iso".into(),
        content: "iso".into(),
        format: "iso".into(),
        size: 5_820_000_000,
        ctime: now.saturating_sub(86_400 * 20),
        vmid: None,
        notes: None,
        protected: 0,
        sha1: None,
        verification: None,
        backup_payload: None,
    });
    vols.push(MockStorageVolume {
        storage: "nas-iso".into(),
        node: None,
        volid: "nas-iso:iso/virtio-win-0.1.266.iso".into(),
        content: "iso".into(),
        format: "iso".into(),
        size: 710_000_000,
        ctime: now.saturating_sub(86_400 * 18),
        vmid: None,
        notes: None,
        protected: 0,
        sha1: None,
        verification: None,
        backup_payload: None,
    });

    // Shared PBS Backup storage (all 4 M2 verification/protection states seeded across 100..103 & 200..202)
    if let Some(vm100) = find_guest(100) {
        let ctime = now.saturating_sub(3600);
        let verify_ts = now.saturating_sub(1800);
        vols.push(MockStorageVolume {
            storage: "pbs-backup".into(),
            node: None,
            volid: "pbs-backup:backup/vm/100/2026-12-28T01:00:00Z".into(),
            content: "backup".into(),
            format: "pbs-vm".into(),
            size: 18 * GIB,
            ctime,
            vmid: Some(100),
            notes: Some("Daily k8s control-plane snapshot".into()),
            protected: 1,
            sha1: None,
            verification: Some(serde_json::json!({
                "state": "ok",
                "upid": format!("UPID:pve-01:00009001:0050A000:{verify_ts:08X}:verificationjob:pbs-backup:root@pam:"),
                "last_verify": verify_ts
            })),
            backup_payload: Some(MockBackupPayload {
                guest_type: vm100.guest_type.clone(),
                vmid: vm100.vmid,
                name: vm100.name.clone(),
                maxcpu: vm100.maxcpu,
                maxmem: vm100.maxmem,
                maxdisk: vm100.maxdisk,
                tags: vm100.tags.clone(),
                config: vm100.config.clone(),
                files: build_backup_file_tree(vm100, ctime),
            }),
        });
    }
    if let Some(vm101) = find_guest(101) {
        let ctime = now.saturating_sub(2700);
        let verify_ts = now.saturating_sub(1500);
        vols.push(MockStorageVolume {
            storage: "pbs-backup".into(),
            node: None,
            volid: "pbs-backup:backup/vm/101/2026-12-28T01:15:00Z".into(),
            content: "backup".into(),
            format: "pbs-vm".into(),
            size: 94 * GIB,
            ctime,
            vmid: Some(101),
            notes: Some("PostgreSQL primary nightly".into()),
            protected: 0,
            sha1: None,
            verification: Some(serde_json::json!({
                "state": "ok",
                "upid": format!("UPID:pve-01:00009002:0050A000:{verify_ts:08X}:verificationjob:pbs-backup:root@pam:"),
                "last_verify": verify_ts
            })),
            backup_payload: Some(MockBackupPayload {
                guest_type: vm101.guest_type.clone(),
                vmid: vm101.vmid,
                name: vm101.name.clone(),
                maxcpu: vm101.maxcpu,
                maxmem: vm101.maxmem,
                maxdisk: vm101.maxdisk,
                tags: vm101.tags.clone(),
                config: vm101.config.clone(),
                files: build_backup_file_tree(vm101, ctime),
            }),
        });
    }
    if let Some(vm103) = find_guest(103) {
        let ctime = now.saturating_sub(10 * 86_400);
        vols.push(MockStorageVolume {
            storage: "pbs-backup".into(),
            node: None,
            volid: "pbs-backup:backup/vm/103/2026-12-18T02:00:00Z".into(),
            content: "backup".into(),
            format: "pbs-vm".into(),
            size: 14 * GIB,
            ctime,
            vmid: Some(103),
            notes: Some("CI runner pre-upgrade archive (stale > 7d)".into()),
            protected: 0,
            sha1: None,
            verification: Some(serde_json::json!({
                "state": "ok",
                "upid": format!("UPID:pve-02:00009003:0050A000:{ctime:08X}:verificationjob:pbs-backup:root@pam:"),
                "last_verify": ctime
            })),
            backup_payload: Some(MockBackupPayload {
                guest_type: vm103.guest_type.clone(),
                vmid: vm103.vmid,
                name: vm103.name.clone(),
                maxcpu: vm103.maxcpu,
                maxmem: vm103.maxmem,
                maxdisk: vm103.maxdisk,
                tags: vm103.tags.clone(),
                config: vm103.config.clone(),
                files: build_backup_file_tree(vm103, ctime),
            }),
        });
    }
    if let Some(ct200) = find_guest(200) {
        let ctime = now.saturating_sub(1800);
        let verify_ts = now.saturating_sub(1200);
        vols.push(MockStorageVolume {
            storage: "pbs-backup".into(),
            node: None,
            volid: "pbs-backup:backup/ct/200/2026-12-28T01:30:00Z".into(),
            content: "backup".into(),
            format: "pbs-ct".into(),
            size: 2 * GIB,
            ctime,
            vmid: Some(200),
            notes: Some("Edge reverse proxy nightly".into()),
            protected: 0,
            sha1: None,
            verification: Some(serde_json::json!({
                "state": "ok",
                "upid": format!("UPID:pve-01:00009004:0050A000:{verify_ts:08X}:verificationjob:pbs-backup:root@pam:"),
                "last_verify": verify_ts
            })),
            backup_payload: Some(MockBackupPayload {
                guest_type: ct200.guest_type.clone(),
                vmid: ct200.vmid,
                name: ct200.name.clone(),
                maxcpu: ct200.maxcpu,
                maxmem: ct200.maxmem,
                maxdisk: ct200.maxdisk,
                tags: ct200.tags.clone(),
                config: ct200.config.clone(),
                files: build_backup_file_tree(ct200, ctime),
            }),
        });
    }
    if let Some(ct201) = find_guest(201) {
        let ctime = now.saturating_sub(3000);
        let verify_ts = now.saturating_sub(2400);
        vols.push(MockStorageVolume {
            storage: "pbs-backup".into(),
            node: None,
            volid: "pbs-backup:backup/ct/201/2026-12-28T02:00:00Z".into(),
            content: "backup".into(),
            format: "pbs-ct".into(),
            size: 3 * GIB,
            ctime,
            vmid: Some(201),
            notes: Some("Redis cache nightly (verification failed)".into()),
            protected: 0,
            sha1: None,
            verification: Some(serde_json::json!({
                "state": "failed",
                "upid": format!("UPID:pve-02:00009005:0050A000:{verify_ts:08X}:verificationjob:pbs-backup:root@pam:"),
                "last_verify": verify_ts
            })),
            backup_payload: Some(MockBackupPayload {
                guest_type: ct201.guest_type.clone(),
                vmid: ct201.vmid,
                name: ct201.name.clone(),
                maxcpu: ct201.maxcpu,
                maxmem: ct201.maxmem,
                maxdisk: ct201.maxdisk,
                tags: ct201.tags.clone(),
                config: ct201.config.clone(),
                files: build_backup_file_tree(ct201, ctime),
            }),
        });
    }

    // Seeded orphan / unreferenced disk volumes + detached unused0 disk for U2 treemap verification
    vols.push(MockStorageVolume {
        storage: "local-nvme".into(),
        node: Some("pve-01".into()),
        volid: "local-nvme:vm-199-disk-0".into(),
        content: "images".into(),
        format: "raw".into(),
        size: 48 * GIB,
        ctime: now.saturating_sub(86_400 * 35),
        vmid: Some(199),
        notes: Some("Leftover disk from decommissioned VM 199".into()),
        protected: 0,
        sha1: None,
        verification: None,
        backup_payload: None,
    });
    vols.push(MockStorageVolume {
        storage: "local-nvme".into(),
        node: Some("pve-02".into()),
        volid: "local-nvme:subvol-299-disk-0".into(),
        content: "rootdir".into(),
        format: "subvol".into(),
        size: 24 * GIB,
        ctime: now.saturating_sub(86_400 * 28),
        vmid: Some(299),
        notes: Some("Orphan container rootfs from removed CT 299".into()),
        protected: 0,
        sha1: None,
        verification: None,
        backup_payload: None,
    });
    vols.push(MockStorageVolume {
        storage: "ceph-rbd".into(),
        node: None,
        volid: "ceph-rbd:vm-188-disk-0".into(),
        content: "images".into(),
        format: "raw".into(),
        size: 96 * GIB,
        ctime: now.saturating_sub(86_400 * 41),
        vmid: Some(188),
        notes: Some("Unreferenced RBD image from deleted VM 188".into()),
        protected: 0,
        sha1: None,
        verification: None,
        backup_payload: None,
    });
    vols.push(MockStorageVolume {
        storage: "ceph-rbd".into(),
        node: None,
        volid: "ceph-rbd:vm-102-disk-9".into(),
        content: "images".into(),
        format: "raw".into(),
        size: 32 * GIB,
        ctime: now.saturating_sub(86_400 * 12),
        vmid: Some(102),
        notes: Some("Detached unused0 scratch disk on win11-ws".into()),
        protected: 0,
        sha1: None,
        verification: None,
        backup_payload: None,
    });

    vols
}

fn seed_mock_tasks(now_unix: u64) -> Vec<MockTask> {
    vec![
        MockTask {
            upid: format!(
                "UPID:pve-01:0001C9F0:004F3A00:{:08X}:vzdump:100:root@pam:",
                now_unix.saturating_sub(45)
            ),
            node: "pve-01".into(),
            pid: 117232,
            pstart: 5_192_192,
            starttime: now_unix.saturating_sub(45),
            endtime: None,
            task_type: "vzdump".into(),
            id: "100".into(),
            user: "root@pam".into(),
            status: String::new(),
            logs: vec![
                "INFO: starting new backup job: vzdump 100 --storage pbs-backup --mode snapshot"
                    .into(),
                "INFO: Starting Backup of VM 100 (qemu)".into(),
                "INFO: status = running, guest-agent freeze succeeded".into(),
                "INFO: creating Proxmox Backup Server archive 'vm/100/2026-12-28T19:18:00Z'".into(),
            ],
        },
        MockTask {
            upid: format!(
                "UPID:pve-01:0001A2B3:004F1200:{:08X}:vzdump:101:root@pam:",
                now_unix.saturating_sub(3600)
            ),
            node: "pve-01".into(),
            pid: 107187,
            pstart: 5_181_952,
            starttime: now_unix.saturating_sub(3600),
            endtime: Some(now_unix.saturating_sub(3490)),
            task_type: "vzdump".into(),
            id: "101".into(),
            user: "root@pam".into(),
            status: "OK".into(),
            logs: vec![
                "INFO: starting new backup job: vzdump 101 --storage pbs-backup --mode snapshot"
                    .into(),
                "INFO: Finished Backup of VM 101 (00:01:50)".into(),
                "TASK OK".into(),
            ],
        },
        MockTask {
            upid: format!(
                "UPID:pve-02:0000B410:004F2810:{:08X}:qmstart:102:root@pam:",
                now_unix.saturating_sub(900)
            ),
            node: "pve-02".into(),
            pid: 46096,
            pstart: 5_187_600,
            starttime: now_unix.saturating_sub(900),
            endtime: Some(now_unix.saturating_sub(892)),
            task_type: "qmstart".into(),
            id: "102".into(),
            user: "root@pam".into(),
            status: "OK".into(),
            logs: vec![
                "Starting QEMU VM 102 (win11-ws)...".into(),
                "TASK OK".into(),
            ],
        },
    ]
}

#[derive(Deserialize)]
struct MockVncWsQuery {
    port: u16,
    vncticket: String,
}

async fn handle_node_termproxy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_ticket_only_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let exists = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == node);
    if !exists {
        return pve_error(StatusCode::NOT_FOUND, "node not found");
    }
    let issued = ns
        .shared
        .issue_console_ticket(&user, MockConsoleKind::NodeShell { node: node.clone() });
    let upid = format!(
        "UPID:{node}:0001D001:004F4000:{:08X}:termproxy::{user}:",
        current_unix_secs()
    );
    pve_ok(serde_json::json!({
        "user": issued.user,
        "port": issued.port,
        "ticket": issued.ticket,
        "upid": upid
    }))
}

async fn handle_lxc_termproxy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_ticket_only_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let guest_info = ns
        .shared
        .guests
        .read()
        .unwrap()
        .iter()
        .find(|g| g.node == node && g.guest_type == "lxc" && g.vmid == vmid)
        .map(|g| (g.name.clone(), g.status.clone(), g.template));
    let Some((hostname, status, template)) = guest_info else {
        return pve_error(StatusCode::NOT_FOUND, "LXC container not found");
    };
    if template == 1 {
        return pve_error(StatusCode::BAD_REQUEST, "cannot open console on template");
    }
    if status != "running" {
        return pve_error(StatusCode::BAD_REQUEST, "container is not running");
    }
    let issued = ns.shared.issue_console_ticket(
        &user,
        MockConsoleKind::LxcTerm {
            node: node.clone(),
            vmid,
            hostname,
        },
    );
    let upid = format!(
        "UPID:{node}:0001D002:004F4001:{:08X}:vncproxy:{vmid}:{user}:",
        current_unix_secs()
    );
    pve_ok(serde_json::json!({
        "user": issued.user,
        "port": issued.port,
        "ticket": issued.ticket,
        "upid": upid
    }))
}

async fn handle_qemu_termproxy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_ticket_only_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let guest_info = ns
        .shared
        .guests
        .read()
        .unwrap()
        .iter()
        .find(|g| g.node == node && g.guest_type == "qemu" && g.vmid == vmid)
        .map(|g| (g.name.clone(), g.status.clone(), g.template));
    let Some((name, status, template)) = guest_info else {
        return pve_error(StatusCode::NOT_FOUND, "QEMU VM not found");
    };
    if template == 1 {
        return pve_error(StatusCode::BAD_REQUEST, "cannot open console on template");
    }
    if status != "running" {
        return pve_error(StatusCode::BAD_REQUEST, "VM is not running");
    }
    let issued = ns.shared.issue_console_ticket(
        &user,
        MockConsoleKind::QemuTerm {
            node: node.clone(),
            vmid,
            name,
        },
    );
    let upid = format!(
        "UPID:{node}:0001D003:004F4002:{:08X}:termproxy:{vmid}:{user}:",
        current_unix_secs()
    );
    pve_ok(serde_json::json!({
        "user": issued.user,
        "port": issued.port,
        "ticket": issued.ticket,
        "upid": upid
    }))
}

async fn handle_qemu_vncproxy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let guest_info = ns
        .shared
        .guests
        .read()
        .unwrap()
        .iter()
        .find(|g| g.node == node && g.guest_type == "qemu" && g.vmid == vmid)
        .map(|g| (g.name.clone(), g.status.clone(), g.template));
    let Some((name, status, template)) = guest_info else {
        return pve_error(StatusCode::NOT_FOUND, "QEMU VM not found");
    };
    if template == 1 {
        return pve_error(StatusCode::BAD_REQUEST, "cannot open VNC on template");
    }
    if status != "running" {
        return pve_error(StatusCode::BAD_REQUEST, "VM is not running");
    }
    let issued = ns.shared.issue_console_ticket(
        &user,
        MockConsoleKind::QemuVnc {
            node: node.clone(),
            vmid,
            name,
        },
    );
    let upid = format!(
        "UPID:{node}:0001D004:004F4003:{:08X}:vncproxy:{vmid}:{user}:",
        current_unix_secs()
    );
    pve_ok(serde_json::json!({
        "user": issued.user,
        "port": issued.port,
        "ticket": issued.ticket,
        "upid": upid,
        "cert": "-----BEGIN CERTIFICATE-----\nMOCK-PVE-VNC\n-----END CERTIFICATE-----"
    }))
}

async fn handle_node_vncwebsocket(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    Path(node): Path<String>,
    Query(query): Query<MockVncWsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    handle_mock_vncwebsocket(ns, headers, "node", node, None, query, ws)
}

async fn handle_lxc_vncwebsocket(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<MockVncWsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    handle_mock_vncwebsocket(ns, headers, "lxc", node, Some(vmid), query, ws)
}

async fn handle_qemu_vncwebsocket(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<MockVncWsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    handle_mock_vncwebsocket(ns, headers, "qemu", node, Some(vmid), query, ws)
}

fn handle_mock_vncwebsocket(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    expected_kind: &str,
    node: String,
    vmid: Option<u32>,
    query: MockVncWsQuery,
    ws: WebSocketUpgrade,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let Some(ticket_entry) =
        ns.shared
            .consume_console_ticket(query.port, &query.vncticket, expected_kind, &node, vmid)
    else {
        return pve_error(
            StatusCode::UNAUTHORIZED,
            "invalid, expired, or mismatched vncticket",
        );
    };

    let auth_res = if ticket_entry.kind.is_termproxy() {
        ns.shared.verify_ticket_only_auth(&headers, &Method::GET)
    } else {
        ns.shared.verify_auth(&headers, &Method::GET)
    };
    if let Err(resp) = auth_res {
        return resp;
    }

    let shared = Arc::clone(&ns.shared);
    ws.on_upgrade(move |socket| async move {
        match ticket_entry.kind.clone() {
            MockConsoleKind::QemuVnc { node, vmid, name } => {
                run_mock_rfb_ws(socket, shared, node, vmid, name).await;
            }
            _ => {
                run_mock_term_ws(socket, shared, ticket_entry).await;
            }
        }
    })
}

async fn run_mock_term_ws(
    mut socket: WebSocket,
    shared: Arc<MockPveState>,
    ticket_entry: MockConsoleTicket,
) {
    // 1. Wait for `<user>:<ticket>\n` handshake line
    let expected_line = format!("{}:{}", ticket_entry.user, ticket_entry.ticket);
    let mut auth_buf = Vec::new();
    let authed = loop {
        match socket.recv().await {
            Some(Ok(WsMessage::Text(t))) => auth_buf.extend_from_slice(t.as_bytes()),
            Some(Ok(WsMessage::Binary(b))) => auth_buf.extend_from_slice(&b),
            Some(Ok(WsMessage::Ping(p))) => {
                let _ = socket.send(WsMessage::Pong(p)).await;
                continue;
            }
            Some(Ok(WsMessage::Pong(_))) => continue,
            _ => break false,
        }
        if let Some(pos) = auth_buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&auth_buf[..pos])
                .trim_end_matches('\r')
                .to_string();
            auth_buf.drain(..=pos);
            break line == expected_line;
        }
        if auth_buf.len() > 4096 {
            break false;
        }
    };

    if !authed {
        let _ = socket
            .send(WsMessage::Binary(Bytes::from_static(b"ERR auth")))
            .await;
        let _ = socket.close().await;
        return;
    }

    let (host_label, prompt, banner_title) = match &ticket_entry.kind {
        MockConsoleKind::NodeShell { node } => (
            node.clone(),
            format!("root@{node}:~# "),
            format!(
                "Linux {node} 6.8.12-8-pve #1 SMP PREEMPT_DYNAMIC x86_64 (Proxmox VE {})",
                shared.version.version
            ),
        ),
        MockConsoleKind::LxcTerm { hostname, vmid, .. } => (
            hostname.clone(),
            format!("root@{hostname}:/# "),
            format!("LXC {vmid} ({hostname}) — Debian GNU/Linux 12 (bookworm)"),
        ),
        MockConsoleKind::QemuTerm { name, vmid, .. } => (
            name.clone(),
            format!("root@{name}:~# "),
            format!("QEMU VM {vmid} ({name}) — Serial Console ttyS0"),
        ),
        MockConsoleKind::QemuVnc { .. } => return,
    };

    // Send "OK" coalesced with welcome banner so ws_proxy's "OK" stripping + remainder path is exercised
    let init_payload = format!(
        "OK\x1b[1;32m{banner_title}\x1b[0m\r\nType 'help' for built-in mock shell commands.\r\n{prompt}"
    );
    if socket
        .send(WsMessage::Binary(Bytes::from(init_payload)))
        .await
        .is_err()
    {
        return;
    }

    let mut wire_buf: Vec<u8> = auth_buf;
    let mut line_buf = String::new();
    let mut cols: u16 = 80;
    let mut rows: u16 = 24;

    loop {
        while let Some(frame) = try_parse_pve_xterm_frame(&mut wire_buf) {
            match frame {
                ParsedTermFrame::Keepalive => {}
                ParsedTermFrame::Resize { cols: c, rows: r } => {
                    cols = c;
                    rows = r;
                }
                ParsedTermFrame::Input(raw_bytes) => {
                    let text = match String::from_utf8(raw_bytes) {
                        Ok(s) => s,
                        Err(_) => {
                            let _ = socket
                                .send(WsMessage::Binary(Bytes::from_static(
                                    b"\r\n[termproxy error: invalid UTF-8 byte framing]\r\n",
                                )))
                                .await;
                            continue;
                        }
                    };

                    let mut out = String::new();
                    let mut should_exit = false;
                    for ch in text.chars() {
                        match ch {
                            '\r' | '\n' => {
                                out.push_str("\r\n");
                                let cmd = line_buf.trim().to_string();
                                line_buf.clear();
                                let (resp, exit_now) = execute_mock_shell_command(
                                    &cmd,
                                    &host_label,
                                    &ticket_entry.user,
                                    &shared.version,
                                    cols,
                                    rows,
                                );
                                out.push_str(&resp);
                                if exit_now {
                                    should_exit = true;
                                    break;
                                }
                                out.push_str(&prompt);
                            }
                            '\x7f' | '\x08' => {
                                if line_buf.pop().is_some() {
                                    out.push_str("\x08 \x08");
                                }
                            }
                            '\x03' => {
                                line_buf.clear();
                                out.push_str("^C\r\n");
                                out.push_str(&prompt);
                            }
                            '\x0c' => {
                                out.push_str("\x1b[2J\x1b[H");
                                out.push_str(&prompt);
                                out.push_str(&line_buf);
                            }
                            c if !c.is_control() => {
                                line_buf.push(c);
                                out.push(c);
                            }
                            _ => {}
                        }
                    }

                    if !out.is_empty()
                        && socket
                            .send(WsMessage::Binary(Bytes::from(out)))
                            .await
                            .is_err()
                    {
                        return;
                    }
                    if should_exit {
                        let _ = socket.close().await;
                        return;
                    }
                }
            }
        }

        match socket.recv().await {
            Some(Ok(WsMessage::Text(t))) => wire_buf.extend_from_slice(t.as_bytes()),
            Some(Ok(WsMessage::Binary(b))) => wire_buf.extend_from_slice(&b),
            Some(Ok(WsMessage::Ping(p))) => {
                if socket.send(WsMessage::Pong(p)).await.is_err() {
                    break;
                }
            }
            Some(Ok(WsMessage::Pong(_))) => {}
            _ => break,
        }
    }
    let _ = socket.close().await;
}

enum ParsedTermFrame {
    Input(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Keepalive,
}

fn try_parse_pve_xterm_frame(buf: &mut Vec<u8>) -> Option<ParsedTermFrame> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        b'2' => {
            buf.drain(..1);
            Some(ParsedTermFrame::Keepalive)
        }
        b'0' => {
            if buf.len() < 3 || buf[1] != b':' {
                return None;
            }
            let second_colon = buf[2..].iter().position(|&b| b == b':')? + 2;
            let len_str = std::str::from_utf8(&buf[2..second_colon]).ok()?;
            let byte_len: usize = len_str.parse().ok()?;
            let payload_start = second_colon + 1;
            let frame_end = payload_start.checked_add(byte_len)?;
            if buf.len() < frame_end {
                return None;
            }
            let payload = buf[payload_start..frame_end].to_vec();
            buf.drain(..frame_end);
            Some(ParsedTermFrame::Input(payload))
        }
        b'1' => {
            if buf.len() < 5 || buf[1] != b':' {
                return None;
            }
            let c1 = buf[2..].iter().position(|&b| b == b':')? + 2;
            let c2 = buf[c1 + 1..].iter().position(|&b| b == b':')? + c1 + 1;
            let cols: u16 = std::str::from_utf8(&buf[2..c1]).ok()?.parse().ok()?;
            let rows: u16 = std::str::from_utf8(&buf[c1 + 1..c2]).ok()?.parse().ok()?;
            buf.drain(..=c2);
            Some(ParsedTermFrame::Resize { cols, rows })
        }
        _ => {
            // Skip stray byte to stay resilient
            buf.drain(..1);
            None
        }
    }
}

fn execute_mock_shell_command(
    cmd: &str,
    hostname: &str,
    user: &str,
    version: &MockVersionConfig,
    cols: u16,
    rows: u16,
) -> (String, bool) {
    if cmd.is_empty() {
        return (String::new(), false);
    }
    if cmd == "exit" || cmd == "logout" {
        return ("logout\r\n".to_string(), true);
    }
    if cmd == "clear" {
        return ("\x1b[2J\x1b[H".to_string(), false);
    }
    if cmd == "help" {
        return (
            "Built-in mock shell commands: help, uname -a, hostname, whoami, stty size, pveversion, pveupgrade, uptime, echo <text>, clear, exit\r\n"
                .to_string(),
            false,
        );
    }
    if cmd == "pveupgrade" || cmd == "apt full-upgrade" || cmd == "apt-get dist-upgrade" {
        return (
            format!(
                "Starting system upgrade: apt-get dist-upgrade\r\nReading package lists... Done\r\nBuilding dependency tree... Done\r\nCalculating upgrade... Done\r\nUpgraded Proxmox VE packages on {hostname} (PVE {}).\r\nYour System is up-to-date.\r\n",
                version.version
            ),
            false,
        );
    }
    if cmd == "uname" || cmd == "uname -a" {
        return (
            format!("Linux {hostname} 6.8.12-8-pve #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\r\n"),
            false,
        );
    }
    if cmd == "hostname" {
        return (format!("{hostname}\r\n"), false);
    }
    if cmd == "whoami" || cmd == "id" {
        let short = user.split('@').next().unwrap_or("root");
        return (format!("{short}\r\n"), false);
    }
    if cmd == "stty size" {
        return (format!("{rows} {cols}\r\n"), false);
    }
    if cmd == "pveversion" {
        return (
            format!(
                "pve-manager/{}/{} (running kernel: 6.8.12-8-pve)\r\n",
                version.version, version.repoid
            ),
            false,
        );
    }
    if cmd == "uptime" {
        return (
            " 19:48:12 up 48 days,  3:14,  1 user,  load average: 1.42, 1.38, 1.29\r\n".to_string(),
            false,
        );
    }
    if let Some(rest) = cmd.strip_prefix("echo ") {
        let trimmed = rest.trim();
        let unquoted = trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                trimmed
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(trimmed);
        return (format!("{unquoted}\r\n"), false);
    }
    (format!("[mock-shell] executed: {cmd}\r\n"), false)
}

const MOCK_VNC_WIDTH: u16 = 640;
const MOCK_VNC_HEIGHT: u16 = 360;

async fn recv_rfb_exact(socket: &mut WebSocket, rx_buf: &mut Vec<u8>, needed: usize) -> bool {
    while rx_buf.len() < needed {
        match socket.recv().await {
            Some(Ok(WsMessage::Binary(b))) => rx_buf.extend_from_slice(&b),
            Some(Ok(WsMessage::Text(t))) => rx_buf.extend_from_slice(t.as_bytes()),
            Some(Ok(WsMessage::Ping(p))) => {
                if socket.send(WsMessage::Pong(p)).await.is_err() {
                    return false;
                }
            }
            Some(Ok(WsMessage::Pong(_))) => {}
            _ => return false,
        }
    }
    true
}

async fn run_mock_rfb_ws(
    mut socket: WebSocket,
    shared: Arc<MockPveState>,
    node: String,
    vmid: u32,
    name: String,
) {
    let mut rx_buf = Vec::new();

    // 1. Server ProtocolVersion (RFB 003.008\n)
    if socket
        .send(WsMessage::Binary(Bytes::from_static(b"RFB 003.008\n")))
        .await
        .is_err()
    {
        return;
    }

    // 2. Client ProtocolVersion (12 bytes)
    if !recv_rfb_exact(&mut socket, &mut rx_buf, 12).await {
        return;
    }
    rx_buf.drain(..12);

    // 3. Server SecurityTypes: 1 type -> SecurityType::None (1)
    if socket
        .send(WsMessage::Binary(Bytes::from_static(&[1, 1])))
        .await
        .is_err()
    {
        return;
    }

    // 4. Client selected security type (1 byte)
    if !recv_rfb_exact(&mut socket, &mut rx_buf, 1).await {
        return;
    }
    let selected_sec = rx_buf[0];
    rx_buf.drain(..1);
    if selected_sec != 1 {
        let _ = socket
            .send(WsMessage::Binary(Bytes::from_static(&[0, 0, 0, 1])))
            .await;
        let _ = socket.close().await;
        return;
    }

    // 5. SecurityResult: 0 = OK (RFB 3.8 requires SecurityResult even for SecurityType::None)
    if socket
        .send(WsMessage::Binary(Bytes::from_static(&[0, 0, 0, 0])))
        .await
        .is_err()
    {
        return;
    }

    // 6. ClientInit (1 byte shared flag)
    if !recv_rfb_exact(&mut socket, &mut rx_buf, 1).await {
        return;
    }
    let _shared_flag = rx_buf[0];
    rx_buf.drain(..1);

    // 7. ServerInit: 640x360, 32bpp TrueColor RGBA little-endian, desktop name
    let desktop_name = format!("QEMU {vmid} ({name}) on {node}");
    let mut server_init = Vec::with_capacity(24 + desktop_name.len());
    server_init.extend_from_slice(&MOCK_VNC_WIDTH.to_be_bytes());
    server_init.extend_from_slice(&MOCK_VNC_HEIGHT.to_be_bytes());
    // PIXEL_FORMAT (16 bytes): bpp=32, depth=24, big_endian=0, true_color=1,
    // r/g/b max=255, r_shift=0, g_shift=8, b_shift=16, pad=[0,0,0]
    server_init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
    server_init.extend_from_slice(&(desktop_name.len() as u32).to_be_bytes());
    server_init.extend_from_slice(desktop_name.as_bytes());
    if socket
        .send(WsMessage::Binary(Bytes::from(server_init)))
        .await
        .is_err()
    {
        return;
    }

    let mut typed_line = String::new();
    let mut history_line = String::new();
    let mut status_line = "READY - TYPE OR USE AUTO-TYPE".to_string();
    let mut ctrl_down = false;
    let mut alt_down = false;
    let mut dirty = true;
    let mut pending_incremental = false;

    // 8. Normal RFB 3.8 client message loop
    loop {
        let mut send_full_now = false;
        while !rx_buf.is_empty() {
            match rx_buf[0] {
                // SetPixelFormat (20 bytes)
                0 => {
                    if rx_buf.len() < 20 {
                        break;
                    }
                    rx_buf.drain(..20);
                }
                // SetEncodings (4 + 4*n bytes)
                2 => {
                    if rx_buf.len() < 4 {
                        break;
                    }
                    let count = u16::from_be_bytes([rx_buf[2], rx_buf[3]]) as usize;
                    let total = 4 + count * 4;
                    if rx_buf.len() < total {
                        break;
                    }
                    rx_buf.drain(..total);
                }
                // FramebufferUpdateRequest (10 bytes)
                3 => {
                    if rx_buf.len() < 10 {
                        break;
                    }
                    let incremental = rx_buf[1] != 0;
                    rx_buf.drain(..10);
                    if !incremental || dirty {
                        send_full_now = true;
                    } else {
                        pending_incremental = true;
                    }
                }
                // KeyEvent (8 bytes)
                4 => {
                    if rx_buf.len() < 8 {
                        break;
                    }
                    let down = rx_buf[1] != 0;
                    let keysym = u32::from_be_bytes([rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7]]);
                    rx_buf.drain(..8);
                    shared.record_vnc_key(vmid, keysym, down);
                    apply_mock_vnc_key(
                        keysym,
                        down,
                        &mut ctrl_down,
                        &mut alt_down,
                        &mut typed_line,
                        &mut history_line,
                        &mut status_line,
                    );
                    dirty = true;
                }
                // PointerEvent (6 bytes)
                5 => {
                    if rx_buf.len() < 6 {
                        break;
                    }
                    rx_buf.drain(..6);
                }
                // ClientCutText (8 + abs(len) bytes)
                6 => {
                    if rx_buf.len() < 8 {
                        break;
                    }
                    let raw_len = i32::from_be_bytes([rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7]]);
                    let byte_len = raw_len.unsigned_abs() as usize;
                    let total = 8usize.saturating_add(byte_len);
                    if rx_buf.len() < total {
                        break;
                    }
                    rx_buf.drain(..total);
                }
                // EnableContinuousUpdates (10 bytes)
                150 => {
                    if rx_buf.len() < 10 {
                        break;
                    }
                    rx_buf.drain(..10);
                }
                // ClientFence (9 + payload_len bytes)
                248 => {
                    if rx_buf.len() < 9 {
                        break;
                    }
                    let plen = rx_buf[8] as usize;
                    if rx_buf.len() < 9 + plen {
                        break;
                    }
                    rx_buf.drain(..9 + plen);
                }
                // XVP (4 bytes)
                250 => {
                    if rx_buf.len() < 4 {
                        break;
                    }
                    rx_buf.drain(..4);
                }
                // SetDesktopSize (8 + 16*n bytes)
                251 => {
                    if rx_buf.len() < 8 {
                        break;
                    }
                    let n = rx_buf[6] as usize;
                    let total = 8 + n * 16;
                    if rx_buf.len() < total {
                        break;
                    }
                    rx_buf.drain(..total);
                }
                // QEMU client message (sub=0: QEMUExtendedKeyEvent, 12 bytes)
                255 => {
                    if rx_buf.len() < 12 {
                        break;
                    }
                    let down = u16::from_be_bytes([rx_buf[2], rx_buf[3]]) != 0;
                    let keysym = u32::from_be_bytes([rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7]]);
                    rx_buf.drain(..12);
                    shared.record_vnc_key(vmid, keysym, down);
                    apply_mock_vnc_key(
                        keysym,
                        down,
                        &mut ctrl_down,
                        &mut alt_down,
                        &mut typed_line,
                        &mut history_line,
                        &mut status_line,
                    );
                    dirty = true;
                }
                _ => {
                    // Unknown client message: drop 1 byte to avoid infinite loop
                    rx_buf.drain(..1);
                }
            }
        }

        if send_full_now || (dirty && pending_incremental) {
            let fbu = build_mock_rfb_framebuffer_update(
                vmid,
                &name,
                &node,
                &status_line,
                &history_line,
                &typed_line,
            );
            if socket
                .send(WsMessage::Binary(Bytes::from(fbu)))
                .await
                .is_err()
            {
                break;
            }
            dirty = false;
            pending_incremental = false;
        }

        match socket.recv().await {
            Some(Ok(WsMessage::Binary(b))) => rx_buf.extend_from_slice(&b),
            Some(Ok(WsMessage::Text(t))) => rx_buf.extend_from_slice(t.as_bytes()),
            Some(Ok(WsMessage::Ping(p))) => {
                if socket.send(WsMessage::Pong(p)).await.is_err() {
                    break;
                }
            }
            Some(Ok(WsMessage::Pong(_))) => {}
            _ => break,
        }
    }

    let _ = socket.close().await;
}

fn apply_mock_vnc_key(
    keysym: u32,
    down: bool,
    ctrl_down: &mut bool,
    alt_down: &mut bool,
    typed_line: &mut String,
    history_line: &mut String,
    status_line: &mut String,
) {
    match keysym {
        0xffe3 | 0xffe4 => {
            *ctrl_down = down;
            return;
        }
        0xffe9 | 0xffea => {
            *alt_down = down;
            return;
        }
        _ => {}
    }
    if !down {
        return;
    }
    if *ctrl_down && *alt_down && keysym == 0xffff {
        *status_line = "SIGNAL: CTRL+ALT+DEL RECEIVED BY GUEST".to_string();
        return;
    }
    match keysym {
        0xff0d | 0xff8d => {
            *history_line = format!("LAST: {typed_line}");
            typed_line.clear();
            *status_line = "ENTER RECEIVED".to_string();
        }
        0xff08 => {
            typed_line.pop();
        }
        0xff09 => {
            typed_line.push_str("  ");
        }
        0x0020..=0x007e => {
            if let Some(ch) = char::from_u32(keysym) {
                if typed_line.len() < 48 {
                    typed_line.push(ch);
                }
                *status_line = format!("INPUT: {} CHARS", typed_line.len());
            }
        }
        ks if (ks & 0xff00_0000) == 0x0100_0000 => {
            if let Some(ch) = char::from_u32(ks & 0x00ff_ffff)
                && typed_line.chars().count() < 48
            {
                typed_line.push(ch);
            }
        }
        _ => {}
    }
}

fn build_mock_rfb_framebuffer_update(
    vmid: u32,
    name: &str,
    node: &str,
    status_line: &str,
    history_line: &str,
    typed_line: &str,
) -> Vec<u8> {
    let w = MOCK_VNC_WIDTH as usize;
    let h = MOCK_VNC_HEIGHT as usize;
    let mut out = Vec::with_capacity(4 + 12 + w * h * 4);
    // FramebufferUpdate header: msg_type=0, padding=0, num_rects=1
    out.extend_from_slice(&[0, 0, 0, 1]);
    // Rect header: x=0, y=0, w=640, h=360, encoding=0 (Raw)
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&MOCK_VNC_WIDTH.to_be_bytes());
    out.extend_from_slice(&MOCK_VNC_HEIGHT.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());

    let mut pixels = vec![0u8; w * h * 4];
    // Background fill (#0e1319)
    for px in pixels.as_chunks_mut::<4>().0 {
        *px = [0x0e, 0x13, 0x19, 0xff];
    }

    // Proxmox orange accent top bar (y = 0..42, #e57000)
    fill_rect(&mut pixels, (w, h), (0, 0, w, 42), [0xe5, 0x70, 0x00, 0xff]);
    // Console frame box
    fill_rect(
        &mut pixels,
        (w, h),
        (20, 62, w - 40, h - 84),
        [0x15, 0x1c, 0x24, 0xff],
    );
    // Green status indicator dot
    fill_rect(
        &mut pixels,
        (w, h),
        (36, 82, 10, 10),
        [0x2e, 0xa0, 0x43, 0xff],
    );

    let header = format!("PVE-PANEL MOCK VGA  VM {vmid} ({name}) [{node}]");
    draw_text_2x(&mut pixels, w, h, 18, 14, &header, [0xff, 0xff, 0xff, 0xff]);
    draw_text_2x(
        &mut pixels,
        w,
        h,
        56,
        80,
        "QEMU RFB 003.008  640X360 32BPP",
        [0x7e, 0xe7, 0x87, 0xff],
    );
    draw_text_2x(
        &mut pixels,
        w,
        h,
        36,
        122,
        status_line,
        [0xf2, 0xcc, 0x60, 0xff],
    );
    if !history_line.is_empty() {
        draw_text_2x(
            &mut pixels,
            w,
            h,
            36,
            162,
            history_line,
            [0x8b, 0x9b, 0xb0, 0xff],
        );
    }
    let prompt_str = format!("TTY1> {typed_line}_");
    draw_text_2x(
        &mut pixels,
        w,
        h,
        36,
        212,
        &prompt_str,
        [0xe6, 0xed, 0xf3, 0xff],
    );

    out.extend_from_slice(&pixels);
    out
}

fn fill_rect(
    pixels: &mut [u8],
    fb_size: (usize, usize),
    rect: (usize, usize, usize, usize),
    rgba: [u8; 4],
) {
    let (fb_w, fb_h) = fb_size;
    let (x0, y0, rw, rh) = rect;
    let x1 = (x0 + rw).min(fb_w);
    let y1 = (y0 + rh).min(fb_h);
    for y in y0..y1 {
        for x in x0..x1 {
            let idx = (y * fb_w + x) * 4;
            pixels[idx..idx + 4].copy_from_slice(&rgba);
        }
    }
}

fn draw_text_2x(
    pixels: &mut [u8],
    fb_w: usize,
    fb_h: usize,
    mut x: usize,
    y: usize,
    text: &str,
    rgba: [u8; 4],
) {
    for ch in text.chars() {
        if x + 12 >= fb_w {
            break;
        }
        let glyph = glyph_5x7(ch.to_ascii_uppercase());
        for (col, bits) in glyph.iter().enumerate() {
            for row in 0..7usize {
                if (bits >> row) & 1 == 1 {
                    fill_rect(pixels, (fb_w, fb_h), (x + col * 2, y + row * 2, 2, 2), rgba);
                }
            }
        }
        x += 12;
    }
}

fn glyph_5x7(ch: char) -> [u8; 5] {
    match ch {
        'A' => [0x7e, 0x11, 0x11, 0x11, 0x7e],
        'B' => [0x7f, 0x49, 0x49, 0x49, 0x36],
        'C' => [0x3e, 0x41, 0x41, 0x41, 0x22],
        'D' => [0x7f, 0x41, 0x41, 0x22, 0x1c],
        'E' => [0x7f, 0x49, 0x49, 0x49, 0x41],
        'F' => [0x7f, 0x09, 0x09, 0x09, 0x01],
        'G' => [0x3e, 0x41, 0x49, 0x49, 0x7a],
        'H' => [0x7f, 0x08, 0x08, 0x08, 0x7f],
        'I' => [0x00, 0x41, 0x7f, 0x41, 0x00],
        'J' => [0x20, 0x40, 0x41, 0x3f, 0x01],
        'K' => [0x7f, 0x08, 0x14, 0x22, 0x41],
        'L' => [0x7f, 0x40, 0x40, 0x40, 0x40],
        'M' => [0x7f, 0x02, 0x0c, 0x02, 0x7f],
        'N' => [0x7f, 0x04, 0x08, 0x10, 0x7f],
        'O' => [0x3e, 0x41, 0x41, 0x41, 0x3e],
        'P' => [0x7f, 0x09, 0x09, 0x09, 0x06],
        'Q' => [0x3e, 0x41, 0x51, 0x21, 0x5e],
        'R' => [0x7f, 0x09, 0x19, 0x29, 0x46],
        'S' => [0x46, 0x49, 0x49, 0x49, 0x31],
        'T' => [0x01, 0x01, 0x7f, 0x01, 0x01],
        'U' => [0x3f, 0x40, 0x40, 0x40, 0x3f],
        'V' => [0x1f, 0x20, 0x40, 0x20, 0x1f],
        'W' => [0x3f, 0x40, 0x38, 0x40, 0x3f],
        'X' => [0x63, 0x14, 0x08, 0x14, 0x63],
        'Y' => [0x07, 0x08, 0x70, 0x08, 0x07],
        'Z' => [0x61, 0x51, 0x49, 0x45, 0x43],
        '0' => [0x3e, 0x51, 0x49, 0x45, 0x3e],
        '1' => [0x00, 0x42, 0x7f, 0x40, 0x00],
        '2' => [0x42, 0x61, 0x51, 0x49, 0x46],
        '3' => [0x21, 0x41, 0x45, 0x4b, 0x31],
        '4' => [0x18, 0x14, 0x12, 0x7f, 0x10],
        '5' => [0x27, 0x45, 0x45, 0x45, 0x39],
        '6' => [0x3c, 0x4a, 0x49, 0x49, 0x30],
        '7' => [0x01, 0x71, 0x09, 0x05, 0x03],
        '8' => [0x36, 0x49, 0x49, 0x49, 0x36],
        '9' => [0x06, 0x49, 0x49, 0x29, 0x1e],
        '-' => [0x08, 0x08, 0x08, 0x08, 0x08],
        '_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        ':' => [0x00, 0x36, 0x36, 0x00, 0x00],
        '.' => [0x00, 0x60, 0x60, 0x00, 0x00],
        '>' => [0x00, 0x41, 0x22, 0x14, 0x08],
        '+' => [0x08, 0x08, 0x3e, 0x08, 0x08],
        '(' => [0x00, 0x1c, 0x22, 0x41, 0x00],
        ')' => [0x00, 0x41, 0x22, 0x1c, 0x00],
        '[' => [0x00, 0x7f, 0x41, 0x41, 0x00],
        ']' => [0x00, 0x41, 0x41, 0x7f, 0x00],
        '/' => [0x20, 0x10, 0x08, 0x04, 0x02],
        '!' => [0x00, 0x00, 0x5f, 0x00, 0x00],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x55, 0x2a, 0x55, 0x2a, 0x55],
    }
}

// =============================================================================
// Phase 7: Datacenter Administration Mock Handlers & Seeds
// =============================================================================

fn parse_version_major(version: &str) -> u32 {
    version
        .split(['.', '-', '_', '+'])
        .next()
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .and_then(|d| d.parse::<u32>().ok())
        .unwrap_or(8)
}

fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16])
    )
}

fn generate_base32_secret() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut rnd = [0u8; 20];
    rand::rng().fill_bytes(&mut rnd);
    rnd.iter()
        .map(|byte| ALPHABET[(*byte as usize) % ALPHABET.len()] as char)
        .collect()
}

fn storage_plugin_digest(cfg: &MockStoragePluginConfig) -> String {
    let raw = serde_json::to_string(cfg).unwrap_or_default();
    sha1_hex(&raw)
}

fn storage_plugin_to_json(cfg: &MockStoragePluginConfig) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("storage".into(), serde_json::json!(cfg.storage));
    map.insert("type".into(), serde_json::json!(cfg.storage_type));
    map.insert("content".into(), serde_json::json!(cfg.content));
    map.insert("shared".into(), serde_json::json!(cfg.shared));
    map.insert("disable".into(), serde_json::json!(cfg.disable));
    map.insert(
        "digest".into(),
        serde_json::json!(storage_plugin_digest(cfg)),
    );
    if let Some(ref nodes) = cfg.nodes
        && !nodes.is_empty()
    {
        map.insert("nodes".into(), serde_json::json!(nodes));
    }
    if let Some(ref prune) = cfg.prune_backups
        && !prune.is_empty()
    {
        map.insert("prune-backups".into(), serde_json::json!(prune));
    }
    if let Some(maxfiles) = cfg.maxfiles {
        map.insert("maxfiles".into(), serde_json::json!(maxfiles));
    }
    for (k, v) in &cfg.extra {
        if matches!(
            k.as_str(),
            "password" | "encryption-key" | "keyring" | "secret"
        ) {
            continue;
        }
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

fn sync_node_storages_for_plugin(shared: &MockPveState, cfg: &MockStoragePluginConfig) {
    let all_nodes: Vec<String> = shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .map(|n| n.node.clone())
        .collect();
    let target_nodes: Vec<String> = match cfg.nodes.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => s
            .split([',', ' '])
            .map(str::trim)
            .filter(|n| !n.is_empty() && all_nodes.iter().any(|an| an == n))
            .map(str::to_string)
            .collect(),
        _ => all_nodes,
    };

    let mut storages = shared.storages.write().unwrap();
    let existing_stats: HashMap<String, (u64, u64)> = storages
        .iter()
        .filter(|s| s.storage == cfg.storage)
        .map(|s| (s.node.clone(), (s.total, s.used)))
        .collect();
    storages.retain(|s| s.storage != cfg.storage);

    let default_total = match cfg.storage_type.as_str() {
        "pbs" => 24 * TIB,
        "rbd" | "cephfs" => 16 * TIB,
        "nfs" | "cifs" | "iscsi" | "glusterfs" => 4 * TIB,
        "zfspool" | "lvmthin" | "lvm" => 2 * TIB,
        _ => 500 * GIB,
    };
    let status = if cfg.disable == 1 {
        "disabled"
    } else {
        "available"
    };

    for node in target_nodes {
        let (total, used) = existing_stats
            .get(&node)
            .copied()
            .unwrap_or((default_total, 0));
        storages.push(MockStorage {
            storage: cfg.storage.clone(),
            node,
            storage_type: cfg.storage_type.clone(),
            content: cfg.content.clone(),
            status: status.to_string(),
            shared: cfg.shared,
            total,
            used,
        });
    }
}

async fn handle_storage_plugin_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(storage): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let hide_glusterfs = ns.shared.version_pair().0 >= 9;
    let cfgs = ns.shared.storage_configs.read().unwrap();
    let Some(cfg) = cfgs.iter().find(|s| s.storage == storage) else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found");
    };
    if hide_glusterfs && cfg.storage_type.eq_ignore_ascii_case("glusterfs") {
        return pve_error(
            StatusCode::NOT_FOUND,
            "storage type 'glusterfs' removed in PVE 9+",
        );
    }
    pve_ok(storage_plugin_to_json(cfg))
}

async fn handle_storage_plugin_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(storage) = opt_nonempty_str(&payload, "storage") else {
        return pve_error(StatusCode::BAD_REQUEST, "storage ID is required");
    };
    let Some(storage_type) = opt_nonempty_str(&payload, "type").map(|s| s.to_ascii_lowercase())
    else {
        return pve_error(StatusCode::BAD_REQUEST, "storage type is required");
    };
    if storage_type == "glusterfs" && ns.shared.version_pair().0 >= 9 {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "storage type 'glusterfs' was removed in Proxmox VE 9.0",
        );
    }
    if !matches!(
        storage_type.as_str(),
        "dir"
            | "lvm"
            | "lvmthin"
            | "zfspool"
            | "nfs"
            | "cifs"
            | "pbs"
            | "rbd"
            | "cephfs"
            | "iscsi"
            | "glusterfs"
    ) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("unsupported storage plugin type '{storage_type}'"),
        );
    }

    let default_content = match storage_type.as_str() {
        "pbs" => "backup",
        "lvm" | "lvmthin" | "zfspool" | "rbd" | "iscsi" => "images,rootdir",
        _ => "images,rootdir,iso,vztmpl,backup",
    };
    let default_shared: u8 = if matches!(
        storage_type.as_str(),
        "nfs" | "cifs" | "pbs" | "rbd" | "cephfs" | "iscsi" | "glusterfs"
    ) {
        1
    } else {
        0
    };

    let content =
        opt_nonempty_str(&payload, "content").unwrap_or_else(|| default_content.to_string());
    let shared_flag = payload
        .get("shared")
        .map(|v| u8::from(is_truthy_val(Some(v))))
        .unwrap_or(default_shared);
    let disable_flag = u8::from(is_truthy_val(payload.get("disable")));
    let nodes = opt_nonempty_str(&payload, "nodes");
    let prune_backups = opt_nonempty_str(&payload, "prune-backups");
    let maxfiles = opt_u32_val(&payload, "maxfiles");

    let mut extra = BTreeMap::new();
    for (k, v) in payload {
        if matches!(
            k.as_str(),
            "storage"
                | "type"
                | "content"
                | "nodes"
                | "shared"
                | "disable"
                | "prune-backups"
                | "maxfiles"
                | "digest"
                | "password"
                | "encryption-key"
                | "keyring"
                | "secret"
        ) {
            continue;
        }
        extra.insert(k, v);
    }

    let cfg = MockStoragePluginConfig {
        storage: storage.clone(),
        storage_type,
        content,
        nodes,
        shared: shared_flag,
        disable: disable_flag,
        prune_backups,
        maxfiles,
        extra,
    };

    {
        let mut cfgs = ns.shared.storage_configs.write().unwrap();
        if cfgs.iter().any(|s| s.storage == storage) {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("storage '{storage}' already exists"),
            );
        }
        cfgs.push(cfg.clone());
    }
    sync_node_storages_for_plugin(&ns.shared, &cfg);
    pve_ok(storage_plugin_to_json(&cfg))
}

async fn handle_storage_plugin_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(storage): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let updated = {
        let mut cfgs = ns.shared.storage_configs.write().unwrap();
        let Some(cfg) = cfgs.iter_mut().find(|s| s.storage == storage) else {
            return pve_error(StatusCode::NOT_FOUND, "storage not found");
        };
        if cfg.storage_type.eq_ignore_ascii_case("glusterfs") && ns.shared.version_pair().0 >= 9 {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "storage type 'glusterfs' was removed in Proxmox VE 9.0",
            );
        }
        if let Some(provided) = opt_nonempty_str(&payload, "digest") {
            let current = storage_plugin_digest(cfg);
            if provided != current {
                return pve_error(
                    StatusCode::CONFLICT,
                    "storage config digest mismatch; modified concurrently",
                );
            }
        }
        if let Some(del) = opt_nonempty_str(&payload, "delete") {
            for key in del
                .split([',', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match key {
                    "nodes" => cfg.nodes = None,
                    "prune-backups" => cfg.prune_backups = None,
                    "maxfiles" => cfg.maxfiles = None,
                    other => {
                        cfg.extra.remove(other);
                    }
                }
            }
        }
        if let Some(content) = opt_nonempty_str(&payload, "content") {
            cfg.content = content;
        }
        if payload.contains_key("nodes") {
            cfg.nodes = opt_nonempty_str(&payload, "nodes");
        }
        if payload.contains_key("shared") {
            cfg.shared = u8::from(is_truthy_val(payload.get("shared")));
        }
        if payload.contains_key("disable") {
            cfg.disable = u8::from(is_truthy_val(payload.get("disable")));
        }
        if payload.contains_key("prune-backups") {
            cfg.prune_backups = opt_nonempty_str(&payload, "prune-backups");
        }
        if let Some(mf) = opt_u32_val(&payload, "maxfiles") {
            cfg.maxfiles = Some(mf);
        }
        for (k, v) in payload {
            if matches!(
                k.as_str(),
                "storage"
                    | "type"
                    | "content"
                    | "nodes"
                    | "shared"
                    | "disable"
                    | "prune-backups"
                    | "maxfiles"
                    | "digest"
                    | "delete"
                    | "password"
                    | "encryption-key"
                    | "keyring"
                    | "secret"
            ) {
                continue;
            }
            cfg.extra.insert(k, v);
        }
        cfg.clone()
    };
    sync_node_storages_for_plugin(&ns.shared, &updated);
    pve_ok(storage_plugin_to_json(&updated))
}

async fn handle_storage_plugin_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(storage): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if storage == "local" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot delete built-in 'local' storage",
        );
    }
    let removed = {
        let mut cfgs = ns.shared.storage_configs.write().unwrap();
        let before = cfgs.len();
        cfgs.retain(|s| s.storage != storage);
        cfgs.len() < before
    };
    if !removed {
        return pve_error(StatusCode::NOT_FOUND, "storage not found");
    }
    ns.shared
        .storages
        .write()
        .unwrap()
        .retain(|s| s.storage != storage);
    pve_ok(serde_json::Value::Null)
}

fn backup_job_to_json(job: &MockBackupJob) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("id".into(), serde_json::json!(job.id));
    map.insert("enabled".into(), serde_json::json!(job.enabled));
    map.insert("schedule".into(), serde_json::json!(job.schedule));
    map.insert("storage".into(), serde_json::json!(job.storage));
    map.insert("type".into(), serde_json::json!("vzdump"));
    map.insert("mode".into(), serde_json::json!(job.mode));
    map.insert("compress".into(), serde_json::json!(job.compress));
    map.insert("prune-backups".into(), serde_json::json!(job.prune_backups));
    map.insert(
        "selection_mode".into(),
        serde_json::json!(job.selection_mode),
    );
    if job.selection_mode == "all" {
        map.insert("all".into(), serde_json::json!(1));
    }
    if let Some(ref n) = job.node {
        map.insert("node".into(), serde_json::json!(n));
    }
    if let Some(ref v) = job.vmid {
        map.insert("vmid".into(), serde_json::json!(v));
    }
    if let Some(ref p) = job.pool {
        map.insert("pool".into(), serde_json::json!(p));
    }
    if let Some(ref e) = job.exclude {
        map.insert("exclude".into(), serde_json::json!(e));
    }
    if let Some(ref nt) = job.notes_template {
        map.insert("notes-template".into(), serde_json::json!(nt));
    }
    if let Some(ref nm) = job.notification_mode {
        map.insert("notification-mode".into(), serde_json::json!(nm));
    }
    if let Some(ref c) = job.comment {
        map.insert("comment".into(), serde_json::json!(c));
    }
    map.insert(
        "next-run".into(),
        serde_json::json!(current_unix_secs() + 3600),
    );
    map.insert(
        "digest".into(),
        serde_json::json!(sha1_hex(&serde_json::to_string(job).unwrap_or_default())),
    );
    serde_json::Value::Object(map)
}

async fn handle_backup_jobs_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .backup_jobs
        .read()
        .unwrap()
        .iter()
        .map(backup_job_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_backup_job_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let jobs = ns.shared.backup_jobs.read().unwrap();
    let Some(job) = jobs.iter().find(|j| j.id == id) else {
        return pve_error(StatusCode::NOT_FOUND, "backup job not found");
    };
    pve_ok(backup_job_to_json(job))
}

async fn handle_backup_job_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(storage) = opt_nonempty_str(&payload, "storage") else {
        return pve_error(StatusCode::BAD_REQUEST, "storage is required");
    };
    let schedule = opt_nonempty_str(&payload, "schedule").unwrap_or_else(|| "daily".into());
    let id = opt_nonempty_str(&payload, "id")
        .unwrap_or_else(|| format!("backup-{}", &generate_uuid_v4()[..8]));
    let all_flag = is_truthy_val(payload.get("all"));
    let pool = opt_nonempty_str(&payload, "pool");
    let vmid = opt_nonempty_str(&payload, "vmid");
    let exclude = opt_nonempty_str(&payload, "exclude");
    let selection_mode = if all_flag && exclude.is_some() {
        "exclude".into()
    } else if all_flag {
        "all".into()
    } else if pool.is_some() {
        "pool".into()
    } else {
        "include".into()
    };
    let job = MockBackupJob {
        id: id.clone(),
        enabled: payload
            .get("enabled")
            .map(|v| u8::from(is_truthy_val(Some(v))))
            .unwrap_or(1),
        schedule,
        storage,
        node: opt_nonempty_str(&payload, "node"),
        selection_mode,
        vmid,
        pool,
        exclude,
        mode: opt_nonempty_str(&payload, "mode").unwrap_or_else(|| "snapshot".into()),
        compress: opt_nonempty_str(&payload, "compress").unwrap_or_else(|| "zstd".into()),
        prune_backups: opt_nonempty_str(&payload, "prune-backups")
            .unwrap_or_else(|| "keep-last=3".into()),
        notes_template: opt_nonempty_str(&payload, "notes-template"),
        notification_mode: opt_nonempty_str(&payload, "notification-mode"),
        comment: opt_nonempty_str(&payload, "comment"),
    };
    let mut jobs = ns.shared.backup_jobs.write().unwrap();
    if jobs.iter().any(|j| j.id == id) {
        return pve_error(StatusCode::BAD_REQUEST, "backup job ID already exists");
    }
    jobs.push(job.clone());
    pve_ok(backup_job_to_json(&job))
}

async fn handle_backup_job_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut jobs = ns.shared.backup_jobs.write().unwrap();
    let Some(job) = jobs.iter_mut().find(|j| j.id == id) else {
        return pve_error(StatusCode::NOT_FOUND, "backup job not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = backup_job_to_json(job)
            .get("digest")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !cur.is_empty() && d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if payload.contains_key("enabled") {
        job.enabled = u8::from(is_truthy_val(payload.get("enabled")));
    }
    if let Some(v) = opt_nonempty_str(&payload, "schedule") {
        job.schedule = v;
    }
    if let Some(v) = opt_nonempty_str(&payload, "storage") {
        job.storage = v;
    }
    if payload.contains_key("node") {
        job.node = opt_nonempty_str(&payload, "node");
    }
    if let Some(v) = opt_nonempty_str(&payload, "mode") {
        job.mode = v;
    }
    if let Some(v) = opt_nonempty_str(&payload, "compress") {
        job.compress = v;
    }
    if let Some(v) = opt_nonempty_str(&payload, "prune-backups") {
        job.prune_backups = v;
    }
    if payload.contains_key("notes-template") {
        job.notes_template = opt_nonempty_str(&payload, "notes-template");
    }
    if payload.contains_key("notification-mode") {
        job.notification_mode = opt_nonempty_str(&payload, "notification-mode");
    }
    if payload.contains_key("comment") {
        job.comment = opt_nonempty_str(&payload, "comment");
    }
    if payload.contains_key("all")
        || payload.contains_key("vmid")
        || payload.contains_key("pool")
        || payload.contains_key("exclude")
    {
        if payload.contains_key("vmid") {
            job.vmid = opt_nonempty_str(&payload, "vmid");
        }
        if payload.contains_key("pool") {
            job.pool = opt_nonempty_str(&payload, "pool");
        }
        if payload.contains_key("exclude") {
            job.exclude = opt_nonempty_str(&payload, "exclude");
        }
        let all_flag = payload
            .get("all")
            .map(|v| is_truthy_val(Some(v)))
            .unwrap_or(job.selection_mode == "all" || job.selection_mode == "exclude");
        job.selection_mode = if all_flag && job.exclude.is_some() {
            "exclude".into()
        } else if all_flag {
            "all".into()
        } else if job.pool.is_some() {
            "pool".into()
        } else {
            "include".into()
        };
    }
    pve_ok(backup_job_to_json(job))
}

async fn handle_backup_job_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut jobs = ns.shared.backup_jobs.write().unwrap();
    let before = jobs.len();
    jobs.retain(|j| j.id != id);
    if jobs.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "backup job not found");
    }
    pve_ok(serde_json::Value::Null)
}

fn replication_job_to_json(job: &MockReplicationJob) -> serde_json::Value {
    serde_json::json!({
        "id": job.id,
        "guest": job.guest,
        "vmtype": job.vmtype,
        "source": job.source,
        "target": job.target,
        "schedule": job.schedule,
        "rate": job.rate,
        "comment": job.comment,
        "disable": job.disable,
        "type": "local",
        "last_sync": job.last_sync,
        "next_sync": job.next_sync,
        "duration": job.duration,
        "fail_count": job.fail_count,
        "digest": sha1_hex(&serde_json::to_string(job).unwrap_or_default())
    })
}

async fn handle_replication_jobs_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .replication_jobs
        .read()
        .unwrap()
        .iter()
        .map(replication_job_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_replication_job_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let jobs = ns.shared.replication_jobs.read().unwrap();
    let Some(job) = jobs.iter().find(|j| j.id == id) else {
        return pve_error(StatusCode::NOT_FOUND, "replication job not found");
    };
    pve_ok(replication_job_to_json(job))
}

async fn handle_replication_job_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(id) = opt_nonempty_str(&payload, "id") else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "replication job id (<vmid>-<jobnum>) is required",
        );
    };
    let Some(target) = opt_nonempty_str(&payload, "target") else {
        return pve_error(StatusCode::BAD_REQUEST, "target node is required");
    };
    let Some((vmid_str, _jobnum)) = id.split_once('-') else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "invalid replication job id; expected <vmid>-<jobnum>",
        );
    };
    let Ok(vmid) = vmid_str.parse::<u32>() else {
        return pve_error(StatusCode::BAD_REQUEST, "invalid guest VMID in job id");
    };
    if !ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .any(|n| n.node == target)
    {
        return pve_error(StatusCode::BAD_REQUEST, "target node not found");
    }
    let (source, vmtype) = {
        let guests = ns.shared.guests.read().unwrap();
        let Some(g) = guests.iter().find(|g| g.vmid == vmid) else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        if g.node == target {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "replication target must differ from guest source node",
            );
        }
        (g.node.clone(), g.guest_type.clone())
    };
    let now = current_unix_secs();
    let rate = payload
        .get("rate")
        .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));
    let job = MockReplicationJob {
        id: id.clone(),
        guest: vmid,
        vmtype,
        source,
        target,
        schedule: opt_nonempty_str(&payload, "schedule").unwrap_or_else(|| "*/15".into()),
        rate,
        comment: opt_nonempty_str(&payload, "comment"),
        disable: u8::from(is_truthy_val(payload.get("disable"))),
        last_sync: 0,
        next_sync: now + 900,
        duration: 0.0,
        fail_count: 0,
    };
    let mut jobs = ns.shared.replication_jobs.write().unwrap();
    if jobs.iter().any(|j| j.id == id) {
        return pve_error(StatusCode::BAD_REQUEST, "replication job ID already exists");
    }
    jobs.push(job.clone());
    pve_ok(replication_job_to_json(&job))
}

async fn handle_replication_job_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut jobs = ns.shared.replication_jobs.write().unwrap();
    let Some(job) = jobs.iter_mut().find(|j| j.id == id) else {
        return pve_error(StatusCode::NOT_FOUND, "replication job not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(job).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if let Some(v) = opt_nonempty_str(&payload, "schedule") {
        job.schedule = v;
    }
    if payload.contains_key("rate") {
        job.rate = payload
            .get("rate")
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));
    }
    if payload.contains_key("comment") {
        job.comment = opt_nonempty_str(&payload, "comment");
    }
    if payload.contains_key("disable") {
        job.disable = u8::from(is_truthy_val(payload.get("disable")));
    }
    pve_ok(replication_job_to_json(job))
}

async fn handle_replication_job_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut jobs = ns.shared.replication_jobs.write().unwrap();
    let before = jobs.len();
    jobs.retain(|j| j.id != id);
    if jobs.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "replication job not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_replication_schedule_now(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, id)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let now = current_unix_secs();
    let (source, target, guest) = {
        let mut jobs = ns.shared.replication_jobs.write().unwrap();
        let Some(job) = jobs.iter_mut().find(|j| j.id == id) else {
            return pve_error(StatusCode::NOT_FOUND, "replication job not found");
        };
        job.last_sync = now;
        job.next_sync = now + 900;
        job.duration = 2.4;
        job.fail_count = 0;
        (job.source.clone(), job.target.clone(), job.guest)
    };
    let task_node = if node.is_empty() {
        source.as_str()
    } else {
        node.as_str()
    };
    let upid = ns.shared.record_task(
        task_node,
        "zfssync",
        &id,
        &user,
        vec![
            format!("Starting ZFS replication job {id} (guest {guest}: {source} -> {target})..."),
            "Sending incremental ZFS snapshot stream...".into(),
            "Replication sync completed in 2.4s (0 errors).".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

fn ha_resource_to_json(r: &MockHaResource) -> serde_json::Value {
    let digest = sha1_hex(&serde_json::to_string(r).unwrap_or_default());
    serde_json::json!({
        "sid": r.sid,
        "state": r.state,
        "group": r.group,
        "max_restart": r.max_restart,
        "max_relocate": r.max_relocate,
        "comment": r.comment,
        "type": if r.sid.starts_with("ct:") { "ct" } else { "vm" },
        "digest": digest
    })
}

fn ha_group_to_json(g: &MockHaGroup) -> serde_json::Value {
    let digest = sha1_hex(&serde_json::to_string(g).unwrap_or_default());
    serde_json::json!({
        "group": g.group,
        "nodes": g.nodes,
        "restricted": g.restricted,
        "nofailback": g.nofailback,
        "comment": g.comment,
        "type": "group",
        "digest": digest
    })
}

fn ha_rule_to_json(r: &MockHaRule) -> serde_json::Value {
    let digest = sha1_hex(&serde_json::to_string(r).unwrap_or_default());
    serde_json::json!({
        "rule": r.rule,
        "type": r.rule_type,
        "resources": r.resources,
        "nodes": r.nodes,
        "affinity": r.affinity,
        "strict": r.strict,
        "disable": r.disable,
        "comment": r.comment,
        "digest": digest
    })
}

async fn handle_ha_resources_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns.shared.version.has_ha {
        return pve_error(StatusCode::NOT_FOUND, "HA manager not available");
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .ha_resources
        .read()
        .unwrap()
        .iter()
        .map(ha_resource_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_ha_resource_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(sid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let list = ns.shared.ha_resources.read().unwrap();
    let Some(r) = list.iter().find(|r| r.sid == sid) else {
        return pve_error(StatusCode::NOT_FOUND, "HA resource not found");
    };
    pve_ok(ha_resource_to_json(r))
}

async fn handle_ha_resource_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(raw_sid) = opt_nonempty_str(&payload, "sid") else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "sid (e.g. vm:100 or ct:200) is required",
        );
    };
    let sid = if raw_sid.contains(':') {
        raw_sid
    } else if let Ok(vmid) = raw_sid.parse::<u32>() {
        let guests = ns.shared.guests.read().unwrap();
        let prefix = guests
            .iter()
            .find(|g| g.vmid == vmid)
            .map(|g| if g.guest_type == "lxc" { "ct" } else { "vm" })
            .unwrap_or("vm");
        format!("{prefix}:{vmid}")
    } else {
        return pve_error(StatusCode::BAD_REQUEST, "invalid HA resource sid");
    };
    let res = MockHaResource {
        sid: sid.clone(),
        state: opt_nonempty_str(&payload, "state").unwrap_or_else(|| "started".into()),
        group: opt_nonempty_str(&payload, "group"),
        max_restart: opt_u32_val(&payload, "max_restart").unwrap_or(1),
        max_relocate: opt_u32_val(&payload, "max_relocate").unwrap_or(1),
        comment: opt_nonempty_str(&payload, "comment"),
    };
    let mut list = ns.shared.ha_resources.write().unwrap();
    if list.iter().any(|r| r.sid == sid) {
        return pve_error(StatusCode::BAD_REQUEST, "HA resource already exists");
    }
    list.push(res.clone());
    pve_ok(ha_resource_to_json(&res))
}

async fn handle_ha_resource_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(sid): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut list = ns.shared.ha_resources.write().unwrap();
    let Some(r) = list.iter_mut().find(|r| r.sid == sid) else {
        return pve_error(StatusCode::NOT_FOUND, "HA resource not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(r).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if let Some(state) = opt_nonempty_str(&payload, "state") {
        r.state = state;
    }
    if payload.contains_key("group") {
        r.group = opt_nonempty_str(&payload, "group");
    }
    if let Some(mr) = opt_u32_val(&payload, "max_restart") {
        r.max_restart = mr;
    }
    if let Some(ml) = opt_u32_val(&payload, "max_relocate") {
        r.max_relocate = ml;
    }
    if payload.contains_key("comment") {
        r.comment = opt_nonempty_str(&payload, "comment");
    }
    pve_ok(ha_resource_to_json(r))
}

async fn handle_ha_resource_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(sid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut list = ns.shared.ha_resources.write().unwrap();
    let before = list.len();
    list.retain(|r| r.sid != sid);
    if list.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "HA resource not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_ha_groups_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .ha_groups
        .read()
        .unwrap()
        .iter()
        .map(ha_group_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_ha_group_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(group): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let list = ns.shared.ha_groups.read().unwrap();
    let Some(g) = list.iter().find(|g| g.group == group) else {
        return pve_error(StatusCode::NOT_FOUND, "HA group not found");
    };
    pve_ok(ha_group_to_json(g))
}

async fn handle_ha_group_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(group) = opt_nonempty_str(&payload, "group") else {
        return pve_error(StatusCode::BAD_REQUEST, "group ID is required");
    };
    let Some(nodes) = opt_nonempty_str(&payload, "nodes") else {
        return pve_error(StatusCode::BAD_REQUEST, "nodes list is required");
    };
    let item = MockHaGroup {
        group: group.clone(),
        nodes,
        restricted: u8::from(is_truthy_val(payload.get("restricted"))),
        nofailback: u8::from(is_truthy_val(payload.get("nofailback"))),
        comment: opt_nonempty_str(&payload, "comment"),
    };
    let mut list = ns.shared.ha_groups.write().unwrap();
    if list.iter().any(|g| g.group == group) {
        return pve_error(StatusCode::BAD_REQUEST, "HA group already exists");
    }
    list.push(item.clone());
    pve_ok(ha_group_to_json(&item))
}

async fn handle_ha_group_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(group): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut list = ns.shared.ha_groups.write().unwrap();
    let Some(g) = list.iter_mut().find(|g| g.group == group) else {
        return pve_error(StatusCode::NOT_FOUND, "HA group not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(g).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if let Some(nodes) = opt_nonempty_str(&payload, "nodes") {
        g.nodes = nodes;
    }
    if payload.contains_key("restricted") {
        g.restricted = u8::from(is_truthy_val(payload.get("restricted")));
    }
    if payload.contains_key("nofailback") {
        g.nofailback = u8::from(is_truthy_val(payload.get("nofailback")));
    }
    if payload.contains_key("comment") {
        g.comment = opt_nonempty_str(&payload, "comment");
    }
    pve_ok(ha_group_to_json(g))
}

async fn handle_ha_group_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(group): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut list = ns.shared.ha_groups.write().unwrap();
    let before = list.len();
    list.retain(|g| g.group != group);
    if list.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "HA group not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_ha_rules_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .ha_rules
        .read()
        .unwrap()
        .iter()
        .map(ha_rule_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_ha_rule_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(rule): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let list = ns.shared.ha_rules.read().unwrap();
    let Some(r) = list.iter().find(|r| r.rule == rule) else {
        return pve_error(StatusCode::NOT_FOUND, "HA rule not found");
    };
    pve_ok(ha_rule_to_json(r))
}

async fn handle_ha_rule_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(rule) = opt_nonempty_str(&payload, "rule") else {
        return pve_error(StatusCode::BAD_REQUEST, "rule ID is required");
    };
    let Some(resources) = opt_nonempty_str(&payload, "resources") else {
        return pve_error(StatusCode::BAD_REQUEST, "resources list is required");
    };
    let item = MockHaRule {
        rule: rule.clone(),
        rule_type: opt_nonempty_str(&payload, "type").unwrap_or_else(|| "node-affinity".into()),
        resources,
        nodes: opt_nonempty_str(&payload, "nodes"),
        affinity: opt_nonempty_str(&payload, "affinity").unwrap_or_else(|| "positive".into()),
        strict: u8::from(is_truthy_val(payload.get("strict"))),
        disable: u8::from(is_truthy_val(payload.get("disable"))),
        comment: opt_nonempty_str(&payload, "comment"),
    };
    let mut list = ns.shared.ha_rules.write().unwrap();
    if list.iter().any(|r| r.rule == rule) {
        return pve_error(StatusCode::BAD_REQUEST, "HA rule already exists");
    }
    list.push(item.clone());
    pve_ok(ha_rule_to_json(&item))
}

async fn handle_ha_rule_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(rule): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut list = ns.shared.ha_rules.write().unwrap();
    let Some(r) = list.iter_mut().find(|r| r.rule == rule) else {
        return pve_error(StatusCode::NOT_FOUND, "HA rule not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(r).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if let Some(v) = opt_nonempty_str(&payload, "type") {
        r.rule_type = v;
    }
    if let Some(v) = opt_nonempty_str(&payload, "resources") {
        r.resources = v;
    }
    if payload.contains_key("nodes") {
        r.nodes = opt_nonempty_str(&payload, "nodes");
    }
    if let Some(v) = opt_nonempty_str(&payload, "affinity") {
        r.affinity = v;
    }
    if payload.contains_key("strict") {
        r.strict = u8::from(is_truthy_val(payload.get("strict")));
    }
    if payload.contains_key("disable") {
        r.disable = u8::from(is_truthy_val(payload.get("disable")));
    }
    if payload.contains_key("comment") {
        r.comment = opt_nonempty_str(&payload, "comment");
    }
    pve_ok(ha_rule_to_json(r))
}

async fn handle_ha_rule_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(rule): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut list = ns.shared.ha_rules.write().unwrap();
    let before = list.len();
    list.retain(|r| r.rule != rule);
    if list.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "HA rule not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_ha_node_maintenance(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if ns.shared.version_pair() < (9, 3) {
        return pve_error(
            StatusCode::NOT_IMPLEMENTED,
            "HA Node Maintenance Mode requires Proxmox VE 9.3 or newer",
        );
    }
    let peer_node = {
        let nodes = ns.shared.nodes.read().unwrap();
        if !nodes.iter().any(|n| n.node == node) {
            return pve_error(StatusCode::NOT_FOUND, "node not found");
        }
        nodes
            .iter()
            .find(|n| n.node != node && n.status == "online")
            .map(|n| n.node.clone())
    };
    let payload = parse_pve_payload(&body);
    let enable = payload
        .get("enable")
        .or_else(|| payload.get("maintenance"))
        .map(|v| is_truthy_val(Some(v)))
        .unwrap_or(true);

    let mut logs = Vec::new();
    if enable {
        ns.shared
            .ha_maintenance_nodes
            .write()
            .unwrap()
            .insert(node.clone());
        logs.push(format!("Enabling HA Node Maintenance Mode on {node}..."));
        if let Some(peer) = peer_node {
            let ha_vmids: BTreeSet<u32> = ns
                .shared
                .ha_resources
                .read()
                .unwrap()
                .iter()
                .filter_map(|r| r.sid.split_once(':')?.1.parse::<u32>().ok())
                .collect();
            let mut guests = ns.shared.guests.write().unwrap();
            for g in guests.iter_mut() {
                if g.node == node && g.status == "running" && ha_vmids.contains(&g.vmid) {
                    g.node = peer.clone();
                    logs.push(format!(
                        "Relocated HA guest {}/{} ({}) -> {}",
                        g.guest_type, g.vmid, g.name, peer
                    ));
                }
            }
        }
        logs.push(format!("Node {node} is now in HA maintenance mode."));
    } else {
        ns.shared
            .ha_maintenance_nodes
            .write()
            .unwrap()
            .remove(&node);
        logs.push(format!("Disabling HA Node Maintenance Mode on {node}..."));
        logs.push(format!("Node {node} returned to active HA LRM state."));
    }
    logs.push("TASK OK".into());
    let upid = ns
        .shared
        .record_task(&node, "hamaintenance", &node, &user, logs);
    pve_ok(serde_json::Value::String(upid))
}

fn sdn_zone_to_json(z: &MockSdnZone) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("zone".into(), serde_json::json!(z.zone));
    map.insert("type".into(), serde_json::json!(z.zone_type));
    map.insert("state".into(), serde_json::json!(z.state));
    if let Some(ref v) = z.bridge {
        map.insert("bridge".into(), serde_json::json!(v));
    }
    if let Some(v) = z.mtu {
        map.insert("mtu".into(), serde_json::json!(v));
    }
    if let Some(ref v) = z.nodes {
        map.insert("nodes".into(), serde_json::json!(v));
    }
    if let Some(ref v) = z.ipam {
        map.insert("ipam".into(), serde_json::json!(v));
    }
    if let Some(ref v) = z.peers {
        map.insert("peers".into(), serde_json::json!(v));
    }
    if let Some(ref v) = z.controller {
        map.insert("controller".into(), serde_json::json!(v));
    }
    if let Some(v) = z.vrf_vxlan {
        map.insert("vrf-vxlan".into(), serde_json::json!(v));
    }
    if let Some(v) = z.tag {
        map.insert("tag".into(), serde_json::json!(v));
    }
    serde_json::Value::Object(map)
}

fn sdn_vnet_to_json(v: &MockSdnVnet) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("vnet".into(), serde_json::json!(v.vnet));
    map.insert("zone".into(), serde_json::json!(v.zone));
    map.insert("vlanaware".into(), serde_json::json!(v.vlanaware));
    map.insert("state".into(), serde_json::json!(v.state));
    if let Some(t) = v.tag {
        map.insert("tag".into(), serde_json::json!(t));
    }
    if let Some(ref a) = v.alias {
        map.insert("alias".into(), serde_json::json!(a));
    }
    serde_json::Value::Object(map)
}

fn sdn_subnet_to_json(s: &MockSdnSubnet) -> serde_json::Value {
    serde_json::json!({
        "subnet": s.subnet,
        "cidr": s.cidr,
        "vnet": s.vnet,
        "zone": s.zone,
        "gateway": s.gateway,
        "snat": s.snat,
        "dhcp-range": s.dhcp_range,
        "dnszoneprefix": s.dnszoneprefix,
        "state": s.state
    })
}

fn sdn_controller_to_json(c: &MockSdnController) -> serde_json::Value {
    serde_json::json!({
        "controller": c.controller,
        "type": c.controller_type,
        "asn": c.asn,
        "peers": c.peers,
        "node": c.node,
        "ebgp": c.ebgp,
        "state": c.state
    })
}

fn sdn_ipam_to_json(i: &MockSdnIpam) -> serde_json::Value {
    serde_json::json!({
        "ipam": i.ipam,
        "type": i.ipam_type,
        "url": i.url,
        "section": i.section,
        "state": i.state
    })
}

async fn handle_sdn_overview(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if !ns.shared.version.has_sdn {
        return pve_error(StatusCode::NOT_IMPLEMENTED, "SDN not enabled");
    }
    let sdn = ns.shared.sdn.read().unwrap();
    let pending_count = sdn.zones.iter().filter(|x| x.state != "ok").count()
        + sdn.vnets.iter().filter(|x| x.state != "ok").count()
        + sdn.subnets.iter().filter(|x| x.state != "ok").count()
        + sdn.controllers.iter().filter(|x| x.state != "ok").count()
        + sdn.ipams.iter().filter(|x| x.state != "ok").count();
    pve_ok(serde_json::json!({
        "has_pending": sdn.has_pending || pending_count > 0,
        "pending_count": pending_count,
        "zones": sdn.zones.iter().map(sdn_zone_to_json).collect::<Vec<_>>(),
        "vnets": sdn.vnets.iter().map(sdn_vnet_to_json).collect::<Vec<_>>(),
        "subnets": sdn.subnets.iter().map(sdn_subnet_to_json).collect::<Vec<_>>(),
        "controllers": sdn.controllers.iter().map(sdn_controller_to_json).collect::<Vec<_>>(),
        "ipams": sdn.ipams.iter().map(sdn_ipam_to_json).collect::<Vec<_>>()
    }))
}

async fn handle_sdn_apply(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if !ns.shared.version.has_sdn {
        return pve_error(StatusCode::NOT_IMPLEMENTED, "SDN not enabled");
    }
    let (z_cnt, v_cnt, s_cnt, c_cnt) = {
        let mut sdn = ns.shared.sdn.write().unwrap();
        sdn.zones.retain(|x| x.state != "deleted");
        sdn.vnets.retain(|x| x.state != "deleted");
        sdn.subnets.retain(|x| x.state != "deleted");
        sdn.controllers.retain(|x| x.state != "deleted");
        sdn.ipams.retain(|x| x.state != "deleted");
        for z in &mut sdn.zones {
            z.state = "ok".into();
        }
        for v in &mut sdn.vnets {
            v.state = "ok".into();
        }
        for s in &mut sdn.subnets {
            s.state = "ok".into();
        }
        for c in &mut sdn.controllers {
            c.state = "ok".into();
        }
        for i in &mut sdn.ipams {
            i.state = "ok".into();
        }
        sdn.has_pending = false;
        sdn.active_snapshot = MockSdnActiveSnapshot {
            zones: sdn.zones.clone(),
            vnets: sdn.vnets.clone(),
            subnets: sdn.subnets.clone(),
            controllers: sdn.controllers.clone(),
            ipams: sdn.ipams.clone(),
        };
        (
            sdn.zones.len(),
            sdn.vnets.len(),
            sdn.subnets.len(),
            sdn.controllers.len(),
        )
    };
    let node_list = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .map(|n| n.node.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let upid = ns.shared.record_task(
        &ns.node_name,
        "reloadnetworkall",
        "",
        &user,
        vec![
            format!("Applying pending SDN configuration across cluster nodes ({node_list})..."),
            format!(
                "Committed {z_cnt} zones, {v_cnt} vnets, {s_cnt} subnets, {c_cnt} controllers."
            ),
            "Reloaded /etc/network/interfaces.d/sdn on all online nodes.".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_sdn_revert(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut sdn = ns.shared.sdn.write().unwrap();
    let snap = sdn.active_snapshot.clone();
    sdn.zones = snap.zones;
    sdn.vnets = snap.vnets;
    sdn.subnets = snap.subnets;
    sdn.controllers = snap.controllers;
    sdn.ipams = snap.ipams;
    sdn.has_pending = false;
    pve_ok(serde_json::Value::Null)
}

async fn handle_sdn_zones_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .sdn
        .read()
        .unwrap()
        .zones
        .iter()
        .map(sdn_zone_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_sdn_zone_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(zone): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let sdn = ns.shared.sdn.read().unwrap();
    let Some(z) = sdn.zones.iter().find(|z| z.zone == zone) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN zone not found");
    };
    pve_ok(sdn_zone_to_json(z))
}

async fn handle_sdn_zone_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(zone) = opt_nonempty_str(&payload, "zone") else {
        return pve_error(StatusCode::BAD_REQUEST, "zone ID is required");
    };
    let Some(zone_type) = opt_nonempty_str(&payload, "type") else {
        return pve_error(StatusCode::BAD_REQUEST, "zone type is required");
    };
    let item = MockSdnZone {
        zone: zone.clone(),
        zone_type,
        bridge: opt_nonempty_str(&payload, "bridge"),
        mtu: opt_u32_val(&payload, "mtu"),
        nodes: opt_nonempty_str(&payload, "nodes"),
        ipam: opt_nonempty_str(&payload, "ipam").or_else(|| Some("pve".into())),
        peers: opt_nonempty_str(&payload, "peers"),
        controller: opt_nonempty_str(&payload, "controller"),
        vrf_vxlan: opt_u32_val(&payload, "vrf-vxlan"),
        tag: opt_u32_val(&payload, "tag"),
        state: "new".into(),
    };
    let mut sdn = ns.shared.sdn.write().unwrap();
    if sdn
        .zones
        .iter()
        .any(|z| z.zone == zone && z.state != "deleted")
    {
        return pve_error(StatusCode::BAD_REQUEST, "SDN zone already exists");
    }
    sdn.zones.retain(|z| z.zone != zone);
    sdn.zones.push(item.clone());
    sdn.has_pending = true;
    pve_ok(sdn_zone_to_json(&item))
}

async fn handle_sdn_zone_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(zone): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(z) = sdn.zones.iter_mut().find(|z| z.zone == zone) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN zone not found");
    };
    if payload.contains_key("bridge") {
        z.bridge = opt_nonempty_str(&payload, "bridge");
    }
    if let Some(mtu) = opt_u32_val(&payload, "mtu") {
        z.mtu = Some(mtu);
    }
    if payload.contains_key("nodes") {
        z.nodes = opt_nonempty_str(&payload, "nodes");
    }
    if payload.contains_key("ipam") {
        z.ipam = opt_nonempty_str(&payload, "ipam");
    }
    if payload.contains_key("peers") {
        z.peers = opt_nonempty_str(&payload, "peers");
    }
    if payload.contains_key("controller") {
        z.controller = opt_nonempty_str(&payload, "controller");
    }
    if let Some(v) = opt_u32_val(&payload, "vrf-vxlan") {
        z.vrf_vxlan = Some(v);
    }
    if let Some(t) = opt_u32_val(&payload, "tag") {
        z.tag = Some(t);
    }
    if z.state == "ok" {
        z.state = "changed".into();
    }
    let out = sdn_zone_to_json(z);
    sdn.has_pending = true;
    pve_ok(out)
}

async fn handle_sdn_zone_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(zone): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut sdn = ns.shared.sdn.write().unwrap();
    if sdn
        .vnets
        .iter()
        .any(|v| v.zone == zone && v.state != "deleted")
    {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot delete SDN zone while VNets reference it",
        );
    }
    let Some(z) = sdn.zones.iter_mut().find(|z| z.zone == zone) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN zone not found");
    };
    if z.state == "new" {
        sdn.zones.retain(|z| z.zone != zone);
    } else {
        z.state = "deleted".into();
        sdn.has_pending = true;
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_sdn_vnet_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(vnet): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let sdn = ns.shared.sdn.read().unwrap();
    let Some(v) = sdn.vnets.iter().find(|v| v.vnet == vnet) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN vnet not found");
    };
    pve_ok(sdn_vnet_to_json(v))
}

async fn handle_sdn_vnet_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(vnet) = opt_nonempty_str(&payload, "vnet") else {
        return pve_error(StatusCode::BAD_REQUEST, "vnet ID is required");
    };
    let Some(zone) = opt_nonempty_str(&payload, "zone") else {
        return pve_error(StatusCode::BAD_REQUEST, "zone is required");
    };
    let mut sdn = ns.shared.sdn.write().unwrap();
    if !sdn
        .zones
        .iter()
        .any(|z| z.zone == zone && z.state != "deleted")
    {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "referenced SDN zone does not exist",
        );
    }
    if sdn
        .vnets
        .iter()
        .any(|v| v.vnet == vnet && v.state != "deleted")
    {
        return pve_error(StatusCode::BAD_REQUEST, "SDN vnet already exists");
    }
    let item = MockSdnVnet {
        vnet: vnet.clone(),
        zone,
        tag: opt_u32_val(&payload, "tag"),
        vlanaware: u8::from(is_truthy_val(payload.get("vlanaware"))),
        alias: opt_nonempty_str(&payload, "alias"),
        state: "new".into(),
    };
    sdn.vnets.retain(|v| v.vnet != vnet);
    sdn.vnets.push(item.clone());
    sdn.has_pending = true;
    pve_ok(sdn_vnet_to_json(&item))
}

async fn handle_sdn_vnet_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(vnet): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(v) = sdn.vnets.iter_mut().find(|v| v.vnet == vnet) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN vnet not found");
    };
    if let Some(zone) = opt_nonempty_str(&payload, "zone") {
        v.zone = zone;
    }
    if let Some(tag) = opt_u32_val(&payload, "tag") {
        v.tag = Some(tag);
    }
    if payload.contains_key("vlanaware") {
        v.vlanaware = u8::from(is_truthy_val(payload.get("vlanaware")));
    }
    if payload.contains_key("alias") {
        v.alias = opt_nonempty_str(&payload, "alias");
    }
    if v.state == "ok" {
        v.state = "changed".into();
    }
    let out = sdn_vnet_to_json(v);
    sdn.has_pending = true;
    pve_ok(out)
}

async fn handle_sdn_vnet_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(vnet): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(v) = sdn.vnets.iter_mut().find(|v| v.vnet == vnet) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN vnet not found");
    };
    if v.state == "new" {
        sdn.vnets.retain(|x| x.vnet != vnet);
        sdn.subnets.retain(|s| s.vnet != vnet);
    } else {
        v.state = "deleted".into();
        for s in &mut sdn.subnets {
            if s.vnet == vnet {
                s.state = "deleted".into();
            }
        }
        sdn.has_pending = true;
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_sdn_subnets_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(vnet): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let sdn = ns.shared.sdn.read().unwrap();
    let items: Vec<serde_json::Value> = sdn
        .subnets
        .iter()
        .filter(|s| s.vnet == vnet)
        .map(sdn_subnet_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_sdn_subnet_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(vnet): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(cidr) =
        opt_nonempty_str(&payload, "subnet").or_else(|| opt_nonempty_str(&payload, "cidr"))
    else {
        return pve_error(StatusCode::BAD_REQUEST, "subnet CIDR is required");
    };
    if !validate_mock_cidr(&cidr) {
        return pve_error(StatusCode::BAD_REQUEST, "invalid subnet CIDR");
    }
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(zone) = sdn
        .vnets
        .iter()
        .find(|v| v.vnet == vnet && v.state != "deleted")
        .map(|v| v.zone.clone())
    else {
        return pve_error(StatusCode::NOT_FOUND, "SDN vnet not found");
    };
    let subnet_id = format!("{zone}-{}", cidr.replace('/', "-"));
    if sdn.subnets.iter().any(|s| {
        (s.subnet == subnet_id || (s.vnet == vnet && s.cidr == cidr)) && s.state != "deleted"
    }) {
        return pve_error(StatusCode::BAD_REQUEST, "SDN subnet already exists");
    }
    let item = MockSdnSubnet {
        subnet: subnet_id.clone(),
        cidr,
        vnet,
        zone,
        gateway: opt_nonempty_str(&payload, "gateway"),
        snat: u8::from(is_truthy_val(payload.get("snat"))),
        dhcp_range: opt_nonempty_str(&payload, "dhcp-range"),
        dnszoneprefix: opt_nonempty_str(&payload, "dnszoneprefix"),
        state: "new".into(),
    };
    sdn.subnets.retain(|s| s.subnet != subnet_id);
    sdn.subnets.push(item.clone());
    sdn.has_pending = true;
    pve_ok(sdn_subnet_to_json(&item))
}

async fn handle_sdn_subnet_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((vnet, subnet_raw)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&subnet_raw)
        .decode_utf8_lossy()
        .to_string();
    let payload = parse_pve_payload(&body);
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(s) = sdn
        .subnets
        .iter_mut()
        .find(|s| s.vnet == vnet && (s.subnet == decoded || s.cidr == decoded))
    else {
        return pve_error(StatusCode::NOT_FOUND, "SDN subnet not found");
    };
    if payload.contains_key("gateway") {
        s.gateway = opt_nonempty_str(&payload, "gateway");
    }
    if payload.contains_key("snat") {
        s.snat = u8::from(is_truthy_val(payload.get("snat")));
    }
    if payload.contains_key("dhcp-range") {
        s.dhcp_range = opt_nonempty_str(&payload, "dhcp-range");
    }
    if payload.contains_key("dnszoneprefix") {
        s.dnszoneprefix = opt_nonempty_str(&payload, "dnszoneprefix");
    }
    if s.state == "ok" {
        s.state = "changed".into();
    }
    let out = sdn_subnet_to_json(s);
    sdn.has_pending = true;
    pve_ok(out)
}

async fn handle_sdn_subnet_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((vnet, subnet_raw)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&subnet_raw)
        .decode_utf8_lossy()
        .to_string();
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(pos) = sdn
        .subnets
        .iter()
        .position(|s| s.vnet == vnet && (s.subnet == decoded || s.cidr == decoded))
    else {
        return pve_error(StatusCode::NOT_FOUND, "SDN subnet not found");
    };
    if sdn.subnets[pos].state == "new" {
        sdn.subnets.remove(pos);
    } else {
        sdn.subnets[pos].state = "deleted".into();
        sdn.has_pending = true;
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_sdn_controllers_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .sdn
        .read()
        .unwrap()
        .controllers
        .iter()
        .map(sdn_controller_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_sdn_controller_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(controller) = opt_nonempty_str(&payload, "controller") else {
        return pve_error(StatusCode::BAD_REQUEST, "controller ID is required");
    };
    let Some(controller_type) = opt_nonempty_str(&payload, "type") else {
        return pve_error(StatusCode::BAD_REQUEST, "controller type is required");
    };
    let item = MockSdnController {
        controller: controller.clone(),
        controller_type,
        asn: opt_u32_val(&payload, "asn"),
        peers: opt_nonempty_str(&payload, "peers"),
        node: opt_nonempty_str(&payload, "node"),
        ebgp: u8::from(is_truthy_val(payload.get("ebgp"))),
        state: "new".into(),
    };
    let mut sdn = ns.shared.sdn.write().unwrap();
    if sdn
        .controllers
        .iter()
        .any(|c| c.controller == controller && c.state != "deleted")
    {
        return pve_error(StatusCode::BAD_REQUEST, "SDN controller already exists");
    }
    sdn.controllers.retain(|c| c.controller != controller);
    sdn.controllers.push(item.clone());
    sdn.has_pending = true;
    pve_ok(sdn_controller_to_json(&item))
}

async fn handle_sdn_controller_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(controller): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(c) = sdn
        .controllers
        .iter_mut()
        .find(|c| c.controller == controller)
    else {
        return pve_error(StatusCode::NOT_FOUND, "SDN controller not found");
    };
    if let Some(asn) = opt_u32_val(&payload, "asn") {
        c.asn = Some(asn);
    }
    if payload.contains_key("peers") {
        c.peers = opt_nonempty_str(&payload, "peers");
    }
    if payload.contains_key("node") {
        c.node = opt_nonempty_str(&payload, "node");
    }
    if payload.contains_key("ebgp") {
        c.ebgp = u8::from(is_truthy_val(payload.get("ebgp")));
    }
    if c.state == "ok" {
        c.state = "changed".into();
    }
    let out = sdn_controller_to_json(c);
    sdn.has_pending = true;
    pve_ok(out)
}

async fn handle_sdn_controller_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(controller): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(c) = sdn
        .controllers
        .iter_mut()
        .find(|c| c.controller == controller)
    else {
        return pve_error(StatusCode::NOT_FOUND, "SDN controller not found");
    };
    if c.state == "new" {
        sdn.controllers.retain(|x| x.controller != controller);
    } else {
        c.state = "deleted".into();
        sdn.has_pending = true;
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_sdn_ipams_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .sdn
        .read()
        .unwrap()
        .ipams
        .iter()
        .map(sdn_ipam_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_sdn_ipam_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(ipam) = opt_nonempty_str(&payload, "ipam") else {
        return pve_error(StatusCode::BAD_REQUEST, "ipam ID is required");
    };
    let item = MockSdnIpam {
        ipam: ipam.clone(),
        ipam_type: opt_nonempty_str(&payload, "type").unwrap_or_else(|| "pve".into()),
        url: opt_nonempty_str(&payload, "url"),
        section: opt_u32_val(&payload, "section"),
        state: "new".into(),
    };
    let mut sdn = ns.shared.sdn.write().unwrap();
    if sdn
        .ipams
        .iter()
        .any(|i| i.ipam == ipam && i.state != "deleted")
    {
        return pve_error(StatusCode::BAD_REQUEST, "SDN IPAM already exists");
    }
    sdn.ipams.push(item.clone());
    sdn.has_pending = true;
    pve_ok(sdn_ipam_to_json(&item))
}

async fn handle_sdn_ipam_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(ipam): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(i) = sdn.ipams.iter_mut().find(|i| i.ipam == ipam) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN IPAM not found");
    };
    if payload.contains_key("url") {
        i.url = opt_nonempty_str(&payload, "url");
    }
    if let Some(sec) = opt_u32_val(&payload, "section") {
        i.section = Some(sec);
    }
    if i.state == "ok" {
        i.state = "changed".into();
    }
    let out = sdn_ipam_to_json(i);
    sdn.has_pending = true;
    pve_ok(out)
}

async fn handle_sdn_ipam_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(ipam): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if ipam == "pve" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot delete built-in 'pve' IPAM plugin",
        );
    }
    let mut sdn = ns.shared.sdn.write().unwrap();
    let Some(i) = sdn.ipams.iter_mut().find(|i| i.ipam == ipam) else {
        return pve_error(StatusCode::NOT_FOUND, "SDN IPAM not found");
    };
    if i.state == "new" {
        sdn.ipams.retain(|x| x.ipam != ipam);
    } else {
        i.state = "deleted".into();
        sdn.has_pending = true;
    }
    pve_ok(serde_json::Value::Null)
}

// --- Firewall (Cluster, Node, Guest) ---

fn fw_options_to_json(opts: &MockFirewallOptions) -> serde_json::Value {
    let digest = sha1_hex(&serde_json::to_string(opts).unwrap_or_default());
    let mut map = serde_json::Map::new();
    map.insert("enable".into(), serde_json::json!(opts.enable));
    map.insert("ebtables".into(), serde_json::json!(opts.ebtables));
    map.insert("policy_in".into(), serde_json::json!(opts.policy_in));
    map.insert("policy_out".into(), serde_json::json!(opts.policy_out));
    map.insert(
        "policy_forward".into(),
        serde_json::json!(opts.policy_forward),
    );
    if let Some(ref rl) = opts.log_ratelimit {
        map.insert("log_ratelimit".into(), serde_json::json!(rl));
    }
    map.insert("digest".into(), serde_json::json!(digest));
    serde_json::Value::Object(map)
}

fn apply_fw_options_patch(
    opts: &mut MockFirewallOptions,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), Response> {
    if let Some(provided) = opt_nonempty_str(payload, "digest") {
        let current = sha1_hex(&serde_json::to_string(opts).unwrap_or_default());
        if provided != current {
            return Err(pve_error(
                StatusCode::CONFLICT,
                "firewall options digest mismatch",
            ));
        }
    }
    if payload.contains_key("enable") {
        opts.enable = u8::from(is_truthy_val(payload.get("enable")));
    }
    if payload.contains_key("ebtables") {
        opts.ebtables = u8::from(is_truthy_val(payload.get("ebtables")));
    }
    if let Some(v) = opt_nonempty_str(payload, "policy_in") {
        opts.policy_in = v.to_ascii_uppercase();
    }
    if let Some(v) = opt_nonempty_str(payload, "policy_out") {
        opts.policy_out = v.to_ascii_uppercase();
    }
    if let Some(v) = opt_nonempty_str(payload, "policy_forward") {
        opts.policy_forward = v.to_ascii_uppercase();
    }
    if payload.contains_key("log_ratelimit") {
        opts.log_ratelimit = opt_nonempty_str(payload, "log_ratelimit");
    }
    Ok(())
}

fn fw_rule_to_json(pos: usize, rule: &MockFirewallRule) -> serde_json::Value {
    let digest = sha1_hex(&format!(
        "{pos}:{}",
        serde_json::to_string(rule).unwrap_or_default()
    ));
    let mut map = serde_json::Map::new();
    map.insert("pos".into(), serde_json::json!(pos));
    map.insert("enable".into(), serde_json::json!(rule.enable));
    map.insert("type".into(), serde_json::json!(rule.rule_type));
    map.insert("action".into(), serde_json::json!(rule.action));
    map.insert("digest".into(), serde_json::json!(digest));
    if let Some(ref v) = rule.source {
        map.insert("source".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.dest {
        map.insert("dest".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.proto {
        map.insert("proto".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.dport {
        map.insert("dport".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.sport {
        map.insert("sport".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.iface {
        map.insert("iface".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.macro_name {
        map.insert("macro".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.log {
        map.insert("log".into(), serde_json::json!(v));
    }
    if let Some(ref v) = rule.comment {
        map.insert("comment".into(), serde_json::json!(v));
    }
    serde_json::Value::Object(map)
}

fn parse_fw_rule_create(
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Result<(MockFirewallRule, Option<usize>), Response> {
    let Some(rule_type) = opt_nonempty_str(payload, "type").map(|s| s.to_ascii_lowercase()) else {
        return Err(pve_error(
            StatusCode::BAD_REQUEST,
            "rule type (in|out|group|forward) is required",
        ));
    };
    let Some(action) = opt_nonempty_str(payload, "action") else {
        return Err(pve_error(
            StatusCode::BAD_REQUEST,
            "rule action is required",
        ));
    };
    let pos = opt_u32_val(payload, "pos").map(|v| v as usize);
    let rule = MockFirewallRule {
        enable: payload
            .get("enable")
            .map(|v| u8::from(is_truthy_val(Some(v))))
            .unwrap_or(1),
        rule_type,
        action,
        source: opt_nonempty_str(payload, "source"),
        dest: opt_nonempty_str(payload, "dest"),
        proto: opt_nonempty_str(payload, "proto"),
        dport: opt_nonempty_str(payload, "dport"),
        sport: opt_nonempty_str(payload, "sport"),
        iface: opt_nonempty_str(payload, "iface"),
        macro_name: opt_nonempty_str(payload, "macro"),
        log: opt_nonempty_str(payload, "log"),
        comment: opt_nonempty_str(payload, "comment"),
    };
    Ok((rule, pos))
}

fn apply_fw_rule_update(
    rules: &mut Vec<MockFirewallRule>,
    pos: usize,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Value, Response> {
    if pos >= rules.len() {
        return Err(pve_error(StatusCode::NOT_FOUND, "firewall rule not found"));
    }
    if let Some(d) = opt_nonempty_str(payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(&rules[pos]).unwrap_or_default());
        if d != cur {
            return Err(pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            ));
        }
    }
    let rule = &mut rules[pos];
    if payload.contains_key("enable") {
        rule.enable = u8::from(is_truthy_val(payload.get("enable")));
    }
    if let Some(v) = opt_nonempty_str(payload, "type") {
        rule.rule_type = v.to_ascii_lowercase();
    }
    if let Some(v) = opt_nonempty_str(payload, "action") {
        rule.action = v;
    }
    if payload.contains_key("source") {
        rule.source = opt_nonempty_str(payload, "source");
    }
    if payload.contains_key("dest") {
        rule.dest = opt_nonempty_str(payload, "dest");
    }
    if payload.contains_key("proto") {
        rule.proto = opt_nonempty_str(payload, "proto");
    }
    if payload.contains_key("dport") {
        rule.dport = opt_nonempty_str(payload, "dport");
    }
    if payload.contains_key("sport") {
        rule.sport = opt_nonempty_str(payload, "sport");
    }
    if payload.contains_key("iface") {
        rule.iface = opt_nonempty_str(payload, "iface");
    }
    if payload.contains_key("macro") {
        rule.macro_name = opt_nonempty_str(payload, "macro");
    }
    if payload.contains_key("log") {
        rule.log = opt_nonempty_str(payload, "log");
    }
    if payload.contains_key("comment") {
        rule.comment = opt_nonempty_str(payload, "comment");
    }
    let mut final_pos = pos;
    if let Some(moveto) = opt_u32_val(payload, "moveto") {
        let item = rules.remove(pos);
        final_pos = (moveto as usize).min(rules.len());
        rules.insert(final_pos, item);
    }
    Ok(fw_rule_to_json(final_pos, &rules[final_pos]))
}

async fn handle_cluster_fw_options_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    pve_ok(fw_options_to_json(&fw.cluster_options))
}

async fn handle_cluster_fw_options_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    if let Err(resp) = apply_fw_options_patch(&mut fw.cluster_options, &payload) {
        return resp;
    }
    pve_ok(fw_options_to_json(&fw.cluster_options))
}

async fn handle_cluster_fw_rules_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let items: Vec<serde_json::Value> = fw
        .cluster_rules
        .iter()
        .enumerate()
        .map(|(i, r)| fw_rule_to_json(i, r))
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_fw_rule_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(pos): Path<usize>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let Some(r) = fw.cluster_rules.get(pos) else {
        return pve_error(StatusCode::NOT_FOUND, "firewall rule not found");
    };
    pve_ok(fw_rule_to_json(pos, r))
}

async fn handle_cluster_fw_rule_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let (rule, pos) = match parse_fw_rule_create(&payload) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut fw = ns.shared.firewall.write().unwrap();
    let insert_at = pos.unwrap_or(0).min(fw.cluster_rules.len());
    fw.cluster_rules.insert(insert_at, rule);
    pve_ok(fw_rule_to_json(insert_at, &fw.cluster_rules[insert_at]))
}

async fn handle_cluster_fw_rule_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(pos): Path<usize>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    match apply_fw_rule_update(&mut fw.cluster_rules, pos, &payload) {
        Ok(v) => pve_ok(v),
        Err(resp) => resp,
    }
}

async fn handle_cluster_fw_rule_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(pos): Path<usize>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut fw = ns.shared.firewall.write().unwrap();
    if pos >= fw.cluster_rules.len() {
        return pve_error(StatusCode::NOT_FOUND, "firewall rule not found");
    }
    fw.cluster_rules.remove(pos);
    pve_ok(serde_json::Value::Null)
}

async fn handle_cluster_fw_groups_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let items: Vec<serde_json::Value> = fw
        .groups
        .iter()
        .map(|g| {
            serde_json::json!({
                "group": g.group,
                "comment": g.comment,
                "rule_count": g.rules.len(),
                "digest": sha1_hex(&serde_json::to_string(g).unwrap_or_default())
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_fw_group_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(group) = opt_nonempty_str(&payload, "group") else {
        return pve_error(StatusCode::BAD_REQUEST, "security group name is required");
    };
    let mut fw = ns.shared.firewall.write().unwrap();
    if fw.groups.iter().any(|g| g.group == group) {
        return pve_error(StatusCode::BAD_REQUEST, "security group already exists");
    }
    let item = MockFirewallGroup {
        group: group.clone(),
        comment: opt_nonempty_str(&payload, "comment"),
        rules: Vec::new(),
    };
    fw.groups.push(item.clone());
    pve_ok(serde_json::json!({
        "group": item.group,
        "comment": item.comment,
        "rule_count": 0
    }))
}

async fn handle_cluster_fw_group_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(group): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(g) = fw.groups.iter_mut().find(|g| g.group == group) else {
        return pve_error(StatusCode::NOT_FOUND, "security group not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(g).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if payload.contains_key("comment") {
        g.comment = opt_nonempty_str(&payload, "comment");
    }
    pve_ok(serde_json::json!({
        "group": g.group,
        "comment": g.comment,
        "rule_count": g.rules.len()
    }))
}

async fn handle_cluster_fw_group_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(group): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut fw = ns.shared.firewall.write().unwrap();
    let before = fw.groups.len();
    fw.groups.retain(|g| g.group != group);
    if fw.groups.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "security group not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_cluster_fw_group_rules_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(group): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let Some(g) = fw.groups.iter().find(|g| g.group == group) else {
        return pve_error(StatusCode::NOT_FOUND, "security group not found");
    };
    let items: Vec<serde_json::Value> = g
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| fw_rule_to_json(i, r))
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_fw_group_rule_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(group): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let (rule, pos) = match parse_fw_rule_create(&payload) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(g) = fw.groups.iter_mut().find(|g| g.group == group) else {
        return pve_error(StatusCode::NOT_FOUND, "security group not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(g).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    let insert_at = pos.unwrap_or(0).min(g.rules.len());
    g.rules.insert(insert_at, rule);
    pve_ok(fw_rule_to_json(insert_at, &g.rules[insert_at]))
}

async fn handle_cluster_fw_group_rule_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((group, pos)): Path<(String, usize)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(g) = fw.groups.iter_mut().find(|g| g.group == group) else {
        return pve_error(StatusCode::NOT_FOUND, "security group not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(g).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    match apply_fw_rule_update(&mut g.rules, pos, &payload) {
        Ok(v) => pve_ok(v),
        Err(resp) => resp,
    }
}

async fn handle_cluster_fw_group_rule_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((group, pos)): Path<(String, usize)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(g) = fw.groups.iter_mut().find(|g| g.group == group) else {
        return pve_error(StatusCode::NOT_FOUND, "security group not found");
    };
    if let Some(d) = query
        .get("digest")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let cur = sha1_hex(&serde_json::to_string(g).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if pos >= g.rules.len() {
        return pve_error(StatusCode::NOT_FOUND, "security group rule not found");
    }
    g.rules.remove(pos);
    pve_ok(serde_json::Value::Null)
}

async fn handle_cluster_fw_aliases_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let items: Vec<serde_json::Value> = fw
        .aliases
        .iter()
        .map(|a| {
            serde_json::json!({
                "name": a.name,
                "cidr": a.cidr,
                "comment": a.comment,
                "digest": sha1_hex(&serde_json::to_string(a).unwrap_or_default())
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_fw_alias_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "alias name is required");
    };
    let Some(cidr) = opt_nonempty_str(&payload, "cidr") else {
        return pve_error(StatusCode::BAD_REQUEST, "alias IP/CIDR is required");
    };
    let mut fw = ns.shared.firewall.write().unwrap();
    if fw.aliases.iter().any(|a| a.name == name) {
        return pve_error(StatusCode::BAD_REQUEST, "firewall alias already exists");
    }
    let item = MockFirewallAlias {
        name,
        cidr,
        comment: opt_nonempty_str(&payload, "comment"),
    };
    fw.aliases.push(item.clone());
    pve_ok(serde_json::json!({
        "name": item.name,
        "cidr": item.cidr,
        "comment": item.comment
    }))
}

async fn handle_cluster_fw_alias_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(a) = fw.aliases.iter_mut().find(|a| a.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "firewall alias not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(a).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if let Some(cidr) = opt_nonempty_str(&payload, "cidr") {
        a.cidr = cidr;
    }
    if payload.contains_key("comment") {
        a.comment = opt_nonempty_str(&payload, "comment");
    }
    pve_ok(serde_json::json!({
        "name": a.name,
        "cidr": a.cidr,
        "comment": a.comment
    }))
}

async fn handle_cluster_fw_alias_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut fw = ns.shared.firewall.write().unwrap();
    let before = fw.aliases.len();
    fw.aliases.retain(|a| a.name != name);
    if fw.aliases.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "firewall alias not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_cluster_fw_ipsets_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let items: Vec<serde_json::Value> = fw
        .ipsets
        .iter()
        .map(|s| {
            serde_json::json!({
                "name": s.name,
                "comment": s.comment,
                "entry_count": s.entries.len(),
                "digest": sha1_hex(&serde_json::to_string(s).unwrap_or_default())
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_fw_ipset_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "IPSet name is required");
    };
    let mut fw = ns.shared.firewall.write().unwrap();
    if fw.ipsets.iter().any(|s| s.name == name) {
        return pve_error(StatusCode::BAD_REQUEST, "IPSet already exists");
    }
    let item = MockFirewallIpset {
        name,
        comment: opt_nonempty_str(&payload, "comment"),
        entries: Vec::new(),
    };
    fw.ipsets.push(item.clone());
    pve_ok(serde_json::json!({
        "name": item.name,
        "comment": item.comment,
        "entry_count": 0
    }))
}

async fn handle_cluster_fw_ipset_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut fw = ns.shared.firewall.write().unwrap();
    let before = fw.ipsets.len();
    fw.ipsets.retain(|s| s.name != name);
    if fw.ipsets.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "IPSet not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_cluster_fw_ipset_entries_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let Some(ipset) = fw.ipsets.iter().find(|s| s.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "IPSet not found");
    };
    let items: Vec<serde_json::Value> = ipset
        .entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "cidr": e.cidr,
                "nomatch": e.nomatch,
                "comment": e.comment,
                "digest": sha1_hex(&serde_json::to_string(e).unwrap_or_default())
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_fw_ipset_entry_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(cidr) = opt_nonempty_str(&payload, "cidr") else {
        return pve_error(StatusCode::BAD_REQUEST, "IP/CIDR entry is required");
    };
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(ipset) = fw.ipsets.iter_mut().find(|s| s.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "IPSet not found");
    };
    if ipset.entries.iter().any(|e| e.cidr == cidr) {
        return pve_error(StatusCode::BAD_REQUEST, "CIDR already exists in IPSet");
    }
    let entry = MockFirewallIpsetEntry {
        cidr,
        nomatch: u8::from(is_truthy_val(payload.get("nomatch"))),
        comment: opt_nonempty_str(&payload, "comment"),
    };
    ipset.entries.push(entry.clone());
    pve_ok(serde_json::json!({
        "cidr": entry.cidr,
        "nomatch": entry.nomatch,
        "comment": entry.comment
    }))
}

async fn handle_cluster_fw_ipset_entry_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((name, raw_cidr)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&raw_cidr)
        .decode_utf8_lossy()
        .to_string();
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(ipset) = fw.ipsets.iter_mut().find(|s| s.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "IPSet not found");
    };
    let Some(entry) = ipset.entries.iter_mut().find(|e| e.cidr == decoded) else {
        return pve_error(StatusCode::NOT_FOUND, "IPSet entry not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(entry).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if payload.contains_key("nomatch") {
        entry.nomatch = u8::from(is_truthy_val(payload.get("nomatch")));
    }
    if payload.contains_key("comment") {
        entry.comment = opt_nonempty_str(&payload, "comment");
    }
    pve_ok(serde_json::json!({
        "cidr": entry.cidr,
        "nomatch": entry.nomatch,
        "comment": entry.comment
    }))
}

async fn handle_cluster_fw_ipset_entry_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((name, raw_cidr)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&raw_cidr)
        .decode_utf8_lossy()
        .to_string();
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(ipset) = fw.ipsets.iter_mut().find(|s| s.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "IPSet not found");
    };
    let before = ipset.entries.len();
    ipset.entries.retain(|e| e.cidr != decoded);
    if ipset.entries.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "IPSet entry not found");
    }
    pve_ok(serde_json::Value::Null)
}

fn default_scoped_fw(enable: u8) -> MockScopedFirewall {
    MockScopedFirewall {
        options: MockFirewallOptions {
            enable,
            ebtables: 1,
            policy_in: "DROP".into(),
            policy_out: "ACCEPT".into(),
            policy_forward: "ACCEPT".into(),
            log_ratelimit: None,
        },
        rules: Vec::new(),
    }
}

async fn handle_node_fw_options_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let opts = fw
        .node_firewalls
        .get(&node)
        .map(|s| &s.options)
        .cloned()
        .unwrap_or_else(|| default_scoped_fw(0).options);
    pve_ok(fw_options_to_json(&opts))
}

async fn handle_node_fw_options_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    let scoped = fw
        .node_firewalls
        .entry(node)
        .or_insert_with(|| default_scoped_fw(0));
    if let Err(resp) = apply_fw_options_patch(&mut scoped.options, &payload) {
        return resp;
    }
    pve_ok(fw_options_to_json(&scoped.options))
}

async fn handle_node_fw_rules_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let fw = ns.shared.firewall.read().unwrap();
    let items: Vec<serde_json::Value> = fw
        .node_firewalls
        .get(&node)
        .map(|s| {
            s.rules
                .iter()
                .enumerate()
                .map(|(i, r)| fw_rule_to_json(i, r))
                .collect()
        })
        .unwrap_or_default();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_node_fw_rule_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(node): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let (rule, pos) = match parse_fw_rule_create(&payload) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut fw = ns.shared.firewall.write().unwrap();
    let scoped = fw
        .node_firewalls
        .entry(node)
        .or_insert_with(|| default_scoped_fw(0));
    let insert_at = pos.unwrap_or(0).min(scoped.rules.len());
    scoped.rules.insert(insert_at, rule);
    pve_ok(fw_rule_to_json(insert_at, &scoped.rules[insert_at]))
}

async fn handle_node_fw_rule_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, pos)): Path<(String, usize)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut fw = ns.shared.firewall.write().unwrap();
    let scoped = fw
        .node_firewalls
        .entry(node)
        .or_insert_with(|| default_scoped_fw(0));
    match apply_fw_rule_update(&mut scoped.rules, pos, &payload) {
        Ok(v) => pve_ok(v),
        Err(resp) => resp,
    }
}

async fn handle_node_fw_rule_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, pos)): Path<(String, usize)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(scoped) = fw.node_firewalls.get_mut(&node) else {
        return pve_error(StatusCode::NOT_FOUND, "firewall rule not found");
    };
    if pos >= scoped.rules.len() {
        return pve_error(StatusCode::NOT_FOUND, "firewall rule not found");
    }
    scoped.rules.remove(pos);
    pve_ok(serde_json::Value::Null)
}

fn guest_fw_key(guest_type: &str, vmid: u32) -> String {
    format!("{guest_type}/{vmid}")
}

fn handle_guest_fw_options_get(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let key = guest_fw_key(guest_type, vmid);
    let fw = ns.shared.firewall.read().unwrap();
    let opts = fw
        .guest_firewalls
        .get(&key)
        .map(|s| &s.options)
        .cloned()
        .unwrap_or_else(|| default_scoped_fw(0).options);
    pve_ok(fw_options_to_json(&opts))
}

fn handle_guest_fw_options_put(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let key = guest_fw_key(guest_type, vmid);
    let mut fw = ns.shared.firewall.write().unwrap();
    let scoped = fw
        .guest_firewalls
        .entry(key)
        .or_insert_with(|| default_scoped_fw(0));
    if let Err(resp) = apply_fw_options_patch(&mut scoped.options, &payload) {
        return resp;
    }
    pve_ok(fw_options_to_json(&scoped.options))
}

fn handle_guest_fw_rules_list(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    guest_type: &str,
    vmid: u32,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let key = guest_fw_key(guest_type, vmid);
    let fw = ns.shared.firewall.read().unwrap();
    let items: Vec<serde_json::Value> = fw
        .guest_firewalls
        .get(&key)
        .map(|s| {
            s.rules
                .iter()
                .enumerate()
                .map(|(i, r)| fw_rule_to_json(i, r))
                .collect()
        })
        .unwrap_or_default();
    pve_ok(serde_json::Value::Array(items))
}

fn handle_guest_fw_rule_create(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let (rule, pos) = match parse_fw_rule_create(&payload) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let key = guest_fw_key(guest_type, vmid);
    let mut fw = ns.shared.firewall.write().unwrap();
    let scoped = fw
        .guest_firewalls
        .entry(key)
        .or_insert_with(|| default_scoped_fw(0));
    let insert_at = pos.unwrap_or(0).min(scoped.rules.len());
    scoped.rules.insert(insert_at, rule);
    pve_ok(fw_rule_to_json(insert_at, &scoped.rules[insert_at]))
}

fn handle_guest_fw_rule_update(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    guest_type: &str,
    vmid: u32,
    pos: usize,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let key = guest_fw_key(guest_type, vmid);
    let mut fw = ns.shared.firewall.write().unwrap();
    let scoped = fw
        .guest_firewalls
        .entry(key)
        .or_insert_with(|| default_scoped_fw(0));
    match apply_fw_rule_update(&mut scoped.rules, pos, &payload) {
        Ok(v) => pve_ok(v),
        Err(resp) => resp,
    }
}

fn handle_guest_fw_rule_delete(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    guest_type: &str,
    vmid: u32,
    pos: usize,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let key = guest_fw_key(guest_type, vmid);
    let mut fw = ns.shared.firewall.write().unwrap();
    let Some(scoped) = fw.guest_firewalls.get_mut(&key) else {
        return pve_error(StatusCode::NOT_FOUND, "firewall rule not found");
    };
    if pos >= scoped.rules.len() {
        return pve_error(StatusCode::NOT_FOUND, "firewall rule not found");
    }
    scoped.rules.remove(pos);
    pve_ok(serde_json::Value::Null)
}

async fn handle_qemu_fw_options_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_fw_options_get(ns, headers, method, "qemu", vmid)
}

async fn handle_qemu_fw_options_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_fw_options_put(ns, headers, method, "qemu", vmid, body)
}

async fn handle_qemu_fw_rules_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_fw_rules_list(ns, headers, method, "qemu", vmid)
}

async fn handle_qemu_fw_rule_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_fw_rule_create(ns, headers, method, "qemu", vmid, body)
}

async fn handle_qemu_fw_rule_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid, pos)): Path<(String, u32, usize)>,
    body: Bytes,
) -> Response {
    handle_guest_fw_rule_update(ns, headers, method, "qemu", vmid, pos, body)
}

async fn handle_qemu_fw_rule_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid, pos)): Path<(String, u32, usize)>,
) -> Response {
    handle_guest_fw_rule_delete(ns, headers, method, "qemu", vmid, pos)
}

async fn handle_lxc_fw_options_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_fw_options_get(ns, headers, method, "lxc", vmid)
}

async fn handle_lxc_fw_options_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_fw_options_put(ns, headers, method, "lxc", vmid, body)
}

async fn handle_lxc_fw_rules_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
) -> Response {
    handle_guest_fw_rules_list(ns, headers, method, "lxc", vmid)
}

async fn handle_lxc_fw_rule_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_fw_rule_create(ns, headers, method, "lxc", vmid, body)
}

async fn handle_lxc_fw_rule_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid, pos)): Path<(String, u32, usize)>,
    body: Bytes,
) -> Response {
    handle_guest_fw_rule_update(ns, headers, method, "lxc", vmid, pos, body)
}

async fn handle_lxc_fw_rule_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((_node, vmid, pos)): Path<(String, u32, usize)>,
) -> Response {
    handle_guest_fw_rule_delete(ns, headers, method, "lxc", vmid, pos)
}

// --- RBAC: Users, API Tokens, Groups, Pools, Roles, ACLs, Realms, 2FA ---

fn user_to_json(u: &MockUser, has_tfa: bool) -> serde_json::Value {
    serde_json::json!({
        "userid": u.userid,
        "realm-type": u.realm,
        "enable": u.enable,
        "expire": u.expire,
        "firstname": u.firstname,
        "lastname": u.lastname,
        "email": u.email,
        "comment": u.comment,
        "groups": u.groups.join(","),
        "keys": if has_tfa { "x!oath" } else { "" },
        "tfa-locked-until": null
    })
}

async fn handle_user_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(userid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let users = ns.shared.users.read().unwrap();
    let Some(u) = users.get(&decoded) else {
        return pve_error(StatusCode::NOT_FOUND, "user not found");
    };
    let has_tfa = u.tfa_code.is_some()
        || ns
            .shared
            .tfa_entries
            .read()
            .unwrap()
            .iter()
            .any(|e| e.userid == u.userid && e.enable == 1);
    pve_ok(user_to_json(u, has_tfa))
}

async fn handle_user_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(userid) = opt_nonempty_str(&payload, "userid") else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "userid (<name>@<realm>) is required",
        );
    };
    let Some((_name, realm)) = userid.split_once('@') else {
        return pve_error(StatusCode::BAD_REQUEST, "userid must include @<realm>");
    };
    if !ns
        .shared
        .realms
        .read()
        .unwrap()
        .iter()
        .any(|r| r.realm == realm)
    {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "authentication realm does not exist",
        );
    }
    let groups: Vec<String> = opt_nonempty_str(&payload, "groups")
        .map(|s| {
            s.split([',', ';'])
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let user = MockUser {
        userid: userid.clone(),
        password: opt_nonempty_str(&payload, "password").unwrap_or_default(),
        realm: realm.to_string(),
        enable: payload
            .get("enable")
            .map(|v| u8::from(is_truthy_val(Some(v))))
            .unwrap_or(1),
        expire: val_as_u64(payload.get("expire")).unwrap_or(0),
        firstname: opt_nonempty_str(&payload, "firstname").unwrap_or_default(),
        lastname: opt_nonempty_str(&payload, "lastname").unwrap_or_default(),
        email: opt_nonempty_str(&payload, "email").unwrap_or_default(),
        comment: opt_nonempty_str(&payload, "comment").unwrap_or_default(),
        groups: groups.clone(),
        tfa_code: None,
        recovery_code: None,
    };
    {
        let mut users = ns.shared.users.write().unwrap();
        if users.contains_key(&userid) {
            return pve_error(StatusCode::BAD_REQUEST, "user already exists");
        }
        users.insert(userid.clone(), user.clone());
    }
    sync_user_groups(&ns.shared, &userid, &groups);
    pve_ok(user_to_json(&user, false))
}

async fn handle_user_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(userid): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let payload = parse_pve_payload(&body);
    let (updated, groups_changed) = {
        let mut users = ns.shared.users.write().unwrap();
        let Some(u) = users.get_mut(&decoded) else {
            return pve_error(StatusCode::NOT_FOUND, "user not found");
        };
        if payload.contains_key("enable") {
            u.enable = u8::from(is_truthy_val(payload.get("enable")));
        }
        if let Some(exp) = val_as_u64(payload.get("expire")) {
            u.expire = exp;
        }
        if payload.contains_key("firstname") {
            u.firstname = opt_nonempty_str(&payload, "firstname").unwrap_or_default();
        }
        if payload.contains_key("lastname") {
            u.lastname = opt_nonempty_str(&payload, "lastname").unwrap_or_default();
        }
        if payload.contains_key("email") {
            u.email = opt_nonempty_str(&payload, "email").unwrap_or_default();
        }
        if payload.contains_key("comment") {
            u.comment = opt_nonempty_str(&payload, "comment").unwrap_or_default();
        }
        let mut g_changed = None;
        if payload.contains_key("groups") {
            let next_groups: Vec<String> = opt_nonempty_str(&payload, "groups")
                .map(|s| {
                    s.split([',', ';'])
                        .map(str::trim)
                        .filter(|g| !g.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            u.groups = next_groups.clone();
            g_changed = Some(next_groups);
        }
        (u.clone(), g_changed)
    };
    if let Some(next_groups) = groups_changed {
        sync_user_groups(&ns.shared, &decoded, &next_groups);
    }
    let has_tfa = updated.tfa_code.is_some();
    pve_ok(user_to_json(&updated, has_tfa))
}

async fn handle_user_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(userid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    if decoded == DEFAULT_MOCK_USER {
        return pve_error(StatusCode::BAD_REQUEST, "cannot delete built-in root@pam");
    }
    let removed = ns.shared.users.write().unwrap().remove(&decoded).is_some();
    if !removed {
        return pve_error(StatusCode::NOT_FOUND, "user not found");
    }
    // Revoke associated tokens & remove from groups/ACLs/TFA
    let mut metas = ns.shared.token_metas.write().unwrap();
    let mut auth_tokens = ns.shared.api_tokens.write().unwrap();
    metas.retain(|t| {
        if t.userid == decoded {
            auth_tokens.remove(&format!("{}!{}={}", t.userid, t.tokenid, t.secret));
            false
        } else {
            true
        }
    });
    for g in ns.shared.groups.write().unwrap().iter_mut() {
        g.users.retain(|u| u != &decoded);
    }
    ns.shared
        .tfa_entries
        .write()
        .unwrap()
        .retain(|e| e.userid != decoded);
    pve_ok(serde_json::Value::Null)
}

async fn handle_user_password_put(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(userid) = opt_nonempty_str(&payload, "userid") else {
        return pve_error(StatusCode::BAD_REQUEST, "userid is required");
    };
    let Some(password) = opt_nonempty_str(&payload, "password") else {
        return pve_error(StatusCode::BAD_REQUEST, "password is required");
    };
    let mut users = ns.shared.users.write().unwrap();
    let Some(u) = users.get_mut(&userid) else {
        return pve_error(StatusCode::NOT_FOUND, "user not found");
    };
    u.password = password;
    pve_ok(serde_json::Value::Null)
}

fn sync_user_groups(shared: &MockPveState, userid: &str, user_groups: &[String]) {
    let mut groups = shared.groups.write().unwrap();
    for g in groups.iter_mut() {
        let should_be_in = user_groups.iter().any(|ug| ug == &g.groupid);
        if should_be_in {
            if !g.users.iter().any(|u| u == userid) {
                g.users.push(userid.to_string());
            }
        } else {
            g.users.retain(|u| u != userid);
        }
    }
}

fn token_meta_to_json(t: &MockApiTokenMeta) -> serde_json::Value {
    // CRITICAL: NEVER expose `t.secret` here; secrets are only returned once on POST create.
    serde_json::json!({
        "tokenid": t.tokenid,
        "comment": t.comment,
        "expire": t.expire,
        "privsep": t.privsep
    })
}

async fn handle_user_tokens_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(userid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    if !ns.shared.users.read().unwrap().contains_key(&decoded) {
        return pve_error(StatusCode::NOT_FOUND, "user not found");
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .token_metas
        .read()
        .unwrap()
        .iter()
        .filter(|t| t.userid == decoded)
        .map(token_meta_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_user_token_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((userid, tokenid)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded_u = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let metas = ns.shared.token_metas.read().unwrap();
    let Some(t) = metas
        .iter()
        .find(|t| t.userid == decoded_u && t.tokenid == tokenid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "API token not found");
    };
    pve_ok(token_meta_to_json(t))
}

async fn handle_user_token_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((userid, tokenid)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded_u = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    if !ns.shared.users.read().unwrap().contains_key(&decoded_u) {
        return pve_error(StatusCode::NOT_FOUND, "user not found");
    }
    let payload = parse_pve_payload(&body);
    let secret = generate_uuid_v4();
    let meta = MockApiTokenMeta {
        userid: decoded_u.clone(),
        tokenid: tokenid.clone(),
        comment: opt_nonempty_str(&payload, "comment"),
        expire: val_as_u64(payload.get("expire")).unwrap_or(0),
        privsep: payload
            .get("privsep")
            .map(|v| u8::from(is_truthy_val(Some(v))))
            .unwrap_or(1),
        secret: secret.clone(),
    };
    {
        let mut metas = ns.shared.token_metas.write().unwrap();
        if metas
            .iter()
            .any(|t| t.userid == decoded_u && t.tokenid == tokenid)
        {
            return pve_error(StatusCode::BAD_REQUEST, "API token already exists");
        }
        metas.push(meta.clone());
    }
    let full_tokenid = format!("{decoded_u}!{tokenid}");
    ns.shared
        .api_tokens
        .write()
        .unwrap()
        .insert(format!("{full_tokenid}={secret}"), decoded_u);
    pve_ok(serde_json::json!({
        "full-tokenid": full_tokenid,
        "info": token_meta_to_json(&meta),
        "value": secret
    }))
}

async fn handle_user_token_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((userid, tokenid)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded_u = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let payload = parse_pve_payload(&body);
    let mut metas = ns.shared.token_metas.write().unwrap();
    let Some(t) = metas
        .iter_mut()
        .find(|t| t.userid == decoded_u && t.tokenid == tokenid)
    else {
        return pve_error(StatusCode::NOT_FOUND, "API token not found");
    };
    if payload.contains_key("comment") {
        t.comment = opt_nonempty_str(&payload, "comment");
    }
    if let Some(exp) = val_as_u64(payload.get("expire")) {
        t.expire = exp;
    }
    if payload.contains_key("privsep") {
        t.privsep = u8::from(is_truthy_val(payload.get("privsep")));
    }
    pve_ok(token_meta_to_json(t))
}

async fn handle_user_token_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((userid, tokenid)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded_u = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let removed_secret = {
        let mut metas = ns.shared.token_metas.write().unwrap();
        let Some(pos) = metas
            .iter()
            .position(|t| t.userid == decoded_u && t.tokenid == tokenid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "API token not found");
        };
        metas.remove(pos).secret
    };
    ns.shared
        .api_tokens
        .write()
        .unwrap()
        .remove(&format!("{decoded_u}!{tokenid}={removed_secret}"));
    pve_ok(serde_json::Value::Null)
}

async fn handle_groups_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .groups
        .read()
        .unwrap()
        .iter()
        .map(|g| {
            serde_json::json!({
                "groupid": g.groupid,
                "comment": g.comment,
                "users": g.users.join(",")
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_group_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(groupid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let groups = ns.shared.groups.read().unwrap();
    let Some(g) = groups.iter().find(|g| g.groupid == groupid) else {
        return pve_error(StatusCode::NOT_FOUND, "group not found");
    };
    pve_ok(serde_json::json!({
        "groupid": g.groupid,
        "comment": g.comment,
        "members": g.users
    }))
}

async fn handle_group_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(groupid) = opt_nonempty_str(&payload, "groupid") else {
        return pve_error(StatusCode::BAD_REQUEST, "groupid is required");
    };
    let mut groups = ns.shared.groups.write().unwrap();
    if groups.iter().any(|g| g.groupid == groupid) {
        return pve_error(StatusCode::BAD_REQUEST, "group already exists");
    }
    let item = MockGroup {
        groupid: groupid.clone(),
        comment: opt_nonempty_str(&payload, "comment").unwrap_or_default(),
        users: Vec::new(),
    };
    groups.push(item.clone());
    pve_ok(serde_json::json!({
        "groupid": item.groupid,
        "comment": item.comment,
        "users": ""
    }))
}

async fn handle_group_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(groupid): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut groups = ns.shared.groups.write().unwrap();
    let Some(g) = groups.iter_mut().find(|g| g.groupid == groupid) else {
        return pve_error(StatusCode::NOT_FOUND, "group not found");
    };
    if payload.contains_key("comment") {
        g.comment = opt_nonempty_str(&payload, "comment").unwrap_or_default();
    }
    pve_ok(serde_json::json!({
        "groupid": g.groupid,
        "comment": g.comment,
        "users": g.users.join(",")
    }))
}

async fn handle_group_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(groupid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut groups = ns.shared.groups.write().unwrap();
    let before = groups.len();
    groups.retain(|g| g.groupid != groupid);
    if groups.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "group not found");
    }
    for u in ns.shared.users.write().unwrap().values_mut() {
        u.groups.retain(|g| g != &groupid);
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_pool_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(poolid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let pools = ns.shared.pools.read().unwrap();
    let Some(p) = pools
        .iter()
        .find(|p| p.get("poolid").and_then(|v| v.as_str()) == Some(poolid.as_str()))
    else {
        return pve_error(StatusCode::NOT_FOUND, "pool not found");
    };
    pve_ok(p.clone())
}

async fn handle_pool_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(poolid) = opt_nonempty_str(&payload, "poolid") else {
        return pve_error(StatusCode::BAD_REQUEST, "poolid is required");
    };
    let comment = opt_nonempty_str(&payload, "comment").unwrap_or_default();
    let mut pools = ns.shared.pools.write().unwrap();
    if pools
        .iter()
        .any(|p| p.get("poolid").and_then(|v| v.as_str()) == Some(poolid.as_str()))
    {
        return pve_error(StatusCode::BAD_REQUEST, "pool already exists");
    }
    let entry = serde_json::json!({
        "poolid": poolid,
        "comment": comment,
        "members": []
    });
    pools.push(entry.clone());
    pve_ok(entry)
}

async fn handle_pool_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(poolid): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let is_delete = is_truthy_val(payload.get("delete"));
    let vm_ids: Vec<u32> = opt_nonempty_str(&payload, "vms")
        .map(|s| {
            s.split([',', ' '])
                .filter_map(|tok| tok.trim().parse::<u32>().ok())
                .collect()
        })
        .unwrap_or_default();
    let storage_ids: Vec<String> = opt_nonempty_str(&payload, "storage")
        .map(|s| {
            s.split([',', ' '])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut guest_member_ids = Vec::new();
    if !vm_ids.is_empty() {
        let mut guests = ns.shared.guests.write().unwrap();
        for vmid in &vm_ids {
            if let Some(g) = guests.iter_mut().find(|g| g.vmid == *vmid) {
                let member = format!("{}/{}", g.guest_type, g.vmid);
                if is_delete {
                    if g.pool.as_deref() == Some(poolid.as_str()) {
                        g.pool = None;
                    }
                } else {
                    g.pool = Some(poolid.clone());
                }
                guest_member_ids.push(member);
            }
        }
    }

    let mut pools = ns.shared.pools.write().unwrap();
    if !is_delete && !guest_member_ids.is_empty() {
        for other in pools.iter_mut() {
            if other.get("poolid").and_then(|v| v.as_str()) != Some(poolid.as_str())
                && let Some(arr) = other.get_mut("members").and_then(|v| v.as_array_mut())
            {
                arr.retain(|m| {
                    m.as_str()
                        .is_none_or(|s| !guest_member_ids.iter().any(|gm| gm == s))
                });
            }
        }
    }

    let Some(p) = pools
        .iter_mut()
        .find(|p| p.get("poolid").and_then(|v| v.as_str()) == Some(poolid.as_str()))
    else {
        return pve_error(StatusCode::NOT_FOUND, "pool not found");
    };
    if payload.contains_key("comment") {
        p["comment"] = serde_json::json!(opt_nonempty_str(&payload, "comment").unwrap_or_default());
    }
    if let Some(obj) = p.as_object_mut() {
        let entry = obj
            .entry("members")
            .or_insert_with(|| serde_json::json!([]));
        if !entry.is_array() {
            *entry = serde_json::json!([]);
        }
        if let Some(arr) = entry.as_array_mut() {
            for m in guest_member_ids {
                if is_delete {
                    arr.retain(|x| x.as_str() != Some(m.as_str()));
                } else if !arr.iter().any(|x| x.as_str() == Some(m.as_str())) {
                    arr.push(serde_json::Value::String(m));
                }
            }
            for st in storage_ids {
                let sm = format!("storage/{st}");
                if is_delete {
                    arr.retain(|x| x.as_str() != Some(sm.as_str()));
                } else if !arr.iter().any(|x| x.as_str() == Some(sm.as_str())) {
                    arr.push(serde_json::Value::String(sm));
                }
            }
        }
    }
    pve_ok(p.clone())
}

async fn handle_pool_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(poolid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut pools = ns.shared.pools.write().unwrap();
    let before = pools.len();
    pools.retain(|p| p.get("poolid").and_then(|v| v.as_str()) != Some(poolid.as_str()));
    if pools.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "pool not found");
    }
    for g in ns.shared.guests.write().unwrap().iter_mut() {
        if g.pool.as_deref() == Some(poolid.as_str()) {
            g.pool = None;
        }
    }
    pve_ok(serde_json::Value::Null)
}

fn role_to_json(r: &MockRole) -> serde_json::Value {
    serde_json::json!({
        "roleid": r.roleid,
        "privs": r.privs.join(","),
        "special": r.special
    })
}

async fn handle_roles_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .roles
        .read()
        .unwrap()
        .iter()
        .map(role_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_role_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(roleid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let roles = ns.shared.roles.read().unwrap();
    let Some(r) = roles.iter().find(|r| r.roleid == roleid) else {
        return pve_error(StatusCode::NOT_FOUND, "role not found");
    };
    pve_ok(role_to_json(r))
}

async fn handle_role_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(roleid) = opt_nonempty_str(&payload, "roleid") else {
        return pve_error(StatusCode::BAD_REQUEST, "roleid is required");
    };
    let privs: Vec<String> = opt_nonempty_str(&payload, "privs")
        .map(|s| {
            s.split([',', ' ', ';'])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if ns.shared.version_pair().0 >= 9 && privs.iter().any(|p| p == "VM.Monitor") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "privilege 'VM.Monitor' was removed in Proxmox VE 9.0; use Sys.Audit / VM.GuestAgent.*",
        );
    }
    let mut roles = ns.shared.roles.write().unwrap();
    if roles.iter().any(|r| r.roleid == roleid) {
        return pve_error(StatusCode::BAD_REQUEST, "role already exists");
    }
    let role = MockRole {
        roleid,
        privs,
        special: 0,
    };
    roles.push(role.clone());
    pve_ok(role_to_json(&role))
}

async fn handle_role_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(roleid): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut roles = ns.shared.roles.write().unwrap();
    let Some(r) = roles.iter_mut().find(|r| r.roleid == roleid) else {
        return pve_error(StatusCode::NOT_FOUND, "role not found");
    };
    if r.special == 1 {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot modify built-in system role",
        );
    }
    let append = is_truthy_val(payload.get("append"));
    let incoming: Vec<String> = opt_nonempty_str(&payload, "privs")
        .map(|s| {
            s.split([',', ' ', ';'])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if ns.shared.version_pair().0 >= 9 && incoming.iter().any(|p| p == "VM.Monitor") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "privilege 'VM.Monitor' was removed in Proxmox VE 9.0",
        );
    }
    if append {
        for p in incoming {
            if !r.privs.contains(&p) {
                r.privs.push(p);
            }
        }
    } else {
        r.privs = incoming;
    }
    pve_ok(role_to_json(r))
}

async fn handle_role_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(roleid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let mut roles = ns.shared.roles.write().unwrap();
    let Some(pos) = roles.iter().position(|r| r.roleid == roleid) else {
        return pve_error(StatusCode::NOT_FOUND, "role not found");
    };
    if roles[pos].special == 1 {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot delete built-in system role",
        );
    }
    roles.remove(pos);
    pve_ok(serde_json::Value::Null)
}

async fn handle_acl_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .acls
        .read()
        .unwrap()
        .iter()
        .map(|a| {
            serde_json::json!({
                "path": a.path,
                "ugid": a.ugid,
                "type": a.acl_type,
                "roleid": a.roleid,
                "propagate": a.propagate
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_acl_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(path) = opt_nonempty_str(&payload, "path") else {
        return pve_error(StatusCode::BAD_REQUEST, "ACL path is required");
    };
    let Some(roles_str) = opt_nonempty_str(&payload, "roles") else {
        return pve_error(StatusCode::BAD_REQUEST, "roles list is required");
    };
    let roles: Vec<String> = roles_str
        .split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let delete = is_truthy_val(payload.get("delete"));
    let propagate = payload
        .get("propagate")
        .map(|v| u8::from(is_truthy_val(Some(v))))
        .unwrap_or(1);

    let mut targets: Vec<(String, String)> = Vec::new();
    for (field, kind) in [("users", "user"), ("groups", "group"), ("tokens", "token")] {
        if let Some(raw) = opt_nonempty_str(&payload, field) {
            for item in raw
                .split([',', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                targets.push((item.to_string(), kind.to_string()));
            }
        }
    }
    if targets.is_empty() {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "at least one of users, groups, or tokens is required",
        );
    }

    let mut acls = ns.shared.acls.write().unwrap();
    for (ugid, acl_type) in targets {
        for roleid in &roles {
            if delete {
                acls.retain(|a| {
                    !(a.path == path
                        && a.ugid == ugid
                        && a.acl_type == acl_type
                        && a.roleid == *roleid)
                });
            } else if let Some(existing) = acls.iter_mut().find(|a| {
                a.path == path && a.ugid == ugid && a.acl_type == acl_type && a.roleid == *roleid
            }) {
                existing.propagate = propagate;
            } else {
                acls.push(MockAclEntry {
                    path: path.clone(),
                    ugid: ugid.clone(),
                    acl_type: acl_type.clone(),
                    roleid: roleid.clone(),
                    propagate,
                });
            }
        }
    }
    pve_ok(serde_json::Value::Null)
}

fn realm_to_json(r: &MockRealm) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("realm".into(), serde_json::json!(r.realm));
    map.insert("type".into(), serde_json::json!(r.realm_type));
    map.insert("comment".into(), serde_json::json!(r.comment));
    if r.default == 1 {
        map.insert("default".into(), serde_json::json!(1));
    }
    if let Some(ref tfa) = r.tfa {
        map.insert("tfa".into(), serde_json::json!(tfa));
    }
    for (k, v) in &r.extra {
        if matches!(
            k.as_str(),
            "password"
                | "bind_pw"
                | "bind-pw"
                | "client-key"
                | "client_key"
                | "client_secret"
                | "secret"
        ) {
            continue;
        }
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

async fn handle_domain_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let list = ns.shared.realms.read().unwrap();
    let Some(r) = list.iter().find(|r| r.realm == realm) else {
        return pve_error(StatusCode::NOT_FOUND, "realm not found");
    };
    pve_ok(realm_to_json(r))
}

async fn handle_domains_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(realm) = opt_nonempty_str(&payload, "realm") else {
        return pve_error(StatusCode::BAD_REQUEST, "realm name is required");
    };
    let Some(realm_type) = opt_nonempty_str(&payload, "type") else {
        return pve_error(StatusCode::BAD_REQUEST, "realm type is required");
    };
    let mut extra = BTreeMap::new();
    for (k, v) in &payload {
        if !matches!(
            k.as_str(),
            "realm"
                | "type"
                | "comment"
                | "default"
                | "tfa"
                | "password"
                | "bind_pw"
                | "bind-pw"
                | "client-key"
                | "client_key"
                | "client_secret"
                | "secret"
        ) {
            extra.insert(k.clone(), v.clone());
        }
    }
    let is_default = u8::from(is_truthy_val(payload.get("default")));
    let item = MockRealm {
        realm: realm.clone(),
        realm_type,
        comment: opt_nonempty_str(&payload, "comment").unwrap_or_default(),
        default: is_default,
        tfa: opt_nonempty_str(&payload, "tfa"),
        extra,
    };
    let mut list = ns.shared.realms.write().unwrap();
    if list.iter().any(|r| r.realm == realm) {
        return pve_error(StatusCode::BAD_REQUEST, "realm already exists");
    }
    if is_default == 1 {
        for r in list.iter_mut() {
            r.default = 0;
        }
    }
    list.push(item.clone());
    pve_ok(realm_to_json(&item))
}

async fn handle_domain_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut list = ns.shared.realms.write().unwrap();
    if is_truthy_val(payload.get("default")) {
        for r in list.iter_mut() {
            r.default = 0;
        }
    }
    let Some(r) = list.iter_mut().find(|r| r.realm == realm) else {
        return pve_error(StatusCode::NOT_FOUND, "realm not found");
    };
    if payload.contains_key("comment") {
        r.comment = opt_nonempty_str(&payload, "comment").unwrap_or_default();
    }
    if payload.contains_key("default") {
        r.default = u8::from(is_truthy_val(payload.get("default")));
    }
    if payload.contains_key("tfa") {
        r.tfa = opt_nonempty_str(&payload, "tfa");
    }
    for (k, v) in payload {
        if !matches!(
            k.as_str(),
            "realm"
                | "type"
                | "comment"
                | "default"
                | "tfa"
                | "password"
                | "bind_pw"
                | "bind-pw"
                | "client-key"
                | "client_key"
                | "client_secret"
                | "secret"
        ) {
            r.extra.insert(k, v);
        }
    }
    pve_ok(realm_to_json(r))
}

async fn handle_domain_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(realm): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if realm == "pam" || realm == "pve" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot delete built-in authentication realm ('pam' or 'pve')",
        );
    }
    let mut list = ns.shared.realms.write().unwrap();
    let before = list.len();
    list.retain(|r| r.realm != realm);
    if list.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "realm not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_tfa_list_all(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let entries = ns.shared.tfa_entries.read().unwrap();
    let mut grouped: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for e in entries.iter() {
        grouped
            .entry(e.userid.clone())
            .or_default()
            .push(serde_json::json!({
                "id": e.id,
                "type": e.tfa_type,
                "description": e.description,
                "created": e.created,
                "enable": e.enable
            }));
    }
    let list: Vec<serde_json::Value> = grouped
        .into_iter()
        .map(|(userid, items)| {
            serde_json::json!({
                "userid": userid,
                "entries": items
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(list))
}

async fn handle_tfa_list_user(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(userid): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let items: Vec<serde_json::Value> = ns
        .shared
        .tfa_entries
        .read()
        .unwrap()
        .iter()
        .filter(|e| e.userid == decoded)
        .map(|e| {
            serde_json::json!({
                "id": e.id,
                "type": e.tfa_type,
                "description": e.description,
                "created": e.created,
                "enable": e.enable
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_tfa_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(userid): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    if !ns.shared.users.read().unwrap().contains_key(&decoded) {
        return pve_error(StatusCode::NOT_FOUND, "user not found");
    }
    let payload = parse_pve_payload(&body);
    let tfa_type = opt_nonempty_str(&payload, "type").unwrap_or_else(|| "totp".into());
    let description =
        opt_nonempty_str(&payload, "description").unwrap_or_else(|| "Authenticator App".into());
    let id = generate_uuid_v4();
    let created = current_unix_secs();
    let entry = MockTfaEntry {
        id: id.clone(),
        userid: decoded.clone(),
        tfa_type: tfa_type.clone(),
        description: description.clone(),
        created,
        enable: 1,
    };
    ns.shared.tfa_entries.write().unwrap().push(entry);
    if tfa_type == "totp"
        && let Some(u) = ns.shared.users.write().unwrap().get_mut(&decoded)
        && u.tfa_code.is_none()
    {
        u.tfa_code = Some(DEFAULT_MOCK_TFA_CODE.to_string());
    }
    let secret = generate_base32_secret();
    let uri = format!(
        "otpauth://totp/Proxmox:{decoded}?secret={secret}&issuer=Proxmox%20VE&digits=6&period=30"
    );
    // One-time setup URI/secret returned ONLY on creation
    pve_ok(serde_json::json!({
        "id": id,
        "userid": decoded,
        "type": tfa_type,
        "description": description,
        "created": created,
        "totp_uri": uri,
        "totp_setup_secret": secret
    }))
}

async fn handle_tfa_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((userid, id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let payload = parse_pve_payload(&body);
    let mut entries = ns.shared.tfa_entries.write().unwrap();
    let Some(e) = entries
        .iter_mut()
        .find(|e| e.userid == decoded && e.id == id)
    else {
        return pve_error(StatusCode::NOT_FOUND, "2FA entry not found");
    };
    if let Some(desc) = opt_nonempty_str(&payload, "description") {
        e.description = desc;
    }
    if payload.contains_key("enable") {
        e.enable = u8::from(is_truthy_val(payload.get("enable")));
    }
    pve_ok(serde_json::json!({
        "id": e.id,
        "type": e.tfa_type,
        "description": e.description,
        "created": e.created,
        "enable": e.enable
    }))
}

async fn handle_tfa_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((userid, id)): Path<(String, String)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let decoded = percent_decode_str(&userid).decode_utf8_lossy().to_string();
    let remaining_for_user = {
        let mut entries = ns.shared.tfa_entries.write().unwrap();
        let before = entries.len();
        entries.retain(|e| !(e.userid == decoded && e.id == id));
        if entries.len() == before {
            return pve_error(StatusCode::NOT_FOUND, "2FA entry not found");
        }
        entries
            .iter()
            .filter(|e| e.userid == decoded && e.tfa_type == "totp")
            .count()
    };
    if remaining_for_user == 0
        && let Some(u) = ns.shared.users.write().unwrap().get_mut(&decoded)
    {
        u.tfa_code = None;
    }
    pve_ok(serde_json::Value::Null)
}

// --- Notifications (PVE 8.1+ Capability-Gated) ---

fn check_notifications_capable(shared: &MockPveState) -> Result<(), Response> {
    if !shared.version.has_notifications || shared.version_pair() < (8, 1) {
        return Err(pve_error(
            StatusCode::NOT_FOUND,
            "notifications API requires Proxmox VE 8.1 or newer",
        ));
    }
    Ok(())
}

fn notification_endpoint_to_json(ep: &MockNotificationEndpoint) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("name".into(), serde_json::json!(ep.name));
    map.insert("type".into(), serde_json::json!(ep.kind));
    map.insert("disable".into(), serde_json::json!(ep.disable));
    if let Some(ref c) = ep.comment {
        map.insert("comment".into(), serde_json::json!(c));
    }
    for (k, v) in &ep.extra {
        if matches!(
            k.as_str(),
            "password"
                | "token"
                | "secret"
                | "gotify_token"
                | "gotify-token"
                | "webhook_secret"
                | "webhook-secret"
                | "header"
                | "headers"
        ) {
            continue;
        }
        map.insert(k.clone(), v.clone());
    }
    map.insert(
        "digest".into(),
        serde_json::json!(sha1_hex(&serde_json::to_string(ep).unwrap_or_default())),
    );
    serde_json::Value::Object(map)
}

fn handle_notifications_list_kind(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    kind: &str,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .notification_endpoints
        .read()
        .unwrap()
        .iter()
        .filter(|e| e.kind == kind)
        .map(notification_endpoint_to_json)
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

fn handle_notifications_create_kind(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    kind: &str,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "endpoint name is required");
    };
    let mut extra = BTreeMap::new();
    for (k, v) in &payload {
        if matches!(
            k.as_str(),
            "name"
                | "type"
                | "comment"
                | "disable"
                | "password"
                | "token"
                | "secret"
                | "gotify_token"
                | "gotify-token"
                | "webhook_secret"
                | "webhook-secret"
                | "header"
                | "headers"
        ) {
            continue;
        }
        extra.insert(k.clone(), v.clone());
    }
    let ep = MockNotificationEndpoint {
        name: name.clone(),
        kind: kind.to_string(),
        comment: opt_nonempty_str(&payload, "comment"),
        disable: u8::from(is_truthy_val(payload.get("disable"))),
        extra,
    };
    let mut list = ns.shared.notification_endpoints.write().unwrap();
    if list.iter().any(|e| e.name == name) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "notification endpoint name already exists",
        );
    }
    list.push(ep.clone());
    pve_ok(notification_endpoint_to_json(&ep))
}

fn handle_notifications_update_kind(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    kind: &str,
    name: String,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut list = ns.shared.notification_endpoints.write().unwrap();
    let Some(ep) = list.iter_mut().find(|e| e.kind == kind && e.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "notification endpoint not found");
    };
    if let Some(d) = opt_nonempty_str(&payload, "digest") {
        let cur = sha1_hex(&serde_json::to_string(ep).unwrap_or_default());
        if d != cur {
            return pve_error(
                StatusCode::CONFLICT,
                "detected modified configuration - digest mismatch",
            );
        }
    }
    if payload.contains_key("comment") {
        ep.comment = opt_nonempty_str(&payload, "comment");
    }
    if payload.contains_key("disable") {
        ep.disable = u8::from(is_truthy_val(payload.get("disable")));
    }
    for (k, v) in payload {
        if matches!(
            k.as_str(),
            "name"
                | "type"
                | "comment"
                | "disable"
                | "digest"
                | "password"
                | "token"
                | "secret"
                | "gotify_token"
                | "gotify-token"
                | "webhook_secret"
                | "webhook-secret"
                | "header"
                | "headers"
        ) {
            continue;
        }
        ep.extra.insert(k, v);
    }
    pve_ok(notification_endpoint_to_json(ep))
}

fn handle_notifications_delete_kind(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    kind: &str,
    name: String,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let mut list = ns.shared.notification_endpoints.write().unwrap();
    let before = list.len();
    list.retain(|e| !(e.kind == kind && e.name == name));
    if list.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "notification endpoint not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_notifications_smtp_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let list = ns.shared.notification_endpoints.read().unwrap();
    let Some(ep) = list.iter().find(|e| e.kind == "smtp" && e.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "SMTP endpoint not found");
    };
    pve_ok(notification_endpoint_to_json(ep))
}

async fn handle_notifications_smtp_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    handle_notifications_create_kind(ns, headers, method, "smtp", body)
}

async fn handle_notifications_smtp_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    handle_notifications_update_kind(ns, headers, method, "smtp", name, body)
}

async fn handle_notifications_smtp_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    handle_notifications_delete_kind(ns, headers, method, "smtp", name)
}

async fn handle_notifications_gotify_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    handle_notifications_list_kind(ns, headers, method, "gotify")
}

async fn handle_notifications_gotify_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let list = ns.shared.notification_endpoints.read().unwrap();
    let Some(ep) = list.iter().find(|e| e.kind == "gotify" && e.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "Gotify endpoint not found");
    };
    pve_ok(notification_endpoint_to_json(ep))
}

async fn handle_notifications_gotify_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    handle_notifications_create_kind(ns, headers, method, "gotify", body)
}

async fn handle_notifications_gotify_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    handle_notifications_update_kind(ns, headers, method, "gotify", name, body)
}

async fn handle_notifications_gotify_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    handle_notifications_delete_kind(ns, headers, method, "gotify", name)
}

async fn handle_notifications_webhook_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    handle_notifications_list_kind(ns, headers, method, "webhook")
}

async fn handle_notifications_webhook_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let list = ns.shared.notification_endpoints.read().unwrap();
    let Some(ep) = list.iter().find(|e| e.kind == "webhook" && e.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "Webhook endpoint not found");
    };
    pve_ok(notification_endpoint_to_json(ep))
}

async fn handle_notifications_webhook_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    handle_notifications_create_kind(ns, headers, method, "webhook", body)
}

async fn handle_notifications_webhook_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    handle_notifications_update_kind(ns, headers, method, "webhook", name, body)
}

async fn handle_notifications_webhook_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    handle_notifications_delete_kind(ns, headers, method, "webhook", name)
}

async fn handle_notifications_matchers_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let items: Vec<serde_json::Value> = ns
        .shared
        .notification_matchers
        .read()
        .unwrap()
        .iter()
        .map(|m| {
            serde_json::json!({
                "name": m.name,
                "comment": m.comment,
                "disable": m.disable,
                "mode": m.mode,
                "target": m.target,
                "match-severity": m.match_severity,
                "match-field": m.match_field,
                "invert-match": m.invert_match
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_notifications_matcher_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let list = ns.shared.notification_matchers.read().unwrap();
    let Some(m) = list.iter().find(|m| m.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "notification matcher not found");
    };
    pve_ok(serde_json::json!({
        "name": m.name,
        "comment": m.comment,
        "disable": m.disable,
        "mode": m.mode,
        "target": m.target,
        "match-severity": m.match_severity,
        "match-field": m.match_field,
        "invert-match": m.invert_match
    }))
}

async fn handle_notifications_matcher_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(name) = opt_nonempty_str(&payload, "name") else {
        return pve_error(StatusCode::BAD_REQUEST, "matcher name is required");
    };
    let target: Vec<String> = payload
        .get("target")
        .map(|v| {
            if let Some(arr) = v.as_array() {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::trim))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            } else if let Some(s) = v.as_str() {
                s.split([',', ' '])
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default();
    let item = MockNotificationMatcher {
        name: name.clone(),
        comment: opt_nonempty_str(&payload, "comment"),
        disable: u8::from(is_truthy_val(payload.get("disable"))),
        mode: opt_nonempty_str(&payload, "mode").unwrap_or_else(|| "all".into()),
        target,
        match_severity: opt_nonempty_str(&payload, "match-severity"),
        match_field: opt_nonempty_str(&payload, "match-field"),
        invert_match: u8::from(is_truthy_val(payload.get("invert-match"))),
    };
    let mut list = ns.shared.notification_matchers.write().unwrap();
    if list.iter().any(|m| m.name == name) {
        return pve_error(StatusCode::BAD_REQUEST, "matcher already exists");
    }
    list.push(item.clone());
    pve_ok(serde_json::json!({
        "name": item.name,
        "mode": item.mode,
        "target": item.target,
        "disable": item.disable
    }))
}

async fn handle_notifications_matcher_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut list = ns.shared.notification_matchers.write().unwrap();
    let Some(m) = list.iter_mut().find(|m| m.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "notification matcher not found");
    };
    if payload.contains_key("comment") {
        m.comment = opt_nonempty_str(&payload, "comment");
    }
    if payload.contains_key("disable") {
        m.disable = u8::from(is_truthy_val(payload.get("disable")));
    }
    if let Some(mode) = opt_nonempty_str(&payload, "mode") {
        m.mode = mode;
    }
    if let Some(v) = payload.get("target") {
        m.target = if let Some(arr) = v.as_array() {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        } else if let Some(s) = v.as_str() {
            s.split([',', ' '])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        } else {
            Vec::new()
        };
    }
    if payload.contains_key("match-severity") {
        m.match_severity = opt_nonempty_str(&payload, "match-severity");
    }
    if payload.contains_key("match-field") {
        m.match_field = opt_nonempty_str(&payload, "match-field");
    }
    if payload.contains_key("invert-match") {
        m.invert_match = u8::from(is_truthy_val(payload.get("invert-match")));
    }
    pve_ok(serde_json::json!({
        "name": m.name,
        "mode": m.mode,
        "target": m.target,
        "disable": m.disable
    }))
}

async fn handle_notifications_matcher_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let mut list = ns.shared.notification_matchers.write().unwrap();
    let before = list.len();
    list.retain(|m| m.name != name);
    if list.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "notification matcher not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_notifications_target_test(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if let Err(resp) = check_notifications_capable(&ns.shared) {
        return resp;
    }
    let exists = ns
        .shared
        .notification_endpoints
        .read()
        .unwrap()
        .iter()
        .any(|e| e.name == name);
    if !exists {
        return pve_error(StatusCode::NOT_FOUND, "notification target not found");
    }
    append_node_journal(
        &ns.shared,
        &ns.node_name,
        "pve-notify",
        format!("Test notification delivered to target '{name}' (requested by {user})."),
    );
    pve_ok(serde_json::json!({ "target": name, "status": "sent" }))
}

// --- Datacenter ACME Accounts & Challenge Plugins ---

async fn handle_acme_account_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let accounts = ns.shared.acme_accounts.read().unwrap();
    let Some(a) = accounts.iter().find(|a| a.name == name) else {
        return pve_error(StatusCode::NOT_FOUND, "ACME account not found");
    };
    pve_ok(serde_json::json!(a))
}

async fn handle_acme_account_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(name): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let mut accounts = ns.shared.acme_accounts.write().unwrap();
    let before = accounts.len();
    accounts.retain(|a| a.name != name);
    if accounts.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "ACME account not found");
    }
    let upid = ns.shared.record_task(
        &ns.node_name,
        "acmedeactivate",
        &name,
        &user,
        vec![
            format!("Deactivating ACME account '{name}'..."),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_acme_plugin_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(id) =
        opt_nonempty_str(&payload, "id").or_else(|| opt_nonempty_str(&payload, "plugin"))
    else {
        return pve_error(StatusCode::BAD_REQUEST, "ACME plugin id is required");
    };
    let plugin_type = opt_nonempty_str(&payload, "type").unwrap_or_else(|| "dns".into());
    let item = MockAcmePlugin {
        id: id.clone(),
        plugin_type,
        api: opt_nonempty_str(&payload, "api"),
        validation_delay: opt_u32_val(&payload, "validation-delay").unwrap_or(30),
        disable: u8::from(is_truthy_val(payload.get("disable"))),
    };
    let mut plugins = ns.shared.acme_plugins.write().unwrap();
    if plugins.iter().any(|p| p.id == id) {
        return pve_error(StatusCode::BAD_REQUEST, "ACME plugin already exists");
    }
    plugins.push(item.clone());
    pve_ok(serde_json::json!({
        "plugin": item.id,
        "type": item.plugin_type,
        "api": item.api,
        "validation-delay": item.validation_delay,
        "disable": item.disable
    }))
}

async fn handle_acme_plugin_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let mut plugins = ns.shared.acme_plugins.write().unwrap();
    let Some(p) = plugins.iter_mut().find(|p| p.id == id) else {
        return pve_error(StatusCode::NOT_FOUND, "ACME plugin not found");
    };
    if payload.contains_key("api") {
        p.api = opt_nonempty_str(&payload, "api");
    }
    if let Some(d) = opt_u32_val(&payload, "validation-delay") {
        p.validation_delay = d;
    }
    if payload.contains_key("disable") {
        p.disable = u8::from(is_truthy_val(payload.get("disable")));
    }
    pve_ok(serde_json::json!({
        "plugin": p.id,
        "type": p.plugin_type,
        "api": p.api,
        "validation-delay": p.validation_delay,
        "disable": p.disable
    }))
}

async fn handle_acme_plugin_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if id == "standalone" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "cannot delete built-in 'standalone' ACME plugin",
        );
    }
    let mut plugins = ns.shared.acme_plugins.write().unwrap();
    let before = plugins.len();
    plugins.retain(|p| p.id != id);
    if plugins.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "ACME plugin not found");
    }
    pve_ok(serde_json::Value::Null)
}

// --- Phase 7 Seed Helpers ---

fn seed_mock_storage_configs() -> Vec<MockStoragePluginConfig> {
    vec![
        MockStoragePluginConfig {
            storage: "local".into(),
            storage_type: "dir".into(),
            content: "iso,vztmpl,backup".into(),
            nodes: None,
            shared: 0,
            disable: 0,
            prune_backups: Some("keep-last=3".into()),
            maxfiles: None,
            extra: BTreeMap::from([("path".into(), serde_json::json!("/var/lib/vz"))]),
        },
        MockStoragePluginConfig {
            storage: "local-nvme".into(),
            storage_type: "zfspool".into(),
            content: "images,rootdir".into(),
            nodes: None,
            shared: 0,
            disable: 0,
            prune_backups: None,
            maxfiles: None,
            extra: BTreeMap::from([
                ("pool".into(), serde_json::json!("rpool/data")),
                ("sparse".into(), serde_json::json!(1)),
            ]),
        },
        MockStoragePluginConfig {
            storage: "ceph-rbd".into(),
            storage_type: "rbd".into(),
            content: "images,rootdir".into(),
            nodes: None,
            shared: 1,
            disable: 0,
            prune_backups: None,
            maxfiles: None,
            extra: BTreeMap::from([
                ("pool".into(), serde_json::json!("rbd-vms")),
                (
                    "monhost".into(),
                    serde_json::json!("192.168.10.11,192.168.10.12"),
                ),
                ("krbd".into(), serde_json::json!(0)),
            ]),
        },
        MockStoragePluginConfig {
            storage: "pbs-backup".into(),
            storage_type: "pbs".into(),
            content: "backup".into(),
            nodes: None,
            shared: 1,
            disable: 0,
            prune_backups: Some("keep-daily=7,keep-weekly=4,keep-monthly=3".into()),
            maxfiles: None,
            extra: BTreeMap::from([
                ("server".into(), serde_json::json!("192.168.10.30")),
                ("datastore".into(), serde_json::json!("prod-backups")),
                ("username".into(), serde_json::json!("pve-backup@pbs")),
                ("namespace".into(), serde_json::json!("dc-01")),
            ]),
        },
        MockStoragePluginConfig {
            storage: "nas-iso".into(),
            storage_type: "nfs".into(),
            content: "iso,vztmpl".into(),
            nodes: None,
            shared: 1,
            disable: 0,
            prune_backups: None,
            maxfiles: None,
            extra: BTreeMap::from([
                ("server".into(), serde_json::json!("192.168.10.25")),
                ("export".into(), serde_json::json!("/exports/pve-media")),
                ("options".into(), serde_json::json!("vers=4.2")),
            ]),
        },
    ]
}

fn seed_mock_backup_jobs() -> Vec<MockBackupJob> {
    vec![
        MockBackupJob {
            id: "backup-nightly-pbs".into(),
            enabled: 1,
            schedule: "01:00".into(),
            storage: "pbs-backup".into(),
            node: None,
            selection_mode: "pool".into(),
            vmid: None,
            pool: Some("production".into()),
            exclude: None,
            mode: "snapshot".into(),
            compress: "zstd".into(),
            prune_backups: "keep-last=3,keep-daily=7,keep-weekly=4,keep-monthly=3".into(),
            notes_template: Some("{{guestname}} nightly PBS backup".into()),
            notification_mode: Some("notification-system".into()),
            comment: Some("Nightly production backups to PBS".into()),
        },
        MockBackupJob {
            id: "backup-weekly-local".into(),
            enabled: 1,
            schedule: "Sun 03:00".into(),
            storage: "local".into(),
            node: Some("pve-01".into()),
            selection_mode: "include".into(),
            vmid: Some("100,200".into()),
            pool: None,
            exclude: None,
            mode: "snapshot".into(),
            compress: "zstd".into(),
            prune_backups: "keep-last=4".into(),
            notes_template: Some("{{guestname}} local archive".into()),
            notification_mode: Some("auto".into()),
            comment: Some("Weekly local quick-restore archive".into()),
        },
    ]
}

fn seed_mock_replication_jobs(now_unix: u64) -> Vec<MockReplicationJob> {
    vec![
        MockReplicationJob {
            id: "100-0".into(),
            guest: 100,
            vmtype: "qemu".into(),
            source: "pve-01".into(),
            target: "pve-02".into(),
            schedule: "*/15".into(),
            rate: Some(250.0),
            comment: Some("Control plane ZFS replication".into()),
            disable: 0,
            last_sync: now_unix.saturating_sub(420),
            next_sync: now_unix + 480,
            duration: 3.2,
            fail_count: 0,
        },
        MockReplicationJob {
            id: "200-0".into(),
            guest: 200,
            vmtype: "lxc".into(),
            source: "pve-01".into(),
            target: "pve-02".into(),
            schedule: "*/30".into(),
            rate: None,
            comment: Some("Edge reverse proxy replication".into()),
            disable: 0,
            last_sync: now_unix.saturating_sub(900),
            next_sync: now_unix + 900,
            duration: 1.4,
            fail_count: 0,
        },
    ]
}

fn seed_mock_ha_resources() -> Vec<MockHaResource> {
    vec![
        MockHaResource {
            sid: "vm:100".into(),
            state: "started".into(),
            group: Some("prefer-pve01".into()),
            max_restart: 2,
            max_relocate: 2,
            comment: Some("Kubernetes control plane".into()),
        },
        MockHaResource {
            sid: "vm:101".into(),
            state: "started".into(),
            group: Some("prefer-pve01".into()),
            max_restart: 1,
            max_relocate: 2,
            comment: Some("Primary PostgreSQL database".into()),
        },
    ]
}

fn seed_mock_ha_groups() -> Vec<MockHaGroup> {
    vec![MockHaGroup {
        group: "prefer-pve01".into(),
        nodes: "pve-01:2,pve-02:1".into(),
        restricted: 0,
        nofailback: 0,
        comment: Some("Prefer pve-01 with automatic failover to pve-02".into()),
    }]
}

fn seed_mock_ha_rules() -> Vec<MockHaRule> {
    vec![MockHaRule {
        rule: "db-anti-affinity".into(),
        rule_type: "resource-affinity".into(),
        resources: "vm:100,vm:101".into(),
        nodes: None,
        affinity: "negative".into(),
        strict: 0,
        disable: 0,
        comment: Some("Spread control plane and DB across nodes when possible".into()),
    }]
}

fn seed_mock_sdn_state() -> MockSdnState {
    let zones = vec![MockSdnZone {
        zone: "vlanzone".into(),
        zone_type: "vlan".into(),
        bridge: Some("vmbr0".into()),
        mtu: Some(1500),
        nodes: None,
        ipam: Some("pve".into()),
        peers: None,
        controller: None,
        vrf_vxlan: None,
        tag: None,
        state: "ok".into(),
    }];
    let vnets = vec![
        MockSdnVnet {
            vnet: "prodnet".into(),
            zone: "vlanzone".into(),
            tag: Some(20),
            vlanaware: 0,
            alias: Some("Production VLAN 20".into()),
            state: "ok".into(),
        },
        MockSdnVnet {
            vnet: "devnet".into(),
            zone: "vlanzone".into(),
            tag: Some(30),
            vlanaware: 0,
            alias: Some("Staging VLAN 30".into()),
            state: "ok".into(),
        },
    ];
    let subnets = vec![
        MockSdnSubnet {
            subnet: "vlanzone-10.20.0.0-24".into(),
            cidr: "10.20.0.0/24".into(),
            vnet: "prodnet".into(),
            zone: "vlanzone".into(),
            gateway: Some("10.20.0.1".into()),
            snat: 1,
            dhcp_range: Some("start-address=10.20.0.50,end-address=10.20.0.200".into()),
            dnszoneprefix: Some("prod".into()),
            state: "ok".into(),
        },
        MockSdnSubnet {
            subnet: "vlanzone-10.30.0.0-24".into(),
            cidr: "10.30.0.0/24".into(),
            vnet: "devnet".into(),
            zone: "vlanzone".into(),
            gateway: Some("10.30.0.1".into()),
            snat: 0,
            dhcp_range: None,
            dnszoneprefix: Some("dev".into()),
            state: "ok".into(),
        },
    ];
    let controllers = vec![MockSdnController {
        controller: "evpn-ctl1".into(),
        controller_type: "evpn".into(),
        asn: Some(65000),
        peers: Some("192.168.10.11,192.168.10.12".into()),
        node: None,
        ebgp: 0,
        state: "ok".into(),
    }];
    let ipams = vec![MockSdnIpam {
        ipam: "pve".into(),
        ipam_type: "pve".into(),
        url: None,
        section: None,
        state: "ok".into(),
    }];
    let snap = MockSdnActiveSnapshot {
        zones: zones.clone(),
        vnets: vnets.clone(),
        subnets: subnets.clone(),
        controllers: controllers.clone(),
        ipams: ipams.clone(),
    };
    MockSdnState {
        zones,
        vnets,
        subnets,
        controllers,
        ipams,
        has_pending: false,
        active_snapshot: snap,
    }
}

fn seed_mock_firewall_state(nodes: &[MockNodeInfo], guests: &[MockGuest]) -> MockFirewallState {
    let mut node_firewalls = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        let mut nf = default_scoped_fw(0);
        if n.node == "pve-01" || idx == 0 {
            nf.rules.push(MockFirewallRule {
                enable: 1,
                rule_type: "in".into(),
                action: "ACCEPT".into(),
                source: Some("local_network".into()),
                dest: None,
                proto: Some("tcp".into()),
                dport: Some("9100".into()),
                sport: None,
                iface: None,
                macro_name: None,
                log: Some("nolog".into()),
                comment: Some("Allow node_exporter from local_network".into()),
            });
            nf.rules.push(MockFirewallRule {
                enable: 1,
                rule_type: "in".into(),
                action: "DROP".into(),
                source: None,
                dest: None,
                proto: Some("tcp".into()),
                dport: Some("3389".into()),
                sport: None,
                iface: None,
                macro_name: None,
                log: Some("info".into()),
                comment: Some("Drop stray RDP traffic to hypervisor".into()),
            });
        }
        node_firewalls.insert(n.node.clone(), nf);
    }
    let mut guest_firewalls = HashMap::new();
    for g in guests {
        let enabled = matches!(g.vmid, 100 | 102 | 200 | 301);
        let mut scoped = default_scoped_fw(u8::from(enabled));
        match g.vmid {
            100 => {
                scoped.rules.extend([
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "ACCEPT".into(),
                        source: Some("local_network".into()),
                        dest: None,
                        proto: Some("tcp".into()),
                        dport: Some("6443".into()),
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Allow Kubernetes API from cluster LAN".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "ACCEPT".into(),
                        source: Some("+k8s-trusted".into()),
                        dest: None,
                        proto: Some("tcp".into()),
                        dport: Some("6443,10250".into()),
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Allow K8s API & Kubelet from +k8s-trusted IPSet".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "group".into(),
                        action: "web-tier".into(),
                        source: None,
                        dest: None,
                        proto: None,
                        dport: None,
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Include web-tier Security Group".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "group".into(),
                        action: "ssh-bastion".into(),
                        source: None,
                        dest: None,
                        proto: None,
                        dport: None,
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Enforce ssh-bastion Security Group".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "ACCEPT".into(),
                        source: Some("monitoring_srv".into()),
                        dest: None,
                        proto: Some("icmp".into()),
                        dport: None,
                        sport: None,
                        iface: None,
                        macro_name: Some("Ping".into()),
                        log: Some("nolog".into()),
                        comment: Some("Allow ICMP Ping from monitoring_srv alias".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "DROP".into(),
                        source: Some("+blocklist".into()),
                        dest: None,
                        proto: None,
                        dport: None,
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("info".into()),
                        comment: Some("Drop traffic from +blocklist IPSet".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "REJECT".into(),
                        source: None,
                        dest: None,
                        proto: Some("tcp".into()),
                        dport: Some("3389".into()),
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("warning".into()),
                        comment: Some("Explicitly REJECT RDP :3389 connections".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "out".into(),
                        action: "DROP".into(),
                        source: None,
                        dest: Some("169.254.169.254/32".into()),
                        proto: Some("tcp".into()),
                        dport: Some("80".into()),
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("warning".into()),
                        comment: Some("Block cloud metadata egress".into()),
                    },
                ]);
            }
            200 => {
                scoped.rules.extend([
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "group".into(),
                        action: "web-tier".into(),
                        source: None,
                        dest: None,
                        proto: None,
                        dport: None,
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Allow public HTTP/HTTPS ingress".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "group".into(),
                        action: "ssh-bastion".into(),
                        source: None,
                        dest: None,
                        proto: None,
                        dport: None,
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Restrict SSH to bastion_host".into()),
                    },
                ]);
            }
            301 => {
                scoped.rules.extend([
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "group".into(),
                        action: "web-tier".into(),
                        source: None,
                        dest: None,
                        proto: None,
                        dport: None,
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Edge API GW web ingress".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "ACCEPT".into(),
                        source: Some("10.84.1.0/24".into()),
                        dest: None,
                        proto: Some("tcp".into()),
                        dport: Some("8443".into()),
                        sport: None,
                        iface: None,
                        macro_name: None,
                        log: Some("nolog".into()),
                        comment: Some("Allow Edge API GW".into()),
                    },
                ]);
            }
            _ => {}
        }
        guest_firewalls.insert(guest_fw_key(&g.guest_type, g.vmid), scoped);
    }

    MockFirewallState {
        cluster_options: MockFirewallOptions {
            enable: 0,
            ebtables: 1,
            policy_in: "DROP".into(),
            policy_out: "ACCEPT".into(),
            policy_forward: "ACCEPT".into(),
            log_ratelimit: Some("enable=1,rate=1/second,burst=5".into()),
        },
        // Deliberately allows only 10.99.0.0/24 by default so 127.0.0.1 / LAN clients
        // trigger the Anti-Lockout Guard when attempting to enable cluster firewall.
        cluster_rules: vec![
            MockFirewallRule {
                enable: 1,
                rule_type: "in".into(),
                action: "ACCEPT".into(),
                source: Some("10.99.0.0/24".into()),
                dest: None,
                proto: Some("tcp".into()),
                dport: Some(format!(
                    "{DEFAULT_PVE_PORT},{DEFAULT_PORT},{DEFAULT_SSH_PORT}"
                )),
                sport: None,
                iface: None,
                macro_name: None,
                log: Some("info".into()),
                comment: Some("Jump-box management subnet".into()),
            },
            MockFirewallRule {
                enable: 0,
                rule_type: "in".into(),
                action: "ACCEPT".into(),
                source: Some("+mgmt-admins".into()),
                dest: None,
                proto: Some("tcp".into()),
                dport: Some(format!(
                    "{DEFAULT_PVE_PORT},{DEFAULT_PORT},{DEFAULT_SSH_PORT}"
                )),
                sport: None,
                iface: None,
                macro_name: None,
                log: Some("nolog".into()),
                comment: Some("Disabled admin IPSet rule".into()),
            },
            MockFirewallRule {
                enable: 1,
                rule_type: "in".into(),
                action: "ACCEPT".into(),
                source: None,
                dest: None,
                proto: Some("icmp".into()),
                dport: None,
                sport: None,
                iface: None,
                macro_name: Some("Ping".into()),
                log: Some("nolog".into()),
                comment: Some("Allow ICMP Ping diagnostics to cluster hosts".into()),
            },
            MockFirewallRule {
                enable: 1,
                rule_type: "in".into(),
                action: "REJECT".into(),
                source: Some("198.51.100.0/24".into()),
                dest: None,
                proto: Some("tcp".into()),
                dport: Some("22".into()),
                sport: None,
                iface: None,
                macro_name: Some("SSH".into()),
                log: Some("warning".into()),
                comment: Some("Reject untrusted DMZ SSH probes".into()),
            },
            MockFirewallRule {
                enable: 1,
                rule_type: "in".into(),
                action: "DROP".into(),
                source: Some("+blocklist".into()),
                dest: None,
                proto: None,
                dport: None,
                sport: None,
                iface: None,
                macro_name: None,
                log: Some("info".into()),
                comment: Some("Drop known scanner IPSet".into()),
            },
        ],
        groups: vec![
            MockFirewallGroup {
                group: "web-tier".into(),
                comment: Some("Standard HTTP/HTTPS ingress rules".into()),
                rules: vec![MockFirewallRule {
                    enable: 1,
                    rule_type: "in".into(),
                    action: "ACCEPT".into(),
                    source: None,
                    dest: None,
                    proto: Some("tcp".into()),
                    dport: Some("80,443".into()),
                    sport: None,
                    iface: None,
                    macro_name: Some("HTTPS".into()),
                    log: Some("nolog".into()),
                    comment: Some("Allow web ingress".into()),
                }],
            },
            MockFirewallGroup {
                group: "ssh-bastion".into(),
                comment: Some("Allow SSH from bastion_host alias; reject other SSH".into()),
                rules: vec![
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "ACCEPT".into(),
                        source: Some("bastion_host".into()),
                        dest: None,
                        proto: Some("tcp".into()),
                        dport: Some("22".into()),
                        sport: None,
                        iface: None,
                        macro_name: Some("SSH".into()),
                        log: Some("nolog".into()),
                        comment: Some("Allow SSH from bastion_host".into()),
                    },
                    MockFirewallRule {
                        enable: 1,
                        rule_type: "in".into(),
                        action: "REJECT".into(),
                        source: None,
                        dest: None,
                        proto: Some("tcp".into()),
                        dport: Some("22".into()),
                        sport: None,
                        iface: None,
                        macro_name: Some("SSH".into()),
                        log: Some("warning".into()),
                        comment: Some("Reject non-bastion SSH".into()),
                    },
                ],
            },
        ],
        aliases: vec![
            MockFirewallAlias {
                name: "local_network".into(),
                cidr: "192.168.10.0/24".into(),
                comment: Some("Cluster management & corosync LAN".into()),
            },
            MockFirewallAlias {
                name: "bastion_host".into(),
                cidr: "10.99.0.10/32".into(),
                comment: Some("Out-of-band jump host".into()),
            },
            MockFirewallAlias {
                name: "monitoring_srv".into(),
                cidr: "192.168.10.25/32".into(),
                comment: Some("Prometheus & blackbox probe host".into()),
            },
        ],
        ipsets: vec![
            MockFirewallIpset {
                name: "mgmt-admins".into(),
                comment: Some("Approved operator management CIDRs".into()),
                entries: vec![MockFirewallIpsetEntry {
                    cidr: "10.99.0.0/24".into(),
                    nomatch: 0,
                    comment: Some("Jump subnet".into()),
                }],
            },
            MockFirewallIpset {
                name: "k8s-trusted".into(),
                comment: Some("Trusted Kubernetes API & Kubelet clients".into()),
                entries: vec![
                    MockFirewallIpsetEntry {
                        cidr: "10.20.0.0/24".into(),
                        nomatch: 0,
                        comment: Some("Production VLAN 20 subnet (/24)".into()),
                    },
                    MockFirewallIpsetEntry {
                        cidr: "10.99.0.55/32".into(),
                        nomatch: 0,
                        comment: Some("CI deploy runner (/32)".into()),
                    },
                    MockFirewallIpsetEntry {
                        cidr: "10.20.0.250/32".into(),
                        nomatch: 1,
                        comment: Some("Quarantined workload host (excluded)".into()),
                    },
                ],
            },
            MockFirewallIpset {
                name: "blocklist".into(),
                comment: Some("Blocked external scanner & brute-force CIDRs".into()),
                entries: vec![
                    MockFirewallIpsetEntry {
                        cidr: "203.0.113.0/24".into(),
                        nomatch: 0,
                        comment: Some("TEST-NET-3 scanner subnet (/24)".into()),
                    },
                    MockFirewallIpsetEntry {
                        cidr: "203.0.113.5/32".into(),
                        nomatch: 1,
                        comment: Some("Approved security audit exception".into()),
                    },
                    MockFirewallIpsetEntry {
                        cidr: "198.51.100.250/32".into(),
                        nomatch: 0,
                        comment: Some("Known brute-force IP (/32)".into()),
                    },
                ],
            },
        ],
        node_firewalls,
        guest_firewalls,
    }
}

fn seed_mock_groups() -> Vec<MockGroup> {
    vec![
        MockGroup {
            groupid: "ops-admins".into(),
            comment: "Infrastructure SRE & cluster operators".into(),
            users: vec![DEFAULT_MOCK_USER.into(), DEFAULT_MOCK_TFA_USER.into()],
        },
        MockGroup {
            groupid: "developers".into(),
            comment: "Application developers (staging pool access)".into(),
            users: Vec::new(),
        },
    ]
}

fn seed_mock_roles(is_pve9_plus: bool) -> Vec<MockRole> {
    let vm_extra = if is_pve9_plus {
        vec![
            "VM.GuestAgent.Audit".into(),
            "VM.GuestAgent.FileRead".into(),
        ]
    } else {
        vec!["VM.Monitor".into()]
    };
    let mut vm_admin_privs = vec![
        "VM.Allocate".into(),
        "VM.Audit".into(),
        "VM.Backup".into(),
        "VM.Clone".into(),
        "VM.Config.CPU".into(),
        "VM.Config.Disk".into(),
        "VM.Config.Memory".into(),
        "VM.Config.Network".into(),
        "VM.Console".into(),
        "VM.Migrate".into(),
        "VM.PowerMgmt".into(),
        "VM.Snapshot".into(),
    ];
    vm_admin_privs.extend(vm_extra);

    vec![
        MockRole {
            roleid: "Administrator".into(),
            privs: vec![
                "Sys.Audit".into(),
                "Sys.Console".into(),
                "Sys.Modify".into(),
                "Sys.PowerMgmt".into(),
                "Permissions.Modify".into(),
                "User.Modify".into(),
                "Realm.Allocate".into(),
                "Datastore.Allocate".into(),
                "SDN.Allocate".into(),
                "VM.Allocate".into(),
                "VM.PowerMgmt".into(),
                "VM.Console".into(),
            ],
            special: 1,
        },
        MockRole {
            roleid: "PVEAdmin".into(),
            privs: vec![
                "Sys.Audit".into(),
                "Sys.Console".into(),
                "Datastore.Allocate".into(),
                "VM.Allocate".into(),
                "VM.Console".into(),
                "VM.PowerMgmt".into(),
                "Pool.Allocate".into(),
            ],
            special: 1,
        },
        MockRole {
            roleid: "PVEVMAdmin".into(),
            privs: vm_admin_privs,
            special: 1,
        },
        MockRole {
            roleid: "PVEVMUser".into(),
            privs: vec![
                "VM.Audit".into(),
                "VM.Console".into(),
                "VM.PowerMgmt".into(),
                "VM.Backup".into(),
            ],
            special: 1,
        },
        MockRole {
            roleid: "PVEAuditor".into(),
            privs: vec![
                "Sys.Audit".into(),
                "VM.Audit".into(),
                "Datastore.Audit".into(),
                "SDN.Audit".into(),
            ],
            special: 1,
        },
        MockRole {
            roleid: "NoAccess".into(),
            privs: Vec::new(),
            special: 1,
        },
    ]
}

fn seed_mock_acls() -> Vec<MockAclEntry> {
    vec![
        MockAclEntry {
            path: "/".into(),
            ugid: "ops-admins".into(),
            acl_type: "group".into(),
            roleid: "Administrator".into(),
            propagate: 1,
        },
        MockAclEntry {
            path: "/pool/staging".into(),
            ugid: "developers".into(),
            acl_type: "group".into(),
            roleid: "PVEVMUser".into(),
            propagate: 1,
        },
        MockAclEntry {
            path: "/".into(),
            ugid: "root@pam!panel".into(),
            acl_type: "token".into(),
            roleid: "Administrator".into(),
            propagate: 1,
        },
    ]
}

fn seed_mock_realms() -> Vec<MockRealm> {
    vec![
        MockRealm {
            realm: "pam".into(),
            realm_type: "pam".into(),
            comment: "Linux PAM standard authentication".into(),
            default: 1,
            tfa: None,
            extra: BTreeMap::new(),
        },
        MockRealm {
            realm: "pve".into(),
            realm_type: "pve".into(),
            comment: "Proxmox VE authentication server".into(),
            default: 0,
            tfa: Some("totp".into()),
            extra: BTreeMap::new(),
        },
        MockRealm {
            realm: "corp-oidc".into(),
            realm_type: "openid".into(),
            comment: "Corporate SSO (OpenID Connect)".into(),
            default: 0,
            tfa: None,
            extra: BTreeMap::from([
                (
                    "issuer-url".into(),
                    serde_json::json!("https://sso.prod-dc-01.local/realms/infra"),
                ),
                ("client-id".into(), serde_json::json!("pve-panel-sso")),
                ("autocreate".into(), serde_json::json!(1)),
            ]),
        },
    ]
}

fn seed_mock_tfa_entries(now_unix: u64) -> Vec<MockTfaEntry> {
    vec![MockTfaEntry {
        id: "tfa-ops-totp-01".into(),
        userid: DEFAULT_MOCK_TFA_USER.into(),
        tfa_type: "totp".into(),
        description: "Ops Hardware Authenticator".into(),
        created: now_unix.saturating_sub(86_400 * 30),
        enable: 1,
    }]
}

fn seed_mock_notification_endpoints() -> Vec<MockNotificationEndpoint> {
    vec![
        MockNotificationEndpoint {
            name: "ops-mail".into(),
            kind: "smtp".into(),
            comment: Some("Primary SRE SMTP relay".into()),
            disable: 0,
            extra: BTreeMap::from([
                ("server".into(), serde_json::json!("smtp.prod-dc-01.local")),
                ("port".into(), serde_json::json!(587)),
                ("mode".into(), serde_json::json!("starttls")),
                (
                    "from-address".into(),
                    serde_json::json!("pve@prod-dc-01.local"),
                ),
                ("mailto".into(), serde_json::json!(["sre@prod-dc-01.local"])),
            ]),
        },
        MockNotificationEndpoint {
            name: "ops-gotify".into(),
            kind: "gotify".into(),
            comment: Some("On-call mobile push alerts".into()),
            disable: 0,
            extra: BTreeMap::from([(
                "server".into(),
                serde_json::json!("https://gotify.prod-dc-01.local"),
            )]),
        },
        MockNotificationEndpoint {
            name: "ops-webhook".into(),
            kind: "webhook".into(),
            comment: Some("Incident chat webhook".into()),
            disable: 0,
            extra: BTreeMap::from([
                (
                    "url".into(),
                    serde_json::json!("https://hooks.prod-dc-01.local/pve-alerts"),
                ),
                ("method".into(), serde_json::json!("post")),
            ]),
        },
    ]
}

fn seed_mock_notification_matchers() -> Vec<MockNotificationMatcher> {
    vec![MockNotificationMatcher {
        name: "default-matcher".into(),
        comment: Some("Route warnings and errors to SRE targets".into()),
        disable: 0,
        mode: "all".into(),
        target: vec!["ops-mail".into(), "ops-gotify".into()],
        match_severity: Some("warning,error".into()),
        match_field: None,
        invert_match: 0,
    }]
}

fn seed_mock_ceph_osds(nodes: &[MockNodeInfo]) -> Vec<MockCephOsdEntry> {
    let mut osds = Vec::new();
    let mut id = 0u32;
    for n in nodes {
        osds.push(MockCephOsdEntry {
            id,
            host: n.node.clone(),
            status: "up".into(),
            in_cluster: 1,
            device_class: "nvme".into(),
            dev_path: "/dev/nvme2n1".into(),
            total_space: 4 * TIB,
            bytes_used: 1020 * GIB,
            commit_latency_ms: 1,
            apply_latency_ms: 2,
            last_scrub: None,
            last_deep_scrub: None,
        });
        id += 1;
        osds.push(MockCephOsdEntry {
            id,
            host: n.node.clone(),
            status: "up".into(),
            in_cluster: 1,
            device_class: "nvme".into(),
            dev_path: "/dev/nvme3n1".into(),
            total_space: 4 * TIB,
            bytes_used: 1045 * GIB,
            commit_latency_ms: 1,
            apply_latency_ms: 1,
            last_scrub: None,
            last_deep_scrub: None,
        });
        id += 1;
    }
    osds
}

fn seed_mock_pci_mappings(nodes: &[MockNodeInfo]) -> Vec<MockHardwareMapping> {
    let gpu_map: Vec<String> = nodes
        .iter()
        .map(|n| {
            format!(
                "node={},path=0000:41:00.0,id=10de:26b9,iommugroup=18,description=NVIDIA L40S 48GB",
                n.node
            )
        })
        .collect();
    vec![MockHardwareMapping {
        id: "gpu-compute".into(),
        description: "NVIDIA L40S Compute GPU Pool".into(),
        map: gpu_map,
        mdev: 0,
        live_migration_capable: 0,
    }]
}

fn seed_mock_usb_mappings(nodes: &[MockNodeInfo]) -> Vec<MockHardwareMapping> {
    let first_node = nodes.first().map(|n| n.node.as_str()).unwrap_or("pve-01");
    vec![MockHardwareMapping {
        id: "zigbee-usb".into(),
        description: "Sonoff Zigbee 3.0 USB Dongle Plus".into(),
        map: vec![format!("node={first_node},id=10c4:ea60,path=1-4")],
        mdev: 0,
        live_migration_capable: 0,
    }]
}

fn seed_mock_corosync(cluster_name: &str, nodes: &[MockNodeInfo]) -> MockCorosyncState {
    let corosync_nodes: Vec<MockCorosyncNode> = nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| MockCorosyncNode {
            name: n.node.clone(),
            nodeid: (idx + 1) as u32,
            quorum_votes: 1,
            ring0_addr: n.ip.clone(),
            ring1_addr: Some(format!("10.254.0.{}", 11 + idx)),
        })
        .collect();
    let preferred_node = nodes
        .first()
        .map(|n| n.node.clone())
        .unwrap_or_else(|| "pve-01".into());
    let mut hasher = Sha1::new();
    hasher.update(cluster_name.as_bytes());
    let fp_hex = hex::encode(hasher.finalize()).to_ascii_uppercase();
    let fingerprint = fp_hex
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or("00"))
        .collect::<Vec<_>>()
        .join(":");
    MockCorosyncState {
        cluster_name: cluster_name.to_string(),
        config_version: (nodes.len() as u32).max(1),
        preferred_node,
        fingerprint: format!("{fingerprint}:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66"),
        authkey: format!("mock-corosync-authkey-{cluster_name}-ring0-secret-9988"),
        nodes: corosync_nodes,
    }
}

fn compute_mapping_digest(m: &MockHardwareMapping) -> String {
    let mut hasher = Sha1::new();
    hasher.update(m.id.as_bytes());
    hasher.update(b":");
    hasher.update(m.description.as_bytes());
    for entry in &m.map {
        hasher.update(b"|");
        hasher.update(entry.as_bytes());
    }
    hasher.update([m.mdev, m.live_migration_capable]);
    hex::encode(hasher.finalize())
}

fn mapping_to_json(m: &MockHardwareMapping, is_pci: bool) -> serde_json::Value {
    let digest = compute_mapping_digest(m);
    if is_pci {
        serde_json::json!({
            "id": m.id,
            "type": "pci",
            "description": m.description,
            "map": m.map,
            "mdev": m.mdev,
            "live-migration-capable": m.live_migration_capable,
            "digest": digest
        })
    } else {
        serde_json::json!({
            "id": m.id,
            "type": "usb",
            "description": m.description,
            "map": m.map,
            "digest": digest
        })
    }
}

fn extract_mapping_entries(payload: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    if let Some(arr) = payload.get("map").and_then(|v| v.as_array()) {
        return arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Some(s) = payload.get("map").and_then(|v| v.as_str()) {
        return s
            .split('\n')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    Vec::new()
}

fn require_qga_running(state: &MockPveState, node: &str, vmid: u32) -> Result<MockGuest, Response> {
    let guests = state.guests.read().unwrap();
    let Some(g) = guests
        .iter()
        .find(|g| g.node == node && g.guest_type == "qemu" && g.vmid == vmid)
    else {
        return Err(pve_error(StatusCode::NOT_FOUND, "QEMU VM not found"));
    };
    if g.template == 1 {
        return Err(pve_error(
            StatusCode::BAD_REQUEST,
            "QEMU guest agent is not available on templates",
        ));
    }
    let agent_enabled = g.config.get("agent").is_some_and(|v| {
        is_truthy_val(Some(v))
            || v.as_str()
                .is_some_and(|s| s.contains("1") || s.contains("enabled=1"))
    });
    if g.status != "running" || !agent_enabled || !g.agent_running {
        return Err(pve_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "QEMU guest agent is not running",
        ));
    }
    Ok(g.clone())
}

async fn handle_qemu_agent_ping(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = require_qga_running(&ns.shared, &node, vmid) {
        return resp;
    }
    pve_ok(serde_json::json!({ "result": {} }))
}

async fn handle_qemu_agent_fsinfo(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let g = match require_qga_running(&ns.shared, &node, vmid) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let total = g.maxdisk.max(16 * GIB);
    let used = (total as f64 * 0.42) as u64;
    pve_ok(serde_json::json!({
        "result": [
            {
                "name": "sda1",
                "mountpoint": "/",
                "type": "ext4",
                "total-bytes": total,
                "used-bytes": used,
                "disk": [{ "bus-type": "scsi", "dev": "/dev/sda" }]
            },
            {
                "name": "sda15",
                "mountpoint": "/boot/efi",
                "type": "vfat",
                "total-bytes": 512 * 1024 * 1024u64,
                "used-bytes": 18 * 1024 * 1024u64
            }
        ]
    }))
}

async fn handle_qemu_agent_exec(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let g = match require_qga_running(&ns.shared, &node, vmid) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let cmd_vec: Vec<String> = if let Some(arr) = payload.get("command").and_then(|v| v.as_array())
    {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    } else if let Some(s) = payload.get("command").and_then(|v| v.as_str()) {
        s.split_whitespace().map(str::to_string).collect()
    } else {
        Vec::new()
    };
    if cmd_vec.is_empty() || cmd_vec[0].trim().is_empty() {
        return pve_error(StatusCode::BAD_REQUEST, "command is required");
    }
    let input_data = payload
        .get("input-data")
        .or_else(|| payload.get("input_data"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if input_data.len() > 32 * 1024 {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "input-data exceeds maximum 32 KiB limit",
        );
    }

    let bin = cmd_vec[0].trim();
    let args = &cmd_vec[1..];
    let ipv4 = format!("192.168.10.{}", 20 + (vmid % 200));
    let mac = g
        .config
        .get("net0")
        .and_then(|v| v.as_str())
        .and_then(|s| {
            let ps = PropString::parse(s);
            ["virtio", "e1000", "vmxnet3", "rtl8139"]
                .iter()
                .find_map(|m| ps.get(m).map(str::to_string))
        })
        .unwrap_or_else(|| "BC:24:11:10:01:00".to_string());

    let (exitcode, out_data, err_data) = match bin {
        "uname" => {
            if args.iter().any(|a| a == "-a") {
                (
                    0,
                    format!(
                        "Linux {} 6.8.12-8-pve #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\n",
                        g.name
                    ),
                    String::new(),
                )
            } else {
                (0, "Linux\n".to_string(), String::new())
            }
        }
        "ip" => (
            0,
            format!(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    link/ether {mac} brd ff:ff:ff:ff:ff:ff\n    inet {ipv4}/24 brd 192.168.10.255 scope global eth0\n"
            ),
            String::new(),
        ),
        "df" => {
            let total_gb = (g.maxdisk / GIB).max(16);
            let used_gb = (total_gb * 42) / 100;
            let avail_gb = total_gb.saturating_sub(used_gb);
            (
                0,
                format!(
                    "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1       {total_gb}G   {used_gb}G   {avail_gb}G  42% /\ntmpfs           2.0G   16M  2.0G   1% /run\n"
                ),
                String::new(),
            )
        }
        "hostname" => (0, format!("{}\n", g.name), String::new()),
        "whoami" => (0, "root\n".to_string(), String::new()),
        "id" => (
            0,
            "uid=0(root) gid=0(root) groups=0(root)\n".to_string(),
            String::new(),
        ),
        "uptime" => (
            0,
            format!(
                " 14:22:09 up {} days,  4:12,  1 user,  load average: 0.21, 0.18, 0.15\n",
                (g.uptime_base / 86_400).max(1)
            ),
            String::new(),
        ),
        "echo" => (0, format!("{}\n", args.join(" ")), String::new()),
        "cat" => {
            if args.first().map(String::as_str) == Some("/etc/os-release") {
                (
                    0,
                    "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n".to_string(),
                    String::new(),
                )
            } else {
                (0, input_data.to_string(), String::new())
            }
        }
        "true" => (0, String::new(), String::new()),
        "false" => (1, String::new(), String::new()),
        "sh" | "/bin/sh" => {
            if args.first().map(String::as_str) == Some("-c") {
                let script = args.get(1).map(String::as_str).unwrap_or("");
                if script.contains("exit 2") {
                    (
                        2,
                        String::new(),
                        "command exited with status 2\n".to_string(),
                    )
                } else {
                    (0, format!("sh executed: {script}\n"), String::new())
                }
            } else {
                (0, String::new(), String::new())
            }
        }
        other => (127, String::new(), format!("{other}: command not found\n")),
    };

    let pid = ns.shared.next_qga_pid.fetch_add(1, Ordering::AcqRel);
    ns.shared.qga_execs.write().unwrap().insert(
        (vmid, pid),
        MockQgaExecRecord {
            exited: 1,
            exitcode,
            out_data,
            err_data,
        },
    );
    pve_ok(serde_json::json!({ "pid": pid }))
}

#[derive(Deserialize)]
struct MockQgaExecStatusQuery {
    pid: u64,
}

async fn handle_qemu_agent_exec_status(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    Query(query): Query<MockQgaExecStatusQuery>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = require_qga_running(&ns.shared, &node, vmid) {
        return resp;
    }
    let execs = ns.shared.qga_execs.read().unwrap();
    let Some(rec) = execs.get(&(vmid, query.pid)) else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("unknown guest agent exec pid {}", query.pid),
        );
    };
    pve_ok(serde_json::json!({
        "exited": rec.exited,
        "exitcode": rec.exitcode,
        "out-data": rec.out_data,
        "err-data": rec.err_data
    }))
}

async fn handle_qemu_agent_fstrim(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_qga_running(&ns.shared, &node, vmid) {
        return resp;
    }
    let now = current_unix_secs();
    ns.shared.qga_last_fstrim.write().unwrap().insert(vmid, now);
    let _ = ns.shared.record_task(
        &node,
        "qagentfstrim",
        &vmid.to_string(),
        &user,
        vec![
            format!("Executed QEMU Guest Agent fstrim on VM {vmid}"),
            "Trimmed 128 MiB across /".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::json!({
        "result": {
            "paths": [
                { "path": "/", "minimum": 0, "trimmed": 134_217_728u64 }
            ]
        }
    }))
}

async fn handle_qemu_agent_set_user_password(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_qga_running(&ns.shared, &node, vmid) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(username) = opt_nonempty_str(&payload, "username") else {
        return pve_error(StatusCode::BAD_REQUEST, "username is required");
    };
    let Some(pw) = opt_nonempty_str(&payload, "password") else {
        return pve_error(StatusCode::BAD_REQUEST, "password is required");
    };
    let _ = pw.len(); // validated non-empty; NEVER store or log password
    let crypted = is_truthy_val(payload.get("crypted"));
    let now = current_unix_secs();
    ns.shared
        .qga_password_resets
        .write()
        .unwrap()
        .entry(vmid)
        .or_default()
        .push(serde_json::json!({
            "username": username,
            "crypted": crypted,
            "updated_at": now
        }));
    let _ = ns.shared.record_task(
        &node,
        "qagentpasswd",
        &vmid.to_string(),
        &user,
        vec![
            format!("Updated OS password for user '{username}' via QEMU Guest Agent (masked)"),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::json!({ "result": {} }))
}

async fn handle_qemu_spiceproxy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_spiceproxy(ns, headers, method, &node, "qemu", vmid, body)
}

async fn handle_lxc_spiceproxy(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_spiceproxy(ns, headers, method, &node, "lxc", vmid, body)
}

fn handle_guest_spiceproxy(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let g = {
        let guests = ns.shared.guests.read().unwrap();
        let Some(found) = guests
            .iter()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "guest not found");
        };
        found.clone()
    };
    if g.template == 1 {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "SPICE console is not available on templates",
        );
    }
    if g.status != "running" {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("{guest_type} {vmid} is not running"),
        );
    }
    let node_ip = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .find(|n| n.node == node)
        .map(|n| n.ip.clone())
        .unwrap_or_else(|| "10.0.0.10".to_string());
    let payload = parse_pve_payload(&body);
    let proxy_host = opt_nonempty_str(&payload, "proxy").unwrap_or_else(|| node_ip.clone());
    let mut rnd = [0u8; 16];
    rand::rng().fill_bytes(&mut rnd);
    let ts = current_unix_secs();
    let ticket = format!("PVESPICE:{ts:08X}::{}", hex::encode(rnd));
    let pve_port = crate::config::DEFAULT_PVE_PORT;

    pve_ok(serde_json::json!({
        "type": "spice",
        "title": format!("{} {} ({})", guest_type.to_uppercase(), vmid, g.name),
        "host": node_ip,
        "tls-port": 61000,
        "proxy": format!("http://{proxy_host}:3128"),
        "password": ticket,
        "ca": "-----BEGIN CERTIFICATE-----\\nMIIBmTCCAT+gAwIBAgIUPVEMOCKSPICECERT\\n-----END CERTIFICATE-----",
        "host-subject": format!("OU=PVE Cluster Node,O=Proxmox Virtual Environment,CN={node}.local"),
        "toggle-fullscreen": "Shift+F11",
        "release-cursor": "Ctrl+Alt+R",
        "secure-attention": "Ctrl+Alt+Ins",
        "delete-this-file": 1,
        "pve-port": pve_port
    }))
}

async fn handle_node_storage_oci_pull(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let (major, minor) = ns.shared.version_pair();
    if (major, minor) < (8, 4) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!(
                "OCI registry pull requires Proxmox VE 8.4+ (cluster is {})",
                ns.shared.version.version
            ),
        );
    }
    let st_opt = ns
        .shared
        .storages
        .read()
        .unwrap()
        .iter()
        .find(|s| s.node == node && s.storage == storage)
        .cloned();
    let Some(st) = st_opt else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };
    if !st.content.split(',').any(|c| c.trim() == "vztmpl") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("storage '{storage}' does not support 'vztmpl' content"),
        );
    }
    let payload = parse_pve_payload(&body);
    let Some(reference) = opt_nonempty_str(&payload, "reference") else {
        return pve_error(StatusCode::BAD_REQUEST, "OCI image reference is required");
    };
    let raw_name = opt_nonempty_str(&payload, "filename").unwrap_or_else(|| {
        let base = reference
            .rsplit('/')
            .next()
            .unwrap_or("oci-image")
            .split('@')
            .next()
            .unwrap_or("oci-image")
            .replace(':', "-");
        let safe: String = base
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("{safe}.tar.zst")
    });
    let filename = if raw_name.ends_with(".tar.zst")
        || raw_name.ends_with(".tar.gz")
        || raw_name.ends_with(".tar")
    {
        raw_name
    } else {
        format!("{raw_name}.tar.zst")
    };
    let volid = format!("{storage}:vztmpl/{filename}");
    let now = current_unix_secs();
    {
        let mut vols = ns.shared.storage_volumes.write().unwrap();
        vols.retain(|v| !(v.storage == storage && v.volid == volid));
        vols.push(MockStorageVolume {
            storage: storage.clone(),
            node: if st.shared == 1 {
                None
            } else {
                Some(node.clone())
            },
            volid: volid.clone(),
            content: "vztmpl".into(),
            format: "tzst".into(),
            size: 48 * 1024 * 1024,
            ctime: now,
            vmid: None,
            notes: Some(format!("OCI image {reference}")),
            protected: 0,
            sha1: None,
            verification: None,
            backup_payload: None,
        });
    }
    ns.shared
        .adjust_storage_used(&node, &storage, 48 * 1024 * 1024);
    let upid = ns.shared.record_task(
        &node,
        "imgcopy",
        &storage,
        &user,
        vec![
            format!("Pulling OCI image '{reference}' into {volid}..."),
            "Resolving OCI manifest and layers...".into(),
            "Extracted rootfs archive (48 MiB)".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_node_storage_verify(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, storage)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let st_opt = ns
        .shared
        .storages
        .read()
        .unwrap()
        .iter()
        .find(|s| s.node == node && s.storage == storage)
        .cloned();
    let Some(st) = st_opt else {
        return pve_error(StatusCode::NOT_FOUND, "storage not found on node");
    };
    if !st.content.split(',').any(|c| c.trim() == "backup") {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("storage '{storage}' does not hold backup archives"),
        );
    }
    let payload = parse_pve_payload(&body);
    let filter_vol =
        opt_nonempty_str(&payload, "volid").or_else(|| opt_nonempty_str(&payload, "volume"));
    let filter_vmid = opt_u32_val(&payload, "vmid");
    let now = current_unix_secs();
    let upid = ns.shared.record_task(
        &node,
        "verificationjob",
        &storage,
        &user,
        vec![
            format!("Starting PBS backup verification on storage '{storage}'..."),
            "Verifying chunk digests and snapshot manifests...".into(),
            "TASK OK".into(),
        ],
    );
    let mut verified_count = 0usize;
    {
        let mut vols = ns.shared.storage_volumes.write().unwrap();
        for v in vols.iter_mut() {
            if v.storage != storage || v.content != "backup" {
                continue;
            }
            if let Some(ref want_vol) = filter_vol
                && v.volid != *want_vol
            {
                continue;
            }
            if let Some(want_vmid) = filter_vmid
                && v.vmid != Some(want_vmid)
            {
                continue;
            }
            v.verification = Some(serde_json::json!({
                "state": "ok",
                "upid": upid,
                "last_verify": now
            }));
            verified_count += 1;
        }
    }
    if verified_count == 0 && (filter_vol.is_some() || filter_vmid.is_some()) {
        return pve_error(
            StatusCode::NOT_FOUND,
            "no matching backup archive found to verify",
        );
    }
    pve_ok(serde_json::Value::String(upid))
}

fn require_mappings_supported(state: &MockPveState) -> Result<(), Response> {
    let (major, _) = state.version_pair();
    if major < 8 {
        return Err(pve_error(
            StatusCode::BAD_REQUEST,
            "Cluster hardware mappings require Proxmox VE 8.0+",
        ));
    }
    Ok(())
}

async fn handle_cluster_mapping_pci_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    handle_cluster_mapping_list(ns, headers, method, true)
}

async fn handle_cluster_mapping_usb_list(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    handle_cluster_mapping_list(ns, headers, method, false)
}

fn handle_cluster_mapping_list(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    is_pci: bool,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = require_mappings_supported(&ns.shared) {
        return resp;
    }
    let items: Vec<serde_json::Value> = if is_pci {
        ns.shared
            .pci_mappings
            .read()
            .unwrap()
            .iter()
            .map(|m| mapping_to_json(m, true))
            .collect()
    } else {
        ns.shared
            .usb_mappings
            .read()
            .unwrap()
            .iter()
            .map(|m| mapping_to_json(m, false))
            .collect()
    };
    pve_ok(serde_json::Value::Array(items))
}

async fn handle_cluster_mapping_pci_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    handle_cluster_mapping_get(ns, headers, method, &id, true)
}

async fn handle_cluster_mapping_usb_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    handle_cluster_mapping_get(ns, headers, method, &id, false)
}

fn handle_cluster_mapping_get(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    id: &str,
    is_pci: bool,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = require_mappings_supported(&ns.shared) {
        return resp;
    }
    let found = if is_pci {
        ns.shared
            .pci_mappings
            .read()
            .unwrap()
            .iter()
            .find(|m| m.id == id)
            .cloned()
    } else {
        ns.shared
            .usb_mappings
            .read()
            .unwrap()
            .iter()
            .find(|m| m.id == id)
            .cloned()
    };
    match found {
        Some(m) => pve_ok(mapping_to_json(&m, is_pci)),
        None => pve_error(StatusCode::NOT_FOUND, "hardware mapping not found"),
    }
}

async fn handle_cluster_mapping_pci_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    handle_cluster_mapping_create(ns, headers, method, body, true)
}

async fn handle_cluster_mapping_usb_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    handle_cluster_mapping_create(ns, headers, method, body, false)
}

fn handle_cluster_mapping_create(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
    is_pci: bool,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = require_mappings_supported(&ns.shared) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let Some(id) = opt_nonempty_str(&payload, "id") else {
        return pve_error(StatusCode::BAD_REQUEST, "mapping id is required");
    };
    let map = extract_mapping_entries(&payload);
    if map.is_empty() {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "at least one node mapping entry is required",
        );
    }
    let description = payload
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mdev = if is_truthy_val(payload.get("mdev")) {
        1
    } else {
        0
    };
    let live_mig = if is_truthy_val(payload.get("live-migration-capable")) {
        1
    } else {
        0
    };
    let new_item = MockHardwareMapping {
        id: id.clone(),
        description,
        map,
        mdev,
        live_migration_capable: live_mig,
    };
    let lock = if is_pci {
        &ns.shared.pci_mappings
    } else {
        &ns.shared.usb_mappings
    };
    let mut list = lock.write().unwrap();
    if list.iter().any(|m| m.id == id) {
        return pve_error(
            StatusCode::BAD_REQUEST,
            &format!("hardware mapping '{id}' already exists"),
        );
    }
    let json = mapping_to_json(&new_item, is_pci);
    list.push(new_item);
    pve_ok(json)
}

async fn handle_cluster_mapping_pci_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    handle_cluster_mapping_update(ns, headers, method, &id, body, true)
}

async fn handle_cluster_mapping_usb_update(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    handle_cluster_mapping_update(ns, headers, method, &id, body, false)
}

fn handle_cluster_mapping_update(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    id: &str,
    body: Bytes,
    is_pci: bool,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = require_mappings_supported(&ns.shared) {
        return resp;
    }
    let payload = parse_pve_payload(&body);
    let lock = if is_pci {
        &ns.shared.pci_mappings
    } else {
        &ns.shared.usb_mappings
    };
    let mut list = lock.write().unwrap();
    let Some(item) = list.iter_mut().find(|m| m.id == id) else {
        return pve_error(StatusCode::NOT_FOUND, "hardware mapping not found");
    };
    if let Some(digest) = opt_nonempty_str(&payload, "digest")
        && compute_mapping_digest(item) != digest
    {
        return pve_error(StatusCode::CONFLICT, "mapping digest mismatch");
    }
    if let Some(desc) = payload.get("description").and_then(|v| v.as_str()) {
        item.description = desc.to_string();
    }
    let new_map = extract_mapping_entries(&payload);
    if !new_map.is_empty() {
        item.map = new_map;
    }
    if payload.get("mdev").is_some() {
        item.mdev = if is_truthy_val(payload.get("mdev")) {
            1
        } else {
            0
        };
    }
    if payload.get("live-migration-capable").is_some() {
        item.live_migration_capable = if is_truthy_val(payload.get("live-migration-capable")) {
            1
        } else {
            0
        };
    }
    pve_ok(mapping_to_json(item, is_pci))
}

async fn handle_cluster_mapping_pci_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    handle_cluster_mapping_delete(ns, headers, method, &id, true)
}

async fn handle_cluster_mapping_usb_delete(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    handle_cluster_mapping_delete(ns, headers, method, &id, false)
}

fn handle_cluster_mapping_delete(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    id: &str,
    is_pci: bool,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    if let Err(resp) = require_mappings_supported(&ns.shared) {
        return resp;
    }
    let lock = if is_pci {
        &ns.shared.pci_mappings
    } else {
        &ns.shared.usb_mappings
    };
    let mut list = lock.write().unwrap();
    let before = list.len();
    list.retain(|m| m.id != id);
    if list.len() == before {
        return pve_error(StatusCode::NOT_FOUND, "hardware mapping not found");
    }
    pve_ok(serde_json::Value::Null)
}

async fn handle_cluster_config_nodes(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let cs = ns.shared.corosync.read().unwrap();
    let online_map: HashMap<String, bool> = ns
        .shared
        .nodes
        .read()
        .unwrap()
        .iter()
        .map(|n| (n.node.clone(), n.status == "online"))
        .collect();
    let rows: Vec<serde_json::Value> = cs
        .nodes
        .iter()
        .map(|cn| {
            serde_json::json!({
                "name": cn.name,
                "node": cn.name,
                "nodeid": cn.nodeid,
                "quorum_votes": cn.quorum_votes,
                "ring0_addr": cn.ring0_addr,
                "ring1_addr": cn.ring1_addr,
                "online": if *online_map.get(&cn.name).unwrap_or(&true) { 1 } else { 0 }
            })
        })
        .collect();
    pve_ok(serde_json::Value::Array(rows))
}

async fn handle_cluster_config_totem(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let cs = ns.shared.corosync.read().unwrap();
    pve_ok(serde_json::json!({
        "cluster_name": cs.cluster_name,
        "config_version": cs.config_version,
        "interface": {
            "0": { "linknumber": 0, "knet_transport": "udp" },
            "1": { "linknumber": 1, "knet_transport": "udp" }
        },
        "ip_version": "ipv4-6",
        "link_mode": "passive",
        "secauth": "on",
        "version": 2
    }))
}

async fn handle_cluster_config_create(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(clustername) = opt_nonempty_str(&payload, "clustername") else {
        return pve_error(StatusCode::BAD_REQUEST, "clustername is required");
    };
    let link0 = opt_nonempty_str(&payload, "link0");
    let link1 = opt_nonempty_str(&payload, "link1");
    {
        let mut cs = ns.shared.corosync.write().unwrap();
        cs.cluster_name = clustername.clone();
        cs.config_version += 1;
        if let Some(first) = cs.nodes.first_mut() {
            if let Some(l0) = link0 {
                first.ring0_addr = l0;
            }
            if let Some(l1) = link1 {
                first.ring1_addr = Some(l1);
            }
        }
    }
    let upid = ns.shared.record_task(
        &ns.node_name,
        "clustercreate",
        &clustername,
        &user,
        vec![
            format!("Creating Corosync cluster '{clustername}'..."),
            "Writing /etc/pve/corosync.conf...".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_cluster_config_join_get(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    if let Err(resp) = ns.shared.verify_auth(&headers, &method) {
        return resp;
    }
    let cs = ns.shared.corosync.read().unwrap();
    let mut hasher = Sha1::new();
    hasher.update(cs.cluster_name.as_bytes());
    hasher.update(cs.config_version.to_be_bytes());
    let config_digest = hex::encode(hasher.finalize());
    let preferred_addr = cs
        .nodes
        .first()
        .map(|n| n.ring0_addr.clone())
        .unwrap_or_else(|| "10.0.0.10".into());
    let nodelist: Vec<serde_json::Value> = cs
        .nodes
        .iter()
        .map(|cn| {
            serde_json::json!({
                "name": cn.name,
                "nodeid": cn.nodeid,
                "quorum_votes": cn.quorum_votes,
                "ring0_addr": cn.ring0_addr,
                "ring1_addr": cn.ring1_addr,
                "pve_addr": cn.ring0_addr,
                "pve_fp": cs.fingerprint
            })
        })
        .collect();
    pve_ok(serde_json::json!({
        "config_digest": config_digest,
        "preferred_node": cs.preferred_node,
        "ring0_addr": preferred_addr,
        "fingerprint": cs.fingerprint,
        "authkey": cs.authkey,
        "totem": {
            "cluster_name": cs.cluster_name,
            "config_version": cs.config_version,
            "secauth": "on",
            "version": 2
        },
        "nodelist": nodelist
    }))
}

async fn handle_cluster_config_join_post(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(hostname) = opt_nonempty_str(&payload, "hostname") else {
        return pve_error(StatusCode::BAD_REQUEST, "hostname is required");
    };
    let Some(_fp) = opt_nonempty_str(&payload, "fingerprint") else {
        return pve_error(StatusCode::BAD_REQUEST, "fingerprint is required");
    };
    let link0 = opt_nonempty_str(&payload, "link0").unwrap_or_else(|| hostname.clone());
    let link1 = opt_nonempty_str(&payload, "link1");
    let votes = opt_u32_val(&payload, "votes").unwrap_or(1);
    {
        let mut cs = ns.shared.corosync.write().unwrap();
        cs.config_version += 1;
        let next_id = cs.nodes.iter().map(|n| n.nodeid).max().map_or(1, |m| m + 1);
        let node_label = format!("joined-{next_id}");
        if !cs.nodes.iter().any(|n| n.ring0_addr == link0) {
            cs.nodes.push(MockCorosyncNode {
                name: node_label,
                nodeid: next_id,
                quorum_votes: votes,
                ring0_addr: link0,
                ring1_addr: link1,
            });
        }
    }
    let upid = ns.shared.record_task(
        &ns.node_name,
        "clusterjoin",
        &hostname,
        &user,
        vec![
            format!("Joining Corosync cluster peer '{hostname}'..."),
            "Verified TLS fingerprint and updated corosync.conf".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

async fn handle_qemu_remote_migrate(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_remote_migrate(ns, headers, method, &node, "qemu", vmid, body).await
}

async fn handle_lxc_remote_migrate(
    State(ns): State<MockNodeRouterState>,
    headers: HeaderMap,
    method: Method,
    Path((node, vmid)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    handle_guest_remote_migrate(ns, headers, method, &node, "lxc", vmid, body).await
}

async fn handle_guest_remote_migrate(
    ns: MockNodeRouterState,
    headers: HeaderMap,
    method: Method,
    node: &str,
    guest_type: &str,
    vmid: u32,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_fault(&ns) {
        return resp;
    }
    let user = match ns.shared.verify_auth(&headers, &method) {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let payload = parse_pve_payload(&body);
    let Some(endpoint_raw) = opt_nonempty_str(&payload, "target-endpoint") else {
        return pve_error(StatusCode::BAD_REQUEST, "target-endpoint is required");
    };
    let Some(target_storage_raw) = opt_nonempty_str(&payload, "target-storage") else {
        return pve_error(StatusCode::BAD_REQUEST, "target-storage is required");
    };
    let Some(target_bridge_raw) = opt_nonempty_str(&payload, "target-bridge") else {
        return pve_error(StatusCode::BAD_REQUEST, "target-bridge is required");
    };
    let target_storage = target_storage_raw
        .split(':')
        .next_back()
        .unwrap_or(&target_storage_raw)
        .trim()
        .to_string();
    let target_bridge = target_bridge_raw
        .split(':')
        .next_back()
        .unwrap_or(&target_bridge_raw)
        .trim()
        .to_string();
    let delete_source = is_truthy_val(payload.get("delete"));
    let online = is_truthy_val(payload.get("online"));
    let target_vmid = opt_u32_val(&payload, "target-vmid").unwrap_or(vmid);
    let requested_target_node = opt_nonempty_str(&payload, "target-node");

    // Parse target-endpoint property string (host=...,port=...,apitoken=...,scheme=...)
    let mut host = String::new();
    let mut port: u16 = crate::config::DEFAULT_PVE_PORT;
    let mut apitoken = String::new();
    let mut scheme = "http".to_string();
    for part in endpoint_raw.split(',') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "host" => host = v.trim().to_string(),
                "port" => {
                    if let Ok(p) = v.trim().parse::<u16>() {
                        port = p;
                    }
                }
                "apitoken" => apitoken = v.trim().to_string(),
                "scheme" => scheme = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if host.is_empty() || apitoken.is_empty() {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "target-endpoint must include host and apitoken",
        );
    }

    // Snapshot & validate source guest
    let src_guest = {
        let guests = ns.shared.guests.read().unwrap();
        let Some(g) = guests
            .iter()
            .find(|g| g.node == node && g.guest_type == guest_type && g.vmid == vmid)
        else {
            return pve_error(StatusCode::NOT_FOUND, "source guest not found");
        };
        if g.template == 1 {
            return pve_error(
                StatusCode::BAD_REQUEST,
                "cannot remote-migrate a template directly",
            );
        }
        if delete_source && is_truthy_val(g.config.get("protection")) {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!(
                    "can't remote-migrate with delete=1 on {guest_type}/{vmid}: protection is enabled"
                ),
            );
        }
        g.clone()
    };

    let auth_header = if apitoken.starts_with("PVEAPIToken=") {
        apitoken
    } else {
        format!("PVEAPIToken={apitoken}")
    };
    let client = match reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(e) => return pve_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let target_base = format!("{scheme}://{host}:{port}");

    // 1. Discover/validate target node
    let target_nodes_resp = match client
        .get(format!("{target_base}/api2/json/nodes"))
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return pve_error(
                StatusCode::BAD_GATEWAY,
                &format!("target cluster rejected node lookup (HTTP {})", r.status()),
            );
        }
        Err(e) => {
            return pve_error(
                StatusCode::BAD_GATEWAY,
                &format!("failed to reach target cluster: {e}"),
            );
        }
    };
    let nodes_json: serde_json::Value = target_nodes_resp
        .json()
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let target_nodes: Vec<String> = nodes_json
        .get("data")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|n| n.get("node").and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let dest_node = if let Some(req_node) = requested_target_node {
        if !target_nodes.iter().any(|n| n == &req_node) {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("target node '{req_node}' not found on target cluster"),
            );
        }
        req_node
    } else if let Some(first) = target_nodes.first() {
        first.clone()
    } else {
        return pve_error(
            StatusCode::BAD_REQUEST,
            "target cluster has no online nodes",
        );
    };

    // 2. Validate target storage & bridge on dest_node
    let st_ok = client
        .get(format!("{target_base}/api2/json/nodes/{dest_node}/storage"))
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success());
    if let Some(resp) = st_ok {
        let j: serde_json::Value = resp.json().await.unwrap_or_default();
        let has_st = j.get("data").and_then(|v| v.as_array()).is_some_and(|arr| {
            arr.iter()
                .any(|s| s.get("storage").and_then(|v| v.as_str()) == Some(target_storage.as_str()))
        });
        if !has_st {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("target storage '{target_storage}' not found on {dest_node}"),
            );
        }
    }

    let net_ok = client
        .get(format!("{target_base}/api2/json/nodes/{dest_node}/network"))
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success());
    if let Some(resp) = net_ok {
        let j: serde_json::Value = resp.json().await.unwrap_or_default();
        let has_br = j.get("data").and_then(|v| v.as_array()).is_some_and(|arr| {
            arr.iter()
                .any(|b| b.get("iface").and_then(|v| v.as_str()) == Some(target_bridge.as_str()))
        });
        if !has_br {
            return pve_error(
                StatusCode::BAD_REQUEST,
                &format!("target bridge '{target_bridge}' not found on {dest_node}"),
            );
        }
    }

    // 3. Create migrated guest on target cluster
    let disk_gib = (src_guest.maxdisk / GIB).max(8);
    let mem_mib = (src_guest.maxmem / (1024 * 1024)).max(512);
    let mut create_form: Vec<(String, String)> = vec![
        ("vmid".into(), target_vmid.to_string()),
        ("cores".into(), src_guest.maxcpu.max(1).to_string()),
        ("memory".into(), mem_mib.to_string()),
    ];
    if !src_guest.tags.is_empty() {
        create_form.push(("tags".into(), src_guest.tags.clone()));
    }
    if guest_type == "qemu" {
        create_form.push(("name".into(), src_guest.name.clone()));
        create_form.push((
            "ostype".into(),
            src_guest
                .config
                .get("ostype")
                .and_then(|v| v.as_str())
                .unwrap_or("l26")
                .to_string(),
        ));
        create_form.push((
            "scsi0".into(),
            format!("{target_storage}:{disk_gib},discard=on,iothread=1"),
        ));
        create_form.push((
            "net0".into(),
            format!("virtio,bridge={target_bridge},firewall=1"),
        ));
        if src_guest.config.contains_key("agent") {
            create_form.push(("agent".into(), "1".into()));
        }
    } else {
        create_form.push(("hostname".into(), src_guest.name.clone()));
        create_form.push((
            "ostemplate".into(),
            "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst".into(),
        ));
        create_form.push(("rootfs".into(), format!("{target_storage}:{disk_gib}")));
        create_form.push((
            "net0".into(),
            format!("name=eth0,bridge={target_bridge},ip=dhcp"),
        ));
        create_form.push(("unprivileged".into(), "1".into()));
    }
    if src_guest.status == "running" && online {
        create_form.push(("start".into(), "1".into()));
    }

    let create_resp = match client
        .post(format!(
            "{target_base}/api2/json/nodes/{dest_node}/{guest_type}"
        ))
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .form(&create_form)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return pve_error(
                StatusCode::BAD_GATEWAY,
                &format!("failed to create migrated guest on target cluster: {e}"),
            );
        }
    };
    if !create_resp.status().is_success() {
        let st = create_resp.status();
        let err_body = create_resp.text().await.unwrap_or_default();
        return pve_error(
            st,
            &format!("target cluster guest creation failed: {err_body}"),
        );
    }

    // 4. Delete source guest only if delete=1
    if delete_source {
        let mut guests = ns.shared.guests.write().unwrap();
        guests.retain(|g| !(g.node == node && g.guest_type == guest_type && g.vmid == vmid));
    }

    let task_type = if guest_type == "qemu" {
        "qmigrate"
    } else {
        "vzmigrate"
    };
    let upid = ns.shared.record_task(
        node,
        task_type,
        &vmid.to_string(),
        &user,
        vec![
            format!(
                "Remote-migrating {guest_type}/{vmid} ({}) -> {dest_node}:{target_vmid} (storage={target_storage}, bridge={target_bridge}, online={online}, delete_source={delete_source})",
                src_guest.name
            ),
            "Transferred storage volumes and configuration securely (apitoken=[REDACTED])".into(),
            "TASK OK".into(),
        ],
    );
    pve_ok(serde_json::Value::String(upid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pve::client::{PveClient, PveClientOptions, UpstreamAuth};
    use crate::pve::compat::detect_capabilities;

    #[tokio::test]
    async fn mock_cluster_supports_version_capabilities_resources_and_sha1_digest() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let client = PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();

        let auth = UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        };

        let caps = detect_capabilities(&client, &auth).await.unwrap();
        assert_eq!(caps.version.major, 8);
        assert_eq!(caps.version.minor, 4);
        assert!(caps.has_sdn);
        assert!(caps.has_ceph);
        assert!(caps.has_ha);
        assert!(caps.supports_notifications_api);

        let resources: Vec<serde_json::Value> = client
            .get_json("/api2/json/cluster/resources", &auth)
            .await
            .unwrap();
        assert!(resources.len() >= 15);

        let vm100_cfg: serde_json::Value = client
            .get_json("/api2/json/nodes/pve-01/qemu/100/config", &auth)
            .await
            .unwrap();
        let digest = vm100_cfg["digest"].as_str().unwrap();
        assert_eq!(digest.len(), 40);

        let nextid: String = client
            .get_json("/api2/json/cluster/nextid", &auth)
            .await
            .unwrap();
        assert_eq!(nextid, "104");
    }

    #[tokio::test]
    async fn mock_cluster_supports_2fa_and_ticket_renewal() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let client = PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();

        // Step 1: 2FA user gets PVE:!tfa! challenge
        let step1: serde_json::Value = client
            .post_form_json(
                "/api2/json/access/ticket",
                &[
                    ("username".into(), DEFAULT_MOCK_TFA_USER.into()),
                    ("password".into(), DEFAULT_MOCK_TFA_PASSWORD.into()),
                ],
                &UpstreamAuth::None,
            )
            .await
            .unwrap();
        let challenge = step1["ticket"].as_str().unwrap();
        assert!(challenge.starts_with("PVE:!tfa!"));

        // Step 2: Wrong TOTP fails with 401
        let bad = client
            .post_form_json::<serde_json::Value>(
                "/api2/json/access/ticket",
                &[
                    ("username".into(), DEFAULT_MOCK_TFA_USER.into()),
                    ("tfa-challenge".into(), challenge.to_string()),
                    ("password".into(), "totp:000000".into()),
                ],
                &UpstreamAuth::None,
            )
            .await;
        assert!(bad.is_err());

        // Step 3: Valid TOTP issues real ticket
        let step2: serde_json::Value = client
            .post_form_json(
                "/api2/json/access/ticket",
                &[
                    ("username".into(), DEFAULT_MOCK_TFA_USER.into()),
                    ("tfa-challenge".into(), challenge.to_string()),
                    ("password".into(), format!("totp:{DEFAULT_MOCK_TFA_CODE}")),
                ],
                &UpstreamAuth::None,
            )
            .await
            .unwrap();
        let ticket = step2["ticket"].as_str().unwrap();
        assert!(ticket.starts_with("PVE:ops@pve:"));

        // Step 4: Native ticket renewal using active ticket as password
        let renewed: serde_json::Value = client
            .post_form_json(
                "/api2/json/access/ticket",
                &[
                    ("username".into(), DEFAULT_MOCK_TFA_USER.into()),
                    ("password".into(), ticket.to_string()),
                ],
                &UpstreamAuth::None,
            )
            .await
            .unwrap();
        let new_ticket = renewed["ticket"].as_str().unwrap();
        assert!(new_ticket.starts_with("PVE:ops@pve:"));
        assert_ne!(new_ticket, ticket);
    }

    #[tokio::test]
    async fn mock_cluster_rejects_unauthenticated_protected_endpoints() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let client = PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();

        let err = client
            .get_json::<serde_json::Value>("/api2/json/version", &UpstreamAuth::None)
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mock_cluster_supports_task_logs_stop_power_and_pickers() {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let client = PveClient::new(PveClientOptions {
            urls: cluster.urls(),
            insecure: true,
            use_system_proxy: false,
            ..Default::default()
        })
        .unwrap();
        let auth = UpstreamAuth::ApiToken {
            header_value: format!("PVEAPIToken={DEFAULT_MOCK_TOKEN}"),
        };

        // Seeded running task exists with log pagination and stop support
        let tasks: Vec<serde_json::Value> = client
            .get_json("/api2/json/cluster/tasks", &auth)
            .await
            .unwrap();
        let running = tasks
            .iter()
            .find(|t| t.get("endtime").is_none())
            .expect("expected seeded running task");
        let upid = running["upid"].as_str().unwrap().to_string();
        let encoded_upid =
            percent_encoding::utf8_percent_encode(&upid, percent_encoding::NON_ALPHANUMERIC)
                .to_string();

        let status_before: serde_json::Value = client
            .get_json(
                &format!("/api2/json/nodes/pve-01/tasks/{encoded_upid}/status"),
                &auth,
            )
            .await
            .unwrap();
        assert_eq!(status_before["status"], "running");

        let logs_page1: Vec<serde_json::Value> = client
            .get_json(
                &format!("/api2/json/nodes/pve-01/tasks/{encoded_upid}/log?start=0&limit=2"),
                &auth,
            )
            .await
            .unwrap();
        assert_eq!(logs_page1.len(), 2);
        assert_eq!(logs_page1[0]["n"], 1);

        let _stop = client
            .proxy_pve_request(
                reqwest::Method::DELETE,
                &format!("/api2/json/nodes/pve-01/tasks/{encoded_upid}"),
                None,
                Vec::new(),
                &auth,
            )
            .await
            .unwrap();

        let status_after: serde_json::Value = client
            .get_json(
                &format!("/api2/json/nodes/pve-01/tasks/{encoded_upid}/status"),
                &auth,
            )
            .await
            .unwrap();
        assert_eq!(status_after["status"], "stopped");

        // Picker endpoints return bridges, ISOs, and PCI IOMMU groups
        let bridges: Vec<serde_json::Value> = client
            .get_json("/api2/json/nodes/pve-01/network?type=any_bridge", &auth)
            .await
            .unwrap();
        assert!(bridges.iter().any(|b| b["iface"] == "vmbr0"));

        let isos: Vec<serde_json::Value> = client
            .get_json(
                "/api2/json/nodes/pve-01/storage/local/content?content=iso",
                &auth,
            )
            .await
            .unwrap();
        assert!(isos.iter().any(|i| i["content"] == "iso"));

        let pci: Vec<serde_json::Value> = client
            .get_json("/api2/json/nodes/pve-01/hardware/pci", &auth)
            .await
            .unwrap();
        assert!(pci.iter().any(|p| p["iommugroup"] == 14));
    }
}
