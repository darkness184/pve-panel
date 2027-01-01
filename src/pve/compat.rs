use crate::error::AppError;
use crate::pve::client::{PveClient, UpstreamAuth};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Parsed Proxmox VE version from `GET /api2/json/version`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PveVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub raw_version: String,
    pub release: String,
    pub repoid: String,
}

impl PveVersion {
    pub fn parse(raw_version: &str, release: &str, repoid: &str) -> Self {
        let source = if !raw_version.trim().is_empty() {
            raw_version.trim()
        } else {
            release.trim()
        };
        let (major, minor, patch) = parse_version_triplet(source);
        Self {
            major,
            minor,
            patch,
            raw_version: raw_version.to_string(),
            release: release.to_string(),
            repoid: repoid.to_string(),
        }
    }

    pub fn at_least(&self, major: u32, minor: u32) -> bool {
        (self.major, self.minor) >= (major, minor)
    }
}

fn parse_version_triplet(input: &str) -> (u32, u32, u32) {
    let mut parts = input
        .split(['.', '-', '_', '+'])
        .filter(|s| !s.is_empty())
        .map(|part| {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u32>().unwrap_or(0)
        });
    let major = parts.next().unwrap_or(8);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    (major, minor, patch)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum UiTimeframe {
    #[serde(rename = "1H")]
    OneHour,
    #[serde(rename = "24H")]
    TwentyFourHours,
    #[serde(rename = "7D")]
    SevenDays,
    #[serde(rename = "30D")]
    ThirtyDays,
    #[serde(rename = "1Y")]
    OneYear,
    #[serde(rename = "10Y")]
    Decade,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RrdQueryPlan {
    pub pve_timeframe: &'static str,
    pub slice_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmCompatDefaults {
    pub default_cpu_type: String,
    pub auto_mac_prefix: Option<String>,
    pub let_pve_generate_mac: bool,
    pub default_scsi_hw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PveCapabilities {
    pub version: PveVersion,
    pub rrd_v2_timeframes: bool,
    pub supported_rrd_timeframes: Vec<String>,
    pub vm_defaults: VmCompatDefaults,
    pub has_vm_monitor_priv: bool,
    pub supports_guest_agent_granular_privs: bool,
    pub supports_glusterfs: bool,
    pub supports_ha_node_maintenance: bool,
    pub supports_download_url: bool,
    pub supports_ova_esxi_import: bool,
    pub supports_oci_registry_pull: bool,
    pub supports_hardware_mappings: bool,
    pub supports_notifications_api: bool,
    pub has_sdn: bool,
    pub has_ceph: bool,
    pub has_ha: bool,
    pub supported_storage_types: Vec<String>,
    pub permissions: serde_json::Value,
}

impl PveCapabilities {
    pub fn from_version(version: PveVersion) -> Self {
        let rrd_v2_timeframes = version.major >= 9;
        let supported_rrd_timeframes = if rrd_v2_timeframes {
            vec![
                "day".to_string(),
                "month".to_string(),
                "year".to_string(),
                "decade".to_string(),
            ]
        } else {
            vec![
                "hour".to_string(),
                "day".to_string(),
                "week".to_string(),
                "month".to_string(),
                "year".to_string(),
            ]
        };

        let default_cpu_type = if version.major >= 8 {
            "x86-64-v2-AES".to_string()
        } else {
            "kvm64".to_string()
        };
        let auto_mac_prefix = if version.at_least(8, 1) {
            Some("BC:24:11".to_string())
        } else {
            None
        };

        let supports_glusterfs = version.major < 9;
        let mut supported_storage_types = vec![
            "dir".to_string(),
            "lvm".to_string(),
            "lvmthin".to_string(),
            "zfspool".to_string(),
            "nfs".to_string(),
            "cifs".to_string(),
            "pbs".to_string(),
            "rbd".to_string(),
            "cephfs".to_string(),
            "iscsi".to_string(),
        ];
        if supports_glusterfs {
            supported_storage_types.push("glusterfs".to_string());
        }

        Self {
            rrd_v2_timeframes,
            supported_rrd_timeframes,
            vm_defaults: VmCompatDefaults {
                default_cpu_type,
                auto_mac_prefix,
                let_pve_generate_mac: true,
                default_scsi_hw: "virtio-scsi-single".to_string(),
            },
            has_vm_monitor_priv: version.major < 9,
            supports_guest_agent_granular_privs: version.major >= 9,
            supports_glusterfs,
            supports_ha_node_maintenance: version.at_least(9, 3),
            supports_download_url: version.at_least(8, 2),
            supports_ova_esxi_import: version.at_least(8, 2),
            supports_oci_registry_pull: version.at_least(8, 4),
            supports_hardware_mappings: version.at_least(8, 0),
            supports_notifications_api: version.at_least(8, 1),
            has_sdn: false,
            has_ceph: false,
            has_ha: false,
            supported_storage_types,
            permissions: serde_json::json!({}),
            version,
        }
    }

    /// Maps a UI chart timeframe (`1H/24H/7D/30D/1Y/10Y`) onto the PVE version-appropriate
    /// `.../rrddata` query parameter and optional client-side window slice.
    pub fn map_rrd_timeframe(&self, tf: UiTimeframe) -> RrdQueryPlan {
        if self.rrd_v2_timeframes {
            match tf {
                UiTimeframe::OneHour => RrdQueryPlan {
                    pve_timeframe: "day",
                    slice_seconds: Some(3600),
                },
                UiTimeframe::TwentyFourHours => RrdQueryPlan {
                    pve_timeframe: "day",
                    slice_seconds: None,
                },
                UiTimeframe::SevenDays => RrdQueryPlan {
                    pve_timeframe: "month",
                    slice_seconds: Some(7 * 86_400),
                },
                UiTimeframe::ThirtyDays => RrdQueryPlan {
                    pve_timeframe: "month",
                    slice_seconds: None,
                },
                UiTimeframe::OneYear => RrdQueryPlan {
                    pve_timeframe: "year",
                    slice_seconds: None,
                },
                UiTimeframe::Decade => RrdQueryPlan {
                    pve_timeframe: "decade",
                    slice_seconds: None,
                },
            }
        } else {
            match tf {
                UiTimeframe::OneHour => RrdQueryPlan {
                    pve_timeframe: "hour",
                    slice_seconds: None,
                },
                UiTimeframe::TwentyFourHours => RrdQueryPlan {
                    pve_timeframe: "day",
                    slice_seconds: None,
                },
                UiTimeframe::SevenDays => RrdQueryPlan {
                    pve_timeframe: "week",
                    slice_seconds: None,
                },
                UiTimeframe::ThirtyDays => RrdQueryPlan {
                    pve_timeframe: "month",
                    slice_seconds: None,
                },
                UiTimeframe::OneYear | UiTimeframe::Decade => RrdQueryPlan {
                    pve_timeframe: "year",
                    slice_seconds: None,
                },
            }
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct RawVersionData {
    #[serde(default)]
    version: String,
    #[serde(default)]
    release: String,
    #[serde(default)]
    repoid: String,
    #[serde(flatten)]
    _extra: HashMap<String, serde_json::Value>,
}

/// Queries `/api2/json/version`, `/api2/json/access/permissions`, and probes optional
/// feature endpoints (`SDN`, `Notifications`, `Ceph`, `HA`) cleanly handling `404`/`501`.
pub async fn detect_capabilities(
    client: &PveClient,
    auth: &UpstreamAuth,
) -> Result<PveCapabilities, AppError> {
    let raw_ver: RawVersionData = client.get_json("/api2/json/version", auth).await?;
    let version = PveVersion::parse(&raw_ver.version, &raw_ver.release, &raw_ver.repoid);
    let mut caps = PveCapabilities::from_version(version);

    if let Ok(perms) = client
        .get_json::<serde_json::Value>("/api2/json/access/permissions", auth)
        .await
    {
        caps.permissions = perms;
    }

    caps.has_sdn = probe_optional_endpoint(client, "/api2/json/cluster/sdn/vnets", auth).await;
    caps.has_ceph = probe_optional_endpoint(client, "/api2/json/cluster/ceph/status", auth).await;
    caps.has_ha =
        probe_optional_endpoint(client, "/api2/json/cluster/ha/status/current", auth).await;

    if caps.supports_notifications_api {
        caps.supports_notifications_api = probe_optional_endpoint(
            client,
            "/api2/json/cluster/notifications/endpoints/smtp",
            auth,
        )
        .await;
    }

    Ok(caps)
}

async fn probe_optional_endpoint(client: &PveClient, path: &str, auth: &UpstreamAuth) -> bool {
    match client.get_json::<serde_json::Value>(path, auth).await {
        Ok(_) => true,
        Err(AppError::UpstreamStatus { status, .. }) => {
            // 404/501 means endpoint does not exist on this PVE version/install;
            // 500 on Ceph often means Ceph is not initialized.
            !matches!(status.as_u16(), 404 | 500 | 501)
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pve_versions_6_through_9() {
        let v6 = PveVersion::parse("6.4-15", "6.4", "abc");
        assert_eq!((v6.major, v6.minor, v6.patch), (6, 4, 15));

        let v7 = PveVersion::parse("7.4-19", "7.4", "def");
        assert_eq!((v7.major, v7.minor, v7.patch), (7, 4, 19));

        let v8 = PveVersion::parse("8.4.1", "8.4", "ghi");
        assert_eq!((v8.major, v8.minor, v8.patch), (8, 4, 1));

        let v9 = PveVersion::parse("9.3.0", "9.3", "jkl");
        assert_eq!((v9.major, v9.minor, v9.patch), (9, 3, 0));
    }

    #[test]
    fn pve_6_4_and_7_4_capabilities_and_defaults() {
        let caps6 = PveCapabilities::from_version(PveVersion::parse("6.4-15", "6.4", "r0"));
        assert!(!caps6.rrd_v2_timeframes);
        assert!(!caps6.supports_oci_registry_pull);
        assert!(!caps6.supports_hardware_mappings);
        assert!(!caps6.supports_download_url);
        assert!(caps6.supports_glusterfs);

        let caps = PveCapabilities::from_version(PveVersion::parse("7.4-19", "7.4", "r1"));
        assert!(!caps.rrd_v2_timeframes);
        assert_eq!(caps.vm_defaults.default_cpu_type, "kvm64");
        assert_eq!(caps.vm_defaults.auto_mac_prefix, None);
        assert!(caps.has_vm_monitor_priv);
        assert!(!caps.supports_guest_agent_granular_privs);
        assert!(caps.supports_glusterfs);
        assert!(caps.supported_storage_types.contains(&"glusterfs".into()));
        assert!(!caps.supports_download_url);
        assert!(!caps.supports_ova_esxi_import);
        assert!(!caps.supports_oci_registry_pull);
        assert!(!caps.supports_hardware_mappings);
        assert!(!caps.supports_ha_node_maintenance);
        assert_eq!(
            caps.map_rrd_timeframe(UiTimeframe::OneHour),
            RrdQueryPlan {
                pve_timeframe: "hour",
                slice_seconds: None
            }
        );
        assert_eq!(
            caps.map_rrd_timeframe(UiTimeframe::SevenDays),
            RrdQueryPlan {
                pve_timeframe: "week",
                slice_seconds: None
            }
        );
    }

    #[test]
    fn pve_8_3_and_8_4_capabilities_and_defaults() {
        let caps83 = PveCapabilities::from_version(PveVersion::parse("8.3.2", "8.3", "r2a"));
        assert!(caps83.supports_hardware_mappings);
        assert!(caps83.supports_download_url);
        assert!(!caps83.supports_oci_registry_pull);

        let caps = PveCapabilities::from_version(PveVersion::parse("8.4.1", "8.4", "r2"));
        assert!(!caps.rrd_v2_timeframes);
        assert_eq!(caps.vm_defaults.default_cpu_type, "x86-64-v2-AES");
        assert_eq!(
            caps.vm_defaults.auto_mac_prefix.as_deref(),
            Some("BC:24:11")
        );
        assert!(caps.has_vm_monitor_priv);
        assert!(caps.supports_glusterfs);
        assert!(caps.supports_download_url);
        assert!(caps.supports_ova_esxi_import);
        assert!(caps.supports_oci_registry_pull);
        assert!(caps.supports_hardware_mappings);
        assert!(caps.supports_notifications_api);
        assert!(!caps.supports_ha_node_maintenance);
    }

    #[test]
    fn pve_9_0_and_9_3_capabilities_rrd_and_storage() {
        let caps90 = PveCapabilities::from_version(PveVersion::parse("9.0.1", "9.0", "r3"));
        assert!(caps90.rrd_v2_timeframes);
        assert!(!caps90.has_vm_monitor_priv);
        assert!(caps90.supports_guest_agent_granular_privs);
        assert!(!caps90.supports_glusterfs);
        assert!(!caps90.supported_storage_types.contains(&"glusterfs".into()));
        assert!(caps90.supports_oci_registry_pull);
        assert!(caps90.supports_hardware_mappings);
        assert!(!caps90.supports_ha_node_maintenance);
        assert_eq!(
            caps90.map_rrd_timeframe(UiTimeframe::OneHour),
            RrdQueryPlan {
                pve_timeframe: "day",
                slice_seconds: Some(3600)
            }
        );
        assert_eq!(
            caps90.map_rrd_timeframe(UiTimeframe::Decade),
            RrdQueryPlan {
                pve_timeframe: "decade",
                slice_seconds: None
            }
        );

        let caps93 = PveCapabilities::from_version(PveVersion::parse("9.3.0", "9.3", "r4"));
        assert!(caps93.supports_ha_node_maintenance);
        assert!(caps93.supports_oci_registry_pull);
        assert!(caps93.supports_hardware_mappings);
    }
}
