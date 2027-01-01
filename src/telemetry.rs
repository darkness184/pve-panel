//! Panel Self-Resource Footprint & Runtime Mode Telemetry.
//!
//! Pure-Rust (`std` only, zero `unsafe`, zero external crates) self-telemetry collector
//! exposing runtime isolation mode (`Unprivileged LXC` / `Container` / `Host Service`),
//! OS process PID, Linux `/proc/self/statm` resident memory (`rss_memory_bytes`), and
//! monotonic process uptime (`uptime_secs`) to `/api/meta` and `pve-panel doctor`.

use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

pub const RUNTIME_MODE_UNPRIVILEGED_LXC: &str = "Unprivileged LXC";
pub const RUNTIME_MODE_CONTAINER: &str = "Container";
pub const RUNTIME_MODE_HOST_SERVICE: &str = "Host Service";

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfTelemetry {
    pub runtime_mode: String,
    pub pid: u32,
    pub rss_memory_bytes: Option<u64>,
    pub uptime_secs: u64,
}

/// Anchors the monotonic process start clock early during startup.
pub fn init_process_clock() {
    let _ = PROCESS_START.get_or_init(Instant::now);
}

/// Returns monotonic process uptime in whole seconds.
pub fn process_uptime_secs() -> u64 {
    PROCESS_START.get_or_init(Instant::now).elapsed().as_secs()
}

/// Parses Linux `/proc/self/uid_map` lines (`<inside_uid> <outside_uid> <length>`) and
/// returns `true` when the active user namespace is unprivileged (UID 0 mapped to a
/// non-zero host UID, or non-identity mapping).
pub fn parse_uid_map_is_unprivileged(uid_map_text: &str) -> bool {
    let mut parsed_any = false;
    let mut has_root_identity_full = false;
    for line in uid_map_text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(inside_s), Some(outside_s), Some(len_s)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(inside), Ok(outside), Ok(length)) = (
            inside_s.parse::<u64>(),
            outside_s.parse::<u64>(),
            len_s.parse::<u64>(),
        ) else {
            continue;
        };
        if length == 0 {
            continue;
        }
        parsed_any = true;
        if inside == 0 {
            if outside != 0 {
                return true;
            }
            if length >= u32::MAX as u64 {
                has_root_identity_full = true;
            } else {
                return true;
            }
        }
    }
    parsed_any && !has_root_identity_full
}

/// Pure, unit-testable runtime mode classifier distinguishing `Unprivileged LXC`,
/// `Container` (Docker/OCI/Podman/privileged LXC), and `Host Service`.
pub fn detect_runtime_mode_from(
    systemd_container: Option<&str>,
    env_container: Option<&str>,
    cgroup_text: Option<&str>,
    uid_map_text: Option<&str>,
    has_dockerenv: bool,
    has_containerenv: bool,
) -> &'static str {
    let sd_clean = systemd_container
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
    let env_clean = env_container
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
    let cgroup_lower = cgroup_text.map(|s| s.to_ascii_lowercase());

    let is_lxc = sd_clean.is_some_and(|s| s.eq_ignore_ascii_case("lxc"))
        || env_clean.is_some_and(|s| s.eq_ignore_ascii_case("lxc"))
        || cgroup_lower
            .as_deref()
            .is_some_and(|c| c.contains("/lxc/") || c.contains("lxc.payload"));

    let is_other_container = has_dockerenv
        || has_containerenv
        || sd_clean.is_some()
        || env_clean.is_some()
        || cgroup_lower.as_deref().is_some_and(|c| {
            c.contains("docker")
                || c.contains("containerd")
                || c.contains("kubepods")
                || c.contains("libpod")
        });

    let is_unprivileged_userns = uid_map_text.is_some_and(parse_uid_map_is_unprivileged);

    if is_lxc && is_unprivileged_userns {
        RUNTIME_MODE_UNPRIVILEGED_LXC
    } else if is_lxc || is_other_container || is_unprivileged_userns {
        RUNTIME_MODE_CONTAINER
    } else {
        RUNTIME_MODE_HOST_SERVICE
    }
}

#[cfg(target_os = "linux")]
fn read_proc1_container_env() -> Option<String> {
    let bytes = fs::read("/proc/1/environ").ok()?;
    for entry in bytes.split(|&b| b == 0) {
        if let Some(val) = entry.strip_prefix(b"container=")
            && let Ok(s) = std::str::from_utf8(val)
        {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Detects the active runtime mode on the current host.
pub fn detect_runtime_mode() -> &'static str {
    #[cfg(target_os = "linux")]
    let env_container = std::env::var("container")
        .ok()
        .or_else(read_proc1_container_env);
    #[cfg(not(target_os = "linux"))]
    let env_container = std::env::var("container").ok();

    #[cfg(target_os = "linux")]
    let systemd_container = fs::read_to_string("/run/systemd/container").ok();
    #[cfg(not(target_os = "linux"))]
    let systemd_container: Option<String> = None;

    #[cfg(target_os = "linux")]
    let cgroup_text = fs::read_to_string("/proc/self/cgroup").ok();
    #[cfg(not(target_os = "linux"))]
    let cgroup_text: Option<String> = None;

    #[cfg(target_os = "linux")]
    let uid_map_text = fs::read_to_string("/proc/self/uid_map").ok();
    #[cfg(not(target_os = "linux"))]
    let uid_map_text: Option<String> = None;

    let has_dockerenv = Path::new("/.dockerenv").exists();
    let has_containerenv = Path::new("/run/.containerenv").exists();

    detect_runtime_mode_from(
        systemd_container.as_deref(),
        env_container.as_deref(),
        cgroup_text.as_deref(),
        uid_map_text.as_deref(),
        has_dockerenv,
        has_containerenv,
    )
}

/// Parses Linux `/proc/self/auxv` native-endian `(a_type, a_val)` pairs for `AT_PAGESZ` (`6`).
pub fn parse_auxv_pagesize(auxv_bytes: &[u8]) -> Option<u64> {
    const AT_NULL: usize = 0;
    const AT_PAGESZ: usize = 6;
    let word = std::mem::size_of::<usize>();
    let pair = word * 2;
    if pair == 0 || auxv_bytes.len() < pair {
        return None;
    }
    for chunk in auxv_bytes.chunks_exact(pair) {
        let a_type = usize::from_ne_bytes(chunk[..word].try_into().ok()?);
        let a_val = usize::from_ne_bytes(chunk[word..pair].try_into().ok()?);
        if a_type == AT_NULL {
            break;
        }
        if a_type == AT_PAGESZ {
            let sz = a_val as u64;
            if sz >= 4096 && sz.is_power_of_two() && sz <= 16 * 1024 * 1024 {
                return Some(sz);
            }
            return None;
        }
    }
    None
}

/// Parses resident page count (2nd field) from Linux `/proc/self/statm` and multiplies by `page_size_bytes`.
pub fn parse_proc_statm_rss_bytes(statm_text: &str, page_size_bytes: u64) -> Option<u64> {
    if page_size_bytes == 0 || !page_size_bytes.is_power_of_two() {
        return None;
    }
    let mut fields = statm_text.split_whitespace();
    let _size_pages: u64 = fields.next()?.parse().ok()?;
    let resident_pages: u64 = fields.next()?.parse().ok()?;
    resident_pages.checked_mul(page_size_bytes)
}

/// Reads current process resident memory (RSS) in bytes from Linux `/proc/self/statm`.
/// Returns `None` on non-Linux platforms or when `/proc/self/statm` is unavailable.
pub fn read_rss_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let statm = fs::read_to_string("/proc/self/statm").ok()?;
        let page_size = fs::read("/proc/self/auxv")
            .ok()
            .and_then(|b| parse_auxv_pagesize(&b))
            .unwrap_or(4096);
        parse_proc_statm_rss_bytes(&statm, page_size)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Collects a snapshot of the panel's own runtime footprint.
pub fn collect_self_telemetry() -> SelfTelemetry {
    SelfTelemetry {
        runtime_mode: detect_runtime_mode().to_string(),
        pid: std::process::id(),
        rss_memory_bytes: read_rss_memory_bytes(),
        uptime_secs: process_uptime_secs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_map_parser_distinguishes_unprivileged_lxc_from_host() {
        assert!(parse_uid_map_is_unprivileged(
            "         0     100000      65536\n"
        ));
        assert!(parse_uid_map_is_unprivileged("0 0 65536\n"));
        assert!(!parse_uid_map_is_unprivileged(
            "         0          0 4294967295\n"
        ));
        assert!(!parse_uid_map_is_unprivileged(""));
        assert!(!parse_uid_map_is_unprivileged("not a valid uid_map"));
    }

    #[test]
    fn runtime_mode_classifies_unprivileged_lxc_container_and_host_service() {
        // Proxmox VE unprivileged=1 LXC container
        assert_eq!(
            detect_runtime_mode_from(
                Some("lxc\n"),
                None,
                Some("0::/\n"),
                Some("         0     100000      65536\n"),
                false,
                false,
            ),
            RUNTIME_MODE_UNPRIVILEGED_LXC
        );
        // LXC detected via env + unprivileged uid_map
        assert_eq!(
            detect_runtime_mode_from(
                None,
                Some("lxc"),
                None,
                Some("0 100000 65536\n"),
                false,
                false,
            ),
            RUNTIME_MODE_UNPRIVILEGED_LXC
        );
        // Privileged LXC -> Container
        assert_eq!(
            detect_runtime_mode_from(
                Some("lxc\n"),
                Some("lxc"),
                None,
                Some("         0          0 4294967295\n"),
                false,
                false,
            ),
            RUNTIME_MODE_CONTAINER
        );
        // Docker / Podman -> Container
        assert_eq!(
            detect_runtime_mode_from(
                None,
                None,
                Some("0::/docker/abcdef\n"),
                Some("         0          0 4294967295\n"),
                true,
                false,
            ),
            RUNTIME_MODE_CONTAINER
        );
        // Bare-metal / VM Host Service
        assert_eq!(
            detect_runtime_mode_from(
                None,
                None,
                Some("0::/system.slice/pve-panel.service\n"),
                Some("         0          0 4294967295\n"),
                false,
                false,
            ),
            RUNTIME_MODE_HOST_SERVICE
        );
    }

    #[test]
    fn proc_statm_and_auxv_pagesize_parse_accurately() {
        assert_eq!(
            parse_proc_statm_rss_bytes("12400 3584 2100 120 0 1800 0\n", 4096),
            Some(3584 * 4096)
        );
        assert_eq!(
            parse_proc_statm_rss_bytes("12400 1024 512 64 0 500 0", 16384),
            Some(1024 * 16384)
        );
        assert_eq!(parse_proc_statm_rss_bytes("12400", 4096), None);
        assert_eq!(parse_proc_statm_rss_bytes("bad data", 4096), None);
        assert_eq!(parse_proc_statm_rss_bytes("100 50 0 0 0 0 0", 3000), None);

        let mut auxv = Vec::new();
        auxv.extend_from_slice(&(3usize).to_ne_bytes());
        auxv.extend_from_slice(&(0x1000usize).to_ne_bytes());
        auxv.extend_from_slice(&(6usize).to_ne_bytes());
        auxv.extend_from_slice(&(16384usize).to_ne_bytes());
        auxv.extend_from_slice(&(0usize).to_ne_bytes());
        auxv.extend_from_slice(&(0usize).to_ne_bytes());
        assert_eq!(parse_auxv_pagesize(&auxv), Some(16384));

        let mut auxv_empty = Vec::new();
        auxv_empty.extend_from_slice(&(0usize).to_ne_bytes());
        auxv_empty.extend_from_slice(&(0usize).to_ne_bytes());
        assert_eq!(parse_auxv_pagesize(&auxv_empty), None);
    }

    #[test]
    fn collect_self_telemetry_returns_valid_fields() {
        init_process_clock();
        let snap = collect_self_telemetry();
        assert!(matches!(
            snap.runtime_mode.as_str(),
            RUNTIME_MODE_UNPRIVILEGED_LXC | RUNTIME_MODE_CONTAINER | RUNTIME_MODE_HOST_SERVICE
        ));
        assert_eq!(snap.pid, std::process::id());
        #[cfg(target_os = "linux")]
        assert!(snap.rss_memory_bytes.unwrap_or(0) > 0);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(snap.rss_memory_bytes, None);
    }
}
