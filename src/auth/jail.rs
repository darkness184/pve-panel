//! Stage S2 + v0.2.1 (U21-2): Humane progressive per-client-IP login cooldown & brute-force jail.
//!
//! Tracks failed authentication attempts (login, 2FA, ticket elevation) within a sliding
//! `login_window_secs` window using progressive tiers:
//! - Attempts 1–5: 0s delay (normal typo forgiveness)
//! - Attempts 6–7: 15s short cooldown
//! - Attempts 8..(max_login_failures - 1): 60s medium cooldown
//! - Sustained brute-force (>= `max_login_failures`, default 15): `ban_duration_secs` (default 900s) hard ban
//!
//! Exempts loopback clients (`127.0.0.0/8`, `::1`) with a verified loopback TCP peer in
//! Local / LAN Comfort mode (`public_mode == false`), while enforcing strictly in
//! Public / Internet Fortress mode (`public_mode == true`).
//!
//! Admins can clear active cooldowns/bans live without restarting via `pve-panel auth unlock`,
//! which writes an atomic directive file at `<data_dir>/auth_unlock.json`.

use crate::error::AppError;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_TRACKED_IPS_BEFORE_PRUNE: usize = 4096;
pub const PROGRESSIVE_TIER1_START: u32 = 6;
pub const PROGRESSIVE_TIER1_SECS: u64 = 15;
pub const PROGRESSIVE_TIER2_START: u32 = 8;
pub const PROGRESSIVE_TIER2_SECS: u64 = 60;
pub const AUTH_UNLOCK_FILENAME: &str = "auth_unlock.json";

#[derive(Debug, Default)]
struct IpFailureRecord {
    failures: VecDeque<Instant>,
    cooldown_until: Option<Instant>,
    banned_until: Option<Instant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthUnlockDirective {
    epoch_ms: u64,
    all: bool,
    #[serde(default)]
    ips: Vec<String>,
}

pub struct LoginJail {
    records: DashMap<IpAddr, IpFailureRecord>,
    max_failures: u32,
    window: Duration,
    ban_duration: Duration,
    loopback_exempt: bool,
    unlock_file: Option<PathBuf>,
    last_unlock_epoch_ms: AtomicU64,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn ceil_secs(d: Duration) -> u64 {
    (d.as_secs() + u64::from(d.subsec_nanos() > 0)).max(1)
}

impl LoginJail {
    pub fn new(
        max_failures: u32,
        login_window_secs: u64,
        ban_duration_secs: u64,
        loopback_exempt: bool,
    ) -> Self {
        Self::new_with_data_dir(
            max_failures,
            login_window_secs,
            ban_duration_secs,
            loopback_exempt,
            None,
        )
    }

    pub fn new_with_data_dir(
        max_failures: u32,
        login_window_secs: u64,
        ban_duration_secs: u64,
        loopback_exempt: bool,
        data_dir: Option<PathBuf>,
    ) -> Self {
        Self::with_clock_and_data_dir(
            max_failures,
            Duration::from_secs(login_window_secs.max(1)),
            Duration::from_secs(ban_duration_secs.max(1)),
            loopback_exempt,
            data_dir,
            Arc::new(Instant::now),
        )
    }

    pub fn with_clock(
        max_failures: u32,
        window: Duration,
        ban_duration: Duration,
        loopback_exempt: bool,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self::with_clock_and_data_dir(
            max_failures,
            window,
            ban_duration,
            loopback_exempt,
            None,
            clock,
        )
    }

    pub fn with_clock_and_data_dir(
        max_failures: u32,
        window: Duration,
        ban_duration: Duration,
        loopback_exempt: bool,
        data_dir: Option<PathBuf>,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        let unlock_file = data_dir.map(|d| d.join(AUTH_UNLOCK_FILENAME));
        // Ignore any stale unlock directive that existed before this process started
        let initial_epoch = unlock_file
            .as_deref()
            .and_then(read_unlock_directive)
            .map(|d| d.epoch_ms)
            .unwrap_or(0);
        Self {
            records: DashMap::new(),
            max_failures: max_failures.max(1),
            window: window.max(Duration::from_millis(1)),
            ban_duration: ban_duration.max(Duration::from_millis(1)),
            loopback_exempt,
            unlock_file,
            last_unlock_epoch_ms: AtomicU64::new(initial_epoch),
            clock,
        }
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    fn is_exempt_with_peer(&self, client_ip: IpAddr, peer_ip: Option<IpAddr>) -> bool {
        self.loopback_exempt
            && crate::security::is_direct_loopback_peer(peer_ip)
            && client_ip.to_canonical().is_loopback()
    }

    /// Checks `<data_dir>/auth_unlock.json` for a newer `pve-panel auth unlock` directive
    /// and clears matching jailed IP records live without requiring a server restart.
    pub fn apply_pending_unlock_file(&self) {
        let Some(path) = self.unlock_file.as_deref() else {
            return;
        };
        let Some(directive) = read_unlock_directive(path) else {
            return;
        };
        let prev = self.last_unlock_epoch_ms.load(Ordering::Acquire);
        if directive.epoch_ms <= prev {
            return;
        }
        if self
            .last_unlock_epoch_ms
            .compare_exchange(
                prev,
                directive.epoch_ms,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        if directive.all {
            self.records.clear();
        } else {
            for raw_ip in &directive.ips {
                if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                    self.records.remove(&ip.to_canonical());
                }
            }
        }
    }

    /// Unlocks a specific client IP immediately in memory.
    pub fn unlock_ip(&self, ip: IpAddr) -> bool {
        self.records.remove(&ip.to_canonical()).is_some()
    }

    /// Unlocks all tracked client IPs immediately in memory.
    pub fn unlock_all(&self) -> usize {
        let count = self.records.len();
        self.records.clear();
        count
    }

    /// Returns `Ok(())` if `ip` is permitted to attempt authentication, or `Err(retry_after_secs)`
    /// if `ip` is currently in a progressive cooldown or hard ban.
    pub fn check_allowed(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_allowed_with_peer(ip, Some(ip))
    }

    /// Same as `check_allowed`, but requires the real TCP `ConnectInfo` peer IP to be loopback
    /// before granting Local Comfort loopback exemption.
    pub fn check_allowed_with_peer(&self, ip: IpAddr, peer_ip: Option<IpAddr>) -> Result<(), u64> {
        self.apply_pending_unlock_file();
        let canon = ip.to_canonical();
        if self.is_exempt_with_peer(canon, peer_ip) {
            return Ok(());
        }
        let now = self.now();
        let mut should_remove = false;
        let result = if let Some(mut entry) = self.records.get_mut(&canon) {
            if let Some(until) = entry.banned_until {
                if now < until {
                    Err(ceil_secs(until.saturating_duration_since(now)))
                } else {
                    entry.banned_until = None;
                    entry.cooldown_until = None;
                    entry.failures.clear();
                    should_remove = true;
                    Ok(())
                }
            } else if let Some(cool_until) = entry.cooldown_until {
                if now < cool_until {
                    Err(ceil_secs(cool_until.saturating_duration_since(now)))
                } else {
                    // Short progressive cooldown expired; keep failure history within window so
                    // continued brute-force attempts escalate smoothly to tier 2 / hard ban.
                    entry.cooldown_until = None;
                    Ok(())
                }
            } else {
                Ok(())
            }
        } else {
            Ok(())
        };
        if should_remove {
            self.records.remove(&canon);
        }
        result
    }

    /// Records a failed authentication attempt for `ip`.
    /// Returns `Some(retry_after_secs)` when the failure enters a progressive cooldown tier
    /// (`6..=7 -> 15s`, `8..max_failures -> 60s`) or reaches `max_failures` (`ban_duration_secs`).
    /// Never returns `Some` for loopback in Local Comfort mode.
    pub fn record_failure(&self, ip: IpAddr) -> Option<u64> {
        self.record_failure_with_peer(ip, Some(ip))
    }

    /// Same as `record_failure`, but requires the real TCP `ConnectInfo` peer IP to be loopback
    /// before granting Local Comfort loopback exemption.
    pub fn record_failure_with_peer(&self, ip: IpAddr, peer_ip: Option<IpAddr>) -> Option<u64> {
        self.apply_pending_unlock_file();
        let canon = ip.to_canonical();
        let now = self.now();
        let exempt = self.is_exempt_with_peer(canon, peer_ip);

        if self.records.len() >= MAX_TRACKED_IPS_BEFORE_PRUNE {
            self.prune_stale(now);
        }

        let mut entry = self.records.entry(canon).or_default();
        if let Some(until) = entry.banned_until {
            if now < until {
                if exempt {
                    entry.banned_until = None;
                    entry.cooldown_until = None;
                } else {
                    return Some(ceil_secs(until.saturating_duration_since(now)));
                }
            } else {
                entry.banned_until = None;
                entry.cooldown_until = None;
                entry.failures.clear();
            }
        }

        while let Some(&front) = entry.failures.front() {
            if now.saturating_duration_since(front) >= self.window {
                entry.failures.pop_front();
            } else {
                break;
            }
        }
        entry.failures.push_back(now);

        if exempt {
            return None;
        }

        let n = entry.failures.len() as u32;

        // Hard brute-force ban checked first so explicit low thresholds (e.g. --max-login-failures 2)
        // enforce immediately as configured while default 15 uses exact tiers (1-5: 0s, 6-7: 15s,
        // 8-14: 60s, >=15: 900s), and higher custom thresholds scale the free-typo allowance cleanly.
        if n >= self.max_failures {
            entry.failures.clear();
            entry.cooldown_until = None;
            entry.banned_until = Some(now + self.ban_duration);
            return Some(ceil_secs(self.ban_duration));
        }

        let tier1_start = self
            .max_failures
            .saturating_sub(9)
            .max(PROGRESSIVE_TIER1_START);
        let tier2_start = self
            .max_failures
            .saturating_sub(7)
            .max(PROGRESSIVE_TIER2_START);

        if n >= tier2_start {
            let tier2 = Duration::from_secs(PROGRESSIVE_TIER2_SECS).min(self.ban_duration);
            entry.cooldown_until = Some(now + tier2);
            return Some(ceil_secs(tier2));
        }

        if n >= tier1_start {
            let tier1 = Duration::from_secs(PROGRESSIVE_TIER1_SECS).min(self.ban_duration);
            entry.cooldown_until = Some(now + tier1);
            return Some(ceil_secs(tier1));
        }

        None
    }

    /// Resets accumulated failure history for `ip` after a successful authentication.
    pub fn record_success(&self, ip: IpAddr) {
        self.records.remove(&ip.to_canonical());
    }

    fn prune_stale(&self, now: Instant) {
        let window = self.window;
        self.records.retain(|_, rec| {
            let banned_active = rec.banned_until.is_some_and(|u| now < u);
            let cooldown_active = rec.cooldown_until.is_some_and(|u| now < u);
            let has_recent = rec
                .failures
                .back()
                .is_some_and(|&t| now.saturating_duration_since(t) < window);
            banned_active || cooldown_active || has_recent
        });
    }
}

fn read_unlock_directive(path: &Path) -> Option<AuthUnlockDirective> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<AuthUnlockDirective>(&raw).ok()
}

/// CLI handler for `pve-panel auth unlock [--ip <IP>] [--all] [--json]`.
/// Writes an atomic directive file at `<data_dir>/auth_unlock.json` that a running
/// `pve-panel` instance picks up immediately on the next auth check.
pub fn run_cli_auth_unlock(
    data_dir: &Path,
    ip: Option<&str>,
    all: bool,
    json: bool,
) -> Result<(), AppError> {
    if !all && ip.is_none() {
        return Err(AppError::Config(
            "specify --all or --ip <IP> (for example: `pve-panel auth unlock --all` or `pve-panel auth unlock --ip 203.0.113.10`)"
                .to_string(),
        ));
    }

    let mut ips = Vec::new();
    if let Some(raw_ip) = ip {
        let parsed: IpAddr = raw_ip.trim().parse().map_err(|_| {
            AppError::Config(format!(
                "invalid IP address '{raw_ip}': expected IPv4 or IPv6 address"
            ))
        })?;
        ips.push(parsed.to_canonical().to_string());
    }

    std::fs::create_dir_all(data_dir).map_err(|e| {
        AppError::Config(format!(
            "failed to create data_dir '{}': {e}",
            data_dir.display()
        ))
    })?;

    let unlock_path = data_dir.join(AUTH_UNLOCK_FILENAME);
    let prev_epoch = read_unlock_directive(&unlock_path)
        .map(|d| d.epoch_ms)
        .unwrap_or(0);
    let epoch_ms = current_epoch_ms().max(prev_epoch.saturating_add(1));

    let directive = AuthUnlockDirective {
        epoch_ms,
        all,
        ips: ips.clone(),
    };
    let payload = serde_json::to_string_pretty(&directive)
        .map_err(|e| AppError::Config(format!("failed to serialize unlock directive: {e}")))?;

    let tmp_path = data_dir.join(format!("{AUTH_UNLOCK_FILENAME}.tmp"));
    std::fs::write(&tmp_path, format!("{payload}\n")).map_err(|e| {
        AppError::Config(format!(
            "failed to write temporary unlock directive '{}': {e}",
            tmp_path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    std::fs::rename(&tmp_path, &unlock_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        AppError::Config(format!(
            "failed to atomically replace '{}': {e}",
            unlock_path.display()
        ))
    })?;

    if json {
        let out = serde_json::json!({
            "ok": true,
            "scope": if all { "all" } else { "ip" },
            "ips": ips,
            "epoch_ms": epoch_ms,
            "unlock_file": unlock_path.display().to_string(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
    } else if all {
        println!(
            "Unlocked all login cooldowns and IP bans (directive written to {}).",
            unlock_path.display()
        );
    } else {
        println!(
            "Unlocked login cooldown/ban for IP {} (directive written to {}).",
            ips.join(", "),
            unlock_path.display()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn make_manual_clock() -> (Arc<Mutex<Instant>>, Arc<dyn Fn() -> Instant + Send + Sync>) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let reader = Arc::clone(&now);
        let clock: Arc<dyn Fn() -> Instant + Send + Sync> =
            Arc::new(move || *reader.lock().unwrap());
        (now, clock)
    }

    #[test]
    fn s2_jail_enforces_threshold_window_expiry_ban_expiry_and_success_reset() {
        let (now, clock) = make_manual_clock();
        let jail = LoginJail::with_clock(
            3,
            Duration::from_secs(60),
            Duration::from_secs(120),
            true,
            clock,
        );
        let remote: IpAddr = "198.51.100.10".parse().unwrap();

        // Failures under threshold allowed
        assert_eq!(jail.check_allowed(remote), Ok(()));
        assert_eq!(jail.record_failure(remote), None); // 1/3
        assert_eq!(jail.record_failure(remote), None); // 2/3
        assert_eq!(jail.check_allowed(remote), Ok(()));

        // Window expiry clears old failures so next failure is 1/3 again
        *now.lock().unwrap() += Duration::from_secs(61);
        assert_eq!(jail.record_failure(remote), None); // 1/3
        assert_eq!(jail.record_failure(remote), None); // 2/3

        // Success resets counter
        jail.record_success(remote);
        assert_eq!(jail.record_failure(remote), None); // 1/3
        assert_eq!(jail.record_failure(remote), None); // 2/3

        // Threshold failure returns ban (Retry-After = 120s)
        assert_eq!(jail.record_failure(remote), Some(120));
        assert_eq!(jail.check_allowed(remote), Err(120));

        // Halfway through ban: still locked with decreasing Retry-After
        *now.lock().unwrap() += Duration::from_secs(50);
        assert_eq!(jail.check_allowed(remote), Err(70));

        // After ban expires: unblocked cleanly
        *now.lock().unwrap() += Duration::from_secs(71);
        assert_eq!(jail.check_allowed(remote), Ok(()));
    }

    #[test]
    fn s2_jail_exempts_loopback_in_comfort_mode_and_bans_in_public_mode() {
        let (_now, clock1) = make_manual_clock();
        let comfort = LoginJail::with_clock(
            2,
            Duration::from_secs(60),
            Duration::from_secs(300),
            true,
            clock1,
        );
        for ip_str in ["127.0.0.1", "127.0.0.42", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = ip_str.parse().unwrap();
            for _ in 0..10 {
                assert_eq!(comfort.record_failure(ip), None);
                assert_eq!(comfort.check_allowed(ip), Ok(()));
            }
        }

        let (_now2, clock2) = make_manual_clock();
        let public = LoginJail::with_clock(
            2,
            Duration::from_secs(60),
            Duration::from_secs(300),
            false,
            clock2,
        );
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(public.record_failure(lo), None);
        assert_eq!(public.record_failure(lo), Some(300));
        assert_eq!(public.check_allowed(lo), Err(300));
    }

    #[test]
    fn r2_jail_loopback_exemption_requires_real_loopback_tcp_peer() {
        let (_now, clock) = make_manual_clock();
        let comfort = LoginJail::with_clock(
            2,
            Duration::from_secs(60),
            Duration::from_secs(300),
            true,
            clock,
        );
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let remote_peer: IpAddr = "203.0.113.9".parse().unwrap();

        // Spoofed client IP 127.0.0.1 with non-loopback real peer MUST NOT be exempt
        assert_eq!(
            comfort.record_failure_with_peer(lo, Some(remote_peer)),
            None
        );
        assert_eq!(
            comfort.record_failure_with_peer(lo, Some(remote_peer)),
            Some(300)
        );
        assert_eq!(
            comfort.check_allowed_with_peer(lo, Some(remote_peer)),
            Err(300)
        );

        // Absent ConnectInfo (None) also fails closed (not exempt)
        let (_now2, clock2) = make_manual_clock();
        let comfort2 = LoginJail::with_clock(
            2,
            Duration::from_secs(60),
            Duration::from_secs(300),
            true,
            clock2,
        );
        assert_eq!(comfort2.record_failure_with_peer(lo, None), None);
        assert_eq!(comfort2.record_failure_with_peer(lo, None), Some(300));
    }

    #[test]
    fn u21_progressive_cooldown_tiers_and_unlock() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "pve-panel-jail-u21-{}-{}",
            std::process::id(),
            current_epoch_ms()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let (now, clock) = make_manual_clock();
        let jail = LoginJail::with_clock_and_data_dir(
            15,
            Duration::from_secs(600),
            Duration::from_secs(900),
            false,
            Some(tmp_dir.clone()),
            clock,
        );
        let client: IpAddr = "198.51.100.77".parse().unwrap();

        // Attempts 1–5: 0s delay
        for _ in 1..=5 {
            assert_eq!(jail.check_allowed(client), Ok(()));
            assert_eq!(jail.record_failure(client), None);
        }

        // Attempts 6–7: 15s progressive cooldown
        assert_eq!(jail.record_failure(client), Some(15));
        assert_eq!(jail.check_allowed(client), Err(15));
        *now.lock().unwrap() += Duration::from_secs(16);
        assert_eq!(jail.check_allowed(client), Ok(()));

        assert_eq!(jail.record_failure(client), Some(15)); // 7th
        assert_eq!(jail.check_allowed(client), Err(15));
        *now.lock().unwrap() += Duration::from_secs(16);
        assert_eq!(jail.check_allowed(client), Ok(()));

        // Attempts 8–10 (and up to 14): 60s progressive cooldown
        for _ in 8..=14 {
            assert_eq!(jail.record_failure(client), Some(60));
            assert_eq!(jail.check_allowed(client), Err(60));
            *now.lock().unwrap() += Duration::from_secs(61);
            assert_eq!(jail.check_allowed(client), Ok(()));
        }

        // Attempt 15: sustained brute-force triggers full 900s hard ban
        assert_eq!(jail.record_failure(client), Some(900));
        assert_eq!(jail.check_allowed(client), Err(900));

        // Admin `pve-panel auth unlock --ip 198.51.100.77` unlocks live via data_dir directive
        run_cli_auth_unlock(&tmp_dir, Some("198.51.100.77"), false, false).unwrap();
        assert_eq!(jail.check_allowed(client), Ok(()));

        // Re-ban and verify `--all` unlock clears everything
        for _ in 1..=14 {
            let _ = jail.record_failure(client);
        }
        assert_eq!(jail.record_failure(client), Some(900));
        assert_eq!(jail.check_allowed(client), Err(900));
        run_cli_auth_unlock(&tmp_dir, None, true, true).unwrap();
        assert_eq!(jail.check_allowed(client), Ok(()));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
