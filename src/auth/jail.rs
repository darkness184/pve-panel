//! Stage S2: Fail2ban-style per-client-IP login failure jail.
//!
//! Tracks failed authentication attempts (login, 2FA, ticket elevation) within a sliding
//! `login_window_secs` window, bans IPs for `ban_duration_secs` upon reaching
//! `max_login_failures`, and exempts loopback clients (`127.0.0.0/8`, `::1`) in
//! Local / LAN Comfort mode (`public_mode == false`) while enforcing strictly in
//! Public / Internet Fortress mode (`public_mode == true`).

use dashmap::DashMap;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_TRACKED_IPS_BEFORE_PRUNE: usize = 4096;

#[derive(Debug, Default)]
struct IpFailureRecord {
    failures: VecDeque<Instant>,
    banned_until: Option<Instant>,
}

pub struct LoginJail {
    records: DashMap<IpAddr, IpFailureRecord>,
    max_failures: u32,
    window: Duration,
    ban_duration: Duration,
    loopback_exempt: bool,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
}

impl LoginJail {
    pub fn new(
        max_failures: u32,
        login_window_secs: u64,
        ban_duration_secs: u64,
        loopback_exempt: bool,
    ) -> Self {
        Self::with_clock(
            max_failures,
            Duration::from_secs(login_window_secs.max(1)),
            Duration::from_secs(ban_duration_secs.max(1)),
            loopback_exempt,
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
        Self {
            records: DashMap::new(),
            max_failures: max_failures.max(1),
            window: window.max(Duration::from_millis(1)),
            ban_duration: ban_duration.max(Duration::from_millis(1)),
            loopback_exempt,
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

    /// Returns `Ok(())` if `ip` is permitted to attempt authentication, or `Err(retry_after_secs)`
    /// if `ip` is currently banned.
    pub fn check_allowed(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_allowed_with_peer(ip, Some(ip))
    }

    /// Same as `check_allowed`, but requires the real TCP `ConnectInfo` peer IP to be loopback
    /// before granting Local Comfort loopback exemption.
    pub fn check_allowed_with_peer(&self, ip: IpAddr, peer_ip: Option<IpAddr>) -> Result<(), u64> {
        let canon = ip.to_canonical();
        if self.is_exempt_with_peer(canon, peer_ip) {
            return Ok(());
        }
        let now = self.now();
        let mut should_remove = false;
        let result = if let Some(mut entry) = self.records.get_mut(&canon) {
            if let Some(until) = entry.banned_until {
                if now < until {
                    let rem = until.saturating_duration_since(now);
                    let secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
                    Err(secs.max(1))
                } else {
                    entry.banned_until = None;
                    entry.failures.clear();
                    should_remove = true;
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
    /// Returns `Some(retry_after_secs)` when the failure reaches `max_failures` and activates a ban
    /// (never returns `Some` for loopback in Local Comfort mode).
    pub fn record_failure(&self, ip: IpAddr) -> Option<u64> {
        self.record_failure_with_peer(ip, Some(ip))
    }

    /// Same as `record_failure`, but requires the real TCP `ConnectInfo` peer IP to be loopback
    /// before granting Local Comfort loopback exemption.
    pub fn record_failure_with_peer(&self, ip: IpAddr, peer_ip: Option<IpAddr>) -> Option<u64> {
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
                } else {
                    let rem = until.saturating_duration_since(now);
                    let secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
                    return Some(secs.max(1));
                }
            } else {
                entry.banned_until = None;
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

        if entry.failures.len() >= self.max_failures as usize {
            entry.failures.clear();
            entry.banned_until = Some(now + self.ban_duration);
            let secs =
                self.ban_duration.as_secs() + u64::from(self.ban_duration.subsec_nanos() > 0);
            return Some(secs.max(1));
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
            let has_recent = rec
                .failures
                .back()
                .is_some_and(|&t| now.saturating_duration_since(t) < window);
            banned_active || has_recent
        });
    }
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
}
