use crate::pve::client::PveClient;
use crate::pve::compat::PveCapabilities;
use axum::http::HeaderMap;
use dashmap::DashMap;
use rand::RngCore;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

pub const SESSION_COOKIE_NAME: &str = "pve_panel_sid";
pub const CSRF_HEADER_NAME: &str = "X-Panel-CSRF";

pub const PVE_TICKET_TTL: Duration = Duration::from_secs(2 * 3600);
pub const PVE_TICKET_RENEW_AFTER: Duration = Duration::from_secs(90 * 60);
pub const PANEL_SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
pub const TFA_CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
pub const MAX_ACTIVE_SESSIONS: usize = 8_192;
pub const MAX_PENDING_TFA_CHALLENGES: usize = 4_096;
pub const MAX_TFA_CHALLENGE_ATTEMPTS: u32 = 5;

#[derive(Clone)]
pub struct ElevatedTicket {
    pub user: String,
    pub ticket: String,
    pub pve_csrf_token: String,
    pub tfa_verified: bool,
    pub issued_at: Instant,
    pub last_renewed_at: Instant,
    pub expires_at: Instant,
}

impl fmt::Debug for ElevatedTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElevatedTicket")
            .field("user", &self.user)
            .field("ticket", &"[REDACTED]")
            .field("pve_csrf_token", &"[REDACTED]")
            .finish()
    }
}

impl ElevatedTicket {
    pub fn is_valid(&self, now: Instant) -> bool {
        now < self.expires_at
    }

    pub fn remaining_secs(&self, now: Instant) -> Option<u64> {
        self.expires_at
            .checked_duration_since(now)
            .map(|d| d.as_secs())
    }
}

#[derive(Clone)]
pub enum SessionAuthKind {
    PassThroughTicket {
        ticket: String,
        pve_csrf_token: String,
        issued_at: Instant,
        last_renewed_at: Instant,
        ticket_expires_at: Instant,
    },
    Appliance {
        elevated: Option<ElevatedTicket>,
    },
}

impl fmt::Debug for SessionAuthKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PassThroughTicket { .. } => {
                write!(f, "SessionAuthKind::PassThroughTicket([REDACTED])")
            }
            Self::Appliance { elevated } => f
                .debug_struct("SessionAuthKind::Appliance")
                .field("has_elevated", &elevated.is_some())
                .finish(),
        }
    }
}

#[derive(Clone)]
pub struct PanelSession {
    pub session_id: String,
    pub csrf_token: String,
    pub username: String,
    pub realm: String,
    pub primary_cluster_id: String,
    pub kind: SessionAuthKind,
    pub cluster_tickets: HashMap<String, ElevatedTicket>,
    pub tfa_verified: bool,
    pub remember_me: bool,
    pub created_at: Instant,
    pub last_seen_at: Instant,
    pub expires_at: Instant,
}

impl fmt::Debug for PanelSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PanelSession")
            .field("session_id", &"[REDACTED]")
            .field("csrf_token", &"[REDACTED]")
            .field("username", &self.username)
            .field("realm", &self.realm)
            .field("primary_cluster_id", &self.primary_cluster_id)
            .field("tfa_verified", &self.tfa_verified)
            .field("remember_me", &self.remember_me)
            .field("kind", &self.kind)
            .field(
                "cluster_ticket_ids",
                &self.cluster_tickets.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl PanelSession {
    pub fn is_expired(&self, now: Instant) -> bool {
        if now >= self.expires_at {
            return true;
        }
        match &self.kind {
            SessionAuthKind::PassThroughTicket {
                ticket_expires_at, ..
            } => now >= *ticket_expires_at,
            SessionAuthKind::Appliance { .. } => false,
        }
    }

    pub fn is_expired_with_idle(&self, now: Instant, idle_timeout: Duration) -> bool {
        if self.is_expired(now) {
            return true;
        }
        now.saturating_duration_since(self.last_seen_at) >= idle_timeout
    }

    pub fn has_valid_ticket(&self, now: Instant) -> bool {
        match &self.kind {
            SessionAuthKind::PassThroughTicket {
                ticket_expires_at, ..
            } => now < *ticket_expires_at,
            SessionAuthKind::Appliance { elevated } => {
                elevated.as_ref().is_some_and(|e| e.is_valid(now))
            }
        }
    }

    pub fn ticket_user(&self, now: Instant) -> Option<String> {
        match &self.kind {
            SessionAuthKind::PassThroughTicket {
                ticket_expires_at, ..
            } if now < *ticket_expires_at => Some(self.username.clone()),
            SessionAuthKind::Appliance {
                elevated: Some(elev),
            } if elev.is_valid(now) => Some(elev.user.clone()),
            _ => None,
        }
    }

    pub fn ticket_expires_in_secs(&self, now: Instant) -> Option<u64> {
        match &self.kind {
            SessionAuthKind::PassThroughTicket {
                ticket_expires_at, ..
            } => ticket_expires_at
                .checked_duration_since(now)
                .map(|d| d.as_secs()),
            SessionAuthKind::Appliance {
                elevated: Some(elev),
            } => elev.remaining_secs(now),
            _ => None,
        }
    }

    pub fn has_valid_ticket_for_cluster(&self, cluster_id: &str, now: Instant) -> bool {
        if let Some(elev) = self.cluster_tickets.get(cluster_id)
            && elev.is_valid(now)
        {
            return true;
        }
        if cluster_id == self.primary_cluster_id {
            return self.has_valid_ticket(now);
        }
        false
    }

    pub fn ticket_user_for_cluster(&self, cluster_id: &str, now: Instant) -> Option<String> {
        if let Some(elev) = self.cluster_tickets.get(cluster_id)
            && elev.is_valid(now)
        {
            return Some(elev.user.clone());
        }
        if cluster_id == self.primary_cluster_id {
            return self.ticket_user(now);
        }
        None
    }

    pub fn ticket_expires_in_secs_for_cluster(
        &self,
        cluster_id: &str,
        now: Instant,
    ) -> Option<u64> {
        if let Some(elev) = self.cluster_tickets.get(cluster_id)
            && elev.is_valid(now)
        {
            return elev.remaining_secs(now);
        }
        if cluster_id == self.primary_cluster_id {
            return self.ticket_expires_in_secs(now);
        }
        None
    }
}

#[derive(Debug, Clone)]
pub enum PendingTfaPurpose {
    LoginModeA,
    ElevateExistingSession { session_id: String },
}

#[derive(Clone)]
pub struct PendingTfaChallenge {
    pub challenge_id: String,
    pub cluster_id: String,
    pub pve: Arc<PveClient>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
    pub username: String,
    pub tfa_ticket: String,
    pub pve_csrf_token: String,
    pub remember_me: bool,
    pub purpose: PendingTfaPurpose,
    pub failed_attempts: u32,
    pub expires_at: Instant,
}

impl fmt::Debug for PendingTfaChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingTfaChallenge")
            .field("challenge_id", &self.challenge_id)
            .field("cluster_id", &self.cluster_id)
            .field("username", &self.username)
            .field("tfa_ticket", &"[REDACTED]")
            .field("remember_me", &self.remember_me)
            .field("failed_attempts", &self.failed_attempts)
            .field("purpose", &self.purpose)
            .finish()
    }
}

pub struct SessionStore {
    sessions: DashMap<String, PanelSession>,
    tfa_challenges: DashMap<String, PendingTfaChallenge>,
    idle_timeout: Duration,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self::with_idle_timeout(Duration::from_secs(
            crate::config::DEFAULT_SESSION_IDLE_MINS * 60,
        ))
    }

    pub fn with_idle_timeout(idle_timeout: Duration) -> Self {
        Self {
            sessions: DashMap::new(),
            tfa_challenges: DashMap::new(),
            idle_timeout: if idle_timeout.is_zero() {
                Duration::from_millis(1)
            } else {
                idle_timeout
            },
        }
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub fn create_passthrough_session(
        &self,
        username: String,
        ticket: String,
        pve_csrf_token: String,
    ) -> PanelSession {
        self.create_passthrough_session_for_cluster(
            "default".to_string(),
            username,
            ticket,
            pve_csrf_token,
        )
    }

    pub fn create_passthrough_session_for_cluster(
        &self,
        primary_cluster_id: String,
        username: String,
        ticket: String,
        pve_csrf_token: String,
    ) -> PanelSession {
        self.create_passthrough_session_with_ttl(
            primary_cluster_id,
            username,
            ticket,
            pve_csrf_token,
            false,
            PANEL_SESSION_TTL,
        )
    }

    pub fn create_passthrough_session_with_ttl(
        &self,
        primary_cluster_id: String,
        username: String,
        ticket: String,
        pve_csrf_token: String,
        remember_me: bool,
        session_ttl: Duration,
    ) -> PanelSession {
        self.create_passthrough_session_with_ttl_and_tfa(
            primary_cluster_id,
            username,
            ticket,
            pve_csrf_token,
            remember_me,
            session_ttl,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_passthrough_session_with_ttl_and_tfa(
        &self,
        primary_cluster_id: String,
        username: String,
        ticket: String,
        pve_csrf_token: String,
        remember_me: bool,
        session_ttl: Duration,
        tfa_verified: bool,
    ) -> PanelSession {
        let now = Instant::now();
        self.enforce_session_capacity(now);
        let realm = extract_realm(&username);
        let ttl = session_ttl.max(PANEL_SESSION_TTL);
        let session = PanelSession {
            session_id: generate_random_hex(32),
            csrf_token: generate_random_hex(32),
            username,
            realm,
            primary_cluster_id,
            kind: SessionAuthKind::PassThroughTicket {
                ticket,
                pve_csrf_token,
                issued_at: now,
                last_renewed_at: now,
                ticket_expires_at: now + PVE_TICKET_TTL,
            },
            cluster_tickets: HashMap::new(),
            tfa_verified,
            remember_me,
            created_at: now,
            last_seen_at: now,
            expires_at: now + ttl,
        };
        self.sessions
            .insert(session.session_id.clone(), session.clone());
        session
    }

    pub fn create_appliance_session(&self, username: String) -> PanelSession {
        self.create_appliance_session_for_cluster("default".to_string(), username)
    }

    pub fn create_appliance_session_for_cluster(
        &self,
        primary_cluster_id: String,
        username: String,
    ) -> PanelSession {
        self.create_appliance_session_with_ttl(
            primary_cluster_id,
            username,
            false,
            PANEL_SESSION_TTL,
        )
    }

    pub fn create_appliance_session_with_ttl(
        &self,
        primary_cluster_id: String,
        username: String,
        remember_me: bool,
        session_ttl: Duration,
    ) -> PanelSession {
        let now = Instant::now();
        self.enforce_session_capacity(now);
        let realm = extract_realm(&username);
        let ttl = session_ttl.max(PANEL_SESSION_TTL);
        let session = PanelSession {
            session_id: generate_random_hex(32),
            csrf_token: generate_random_hex(32),
            username,
            realm,
            primary_cluster_id,
            kind: SessionAuthKind::Appliance { elevated: None },
            cluster_tickets: HashMap::new(),
            tfa_verified: false,
            remember_me,
            created_at: now,
            last_seen_at: now,
            expires_at: now + ttl,
        };
        self.sessions
            .insert(session.session_id.clone(), session.clone());
        session
    }

    fn enforce_session_capacity(&self, now: Instant) {
        if self.sessions.len() < MAX_ACTIVE_SESSIONS {
            return;
        }
        let idle = self.idle_timeout;
        self.sessions
            .retain(|_, s| !s.is_expired_with_idle(now, idle));
        while self.sessions.len() >= MAX_ACTIVE_SESSIONS {
            let oldest_sid = self
                .sessions
                .iter()
                .min_by_key(|e| e.value().last_seen_at)
                .map(|e| e.key().clone());
            match oldest_sid {
                Some(sid) => {
                    self.sessions.remove(&sid);
                }
                None => break,
            }
        }
    }

    fn enforce_tfa_capacity(&self, now: Instant) {
        if self.tfa_challenges.len() < MAX_PENDING_TFA_CHALLENGES {
            return;
        }
        self.tfa_challenges.retain(|_, c| now < c.expires_at);
        while self.tfa_challenges.len() >= MAX_PENDING_TFA_CHALLENGES {
            let oldest_cid = self
                .tfa_challenges
                .iter()
                .min_by_key(|e| e.value().expires_at)
                .map(|e| e.key().clone());
            match oldest_cid {
                Some(cid) => {
                    self.tfa_challenges.remove(&cid);
                }
                None => break,
            }
        }
    }

    /// Non-mutating lookup of username for audit logging (does not refresh `last_seen_at`).
    pub fn peek_username(&self, session_id: &str) -> Option<String> {
        let now = Instant::now();
        let entry = self.sessions.get(session_id)?;
        if entry.is_expired_with_idle(now, self.idle_timeout) {
            return None;
        }
        Some(entry.username.clone())
    }

    pub fn get_valid(&self, session_id: &str) -> Option<PanelSession> {
        let now = Instant::now();
        let mut entry = self.sessions.get_mut(session_id)?;
        if entry.is_expired_with_idle(now, self.idle_timeout) {
            drop(entry);
            self.sessions.remove(session_id);
            return None;
        }
        entry.last_seen_at = now;
        Some(entry.clone())
    }

    pub fn first_valid_session(&self) -> Option<PanelSession> {
        let now = Instant::now();
        for item in self.sessions.iter() {
            let sess = item.value();
            if !sess.is_expired_with_idle(now, self.idle_timeout) {
                return Some(sess.clone());
            }
        }
        None
    }

    pub fn first_valid_session_for_cluster(&self, cluster_id: &str) -> Option<PanelSession> {
        let now = Instant::now();
        for item in self.sessions.iter() {
            let sess = item.value();
            if !sess.is_expired_with_idle(now, self.idle_timeout)
                && sess.has_valid_ticket_for_cluster(cluster_id, now)
            {
                return Some(sess.clone());
            }
        }
        None
    }

    pub fn remove(&self, session_id: &str) -> Option<PanelSession> {
        self.sessions.remove(session_id).map(|(_, v)| v)
    }

    pub fn set_elevated_ticket(
        &self,
        session_id: &str,
        ticket_user: String,
        ticket: String,
        pve_csrf_token: String,
    ) -> Option<PanelSession> {
        let primary = self
            .sessions
            .get(session_id)
            .map(|e| e.primary_cluster_id.clone())?;
        self.set_cluster_ticket(session_id, &primary, ticket_user, ticket, pve_csrf_token)
    }

    pub fn set_cluster_ticket(
        &self,
        session_id: &str,
        cluster_id: &str,
        ticket_user: String,
        ticket: String,
        pve_csrf_token: String,
    ) -> Option<PanelSession> {
        self.set_cluster_ticket_with_tfa(
            session_id,
            cluster_id,
            ticket_user,
            ticket,
            pve_csrf_token,
            false,
        )
    }

    pub fn set_cluster_ticket_with_tfa(
        &self,
        session_id: &str,
        cluster_id: &str,
        ticket_user: String,
        ticket: String,
        pve_csrf_token: String,
        tfa_verified: bool,
    ) -> Option<PanelSession> {
        let now = Instant::now();
        let mut entry = self.sessions.get_mut(session_id)?;
        if entry.is_expired_with_idle(now, self.idle_timeout) {
            drop(entry);
            self.sessions.remove(session_id);
            return None;
        }
        entry.last_seen_at = now;
        if tfa_verified {
            entry.tfa_verified = true;
        }
        let elevated = ElevatedTicket {
            user: ticket_user,
            ticket,
            pve_csrf_token,
            tfa_verified,
            issued_at: now,
            last_renewed_at: now,
            expires_at: now + PVE_TICKET_TTL,
        };
        entry
            .cluster_tickets
            .insert(cluster_id.to_string(), elevated.clone());
        if cluster_id == entry.primary_cluster_id {
            match &mut entry.kind {
                SessionAuthKind::Appliance { elevated: slot } => {
                    *slot = Some(elevated);
                }
                SessionAuthKind::PassThroughTicket {
                    ticket: t,
                    pve_csrf_token: c,
                    last_renewed_at,
                    ticket_expires_at,
                    ..
                } => {
                    *t = elevated.ticket;
                    *c = elevated.pve_csrf_token;
                    *last_renewed_at = now;
                    *ticket_expires_at = elevated.expires_at;
                }
            }
        }
        Some(entry.clone())
    }

    pub fn clear_elevated_ticket(&self, session_id: &str) {
        if let Some(mut entry) = self.sessions.get_mut(session_id) {
            let primary = entry.primary_cluster_id.clone();
            entry.cluster_tickets.remove(&primary);
            if let SessionAuthKind::Appliance { elevated } = &mut entry.kind {
                *elevated = None;
            }
        }
    }

    pub fn clear_cluster_ticket(&self, session_id: &str, cluster_id: &str) {
        if let Some(mut entry) = self.sessions.get_mut(session_id) {
            entry.cluster_tickets.remove(cluster_id);
            if cluster_id == entry.primary_cluster_id
                && let SessionAuthKind::Appliance { elevated } = &mut entry.kind
            {
                *elevated = None;
            }
        }
    }

    pub fn purge_cluster_tickets(&self, cluster_id: &str) {
        for mut item in self.sessions.iter_mut() {
            item.value_mut().cluster_tickets.remove(cluster_id);
        }
    }

    pub fn update_renewed_ticket(
        &self,
        session_id: &str,
        new_ticket: String,
        new_pve_csrf: String,
    ) -> bool {
        let Some(primary_cid) = self
            .sessions
            .get(session_id)
            .map(|e| e.primary_cluster_id.clone())
        else {
            return false;
        };
        self.update_renewed_ticket_for_cluster(session_id, &primary_cid, new_ticket, new_pve_csrf)
    }

    pub fn update_renewed_ticket_for_cluster(
        &self,
        session_id: &str,
        cluster_id: &str,
        new_ticket: String,
        new_pve_csrf: String,
    ) -> bool {
        let now = Instant::now();
        let Some(mut entry) = self.sessions.get_mut(session_id) else {
            return false;
        };
        let mut updated = false;
        if let Some(grant) = entry.cluster_tickets.get_mut(cluster_id) {
            grant.ticket = new_ticket.clone();
            grant.pve_csrf_token = new_pve_csrf.clone();
            grant.last_renewed_at = now;
            grant.expires_at = now + PVE_TICKET_TTL;
            updated = true;
        }
        if cluster_id == entry.primary_cluster_id {
            match &mut entry.kind {
                SessionAuthKind::PassThroughTicket {
                    ticket,
                    pve_csrf_token,
                    last_renewed_at,
                    ticket_expires_at,
                    ..
                } => {
                    *ticket = new_ticket;
                    *pve_csrf_token = new_pve_csrf;
                    *last_renewed_at = now;
                    *ticket_expires_at = now + PVE_TICKET_TTL;
                    updated = true;
                }
                SessionAuthKind::Appliance {
                    elevated: Some(elev),
                } => {
                    elev.ticket = new_ticket;
                    elev.pve_csrf_token = new_pve_csrf;
                    elev.last_renewed_at = now;
                    elev.expires_at = now + PVE_TICKET_TTL;
                    updated = true;
                }
                _ => {}
            }
        }
        updated
    }

    /// Snapshots sessions with active tickets whose `last_renewed_at` is at least `threshold` old.
    /// Returns `(session_id, cluster_id, username, current_ticket)` tuples strictly scoped to the
    /// cluster that issued each ticket.
    pub fn collect_due_ticket_renewals(
        &self,
        threshold: Duration,
    ) -> Vec<(String, String, String, String)> {
        let now = Instant::now();
        let mut due = Vec::new();
        for item in self.sessions.iter() {
            let sid = item.key();
            let sess = item.value();
            if sess.is_expired_with_idle(now, self.idle_timeout) {
                continue;
            }
            let mut seen_primary = false;
            for (cid, grant) in &sess.cluster_tickets {
                if cid == &sess.primary_cluster_id {
                    seen_primary = true;
                }
                if grant.is_valid(now)
                    && now.saturating_duration_since(grant.last_renewed_at) >= threshold
                {
                    due.push((
                        sid.clone(),
                        cid.clone(),
                        grant.user.clone(),
                        grant.ticket.clone(),
                    ));
                }
            }
            if !seen_primary {
                match &sess.kind {
                    SessionAuthKind::PassThroughTicket {
                        ticket,
                        last_renewed_at,
                        ticket_expires_at,
                        ..
                    } if now < *ticket_expires_at
                        && now.saturating_duration_since(*last_renewed_at) >= threshold =>
                    {
                        due.push((
                            sid.clone(),
                            sess.primary_cluster_id.clone(),
                            sess.username.clone(),
                            ticket.clone(),
                        ));
                    }
                    SessionAuthKind::Appliance {
                        elevated: Some(elev),
                    } if elev.is_valid(now)
                        && now.saturating_duration_since(elev.last_renewed_at) >= threshold =>
                    {
                        due.push((
                            sid.clone(),
                            sess.primary_cluster_id.clone(),
                            elev.user.clone(),
                            elev.ticket.clone(),
                        ));
                    }
                    _ => {}
                }
            }
        }
        due
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_tfa_challenge(
        &self,
        cluster_id: String,
        pve: Arc<PveClient>,
        capabilities: Arc<RwLock<Option<PveCapabilities>>>,
        username: String,
        tfa_ticket: String,
        pve_csrf_token: String,
        remember_me: bool,
        purpose: PendingTfaPurpose,
    ) -> PendingTfaChallenge {
        let now = Instant::now();
        self.enforce_tfa_capacity(now);
        let challenge = PendingTfaChallenge {
            challenge_id: generate_random_hex(24),
            cluster_id,
            pve,
            capabilities,
            username,
            tfa_ticket,
            pve_csrf_token,
            remember_me,
            purpose,
            failed_attempts: 0,
            expires_at: now + TFA_CHALLENGE_TTL,
        };
        self.tfa_challenges
            .insert(challenge.challenge_id.clone(), challenge.clone());
        challenge
    }

    pub fn take_tfa_challenge(&self, challenge_id: &str) -> Option<PendingTfaChallenge> {
        let (_, ch) = self.tfa_challenges.remove(challenge_id)?;
        if Instant::now() >= ch.expires_at {
            return None;
        }
        Some(ch)
    }

    pub fn restore_tfa_challenge(&self, challenge: PendingTfaChallenge) {
        let now = Instant::now();
        if now < challenge.expires_at && challenge.failed_attempts < MAX_TFA_CHALLENGE_ATTEMPTS {
            self.enforce_tfa_capacity(now);
            self.tfa_challenges
                .insert(challenge.challenge_id.clone(), challenge);
        }
    }

    pub fn purge_expired(&self) {
        let now = Instant::now();
        let idle = self.idle_timeout;
        self.sessions
            .retain(|_, s| !s.is_expired_with_idle(now, idle));
        self.tfa_challenges.retain(|_, c| now < c.expires_at);
    }

    #[cfg(test)]
    pub fn force_backdate_renewal(&self, session_id: &str, age: Duration) {
        if let Some(mut entry) = self.sessions.get_mut(session_id) {
            let back = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
            match &mut entry.kind {
                SessionAuthKind::PassThroughTicket {
                    last_renewed_at, ..
                } => *last_renewed_at = back,
                SessionAuthKind::Appliance {
                    elevated: Some(elev),
                } => elev.last_renewed_at = back,
                _ => {}
            }
        }
    }

    #[cfg(test)]
    pub fn force_backdate_last_seen(&self, session_id: &str, age: Duration) {
        if let Some(mut entry) = self.sessions.get_mut(session_id) {
            entry.last_seen_at = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        }
    }
}

pub fn generate_random_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Constant-time equality comparison for CSRF tokens and panel passwords.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(axum::http::header::COOKIE) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(';') {
                if let Some((k, v)) = part.trim().split_once('=')
                    && k.trim() == SESSION_COOKIE_NAME
                {
                    let trimmed = v.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 128
                        && trimmed
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn is_https_request(
    headers: &HeaderMap,
    peer_ip: Option<std::net::IpAddr>,
    trusted_proxies: &[crate::config::IpNet],
    tls_enabled: bool,
) -> bool {
    crate::security::is_https_request(headers, peer_ip, trusted_proxies, tls_enabled)
}

pub fn build_session_set_cookie_with_max_age(
    session_id: &str,
    secure: bool,
    max_age_secs: Option<u64>,
) -> String {
    let mut cookie =
        format!("{SESSION_COOKIE_NAME}={session_id}; Path=/; HttpOnly; SameSite=Strict");
    if let Some(secs) = max_age_secs {
        cookie.push_str(&format!("; Max-Age={secs}"));
    }
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn build_session_set_cookie(session_id: &str, secure: bool) -> String {
    build_session_set_cookie_with_max_age(session_id, secure, None)
}

pub fn build_clear_session_cookie(secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure")
    } else {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
    }
}

fn extract_realm(username: &str) -> String {
    username
        .split_once('@')
        .map(|(_, realm)| realm.to_string())
        .unwrap_or_else(|| "pam".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_checks_exact_bytes() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn session_cookie_attributes_are_httponly_and_samesite_strict() {
        let http_cookie = build_session_set_cookie("abc123", false);
        assert!(http_cookie.contains("pve_panel_sid=abc123"));
        assert!(http_cookie.contains("HttpOnly"));
        assert!(http_cookie.contains("SameSite=Strict"));
        assert!(!http_cookie.contains("Secure"));

        let https_cookie = build_session_set_cookie("abc123", true);
        assert!(https_cookie.contains("Secure"));
        assert!(!https_cookie.contains("Max-Age"));

        let persistent = build_session_set_cookie_with_max_age("abc123", true, Some(604_800));
        assert!(persistent.contains("Max-Age=604800"));
        assert!(persistent.contains("Secure"));
        assert!(persistent.contains("HttpOnly"));
        assert!(persistent.contains("SameSite=Strict"));

        let clear_secure = build_clear_session_cookie(true);
        assert!(clear_secure.contains("Max-Age=0"));
        assert!(clear_secure.contains("Secure"));
    }

    #[test]
    fn s2_session_remember_me_long_ttl_still_enforces_idle_expiry() {
        let store = SessionStore::with_idle_timeout(Duration::from_secs(30 * 60));
        let seven_days = Duration::from_secs(7 * 86_400);
        let sess = store.create_appliance_session_with_ttl(
            "prod-dc1".into(),
            "root@pam".into(),
            true,
            seven_days,
        );
        assert!(sess.remember_me);
        assert!(sess.expires_at.saturating_duration_since(sess.created_at) >= seven_days);
        assert!(store.get_valid(&sess.session_id).is_some());

        // Backdate last_seen beyond 30m idle timeout -> evicted immediately even with 7d TTL
        store.force_backdate_last_seen(&sess.session_id, Duration::from_secs(31 * 60));
        assert!(store.get_valid(&sess.session_id).is_none());
    }

    #[test]
    fn session_debug_redacts_secrets() {
        let store = SessionStore::new();
        let sess = store.create_passthrough_session(
            "root@pam".into(),
            "PVE:root@pam:SUPERSECRET".into(),
            "CSRF:SUPERSECRET".into(),
        );
        let dbg = format!("{sess:?}");
        assert!(!dbg.contains(&sess.session_id));
        assert!(!dbg.contains(&sess.csrf_token));
        assert!(!dbg.contains("SUPERSECRET"));
    }

    #[test]
    fn s3_idle_check_never_panics_on_future_last_seen_and_tfa_flag_enforced() {
        let store = SessionStore::with_idle_timeout(Duration::from_secs(60));
        let sess = store.create_passthrough_session_with_ttl_and_tfa(
            "prod-dc1".into(),
            "root@pam".into(),
            "PVE:root@pam:tok".into(),
            "csrf".into(),
            false,
            PANEL_SESSION_TTL,
            true,
        );
        assert!(sess.tfa_verified);

        // S3-F05: an older `now` instant compared against a newer `last_seen_at` must not panic
        let older_now = sess
            .last_seen_at
            .checked_sub(Duration::from_millis(5))
            .unwrap_or(sess.last_seen_at);
        assert!(!sess.is_expired_with_idle(older_now, Duration::from_secs(60)));

        // Idle-expired session must be rejected by set_cluster_ticket_with_tfa
        store.force_backdate_last_seen(&sess.session_id, Duration::from_secs(120));
        assert!(
            store
                .set_cluster_ticket_with_tfa(
                    &sess.session_id,
                    "prod-dc1",
                    "root@pam".into(),
                    "PVE:new".into(),
                    "csrf2".into(),
                    true,
                )
                .is_none()
        );
    }
}
