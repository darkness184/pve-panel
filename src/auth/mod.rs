pub mod jail;
pub mod routes;
pub mod session;

use crate::auth::jail::LoginJail;
use crate::auth::session::{
    CSRF_HEADER_NAME, PANEL_SESSION_TTL, PVE_TICKET_RENEW_AFTER, PanelSession, SessionAuthKind,
    SessionStore, constant_time_eq, extract_session_cookie,
};
use crate::config::{ApiTokenConfig, AppConfig, IpNet};
use crate::error::AppError;
use crate::pve::client::{PveClient, UpstreamAuth};
use crate::pve::compat::{PveCapabilities, detect_capabilities};
use crate::security::{extract_peer_ip_from_extensions, is_https_request, resolve_client_ip};
use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, Method, request::Parts};
use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use url::Url;

/// Request extension populated by the multi-cluster Fleet dispatcher so `RequireSession`
/// and `/api/auth/*` routes authenticate strictly against the resolved cluster without ever
/// reusing another cluster's tickets or tokens.
#[derive(Clone)]
pub struct ResolvedClusterAuthContext {
    pub cluster_id: String,
    pub cluster_token: Option<ApiTokenConfig>,
    pub pve: Arc<PveClient>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
}

impl fmt::Debug for ResolvedClusterAuthContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedClusterAuthContext")
            .field("cluster_id", &self.cluster_id)
            .field("cluster_token", &self.cluster_token)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub enum AuthMode {
    PassThrough,
    Appliance {
        token: ApiTokenConfig,
        panel_password: Option<String>,
    },
}

impl AuthMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PassThrough => "passthrough",
            Self::Appliance { .. } => "appliance",
        }
    }

    pub fn requires_panel_password(&self) -> bool {
        match self {
            Self::PassThrough => false,
            Self::Appliance { panel_password, .. } => {
                panel_password.as_deref().is_some_and(|p| !p.is_empty())
            }
        }
    }
}

pub struct AuthManager {
    pub mode: AuthMode,
    pub mock_pve: bool,
    pub primary_cluster_id: String,
    pub listen_ip: IpAddr,
    pub public_mode: bool,
    pub tls_enabled: bool,
    pub require_tfa: bool,
    pub allow_unauthenticated_lan: bool,
    pub remember_me_days: u64,
    pub public_origins: Arc<Vec<String>>,
    pub trusted_proxies: Arc<Vec<IpNet>>,
    pub jail: Arc<LoginJail>,
    pub sessions: Arc<SessionStore>,
    pub pve: Arc<PveClient>,
    pub capabilities: Arc<RwLock<Option<PveCapabilities>>>,
}

impl AuthManager {
    pub fn new(
        config: &AppConfig,
        pve: Arc<PveClient>,
        capabilities: Arc<RwLock<Option<PveCapabilities>>>,
    ) -> Arc<Self> {
        let mode = match &config.token {
            Some(tok) => AuthMode::Appliance {
                token: tok.clone(),
                panel_password: config.panel_password.clone(),
            },
            None => AuthMode::PassThrough,
        };
        let primary_cluster_id = config
            .clusters
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_else(|| {
                if config.mock_pve {
                    "prod-dc1".to_string()
                } else {
                    "default".to_string()
                }
            });
        let idle_timeout = Duration::from_secs(config.session_idle_mins.saturating_mul(60));
        let jail = Arc::new(LoginJail::new_with_data_dir(
            config.max_login_failures,
            config.login_window_secs,
            config.ban_duration_secs,
            !config.public_mode,
            Some(config.data_dir.clone()),
        ));
        Arc::new(Self {
            mode,
            mock_pve: config.mock_pve,
            primary_cluster_id,
            listen_ip: config.listen.ip().to_canonical(),
            public_mode: config.public_mode,
            tls_enabled: config.is_tls_enabled(),
            require_tfa: config.require_tfa,
            allow_unauthenticated_lan: config.allow_unauthenticated_lan,
            remember_me_days: config.remember_me_days,
            public_origins: Arc::new(config.public_origins.clone()),
            trusted_proxies: Arc::new(config.trusted_proxies.clone()),
            jail,
            sessions: Arc::new(SessionStore::with_idle_timeout(idle_timeout)),
            pve,
            capabilities,
        })
    }

    /// Resolves `(resolved_client_ip, secure_connection)` using direct peer IP + configured
    /// `trusted_proxies` and actual TLS transport state.
    pub fn resolve_request_security(
        &self,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> (IpAddr, bool) {
        let client_ip = resolve_client_ip(headers, peer_ip, &self.trusted_proxies);
        let secure = self.public_mode
            || is_https_request(headers, peer_ip, &self.trusted_proxies, self.tls_enabled);
        (client_ip, secure)
    }

    /// Validates `Origin`/`Host`/`:authority` for HTTP mutations, auth endpoints, and WS upgrades.
    /// Rejects duplicate `Origin`/`Host` headers, `Host` vs `:authority` mismatch, cross-scheme
    /// downgrades, `http://` public origins in `--public-mode`, and spoofed non-loopback `Host`
    /// headers when directly listening on loopback without a trusted proxy.
    pub fn verify_request_origin(
        &self,
        headers: &HeaderMap,
        uri_authority: Option<&str>,
        peer_ip: Option<IpAddr>,
    ) -> Result<(), AppError> {
        let (_, secure) = self.resolve_request_security(headers, peer_ip);
        let expected_scheme = if secure { "https" } else { "http" };
        let peer_trusted_proxy =
            crate::security::is_peer_trusted_proxy(peer_ip, &self.trusted_proxies);
        let peer_is_loopback = crate::security::is_direct_loopback_peer(peer_ip);
        let require_loopback_host =
            (self.listen_ip.is_loopback() || peer_is_loopback) && !peer_trusted_proxy;
        if !is_request_origin_allowed_full(
            headers,
            uri_authority,
            &self.public_origins,
            expected_scheme,
            require_loopback_host,
            self.public_mode,
        ) {
            return Err(AppError::CsrfInvalid);
        }
        Ok(())
    }

    /// Returns `true` only when passwordless Appliance Mode auto-entry is permitted for `client_ip`:
    /// - NEVER in `--public-mode`
    /// - NEVER when `--require-tfa` is active
    /// - Allowed for loopback clients in Local / LAN Comfort mode
    /// - Allowed for non-loopback LAN clients in Local Comfort ONLY when `--allow-unauthenticated-lan` is set
    pub fn can_auto_mint_passwordless(&self, client_ip: IpAddr) -> bool {
        if self.public_mode || self.require_tfa {
            return false;
        }
        if client_ip.to_canonical().is_loopback() {
            return true;
        }
        self.allow_unauthenticated_lan
    }

    /// Full request-level DNS-rebinding & Origin check before auto-minting a passwordless
    /// Appliance session on `GET /api/auth/status`.
    /// Loopback privilege MUST come from the real TCP `ConnectInfo` peer IP — never from
    /// `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, or `Host`.
    pub fn can_auto_mint_for_request(
        &self,
        headers: &HeaderMap,
        uri_authority: Option<&str>,
        peer_ip: Option<IpAddr>,
        client_ip: IpAddr,
    ) -> bool {
        if self.public_mode || self.require_tfa {
            return false;
        }
        let direct_loopback = crate::security::is_direct_loopback_peer(peer_ip)
            && client_ip.to_canonical().is_loopback();
        if !direct_loopback && !self.allow_unauthenticated_lan {
            return false;
        }
        if self
            .verify_request_origin(headers, uri_authority, peer_ip)
            .is_err()
        {
            return false;
        }
        if headers.get_all(HOST).iter().count() > 1 {
            return false;
        }
        let Some(effective_host) = resolve_effective_host(headers, uri_authority) else {
            // In-process tests without Host header are still allowed on loopback,
            // while duplicate or mismatched Host/:authority returns None -> blocked.
            return headers.get(HOST).is_none() && uri_authority.is_none();
        };
        if !self.allow_unauthenticated_lan {
            let Some(parsed_host) = parse_authority_host(&effective_host) else {
                return false;
            };
            if is_loopback_host_name(&parsed_host) {
                return true;
            }
            let listed_in_public_origins = self.public_origins.iter().any(|origin| {
                Url::parse(origin)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .is_some_and(|h| h.eq_ignore_ascii_case(&parsed_host))
            });
            if !listed_in_public_origins {
                return false;
            }
        }
        true
    }

    pub fn session_ttl_for_remember(&self, remember_me: bool) -> Duration {
        if remember_me {
            Duration::from_secs(self.remember_me_days.saturating_mul(86_400)).max(PANEL_SESSION_TTL)
        } else {
            PANEL_SESSION_TTL
        }
    }

    pub fn cookie_max_age_for_remember(&self, remember_me: bool) -> Option<u64> {
        remember_me.then(|| self.remember_me_days.saturating_mul(86_400))
    }

    pub fn default_appliance_username(&self) -> Option<String> {
        match &self.mode {
            AuthMode::Appliance { token, .. } => Some(token.user.clone()),
            AuthMode::PassThrough => None,
        }
    }

    pub fn verify_panel_password(&self, candidate: &str) -> Result<(), AppError> {
        match &self.mode {
            AuthMode::Appliance {
                panel_password: Some(expected),
                ..
            } if !expected.is_empty() => {
                if constant_time_eq(expected.as_bytes(), candidate.as_bytes()) {
                    Ok(())
                } else {
                    Err(AppError::Unauthorized("Invalid panel password".to_string()))
                }
            }
            AuthMode::Appliance { .. } => Ok(()),
            AuthMode::PassThrough => Err(AppError::BadRequest(
                "Panel password login is only available in Appliance Mode".to_string(),
            )),
        }
    }

    /// Resolves upstream PVE auth for the single-flight background cluster collector.
    /// In Appliance Mode uses the configured API token; in PassThrough Mode uses any active
    /// user session ticket so the collector idles cleanly when nobody is signed in.
    pub fn collector_upstream_auth(&self) -> Option<UpstreamAuth> {
        self.collector_upstream_auth_for_cluster(&self.primary_cluster_id, None)
    }

    /// Resolves upstream PVE auth for a specific cluster's background collector.
    /// NEVER leaks another cluster's token or ticket across cluster boundaries.
    pub fn collector_upstream_auth_for_cluster(
        &self,
        cluster_id: &str,
        cluster_token: Option<&ApiTokenConfig>,
    ) -> Option<UpstreamAuth> {
        if let Some(tok) = cluster_token {
            return Some(UpstreamAuth::ApiToken {
                header_value: tok.header_value(),
            });
        }
        if cluster_id == self.primary_cluster_id
            && let AuthMode::Appliance { token, .. } = &self.mode
        {
            return Some(UpstreamAuth::ApiToken {
                header_value: token.header_value(),
            });
        }
        let sess = self.sessions.first_valid_session_for_cluster(cluster_id)?;
        self.upstream_auth_for_cluster(cluster_id, None, &sess).ok()
    }

    /// Resolves upstream PVE auth for a specific cluster context and session.
    /// Enforces strict credential isolation: a cluster only uses its own API token,
    /// the global Appliance token ONLY if `cluster_id == self.primary_cluster_id`,
    /// or a ticket issued specifically by that cluster.
    pub fn upstream_auth_for_cluster(
        &self,
        cluster_id: &str,
        cluster_token: Option<&ApiTokenConfig>,
        session: &PanelSession,
    ) -> Result<UpstreamAuth, AppError> {
        if self.require_tfa && !session.tfa_verified {
            return Err(AppError::Forbidden(
                "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa)"
                    .to_string(),
            ));
        }
        if let Some(tok) = cluster_token {
            if self.require_tfa {
                return Err(AppError::Forbidden(
                    "API token authentication is disabled while --require-tfa is active"
                        .to_string(),
                ));
            }
            return Ok(UpstreamAuth::ApiToken {
                header_value: tok.header_value(),
            });
        }
        let now = Instant::now();
        if let Some(grant) = session.cluster_tickets.get(cluster_id)
            && grant.is_valid(now)
        {
            if self.require_tfa && !grant.tfa_verified {
                return Err(AppError::Forbidden(
                    "Cluster ticket was not verified with 2FA (--require-tfa)".to_string(),
                ));
            }
            return Ok(UpstreamAuth::Ticket {
                ticket: grant.ticket.clone(),
                csrf_token: Some(grant.pve_csrf_token.clone()),
            });
        }
        if cluster_id == self.primary_cluster_id
            && let AuthMode::Appliance { token, .. } = &self.mode
        {
            if self.require_tfa {
                return Err(AppError::Forbidden(
                    "Appliance API token mode is disabled while --require-tfa is active"
                        .to_string(),
                ));
            }
            return Ok(UpstreamAuth::ApiToken {
                header_value: token.header_value(),
            });
        }
        if cluster_id == session.primary_cluster_id && matches!(&self.mode, AuthMode::PassThrough) {
            return self.upstream_auth_for_session(session);
        }
        Err(AppError::TicketRequired(format!(
            "Cluster '{cluster_id}' requires an API token or Ticket Elevation for this session"
        )))
    }

    /// Resolves upstream `PVEAuthCookie` + `CSRFPreventionToken` for a specific cluster
    /// (required by Proxmox `termproxy`). Never reuses another cluster's ticket.
    pub fn ticket_auth_for_cluster(
        &self,
        cluster_id: &str,
        session: &PanelSession,
    ) -> Result<UpstreamAuth, AppError> {
        if self.require_tfa && !session.tfa_verified {
            return Err(AppError::Forbidden(
                "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa)"
                    .to_string(),
            ));
        }
        let now = Instant::now();
        if let Some(grant) = session.cluster_tickets.get(cluster_id)
            && grant.is_valid(now)
        {
            if self.require_tfa && !grant.tfa_verified {
                return Err(AppError::Forbidden(
                    "Cluster ticket was not verified with 2FA (--require-tfa)".to_string(),
                ));
            }
            return Ok(UpstreamAuth::Ticket {
                ticket: grant.ticket.clone(),
                csrf_token: Some(grant.pve_csrf_token.clone()),
            });
        }
        if cluster_id == session.primary_cluster_id {
            return self.ticket_auth_for_session(session);
        }
        Err(AppError::TicketRequired(format!(
            "Proxmox termproxy on cluster '{cluster_id}' requires a PVE ticket; elevate via POST /api/auth/elevate-ticket"
        )))
    }

    /// Resolves upstream PVE auth for standard REST API & QEMU `vncproxy` calls.
    pub fn upstream_auth_for_session(
        &self,
        session: &PanelSession,
    ) -> Result<UpstreamAuth, AppError> {
        if self.require_tfa && !session.tfa_verified {
            return Err(AppError::Forbidden(
                "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa)"
                    .to_string(),
            ));
        }
        match (&self.mode, &session.kind) {
            (AuthMode::Appliance { token, .. }, _) => {
                if self.require_tfa {
                    return Err(AppError::Forbidden(
                        "Appliance API token mode is disabled while --require-tfa is active"
                            .to_string(),
                    ));
                }
                Ok(UpstreamAuth::ApiToken {
                    header_value: token.header_value(),
                })
            }
            (
                AuthMode::PassThrough,
                SessionAuthKind::PassThroughTicket {
                    ticket,
                    pve_csrf_token,
                    ticket_expires_at,
                    ..
                },
            ) => {
                if Instant::now() >= *ticket_expires_at {
                    return Err(AppError::Unauthorized(
                        "Proxmox VE session ticket expired; please sign in again".to_string(),
                    ));
                }
                Ok(UpstreamAuth::Ticket {
                    ticket: ticket.clone(),
                    csrf_token: Some(pve_csrf_token.clone()),
                })
            }
            _ => Err(AppError::Unauthorized(
                "Session does not hold valid upstream credentials".to_string(),
            )),
        }
    }

    /// Resolves upstream `PVEAuthCookie` + `CSRFPreventionToken` required by Proxmox
    /// `termproxy` (Node Shell / LXC Console / Serial Console). In Appliance Mode, returns
    /// `AppError::TicketRequired` until the user elevates via `POST /api/auth/elevate-ticket`.
    pub fn ticket_auth_for_session(
        &self,
        session: &PanelSession,
    ) -> Result<UpstreamAuth, AppError> {
        if self.require_tfa && !session.tfa_verified {
            return Err(AppError::Forbidden(
                "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa)"
                    .to_string(),
            ));
        }
        let now = Instant::now();
        match &session.kind {
            SessionAuthKind::PassThroughTicket {
                ticket,
                pve_csrf_token,
                ticket_expires_at,
                ..
            } if now < *ticket_expires_at => Ok(UpstreamAuth::Ticket {
                ticket: ticket.clone(),
                csrf_token: Some(pve_csrf_token.clone()),
            }),
            SessionAuthKind::Appliance {
                elevated: Some(elev),
            } if elev.is_valid(now) => {
                if self.require_tfa && !elev.tfa_verified {
                    return Err(AppError::Forbidden(
                        "Elevated ticket was not verified with 2FA (--require-tfa)".to_string(),
                    ));
                }
                Ok(UpstreamAuth::Ticket {
                    ticket: elev.ticket.clone(),
                    csrf_token: Some(elev.pve_csrf_token.clone()),
                })
            }
            SessionAuthKind::Appliance { .. } => Err(AppError::TicketRequired(
                "Proxmox termproxy requires a PVE ticket; elevate via POST /api/auth/elevate-ticket"
                    .to_string(),
            )),
            _ => Err(AppError::Unauthorized(
                "Proxmox VE ticket expired; please sign in again".to_string(),
            )),
        }
    }

    /// Validates `pve_panel_sid` cookie and enforces `X-Panel-CSRF` + Origin/scheme checks
    /// on all mutating HTTP methods.
    pub fn authenticate_request(
        &self,
        headers: &HeaderMap,
        method: &Method,
    ) -> Result<PanelSession, AppError> {
        self.authenticate_request_full(headers, None, method, None)
    }

    pub fn authenticate_request_with_peer(
        &self,
        headers: &HeaderMap,
        method: &Method,
        peer_ip: Option<IpAddr>,
    ) -> Result<PanelSession, AppError> {
        self.authenticate_request_full(headers, None, method, peer_ip)
    }

    pub fn authenticate_request_full(
        &self,
        headers: &HeaderMap,
        uri_authority: Option<&str>,
        method: &Method,
        peer_ip: Option<IpAddr>,
    ) -> Result<PanelSession, AppError> {
        let sid = extract_session_cookie(headers)
            .ok_or_else(|| AppError::Unauthorized("Authentication required".to_string()))?;
        let session = self
            .sessions
            .get_valid(&sid)
            .ok_or_else(|| AppError::Unauthorized("Session expired or invalid".to_string()))?;

        if self.require_tfa && !session.tfa_verified {
            return Err(AppError::Forbidden(
                "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa)"
                    .to_string(),
            ));
        }

        if is_mutating_method(method) {
            self.verify_request_origin(headers, uri_authority, peer_ip)?;
            let provided_csrf = headers
                .get(CSRF_HEADER_NAME)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if provided_csrf.is_empty()
                || !constant_time_eq(
                    session.csrf_token.as_bytes(),
                    provided_csrf.trim().as_bytes(),
                )
            {
                return Err(AppError::CsrfInvalid);
            }
        }

        Ok(session)
    }

    /// Lazily populates `PveCapabilities` once valid upstream auth is available.
    pub async fn ensure_capabilities_detected(&self, auth: &UpstreamAuth) {
        self.ensure_capabilities_detected_for(&self.pve, &self.capabilities, auth)
            .await;
    }

    pub async fn ensure_capabilities_detected_for(
        &self,
        pve: &PveClient,
        capabilities: &RwLock<Option<PveCapabilities>>,
        auth: &UpstreamAuth,
    ) {
        if capabilities.read().await.is_some() {
            return;
        }
        match detect_capabilities(pve, auth).await {
            Ok(caps) => {
                tracing::info!(
                    pve_version = %caps.version.raw_version,
                    sdn = caps.has_sdn,
                    ceph = caps.has_ceph,
                    ha = caps.has_ha,
                    "detected Proxmox VE cluster capabilities"
                );
                *capabilities.write().await = Some(caps);
            }
            Err(err) => {
                tracing::debug!(error = %err, "deferred Proxmox VE capability detection");
            }
        }
    }

    /// Renews any active Mode A tickets (and Mode B elevated / per-cluster tickets) older than
    /// `threshold` strictly against the issuing cluster's `PveClient` so tickets never cross
    /// cluster boundaries and plaintext passwords are never retained in memory.
    pub async fn renew_due_tickets(&self, threshold: Duration) -> usize {
        self.renew_due_tickets_with(threshold, |cid| {
            (cid == self.primary_cluster_id).then(|| Arc::clone(&self.pve))
        })
        .await
    }

    pub async fn renew_due_tickets_with<F>(&self, threshold: Duration, resolve_pve: F) -> usize
    where
        F: Fn(&str) -> Option<Arc<PveClient>>,
    {
        self.sessions.purge_expired();
        let due = self.sessions.collect_due_ticket_renewals(threshold);
        let mut renewed = 0usize;

        for (sid, cluster_id, username, current_ticket) in due {
            let Some(pve) = resolve_pve(&cluster_id) else {
                tracing::debug!(
                    cluster = %cluster_id,
                    user = %username,
                    "skipping ticket renewal for unavailable cluster"
                );
                continue;
            };
            let form = vec![
                ("username".to_string(), username.clone()),
                ("password".to_string(), current_ticket),
            ];
            match pve
                .post_form_json::<PveTicketResponse>(
                    "/api2/json/access/ticket",
                    &form,
                    &UpstreamAuth::None,
                )
                .await
            {
                Ok(resp) if !resp.ticket.is_empty() && !resp.ticket.starts_with("PVE:!tfa!") => {
                    if self.sessions.update_renewed_ticket_for_cluster(
                        &sid,
                        &cluster_id,
                        resp.ticket,
                        resp.csrf_prevention_token,
                    ) {
                        renewed += 1;
                        tracing::debug!(
                            cluster = %cluster_id,
                            user = %username,
                            "auto-renewed upstream Proxmox ticket"
                        );
                    }
                }
                Ok(_) => {
                    tracing::warn!(
                        cluster = %cluster_id,
                        user = %username,
                        "unexpected TFA challenge during ticket renewal"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        cluster = %cluster_id,
                        user = %username,
                        error = %err,
                        "failed to auto-renew upstream Proxmox ticket"
                    );
                }
            }
        }

        renewed
    }

    /// Spawns background task checking every 60s for active tickets >= 90 minutes old.
    pub fn spawn_ticket_renewal_task(self: &Arc<Self>) -> JoinHandle<()> {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let _ = manager.renew_due_tickets(PVE_TICKET_RENEW_AFTER).await;
            }
        })
    }
}

/// Axum extractor that validates `pve_panel_sid` cookie and enforces `X-Panel-CSRF` on
/// mutating HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`) without requiring upstream PVE
/// credentials for the currently active cluster (used by fleet management & logout routes).
pub struct RequirePanelSession {
    pub session: PanelSession,
}

impl<S> FromRequestParts<S> for RequirePanelSession
where
    Arc<AuthManager>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = Arc::<AuthManager>::from_ref(state);
        let peer_ip = extract_peer_ip_from_extensions(&parts.extensions);
        let uri_authority = parts.uri.authority().map(|a| a.as_str());
        let session =
            auth.authenticate_request_full(&parts.headers, uri_authority, &parts.method, peer_ip)?;
        Ok(Self { session })
    }
}

/// Axum extractor that validates `pve_panel_sid` cookie and enforces `X-Panel-CSRF` on
/// mutating HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`), resolving cluster-isolated
/// upstream PVE credentials.
pub struct RequireSession {
    pub session: PanelSession,
    #[allow(dead_code)]
    pub upstream_auth: UpstreamAuth,
}

impl<S> FromRequestParts<S> for RequireSession
where
    Arc<AuthManager>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = Arc::<AuthManager>::from_ref(state);
        let peer_ip = extract_peer_ip_from_extensions(&parts.extensions);
        let uri_authority = parts.uri.authority().map(|a| a.as_str());
        let session =
            auth.authenticate_request_full(&parts.headers, uri_authority, &parts.method, peer_ip)?;
        let upstream_auth = if let Some(ctx) = parts.extensions.get::<ResolvedClusterAuthContext>()
        {
            auth.upstream_auth_for_cluster(&ctx.cluster_id, ctx.cluster_token.as_ref(), &session)?
        } else {
            auth.upstream_auth_for_session(&session)?
        };
        Ok(Self {
            session,
            upstream_auth,
        })
    }
}

/// Returns `true` when `host` is a loopback hostname (`localhost`, `127.0.0.0/8`, `::1`, `[::1]`).
pub fn is_loopback_host_name(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed.trim_start_matches('[').trim_end_matches(']');
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn resolve_effective_host(headers: &HeaderMap, uri_authority: Option<&str>) -> Option<String> {
    let host_headers: Vec<&axum::http::HeaderValue> = headers.get_all(HOST).iter().collect();
    if host_headers.len() > 1 {
        return None;
    }
    let header_host = match host_headers.first() {
        Some(v) => {
            let s = v.to_str().ok()?.trim();
            if s.is_empty() {
                return None;
            }
            Some(s)
        }
        None => None,
    };
    let auth_host = uri_authority.map(str::trim).filter(|s| !s.is_empty());

    match (header_host, auth_host) {
        (Some(h), Some(a)) => {
            if h.eq_ignore_ascii_case(a) {
                Some(h.to_string())
            } else {
                None
            }
        }
        (Some(h), None) => Some(h.to_string()),
        (None, Some(a)) => Some(a.to_string()),
        (None, None) => None,
    }
}

fn parse_authority_host(authority: &str) -> Option<String> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let parsed = Url::parse(&format!("http://{trimmed}")).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    parsed.host_str().map(str::to_string)
}

/// Validates an optional `Origin` header against explicit `--public-origins` allowlist,
/// same-origin `Host` / HTTP/2 `:authority`, effective transport scheme (`http` vs `https`),
/// duplicate header smuggling, loopback host binding, and `--public-mode` HTTPS enforcement.
pub fn is_request_origin_allowed_full(
    headers: &HeaderMap,
    uri_authority: Option<&str>,
    public_origins: &[String],
    expected_scheme: &str,
    require_loopback_host: bool,
    disallow_http_public_origin: bool,
) -> bool {
    let origin_headers: Vec<&axum::http::HeaderValue> = headers.get_all(ORIGIN).iter().collect();
    if origin_headers.len() > 1 {
        return false;
    }
    let Some(origin_val) = origin_headers.first() else {
        return true;
    };
    let Ok(origin_str) = origin_val.to_str() else {
        return false;
    };
    let Ok(normalized_origin) = crate::config::parse_and_normalize_origin(origin_str) else {
        return false;
    };
    let Ok(origin_url) = Url::parse(&normalized_origin) else {
        return false;
    };
    if disallow_http_public_origin && origin_url.scheme().eq_ignore_ascii_case("http") {
        return false;
    }

    if public_origins
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&normalized_origin))
    {
        return true;
    }

    let Some(host_raw) = resolve_effective_host(headers, uri_authority) else {
        return false;
    };
    let Some(parsed_host) = parse_authority_host(&host_raw) else {
        return false;
    };
    if require_loopback_host && !is_loopback_host_name(&parsed_host) {
        return false;
    }
    if !origin_url.scheme().eq_ignore_ascii_case(expected_scheme) {
        return false;
    }
    let Some(origin_host) = origin_url.host_str() else {
        return false;
    };
    let origin_authority = match origin_url.port() {
        Some(port) => format!("{origin_host}:{port}"),
        None => origin_host.to_string(),
    };
    if origin_authority.eq_ignore_ascii_case(&host_raw) {
        return true;
    }
    if let Some(default_port) = origin_url.port_or_known_default() {
        let with_default = format!("{origin_host}:{default_port}");
        if with_default.eq_ignore_ascii_case(&host_raw) {
            return true;
        }
    }
    false
}

/// Validates an optional `Origin` header against explicit `--public-origins` allowlist
/// and same-origin `Host` + effective transport scheme (`http` vs `https`) derivation.
/// Reused across mutating HTTP CSRF checks and WebSocket `/ws/*` upgrades.
pub fn is_request_origin_allowed_with_scheme(
    headers: &HeaderMap,
    public_origins: &[String],
    expected_scheme: &str,
) -> bool {
    is_request_origin_allowed_full(headers, None, public_origins, expected_scheme, false, false)
}

pub fn is_request_origin_allowed(headers: &HeaderMap, public_origins: &[String]) -> bool {
    is_request_origin_allowed_with_scheme(headers, public_origins, "http")
}

pub fn is_same_origin_if_present(headers: &HeaderMap) -> bool {
    is_request_origin_allowed(headers, &[])
}

pub fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    )
}

#[derive(Debug, Deserialize)]
pub(crate) struct PveTicketResponse {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub ticket: String,
    #[serde(rename = "CSRFPreventionToken", default)]
    pub csrf_prevention_token: String,
}
