use crate::auth::session::{
    MAX_TFA_CHALLENGE_ATTEMPTS, PendingTfaPurpose, build_clear_session_cookie,
    build_session_set_cookie_with_max_age, extract_session_cookie,
};
use crate::auth::{
    AuthManager, AuthMode, PveTicketResponse, RequirePanelSession, ResolvedClusterAuthContext,
};
use crate::config::ApiTokenConfig;
use crate::error::AppError;
use crate::pve::client::{PveClient, UpstreamAuth};
use crate::pve::compat::PveCapabilities;
use crate::security::{emit_auth_fail, emit_auth_lockout, emit_auth_ok};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;

const MAX_AUTH_BODY_BYTES: usize = 64 * 1024;
const MAX_USERNAME_LEN: usize = 128;
const MAX_REALM_LEN: usize = 64;
const MAX_PASSWORD_LEN: usize = 4096;
const MAX_TFA_CODE_LEN: usize = 128;

pub fn auth_router() -> Router<Arc<AuthManager>> {
    Router::new()
        .route("/api/auth/realms", get(handle_realms))
        .route("/api/auth/status", get(handle_status))
        .route("/api/auth/login", post(handle_login))
        .route("/api/auth/tfa", post(handle_tfa))
        .route("/api/auth/elevate-ticket", post(handle_elevate_ticket))
        .route("/api/auth/logout", post(handle_logout))
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PveRealm {
    pub realm: String,
    #[serde(rename = "type", default)]
    pub realm_type: String,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default, deserialize_with = "crate::pve::serde_flex::flex_opt_bool")]
    pub default: Option<bool>,
    #[serde(default)]
    pub tfa: Option<String>,
}

#[derive(Serialize)]
struct AuthStatusResponse {
    authenticated: bool,
    mode: &'static str,
    panel_password_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
    has_ticket: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket_expires_in_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_cluster_id: Option<String>,
}

#[derive(Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    realm: Option<String>,
    #[serde(default)]
    password: String,
    #[serde(default)]
    remember_me: bool,
}

#[derive(Serialize)]
struct LoginResponse {
    authenticated: bool,
    tfa_required: bool,
    mode: &'static str,
    remember_me: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge_id: Option<String>,
    has_ticket: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket_expires_in_secs: Option<u64>,
}

#[derive(Deserialize)]
struct TfaRequest {
    challenge_id: String,
    code: String,
}

#[derive(Deserialize)]
struct ElevateTicketRequest {
    username: String,
    #[serde(default)]
    realm: Option<String>,
    password: String,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Serialize)]
struct ElevateTicketResponse {
    elevated: bool,
    tfa_required: bool,
    has_ticket: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket_expires_in_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge_id: Option<String>,
}

type AuthTargetTuple = (
    String,
    Option<ApiTokenConfig>,
    Arc<PveClient>,
    Arc<RwLock<Option<PveCapabilities>>>,
);

fn resolve_auth_target(
    auth: &AuthManager,
    ext: Option<Extension<ResolvedClusterAuthContext>>,
) -> AuthTargetTuple {
    if let Some(Extension(ctx)) = ext {
        (ctx.cluster_id, ctx.cluster_token, ctx.pve, ctx.capabilities)
    } else {
        (
            auth.primary_cluster_id.clone(),
            None,
            Arc::clone(&auth.pve),
            Arc::clone(&auth.capabilities),
        )
    }
}

async fn handle_realms(
    State(auth): State<Arc<AuthManager>>,
    ext: Option<Extension<ResolvedClusterAuthContext>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let (_, _, pve, _) = resolve_auth_target(&auth, ext);
    let realms: Vec<PveRealm> = pve
        .get_json("/api2/json/access/domains", &UpstreamAuth::None)
        .await?;
    let default_realm = realms
        .iter()
        .find(|r| r.default == Some(true))
        .or_else(|| realms.first())
        .map(|r| r.realm.clone())
        .unwrap_or_else(|| "pam".to_string());

    Ok(Json(serde_json::json!({
        "realms": realms,
        "default_realm": default_realm
    })))
}

fn peer_ip_from_opt(connect_info: Option<Extension<ConnectInfo<SocketAddr>>>) -> Option<IpAddr> {
    connect_info.map(|Extension(ci)| ci.0.ip().to_canonical())
}

fn rate_limited_error(retry_after_secs: u64) -> AppError {
    let secs = retry_after_secs.max(1);
    AppError::RateLimited {
        message: format!("Too many failed authentication attempts; try again in {secs} seconds"),
        retry_after_secs: secs,
    }
}

fn parse_auth_json<T: DeserializeOwned>(body: &Bytes, label: &str) -> Result<T, AppError> {
    if body.len() > MAX_AUTH_BODY_BYTES {
        return Err(AppError::BadRequest(format!(
            "{label} payload exceeds maximum size ({MAX_AUTH_BODY_BYTES} bytes)"
        )));
    }
    serde_json::from_slice(body)
        .map_err(|_| AppError::BadRequest(format!("Invalid JSON payload for {label}")))
}

fn validate_password_bounds(password: &str) -> Result<(), AppError> {
    if password.len() > MAX_PASSWORD_LEN {
        return Err(AppError::BadRequest(
            "Password exceeds maximum allowed length".to_string(),
        ));
    }
    if password.contains('\0') {
        return Err(AppError::BadRequest(
            "Password contains invalid control bytes".to_string(),
        ));
    }
    Ok(())
}

fn validate_tfa_code_bounds(code: &str) -> Result<(), AppError> {
    if code.is_empty() || code.len() > MAX_TFA_CODE_LEN {
        return Err(AppError::BadRequest(
            "Verification code must be between 1 and 128 characters".to_string(),
        ));
    }
    if code.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::BadRequest(
            "Verification code contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

async fn handle_status(
    State(auth): State<Arc<AuthManager>>,
    ext: Option<Extension<ResolvedClusterAuthContext>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, AppError> {
    let now = Instant::now();
    let peer_ip = peer_ip_from_opt(connect_info);
    let uri_authority = uri.authority().map(|a| a.as_str());
    let (client_ip, secure) = auth.resolve_request_security(&headers, peer_ip);
    let (cluster_id, cluster_token, pve, caps) = resolve_auth_target(&auth, ext);

    if let Some(sid) = extract_session_cookie(&headers)
        && let Some(sess) = auth.sessions.get_valid(&sid)
        && (!auth.require_tfa || sess.tfa_verified)
    {
        return Ok(Json(AuthStatusResponse {
            authenticated: true,
            mode: auth.mode.as_str(),
            panel_password_required: auth.mode.requires_panel_password(),
            username: Some(sess.username.clone()),
            csrf_token: Some(sess.csrf_token.clone()),
            has_ticket: sess.has_valid_ticket_for_cluster(&cluster_id, now),
            ticket_user: sess.ticket_user_for_cluster(&cluster_id, now),
            ticket_expires_in_secs: sess.ticket_expires_in_secs_for_cluster(&cluster_id, now),
            active_cluster_id: Some(cluster_id),
        })
        .into_response());
    }

    // In passwordless Appliance Mode, auto-mint a server-side session ONLY when permitted by the
    // active security profile AND Host/Origin DNS-rebinding checks pass (loopback in Local Comfort,
    // or explicit --allow-unauthenticated-lan; NEVER in Public / Internet Fortress or --require-tfa),
    // pinned strictly to `auth.primary_cluster_id`.
    let allow_auto_mint =
        auth.can_auto_mint_for_request(&headers, uri_authority, peer_ip, client_ip);
    if matches!(&auth.mode, AuthMode::Appliance { .. })
        && !auth.mode.requires_panel_password()
        && allow_auto_mint
    {
        let user = auth
            .default_appliance_username()
            .unwrap_or_else(|| "appliance@pam".to_string());
        let sess = auth
            .sessions
            .create_appliance_session_for_cluster(auth.primary_cluster_id.clone(), user);
        if let Ok(upstream_auth) =
            auth.upstream_auth_for_cluster(&cluster_id, cluster_token.as_ref(), &sess)
        {
            auth.ensure_capabilities_detected_for(&pve, &caps, &upstream_auth)
                .await;
        }
        let body = AuthStatusResponse {
            authenticated: true,
            mode: auth.mode.as_str(),
            panel_password_required: false,
            username: Some(sess.username.clone()),
            csrf_token: Some(sess.csrf_token.clone()),
            has_ticket: false,
            ticket_user: None,
            ticket_expires_in_secs: None,
            active_cluster_id: Some(cluster_id),
        };
        return json_with_session_cookie(StatusCode::OK, body, &sess.session_id, secure, None);
    }

    Ok(Json(AuthStatusResponse {
        authenticated: false,
        mode: auth.mode.as_str(),
        panel_password_required: auth.mode.requires_panel_password()
            || (matches!(&auth.mode, AuthMode::Appliance { .. }) && !allow_auto_mint),
        username: None,
        csrf_token: None,
        has_ticket: false,
        ticket_user: None,
        ticket_expires_in_secs: None,
        active_cluster_id: Some(cluster_id),
    })
    .into_response())
}

async fn handle_login(
    State(auth): State<Arc<AuthManager>>,
    ext: Option<Extension<ResolvedClusterAuthContext>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Response, AppError> {
    let peer_ip = peer_ip_from_opt(connect_info);
    let uri_authority = uri.authority().map(|a| a.as_str());
    auth.verify_request_origin(&headers, uri_authority, peer_ip)?;

    let req: LoginRequest = parse_auth_json(&body, "login")?;
    validate_password_bounds(&req.password)?;

    let (client_ip, secure) = auth.resolve_request_security(&headers, peer_ip);
    let (cluster_id, cluster_token, pve, caps) = resolve_auth_target(&auth, ext);
    let remember_me = req.remember_me;

    let audit_user_hint = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("appliance");

    if let Err(retry_after_secs) = auth.jail.check_allowed_with_peer(client_ip, peer_ip) {
        emit_auth_lockout(client_ip, audit_user_hint, retry_after_secs);
        return Err(rate_limited_error(retry_after_secs));
    }

    match &auth.mode {
        AuthMode::Appliance { token, .. } => {
            if auth.require_tfa {
                emit_auth_fail(
                    client_ip,
                    &token.user,
                    "appliance_disallowed_under_require_tfa",
                );
                return Err(AppError::Forbidden(
                    "Appliance API token login is disallowed when --require-tfa is active"
                        .to_string(),
                ));
            }
            if !auth.mode.requires_panel_password()
                && !auth.can_auto_mint_for_request(&headers, uri_authority, peer_ip, client_ip)
            {
                emit_auth_fail(client_ip, &token.user, "passwordless_appliance_disallowed");
                if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
                    emit_auth_lockout(client_ip, &token.user, retry_after);
                    return Err(rate_limited_error(retry_after));
                }
                return Err(AppError::Unauthorized(
                    "Panel password is required for non-loopback or public-mode Appliance access"
                        .to_string(),
                ));
            }
            if let Err(err) = auth.verify_panel_password(&req.password) {
                emit_auth_fail(client_ip, &token.user, "invalid_panel_password");
                if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
                    emit_auth_lockout(client_ip, &token.user, retry_after);
                    return Err(rate_limited_error(retry_after));
                }
                return Err(err);
            }
            auth.jail.record_success(client_ip);
            let ttl = auth.session_ttl_for_remember(remember_me);
            let max_age = auth.cookie_max_age_for_remember(remember_me);
            let sess = auth.sessions.create_appliance_session_with_ttl(
                auth.primary_cluster_id.clone(),
                token.user.clone(),
                remember_me,
                ttl,
            );
            if let Ok(upstream) =
                auth.upstream_auth_for_cluster(&cluster_id, cluster_token.as_ref(), &sess)
            {
                auth.ensure_capabilities_detected_for(&pve, &caps, &upstream)
                    .await;
            }

            emit_auth_ok(client_ip, &sess.username, auth.mode.as_str(), remember_me);
            let body = LoginResponse {
                authenticated: true,
                tfa_required: false,
                mode: auth.mode.as_str(),
                remember_me,
                username: Some(sess.username.clone()),
                csrf_token: Some(sess.csrf_token.clone()),
                challenge_id: None,
                has_ticket: false,
                ticket_expires_in_secs: None,
            };
            json_with_session_cookie(StatusCode::OK, body, &sess.session_id, secure, max_age)
        }
        AuthMode::PassThrough => {
            let full_username =
                resolve_pve_username(req.username.as_deref().unwrap_or(""), req.realm.as_deref())?;
            if req.password.is_empty() {
                return Err(AppError::BadRequest("Password is required".to_string()));
            }

            let form = vec![
                ("username".to_string(), full_username.clone()),
                ("password".to_string(), req.password),
            ];
            let pve_resp: PveTicketResponse = match pve
                .post_form_json("/api2/json/access/ticket", &form, &UpstreamAuth::None)
                .await
            {
                Ok(resp) => resp,
                Err(raw_err) => {
                    let mapped = map_upstream_login_error(raw_err);
                    if matches!(mapped, AppError::Unauthorized(_)) {
                        emit_auth_fail(client_ip, &full_username, "invalid_credentials");
                        if let Some(retry_after) =
                            auth.jail.record_failure_with_peer(client_ip, peer_ip)
                        {
                            emit_auth_lockout(client_ip, &full_username, retry_after);
                            return Err(rate_limited_error(retry_after));
                        }
                    }
                    return Err(mapped);
                }
            };

            if pve_resp.ticket.is_empty() {
                emit_auth_fail(client_ip, &full_username, "empty_upstream_ticket");
                if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
                    emit_auth_lockout(client_ip, &full_username, retry_after);
                    return Err(rate_limited_error(retry_after));
                }
                return Err(AppError::Unauthorized(
                    "Proxmox VE did not return a valid session ticket".to_string(),
                ));
            }

            if pve_resp.ticket.starts_with("PVE:!tfa!") {
                let challenge = auth.sessions.store_tfa_challenge(
                    cluster_id,
                    Arc::clone(&pve),
                    Arc::clone(&caps),
                    if pve_resp.username.is_empty() {
                        full_username
                    } else {
                        pve_resp.username
                    },
                    pve_resp.ticket,
                    pve_resp.csrf_prevention_token,
                    remember_me,
                    PendingTfaPurpose::LoginModeA,
                );
                return Ok(Json(LoginResponse {
                    authenticated: false,
                    tfa_required: true,
                    mode: auth.mode.as_str(),
                    remember_me,
                    username: Some(challenge.username),
                    csrf_token: None,
                    challenge_id: Some(challenge.challenge_id),
                    has_ticket: false,
                    ticket_expires_in_secs: None,
                })
                .into_response());
            }

            if auth.require_tfa {
                emit_auth_fail(client_ip, &full_username, "require_tfa_not_satisfied");
                if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
                    emit_auth_lockout(client_ip, &full_username, retry_after);
                    return Err(rate_limited_error(retry_after));
                }
                return Err(AppError::Forbidden(
                    "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa), but this account did not trigger a Proxmox VE 2FA challenge"
                        .to_string(),
                ));
            }

            auth.jail.record_success(client_ip);
            let resolved_user = if pve_resp.username.is_empty() {
                full_username
            } else {
                pve_resp.username
            };
            let ttl = auth.session_ttl_for_remember(remember_me);
            let max_age = auth.cookie_max_age_for_remember(remember_me);
            let sess = auth.sessions.create_passthrough_session_with_ttl_and_tfa(
                cluster_id,
                resolved_user,
                pve_resp.ticket,
                pve_resp.csrf_prevention_token,
                remember_me,
                ttl,
                false,
            );
            if let Ok(upstream_auth) = auth.upstream_auth_for_session(&sess) {
                auth.ensure_capabilities_detected_for(&pve, &caps, &upstream_auth)
                    .await;
            }
            emit_auth_ok(client_ip, &sess.username, auth.mode.as_str(), remember_me);
            let now = Instant::now();
            let body = LoginResponse {
                authenticated: true,
                tfa_required: false,
                mode: auth.mode.as_str(),
                remember_me,
                username: Some(sess.username.clone()),
                csrf_token: Some(sess.csrf_token.clone()),
                challenge_id: None,
                has_ticket: true,
                ticket_expires_in_secs: sess.ticket_expires_in_secs(now),
            };
            json_with_session_cookie(StatusCode::OK, body, &sess.session_id, secure, max_age)
        }
    }
}

async fn handle_tfa(
    State(auth): State<Arc<AuthManager>>,
    ext: Option<Extension<ResolvedClusterAuthContext>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Response, AppError> {
    let peer_ip = peer_ip_from_opt(connect_info);
    let uri_authority = uri.authority().map(|a| a.as_str());
    auth.verify_request_origin(&headers, uri_authority, peer_ip)?;

    let req: TfaRequest = parse_auth_json(&body, "2FA")?;
    let (client_ip, secure) = auth.resolve_request_security(&headers, peer_ip);
    let requested_cluster_id = ext.as_ref().map(|Extension(ctx)| ctx.cluster_id.clone());

    if let Err(retry_after_secs) = auth.jail.check_allowed_with_peer(client_ip, peer_ip) {
        emit_auth_lockout(client_ip, "tfa", retry_after_secs);
        return Err(rate_limited_error(retry_after_secs));
    }

    let code = req.code.trim();
    let challenge_id = req.challenge_id.trim();
    if challenge_id.is_empty() || code.is_empty() {
        return Err(AppError::BadRequest(
            "challenge_id and verification code are required".to_string(),
        ));
    }
    if challenge_id.len() > 128
        || challenge_id
            .chars()
            .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
    {
        return Err(AppError::BadRequest("Invalid challenge_id".to_string()));
    }
    validate_tfa_code_bounds(code)?;

    let Some(mut challenge) = auth.sessions.take_tfa_challenge(challenge_id) else {
        emit_auth_fail(client_ip, "tfa", "invalid_or_expired_tfa_challenge");
        if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
            emit_auth_lockout(client_ip, "tfa", retry_after);
            return Err(rate_limited_error(retry_after));
        }
        return Err(AppError::Unauthorized(
            "2FA challenge expired or invalid; please sign in again".into(),
        ));
    };

    if let Some(ref req_cid) = requested_cluster_id
        && req_cid != &challenge.cluster_id
    {
        auth.sessions.restore_tfa_challenge(challenge);
        return Err(AppError::BadRequest(
            "2FA challenge does not belong to the requested cluster".to_string(),
        ));
    }

    let challenge_pve = Arc::clone(&challenge.pve);
    let challenge_caps = Arc::clone(&challenge.capabilities);
    let challenge_user = challenge.username.clone();
    let challenge_remember = challenge.remember_me;

    let formatted_code = format_tfa_code(code);
    let form = vec![
        ("username".to_string(), challenge.username.clone()),
        ("tfa-challenge".to_string(), challenge.tfa_ticket.clone()),
        ("password".to_string(), formatted_code),
    ];

    let pve_resp = match challenge_pve
        .post_form_json::<PveTicketResponse>(
            "/api2/json/access/ticket",
            &form,
            &UpstreamAuth::Ticket {
                ticket: challenge.tfa_ticket.clone(),
                csrf_token: Some(challenge.pve_csrf_token.clone()),
            },
        )
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let mapped = map_upstream_login_error(err);
            challenge.failed_attempts = challenge.failed_attempts.saturating_add(1);
            if matches!(mapped, AppError::Unauthorized(_)) {
                emit_auth_fail(client_ip, &challenge_user, "invalid_tfa_code");
                if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
                    emit_auth_lockout(client_ip, &challenge_user, retry_after);
                    // Burn challenge on lockout
                    return Err(rate_limited_error(retry_after));
                }
            }
            // Allow retrying wrong OTP only up to per-challenge attempt cap before burning
            if challenge.failed_attempts < MAX_TFA_CHALLENGE_ATTEMPTS {
                auth.sessions.restore_tfa_challenge(challenge);
            }
            return Err(mapped);
        }
    };

    if pve_resp.ticket.is_empty() || pve_resp.ticket.starts_with("PVE:!tfa!") {
        emit_auth_fail(client_ip, &challenge_user, "incomplete_tfa_ticket");
        if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
            emit_auth_lockout(client_ip, &challenge_user, retry_after);
            return Err(rate_limited_error(retry_after));
        }
        return Err(AppError::Unauthorized(
            "2FA verification did not yield a valid session ticket".to_string(),
        ));
    }

    auth.jail.record_success(client_ip);
    let resolved_user = if pve_resp.username.is_empty() {
        challenge.username.clone()
    } else {
        pve_resp.username
    };

    let now = Instant::now();
    match challenge.purpose {
        PendingTfaPurpose::LoginModeA => {
            let ttl = auth.session_ttl_for_remember(challenge_remember);
            let max_age = auth.cookie_max_age_for_remember(challenge_remember);
            let sess = auth.sessions.create_passthrough_session_with_ttl_and_tfa(
                challenge.cluster_id,
                resolved_user,
                pve_resp.ticket,
                pve_resp.csrf_prevention_token,
                challenge_remember,
                ttl,
                true,
            );
            if let Ok(upstream_auth) = auth.upstream_auth_for_session(&sess) {
                auth.ensure_capabilities_detected_for(
                    &challenge_pve,
                    &challenge_caps,
                    &upstream_auth,
                )
                .await;
            }
            emit_auth_ok(
                client_ip,
                &sess.username,
                auth.mode.as_str(),
                challenge_remember,
            );
            let body = LoginResponse {
                authenticated: true,
                tfa_required: false,
                mode: auth.mode.as_str(),
                remember_me: challenge_remember,
                username: Some(sess.username.clone()),
                csrf_token: Some(sess.csrf_token.clone()),
                challenge_id: None,
                has_ticket: true,
                ticket_expires_in_secs: sess.ticket_expires_in_secs(now),
            };
            json_with_session_cookie(StatusCode::OK, body, &sess.session_id, secure, max_age)
        }
        PendingTfaPurpose::ElevateExistingSession { session_id } => {
            let updated = auth
                .sessions
                .set_cluster_ticket_with_tfa(
                    &session_id,
                    &challenge.cluster_id,
                    resolved_user.clone(),
                    pve_resp.ticket,
                    pve_resp.csrf_prevention_token,
                    true,
                )
                .ok_or_else(|| {
                    AppError::Unauthorized("Panel session expired during elevation".to_string())
                })?;
            emit_auth_ok(client_ip, &resolved_user, "elevate_tfa", false);
            Ok(Json(ElevateTicketResponse {
                elevated: true,
                tfa_required: false,
                has_ticket: true,
                ticket_user: Some(resolved_user),
                ticket_expires_in_secs: updated
                    .ticket_expires_in_secs_for_cluster(&challenge.cluster_id, now),
                challenge_id: None,
            })
            .into_response())
        }
    }
}

async fn handle_elevate_ticket(
    State(auth): State<Arc<AuthManager>>,
    ext: Option<Extension<ResolvedClusterAuthContext>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    req_session: RequirePanelSession,
    body: Bytes,
) -> Result<Json<ElevateTicketResponse>, AppError> {
    let req: ElevateTicketRequest = parse_auth_json(&body, "ticket elevation")?;
    validate_password_bounds(&req.password)?;

    let peer_ip = peer_ip_from_opt(connect_info);
    let (client_ip, _) = auth.resolve_request_security(&headers, peer_ip);
    let (cluster_id, _, pve, caps) = resolve_auth_target(&auth, ext);
    let full_username = resolve_pve_username(&req.username, req.realm.as_deref())?;

    if let Err(retry_after_secs) = auth.jail.check_allowed_with_peer(client_ip, peer_ip) {
        emit_auth_lockout(client_ip, &full_username, retry_after_secs);
        return Err(rate_limited_error(retry_after_secs));
    }

    if req.password.is_empty() {
        return Err(AppError::BadRequest("Password is required".to_string()));
    }

    let form = vec![
        ("username".to_string(), full_username.clone()),
        ("password".to_string(), req.password),
    ];
    let mut pve_resp: PveTicketResponse = match pve
        .post_form_json("/api2/json/access/ticket", &form, &UpstreamAuth::None)
        .await
    {
        Ok(resp) => resp,
        Err(raw_err) => {
            let mapped = map_upstream_login_error(raw_err);
            if matches!(mapped, AppError::Unauthorized(_)) {
                emit_auth_fail(client_ip, &full_username, "elevate_invalid_credentials");
                if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
                    emit_auth_lockout(client_ip, &full_username, retry_after);
                    return Err(rate_limited_error(retry_after));
                }
            }
            return Err(mapped);
        }
    };

    if pve_resp.ticket.is_empty() {
        emit_auth_fail(client_ip, &full_username, "elevate_empty_ticket");
        if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
            emit_auth_lockout(client_ip, &full_username, retry_after);
            return Err(rate_limited_error(retry_after));
        }
        return Err(AppError::Unauthorized(
            "Proxmox VE did not return a valid session ticket".to_string(),
        ));
    }

    let completed_tfa = if pve_resp.ticket.starts_with("PVE:!tfa!") {
        if let Some(totp) = req.totp.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_tfa_code_bounds(totp)?;
            let tfa_form = vec![
                ("username".to_string(), full_username.clone()),
                ("tfa-challenge".to_string(), pve_resp.ticket.clone()),
                ("password".to_string(), format_tfa_code(totp)),
            ];
            pve_resp = match pve
                .post_form_json(
                    "/api2/json/access/ticket",
                    &tfa_form,
                    &UpstreamAuth::Ticket {
                        ticket: pve_resp.ticket,
                        csrf_token: Some(pve_resp.csrf_prevention_token),
                    },
                )
                .await
            {
                Ok(resp) => resp,
                Err(raw_err) => {
                    let mapped = map_upstream_login_error(raw_err);
                    if matches!(mapped, AppError::Unauthorized(_)) {
                        emit_auth_fail(client_ip, &full_username, "elevate_invalid_tfa");
                        if let Some(retry_after) =
                            auth.jail.record_failure_with_peer(client_ip, peer_ip)
                        {
                            emit_auth_lockout(client_ip, &full_username, retry_after);
                            return Err(rate_limited_error(retry_after));
                        }
                    }
                    return Err(mapped);
                }
            };
            if pve_resp.ticket.is_empty() || pve_resp.ticket.starts_with("PVE:!tfa!") {
                emit_auth_fail(client_ip, &full_username, "elevate_incomplete_tfa_ticket");
                if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
                    emit_auth_lockout(client_ip, &full_username, retry_after);
                    return Err(rate_limited_error(retry_after));
                }
                return Err(AppError::Unauthorized(
                    "2FA verification did not yield a valid session ticket".to_string(),
                ));
            }
            true
        } else {
            let challenge = auth.sessions.store_tfa_challenge(
                cluster_id,
                Arc::clone(&pve),
                Arc::clone(&caps),
                full_username,
                pve_resp.ticket,
                pve_resp.csrf_prevention_token,
                false,
                PendingTfaPurpose::ElevateExistingSession {
                    session_id: req_session.session.session_id.clone(),
                },
            );
            return Ok(Json(ElevateTicketResponse {
                elevated: false,
                tfa_required: true,
                has_ticket: false,
                ticket_user: None,
                ticket_expires_in_secs: None,
                challenge_id: Some(challenge.challenge_id),
            }));
        }
    } else {
        false
    };

    if auth.require_tfa && !completed_tfa {
        emit_auth_fail(
            client_ip,
            &full_username,
            "elevate_require_tfa_not_satisfied",
        );
        if let Some(retry_after) = auth.jail.record_failure_with_peer(client_ip, peer_ip) {
            emit_auth_lockout(client_ip, &full_username, retry_after);
            return Err(rate_limited_error(retry_after));
        }
        return Err(AppError::Forbidden(
            "Two-factor authentication (2FA/TOTP) is required by server policy (--require-tfa)"
                .to_string(),
        ));
    }

    auth.jail.record_success(client_ip);
    let resolved_user = if pve_resp.username.is_empty() {
        full_username
    } else {
        pve_resp.username
    };
    let updated = auth
        .sessions
        .set_cluster_ticket_with_tfa(
            &req_session.session.session_id,
            &cluster_id,
            resolved_user.clone(),
            pve_resp.ticket.clone(),
            pve_resp.csrf_prevention_token.clone(),
            completed_tfa,
        )
        .ok_or_else(|| AppError::Unauthorized("Session expired".to_string()))?;

    let ticket_auth = UpstreamAuth::Ticket {
        ticket: pve_resp.ticket,
        csrf_token: Some(pve_resp.csrf_prevention_token),
    };
    auth.ensure_capabilities_detected_for(&pve, &caps, &ticket_auth)
        .await;

    emit_auth_ok(client_ip, &resolved_user, "elevate", false);
    let now = Instant::now();
    Ok(Json(ElevateTicketResponse {
        elevated: true,
        tfa_required: false,
        has_ticket: true,
        ticket_user: Some(resolved_user),
        ticket_expires_in_secs: updated.ticket_expires_in_secs_for_cluster(&cluster_id, now),
        challenge_id: None,
    }))
}

async fn handle_logout(
    State(auth): State<Arc<AuthManager>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    req_session: RequirePanelSession,
) -> Result<Response, AppError> {
    let peer_ip = peer_ip_from_opt(connect_info);
    let (_, secure) = auth.resolve_request_security(&headers, peer_ip);
    auth.sessions.remove(&req_session.session.session_id);
    let mut resp = Json(serde_json::json!({ "logged_out": true })).into_response();
    let clear = build_clear_session_cookie(secure);
    if let Ok(val) = HeaderValue::from_str(&clear) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

fn json_with_session_cookie<T: Serialize>(
    status: StatusCode,
    body: T,
    session_id: &str,
    secure: bool,
    max_age_secs: Option<u64>,
) -> Result<Response, AppError> {
    let mut resp = (status, Json(body)).into_response();
    let cookie = build_session_set_cookie_with_max_age(session_id, secure, max_age_secs);
    let header_val = HeaderValue::from_str(&cookie)
        .map_err(|_| AppError::Internal("failed to construct Set-Cookie header".into()))?;
    resp.headers_mut().append(SET_COOKIE, header_val);
    Ok(resp)
}

fn resolve_pve_username(username: &str, realm: Option<&str>) -> Result<String, AppError> {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Username is required".to_string()));
    }
    if trimmed.len() > MAX_USERNAME_LEN
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::BadRequest(
            "Username must be 1..=128 non-whitespace printable characters".to_string(),
        ));
    }
    if let Some((user_part, realm_part)) = trimmed.split_once('@') {
        if user_part.is_empty() || realm_part.is_empty() || realm_part.contains('@') {
            return Err(AppError::BadRequest(
                "Invalid username@realm format".to_string(),
            ));
        }
        validate_realm_name(realm_part)?;
        Ok(trimmed.to_string())
    } else {
        let r = realm
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("pam");
        validate_realm_name(r)?;
        Ok(format!("{trimmed}@{r}"))
    }
}

fn validate_realm_name(realm: &str) -> Result<(), AppError> {
    if realm.is_empty()
        || realm.len() > MAX_REALM_LEN
        || !realm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(AppError::BadRequest(
            "Invalid Proxmox realm name".to_string(),
        ));
    }
    Ok(())
}

fn format_tfa_code(code: &str) -> String {
    if code.contains(':') {
        code.to_string()
    } else {
        format!("totp:{code}")
    }
}

fn map_upstream_login_error(err: AppError) -> AppError {
    match err {
        AppError::UpstreamStatus { status, .. } if status == StatusCode::UNAUTHORIZED => {
            AppError::Unauthorized("Invalid Proxmox VE credentials or 2FA code".to_string())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::{CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use crate::config::{ApiTokenConfig, AppConfig, CliArgs};
    use crate::pve::client::{PveClient, PveClientOptions};
    use crate::pve::mock::{
        DEFAULT_MOCK_PASSWORD, DEFAULT_MOCK_TFA_CODE, DEFAULT_MOCK_TFA_PASSWORD,
        DEFAULT_MOCK_TFA_USER, DEFAULT_MOCK_TOKEN, DEFAULT_MOCK_USER, MockPveCluster,
    };
    use clap::Parser;
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::sync::RwLock;

    struct TestAuthHarness {
        _cluster: MockPveCluster,
        manager: Arc<AuthManager>,
        base_url: String,
        http: reqwest::Client,
        server_handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestAuthHarness {
        fn drop(&mut self) {
            self.server_handle.abort();
        }
    }

    async fn spawn_auth_harness(
        token: Option<&str>,
        panel_password: Option<&str>,
    ) -> TestAuthHarness {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let cli = CliArgs::parse_from(["pve-panel", "--mock-pve"]);
        let mut cfg =
            AppConfig::load_from_sources(&cli, &HashMap::new(), std::path::Path::new(".")).unwrap();
        cfg.pve_urls = cluster.urls();
        cfg.token = token.map(|t| ApiTokenConfig::parse(t).unwrap());
        cfg.panel_password = panel_password.map(str::to_string);

        let pve = Arc::new(
            PveClient::new(PveClientOptions {
                urls: cluster.urls(),
                insecure: true,
                use_system_proxy: false,
                ..Default::default()
            })
            .unwrap(),
        );
        let caps = Arc::new(RwLock::new(None));
        let manager = AuthManager::new(&cfg, pve, caps);
        let router = auth_router().with_state(manager.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        TestAuthHarness {
            _cluster: cluster,
            manager,
            base_url: format!("http://{addr}"),
            http,
            server_handle,
        }
    }

    fn extract_sid_from_set_cookie(resp: &reqwest::Response) -> Option<(String, String)> {
        let raw = resp.headers().get(SET_COOKIE)?.to_str().ok()?.to_string();
        let prefix = format!("{SESSION_COOKIE_NAME}=");
        let after = raw.strip_prefix(&prefix)?;
        let sid = after.split(';').next()?.to_string();
        Some((sid, raw))
    }

    #[tokio::test]
    async fn mode_a_login_csrf_enforcement_and_logout_never_leak_secrets() {
        let h = spawn_auth_harness(None, None).await;

        // Realms endpoint works unauthenticated
        let realms_resp = h
            .http
            .get(format!("{}/api/auth/realms", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(realms_resp.status(), 200);
        let realms_json: serde_json::Value = realms_resp.json().await.unwrap();
        assert_eq!(realms_json["default_realm"], "pam");

        // Login as root@pam
        let login_resp = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), 200);
        let (sid, raw_cookie) = extract_sid_from_set_cookie(&login_resp).unwrap();
        assert!(raw_cookie.contains("HttpOnly"));
        assert!(raw_cookie.contains("SameSite=Strict"));
        let login_text = login_resp.text().await.unwrap();
        // Upstream PVE ticket & CSRFPreventionToken must NEVER appear in browser response
        assert!(!login_text.contains("PVE:root@pam:"));
        assert!(!login_text.contains("PVEAuthCookie"));
        assert!(!login_text.contains("CSRFPreventionToken"));
        let login_json: serde_json::Value = serde_json::from_str(&login_text).unwrap();
        assert_eq!(login_json["authenticated"], true);
        assert_eq!(login_json["username"], DEFAULT_MOCK_USER);
        assert_eq!(login_json["has_ticket"], true);
        let csrf = login_json["csrf_token"].as_str().unwrap().to_string();
        assert!(!csrf.is_empty());

        // Logout WITHOUT X-Panel-CSRF must be rejected with 403 CSRF_INVALID
        let no_csrf = h
            .http
            .post(format!("{}/api/auth/logout", h.base_url))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403);
        let no_csrf_json: serde_json::Value = no_csrf.json().await.unwrap();
        assert_eq!(no_csrf_json["error"]["code"], "CSRF_INVALID");

        // Logout WITH wrong X-Panel-CSRF must be rejected with 403
        let wrong_csrf = h
            .http
            .post(format!("{}/api/auth/logout", h.base_url))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .header(CSRF_HEADER_NAME, "wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_csrf.status(), 403);

        // Logout WITH valid X-Panel-CSRF succeeds and invalidates session
        let ok_logout = h
            .http
            .post(format!("{}/api/auth/logout", h.base_url))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .header(CSRF_HEADER_NAME, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_logout.status(), 200);

        let status_after = h
            .http
            .get(format!("{}/api/auth/status", h.base_url))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        assert_eq!(status_after["authenticated"], false);
    }

    #[tokio::test]
    async fn mode_a_2fa_totp_flow_and_auto_renewal() {
        let h = spawn_auth_harness(None, None).await;

        let step1 = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
            .json(&serde_json::json!({
                "username": DEFAULT_MOCK_TFA_USER,
                "password": DEFAULT_MOCK_TFA_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(step1.status(), 200);
        assert!(step1.headers().get(SET_COOKIE).is_none());
        let step1_raw = step1.text().await.unwrap();
        assert!(!step1_raw.contains("PVE:!tfa!"));
        let step1_json: serde_json::Value = serde_json::from_str(&step1_raw).unwrap();
        assert_eq!(step1_json["authenticated"], false);
        assert_eq!(step1_json["tfa_required"], true);
        let challenge_id = step1_json["challenge_id"].as_str().unwrap().to_string();

        // Wrong TOTP returns 401 and preserves challenge for retry
        let bad_otp = h
            .http
            .post(format!("{}/api/auth/tfa", h.base_url))
            .json(&serde_json::json!({
                "challenge_id": challenge_id,
                "code": "999999"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_otp.status(), 401);

        // Correct TOTP issues authenticated session
        let good_otp = h
            .http
            .post(format!("{}/api/auth/tfa", h.base_url))
            .json(&serde_json::json!({
                "challenge_id": challenge_id,
                "code": DEFAULT_MOCK_TFA_CODE
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(good_otp.status(), 200);
        let (sid, _) = extract_sid_from_set_cookie(&good_otp).unwrap();
        let good_json: serde_json::Value = good_otp.json().await.unwrap();
        assert_eq!(good_json["authenticated"], true);
        assert_eq!(good_json["username"], DEFAULT_MOCK_TFA_USER);

        // Verify ticket auto-renewal rotates the stored upstream PVE ticket
        let before = h.manager.sessions.get_valid(&sid).unwrap();
        let old_ticket = match before.kind {
            crate::auth::session::SessionAuthKind::PassThroughTicket { ticket, .. } => ticket,
            _ => panic!("expected PassThroughTicket"),
        };
        h.manager
            .sessions
            .force_backdate_renewal(&sid, Duration::from_secs(95 * 60));
        let renewed_count = h
            .manager
            .renew_due_tickets(Duration::from_secs(90 * 60))
            .await;
        assert_eq!(renewed_count, 1);

        let after = h.manager.sessions.get_valid(&sid).unwrap();
        let new_ticket = match after.kind {
            crate::auth::session::SessionAuthKind::PassThroughTicket { ticket, .. } => ticket,
            _ => panic!("expected PassThroughTicket"),
        };
        assert_ne!(old_ticket, new_ticket);
    }

    #[tokio::test]
    async fn mode_b_appliance_password_gate_and_jit_ticket_elevation() {
        let h = spawn_auth_harness(Some(DEFAULT_MOCK_TOKEN), Some("panel-secret")).await;

        // Wrong panel password rejected
        let bad = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
            .json(&serde_json::json!({ "password": "wrong" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), 401);

        // Correct panel password grants appliance session (without PVE ticket yet)
        let ok = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
            .json(&serde_json::json!({ "password": "panel-secret" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let (sid, _) = extract_sid_from_set_cookie(&ok).unwrap();
        let ok_raw = ok.text().await.unwrap();
        assert!(!ok_raw.contains("00000000-0000-0000-0000-000000000000"));
        assert!(!ok_raw.contains("PVEAPIToken"));
        let ok_json: serde_json::Value = serde_json::from_str(&ok_raw).unwrap();
        assert_eq!(ok_json["mode"], "appliance");
        assert_eq!(ok_json["has_ticket"], false);
        let csrf = ok_json["csrf_token"].as_str().unwrap().to_string();

        // Before elevation, ticket_auth_for_session returns TicketRequired
        let sess_before = h.manager.sessions.get_valid(&sid).unwrap();
        assert!(matches!(
            h.manager.ticket_auth_for_session(&sess_before),
            Err(AppError::TicketRequired(_))
        ));

        // Elevate via POST /api/auth/elevate-ticket (CSRF protected)
        let elev = h
            .http
            .post(format!("{}/api/auth/elevate-ticket", h.base_url))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(elev.status(), 200);
        let elev_raw = elev.text().await.unwrap();
        assert!(!elev_raw.contains("PVE:root@pam:"));
        let elev_json: serde_json::Value = serde_json::from_str(&elev_raw).unwrap();
        assert_eq!(elev_json["elevated"], true);
        assert_eq!(elev_json["has_ticket"], true);
        assert_eq!(elev_json["ticket_user"], DEFAULT_MOCK_USER);

        // After elevation, ticket_auth_for_session resolves a valid PVE ticket
        let sess_after = h.manager.sessions.get_valid(&sid).unwrap();
        assert!(matches!(
            h.manager.ticket_auth_for_session(&sess_after),
            Ok(UpstreamAuth::Ticket { .. })
        ));
    }

    #[tokio::test]
    async fn mode_b_passwordless_auto_session_enforces_csrf_and_supports_2fa_elevation() {
        let h = spawn_auth_harness(Some(DEFAULT_MOCK_TOKEN), None).await;

        // Passwordless appliance status auto-mints an HttpOnly session + CSRF token
        let status_resp = h
            .http
            .get(format!("{}/api/auth/status", h.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(status_resp.status(), 200);
        let (sid, raw_cookie) = extract_sid_from_set_cookie(&status_resp).unwrap();
        assert!(raw_cookie.contains("HttpOnly"));
        assert!(raw_cookie.contains("SameSite=Strict"));
        let status_json: serde_json::Value = status_resp.json().await.unwrap();
        assert_eq!(status_json["authenticated"], true);
        assert_eq!(status_json["mode"], "appliance");
        let csrf = status_json["csrf_token"].as_str().unwrap().to_string();

        // Elevate without X-Panel-CSRF rejected with 403
        let rejected = h
            .http
            .post(format!("{}/api/auth/elevate-ticket", h.base_url))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .json(&serde_json::json!({
                "username": DEFAULT_MOCK_TFA_USER,
                "password": DEFAULT_MOCK_TFA_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), 403);

        // Elevate 2FA user via challenge -> /api/auth/tfa
        let step1 = h
            .http
            .post(format!("{}/api/auth/elevate-ticket", h.base_url))
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE_NAME}={sid}"),
            )
            .header(CSRF_HEADER_NAME, &csrf)
            .json(&serde_json::json!({
                "username": DEFAULT_MOCK_TFA_USER,
                "password": DEFAULT_MOCK_TFA_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(step1.status(), 200);
        let step1_json: serde_json::Value = step1.json().await.unwrap();
        assert_eq!(step1_json["tfa_required"], true);
        let challenge_id = step1_json["challenge_id"].as_str().unwrap().to_string();

        let step2 = h
            .http
            .post(format!("{}/api/auth/tfa", h.base_url))
            .json(&serde_json::json!({
                "challenge_id": challenge_id,
                "code": DEFAULT_MOCK_TFA_CODE
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(step2.status(), 200);
        let step2_json: serde_json::Value = step2.json().await.unwrap();
        assert_eq!(step2_json["elevated"], true);
        assert_eq!(step2_json["ticket_user"], DEFAULT_MOCK_TFA_USER);
    }

    async fn spawn_custom_auth_harness(args: &[&str]) -> TestAuthHarness {
        let cluster = MockPveCluster::spawn(None).await.unwrap();
        let cli = CliArgs::parse_from(args);
        let mut cfg =
            AppConfig::load_from_sources(&cli, &HashMap::new(), std::path::Path::new(".")).unwrap();
        cfg.pve_urls = cluster.urls();

        let pve = Arc::new(
            PveClient::new(PveClientOptions {
                urls: cluster.urls(),
                insecure: true,
                use_system_proxy: false,
                ..Default::default()
            })
            .unwrap(),
        );
        let caps = Arc::new(RwLock::new(None));
        let manager = AuthManager::new(&cfg, pve, caps);
        let router = auth_router().with_state(manager.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        TestAuthHarness {
            _cluster: cluster,
            manager,
            base_url: format!("http://{addr}"),
            http,
            server_handle,
        }
    }

    #[tokio::test]
    async fn s2_remember_me_cookie_max_age_tfa_persistence_and_spoofed_xfp_ignored() {
        let h = spawn_custom_auth_harness(&["pve-panel", "--mock-pve", "--remember-me-days", "14"])
            .await;

        // Spoofed X-Forwarded-Proto: https from untrusted peer MUST NOT mark cookie Secure
        let login_rem = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
            .header("X-Forwarded-Proto", "https")
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD,
                "remember_me": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_rem.status(), 200);
        let (sid, raw_cookie) = extract_sid_from_set_cookie(&login_rem).unwrap();
        assert!(raw_cookie.contains("Max-Age=1209600"));
        assert!(!raw_cookie.contains("Secure"));
        let sess = h.manager.sessions.get_valid(&sid).unwrap();
        assert!(sess.remember_me);
        assert!(
            sess.expires_at.saturating_duration_since(sess.created_at)
                >= Duration::from_secs(14 * 86_400)
        );

        // remember_me=false omits Max-Age
        let login_sess = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD,
                "remember_me": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_sess.status(), 200);
        let (_, sess_cookie) = extract_sid_from_set_cookie(&login_sess).unwrap();
        assert!(!sess_cookie.contains("Max-Age"));

        // remember_me=true survives 2FA challenge -> /api/auth/tfa sets Max-Age
        let step1: serde_json::Value = h
            .http
            .post(format!("{}/api/auth/login", h.base_url))
            .json(&serde_json::json!({
                "username": DEFAULT_MOCK_TFA_USER,
                "password": DEFAULT_MOCK_TFA_PASSWORD,
                "remember_me": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(step1["tfa_required"], true);
        let cid = step1["challenge_id"].as_str().unwrap();

        let step2 = h
            .http
            .post(format!("{}/api/auth/tfa", h.base_url))
            .json(&serde_json::json!({
                "challenge_id": cid,
                "code": DEFAULT_MOCK_TFA_CODE
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(step2.status(), 200);
        let (_, tfa_cookie) = extract_sid_from_set_cookie(&step2).unwrap();
        assert!(tfa_cookie.contains("Max-Age=1209600"));
    }

    #[tokio::test]
    async fn s2_require_tfa_enforces_2fa_in_passthrough_and_fail2ban_lockout_works() {
        let h_tfa = spawn_custom_auth_harness(&["pve-panel", "--mock-pve", "--require-tfa"]).await;

        // Non-2FA user (root@pam) rejected with 403 and no session cookie
        let denied = h_tfa
            .http
            .post(format!("{}/api/auth/login", h_tfa.base_url))
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 403);
        assert!(denied.headers().get(SET_COOKIE).is_none());

        // 2FA user (ops@pve) succeeds via challenge -> /api/auth/tfa
        let step1: serde_json::Value = h_tfa
            .http
            .post(format!("{}/api/auth/login", h_tfa.base_url))
            .json(&serde_json::json!({
                "username": DEFAULT_MOCK_TFA_USER,
                "password": DEFAULT_MOCK_TFA_PASSWORD
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(step1["tfa_required"], true);
        let step2 = h_tfa
            .http
            .post(format!("{}/api/auth/tfa", h_tfa.base_url))
            .json(&serde_json::json!({
                "challenge_id": step1["challenge_id"].as_str().unwrap(),
                "code": DEFAULT_MOCK_TFA_CODE
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(step2.status(), 200);

        // Trusted proxy XFF + fail2ban 429 in Local Comfort (loopback exempt, remote banned)
        let h_jail = spawn_custom_auth_harness(&[
            "pve-panel",
            "--mock-pve",
            "--trusted-proxies",
            "127.0.0.1/32",
            "--max-login-failures",
            "2",
            "--ban-duration-secs",
            "120",
        ])
        .await;

        // Loopback never gets 429 in Local Comfort
        for _ in 0..4 {
            let r = h_jail
                .http
                .post(format!("{}/api/auth/login", h_jail.base_url))
                .json(&serde_json::json!({
                    "username": "root",
                    "realm": "pam",
                    "password": "wrong"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 401);
        }

        // Trusted XFF remote IP: 1st fail -> 401, 2nd fail (threshold) -> 429 + Retry-After
        let f1 = h_jail
            .http
            .post(format!("{}/api/auth/login", h_jail.base_url))
            .header("X-Forwarded-For", "198.51.100.77")
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": "wrong"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(f1.status(), 401);

        let f2 = h_jail
            .http
            .post(format!("{}/api/auth/login", h_jail.base_url))
            .header("X-Forwarded-For", "198.51.100.77")
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": "wrong"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(f2.status(), 429);
        assert!(f2.headers().get(reqwest::header::RETRY_AFTER).is_some());
        let f2_json: serde_json::Value = f2.json().await.unwrap();
        assert_eq!(f2_json["error"]["code"], "RATE_LIMITED");

        // Even correct password is blocked while banned
        let f3 = h_jail
            .http
            .post(format!("{}/api/auth/login", h_jail.base_url))
            .header("X-Forwarded-For", "198.51.100.77")
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(f3.status(), 429);

        // Trusted proxy X-Forwarded-Proto: https marks cookie Secure
        let ok_other = h_jail
            .http
            .post(format!("{}/api/auth/login", h_jail.base_url))
            .header("X-Forwarded-For", "198.51.100.78")
            .header("X-Forwarded-Proto", "https")
            .json(&serde_json::json!({
                "username": "root",
                "realm": "pam",
                "password": DEFAULT_MOCK_PASSWORD
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_other.status(), 200);
        let (_, other_cookie) = extract_sid_from_set_cookie(&ok_other).unwrap();
        assert!(other_cookie.contains("Secure"));
    }

    #[tokio::test]
    async fn s2_public_mode_blocks_passwordless_appliance_auto_mint_and_enforces_loopback_jail() {
        let h_pub_app = spawn_custom_auth_harness(&[
            "pve-panel",
            "--mock-pve",
            "--public-mode",
            "--token",
            DEFAULT_MOCK_TOKEN,
            "--max-login-failures",
            "2",
            "--ban-duration-secs",
            "90",
        ])
        .await;

        // Public mode MUST NOT auto-mint passwordless session even on loopback
        let st: serde_json::Value = h_pub_app
            .http
            .get(format!("{}/api/auth/status", h_pub_app.base_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st["authenticated"], false);

        // Public mode enforces lockout even on loopback
        let r1 = h_pub_app
            .http
            .post(format!("{}/api/auth/login", h_pub_app.base_url))
            .json(&serde_json::json!({ "password": "bad" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 401);
        let r2 = h_pub_app
            .http
            .post(format!("{}/api/auth/login", h_pub_app.base_url))
            .json(&serde_json::json!({ "password": "bad" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), 429);
    }

    #[tokio::test]
    async fn cloudflare_connecting_ip_from_loopback_proxy_blocks_loopback_privileges() {
        let h_local = spawn_custom_auth_harness(&[
            "pve-panel",
            "--mock-pve",
            "--token",
            DEFAULT_MOCK_TOKEN,
            "--trusted-proxies",
            "127.0.0.1/32",
            "--max-login-failures",
            "2",
            "--ban-duration-secs",
            "90",
        ])
        .await;

        // Sanity: direct loopback request without forwarded headers still auto-mints in Local Comfort
        let direct = h_local
            .http
            .get(format!("{}/api/auth/status", h_local.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(direct.status(), 200);
        assert!(direct.headers().get("set-cookie").is_some());

        // Cloudflare Tunnel/edge forward on a trusted loopback proxy: CF-Connecting-IP must win
        // and a forwarded external client must NEVER receive loopback passwordless auto-entry.
        let via_cf = h_local
            .http
            .get(format!("{}/api/auth/status", h_local.base_url))
            .header("CF-Connecting-IP", "203.0.113.77")
            .header("X-Forwarded-For", "127.0.0.1")
            .send()
            .await
            .unwrap();
        assert_eq!(via_cf.status(), 200);
        assert!(
            via_cf.headers().get("set-cookie").is_none(),
            "external CF-Connecting-IP must never auto-mint a passwordless session"
        );
        let st: serde_json::Value = via_cf.json().await.unwrap();
        assert_eq!(st["authenticated"], false);

        // Same forwarded external client must also be tracked/locked out (never loopback-exempt)
        let r1 = h_local
            .http
            .post(format!("{}/api/auth/login", h_local.base_url))
            .header("CF-Connecting-IP", "203.0.113.77")
            .json(&serde_json::json!({ "password": "bad" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 401);
        let r2 = h_local
            .http
            .post(format!("{}/api/auth/login", h_local.base_url))
            .header("CF-Connecting-IP", "203.0.113.77")
            .json(&serde_json::json!({ "password": "bad" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), 429);
        assert!(r2.headers().get("retry-after").is_some());
    }
}
