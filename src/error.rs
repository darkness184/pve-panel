use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::fmt;

#[derive(Debug)]
pub enum AppError {
    Config(String),
    BadRequest(String),
    Unauthorized(String),
    TicketRequired(String),
    CsrfInvalid,
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    FirewallLockoutRisk {
        message: String,
        details: serde_json::Value,
    },
    RateLimited {
        message: String,
        retry_after_secs: u64,
    },
    UpstreamUnreachable(String),
    UpstreamStatus {
        status: StatusCode,
        message: String,
        errors: Option<serde_json::Value>,
    },
    Internal(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "configuration error: {}", sanitize_secrets(msg)),
            Self::BadRequest(msg) => write!(f, "bad request: {}", sanitize_secrets(msg)),
            Self::Unauthorized(msg) => write!(f, "unauthorized: {}", sanitize_secrets(msg)),
            Self::TicketRequired(msg) => write!(f, "ticket required: {}", sanitize_secrets(msg)),
            Self::CsrfInvalid => write!(f, "invalid or missing X-Panel-CSRF token"),
            Self::Forbidden(msg) => write!(f, "forbidden: {}", sanitize_secrets(msg)),
            Self::NotFound(msg) => write!(f, "not found: {}", sanitize_secrets(msg)),
            Self::Conflict(msg) => write!(f, "conflict: {}", sanitize_secrets(msg)),
            Self::FirewallLockoutRisk { message, .. } => {
                write!(f, "firewall lockout risk: {}", sanitize_secrets(message))
            }
            Self::RateLimited {
                message,
                retry_after_secs,
            } => write!(
                f,
                "rate limited (retry after {}s): {}",
                (*retry_after_secs).max(1),
                sanitize_secrets(message)
            ),
            Self::UpstreamUnreachable(msg) => {
                write!(f, "upstream unreachable: {}", sanitize_secrets(msg))
            }
            Self::UpstreamStatus {
                status, message, ..
            } => write!(
                f,
                "upstream error ({}): {}",
                status.as_u16(),
                sanitize_secrets(message)
            ),
            Self::Internal(msg) => write!(f, "internal error: {}", sanitize_secrets(msg)),
        }
    }
}

impl std::error::Error for AppError {}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
}

impl AppError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Config(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::TicketRequired(_) => StatusCode::PRECONDITION_REQUIRED,
            Self::CsrfInvalid | Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) | Self::FirewallLockoutRisk { .. } => StatusCode::CONFLICT,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::UpstreamUnreachable(_) => StatusCode::BAD_GATEWAY,
            Self::UpstreamStatus { status, .. } => *status,
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Config(_) => "CONFIG_ERROR",
            Self::BadRequest(_) => "BAD_REQUEST",
            Self::Unauthorized(_) => "UNAUTHORIZED",
            Self::TicketRequired(_) => "TICKET_REQUIRED",
            Self::CsrfInvalid => "CSRF_INVALID",
            Self::Forbidden(_) => "FORBIDDEN",
            Self::NotFound(_) => "NOT_FOUND",
            Self::Conflict(_) => "CONFLICT",
            Self::FirewallLockoutRisk { .. } => "FIREWALL_LOCKOUT_RISK",
            Self::RateLimited { .. } => "RATE_LIMITED",
            Self::UpstreamUnreachable(_) => "UPSTREAM_UNREACHABLE",
            Self::UpstreamStatus { .. } => "UPSTREAM_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let code = self.error_code();
        let mut retry_after_header: Option<u64> = None;
        let (message, details) = match self {
            Self::Config(msg) => {
                tracing::error!(error = %sanitize_secrets(&msg), "configuration error");
                ("Server configuration error".to_string(), None)
            }
            Self::BadRequest(msg) => (sanitize_secrets(&msg), None),
            Self::Unauthorized(msg) => (sanitize_secrets(&msg), None),
            Self::TicketRequired(msg) => (sanitize_secrets(&msg), None),
            Self::CsrfInvalid => ("Invalid or missing X-Panel-CSRF header".to_string(), None),
            Self::Forbidden(msg) => (sanitize_secrets(&msg), None),
            Self::NotFound(msg) => (sanitize_secrets(&msg), None),
            Self::Conflict(msg) => (sanitize_secrets(&msg), None),
            Self::FirewallLockoutRisk { message, details } => (
                sanitize_secrets(&message),
                Some(sanitize_json_value(details)),
            ),
            Self::RateLimited {
                message,
                retry_after_secs,
            } => {
                let safe_secs = retry_after_secs.max(1);
                retry_after_header = Some(safe_secs);
                (
                    sanitize_secrets(&message),
                    Some(serde_json::json!({ "retry_after_secs": safe_secs })),
                )
            }
            Self::UpstreamUnreachable(msg) => {
                tracing::warn!(error = %sanitize_secrets(&msg), "upstream PVE unreachable");
                (sanitize_secrets(&msg), None)
            }
            Self::UpstreamStatus {
                message, errors, ..
            } => {
                let sanitized_errors = errors.map(sanitize_json_value);
                (sanitize_secrets(&message), sanitized_errors)
            }
            Self::Internal(msg) => {
                tracing::error!(error = %sanitize_secrets(&msg), "internal server error");
                ("Internal server error".to_string(), None)
            }
        };

        let body = ErrorEnvelope {
            error: ErrorBody {
                code,
                message,
                status: status.as_u16(),
                details,
            },
        };

        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after_header
            && let Ok(val) = axum::http::HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, val);
        }
        resp
    }
}

/// Scrubs upstream Proxmox credentials and secret tokens so they never leak into
/// HTTP responses or logs.
pub fn sanitize_secrets(input: &str) -> String {
    let mut out = redact_pem_private_keys(input);
    out = redact_otpauth_uris(&out);
    out = redact_url_userinfo(&out);
    out = redact_mcp_tokens(&out);
    for prefix in [
        "Authorization: Bearer ",
        "Authorization: Basic ",
        "Authorization: Digest ",
        "Authorization: Token ",
        "Authorization: ApiKey ",
        "Authorization: Negotiate ",
        "PVEAPIToken=",
        "PVEAPIToken:",
        "PVEAuthCookie=",
        "PVEAuthCookie:",
        "PVETicket=",
        "CSRFPreventionToken=",
        "CSRFPreventionToken:",
        "x-panel-csrf:",
        "x-panel-csrf=",
        "csrf_token=",
        "tfa-challenge=",
        "tfa_ticket=",
        "panel_password=",
        "panel_password:",
        "panel-password=",
        "qga_password=",
        "qga_password:",
        "password=",
        "cipassword=",
        "cipassword:",
        "bind_pw=",
        "bind-pw=",
        "ssh-public-keys=",
        "vncticket=",
        "vncticket:",
        "ticket=",
        "pve_panel_sid=",
        "pve_panel_sid:",
        "csrf=",
        "private_key=",
        "acme_account_key=",
        "eab-hmac-key=",
        "encryption-key=",
        "client-key=",
        "client_key=",
        "client_secret=",
        "keyring=",
        "totp-secret=",
        "totp_secret=",
        "gotify-token=",
        "gotify_token=",
        "webhook-secret=",
        "webhook_secret=",
        "api-token=",
        "api_token=",
        "apitoken=",
        "authkey=",
        "authkey:",
        "serialized_join_info=",
        "serialized_join_info:",
        "ring0_key=",
        "pve_ssl_key=",
        "join_ticket=",
        "join_ticket:",
        "token=",
        "secret=",
    ] {
        out = redact_after_prefix(&out, prefix);
    }
    out = redact_spaced_assignments(
        &out,
        &[
            "panel_password",
            "panel-password",
            "qga_password",
            "password",
            "cipassword",
            "bind_pw",
            "bind-pw",
            "private_key",
            "client_secret",
            "client_key",
            "webhook_secret",
            "gotify_token",
            "api_token",
            "apitoken",
            "authkey",
            "serialized_join_info",
            "join_ticket",
            "token",
            "secret",
        ],
    );
    out = redact_bare_pve_api_tokens(&out);
    out = redact_pve_tickets(&out);
    out = redact_unhandled_authorization_headers(&out);
    out
}

/// Sanitizes Axum/serde extractor rejection text by replacing quoted literal values
/// (which may echo arbitrary passwords/secrets on JSON type errors) and scrubbing secrets.
pub fn sanitize_extractor_rejection(raw: &str) -> String {
    let mut masked = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'`' {
            let quote = b;
            let mut j = i + 1;
            while j < bytes.len() {
                if bytes[j] == b'\\' && quote == b'"' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
                if bytes[j] == quote {
                    break;
                }
                j += 1;
            }
            if j < bytes.len() {
                masked.push(quote as char);
                masked.push_str("[REDACTED]");
                masked.push(quote as char);
                i = j + 1;
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap_or(' ');
        masked.push(ch);
        i += ch.len_utf8();
    }
    let scrubbed = sanitize_secrets(&masked);
    let cleaned: String = scrubbed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= 256 {
        return trimmed.to_string();
    }
    let mut end = 256;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

pub fn redact_url_userinfo(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("://") {
        let after_scheme_pos = idx + 3;
        result.push_str(&rest[..after_scheme_pos]);
        let after = &rest[after_scheme_pos..];
        let auth_end = after
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '/' | '?' | '#' | '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>' | '<'
                    )
            })
            .unwrap_or(after.len());
        let authority = &after[..auth_end];
        if let Some(at_idx) = authority.rfind('@') {
            if at_idx > 0 {
                result.push_str("[REDACTED]@");
                result.push_str(&authority[at_idx + 1..]);
            } else {
                result.push_str(authority);
            }
        } else {
            result.push_str(authority);
        }
        rest = &after[auth_end..];
    }
    result.push_str(rest);
    result
}

fn is_pve_token_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

pub fn redact_bare_pve_api_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'!' {
            i += 1;
            continue;
        }

        // Scan backward for <user>@<realm>
        let mut start = i;
        let mut at_pos = None;
        let mut valid_lhs = true;
        while start > cursor {
            let b = bytes[start - 1];
            if b == b'@' {
                if at_pos.is_some() {
                    valid_lhs = false;
                    break;
                }
                at_pos = Some(start - 1);
                start -= 1;
            } else if is_pve_token_ident_byte(b) {
                start -= 1;
            } else {
                break;
            }
        }
        let Some(at_idx) = at_pos else {
            i += 1;
            continue;
        };
        if !valid_lhs || at_idx == start || at_idx + 1 >= i {
            i += 1;
            continue;
        }

        // Scan forward for <tokenid>=<secret>
        let mut eq_idx = i + 1;
        while eq_idx < bytes.len() && is_pve_token_ident_byte(bytes[eq_idx]) {
            eq_idx += 1;
        }
        if eq_idx == i + 1 || eq_idx >= bytes.len() || bytes[eq_idx] != b'=' {
            i += 1;
            continue;
        }

        let secret_start = eq_idx + 1;
        let after_eq = &input[secret_start..];
        if after_eq.starts_with("[REDACTED") {
            let skip = after_eq
                .find(']')
                .map(|p| p + 1)
                .unwrap_or("[REDACTED".len());
            i = secret_start + skip;
            continue;
        }
        let secret_len = after_eq
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        ';' | '&' | '"' | '\'' | ',' | ')' | '}' | ']' | '>' | '<'
                    )
            })
            .unwrap_or(after_eq.len());
        let secret = &after_eq[..secret_len];
        if secret.len() < 6 || secret == "[REDACTED]" {
            i = secret_start + secret_len;
            continue;
        }

        result.push_str(&input[cursor..=eq_idx]);
        result.push_str("[REDACTED]");
        cursor = secret_start + secret_len;
        i = cursor;
    }

    result.push_str(&input[cursor..]);
    result
}

fn redact_otpauth_uris(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("otpauth://") {
        result.push_str(&rest[..idx]);
        result.push_str("otpauth://[REDACTED]");
        let after = &rest[idx + "otpauth://".len()..];
        let skip = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ';' | '"' | '\'' | ',' | ')' | '}' | '>' | '<')
            })
            .unwrap_or(after.len());
        rest = &after[skip..];
    }
    result.push_str(rest);
    result
}

/// Redacts native MCP Bearer tokens (`pvep_<id8>_<secret43>`) case-insensitively so neither
/// prefix nor secret material ever leaks into logs, responses, or diagnostics.
pub fn redact_mcp_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel_idx) = lower[cursor..].find("pvep_") {
        let idx = cursor + rel_idx;
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_prefix = idx + 5;
        let mut end = after_prefix;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
        {
            end += 1;
        }
        if left_ok && end.saturating_sub(after_prefix) >= 4 {
            result.push_str(&input[cursor..idx]);
            result.push_str("[REDACTED_MCP_TOKEN]");
            cursor = end;
        } else {
            result.push_str(&input[cursor..after_prefix]);
            cursor = after_prefix;
        }
    }
    result.push_str(&input[cursor..]);
    result
}

fn redact_unhandled_authorization_headers(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("authorization:") {
        let idx = cursor + rel;
        // Skip quoted JSON keys like `"authorization":` (handled by sanitize_json_value)
        if idx > 0 && input.as_bytes()[idx - 1] == b'"' {
            let next = idx + "authorization:".len();
            out.push_str(&input[cursor..next]);
            cursor = next;
            continue;
        }
        let prefix_end = idx + "authorization:".len();
        let rest = &input[prefix_end..];
        let after_ws = rest.trim_start_matches([' ', '\t']);
        let leading_ws = rest.len() - after_ws.len();
        let tok1_len = after_ws
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ';' | ',' | '"' | '\'' | ')' | '}' | ']')
            })
            .unwrap_or(after_ws.len());
        let tok1 = &after_ws[..tok1_len];
        let tok1_abs_start = prefix_end + leading_ws;
        let tok1_abs_end = tok1_abs_start + tok1_len;

        if tok1.is_empty() || tok1.contains("[REDACTED") {
            out.push_str(&input[cursor..tok1_abs_end]);
            cursor = tok1_abs_end;
            continue;
        }

        let after_tok1 = &input[tok1_abs_end..];
        let after_tok1_ws = after_tok1.trim_start_matches([' ', '\t']);
        let mid_ws = after_tok1.len() - after_tok1_ws.len();
        let tok2_len = after_tok1_ws
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ';' | ',' | '"' | '\'' | ')' | '}' | ']')
            })
            .unwrap_or(after_tok1_ws.len());
        let tok2 = &after_tok1_ws[..tok2_len];

        if mid_ws > 0 && tok2.starts_with("[REDACTED") {
            let tok2_abs_end = tok1_abs_end + mid_ws + tok2_len;
            out.push_str(&input[cursor..tok2_abs_end]);
            cursor = tok2_abs_end;
            continue;
        }

        if mid_ws > 0
            && !tok2.is_empty()
            && tok1.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !tok2.eq_ignore_ascii_case("and")
            && !tok2.ends_with(':')
        {
            let tok2_abs_start = tok1_abs_end + mid_ws;
            let skip = compute_secret_value_skip(&input[tok2_abs_start..]);
            out.push_str(&input[cursor..tok2_abs_start]);
            out.push_str("[REDACTED]");
            cursor = tok2_abs_start + skip;
        } else {
            let skip = compute_secret_value_skip(&input[tok1_abs_start..]);
            out.push_str(&input[cursor..tok1_abs_start]);
            out.push_str("[REDACTED]");
            cursor = tok1_abs_start + skip;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_pem_private_keys(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("-----BEGIN") {
        let after_begin = &rest[idx..];
        let header_end = after_begin.find("-----").and_then(|first_end| {
            after_begin[first_end + 5..]
                .find("-----")
                .map(|second| first_end + 5 + second + 5)
        });
        let Some(hdr_len) = header_end else {
            result.push_str(&rest[..idx + 10]);
            rest = &rest[idx + 10..];
            continue;
        };
        let header = &after_begin[..hdr_len];
        if !header.contains("PRIVATE KEY") {
            result.push_str(&rest[..idx + hdr_len]);
            rest = &rest[idx + hdr_len..];
            continue;
        }
        result.push_str(&rest[..idx]);
        result.push_str("[REDACTED PEM PRIVATE KEY]");
        let body = &after_begin[hdr_len..];
        if let Some(end_idx) = body.find("-----END") {
            let after_end = &body[end_idx..];
            if let Some(close_rel) = after_end[8..].find("-----") {
                rest = &after_end[8 + close_rel + 5..];
                continue;
            }
        }
        rest = "";
        break;
    }
    result.push_str(rest);
    result
}

fn compute_secret_value_skip(after_trimmed: &str) -> usize {
    let bytes = after_trimmed.as_bytes();
    if bytes.is_empty() {
        return 0;
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut i = 1usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\r' || b == b'\n' {
                return i;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == quote {
                return i + 1;
            }
            i += 1;
        }
        return bytes.len();
    }
    if bytes.len() >= 2 && bytes[0] == b'\\' && bytes[1] == b'"' {
        let mut i = 2usize;
        while i < bytes.len() {
            if bytes[i] == b'\r' || bytes[i] == b'\n' {
                return i;
            }
            if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                return i + 2;
            }
            i += 1;
        }
        return bytes.len();
    }
    after_trimmed
        .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '"' | '\'' | ',' | ')' | '}'))
        .unwrap_or(after_trimmed.len())
}

fn redact_after_prefix(input: &str, prefix: &str) -> String {
    let prefix_lower = prefix.to_ascii_lowercase();
    let input_lower = input.to_ascii_lowercase();
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel_idx) = input_lower[cursor..].find(&prefix_lower) {
        let idx = cursor + rel_idx;
        result.push_str(&input[cursor..idx]);
        result.push_str(&input[idx..idx + prefix.len()]);
        result.push_str("[REDACTED]");
        let after = &input[idx + prefix.len()..];
        let after_trimmed = after.trim_start_matches(' ');
        let skip = compute_secret_value_skip(after_trimmed);
        let leading_spaces = after.len() - after_trimmed.len();
        cursor = idx + prefix.len() + leading_spaces + skip;
    }
    result.push_str(&input[cursor..]);
    result
}

fn redact_spaced_assignments(input: &str, keys: &[&str]) -> String {
    let mut out = input.to_string();
    for &key in keys {
        let key_lower = key.to_ascii_lowercase();
        let out_lower = out.to_ascii_lowercase();
        let mut result = String::with_capacity(out.len());
        let mut cursor = 0usize;
        let bytes = out.as_bytes();
        while let Some(rel_idx) = out_lower[cursor..].find(&key_lower) {
            let idx = cursor + rel_idx;
            let after_key = idx + key.len();
            // Ensure we are at a word/key boundary on the left (allow start, non-alnum, '_' or '-')
            let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            if !left_ok {
                result.push_str(&out[cursor..after_key]);
                cursor = after_key;
                continue;
            }
            let mut ws_end = after_key;
            while ws_end < bytes.len() && matches!(bytes[ws_end], b' ' | b'\t') {
                ws_end += 1;
            }
            if ws_end > after_key && ws_end < bytes.len() && bytes[ws_end] == b'=' {
                let eq_end = ws_end + 1;
                let after_eq = &out[eq_end..];
                let after_trimmed = after_eq.trim_start_matches([' ', '\t']);
                let leading_spaces = after_eq.len() - after_trimmed.len();
                let skip = compute_secret_value_skip(after_trimmed);
                result.push_str(&out[cursor..eq_end + leading_spaces]);
                result.push_str("[REDACTED]");
                cursor = eq_end + leading_spaces + skip;
            } else {
                result.push_str(&out[cursor..after_key]);
                cursor = after_key;
            }
        }
        result.push_str(&out[cursor..]);
        out = result;
    }
    out
}

fn redact_pve_tickets(input: &str) -> String {
    let mut out = input.to_string();
    for marker in ["PVEVNC:", "PVESPICE:", "PVE:"] {
        let mut result = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(idx) = rest.find(marker) {
            result.push_str(&rest[..idx]);
            result.push_str(marker);
            result.push_str("[REDACTED]");
            let after = &rest[idx + marker.len()..];
            let skip = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ';' | '&' | '"' | '\'' | ',' | ')' | '}')
                })
                .unwrap_or(after.len());
            rest = &after[skip..];
        }
        result.push_str(rest);
        out = result;
    }
    out
}

fn is_webhook_secret_header(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => {
            let lower = s.to_ascii_lowercase();
            lower.contains("value=")
                || lower.contains("authorization")
                || lower.contains("bearer")
                || lower.contains("secret")
                || lower.contains("token")
                || lower.contains("api-key")
                || lower.contains("x-api-key")
        }
        serde_json::Value::Array(arr) => !arr.is_empty(),
        serde_json::Value::Object(map) => !map.is_empty(),
        _ => false,
    }
}

pub fn sanitize_json_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(sanitize_secrets(&s)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sanitize_json_value).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let k_lower = k.to_ascii_lowercase();
                    let is_secret_key = matches!(
                        k_lower.as_str(),
                        "ticket"
                            | "pveticket"
                            | "csrfpreventiontoken"
                            | "pve_csrf_token"
                            | "csrf_token"
                            | "x-panel-csrf"
                            | "vncticket"
                            | "pveauthcookie"
                            | "pveapitoken"
                            | "tfa-challenge"
                            | "tfa_ticket"
                            | "panel_password"
                            | "panel-password"
                            | "qga_password"
                            | "password"
                            | "cipassword"
                            | "bind_pw"
                            | "bind-pw"
                            | "private_key"
                            | "acme_account_key"
                            | "eab-hmac-key"
                            | "encryption-key"
                            | "encryption_key"
                            | "client-key"
                            | "client_key"
                            | "client_secret"
                            | "keyring"
                            | "totp_secret"
                            | "totp-secret"
                            | "totp_uri"
                            | "totp_setup_secret"
                            | "gotify_token"
                            | "gotify-token"
                            | "webhook_secret"
                            | "webhook-secret"
                            | "api-token"
                            | "api_token"
                            | "apitoken"
                            | "authkey"
                            | "serialized_join_info"
                            | "ring0_key"
                            | "pve_ssl_key"
                            | "join_ticket"
                            | "token"
                            | "secret"
                            | "secret_sha256"
                            | "authorization"
                    ) || ((k_lower == "header" || k_lower == "headers")
                        && is_webhook_secret_header(&v))
                        || (k_lower == "key"
                            && v.as_str().is_some_and(|s| {
                                s.contains("PRIVATE KEY") || s.contains("-----BEGIN")
                            }));
                    if is_secret_key {
                        (k, serde_json::Value::String("[REDACTED]".to_string()))
                    } else {
                        (k, sanitize_json_value(v))
                    }
                })
                .collect(),
        ),
        other => other,
    }
}

/// Strips raw DNS provider API credentials (`data` field) from Proxmox ACME plugin objects
/// while preserving top-level Proxmox `{"data": ...}` response envelopes and running full
/// secret sanitization on all remaining fields.
pub fn strip_acme_plugin_secrets(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(strip_acme_plugin_secrets).collect())
        }
        serde_json::Value::Object(mut map) => {
            let looks_like_plugin = map.contains_key("plugin")
                || map.contains_key("api")
                || map.contains_key("validation-delay")
                || matches!(
                    map.get("type").and_then(|v| v.as_str()),
                    Some("dns" | "standalone")
                );
            if looks_like_plugin && let Some(raw_data) = map.remove("data") {
                let has_creds = match &raw_data {
                    serde_json::Value::String(s) => !s.trim().is_empty(),
                    serde_json::Value::Object(o) => !o.is_empty(),
                    serde_json::Value::Null => false,
                    _ => true,
                };
                if has_creds {
                    map.insert("has_credentials".to_string(), serde_json::Value::Bool(true));
                }
            } else if let Some(inner) = map.remove("data") {
                map.insert("data".to_string(), strip_acme_plugin_secrets(inner));
            }
            sanitize_json_value(serde_json::Value::Object(map))
        }
        other => sanitize_json_value(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[test]
    fn sanitize_secrets_redacts_tokens_cookies_and_tickets() {
        let raw = "upstream failed with Authorization: PVEAPIToken=root@pam!panel=secret-1234 and Cookie: PVEAuthCookie=PVE:root@pam:67890::sig; CSRFPreventionToken: abc:def password=mysecret";
        let clean = sanitize_secrets(raw);
        assert!(!clean.contains("secret-1234"));
        assert!(!clean.contains("67890::sig"));
        assert!(!clean.contains("abc:def"));
        assert!(!clean.contains("mysecret"));
        assert!(clean.contains("PVEAPIToken=[REDACTED]"));
        assert!(clean.contains("PVEAuthCookie=[REDACTED]"));
        assert!(clean.contains("CSRFPreventionToken:[REDACTED]"));
        assert!(clean.contains("password=[REDACTED]"));
    }

    #[test]
    fn sanitize_secrets_redacts_standalone_pve_ticket() {
        let raw = "ticket PVE:!tfa!root@pam:12345 failed";
        let clean = sanitize_secrets(raw);
        assert!(!clean.contains("!tfa!"));
        assert!(clean.contains("PVE:[REDACTED]"));
    }

    #[test]
    fn sanitize_secrets_redacts_spice_corosync_and_remote_migrate_creds() {
        let raw = "spice=PVESPICE:deadbeef1234 target-endpoint=host=10.0.0.2,port=8006,apitoken=PVEAPIToken=root@pam!mig=supersecret999 authkey=corosync-ring-key-xyz";
        let clean = sanitize_secrets(raw);
        assert!(!clean.contains("deadbeef1234"));
        assert!(!clean.contains("supersecret999"));
        assert!(!clean.contains("corosync-ring-key-xyz"));
        assert!(clean.contains("PVESPICE:[REDACTED]"));
        assert!(clean.contains("apitoken=[REDACTED]"));
        assert!(clean.contains("authkey=[REDACTED]"));

        let obj = sanitize_json_value(serde_json::json!({
            "authkey": "top-secret-ring-key",
            "pve_ssl_key": "ssl-priv",
            "join_ticket": "join-tok-99",
            "apitoken": "PVEAPIToken=root@pam!m=sec",
            "safe": "ok"
        }));
        assert_eq!(obj["authkey"], "[REDACTED]");
        assert_eq!(obj["pve_ssl_key"], "[REDACTED]");
        assert_eq!(obj["join_ticket"], "[REDACTED]");
        assert_eq!(obj["apitoken"], "[REDACTED]");
        assert_eq!(obj["safe"], "ok");
    }

    #[tokio::test]
    async fn into_response_maps_status_and_redacts_secrets() {
        let err = AppError::UpstreamStatus {
            status: StatusCode::BAD_REQUEST,
            message: "bad header PVEAPIToken=root@pam!tok=super-secret".into(),
            errors: Some(serde_json::json!({
                "cookie": "PVEAuthCookie=PVE:root@pam:deadbeef"
            })),
        };
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "UPSTREAM_ERROR");
        assert_eq!(body["error"]["status"], 400);
        let msg = body["error"]["message"].as_str().unwrap();
        assert!(!msg.contains("super-secret"));
        let details = body["error"]["details"]["cookie"].as_str().unwrap();
        assert!(!details.contains("deadbeef"));
    }

    #[tokio::test]
    async fn internal_error_hides_internal_details_from_client() {
        let resp = AppError::Internal("db secret PVEAPIToken=a=b".into()).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains("db secret"));
        assert!(text.contains("INTERNAL_ERROR"));
    }

    #[test]
    fn sanitize_secrets_and_json_redact_guest_passwords() {
        let raw = "failed creating guest cipassword=super-ci-pass&password=root-pass-123&ssh-public-keys=ssh-ed25519%20AAA";
        let clean = sanitize_secrets(raw);
        assert!(!clean.contains("super-ci-pass"));
        assert!(!clean.contains("root-pass-123"));
        assert!(clean.contains("cipassword=[REDACTED]"));
        assert!(clean.contains("password=[REDACTED]"));
        assert!(clean.contains("ssh-public-keys=[REDACTED]"));

        let val = sanitize_json_value(serde_json::json!({
            "ciuser": "ubuntu",
            "cipassword": "secret-ci-password",
            "password": "secret-root-password",
            "nested": { "msg": "cipassword=inline-secret" }
        }));
        assert_eq!(val["ciuser"], "ubuntu");
        assert_eq!(val["cipassword"], "[REDACTED]");
        assert_eq!(val["password"], "[REDACTED]");
        assert!(
            !val["nested"]["msg"]
                .as_str()
                .unwrap()
                .contains("inline-secret")
        );
    }

    #[test]
    fn csrf_and_ticket_required_status_codes() {
        assert_eq!(AppError::CsrfInvalid.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(AppError::CsrfInvalid.error_code(), "CSRF_INVALID");
        assert_eq!(
            AppError::TicketRequired("elevate".into()).status_code(),
            StatusCode::PRECONDITION_REQUIRED
        );
        assert_eq!(
            AppError::TicketRequired("elevate".into()).error_code(),
            "TICKET_REQUIRED"
        );
    }

    #[test]
    fn sanitize_secrets_scrubs_pem_private_keys_without_breaking_pending_key_field() {
        let raw = "upload failed: -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY----- and -----BEGIN RSA PRIVATE KEY-----\nABC123\n-----END RSA PRIVATE KEY----- eab-hmac-key=secret-hmac";
        let clean = sanitize_secrets(raw);
        assert!(!clean.contains("MIIEvQIBADAN"));
        assert!(!clean.contains("ABC123"));
        assert!(!clean.contains("secret-hmac"));
        assert!(clean.contains("[REDACTED PEM PRIVATE KEY]"));
        assert!(clean.contains("eab-hmac-key=[REDACTED]"));

        // Truncated PEM private key also scrubbed
        let trunc = "key=-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPartialSecret";
        let clean_trunc = sanitize_secrets(trunc);
        assert!(!clean_trunc.contains("PartialSecret"));
        assert!(clean_trunc.contains("[REDACTED PEM PRIVATE KEY]"));

        // JSON sanitizer preserves Proxmox /pending {"key": "memory"} while scrubbing private keys
        let val = sanitize_json_value(serde_json::json!({
            "pending": [{ "key": "memory", "value": 8192, "pending": 12288 }],
            "upload": {
                "key": "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEY\n-----END PRIVATE KEY-----",
                "private_key": "raw-secret",
                "eab-hmac-key": "hmac-123"
            }
        }));
        assert_eq!(val["pending"][0]["key"], "memory");
        assert_eq!(val["upload"]["key"], "[REDACTED]");
        assert_eq!(val["upload"]["private_key"], "[REDACTED]");
        assert_eq!(val["upload"]["eab-hmac-key"], "[REDACTED]");
    }

    #[tokio::test]
    async fn firewall_lockout_risk_serializes_code_and_scrubs_secrets() {
        let err = AppError::FirewallLockoutRisk {
            message: "Client 127.0.0.1 would be locked out; encryption-key=topsecret".into(),
            details: serde_json::json!({
                "scope": "cluster",
                "client_ip": "127.0.0.1",
                "override_field": "force_override",
                "gotify_token": "gt-123",
                "webhook_secret": "wh-456",
                "client-key": "oidc-789"
            }),
        };
        assert_eq!(err.status_code(), StatusCode::CONFLICT);
        assert_eq!(err.error_code(), "FIREWALL_LOCKOUT_RISK");
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "FIREWALL_LOCKOUT_RISK");
        assert_eq!(body["error"]["status"], 409);
        assert!(
            !body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("topsecret")
        );
        assert_eq!(body["error"]["details"]["client_ip"], "127.0.0.1");
        assert_eq!(body["error"]["details"]["gotify_token"], "[REDACTED]");
        assert_eq!(body["error"]["details"]["webhook_secret"], "[REDACTED]");
        assert_eq!(body["error"]["details"]["client-key"], "[REDACTED]");
    }

    #[test]
    fn stage9_sanitize_redacts_vnc_spice_otpauth_and_extended_keys() {
        let raw = "vnc=PVEVNC:67890:secretSig/+== spice=PVESPICE:abc:def uri=otpauth://totp/Proxmox:root@pam?secret=JBSWY3DPEHPK3PXP&issuer=PVE PVETicket=PVE:root:123 bind_pw=ldapPass123 gotify_token=gtTok webhook_secret=whSec";
        let clean = sanitize_secrets(raw);
        for leaked in [
            "secretSig",
            "abc:def",
            "JBSWY3DPEHPK3PXP",
            "PVE:root:123",
            "ldapPass123",
            "gtTok",
            "whSec",
        ] {
            assert!(
                !clean.contains(leaked),
                "leaked secret '{leaked}' in '{clean}'"
            );
        }
        assert!(clean.contains("PVEVNC:[REDACTED]"));
        assert!(clean.contains("PVESPICE:[REDACTED]"));
        assert!(clean.contains("otpauth://[REDACTED]"));

        let scrubbed = sanitize_json_value(serde_json::json!({
            "token": "gotify-tok",
            "secret": "wh-sec",
            "bind_pw": "ldap-pw",
            "client-key": "oidc-key",
            "header": ["Authorization: Bearer abc"],
            "totp_uri": "otpauth://totp/a?secret=XYZ",
            "safe": "hello"
        }));
        assert_eq!(scrubbed["token"], "[REDACTED]");
        assert_eq!(scrubbed["secret"], "[REDACTED]");
        assert_eq!(scrubbed["bind_pw"], "[REDACTED]");
        assert_eq!(scrubbed["client-key"], "[REDACTED]");
        assert_eq!(scrubbed["header"], "[REDACTED]");
        assert_eq!(scrubbed["totp_uri"], "[REDACTED]");
        assert_eq!(scrubbed["safe"], "hello");

        let acme = strip_acme_plugin_secrets(serde_json::json!([
            { "plugin": "cf", "type": "dns", "api": "cf", "data": "Q0ZfVG9rZW49c2VjcmV0" }
        ]));
        assert!(acme[0].get("data").is_none());
        assert_eq!(acme[0]["plugin"], "cf");
    }

    #[test]
    fn w3_6_sanitize_redacts_bare_pve_tokens_case_insensitive_prefixes_and_url_userinfo() {
        let raw = "bare root@pam!panel=9f8e7d6c-5b4a-3210-fedc-ba9876543210 and lower pveapitoken=ops@pve!ci=SecretLower99 and url https://root:UrlSecret42@10.0.0.1:8006/api2/json and safe user@pam ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI";
        let clean = sanitize_secrets(raw);
        for leaked in [
            "9f8e7d6c-5b4a-3210-fedc-ba9876543210",
            "SecretLower99",
            "UrlSecret42",
        ] {
            assert!(
                !clean.contains(leaked),
                "leaked secret '{leaked}' in '{clean}'"
            );
        }
        assert!(clean.contains("root@pam!panel=[REDACTED]"));
        assert!(clean.contains("pveapitoken=[REDACTED]"));
        assert!(clean.contains("https://[REDACTED]@10.0.0.1:8006/api2/json"));
        assert!(clean.contains("safe user@pam ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
    }

    #[tokio::test]
    async fn s2_rate_limited_error_sets_429_retry_after_and_structured_json() {
        let err = AppError::RateLimited {
            message: "Too many failed authentication attempts; try again later".into(),
            retry_after_secs: 45,
        };
        assert_eq!(err.status_code(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.error_code(), "RATE_LIMITED");
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .unwrap()
                .to_str()
                .unwrap(),
            "45"
        );
        let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "RATE_LIMITED");
        assert_eq!(body["error"]["status"], 429);
        assert_eq!(body["error"]["details"]["retry_after_secs"], 45);
    }

    #[test]
    fn s3_sanitize_redacts_quoted_secrets_csrf_panel_password_and_extractor_echoes() {
        // S3-F01: quoted secret values after '=' must be completely redacted
        let quoted = r#"password="MyQuotedSecret!1" token='SingleQuotedTok99' secret=\"EscapedSecret42\" X-Panel-CSRF: csrf_hdr_secret_777 panel_password = "TomlSpacedPass88" tfa-challenge="PVE:!tfa!challengeSecret""#;
        let clean = sanitize_secrets(quoted);
        for leaked in [
            "MyQuotedSecret!1",
            "SingleQuotedTok99",
            "EscapedSecret42",
            "csrf_hdr_secret_777",
            "TomlSpacedPass88",
            "challengeSecret",
        ] {
            assert!(
                !clean.contains(leaked),
                "S3-F01 regression: leaked '{leaked}' in '{clean}'"
            );
        }

        // JSON key redaction covers x-panel-csrf, csrf_token, panel_password, tfa-challenge
        let scrubbed = sanitize_json_value(serde_json::json!({
            "X-Panel-CSRF": "csrf-secret-val",
            "csrf_token": "csrf-tok-val",
            "panel_password": "panel-pw-val",
            "tfa-challenge": "tfa-ch-val",
            "safe": "normal-text"
        }));
        assert_eq!(scrubbed["X-Panel-CSRF"], "[REDACTED]");
        assert_eq!(scrubbed["csrf_token"], "[REDACTED]");
        assert_eq!(scrubbed["panel_password"], "[REDACTED]");
        assert_eq!(scrubbed["tfa-challenge"], "[REDACTED]");
        assert_eq!(scrubbed["safe"], "normal-text");

        // S3-F07: extractor rejection sanitizer strips quoted/backticked raw values
        let raw_rej = r#"Failed to deserialize the JSON body into the target type: password: invalid type: string "SuperSecretPassword999", expected a boolean at line 1 column 24"#;
        let clean_rej = sanitize_extractor_rejection(raw_rej);
        assert!(!clean_rej.contains("SuperSecretPassword999"));
        assert!(clean_rej.contains("[REDACTED]"));
    }

    #[test]
    fn m1_sanitize_redacts_mcp_pvep_tokens_and_preserves_confirm_token() {
        let tok = "pvep_a1b2c3d4_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcde";
        let raw = format!(
            "failed Authorization: Bearer {tok} and bare {tok} and upper PVEP_deadbeef_SecretValue12345"
        );
        let clean = sanitize_secrets(&raw);
        assert!(!clean.contains("a1b2c3d4"));
        assert!(!clean.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        assert!(!clean.contains("SecretValue12345"));
        assert!(!clean.to_ascii_lowercase().contains("pvep_"));
        assert!(clean.contains("[REDACTED_MCP_TOKEN]"));

        let scrubbed = sanitize_json_value(serde_json::json!({
            "confirm_token": "pvec1.eyJ2IjoidjEifQ.hmacsig123",
            "secret_sha256": "deadbeef0123456789",
            "authorization": format!("Bearer {tok}"),
            "message": format!("token {tok} invalid")
        }));
        assert_eq!(scrubbed["confirm_token"], "pvec1.eyJ2IjoidjEifQ.hmacsig123");
        assert_eq!(scrubbed["secret_sha256"], "[REDACTED]");
        assert_eq!(scrubbed["authorization"], "[REDACTED]");
        assert!(
            !scrubbed["message"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("pvep_")
        );
    }

    #[test]
    fn m5_sanitize_redacts_basic_custom_auth_join_info_and_preserves_context() {
        let raw = "err Authorization: Basic dXNlcjpzZWNyZXQ= and Authorization: CustomAuth SuperSecretCred99 and serialized_join_info=eyJhdXRoa2V5IjoiQUJDIn0= qga_password=MyQgaSecret1 trailing=ok";
        let clean = sanitize_secrets(raw);
        for leaked in [
            "dXNlcjpzZWNyZXQ=",
            "SuperSecretCred99",
            "eyJhdXRoa2V5IjoiQUJDIn0=",
            "MyQgaSecret1",
        ] {
            assert!(!clean.contains(leaked), "leaked '{leaked}' in '{clean}'");
        }
        assert!(clean.contains("Authorization: Basic [REDACTED]"));
        assert!(clean.contains("Authorization: CustomAuth [REDACTED]"));
        assert!(clean.contains("trailing=ok"));

        let obj = sanitize_json_value(serde_json::json!({
            "serialized_join_info": "eyJhdXRoa2V5IjoiQUJDIn0=",
            "qga_password": "MyQgaSecret1",
            "safe": "ok"
        }));
        assert_eq!(obj["serialized_join_info"], "[REDACTED]");
        assert_eq!(obj["qga_password"], "[REDACTED]");
        assert_eq!(obj["safe"], "ok");
    }
}
