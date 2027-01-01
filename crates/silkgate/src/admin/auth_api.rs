//! Authentication endpoints (`/api/auth/*`), mandatory session-cookie / Bearer evaluation,
//! server-side logout revocation, and strict CSRF + same-origin guards.

use std::net::IpAddr;
use std::str::FromStr;

use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::api::{AdminBody, AdminState, admin_json};
use super::credentials::{
    ADMIN_SESSION_COOKIE_NAME, ADMIN_SESSION_TTL_SECS, AdminLoginOutcome,
    AdminPasswordChangeOutcome,
};
use crate::config::SilkGateConfig;
use crate::proxy::handlers::{
    MAX_SAME_NAME_COOKIE_CANDIDATES, extract_named_cookies, resolve_effective_request_host,
};

/// Transport and mount context for an incoming same-port secret sub-path Web Admin request.
#[derive(Debug, Clone)]
pub struct AdminRequestContext {
    /// Mounted secret sub-path prefix (e.g. `"/k9m2p4x8q1w5n3r64t"`).
    pub mount_prefix: String,
    /// Resolved client IP address (used for subnet-aware brute-force rate limiting).
    pub client_ip: IpAddr,
    /// Whether the connection is served over HTTPS (enables `; Secure` on session cookies).
    pub is_https: bool,
    /// Whether the physical peer socket matched `server.trusted_proxies`.
    pub via_trusted_proxy: bool,
}

#[derive(Deserialize)]
struct LoginRequestPayload {
    username: String,
    password: String,
}

impl Drop for LoginRequestPayload {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

#[derive(Deserialize)]
struct ChangePasswordRequestPayload {
    current_password: String,
    new_password: String,
}

impl Drop for ChangePasswordRequestPayload {
    fn drop(&mut self) {
        self.current_password.zeroize();
        self.new_password.zeroize();
    }
}

#[derive(Debug, Serialize)]
struct SessionStatusView {
    authenticated: bool,
    auth_required: bool,
    username: String,
    auth_mode: &'static str,
    entry_path: Option<String>,
}

/// Specific failure reason when an incoming control-plane mutation fails CSRF or same-origin checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CsrfRejectionReason {
    /// Request lacked both `X-Silkgate-Admin` and `Content-Type: application/json`.
    MissingSafeHeader,
    /// Request `Origin` or `Sec-Fetch-Site` violated same-origin or anti-downgrade bounds.
    OriginMismatch,
}

impl CsrfRejectionReason {
    /// Canonical JSON error body returned with `HTTP 403 Forbidden`.
    pub(super) const fn error_json(self) -> &'static str {
        match self {
            Self::MissingSafeHeader => r#"{"error":"csrf_header_required"}"#,
            Self::OriginMismatch => r#"{"error":"csrf_origin_mismatch"}"#,
        }
    }
}

/// Default-deny authorization verdict for an incoming control-plane request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdminAuthVerdict {
    Authorized,
    Unauthorized,
    InsufficientScope,
    CsrfRejected(CsrfRejectionReason),
    RateLimited { retry_after_secs: u64 },
}

fn is_metrics_read_endpoint(method: &Method, sub_path: &str) -> bool {
    matches!(
        (method, sub_path),
        (&Method::GET | &Method::HEAD, "/metrics")
            | (&Method::GET, "/api/metrics" | "/api/intercepts")
    )
}

pub(super) fn evaluate_request_authorization(
    state: &AdminState,
    config: &SilkGateConfig,
    ctx: &AdminRequestContext,
    method: &Method,
    sub_path: &str,
    uri: &Uri,
    headers: &HeaderMap,
) -> AdminAuthVerdict {
    let is_public_ui_shell = matches!(method, &Method::GET | &Method::HEAD)
        && sub_path != "/metrics"
        && !sub_path.starts_with("/api/");
    if is_public_ui_shell {
        return AdminAuthVerdict::Authorized;
    }

    if headers.contains_key(header::AUTHORIZATION) {
        if let Some(retry_after_secs) = state.credentials.check_auth_lockout(ctx.client_ip) {
            return AdminAuthVerdict::RateLimited { retry_after_secs };
        }
        let full_bearer_ok = config
            .admin
            .effective_auth_token()
            .as_deref()
            .is_some_and(|expected| verify_bearer_header(headers, expected.as_str()));
        if full_bearer_ok {
            return AdminAuthVerdict::Authorized;
        }
        let metrics_bearer_ok = config
            .admin
            .effective_metrics_token()
            .as_deref()
            .is_some_and(|expected| verify_bearer_header(headers, expected.as_str()));
        if metrics_bearer_ok {
            return if is_metrics_read_endpoint(method, sub_path) {
                AdminAuthVerdict::Authorized
            } else {
                AdminAuthVerdict::InsufficientScope
            };
        }
        state.credentials.record_auth_failure(ctx.client_ip);
        state.metrics.record_admin_auth_failure(
            crate::proxy::admin_mount::unix_now_secs(),
            &ctx.client_ip.to_string(),
        );
        if let Some(retry_after_secs) = state.credentials.check_auth_lockout(ctx.client_ip) {
            return AdminAuthVerdict::RateLimited { retry_after_secs };
        }
    }

    let cookie_ok = extract_named_cookies(headers, ADMIN_SESSION_COOKIE_NAME)
        .take(MAX_SAME_NAME_COOKIE_CANDIDATES)
        .any(|raw| {
            state
                .credentials
                .verify_session_token(&state.master_secret, raw)
        });
    if !cookie_ok {
        return AdminAuthVerdict::Unauthorized;
    }

    let is_mutation = !matches!(method, &Method::GET | &Method::HEAD | &Method::OPTIONS);
    if is_mutation && let Err(reason) = verify_mutation_csrf_guards(headers, uri, ctx, config) {
        return AdminAuthVerdict::CsrfRejected(reason);
    }

    AdminAuthVerdict::Authorized
}

pub(super) fn handle_get_session(
    state: &AdminState,
    config: &SilkGateConfig,
    ctx: &AdminRequestContext,
    headers: &HeaderMap,
) -> Response<AdminBody> {
    let expected_bearer = config.admin.effective_auth_token();
    let mut bearer_ok = false;
    if headers.contains_key(header::AUTHORIZATION) {
        if let Some(retry_after_secs) = state.credentials.check_auth_lockout(ctx.client_ip) {
            return admin_rate_limited_response(retry_after_secs);
        }
        bearer_ok = expected_bearer
            .as_deref()
            .is_some_and(|expected| verify_bearer_header(headers, expected.as_str()));
        if !bearer_ok {
            let is_valid_metrics_token = config
                .admin
                .effective_metrics_token()
                .as_deref()
                .is_some_and(|expected| verify_bearer_header(headers, expected.as_str()));
            if !is_valid_metrics_token {
                state.credentials.record_auth_failure(ctx.client_ip);
                state.metrics.record_admin_auth_failure(
                    crate::proxy::admin_mount::unix_now_secs(),
                    &ctx.client_ip.to_string(),
                );
                if let Some(retry_after_secs) = state.credentials.check_auth_lockout(ctx.client_ip)
                {
                    return admin_rate_limited_response(retry_after_secs);
                }
            }
        }
    }

    let cookie_ok = extract_named_cookies(headers, ADMIN_SESSION_COOKIE_NAME)
        .take(MAX_SAME_NAME_COOKIE_CANDIDATES)
        .any(|raw| {
            state
                .credentials
                .verify_session_token(&state.master_secret, raw)
        });
    let authenticated = bearer_ok || cookie_ok;

    let auth_mode = if expected_bearer.is_some() {
        "credentials_or_bearer"
    } else {
        "credentials"
    };
    let (username, entry_path) = if authenticated {
        (
            state.credentials.username(),
            config
                .admin
                .enabled
                .then(|| format!("{}/", state.credentials.entry_path())),
        )
    } else {
        (String::new(), None)
    };

    let view = SessionStatusView {
        authenticated,
        auth_required: true,
        username,
        auth_mode,
        entry_path,
    };
    let body = serde_json::to_string(&view).unwrap_or_else(|_| String::from("{}"));
    admin_json(StatusCode::OK, &body)
}

pub(super) async fn handle_post_login(
    state: &AdminState,
    config: &SilkGateConfig,
    ctx: &AdminRequestContext,
    req: Request<Incoming>,
) -> Response<AdminBody> {
    if let Err(reason) = verify_mutation_csrf_guards(req.headers(), req.uri(), ctx, config) {
        return admin_json(StatusCode::FORBIDDEN, reason.error_json());
    }

    let limited = Limited::new(req.into_body(), 4 * 1024);
    let Ok(collected_res) =
        tokio::time::timeout(std::time::Duration::from_secs(10), limited.collect()).await
    else {
        return admin_json(
            StatusCode::REQUEST_TIMEOUT,
            r#"{"error":"request_body_timeout"}"#,
        );
    };
    let Ok(collected) = collected_res else {
        return admin_json(
            StatusCode::BAD_REQUEST,
            r#"{"error":"request_body_too_large"}"#,
        );
    };
    let raw_bytes = Zeroizing::new(collected.to_bytes().to_vec());
    let Ok(mut payload) = serde_json::from_slice::<LoginRequestPayload>(&raw_bytes) else {
        return admin_json(
            StatusCode::BAD_REQUEST,
            r#"{"error":"malformed_login_json"}"#,
        );
    };

    let username = Zeroizing::new(std::mem::take(&mut payload.username));
    let password = Zeroizing::new(std::mem::take(&mut payload.password));
    drop(payload);

    match state
        .credentials
        .verify_login(&state.master_secret, ctx.client_ip, &username, password)
        .await
    {
        AdminLoginOutcome::Authenticated { session_token } => {
            let body = serde_json::json!({
                "authenticated": true,
                "username": state.credentials.username(),
            })
            .to_string();
            let mut res = admin_json(StatusCode::OK, &body);
            attach_admin_session_cookie(
                res.headers_mut(),
                &session_token,
                &ctx.mount_prefix,
                ctx.is_https,
                ADMIN_SESSION_TTL_SECS,
            );
            res
        }
        AdminLoginOutcome::InvalidCredentials => {
            state.metrics.record_admin_auth_failure(
                crate::proxy::admin_mount::unix_now_secs(),
                &ctx.client_ip.to_string(),
            );
            admin_json(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"invalid_credentials"}"#,
            )
        }
        AdminLoginOutcome::RateLimited { retry_after_secs } => {
            state.metrics.record_admin_auth_failure(
                crate::proxy::admin_mount::unix_now_secs(),
                &ctx.client_ip.to_string(),
            );
            admin_rate_limited_response(retry_after_secs)
        }
    }
}

pub(super) fn handle_post_logout(
    state: &AdminState,
    config: &SilkGateConfig,
    ctx: &AdminRequestContext,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response<AdminBody> {
    if let Err(reason) = verify_mutation_csrf_guards(headers, uri, ctx, config) {
        return admin_json(StatusCode::FORBIDDEN, reason.error_json());
    }
    for raw_token in extract_named_cookies(headers, ADMIN_SESSION_COOKIE_NAME)
        .take(MAX_SAME_NAME_COOKIE_CANDIDATES)
    {
        state
            .credentials
            .revoke_session_token(&state.master_secret, raw_token);
    }
    let mut res = admin_json(StatusCode::OK, r#"{"authenticated":false}"#);
    attach_admin_session_cookie(res.headers_mut(), "", &ctx.mount_prefix, ctx.is_https, 0);
    res
}

pub(super) async fn handle_post_change_password(
    state: &AdminState,
    config: &SilkGateConfig,
    ctx: &AdminRequestContext,
    req: Request<Incoming>,
) -> Response<AdminBody> {
    if let Err(reason) = verify_mutation_csrf_guards(req.headers(), req.uri(), ctx, config) {
        return admin_json(StatusCode::FORBIDDEN, reason.error_json());
    }

    let limited = Limited::new(req.into_body(), 4 * 1024);
    let Ok(collected_res) =
        tokio::time::timeout(std::time::Duration::from_secs(10), limited.collect()).await
    else {
        return admin_json(
            StatusCode::REQUEST_TIMEOUT,
            r#"{"error":"request_body_timeout"}"#,
        );
    };
    let Ok(collected) = collected_res else {
        return admin_json(
            StatusCode::BAD_REQUEST,
            r#"{"error":"request_body_too_large"}"#,
        );
    };
    let raw_bytes = Zeroizing::new(collected.to_bytes().to_vec());
    let Ok(mut payload) = serde_json::from_slice::<ChangePasswordRequestPayload>(&raw_bytes) else {
        return admin_json(
            StatusCode::BAD_REQUEST,
            r#"{"error":"malformed_password_json"}"#,
        );
    };

    let current_password = Zeroizing::new(std::mem::take(&mut payload.current_password));
    let new_password = Zeroizing::new(std::mem::take(&mut payload.new_password));
    drop(payload);

    match state
        .credentials
        .change_password(
            &state.master_secret,
            ctx.client_ip,
            current_password,
            new_password,
        )
        .await
    {
        AdminPasswordChangeOutcome::Updated { session_token } => {
            let body = serde_json::json!({
                "updated": true,
                "username": state.credentials.username(),
            })
            .to_string();
            let mut res = admin_json(StatusCode::OK, &body);
            attach_admin_session_cookie(
                res.headers_mut(),
                &session_token,
                &ctx.mount_prefix,
                ctx.is_https,
                ADMIN_SESSION_TTL_SECS,
            );
            res
        }
        AdminPasswordChangeOutcome::InvalidCurrentPassword => admin_json(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"invalid_current_password"}"#,
        ),
        AdminPasswordChangeOutcome::WeakNewPassword(code) => {
            let body = serde_json::json!({ "error": code }).to_string();
            admin_json(StatusCode::BAD_REQUEST, &body)
        }
        AdminPasswordChangeOutcome::RateLimited { retry_after_secs } => {
            admin_rate_limited_response(retry_after_secs)
        }
        AdminPasswordChangeOutcome::PersistenceFailed(detail) => {
            let body = serde_json::json!({ "error": detail }).to_string();
            admin_json(StatusCode::INTERNAL_SERVER_ERROR, &body)
        }
    }
}

pub(super) fn admin_rate_limited_response(retry_after_secs: u64) -> Response<AdminBody> {
    let body = serde_json::json!({
        "error": "admin_login_rate_limited",
        "retry_after_secs": retry_after_secs,
    })
    .to_string();
    let mut res = admin_json(StatusCode::TOO_MANY_REQUESTS, &body);
    if let Ok(header_value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, header_value);
    }
    res
}

fn attach_admin_session_cookie(
    headers: &mut HeaderMap,
    token: &str,
    mount_prefix: &str,
    is_https: bool,
    max_age_secs: u64,
) {
    let trimmed = mount_prefix.trim_end_matches('/');
    let cookie_path = if trimmed.is_empty() {
        String::from("/")
    } else {
        format!("{trimmed}/")
    };
    let secure_attr = if is_https { "; Secure" } else { "" };
    let cookie_line = format!(
        "{ADMIN_SESSION_COOKIE_NAME}={token}; Path={cookie_path}; Max-Age={max_age_secs}; HttpOnly; SameSite=Strict{secure_attr}"
    );
    if let Ok(header_value) = HeaderValue::from_str(&cookie_line) {
        headers.append(header::SET_COOKIE, header_value);
    }
}

fn has_csrf_safe_header(headers: &HeaderMap) -> bool {
    if headers
        .get("x-silkgate-admin")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| !value.trim().is_empty())
    {
        return true;
    }
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|content_type| content_type.split(';').next())
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
}

fn verify_mutation_csrf_guards(
    headers: &HeaderMap,
    uri: &Uri,
    ctx: &AdminRequestContext,
    config: &SilkGateConfig,
) -> Result<(), CsrfRejectionReason> {
    if !has_csrf_safe_header(headers) {
        return Err(CsrfRejectionReason::MissingSafeHeader);
    }
    if !is_same_origin_mutation_request(headers, uri, ctx, config) {
        return Err(CsrfRejectionReason::OriginMismatch);
    }
    Ok(())
}

fn is_same_origin_mutation_request(
    headers: &HeaderMap,
    uri: &Uri,
    ctx: &AdminRequestContext,
    config: &SilkGateConfig,
) -> bool {
    if let Some(fetch_site) = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
    {
        let normalized = fetch_site.trim();
        if !normalized.eq_ignore_ascii_case("same-origin")
            && !normalized.eq_ignore_ascii_case("none")
        {
            return false;
        }
    }

    if let Some(raw_origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        let trimmed = raw_origin.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            return false;
        }
        let Ok(origin_uri) = Uri::from_str(trimmed) else {
            return false;
        };
        let Some(origin_scheme) = origin_uri.scheme_str() else {
            return false;
        };
        let origin_is_https = if origin_scheme.eq_ignore_ascii_case("https") {
            true
        } else if origin_scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return false;
        };
        // Enforce one-way anti-downgrade: an HTTPS control plane (`ctx.is_https == true`)
        // strictly rejects plaintext `Origin: http://...`, while a plaintext HTTP origin
        // listener behind a TLS-terminating CDN (`ctx.is_https == false`, e.g. HTTP:80 origin
        // pull without `X-Forwarded-Proto`) accepts same-host `Origin: https://...`.
        if ctx.is_https && !origin_is_https {
            return false;
        }
        let Some(origin_authority) = origin_uri.authority().map(http::uri::Authority::as_str)
        else {
            return false;
        };
        let Some(effective_host) =
            resolve_effective_request_host(headers, uri, ctx.via_trusted_proxy, config)
        else {
            return false;
        };
        return normalize_authority_for_scheme(origin_authority, origin_is_https)
            .eq_ignore_ascii_case(normalize_authority_for_scheme(effective_host, ctx.is_https));
    }

    true
}

fn normalize_authority_for_scheme(authority: &str, is_https: bool) -> &str {
    let trimmed = authority.trim();
    let default_suffix = if is_https { ":443" } else { ":80" };
    trimmed.strip_suffix(default_suffix).unwrap_or(trimmed)
}

pub(super) fn verify_bearer_header(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(raw_header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(provided) = raw_header.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    if provided.is_empty() {
        return false;
    }
    let provided_digest = Sha384::digest(provided.as_bytes());
    let expected_digest = Sha384::digest(expected.as_bytes());
    provided_digest.ct_eq(&expected_digest).unwrap_u8() == 1
}
