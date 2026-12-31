//! Same-port secret sub-path Web Admin mounting and data-plane JSON error response builders.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;

use super::audit_format::RequestIdGenerator;
use super::forward_origin::resolve_http_proto_label;
use super::handlers::ProxyRuntime;
use super::reverse_proxy::{ProxyBody, full_body};
use super::trusted_ip::ResolvedClient;
use crate::admin::api::{AdminState, handle_admin_request_with_context};
use crate::admin::auth_api::AdminRequestContext;
use crate::admin::stamp_admin_headers_on_map;
use crate::config::{EventLogMode, LogDetail, SilkGateConfig};
use crate::core::metrics::{InterceptEvent, TrendTrafficKind};

/// Canonical ingress clock and correlation identifier captured once per HTTP request.
#[derive(Debug, Clone)]
pub(crate) struct IngressTrace {
    pub(crate) started: std::time::Instant,
    pub(crate) started_unix: u64,
    pub(crate) request_id: String,
}

/// Optional HTTP transport metadata enriching intercept audit records.
#[derive(Debug, Clone, Copy)]
pub(crate) struct InterceptHttpContext<'a> {
    pub(crate) status: Option<u16>,
    pub(crate) request_id: &'a str,
    pub(crate) headers: Option<&'a HeaderMap>,
    pub(crate) query: Option<&'a str>,
    pub(crate) proto: &'a str,
    pub(crate) tls_tier: &'a str,
    pub(crate) session_id: Option<u64>,
    pub(crate) site_trend_key: Option<&'a str>,
}

fn is_safe_incoming_request_id(raw: &str) -> bool {
    let len = raw.len();
    // Reject `req_` prefix so external correlation IDs cannot impersonate gateway-minted trace IDs.
    (4..=64).contains(&len)
        && !raw.starts_with("req_")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Selects an existing trusted `X-Request-Id` or mints a fresh 26-char trace ID when needed.
#[must_use]
pub(crate) fn resolve_or_mint_request_id(
    headers: &HeaderMap,
    via_trusted_proxy: bool,
    needed: bool,
) -> String {
    if !needed {
        return String::new();
    }
    if via_trusted_proxy
        && let Some(incoming) = header_str(headers, "x-request-id").map(str::trim)
        && is_safe_incoming_request_id(incoming)
    {
        return incoming.to_owned();
    }
    let generated = RequestIdGenerator::next_id();
    std::str::from_utf8(&generated).unwrap_or("").to_owned()
}

pub(crate) fn build_ingress_trace(
    config: &SilkGateConfig,
    client: &ResolvedClient,
    headers: &HeaderMap,
) -> IngressTrace {
    let started = std::time::Instant::now();
    let started_unix = unix_now_secs();
    let need_request_id = config.logging.propagate_request_id
        || (config.logging.event_log != EventLogMode::Off
            && config.logging.detail == LogDetail::Forensic);
    let request_id = resolve_or_mint_request_id(headers, client.via_trusted_proxy, need_request_id);
    IngressTrace {
        started,
        started_unix,
        request_id,
    }
}

/// Stamps canonical `x-request-id` onto `response` (including `101 Switching Protocols` upgrades,
/// overwriting any divergent origin header) when `logging.propagate_request_id` is enabled.
pub(crate) fn finalize_gateway_response(
    mut response: Response<ProxyBody>,
    config: &SilkGateConfig,
    request_id: &str,
) -> Response<ProxyBody> {
    if config.logging.propagate_request_id
        && !request_id.is_empty()
        && let Ok(hv) = HeaderValue::from_str(request_id)
    {
        response.headers_mut().insert("x-request-id", hv);
    }
    response
}

pub(super) fn reject_malformed_framing_request(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    client: &ResolvedClient,
    trace: &IngressTrace,
    normalized_host: Option<&str>,
    site_trend_key: Option<&str>,
    request: &Request<Incoming>,
) -> Response<ProxyBody> {
    runtime
        .metrics
        .inc_challenge_rejected_at(trace.started_unix);
    if let Some(site_key) = site_trend_key {
        runtime.metrics.record_site_trend_at(
            trace.started_unix,
            site_key,
            TrendTrafficKind::Blocked,
        );
    }
    let ip_text = client.client_ip.to_string();
    let user_agent = header_str(request.headers(), header::USER_AGENT.as_str()).unwrap_or("");
    let proto_label = resolve_http_proto_label(
        request.headers(),
        request.version(),
        client.via_trusted_proxy,
    );
    let _ = runtime.record_intercept_with_http_context(
        config,
        InterceptEvent {
            timestamp_unix: trace.started_unix,
            client_ip: &ip_text,
            host: normalized_host.unwrap_or(""),
            method: request.method().as_str(),
            path: request.uri().path(),
            user_agent,
            category: "protocol",
            reason: "malformed_framing",
            action: "deny_403",
            network: None,
        },
        InterceptHttpContext {
            status: Some(StatusCode::BAD_REQUEST.as_u16()),
            request_id: &trace.request_id,
            headers: Some(request.headers()),
            query: request.uri().query(),
            proto: proto_label,
            tls_tier: "",
            session_id: None,
            site_trend_key,
        },
    );
    finalize_gateway_response(
        json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"silkgate_malformed_framing"}"#,
        ),
        config,
        &trace.request_id,
    )
}

pub(super) enum SamePortAdminMatch {
    RedirectTrailingSlash(String),
    DispatchSubpath {
        entry_path: String,
        sub_path: String,
    },
}

pub(super) fn match_same_port_admin(
    runtime: &ProxyRuntime,
    path: &str,
    query: Option<&str>,
) -> Option<SamePortAdminMatch> {
    let (entry_path, maybe_sub_tail) = runtime.admin_creds.match_active_subpath(path)?;
    match maybe_sub_tail {
        None => {
            let target = match query {
                Some(raw_query) if !raw_query.is_empty() => format!("{entry_path}/?{raw_query}"),
                _ => format!("{entry_path}/"),
            };
            Some(SamePortAdminMatch::RedirectTrailingSlash(target))
        }
        Some(sub_tail) => Some(SamePortAdminMatch::DispatchSubpath {
            entry_path,
            sub_path: sub_tail.to_owned(),
        }),
    }
}

pub(super) async fn dispatch_same_port_admin(
    runtime: &ProxyRuntime,
    matched: SamePortAdminMatch,
    client: ResolvedClient,
    request: Request<Incoming>,
) -> Response<ProxyBody> {
    match matched {
        SamePortAdminMatch::RedirectTrailingSlash(location) => {
            redirect_admin_trailing_slash(&location)
        }
        SamePortAdminMatch::DispatchSubpath {
            entry_path,
            sub_path,
        } => {
            let admin_state = Arc::new(
                AdminState::from_parts(
                    Arc::clone(&runtime.config),
                    Arc::clone(&runtime.metrics),
                    Arc::clone(&runtime.bot_feeds),
                    Arc::clone(&runtime.geoip),
                    Arc::clone(&runtime.admin_creds),
                    Arc::clone(&runtime.master_secret),
                    Arc::clone(&runtime.telemetry_store),
                )
                .with_tls_listener(runtime.tls_listener.clone())
                .with_acme(Arc::clone(&runtime.acme))
                .with_alerts(Arc::clone(&runtime.alerts))
                .with_upstream(runtime.upstream.clone())
                .with_event_log(Arc::clone(&runtime.event_log)),
            );
            let admin_context = AdminRequestContext {
                mount_prefix: entry_path,
                client_ip: client.client_ip,
                is_https: client.is_https,
                via_trusted_proxy: client.via_trusted_proxy,
            };
            let Ok(response) =
                handle_admin_request_with_context(admin_state, admin_context, sub_path, request)
                    .await;
            response
        }
    }
}

fn redirect_admin_trailing_slash(location: &str) -> Response<ProxyBody> {
    let mut response = Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::new()))
        .unwrap_or_else(|_| {
            Response::new(Full::new(Bytes::new()).map_err(|err| match err {}).boxed())
        });
    stamp_admin_headers_on_map(response.headers_mut());
    response
}

pub(crate) fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

pub(crate) fn json_response(status: StatusCode, json_body: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::from(json_body.to_owned())))
        .unwrap_or_else(|_| {
            Response::new(Full::new(Bytes::new()).map_err(|err| match err {}).boxed())
        })
}

pub(crate) fn api_verification_required_response(
    include_challenge_url: bool,
) -> Response<ProxyBody> {
    let body = if include_challenge_url {
        r#"{"error":"silkgate_verification_required","challenge_url":"/__silkgate/challenge"}"#
    } else {
        r#"{"error":"silkgate_verification_required"}"#
    };
    let mut response = json_response(StatusCode::FORBIDDEN, body);
    response.headers_mut().insert(
        "x-silkgate-mitigated",
        HeaderValue::from_static("challenge"),
    );
    response
}

pub(crate) fn dynamic_sig_required_response(reason: &str) -> Response<ProxyBody> {
    dynamic_sig_response_with_status(StatusCode::FORBIDDEN, reason)
}

pub(crate) fn dynamic_sig_subrequest_response(reason: &str) -> Response<ProxyBody> {
    dynamic_sig_response_with_status(StatusCode::UNAUTHORIZED, reason)
}

fn dynamic_sig_response_with_status(status: StatusCode, reason: &str) -> Response<ProxyBody> {
    let body = format!(r#"{{"error":"silkgate_signature_required","reason":"{reason}"}}"#);
    let mut response = json_response(status, &body);
    response.headers_mut().insert(
        "x-silkgate-mitigated",
        HeaderValue::from_static("challenge"),
    );
    response
        .headers_mut()
        .insert("x-silkgate-sig-error", HeaderValue::from_static("1"));
    response
}

pub(crate) fn session_rate_limited_response(retry_after_secs: u32) -> Response<ProxyBody> {
    let body = format!(
        r#"{{"error":"silkgate_session_rate_limited","retry_after_secs":{retry_after_secs}}}"#
    );
    let mut response = json_response(StatusCode::TOO_MANY_REQUESTS, &body);
    let retry_str = retry_after_secs.to_string();
    if let Ok(header_value) = HeaderValue::from_str(&retry_str) {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header_value);
    }
    response
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub(crate) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}
