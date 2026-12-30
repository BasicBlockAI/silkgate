//! Same-port secret sub-path Web Admin mounting and data-plane JSON error response builders.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;

use super::handlers::ProxyRuntime;
use super::reverse_proxy::{ProxyBody, full_body};
use super::trusted_ip::ResolvedClient;
use crate::admin::api::{AdminState, handle_admin_request_with_context};
use crate::admin::auth_api::AdminRequestContext;
use crate::admin::stamp_admin_headers_on_map;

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
