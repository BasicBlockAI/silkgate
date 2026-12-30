//! Verified upstream forwarding, response-stream byte/duration tracking, `X-Request-Id` propagation,
//! and compliance `scope = "all"` / `5xx` request audit emission.

use std::sync::Arc;
use std::time::Instant;

use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version, header};
use hyper::body::Incoming;

use super::audit_body::{PendingAccessAudit, wrap_proxy_body_with_audit};
use super::audit_format::{AuditRecordInput, RequestIdGenerator, compute_session_tag};
use super::event_log::CompletedAccessEvent;
use super::fingerprint::NativeTlsProfile;
use super::gate_eval::{
    ForwardDecision, UnverifiedStaticMimeGuard, evaluate_unverified_static_mime_leak,
};
use super::handlers::{
    PassCookieAttachContext, ProxyRuntime, RequestSecurityContext,
    api_verification_required_response, attach_pass_cookie, header_str,
    resolve_effective_request_host, unix_now_secs,
};
use super::reverse_proxy::ProxyBody;
use super::trusted_ip::ResolvedClient;
use crate::config::{EventLogMode, LogDetail, LogScope, LoggingConfig, SilkGateConfig};
use crate::core::bots::{has_exempt_static_extension, is_dynamic_mime_for_static_asset};
use crate::core::cookie::ProtocolProfileHash;
use crate::core::metrics::TrendTrafficKind;

/// Resolves canonical HTTP protocol label (`"HTTP/2.0"`, `"HTTP/1.1"`, etc.) from proxy header or wire version.
#[must_use]
pub(crate) fn resolve_http_proto_label(
    headers: &HeaderMap,
    version: Version,
    via_trusted_proxy: bool,
) -> &'static str {
    if via_trusted_proxy && let Some(forwarded_proto) = header_str(headers, "x-silkgate-http-proto")
    {
        let trimmed = forwarded_proto.trim();
        if trimmed.eq_ignore_ascii_case("HTTP/2.0") || trimmed.eq_ignore_ascii_case("HTTP/2") {
            return "HTTP/2.0";
        }
        if trimmed.eq_ignore_ascii_case("HTTP/3.0") || trimmed.eq_ignore_ascii_case("HTTP/3") {
            return "HTTP/3.0";
        }
        if trimmed.eq_ignore_ascii_case("HTTP/1.1") {
            return "HTTP/1.1";
        }
        if trimmed.eq_ignore_ascii_case("HTTP/1.0") {
            return "HTTP/1.0";
        }
    }
    match version {
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_09 => "HTTP/0.9",
        _ => "HTTP/1.1",
    }
}

/// Resolves adaptive TLS fingerprint tier label (`"tier1"`, `"tier2"`, `"tier3"`).
#[must_use]
pub(crate) fn resolve_tls_tier_label(
    effective_native_tls: Option<&NativeTlsProfile>,
    allow_proxy_tls: bool,
    headers: &HeaderMap,
) -> &'static str {
    if effective_native_tls.is_some() {
        "tier1"
    } else if allow_proxy_tls && headers.contains_key("x-silkgate-tls-ciphers") {
        "tier2"
    } else {
        "tier3"
    }
}

fn is_safe_incoming_request_id(raw: &str) -> bool {
    let len = raw.len();
    (4..=64).contains(&len)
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

fn parse_content_length(headers: &HeaderMap) -> u64 {
    header_str(headers, header::CONTENT_LENGTH.as_str())
        .and_then(|val| val.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn should_skip_passed_access_log(
    logging: &LoggingConfig,
    traffic_class: &str,
    unverified_static_guess: bool,
    request_path: &str,
) -> bool {
    if traffic_class == "observed" {
        // Dry-run observed requests already emitted an `"intercept"` log entry in `evaluate_gate_policy`.
        return true;
    }
    if logging.exclude_health_checks && traffic_class == "bypass_token" {
        return true;
    }
    if logging.exclude_static_assets
        && (unverified_static_guess || has_exempt_static_extension(request_path))
    {
        return true;
    }
    logging.is_path_excluded(request_path)
}

const fn pass_action_for_traffic_class(traffic_class: &str) -> &'static str {
    if traffic_class.len() == 5 && matches!(traffic_class.as_bytes(), b"human") {
        "pass_human"
    } else if matches!(
        traffic_class.as_bytes(),
        b"exempt" | b"bypass_token" | b"ip_allowlist"
    ) {
        "pass_exempt"
    } else {
        "pass_bot"
    }
}

/// Transport fingerprint metadata bundled for [`forward_verified_request`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct ForwardTransportMeta {
    pub(crate) proto_hash: ProtocolProfileHash,
    pub(crate) proto_label: &'static str,
    pub(crate) tls_tier_label: &'static str,
}

fn is_streaming_origin_response(response: &Response<ProxyBody>) -> bool {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return true;
    }
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|mime| mime.to_ascii_lowercase().contains("text/event-stream"))
}

struct CapturedAuditRequestMeta {
    method: String,
    query: Option<String>,
    user_agent: String,
    referer: String,
    bytes_in: u64,
}

fn capture_audit_request_meta(
    logging: &LoggingConfig,
    request: &Request<Incoming>,
) -> Option<CapturedAuditRequestMeta> {
    if logging.event_log == EventLogMode::Off {
        return None;
    }
    let include_standard = matches!(logging.detail, LogDetail::Standard | LogDetail::Forensic);
    let include_forensic = logging.detail == LogDetail::Forensic;
    Some(CapturedAuditRequestMeta {
        method: request.method().as_str().to_owned(),
        query: include_forensic
            .then(|| request.uri().query().map(str::to_owned))
            .flatten(),
        user_agent: if include_standard {
            header_str(request.headers(), header::USER_AGENT.as_str())
                .unwrap_or("")
                .to_owned()
        } else {
            String::new()
        },
        referer: if include_forensic {
            header_str(request.headers(), header::REFERER.as_str())
                .unwrap_or("")
                .to_owned()
        } else {
            String::new()
        },
        bytes_in: if include_standard {
            parse_content_length(request.headers())
        } else {
            0
        },
    })
}

struct OriginAuditFinalizeContext<'a> {
    meta: CapturedAuditRequestMeta,
    started: Instant,
    elapsed_us: u64,
    is_error: bool,
    request_id: String,
    client_ip: std::net::IpAddr,
    host: String,
    request_path: String,
    origin_target: &'a str,
    transport: ForwardTransportMeta,
    forward: &'a ForwardDecision,
}

fn attach_origin_audit_if_needed(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    response: Response<ProxyBody>,
    ctx: OriginAuditFinalizeContext<'_>,
) -> Response<ProxyBody> {
    let should_log = ctx.is_error
        || (config.logging.scope == LogScope::All
            && !should_skip_passed_access_log(
                &config.logging,
                ctx.forward.traffic_class,
                ctx.forward.unverified_static_guess,
                &ctx.request_path,
            ));
    if !should_log {
        return response;
    }
    let network = match &ctx.forward.network {
        Some(existing) => Some(existing.clone()),
        None if config.logging.detail != LogDetail::Minimal => Some(runtime.geoip.lookup(
            ctx.client_ip,
            &config.geoip,
            unix_now_secs(),
        )),
        None => None,
    };
    let session_tag = (config.logging.detail == LogDetail::Forensic)
        .then_some(ctx.forward.human_session_id)
        .flatten()
        .map(|sid| {
            let raw = compute_session_tag(&runtime.master_secret, sid);
            std::str::from_utf8(&raw).unwrap_or("").to_owned()
        });
    let status_u16 = response.status().as_u16();
    let pending = PendingAccessAudit {
        event_log: Arc::clone(&runtime.event_log),
        metrics: Arc::clone(&runtime.metrics),
        logging: config.logging.clone(),
        started: ctx.started,
        upstream_ms: ctx.elapsed_us / 1_000,
        request_id: ctx.request_id,
        client_ip: ctx.client_ip,
        network,
        host: ctx.host,
        method: ctx.meta.method,
        path: ctx.request_path,
        query: ctx.meta.query,
        proto: ctx.transport.proto_label,
        tls_tier: ctx.transport.tls_tier_label,
        status: status_u16,
        upstream_status: status_u16,
        upstream_target: ctx.origin_target.to_owned(),
        action: if ctx.is_error {
            "upstream_5xx"
        } else {
            pass_action_for_traffic_class(ctx.forward.traffic_class)
        },
        category: ctx.forward.traffic_class,
        bytes_in: ctx.meta.bytes_in,
        user_agent: ctx.meta.user_agent,
        referer: ctx.meta.referer,
        session_tag,
    };
    if is_streaming_origin_response(&response) {
        pending.emit_now(0);
        response
    } else {
        response.map(|body| wrap_proxy_body_with_audit(body, pending))
    }
}

/// Forwards a gate-approved HTTP request to its resolved upstream origin, recording passive route
/// latency, `5xx` health, per-site error trends, `X-Request-Id`, and optional compliance access logs.
pub(crate) async fn forward_verified_request(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    client: ResolvedClient,
    transport: ForwardTransportMeta,
    forward: &ForwardDecision,
    mut request: Request<Incoming>,
) -> Response<ProxyBody> {
    let request_path = request.uri().path().to_owned();
    let raw_request_host = resolve_effective_request_host(
        request.headers(),
        request.uri(),
        client.via_trusted_proxy,
        config,
    )
    .map(str::to_owned);
    let normalized_host = raw_request_host
        .as_deref()
        .and_then(crate::core::route_policy::normalize_request_host);
    let route_key = match (config.has_multi_domain_policy(), normalized_host.as_deref()) {
        (true, Some(host_label)) => format!("{host_label}{request_path}"),
        _ => request_path.clone(),
    };

    let need_request_id = config.logging.propagate_request_id
        || (config.logging.event_log != EventLogMode::Off
            && config.logging.detail == LogDetail::Forensic);
    let request_id =
        resolve_or_mint_request_id(request.headers(), client.via_trusted_proxy, need_request_id);
    if config.logging.propagate_request_id
        && !request_id.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&request_id)
    {
        request.headers_mut().insert("x-request-id", hv);
    }

    let captured_meta = capture_audit_request_meta(&config.logging, &request);
    let static_mime_guard = forward.unverified_static_guess.then(|| {
        UnverifiedStaticMimeGuard::capture(
            client.client_ip,
            transport.proto_hash,
            request.method(),
            request.headers(),
        )
    });
    let origin = config.resolve_upstream_for_host(raw_request_host.as_deref());
    let identity_headers = config
        .server
        .expose_identity_headers
        .then(|| forward.as_identity_headers());
    let started = Instant::now();
    let mut response = runtime
        .upstream
        .forward_to_origin(request, origin, client, identity_headers)
        .await;
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    runtime.metrics.record_route_latency(&route_key, elapsed_us);
    let is_error = response.status().is_server_error();
    let site_trend_key = config.resolve_site_trend_key(normalized_host.as_deref());
    if is_error {
        runtime.metrics.inc_upstream_error();
        if let Some(site_key) = site_trend_key {
            runtime.metrics.record_site_upstream_error(site_key);
        }
    }
    if config.gearbox.enabled && !is_streaming_origin_response(&response) {
        runtime
            .metrics
            .gearbox
            .record_origin_sample(unix_now_secs(), elapsed_us, is_error);
    }
    if let Some(guard) = &static_mime_guard {
        let content_type = header_str(response.headers(), header::CONTENT_TYPE.as_str());
        if is_dynamic_mime_for_static_asset(response.status().is_success(), content_type)
            && evaluate_unverified_static_mime_leak(
                runtime,
                config,
                guard,
                normalized_host.as_deref(),
                &request_path,
            )
        {
            if let Some(site_key) = site_trend_key {
                runtime
                    .metrics
                    .record_site_trend(site_key, TrendTrafficKind::Challenged);
            }
            drop(response);
            return api_verification_required_response(true);
        }
    }
    apply_post_origin_headers(
        &mut response,
        runtime,
        config,
        &request_id,
        forward.renew_cookie,
        PassCookieAttachContext {
            session_id: 0,
            assurance: silkgate_proto::GateLevel::Silent,
            proto_hash: transport.proto_hash,
            is_https: client.is_https,
            request_host: raw_request_host.as_deref(),
        },
    );

    match captured_meta {
        Some(meta) => attach_origin_audit_if_needed(
            runtime,
            config,
            response,
            OriginAuditFinalizeContext {
                meta,
                started,
                elapsed_us,
                is_error,
                request_id,
                client_ip: client.client_ip,
                host: normalized_host.map_or_else(String::new, std::borrow::Cow::into_owned),
                request_path,
                origin_target: origin.target,
                transport,
                forward,
            },
        ),
        None => response,
    }
}

fn apply_post_origin_headers(
    response: &mut Response<ProxyBody>,
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    request_id: &str,
    renew_cookie: Option<(u64, silkgate_proto::GateLevel)>,
    mut cookie_ctx: PassCookieAttachContext<'_>,
) {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return;
    }
    let headers = response.headers_mut();
    if config.bots.emit_content_signals && !headers.contains_key("content-signal") {
        headers.insert(
            "content-signal",
            HeaderValue::from_static(crate::core::agent_readiness::content_signal_header_value(
                &config.bots,
            )),
        );
    }
    if config.logging.propagate_request_id
        && !request_id.is_empty()
        && let Ok(hv) = HeaderValue::from_str(request_id)
    {
        headers.insert("x-request-id", hv);
    }
    if let Some((session_id, assurance)) = renew_cookie {
        cookie_ctx.session_id = session_id;
        cookie_ctx.assurance = assurance;
        attach_pass_cookie(headers, &runtime.master_secret, config, cookie_ctx);
    }
}

/// Emits an `"access"` audit line for an approved `ForwardAuth` (`/__silkgate/auth`) subrequest
/// when `[logging] event_log != "off"` and `scope = "all"` (covering `silkgate-nginx`, Nginx, Caddy, Traefik).
#[expect(
    clippy::too_many_arguments,
    reason = "Internal ForwardAuth access log helper consuming already-extracted subrequest fields without intermediate allocation"
)]
pub(crate) fn emit_forward_auth_access_if_enabled(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    request_host: Option<&str>,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    forward: &ForwardDecision,
) {
    if config.logging.event_log == EventLogMode::Off || config.logging.scope != LogScope::All {
        return;
    }
    if should_skip_passed_access_log(
        &config.logging,
        forward.traffic_class,
        forward.unverified_static_guess,
        path,
    ) {
        return;
    }
    let detail = config.logging.detail;
    let req_id = resolve_or_mint_request_id(
        headers,
        security.via_trusted_proxy,
        detail == LogDetail::Forensic,
    );
    let session_tag_buf;
    let session_tag = if detail == LogDetail::Forensic
        && let Some(sid) = forward.human_session_id
    {
        session_tag_buf = compute_session_tag(&runtime.master_secret, sid);
        std::str::from_utf8(&session_tag_buf).ok()
    } else {
        None
    };
    let resolved_net;
    let net_ref = match &forward.network {
        Some(existing) => Some(existing),
        None if detail != LogDetail::Minimal => {
            resolved_net = runtime
                .geoip
                .lookup(security.client_ip, &config.geoip, unix_now_secs());
            Some(&resolved_net)
        }
        None => None,
    };
    let proto = resolve_http_proto_label(headers, Version::HTTP_11, security.via_trusted_proxy);
    let tls_tier = if security.via_trusted_proxy && headers.contains_key("x-silkgate-tls-ciphers") {
        "tier2"
    } else {
        "tier3"
    };
    runtime.event_log.emit_access(
        &config.logging,
        &CompletedAccessEvent {
            record: AuditRecordInput {
                timestamp_unix: unix_now_secs(),
                kind: "access",
                intercept_id: None,
                request_id: &req_id,
                client_ip: "",
                client_ip_addr: Some(security.client_ip),
                network: net_ref,
                host: request_host.unwrap_or(""),
                method,
                path,
                query,
                proto,
                tls_tier,
                status: Some(200),
                upstream_status: None,
                upstream_target: "forward_auth",
                action: pass_action_for_traffic_class(forward.traffic_class),
                category: forward.traffic_class,
                reason: "",
                verify_detail: None,
                duration_ms: Some(0),
                upstream_ms: None,
                bytes_in: None,
                bytes_out: None,
                user_agent: header_str(headers, header::USER_AGENT.as_str()).unwrap_or(""),
                referer: header_str(headers, header::REFERER.as_str()).unwrap_or(""),
                session_tag,
            },
        },
        &runtime.metrics,
    );
}
