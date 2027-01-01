//! Verified upstream forwarding, response-stream byte/duration tracking, `X-Request-Id` propagation,
//! and compliance `scope = "all"` / `5xx` request audit emission.

use std::sync::Arc;
use std::time::Instant;

use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version, header};
use hyper::body::Incoming;

use super::audit_body::{
    CapturedAuditRequestMeta, InFlightOriginAuditGuard, PendingAccessAudit,
    prepare_measured_audit_request, wrap_proxy_body_with_audit,
};
use super::audit_format::{AuditRecordInput, compute_session_tag};
use super::event_log::CompletedAccessEvent;
use super::fingerprint::NativeTlsProfile;
use super::gate_eval::{
    ForwardDecision, StaticMimeCheckOutcome, UnverifiedStaticMimeGuard,
    evaluate_unverified_static_mime_leak,
};
use super::handlers::{
    IngressTrace, PassCookieAttachContext, ProxyRuntime, RequestSecurityContext,
    api_verification_required_response, attach_pass_cookie, header_str,
    resolve_effective_request_host, unix_now_secs,
};
use super::reverse_proxy::ProxyBody;
use super::sdk_inject::OutboundSdkCorsPlan;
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

pub(crate) fn is_health_check_path(path: &str) -> bool {
    matches!(
        path,
        "/__silkgate/healthz" | "/healthz" | "/health" | "/livez" | "/readyz"
    )
}

fn should_skip_passed_access_log(
    logging: &LoggingConfig,
    traffic_class: &str,
    observed_intercept_logged: bool,
    unverified_static_guess: bool,
    request_path: &str,
) -> bool {
    if traffic_class == "observed" || observed_intercept_logged {
        // Dry-run observed requests already emitted an `"intercept"` log entry.
        return true;
    }
    if logging.exclude_health_checks && is_health_check_path(request_path) {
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

#[expect(
    clippy::too_many_arguments,
    reason = "Internal pre-await audit builder assembling owned PendingAccessAudit once when logging is active"
)]
fn build_pending_origin_audit(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    meta: CapturedAuditRequestMeta,
    trace: &IngressTrace,
    client_ip: std::net::IpAddr,
    host: String,
    site: String,
    request_path: String,
    origin_target: &str,
    transport: ForwardTransportMeta,
    forward: &ForwardDecision,
) -> PendingAccessAudit {
    let network = match &forward.network {
        Some(existing) => Some(existing.clone()),
        None if config.logging.detail != LogDetail::Minimal => Some(runtime.geoip.lookup(
            client_ip,
            &config.geoip,
            trace.started_unix,
        )),
        None => None,
    };
    let session_tag = (config.logging.detail == LogDetail::Forensic)
        .then_some(forward.human_session_id)
        .flatten()
        .map(|sid| {
            let raw = compute_session_tag(&runtime.master_secret, sid);
            std::str::from_utf8(&raw).unwrap_or("").to_owned()
        });
    PendingAccessAudit {
        event_log: Arc::clone(&runtime.event_log),
        metrics: Arc::clone(&runtime.metrics),
        logging: config.logging.clone(),
        started: trace.started,
        started_unix: trace.started_unix,
        upstream_ms: 0,
        request_id: trace.request_id.clone(),
        client_ip,
        network,
        host,
        site,
        method: meta.method,
        path: request_path,
        query: meta.query,
        proto: transport.proto_label,
        tls_tier: transport.tls_tier_label,
        status: 499,
        upstream_status: None,
        upstream_target: origin_target.to_owned(),
        action: pass_action_for_traffic_class(forward.traffic_class),
        category: forward.traffic_class,
        bytes_in_counter: meta.bytes_in_counter,
        user_agent: meta.user_agent,
        referer: meta.referer,
        session_tag,
    }
}

#[derive(Clone, Copy)]
struct OriginAuditOutcome {
    elapsed_us: u64,
    is_error: bool,
    observed_intercept_logged: bool,
    effective_traffic_class: &'static str,
    unverified_static_guess: bool,
}

fn finalize_origin_audit_response(
    logging: &LoggingConfig,
    response: Response<ProxyBody>,
    maybe_pending: Option<PendingAccessAudit>,
    outcome: OriginAuditOutcome,
) -> Response<ProxyBody> {
    let Some(mut pending) = maybe_pending else {
        return response;
    };
    let should_log = outcome.is_error
        || (logging.scope == LogScope::All
            && !should_skip_passed_access_log(
                logging,
                outcome.effective_traffic_class,
                outcome.observed_intercept_logged,
                outcome.unverified_static_guess,
                &pending.path,
            ));
    if !should_log {
        return response;
    }
    let status_u16 = response.status().as_u16();
    pending.upstream_ms = outcome.elapsed_us / 1_000;
    pending.status = status_u16;
    pending.upstream_status = Some(status_u16);
    pending.category = outcome.effective_traffic_class;
    pending.action = if outcome.is_error {
        "upstream_5xx"
    } else {
        pass_action_for_traffic_class(outcome.effective_traffic_class)
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        pending.emit_with_outcome(None, "protocol_upgraded");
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
    trace: &IngressTrace,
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

    let sdk_cors_plan = OutboundSdkCorsPlan::prepare(
        config,
        &mut request,
        normalized_host.as_deref(),
        &request_path,
        client.is_https,
        &trace.request_id,
    );

    let static_mime_guard = forward.unverified_static_guess.then(|| {
        UnverifiedStaticMimeGuard::capture(
            config,
            client.client_ip,
            transport.proto_hash,
            request.method(),
            request.uri().query(),
            request.headers(),
        )
    });
    let (measured_request, captured_meta) =
        prepare_measured_audit_request(&config.logging, request);
    let origin = config.resolve_upstream_for_host(raw_request_host.as_deref());
    let site_trend_key = config.resolve_site_trend_key(normalized_host.as_deref());
    let identity_headers = config
        .server
        .expose_identity_headers
        .then(|| forward.as_identity_headers());
    let origin_started = Instant::now();
    let pre_await_pending = captured_meta.map(|meta| {
        build_pending_origin_audit(
            runtime,
            config,
            meta,
            trace,
            client.client_ip,
            normalized_host.as_deref().unwrap_or("").to_owned(),
            site_trend_key.unwrap_or("").to_owned(),
            request_path.clone(),
            origin.target,
            transport,
            forward,
        )
    });
    let emit_on_cancel = config.logging.scope == LogScope::All
        && !should_skip_passed_access_log(
            &config.logging,
            forward.traffic_class,
            false,
            forward.unverified_static_guess,
            &request_path,
        );
    let mut cancel_guard =
        InFlightOriginAuditGuard::new(origin_started, emit_on_cancel, pre_await_pending);
    let mut response = runtime
        .upstream
        .forward_measured_to_origin(measured_request, origin, client, identity_headers)
        .await;
    let recovered_pending = cancel_guard.disarm();
    let elapsed_us = u64::try_from(origin_started.elapsed().as_micros()).unwrap_or(u64::MAX);
    runtime.metrics.record_route_latency(&route_key, elapsed_us);
    let is_error = response.status().is_server_error();
    if is_error {
        record_origin_5xx_metrics(
            runtime,
            config,
            trace.started_unix,
            site_trend_key,
            normalized_host.as_deref(),
            &request_path,
        );
    }
    if config.gearbox.enabled && !is_streaming_origin_response(&response) {
        runtime
            .metrics
            .gearbox
            .record_origin_sample(unix_now_secs(), elapsed_us, is_error);
    }
    let Some((effective_traffic_class, observed_intercept_logged)) =
        finalize_static_mime_accounting(
            runtime,
            config,
            static_mime_guard.as_ref(),
            &response,
            trace,
            site_trend_key,
            normalized_host.as_deref(),
            &request_path,
            transport,
            forward.traffic_class,
        )
    else {
        drop(response);
        return api_verification_required_response(true);
    };
    apply_post_origin_headers(
        &mut response,
        runtime,
        config,
        &trace.request_id,
        forward.renew_cookie,
        PassCookieAttachContext {
            session_id: 0,
            assurance: silkgate_proto::GateLevel::Silent,
            proto_hash: transport.proto_hash,
            is_https: client.is_https,
            request_host: raw_request_host.as_deref(),
        },
    );
    let response = sdk_cors_plan.apply_to_response(response);

    finalize_origin_audit_response(
        &config.logging,
        response,
        recovered_pending,
        OriginAuditOutcome {
            elapsed_us,
            is_error,
            observed_intercept_logged,
            effective_traffic_class,
            unverified_static_guess: forward.unverified_static_guess,
        },
    )
}

fn record_origin_5xx_metrics(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    started_unix: u64,
    site_trend_key: Option<&str>,
    normalized_host: Option<&str>,
    request_path: &str,
) {
    runtime.metrics.inc_upstream_error_at(started_unix);
    if let Some(site_key) = site_trend_key {
        runtime
            .metrics
            .record_site_upstream_error_at(started_unix, site_key);
    }
    runtime.metrics.record_alert_signal(
        crate::core::alerts_signals::AlertSignalEvent {
            now_sec: started_unix,
            kind: crate::core::alerts_signals::AlertSignalSampleKind::Origin5xx,
            site_key: site_trend_key,
            host: normalized_host.unwrap_or(""),
            path: request_path,
            source: None,
        },
        &config.alerts.compiled_rules,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal post-origin static-extension disposition helper avoiding an extra allocation struct"
)]
fn finalize_static_mime_accounting(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    static_mime_guard: Option<&UnverifiedStaticMimeGuard>,
    response: &Response<ProxyBody>,
    trace: &IngressTrace,
    site_trend_key: Option<&str>,
    normalized_host: Option<&str>,
    request_path: &str,
    transport: ForwardTransportMeta,
    initial_traffic_class: &'static str,
) -> Option<(&'static str, bool)> {
    let Some(guard) = static_mime_guard else {
        return Some((initial_traffic_class, false));
    };
    let content_type = header_str(response.headers(), header::CONTENT_TYPE.as_str());
    if is_dynamic_mime_for_static_asset(response.status().is_success(), content_type) {
        match evaluate_unverified_static_mime_leak(
            runtime,
            config,
            guard,
            trace,
            site_trend_key,
            normalized_host,
            request_path,
            transport.proto_label,
            transport.tls_tier_label,
            response.status().as_u16(),
        ) {
            StaticMimeCheckOutcome::AuthorizedByCookie => {
                runtime.metrics.inc_human_passed_at(trace.started_unix);
                if let Some(site_key) = site_trend_key {
                    runtime.metrics.record_site_trend_at(
                        trace.started_unix,
                        site_key,
                        TrendTrafficKind::Passed,
                    );
                }
                Some(("human", false))
            }
            StaticMimeCheckOutcome::Block403 => None,
            StaticMimeCheckOutcome::ObservedIntercept => Some((initial_traffic_class, true)),
        }
    } else {
        runtime.metrics.inc_exempt_passed_at(trace.started_unix);
        if let Some(site_key) = site_trend_key {
            runtime.metrics.record_site_trend_at(
                trace.started_unix,
                site_key,
                TrendTrafficKind::Passed,
            );
        }
        Some((initial_traffic_class, false))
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
    trace: &IngressTrace,
    request_host: Option<&str>,
    site_trend_key: Option<&str>,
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
        false,
        forward.unverified_static_guess,
        path,
    ) {
        return;
    }
    let detail = config.logging.detail;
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
            resolved_net =
                runtime
                    .geoip
                    .lookup(security.client_ip, &config.geoip, trace.started_unix);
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
    let duration_ms = u64::try_from(trace.started.elapsed().as_millis()).unwrap_or(u64::MAX);
    runtime.event_log.emit_access(
        &config.logging,
        &CompletedAccessEvent {
            record: AuditRecordInput {
                timestamp_unix: trace.started_unix,
                kind: "access",
                intercept_id: None,
                request_id: &trace.request_id,
                client_ip: "",
                client_ip_addr: Some(security.client_ip),
                network: net_ref,
                host: request_host.unwrap_or(""),
                site: site_trend_key.unwrap_or(""),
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
                duration_ms: Some(duration_ms),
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

/// Logs `GET /__silkgate/healthz` when `scope = "all"` and `exclude_health_checks = false`.
pub(crate) fn emit_internal_healthz_access_if_enabled(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    trace: &IngressTrace,
    req: &Request<Incoming>,
) {
    if config.logging.event_log == EventLogMode::Off
        || config.logging.scope != LogScope::All
        || config.logging.exclude_health_checks
        || config.logging.is_path_excluded("/__silkgate/healthz")
    {
        return;
    }
    let raw_host = resolve_effective_request_host(
        req.headers(),
        req.uri(),
        security.via_trusted_proxy,
        config,
    );
    let normalized_host = raw_host.and_then(crate::core::route_policy::normalize_request_host);
    let site_trend_key = config.resolve_site_trend_key(normalized_host.as_deref());
    let proto = resolve_http_proto_label(req.headers(), req.version(), security.via_trusted_proxy);
    let duration_ms = u64::try_from(trace.started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let include_standard = config.logging.detail != LogDetail::Minimal;
    let body_bytes_out = if req.method() == http::Method::HEAD {
        0
    } else {
        15
    };
    runtime.event_log.emit_access(
        &config.logging,
        &CompletedAccessEvent {
            record: AuditRecordInput {
                timestamp_unix: trace.started_unix,
                kind: "access",
                intercept_id: None,
                request_id: &trace.request_id,
                client_ip: "",
                client_ip_addr: Some(security.client_ip),
                network: None,
                host: normalized_host.as_deref().unwrap_or(""),
                site: site_trend_key.unwrap_or(""),
                method: req.method().as_str(),
                path: "/__silkgate/healthz",
                query: req.uri().query(),
                proto,
                tls_tier: "",
                status: Some(200),
                upstream_status: None,
                upstream_target: "internal",
                action: "pass_exempt",
                category: "healthcheck",
                reason: "",
                verify_detail: None,
                duration_ms: Some(duration_ms),
                upstream_ms: None,
                bytes_in: include_standard.then_some(0),
                bytes_out: Some(body_bytes_out),
                user_agent: header_str(req.headers(), header::USER_AGENT.as_str()).unwrap_or(""),
                referer: header_str(req.headers(), header::REFERER.as_str()).unwrap_or(""),
                session_tag: None,
            },
        },
        &runtime.metrics,
    );
}
