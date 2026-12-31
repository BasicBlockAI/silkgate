//! Post-origin dynamic `Content-Type` circuit breaker (`Web Cache Deception` guard) for catch-all static extensions.

use http::{HeaderMap, HeaderValue, Method, header};
use silkgate_proto::GateLevel;

use super::gate_stages::has_valid_or_grace_cookie_headers;
use super::handlers::{
    IngressTrace, InterceptHttpContext, MAX_SAME_NAME_COOKIE_CANDIDATES, ProxyRuntime,
};
use crate::config::{EventLogMode, LogDetail, ProtectionMode, SilkGateConfig};
use crate::core::asn::AsnTrafficOutcome;
use crate::core::cookie::ProtocolProfileHash;
use crate::core::country::evaluate_geoip_policy;
use crate::core::metrics::{InterceptEvent, TrendTrafficKind};

/// Zero-heap-allocation (`Bytes`-refcounted) request metadata captured on catch-all static-extension
/// guesses so cookie verification and telemetry run ONLY if the origin responds with dynamic `2xx` MIME.
pub(super) struct UnverifiedStaticMimeGuard {
    client_ip: std::net::IpAddr,
    proto_hash: ProtocolProfileHash,
    method: Method,
    query: Option<String>,
    user_agent: Option<HeaderValue>,
    referer: Option<HeaderValue>,
    cookie_headers: [Option<HeaderValue>; MAX_SAME_NAME_COOKIE_CANDIDATES],
}

impl UnverifiedStaticMimeGuard {
    #[must_use]
    pub(super) fn capture(
        config: &SilkGateConfig,
        client_ip: std::net::IpAddr,
        proto_hash: ProtocolProfileHash,
        method: &Method,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> Self {
        let mut cookie_headers: [Option<HeaderValue>; MAX_SAME_NAME_COOKIE_CANDIDATES] =
            std::array::from_fn(|_| None);
        for (slot, val) in cookie_headers
            .iter_mut()
            .zip(headers.get_all(header::COOKIE).iter())
        {
            *slot = Some(val.clone());
        }
        let is_forensic = config.logging.event_log != EventLogMode::Off
            && config.logging.detail == LogDetail::Forensic;
        Self {
            client_ip,
            proto_hash,
            method: method.clone(),
            query: is_forensic.then(|| query.map(str::to_owned)).flatten(),
            user_agent: headers.get(header::USER_AGENT).cloned(),
            referer: is_forensic
                .then(|| headers.get(header::REFERER).cloned())
                .flatten(),
            cookie_headers,
        }
    }
}

/// Disposition when a catch-all static-extension request receives a dynamic `2xx` `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StaticMimeCheckOutcome {
    AuthorizedByCookie,
    Block403,
    ObservedIntercept,
}

/// Evaluates lazily on the cold path when a catch-all static-extension request receives a dynamic
/// `2xx` `Content-Type`: permits verified-cookie holders (`0%` false positives) and blocks/observes scrapers.
#[expect(
    clippy::too_many_arguments,
    reason = "Private cold-path post-origin MIME check accepting borrowed request and transport metadata"
)]
pub(super) fn evaluate_unverified_static_mime_leak(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    guard: &UnverifiedStaticMimeGuard,
    trace: &IngressTrace,
    site_trend_key: Option<&str>,
    request_host: Option<&str>,
    request_path: &str,
    proto: &str,
    tls_tier: &str,
    origin_status: u16,
) -> StaticMimeCheckOutcome {
    let now_unix = trace.started_unix;
    let network_identity = runtime
        .geoip
        .lookup(guard.client_ip, &config.geoip, now_unix);
    let (_, country_db_loaded) = runtime.geoip.status();
    let geoip_disposition = evaluate_geoip_policy(config.geoip.policy_input_for_client(
        GateLevel::Silent,
        &network_identity,
        guard.client_ip,
        country_db_loaded,
    ));
    let min_assurance = if geoip_disposition.requires_country_checkbox() {
        GateLevel::Checkbox
    } else {
        GateLevel::Silent
    };
    if !geoip_disposition.is_deny()
        && has_valid_or_grace_cookie_headers(
            runtime,
            config,
            &guard.cookie_headers,
            guard.proto_hash,
            now_unix,
            min_assurance,
        )
    {
        return StaticMimeCheckOutcome::AuthorizedByCookie;
    }
    let is_observe = config.security.protection_mode == ProtectionMode::Observe;
    let challenge_level = if geoip_disposition.is_escalate() {
        GateLevel::Checkbox
    } else {
        GateLevel::Silent
    };
    runtime
        .metrics
        .inc_challenge_issued_at(now_unix, challenge_level);
    if let Some(site_key) = site_trend_key {
        runtime
            .metrics
            .record_site_trend_at(now_unix, site_key, TrendTrafficKind::Challenged);
    }
    if config.gearbox.enabled {
        runtime.metrics.gearbox.record_new_visitor_event(now_unix);
    }
    runtime
        .metrics
        .record_asn_traffic(&network_identity, AsnTrafficOutcome::Challenged);
    let ip_text = guard.client_ip.to_string();
    let ua_str = guard
        .user_agent
        .as_ref()
        .and_then(|val| val.to_str().ok())
        .unwrap_or("");
    let mut ref_headers = HeaderMap::new();
    if let Some(ref_val) = &guard.referer {
        ref_headers.insert(header::REFERER, ref_val.clone());
    }
    let _ = runtime.record_intercept_with_http_context(
        config,
        InterceptEvent {
            timestamp_unix: now_unix,
            client_ip: &ip_text,
            host: request_host.unwrap_or(""),
            method: guard.method.as_str(),
            path: request_path,
            user_agent: ua_str,
            category: "visitor",
            reason: "static_ext_dynamic_mime",
            action: if is_observe {
                "observe_api_403"
            } else {
                "api_403_json"
            },
            network: Some(&network_identity),
        },
        InterceptHttpContext {
            status: Some(if is_observe { origin_status } else { 403 }),
            request_id: &trace.request_id,
            headers: Some(&ref_headers),
            query: guard.query.as_deref(),
            proto,
            tls_tier,
            session_id: None,
            site_trend_key,
        },
    );
    if is_observe {
        StaticMimeCheckOutcome::ObservedIntercept
    } else {
        StaticMimeCheckOutcome::Block403
    }
}
