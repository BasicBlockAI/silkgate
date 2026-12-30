//! Multi-stage zero-false-positive request gate evaluation pipeline (`IP ACL -> Route Exempt -> ASN -> Cookie -> Crawler -> Gearbox`).
//!
//! Short-circuits disabled optional features (`allow_ips`, `deny_ips`, `gearbox`, `expose_identity_headers`)
//! in `~1-2 ns` with zero eager heap allocations on the verified-human fast path.

use http::{HeaderMap, HeaderValue, Method, header};
use silkgate_proto::GateLevel;

use super::gate_stages::{
    conclude_deny_or_observe, evaluate_cookie_stage, evaluate_crawler_stage,
    has_valid_or_grace_cookie_headers,
};
use super::handlers::{
    IngressTrace, InterceptHttpContext, MAX_SAME_NAME_COOKIE_CANDIDATES, ProxyRuntime, header_str,
};
use super::rfc9110::UpstreamIdentityHeaders;
use crate::config::{
    BYPASS_TOKEN_HEADER, EventLogMode, LogDetail, ProtectionMode, ResolvedRoutePolicy,
    SilkGateConfig,
};
use crate::core::asn::{AsnDisposition, AsnTrafficOutcome, IpNetworkIdentity, evaluate_asn_policy};
use crate::core::bots::{
    ProtocolExemptionRequest, has_exempt_static_extension, is_denied_ai_training_user_agent,
    is_rfc_protocol_handshake,
};
use crate::core::cookie::{CanonicalSubnet, ProtocolProfileHash};
use crate::core::gearbox::GearboxGear;
use crate::core::metrics::{InterceptEvent, TrendTrafficKind};

/// HTTP status codes emitted by the active proxy or `ForwardAuth` dialect for intercept logging.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GateEvalStatusProfile {
    pub(crate) observe: Option<u16>,
    pub(crate) challenge_nav: u16,
    pub(crate) challenge_api: u16,
    pub(crate) sig_reject: u16,
    pub(crate) rate_limit: u16,
}

impl GateEvalStatusProfile {
    pub(crate) const REVERSE_PROXY: Self = Self {
        observe: None,
        challenge_nav: 200,
        challenge_api: 403,
        sig_reject: 403,
        rate_limit: 429,
    };

    pub(crate) const FORWARD_AUTH_SUBREQUEST: Self = Self {
        observe: Some(200),
        challenge_nav: 401,
        challenge_api: 401,
        sig_reject: 401,
        rate_limit: 401,
    };

    pub(crate) const FORWARD_AUTH_REDIRECT: Self = Self {
        observe: Some(200),
        challenge_nav: 302,
        challenge_api: 403,
        sig_reject: 403,
        rate_limit: 429,
    };
}

/// Borrowed request attributes evaluated by [`evaluate_gate_policy`].
pub(crate) struct GateEvalInput<'a> {
    pub(crate) started_unix: u64,
    pub(crate) request_id: &'a str,
    pub(crate) site_trend_key: Option<&'a str>,
    pub(crate) client_ip: std::net::IpAddr,
    pub(crate) subnet: CanonicalSubnet,
    pub(crate) proto_hash: ProtocolProfileHash,
    pub(crate) request_host: Option<&'a str>,
    pub(crate) method: &'a Method,
    pub(crate) path: &'a str,
    pub(crate) query: Option<&'a str>,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) proto: &'static str,
    pub(crate) tls_tier: &'static str,
    pub(crate) is_navigation: bool,
    pub(crate) defer_static_accounting: bool,
    pub(crate) statuses: GateEvalStatusProfile,
}

/// Verified upstream forwarding context produced when a request is permitted (or dry-run observed).
#[derive(Debug, Clone)]
pub(crate) struct ForwardDecision {
    pub(crate) renew_cookie: Option<(u64, GateLevel)>,
    pub(crate) traffic_class: &'static str,
    pub(crate) human_session_id: Option<u64>,
    pub(crate) network: Option<IpNetworkIdentity>,
    pub(crate) unverified_static_guess: bool,
}

impl ForwardDecision {
    /// Converts resolved gate identity into unspoofable [`UpstreamIdentityHeaders`] when enabled.
    #[must_use]
    pub(crate) fn as_identity_headers(&self) -> UpstreamIdentityHeaders<'_> {
        let (country_code, asn, is_datacenter) = match &self.network {
            Some(net) => (
                (!net.country_code.is_empty()).then_some(net.country_code.as_str()),
                net.asn,
                net.is_datacenter,
            ),
            None => (None, None, false),
        };
        UpstreamIdentityHeaders {
            traffic_class: self.traffic_class,
            human_session_id: self.human_session_id,
            country_code,
            asn,
            is_datacenter,
        }
    }
}

/// Disposition returned by [`evaluate_gate_policy`].
pub(crate) enum GateDecision {
    Forward(ForwardDecision),
    Challenge { level: GateLevel, record_id: u64 },
    Deny403,
    RequireDynamicSig(&'static str),
    RateLimited429 { retry_after_secs: u32 },
}

/// Evaluates IP access lists, protocol exemptions, ASN policy, `60B` pass cookies, optional
/// `X-Silkgate-Sig` & per-session rate caps, `FCrDNS` crawlers, and opt-in Auto-Gearbox escalation.
pub(crate) async fn evaluate_gate_policy(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: GateEvalInput<'_>,
) -> GateDecision {
    let started_unix = input.started_unix;
    let site_trend_key = input.site_trend_key;
    let (decision, site_trend_kind) = evaluate_gate_policy_inner(runtime, config, input).await;
    if let (Some(site_key), Some(kind)) = (site_trend_key, site_trend_kind) {
        runtime
            .metrics
            .record_site_trend_at(started_unix, site_key, kind);
    }
    decision
}

async fn evaluate_gate_policy_inner(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: GateEvalInput<'_>,
) -> (GateDecision, Option<TrendTrafficKind>) {
    let is_observe = config.security.protection_mode == ProtectionMode::Observe;
    let matched_route = config.match_route_for_host(input.request_host, input.path);
    if let Some(early_decision) =
        evaluate_ip_and_exempt_fast_stages(runtime, config, &input, matched_route, is_observe)
    {
        return early_decision;
    }

    let now_unix = input.started_unix;
    let network_identity = runtime
        .geoip
        .lookup(input.client_ip, &config.geoip, now_unix);
    let route_level = matched_route.level;
    let asn_disposition = evaluate_asn_policy(
        route_level,
        &network_identity,
        config.geoip.escalate_datacenter_asn,
        &config.geoip.escalate_asns,
        &config.geoip.deny_asns,
    );
    if asn_disposition == AsnDisposition::Deny403 {
        record_denied_asn_intercept(runtime, config, &input, &network_identity, is_observe);
        return (
            conclude_deny_or_observe(is_observe, network_identity),
            Some(TrendTrafficKind::Blocked),
        );
    }

    let user_agent = header_str(input.headers, header::USER_AGENT.as_str()).unwrap_or("");
    let is_static_subresource = config.security.exempt_static_assets
        && !input.is_navigation
        && (input.method == Method::GET || input.method == Method::HEAD)
        && matched_route.is_catch_all
        && matched_route.session_rpm.is_none()
        && !matched_route.require_dynamic_sig
        && has_exempt_static_extension(input.path)
        && !is_denied_ai_training_user_agent(user_agent, &config.bots);
    if is_static_subresource {
        let trend_kind = if input.defer_static_accounting {
            None
        } else {
            runtime.metrics.inc_exempt_passed_at(now_unix);
            Some(TrendTrafficKind::Passed)
        };
        let network = config
            .server
            .expose_identity_headers
            .then_some(network_identity);
        return (
            GateDecision::Forward(ForwardDecision {
                renew_cookie: None,
                traffic_class: "exempt",
                human_session_id: None,
                network,
                unverified_static_guess: true,
            }),
            trend_kind,
        );
    }

    let mut reject_reason_label = match evaluate_cookie_stage(
        runtime,
        config,
        &input,
        matched_route,
        &network_identity,
        now_unix,
        is_observe,
    ) {
        Ok(decision_pair) => return decision_pair,
        Err(reason_label) => reason_label,
    };

    match evaluate_crawler_stage(
        runtime,
        config,
        &input,
        user_agent,
        &network_identity,
        now_unix,
        is_observe,
    )
    .await
    {
        Ok(bot_decision_pair) => return bot_decision_pair,
        Err(Some(bot_reason)) => reject_reason_label = bot_reason,
        Err(None) => {}
    }

    (
        conclude_visitor_challenge_or_observe(
            runtime,
            config,
            &input,
            VisitorChallengeOutcomeInput {
                route_level,
                asn_disposition,
                reject_reason_label,
                user_agent,
                network_identity,
                now_unix,
                is_observe,
            },
        ),
        Some(TrendTrafficKind::Challenged),
    )
}

struct VisitorChallengeOutcomeInput<'a> {
    route_level: GateLevel,
    asn_disposition: AsnDisposition,
    reject_reason_label: &'static str,
    user_agent: &'a str,
    network_identity: IpNetworkIdentity,
    now_unix: u64,
    is_observe: bool,
}

fn record_denied_asn_intercept(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    network_identity: &IpNetworkIdentity,
    is_observe: bool,
) {
    let ip_text = input.client_ip.to_string();
    let user_agent = header_str(input.headers, header::USER_AGENT.as_str()).unwrap_or("");
    runtime.metrics.inc_policy_denied_at(input.started_unix);
    runtime
        .metrics
        .record_asn_traffic(network_identity, AsnTrafficOutcome::Denied);
    let _ = runtime.record_intercept_with_http_context(
        config,
        InterceptEvent {
            timestamp_unix: input.started_unix,
            client_ip: &ip_text,
            host: input.request_host.unwrap_or(""),
            method: input.method.as_str(),
            path: input.path,
            user_agent,
            category: "asn_policy",
            reason: "asn_denied",
            action: if is_observe {
                "observe_deny_403"
            } else {
                "deny_403"
            },
            network: Some(network_identity),
        },
        InterceptHttpContext {
            status: if is_observe {
                input.statuses.observe
            } else {
                Some(403)
            },
            request_id: input.request_id,
            headers: Some(input.headers),
            query: input.query,
            proto: input.proto,
            tls_tier: input.tls_tier,
            session_id: None,
            site_trend_key: input.site_trend_key,
        },
    );
}

fn evaluate_ip_and_exempt_fast_stages(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    matched_route: ResolvedRoutePolicy,
    is_observe: bool,
) -> Option<(GateDecision, Option<TrendTrafficKind>)> {
    let now_unix = input.started_unix;
    if config.security.has_bypass_token()
        && config
            .security
            .verify_bypass_token(header_str(input.headers, BYPASS_TOKEN_HEADER))
    {
        runtime.metrics.inc_exempt_passed_at(now_unix);
        let network = config.server.expose_identity_headers.then(|| {
            runtime
                .geoip
                .lookup(input.client_ip, &config.geoip, now_unix)
        });
        return Some((
            GateDecision::Forward(ForwardDecision {
                renew_cookie: None,
                traffic_class: "bypass_token",
                human_session_id: None,
                network,
                unverified_static_guess: false,
            }),
            Some(TrendTrafficKind::Passed),
        ));
    }

    if config.security.is_allowed_ip(input.client_ip) {
        runtime.metrics.inc_exempt_passed_at(now_unix);
        let network = config.server.expose_identity_headers.then(|| {
            runtime
                .geoip
                .lookup(input.client_ip, &config.geoip, now_unix)
        });
        return Some((
            GateDecision::Forward(ForwardDecision {
                renew_cookie: None,
                traffic_class: "ip_allowlist",
                human_session_id: None,
                network,
                unverified_static_guess: false,
            }),
            Some(TrendTrafficKind::Passed),
        ));
    }

    if config.security.is_denied_ip(input.client_ip) {
        let network_identity = runtime
            .geoip
            .lookup(input.client_ip, &config.geoip, now_unix);
        let ip_text = input.client_ip.to_string();
        let user_agent = header_str(input.headers, header::USER_AGENT.as_str()).unwrap_or("");
        runtime.metrics.inc_policy_denied_at(now_unix);
        runtime
            .metrics
            .record_asn_traffic(&network_identity, AsnTrafficOutcome::Denied);
        let _ = runtime.record_intercept_with_http_context(
            config,
            InterceptEvent {
                timestamp_unix: now_unix,
                client_ip: &ip_text,
                host: input.request_host.unwrap_or(""),
                method: input.method.as_str(),
                path: input.path,
                user_agent,
                category: "ip_policy",
                reason: "ip_denied",
                action: if is_observe {
                    "observe_deny_403"
                } else {
                    "deny_403"
                },
                network: Some(&network_identity),
            },
            InterceptHttpContext {
                status: if is_observe {
                    input.statuses.observe
                } else {
                    Some(403)
                },
                request_id: input.request_id,
                headers: Some(input.headers),
                query: input.query,
                proto: input.proto,
                tls_tier: input.tls_tier,
                session_id: None,
                site_trend_key: input.site_trend_key,
            },
        );
        return Some((
            conclude_deny_or_observe(is_observe, network_identity),
            Some(TrendTrafficKind::Blocked),
        ));
    }

    let protocol_request = ProtocolExemptionRequest {
        method: input.method.as_str(),
        path: input.path,
        query: input.query,
        content_type: header_str(input.headers, header::CONTENT_TYPE.as_str()),
        origin: header_str(input.headers, header::ORIGIN.as_str()),
        access_control_request_method: header_str(
            input.headers,
            header::ACCESS_CONTROL_REQUEST_METHOD.as_str(),
        ),
    };
    if matched_route.level == GateLevel::Exempt || is_rfc_protocol_handshake(protocol_request) {
        runtime.metrics.inc_exempt_passed_at(now_unix);
        let network = config.server.expose_identity_headers.then(|| {
            runtime
                .geoip
                .lookup(input.client_ip, &config.geoip, now_unix)
        });
        return Some((
            GateDecision::Forward(ForwardDecision {
                renew_cookie: None,
                traffic_class: "exempt",
                human_session_id: None,
                network,
                unverified_static_guess: false,
            }),
            Some(TrendTrafficKind::Passed),
        ));
    }
    None
}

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
    if has_valid_or_grace_cookie_headers(
        runtime,
        config,
        &guard.cookie_headers,
        guard.proto_hash,
        now_unix,
    ) {
        return StaticMimeCheckOutcome::AuthorizedByCookie;
    }
    let is_observe = config.security.protection_mode == ProtectionMode::Observe;
    let network_identity = runtime
        .geoip
        .lookup(guard.client_ip, &config.geoip, now_unix);
    runtime
        .metrics
        .inc_challenge_issued_at(now_unix, GateLevel::Silent);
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

fn conclude_visitor_challenge_or_observe(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    mut ctx: VisitorChallengeOutcomeInput<'_>,
) -> GateDecision {
    let active_gear = if config.gearbox.enabled {
        runtime
            .metrics
            .gearbox
            .effective_gear(true, config.gearbox.sensitivity, ctx.now_unix)
    } else {
        GearboxGear::Normal
    };
    let effective_level = if ctx.asn_disposition == AsnDisposition::EscalateToCheckbox {
        runtime.metrics.inc_datacenter_escalation();
        if ctx.reject_reason_label == "missing_cookie" {
            ctx.reject_reason_label = "datacenter_asn_escalated";
        }
        GateLevel::Checkbox
    } else if ctx.route_level == GateLevel::Silent && active_gear == GearboxGear::Escalated {
        if ctx.reject_reason_label == "missing_cookie" {
            ctx.reject_reason_label = "gearbox_auto_escalated";
        }
        GateLevel::Checkbox
    } else {
        ctx.route_level
    };

    runtime
        .metrics
        .inc_challenge_issued_at(ctx.now_unix, effective_level);
    if config.gearbox.enabled {
        runtime
            .metrics
            .gearbox
            .record_new_visitor_event(ctx.now_unix);
    }
    runtime
        .metrics
        .record_asn_traffic(&ctx.network_identity, AsnTrafficOutcome::Challenged);

    let action_label = match (ctx.is_observe, input.is_navigation, effective_level) {
        (true, false, _) => "observe_api_403",
        (true, true, GateLevel::Checkbox) => "observe_checkbox",
        (true, true, _) => "observe_silent",
        (false, false, _) => "api_403_json",
        (false, true, GateLevel::Checkbox) => "challenge_checkbox",
        (false, true, _) => "challenge_silent",
    };
    let status = if ctx.is_observe {
        input.statuses.observe
    } else if input.is_navigation {
        Some(input.statuses.challenge_nav)
    } else {
        Some(input.statuses.challenge_api)
    };
    let ip_text = input.client_ip.to_string();
    let record_id = runtime.record_intercept_with_http_context(
        config,
        InterceptEvent {
            timestamp_unix: ctx.now_unix,
            client_ip: &ip_text,
            host: input.request_host.unwrap_or(""),
            method: input.method.as_str(),
            path: input.path,
            user_agent: ctx.user_agent,
            category: "visitor",
            reason: ctx.reject_reason_label,
            action: action_label,
            network: Some(&ctx.network_identity),
        },
        InterceptHttpContext {
            status,
            request_id: input.request_id,
            headers: Some(input.headers),
            query: input.query,
            proto: input.proto,
            tls_tier: input.tls_tier,
            session_id: None,
            site_trend_key: input.site_trend_key,
        },
    );

    if ctx.is_observe {
        GateDecision::Forward(ForwardDecision {
            renew_cookie: None,
            traffic_class: "observed",
            human_session_id: None,
            network: Some(ctx.network_identity),
            unverified_static_guess: false,
        })
    } else {
        GateDecision::Challenge {
            level: effective_level,
            record_id,
        }
    }
}
