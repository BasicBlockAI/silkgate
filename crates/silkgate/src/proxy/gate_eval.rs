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
use super::handlers::{MAX_SAME_NAME_COOKIE_CANDIDATES, ProxyRuntime, header_str, unix_now_secs};
use super::rfc9110::UpstreamIdentityHeaders;
use crate::config::{BYPASS_TOKEN_HEADER, ProtectionMode, ResolvedRoutePolicy, SilkGateConfig};
use crate::core::asn::{AsnDisposition, AsnTrafficOutcome, IpNetworkIdentity, evaluate_asn_policy};
use crate::core::bots::{
    ProtocolExemptionRequest, has_exempt_static_extension, is_denied_ai_training_user_agent,
    is_rfc_protocol_handshake,
};
use crate::core::cookie::{CanonicalSubnet, ProtocolProfileHash};
use crate::core::gearbox::GearboxGear;
use crate::core::metrics::{InterceptEvent, TrendTrafficKind};

/// Borrowed request attributes evaluated by [`evaluate_gate_policy`].
pub(crate) struct GateEvalInput<'a> {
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
    let site_trend_key = config.resolve_site_trend_key(input.request_host);
    let decision = evaluate_gate_policy_inner(runtime, config, input).await;
    if let Some(site_key) = site_trend_key {
        let trend_kind = match &decision {
            GateDecision::Forward(_) => TrendTrafficKind::Passed,
            GateDecision::Challenge { .. } => TrendTrafficKind::Challenged,
            GateDecision::Deny403
            | GateDecision::RequireDynamicSig(_)
            | GateDecision::RateLimited429 { .. } => TrendTrafficKind::Blocked,
        };
        runtime.metrics.record_site_trend(site_key, trend_kind);
    }
    decision
}

async fn evaluate_gate_policy_inner(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: GateEvalInput<'_>,
) -> GateDecision {
    let is_observe = config.security.protection_mode == ProtectionMode::Observe;
    let matched_route = config.match_route_for_host(input.request_host, input.path);
    if let Some(early_decision) =
        evaluate_ip_and_exempt_fast_stages(runtime, config, &input, matched_route, is_observe)
    {
        return early_decision;
    }

    let now_unix = unix_now_secs();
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
        let ip_text = input.client_ip.to_string();
        let user_agent = header_str(input.headers, header::USER_AGENT.as_str()).unwrap_or("");
        runtime.metrics.inc_policy_denied();
        runtime
            .metrics
            .record_asn_traffic(&network_identity, AsnTrafficOutcome::Denied);
        runtime.record_intercept_with_http_context(
            config,
            InterceptEvent {
                timestamp_unix: now_unix,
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
                network: Some(&network_identity),
            },
            Some(if is_observe { 200 } else { 403 }),
            Some(input.headers),
            input.query,
            input.proto,
            input.tls_tier,
            None,
        );
        return conclude_deny_or_observe(is_observe, network_identity);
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
        runtime.metrics.inc_exempt_passed();
        let network = config
            .server
            .expose_identity_headers
            .then_some(network_identity);
        return GateDecision::Forward(ForwardDecision {
            renew_cookie: None,
            traffic_class: "exempt",
            human_session_id: None,
            network,
            unverified_static_guess: true,
        });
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
        Ok(decision) => return decision,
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
        Ok(bot_decision) => return bot_decision,
        Err(Some(bot_reason)) => reject_reason_label = bot_reason,
        Err(None) => {}
    }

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

fn evaluate_ip_and_exempt_fast_stages(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    matched_route: ResolvedRoutePolicy,
    is_observe: bool,
) -> Option<GateDecision> {
    if config.security.has_bypass_token()
        && config
            .security
            .verify_bypass_token(header_str(input.headers, BYPASS_TOKEN_HEADER))
    {
        runtime.metrics.inc_exempt_passed();
        let network = config.server.expose_identity_headers.then(|| {
            runtime
                .geoip
                .lookup(input.client_ip, &config.geoip, unix_now_secs())
        });
        return Some(GateDecision::Forward(ForwardDecision {
            renew_cookie: None,
            traffic_class: "bypass_token",
            human_session_id: None,
            network,
            unverified_static_guess: false,
        }));
    }

    if config.security.is_allowed_ip(input.client_ip) {
        runtime.metrics.inc_exempt_passed();
        let network = config.server.expose_identity_headers.then(|| {
            runtime
                .geoip
                .lookup(input.client_ip, &config.geoip, unix_now_secs())
        });
        return Some(GateDecision::Forward(ForwardDecision {
            renew_cookie: None,
            traffic_class: "ip_allowlist",
            human_session_id: None,
            network,
            unverified_static_guess: false,
        }));
    }

    if config.security.is_denied_ip(input.client_ip) {
        let now_unix = unix_now_secs();
        let network_identity = runtime
            .geoip
            .lookup(input.client_ip, &config.geoip, now_unix);
        let ip_text = input.client_ip.to_string();
        let user_agent = header_str(input.headers, header::USER_AGENT.as_str()).unwrap_or("");
        runtime.metrics.inc_policy_denied();
        runtime
            .metrics
            .record_asn_traffic(&network_identity, AsnTrafficOutcome::Denied);
        runtime.record_intercept_with_http_context(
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
            Some(if is_observe { 200 } else { 403 }),
            Some(input.headers),
            input.query,
            input.proto,
            input.tls_tier,
            None,
        );
        return Some(conclude_deny_or_observe(is_observe, network_identity));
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
        runtime.metrics.inc_exempt_passed();
        let network = config.server.expose_identity_headers.then(|| {
            runtime
                .geoip
                .lookup(input.client_ip, &config.geoip, unix_now_secs())
        });
        return Some(GateDecision::Forward(ForwardDecision {
            renew_cookie: None,
            traffic_class: "exempt",
            human_session_id: None,
            network,
            unverified_static_guess: false,
        }));
    }
    None
}

/// Zero-heap-allocation (`Bytes`-refcounted) request metadata captured on catch-all static-extension
/// guesses so cookie verification and telemetry run ONLY if the origin responds with dynamic `2xx` MIME.
pub(super) struct UnverifiedStaticMimeGuard {
    client_ip: std::net::IpAddr,
    proto_hash: ProtocolProfileHash,
    method: Method,
    user_agent: Option<HeaderValue>,
    cookie_headers: [Option<HeaderValue>; MAX_SAME_NAME_COOKIE_CANDIDATES],
}

impl UnverifiedStaticMimeGuard {
    #[must_use]
    pub(super) fn capture(
        client_ip: std::net::IpAddr,
        proto_hash: ProtocolProfileHash,
        method: &Method,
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
        Self {
            client_ip,
            proto_hash,
            method: method.clone(),
            user_agent: headers.get(header::USER_AGENT).cloned(),
            cookie_headers,
        }
    }
}

/// Evaluates lazily on the cold path when a catch-all static-extension request receives a dynamic
/// `2xx` `Content-Type`: permits verified-cookie holders (`0%` false positives) and blocks/observes scrapers.
pub(super) fn evaluate_unverified_static_mime_leak(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    guard: &UnverifiedStaticMimeGuard,
    request_host: Option<&str>,
    request_path: &str,
) -> bool {
    let now_unix = unix_now_secs();
    if has_valid_or_grace_cookie_headers(
        runtime,
        config,
        &guard.cookie_headers,
        guard.proto_hash,
        now_unix,
    ) {
        return false;
    }
    let is_observe = config.security.protection_mode == ProtectionMode::Observe;
    let network_identity = runtime
        .geoip
        .lookup(guard.client_ip, &config.geoip, now_unix);
    runtime.metrics.inc_challenge_issued(GateLevel::Silent);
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
    let _ = runtime.record_intercept_and_emit(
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
    );
    !is_observe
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

    runtime.metrics.inc_challenge_issued(effective_level);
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
    let status_u16 = if ctx.is_observe || input.is_navigation {
        200
    } else {
        403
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
        Some(status_u16),
        Some(input.headers),
        input.query,
        input.proto,
        input.tls_tier,
        None,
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
