//! Session cookie, Dynamic API Shield (`X-Silkgate-Sig` & `session_rpm`), and `FCrDNS` crawler evaluation stages.

use http::{HeaderValue, header};
use silkgate_proto::{BotAction, GateLevel};

use super::fcrdns::FcrDnsOutcome;
use super::gate_eval::{ForwardDecision, GateDecision, GateEvalInput};
use super::handlers::{
    InterceptHttpContext, MAX_SAME_NAME_COOKIE_CANDIDATES, ProxyRuntime, extract_named_cookies,
    header_str,
};
use super::sdk_endpoints::{
    has_compound_api_sig_ticket, try_authenticate_cross_domain_api_ticket,
    verify_dynamic_sig_with_fallback,
};
use crate::config::{ResolvedRoutePolicy, SilkGateConfig};
use crate::core::api_shield::SessionRateVerdict;
use crate::core::asn::{AsnTrafficOutcome, IpNetworkIdentity};
use crate::core::bots::{
    InitialBotClassification, classify_user_agent, resolve_verified_crawler_disposition,
};
use crate::core::cookie::{
    CookieRejectReason, CookieVerdict, CookieVerifyParams, ProtocolProfileHash, verify_pass_cookie,
};
use crate::core::metrics::{InterceptEvent, TrendTrafficKind};

pub(super) fn conclude_deny_or_observe(
    is_observe: bool,
    network_identity: IpNetworkIdentity,
) -> GateDecision {
    if is_observe {
        GateDecision::Forward(ForwardDecision {
            renew_cookie: None,
            traffic_class: "observed",
            human_session_id: None,
            network: Some(network_identity),
            unverified_static_guess: false,
        })
    } else {
        GateDecision::Deny403
    }
}

pub(super) fn has_valid_or_grace_cookie_headers(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    cookie_headers: &[Option<HeaderValue>; MAX_SAME_NAME_COOKIE_CANDIDATES],
    proto_hash: ProtocolProfileHash,
    now_unix: u64,
    min_assurance: GateLevel,
) -> bool {
    let params = CookieVerifyParams {
        now_unix,
        ttl_secs: config.security.cookie_ttl_secs,
        spa_grace_secs: config.security.spa_grace_secs,
        proto_hash,
    };
    let mut inspected = 0_usize;
    for raw_header in cookie_headers.iter().flatten() {
        let Ok(header_text) = raw_header.to_str() else {
            continue;
        };
        for part in header_text.split(';') {
            let trimmed = part.trim();
            let Some((name, value)) = trimmed.split_once('=') else {
                continue;
            };
            if name.trim() != config.security.cookie_name {
                continue;
            }
            inspected += 1;
            let verdict = verify_pass_cookie(
                &runtime.master_secret,
                value.trim(),
                params,
                Some(&runtime.cookie_cache),
            );
            let satisfied = match verdict {
                CookieVerdict::Valid { assurance, .. }
                | CookieVerdict::SpaExpiredGrace { assurance, .. } => {
                    min_assurance != GateLevel::Checkbox || assurance == GateLevel::Checkbox
                }
                CookieVerdict::Invalid(_) => false,
            };
            if satisfied {
                return true;
            }
            if inspected >= MAX_SAME_NAME_COOKIE_CANDIDATES {
                return false;
            }
        }
    }
    false
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal cookie evaluation stage accepting borrowed request, route, and GeoIP step-up flags"
)]
pub(super) fn evaluate_cookie_stage(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    matched_route: ResolvedRoutePolicy,
    requires_country_checkbox: bool,
    network_identity: &IpNetworkIdentity,
    now_unix: u64,
    is_observe: bool,
) -> Result<(GateDecision, Option<TrendTrafficKind>), &'static str> {
    let mut cookie_verdict = select_best_pass_cookie_verdict(runtime, config, input, now_unix);
    if matches!(
        cookie_verdict,
        CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch)
    ) && config.security.cookie_domain.is_some()
        && let Some(tier3_hash) = input.tier3_fallback_hash
    {
        let fallback_verdict = select_best_pass_cookie_verdict_from_headers(
            runtime,
            config,
            input.headers,
            tier3_hash,
            now_unix,
        );
        if matches!(
            fallback_verdict,
            CookieVerdict::Valid { .. } | CookieVerdict::SpaExpiredGrace { .. }
        ) {
            cookie_verdict = fallback_verdict;
        }
    }

    let can_renew_cookie = input.is_navigation
        || is_renewable_spa_subrequest(input.headers, config.security.cookie_domain.is_some());
    let has_compound_ticket = !input.is_navigation && has_compound_api_sig_ticket(input.headers);
    let verified_compound_ticket = if has_compound_ticket {
        try_authenticate_cross_domain_api_ticket(runtime, config, input, now_unix)
    } else {
        None
    };

    let (session_id, assurance, renew_cookie, authenticated_by_ticket_proto) =
        if let Some((ticket_sid, ticket_assurance, ticket_proto)) = verified_compound_ticket {
            let shared_cookie_renew = match cookie_verdict {
                CookieVerdict::Valid {
                    session_id: cookie_sid,
                    assurance: cookie_assurance,
                    should_renew: true,
                    ..
                } if cookie_sid == ticket_sid && can_renew_cookie => {
                    Some((cookie_sid, cookie_assurance))
                }
                _ => None,
            };
            (
                ticket_sid,
                ticket_assurance,
                shared_cookie_renew,
                Some(ticket_proto),
            )
        } else {
            match cookie_verdict {
                CookieVerdict::Valid {
                    session_id,
                    assurance,
                    should_renew,
                    ..
                } => (
                    session_id,
                    assurance,
                    (should_renew && can_renew_cookie).then_some((session_id, assurance)),
                    None,
                ),
                CookieVerdict::SpaExpiredGrace {
                    session_id,
                    assurance,
                } if !input.is_navigation => (session_id, assurance, None, None),
                CookieVerdict::SpaExpiredGrace { .. } => return Err("cookie_expired_refresh"),
                CookieVerdict::Invalid(reason) => {
                    if has_compound_ticket {
                        let decision = reject_dynamic_sig_stage(
                            runtime,
                            config,
                            input,
                            SigRejectionContext {
                                network_identity,
                                now_unix,
                                is_observe,
                                session_id: None,
                                reason_str: "invalid_api_sig_ticket",
                            },
                        );
                        return Ok((decision, Some(TrendTrafficKind::Blocked)));
                    }
                    return match reason {
                        CookieRejectReason::ProtocolOrCryptoMismatch => {
                            runtime.metrics.inc_cookie_export_blocked();
                            Err("cookie_proto_mismatch")
                        }
                        CookieRejectReason::Expired => Err("cookie_expired"),
                        CookieRejectReason::Missing
                        | CookieRejectReason::MalformedLength
                        | CookieRejectReason::MalformedBase64
                        | CookieRejectReason::EpochOutOfRange => Err("missing_cookie"),
                    };
                }
            }
        };

    if matched_route.level == GateLevel::Checkbox && assurance != GateLevel::Checkbox {
        return Err("step_up_checkbox_required");
    }
    if requires_country_checkbox && assurance != GateLevel::Checkbox {
        return Err("country_step_up_checkbox_required");
    }

    if let Some(shield_block) = evaluate_api_shield_controls(
        runtime,
        config,
        input,
        ApiShieldStageContext {
            matched_route,
            session_id,
            has_compound_ticket,
            ticket_proto_override: authenticated_by_ticket_proto,
            network_identity,
            now_unix,
            is_observe,
        },
    ) {
        return Ok((shield_block, Some(TrendTrafficKind::Blocked)));
    }

    runtime.metrics.inc_human_passed_at(now_unix);
    if config.gearbox.enabled {
        runtime.metrics.gearbox.record_existing_human_hit(now_unix);
    }
    runtime
        .metrics
        .record_asn_traffic(network_identity, AsnTrafficOutcome::Allowed);
    Ok((
        GateDecision::Forward(ForwardDecision {
            renew_cookie,
            traffic_class: "human",
            human_session_id: Some(session_id),
            network: Some(network_identity.clone()),
            unverified_static_guess: false,
        }),
        Some(TrendTrafficKind::Passed),
    ))
}

fn is_renewable_spa_subrequest(headers: &http::HeaderMap, allow_same_site: bool) -> bool {
    if header_str(headers, "upgrade").is_some() {
        return false;
    }
    let site_ok = header_str(headers, "sec-fetch-site").is_some_and(|site| {
        let trimmed = site.trim();
        trimmed.eq_ignore_ascii_case("same-origin")
            || (allow_same_site && trimmed.eq_ignore_ascii_case("same-site"))
    });
    if !site_ok {
        return false;
    }
    header_str(headers, "sec-fetch-dest")
        .is_none_or(|dest| dest.trim().eq_ignore_ascii_case("empty"))
}

fn select_best_pass_cookie_verdict(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    now_unix: u64,
) -> CookieVerdict {
    select_best_pass_cookie_verdict_from_headers(
        runtime,
        config,
        input.headers,
        input.proto_hash,
        now_unix,
    )
}

pub(super) fn select_best_pass_cookie_verdict_from_headers(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    headers: &http::HeaderMap,
    proto_hash: ProtocolProfileHash,
    now_unix: u64,
) -> CookieVerdict {
    let params = CookieVerifyParams {
        now_unix,
        ttl_secs: config.security.cookie_ttl_secs,
        spa_grace_secs: config.security.spa_grace_secs,
        proto_hash,
    };
    let mut best_valid: Option<CookieVerdict> = None;
    let mut best_fallback = CookieVerdict::Invalid(CookieRejectReason::Missing);

    for raw_cookie in extract_named_cookies(headers, &config.security.cookie_name)
        .take(MAX_SAME_NAME_COOKIE_CANDIDATES)
    {
        let verdict = verify_pass_cookie(
            &runtime.master_secret,
            raw_cookie,
            params,
            Some(&runtime.cookie_cache),
        );
        match verdict {
            CookieVerdict::Valid { assurance, .. } => {
                if assurance == GateLevel::Checkbox {
                    return verdict;
                }
                if best_valid.is_none() {
                    best_valid = Some(verdict);
                }
            }
            CookieVerdict::SpaExpiredGrace { .. } => {
                best_fallback = verdict;
            }
            CookieVerdict::Invalid(reason) => {
                if matches!(
                    best_fallback,
                    CookieVerdict::Invalid(CookieRejectReason::Missing)
                ) || reason == CookieRejectReason::ProtocolOrCryptoMismatch
                {
                    best_fallback = CookieVerdict::Invalid(reason);
                }
            }
        }
    }

    best_valid.unwrap_or(best_fallback)
}

#[derive(Clone, Copy)]
struct ApiShieldStageContext<'a> {
    matched_route: ResolvedRoutePolicy,
    session_id: u64,
    has_compound_ticket: bool,
    ticket_proto_override: Option<ProtocolProfileHash>,
    network_identity: &'a IpNetworkIdentity,
    now_unix: u64,
    is_observe: bool,
}

#[derive(Clone, Copy)]
struct SigRejectionContext<'a> {
    network_identity: &'a IpNetworkIdentity,
    now_unix: u64,
    is_observe: bool,
    session_id: Option<u64>,
    reason_str: &'static str,
}

fn reject_dynamic_sig_stage(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    ctx: SigRejectionContext<'_>,
) -> GateDecision {
    let ip_text = input.client_ip.to_string();
    let user_agent = header_str(input.headers, header::USER_AGENT.as_str()).unwrap_or("");
    runtime.metrics.inc_dynamic_sig_blocked_at(ctx.now_unix);
    runtime
        .metrics
        .record_asn_traffic(ctx.network_identity, AsnTrafficOutcome::Denied);
    let _ = runtime.record_intercept_with_http_context(
        config,
        InterceptEvent {
            timestamp_unix: ctx.now_unix,
            client_ip: &ip_text,
            host: input.request_host.unwrap_or(""),
            method: input.method.as_str(),
            path: input.path,
            user_agent,
            category: "api_shield",
            reason: ctx.reason_str,
            action: if ctx.is_observe {
                "observe_sig_403"
            } else {
                "sig_403_json"
            },
            network: Some(ctx.network_identity),
        },
        InterceptHttpContext {
            status: if ctx.is_observe {
                input.statuses.observe
            } else {
                Some(input.statuses.sig_reject)
            },
            request_id: input.request_id,
            headers: Some(input.headers),
            query: input.query,
            proto: input.proto,
            tls_tier: input.tls_tier,
            session_id: ctx.session_id,
            site_trend_key: input.site_trend_key,
        },
    );
    if ctx.is_observe {
        GateDecision::Forward(ForwardDecision {
            renew_cookie: None,
            traffic_class: "observed",
            human_session_id: ctx.session_id,
            network: Some(ctx.network_identity.clone()),
            unverified_static_guess: false,
        })
    } else {
        GateDecision::RequireDynamicSig(ctx.reason_str)
    }
}

fn evaluate_api_shield_controls(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    stage: ApiShieldStageContext<'_>,
) -> Option<GateDecision> {
    let ApiShieldStageContext {
        matched_route,
        session_id,
        has_compound_ticket,
        ticket_proto_override,
        network_identity,
        now_unix,
        is_observe,
    } = stage;
    let must_verify_sig =
        matched_route.require_dynamic_sig || has_compound_ticket || ticket_proto_override.is_some();
    if must_verify_sig
        && let Err(sig_reject) = verify_dynamic_sig_with_fallback(
            runtime,
            input,
            session_id,
            ticket_proto_override,
            now_unix,
        )
    {
        return Some(reject_dynamic_sig_stage(
            runtime,
            config,
            input,
            SigRejectionContext {
                network_identity,
                now_unix,
                is_observe,
                session_id: Some(session_id),
                reason_str: sig_reject.as_reason_str(),
            },
        ));
    }

    if let Some(limit_rpm) = matched_route.session_rpm
        && let SessionRateVerdict::RateLimited { retry_after_secs } = runtime
            .session_limiter
            .check_and_increment(session_id, matched_route.route_index, limit_rpm, now_unix)
    {
        let ip_text = input.client_ip.to_string();
        let user_agent = header_str(input.headers, header::USER_AGENT.as_str()).unwrap_or("");
        runtime.metrics.inc_session_rate_limited_at(now_unix);
        runtime
            .metrics
            .record_asn_traffic(network_identity, AsnTrafficOutcome::Denied);
        let _ = runtime.record_intercept_with_http_context(
            config,
            InterceptEvent {
                timestamp_unix: now_unix,
                client_ip: &ip_text,
                host: input.request_host.unwrap_or(""),
                method: input.method.as_str(),
                path: input.path,
                user_agent,
                category: "api_shield",
                reason: "session_rpm_exceeded",
                action: if is_observe {
                    "observe_rate_429"
                } else {
                    "rate_limit_429"
                },
                network: Some(network_identity),
            },
            InterceptHttpContext {
                status: if is_observe {
                    input.statuses.observe
                } else {
                    Some(input.statuses.rate_limit)
                },
                request_id: input.request_id,
                headers: Some(input.headers),
                query: input.query,
                proto: input.proto,
                tls_tier: input.tls_tier,
                session_id: Some(session_id),
                site_trend_key: input.site_trend_key,
            },
        );
        return Some(if is_observe {
            GateDecision::Forward(ForwardDecision {
                renew_cookie: None,
                traffic_class: "observed",
                human_session_id: Some(session_id),
                network: Some(network_identity.clone()),
                unverified_static_guess: false,
            })
        } else {
            GateDecision::RateLimited429 { retry_after_secs }
        });
    }

    None
}

pub(super) async fn evaluate_crawler_stage(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    user_agent: &str,
    network_identity: &IpNetworkIdentity,
    now_unix: u64,
    is_observe: bool,
) -> Result<(GateDecision, Option<TrendTrafficKind>), Option<&'static str>> {
    let bot_check = classify_user_agent(
        user_agent,
        &config.bots,
        input.subnet,
        now_unix,
        &runtime.social_limiter,
    );

    match bot_check {
        InitialBotClassification::PendingIdentityVerification(identity) => {
            let outcome = if runtime.bot_feeds.matches_verified_identity(
                identity,
                input.client_ip,
                &config.bots.verified_bot_cidrs,
            ) {
                FcrDnsOutcome::Verified
            } else {
                runtime
                    .fcrdns
                    .verify_outcome(input.client_ip, identity)
                    .await
            };
            if outcome == FcrDnsOutcome::Indeterminate {
                // Transient DNS timeout/unreachable: avoid emitting a permanent `403 Forbidden` or
                // polluting `SpoofedSeo` counters; degrade safely to the standard visitor gate.
                return Err(None);
            }
            let verified = outcome == FcrDnsOutcome::Verified;
            let (kind, action) =
                resolve_verified_crawler_disposition(identity, verified, &config.bots);
            runtime.metrics.record_crawler_at(now_unix, kind, action);
            match action {
                BotAction::Allow => {
                    runtime
                        .metrics
                        .record_asn_traffic(network_identity, AsnTrafficOutcome::Allowed);
                    Ok((
                        GateDecision::Forward(ForwardDecision {
                            renew_cookie: None,
                            traffic_class: kind.as_str(),
                            human_session_id: None,
                            network: Some(network_identity.clone()),
                            unverified_static_guess: false,
                        }),
                        Some(TrendTrafficKind::Passed),
                    ))
                }
                BotAction::Deny => {
                    record_crawler_denial(
                        runtime,
                        config,
                        input,
                        user_agent,
                        network_identity,
                        now_unix,
                        is_observe,
                        kind.as_str(),
                        if verified {
                            "verified_bot_policy_deny"
                        } else {
                            "fcrdns_or_cidr_failed"
                        },
                    );
                    Ok((
                        conclude_deny_or_observe(is_observe, network_identity.clone()),
                        Some(TrendTrafficKind::Blocked),
                    ))
                }
                BotAction::Challenge => Err(Some(if verified {
                    "verified_bot_policy_challenge"
                } else {
                    "fcrdns_or_cidr_failed"
                })),
            }
        }
        InitialBotClassification::Immediate { kind, action, .. } => {
            runtime.metrics.record_crawler_at(now_unix, kind, action);
            match action {
                BotAction::Allow => {
                    runtime
                        .metrics
                        .record_asn_traffic(network_identity, AsnTrafficOutcome::Allowed);
                    Ok((
                        GateDecision::Forward(ForwardDecision {
                            renew_cookie: None,
                            traffic_class: kind.as_str(),
                            human_session_id: None,
                            network: Some(network_identity.clone()),
                            unverified_static_guess: false,
                        }),
                        Some(TrendTrafficKind::Passed),
                    ))
                }
                BotAction::Deny => {
                    record_crawler_denial(
                        runtime,
                        config,
                        input,
                        user_agent,
                        network_identity,
                        now_unix,
                        is_observe,
                        kind.as_str(),
                        "bot_category_policy",
                    );
                    Ok((
                        conclude_deny_or_observe(is_observe, network_identity.clone()),
                        Some(TrendTrafficKind::Blocked),
                    ))
                }
                BotAction::Challenge => Err(Some("bot_category_challenge")),
            }
        }
        InitialBotClassification::RegularVisitor => Err(None),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Shared crawler-denial helper consolidating verified and immediate bot block telemetry"
)]
fn record_crawler_denial(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    user_agent: &str,
    network_identity: &IpNetworkIdentity,
    now_unix: u64,
    is_observe: bool,
    category: &'static str,
    reason: &'static str,
) {
    let ip_text = input.client_ip.to_string();
    runtime
        .metrics
        .record_asn_traffic(network_identity, AsnTrafficOutcome::Denied);
    let _ = runtime.record_intercept_with_http_context(
        config,
        InterceptEvent {
            timestamp_unix: now_unix,
            client_ip: &ip_text,
            host: input.request_host.unwrap_or(""),
            method: input.method.as_str(),
            path: input.path,
            user_agent,
            category,
            reason,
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
