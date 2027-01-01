//! `POST /__silkgate/verify` 64-byte sealed WASM/Checkbox submission verifier, cookie minter,
//! admin-only probe forensic correlation, and non-blocking `JSONL` verification stream emitter.

use std::time::Duration;

use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use silkgate_proto::GateLevel;
use silkgate_proto::wire::SEALED_TELEMETRY_LEN;

use super::challenge_i18n::negotiate_visitor_locale;
use super::challenge_page::{build_challenge_boot_json, hex_nibble};
use super::event_log::VerifyStreamEvent;
use super::handlers::{
    IngressTrace, PassCookieAttachContext, ProxyRuntime, RequestSecurityContext,
    attach_pass_cookie, header_str, json_response, resolve_effective_request_host, unix_now_ms,
    unix_now_secs,
};
use super::reverse_proxy::ProxyBody;
use super::sdk_endpoints::select_best_pass_cookie_verdict_from_headers;
use crate::config::{EventLogMode, SilkGateConfig};
use crate::core::challenge::{
    ChallengeForensicDetail, ChallengeOutcome, ChallengeRejectReason, ChallengeSubmission,
    ChallengeVerifyContext,
};
use crate::core::cookie::CookieVerdict;
use crate::core::country::evaluate_geoip_policy;
use crate::core::metrics::TrendTrafficKind;
use crate::core::metrics_lifecycle::ChallengeResolution;

/// Maximum JSON request body accepted by `POST /__silkgate/verify` (`8 KB`).
const MAX_VERIFY_BODY_BYTES: usize = 8 * 1024;

#[derive(Debug, Deserialize)]
struct WireVerifyRequest {
    challenge_token: String,
    sealed_proof_hex: String,
}

#[derive(Clone, Copy)]
struct VerifyAuditContext<'a> {
    timestamp_unix: u64,
    client_ip: std::net::IpAddr,
    host: &'a str,
    site_trend_key: Option<&'a str>,
    request_id: &'a str,
}

pub(super) async fn handle_verify_post(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    trace: &IngressTrace,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let request_host = resolve_effective_request_host(
        req.headers(),
        req.uri(),
        security.via_trusted_proxy,
        config,
    )
    .map(str::to_owned);
    let normalized_host = request_host
        .as_deref()
        .and_then(crate::core::route_policy::normalize_request_host);
    let site_trend_key = config.resolve_site_trend_key(normalized_host.as_deref());
    let audit_ctx = VerifyAuditContext {
        timestamp_unix: trace.started_unix,
        client_ip: security.client_ip,
        host: normalized_host.as_deref().unwrap_or(""),
        site_trend_key,
        request_id: &trace.request_id,
    };
    let bypassed_or_allowed = config.security.is_allowed_ip(security.client_ip)
        || config.security.verify_bypass_token(header_str(
            req.headers(),
            crate::config::BYPASS_TOKEN_HEADER,
        ));
    let enforcing_geoip = !bypassed_or_allowed
        && config.security.protection_mode == crate::config::ProtectionMode::Enforce;
    let network_identity =
        runtime
            .geoip
            .lookup(security.client_ip, &config.geoip, trace.started_unix);
    let (_, country_db_loaded) = runtime.geoip.status();
    let geoip_disposition = if enforcing_geoip {
        evaluate_geoip_policy(config.geoip.policy_input_for_client(
            GateLevel::Silent,
            &network_identity,
            security.client_ip,
            country_db_loaded,
        ))
    } else {
        crate::core::country::GeoIpDisposition::PassThrough
    };
    if let Some((category, reason)) = geoip_disposition.deny_category_and_reason() {
        return reject_geoip_denied_verify(
            runtime,
            config,
            security,
            audit_ctx,
            &network_identity,
            (category, reason),
            &req,
        );
    }
    let accept_language =
        header_str(req.headers(), header::ACCEPT_LANGUAGE.as_str()).map(str::to_owned);
    let existing_session = extract_existing_pass_session(runtime, config, security, req.headers());
    let submission = match parse_wire_verify_submission(runtime, config, audit_ctx, req).await {
        Ok(sub) => sub,
        Err(bad_req_resp) => return bad_req_resp,
    };

    let (maybe_nonce, outcome, forensic_detail) =
        runtime.challenge_engine.verify_submission_with_forensics(
            &runtime.master_secret,
            &submission,
            ChallengeVerifyContext {
                now_ms: unix_now_ms(),
                proto_hash: security.proto_hash,
                client_subnet: security.subnet,
                verify_rpm_limit: config.security.verify_rate_limit_per_min,
                tls_contradiction: security.tls_contradiction,
            },
        );

    match outcome {
        ChallengeOutcome::PassMintCookie { solved_level, .. }
            if geoip_disposition.is_escalate() && solved_level != GateLevel::Checkbox =>
        {
            match geoip_disposition {
                crate::core::country::GeoIpDisposition::EscalateByCountry { .. } => {
                    runtime.metrics.inc_country_escalation();
                }
                crate::core::country::GeoIpDisposition::EscalateByAsnOrDatacenter => {
                    runtime.metrics.inc_datacenter_escalation();
                }
                crate::core::country::GeoIpDisposition::PassThrough
                | crate::core::country::GeoIpDisposition::DenyByAsn
                | crate::core::country::GeoIpDisposition::DenyByCountry { .. } => {}
            }
            let next_challenge = runtime.challenge_engine.issue_challenge(
                &runtime.master_secret,
                unix_now_ms(),
                GateLevel::Checkbox,
                security.proto_hash,
            );
            conclude_escalate_to_checkbox(
                runtime,
                config,
                audit_ctx,
                maybe_nonce,
                geoip_disposition.escalation_reason(),
                &next_challenge,
                accept_language.as_deref(),
            )
        }
        ChallengeOutcome::PassMintCookie {
            session_id: fresh_session_id,
            solved_level,
        } => conclude_pass_mint_cookie(
            runtime,
            config,
            security,
            audit_ctx,
            maybe_nonce,
            existing_session,
            (fresh_session_id, solved_level),
            request_host.as_deref(),
        ),
        ChallengeOutcome::EscalateToCheckbox(next_challenge) => conclude_escalate_to_checkbox(
            runtime,
            config,
            audit_ctx,
            maybe_nonce,
            forensic_detail.map(ChallengeForensicDetail::as_str),
            &next_challenge,
            accept_language.as_deref(),
        ),
        ChallengeOutcome::Rejected(reason) => conclude_rejected_submission(
            runtime,
            config,
            audit_ctx,
            maybe_nonce,
            forensic_detail,
            reason,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal verify-pass helper taking already-borrowed audit and session context"
)]
fn conclude_pass_mint_cookie(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    audit_ctx: VerifyAuditContext<'_>,
    maybe_nonce: Option<u64>,
    existing_session: Option<(u64, GateLevel)>,
    (fresh_session_id, solved_level): (u64, GateLevel),
    request_host: Option<&str>,
) -> Response<ProxyBody> {
    let now_unix = audit_ctx.timestamp_unix;
    let matched_id = maybe_nonce.and_then(|nonce| {
        runtime
            .metrics
            .resolve_challenge_nonce(nonce, ChallengeResolution::Passed(solved_level))
    });
    if config.logging.event_log != EventLogMode::Off {
        let outcome_label = match solved_level {
            GateLevel::Checkbox => "passed_checkbox",
            GateLevel::Silent | GateLevel::Exempt => "passed_silent",
        };
        runtime.event_log.emit_verify(
            &config.logging,
            VerifyStreamEvent {
                timestamp_unix: now_unix,
                intercept_id: matched_id,
                client_ip: security.client_ip,
                host: audit_ctx.host,
                site: audit_ctx.site_trend_key.unwrap_or(""),
                request_id: audit_ctx.request_id,
                status: StatusCode::OK.as_u16(),
                outcome: outcome_label,
                verify_detail: None,
            },
            &runtime.metrics,
        );
    }
    let (session_id, assurance) = match existing_session {
        Some((prev_session_id, prev_assurance)) => {
            let upgraded =
                if prev_assurance == GateLevel::Checkbox || solved_level == GateLevel::Checkbox {
                    GateLevel::Checkbox
                } else {
                    GateLevel::Silent
                };
            (prev_session_id, upgraded)
        }
        None => (fresh_session_id, solved_level),
    };
    runtime.metrics.inc_challenge_solved(solved_level);
    if config.gearbox.enabled {
        runtime.metrics.gearbox.record_new_visitor_event(now_unix);
    }
    let mut response = json_response(StatusCode::OK, r#"{"status":"passed"}"#);
    attach_pass_cookie(
        response.headers_mut(),
        &runtime.master_secret,
        config,
        PassCookieAttachContext {
            session_id,
            assurance,
            proto_hash: security.proto_hash,
            is_https: security.is_https,
            request_host,
        },
    );
    response
}

fn reject_geoip_denied_verify(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    audit_ctx: VerifyAuditContext<'_>,
    network_identity: &crate::core::asn::IpNetworkIdentity,
    (category, reason): (&'static str, &'static str),
    req: &Request<Incoming>,
) -> Response<ProxyBody> {
    runtime.metrics.record_asn_traffic(
        network_identity,
        crate::core::asn::AsnTrafficOutcome::Denied,
    );
    runtime
        .metrics
        .inc_policy_denied_at(audit_ctx.timestamp_unix);
    if let Some(site_key) = audit_ctx.site_trend_key {
        runtime.metrics.record_site_trend_at(
            audit_ctx.timestamp_unix,
            site_key,
            TrendTrafficKind::Blocked,
        );
    }
    let ip_text = security.client_ip.to_string();
    let proto_label = super::forward_origin::resolve_http_proto_label(
        req.headers(),
        req.version(),
        security.via_trusted_proxy,
    );
    let _ = runtime.record_intercept_with_http_context(
        config,
        crate::core::metrics::InterceptEvent {
            timestamp_unix: audit_ctx.timestamp_unix,
            client_ip: &ip_text,
            host: audit_ctx.host,
            method: "POST",
            path: "/__silkgate/verify",
            user_agent: header_str(req.headers(), header::USER_AGENT.as_str()).unwrap_or(""),
            category,
            reason,
            action: "deny_403",
            network: Some(network_identity),
        },
        super::handlers::InterceptHttpContext {
            status: Some(403),
            request_id: audit_ctx.request_id,
            headers: Some(req.headers()),
            query: req.uri().query(),
            proto: proto_label,
            tls_tier: "",
            session_id: None,
            site_trend_key: audit_ctx.site_trend_key,
        },
    );
    json_response(
        StatusCode::FORBIDDEN,
        r#"{"status":"rejected","reason":"geoip_denied"}"#,
    )
}

fn conclude_escalate_to_checkbox(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    audit_ctx: VerifyAuditContext<'_>,
    maybe_nonce: Option<u64>,
    detail_code: Option<&'static str>,
    next_challenge: &crate::core::challenge::IssuedChallenge,
    accept_language: Option<&str>,
) -> Response<ProxyBody> {
    let now_unix = audit_ctx.timestamp_unix;
    let matched_id = maybe_nonce.and_then(|nonce| {
        runtime.metrics.resolve_challenge_nonce(
            nonce,
            ChallengeResolution::Escalated {
                next_nonce: next_challenge.nonce,
                now_unix,
                detail: detail_code,
            },
        )
    });
    if config.logging.event_log != EventLogMode::Off {
        runtime.event_log.emit_verify(
            &config.logging,
            VerifyStreamEvent {
                timestamp_unix: now_unix,
                intercept_id: matched_id,
                client_ip: audit_ctx.client_ip,
                host: audit_ctx.host,
                site: audit_ctx.site_trend_key.unwrap_or(""),
                request_id: audit_ctx.request_id,
                status: StatusCode::OK.as_u16(),
                outcome: "challenge_checkbox",
                verify_detail: detail_code,
            },
            &runtime.metrics,
        );
    }
    runtime.metrics.inc_challenge_escalated();
    runtime
        .metrics
        .inc_challenge_issued_at(now_unix, GateLevel::Checkbox);
    if let Some(site_key) = audit_ctx.site_trend_key {
        runtime
            .metrics
            .record_site_trend_at(now_unix, site_key, TrendTrafficKind::Challenged);
    }
    let (_, copy) = negotiate_visitor_locale(accept_language, config.default_locale());
    let boot = build_challenge_boot_json(next_challenge, "/", copy, &config.challenge);
    let body = serde_json::json!({
        "status": "escalate",
        "challenge": boot,
    })
    .to_string();
    json_response(StatusCode::OK, &body)
}

fn conclude_rejected_submission(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    audit_ctx: VerifyAuditContext<'_>,
    maybe_nonce: Option<u64>,
    forensic_detail: Option<ChallengeForensicDetail>,
    reason: ChallengeRejectReason,
) -> Response<ProxyBody> {
    let now_unix = audit_ctx.timestamp_unix;
    let status = if reason == ChallengeRejectReason::RateLimited {
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::FORBIDDEN
    };
    let detail_code = forensic_detail.map(ChallengeForensicDetail::as_str);
    let matched_id = if let Some(nonce) = maybe_nonce {
        runtime.metrics.resolve_challenge_nonce(
            nonce,
            ChallengeResolution::Rejected {
                detail: detail_code,
            },
        )
    } else if let Some(code) = detail_code {
        let ip_text = audit_ctx.client_ip.to_string();
        runtime
            .metrics
            .resolve_recent_pending_by_ip(&ip_text, now_unix, code)
    } else {
        None
    };
    if config.logging.event_log != EventLogMode::Off {
        runtime.event_log.emit_verify(
            &config.logging,
            VerifyStreamEvent {
                timestamp_unix: now_unix,
                intercept_id: matched_id,
                client_ip: audit_ctx.client_ip,
                host: audit_ctx.host,
                site: audit_ctx.site_trend_key.unwrap_or(""),
                request_id: audit_ctx.request_id,
                status: status.as_u16(),
                outcome: "failed_challenge",
                verify_detail: detail_code,
            },
            &runtime.metrics,
        );
    }
    runtime.metrics.inc_challenge_rejected_at(now_unix);
    runtime.metrics.record_alert_signal(
        crate::core::alerts_signals::AlertSignalEvent {
            now_sec: now_unix,
            kind: crate::core::alerts_signals::AlertSignalSampleKind::Blocked403,
            site_key: audit_ctx.site_trend_key,
            host: audit_ctx.host,
            path: "/__silkgate/verify",
            source: detail_code,
        },
        &config.alerts.compiled_rules,
    );
    if let Some(site_key) = audit_ctx.site_trend_key {
        runtime
            .metrics
            .record_site_trend_at(now_unix, site_key, TrendTrafficKind::Blocked);
    }
    if reason == ChallengeRejectReason::NonceReplayed {
        runtime.metrics.inc_replay_or_pool_blocked();
    }
    json_response(status, r#"{"status":"rejected"}"#)
}

fn extract_existing_pass_session(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    headers: &HeaderMap,
) -> Option<(u64, GateLevel)> {
    match select_best_pass_cookie_verdict_from_headers(
        runtime,
        config,
        headers,
        security.proto_hash,
        unix_now_secs(),
    ) {
        CookieVerdict::Valid {
            session_id,
            assurance,
            ..
        }
        | CookieVerdict::SpaExpiredGrace {
            session_id,
            assurance,
            ..
        } => Some((session_id, assurance)),
        CookieVerdict::Invalid(_) => None,
    }
}

async fn parse_wire_verify_submission(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    audit_ctx: VerifyAuditContext<'_>,
    req: Request<Incoming>,
) -> Result<ChallengeSubmission, Response<ProxyBody>> {
    let record_malformed = |status: StatusCode| {
        let now_unix = audit_ctx.timestamp_unix;
        let detail = ChallengeForensicDetail::MalformedSubmission.as_str();
        runtime.metrics.inc_challenge_rejected_at(now_unix);
        if let Some(site_key) = audit_ctx.site_trend_key {
            runtime
                .metrics
                .record_site_trend_at(now_unix, site_key, TrendTrafficKind::Blocked);
        }
        let ip_text = audit_ctx.client_ip.to_string();
        let matched_id = runtime
            .metrics
            .resolve_recent_pending_by_ip(&ip_text, now_unix, detail);
        if config.logging.event_log != EventLogMode::Off {
            runtime.event_log.emit_verify(
                &config.logging,
                VerifyStreamEvent {
                    timestamp_unix: now_unix,
                    intercept_id: matched_id,
                    client_ip: audit_ctx.client_ip,
                    host: audit_ctx.host,
                    site: audit_ctx.site_trend_key.unwrap_or(""),
                    request_id: audit_ctx.request_id,
                    status: status.as_u16(),
                    outcome: "failed_challenge",
                    verify_detail: Some(detail),
                },
                &runtime.metrics,
            );
        }
    };

    let limited = Limited::new(req.into_body(), MAX_VERIFY_BODY_BYTES);
    let Ok(collected_res) = tokio::time::timeout(Duration::from_secs(10), limited.collect()).await
    else {
        record_malformed(StatusCode::REQUEST_TIMEOUT);
        return Err(json_response(
            StatusCode::REQUEST_TIMEOUT,
            r#"{"status":"rejected","reason":"body_read_timeout"}"#,
        ));
    };
    let Ok(collected) = collected_res else {
        record_malformed(StatusCode::BAD_REQUEST);
        return Err(json_response(
            StatusCode::BAD_REQUEST,
            r#"{"status":"rejected","reason":"body_too_large"}"#,
        ));
    };
    let Ok(parsed) = serde_json::from_slice::<WireVerifyRequest>(&collected.to_bytes()) else {
        record_malformed(StatusCode::BAD_REQUEST);
        return Err(json_response(
            StatusCode::BAD_REQUEST,
            r#"{"status":"rejected","reason":"malformed_json"}"#,
        ));
    };
    let Some(sealed_proof) = decode_sealed_hex(parsed.sealed_proof_hex.trim()) else {
        record_malformed(StatusCode::BAD_REQUEST);
        return Err(json_response(
            StatusCode::BAD_REQUEST,
            r#"{"status":"rejected","reason":"malformed_proof"}"#,
        ));
    };

    Ok(ChallengeSubmission {
        challenge_token: parsed.challenge_token,
        sealed_proof,
    })
}

fn decode_sealed_hex(hex: &str) -> Option<[u8; SEALED_TELEMETRY_LEN]> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() || pairs.len() != SEALED_TELEMETRY_LEN {
        return None;
    }
    let mut out = [0_u8; SEALED_TELEMETRY_LEN];
    for (slot, &[hi_char, lo_char]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi_char)?;
        let lo = hex_nibble(lo_char)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}
