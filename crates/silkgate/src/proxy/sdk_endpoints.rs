//! `/__silkgate/sdk.js` and `/__silkgate/sdk-init` per-request Dynamic API Shield bootstrap endpoints.

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode, header};

use super::gate_eval::GateEvalInput;
use super::gate_stages::select_best_pass_cookie_verdict_from_headers;
use super::handlers::{
    ProxyRuntime, RequestSecurityContext, api_verification_required_response, header_str,
    json_response, unix_now_secs,
};
use super::reverse_proxy::{ProxyBody, full_body};
use crate::config::SilkGateConfig;
use crate::core::api_shield::{ApiSigRejectReason, DynamicApiShield, VerifyApiSigInput};
use crate::core::api_ticket::{
    API_TICKET_MAX_TTL_SECS, ApiTrustScopeHash, MintApiTicketInput, VerifyApiTicketInput,
    mint_api_sig_ticket, split_compound_api_sig_header, verify_api_sig_ticket,
};
use crate::core::cookie::{CookieVerdict, ProtocolProfileHash};
use silkgate_proto::GateLevel;

/// Opt-in per-request `X-Silkgate-Sig` dynamic API signing SDK (`web/challenge/sdk.js`).
const EMBEDDED_DYNAMIC_API_SDK_JS: &str = include_str!("../../../../web/challenge/sdk.js");

/// Serves `/__silkgate/sdk.js`, prepending `self.__sgDomains=[...];` when `normalized_host` belongs
/// to an active cross-subdomain signing trust scope so first-render async `fetch` calls incur zero race delay.
pub(super) fn build_sdk_js_response(
    config: &SilkGateConfig,
    normalized_host: Option<&str>,
) -> Response<ProxyBody> {
    let domains = config.signing_domains_for_host(normalized_host);
    if domains.is_empty() {
        return Response::builder()
            .status(StatusCode::OK)
            .header(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )
            .header(header::CACHE_CONTROL, "public, max-age=60")
            .body(full_body(Bytes::from_static(
                EMBEDDED_DYNAMIC_API_SDK_JS.as_bytes(),
            )))
            .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
    }
    let domains_json = serde_json::to_string(&domains).unwrap_or_else(|_| String::from("[]"));
    let dynamic_js = format!("self.__sgDomains={domains_json};\n{EMBEDDED_DYNAMIC_API_SDK_JS}");
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )
        .header(header::CACHE_CONTROL, "private, max-age=60")
        .header(header::VARY, "Host, Origin")
        .body(full_body(Bytes::from(dynamic_js)))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

/// Serves `GET /__silkgate/sdk-init`, deriving hourly session/TLS signing keys and minting a
/// domain-scoped API ticket when cross-subdomain signing is active.
pub(super) fn handle_sdk_init_get(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    normalized_host: Option<&str>,
    headers: &HeaderMap,
) -> Response<ProxyBody> {
    let now_unix = unix_now_secs();
    let mut active_proto = security.proto_hash;
    let mut verdict = select_best_pass_cookie_verdict_from_headers(
        runtime,
        config,
        headers,
        active_proto,
        now_unix,
    );
    let domains = config.signing_domains_for_host(normalized_host);
    if !matches!(
        verdict,
        CookieVerdict::Valid { .. } | CookieVerdict::SpaExpiredGrace { .. }
    ) && !domains.is_empty()
        && let Some(tier3_hash) = security.tier3_fallback_hash
    {
        let fallback_verdict = select_best_pass_cookie_verdict_from_headers(
            runtime, config, headers, tier3_hash, now_unix,
        );
        if matches!(
            fallback_verdict,
            CookieVerdict::Valid { .. } | CookieVerdict::SpaExpiredGrace { .. }
        ) {
            active_proto = tier3_hash;
            verdict = fallback_verdict;
        }
    }
    let (session_id, assurance, ticket_ttl) = match verdict {
        CookieVerdict::Valid {
            session_id,
            assurance,
            expires_at_unix,
            ..
        } => {
            let remaining = u64::from(expires_at_unix)
                .saturating_sub(now_unix)
                .max(60)
                .min(u64::from(API_TICKET_MAX_TTL_SECS));
            (
                session_id,
                assurance,
                u32::try_from(remaining).unwrap_or(API_TICKET_MAX_TTL_SECS),
            )
        }
        CookieVerdict::SpaExpiredGrace {
            session_id,
            assurance,
        } => (
            session_id,
            assurance,
            config
                .security
                .spa_grace_secs
                .clamp(60, API_TICKET_MAX_TTL_SECS),
        ),
        CookieVerdict::Invalid(_) => {
            return api_verification_required_response(false);
        }
    };
    let mut material = DynamicApiShield::mint_sdk_init_material(
        &runtime.master_secret,
        session_id,
        active_proto,
        now_unix,
    );
    if let Some(scope_hash) = ApiTrustScopeHash::from_canonical_domains(&domains) {
        material.ticket = Some(mint_api_sig_ticket(
            &runtime.master_secret,
            MintApiTicketInput {
                now_unix,
                ttl_secs: ticket_ttl,
                session_id,
                assurance,
                proto_hash: active_proto,
                scope_hash,
            },
        ));
        material.ticket_ttl = Some(ticket_ttl);
        material.domains = domains;
    }
    let body = serde_json::to_string(&material).unwrap_or_else(|_| String::from("{}"));
    json_response(StatusCode::OK, &body)
}

/// Returns `true` when `headers` carries a compound `<60-char-ticket>.<64-hex-sig>` `X-Silkgate-Sig` value.
#[must_use]
pub(super) fn has_compound_api_sig_ticket(headers: &HeaderMap) -> bool {
    header_str(headers, "x-silkgate-sig")
        .and_then(split_compound_api_sig_header)
        .is_some_and(|(ticket_opt, _)| ticket_opt.is_some())
}

/// Authenticates a cross-subdomain `<60-char-ticket>.<64-hex>` header.
pub(super) fn try_authenticate_cross_domain_api_ticket(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    input: &GateEvalInput<'_>,
    now_unix: u64,
) -> Option<(u64, GateLevel, ProtocolProfileHash)> {
    if input.is_navigation {
        return None;
    }
    let raw_sig = header_str(input.headers, "x-silkgate-sig")?;
    let (Some(encoded_ticket), _) = split_compound_api_sig_header(raw_sig)? else {
        return None;
    };
    let domains = config.signing_domains_for_host(input.request_host);
    let scope_hash = ApiTrustScopeHash::from_canonical_domains(&domains)?;

    if let Some((sid, assurance)) = verify_api_sig_ticket(
        &runtime.master_secret,
        VerifyApiTicketInput {
            encoded_ticket,
            now_unix,
            proto_hash: input.proto_hash,
            scope_hash,
        },
        Some(&runtime.cookie_cache),
    ) {
        return Some((sid, assurance, input.proto_hash));
    }

    let tier3_hash = input.tier3_fallback_hash?;
    verify_api_sig_ticket(
        &runtime.master_secret,
        VerifyApiTicketInput {
            encoded_ticket,
            now_unix,
            proto_hash: tier3_hash,
            scope_hash,
        },
        Some(&runtime.cookie_cache),
    )
    .map(|(sid, assurance)| (sid, assurance, tier3_hash))
}

/// Verifies `X-Silkgate-Sig` against the active protocol hash (with Tier-3 CDN fallback when allowed).
pub(super) fn verify_dynamic_sig_with_fallback(
    runtime: &ProxyRuntime,
    input: &GateEvalInput<'_>,
    session_id: u64,
    ticket_proto_override: Option<ProtocolProfileHash>,
    now_unix: u64,
) -> Result<(), ApiSigRejectReason> {
    let raw_sig_header = header_str(input.headers, "x-silkgate-sig");
    let primary_proto = ticket_proto_override.unwrap_or(input.proto_hash);
    let sig_result = runtime.api_shield.verify_request(VerifyApiSigInput {
        master_secret: &runtime.master_secret,
        session_id,
        proto_hash: primary_proto,
        now_unix,
        method: input.method.as_str(),
        host: input.request_host,
        path: input.path,
        query: input.query,
        raw_sig_header,
    });
    if sig_result == Err(ApiSigRejectReason::CryptoOrTargetMismatch)
        && ticket_proto_override.is_none()
        && let Some(tier3_hash) = input.tier3_fallback_hash
    {
        return runtime.api_shield.verify_request(VerifyApiSigInput {
            master_secret: &runtime.master_secret,
            session_id,
            proto_hash: tier3_hash,
            now_unix,
            method: input.method.as_str(),
            host: input.request_host,
            path: input.path,
            query: input.query,
            raw_sig_header,
        });
    }
    sig_result
}
