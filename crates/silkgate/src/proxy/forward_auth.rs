//! `/__silkgate/*` gateway control endpoints (`ForwardAuth`, `sdk.js` / `sdk-init`, `challenge`, and `POST /__silkgate/verify`).

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use silkgate_proto::GateLevel;

pub use super::challenge_page::EMBEDDED_WASM_PROBE;
use super::challenge_page::extract_challenge_return_to;
pub(crate) use super::challenge_page::{
    ChallengeRenderContext, forbidden_response, render_challenge_html_response,
};
use super::cors_sig::{
    compute_cleaned_preflight_acrh, resolve_authorized_sibling_cors_origin,
    stamp_gateway_sibling_cors_headers,
};
use super::forward_auth_authority::{
    ForwardAuthDialect, detect_forward_auth_dialect, format_trusted_forwarded_origin,
    normalize_forward_auth_target, resolve_authoritative_forward_auth_host,
    resolve_authoritative_forward_auth_target,
};
use super::forward_origin::{
    emit_forward_auth_access_if_enabled, emit_internal_healthz_access_if_enabled,
    resolve_http_proto_label,
};
use super::gate_eval::{GateDecision, GateEvalInput, GateEvalStatusProfile, evaluate_gate_policy};
use super::handlers::{
    IngressTrace, InterceptHttpContext, PassCookieAttachContext, ProxyRuntime,
    RequestSecurityContext, api_verification_required_response, attach_pass_cookie,
    dynamic_sig_required_response, dynamic_sig_subrequest_response, header_str,
    is_browser_html_navigation, json_response, resolve_effective_request_host, sanitize_return_to,
    session_rate_limited_response, unix_now_ms,
};
use super::reverse_proxy::{ProxyBody, full_body};
use super::rfc9110::stamp_upstream_identity_headers;
use super::sdk_endpoints::{build_sdk_js_response, handle_sdk_init_get};
use super::verify_endpoint::handle_verify_post;
use crate::config::SilkGateConfig;
use crate::core::country::evaluate_geoip_policy;
use crate::core::gearbox::GearboxGear;
use crate::core::metrics::{InterceptEvent, TrendTrafficKind};

/// Dispatches all `/__silkgate/*` gateway-owned endpoints (`healthz`, `probe.wasm`, `sdk.js`, `sdk-init`, `auth`, `challenge`, `verify`).
pub(crate) async fn handle_internal_endpoint(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    trace: &IngressTrace,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let normalized_host = resolve_effective_request_host(
        req.headers(),
        req.uri(),
        security.via_trusted_proxy,
        config,
    )
    .and_then(crate::core::route_policy::normalize_request_host);
    let sibling_origin = resolve_authorized_sibling_cors_origin(
        config,
        req.headers(),
        normalized_host.as_deref(),
        security.is_https,
    )
    .map(str::to_owned);

    match (req.method(), req.uri().path()) {
        (
            &Method::OPTIONS,
            "/__silkgate/sdk.js" | "/__silkgate/probe.wasm" | "/__silkgate/sdk-init",
        ) if sibling_origin.is_some() => {
            let mut resp = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(full_body(Bytes::new()))
                .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
            if let Some(origin) = sibling_origin.as_deref() {
                stamp_gateway_sibling_cors_headers(resp.headers_mut(), origin, true);
            }
            resp
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/healthz") => {
            emit_internal_healthz_access_if_enabled(runtime, config, security, trace, &req);
            json_response(StatusCode::OK, r#"{"status":"ok"}"#)
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/probe.wasm") => {
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/wasm")
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(Bytes::from_static(EMBEDDED_WASM_PROBE)))
                .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
            if let Some(origin) = sibling_origin.as_deref() {
                stamp_gateway_sibling_cors_headers(resp.headers_mut(), origin, false);
            }
            resp
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/sdk.js") => {
            let mut resp = build_sdk_js_response(config, normalized_host.as_deref());
            if let Some(origin) = sibling_origin.as_deref() {
                stamp_gateway_sibling_cors_headers(resp.headers_mut(), origin, false);
            }
            resp
        }
        (&Method::GET, "/__silkgate/sdk-init") => {
            let mut resp = handle_sdk_init_get(
                runtime,
                config,
                security,
                normalized_host.as_deref(),
                req.headers(),
            );
            if let Some(origin) = sibling_origin.as_deref() {
                stamp_gateway_sibling_cors_headers(resp.headers_mut(), origin, false);
            }
            resp
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/auth") => {
            handle_forward_auth(runtime, config, security, trace, req.headers(), req.uri()).await
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/challenge") => {
            handle_challenge_get(runtime, config, security, trace, req.headers(), req.uri())
        }
        (&Method::POST, "/__silkgate/verify") => {
            handle_verify_post(runtime, config, security, trace, req).await
        }
        _ => json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#),
    }
}

fn handle_challenge_get(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    trace: &IngressTrace,
    headers: &HeaderMap,
    uri: &http::Uri,
) -> Response<ProxyBody> {
    let raw_query = uri.query();
    let raw_host = resolve_effective_request_host(headers, uri, security.via_trusted_proxy, config);
    let normalized_host = raw_host.and_then(crate::core::route_policy::normalize_request_host);
    let site_trend_key = config.resolve_site_trend_key(normalized_host.as_deref());
    let return_to = extract_challenge_return_to(raw_query, sanitize_return_to);
    let return_to_path = return_to.split('?').next().unwrap_or("/");
    let route_level = config.resolve_route_level_for_host(raw_host, return_to_path);
    let base_level = match route_level {
        GateLevel::Checkbox => GateLevel::Checkbox,
        GateLevel::Exempt | GateLevel::Silent => GateLevel::Silent,
    };
    let bypassed_or_allowed = config.security.is_allowed_ip(security.client_ip)
        || config
            .security
            .verify_bypass_token(header_str(headers, crate::config::BYPASS_TOKEN_HEADER));
    let enforcing_geoip = config.security.protection_mode == crate::config::ProtectionMode::Enforce
        && !bypassed_or_allowed
        && route_level != GateLevel::Exempt;
    let now_unix = trace.started_unix;
    let network_identity = runtime
        .geoip
        .lookup(security.client_ip, &config.geoip, now_unix);
    let (_, country_db_loaded) = runtime.geoip.status();
    let geoip_disposition = if enforcing_geoip {
        evaluate_geoip_policy(config.geoip.policy_input_for_client(
            base_level,
            &network_identity,
            security.client_ip,
            country_db_loaded,
        ))
    } else {
        crate::core::country::GeoIpDisposition::PassThrough
    };
    if let Some((category, reason)) = geoip_disposition.deny_category_and_reason() {
        runtime.metrics.record_asn_traffic(
            &network_identity,
            crate::core::asn::AsnTrafficOutcome::Denied,
        );
        runtime.metrics.inc_policy_denied_at(now_unix);
        if let Some(site_key) = site_trend_key {
            runtime
                .metrics
                .record_site_trend_at(now_unix, site_key, TrendTrafficKind::Blocked);
        }
        let ip_text = security.client_ip.to_string();
        let proto_label =
            resolve_http_proto_label(headers, http::Version::HTTP_11, security.via_trusted_proxy);
        let _ = runtime.record_intercept_with_http_context(
            config,
            InterceptEvent {
                timestamp_unix: now_unix,
                client_ip: &ip_text,
                host: normalized_host.as_deref().unwrap_or(""),
                method: Method::GET.as_str(),
                path: "/__silkgate/challenge",
                user_agent: header_str(headers, header::USER_AGENT.as_str()).unwrap_or(""),
                category,
                reason,
                action: "deny_403",
                network: Some(&network_identity),
            },
            InterceptHttpContext {
                status: Some(403),
                request_id: &trace.request_id,
                headers: Some(headers),
                query: raw_query,
                proto: proto_label,
                tls_tier: "",
                session_id: None,
                site_trend_key,
            },
        );
        return forbidden_response("silkgate_denied", &config.challenge);
    }
    let active_gear = runtime.metrics.gearbox.effective_gear(
        config.gearbox.enabled,
        config.gearbox.sensitivity,
        now_unix,
    );
    let challenge_level = if geoip_disposition.is_escalate()
        || (enforcing_geoip
            && base_level == GateLevel::Silent
            && active_gear == GearboxGear::Escalated)
    {
        GateLevel::Checkbox
    } else {
        base_level
    };
    let challenge = runtime.challenge_engine.issue_challenge(
        &runtime.master_secret,
        unix_now_ms(),
        challenge_level,
        security.proto_hash,
    );
    let matched_pending = runtime.metrics.bind_recent_pending_challenge_nonce(
        &security.client_ip.to_string(),
        normalized_host.as_deref().unwrap_or(""),
        return_to_path,
        challenge.nonce,
    );
    if !matched_pending {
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
    }
    let accept_language = extract_challenge_lang_override(raw_query)
        .or_else(|| header_str(headers, header::ACCEPT_LANGUAGE.as_str()));
    render_challenge_html_response(
        &challenge,
        ChallengeRenderContext {
            return_to: &return_to,
            accept_language,
            default_locale: config.default_locale(),
            page_config: &config.challenge,
        },
    )
}

fn extract_challenge_lang_override(raw_query: Option<&str>) -> Option<&str> {
    let query = raw_query?;
    for pair in query.split('&') {
        if let Some(rest) = pair.strip_prefix("return_to=")
            && rest.starts_with('/')
        {
            break;
        }
        if let Some(lang_val) = pair.strip_prefix("lang=") {
            let trimmed = lang_val.trim();
            if !trimmed.is_empty() && trimmed.len() <= 16 {
                return Some(trimmed);
            }
        }
    }
    None
}

fn reject_invalid_forward_auth_metadata(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    trace: &IngressTrace,
    headers: &HeaderMap,
    uri: &http::Uri,
) -> Response<ProxyBody> {
    runtime.metrics.inc_policy_denied_at(trace.started_unix);
    let fallback_host =
        resolve_effective_request_host(headers, uri, security.via_trusted_proxy, config)
            .and_then(crate::core::route_policy::normalize_request_host);
    let site_trend_key = config.resolve_site_trend_key(fallback_host.as_deref());
    if let Some(site_key) = site_trend_key {
        runtime.metrics.record_site_trend_at(
            trace.started_unix,
            site_key,
            TrendTrafficKind::Blocked,
        );
    }
    let ip_text = security.client_ip.to_string();
    let user_agent = header_str(headers, header::USER_AGENT.as_str()).unwrap_or("");
    let proto_label =
        resolve_http_proto_label(headers, http::Version::HTTP_11, security.via_trusted_proxy);
    let _ = runtime.record_intercept_with_http_context(
        config,
        InterceptEvent {
            timestamp_unix: trace.started_unix,
            client_ip: &ip_text,
            host: fallback_host.as_deref().unwrap_or(""),
            method: "GET",
            path: "/__silkgate/auth",
            user_agent,
            category: "forward_auth",
            reason: "invalid_forward_auth_metadata",
            action: "deny_403",
            network: None,
        },
        InterceptHttpContext {
            status: Some(StatusCode::FORBIDDEN.as_u16()),
            request_id: &trace.request_id,
            headers: Some(headers),
            query: uri.query(),
            proto: proto_label,
            tls_tier: "",
            session_id: None,
            site_trend_key,
        },
    );
    json_response(
        StatusCode::FORBIDDEN,
        r#"{"error":"silkgate_invalid_forward_auth_metadata"}"#,
    )
}

/// Evaluates `Nginx auth_request`, `Caddy forward_auth`, and `Traefik ForwardAuth` subrequests.
async fn handle_forward_auth(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    trace: &IngressTrace,
    headers: &HeaderMap,
    uri: &http::Uri,
) -> Response<ProxyBody> {
    let Ok(dialect) = detect_forward_auth_dialect(uri.query()) else {
        return reject_invalid_forward_auth_metadata(
            runtime, config, security, trace, headers, uri,
        );
    };
    let Ok((raw_original_uri, original_method)) =
        resolve_authoritative_forward_auth_target(headers, dialect)
    else {
        return reject_invalid_forward_auth_metadata(
            runtime, config, security, trace, headers, uri,
        );
    };
    let Ok(original_uri) = normalize_forward_auth_target(raw_original_uri) else {
        return reject_invalid_forward_auth_metadata(
            runtime, config, security, trace, headers, uri,
        );
    };
    let (original_path, original_query) = match original_uri.split_once('?') {
        Some((path_part, query_part)) => (path_part, Some(query_part)),
        None => (&*original_uri, None),
    };

    let is_navigation = is_browser_html_navigation(&original_method, headers);
    let Ok(auth_host) = resolve_authoritative_forward_auth_host(
        headers,
        uri,
        dialect,
        security.via_trusted_proxy,
        config,
    ) else {
        return reject_invalid_forward_auth_metadata(
            runtime, config, security, trace, headers, uri,
        );
    };

    let proto_label =
        resolve_http_proto_label(headers, http::Version::HTTP_11, security.via_trusted_proxy);
    let tls_tier_label =
        if security.via_trusted_proxy && headers.contains_key("x-silkgate-tls-ciphers") {
            "tier2"
        } else {
            "tier3"
        };
    let site_trend_key = config.resolve_site_trend_key(auth_host.normalized.as_deref());
    let statuses = match dialect {
        ForwardAuthDialect::SubrequestStatus => GateEvalStatusProfile::FORWARD_AUTH_SUBREQUEST,
        ForwardAuthDialect::DirectProxyCopy => GateEvalStatusProfile::FORWARD_AUTH_REDIRECT,
    };

    let decision = evaluate_gate_policy(
        runtime,
        config,
        GateEvalInput {
            started_unix: trace.started_unix,
            request_id: &trace.request_id,
            site_trend_key,
            client_ip: security.client_ip,
            subnet: security.subnet,
            proto_hash: security.proto_hash,
            tier3_fallback_hash: security.tier3_fallback_hash,
            request_host: auth_host.normalized.as_deref(),
            method: &original_method,
            path: original_path,
            query: original_query,
            headers,
            proto: proto_label,
            tls_tier: tls_tier_label,
            is_navigation,
            defer_static_accounting: false,
            statuses,
        },
    )
    .await;

    let mut response = match decision {
        GateDecision::Forward(forward) => {
            emit_forward_auth_access_if_enabled(
                runtime,
                config,
                security,
                trace,
                auth_host.normalized.as_deref(),
                site_trend_key,
                original_method.as_str(),
                original_path,
                original_query,
                headers,
                &forward,
            );
            return build_forward_auth_ok_response(
                runtime,
                config,
                security,
                auth_host.normalized.as_deref(),
                &forward,
                ForwardAuthOkMeta {
                    original_method: &original_method,
                    original_path,
                    is_navigation,
                    request_headers: headers,
                },
            );
        }
        GateDecision::Deny403 => forbidden_response("silkgate_denied", &config.challenge),
        GateDecision::RequireDynamicSig(reason) => match dialect {
            ForwardAuthDialect::DirectProxyCopy => dynamic_sig_required_response(reason),
            ForwardAuthDialect::SubrequestStatus => dynamic_sig_subrequest_response(reason),
        },
        GateDecision::RateLimited429 { retry_after_secs } => match dialect {
            ForwardAuthDialect::DirectProxyCopy => session_rate_limited_response(retry_after_secs),
            ForwardAuthDialect::SubrequestStatus => {
                // Status-only subrequest modules (e.g. `auth_request`) turn raw `429` into `500`; signal via `401` + header.
                let mut response = json_response(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"silkgate_session_rate_limited"}"#,
                );
                if let Ok(retry_header) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                    response
                        .headers_mut()
                        .insert("x-silkgate-retry-after", retry_header);
                }
                response
            }
        },
        GateDecision::Challenge { .. } => build_forward_auth_challenge_response(
            dialect,
            is_navigation,
            &original_uri,
            auth_host.raw_authority,
            security.is_https,
        ),
    };
    if !is_navigation
        && let Some(origin) = resolve_authorized_sibling_cors_origin(
            config,
            headers,
            auth_host.normalized.as_deref(),
            security.is_https,
        )
    {
        stamp_gateway_sibling_cors_headers(response.headers_mut(), origin, false);
    }
    response
}

fn build_forward_auth_challenge_response(
    dialect: ForwardAuthDialect,
    is_navigation: bool,
    original_uri: &str,
    trusted_raw_authority: Option<&str>,
    is_https: bool,
) -> Response<ProxyBody> {
    if is_navigation {
        let safe_return_to = sanitize_return_to(original_uri);
        let relative_challenge_url = format!("/__silkgate/challenge?return_to={safe_return_to}");
        if dialect == ForwardAuthDialect::DirectProxyCopy {
            // Traefik's Go `ForwardAuth` resolves relative `Location` headers against the internal
            // auth service URL (`http://silkgate:8080`). Qualify with the trusted `X-Forwarded-Host`
            // when arriving via a trusted proxy, while falling back to relative on untrusted peers
            // to prevent open-redirect host injection.
            let location_target = format_trusted_forwarded_origin(trusted_raw_authority, is_https)
                .map_or_else(
                    || relative_challenge_url.clone(),
                    |origin| format!("{origin}{relative_challenge_url}"),
                );
            let mut redirect = Response::builder()
                .status(StatusCode::FOUND)
                .header(header::CACHE_CONTROL, "no-store")
                .body(full_body(Bytes::new()))
                .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
            if let Ok(location_header) = HeaderValue::from_str(&location_target) {
                redirect
                    .headers_mut()
                    .insert(header::LOCATION, location_header);
            }
            if let Ok(relative_header) = HeaderValue::from_str(&relative_challenge_url) {
                redirect
                    .headers_mut()
                    .insert("x-silkgate-challenge-url", relative_header);
            }
            return redirect;
        }
        let mut response = json_response(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"silkgate_verification_required"}"#,
        );
        if let Ok(header_value) = HeaderValue::from_str(&relative_challenge_url) {
            response
                .headers_mut()
                .insert("x-silkgate-challenge-url", header_value);
        }
        response
    } else {
        match dialect {
            ForwardAuthDialect::DirectProxyCopy => api_verification_required_response(false),
            ForwardAuthDialect::SubrequestStatus => {
                let mut response = json_response(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"silkgate_verification_required"}"#,
                );
                response.headers_mut().insert(
                    "x-silkgate-mitigated",
                    HeaderValue::from_static("challenge"),
                );
                response
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ForwardAuthOkMeta<'a> {
    original_method: &'a Method,
    original_path: &'a str,
    is_navigation: bool,
    request_headers: &'a HeaderMap,
}

fn build_forward_auth_ok_response(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    request_host: Option<&str>,
    forward: &super::gate_eval::ForwardDecision,
    meta: ForwardAuthOkMeta<'_>,
) -> Response<ProxyBody> {
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::new()))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
    if meta.original_method == Method::GET
        && meta.is_navigation
        && !crate::core::bots::has_exempt_static_extension(meta.original_path)
        && config.should_auto_inject_sdk_for_host(request_host)
    {
        response
            .headers_mut()
            .insert("x-silkgate-inject-sdk", HeaderValue::from_static("1"));
    }
    let sibling_origin = resolve_authorized_sibling_cors_origin(
        config,
        meta.request_headers,
        request_host,
        security.is_https,
    );
    let is_sibling_preflight = meta.original_method == Method::OPTIONS
        && sibling_origin.is_some()
        && meta
            .request_headers
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    if let Some(clean_acrh) =
        compute_cleaned_preflight_acrh(meta.request_headers, is_sibling_preflight)
        && !clean_acrh.is_empty()
        && let Ok(cleaned_acrh_header) = HeaderValue::from_str(&clean_acrh)
    {
        response
            .headers_mut()
            .insert("x-silkgate-clean-acrh", cleaned_acrh_header);
    }
    if let Some(origin) = sibling_origin
        && let Ok(origin_header) = HeaderValue::from_str(origin)
    {
        if is_sibling_preflight {
            response
                .headers_mut()
                .insert("x-silkgate-cors-preflight", origin_header);
        } else if !meta.is_navigation {
            response
                .headers_mut()
                .insert("x-silkgate-cors-actual", origin_header);
        }
    }
    if config.bots.emit_content_signals {
        response.headers_mut().insert(
            "content-signal",
            HeaderValue::from_static(crate::core::agent_readiness::content_signal_header_value(
                &config.bots,
            )),
        );
    }
    if config.server.expose_identity_headers {
        stamp_upstream_identity_headers(response.headers_mut(), forward.as_identity_headers());
    }
    if let Some((session_id, assurance)) = forward.renew_cookie {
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
    }
    response
}
