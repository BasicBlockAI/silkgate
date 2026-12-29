//! `/__silkgate/*` gateway control endpoints (`ForwardAuth`, `sdk.js` / `sdk-init`, `challenge`, and `POST /__silkgate/verify`).

use std::str::FromStr;

use bytes::Bytes;
use http::uri::Authority;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use silkgate_proto::GateLevel;

pub use super::challenge_page::EMBEDDED_WASM_PROBE;
use super::challenge_page::extract_challenge_return_to;
pub(crate) use super::challenge_page::{
    ChallengeRenderContext, forbidden_response, render_challenge_html_response,
};
use super::gate_eval::{GateDecision, GateEvalInput, evaluate_gate_policy};
use super::gate_stages::select_best_pass_cookie_verdict_from_headers;
use super::handlers::{
    PassCookieAttachContext, ProxyRuntime, RequestSecurityContext,
    api_verification_required_response, attach_pass_cookie, dynamic_sig_required_response,
    dynamic_sig_subrequest_response, header_str, is_browser_html_navigation, json_response,
    resolve_effective_request_host, sanitize_return_to, session_rate_limited_response, unix_now_ms,
    unix_now_secs,
};
use super::reverse_proxy::{ProxyBody, full_body};
use super::rfc9110::stamp_upstream_identity_headers;
use super::trusted_ip::resolve_rfc7239_forwarded;
use super::verify_endpoint::handle_verify_post;
use crate::config::SilkGateConfig;
use crate::core::api_shield::DynamicApiShield;
use crate::core::asn::{AsnDisposition, evaluate_asn_policy};
use crate::core::cookie::CookieVerdict;
use crate::core::gearbox::GearboxGear;

/// Opt-in same-origin per-request `X-Silkgate-Sig` dynamic API signing SDK (`web/challenge/sdk.js`).
const EMBEDDED_DYNAMIC_API_SDK_JS: &str = include_str!("../../../../web/challenge/sdk.js");

/// Dispatches all `/__silkgate/*` gateway-owned endpoints (`healthz`, `probe.wasm`, `sdk.js`, `sdk-init`, `auth`, `challenge`, `verify`).
pub(crate) async fn handle_internal_endpoint(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    match (req.method(), req.uri().path()) {
        (&Method::GET | &Method::HEAD, "/__silkgate/healthz") => {
            json_response(StatusCode::OK, r#"{"status":"ok"}"#)
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/probe.wasm") => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/wasm")
            .header(header::CACHE_CONTROL, "no-store")
            .body(full_body(Bytes::from_static(EMBEDDED_WASM_PROBE)))
            .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))),
        (&Method::GET | &Method::HEAD, "/__silkgate/sdk.js") => Response::builder()
            .status(StatusCode::OK)
            .header(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )
            .header(header::CACHE_CONTROL, "public, max-age=300")
            .body(full_body(Bytes::from_static(
                EMBEDDED_DYNAMIC_API_SDK_JS.as_bytes(),
            )))
            .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))),
        (&Method::GET, "/__silkgate/sdk-init") => {
            handle_sdk_init_get(runtime, config, security, req.headers())
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/auth") => {
            handle_forward_auth(runtime, config, security, req.headers(), req.uri()).await
        }
        (&Method::GET | &Method::HEAD, "/__silkgate/challenge") => {
            handle_challenge_get(runtime, config, security, req.headers(), req.uri())
        }
        (&Method::POST, "/__silkgate/verify") => {
            handle_verify_post(runtime, config, security, req).await
        }
        _ => json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#),
    }
}

fn handle_challenge_get(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    headers: &HeaderMap,
    uri: &http::Uri,
) -> Response<ProxyBody> {
    let raw_query = uri.query();
    let raw_host = resolve_effective_request_host(headers, uri, security.via_trusted_proxy, config);
    let normalized_host = raw_host.and_then(crate::core::route_policy::normalize_request_host);
    let return_to = extract_challenge_return_to(raw_query, sanitize_return_to);
    let return_to_path = return_to.split('?').next().unwrap_or("/");
    let route_level = config.resolve_route_level_for_host(raw_host, return_to_path);
    let base_level = match route_level {
        GateLevel::Checkbox => GateLevel::Checkbox,
        GateLevel::Exempt | GateLevel::Silent => GateLevel::Silent,
    };
    let now_unix = unix_now_secs();
    let network_identity = runtime
        .geoip
        .lookup(security.client_ip, &config.geoip, now_unix);
    let asn_disposition = evaluate_asn_policy(
        base_level,
        &network_identity,
        config.geoip.escalate_datacenter_asn,
        &config.geoip.escalate_asns,
        &config.geoip.deny_asns,
    );
    if asn_disposition == AsnDisposition::Deny403 {
        return forbidden_response("silkgate_denied", &config.challenge);
    }
    let active_gear = runtime.metrics.gearbox.effective_gear(
        config.gearbox.enabled,
        config.gearbox.sensitivity,
        now_unix,
    );
    let challenge_level = if asn_disposition == AsnDisposition::EscalateToCheckbox
        || (base_level == GateLevel::Silent && active_gear == GearboxGear::Escalated)
    {
        GateLevel::Checkbox
    } else {
        base_level
    };
    runtime.metrics.inc_challenge_issued(challenge_level);
    if config.gearbox.enabled {
        runtime.metrics.gearbox.record_new_visitor_event(now_unix);
    }
    let challenge = runtime.challenge_engine.issue_challenge(
        &runtime.master_secret,
        unix_now_ms(),
        challenge_level,
        security.proto_hash,
    );
    runtime.metrics.bind_recent_pending_challenge_nonce(
        &security.client_ip.to_string(),
        normalized_host.as_deref().unwrap_or(""),
        return_to_path,
        challenge.nonce,
    );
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

/// Subrequest dialect negotiated on `GET /__silkgate/auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardAuthDialect {
    /// Status-code subrequest dialect (`2xx` allow, `401`/`403` intercept; never `302` or `429`),
    /// used by `Nginx auth_request`, `Kubernetes Ingress-NGINX`, `OpenResty`, and `Apache`.
    SubrequestStatus,
    /// Direct response-copy dialect (`2xx` allow; non-`2xx` `302`/`403`/`429` copied to client),
    /// used by `Caddy forward_auth`, `Traefik ForwardAuth`, and `Envoy ext_authz`.
    DirectProxyCopy,
}

fn detect_forward_auth_dialect(query: Option<&str>) -> Result<ForwardAuthDialect, &'static str> {
    let mut selected: Option<ForwardAuthDialect> = None;
    if let Some(raw_query) = query {
        for pair in raw_query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let candidate = match pair {
                "mode=redirect" | "dialect=caddy" | "dialect=traefik" | "dialect=envoy" => {
                    Some(ForwardAuthDialect::DirectProxyCopy)
                }
                "mode=subrequest" | "mode=nginx" | "dialect=nginx" => {
                    Some(ForwardAuthDialect::SubrequestStatus)
                }
                _ => None,
            };
            if let Some(next_dialect) = candidate {
                if let Some(prev) = selected
                    && prev != next_dialect
                {
                    return Err("conflicting_forward_auth_dialect");
                }
                selected = Some(next_dialect);
            }
        }
    }
    Ok(selected.unwrap_or(ForwardAuthDialect::SubrequestStatus))
}

fn extract_single_header_str<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, &'static str> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err("duplicate_forward_auth_headers");
    }
    let first_str = first
        .to_str()
        .map_err(|_| "malformed_forward_auth_header")?
        .trim();
    if first_str.is_empty() {
        return Err("empty_forward_auth_header");
    }
    Ok(Some(first_str))
}

fn resolve_authoritative_forward_auth_target(
    headers: &HeaderMap,
    dialect: ForwardAuthDialect,
) -> Result<(&str, Method), &'static str> {
    let (uri_header, method_header) = match dialect {
        ForwardAuthDialect::SubrequestStatus => ("x-original-uri", "x-original-method"),
        ForwardAuthDialect::DirectProxyCopy => ("x-forwarded-uri", "x-forwarded-method"),
    };
    let raw_uri =
        extract_single_header_str(headers, uri_header)?.ok_or("missing_forward_auth_uri")?;
    if raw_uri.bytes().any(|b| b.is_ascii_control()) {
        return Err("malformed_forward_auth_uri");
    }
    let raw_method =
        extract_single_header_str(headers, method_header)?.ok_or("missing_forward_auth_method")?;
    let method =
        Method::from_bytes(raw_method.as_bytes()).map_err(|_| "malformed_forward_auth_method")?;
    Ok((raw_uri, method))
}

fn normalize_forward_auth_target(raw_uri: &str) -> Result<std::borrow::Cow<'_, str>, &'static str> {
    use std::borrow::Cow;

    let trimmed = raw_uri.trim();
    if trimmed.is_empty()
        || trimmed.contains('#')
        || trimmed
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("malformed_forward_auth_uri");
    }
    if trimmed == "*" {
        return Ok(Cow::Borrowed("/"));
    }
    let parsed: http::Uri = trimmed.parse().map_err(|_| "malformed_forward_auth_uri")?;
    if let Some(scheme) = parsed.scheme_str() {
        if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            || parsed.authority().is_none()
        {
            return Err("malformed_forward_auth_uri");
        }
        let path = if parsed.path().is_empty() {
            "/"
        } else {
            parsed.path()
        };
        return Ok(match parsed.query() {
            Some(query) => Cow::Owned(format!("{path}?{query}")),
            None => Cow::Owned(path.to_owned()),
        });
    }
    if parsed.authority().is_some() || !trimmed.starts_with('/') {
        return Err("malformed_forward_auth_uri");
    }
    Ok(Cow::Borrowed(trimmed))
}

/// Evaluates `Nginx auth_request`, `Caddy forward_auth`, and `Traefik ForwardAuth` subrequests.
async fn handle_forward_auth(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    headers: &HeaderMap,
    uri: &http::Uri,
) -> Response<ProxyBody> {
    let Ok(dialect) = detect_forward_auth_dialect(uri.query()) else {
        return json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"silkgate_invalid_forward_auth_metadata"}"#,
        );
    };
    let Ok((raw_original_uri, original_method)) =
        resolve_authoritative_forward_auth_target(headers, dialect)
    else {
        return json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"silkgate_invalid_forward_auth_metadata"}"#,
        );
    };
    let Ok(original_uri) = normalize_forward_auth_target(raw_original_uri) else {
        return json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"silkgate_invalid_forward_auth_metadata"}"#,
        );
    };
    let (original_path, original_query) = match original_uri.split_once('?') {
        Some((path_part, query_part)) => (path_part, Some(query_part)),
        None => (&*original_uri, None),
    };

    let is_navigation = is_browser_html_navigation(&original_method, headers);
    let raw_host = resolve_effective_request_host(headers, uri, security.via_trusted_proxy, config);
    let normalized_host = raw_host.and_then(crate::core::route_policy::normalize_request_host);

    let decision = evaluate_gate_policy(
        runtime,
        config,
        GateEvalInput {
            client_ip: security.client_ip,
            subnet: security.subnet,
            proto_hash: security.proto_hash,
            request_host: normalized_host.as_deref(),
            method: &original_method,
            path: original_path,
            query: original_query,
            headers,
            is_navigation,
        },
    )
    .await;

    match decision {
        GateDecision::Forward(forward) => {
            build_forward_auth_ok_response(runtime, config, security, headers, uri, &forward)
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
        GateDecision::Challenge { .. } => {
            if is_navigation {
                let safe_return_to = sanitize_return_to(&original_uri);
                let relative_challenge_url =
                    format!("/__silkgate/challenge?return_to={safe_return_to}");
                if dialect == ForwardAuthDialect::DirectProxyCopy {
                    // Traefik's Go `ForwardAuth` resolves relative `Location` headers against the internal
                    // auth service URL (`http://silkgate:8080`). Qualify with the trusted `X-Forwarded-Host`
                    // when arriving via a trusted proxy, while falling back to relative on untrusted peers
                    // to prevent open-redirect host injection.
                    let location_target = resolve_trusted_forwarded_origin(
                        headers,
                        security.via_trusted_proxy,
                        security.is_https,
                        config,
                    )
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
                    ForwardAuthDialect::DirectProxyCopy => {
                        api_verification_required_response(false)
                    }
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
    }
}

fn build_forward_auth_ok_response(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    headers: &HeaderMap,
    uri: &http::Uri,
    forward: &super::gate_eval::ForwardDecision,
) -> Response<ProxyBody> {
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::new()))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())));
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
        let request_host =
            resolve_effective_request_host(headers, uri, security.via_trusted_proxy, config);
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

fn resolve_trusted_forwarded_origin(
    headers: &HeaderMap,
    via_trusted_proxy: bool,
    is_https: bool,
    config: &SilkGateConfig,
) -> Option<String> {
    if !via_trusted_proxy {
        return None;
    }
    let primary_host = header_str(headers, "x-forwarded-host")
        .and_then(|raw| raw.rsplit(',').map(str::trim).find(|s| !s.is_empty()))
        .or_else(|| resolve_rfc7239_forwarded(headers, config).host)?;
    if primary_host.is_empty()
        || primary_host.len() > 255
        || primary_host.contains('@')
        || primary_host.chars().any(char::is_whitespace)
    {
        return None;
    }
    let authority = Authority::from_str(primary_host).ok()?;
    let scheme = if is_https { "https" } else { "http" };
    Some(format!("{scheme}://{authority}"))
}

fn handle_sdk_init_get(
    runtime: &ProxyRuntime,
    config: &SilkGateConfig,
    security: RequestSecurityContext,
    headers: &HeaderMap,
) -> Response<ProxyBody> {
    let now_unix = unix_now_secs();
    let verdict = select_best_pass_cookie_verdict_from_headers(
        runtime,
        config,
        headers,
        security.proto_hash,
        now_unix,
    );
    let session_id = match verdict {
        CookieVerdict::Valid { session_id, .. }
        | CookieVerdict::SpaExpiredGrace { session_id, .. } => session_id,
        CookieVerdict::Invalid(_) => {
            return api_verification_required_response(false);
        }
    };
    let material = DynamicApiShield::mint_sdk_init_material(
        &runtime.master_secret,
        session_id,
        security.proto_hash,
        now_unix,
    );
    let body = serde_json::to_string(&material).unwrap_or_else(|_| String::from("{}"));
    json_response(StatusCode::OK, &body)
}
