//! OWASP-compliant sibling-origin CORS collaboration for cross-subdomain `X-Silkgate-Sig` requests.
//!
//! Ensures browsers calling `api.example.com` from `www.example.com` pass W3C Fetch CORS preflights
//! and can read `x-silkgate-sig-error` / `retry-after` on gateway responses without widening the
//! upstream application's `Access-Control-Allow-Origin` policy to untrusted third-party origins.

use http::{HeaderMap, HeaderValue, Uri, header};

use super::handlers::header_str;
use crate::config::SilkGateConfig;
use crate::core::route_policy::normalize_request_host;

const SIG_HEADER_LOWER: &str = "x-silkgate-sig";
const GATEWAY_EXPOSED_HEADERS: &[&str] = &[
    "x-silkgate-sig-error",
    "x-silkgate-mitigated",
    "retry-after",
];

/// Validates the incoming `Origin` header and returns its exact wire string strictly when it is a
/// cross-origin HTTP(S) caller belonging to the same configured signing trust scope as `target_host`.
///
/// Rejects `https -> http` scheme downgrades and never authorizes unrelated domains.
#[must_use]
pub(crate) fn resolve_authorized_sibling_cors_origin<'a>(
    config: &SilkGateConfig,
    headers: &'a HeaderMap,
    normalized_target_host: Option<&str>,
    target_is_https: bool,
) -> Option<&'a str> {
    let target_host = normalized_target_host?.trim();
    if target_host.is_empty() {
        return None;
    }
    let raw_origin = header_str(headers, header::ORIGIN.as_str())?.trim();
    if raw_origin.is_empty() || raw_origin.eq_ignore_ascii_case("null") || raw_origin.len() > 256 {
        return None;
    }
    let parsed: Uri = raw_origin.parse().ok()?;
    let scheme = parsed.scheme_str()?;
    let is_origin_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return None;
    };
    if target_is_https && !is_origin_https {
        return None;
    }
    if parsed
        .path_and_query()
        .is_some_and(|pq| pq.as_str() != "/" && !pq.as_str().is_empty())
    {
        return None;
    }
    let authority = parsed.authority()?.as_str();
    if authority.contains('@') {
        return None;
    }
    let origin_host = normalize_request_host(authority)?;
    config
        .are_hosts_in_same_signing_scope(&origin_host, target_host)
        .then_some(raw_origin)
}

/// Removes `x-silkgate-sig` from an outbound W3C CORS preflight's `Access-Control-Request-Headers`
/// so strict upstream frameworks (`FastAPI`, `Spring`, `Go rs/cors`) evaluate only application
/// headers without rejecting `SilkGate`'s gateway-consumed signature header.
pub(crate) fn strip_sig_from_preflight_request(headers: &mut HeaderMap) -> bool {
    let Some(existing) = header_str(headers, header::ACCESS_CONTROL_REQUEST_HEADERS.as_str())
    else {
        return false;
    };
    let mut kept = Vec::new();
    let mut stripped_any = false;
    for item in existing.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case(SIG_HEADER_LOWER) {
            stripped_any = true;
        } else {
            kept.push(trimmed);
        }
    }
    if !stripped_any {
        return false;
    }
    if kept.is_empty() {
        headers.remove(header::ACCESS_CONTROL_REQUEST_HEADERS);
    } else if let Ok(updated) = HeaderValue::from_str(&kept.join(", ")) {
        headers.insert(header::ACCESS_CONTROL_REQUEST_HEADERS, updated);
    }
    true
}

/// Computes the outbound `Access-Control-Request-Headers` value for `ForwardAuth` / `silkgate-nginx`
/// upstream forwarding, stripping `x-silkgate-sig` when `strip_sig` is `true` while preserving all
/// application headers verbatim on non-sibling requests.
#[must_use]
pub(crate) fn compute_cleaned_preflight_acrh(
    headers: &HeaderMap,
    strip_sig: bool,
) -> Option<String> {
    let existing = header_str(headers, header::ACCESS_CONTROL_REQUEST_HEADERS.as_str())?;
    if !strip_sig {
        return Some(existing.to_owned());
    }
    let kept: Vec<&str> = existing
        .split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && !tok.eq_ignore_ascii_case(SIG_HEADER_LOWER))
        .collect();
    Some(kept.join(", "))
}

/// Appends `x-silkgate-sig` (on preflights) and `SilkGate` retry/mitigation expose headers onto an
/// upstream response **strictly when** the upstream origin itself approved `authorized_origin`.
pub(crate) fn augment_upstream_cors_response(
    response_headers: &mut HeaderMap,
    authorized_origin: &str,
    is_options_preflight: bool,
) {
    let Some(allow_origin) = header_str(
        response_headers,
        header::ACCESS_CONTROL_ALLOW_ORIGIN.as_str(),
    )
    .map(str::trim) else {
        return;
    };
    let is_wildcard_origin = allow_origin == "*";
    if !is_wildcard_origin && !allow_origin.eq_ignore_ascii_case(authorized_origin) {
        return;
    }
    let allow_credentials = header_str(
        response_headers,
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS.as_str(),
    )
    .is_some_and(|val| val.trim().eq_ignore_ascii_case("true"));

    if is_options_preflight {
        ensure_cors_token_present(
            response_headers,
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            SIG_HEADER_LOWER,
            allow_credentials,
        );
    } else {
        for &exposed in GATEWAY_EXPOSED_HEADERS {
            ensure_cors_token_present(
                response_headers,
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                exposed,
                allow_credentials,
            );
        }
    }

    if !is_wildcard_origin {
        ensure_vary_origin(response_headers);
    }
}

/// Attaches sibling-origin CORS headers onto `SilkGate`'s own `/__silkgate/*` control endpoints and
/// gateway-generated `403` / `429` JSON responses so cross-subdomain `sdk.js` hourly key refresh
/// and structured error handling succeed in browsers.
pub(crate) fn stamp_gateway_sibling_cors_headers(
    response_headers: &mut HeaderMap,
    authorized_origin: &str,
    is_options_preflight: bool,
) {
    let Ok(origin_header) = HeaderValue::from_str(authorized_origin) else {
        return;
    };
    response_headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_header);
    response_headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    if is_options_preflight {
        response_headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        response_headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type, authorization, x-silkgate-sig"),
        );
        response_headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
    } else {
        response_headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("x-silkgate-sig-error, x-silkgate-mitigated, retry-after"),
        );
    }
    ensure_vary_origin(response_headers);
}

fn ensure_cors_token_present(
    headers: &mut HeaderMap,
    header_name: header::HeaderName,
    required_token: &str,
    allow_credentials: bool,
) {
    let existing_values: Vec<String> = headers
        .get_all(&header_name)
        .iter()
        .filter_map(|header_value| header_value.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    if existing_values.is_empty() {
        if let Ok(header_value) = HeaderValue::from_str(required_token) {
            headers.insert(header_name, header_value);
        }
        return;
    }

    let mut tokens: Vec<&str> = existing_values
        .iter()
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .collect();

    if tokens
        .iter()
        .any(|tok| tok.eq_ignore_ascii_case(required_token))
    {
        return;
    }
    if !allow_credentials && tokens.contains(&"*") {
        // W3C Fetch permits `*` as a wildcard on non-credentialed requests without extra tokens.
        return;
    }
    // Preserve any existing `*` alongside explicit `required_token` so non-credentialed callers
    // keeping wildcard headers continue working while credentialed callers match the explicit token.
    tokens.push(required_token);
    if let Ok(merged) = HeaderValue::from_str(&tokens.join(", ")) {
        headers.insert(header_name, merged);
    }
}

fn ensure_vary_origin(headers: &mut HeaderMap) {
    let already_varies = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|header_value| header_value.to_str().ok())
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .any(|tok| tok == "*" || tok.eq_ignore_ascii_case("origin"));
    if already_varies {
        return;
    }
    let merged = match header_str(headers, header::VARY.as_str()).map(str::trim) {
        Some(existing) if !existing.is_empty() => format!("{existing}, Origin"),
        _ => String::from("Origin"),
    };
    if let Ok(header_value) = HeaderValue::from_str(&merged) {
        headers.insert(header::VARY, header_value);
    }
}
