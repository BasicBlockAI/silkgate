//! Fail-closed `ForwardAuth` (`/__silkgate/auth`) dialect, URI, method, and `Host` authority parser.

use std::borrow::Cow;
use std::str::FromStr;

use http::uri::Authority;
use http::{HeaderMap, Method, Uri, header};

use super::trusted_ip::resolve_rfc7239_forwarded;
use crate::config::SilkGateConfig;
use crate::core::route_policy::normalize_request_host;

/// Subrequest dialect negotiated on `GET /__silkgate/auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ForwardAuthDialect {
    /// Status-code subrequest dialect (`2xx` allow, `401`/`403` intercept; never `302` or `429`),
    /// used by `Nginx auth_request`, `Kubernetes Ingress-NGINX`, `OpenResty`, and `Apache`.
    SubrequestStatus,
    /// Direct response-copy dialect (`2xx` allow; non-`2xx` `302`/`403`/`429` copied to client),
    /// used by `Caddy forward_auth`, `Traefik ForwardAuth`, and `Envoy ext_authz`.
    DirectProxyCopy,
}

/// Validated `Host` authority extracted for a `ForwardAuth` subrequest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AuthoritativeForwardAuthHost<'a> {
    /// Canonical lowercase host without `:port` or trailing dot, used for route & cookie-domain policy.
    pub(super) normalized: Option<Cow<'a, str>>,
    /// Raw authority (preserving optional `:port`) when corroborated by a trusted proxy, used for `302 Location`.
    pub(super) raw_authority: Option<&'a str>,
}

pub(super) fn detect_forward_auth_dialect(
    query: Option<&str>,
) -> Result<ForwardAuthDialect, &'static str> {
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

pub(super) fn extract_single_header_str<'a>(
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

pub(super) fn resolve_authoritative_forward_auth_target(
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

pub(super) fn normalize_forward_auth_target(raw_uri: &str) -> Result<Cow<'_, str>, &'static str> {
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
    let parsed: Uri = trimmed.parse().map_err(|_| "malformed_forward_auth_uri")?;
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

#[derive(Debug)]
struct ParsedHostCandidates<'a> {
    raw_http_host: Option<&'a str>,
    norm_http_host: Option<Cow<'a, str>>,
    raw_original_host: Option<&'a str>,
    norm_original: Option<Cow<'a, str>>,
    raw_forwarded_hop: Option<&'a str>,
    norm_forwarded: Option<Cow<'a, str>>,
    raw_rfc7239_host: Option<&'a str>,
    norm_rfc7239: Option<Cow<'a, str>>,
}

fn parse_trusted_host_candidates<'a>(
    headers: &'a HeaderMap,
    raw_http_host: Option<&'a str>,
    norm_http_host: Option<Cow<'a, str>>,
    config: &SilkGateConfig,
) -> Result<ParsedHostCandidates<'a>, &'static str> {
    let raw_original_host = extract_single_header_str(headers, "x-original-host")?;
    let norm_original = match raw_original_host {
        Some(raw) => {
            if raw.contains(',') {
                return Err("malformed_forward_auth_host");
            }
            Some(normalize_request_host(raw).ok_or("malformed_forward_auth_host")?)
        }
        None => None,
    };

    let raw_forwarded_line = extract_single_header_str(headers, "x-forwarded-host")?;
    let raw_forwarded_hop = match raw_forwarded_line {
        Some(line) => {
            let rightmost = line
                .rsplit(',')
                .map(str::trim)
                .find(|entry| !entry.is_empty())
                .ok_or("empty_forward_auth_header")?;
            Some(rightmost)
        }
        None => None,
    };
    let norm_forwarded = match raw_forwarded_hop {
        Some(raw) => Some(normalize_request_host(raw).ok_or("malformed_forward_auth_host")?),
        None => None,
    };

    let raw_rfc7239_host = resolve_rfc7239_forwarded(headers, config).host;
    let norm_rfc7239 = match raw_rfc7239_host {
        Some(raw) => Some(normalize_request_host(raw).ok_or("malformed_forward_auth_host")?),
        None => None,
    };

    Ok(ParsedHostCandidates {
        raw_http_host,
        norm_http_host,
        raw_original_host,
        norm_original,
        raw_forwarded_hop,
        norm_forwarded,
        raw_rfc7239_host,
        norm_rfc7239,
    })
}

pub(super) fn resolve_authoritative_forward_auth_host<'a>(
    headers: &'a HeaderMap,
    uri: &'a Uri,
    dialect: ForwardAuthDialect,
    via_trusted_proxy: bool,
    config: &SilkGateConfig,
) -> Result<AuthoritativeForwardAuthHost<'a>, &'static str> {
    let raw_http_host = match extract_single_header_str(headers, header::HOST.as_str())? {
        Some(value) => Some(value),
        None => uri.authority().map(Authority::as_str),
    };
    let norm_http_host = match raw_http_host {
        Some(raw) => Some(normalize_request_host(raw).ok_or("malformed_forward_auth_host")?),
        None => None,
    };

    if !via_trusted_proxy {
        if config.has_host_scoped_routes() && norm_http_host.is_none() {
            return Err("missing_forward_auth_host");
        }
        return Ok(AuthoritativeForwardAuthHost {
            normalized: norm_http_host,
            raw_authority: None,
        });
    }

    let c = parse_trusted_host_candidates(headers, raw_http_host, norm_http_host, config)?;
    let (normalized, raw_authority) = match dialect {
        ForwardAuthDialect::SubrequestStatus => {
            if let Some(orig) = c.norm_original {
                if c.norm_forwarded.as_ref().is_some_and(|xfh| *xfh != orig)
                    || c.norm_rfc7239.as_ref().is_some_and(|rfc| *rfc != orig)
                {
                    return Err("conflicting_forward_auth_host");
                }
                (Some(orig), c.raw_original_host)
            } else if let Some(xfh) = c.norm_forwarded {
                if c.norm_http_host.as_ref() != Some(&xfh)
                    || c.norm_rfc7239.as_ref().is_some_and(|rfc| *rfc != xfh)
                {
                    return Err("conflicting_forward_auth_host");
                }
                (Some(xfh), c.raw_forwarded_hop)
            } else {
                if c.norm_rfc7239
                    .as_ref()
                    .is_some_and(|rfc| c.norm_http_host.as_ref() != Some(rfc))
                {
                    return Err("conflicting_forward_auth_host");
                }
                (c.norm_http_host, c.raw_http_host)
            }
        }
        ForwardAuthDialect::DirectProxyCopy => {
            if let (Some(orig), Some(xfh)) = (&c.norm_original, &c.norm_forwarded)
                && orig != xfh
            {
                return Err("conflicting_forward_auth_host");
            }
            if let (Some(rfc), Some(xfh)) = (&c.norm_rfc7239, &c.norm_forwarded)
                && rfc != xfh
            {
                return Err("conflicting_forward_auth_host");
            }
            let forwarded_norm = c.norm_forwarded.or(c.norm_rfc7239);
            let forwarded_raw = c.raw_forwarded_hop.or(c.raw_rfc7239_host);
            if config.has_host_scoped_routes() && forwarded_norm.is_none() {
                return Err("missing_forward_auth_host");
            }
            (forwarded_norm.or(c.norm_http_host), forwarded_raw)
        }
    };

    if config.has_host_scoped_routes() && normalized.is_none() {
        return Err("missing_forward_auth_host");
    }

    Ok(AuthoritativeForwardAuthHost {
        normalized,
        raw_authority,
    })
}

pub(super) fn format_trusted_forwarded_origin(
    trusted_raw_authority: Option<&str>,
    is_https: bool,
) -> Option<String> {
    let primary_host = trusted_raw_authority?.trim();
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

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, header};

    use super::*;
    use crate::config::{RouteGateLevel, RouteRule, SilkGateConfig};

    fn multi_domain_cfg() -> SilkGateConfig {
        let mut cfg = SilkGateConfig::default_local();
        cfg.routes = vec![
            RouteRule::new("/api/*", RouteGateLevel::Checkbox).with_host("bank.example.com"),
            RouteRule::new("/*", RouteGateLevel::Silent),
        ];
        cfg
    }

    #[test]
    fn subrequest_dialect_rejects_unbound_spoofed_xfh_and_rfc7239_when_disagreeing_with_host() {
        let cfg = multi_domain_cfg();
        let uri: Uri = "/__silkgate/auth".parse().unwrap_or_default();

        // 1. Minimal Nginx `auth_request` without `X-Original-Host` where Nginx sent `Host: bank.example.com`
        //    (or `Host: silkgate_backend`) while attacker smuggled `X-Forwarded-Host: public.example.com`:
        let mut spoofed_xfh = HeaderMap::new();
        spoofed_xfh.insert(header::HOST, HeaderValue::from_static("bank.example.com"));
        spoofed_xfh.insert(
            "x-forwarded-host",
            HeaderValue::from_static("public.example.com"),
        );
        assert_eq!(
            resolve_authoritative_forward_auth_host(
                &spoofed_xfh,
                &uri,
                ForwardAuthDialect::SubrequestStatus,
                true,
                &cfg,
            ),
            Err("conflicting_forward_auth_host")
        );

        // 2. Attacker smuggles `Forwarded: host=public.example.com` alongside `Host: bank.example.com`:
        let mut spoofed_rfc = HeaderMap::new();
        spoofed_rfc.insert(header::HOST, HeaderValue::from_static("bank.example.com"));
        spoofed_rfc.insert(
            "forwarded",
            HeaderValue::from_static("for=198.51.100.2;host=public.example.com;proto=https"),
        );
        assert_eq!(
            resolve_authoritative_forward_auth_host(
                &spoofed_rfc,
                &uri,
                ForwardAuthDialect::SubrequestStatus,
                true,
                &cfg,
            ),
            Err("conflicting_forward_auth_host")
        );

        // 3. `X-Original-Host` disagrees with `X-Forwarded-Host` -> fails closed:
        let mut mismatch_orig = HeaderMap::new();
        mismatch_orig.insert(
            "x-original-host",
            HeaderValue::from_static("bank.example.com"),
        );
        mismatch_orig.insert(
            "x-forwarded-host",
            HeaderValue::from_static("public.example.com"),
        );
        assert_eq!(
            resolve_authoritative_forward_auth_host(
                &mismatch_orig,
                &uri,
                ForwardAuthDialect::SubrequestStatus,
                true,
                &cfg,
            ),
            Err("conflicting_forward_auth_host")
        );

        // 4. Legitimate `silkgate init --nginx` / `silkgate-nginx` (`X-Original-Host` + `X-Forwarded-Host` + `Host` match, even with `:8443` port):
        let mut valid_nginx = HeaderMap::new();
        valid_nginx.insert(
            "x-original-host",
            HeaderValue::from_static("bank.example.com"),
        );
        valid_nginx.insert(
            "x-forwarded-host",
            HeaderValue::from_static("BANK.example.com:8443"),
        );
        valid_nginx.insert(
            header::HOST,
            HeaderValue::from_static("bank.example.com:8443"),
        );
        let resolved = resolve_authoritative_forward_auth_host(
            &valid_nginx,
            &uri,
            ForwardAuthDialect::SubrequestStatus,
            true,
            &cfg,
        );
        assert_eq!(
            resolved.as_ref().ok().and_then(|h| h.normalized.as_deref()),
            Some("bank.example.com")
        );
    }

    #[test]
    fn direct_proxy_copy_dialect_requires_forwarded_host_when_host_routes_exist_and_handles_cdn_hops()
     {
        let cfg = multi_domain_cfg();
        let uri: Uri = "/__silkgate/auth?dialect=caddy".parse().unwrap_or_default();

        // 1. Missing `X-Forwarded-Host` MUST NOT fall back to internal `Host: 127.0.0.1:8080` when host-scoped routes exist:
        let mut internal_only = HeaderMap::new();
        internal_only.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        assert_eq!(
            resolve_authoritative_forward_auth_host(
                &internal_only,
                &uri,
                ForwardAuthDialect::DirectProxyCopy,
                true,
                &cfg,
            ),
            Err("missing_forward_auth_host")
        );

        // 2. Multi-hop `X-Forwarded-Host: attacker.evil.test, bank.example.com:8443` selects rightmost trusted hop:
        let mut cdn_hop = HeaderMap::new();
        cdn_hop.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        cdn_hop.insert(
            "x-forwarded-host",
            HeaderValue::from_static("attacker.evil.test, Bank.Example.com:8443"),
        );
        let ok = resolve_authoritative_forward_auth_host(
            &cdn_hop,
            &uri,
            ForwardAuthDialect::DirectProxyCopy,
            true,
            &cfg,
        );
        assert_eq!(
            ok.as_ref().ok().and_then(|h| h.normalized.as_deref()),
            Some("bank.example.com")
        );
        assert_eq!(
            format_trusted_forwarded_origin(ok.as_ref().ok().and_then(|h| h.raw_authority), true,)
                .as_deref(),
            Some("https://Bank.Example.com:8443")
        );

        // 3. Duplicate `X-Forwarded-Host` headers or malformed host fail closed:
        let mut dup = HeaderMap::new();
        dup.append(
            "x-forwarded-host",
            HeaderValue::from_static("a.example.com"),
        );
        dup.append(
            "x-forwarded-host",
            HeaderValue::from_static("b.example.com"),
        );
        assert_eq!(
            resolve_authoritative_forward_auth_host(
                &dup,
                &uri,
                ForwardAuthDialect::DirectProxyCopy,
                true,
                &cfg,
            ),
            Err("duplicate_forward_auth_headers")
        );

        let mut malformed = HeaderMap::new();
        malformed.insert(
            "x-forwarded-host",
            HeaderValue::from_static("evil@bank.example.com"),
        );
        assert_eq!(
            resolve_authoritative_forward_auth_host(
                &malformed,
                &uri,
                ForwardAuthDialect::DirectProxyCopy,
                true,
                &cfg,
            ),
            Err("malformed_forward_auth_host")
        );

        // 4. Untrusted direct peer ignores spoofed `X-Forwarded-Host` and leaves `raw_authority = None`:
        let mut untrusted = HeaderMap::new();
        untrusted.insert(header::HOST, HeaderValue::from_static("bank.example.com"));
        untrusted.insert(
            "x-forwarded-host",
            HeaderValue::from_static("evil.example.com"),
        );
        let res_untrusted = resolve_authoritative_forward_auth_host(
            &untrusted,
            &uri,
            ForwardAuthDialect::DirectProxyCopy,
            false,
            &cfg,
        );
        assert_eq!(
            res_untrusted
                .as_ref()
                .ok()
                .and_then(|h| h.normalized.as_deref()),
            Some("bank.example.com")
        );
        assert_eq!(
            res_untrusted.as_ref().ok().and_then(|h| h.raw_authority),
            None
        );
    }
}
