//! Shared outbound `Hyper 1.x + Rustls` client, DNS-rebind-safe resolver, SSRF-safe redirect
//! resolver, and atomic file writer used by `.mmdb` updates and background crawler CIDR feed sync.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::Uri;
use http_body_util::Full;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use tower_service::Service;

use crate::config::atomic_fs::{AtomicFileMode, write_atomic_with_mode};
use crate::core::bot_feeds::is_safe_remote_public_ip;

/// DNS resolver blocking domain-name rebinding onto loopback, RFC 1918, CGNAT, or IMDS IP addresses
/// before `HttpConnector` opens a socket (eliminating check-then-connect TOCTOU races).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SsrfSafeDnsResolver;

impl Service<Name> for SsrfSafeDnsResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if resolved.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "DNS resolution returned zero addresses",
                ));
            }
            if !host.eq_ignore_ascii_case("localhost")
                && resolved
                    .iter()
                    .any(|addr| !is_safe_remote_public_ip(addr.ip()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked DNS resolution targeting non-public IP address",
                ));
            }
            Ok(resolved.into_iter())
        })
    }
}

/// Pooled `Hyper 1.x` client supporting HTTPS (`Rustls` native roots) and explicit loopback mirrors.
pub(crate) type HttpsClient =
    Client<HttpsConnector<HttpConnector<SsrfSafeDnsResolver>>, Full<Bytes>>;

/// Builds a shared `Hyper 1.x + Rustls` client honoring OS trust roots and blocking private-IP DNS rebinding.
#[must_use]
pub(crate) fn build_https_client() -> HttpsClient {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut connector = HttpConnector::new_with_resolver(SsrfSafeDnsResolver);
    connector.enforce_http(false);
    connector.set_nodelay(true);

    let https = HttpsConnectorBuilder::new()
        .with_native_roots()
        .unwrap_or_else(|_| {
            HttpsConnectorBuilder::new().with_tls_config(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            )
        })
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(connector);

    Client::builder(TokioExecutor::new()).build(https)
}

/// Resolves an HTTP `30x` `Location` header against `base` according to RFC 3986 §5.2.
pub(crate) fn resolve_redirect_url(base: &Uri, location: &str) -> Result<String, String> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(String::from("empty or malformed redirect Location header"));
    }
    let base_scheme = base.scheme_str().unwrap_or("https");
    let base_authority = base
        .authority()
        .map(http::uri::Authority::as_str)
        .ok_or_else(|| {
            format!("cannot resolve relative redirect `{location}` without base authority")
        })?;
    let base_path = if base.path().is_empty() {
        "/"
    } else {
        base.path()
    };
    let base_query = base.query();

    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    if without_fragment.is_empty() {
        return Ok(format_resolved_http_uri(
            base_scheme,
            base_authority,
            &remove_rfc3986_dot_segments(base_path),
            base_query,
        ));
    }

    let (before_query, ref_query) = match without_fragment.split_once('?') {
        Some((path_part, query_part)) => (path_part, Some(query_part)),
        None => (without_fragment, None),
    };

    if let Some((ref_scheme, after_scheme)) = split_rfc3986_scheme(before_query) {
        let after_slashes = after_scheme
            .strip_prefix("//")
            .ok_or_else(|| format!("redirect URI `{location}` missing authority"))?;
        let (ref_authority, ref_path) = split_authority_and_path(after_slashes)?;
        let normalized_path = if ref_path.is_empty() {
            String::from("/")
        } else {
            remove_rfc3986_dot_segments(ref_path)
        };
        return Ok(format_resolved_http_uri(
            &ref_scheme.to_ascii_lowercase(),
            ref_authority,
            &normalized_path,
            ref_query,
        ));
    }

    if let Some(after_slashes) = before_query.strip_prefix("//") {
        let (ref_authority, ref_path) = split_authority_and_path(after_slashes)?;
        let normalized_path = if ref_path.is_empty() {
            String::from("/")
        } else {
            remove_rfc3986_dot_segments(ref_path)
        };
        return Ok(format_resolved_http_uri(
            base_scheme,
            ref_authority,
            &normalized_path,
            ref_query,
        ));
    }

    let (target_path, target_query) = if before_query.is_empty() {
        (
            remove_rfc3986_dot_segments(base_path),
            ref_query.or(base_query),
        )
    } else if before_query.starts_with('/') {
        (remove_rfc3986_dot_segments(before_query), ref_query)
    } else {
        let merged = merge_rfc3986_relative_path(base_path, before_query);
        (remove_rfc3986_dot_segments(&merged), ref_query)
    };

    Ok(format_resolved_http_uri(
        base_scheme,
        base_authority,
        &target_path,
        target_query,
    ))
}

fn split_rfc3986_scheme(input: &str) -> Option<(&str, &str)> {
    let colon_idx = input.find(':')?;
    if input.get(..colon_idx).is_some_and(|s| s.contains('/')) {
        return None;
    }
    let scheme = input.get(..colon_idx)?;
    let mut bytes = scheme.bytes();
    if !bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
    {
        return None;
    }
    if !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
        return None;
    }
    Some((scheme, input.get(colon_idx.saturating_add(1)..)?.trim()))
}

fn split_authority_and_path(after_slashes: &str) -> Result<(&str, &str), String> {
    let (authority, path) = match after_slashes.find('/') {
        Some(idx) => (
            after_slashes.get(..idx).unwrap_or(""),
            after_slashes.get(idx..).unwrap_or("/"),
        ),
        None => (after_slashes, ""),
    };
    if authority.is_empty() {
        return Err(String::from("redirect URI has empty authority"));
    }
    Ok((authority, path))
}

fn merge_rfc3986_relative_path(base_path: &str, relative_path: &str) -> String {
    match base_path.rfind('/') {
        Some(last_slash) => format!(
            "{}{relative_path}",
            base_path.get(..=last_slash).unwrap_or("/")
        ),
        None => format!("/{relative_path}"),
    }
}

/// Verbatim RFC 3986 §5.2.4 `remove_dot_segments` preserving intentional empty segments (`c//d`).
fn remove_rfc3986_dot_segments(raw_path: &str) -> String {
    let mut input = raw_path.to_owned();
    let mut output = String::with_capacity(raw_path.len() + 1);

    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest.to_owned();
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = format!("/{rest}");
        } else if input == "/." {
            input = String::from("/");
        } else if let Some(rest) = input.strip_prefix("/../") {
            pop_last_rfc3986_segment(&mut output);
            input = format!("/{rest}");
        } else if input == "/.." {
            pop_last_rfc3986_segment(&mut output);
            input = String::from("/");
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let split_at = if let Some(after_lead) = input.strip_prefix('/') {
                after_lead
                    .find('/')
                    .map_or(input.len(), |idx| idx.saturating_add(1))
            } else {
                input.find('/').unwrap_or(input.len())
            };
            output.push_str(input.get(..split_at).unwrap_or(""));
            input = input.get(split_at..).unwrap_or("").to_owned();
        }
    }

    if output.is_empty() {
        String::from("/")
    } else {
        output
    }
}

fn pop_last_rfc3986_segment(output: &mut String) {
    if let Some(last_slash) = output.rfind('/') {
        output.truncate(last_slash);
    } else {
        output.clear();
    }
}

fn format_resolved_http_uri(
    scheme: &str,
    authority: &str,
    path: &str,
    query: Option<&str>,
) -> String {
    let normalized_path = if path.starts_with('/') {
        path
    } else {
        return match query {
            Some(q) => format!("{scheme}://{authority}/{path}?{q}"),
            None => format!("{scheme}://{authority}/{path}"),
        };
    };
    match query {
        Some(q) => format!("{scheme}://{authority}{normalized_path}?{q}"),
        None => format!("{scheme}://{authority}{normalized_path}"),
    }
}

/// Atomically writes `payload` into `destination` via a crash-safe unique sibling temporary file.
pub(crate) fn atomic_write_bytes(
    destination: &Path,
    _extension_prefix: &str,
    payload: &[u8],
) -> Result<(), String> {
    write_atomic_with_mode(destination, payload, AtomicFileMode::PublicData).map_err(|err| {
        format!(
            "failed atomically writing `{}`: {err}",
            destination.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::str::FromStr;

    use hyper_util::client::legacy::connect::dns::Name;
    use tower_service::Service;

    use super::SsrfSafeDnsResolver;
    use crate::core::bot_feeds::is_safe_remote_public_ip;

    #[tokio::test]
    async fn ssrf_safe_dns_blocks_non_public_ip_families_and_rebinding() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.5",
            "100.64.0.1",
            "169.254.169.254",
            "172.18.0.1",
            "192.168.1.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fc00::1",
            "fe80::1",
        ] {
            let parsed = IpAddr::from_str(blocked);
            assert!(parsed.is_ok());
            if let Ok(ip) = parsed {
                assert!(!is_safe_remote_public_ip(ip), "expected {blocked} blocked");
            }
        }
        for allowed in [
            "1.1.1.1",
            "20.42.10.177",
            "::ffff:20.42.10.177",
            "2606:4700::1111",
        ] {
            let parsed = IpAddr::from_str(allowed);
            assert!(parsed.is_ok());
            if let Ok(ip) = parsed {
                assert!(is_safe_remote_public_ip(ip), "expected {allowed} allowed");
            }
        }

        let mut resolver = SsrfSafeDnsResolver;
        if let Ok(explicit_local) = Name::from_str("localhost") {
            assert!(resolver.call(explicit_local).await.is_ok());
        }
        // Any non-`localhost` alias resolving in `/etc/hosts` to `127.0.0.1` or `::1` MUST fail closed:
        for rebind_alias in ["ip6-localhost", "ip6-loopback"] {
            if tokio::net::lookup_host((rebind_alias, 443)).await.is_ok()
                && let Ok(alias_name) = Name::from_str(rebind_alias)
            {
                let res = resolver.call(alias_name).await;
                assert!(res.is_err(), "expected {rebind_alias} DNS rebind blocked");
            }
        }
    }
}
