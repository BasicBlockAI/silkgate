//! Trusted reverse-proxy boundary enforcement and spoof-resistant client IP/scheme resolution.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use http::HeaderMap;

use crate::config::SilkGateConfig;
use crate::core::diagnostics::{UntrustedPeerObservation, is_private_or_internal_proxy_ip};

use super::bot_feeds::BotFeedManager;
pub(crate) use super::rfc7239::resolve_rfc7239_forwarded;
use super::rfc7239::{
    canonical_ip, is_cloudflare_proxy_with_feeds, is_corroborated_in_trusted_rfc7239_suffix,
    is_external_trusted_proxy_with_feeds, is_trusted_or_cloudflare_with_feeds,
    is_trusted_proxy_with_feeds, parse_rfc7239_for_ip, resolve_rfc7239_forwarded_with_feeds,
    resolve_rightmost_non_loopback_rfc7239_hop,
};

/// Transport peer metadata observed on the accepted socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTransport {
    /// Direct or proxied TCP connection with peer socket address and native `Rustls` flag.
    Tcp {
        /// Physical peer socket address from `TcpListener::accept`.
        peer_addr: SocketAddr,
        /// `true` when this connection terminated TLS directly inside `SilkGate`.
        terminated_tls: bool,
    },
    /// Local Unix domain socket connection (`#[cfg(unix)]`, inherently local trusted proxy).
    UnixSocket,
}

/// Governs which protocol fingerprint tier [`super::fingerprint::extract_protocol_fingerprint`] may bind to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsFingerprintSource {
    /// End client connected directly (or directly to loopback without forwarding headers): allow Tier-1 native `Rustls` (or Tier-2/3).
    DirectOrProxyPassthrough,
    /// Trusted proxy forwarded an outer client over HTTPS/HTTP: skip Tier-1 back-to-origin `Rustls`, allow Tier-2 `X-Silkgate-TLS-*` or Tier-3.
    ProxyPassthroughOrHttp,
    /// Upstream TLS terminator faced an intermediate trusted CDN/proxy hop (`X-Silkgate-TLS-Peer` in verified trusted chain): use Tier-3 HTTP traits only.
    HttpTraitsOnly,
}

/// Resolved client network identity after enforcing `server.trusted_proxies`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedClient {
    /// True client IP address used for `FCrDNS`, subnet roaming, and rate limits.
    pub client_ip: IpAddr,
    /// `true` when external client connection uses HTTPS (enables `Secure` cookie flag).
    pub is_https: bool,
    /// `true` when physical peer matched `server.trusted_proxies` (or loopback / Unix socket).
    pub via_trusted_proxy: bool,
    /// `true` when request arrived via a trusted HTTP proxy that omitted `X-Forwarded-Proto`.
    pub missing_forwarded_proto: bool,
    /// Protocol fingerprint tier eligibility after accounting for intermediate trusted CDN/proxy hops.
    pub tls_source: TlsFingerprintSource,
    /// Optional passive diagnostic observation when forwarding headers arrived from an untrusted peer.
    pub untrusted_peer_observation: Option<UntrustedPeerObservation>,
}

/// Resolves true client IP and HTTPS scheme while strictly rejecting `X-Forwarded-For` and `RFC 7239 Forwarded` spoofing.
///
/// Forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Forwarded-Proto`) are inspected **only**
/// when the physical peer socket is a Unix domain socket, loopback, or within `server.trusted_proxies`.
#[must_use]
pub fn resolve_client_identity(
    transport: PeerTransport,
    headers: &HeaderMap,
    config: &SilkGateConfig,
) -> ResolvedClient {
    resolve_client_identity_with_feeds(transport, headers, config, None)
}

/// Resolves true client IP and HTTPS scheme using both `config` and optional live-synced CDN feeds.
#[must_use]
pub fn resolve_client_identity_with_feeds(
    transport: PeerTransport,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> ResolvedClient {
    match transport {
        PeerTransport::Tcp {
            peer_addr,
            terminated_tls,
        } => {
            let peer_ip = canonical_ip(peer_addr.ip());
            if is_trusted_proxy_with_feeds(peer_ip, config, bot_feeds) {
                return resolve_from_trusted_headers(
                    peer_ip,
                    terminated_tls,
                    false,
                    headers,
                    config,
                    bot_feeds,
                );
            }
            if is_cloudflare_proxy_with_feeds(peer_ip, config, bot_feeds) {
                return resolve_from_cloudflare_edge_headers(
                    peer_ip,
                    terminated_tls,
                    headers,
                    config,
                    bot_feeds,
                );
            }
            let has_forwarding_headers = has_proxy_forwarding_headers(headers);
            let untrusted_peer_observation = if is_private_or_internal_proxy_ip(peer_ip) {
                has_forwarding_headers
                    .then_some(UntrustedPeerObservation::PrivateProxyWithHeaders(peer_ip))
            } else if has_forwarding_headers {
                Some(UntrustedPeerObservation::PublicPeerWithProxyHeaders(
                    peer_ip,
                ))
            } else {
                Some(UntrustedPeerObservation::PublicPeerDirect)
            };
            ResolvedClient {
                client_ip: peer_ip,
                is_https: terminated_tls,
                via_trusted_proxy: false,
                missing_forwarded_proto: false,
                tls_source: TlsFingerprintSource::DirectOrProxyPassthrough,
                untrusted_peer_observation,
            }
        }
        PeerTransport::UnixSocket => {
            let fallback = IpAddr::V4(Ipv4Addr::LOCALHOST);
            resolve_from_trusted_headers(fallback, false, true, headers, config, bot_feeds)
        }
    }
}

/// Resolves client IP and HTTPS scheme for a direct Cloudflare CDN origin-pull connection
/// (`server.trust_cloudflare_ips = true`, physical peer NOT in `server.trusted_proxies`).
///
/// Scopes trust strictly to Cloudflare-overwritten `CF-Connecting-IP` / `X-Forwarded-For` and
/// `X-Forwarded-Proto` / `CF-Visitor`, keeping `via_trusted_proxy = false` and
/// `TlsFingerprintSource::HttpTraitsOnly` so visitor-supplied `X-Silkgate-TLS-*`,
/// `X-Forwarded-Host`, and `RFC 7239 Forwarded` headers passed through by Cloudflare are ignored.
fn resolve_from_cloudflare_edge_headers(
    peer_ip: IpAddr,
    terminated_tls: bool,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> ResolvedClient {
    let cf_connecting_ip =
        resolve_configured_real_ip("cf-connecting-ip", headers, config, bot_feeds);
    let xff_ip = resolve_rightmost_untrusted_xff(headers, config, bot_feeds);
    let client_ip = cf_connecting_ip.or(xff_ip).unwrap_or(peer_ip);

    let xfp = resolve_rightmost_header_token(headers, "x-forwarded-proto");
    let cf_visitor_https = headers
        .get("cf-visitor")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let lower = s.to_ascii_lowercase();
            if lower.contains("\"https\"") {
                Some(true)
            } else if lower.contains("\"http\"") {
                Some(false)
            } else {
                None
            }
        });
    let (is_https, missing_forwarded_proto) = match (xfp, cf_visitor_https) {
        (Some(proto), _) => (proto.eq_ignore_ascii_case("https"), false),
        (None, Some(https)) => (https, false),
        (None, None) => (terminated_tls, !terminated_tls),
    };

    ResolvedClient {
        client_ip,
        is_https,
        via_trusted_proxy: false,
        missing_forwarded_proto,
        tls_source: TlsFingerprintSource::HttpTraitsOnly,
        untrusted_peer_observation: None,
    }
}

fn resolve_from_trusted_headers(
    fallback_ip: IpAddr,
    terminated_tls: bool,
    is_unix_socket: bool,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> ResolvedClient {
    let via_external_trusted_proxy =
        has_verified_external_trusted_hop(fallback_ip, headers, config, bot_feeds);
    let via_cloudflare_outer_hop =
        has_verified_cloudflare_outer_hop(fallback_ip, headers, config, bot_feeds);

    // Walk all `X-Forwarded-For` and `RFC 7239 Forwarded` header lines strictly right-to-left,
    // stripping trusted proxy hops so a client cannot prepend `66.249.66.1` (`Googlebot`),
    // extra `X-Forwarded-For` header lines, or spoofed `proto`/`host` ahead of the edge proxy.
    let configured_cdn_ip = config
        .server
        .real_ip_header
        .as_deref()
        .filter(|header_name| {
            via_external_trusted_proxy
                || (via_cloudflare_outer_hop
                    && header_name.trim().eq_ignore_ascii_case("cf-connecting-ip"))
        })
        .and_then(|header_name| {
            resolve_configured_real_ip(header_name, headers, config, bot_feeds)
        });
    let xff_ip = resolve_rightmost_untrusted_xff(headers, config, bot_feeds);
    let rfc7239 = resolve_rfc7239_forwarded_with_feeds(headers, config, bot_feeds);

    let forwarded_ip = configured_cdn_ip
        .or(xff_ip)
        .or(rfc7239.client_ip)
        .or_else(|| resolve_rightmost_real_ip(headers));
    let real_ip = forwarded_ip.unwrap_or(fallback_ip);

    let forwarded_proto =
        resolve_trusted_forwarded_proto(headers, rfc7239.proto, via_external_trusted_proxy);
    let is_proxied_request =
        is_unix_socket || !fallback_ip.is_loopback() || has_trusted_proxy_indicators(headers);

    let (is_https, missing_forwarded_proto) = match forwarded_proto {
        Some(proto) => (proto.eq_ignore_ascii_case("https"), false),
        None => (terminated_tls, !terminated_tls && is_proxied_request),
    };

    let tls_source = if via_cloudflare_outer_hop
        || is_proxy_tls_from_verified_trusted_hop(headers, config, bot_feeds)
    {
        TlsFingerprintSource::HttpTraitsOnly
    } else if terminated_tls && forwarded_ip.is_some() {
        TlsFingerprintSource::ProxyPassthroughOrHttp
    } else {
        TlsFingerprintSource::DirectOrProxyPassthrough
    };

    ResolvedClient {
        client_ip: real_ip,
        is_https,
        via_trusted_proxy: true,
        missing_forwarded_proto,
        tls_source,
        untrusted_peer_observation: None,
    }
}

fn has_proxy_forwarding_headers(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-real-ip")
        || headers.contains_key("forwarded")
        || headers.contains_key("cf-connecting-ip")
        || headers.contains_key("true-client-ip")
        || headers.contains_key("ali-cdn-real-ip")
        || headers.contains_key("eo-connecting-ip")
}

fn has_trusted_proxy_indicators(headers: &HeaderMap) -> bool {
    has_proxy_forwarding_headers(headers)
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key("x-forwarded-scheme")
        || headers.contains_key("x-silkgate-tls-ciphers")
        || headers.contains_key("x-silkgate-http-proto")
}

fn has_verified_external_trusted_hop(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> bool {
    if is_external_trusted_proxy_with_feeds(peer_ip, config, bot_feeds) {
        return true;
    }
    if !peer_ip.is_loopback() {
        return false;
    }
    if let Some(outer_xff_hop) = resolve_rightmost_non_loopback_xff_hop(headers) {
        return is_external_trusted_proxy_with_feeds(outer_xff_hop, config, bot_feeds);
    }
    if let Some(outer_rfc7239_hop) = resolve_rightmost_non_loopback_rfc7239_hop(headers) {
        return is_external_trusted_proxy_with_feeds(outer_rfc7239_hop, config, bot_feeds);
    }
    false
}

fn has_verified_cloudflare_outer_hop(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> bool {
    if !peer_ip.is_loopback() {
        return false;
    }
    resolve_rightmost_non_loopback_xff_hop(headers).is_some_and(|outer_hop| {
        !is_external_trusted_proxy_with_feeds(outer_hop, config, bot_feeds)
            && is_cloudflare_proxy_with_feeds(outer_hop, config, bot_feeds)
    })
}

/// Returns `true` iff `X-Silkgate-TLS-Peer` identifies an intermediate `server.trusted_proxies` hop
/// AND that exact IP is corroborated in the proxy-appended right-hand trusted chain of `X-Forwarded-For`
/// or `RFC 7239 Forwarded` (preventing client header spoofing through older Nginx configs that omit
/// `proxy_set_header X-Silkgate-TLS-Peer $remote_addr;`).
fn is_proxy_tls_from_verified_trusted_hop(
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> bool {
    let Some(raw_tls_peer) = headers
        .get("x-silkgate-tls-peer")
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(tls_peer_ip) = parse_rfc7239_for_ip(raw_tls_peer.trim()) else {
        return false;
    };
    if !is_trusted_proxy_with_feeds(tls_peer_ip, config, bot_feeds) {
        return false;
    }
    is_corroborated_in_trusted_xff_suffix(tls_peer_ip, headers, config, bot_feeds)
        || is_corroborated_in_trusted_rfc7239_suffix(tls_peer_ip, headers, config, bot_feeds)
}

fn is_corroborated_in_trusted_xff_suffix(
    target_ip: IpAddr,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> bool {
    if !headers.contains_key("x-forwarded-for") {
        return false;
    }
    let lines: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    for line in lines.into_iter().rev() {
        for part in line.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(hop_ip) = parse_rfc7239_for_ip(trimmed) else {
                return false;
            };
            if !is_trusted_proxy_with_feeds(hop_ip, config, bot_feeds) {
                // Reached the first untrusted client IP from the right; stop before any client-controlled left entries.
                return false;
            }
            if hop_ip == target_ip {
                return true;
            }
        }
    }
    false
}

fn resolve_rightmost_untrusted_xff(
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> Option<IpAddr> {
    if !headers.contains_key("x-forwarded-for") {
        return None;
    }
    let lines: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let mut last_valid = None;
    for line in lines.into_iter().rev() {
        for part in line.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Halt immediately on an unparseable non-empty hop (`unknown`, `_hidden`, or garbage)
            // so client-prepended `X-Forwarded-For` entries to the left are never trusted!
            let Some(ip) = parse_rfc7239_for_ip(trimmed) else {
                return last_valid;
            };
            last_valid = Some(ip);
            if !is_trusted_or_cloudflare_with_feeds(ip, config, bot_feeds) {
                return Some(ip);
            }
        }
    }
    last_valid
}

fn resolve_rightmost_real_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let lines: Vec<&str> = headers
        .get_all("x-real-ip")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    lines
        .into_iter()
        .rev()
        .find_map(|raw| parse_rfc7239_for_ip(raw.trim()))
}

fn resolve_configured_real_ip(
    header_name: &str,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> Option<IpAddr> {
    let trimmed_name = header_name.trim();
    if trimmed_name.is_empty() {
        return None;
    }
    if trimmed_name.eq_ignore_ascii_case("x-forwarded-for") {
        return resolve_rightmost_untrusted_xff(headers, config, bot_feeds);
    }
    headers
        .get_all(trimmed_name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .rev()
        .find_map(|line| {
            line.rsplit(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .find_map(parse_rfc7239_for_ip)
        })
}

fn resolve_rightmost_non_loopback_xff_hop(headers: &HeaderMap) -> Option<IpAddr> {
    if !headers.contains_key("x-forwarded-for") {
        return None;
    }
    let lines: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    for line in lines.into_iter().rev() {
        for part in line.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip = parse_rfc7239_for_ip(trimmed)?;
            if !ip.is_loopback() {
                return Some(ip);
            }
        }
    }
    None
}

fn resolve_trusted_forwarded_proto<'a>(
    headers: &'a HeaderMap,
    rfc7239_proto: Option<&'a str>,
    via_external_trusted_proxy: bool,
) -> Option<&'a str> {
    if let Some(proto) = resolve_rightmost_header_token(headers, "x-forwarded-proto") {
        return Some(proto);
    }
    if let Some(proto) = rfc7239_proto {
        return Some(proto);
    }
    if let Some(proto) = resolve_rightmost_header_token(headers, "x-forwarded-scheme") {
        return Some(proto);
    }
    if via_external_trusted_proxy {
        if let Some(proto) = resolve_rightmost_header_token(headers, "x-client-scheme") {
            return Some(proto);
        }
        if let Some(proto) = resolve_rightmost_header_token(headers, "cloudfront-forwarded-proto") {
            return Some(proto);
        }
    }
    None
}

fn resolve_rightmost_header_token<'a>(
    headers: &'a HeaderMap,
    header_name: &str,
) -> Option<&'a str> {
    if !headers.contains_key(header_name) {
        return None;
    }
    let lines: Vec<&'a str> = headers
        .get_all(header_name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    for line in lines.into_iter().rev() {
        for part in line.rsplit(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}
