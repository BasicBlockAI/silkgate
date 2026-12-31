//! Spoof-resistant right-to-left `RFC 7239` `Forwarded` header and IP literal parser.

use std::net::{IpAddr, Ipv4Addr};

use http::HeaderMap;

use super::bot_feeds::BotFeedManager;
use crate::config::SilkGateConfig;

/// Evaluates whether `ip` is explicitly trusted in `server.trusted_proxies` (or loopback).
#[inline]
pub(crate) fn is_trusted_proxy_with_feeds(
    ip: IpAddr,
    config: &SilkGateConfig,
    _bot_feeds: Option<&BotFeedManager>,
) -> bool {
    config.is_trusted_proxy_ip(ip)
}

/// Evaluates whether `ip` is an external (non-loopback) proxy explicitly listed in `server.trusted_proxies`.
#[inline]
pub(crate) fn is_external_trusted_proxy_with_feeds(
    ip: IpAddr,
    config: &SilkGateConfig,
    _bot_feeds: Option<&BotFeedManager>,
) -> bool {
    config.is_external_trusted_proxy_ip(ip)
}

/// Evaluates whether `ip` belongs to official Cloudflare origin-pull CIDRs (embedded or live-synced)
/// while `server.trust_cloudflare_ips` is enabled.
#[inline]
pub(crate) fn is_cloudflare_proxy_with_feeds(
    ip: IpAddr,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> bool {
    !ip.is_loopback()
        && config.server.trust_cloudflare_ips
        && (config.is_cloudflare_proxy_ip(ip)
            || bot_feeds.is_some_and(|feeds| feeds.matches_cloudflare_proxy(ip)))
}

/// Evaluates whether `ip` is either an explicit `server.trusted_proxies` hop or an active Cloudflare edge hop.
#[inline]
pub(crate) fn is_trusted_or_cloudflare_with_feeds(
    ip: IpAddr,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> bool {
    config.is_trusted_proxy_ip(ip) || is_cloudflare_proxy_with_feeds(ip, config, bot_feeds)
}

/// Authoritative outer-edge metadata extracted right-to-left from `RFC 7239` `Forwarded` header(s).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ResolvedRfc7239Forwarded<'a> {
    pub(crate) client_ip: Option<IpAddr>,
    pub(crate) proto: Option<&'a str>,
    pub(crate) host: Option<&'a str>,
}

/// Resolves the outer-edge `for`, `proto`, and `host` parameters from `RFC 7239` `Forwarded` headers
/// when arriving across a trusted proxy boundary.
///
/// Walks `Forwarded` elements strictly right-to-left, continuing leftward only while `for=` identifies
/// an internal hop in `server.trusted_proxies` and halting immediately at the first untrusted client IP
/// (or `for=`-less hop) so client-prepended `Forwarded` elements are never read.
pub(crate) fn resolve_rfc7239_forwarded<'a>(
    headers: &'a HeaderMap,
    config: &SilkGateConfig,
) -> ResolvedRfc7239Forwarded<'a> {
    resolve_rfc7239_forwarded_with_feeds(headers, config, None)
}

pub(crate) fn resolve_rfc7239_forwarded_with_feeds<'a>(
    headers: &'a HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> ResolvedRfc7239Forwarded<'a> {
    if !headers.contains_key("forwarded") {
        return ResolvedRfc7239Forwarded::default();
    }
    let lines: Vec<&'a str> = headers
        .get_all("forwarded")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();

    let mut last_valid_ip = None;
    let mut fallback_proto = None;
    let mut fallback_host = None;

    for line in lines.into_iter().rev() {
        for element in split_unquoted(line, b',').into_iter().rev() {
            if element.is_empty() {
                continue;
            }
            let (elem_for_ip, elem_proto, elem_host) = parse_rfc7239_element(element);
            match elem_for_ip {
                Some(ip) => {
                    last_valid_ip = Some(ip);
                    if !is_trusted_proxy_with_feeds(ip, config, bot_feeds) {
                        return ResolvedRfc7239Forwarded {
                            client_ip: Some(ip),
                            proto: elem_proto.or(fallback_proto),
                            host: elem_host.or(fallback_host),
                        };
                    }
                    fallback_proto = fallback_proto.or(elem_proto);
                    fallback_host = fallback_host.or(elem_host);
                }
                None => {
                    return ResolvedRfc7239Forwarded {
                        client_ip: last_valid_ip,
                        proto: elem_proto.or(fallback_proto),
                        host: elem_host.or(fallback_host),
                    };
                }
            }
        }
    }

    ResolvedRfc7239Forwarded {
        client_ip: last_valid_ip,
        proto: fallback_proto,
        host: fallback_host,
    }
}

pub(crate) fn is_corroborated_in_trusted_rfc7239_suffix(
    target_ip: IpAddr,
    headers: &HeaderMap,
    config: &SilkGateConfig,
    bot_feeds: Option<&BotFeedManager>,
) -> bool {
    if !headers.contains_key("forwarded") {
        return false;
    }
    let lines: Vec<&str> = headers
        .get_all("forwarded")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    for line in lines.into_iter().rev() {
        for element in split_unquoted(line, b',').into_iter().rev() {
            if element.is_empty() {
                continue;
            }
            let (Some(hop_ip), _, _) = parse_rfc7239_element(element) else {
                return false;
            };
            if !is_trusted_proxy_with_feeds(hop_ip, config, bot_feeds) {
                return false;
            }
            if hop_ip == target_ip {
                return true;
            }
        }
    }
    false
}

pub(crate) fn resolve_rightmost_non_loopback_rfc7239_hop(headers: &HeaderMap) -> Option<IpAddr> {
    if !headers.contains_key("forwarded") {
        return None;
    }
    let lines: Vec<&str> = headers
        .get_all("forwarded")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    for line in lines.into_iter().rev() {
        for element in split_unquoted(line, b',').into_iter().rev() {
            if element.is_empty() {
                continue;
            }
            let (elem_for_ip, _, _) = parse_rfc7239_element(element);
            let ip = elem_for_ip?;
            if !ip.is_loopback() {
                return Some(ip);
            }
        }
    }
    None
}

pub(crate) fn parse_rfc7239_for_ip(raw_value: &str) -> Option<IpAddr> {
    let unquoted = unquote_rfc7239_value(raw_value)?;
    if unquoted.is_empty() || unquoted.starts_with('_') || unquoted.eq_ignore_ascii_case("unknown")
    {
        return None;
    }
    if let Some(after_open) = unquoted.strip_prefix('[') {
        let (ipv6_body, rest) = after_open.split_once(']')?;
        if let Some(port_part) = rest.strip_prefix(':') {
            if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        } else if !rest.is_empty() {
            return None;
        }
        return ipv6_body.parse::<IpAddr>().ok().map(canonical_ip);
    }
    if let Ok(ip) = unquoted.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    let (ipv4_part, port_part) = unquoted.split_once(':')?;
    if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    ipv4_part.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

pub(crate) const fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn parse_rfc7239_element(element: &str) -> (Option<IpAddr>, Option<&str>, Option<&str>) {
    let mut for_ip = None;
    let mut proto = None;
    let mut host = None;
    for pair in split_unquoted(element, b';') {
        let Some((raw_key, raw_val)) = pair.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.eq_ignore_ascii_case("for") {
            for_ip = parse_rfc7239_for_ip(val);
        } else if key.eq_ignore_ascii_case("proto") {
            proto = unquote_rfc7239_value(val).filter(|s| !s.is_empty());
        } else if key.eq_ignore_ascii_case("host") {
            host = unquote_rfc7239_value(val).filter(|s| !s.is_empty());
        }
    }
    (for_ip, proto, host)
}

fn unquote_rfc7239_value(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        if inner.contains('"') || inner.contains('\\') {
            return None;
        }
        Some(inner.trim())
    } else if trimmed.contains('"') || trimmed.contains('\\') {
        None
    } else {
        Some(trimmed)
    }
}

fn split_unquoted(input: &str, delimiter: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut seg_start = 0_usize;
    for (idx, byte) in input.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && byte == b'\\' {
            escaped = true;
            continue;
        }
        if byte == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && byte == delimiter {
            if let Some(piece) = input.get(seg_start..idx) {
                parts.push(piece.trim());
            }
            seg_start = idx + 1;
        }
    }
    if let Some(tail) = input.get(seg_start..) {
        parts.push(tail.trim());
    }
    parts
}
