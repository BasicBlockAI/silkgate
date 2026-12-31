//! Pure deterministic RFC 9110 (§7.6.1), RFC 7239 (`Forwarded`), and RFC 6455 (`Upgrade`) header hygiene.
//!
//! Eliminates `Connection`-nominated header-stripping attacks (`RUSTSEC-2026-0390`), `X-Forwarded-*` / `Forwarded`
//! client IP spoofing, CDN IP-header spoofing (`CF-Connecting-IP` / `True-Client-IP`), and non-`GET` upgrade smuggling.

use std::str::FromStr;

use http::{HeaderMap, HeaderName, HeaderValue, Method, Version, header};

use super::trusted_ip::ResolvedClient;

/// Policy governing how the outbound `Host` header is stamped on upstream origin requests.
#[derive(Debug, Clone, Copy)]
pub struct UpstreamHostPolicy<'a> {
    /// Authority from `server.target` (`Some("127.0.0.1:3000")` for HTTP/HTTPS, `None` for `unix://`).
    pub upstream_authority: Option<&'a str>,
    /// Incoming `:authority` URI component fallback (used when HTTP/2 clients omit the `Host` header).
    pub incoming_authority: Option<&'a str>,
    /// Preserves the incoming client `Host` / `:authority` when `true` (`server.preserve_host`).
    pub preserve_host: bool,
    /// Explicit `server.target_host` override (takes precedence over `preserve_host`).
    pub target_host: Option<&'a str>,
}

/// Standard RFC 9110 §7.6.1 + legacy `Proxy-Connection` hop-by-hop headers never forwarded across hops.
const STANDARD_HOP_BY_HOP_HEADERS: &[&str] = &[
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
];

/// Internal `SilkGate` sideband and outbound identity headers purged unconditionally from incoming
/// requests so external clients can never spoof TLS traits or `X-Silkgate-*` identity/GeoIP headers.
const INTERNAL_SIDEBAND_HEADERS: &[&str] = &[
    "x-silkgate-bypass",
    "x-silkgate-tls-ciphers",
    "x-silkgate-tls-curves",
    "x-silkgate-http-proto",
    "x-silkgate-tls-peer",
    "x-silkgate-challenge-url",
    "x-silkgate-mitigated",
    "x-silkgate-retry-after",
    "x-silkgate-sig",
    "x-silkgate-sig-error",
    "x-silkgate-traffic-class",
    "x-silkgate-session",
    "x-silkgate-country",
    "x-silkgate-asn",
    "x-silkgate-datacenter",
];

/// Authoritative gateway identity and `GeoIP`/ASN metadata optionally stamped onto upstream requests
/// when `server.expose_identity_headers = true`.
#[derive(Debug, Clone, Copy)]
pub struct UpstreamIdentityHeaders<'a> {
    /// Verified traffic classification (`"human"`, `"exempt"`, `"verified_seo"`, `"ai_search"`, `"observed"`, etc.).
    pub traffic_class: &'static str,
    /// Verified 64-bit pass-cookie `session_id` (present only for `"human"` sessions).
    pub human_session_id: Option<u64>,
    /// Resolved 2-letter uppercase ISO-3166 country code (`"CN"`, `"DE"`, `"US"`), if available.
    pub country_code: Option<&'a str>,
    /// Resolved Autonomous System Number (`AS13335` -> `Some(13335)`), if available.
    pub asn: Option<u32>,
    /// Whether `asn` is classified as a cloud/VPS datacenter network.
    pub is_datacenter: bool,
}

/// Client-spoofable proxy/CDN IP headers purged unconditionally on direct untrusted connections (`!via_trusted_proxy`).
const UNTRUSTED_SPOOFABLE_ROUTING_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "ali-cdn-real-ip",
    "eo-connecting-ip",
    "x-client-ip",
    "x-silkgate-tls-ciphers",
    "x-silkgate-tls-curves",
    "x-silkgate-http-proto",
    "x-silkgate-tls-peer",
];

/// Detects RFC 9112 (§6.1–§6.3) HTTP request-smuggling framing anomalies that an intermediary MUST reject (`400`).
///
/// Rejects:
/// 1. Simultaneous `Transfer-Encoding` and `Content-Length` (`CL.TE` / `TE.CL` desync vector, RFC 9112 §6.3 Rule 3).
/// 2. `Transfer-Encoding` on `HTTP/1.0` (forbidden by RFC 9112 §6.1) or `HTTP/2+` (forbidden by RFC 9113 §8.2.2).
/// 3. Multiple `Content-Length` header fields or any `Content-Length` containing non-ASCII-digit characters
///    (e.g., `Content-Length: +5`, `Content-Length: 4, 4`, or negative/hex values).
#[must_use]
pub fn has_smuggling_framing_anomaly(version: Version, headers: &HeaderMap) -> bool {
    let has_transfer_encoding = headers.contains_key(header::TRANSFER_ENCODING);
    let has_content_length = headers.contains_key(header::CONTENT_LENGTH);

    if has_transfer_encoding && has_content_length {
        return true;
    }
    if has_transfer_encoding && (version == Version::HTTP_10 || version >= Version::HTTP_2) {
        return true;
    }

    let mut content_length_count = 0_usize;
    for value in headers.get_all(header::CONTENT_LENGTH) {
        content_length_count += 1;
        if content_length_count > 1 {
            return true;
        }
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > 20 || !bytes.iter().all(u8::is_ascii_digit) {
            return true;
        }
    }

    false
}

/// Returns `true` iff `req` is a valid, bodyless `GET` HTTP/1.1 protocol upgrade (`RFC 6455` / `RFC 9110 §7.8`).
///
/// Rejects `POST`/non-`GET` upgrades and any upgrade carrying `Transfer-Encoding` or non-zero `Content-Length`
/// to prevent WebSocket tunnel request smuggling.
#[must_use]
pub fn is_safe_get_upgrade_request(method: &Method, headers: &HeaderMap) -> bool {
    if method != Method::GET {
        return false;
    }
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return false;
    }
    if let Some(content_length) = headers.get(header::CONTENT_LENGTH) {
        let Ok(content_length_str) = content_length.to_str() else {
            return false;
        };
        if content_length_str.trim() != "0" {
            return false;
        }
    }

    let has_upgrade_token = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));

    let has_non_empty_upgrade_proto = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|u| !u.trim().is_empty());

    has_upgrade_token && has_non_empty_upgrade_proto
}

/// Sanitizes outbound upstream request headers and stamps authoritative `X-Forwarded-*` / `X-Real-IP` metadata.
///
/// Order of operations (`Clean-Then-Stamp`, matching Go 1.20 `httputil.ProxyRequest`):
/// 1. Strip `Connection`-nominated disposable headers (protecting end-to-end auth, framing, and routing headers).
/// 2. Strip standard RFC 9110 hop-by-hop headers and internal `X-Silkgate-*` sideband headers.
/// 3. Purge untrusted `Forwarded` / `X-Forwarded-*` / CDN IP headers when `!client.via_trusted_proxy`, then stamp
///    verified client identity and upstream `Host`.
pub fn prepare_upstream_request_headers(
    headers: &mut HeaderMap,
    host_policy: UpstreamHostPolicy<'_>,
    client: ResolvedClient,
    preserve_upgrade: bool,
) {
    sanitize_hop_by_hop_headers(headers, preserve_upgrade, false);
    coalesce_split_http2_cookies(headers);
    stamp_forwarding_identity(headers, host_policy, client);
}

/// Coalesces multiple `Cookie` header lines (permitted by HTTP/2 `RFC 9113 §8.2.3`) into a single
/// `"; "`-delimited `Cookie` header before forwarding over HTTP/1.1 (`0` allocations when `<= 1` line).
fn coalesce_split_http2_cookies(headers: &mut HeaderMap) {
    let mut iter = headers.get_all(header::COOKIE).iter();
    let Some(first) = iter.next() else {
        return;
    };
    let Some(second) = iter.next() else {
        return;
    };

    let mut combined = Vec::with_capacity(first.len() + second.len() + 32);
    if !first.is_empty() {
        combined.extend_from_slice(first.as_bytes());
    }
    for part in std::iter::once(second).chain(iter) {
        if part.is_empty() {
            continue;
        }
        if !combined.is_empty() {
            combined.extend_from_slice(b"; ");
        }
        combined.extend_from_slice(part.as_bytes());
    }
    if let Ok(merged_value) = HeaderValue::from_bytes(&combined) {
        headers.insert(header::COOKIE, merged_value);
    }
}

/// Sanitizes upstream response headers before streaming back to the downstream client.
pub fn sanitize_upstream_response_headers(headers: &mut HeaderMap) {
    sanitize_hop_by_hop_headers(headers, false, true);
}

/// Sanitizes upstream `101 Switching Protocols` response headers while preserving `Connection: Upgrade`,
/// `Upgrade`, and `Sec-WebSocket-*` handshake headers.
pub fn sanitize_upstream_upgrade_response_headers(headers: &mut HeaderMap) {
    sanitize_hop_by_hop_headers(headers, true, true);
}

fn sanitize_hop_by_hop_headers(headers: &mut HeaderMap, preserve_upgrade: bool, is_response: bool) {
    // RFC 9112 §6.3 Rule 3 defense-in-depth: if `Transfer-Encoding` was present, never forward a `Content-Length`.
    if !is_response && headers.contains_key(header::TRANSFER_ENCODING) {
        headers.remove(header::CONTENT_LENGTH);
    }

    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .filter(|tok| !preserve_upgrade || !tok.eq_ignore_ascii_case("upgrade"))
        .filter_map(|tok| HeaderName::from_str(tok).ok())
        .filter(|name| !is_protected_from_connection_stripping(name.as_str(), is_response))
        .collect();

    for name in nominated {
        headers.remove(name);
    }

    for &hop in STANDARD_HOP_BY_HOP_HEADERS {
        headers.remove(hop);
    }
    for &internal in INTERNAL_SIDEBAND_HEADERS {
        headers.remove(internal);
    }

    if preserve_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    } else {
        headers.remove(header::CONNECTION);
        headers.remove(header::UPGRADE);
    }
}

/// End-to-end framing, authentication, cookie, CORS/Fetch-Metadata, and proxy-routing headers that a peer
/// MUST NEVER be allowed to delete via `Connection: <header-name>` nomination (`RUSTSEC-2026-0390`).
fn is_protected_from_connection_stripping(lower_name: &str, is_response: bool) -> bool {
    if is_response {
        return matches!(
            lower_name,
            "content-length"
                | "content-type"
                | "content-encoding"
                | "content-range"
                | "set-cookie"
                | "location"
                | "www-authenticate"
                | "cache-control"
                | "etag"
                | "vary"
                | "strict-transport-security"
                | "content-security-policy"
                | "x-frame-options"
                | "upgrade"
                | "sec-websocket-accept"
                | "sec-websocket-protocol"
                | "sec-websocket-extensions"
        ) || lower_name.starts_with("access-control-");
    }

    matches!(
        lower_name,
        "host"
            | "content-length"
            | "content-type"
            | "content-encoding"
            | "content-range"
            | "expect"
            | "max-forwards"
            | "authorization"
            | "cookie"
            | "forwarded"
            | "via"
            | "x-real-ip"
            | "cf-connecting-ip"
            | "true-client-ip"
            | "x-client-ip"
            | "origin"
            | "referer"
    ) || lower_name.starts_with("x-forwarded-")
        || lower_name.starts_with("x-original-")
        || lower_name.starts_with("sec-")
}

fn stamp_forwarding_identity(
    headers: &mut HeaderMap,
    host_policy: UpstreamHostPolicy<'_>,
    client: ResolvedClient,
) {
    if !client.via_trusted_proxy {
        for &spoofable in UNTRUSTED_SPOOFABLE_ROUTING_HEADERS {
            headers.remove(spoofable);
        }
    }

    let original_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            host_policy
                .incoming_authority
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });

    if let Some(ref host_str) = original_host
        && !headers.contains_key("x-forwarded-host")
        && let Ok(header_value) = HeaderValue::from_str(host_str)
    {
        headers.insert("x-forwarded-host", header_value);
    }

    let preserved_host = host_policy
        .preserve_host
        .then_some(original_host.as_deref())
        .flatten();
    let desired_host = host_policy
        .target_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(preserved_host)
        .or_else(|| {
            host_policy
                .upstream_authority
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("localhost");

    if let Ok(header_value) = HeaderValue::from_str(desired_host) {
        headers.insert(header::HOST, header_value);
    }

    let ip_str = client.client_ip.to_string();
    if let Ok(header_value) = HeaderValue::from_str(&ip_str) {
        headers.insert("x-real-ip", header_value.clone());
        let has_trusted_xff = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|existing| !existing.trim().is_empty());
        if !has_trusted_xff {
            headers.insert("x-forwarded-for", header_value);
        }
    }

    headers.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(if client.is_https { "https" } else { "http" }),
    );
}

/// Stamps authoritative `X-Silkgate-*` traffic class, session ID, and `GeoIP`/ASN headers after
/// incoming client headers have been sanitized.
pub fn stamp_upstream_identity_headers(
    headers: &mut HeaderMap,
    identity: UpstreamIdentityHeaders<'_>,
) {
    headers.insert(
        "x-silkgate-traffic-class",
        HeaderValue::from_static(identity.traffic_class),
    );
    if let Some(session_id) = identity.human_session_id {
        let hex_bytes = encode_u64_hex_stack(session_id);
        if let Ok(header_value) = HeaderValue::from_bytes(&hex_bytes) {
            headers.insert("x-silkgate-session", header_value);
        }
    }
    if let Some(country) = identity.country_code.filter(|code| !code.is_empty())
        && let Ok(header_value) = HeaderValue::from_str(country)
    {
        headers.insert("x-silkgate-country", header_value);
    }
    if let Some(asn_number) = identity.asn {
        let asn_text = asn_number.to_string();
        if let Ok(header_value) = HeaderValue::from_str(&asn_text) {
            headers.insert("x-silkgate-asn", header_value);
        }
        headers.insert(
            "x-silkgate-datacenter",
            HeaderValue::from_static(if identity.is_datacenter { "1" } else { "0" }),
        );
    }
}

const fn encode_u64_hex_stack(value: u64) -> [u8; 16] {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = value.to_be_bytes();
    [
        hex_nibble_char(b0 >> 4),
        hex_nibble_char(b0 & 0x0F),
        hex_nibble_char(b1 >> 4),
        hex_nibble_char(b1 & 0x0F),
        hex_nibble_char(b2 >> 4),
        hex_nibble_char(b2 & 0x0F),
        hex_nibble_char(b3 >> 4),
        hex_nibble_char(b3 & 0x0F),
        hex_nibble_char(b4 >> 4),
        hex_nibble_char(b4 & 0x0F),
        hex_nibble_char(b5 >> 4),
        hex_nibble_char(b5 & 0x0F),
        hex_nibble_char(b6 >> 4),
        hex_nibble_char(b6 & 0x0F),
        hex_nibble_char(b7 >> 4),
        hex_nibble_char(b7 & 0x0F),
    ]
}

const fn hex_nibble_char(nibble: u8) -> u8 {
    let masked = nibble & 0x0F;
    if masked < 10 {
        b'0' + masked
    } else {
        b'a' + (masked - 10)
    }
}
