//! Three-tier adaptive TLS/HTTP protocol fingerprint ($H_{\text{proto}}$) and cross-layer TLS contradiction detector.

use std::borrow::Cow;

use http::HeaderMap;
use rustls::server::ClientHello;

use crate::core::cookie::{CanonicalSubnet, ProtocolProfileHash};
use crate::core::route_policy::normalize_request_host;

/// Native TLS `ClientHello` characteristics captured before completing a standalone `Rustls` handshake.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Orthogonal RFC ClientHello capability flags extracted in a single pass"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeTlsProfile {
    /// GREASE-canonicalized cipher-suite codes (`u16` big-endian pairs).
    pub canonical_ciphers: Vec<u8>,
    /// GREASE-canonicalized elliptic-curve & post-quantum KEM groups (`named_groups`, `u16` big-endian pairs).
    pub canonical_groups: Vec<u8>,
    /// GREASE-canonicalized signature-scheme codes (`u16` big-endian pairs).
    pub signature_schemes: Vec<u8>,
    /// `true` when client advertised at least one RFC 8701 GREASE value (standard in Chrome/Safari/Edge).
    pub has_grease: bool,
    /// `true` when client advertised TLS 1.3 `TLS_AES_128_GCM_SHA256` (`0x1301`).
    pub has_tls13_aes128_gcm: bool,
    /// `true` when client advertised non-browser stock `OpenSSL` legacy ciphers (`ARIA`, `CAMELLIA`, `CCM`, `SEED`).
    pub has_legacy_openssl_cipher: bool,
    /// `true` when client advertised `h2` in its TLS `ALPN` extension.
    pub offers_h2_alpn: bool,
    /// Normalized lowercase TLS `ClientHello` SNI server name, if advertised (used for RFC 9110 `421` coalescing checks).
    pub sni_server_name: Option<String>,
    /// SHA-256 digest of the leaf X.509 certificate actually presented during this connection's TLS handshake.
    pub handshake_cert_sha256: Option<[u8; 32]>,
}

impl NativeTlsProfile {
    /// Extracts a reconnect-stable profile from a `Rustls` [`ClientHello`], normalizing random GREASE slots.
    #[must_use]
    pub fn from_client_hello(hello: &ClientHello<'_>) -> Self {
        Self::from_client_hello_with_cert(hello, None)
    }

    /// Extracts a [`NativeTlsProfile`] together with the SHA-256 digest of the certificate selected for the handshake.
    #[must_use]
    pub fn from_client_hello_with_cert(
        hello: &ClientHello<'_>,
        handshake_cert_sha256: Option<[u8; 32]>,
    ) -> Self {
        let mut canonical_ciphers = Vec::with_capacity(hello.cipher_suites().len() * 2);
        let mut has_grease = false;
        let mut has_tls13_aes128_gcm = false;
        let mut has_legacy_openssl_cipher = false;

        for suite in hello.cipher_suites() {
            let code = u16::from(*suite);
            if code == 0x1301 {
                has_tls13_aes128_gcm = true;
            }
            if is_legacy_openssl_cipher(code) {
                has_legacy_openssl_cipher = true;
            }
            let normalized = if is_rfc8701_grease(code) {
                has_grease = true;
                0x0A0A
            } else {
                code
            };
            canonical_ciphers.extend_from_slice(&normalized.to_be_bytes());
        }

        let mut canonical_groups = Vec::new();
        if let Some(groups) = hello.named_groups() {
            canonical_groups.reserve(groups.len() * 2);
            for group in groups {
                let code = u16::from(*group);
                let normalized = if is_rfc8701_grease(code) {
                    has_grease = true;
                    0x0A0A
                } else {
                    code
                };
                canonical_groups.extend_from_slice(&normalized.to_be_bytes());
            }
        }

        let mut signature_schemes = Vec::with_capacity(hello.signature_schemes().len() * 2);
        for scheme in hello.signature_schemes() {
            let code = u16::from(*scheme);
            let normalized = if is_rfc8701_grease(code) {
                has_grease = true;
                0x0A0A
            } else {
                code
            };
            signature_schemes.extend_from_slice(&normalized.to_be_bytes());
        }

        let offers_h2_alpn = hello
            .alpn()
            .is_some_and(|mut protos| protos.any(|p| p == b"h2"));
        let sni_server_name = hello
            .server_name()
            .and_then(|name| normalize_request_host(name).map(Cow::into_owned));

        Self {
            canonical_ciphers,
            canonical_groups,
            signature_schemes,
            has_grease,
            has_tls13_aes128_gcm,
            has_legacy_openssl_cipher,
            offers_h2_alpn,
            sni_server_name,
            handshake_cert_sha256,
        }
    }
}

/// Extracted protocol profile digest and cross-layer TLS anomaly flag for a single HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractedFingerprint {
    /// 128-bit protocol profile hash bound into pass cookies and challenge tokens.
    pub proto_hash: ProtocolProfileHash,
    /// `true` when TLS handshake traits contradict the claimed modern browser `User-Agent`.
    pub tls_contradiction: bool,
}

/// Computes the 3-tier adaptive protocol profile hash ($H_{\text{proto}}$) and checks cross-layer TLS consistency.
#[must_use]
pub fn extract_protocol_fingerprint(
    native_tls: Option<&NativeTlsProfile>,
    via_trusted_proxy: bool,
    headers: &HeaderMap,
    strict_subnet: Option<CanonicalSubnet>,
) -> ExtractedFingerprint {
    let user_agent = header_bytes(headers, "user-agent");
    let accept_encoding = header_bytes(headers, "accept-encoding");
    let is_ws_upgrade = headers.contains_key("upgrade");
    let claims_chromium = claims_modern_chromium(user_agent);
    let claims_browser = claims_modern_browser(user_agent);

    // Tier 1: Standalone Rustls ClientHello fingerprint (ciphers + named_groups + sig_schemes + UA + Accept-Encoding).
    if let Some(tls) = native_tls {
        let proto_hash = ProtocolProfileHash::compute(
            &[
                b"tier1-rustls",
                &tls.canonical_ciphers,
                &tls.canonical_groups,
                &tls.signature_schemes,
                user_agent,
                accept_encoding,
            ],
            strict_subnet,
        );
        let contradiction = (claims_chromium && !tls.has_grease)
            || (claims_browser && !tls.has_tls13_aes128_gcm)
            || (claims_browser && tls.has_legacy_openssl_cipher)
            || (claims_browser && !is_ws_upgrade && !tls.offers_h2_alpn);
        return ExtractedFingerprint {
            proto_hash,
            tls_contradiction: contradiction,
        };
    }

    // Tier 2: Trusted reverse-proxy TLS passthrough headers (`X-Silkgate-TLS-Ciphers`, `X-Silkgate-TLS-Curves`, `X-Silkgate-HTTP-Proto`)
    // compatible with Nginx (`$ssl_ciphers`/`$ssl_curves`), HAProxy (`ssl_fc_*`), Envoy, OpenResty, and Apache.
    if via_trusted_proxy {
        let proxy_ciphers = header_bytes(headers, "x-silkgate-tls-ciphers");
        let proxy_curves = header_bytes(headers, "x-silkgate-tls-curves");
        if !proxy_ciphers.is_empty() || !proxy_curves.is_empty() {
            let proto_hash = ProtocolProfileHash::compute(
                &[
                    b"tier2-proxy-tls",
                    proxy_ciphers,
                    proxy_curves,
                    user_agent,
                    accept_encoding,
                ],
                strict_subnet,
            );
            let proxy_proto = header_bytes(headers, "x-silkgate-http-proto");
            let has_openssl_legacy = [b"ARIA".as_slice(), b"CAMELLIA", b"CCM", b"SEED"]
                .into_iter()
                .any(|keyword| contains_ascii_case_insensitive(proxy_ciphers, keyword));
            let missing_x25519 = !proxy_curves.is_empty()
                && !contains_ascii_case_insensitive(proxy_curves, b"X25519");
            let downgraded_proto = !is_ws_upgrade
                && !proxy_proto.is_empty()
                && (proxy_proto.eq_ignore_ascii_case(b"HTTP/1.0")
                    || proxy_proto.eq_ignore_ascii_case(b"HTTP/1.1"));
            let contradiction = (claims_browser && has_openssl_legacy)
                || (claims_chromium && (missing_x25519 || downgraded_proto));
            return ExtractedFingerprint {
                proto_hash,
                tls_contradiction: contradiction,
            };
        }
    }

    // Tier 3: Terminating CDN or plain HTTP fallback (`User-Agent + Accept-Encoding`).
    let proto_hash = compute_tier3_http_profile_hash(headers, strict_subnet);
    let encoding_str = std::str::from_utf8(accept_encoding).unwrap_or("");
    let contradiction =
        claims_chromium && !encoding_str.contains("br") && !encoding_str.contains("zstd");

    ExtractedFingerprint {
        proto_hash,
        tls_contradiction: contradiction,
    }
}

/// Computes the Tier-3 HTTP-trait protocol profile hash (`User-Agent + Accept-Encoding`) used on
/// CDN-terminated frontends and cross-subdomain CDN-to-direct-origin fallback checks.
#[must_use]
pub fn compute_tier3_http_profile_hash(
    headers: &HeaderMap,
    strict_subnet: Option<CanonicalSubnet>,
) -> ProtocolProfileHash {
    let user_agent = header_bytes(headers, "user-agent");
    let accept_encoding = header_bytes(headers, "accept-encoding");
    ProtocolProfileHash::compute(&[b"tier3-http", user_agent, accept_encoding], strict_subnet)
}

const fn is_rfc8701_grease(val: u16) -> bool {
    (val & 0x0F0F) == 0x0A0A && (val >> 8) == (val & 0x00FF)
}

/// Detects cipher suites enabled by default in `OpenSSL` / `GnuTLS` CLI tools that modern browsers never advertise.
const fn is_legacy_openssl_cipher(code: u16) -> bool {
    matches!(
        code,
        0x0041..=0x0045 // TLS_RSA_WITH_CAMELLIA_128_CBC_SHA ..
            | 0x0084..=0x0088 // TLS_RSA_WITH_CAMELLIA_256_CBC_SHA ..
            | 0x0096 // TLS_RSA_WITH_SEED_CBC_SHA
            | 0x00BA..=0x00C5 // CAMELLIA SHA256
            | 0xC03C..=0xC071 // ARIA suites
            | 0xC072..=0xC08D // ECDHE/DHE CAMELLIA suites
            | 0xC09C..=0xC0AF // AES-CCM suites
    )
}

fn header_bytes<'a>(headers: &'a HeaderMap, name: &str) -> &'a [u8] {
    headers.get(name).map_or(&[], http::HeaderValue::as_bytes)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn claims_modern_chromium(ua: &[u8]) -> bool {
    let Ok(ua_str) = std::str::from_utf8(ua) else {
        return false;
    };
    if ua_str.contains("compatible;") {
        return false;
    }
    parse_major_version_after(ua_str, "Chrome/").is_some_and(|major| major >= 120)
}

fn claims_modern_browser(ua: &[u8]) -> bool {
    let Ok(ua_str) = std::str::from_utf8(ua) else {
        return false;
    };
    claims_modern_chromium(ua)
        || parse_major_version_after(ua_str, "Firefox/").is_some_and(|major| major >= 120)
        || (ua_str.contains("Safari/")
            && parse_major_version_after(ua_str, "Version/").is_some_and(|major| major >= 17))
}

fn parse_major_version_after(haystack: &str, prefix: &str) -> Option<u32> {
    let (_, after) = haystack.split_once(prefix)?;
    let digit_len = after.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 || digit_len > 4 {
        return None;
    }
    after.get(..digit_len)?.parse::<u32>().ok()
}
