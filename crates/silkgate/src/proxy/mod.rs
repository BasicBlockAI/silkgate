//! Network data-plane adapters (`ForwardAuth`, streaming reverse proxy, adaptive TLS fingerprint, `FCrDNS`).

pub(crate) mod acme_cert;
mod acme_client;
mod acme_jws;
pub mod acme_manager;
pub mod acme_redirect;
mod acme_session;
pub(crate) mod admin_mount;
pub mod alerts;
pub mod alerts_email;
mod alerts_http;
pub(crate) mod audit_body;
pub(crate) mod audit_format;
pub(crate) mod audit_rotate;
pub mod bot_feeds;
mod bot_feeds_io;
pub mod challenge_i18n;
pub(crate) mod challenge_page;
mod conn_guard;
pub(crate) mod cors_sig;
pub mod event_log;
pub mod fcrdns;
pub mod fingerprint;
pub mod forward_auth;
mod forward_auth_authority;
pub(crate) mod forward_origin;
pub(crate) mod gate_eval;
pub(crate) mod gate_stages;
pub mod geoip;
pub mod geoip_update;
pub mod handlers;
pub mod healthcheck;
pub(crate) mod http_fetch;
mod http_helpers;
pub mod listener;
pub mod reverse_proxy;
mod rfc7239;
pub mod rfc9110;
mod sdk_endpoints;
pub(crate) mod sdk_inject;
pub mod smtp;
pub mod sni_tls;
mod static_mime_guard;
#[cfg(test)]
mod tests_fcrdns;
#[cfg(test)]
mod tests_listener_hardening;
#[cfg(test)]
mod tests_proxy_sync_and_verify;
#[cfg(test)]
mod tests_proxy_transport;
pub mod trusted_ip;
pub(crate) mod upstream_tls;
pub(crate) mod verify_endpoint;

/// Ready-to-paste Nginx configuration snippet exposing native TLS handshake variables with zero C plugins.
pub const NGINX_TLS_PASSTHROUGH_SNIPPET: &str = "\
# SilkGate Nginx Integration Snippet (zero third-party Nginx C modules required)
proxy_set_header X-Silkgate-TLS-Ciphers $ssl_ciphers;
proxy_set_header X-Silkgate-TLS-Curves  $ssl_curves;
proxy_set_header X-Silkgate-HTTP-Proto  $server_protocol;
proxy_set_header X-Silkgate-TLS-Peer    $remote_addr;
proxy_set_header X-Real-IP              $remote_addr;
proxy_set_header X-Forwarded-For        $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto      $scheme;
proxy_set_header Forwarded              \"\";
proxy_set_header X-Forwarded-Host       $host;
proxy_set_header Host                   $host;";

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use http::{HeaderMap, HeaderValue, Method, Uri};

    use super::challenge_page::extract_challenge_return_to;
    use super::fingerprint::{NativeTlsProfile, extract_protocol_fingerprint};
    use super::handlers::{
        extract_named_cookie, is_browser_html_navigation, resolve_effective_request_host,
        sanitize_return_to,
    };
    use super::trusted_ip::{PeerTransport, TlsFingerprintSource, resolve_client_identity};
    use crate::config::SilkGateConfig;

    #[test]
    fn rejects_xff_spoofing_from_untrusted_peers_and_strips_right_to_left_behind_nginx() {
        let cfg = SilkGateConfig::default_local();
        let mut headers = HeaderMap::new();
        // Attacker tries to spoof Googlebot IP ahead of Nginx:
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("66.249.66.1, 198.51.100.42, 127.0.0.1"),
        );
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

        // 1. Direct untrusted external socket MUST ignore `X-Forwarded-For` completely!
        let external_peer = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 54321),
            terminated_tls: false,
        };
        let direct = resolve_client_identity(external_peer, &headers, &cfg);
        assert_eq!(direct.client_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)));
        assert!(!direct.via_trusted_proxy);
        assert!(!direct.is_https);

        // 2. Trusted local Nginx socket strips `127.0.0.1` right-to-left and extracts `198.51.100.42`
        // (ignoring the attacker-prepended `66.249.66.1`!).
        let local_nginx = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000),
            terminated_tls: false,
        };
        let proxied = resolve_client_identity(local_nginx, &headers, &cfg);
        assert_eq!(
            proxied.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
        );
        assert!(proxied.via_trusted_proxy);
        assert!(proxied.is_https);
    }

    #[test]
    fn adaptive_fingerprint_is_stable_across_websocket_and_flags_tls_contradictions() {
        let mut nav_headers = HeaderMap::new();
        nav_headers.insert(
            "user-agent",
            HeaderValue::from_static(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
            ),
        );
        nav_headers.insert(
            "accept-encoding",
            HeaderValue::from_static("gzip, deflate, br, zstd"),
        );
        nav_headers.insert(
            "sec-ch-ua",
            HeaderValue::from_static("\"Chromium\";v=\"135\""),
        );

        // WebSocket handshake omits `sec-ch-ua` while preserving TLS ciphers + UA + Accept-Encoding:
        let mut ws_headers = HeaderMap::new();
        ws_headers.insert(
            "user-agent",
            HeaderValue::from_static(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
            ),
        );
        ws_headers.insert(
            "accept-encoding",
            HeaderValue::from_static("gzip, deflate, br, zstd"),
        );
        ws_headers.insert("upgrade", HeaderValue::from_static("websocket"));

        let real_chrome_tls = NativeTlsProfile {
            canonical_ciphers: vec![0x0A, 0x0A, 0x13, 0x01, 0x13, 0x02],
            canonical_groups: vec![0x0A, 0x0A, 0x11, 0xEC, 0x00, 0x1D],
            signature_schemes: vec![0x04, 0x03, 0x08, 0x04],
            has_grease: true,
            has_tls13_aes128_gcm: true,
            has_legacy_openssl_cipher: false,
            offers_h2_alpn: true,
            sni_server_name: None,
            handshake_cert_sha256: None,
        };
        let ws_http11_chrome_tls = NativeTlsProfile {
            offers_h2_alpn: false,
            ..real_chrome_tls.clone()
        };
        let python_forged_tls = NativeTlsProfile {
            canonical_ciphers: vec![0x13, 0x01, 0x00, 0x9C, 0x00, 0x41],
            canonical_groups: vec![0x00, 0x17],
            signature_schemes: vec![0x04, 0x03],
            has_grease: false,
            has_tls13_aes128_gcm: true,
            has_legacy_openssl_cipher: true,
            offers_h2_alpn: false,
            sni_server_name: None,
            handshake_cert_sha256: None,
        };

        let fp_nav =
            extract_protocol_fingerprint(Some(&real_chrome_tls), false, &nav_headers, None);
        let fp_ws =
            extract_protocol_fingerprint(Some(&ws_http11_chrome_tls), false, &ws_headers, None);
        assert_eq!(fp_nav.proto_hash, fp_ws.proto_hash);
        assert!(!fp_nav.tls_contradiction);
        assert!(!fp_ws.tls_contradiction);

        // Non-WebSocket Chrome request lacking `h2` ALPN MUST flag a cross-layer TLS contradiction:
        let fp_h1_downgrade =
            extract_protocol_fingerprint(Some(&ws_http11_chrome_tls), false, &nav_headers, None);
        assert!(fp_h1_downgrade.tls_contradiction);

        let fp_forged =
            extract_protocol_fingerprint(Some(&python_forged_tls), false, &nav_headers, None);
        assert_ne!(fp_nav.proto_hash, fp_forged.proto_hash);
        assert!(fp_forged.tls_contradiction);

        // Tier-2 Nginx TLS passthrough check:
        let mut nginx_headers = nav_headers.clone();
        nginx_headers.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"),
        );
        nginx_headers.insert(
            "x-silkgate-tls-curves",
            HeaderValue::from_static("X25519MLKEM768:X25519:P-256"),
        );
        nginx_headers.insert(
            "x-silkgate-http-proto",
            HeaderValue::from_static("HTTP/2.0"),
        );
        let fp_tier2_ok = extract_protocol_fingerprint(None, true, &nginx_headers, None);
        assert!(!fp_tier2_ok.tls_contradiction);

        nginx_headers.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("TLS_AES_128_GCM_SHA256:CAMELLIA128-SHA"),
        );
        let fp_tier2_openssl = extract_protocol_fingerprint(None, true, &nginx_headers, None);
        assert!(fp_tier2_openssl.tls_contradiction);

        // HAProxy / Envoy / BoringSSL lowercase curve & protocol strings must NOT false-flag Chrome:
        let mut haproxy_headers = nav_headers.clone();
        haproxy_headers.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("tls_aes_128_gcm_sha256:tls_chacha20_poly1305_sha256"),
        );
        haproxy_headers.insert(
            "x-silkgate-tls-curves",
            HeaderValue::from_static("x25519:secp256r1"),
        );
        haproxy_headers.insert(
            "x-silkgate-http-proto",
            HeaderValue::from_static("http/2.0"),
        );
        let fp_haproxy_ok = extract_protocol_fingerprint(None, true, &haproxy_headers, None);
        assert!(!fp_haproxy_ok.tls_contradiction);

        haproxy_headers.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("tls_aes_128_gcm_sha256:camellia128-sha"),
        );
        let fp_haproxy_legacy = extract_protocol_fingerprint(None, true, &haproxy_headers, None);
        assert!(fp_haproxy_legacy.tls_contradiction);
    }

    #[test]
    fn rfc7239_forwarded_resolves_trusted_v4_v6_hops_and_blocks_client_spoofing() {
        let mut cfg = SilkGateConfig::default_local();
        if let Ok(edge_lb_net) = "173.245.48.0/20".parse() {
            cfg.server.trusted_proxies.push(edge_lb_net);
        }
        let uri = Uri::from_static("/api/data");

        // 1. Direct untrusted external peer spoofing RFC 7239 `Forwarded` MUST be completely ignored:
        let mut untrusted_hdrs = HeaderMap::new();
        untrusted_hdrs.insert(
            "forwarded",
            HeaderValue::from_static("for=66.249.66.1;proto=https;host=spoofed.example.com"),
        );
        untrusted_hdrs.insert("host", HeaderValue::from_static("direct.example.com"));
        let external_peer = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 54321),
            terminated_tls: false,
        };
        let direct = resolve_client_identity(external_peer, &untrusted_hdrs, &cfg);
        assert_eq!(direct.client_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)));
        assert!(!direct.via_trusted_proxy);
        assert!(!direct.is_https);
        assert_eq!(
            resolve_effective_request_host(&untrusted_hdrs, &uri, direct.via_trusted_proxy, &cfg),
            Some("direct.example.com")
        );

        // 2. Single-hop Envoy (`127.0.0.1`) with attacker-prepended leftmost `Forwarded` element:
        let mut envoy_hdrs = HeaderMap::new();
        envoy_hdrs.insert(
            "forwarded",
            HeaderValue::from_static(
                "for=66.249.66.1;proto=http;host=evil.example.com, for=\"198.51.100.42:51234\";proto=https;host=\"app.example.com:8443\"",
            ),
        );
        let local_envoy = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000),
            terminated_tls: false,
        };
        let envoy_resolved = resolve_client_identity(local_envoy, &envoy_hdrs, &cfg);
        assert_eq!(
            envoy_resolved.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
        );
        assert!(envoy_resolved.via_trusted_proxy);
        assert!(envoy_resolved.is_https);
        assert_eq!(
            resolve_effective_request_host(
                &envoy_hdrs,
                &uri,
                envoy_resolved.via_trusted_proxy,
                &cfg
            ),
            Some("app.example.com:8443")
        );

        // 3. Multi-hop trusted chain (Edge LB `173.245.48.12` -> Local Proxy `127.0.0.1`) with RFC 7239 §6 bracketed IPv6:
        let mut multihop_hdrs = HeaderMap::new();
        multihop_hdrs.insert(
            "forwarded",
            HeaderValue::from_static(
                "for=66.249.66.1;host=evil.com, for=\"[2001:db8:cafe::17]:4711\";proto=HTTPS;host=\"v6.example.com\", for=173.245.48.12;proto=http",
            ),
        );
        let v6_resolved = resolve_client_identity(local_envoy, &multihop_hdrs, &cfg);
        assert_eq!(
            v6_resolved.client_ip,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xcafe, 0, 0, 0, 0, 0x17))
        );
        assert!(v6_resolved.is_https);
        assert_eq!(
            resolve_effective_request_host(
                &multihop_hdrs,
                &uri,
                v6_resolved.via_trusted_proxy,
                &cfg
            ),
            Some("v6.example.com")
        );

        // 4. Appended `X-Forwarded-Host: spoofed.evil.com, real.example.com` selects rightmost trusted hop:
        let mut appended_xfh = HeaderMap::new();
        appended_xfh.insert(
            "x-forwarded-host",
            HeaderValue::from_static("spoofed.evil.com, real.example.com:8443 , "),
        );
        assert_eq!(
            resolve_effective_request_host(&appended_xfh, &uri, true, &cfg),
            Some("real.example.com:8443")
        );
    }

    #[test]
    fn sanitizes_open_redirects_and_distinguishes_html_navigation_from_xhr() {
        assert_eq!(sanitize_return_to("/dashboard?tab=1"), "/dashboard?tab=1");
        assert_eq!(sanitize_return_to("//evil.example.com/phish"), "/");
        assert_eq!(sanitize_return_to("https://evil.example.com"), "/");

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "cookie",
            HeaderValue::from_static("other=1; __sg_pass=abc123xyz; theme=dark"),
        );
        hdrs.insert(
            "accept",
            HeaderValue::from_static("text/html,application/xhtml+xml"),
        );
        assert_eq!(extract_named_cookie(&hdrs, "__sg_pass"), Some("abc123xyz"));
        assert!(is_browser_html_navigation(&Method::GET, &hdrs));

        hdrs.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        assert!(!is_browser_html_navigation(&Method::GET, &hdrs));

        // Raw stock-Nginx `$request_uri` multi-parameter query strings AND `%`-encoded `return_to` both survive intact:
        assert_eq!(
            extract_challenge_return_to(
                Some("return_to=/search?q=c%2B%2B&tag=a%26b&page=2"),
                sanitize_return_to
            ),
            "/search?q=c%2B%2B&tag=a%26b&page=2"
        );
        assert_eq!(
            extract_challenge_return_to(
                Some("lang=zh&return_to=%2Fsearch%3Fq%3Dc%252B%252B%26page%3D2&extra=1"),
                sanitize_return_to
            ),
            "/search?q=c%2B%2B&page=2"
        );
        assert_eq!(
            extract_challenge_return_to(Some("return_to=//evil.com/?a=1&b=2"), sanitize_return_to),
            "/"
        );

        // Future major browser versions (`Chrome/155`, `Firefox/145`, `Version/19.1 Safari/`) flag TLS contradictions:
        for future_ua in [
            "Mozilla/5.0 Chrome/155.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Version/19.1 Safari/605.1.15",
        ] {
            let mut spoof_headers = HeaderMap::new();
            spoof_headers.insert("user-agent", HeaderValue::from_static(future_ua));
            let legacy_tls = NativeTlsProfile {
                canonical_ciphers: vec![0x00, 0x41],
                canonical_groups: vec![0x00, 0x17],
                signature_schemes: vec![0x04, 0x03],
                has_grease: false,
                has_tls13_aes128_gcm: false,
                has_legacy_openssl_cipher: true,
                offers_h2_alpn: false,
                sni_server_name: None,
                handshake_cert_sha256: None,
            };
            assert!(
                extract_protocol_fingerprint(Some(&legacy_tls), false, &spoof_headers, None)
                    .tls_contradiction,
                "expected TLS contradiction for future UA: {future_ua}"
            );
        }
    }

    #[test]
    fn cdn_https_origin_pull_downgrades_cleanly_to_tier3_while_blocking_spoofed_tls_peer_bypasses()
    {
        let mut cfg = SilkGateConfig::default_local();
        for cidr in ["173.245.48.0/20", "10.0.1.0/24"] {
            if let Ok(parsed_net) = cidr.parse() {
                cfg.server.trusted_proxies.push(parsed_net);
            }
        }

        let mut chrome_base = HeaderMap::new();
        chrome_base.insert(
            "user-agent",
            HeaderValue::from_static(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
            ),
        );
        chrome_base.insert(
            "accept-encoding",
            HeaderValue::from_static("gzip, deflate, br, zstd"),
        );

        // 1. Blue Team: Localhost developer Chrome connecting directly to `https://127.0.0.1:8443`
        // (no forwarding headers) MUST stay on Tier 1 (`DirectOrProxyPassthrough`):
        let local_direct_tls = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50100),
            terminated_tls: true,
        };
        let local_resolved = resolve_client_identity(local_direct_tls, &chrome_base, &cfg);
        assert_eq!(
            local_resolved.tls_source,
            TlsFingerprintSource::DirectOrProxyPassthrough
        );

        // 2. Blue Team: Trusted CDN (`173.245.48.12`) doing HTTPS origin pull to standalone SilkGate `:443`
        // skips Tier-1 CDN OpenSSL ClientHello and falls back cleanly to Tier 3 (`0` false contradiction):
        let mut cdn_to_standalone = chrome_base.clone();
        cdn_to_standalone.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.42"));
        let cdn_tls_peer = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(173, 245, 48, 12)), 44120),
            terminated_tls: true,
        };
        let standalone_resolved = resolve_client_identity(cdn_tls_peer, &cdn_to_standalone, &cfg);
        assert_eq!(
            standalone_resolved.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
        );
        assert_eq!(
            standalone_resolved.tls_source,
            TlsFingerprintSource::ProxyPassthroughOrHttp
        );
        let fp_standalone_cdn = extract_protocol_fingerprint(None, true, &cdn_to_standalone, None);
        assert!(!fp_standalone_cdn.tls_contradiction);

        // 3. Blue Team: Trusted CDN (`173.245.48.12`) doing OpenSSL + HTTP/1.1 HTTPS origin pull into
        // `silkgate-nginx` (`127.0.0.1`) skips CDN's Tier-2 OpenSSL traits -> Tier 3 (`HttpTraitsOnly`):
        let mut cdn_to_nginx = chrome_base.clone();
        cdn_to_nginx.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.42, 173.245.48.12"),
        );
        cdn_to_nginx.insert(
            "x-silkgate-tls-peer",
            HeaderValue::from_static("173.245.48.12"),
        );
        cdn_to_nginx.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("TLS_AES_128_GCM_SHA256:CAMELLIA128-SHA"),
        );
        cdn_to_nginx.insert(
            "x-silkgate-http-proto",
            HeaderValue::from_static("HTTP/1.1"),
        );
        let local_nginx_http = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41200),
            terminated_tls: false,
        };
        let nginx_cdn_resolved = resolve_client_identity(local_nginx_http, &cdn_to_nginx, &cfg);
        assert_eq!(
            nginx_cdn_resolved.tls_source,
            TlsFingerprintSource::HttpTraitsOnly
        );
        let fp_nginx_cdn = extract_protocol_fingerprint(None, false, &cdn_to_nginx, None);
        assert!(!fp_nginx_cdn.tls_contradiction);

        // 4. Blue Team: Multi-hop K8s Edge Ingress (`10.0.1.5`) terminating real visitor (`198.51.100.42`)
        // TLS -> internal HTTP sidecar (`127.0.0.1`) -> SilkGate preserves Tier 2 (`DirectOrProxyPassthrough`):
        let mut k8s_multihop = chrome_base.clone();
        k8s_multihop.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.42, 10.0.1.5"),
        );
        k8s_multihop.insert(
            "x-silkgate-tls-peer",
            HeaderValue::from_static("198.51.100.42"),
        );
        k8s_multihop.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"),
        );
        k8s_multihop.insert(
            "x-silkgate-tls-curves",
            HeaderValue::from_static("X25519:P-256"),
        );
        k8s_multihop.insert(
            "x-silkgate-http-proto",
            HeaderValue::from_static("HTTP/2.0"),
        );
        let k8s_resolved = resolve_client_identity(local_nginx_http, &k8s_multihop, &cfg);
        assert_eq!(
            k8s_resolved.tls_source,
            TlsFingerprintSource::DirectOrProxyPassthrough
        );

        // 5. Red Team: External OpenSSL scraper (`203.0.113.99`) hitting an older Nginx config (missing
        // `proxy_set_header X-Silkgate-TLS-Peer`) while forging `X-Silkgate-TLS-Peer: 127.0.0.1` and
        // `X-Forwarded-For: 127.0.0.1` CANNOT force a Tier-3 downgrade:
        let mut spoofed_legacy_nginx = chrome_base;
        spoofed_legacy_nginx.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, 203.0.113.99"),
        );
        spoofed_legacy_nginx.insert("x-silkgate-tls-peer", HeaderValue::from_static("127.0.0.1"));
        spoofed_legacy_nginx.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("TLS_AES_128_GCM_SHA256:CAMELLIA128-SHA"),
        );
        spoofed_legacy_nginx.insert(
            "x-silkgate-http-proto",
            HeaderValue::from_static("HTTP/1.1"),
        );
        let spoof_resolved = resolve_client_identity(local_nginx_http, &spoofed_legacy_nginx, &cfg);
        assert_eq!(
            spoof_resolved.client_ip,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))
        );
        assert_eq!(
            spoof_resolved.tls_source,
            TlsFingerprintSource::DirectOrProxyPassthrough
        );
        let fp_spoof = extract_protocol_fingerprint(None, true, &spoofed_legacy_nginx, None);
        assert!(fp_spoof.tls_contradiction);
    }

    #[test]
    fn trust_cloudflare_ips_resolves_direct_and_nginx_chained_v4_v6_while_blocking_spoofing() {
        let mut cfg = SilkGateConfig::default_local();
        cfg.server.trust_cloudflare_ips = true;
        cfg.server.real_ip_header = Some(String::from("CF-Connecting-IP"));

        // 1. Direct Cloudflare IPv6 edge (`2606:4700::1234`) -> SilkGate resolves `CF-Connecting-IP` & `X-Forwarded-Proto`
        //    while keeping `via_trusted_proxy = false` and `HttpTraitsOnly` so visitor-supplied `X-Forwarded-Host`,
        //    `Forwarded: host=...`, and `X-Silkgate-TLS-*` passed through by Cloudflare are ignored:
        let mut cf_direct_hdrs = HeaderMap::new();
        cf_direct_hdrs.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("198.51.100.77"),
        );
        cf_direct_hdrs.insert(
            "x-forwarded-for",
            HeaderValue::from_static("66.249.66.1, 198.51.100.77"),
        );
        cf_direct_hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        cf_direct_hdrs.insert("host", HeaderValue::from_static("www.example.com"));
        cf_direct_hdrs.insert(
            "x-forwarded-host",
            HeaderValue::from_static("admin.internal"),
        );
        cf_direct_hdrs.insert(
            "forwarded",
            HeaderValue::from_static("for=66.249.66.1;host=admin.internal;proto=http"),
        );
        cf_direct_hdrs.insert(
            "x-silkgate-tls-ciphers",
            HeaderValue::from_static("TLS_AES_128_GCM_SHA256"),
        );
        cf_direct_hdrs.insert("x-silkgate-tls-curves", HeaderValue::from_static("X25519"));
        cf_direct_hdrs.insert(
            "user-agent",
            HeaderValue::from_static("Mozilla/5.0 Chrome/135.0"),
        );
        cf_direct_hdrs.insert(
            "accept-encoding",
            HeaderValue::from_static("gzip, deflate, br, zstd"),
        );
        let cf_v6_peer = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1234)),
                44300,
            ),
            terminated_tls: true,
        };
        let direct_resolved = resolve_client_identity(cf_v6_peer, &cf_direct_hdrs, &cfg);
        assert_eq!(
            direct_resolved.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
        );
        assert!(!direct_resolved.via_trusted_proxy);
        assert!(direct_resolved.is_https);
        assert_eq!(
            direct_resolved.tls_source,
            TlsFingerprintSource::HttpTraitsOnly
        );
        let uri: Uri = "/".parse().unwrap_or_default();
        assert_eq!(
            resolve_effective_request_host(
                &cf_direct_hdrs,
                &uri,
                direct_resolved.via_trusted_proxy,
                &cfg
            ),
            Some("www.example.com"),
            "Cloudflare edge peer absent from trusted_proxies must not override Host via X-Forwarded-Host or Forwarded"
        );
        let tier3_only_fp = extract_protocol_fingerprint(None, false, &cf_direct_hdrs, None);
        let resolved_cf_fp = extract_protocol_fingerprint(
            None,
            direct_resolved.via_trusted_proxy,
            &cf_direct_hdrs,
            None,
        );
        assert_eq!(
            resolved_cf_fp.proto_hash, tier3_only_fp.proto_hash,
            "Cloudflare edge peer must ignore visitor-supplied X-Silkgate-TLS-* headers"
        );

        // 2. 3-tier `Cloudflare (104.16.12.5) -> Local Nginx (127.0.0.1) -> SilkGate`:
        let mut cf_nginx_hdrs = HeaderMap::new();
        cf_nginx_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.55"));
        cf_nginx_hdrs.insert(
            "x-forwarded-for",
            HeaderValue::from_static("66.249.66.1, 203.0.113.55, 104.16.12.5"),
        );
        cf_nginx_hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        let local_nginx = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41999),
            terminated_tls: false,
        };
        let chained_resolved = resolve_client_identity(local_nginx, &cf_nginx_hdrs, &cfg);
        assert_eq!(
            chained_resolved.client_ip,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))
        );
        assert_eq!(
            chained_resolved.tls_source,
            TlsFingerprintSource::HttpTraitsOnly,
            "3-tier Cloudflare -> Local Nginx -> SilkGate must also force Tier-3 HttpTraitsOnly"
        );

        // 3. Red Team: Non-Cloudflare external peer (`198.51.100.99`) spoofing `CF-Connecting-IP`
        //    directly OR via local Nginx MUST NOT have its spoofed `CF-Connecting-IP` trusted:
        let attacker_peer = PeerTransport::Tcp {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), 55111),
            terminated_tls: false,
        };
        let direct_spoof = resolve_client_identity(attacker_peer, &cf_direct_hdrs, &cfg);
        assert_eq!(
            direct_spoof.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))
        );
        assert!(!direct_spoof.via_trusted_proxy);

        let mut nginx_spoof_hdrs = HeaderMap::new();
        nginx_spoof_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("66.249.66.1"));
        nginx_spoof_hdrs.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.99"));
        let nginx_spoof = resolve_client_identity(local_nginx, &nginx_spoof_hdrs, &cfg);
        assert_eq!(
            nginx_spoof.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))
        );
    }

    #[test]
    fn admin_patch_updates_cloudflare_toggle_and_keeps_cloudflare_distinct_from_trusted_proxies() {
        let Ok(store) = crate::config::ConfigStore::in_memory(SilkGateConfig::default_local())
        else {
            return;
        };
        let patch = crate::config::AdminConfigPatch {
            trust_cloudflare_ips: Some(true),
            real_ip_header: Some(String::from("Ali-CDN-Real-IP")),
            trusted_proxies: Some(vec![
                String::from("127.0.0.1/32"),
                String::from("::1/128"),
                String::from("172.17.0.1"),
            ]),
            ..crate::config::AdminConfigPatch::default()
        };
        let patched_res = store.apply_admin_patch(&patch);
        assert!(patched_res.is_ok());
        let Ok(updated) = patched_res else {
            return;
        };
        assert!(updated.server.trust_cloudflare_ips);
        assert_eq!(
            updated.server.real_ip_header.as_deref(),
            Some("Ali-CDN-Real-IP")
        );
        assert!(updated.is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))));
        let cf_ip = IpAddr::V4(Ipv4Addr::new(104, 16, 12, 5));
        assert!(updated.is_cloudflare_proxy_ip(cf_ip));
        assert!(!updated.is_trusted_proxy_ip(cf_ip));
    }
}
