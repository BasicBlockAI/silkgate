//! End-to-end Red/Blue integration test verifying Tier-3 CDN frontend (`www.example.test`)
//! to Tier-2 Direct-TLS API subdomain (`api.example.test`) fallback for real browsers while
//! blocking legacy OpenSSL/script TLS contradictions.

use std::convert::Infallible;
use std::error::Error;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use silkgate::config::{
    ConfigStore, MasterSecret, ProtectionMode, RouteGateLevel, RouteRule, SilkGateConfig,
};
use silkgate::core::api_shield::SdkInitMaterial;
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::trusted_ip::PeerTransport;
use silkgate_proto::api_sig::{
    ApiSigClaims, ApiSigKeySchedule, compute_request_target_hash_with_host, seal_api_request_sig,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";

fn parse_u64_hex(hex: &str) -> u64 {
    u64::from_str_radix(hex, 16).unwrap_or(0)
}

fn mint_compound_sig(
    material: &SdkInitMaterial,
    method: &str,
    host: &str,
    path: &str,
    seq: u32,
) -> String {
    let schedule = ApiSigKeySchedule {
        key_k0: parse_u64_hex(&material.k0_hex),
        key_k1: parse_u64_hex(&material.k1_hex),
        opcode_map_le: parse_u64_hex(&material.map_hex),
        program_lo_le: parse_u64_hex(&material.prog_lo_hex),
        program_hi_le: parse_u64_hex(&material.prog_hi_hex),
    };
    let target_hash = compute_request_target_hash_with_host(method, Some(host), path, None);
    let sealed = seal_api_request_sig(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 1,
            timestamp_unix: u32::try_from(material.server_unix).unwrap_or(0),
            tab_id: 0x55AA_1122,
            seq,
        },
        target_hash,
    );
    let mut sig_hex = String::with_capacity(64);
    for &byte in &sealed {
        let _ = write!(sig_hex, "{byte:02x}");
    }
    match material.ticket.as_deref() {
        Some(ticket) => format!("{ticket}.{sig_hex}"),
        None => sig_hex,
    }
}

fn spawn_api_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|_request: Request<Incoming>| async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .header(
                                        header::ACCESS_CONTROL_ALLOW_ORIGIN,
                                        "http://www.example.test",
                                    )
                                    .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn tier3_cdn_frontend_to_tier2_direct_tls_api_subdomain_succeeds_for_browser_and_blocks_openssl_scraper()
-> TestResult {
    let api_listener = TcpListener::bind("127.0.0.1:0").await?;
    let api_addr = api_listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    spawn_api_origin(api_listener, shutdown_rx.clone());

    let master = MasterSecret::from_bytes([0x8D; 32]);
    let mut tier3_headers = HeaderMap::new();
    tier3_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    tier3_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip, deflate, br, zstd"),
    );
    let tier3_fp = extract_protocol_fingerprint(None, false, &tier3_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pass_token = mint_pass_cookie(
        &master,
        now_unix,
        14_400,
        0x7777_8888_9999_AAAA,
        tier3_fp.proto_hash,
    );
    let cookie_header = format!("__sg_pass={pass_token}");

    let mut config = SilkGateConfig::default_local();
    config.security.protection_mode = ProtectionMode::Enforce;
    config.security.cookie_domain = Some(String::from("example.test"));
    config.server.target = format!("http://{api_addr}");
    config.routes = vec![
        RouteRule {
            host: Some(String::from("api.example.test")),
            pattern: String::from("/v1/*"),
            level: RouteGateLevel::Silent,
            session_rpm: None,
            require_dynamic_sig: true,
        },
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        metrics,
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let runtime_clone = Arc::clone(&runtime);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = proxy_listener.accept() => {
                    let rt = Arc::clone(&runtime_clone);
                    tokio::spawn(async move {
                        let peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 52400),
                            terminated_tls: false,
                        };
                        let service = service_fn(move |req| {
                            handle_proxy_request(Arc::clone(&rt), peer, None, req)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Real Chrome calling `api.example.test/__silkgate/sdk-init` over Tier-2 TLS (`!tls_contradiction`)
    //    with a Tier-3 CDN cookie succeeds via `tier3_fallback_hash`:
    let init_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-forwarded-for", "198.51.100.25")
                .header("x-forwarded-proto", "https")
                .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
                .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519:P-256")
                .header("x-silkgate-http-proto", "HTTP/2.0")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(init_res.status(), StatusCode::OK);
    let material: SdkInitMaterial =
        serde_json::from_slice(&init_res.into_body().collect().await?.to_bytes())?;

    let browser_sig = mint_compound_sig(&material, "POST", "api.example.test", "/v1/chat", 1);
    let browser_api_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/chat"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-forwarded-for", "198.51.100.25")
                .header("x-forwarded-proto", "https")
                .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
                .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519:P-256")
                .header("x-silkgate-http-proto", "HTTP/2.0")
                .header("x-silkgate-sig", &browser_sig)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(browser_api_res.status(), StatusCode::OK);

    // 2. Red Team: Python/OpenSSL scraper spoofing Chrome UA over HTTP/1.1 + legacy TLS 1.2 RSA cipher is rejected (`403`):
    let scraper_sig = mint_compound_sig(&material, "POST", "api.example.test", "/v1/chat", 2);
    let scraper_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/chat"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-forwarded-for", "198.51.100.25")
                .header("x-forwarded-proto", "https")
                .header("x-silkgate-tls-ciphers", "AES256-SHA")
                .header("x-silkgate-tls-curves", "P-256")
                .header("x-silkgate-http-proto", "HTTP/1.1")
                .header(header::COOKIE, &cookie_header)
                .header("x-silkgate-sig", &scraper_sig)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(scraper_res.status(), StatusCode::FORBIDDEN);

    // 3-4. Cross-vhost Tier-3 isolation, post-signature ticket caching, grace TTL cap, and `sdk-init` rate limit:
    assert_tier3_vhost_isolation_and_ticket_hardening(
        &client,
        proxy_addr,
        &runtime,
        &cookie_header,
        tier3_fp.proto_hash,
    )
    .await?;

    let _ = shutdown_tx.send(true);
    Ok(())
}

async fn assert_tier3_vhost_isolation_and_ticket_hardening(
    client: &Client<HttpConnector, Full<Bytes>>,
    proxy_addr: SocketAddr,
    runtime: &ProxyRuntime,
    cookie_header: &str,
    tier3_proto_hash: silkgate::core::cookie::ProtocolProfileHash,
) -> TestResult {
    let unrelated_host_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/dashboard"))
                .header(header::HOST, "unrelated.org")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-forwarded-for", "198.51.100.25")
                .header("x-forwarded-proto", "https")
                .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
                .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519:P-256")
                .header("x-silkgate-http-proto", "HTTP/2.0")
                .header(header::COOKIE, cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let unrelated_body = String::from_utf8(
        unrelated_host_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(
        unrelated_body.contains("<script id=\"sg-boot\""),
        "unrelated virtual host must reject foreign-domain Tier-3 fallback cookie and challenge, got: {unrelated_body}"
    );

    let cache_len_before = runtime.cookie_cache.len();
    let fresh_init = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-forwarded-for", "198.51.100.25")
                .header("x-forwarded-proto", "https")
                .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
                .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519:P-256")
                .header("x-silkgate-http-proto", "HTTP/2.0")
                .header(header::COOKIE, cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let fresh_mat: SdkInitMaterial =
        serde_json::from_slice(&fresh_init.into_body().collect().await?.to_bytes())?;
    let forged_compound = format!(
        "{}.{}",
        fresh_mat.ticket.as_deref().unwrap_or(""),
        "0".repeat(64)
    );
    let forged_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/chat"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-forwarded-for", "198.51.100.25")
                .header("x-forwarded-proto", "https")
                .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
                .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519:P-256")
                .header("x-silkgate-http-proto", "HTTP/2.0")
                .header("x-silkgate-sig", &forged_compound)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(forged_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        runtime.cookie_cache.len(),
        cache_len_before,
        "forged compound signature must never insert fresh ticket into VerifiedCookieCache"
    );

    let now_check = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let grace_cookie = mint_pass_cookie(
        &MasterSecret::from_bytes([0x8D; 32]),
        now_check.saturating_sub(360 + 297),
        360,
        0xDEAD_BEEF_CAFE_0001,
        tier3_proto_hash,
    );
    let grace_init = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, format!("__sg_pass={grace_cookie}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(grace_init.status(), StatusCode::OK);
    let grace_json: serde_json::Value =
        serde_json::from_slice(&grace_init.into_body().collect().await?.to_bytes())?;
    let minted_ttl = grace_json
        .get("ticket_ttl")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(999);
    assert!(
        (1..=4).contains(&minted_ttl),
        "grace cookie ticket_ttl must be capped to remaining grace seconds (<= 4s), got {minted_ttl}"
    );

    let mut saw_rate_limit = false;
    for _ in 0..65 {
        let flood_res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                    .header(header::HOST, "api.example.test")
                    .header(header::ORIGIN, "http://www.example.test")
                    .header(header::USER_AGENT, CHROME_UA)
                    .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                    .header(header::COOKIE, cookie_header)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        if flood_res.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_rate_limit = true;
            break;
        }
    }
    assert!(
        saw_rate_limit,
        "expected 429 rate limit on sdk-init ticket flood"
    );
    Ok(())
}

#[tokio::test]
async fn nginx_auth_request_subrequest_emits_sdk_injection_and_sibling_cors_sideband_headers()
-> TestResult {
    let api_listener = TcpListener::bind("127.0.0.1:0").await?;
    let api_addr = api_listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    spawn_api_origin(api_listener, shutdown_rx.clone());

    let master = MasterSecret::from_bytes([0x93; 32]);
    let mut browser_headers = HeaderMap::new();
    browser_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    browser_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip, deflate, br, zstd"),
    );
    let browser_fp = extract_protocol_fingerprint(None, false, &browser_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pass_token = mint_pass_cookie(
        &master,
        now_unix,
        14_400,
        0x1122_3344_5566_7788,
        browser_fp.proto_hash,
    );
    let cookie_header = format!("__sg_pass={pass_token}");

    let mut config = SilkGateConfig::default_local();
    config.security.protection_mode = ProtectionMode::Enforce;
    config.security.cookie_domain = Some(String::from("example.test"));
    config.security.auto_inject_sdk = true;
    config.server.target = format!("http://{api_addr}");
    config.routes = vec![
        RouteRule {
            host: Some(String::from("api.example.test")),
            pattern: String::from("/v1/*"),
            level: RouteGateLevel::Silent,
            session_rpm: None,
            require_dynamic_sig: true,
        },
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let runtime_clone = Arc::clone(&runtime);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = proxy_listener.accept() => {
                    let rt = Arc::clone(&runtime_clone);
                    tokio::spawn(async move {
                        let peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 52410),
                            terminated_tls: false,
                        };
                        let service = service_fn(move |req| {
                            handle_proxy_request(Arc::clone(&rt), peer, None, req)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. HTML navigation on `www.example.test` (in `example.test` signing scope) emits `x-silkgate-inject-sdk: 1`:
    let html_nav_auth = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::HOST, "www.example.test")
                .header("x-original-host", "www.example.test")
                .header("x-original-uri", "/dashboard")
                .header("x-original-method", "GET")
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(html_nav_auth.status(), StatusCode::OK);
    assert_eq!(
        html_nav_auth
            .headers()
            .get("x-silkgate-inject-sdk")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // Unrelated tenant (`blog.tenant.test`) and static `.js` subresources do NOT emit `x-silkgate-inject-sdk`:
    let other_tenant_auth = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::HOST, "blog.tenant.test")
                .header("x-original-host", "blog.tenant.test")
                .header("x-original-uri", "/")
                .header("x-original-method", "GET")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(other_tenant_auth.status(), StatusCode::OK);
    assert!(
        !other_tenant_auth
            .headers()
            .contains_key("x-silkgate-inject-sdk")
    );

    // 2. Sibling CORS `OPTIONS` preflight strips `x-silkgate-sig` in `x-silkgate-clean-acrh`:
    let sibling_preflight_auth = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::HOST, "api.example.test")
                .header("x-original-host", "api.example.test")
                .header("x-original-uri", "/v1/chat")
                .header("x-original-method", "OPTIONS")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "authorization, x-silkgate-sig, content-type",
                )
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sibling_preflight_auth.status(), StatusCode::OK);
    assert_eq!(
        sibling_preflight_auth
            .headers()
            .get("x-silkgate-clean-acrh")
            .and_then(|v| v.to_str().ok()),
        Some("authorization, content-type")
    );
    assert_eq!(
        sibling_preflight_auth
            .headers()
            .get("x-silkgate-cors-preflight")
            .and_then(|v| v.to_str().ok()),
        Some("http://www.example.test")
    );

    // Non-sibling `OPTIONS` preflight preserves `Access-Control-Request-Headers` verbatim and omits `x-silkgate-cors-preflight`:
    let thirdparty_preflight_auth = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::HOST, "api.example.test")
                .header("x-original-host", "api.example.test")
                .header("x-original-uri", "/v1/chat")
                .header("x-original-method", "OPTIONS")
                .header(header::ORIGIN, "http://evil.attacker.test")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "authorization, x-silkgate-sig",
                )
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(thirdparty_preflight_auth.status(), StatusCode::OK);
    assert_eq!(
        thirdparty_preflight_auth
            .headers()
            .get("x-silkgate-clean-acrh")
            .and_then(|v| v.to_str().ok()),
        Some("authorization, x-silkgate-sig")
    );
    assert!(
        !thirdparty_preflight_auth
            .headers()
            .contains_key("x-silkgate-cors-preflight")
    );

    // 3. Unsigned `POST /v1/chat` subrequest returns `401` with `x-silkgate-sig-error: 1` AND sibling CORS headers:
    let unsigned_post_auth = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::HOST, "api.example.test")
                .header("x-original-host", "api.example.test")
                .header("x-original-uri", "/v1/chat")
                .header("x-original-method", "POST")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unsigned_post_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unsigned_post_auth
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        unsigned_post_auth
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://www.example.test")
    );

    // 4. Signed `POST /v1/chat` subrequest returns `200 OK` with `x-silkgate-cors-actual: http://www.example.test`:
    let init_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(init_res.status(), StatusCode::OK);
    let material: SdkInitMaterial =
        serde_json::from_slice(&init_res.into_body().collect().await?.to_bytes())?;
    let sig = mint_compound_sig(&material, "POST", "api.example.test", "/v1/chat", 1);

    let signed_post_auth = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::HOST, "api.example.test")
                .header("x-original-host", "api.example.test")
                .header("x-original-uri", "/v1/chat")
                .header("x-original-method", "POST")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-silkgate-sig", &sig)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(signed_post_auth.status(), StatusCode::OK);
    assert_eq!(
        signed_post_auth
            .headers()
            .get("x-silkgate-cors-actual")
            .and_then(|v| v.to_str().ok()),
        Some("http://www.example.test")
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
