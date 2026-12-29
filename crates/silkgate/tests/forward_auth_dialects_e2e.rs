//! End-to-end tests for Dual-Dialect `ForwardAuth` (`Caddy forward_auth` & `Traefik ForwardAuth`
//! vs. stock `Nginx auth_request`), covering open-redirect protection, silent cookie renewal,
//! `X-Silkgate-*` identity headers, `X-Silkgate-Sig` dynamic API signing, and `429` status mapping.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
const MODERN_ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";

#[tokio::test]
async fn caddy_and_traefik_forward_auth_redirect_dialect_renewal_rate_limit_and_dynamic_sig()
-> TestResult {
    let master = MasterSecret::from_bytes([0x6C; 32]);
    let mut config = SilkGateConfig::default_local();
    config.server.expose_identity_headers = true;
    config.security.cookie_ttl_secs = 120;
    config.routes = vec![
        RouteRule {
            host: None,
            pattern: String::from("/api/pay/*"),
            level: RouteGateLevel::Silent,
            session_rpm: None,
            require_dynamic_sig: true,
        },
        RouteRule {
            host: None,
            pattern: String::from("/api/limited/*"),
            level: RouteGateLevel::Silent,
            session_rpm: Some(1),
            require_dynamic_sig: false,
        },
        RouteRule::new("/private/*", RouteGateLevel::Silent),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let runtime_for_server = Arc::clone(&runtime);
    let trusted_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime_for_server, trusted_rx).await;
    });

    // Also spawn an untrusted public peer listener to prove `X-Forwarded-Host: evil.attacker.example`
    // is NEVER echoed into `Location` (zero open-redirect vulnerability):
    let untrusted_listener = TcpListener::bind("127.0.0.1:0").await?;
    let untrusted_addr = untrusted_listener.local_addr()?;
    let untrusted_runtime = Arc::clone(&runtime);
    let mut untrusted_rx = shutdown_rx;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = untrusted_rx.changed() => break,
                Ok((stream, _)) = untrusted_listener.accept() => {
                    let connection_runtime = Arc::clone(&untrusted_runtime);
                    tokio::spawn(async move {
                        let public_peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)), 54000),
                            terminated_tls: false,
                        };
                        let service = service_fn(move |request| {
                            handle_proxy_request(Arc::clone(&connection_runtime), public_peer, None, request)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");

    verify_forward_auth_header_authority(&client, &base).await?;
    verify_forward_auth_open_redirect_and_ajax(&client, &base, untrusted_addr).await?;

    // 3. Aging cookie (`issued 80s ago` on `ttl=120s`) emits silent-renewal `Set-Cookie` + `X-Silkgate-*` identity headers:
    let mut fingerprint_headers = HeaderMap::new();
    fingerprint_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    fingerprint_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(MODERN_ACCEPT_ENCODING),
    );
    let fingerprint = extract_protocol_fingerprint(None, true, &fingerprint_headers, None);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let aging_token = mint_pass_cookie(
        &runtime.master_secret,
        now_secs.saturating_sub(80),
        120,
        0x7788_99AA_BBCC_DDEE,
        fingerprint.proto_hash,
    );
    let cookie_header = format!("__sg_pass={aging_token}");

    let renewed_nav = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?mode=redirect"))
                .header("x-forwarded-uri", "/account")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-proto", "https")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(renewed_nav.status(), StatusCode::OK);
    assert!(
        renewed_nav
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|cookie_str| cookie_str.contains("; Secure"))
    );
    assert_eq!(
        renewed_nav
            .headers()
            .get("x-silkgate-traffic-class")
            .and_then(|value| value.to_str().ok()),
        Some("human")
    );
    assert_eq!(
        renewed_nav
            .headers()
            .get("x-silkgate-session")
            .and_then(|value| value.to_str().ok()),
        Some("778899aabbccddee")
    );

    // 3b. Active SPA `fetch/XHR` (`Sec-Fetch-Site: same-origin` + `Sec-Fetch-Dest: empty`) also silently
    //     renews aging cookies past half-TTL, whereas static image subresources (`Sec-Fetch-Dest: image`) do not:
    let renewed_spa_fetch = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?mode=redirect"))
                .header("x-forwarded-uri", "/api/stats")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-proto", "https")
                .header("sec-fetch-mode", "cors")
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-dest", "empty")
                .header(header::ACCEPT, "application/json")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(renewed_spa_fetch.status(), StatusCode::OK);
    assert!(renewed_spa_fetch.headers().contains_key(header::SET_COOKIE));

    let static_subresource = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?mode=redirect"))
                .header("x-forwarded-uri", "/private/thumb.png")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-proto", "https")
                .header("sec-fetch-mode", "no-cors")
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-dest", "image")
                .header(header::ACCEPT, "image/png")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(static_subresource.status(), StatusCode::OK);
    assert!(
        !static_subresource
            .headers()
            .contains_key(header::SET_COOKIE)
    );

    // 3c. M8 Blue Team: `/__silkgate/sdk-init` uses the shared 4-cookie selector so a stale Domain
    //     cookie preceding a valid host cookie still initializes the SDK cleanly:
    let shadowed_cookies = format!("__sg_pass=stale_domain_cookie_value; {cookie_header}");
    let sdk_init_ok = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/sdk-init"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &shadowed_cookies)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sdk_init_ok.status(), StatusCode::OK);

    // 4. Dynamic API signature + `session_rpm = 1` across `Caddy/Traefik` (`429`) vs `Nginx` (`401` + `X-Silkgate-Retry-After`):
    verify_forward_auth_dynamic_sig_and_rate_dialects(&client, &base, &cookie_header).await?;

    let _ = shutdown_tx.send(true);
    Ok(())
}

async fn verify_forward_auth_header_authority(
    client: &Client<HttpConnector, Full<Bytes>>,
    base: &str,
) -> TestResult {
    // 1a. Trusted Caddy/Traefik `X-Forwarded-Uri` + `X-Forwarded-Host` on explicit `?dialect=caddy` -> qualified external `302` URL:
    let caddy_nav = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?dialect=caddy"))
                .header("x-forwarded-uri", "/checkout?plan=team&currency=USD")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-host", "pay.example.com")
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(caddy_nav.status(), StatusCode::FOUND);
    assert_eq!(
        caddy_nav
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some(
            "https://pay.example.com/__silkgate/challenge?return_to=/checkout?plan=team&currency=USD"
        )
    );

    // 1a-ii. H1 Red Team: Smuggling `X-Original-URI: /robots.txt` onto `?dialect=caddy` MUST be ignored
    //        (never bypassing protection on `X-Forwarded-Uri: /checkout`), while missing/conflicting
    //        authoritative headers fail closed (`403`) instead of defaulting to `"/"`:
    let smuggled_caddy = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?dialect=caddy"))
                .header("x-original-uri", "/robots.txt")
                .header("x-original-method", "GET")
                .header("x-forwarded-uri", "/checkout")
                .header("x-forwarded-method", "GET")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(smuggled_caddy.status(), StatusCode::FOUND);

    // Absolute-form URI with `/` inside query (`https://example.test?next=/robots.txt`) MUST evaluate
    // path `/` + query `next=/robots.txt` (preserving `return_to=/?next=/robots.txt` and never exempting `/robots.txt`):
    let abs_query_slash = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?dialect=traefik"))
                .header("x-forwarded-uri", "https://example.test?next=/robots.txt")
                .header("x-forwarded-method", "GET")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(abs_query_slash.status(), StatusCode::FOUND);
    assert_eq!(
        abs_query_slash
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("/__silkgate/challenge?return_to=/?next=/robots.txt")
    );

    let conflicting_uri = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?dialect=caddy"))
                .header("x-forwarded-uri", "/robots.txt")
                .header("x-forwarded-uri", "/checkout")
                .header("x-forwarded-method", "GET")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(conflicting_uri.status(), StatusCode::FORBIDDEN);

    for bad_uri in ["http://", "/a b"] {
        let malformed_uri_res = client
            .request(
                Request::builder()
                    .uri(format!("{base}/__silkgate/auth?dialect=caddy"))
                    .header("x-forwarded-uri", bad_uri)
                    .header("x-forwarded-method", "GET")
                    .header(header::USER_AGENT, CHROME_UA)
                    .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(malformed_uri_res.status(), StatusCode::FORBIDDEN);
    }

    let duplicate_identical_uri = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?dialect=caddy"))
                .header("x-forwarded-uri", "/robots.txt")
                .header("x-forwarded-uri", "/robots.txt")
                .header("x-forwarded-method", "GET")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(duplicate_identical_uri.status(), StatusCode::FORBIDDEN);

    let missing_nginx_headers = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth"))
                .header("x-forwarded-uri", "/robots.txt")
                .header("x-forwarded-method", "GET")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(missing_nginx_headers.status(), StatusCode::FORBIDDEN);
    Ok(())
}

async fn verify_forward_auth_open_redirect_and_ajax(
    client: &Client<HttpConnector, Full<Bytes>>,
    base: &str,
    untrusted_addr: SocketAddr,
) -> TestResult {
    // 1b. Red Team: untrusted peer spoofing `X-Forwarded-Host: evil.attacker.example` MUST receive a safe relative path!
    let spoofed_redirect = client
        .request(
            Request::builder()
                .uri(format!(
                    "http://{untrusted_addr}/__silkgate/auth?mode=redirect"
                ))
                .header("x-forwarded-uri", "/checkout")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-host", "evil.attacker.example")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(spoofed_redirect.status(), StatusCode::FOUND);
    assert_eq!(
        spoofed_redirect
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("/__silkgate/challenge?return_to=/checkout")
    );

    // 2. Caddy/Traefik AJAX `fetch` (`Sec-Fetch-Mode: cors`) -> `403 JSON` + `X-Silkgate-Mitigated: challenge` (never `302` HTML):
    let caddy_ajax = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?mode=redirect"))
                .header("x-forwarded-uri", "/api/pay/quote")
                .header("x-forwarded-method", "POST")
                .header("sec-fetch-mode", "cors")
                .header(header::ACCEPT, "application/json")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(caddy_ajax.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        caddy_ajax
            .headers()
            .get("x-silkgate-mitigated")
            .and_then(|v| v.to_str().ok()),
        Some("challenge")
    );
    assert!(!caddy_ajax.headers().contains_key(header::LOCATION));
    Ok(())
}

async fn verify_forward_auth_dynamic_sig_and_rate_dialects(
    client: &Client<HttpConnector, Full<Bytes>>,
    base: &str,
    cookie_header: &str,
) -> TestResult {
    // Missing `X-Silkgate-Sig` on `require_dynamic_sig = true` returns `403` (Caddy) and `401 + x-silkgate-sig-error: 1` (Nginx):
    let caddy_missing_sig = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?mode=redirect"))
                .header("x-forwarded-uri", "/api/pay/order?sku=1")
                .header("x-forwarded-method", "POST")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(caddy_missing_sig.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        caddy_missing_sig
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    let nginx_missing_sig = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth"))
                .header("x-original-uri", "/api/pay/order?sku=1")
                .header("x-original-method", "POST")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(nginx_missing_sig.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        nginx_missing_sig
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // `session_rpm = 1` across `Caddy/Traefik` (`429` + `Retry-After`) vs `Nginx` (`401` + `X-Silkgate-Retry-After`):
    let first_api = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?mode=redirect"))
                .header("x-forwarded-uri", "/api/limited/order")
                .header("x-forwarded-method", "POST")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(first_api.status(), StatusCode::OK);

    let caddy_429 = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth?mode=redirect"))
                .header("x-forwarded-uri", "/api/limited/order")
                .header("x-forwarded-method", "POST")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(caddy_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(caddy_429.headers().contains_key(header::RETRY_AFTER));

    let nginx_rate_response = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/auth"))
                .header("x-original-uri", "/api/limited/order")
                .header("x-original-method", "POST")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(nginx_rate_response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        nginx_rate_response
            .headers()
            .contains_key("x-silkgate-retry-after")
    );
    Ok(())
}
