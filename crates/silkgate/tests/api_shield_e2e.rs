//! End-to-end Red/Blue tests for Per-Request Dynamic API Signing (`/__silkgate/sdk.js`,
//! `/__silkgate/sdk-init`, `X-Silkgate-Sig` `ReplayWindow`) and NAT-safe `session_rpm` rate limiting.

use std::convert::Infallible;
use std::error::Error;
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
    AdminConfigPatch, ConfigStore, MasterSecret, ProtectionMode, RouteGateLevel, RouteRule,
    SilkGateConfig,
};
use silkgate::core::api_shield::SdkInitMaterial;
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";

fn spawn_api_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|request: Request<Incoming>| async move {
                            let leaked_sig = request
                                .headers()
                                .get("x-silkgate-sig")
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or("");
                            let body = format!(
                                "ok|sig_leaked={}|uri={}",
                                !leaked_sig.is_empty(),
                                request.uri()
                            );
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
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

fn spawn_simulated_nat_proxy(
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    shared_nat_ip: Ipv4Addr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    let runtime_clone = Arc::clone(&runtime);
                    tokio::spawn(async move {
                        let peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(shared_nat_ip), 51200),
                            terminated_tls: false,
                        };
                        let service = service_fn(move |request| {
                            handle_proxy_request(Arc::clone(&runtime_clone), peer, None, request)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn dynamic_api_sig_sdk_blocks_cookie_theft_replays_tampering_and_strips_header() -> TestResult
{
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_api_origin(origin_listener, shutdown_rx.clone());

    let master = MasterSecret::from_bytes([0x6B; 32]);
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    let fingerprint = extract_protocol_fingerprint(None, false, &fp_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let pass_token = mint_pass_cookie(
        &master,
        now_unix,
        14_400,
        0xCAFE_BABE_1111_2222,
        fingerprint.proto_hash,
    );
    let cookie_header = format!("__sg_pass={pass_token}");

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.routes = vec![
        RouteRule {
            host: None,
            pattern: String::from("/api/protected/*"),
            level: RouteGateLevel::Silent,
            session_rpm: None,
            require_dynamic_sig: true,
        },
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_simulated_nat_proxy(
        proxy_listener,
        Arc::clone(&runtime),
        Ipv4Addr::new(198, 51, 100, 50),
        shutdown_rx,
    );

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. `/__silkgate/sdk.js` serves minified JS; `/__silkgate/sdk-init` requires valid TLS-bound cookie:
    //    Also verify unauthenticated W3C CORS preflight (`OPTIONS`) & RFC 8555 ACME HTTP-01 pass cleanly,
    //    while bare `OPTIONS` or arbitrary `/.well-known/*` routes stay protected!
    let cors_preflight_res = client
        .request(
            Request::builder()
                .method(Method::OPTIONS)
                .uri(format!("http://{proxy_addr}/api/protected/quotes"))
                .header(header::ORIGIN, "https://www.example.com")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(cors_preflight_res.status(), StatusCode::OK);

    let bare_options_res = client
        .request(
            Request::builder()
                .method(Method::OPTIONS)
                .uri(format!("http://{proxy_addr}/api/protected/quotes"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(bare_options_res.status(), StatusCode::FORBIDDEN);

    let acme_res = client
        .request(
            Request::builder()
                .uri(format!(
                    "http://{proxy_addr}/.well-known/acme-challenge/LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
                ))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(acme_res.status(), StatusCode::OK);

    let non_acme_wellknown = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/.well-known/custom-private"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(non_acme_wellknown.status(), StatusCode::FORBIDDEN);

    let sdk_js_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk.js"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sdk_js_res.status(), StatusCode::OK);
    let sdk_js_body = sdk_js_res.into_body().collect().await?.to_bytes();
    assert!(sdk_js_body.len() > 500);

    let unauth_init = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth_init.status(), StatusCode::FORBIDDEN);

    let wrong_ua_init = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::USER_AGENT, "python-requests/2.32")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(wrong_ua_init.status(), StatusCode::FORBIDDEN);

    let valid_init = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(valid_init.status(), StatusCode::OK);
    let init_bytes = valid_init.into_body().collect().await?.to_bytes();
    let material: SdkInitMaterial = serde_json::from_slice(&init_bytes)?;
    assert_eq!(material.k0_hex.len(), 16);

    // 2. Same-machine client holding valid cookie + matching UA/TLS profile,
    //    even spoofing `Sec-Fetch-Mode: navigate` & `Accept: text/html`, is rejected without `X-Silkgate-Sig`:
    let stolen_cookie_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/api/protected/quotes?page=1"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_header)
                .header(header::ACCEPT, "text/html")
                .header("sec-fetch-mode", "navigate")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(stolen_cookie_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        stolen_cookie_res
            .headers()
            .get("x-silkgate-mitigated")
            .and_then(|value| value.to_str().ok()),
        Some("challenge")
    );
    assert_eq!(
        stolen_cookie_res
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );

    // 3. Forged or malformed `X-Silkgate-Sig` values are rejected on both reverse proxy and `ForwardAuth`:
    let forged_hex = "00".repeat(32);
    let forged_proxy_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/api/protected/quotes?page=2"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_header)
                .header("x-silkgate-sig", &forged_hex)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(forged_proxy_res.status(), StatusCode::FORBIDDEN);

    let malformed_proxy_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/api/protected/quotes?page=3"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_header)
                .header("x-silkgate-sig", "not-valid-hex")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(malformed_proxy_res.status(), StatusCode::FORBIDDEN);

    let fwd_forged = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_header)
                .header("x-original-uri", "/api/protected/order?sku=42")
                .header("x-original-method", "POST")
                .header("x-silkgate-sig", &forged_hex)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(fwd_forged.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        fwd_forged
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );

    assert!(metrics.snapshot().dynamic_sigs_blocked >= 4);

    // 4. Hot-switching to `Observe` dry-run mode logs `observe_sig_403` and strips `X-Silkgate-Sig` upstream:
    store.apply_admin_patch(&AdminConfigPatch {
        protection_mode: Some(ProtectionMode::Observe),
        ..AdminConfigPatch::default()
    })?;
    let observed_unsigned = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/api/protected/quotes?page=88"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_header)
                .header("x-silkgate-sig", &forged_hex)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(observed_unsigned.status(), StatusCode::OK);
    let observed_body = String::from_utf8(
        observed_unsigned
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(observed_body.contains("sig_leaked=false"));
    assert!(
        metrics
            .recent_intercepts()
            .iter()
            .any(|record| record.action == "observe_sig_403")
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn nat_safe_per_session_route_rpm_throttles_abuser_without_collateral_damage_on_shared_ip()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_api_origin(origin_listener, shutdown_rx.clone());

    let master = MasterSecret::from_bytes([0x5A; 32]);
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    let fingerprint = extract_protocol_fingerprint(None, false, &fp_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());

    // Two coworkers behind the exact same corporate NAT IP `203.0.113.88`:
    let cookie_alice = format!(
        "__sg_pass={}",
        mint_pass_cookie(
            &master,
            now_unix,
            14_400,
            0xAAAA_1111,
            fingerprint.proto_hash
        )
    );
    let cookie_bob = format!(
        "__sg_pass={}",
        mint_pass_cookie(
            &master,
            now_unix,
            14_400,
            0xBBBB_2222,
            fingerprint.proto_hash
        )
    );

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.routes = vec![
        RouteRule {
            host: None,
            pattern: String::from("/api/chat/*"),
            level: RouteGateLevel::Silent,
            session_rpm: Some(3),
            require_dynamic_sig: false,
        },
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_simulated_nat_proxy(
        proxy_listener,
        Arc::clone(&runtime),
        Ipv4Addr::new(203, 0, 113, 88),
        shutdown_rx,
    );

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Alice sends 3 chat requests (`200 OK`), 4th hits `429 Too Many Requests` with `Retry-After`:
    for _ in 0..3 {
        let res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{proxy_addr}/api/chat/completions"))
                    .header(header::USER_AGENT, CHROME_UA)
                    .header(header::COOKIE, &cookie_alice)
                    .body(Full::new(Bytes::from_static(b"{}")))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
    }

    let throttled_alice = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/api/chat/completions"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_alice)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(throttled_alice.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled_alice.headers().contains_key(header::RETRY_AFTER));

    // ForwardAuth sidecar (`/__silkgate/auth`):
    // - Caddy/Traefik (`x-forwarded-uri`) returns native `429 + Retry-After`.
    // - Stock Nginx `auth_request` (`x-original-uri`) returns `401 + x-silkgate-retry-after` so Nginx
    //   `@silkgate_unauthorized` emits `429` without hitting `ngx_http_auth_request_module` `500` error!
    let throttled_alice_caddy = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth?mode=redirect"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_alice)
                .header("x-forwarded-uri", "/api/chat/completions")
                .header("x-forwarded-method", "POST")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        throttled_alice_caddy.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(
        throttled_alice_caddy
            .headers()
            .contains_key(header::RETRY_AFTER)
    );

    let throttled_alice_nginx = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_alice)
                .header("x-original-uri", "/api/chat/completions")
                .header("x-original-method", "POST")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(throttled_alice_nginx.status(), StatusCode::UNAUTHORIZED);
    assert!(
        throttled_alice_nginx
            .headers()
            .contains_key("x-silkgate-retry-after")
    );

    // 2. Bob on the EXACT SAME corporate NAT IP `203.0.113.88` sends 3 chat requests -> ALL 200 OK!
    for _ in 0..3 {
        let bob_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{proxy_addr}/api/chat/completions"))
                    .header(header::USER_AGENT, CHROME_UA)
                    .header(header::COOKIE, &cookie_bob)
                    .body(Full::new(Bytes::from_static(b"{}")))?,
            )
            .await?;
        assert_eq!(bob_res.status(), StatusCode::OK);
    }

    // 3. Alice browsing normal `/` routes without `session_rpm` is STILL 200 OK!
    let alice_home = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_alice)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(alice_home.status(), StatusCode::OK);

    // 4. Hot-switching to `Observe` dry-run mode logs `observe_rate_429` without blocking Alice:
    store.apply_admin_patch(&AdminConfigPatch {
        protection_mode: Some(ProtectionMode::Observe),
        ..AdminConfigPatch::default()
    })?;
    let observed_alice = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/api/chat/completions"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::COOKIE, &cookie_alice)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(observed_alice.status(), StatusCode::OK);
    assert!(
        metrics
            .recent_intercepts()
            .iter()
            .any(|record| record.action == "observe_rate_429")
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
