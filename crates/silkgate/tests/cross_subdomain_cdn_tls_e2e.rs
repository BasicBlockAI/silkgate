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

    let _ = shutdown_tx.send(true);
    Ok(())
}
