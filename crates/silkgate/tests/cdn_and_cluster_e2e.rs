//! End-to-end tests for Multi-Hop Terminating Public CDN + Local Proxy chains (`X-Forwarded-For`
//! right-to-left spoof stripping + Tier-3 binding) and Stateless Multi-Node Horizontal Clusters
//! (`master.key` <-> `SILKGATE_MASTER_SECRET` zero-Redis cookie & dynamic signature policy sharing).

mod common;

use std::convert::Infallible;
use std::error::Error;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use ipnet::IpNet;
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
const MODERN_ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn tier3_chrome_cookie_pair(master: &MasterSecret, session_id: u64) -> String {
    let mut headers = HeaderMap::new();
    headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(MODERN_ACCEPT_ENCODING),
    );
    let fingerprint = extract_protocol_fingerprint(None, true, &headers, None);
    let token = mint_pass_cookie(
        master,
        current_unix_secs(),
        14_400,
        session_id,
        fingerprint.proto_hash,
    );
    format!("__sg_pass={token}")
}

fn spawn_echo_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|request: Request<Incoming>| async move {
                            let read_header = |name: &str| {
                                request
                                    .headers()
                                    .get(name)
                                    .and_then(|value| value.to_str().ok())
                                    .unwrap_or("")
                            };
                            let summary = format!(
                                "host={}|xfp={}|xrip={}|path={}",
                                read_header(header::HOST.as_str()),
                                read_header("x-forwarded-proto"),
                                read_header("x-real-ip"),
                                request.uri().path(),
                            );
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(summary))))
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
async fn multi_hop_public_cdn_and_local_proxy_chain_extracts_true_client_ip_and_enforces_tier3()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_echo_origin(origin_listener, shutdown_rx.clone());

    let master = MasterSecret::from_bytes([0x7D; 32]);
    let cookie_pair = tier3_chrome_cookie_pair(&master, 0x1122_3344_5566_7788);

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.server.trusted_proxies = vec![
        IpNet::from_str("127.0.0.1/32")?,
        IpNet::from_str("173.245.48.0/20")?,
    ];
    config.security.deny_ips = vec![IpNet::from_str("198.51.100.77/32")?];
    config.rebuild_compiled_indexes();

    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{proxy_addr}");

    // 1. Blocked attacker `198.51.100.77` behind CDN `173.245.48.12` -> Local Nginx `127.0.0.1`
    //    prepends fake Googlebot `66.249.66.1`: right-to-left stripping resolves `198.51.100.77` -> `403`!
    let blocked_response = client
        .request(
            Request::builder()
                .uri(format!("{base}/articles"))
                .header(
                    header::USER_AGENT,
                    "Mozilla/5.0 (compatible; Googlebot/2.1)",
                )
                .header(
                    "x-forwarded-for",
                    "66.249.66.1, 198.51.100.77, 173.245.48.12",
                )
                .header("x-forwarded-proto", "https")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(blocked_response.status(), StatusCode::FORBIDDEN);

    // 2. Unauthenticated visitor `203.0.113.88` behind CDN `173.245.48.12` receives the challenge page:
    let challenge_response = client
        .request(
            Request::builder()
                .uri(format!("{base}/articles"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header("x-forwarded-for", "203.0.113.88, 173.245.48.12")
                .header("x-forwarded-proto", "https")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(challenge_response.status(), StatusCode::OK);
    let challenge_html = String::from_utf8(
        challenge_response
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!challenge_html.contains("xrip=203.0.113.88"));

    // 3. Verified Tier-3 visitor forwards cleanly while Python UA export with the same cookie is rejected:
    let ok_response = client
        .request(
            Request::builder()
                .uri(format!("{base}/articles"))
                .header(header::HOST, "news.example.com")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_pair)
                .header("x-forwarded-for", "203.0.113.88, 173.245.48.12")
                .header("x-forwarded-proto", "https")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(ok_response.status(), StatusCode::OK);
    let ok_text = String::from_utf8(ok_response.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(ok_text.contains("host=news.example.com|xfp=https|xrip=203.0.113.88|"));

    let exported_response = client
        .request(
            Request::builder()
                .uri(format!("{base}/articles"))
                .header(header::HOST, "news.example.com")
                .header(header::ACCEPT, "application/json")
                .header(header::USER_AGENT, "python-requests/2.32")
                .header(header::COOKIE, &cookie_pair)
                .header("x-forwarded-for", "203.0.113.88, 173.245.48.12")
                .header("x-forwarded-proto", "https")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(exported_response.status(), StatusCode::FORBIDDEN);

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn stateless_multi_node_cluster_shares_pass_cookies_and_sdk_init_without_redis() -> TestResult
{
    let dir = common::TempTestDir::new("stateless-cluster")?;
    let key_file = dir.join("master.key");

    // Node A generates & persists `0600` `master.key`; Node B loads the exact hex text (as via `SILKGATE_MASTER_SECRET`):
    let secret_node_a = MasterSecret::load_or_create(&key_file)?;
    let persisted_hex = std::fs::read_to_string(&key_file)?;
    let secret_node_b = MasterSecret::decode_text(&persisted_hex)?;
    let cookie_pair = tier3_chrome_cookie_pair(&secret_node_a, 0x9988_7766_5544_3322);

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_echo_origin(origin_listener, shutdown_rx.clone());

    let build_cluster_config = || {
        let mut config = SilkGateConfig::default_local();
        config.server.target = format!("http://{origin_addr}");
        config.security.cookie_domain = Some(String::from("example.com"));
        config.routes = vec![
            RouteRule {
                host: None,
                pattern: String::from("/api/cluster/*"),
                level: RouteGateLevel::Silent,
                session_rpm: None,
                require_dynamic_sig: true,
            },
            RouteRule::new("/*", RouteGateLevel::Silent),
        ];
        config
    };

    let runtime_a = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(build_cluster_config())?),
        secret_node_a,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let runtime_b = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(build_cluster_config())?),
        secret_node_b,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let listener_a = TcpListener::bind("127.0.0.1:0").await?;
    let addr_a = listener_a.local_addr()?;
    let rx_a = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener_a, None, runtime_a, rx_a).await;
    });

    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let addr_b = listener_b.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener_b, None, runtime_b, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Cookie minted on Node A works on Node A and seamlessly authenticates page & SDK bootstrap on Node B:
    let page_on_a = client
        .request(
            Request::builder()
                .uri(format!("http://{addr_a}/home"))
                .header(header::HOST, "www.example.com")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(page_on_a.status(), StatusCode::OK);

    let page_on_b = client
        .request(
            Request::builder()
                .uri(format!("http://{addr_b}/home"))
                .header(header::HOST, "docs.example.com")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(page_on_b.status(), StatusCode::OK);

    let sdk_init_b = client
        .request(
            Request::builder()
                .uri(format!("http://{addr_b}/__silkgate/sdk-init"))
                .header(header::HOST, "api.example.com")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sdk_init_b.status(), StatusCode::OK);

    // 2. Unsigned call to `require_dynamic_sig = true` route on Node B is rejected (`403` + `x-silkgate-sig-error: 1`):
    let unsigned_api_on_b = client
        .request(
            Request::builder()
                .uri(format!("http://{addr_b}/api/cluster/items?limit=20"))
                .header(header::HOST, "api.example.com")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unsigned_api_on_b.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        unsigned_api_on_b
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
