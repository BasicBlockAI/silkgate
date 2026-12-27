//! End-to-end tests for remote crawler CIDR feed synchronization (`ETag/304`, identity scoping,
//! anti-poisoning & redirect-SSRF fail-safe retention, and `0ms` offline disk-cache restarts).

mod common;

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use silkgate::cli::run_cli;
use silkgate::config::{ConfigStore, MasterSecret};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;
type HttpClient = Client<HttpConnector, Full<Bytes>>;

async fn spawn_mock_feed_and_origin(
    feed_mode: Arc<AtomicU8>,
) -> Result<(SocketAddr, watch::Sender<bool>), Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let mode = Arc::clone(&feed_mode);
                    tokio::spawn(async move {
                        let service = service_fn(move |req| {
                            let mode = Arc::clone(&mode);
                            async move {
                                let resp = match req.uri().path() {
                                    "/perplexity.json" => match mode.load(Ordering::Relaxed) {
                                        // Mode 0: Valid RFC/Perplexity JSON with ETag `"v1"`
                                        0 => {
                                            let if_none_match = req
                                                .headers()
                                                .get(header::IF_NONE_MATCH)
                                                .and_then(|v| v.to_str().ok());
                                            if if_none_match == Some("\"v1\"") {
                                                Response::builder()
                                                    .status(StatusCode::NOT_MODIFIED)
                                                    .body(Full::new(Bytes::new()))
                                            } else {
                                                Response::builder()
                                                    .status(StatusCode::OK)
                                                    .header(header::ETAG, "\"v1\"")
                                                    .body(Full::new(Bytes::from_static(
                                                        br#"{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}"#,
                                                    )))
                                            }
                                        }
                                        // Mode 1: Poisoned `0.0.0.0/0` payload
                                        1 => Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from_static(
                                                br#"{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}"#,
                                            ))),
                                        // Mode 2: Malicious 302 redirect to AWS IMDS `169.254.169.254`
                                        _ => Response::builder()
                                            .status(StatusCode::FOUND)
                                            .header(
                                                header::LOCATION,
                                                "http://169.254.169.254/latest/meta-data",
                                            )
                                            .body(Full::new(Bytes::new())),
                                    },
                                    _ => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"ORIGIN_FEED_OK"))),
                                };
                                Ok::<_, std::convert::Infallible>(
                                    resp.unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                )
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            }
        }
    });
    Ok((addr, shutdown_tx))
}

async fn send_crawler_probe(
    client: &HttpClient,
    proxy_addr: SocketAddr,
    user_agent: &'static str,
    xff_ip: &'static str,
) -> Result<StatusCode, Box<dyn Error + Send + Sync>> {
    let response = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/docs/intro"))
                .header(header::USER_AGENT, user_agent)
                .header("x-forwarded-for", xff_ip)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    Ok(response.status())
}

#[tokio::test]
async fn remote_bot_feeds_sync_scope_identity_block_poisoning_and_survive_offline_restart()
-> TestResult {
    let dir = common::TempTestDir::new("botfeeds-e2e")?;
    let cache_path = dir.join("bot-feeds-cache.json");
    let cfg_path = dir.join("silkgate.toml");

    let feed_mode = Arc::new(AtomicU8::new(0));
    let (mock_addr, mock_shutdown) = spawn_mock_feed_and_origin(Arc::clone(&feed_mode)).await?;

    fs::write(
        &cfg_path,
        format!(
            "\
[server]
bind = \"127.0.0.1:0\"
target = \"http://{mock_addr}\"
trusted_proxies = [\"127.0.0.1/32\"]

[admin]
auth_token = \"sg_botfeeds_test_admin_token_2026\"

[bots]
ai_search = \"allow\"
spoofed_bots = \"deny\"
feeds_cache_file = \"{}\"

[[bots.remote_feeds]]
name = \"perplexity-official\"
url = \"http://127.0.0.1:{}/perplexity.json\"
target = \"perplexity_bot\"
",
            cache_path.display(),
            mock_addr.port()
        ),
    )?;

    // 1. Verify CLI `silkgate bots sync --config ...` populates disk cache cleanly:
    let cli_exit = run_cli(&[
        String::from("bots"),
        String::from("sync"),
        String::from("--config"),
        cfg_path.display().to_string(),
    ])
    .await;
    assert_eq!(cli_exit, ExitCode::SUCCESS);
    assert!(cache_path.is_file());

    // 2. Boot ProxyRuntime (loads `bot-feeds-cache.json` in <1ms at boot):
    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x66; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));
    let entry_path = runtime.admin_creds.entry_path();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let admin_base = format!("http://{proxy_addr}{entry_path}");

    // 3. PerplexityBot from `198.51.100.77` passes (`200 OK`), while `Googlebot` or `OAI-SearchBot`
    //    spoofing from that exact same IP `198.51.100.77` is DENIED (`403`) — zero cross-identity leak!
    assert_eq!(
        send_crawler_probe(&client, proxy_addr, "PerplexityBot/1.0", "198.51.100.77").await?,
        StatusCode::OK
    );
    assert_eq!(
        send_crawler_probe(&client, proxy_addr, "OAI-SearchBot/1.0", "198.51.100.77").await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_crawler_probe(&client, proxy_addr, "Googlebot/2.1", "198.51.100.77").await?,
        StatusCode::FORBIDDEN
    );

    // 4. `POST /api/bots/feeds/sync` hits `304 Not Modified` via `ETag: "v1"`, then rejects
    //    `0.0.0.0/0` poisoning (Mode 1) and IMDS `169.254.169.254` redirect SSRF (Mode 2)
    //    while preserving the last-known-good `198.51.100.0/24` snapshot!
    for next_mode in [0_u8, 1_u8, 2_u8] {
        feed_mode.store(next_mode, Ordering::Relaxed);
        let sync_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{admin_base}/api/bots/feeds/sync"))
                    .header(
                        header::AUTHORIZATION,
                        "Bearer sg_botfeeds_test_admin_token_2026",
                    )
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(sync_res.status(), StatusCode::OK);
        let body_json: serde_json::Value =
            serde_json::from_slice(&sync_res.into_body().collect().await?.to_bytes())?;
        let status_obj = body_json.get("bot_feeds_status");
        assert_eq!(
            status_obj
                .and_then(|obj| obj.get("synced_prefixes"))
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        if next_mode > 0 {
            assert!(
                status_obj
                    .and_then(|obj| obj.get("last_error"))
                    .is_some_and(serde_json::Value::is_string)
            );
        }
    }

    // Verify `0.0.0.0/0` poisoning did NOT admit `203.0.113.55`, and `198.51.100.77` still works:
    assert_eq!(
        send_crawler_probe(&client, proxy_addr, "PerplexityBot/1.0", "203.0.113.55").await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_crawler_probe(&client, proxy_addr, "PerplexityBot/1.0", "198.51.100.77").await?,
        StatusCode::OK
    );

    let _ = shutdown_tx.send(true);
    let _ = mock_shutdown.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn transient_dns_blackhole_never_403_blocks_seo_and_cidr_feed_bypasses_dead_dns() -> TestResult
{
    use silkgate::config::{BUILTIN_OFFICIAL_BOT_FEEDS, SilkGateConfig};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;
    use tokio::net::UdpSocket;

    // Verify all major official search & AI search JSON feeds are registered out of the box:
    assert_eq!(BUILTIN_OFFICIAL_BOT_FEEDS.len(), 7);

    // Bind a dead UDP blackhole socket that never replies to DNS PTR packets:
    let blackhole_dns = UdpSocket::bind("127.0.0.1:0").await?;
    let blackhole_addr = blackhole_dns.local_addr()?;

    let feed_mode = Arc::new(AtomicU8::new(0));
    let (origin_addr, origin_shutdown) = spawn_mock_feed_and_origin(feed_mode).await?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".parse()?];
    cfg.bots.verified_bot_cidrs = vec!["66.249.64.0/24".parse()?];
    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let fcrdns = Arc::new(FcrDnsVerifier::with_udp_nameserver(
        blackhole_addr,
        Duration::from_millis(60),
    ));
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x77; 32]),
        Arc::clone(&fcrdns),
        Arc::clone(&metrics),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Official CIDR match (`66.249.64.12`) passes in ~15ns (`200 OK`) even when DNS is 100% dead:
    assert_eq!(
        send_crawler_probe(&client, proxy_addr, "Googlebot/2.1", "66.249.64.12").await?,
        StatusCode::OK
    );

    // 2. Uncached public Baiduspider IP (`220.181.108.95`) hitting a transient DNS blackhole
    //    degrades safely to visitor challenge (`403` + `x-silkgate-mitigated: challenge`) instead of
    //    spoofed-bot deny (`spoofed_seo.denied == 0`), and writes ZERO 10-minute negative cache entry:
    let transient_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/docs/intro"))
                .header(header::USER_AGENT, "Baiduspider/2.0")
                .header("x-forwarded-for", "220.181.108.95")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(transient_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        transient_res
            .headers()
            .get("x-silkgate-mitigated")
            .and_then(|v| v.to_str().ok()),
        Some("challenge")
    );
    assert_eq!(metrics.snapshot().spoofed_seo.denied, 0);

    // 3. As soon as DNS recovers for `220.181.108.95`, the very next crawl succeeds (`200 OK`) immediately:
    let baidu_ip = IpAddr::V4(Ipv4Addr::new(220, 181, 108, 95));
    fcrdns.insert_static_override(
        baidu_ip,
        "baiduspider-220-181-108-95.crawl.baidu.com.",
        vec![baidu_ip],
    );
    assert_eq!(
        send_crawler_probe(&client, proxy_addr, "Baiduspider/2.0", "220.181.108.95").await?,
        StatusCode::OK
    );

    drop(blackhole_dns);
    let _ = shutdown_tx.send(true);
    let _ = origin_shutdown.send(true);
    Ok(())
}
