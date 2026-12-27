//! End-to-end HTTP test for the experimental opt-in `Origin-Aware Auto-Gearbox` (`[gearbox]`).

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use silkgate::config::{ConfigStore, MasterSecret, SilkGateConfig};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::gearbox::{GearboxGear, GearboxSensitivity};
use silkgate::core::metrics::{GatewayMetrics, MetricsSnapshot};
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

async fn spawn_test_origin()
-> Result<(SocketAddr, watch::Sender<bool>), Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    tokio::spawn(async move {
                        let service = service_fn(|req| async move {
                            let response = match req.uri().path() {
                                "/sse" => {
                                    tokio::time::sleep(Duration::from_millis(40)).await;
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/event-stream")
                                        .body(Full::new(Bytes::from_static(b"data: chunk\n\n")))
                                }
                                "/fail" => Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(Full::new(Bytes::from_static(b"DB_OVERLOAD"))),
                                _ => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"HUMAN_OK"))),
                            };
                            Ok::<_, std::convert::Infallible>(
                                response.unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            }
        }
    });
    Ok((addr, shutdown_tx))
}

const GEARBOX_ADMIN_TOKEN: &str = "sg_gearbox_test_admin_token_2026";

struct TestStack {
    proxy_addr: SocketAddr,
    admin_base: String,
    metrics: Arc<GatewayMetrics>,
    master: MasterSecret,
    shutdown_tx: watch::Sender<bool>,
    origin_shutdown: watch::Sender<bool>,
}

async fn spawn_gateway_stack() -> Result<TestStack, Box<dyn Error + Send + Sync>> {
    let (origin_addr, origin_shutdown) = spawn_test_origin().await?;
    let mut initial_cfg = SilkGateConfig::default_local();
    initial_cfg.server.target = format!("http://{origin_addr}");
    initial_cfg.geoip.escalate_datacenter_asn = false;
    initial_cfg.admin.auth_token = Some(String::from(GEARBOX_ADMIN_TOKEN));
    assert!(
        !initial_cfg.gearbox.enabled,
        "experimental gearbox must default to disabled"
    );

    let store = Arc::new(ConfigStore::in_memory(initial_cfg)?);
    let master = MasterSecret::from_bytes([0x55; 32]);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x55; 32]),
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

    Ok(TestStack {
        proxy_addr,
        admin_base: format!("http://{proxy_addr}{entry_path}"),
        metrics,
        master,
        shutdown_tx,
        origin_shutdown,
    })
}

type HttpClient = Client<HttpConnector, Full<Bytes>>;

async fn put_admin_patch(
    client: &HttpClient,
    admin_base: &str,
    json_body: &'static [u8],
) -> Result<StatusCode, Box<dyn Error + Send + Sync>> {
    let response = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{admin_base}/api/config"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {GEARBOX_ADMIN_TOKEN}"),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(json_body)))?,
        )
        .await?;
    Ok(response.status())
}

async fn fetch_admin_metrics(
    client: &HttpClient,
    admin_base: &str,
) -> Result<MetricsSnapshot, Box<dyn Error + Send + Sync>> {
    let metrics_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{admin_base}/api/metrics"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {GEARBOX_ADMIN_TOKEN}"),
                )
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    Ok(serde_json::from_slice(
        &metrics_res.into_body().collect().await?.to_bytes(),
    )?)
}

#[tokio::test]
async fn opt_in_gearbox_ignores_sse_escalates_under_overload_and_hot_resets_via_admin_api()
-> TestResult {
    let stack = spawn_gateway_stack().await?;
    let proxy_addr = stack.proxy_addr;
    let admin_base = &stack.admin_base;
    let metrics = &stack.metrics;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static("Mozilla/5.0 Chrome/135.0"),
    );
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pass_cookie = mint_pass_cookie(&stack.master, now_unix, 14_400, 77_001, fp.proto_hash);

    // 1. Enable experimental `[gearbox]` via Admin `PUT /api/config`:
    assert_eq!(
        put_admin_patch(
            &client,
            admin_base,
            br#"{"gearbox":{"enabled":true,"sensitivity":"strict"}}"#
        )
        .await?,
        StatusCode::OK
    );

    // 2. Streaming `SSE` (`text/event-stream`) requests MUST NOT be recorded as origin latency samples:
    let sse_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/sse"))
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .header(header::COOKIE, format!("__sg_pass={pass_cookie}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sse_res.status(), StatusCode::OK);
    assert_eq!(metrics.gearbox.snapshot().fast_latency_ms, 0);

    // 3. Drive deterministic joint origin `5xx` + new-visitor surge across 3 completed seconds:
    let base_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_000, |d| d.as_secs())
        + 1;
    for sec in base_sec..(base_sec + 4) {
        for _ in 0..20 {
            metrics.gearbox.record_origin_sample(sec, 90_000, true);
            metrics.gearbox.record_new_visitor_event(sec);
        }
        let _ = metrics
            .gearbox
            .effective_gear(true, GearboxSensitivity::Strict, sec + 1);
    }
    assert_eq!(
        metrics.gearbox.snapshot().active_gear,
        GearboxGear::Escalated
    );

    // 4. Unverified visitor hitting `GET /` (`Silent` route) now receives Level 2 `Checkbox` (`"level":2`),
    //    while existing cookie-holding human continues receiving `200 OK` (`HUMAN_OK`) untouched!
    let escalated_visitor = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let challenge_html = String::from_utf8(
        escalated_visitor
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(
        challenge_html.contains("\"level\":2"),
        "expected Gearbox D2 to escalate Silent -> Checkbox level=2"
    );

    let authed_human = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/ok"))
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .header(header::COOKIE, format!("__sg_pass={pass_cookie}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(authed_human.status(), StatusCode::OK);
    assert_eq!(
        authed_human
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .as_ref(),
        b"HUMAN_OK"
    );

    // 5. Disabling `[gearbox]` via Admin `PUT /api/config` hot-resets gear to `Normal` (`"level":1`) in 0ms:
    assert_eq!(
        put_admin_patch(
            &client,
            admin_base,
            br#"{"gearbox":{"enabled":false,"sensitivity":"balanced"}}"#
        )
        .await?,
        StatusCode::OK
    );

    let snap = fetch_admin_metrics(&client, admin_base).await?;
    assert!(!snap.gearbox.enabled);
    assert_eq!(snap.gearbox.active_gear, GearboxGear::Normal);

    let normal_visitor = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/"))
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let normal_html = String::from_utf8(
        normal_visitor
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(normal_html.contains("\"level\":1"));

    let _ = stack.shutdown_tx.send(true);
    let _ = stack.origin_shutdown.send(true);
    Ok(())
}
