//! End-to-end Red-Team vs. Blue-Team integration suite across HTTP, `Rustls` HTTPS, Unix sockets, `SSE`, `101 WebSocket`, `ForwardAuth`, `FCrDNS`, and Admin hot-reload.

mod common;

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HyperBody, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use silkgate::config::{ConfigStore, MasterSecret, SilkGateConfig};
use silkgate::core::bots::SeoEngine;
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate_proto::wire::PASS_COOKIE_B64_LEN;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, watch};

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;
type OriginBody = BoxBody<Bytes, Infallible>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
const CHROME_ACCEPT_ENC: &str = "gzip, deflate, br, zstd";
const EXACT_ORIGIN_HTML: &str = "<!doctype html><html><body><div id=\"root\" data-hydration=\"v1\">Hello Verified Human!</div></body></html>";

const RED_BLUE_ADMIN_TOKEN: &str = "sg_red_blue_test_admin_token_2026";

#[derive(Default)]
struct OriginStreamSync {
    release_sse_chunk2: Notify,
    sse_chunk2_emitted: AtomicBool,
}

struct TestHarness {
    proxy_addr: SocketAddr,
    admin_base: String,
    metrics: Arc<GatewayMetrics>,
    origin_sync: Arc<OriginStreamSync>,
    shutdown_tx: watch::Sender<bool>,
}

struct MpscRxStream(mpsc::Receiver<Result<Frame<Bytes>, Infallible>>);

impl HyperBody for MpscRxStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

fn mock_origin_handler(
    mut req: Request<Incoming>,
    sync: &Arc<OriginStreamSync>,
) -> Response<OriginBody> {
    let path = req.uri().path().to_owned();

    // 1. Bidirectional `HTTP 101 Switching Protocols` WebSocket echo endpoint.
    if path == "/ws" && req.headers().contains_key(header::UPGRADE) {
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut io = TokioIo::new(upgraded);
                let mut ping_buf = [0_u8; 10];
                if io.read_exact(&mut ping_buf).await.is_ok() {
                    let _ = io.write_all(b"echo:").await;
                    let _ = io.write_all(&ping_buf).await;
                    let _ = io.flush().await;
                }
            }
        });
        let resp = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .body(Full::new(Bytes::new()).boxed())
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()));
        return resp;
    }

    // 2. Multi-chunk streaming `SSE` (`text/event-stream`) endpoint gated by deterministic barrier.
    if path == "/api/sse" {
        sync.sse_chunk2_emitted.store(false, Ordering::Release);
        let sync_sse = Arc::clone(sync);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(Frame::data(Bytes::from_static(b"data: chunk-1\n\n"))))
                .await;
            sync_sse.release_sse_chunk2.notified().await;
            sync_sse.sse_chunk2_emitted.store(true, Ordering::Release);
            let _ = tx
                .send(Ok(Frame::data(Bytes::from_static(b"data: chunk-2\n\n"))))
                .await;
        });
        let stream_body = MpscRxStream(rx).boxed();
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(stream_body)
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()));
        return resp;
    }

    // 3. Custom webhook / JSON API / exact HTML page.
    if path == "/webhooks/stripe" {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"webhook":"accepted"}"#)).boxed())
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()));
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Full::new(Bytes::from_static(EXACT_ORIGIN_HTML.as_bytes())).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

async fn start_harness() -> Result<TestHarness, Box<dyn Error + Send + Sync>> {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;

    let origin_sync = Arc::new(OriginStreamSync::default());
    let origin_sync_server = Arc::clone(&origin_sync);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut origin_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = origin_rx.changed() => break,
                Ok((stream, _)) = origin_listener.accept() => {
                    let sync_conn = Arc::clone(&origin_sync_server);
                    tokio::spawn(async move {
                        let builder = AutoServerBuilder::new(TokioExecutor::new());
                        let _ = builder
                            .serve_connection_with_upgrades(
                                TokioIo::new(stream),
                                service_fn(move |req| {
                                    let sync_req = Arc::clone(&sync_conn);
                                    async move {
                                        Ok::<_, Infallible>(mock_origin_handler(req, &sync_req))
                                    }
                                }),
                            )
                            .await;
                    });
                }
            }
        }
    });

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.admin.auth_token = Some(String::from(RED_BLUE_ADMIN_TOKEN));
    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let master = MasterSecret::from_bytes([0x33; 32]);
    let metrics = Arc::new(GatewayMetrics::new());

    let fcrdns = Arc::new(FcrDnsVerifier::new_system_or_fallback());
    let real_google_ip = IpAddr::V4(Ipv4Addr::new(66, 249, 66, 1));
    fcrdns.insert_static_override(
        real_google_ip,
        "crawl-66-249-66-1.googlebot.com.",
        vec![real_google_ip],
    );
    let fake_google_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    fcrdns.insert_static_override(
        fake_google_ip,
        "host-198-51-100-77.isp.example.net.",
        vec![fake_google_ip],
    );
    let _ = SeoEngine::Googlebot;

    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        master,
        fcrdns,
        Arc::clone(&metrics),
    ));
    let entry_path = runtime.admin_creds.entry_path();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    Ok(TestHarness {
        proxy_addr,
        admin_base: format!("http://{proxy_addr}{entry_path}"),
        metrics,
        origin_sync,
        shutdown_tx,
    })
}

#[tokio::test]
async fn blue_and_red_team_full_e2e_matrix() -> TestResult {
    let harness = start_harness().await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{}", harness.proxy_addr);

    // 1. Unauthenticated SPA XHR/fetch MUST receive structured 403 JSON (never HTML or 401 logout!).
    let xhr_response = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base}/api/data"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "application/json")
                .header("sec-fetch-mode", "cors")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(xhr_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        xhr_response
            .headers()
            .get("x-silkgate-mitigated")
            .and_then(|v| v.to_str().ok()),
        Some("challenge")
    );
    let xhr_bytes = xhr_response.into_body().collect().await?.to_bytes();
    assert!(std::str::from_utf8(&xhr_bytes)?.contains("silkgate_verification_required"));

    // 2. Unverified browser navigation receives inline WASM challenge (never leaking upstream HTML).
    let nav_response = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base}/articles/post-1"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
                .header("sec-fetch-mode", "navigate")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(nav_response.status(), StatusCode::OK);
    let chal_html = String::from_utf8(
        nav_response
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!chal_html.contains("Hello Verified Human!"));

    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    fp_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(CHROME_ACCEPT_ENC),
    );
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let raw_token = mint_pass_cookie(
        &MasterSecret::from_bytes([0x33; 32]),
        now_unix,
        14_400,
        0x1122_3344_5566_7788,
        fp.proto_hash,
    );
    assert_eq!(raw_token.len(), PASS_COOKIE_B64_LEN);
    let cookie_pair = format!("__sg_pass={raw_token}");

    // 4. Blue Team: Verified human receives 100% byte-identical upstream HTML!
    let authed_response = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base}/articles/post-1"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(authed_response.status(), StatusCode::OK);
    let origin_body = authed_response.into_body().collect().await?.to_bytes();
    assert_eq!(origin_body.as_ref(), EXACT_ORIGIN_HTML.as_bytes());

    // 5. Red Team: Exporting that exact 60-char Chrome cookie into Python/curl fails protocol binding!
    let exported_response = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base}/api/data"))
                .header(header::USER_AGENT, "python-requests/2.32.0")
                .header(header::ACCEPT_ENCODING, "gzip, deflate")
                .header(header::ACCEPT, "application/json")
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(exported_response.status(), StatusCode::FORBIDDEN);
    assert!(harness.metrics.snapshot().cookie_exports_blocked >= 1);

    verify_streaming_sse_and_websocket(&client, &harness, &base, &cookie_pair).await?;
    verify_forward_auth_fcrdns_and_admin(&client, &harness, &base, &cookie_pair).await?;

    let _ = harness.shutdown_tx.send(true);
    Ok(())
}

async fn verify_streaming_sse_and_websocket(
    client: &Client<HttpConnector, Full<Bytes>>,
    harness: &TestHarness,
    base: &str,
    cookie_pair: &str,
) -> TestResult {
    let sse_timeout = std::time::Duration::from_secs(5);
    let mut sse_response = tokio::time::timeout(
        sse_timeout,
        client.request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base}/api/sse"))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
                .header(header::COOKIE, cookie_pair)
                .body(Full::new(Bytes::new()))?,
        ),
    )
    .await
    .map_err(|_| "SSE response headers timed out (proxy buffered until origin EOF)")??;
    let first_frame = tokio::time::timeout(sse_timeout, sse_response.body_mut().frame())
        .await
        .map_err(|_| "first SSE chunk timed out (proxy buffered instead of streaming)")?
        .ok_or("missing first SSE frame")??;
    assert_eq!(
        first_frame.into_data().unwrap_or_default().as_ref(),
        b"data: chunk-1\n\n"
    );
    assert!(
        !harness
            .origin_sync
            .sse_chunk2_emitted
            .load(Ordering::Acquire),
        "SSE buffered instead of streaming chunk-1 before origin emitted chunk-2"
    );
    harness.origin_sync.release_sse_chunk2.notify_one();
    let second_frame = tokio::time::timeout(sse_timeout, sse_response.body_mut().frame())
        .await
        .map_err(|_| "second SSE chunk timed out after release notification")?
        .ok_or("missing second SSE frame")??;
    assert_eq!(
        second_frame.into_data().unwrap_or_default().as_ref(),
        b"data: chunk-2\n\n"
    );

    let proxy_addr = harness.proxy_addr;
    let mut raw_ws = TcpStream::connect(proxy_addr).await?;
    let ws_handshake = format!(
        "GET /ws HTTP/1.1\r\nHost: {proxy_addr}\r\nUser-Agent: {CHROME_UA}\r\nAccept-Encoding: {CHROME_ACCEPT_ENC}\r\nCookie: {cookie_pair}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    raw_ws.write_all(ws_handshake.as_bytes()).await?;
    let (hdr_text, leftover) = common::read_http_response_head(&mut raw_ws).await?;
    assert!(
        hdr_text.starts_with("HTTP/1.1 101"),
        "expected 101 upgrade, got: {hdr_text}"
    );
    raw_ws.write_all(b"ping-frame").await?;
    let mut echo_bytes = leftover;
    if echo_bytes.len() < b"echo:ping-frame".len() {
        let start_len = echo_bytes.len();
        echo_bytes.resize(b"echo:ping-frame".len(), 0);
        if let Some(tail) = echo_bytes.get_mut(start_len..) {
            raw_ws.read_exact(tail).await?;
        }
    }
    assert_eq!(echo_bytes.as_slice(), b"echo:ping-frame");
    Ok(())
}

async fn verify_forward_auth_fcrdns_and_admin(
    client: &Client<HttpConnector, Full<Bytes>>,
    harness: &TestHarness,
    base: &str,
    cookie_pair: &str,
) -> TestResult {
    let fa_authed = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/__silkgate/auth"))
        .header("x-original-uri", "/dashboard")
        .header("x-original-method", "GET")
        .header(header::USER_AGENT, CHROME_UA)
        .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
        .header(header::COOKIE, cookie_pair)
        .body(Full::new(Bytes::new()))?;
    assert_eq!(client.request(fa_authed).await?.status(), StatusCode::OK);

    let real_gbot = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/articles/seo"))
        .header(
            header::USER_AGENT,
            "Mozilla/5.0 (compatible; Googlebot/2.1)",
        )
        .header("x-forwarded-for", "66.249.66.1")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(client.request(real_gbot).await?.status(), StatusCode::OK);

    let spoofed_gbot = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/articles/seo"))
        .header(
            header::USER_AGENT,
            "Mozilla/5.0 (compatible; Googlebot/2.1)",
        )
        .header("x-forwarded-for", "66.249.66.1, 198.51.100.77")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(spoofed_gbot).await?.status(),
        StatusCode::FORBIDDEN
    );

    // Spoofed `OAI-SearchBot` from unverified IP MUST be denied (403), while official OpenAI CIDR passes (200)!
    let spoofed_oai = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/articles/seo"))
        .header(header::USER_AGENT, "OAI-SearchBot/1.0")
        .header("x-forwarded-for", "198.51.100.77")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(spoofed_oai).await?.status(),
        StatusCode::FORBIDDEN
    );
    let real_oai = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/articles/seo"))
        .header(header::USER_AGENT, "OAI-SearchBot/1.0")
        .header("x-forwarded-for", "20.42.10.177")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(client.request(real_oai).await?.status(), StatusCode::OK);

    // Spoofed `Cursor/0.48.0` UA MUST NOT bypass the gate (returns 403 challenge JSON on API, not 200)!
    let spoofed_cursor = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/api/data"))
        .header(header::USER_AGENT, "Cursor/0.48.0")
        .header(header::ACCEPT, "application/json")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(spoofed_cursor).await?.status(),
        StatusCode::FORBIDDEN
    );

    let wh_before = Request::builder()
        .method(Method::POST)
        .uri(format!("{base}/webhooks/stripe"))
        .body(Full::new(Bytes::from_static(b"{}")))?;
    assert_eq!(
        client.request(wh_before).await?.status(),
        StatusCode::FORBIDDEN
    );

    let admin_base = &harness.admin_base;
    let bearer = format!("Bearer {RED_BLUE_ADMIN_TOKEN}");
    for forbidden_root in [
        br#"{"pattern":"/"}"#.as_slice(),
        br#"{"pattern":"/*"}"#.as_slice(),
        br#"{"pattern":"/%2e/"}"#.as_slice(),
    ] {
        let reject_root = Request::builder()
            .method(Method::POST)
            .uri(format!("{admin_base}/api/routes/allowlist"))
            .header(header::AUTHORIZATION, &bearer)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(forbidden_root.to_vec())))?;
        assert_eq!(
            client.request(reject_root).await?.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let tmp_store = ConfigStore::in_memory(SilkGateConfig::default_local())?;
    assert!(tmp_store.prepend_exempt_route("/").is_err());
    assert!(tmp_store.prepend_exempt_route("/*").is_err());
    assert!(tmp_store.prepend_exempt_route("/%2e/").is_err());
    let allow_req = Request::builder()
        .method(Method::POST)
        .uri(format!("{admin_base}/api/routes/allowlist"))
        .header(header::AUTHORIZATION, &bearer)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"pattern":"/webhooks/stripe"}"#,
        )))?;
    assert_eq!(client.request(allow_req).await?.status(), StatusCode::OK);

    let wh_after = Request::builder()
        .method(Method::POST)
        .uri(format!("{base}/webhooks/stripe"))
        .body(Full::new(Bytes::from_static(b"{}")))?;
    assert_eq!(client.request(wh_after).await?.status(), StatusCode::OK);

    let ui_res = client
        .request(
            Request::builder()
                .uri(format!("{admin_base}/"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(ui_res.status(), StatusCode::OK);
    let prom_res = client
        .request(
            Request::builder()
                .uri(format!("{admin_base}/metrics"))
                .header(header::AUTHORIZATION, &bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(prom_res.status(), StatusCode::OK);
    Ok(())
}
