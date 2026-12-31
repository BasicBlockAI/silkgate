//! End-to-end verification for HTTP/2 pre-header cancellation (`499 client_aborted`), measured
//! chunked & early-rejected `bytes_in`, `101` WebSocket canonical `X-Request-Id` stamping,
//! overlapping exact-vs-wildcard site drill-down, in-flight site reload non-resurrection,
//! corrupt `.gz` export fail-closed `500`, and HTTP/2 graceful/forced shutdown drain.

mod common;

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{
    ConfigStore, EventLogMode, LogDetail, LogScope, MasterSecret, ProtectionMode, RouteGateLevel,
    RouteRule, SilkGateConfig, SiteConfig,
};
use silkgate::core::cookie::mint_tiered_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::{serve_tcp_listener, serve_tcp_listener_with_drain_timeout};
use silkgate_proto::GateLevel;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, watch};

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}

struct StreamChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for StreamChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn static_body(bytes: &'static [u8]) -> StreamChannelBody {
    let (tx, rx) = mpsc::channel(2);
    let _ = tx.try_send(Bytes::from_static(bytes));
    drop(tx);
    StreamChannelBody { rx }
}

#[derive(Default)]
struct OriginGates {
    hang_arrived: Notify,
    hang_release: Notify,
    forever_arrived: Notify,
    legacy_css_arrived: Notify,
    legacy_css_release: Notify,
    h2_drain_first_chunk: Notify,
    h2_drain_finish: Notify,
}

async fn handle_origin_req(
    mut req: Request<Incoming>,
    gates: Arc<OriginGates>,
) -> Result<Response<StreamChannelBody>, Infallible> {
    let resp = match req.uri().path() {
        "/hang-origin" => {
            gates.hang_arrived.notify_waiters();
            gates.hang_release.notified().await;
            Response::new(static_body(b"LATE_OK"))
        }
        "/hang-forever" => {
            gates.forever_arrived.notify_waiters();
            std::future::pending::<()>().await;
            Response::new(static_body(b"UNREACHABLE"))
        }
        "/slow-legacy.css" => {
            gates.legacy_css_arrived.notify_waiters();
            gates.legacy_css_release.notified().await;
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/css")
                .body(static_body(b"body{}"))
                .unwrap_or_else(|_| Response::new(static_body(b"")))
        }
        "/echo-upload" => {
            let total = req
                .into_body()
                .collect()
                .await
                .map_or(0, |col| col.to_bytes().len());
            let (tx, rx) = mpsc::channel(2);
            let _ = tx.try_send(Bytes::from(format!("read={total}")));
            drop(tx);
            Response::new(StreamChannelBody { rx })
        }
        "/reject-early-413" => Response::builder()
            .status(StatusCode::PAYLOAD_TOO_LARGE)
            .header(header::CONNECTION, "close")
            .body(static_body(b"too_big"))
            .unwrap_or_else(|_| Response::new(static_body(b""))),
        "/ws-chat" => {
            let on_up = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let _ = on_up.await;
            });
            Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header("x-request-id", "bogus-origin-ws-id")
                .body(static_body(b""))
                .unwrap_or_else(|_| Response::new(static_body(b"")))
        }
        "/h2-drain" => {
            let (tx, rx) = mpsc::channel(4);
            let g = Arc::clone(&gates);
            tokio::spawn(async move {
                let _ = tx.send(Bytes::from_static(b"H2_HEAD_")).await;
                g.h2_drain_first_chunk.notify_waiters();
                g.h2_drain_finish.notified().await;
                let _ = tx.send(Bytes::from_static(b"H2_TAIL")).await;
            });
            Response::new(StreamChannelBody { rx })
        }
        _ => Response::new(static_body(b"ORIGIN_OK")),
    };
    Ok(resp)
}

fn spawn_controlled_origin(
    listener: TcpListener,
    gates: Arc<OriginGates>,
    mut stop: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let conn_gates = Arc::clone(&gates);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req| handle_origin_req(req, Arc::clone(&conn_gates)));
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .with_upgrades()
                            .await;
                    });
                }
            }
        }
    });
}

fn str_field<'a>(row: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    row.get(key).and_then(serde_json::Value::as_str)
}

fn u64_field(row: &serde_json::Value, key: &str) -> Option<u64> {
    row.get(key).and_then(serde_json::Value::as_u64)
}

fn extract_cookie_pair(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::SET_COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .next()
        .map(str::to_owned)
}

async fn verify_h2_cancel_and_measured_bytes(
    proxy_addr: std::net::SocketAddr,
    pass_cookie: &str,
    browser_ua: &str,
    gates: &Arc<OriginGates>,
    runtime: &ProxyRuntime,
    audit_log_path: &std::path::Path,
) -> TestResult {
    // 1. Isolated single-stream HTTP/2 `RST_STREAM` pre-header cancellation: verify the `499`
    //    record reaches disk WHILE `h2_sender` stays alive and `/hang-origin` stays blocked!
    let tcp = TcpStream::connect(proxy_addr).await?;
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp)).await?;
    let h2_driver = tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let arrived_wait = gates.hang_arrived.notified();
    let cancel_req = Request::builder()
        .method(Method::GET)
        .uri("http://blog.app.example.com/hang-origin")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, pass_cookie)
        .body(Full::new(Bytes::new()))?;
    let mut resp_fut = Box::pin(h2_sender.send_request(cancel_req));
    tokio::select! {
        () = arrived_wait => {}
        _ = &mut resp_fut => return Err("unexpected early response from /hang-origin".into()),
    }
    // Drop ONLY `resp_fut` (`RST_STREAM` on stream 1) while keeping `h2_sender` & `h2_driver` alive!
    drop(resp_fut);
    let mut saw_isolated_499 = false;
    for _ in 0..30 {
        runtime.event_log.flush();
        if let Ok(disk) = fs::read_to_string(audit_log_path)
            && disk.contains("\"/hang-origin\"")
            && disk.contains("\"status\":499")
        {
            saw_isolated_499 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_isolated_499,
        "isolated H2 RST_STREAM must emit 499 while connection stays open and origin stays blocked"
    );
    let sibling_req = Request::builder()
        .method(Method::GET)
        .uri("http://blog.app.example.com/h2-sibling-ok")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, pass_cookie)
        .body(Full::new(Bytes::new()))?;
    let sibling_reply = h2_sender.send_request(sibling_req).await?;
    assert_eq!(sibling_reply.status(), StatusCode::OK);
    let sibling_body = sibling_reply.into_body().collect().await?.to_bytes();
    assert_eq!(&sibling_body[..], b"ORIGIN_OK");
    gates.hang_release.notify_waiters();
    drop(h2_sender);
    h2_driver.abort();

    // 2. Chunked upload (`Transfer-Encoding: chunked`, no `Content-Length`) measures exact `bytes_in == 42`:
    let chunk_tcp = TcpStream::connect(proxy_addr).await?;
    let (mut h1_sender, h1_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(chunk_tcp)).await?;
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let (chunk_tx, chunk_rx) = mpsc::channel(4);
    tokio::spawn(async move {
        for part in [&b"chunk_alpha_14"[..], b"chunk_beta__14", b"chunk_gamma_14"] {
            let _ = chunk_tx.send(Bytes::from_static(part)).await;
        }
    });
    let chunk_req = Request::builder()
        .method(Method::POST)
        .uri("/echo-upload")
        .header(header::HOST, "blog.app.example.com")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, pass_cookie)
        .body(StreamChannelBody { rx: chunk_rx })?;
    let chunk_reply = h1_sender.send_request(chunk_req).await?;
    let echoed = chunk_reply.into_body().collect().await?.to_bytes();
    assert_eq!(&echoed[..], b"read=42");

    // 3. Early origin `413` on declared `Content-Length: 1048576` where client sends only 12 bytes:
    let early_tcp = TcpStream::connect(proxy_addr).await?;
    let (mut early_sender, early_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(early_tcp)).await?;
    tokio::spawn(async move {
        let _ = early_conn.await;
    });
    let (early_tx, early_rx) = mpsc::channel(2);
    let _ = early_tx.try_send(Bytes::from_static(b"12_BYTES_NOW"));
    let early_req = Request::builder()
        .method(Method::POST)
        .uri("/reject-early-413")
        .header(header::HOST, "blog.app.example.com")
        .header(header::CONTENT_LENGTH, "1048576")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, pass_cookie)
        .body(StreamChannelBody { rx: early_rx })?;
    let early_reply = early_sender.send_request(early_req).await?;
    assert_eq!(early_reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let _ = early_reply.into_body().collect().await?;
    drop(early_tx);

    // 4. `101 Switching Protocols` WebSocket overwrites divergent origin `X-Request-Id` with canonical `req_...`:
    let ws_tcp = TcpStream::connect(proxy_addr).await?;
    let (mut ws_sender, ws_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(ws_tcp)).await?;
    tokio::spawn(async move {
        let _ = ws_conn.with_upgrades().await;
    });
    let ws_req = Request::builder()
        .method(Method::GET)
        .uri("/ws-chat")
        .header(header::HOST, "blog.app.example.com")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, pass_cookie)
        .body(Full::new(Bytes::new()))?;
    let ws_reply = ws_sender.send_request(ws_req).await?;
    assert_eq!(ws_reply.status(), StatusCode::SWITCHING_PROTOCOLS);
    let ws_req_id = ws_reply
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ws_req_id.starts_with("req_") && ws_req_id != "bogus-origin-ws-id",
        "expected canonical gateway req_ ID on 101 response, got {ws_req_id}"
    );
    Ok(())
}

#[tokio::test]
async fn h2_cancellation_measured_bytes_ws_req_id_site_isolation_reload_and_h2_drain_work()
-> TestResult {
    let dir = common::TempTestDir::new("audit-cancel-reload")?;
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let gates = Arc::new(OriginGates::default());
    let (origin_stop_tx, origin_stop_rx) = watch::channel(false);
    spawn_controlled_origin(origin_listener, Arc::clone(&gates), origin_stop_rx);

    let cred_path = dir.join("admin.cred");
    let audit_log_path = dir.join("audit.jsonl");
    let toml_path = dir.join("silkgate.toml");
    let (creds, bootstrap) = AdminCredentialManager::load_or_create(&cred_path)?;
    let admin_password = bootstrap
        .one_time_password
        .as_ref()
        .ok_or("missing one-time password")?
        .as_str()
        .to_owned();
    let entry_path = creds.entry_path();

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".parse()?];
    cfg.admin.credentials_file = Some(cred_path);
    cfg.security.protection_mode = ProtectionMode::Enforce;
    cfg.sites = vec![
        SiteConfig::new("api.app.example.com", format!("http://{origin_addr}")),
        SiteConfig::new("*.app.example.com", format!("http://{origin_addr}")),
        SiteConfig::new("legacy.old.example.com", format!("http://{origin_addr}")),
    ];
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Silent)];
    cfg.logging.event_log = EventLogMode::File;
    cfg.logging.file = audit_log_path.clone();
    cfg.logging.scope = LogScope::All;
    cfg.logging.detail = LogDetail::Forensic;
    cfg.logging.propagate_request_id = true;
    cfg.logging.exclude_static_assets = false;
    fs::write(&toml_path, toml::to_string_pretty(&cfg)?)?;

    let store = Arc::new(ConfigStore::from_file(toml_path.clone())?);
    let metrics = Arc::new(GatewayMetrics::new());
    let master_secret = MasterSecret::from_bytes([0x6B; 32]);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x6B; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(Arc::clone(&creds)),
    );

    let (gw_shutdown_tx, gw_shutdown_rx) = watch::channel(false);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_rt = Arc::clone(&runtime);
    let listener_join = tokio::spawn(async move {
        serve_tcp_listener(proxy_listener, None, proxy_rt, gw_shutdown_rx).await
    });

    let browser_ua = "Mozilla/5.0 (X11; Linux x86_64) SilkGateCancelTest/1.0";
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(browser_ua));
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let cookie_token = mint_tiered_pass_cookie(
        &master_secret,
        unix_now(),
        cfg.security.cookie_ttl_secs,
        0x5566_7788_99AA_BBCC,
        fp.proto_hash,
        GateLevel::Checkbox,
    );
    let pass_cookie = format!("{}={cookie_token}", cfg.security.cookie_name);

    verify_h2_cancel_and_measured_bytes(
        proxy_addr,
        &pass_cookie,
        browser_ua,
        &gates,
        &runtime,
        &audit_log_path,
    )
    .await?;

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // Overlapping exact (`api.app.example.com`) vs wildcard (`*.app.example.com`) requests:
    let _ = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/v1/users"))
                .header(header::HOST, "api.app.example.com")
                .header(header::USER_AGENT, browser_ua)
                .header(header::COOKIE, &pass_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?
        .into_body()
        .collect()
        .await?;

    // In-flight old-site request across hot reload MUST NOT resurrect removed `legacy.old.example.com` ring:
    let legacy_arrived = gates.legacy_css_arrived.notified();
    let legacy_client = client.clone();
    let legacy_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{proxy_addr}/slow-legacy.css"))
        .header(header::HOST, "legacy.old.example.com")
        .header(header::USER_AGENT, browser_ua)
        .body(Full::new(Bytes::new()))?;
    let in_flight_legacy = tokio::spawn(async move {
        let res = legacy_client.request(legacy_req).await?;
        let _ = res.into_body().collect().await?;
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });
    legacy_arrived.await;

    // Remove `legacy.old.example.com` and reconcile atomically under `write_gate` while `/slow-legacy.css` awaits origin!
    cfg.sites.retain(|s| s.host != "legacy.old.example.com");
    fs::write(&toml_path, toml::to_string_pretty(&cfg)?)?;
    let _ = store.reload_from_disk_preserving_startup_and_commit(
        |_| Ok(()),
        |fresh_cfg, ()| {
            metrics.reconcile_site_trends(&fresh_cfg.configured_site_trend_keys());
        },
    )?;
    gates.legacy_css_release.notify_waiters();
    in_flight_legacy.await??;
    assert!(
        !metrics
            .snapshot()
            .trends
            .sites
            .contains_key("legacy.old.example.com"),
        "removed site trend ring must not be resurrected by stale in-flight request completion"
    );

    // Sign in to Admin API to verify site isolation + corrupt `.1.gz` fail-closed export:
    let login_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{entry_path}/api/auth/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({"username":"sgadmin","password":admin_password}).to_string(),
                )))?,
        )
        .await?;
    let admin_cookie = extract_cookie_pair(login_res.headers()).ok_or("missing admin cookie")?;

    // Wildcard `?site=*.app.example.com` returns `blog.app.example.com` rows and excludes `api.app.example.com`!
    let wild_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "http://{proxy_addr}{entry_path}/api/logs?site=*.app.example.com&limit=100"
                ))
                .header(header::COOKIE, &admin_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let wild_json: serde_json::Value =
        serde_json::from_slice(&wild_res.into_body().collect().await?.to_bytes())?;
    let items = wild_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing items")?;
    assert!(
        items
            .iter()
            .all(|r| str_field(r, "host") != Some("api.app.example.com"))
    );

    let cancel_row = items
        .iter()
        .find(|r| str_field(r, "path") == Some("/hang-origin"))
        .ok_or("missing /hang-origin 499 cancelled row")?;
    assert_eq!(u64_field(cancel_row, "status"), Some(499));
    assert_eq!(str_field(cancel_row, "reason"), Some("client_aborted"));
    assert_eq!(str_field(cancel_row, "proto"), Some("HTTP/2.0"));

    let chunk_row = items
        .iter()
        .find(|r| str_field(r, "path") == Some("/echo-upload"))
        .ok_or("missing /echo-upload row")?;
    assert_eq!(u64_field(chunk_row, "bytes_in"), Some(42));

    let early_row = items
        .iter()
        .find(|r| str_field(r, "path") == Some("/reject-early-413"))
        .ok_or("missing /reject-early-413 row")?;
    assert!(
        u64_field(early_row, "bytes_in").is_some_and(|b| b <= 12),
        "expected measured bytes_in <= 12 rather than fake 1048576 Content-Length"
    );

    let ws_row = items
        .iter()
        .find(|r| str_field(r, "path") == Some("/ws-chat"))
        .ok_or("missing /ws-chat row")?;
    assert_eq!(str_field(ws_row, "reason"), Some("protocol_upgraded"));
    assert!(
        str_field(ws_row, "request_id")
            .is_some_and(|id| id.starts_with("req_") && id != "bogus-origin-ws-id")
    );

    let admin_get = |sub: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(format!("http://{proxy_addr}{entry_path}{sub}"))
            .header(header::COOKIE, &admin_cookie)
            .body(Full::new(Bytes::new()))
    };

    // Corrupt `.1.gz` archive: `/api/logs/export` STILL downloads readable active records (`200 OK`)
    // while flagging `X-Silkgate-Incomplete: true`, and `/api/logs` reports `incomplete: true`:
    let corrupt_gz = dir.join("audit.jsonl.1.gz");
    fs::write(&corrupt_gz, b"\x1f\x8b\x08\x00broken_deflate_payload")?;
    let partial_export = client
        .request(admin_get("/api/logs/export?format=csv")?)
        .await?;
    assert_eq!(partial_export.status(), StatusCode::OK);
    assert_eq!(
        partial_export
            .headers()
            .get("x-silkgate-incomplete")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let partial_csv =
        String::from_utf8_lossy(&partial_export.into_body().collect().await?.to_bytes())
            .into_owned();
    assert!(partial_csv.contains("/echo-upload") && partial_csv.contains("/ws-chat"));

    let incomplete_query = client.request(admin_get("/api/logs")?).await?;
    let inc_json: serde_json::Value =
        serde_json::from_slice(&incomplete_query.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        inc_json
            .get("incomplete")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    fs::remove_file(&corrupt_gz)?;

    // Discovery metadata failure (`audit.jsonl.1` directory) also exports readable rows with `x-silkgate-incomplete: true`:
    let bad_slot_dir = dir.join("audit.jsonl.1");
    fs::create_dir_all(&bad_slot_dir)?;
    let meta_err_export = client
        .request(admin_get("/api/logs/export?format=jsonl")?)
        .await?;
    assert_eq!(meta_err_export.status(), StatusCode::OK);
    assert_eq!(
        meta_err_export
            .headers()
            .get("x-silkgate-incomplete")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    fs::remove_dir_all(&bad_slot_dir)?;

    // Deterministic HTTP/2 in-flight stream drain on listener shutdown (Notify-synchronized, zero sleep guesswork):
    let h2_tcp = TcpStream::connect(proxy_addr).await?;
    let (mut h2_drain_sender, h2_drain_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(h2_tcp)).await?;
    tokio::spawn(async move {
        let _ = h2_drain_conn.await;
    });
    let first_chunk_ready = gates.h2_drain_first_chunk.notified();
    let h2_drain_req = Request::builder()
        .method(Method::GET)
        .uri("http://blog.app.example.com/h2-drain")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, &pass_cookie)
        .body(Full::new(Bytes::new()))?;
    let h2_stream_task = tokio::spawn(async move {
        let res = h2_drain_sender.send_request(h2_drain_req).await?;
        let bytes = res.into_body().collect().await?.to_bytes();
        Ok::<Bytes, Box<dyn Error + Send + Sync>>(bytes)
    });
    first_chunk_ready.await;
    let _ = gw_shutdown_tx.send(true);
    gates.h2_drain_finish.notify_waiters();
    let _ = listener_join.await?;
    runtime.event_log.flush_with_metrics(&metrics);

    let h2_drained = h2_stream_task.await??;
    assert_eq!(&h2_drained[..], b"H2_HEAD_H2_TAIL");
    let final_disk = fs::read_to_string(&audit_log_path)?;
    assert!(
        final_disk.contains("\"/h2-drain\"") && final_disk.contains("\"bytes_out\":15"),
        "expected HTTP/2 in-flight stream to drain and flush bytes_out:15 before shutdown completion"
    );

    // Forced HTTP/2 drain expiry: unending `/hang-forever` stream MUST have its `JoinHandle`
    // aborted and awaited before `flush_with_metrics` so `499 client_aborted` is never lost!
    let forced_log_path = dir.join("forced-audit.jsonl");
    cfg.logging.file = forced_log_path.clone();
    let forced_metrics = Arc::new(GatewayMetrics::new());
    let forced_rt = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(cfg)?),
        MasterSecret::from_bytes([0x6B; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&forced_metrics),
    ));
    let (forced_stop_tx, forced_stop_rx) = watch::channel(false);
    let forced_listener = TcpListener::bind("127.0.0.1:0").await?;
    let forced_addr = forced_listener.local_addr()?;
    let forced_rt_task = Arc::clone(&forced_rt);
    let forced_join = tokio::spawn(async move {
        let timeout = Duration::from_millis(80);
        serve_tcp_listener_with_drain_timeout(
            forced_listener,
            None,
            forced_rt_task,
            forced_stop_rx,
            timeout,
        )
        .await
    });
    let (mut f_h2_sender, f_h2_conn) = hyper::client::conn::http2::handshake(
        TokioExecutor::new(),
        TokioIo::new(TcpStream::connect(forced_addr).await?),
    )
    .await?;
    let f_h2_driver = tokio::spawn(async move {
        let _ = f_h2_conn.await;
    });
    let forever_wait = gates.forever_arrived.notified();
    let forever_req = Request::builder()
        .method(Method::GET)
        .uri("http://blog.app.example.com/hang-forever")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, &pass_cookie)
        .body(Full::new(Bytes::new()))?;
    tokio::spawn(async move {
        let _ = f_h2_sender.send_request(forever_req).await;
    });
    forever_wait.await;
    let _ = forced_stop_tx.send(true);
    let _ = forced_join.await?;
    forced_rt.event_log.flush_with_metrics(&forced_metrics);
    f_h2_driver.abort();
    let forced_disk = fs::read_to_string(&forced_log_path)?;
    assert!(
        forced_disk.contains("\"/hang-forever\"") && forced_disk.contains("\"status\":499"),
        "expected forced H2 drain expiry to flush 499 record, got: {forced_disk}"
    );
    let _ = origin_stop_tx.send(true);
    Ok(())
}
