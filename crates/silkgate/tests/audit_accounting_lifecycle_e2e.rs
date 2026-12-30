//! End-to-end exact-delta accounting, Observe/Enforce parity, `ForwardAuth` status accuracy,
//! `SSE` streamed `bytes_out`, wildcard site drill-down, health-check toggle, and graceful
//! shutdown connection drain verification.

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
use hyper::body::{Body, Frame};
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
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate_proto::GateLevel;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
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

fn full_channel_body(data: &'static [u8]) -> ChannelBody {
    let (tx, rx) = mpsc::channel(2);
    let _ = tx.try_send(Bytes::from_static(data));
    drop(tx);
    ChannelBody { rx }
}

fn chan_resp(status: StatusCode, mime: &str, body: ChannelBody) -> Response<ChannelBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mime)
        .body(body)
        .unwrap_or_else(|_| Response::new(full_channel_body(b"")))
}

/// Multi-behavior origin testing `SSE`, slow chunked shutdown drain, `503` errors, and static-ext dynamic MIME leaks.
fn spawn_test_origin(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let resp = match req.uri().path() {
                                "/events" => {
                                    let (tx, rx) = mpsc::channel(4);
                                    tokio::spawn(async move {
                                        for chunk in [&b"data: one\n\n"[..], b"data: two\n\n", b"data: three\n\n"] {
                                            let _ = tx.send(Bytes::from_static(chunk)).await;
                                            tokio::time::sleep(Duration::from_millis(8)).await;
                                        }
                                    });
                                    chan_resp(StatusCode::OK, "text/event-stream", ChannelBody { rx })
                                }
                                "/slow-drain" => {
                                    let (tx, rx) = mpsc::channel(4);
                                    tokio::spawn(async move {
                                        let _ = tx.send(Bytes::from_static(b"PART1_")).await;
                                        tokio::time::sleep(Duration::from_millis(90)).await;
                                        let _ = tx.send(Bytes::from_static(b"PART2_DONE")).await;
                                    });
                                    chan_resp(StatusCode::OK, "text/plain", ChannelBody { rx })
                                }
                                "/fail-503" => chan_resp(StatusCode::SERVICE_UNAVAILABLE, "application/json", full_channel_body(b"{\"err\":\"overloaded\"}")),
                                "/leak.css" => chan_resp(StatusCode::OK, "application/json", full_channel_body(b"{\"secret_profile\":1}")),
                                "/real.css" => chan_resp(StatusCode::OK, "text/css; charset=utf-8", full_channel_body(b"body{margin:0}")),
                                _ => chan_resp(StatusCode::OK, "text/plain", full_channel_body(b"OK_BODY")),
                            };
                            Ok::<_, Infallible>(resp)
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrendTotals {
    passed: u64,
    challenged: u64,
    blocked: u64,
    errors: u64,
}

fn global_totals(metrics: &GatewayMetrics) -> TrendTotals {
    let snap = metrics.snapshot();
    TrendTotals {
        passed: snap.trends.minutes_24h.iter().map(|b| b.passed).sum(),
        challenged: snap.trends.minutes_24h.iter().map(|b| b.challenged).sum(),
        blocked: snap.trends.minutes_24h.iter().map(|b| b.blocked).sum(),
        errors: snap
            .trends
            .minutes_24h
            .iter()
            .map(|b| b.upstream_errors)
            .sum(),
    }
}

fn site_totals(metrics: &GatewayMetrics, site_key: &str) -> TrendTotals {
    let snap = metrics.snapshot();
    let Some(site) = snap.trends.sites.get(site_key) else {
        return TrendTotals {
            passed: 0,
            challenged: 0,
            blocked: 0,
            errors: 0,
        };
    };
    TrendTotals {
        passed: site.minutes_24h.iter().map(|b| b.passed).sum(),
        challenged: site.minutes_24h.iter().map(|b| b.challenged).sum(),
        blocked: site.minutes_24h.iter().map(|b| b.blocked).sum(),
        errors: site.minutes_24h.iter().map(|b| b.upstream_errors).sum(),
    }
}

fn extract_set_cookie_pair(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::SET_COOKIE)?.to_str().ok()?;
    raw.split(';').next().map(str::to_owned)
}

fn str_field<'a>(row: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    row.get(key).and_then(serde_json::Value::as_str)
}

fn u64_field(row: &serde_json::Value, key: &str) -> Option<u64> {
    row.get(key).and_then(serde_json::Value::as_u64)
}

type HttpClient = Client<HttpConnector, Full<Bytes>>;

async fn send_req(
    client: &HttpClient,
    method: Method,
    url: String,
    headers: &[(&str, &str)],
    body: &'static [u8],
) -> Result<(StatusCode, HeaderMap, Bytes), Box<dyn Error + Send + Sync>> {
    let mut builder = Request::builder().method(method).uri(url);
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    let resp = client
        .request(builder.body(Full::new(Bytes::from_static(body)))?)
        .await?;
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, hdrs, bytes))
}

#[tokio::test]
async fn exact_observe_enforce_accounting_sse_bytes_wildcard_drilldown_and_shutdown_drain_work()
-> TestResult {
    let dir = common::TempTestDir::new("audit-accounting-lifecycle")?;
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (origin_stop_tx, origin_stop_rx) = watch::channel(false);
    spawn_test_origin(origin_listener, origin_stop_rx);

    let cred_path = dir.join("admin.cred");
    let audit_log_path = dir.join("audit.jsonl");
    let toml_path = dir.join("silkgate.toml");
    let (creds, bootstrap) = AdminCredentialManager::load_or_create(&cred_path)?;
    let admin_password = bootstrap
        .one_time_password
        .as_ref()
        .ok_or("expected initial one-time password")?
        .as_str()
        .to_owned();
    let entry_path = creds.entry_path();

    // Start in `Observe` mode with wildcard site `*.app.example.com`, `exclude_health_checks = false`,
    // `exclude_static_assets = false`, `propagate_request_id = true`, and `scope = All`:
    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".parse()?];
    cfg.admin.credentials_file = Some(cred_path);
    cfg.security.protection_mode = ProtectionMode::Observe;
    cfg.security.bypass_token = Some(String::from("sg_byp_test_accounting_token_1234567890"));
    cfg.sites = vec![SiteConfig::new(
        "*.app.example.com",
        format!("http://{origin_addr}"),
    )];
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Silent)];
    cfg.logging.event_log = EventLogMode::File;
    cfg.logging.file = audit_log_path.clone();
    cfg.logging.scope = LogScope::All;
    cfg.logging.detail = LogDetail::Forensic;
    cfg.logging.propagate_request_id = true;
    cfg.logging.exclude_health_checks = false;
    cfg.logging.exclude_static_assets = false;
    fs::write(&toml_path, toml::to_string_pretty(&cfg)?)?;

    let store = Arc::new(ConfigStore::from_file(toml_path.clone())?);
    let metrics = Arc::new(GatewayMetrics::new());
    let master_secret = MasterSecret::from_bytes([0x7E; 32]);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x7E; 32]),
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

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let browser_ua = "Mozilla/5.0 (X11; Linux x86_64) SilkGateExactTest/1.0";
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(browser_ua));
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let pass_cookie_val = mint_tiered_pass_cookie(
        &master_secret,
        unix_now(),
        cfg.security.cookie_ttl_secs,
        0x1122_3344_5566_7788,
        fp.proto_hash,
        GateLevel::Checkbox,
    );
    let pass_cookie = format!("{}={pass_cookie_val}", cfg.security.cookie_name);

    // === PHASE 1: Observe Mode Exact Global & Per-Site Parity ===
    // 1a. AI Training crawler (`GPTBot`) in Observe mode:
    let (st_bot, _, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/corpus"),
        &[
            ("host", "sub.app.example.com"),
            (
                "user-agent",
                "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            ),
        ],
        b"",
    )
    .await?;
    assert_eq!(st_bot, StatusCode::OK);
    assert_eq!(
        global_totals(&metrics),
        TrendTotals {
            passed: 0,
            challenged: 0,
            blocked: 1,
            errors: 0
        }
    );
    assert_eq!(
        site_totals(&metrics, "*.app.example.com"),
        global_totals(&metrics)
    );

    // 1b. Unverified static-extension dynamic-MIME leak (`/leak.css` -> `200 application/json`) in Observe mode:
    let (st_obs_leak, _, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/leak.css"),
        &[("host", "sub.app.example.com"), ("user-agent", browser_ua)],
        b"",
    )
    .await?;
    assert_eq!(st_obs_leak, StatusCode::OK);
    assert_eq!(
        global_totals(&metrics),
        TrendTotals {
            passed: 0,
            challenged: 1,
            blocked: 1,
            errors: 0
        }
    );
    assert_eq!(
        site_totals(&metrics, "*.app.example.com"),
        global_totals(&metrics)
    );

    // 1c. Observed unverified request followed by Origin `503` (`/fail-503`):
    let (st_obs_503, hdr_obs_503, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/fail-503"),
        &[
            ("host", "sub.app.example.com"),
            ("accept", "text/html"),
            ("user-agent", browser_ua),
        ],
        b"",
    )
    .await?;
    assert_eq!(st_obs_503, StatusCode::SERVICE_UNAVAILABLE);
    let obs_503_req_id = hdr_obs_503
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(obs_503_req_id.starts_with("req_"));
    assert_eq!(
        global_totals(&metrics),
        TrendTotals {
            passed: 0,
            challenged: 2,
            blocked: 1,
            errors: 1
        }
    );
    assert_eq!(
        site_totals(&metrics, "*.app.example.com"),
        global_totals(&metrics)
    );

    // === PHASE 2: Hot-Switch to Enforce Mode & Verify Exact Accounting ===
    cfg.security.protection_mode = ProtectionMode::Enforce;
    fs::write(&toml_path, toml::to_string_pretty(&cfg)?)?;
    let _ = store.reload_from_disk()?;

    // 2a. Enforce static-extension dynamic-MIME leak (`/leak.css` -> `403`):
    let (st_enf_leak, hdr_enf_leak, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/leak.css"),
        &[("host", "sub.app.example.com"), ("user-agent", browser_ua)],
        b"",
    )
    .await?;
    assert_eq!(st_enf_leak, StatusCode::FORBIDDEN);
    assert!(hdr_enf_leak.contains_key("x-request-id"));
    assert_eq!(
        global_totals(&metrics),
        TrendTotals {
            passed: 0,
            challenged: 3,
            blocked: 1,
            errors: 1
        }
    );
    assert_eq!(
        site_totals(&metrics, "*.app.example.com"),
        global_totals(&metrics)
    );

    // 2b. Genuine static CSS (`/real.css` -> `200 text/css`): `passed += 1`.
    let (st_css, _, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/real.css"),
        &[("host", "sub.app.example.com"), ("user-agent", browser_ua)],
        b"",
    )
    .await?;
    assert_eq!(st_css, StatusCode::OK);
    assert_eq!(global_totals(&metrics).passed, 1);
    assert_eq!(
        site_totals(&metrics, "*.app.example.com"),
        global_totals(&metrics)
    );

    // 2c. ForwardAuth Nginx subrequest challenge (`401`) + subsequent `GET /__silkgate/challenge`:
    let (st_fa_401, hdr_fa_401, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/__silkgate/auth"),
        &[
            ("host", "sub.app.example.com"),
            ("x-original-uri", "/dashboard"),
            ("x-original-method", "GET"),
            ("x-real-ip", "198.51.100.44"),
            ("accept", "text/html"),
            ("user-agent", browser_ua),
        ],
        b"",
    )
    .await?;
    assert_eq!(st_fa_401, StatusCode::UNAUTHORIZED);
    assert!(hdr_fa_401.contains_key("x-request-id"));

    let (st_chal_page, _, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/__silkgate/challenge?return_to=/dashboard"),
        &[
            ("host", "sub.app.example.com"),
            ("x-real-ip", "198.51.100.44"),
            ("user-agent", browser_ua),
        ],
        b"",
    )
    .await?;
    assert_eq!(st_chal_page, StatusCode::OK);
    assert_eq!(global_totals(&metrics).challenged, 4);
    assert_eq!(
        site_totals(&metrics, "*.app.example.com"),
        global_totals(&metrics)
    );

    // 2d. ForwardAuth Traefik redirect (`302`), Invalid ForwardAuth metadata (`403`), and Malformed `/__silkgate/verify` (`400`):
    let (st_fa_302, _, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/__silkgate/auth?dialect=traefik"),
        &[
            ("x-forwarded-host", "sub.app.example.com"),
            ("x-forwarded-uri", "/billing"),
            ("x-forwarded-method", "GET"),
            ("x-forwarded-for", "198.51.100.45"),
            ("accept", "text/html"),
            ("user-agent", browser_ua),
        ],
        b"",
    )
    .await?;
    assert_eq!(st_fa_302, StatusCode::FOUND);

    let (st_fa_bad, _, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/__silkgate/auth"),
        &[("host", "sub.app.example.com")],
        b"",
    )
    .await?;
    assert_eq!(st_fa_bad, StatusCode::FORBIDDEN);

    let (st_verify_400, _, _) = send_req(
        &client,
        Method::POST,
        format!("http://{proxy_addr}/__silkgate/verify"),
        &[
            ("host", "sub.app.example.com"),
            ("content-type", "application/json"),
        ],
        b"{not_json",
    )
    .await?;
    assert_eq!(st_verify_400, StatusCode::BAD_REQUEST);
    assert_eq!(
        global_totals(&metrics),
        TrendTotals {
            passed: 1,
            challenged: 5,
            blocked: 3,
            errors: 1
        }
    );
    assert_eq!(
        site_totals(&metrics, "*.app.example.com"),
        global_totals(&metrics)
    );

    // 2e. Healthz with `exclude_health_checks = false` and Streaming `SSE` (`35` bytes):
    let (st_health, _, _) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/__silkgate/healthz"),
        &[("host", "sub.app.example.com")],
        b"",
    )
    .await?;
    assert_eq!(st_health, StatusCode::OK);

    let (st_sse, _, sse_bytes) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}/events"),
        &[
            ("host", "sub.app.example.com"),
            ("user-agent", browser_ua),
            ("cookie", &pass_cookie),
            (
                "referer",
                "https://sub.app.example.com/chat?token=hide_ref_secret#api_key=hide_hash_secret",
            ),
        ],
        b"",
    )
    .await?;
    assert_eq!(st_sse, StatusCode::OK);
    assert_eq!(&sse_bytes[..], b"data: one\n\ndata: two\n\ndata: three\n\n");

    // === PHASE 3: Query Admin `/api/logs` & `/api/logs/export` Before Shutdown Drain ===
    let login_body =
        serde_json::json!({"username": "sgadmin", "password": admin_password}).to_string();
    let login_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{entry_path}/api/auth/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(login_body)))?,
        )
        .await?;
    let admin_cookie =
        extract_set_cookie_pair(login_res.headers()).ok_or("missing admin cookie")?;

    let (st_wild, _, wild_bytes) = send_req(
        &client,
        Method::GET,
        format!("http://{proxy_addr}{entry_path}/api/logs?host=*.app.example.com&limit=100"),
        &[("cookie", &admin_cookie)],
        b"",
    )
    .await?;
    assert_eq!(st_wild, StatusCode::OK);
    let wild_json: serde_json::Value = serde_json::from_slice(&wild_bytes)?;
    let items = wild_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing items")?;

    let leak_rows: Vec<_> = items
        .iter()
        .filter(|r| str_field(r, "path") == Some("/leak.css"))
        .collect();
    assert_eq!(leak_rows.len(), 2);
    assert!(
        leak_rows
            .iter()
            .all(|r| str_field(r, "kind") == Some("intercept"))
    );

    let fail_503_rows: Vec<_> = items
        .iter()
        .filter(|r| str_field(r, "path") == Some("/fail-503"))
        .collect();
    assert_eq!(fail_503_rows.len(), 2);
    for row in &fail_503_rows {
        assert_eq!(str_field(row, "request_id"), Some(obs_503_req_id.as_str()));
        if str_field(row, "kind") == Some("intercept") {
            assert!(
                row.get("status").is_none() || row.get("status") == Some(&serde_json::Value::Null)
            );
        }
    }

    assert!(
        items
            .iter()
            .any(|r| str_field(r, "path") == Some("/dashboard")
                && u64_field(r, "status") == Some(401))
    );
    assert!(
        items.iter().any(
            |r| str_field(r, "path") == Some("/billing") && u64_field(r, "status") == Some(302)
        )
    );
    assert!(items.iter().any(
        |r| str_field(r, "reason") == Some("invalid_forward_auth_metadata")
            && u64_field(r, "status") == Some(403)
    ));
    assert!(items.iter().any(|r| str_field(r, "kind") == Some("verify")
        && u64_field(r, "status") == Some(400)
        && str_field(r, "host") == Some("sub.app.example.com")));
    assert!(
        items
            .iter()
            .any(|r| str_field(r, "path") == Some("/__silkgate/healthz")
                && str_field(r, "category") == Some("healthcheck"))
    );

    let sse_row = items
        .iter()
        .find(|r| str_field(r, "path") == Some("/events"))
        .ok_or("missing /events")?;
    assert_eq!(u64_field(sse_row, "bytes_out"), Some(35));
    let sse_ref = str_field(sse_row, "referer").unwrap_or("");
    assert!(!sse_ref.contains("hide_ref_secret") && !sse_ref.contains("hide_hash_secret"));

    let (st_exp, exp_hdrs, _) = send_req(
        &client,
        Method::GET,
        format!(
            "http://{proxy_addr}{entry_path}/api/logs/export?host=*.app.example.com&format=jsonl"
        ),
        &[("cookie", &admin_cookie)],
        b"",
    )
    .await?;
    assert_eq!(st_exp, StatusCode::OK);
    assert_eq!(
        exp_hdrs
            .get("x-silkgate-truncated")
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert!(
        exp_hdrs
            .get("x-silkgate-count")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|n| n >= 10)
    );

    // === PHASE 4: Graceful Shutdown Drains Active Streaming Response Before Final Log Flush ===
    let slow_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{proxy_addr}/slow-drain"))
        .header(header::HOST, "sub.app.example.com")
        .header(header::USER_AGENT, browser_ua)
        .header(header::COOKIE, &pass_cookie)
        .body(Full::new(Bytes::new()))?;
    let slow_fut = tokio::spawn(async move {
        let resp = client.request(slow_req).await?;
        let bytes = resp.into_body().collect().await?.to_bytes();
        Ok::<Bytes, Box<dyn Error + Send + Sync>>(bytes)
    });

    // Wait briefly so `/slow-drain` has sent `PART1_` and is mid-stream when shutdown fires:
    tokio::time::sleep(Duration::from_millis(25)).await;
    let _ = gw_shutdown_tx.send(true);
    let _ = listener_join.await?;
    runtime.event_log.flush_with_metrics(&metrics);

    let drained_body = slow_fut.await??;
    assert_eq!(&drained_body[..], b"PART1_PART2_DONE");

    let disk_jsonl = fs::read_to_string(&audit_log_path)?;
    assert!(
        disk_jsonl.contains("\"/slow-drain\"") && disk_jsonl.contains("\"bytes_out\":16"),
        "expected in-flight /slow-drain stream to finish and persist bytes_out:16 before shutdown flush"
    );

    let _ = origin_stop_tx.send(true);
    Ok(())
}
