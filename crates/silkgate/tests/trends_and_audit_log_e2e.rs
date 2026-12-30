//! End-to-end integration tests for `24h` (`1m`) + `7d` (`1h`) global and per-site traffic trends,
//! cold-path telemetry restoration, sharded Nginx-grade compliance audit logging (`scope = "all"`,
//! `detail = "forensic"`, query redaction, noise exclusions, `X-Request-Id` propagation, `ForwardAuth`),
//! `.gz` segment query merging, and Admin CSV/JSONL export (`GET /api/logs`, `GET /api/logs/export`).

mod common;

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{
    ConfigStore, EventLogMode, LogDetail, LogScope, MasterSecret, RouteGateLevel, RouteRule,
    SilkGateConfig, SiteConfig,
};
use silkgate::core::cookie::mint_tiered_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate_proto::GateLevel;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}

/// Origin A returns `200 OK` echoing whether `x-request-id` arrived upstream.
fn spawn_origin_a(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let req_id = req
                                .headers()
                                .get("x-request-id")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("missing");
                            let payload = format!("ORIGIN_A_OK:req_id={req_id}");
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/plain")
                                    .body(Full::new(Bytes::from(payload)))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });
}

/// Origin B returns `502 Bad Gateway` on `/fail` and `200 OK` elsewhere.
fn spawn_origin_b(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let status = if req.uri().path() == "/fail" {
                                StatusCode::BAD_GATEWAY
                            } else {
                                StatusCode::OK
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from_static(b"ORIGIN_B")))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });
}

fn extract_set_cookie_pair(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::SET_COOKIE)?.to_str().ok()?;
    raw.split(';').next().map(str::to_owned)
}

#[tokio::test]
async fn multi_site_trends_forensic_compliance_audit_logs_and_admin_export_work_end_to_end()
-> TestResult {
    let dir = common::TempTestDir::new("trends-audit-e2e")?;

    let shop_origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let shop_origin_addr = shop_origin_listener.local_addr()?;
    let fail_origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fail_origin_addr = fail_origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_origin_a(shop_origin_listener, shutdown_rx.clone());
    spawn_origin_b(fail_origin_listener, shutdown_rx.clone());

    let cred_path = dir.join("admin.cred");
    let audit_log_path = dir.join("audit.jsonl");
    let toml_path = dir.join("silkgate.toml");

    // Pre-seed a rotated compressed segment (`audit.jsonl.1.gz`) containing an older record with
    // a formula-injection User-Agent (`=CMD|'/C calc'!A0`) so we verify both `.gz` merge scanning
    // and CWE-1236 CSV neutralization!
    let gz_segment_path = dir.join("audit.jsonl.1.gz");
    {
        let gz_file = File::create(&gz_segment_path)?;
        let mut encoder = GzEncoder::new(gz_file, Compression::fast());
        let archived_ts = unix_now().saturating_sub(120);
        writeln!(
            encoder,
            r#"{{"ts":{archived_ts},"kind":"intercept","ip":"198.51.100.77","host":"a.example.com","method":"GET","path":"/archived-probe","status":403,"action":"deny_403","category":"ai_training","reason":"bot_policy_deny","ua":"=CMD|'/C calc'!A0"}}"#
        )?;
        encoder.finish()?;
    }

    let (creds, bootstrap) = AdminCredentialManager::load_or_create(&cred_path)?;
    let admin_password = bootstrap
        .one_time_password
        .as_ref()
        .ok_or("expected initial one-time password")?
        .as_str()
        .to_owned();
    let entry_path = creds.entry_path();

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{shop_origin_addr}");
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".parse()?];
    cfg.admin.credentials_file = Some(cred_path);
    cfg.admin.metrics_token = Some(String::from("readonly-metrics-token-123456"));
    cfg.sites = vec![
        SiteConfig::new("a.example.com", format!("http://{shop_origin_addr}")),
        SiteConfig::new("b.example.com", format!("http://{fail_origin_addr}")),
    ];
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Checkbox)];
    cfg.logging.event_log = EventLogMode::File;
    cfg.logging.file = audit_log_path.clone();
    cfg.logging.scope = LogScope::All;
    cfg.logging.detail = LogDetail::Forensic;
    cfg.logging.propagate_request_id = true;
    cfg.logging.redact_sensitive_query = true;
    cfg.logging.exclude_health_checks = true;
    cfg.logging.exclude_static_assets = true;
    cfg.logging.exclude_paths = vec![String::from("/internal/*")];
    fs::write(&toml_path, toml::to_string_pretty(&cfg)?)?;

    let store = Arc::new(ConfigStore::from_file(toml_path)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let master_secret = MasterSecret::from_bytes([0x42; 32]);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x42; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(Arc::clone(&creds)),
    );

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_rt = Arc::clone(&runtime);
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, proxy_rt, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // Mint a genuine Checkbox pass cookie matching our test User-Agent:
    let browser_ua = "Mozilla/5.0 (X11; Linux x86_64) SilkGateTestBrowser/1.0";
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(browser_ua));
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let human_session_id = 0xCAFE_BABE_1234_5678_u64;
    let pass_cookie_val = mint_tiered_pass_cookie(
        &master_secret,
        unix_now(),
        cfg.security.cookie_ttl_secs,
        human_session_id,
        fp.proto_hash,
        GateLevel::Checkbox,
    );
    let pass_cookie_header = format!("{}={pass_cookie_val}", cfg.security.cookie_name);

    // 1. Verified human request on `a.example.com` with sensitive query params + POST body:
    let human_res_1 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{proxy_addr}/checkout?token=topsecret999&step=confirm"
                ))
                .header(header::HOST, "a.example.com")
                .header(header::USER_AGENT, browser_ua)
                .header(header::REFERER, "https://a.example.com/cart")
                .header(header::COOKIE, &pass_cookie_header)
                .body(Full::new(Bytes::from_static(b"{\"cart\":1}")))?,
        )
        .await?;
    assert_eq!(human_res_1.status(), StatusCode::OK);
    let resp_req_id = human_res_1
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(
        resp_req_id.starts_with("req_"),
        "expected minted X-Request-Id header on response, got {resp_req_id:?}"
    );
    let body_1 = String::from_utf8(human_res_1.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(
        body_1.contains(&format!("req_id={resp_req_id}")),
        "expected identical X-Request-Id propagated upstream to origin A, got {body_1:?}"
    );

    // Second request from the same human session to verify stable `session_tag` correlation:
    let human_res_2 = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/orders"))
                .header(header::HOST, "a.example.com")
                .header(header::USER_AGENT, browser_ua)
                .header(header::COOKIE, &pass_cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(human_res_2.status(), StatusCode::OK);
    let _ = human_res_2.into_body().collect().await?;

    // 2. Noise-filtered requests (health check, static asset, excluded `/internal/*` path):
    for noisy_path in ["/__silkgate/healthz", "/assets/logo.png", "/internal/ping"] {
        let noisy_res = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{proxy_addr}{noisy_path}"))
                    .header(header::HOST, "a.example.com")
                    .header(header::USER_AGENT, browser_ua)
                    .header(header::COOKIE, &pass_cookie_header)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(noisy_res.status(), StatusCode::OK);
        let _ = noisy_res.into_body().collect().await?;
    }

    // 3. Unverified visitor challenge on `b.example.com` + AI scraper block (`403`) + Origin `502`:
    let chal_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/welcome"))
                .header(header::HOST, "b.example.com")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, browser_ua)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(chal_res.status(), StatusCode::OK);
    let _ = chal_res.into_body().collect().await?;

    let bot_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/scrape-dataset"))
                .header(header::HOST, "b.example.com")
                .header(
                    header::USER_AGENT,
                    "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
                )
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(bot_res.status(), StatusCode::FORBIDDEN);
    let _ = bot_res.into_body().collect().await?;

    let err_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/fail"))
                .header(header::HOST, "b.example.com")
                .header(header::USER_AGENT, browser_ua)
                .header(header::COOKIE, &pass_cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(err_res.status(), StatusCode::BAD_GATEWAY);
    let _ = err_res.into_body().collect().await?;

    // 4. Approved ForwardAuth subrequest (`/__silkgate/auth`):
    let fwd_auth_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header(header::HOST, "a.example.com")
                .header("x-original-uri", "/nginx-proxied?api_key=hide_me&ok=1")
                .header("x-original-method", "GET")
                .header("x-real-ip", "203.0.113.88")
                .header(header::USER_AGENT, browser_ua)
                .header(header::COOKIE, &pass_cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(fwd_auth_res.status(), StatusCode::OK);
    let _ = fwd_auth_res.into_body().collect().await?;

    // Flush sharded audit log buffers cleanly before querying `/api/logs`:
    runtime.event_log.flush();

    // === 5. Verify 24h & 7d global + per-site trends AND cold-path persistence round-trip ===
    let snap = metrics.snapshot();
    assert!(
        !snap.trends.minutes_24h.is_empty(),
        "expected 24h minute buckets"
    );
    assert!(!snap.trends.hours_7d.is_empty(), "expected 7d hour buckets");
    let total_passed_24h: u64 = snap.trends.minutes_24h.iter().map(|b| b.passed).sum();
    let total_challenged_24h: u64 = snap.trends.minutes_24h.iter().map(|b| b.challenged).sum();
    let total_blocked_24h: u64 = snap.trends.minutes_24h.iter().map(|b| b.blocked).sum();
    let total_errors_24h: u64 = snap
        .trends
        .minutes_24h
        .iter()
        .map(|b| b.upstream_errors)
        .sum();
    assert!(total_passed_24h >= 4);
    assert_eq!(total_challenged_24h, 1);
    assert_eq!(total_blocked_24h, 1);
    assert_eq!(total_errors_24h, 1);

    let site_a = snap
        .trends
        .sites
        .get("a.example.com")
        .ok_or("missing per-site trend series for a.example.com")?;
    let site_b = snap
        .trends
        .sites
        .get("b.example.com")
        .ok_or("missing per-site trend series for b.example.com")?;
    assert!(site_a.minutes_24h.iter().map(|b| b.passed).sum::<u64>() >= 3);
    assert_eq!(
        site_b.minutes_24h.iter().map(|b| b.challenged).sum::<u64>(),
        1
    );
    assert_eq!(site_b.minutes_24h.iter().map(|b| b.blocked).sum::<u64>(), 1);
    assert_eq!(
        site_b
            .minutes_24h
            .iter()
            .map(|b| b.upstream_errors)
            .sum::<u64>(),
        1
    );

    // Cold-path export -> serialize JSON -> fresh GatewayMetrics restore:
    let persisted_json = serde_json::to_string(&metrics.export_persisted())?;
    let restored_metrics = GatewayMetrics::new();
    restored_metrics.restore_persisted(serde_json::from_str(&persisted_json)?);
    let restored_snap = restored_metrics.snapshot();
    assert_eq!(
        restored_snap
            .trends
            .minutes_24h
            .iter()
            .map(|b| b.passed)
            .sum::<u64>(),
        total_passed_24h
    );
    assert_eq!(restored_snap.trends.sites.len(), 2);

    // === 6. Verify Admin `/api/logs` auth boundary, `.jsonl` + `.1.gz` query, & CSV/JSONL export ===
    let unauth_logs = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}{entry_path}/api/logs"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth_logs.status(), StatusCode::UNAUTHORIZED);

    // Read-only `metrics_token` MUST be rejected (`403`) on `/api/logs` because logs contain raw IPs & URIs:
    let metrics_tok_logs = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}{entry_path}/api/logs"))
                .header(
                    header::AUTHORIZATION,
                    "Bearer readonly-metrics-token-123456",
                )
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(metrics_tok_logs.status(), StatusCode::FORBIDDEN);

    let login_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{entry_path}/api/auth/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "username": "sgadmin",
                        "password": admin_password,
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(login_res.status(), StatusCode::OK);
    let admin_cookie =
        extract_set_cookie_pair(login_res.headers()).ok_or("missing admin cookie")?;

    let all_logs_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}{entry_path}/api/logs?limit=50"))
                .header(header::COOKIE, &admin_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(all_logs_res.status(), StatusCode::OK);
    let logs_json: serde_json::Value =
        serde_json::from_slice(&all_logs_res.into_body().collect().await?.to_bytes())?;
    let items = logs_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or("expected items array in /api/logs")?;

    // Noise-excluded endpoints MUST NOT appear in disk logs:
    for excluded in ["/__silkgate/healthz", "/assets/logo.png", "/internal/ping"] {
        assert!(
            !items
                .iter()
                .any(|row| row.get("path").and_then(serde_json::Value::as_str) == Some(excluded)),
            "expected noise-filtered path {excluded} to be omitted from audit log"
        );
    }

    // Verify checkout forensic record: query redaction, bytes_in, bytes_out, request_id, session_tag:
    let checkout_row = items
        .iter()
        .find(|row| row.get("path").and_then(serde_json::Value::as_str) == Some("/checkout"))
        .ok_or("missing /checkout forensic access log row")?;
    assert_eq!(
        checkout_row
            .get("action")
            .and_then(serde_json::Value::as_str),
        Some("pass_human")
    );
    assert_eq!(
        checkout_row
            .get("query")
            .and_then(serde_json::Value::as_str),
        Some("token=[REDACTED]&step=confirm")
    );
    assert_eq!(
        checkout_row
            .get("request_id")
            .and_then(serde_json::Value::as_str),
        Some(resp_req_id.as_str())
    );
    assert_eq!(
        checkout_row
            .get("bytes_in")
            .and_then(serde_json::Value::as_u64),
        Some(10)
    );
    assert!(
        checkout_row
            .get("bytes_out")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            > 10
    );
    let session_tag = checkout_row
        .get("session_tag")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing 12-hex forensic session_tag")?;
    assert_eq!(session_tag.len(), 12);

    let orders_row = items
        .iter()
        .find(|row| row.get("path").and_then(serde_json::Value::as_str) == Some("/orders"))
        .ok_or("missing /orders forensic access log row")?;
    assert_eq!(
        orders_row
            .get("session_tag")
            .and_then(serde_json::Value::as_str),
        Some(session_tag),
        "expected deterministic session_tag across requests from the same pass cookie"
    );

    // Verify ForwardAuth access record & redacted forwarded query:
    let fwd_row = items
        .iter()
        .find(|row| row.get("path").and_then(serde_json::Value::as_str) == Some("/nginx-proxied"))
        .ok_or("missing ForwardAuth access log row")?;
    assert_eq!(
        fwd_row
            .get("upstream_target")
            .and_then(serde_json::Value::as_str),
        Some("forward_auth")
    );
    assert_eq!(
        fwd_row.get("query").and_then(serde_json::Value::as_str),
        Some("api_key=[REDACTED]&ok=1")
    );

    // Verify rotated `.1.gz` archived record was seamlessly merged into `/api/logs`:
    assert!(
        items
            .iter()
            .any(|row| row.get("path").and_then(serde_json::Value::as_str)
                == Some("/archived-probe")),
        "expected /api/logs to merge records from rotated audit.jsonl.1.gz"
    );

    // Verify filtered query (`host=b.example.com&action=error`) returns only the 502 origin failure:
    let err_logs_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "http://{proxy_addr}{entry_path}/api/logs?host=b.example.com&action=error"
                ))
                .header(header::COOKIE, &admin_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(err_logs_res.status(), StatusCode::OK);
    let err_logs_json: serde_json::Value =
        serde_json::from_slice(&err_logs_res.into_body().collect().await?.to_bytes())?;
    let err_items = err_logs_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or("expected items array")?;
    assert_eq!(err_items.len(), 1);
    let first_err = err_items.first().ok_or("missing first error item")?;
    assert_eq!(
        first_err.get("path").and_then(serde_json::Value::as_str),
        Some("/fail")
    );
    assert_eq!(
        first_err.get("status").and_then(serde_json::Value::as_u64),
        Some(502)
    );
    assert_eq!(
        first_err
            .get("upstream_status")
            .and_then(serde_json::Value::as_u64),
        Some(502)
    );

    // Verify CSV export includes UTF-8 BOM + neutralizes CWE-1236 formula payload (`'=CMD...`):
    let csv_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "http://{proxy_addr}{entry_path}/api/logs/export?format=csv"
                ))
                .header(header::COOKIE, &admin_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(csv_res.status(), StatusCode::OK);
    let csv_bytes = csv_res.into_body().collect().await?.to_bytes();
    assert!(
        csv_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
        "expected UTF-8 BOM on CSV export for Excel compatibility"
    );
    let csv_text = String::from_utf8(csv_bytes.to_vec())?;
    assert!(
        csv_text.contains("\"'=CMD|'/C calc'!A0\""),
        "expected CWE-1236 spreadsheet formula neutralization in CSV export, got:\n{csv_text}"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
