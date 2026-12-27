//! End-to-end tests for self-service `sgadmin` password rotation (`POST /api/auth/password`),
//! constant-time `X-Silkgate-Bypass` header verification + unconditional upstream header stripping,
//! and thread-isolated micro-batched `JSONL` security event streaming (`[logging]`).

mod common;

use std::error::Error;
use std::fs;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{
    BYPASS_TOKEN_HEADER, ConfigStore, EventLogMode, MasterSecret, REDACTED_TOML_SECRET,
    RouteGateLevel, RouteRule, SilkGateConfig,
};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// Echo origin returning `"SAW_BYPASS_HDR"` if `x-silkgate-bypass` ever leaked upstream, else `"CLEAN_ORIGIN"`.
fn spawn_header_audit_origin(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let body: &'static [u8] = if req.headers().contains_key(BYPASS_TOKEN_HEADER) {
                                b"LEAKED_BYPASS_HEADER"
                            } else {
                                b"CLEAN_ORIGIN"
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(body))))
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });
}

fn extract_set_cookie_pair(headers: &http::HeaderMap) -> Option<String> {
    let raw = headers.get(header::SET_COOKIE)?.to_str().ok()?;
    raw.split(';').next().map(str::to_owned)
}

#[tokio::test]
async fn admin_password_rotation_bypass_token_stripping_and_jsonl_event_stream_work_end_to_end()
-> TestResult {
    let dir = common::TempTestDir::new("ops-sec-all3")?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_header_audit_origin(origin_listener, shutdown_rx.clone());

    let cred_path = dir.join("admin.cred");
    let event_log_path = dir.join("events.jsonl");
    let toml_path = dir.join("silkgate.toml");

    let (creds, bootstrap) = AdminCredentialManager::load_or_create(&cred_path)?;
    let initial_pw = bootstrap
        .one_time_password
        .as_ref()
        .ok_or("expected initial one-time password")?
        .as_str()
        .to_owned();
    let entry_path = creds.entry_path();

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.admin.credentials_file = Some(cred_path.clone());
    cfg.logging.file = event_log_path.clone();
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Checkbox)];
    fs::write(&toml_path, toml::to_string_pretty(&cfg)?)?;

    let store = Arc::new(ConfigStore::from_file(toml_path.clone())?);
    let metrics = Arc::new(GatewayMetrics::new());
    let master_secret = MasterSecret::from_bytes([0x5A; 32]);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            master_secret,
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

    // === 1. Same-port `sgadmin` login + self-service password change + 0ms old-session revocation ===
    let unauth_pw_change = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{entry_path}/api/auth/password"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "current_password": initial_pw.as_str(),
                        "new_password": "NewStrongPassword#2026!",
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(unauth_pw_change.status(), StatusCode::UNAUTHORIZED);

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
                        "password": initial_pw.as_str(),
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(login_res.status(), StatusCode::OK);
    let old_cookie =
        extract_set_cookie_pair(login_res.headers()).ok_or("missing session cookie")?;

    // Reject weak (< 12 char) new password:
    let weak_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{entry_path}/api/auth/password"))
                .header(header::COOKIE, &old_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "current_password": initial_pw.as_str(),
                        "new_password": "short",
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(weak_res.status(), StatusCode::BAD_REQUEST);

    // Valid password rotation updates `admin.cred` hash (`0` plaintext on disk) and revokes `old_cookie`:
    let new_pw = "MyCustomAdminPass!2026#Strong";
    let rot_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{entry_path}/api/auth/password"))
                .header(header::COOKIE, &old_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "current_password": initial_pw.as_str(),
                        "new_password": new_pw,
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(rot_res.status(), StatusCode::OK);
    let rotated_cookie =
        extract_set_cookie_pair(rot_res.headers()).ok_or("missing rotated cookie")?;

    let cred_disk_raw = fs::read_to_string(&cred_path)?;
    assert!(!cred_disk_raw.contains(new_pw));
    assert!(!cred_disk_raw.contains(&initial_pw));

    let stale_req = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}{entry_path}/api/config"))
                .header(header::COOKIE, &old_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(stale_req.status(), StatusCode::UNAUTHORIZED);

    let fresh_req = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}{entry_path}/api/config"))
                .header(header::COOKIE, &rotated_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(fresh_req.status(), StatusCode::OK);

    // === 2. Hot-enable `bypass_token` + `event_log = "file"` via same-port authenticated Admin `PUT /api/config` ===
    let bypass_secret = "sg_byp_9K4m2P8xQ1w5N3r64tY7vL0zC8bF";
    let patch_res = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("http://{proxy_addr}{entry_path}/api/config"))
                .header(header::COOKIE, &rotated_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "bypass_token": bypass_secret,
                        "logging": {
                            "event_log": "file",
                            "max_file_size_mb": 5,
                        }
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(patch_res.status(), StatusCode::OK);
    let patched_view_text =
        String::from_utf8(patch_res.into_body().collect().await?.to_bytes().to_vec())?;
    // `GET/PUT /api/config` MUST redact the raw secret while exposing `bypass_token_configured: true`!
    assert!(!patched_view_text.contains(bypass_secret));
    let patched_json: serde_json::Value = serde_json::from_str(&patched_view_text)?;
    assert_eq!(
        patched_json
            .get("security")
            .and_then(|s| s.get("bypass_token_configured"))
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        patched_json
            .get("logging")
            .and_then(|l| l.get("event_log"))
            .and_then(serde_json::Value::as_str),
        Some("file")
    );

    // Raw TOML endpoint MUST also redact `bypass_token` and block `logging.file` path tampering:
    let raw_toml_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}{entry_path}/api/config/toml"))
                .header(header::COOKIE, &rotated_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let raw_toml_json: serde_json::Value =
        serde_json::from_slice(&raw_toml_res.into_body().collect().await?.to_bytes())?;
    let exported_toml = raw_toml_json
        .get("toml")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(!exported_toml.contains(bypass_secret));
    assert!(exported_toml.contains(REDACTED_TOML_SECRET));

    let hijack_log_toml = exported_toml.replace(
        &event_log_path.display().to_string(),
        "/tmp/hijacked-events.jsonl",
    );
    let hijack_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{proxy_addr}{entry_path}/api/config/validate"
                ))
                .header(header::COOKIE, &rotated_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({ "toml": hijack_log_toml }).to_string(),
                )))?,
        )
        .await?;
    let hijack_json: serde_json::Value =
        serde_json::from_slice(&hijack_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        hijack_json
            .get("valid")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );

    // Matching `X-Silkgate-Bypass` bypasses Checkbox gate AND strips the header before reaching origin!
    let monitor_ok = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/api/health-probe"))
                .header(header::USER_AGENT, "UptimeRobot/2.0")
                .header(BYPASS_TOKEN_HEADER, bypass_secret)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(monitor_ok.status(), StatusCode::OK);
    let origin_body = monitor_ok.into_body().collect().await?.to_bytes();
    assert_eq!(&origin_body[..], b"CLEAN_ORIGIN");

    // Wrong `X-Silkgate-Bypass` does NOT bypass -> intercepted (`403`) AND logged to `events.jsonl`!
    let bad_bypass = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/api/health-probe"))
                .header(header::USER_AGENT, "GPTBot/1.2")
                .header(BYPASS_TOKEN_HEADER, "sg_byp_wrong_token_value_1234567890")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(bad_bypass.status(), StatusCode::FORBIDDEN);

    // Forged `/__silkgate/verify` submission also streams `"kind":"verify"` with `verify_detail` to `events.jsonl`:
    let _ = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/__silkgate/verify"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    r#"{"challenge_token":"invalid","sealed_proof_hex":"bad"}"#,
                )))?,
        )
        .await?;

    runtime.event_log.flush();
    let jsonl_content = fs::read_to_string(&event_log_path)?;
    let lines: Vec<serde_json::Value> = jsonl_content
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    // `monitor_ok` (valid bypass) must NOT be logged in `events.jsonl`; only the `GPTBot` 403 intercept + verify failure!
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines
            .first()
            .and_then(|v| v.get("kind"))
            .and_then(serde_json::Value::as_str),
        Some("intercept")
    );
    assert_eq!(
        lines
            .first()
            .and_then(|v| v.get("category"))
            .and_then(serde_json::Value::as_str),
        Some("ai_training")
    );
    assert_eq!(
        lines
            .get(1)
            .and_then(|v| v.get("kind"))
            .and_then(serde_json::Value::as_str),
        Some("verify")
    );
    assert_eq!(
        lines
            .get(1)
            .and_then(|v| v.get("verify_detail"))
            .and_then(serde_json::Value::as_str),
        Some("malformed_submission")
    );

    assert_eq!(store.load().logging.event_log, EventLogMode::File);
    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
