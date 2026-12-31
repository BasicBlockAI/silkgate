//! End-to-end verification of Admin webhook test probes (`POST /api/alerts/test`), multi-platform
//! signature & HTTP `200` error-envelope checks (`Feishu`, `DingTalk`, `Discord`), IMDS redirect
//! refusal, `0640` file-permission hardening, secret redaction, and saved-secret origin binding.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::Mutex;
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{ConfigStore, MasterSecret, REDACTED_TOML_SECRET, SilkGateConfig};
use silkgate::core::alerts_format::{compute_dingtalk_encoded_sign, compute_feishu_sign};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_reloadable_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
type TestHttpClient = Client<HttpConnector, Full<Bytes>>;

const ADMIN_BEARER: &str = "sg_adm_test_alerts_webhook_bearer_token_2026";
const METRICS_BEARER: &str = "sg_met_test_alerts_readonly_token_2026_ok";

#[derive(Debug, Clone)]
struct CapturedWebhook {
    path_and_query: String,
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-alerts-e2e-{label}-{}-{nanos}",
        std::process::id()
    ))
}

async fn spawn_mock_webhook_receiver(
    expected_secret: &'static str,
    shutdown_rx: watch::Receiver<bool>,
) -> TestResult<(SocketAddr, Arc<Mutex<Vec<CapturedWebhook>>>)> {
    let listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let captured = Arc::new(Mutex::new(Vec::<CapturedWebhook>::new()));
    let captured_ref = Arc::clone(&captured);
    let mut rx = shutdown_rx;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let store_vec = Arc::clone(&captured_ref);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let store_vec = Arc::clone(&store_vec);
                            async move {
                                handle_mock_webhook(req, expected_secret, store_vec).await
                            }
                        });
                        let _ = AutoServerBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok((addr, captured))
}

async fn handle_mock_webhook(
    req: Request<Incoming>,
    expected_secret: &'static str,
    captured: Arc<Mutex<Vec<CapturedWebhook>>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let pq = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let raw_bytes = req
        .into_body()
        .collect()
        .await
        .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes)
        .to_vec();
    let json_val: serde_json::Value =
        serde_json::from_slice(&raw_bytes).unwrap_or(serde_json::Value::Null);

    captured.lock().push(CapturedWebhook { path_and_query: pq });

    let (status, content_type, resp_body) = match path.as_str() {
        "/feishu" => {
            let ts = json_val
                .get("timestamp")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let got_sign = json_val
                .get("sign")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let expected = compute_feishu_sign(ts, expected_secret);
            if ts > 0 && got_sign == expected {
                (
                    StatusCode::OK,
                    "application/json",
                    r#"{"code":0,"msg":"success"}"#,
                )
            } else {
                (
                    StatusCode::OK,
                    "application/json",
                    r#"{"code":19021,"msg":"sign match fail"}"#,
                )
            }
        }
        "/dingtalk" => {
            let mut ts_ms = 0_u64;
            let mut raw_sign = "";
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "timestamp" {
                        ts_ms = v.parse::<u64>().unwrap_or(0);
                    } else if k == "sign" {
                        raw_sign = v;
                    }
                }
            }
            let expected = compute_dingtalk_encoded_sign(ts_ms, expected_secret);
            if ts_ms > 0 && raw_sign == expected {
                (
                    StatusCode::OK,
                    "application/json",
                    r#"{"errcode":0,"errmsg":"ok"}"#,
                )
            } else {
                (
                    StatusCode::OK,
                    "application/json",
                    r#"{"errcode":310000,"errmsg":"sign not match"}"#,
                )
            }
        }
        "/discord" => (StatusCode::NO_CONTENT, "text/plain", ""),
        "/redirect-imds" => {
            return Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, "http://169.254.169.254/latest/meta-data")
                .body(Full::new(Bytes::new()))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
        }
        _ => (StatusCode::OK, "application/json", r#"{"ok":true}"#),
    };

    Ok(Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Full::new(Bytes::from_static(resp_body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

async fn send_json_request(
    client: &TestHttpClient,
    method: Method,
    uri: String,
    bearer: Option<&str>,
    payload: serde_json::Value,
) -> TestResult<(StatusCode, Bytes)> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let res = client
        .request(builder.body(Full::new(Bytes::from(payload.to_string())))?)
        .await?;
    let status = res.status();
    let bytes = res.into_body().collect().await?.to_bytes();
    Ok((status, bytes))
}

#[tokio::test]
async fn admin_test_alert_verifies_auth_scopes_dialects_and_blocks_imds_redirect() -> TestResult {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (hook_addr, captured) =
        spawn_mock_webhook_receiver("SEC_shared_bot_secret_2026", shutdown_rx.clone()).await?;

    let mut initial = SilkGateConfig::default_local();
    initial.admin.enabled = true;
    initial.admin.auth_token = Some(String::from(ADMIN_BEARER));
    initial.admin.metrics_token = Some(String::from(METRICS_BEARER));

    let store = Arc::new(ConfigStore::in_memory(initial)?);
    let (admin_creds, boot) = AdminCredentialManager::in_memory_ephemeral();
    let slug = boot.entry_path;
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x33; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_admin_credentials(admin_creds),
    );
    let proxy_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client: TestHttpClient = Client::builder(TokioExecutor::new()).build_http();
    let test_url = format!("http://{proxy_addr}{slug}/api/alerts/test");

    let (unauth, _) = send_json_request(
        &client,
        Method::POST,
        test_url.clone(),
        None,
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(unauth, StatusCode::UNAUTHORIZED);

    let (readonly, _) = send_json_request(
        &client,
        Method::POST,
        test_url.clone(),
        Some(METRICS_BEARER),
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(readonly, StatusCode::FORBIDDEN);

    // Feishu wrong secret -> HTTP 200 `{code: 19021}` MUST be surfaced as `502 Bad Gateway`:
    let (bad_status, bad_bytes) = send_json_request(
        &client,
        Method::POST,
        test_url.clone(),
        Some(ADMIN_BEARER),
        serde_json::json!({
            "webhook_url": format!("http://{hook_addr}/feishu"),
            "secret": "WRONG_SECRET",
            "format": "feishu",
            "locale": "zh-CN"
        }),
    )
    .await?;
    assert_eq!(bad_status, StatusCode::BAD_GATEWAY);
    assert!(String::from_utf8_lossy(&bad_bytes).contains("sign match fail"));

    tokio::time::sleep(Duration::from_millis(850)).await;

    // DingTalk query-string HMAC signing:
    let (dingtalk_status, _) = send_json_request(
        &client,
        Method::POST,
        test_url.clone(),
        Some(ADMIN_BEARER),
        serde_json::json!({
            "webhook_url": format!("http://{hook_addr}/dingtalk?access_token=dt_1"),
            "secret": "SEC_shared_bot_secret_2026",
            "format": "dingtalk"
        }),
    )
    .await?;
    assert_eq!(dingtalk_status, StatusCode::OK);
    assert!(captured.lock().iter().any(|item| {
        item.path_and_query
            .starts_with("/dingtalk?access_token=dt_1&timestamp=")
    }));

    tokio::time::sleep(Duration::from_millis(850)).await;

    // Discord `204 No Content` empty response body:
    let (discord_status, _) = send_json_request(
        &client,
        Method::POST,
        test_url.clone(),
        Some(ADMIN_BEARER),
        serde_json::json!({
            "webhook_url": format!("http://{hook_addr}/discord"),
            "format": "discord"
        }),
    )
    .await?;
    assert_eq!(discord_status, StatusCode::OK);
    assert!(
        captured
            .lock()
            .iter()
            .any(|item| item.path_and_query == "/discord?wait=true")
    );

    tokio::time::sleep(Duration::from_millis(850)).await;

    // `302 Found` redirect toward cloud metadata MUST never be followed:
    let (redir_status, _) = send_json_request(
        &client,
        Method::POST,
        test_url,
        Some(ADMIN_BEARER),
        serde_json::json!({
            "webhook_url": format!("http://{hook_addr}/redirect-imds"),
            "format": "generic"
        }),
    )
    .await?;
    assert_eq!(redir_status, StatusCode::BAD_GATEWAY);

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn admin_alerts_config_hardens_permissions_redacts_secrets_and_blocks_saved_secret_exfiltration()
-> TestResult {
    let dir = unique_temp_dir("redaction");
    fs::create_dir_all(&dir)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (hook_addr, captured) =
        spawn_mock_webhook_receiver("SEC_shared_bot_secret_2026", shutdown_rx.clone()).await?;

    let toml_path = dir.join("silkgate.toml");
    let mut initial = SilkGateConfig::default_local();
    initial.admin.enabled = true;
    initial.admin.auth_token = Some(String::from(ADMIN_BEARER));
    fs::write(&toml_path, toml::to_string_pretty(&initial)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&toml_path, fs::Permissions::from_mode(0o644))?;
    }

    let store = Arc::new(ConfigStore::from_file(toml_path.clone())?);
    let (admin_creds, boot) = AdminCredentialManager::in_memory_ephemeral();
    let slug = boot.entry_path;
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x34; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_admin_credentials(admin_creds),
    );
    let proxy_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client: TestHttpClient = Client::builder(TokioExecutor::new()).build_http();
    let saved_feishu_url = format!("http://{hook_addr}/feishu");

    let (put_status, cfg_bytes) = send_json_request(
        &client,
        Method::PUT,
        format!("http://{proxy_addr}{slug}/api/config"),
        Some(ADMIN_BEARER),
        serde_json::json!({
            "alerts": {
                "enabled": true,
                "webhook_url": saved_feishu_url,
                "secret": "SEC_shared_bot_secret_2026",
                "format": "feishu",
                "origin_5xx_per_min": 15
            }
        }),
    )
    .await?;
    assert_eq!(put_status, StatusCode::OK);
    assert!(
        !String::from_utf8_lossy(&cfg_bytes).contains("SEC_shared_bot_secret_2026"),
        "GET/PUT /api/config must never expose raw alerts.secret"
    );
    let cfg_val: serde_json::Value = serde_json::from_slice(&cfg_bytes)?;
    assert_eq!(
        cfg_val.pointer("/alerts/secret_configured"),
        Some(&serde_json::Value::Bool(true))
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&toml_path)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o640,
            "world-read bit must be stripped when alerts secrets exist"
        );
    }

    let raw_toml_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}{slug}/api/config/toml"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let raw_toml_json: serde_json::Value =
        serde_json::from_slice(&raw_toml_res.into_body().collect().await?.to_bytes())?;
    let exported_toml = raw_toml_json
        .get("toml")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(!exported_toml.contains("SEC_shared_bot_secret_2026"));
    assert!(exported_toml.contains(REDACTED_TOML_SECRET));

    // Changing URL while passing `use_saved_secret: true` MUST fail (`400`) with zero outbound hits:
    let count_before = captured.lock().len();
    let (exfil_status, _) = send_json_request(
        &client,
        Method::POST,
        format!("http://{proxy_addr}{slug}/api/alerts/test"),
        Some(ADMIN_BEARER),
        serde_json::json!({
            "webhook_url": format!("http://{hook_addr}/other-endpoint"),
            "use_saved_secret": true,
            "format": "generic"
        }),
    )
    .await?;
    assert_eq!(exfil_status, StatusCode::BAD_REQUEST);
    assert_eq!(captured.lock().len(), count_before);

    // Testing the exact saved Feishu URL with `use_saved_secret: true` succeeds (`200 OK`):
    let (ok_status, _) = send_json_request(
        &client,
        Method::POST,
        format!("http://{proxy_addr}{slug}/api/alerts/test"),
        Some(ADMIN_BEARER),
        serde_json::json!({
            "webhook_url": saved_feishu_url,
            "use_saved_secret": true,
            "format": "feishu"
        }),
    )
    .await?;
    assert_eq!(ok_status, StatusCode::OK);

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
