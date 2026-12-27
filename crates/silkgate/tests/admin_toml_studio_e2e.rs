//! End-to-end integration tests for the Web Admin Configuration Studio raw `silkgate.toml`
//! endpoints (`GET /api/config/toml`, `POST /api/config/validate`, and `PUT /api/config/toml`).

mod common;

use std::error::Error;
use std::fs;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use silkgate::config::{ConfigStore, MasterSecret, ProtectionMode, REDACTED_TOML_SECRET};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const STUDIO_ADMIN_TOKEN: &str = "sg_studio_admin_bearer_2026";

#[tokio::test]
async fn admin_raw_toml_studio_redacts_secret_validates_syntax_and_hot_reloads() -> TestResult {
    let dir = common::TempTestDir::new("toml-studio")?;
    let cfg_path = dir.join("silkgate.toml");

    let initial_toml = format!(
        "\
# Operator comment preserved across Web Admin TOML Studio saves
[server]
bind = \"127.0.0.1:0\"
target = \"http://127.0.0.1:1\"

[admin]
enabled = true
auth_token = \"{STUDIO_ADMIN_TOKEN}\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
"
    );
    fs::write(&cfg_path, &initial_toml)?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x33; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let entry_path = runtime.admin_creds.entry_path();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{proxy_addr}{entry_path}");
    let bearer = format!("Bearer {STUDIO_ADMIN_TOKEN}");

    // 1. Unauthenticated read MUST return 401:
    let unauth_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base}/api/config/toml"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);

    // 2. Authenticated read returns TOML preserving comments with `auth_token` redacted:
    let get_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{base}/api/config/toml"))
                .header(header::AUTHORIZATION, &bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(get_res.status(), StatusCode::OK);
    let get_json: serde_json::Value =
        serde_json::from_slice(&get_res.into_body().collect().await?.to_bytes())?;
    let exported_toml = get_json
        .get("toml")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert!(exported_toml.contains(REDACTED_TOML_SECRET));
    assert!(!exported_toml.contains(STUDIO_ADMIN_TOKEN));
    assert!(exported_toml.contains("# Operator comment preserved"));

    // 3. Negative preflight validation (malformed syntax, immutable listener/target edit, & broad trusted_proxies):
    for invalid_doc in [
        "broken = [toml",
        &exported_toml.replace("bind = \"127.0.0.1:0\"", "bind = \"127.0.0.1:8181\""),
        &exported_toml.replace(
            "target = \"http://127.0.0.1:1\"",
            "target = \"http://169.254.169.254\"",
        ),
        &exported_toml.replace(
            "target = \"http://127.0.0.1:1\"",
            "target = \"http://127.0.0.1:1\"\ntrusted_proxies = [\"0.0.0.0/0\"]",
        ),
    ] {
        let payload = serde_json::json!({ "toml": invalid_doc }).to_string();
        let val_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}/api/config/validate"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(payload)))?,
            )
            .await?;
        assert_eq!(val_res.status(), StatusCode::OK);
        let val_json: serde_json::Value =
            serde_json::from_slice(&val_res.into_body().collect().await?.to_bytes())?;
        assert_eq!(
            val_json.get("valid").and_then(serde_json::Value::as_bool),
            Some(false)
        );
    }

    // 4. Positive preflight validation + `PUT /api/config/toml` atomic hot-reload:
    let updated_toml = format!(
        "{exported_toml}\n[security]\ncookie_ttl_secs = 3600\nprotection_mode = \"observe\"\n"
    );
    let ok_payload = serde_json::json!({ "toml": updated_toml }).to_string();
    let val_ok_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/config/validate"))
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(ok_payload.clone())))?,
        )
        .await?;
    assert_eq!(val_ok_res.status(), StatusCode::OK);
    let val_ok_json: serde_json::Value =
        serde_json::from_slice(&val_ok_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        val_ok_json
            .get("valid")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );

    let put_res = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{base}/api/config/toml"))
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(ok_payload)))?,
        )
        .await?;
    assert_eq!(put_res.status(), StatusCode::OK);
    assert_eq!(store.load().security.cookie_ttl_secs, 3_600);
    assert_eq!(
        store.load().security.protection_mode,
        ProtectionMode::Observe
    );
    assert_eq!(
        store.load().admin.auth_token.as_deref(),
        Some(STUDIO_ADMIN_TOKEN)
    );

    let disk_after = fs::read_to_string(&cfg_path)?;
    assert!(disk_after.contains("# Operator comment preserved"));
    assert!(disk_after.contains(STUDIO_ADMIN_TOKEN));
    assert!(!disk_after.contains(REDACTED_TOML_SECRET));

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
