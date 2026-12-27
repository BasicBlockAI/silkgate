//! End-to-end verification for same-port random sub-path Web Admin mounting, `sgadmin`
//! salted `PBKDF2-HMAC-SHA384` credential storage, session cookies, CSRF guards, brute-force
//! cooldowns, and `silkgate admin` password/path rotation CLI commands.

mod common;

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use silkgate::admin::credentials::{AdminCredentialManager, DEFAULT_ADMIN_USERNAME};
use silkgate::admin::telemetry_store::TelemetrySnapshotStore;
use silkgate::cli::run_cli;
use silkgate::config::{ConfigStore, MasterSecret};
use silkgate::core::metrics::{GatewayMetrics, MetricsSnapshot};
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

struct TestAdminHarness {
    dir: common::TempTestDir,
    cfg_path: PathBuf,
    cred_path: PathBuf,
    telemetry_path: PathBuf,
    entry_path: String,
    initial_password: String,
    proxy_addr: SocketAddr,
    metrics: Arc<GatewayMetrics>,
    telemetry_store: Arc<TelemetrySnapshotStore>,
    shutdown_tx: watch::Sender<bool>,
}

async fn boot_same_port_admin_harness(
    label: &str,
) -> Result<TestAdminHarness, Box<dyn Error + Send + Sync>> {
    let dir = common::TempTestDir::new(label)?;
    let cfg_path = dir.join("silkgate.toml");
    let master_path = dir.join("data/master.key");
    let cred_path = dir.join("data/admin.cred");
    let telemetry_path = dir.join("data/telemetry.json");

    let raw_toml = format!(
        "\
[server]
bind = \"127.0.0.1:0\"
target = \"http://127.0.0.1:1\"

[security]
master_secret_file = \"{}\"
",
        master_path.display()
    );
    fs::write(&cfg_path, raw_toml)?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    assert_eq!(store.load().admin_credentials_file(), cred_path);
    assert_eq!(store.load().admin_telemetry_file(), telemetry_path);

    let master_secret = MasterSecret::load_or_create(&master_path)?;
    let (creds_mgr, bootstrap) = AdminCredentialManager::load_or_create(&cred_path)?;
    assert_eq!(bootstrap.username, DEFAULT_ADMIN_USERNAME);
    let initial_password = bootstrap
        .one_time_password
        .as_ref()
        .map(|pw| pw.as_str().to_owned())
        .ok_or("expected one-time password on initial creation")?;

    let metrics = Arc::new(GatewayMetrics::new());
    let telemetry_store =
        TelemetrySnapshotStore::open_and_restore(telemetry_path.clone(), &metrics);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            master_secret,
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(creds_mgr)
        .with_telemetry_store(Arc::clone(&telemetry_store)),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    Ok(TestAdminHarness {
        dir,
        cfg_path,
        cred_path,
        telemetry_path,
        entry_path: bootstrap.entry_path,
        initial_password,
        proxy_addr,
        metrics,
        telemetry_store,
        shutdown_tx,
    })
}

#[tokio::test]
async fn same_port_random_subpath_sgadmin_login_and_csrf_guards() -> TestResult {
    let harness = boot_same_port_admin_harness("login").await?;
    let raw_cred_json = fs::read_to_string(&harness.cred_path)?;
    assert!(!raw_cred_json.contains(&harness.initial_password));
    assert!(raw_cred_json.contains("\"sgadmin\""));
    assert!(raw_cred_json.contains("\"pbkdf2-hmac-sha384\""));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&harness.cred_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (_reloaded, second_report) = AdminCredentialManager::load_or_create(&harness.cred_path)?;
    assert!(second_report.one_time_password.is_none());
    assert_eq!(second_report.entry_path, harness.entry_path);

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{}", harness.proxy_addr);
    let entry = &harness.entry_path;

    let slash_redirect = client
        .request(
            Request::builder()
                .uri(format!("{base}{entry}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(slash_redirect.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        slash_redirect
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );

    let shell_res = client
        .request(
            Request::builder()
                .uri(format!("{base}{entry}/"))
                .header(header::ACCEPT, "text/html")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(shell_res.status(), StatusCode::OK);

    let unauth_cfg = client
        .request(
            Request::builder()
                .uri(format!("{base}{entry}/api/config"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth_cfg.status(), StatusCode::UNAUTHORIZED);

    let sess_res = client
        .request(
            Request::builder()
                .uri(format!("{base}{entry}/api/auth/session"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let sess_body = String::from_utf8(sess_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(sess_body.contains("\"authenticated\":false"));
    assert!(sess_body.contains("\"entry_path\":null"));
    assert!(!sess_body.contains("sgadmin"));
    assert!(!sess_body.contains(entry));

    let login_payload = serde_json::json!({
        "username": "sgadmin",
        "password": harness.initial_password,
    })
    .to_string();
    let login_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}{entry}/api/auth/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(login_payload)))?,
        )
        .await?;
    assert_eq!(login_ok.status(), StatusCode::OK);
    let set_cookie = login_ok
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Set-Cookie on login")?
        .to_owned();
    assert!(set_cookie.contains(&format!("Path={entry}/")));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie
        .split(';')
        .next()
        .ok_or("malformed Set-Cookie")?
        .to_owned();

    let authed_sess = client
        .request(
            Request::builder()
                .uri(format!("{base}{entry}/api/auth/session"))
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let authed_sess_body =
        String::from_utf8(authed_sess.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(authed_sess_body.contains("\"authenticated\":true"));
    assert!(authed_sess_body.contains("\"username\":\"sgadmin\""));
    assert!(authed_sess_body.contains(&format!("\"entry_path\":\"{entry}/\"")));

    let authed_cfg = client
        .request(
            Request::builder()
                .uri(format!("{base}{entry}/api/config"))
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(authed_cfg.status(), StatusCode::OK);

    let csrf_blocked = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}{entry}/api/config/reload"))
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(csrf_blocked.status(), StatusCode::FORBIDDEN);

    let csrf_passed = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}{entry}/api/config/reload"))
                .header(header::COOKIE, &cookie_pair)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(csrf_passed.status(), StatusCode::OK);

    let _ = harness.shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&harness.dir);
    Ok(())
}

#[tokio::test]
async fn cli_admin_reset_revokes_sessions_and_brute_force_triggers_429() -> TestResult {
    let harness = boot_same_port_admin_harness("reset").await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{}", harness.proxy_addr);
    let entry = &harness.entry_path;

    let login_payload = serde_json::json!({
        "username": "sgadmin",
        "password": harness.initial_password,
    })
    .to_string();
    let login_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}{entry}/api/auth/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(login_payload)))?,
        )
        .await?;
    let cookie_pair = login_ok
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .ok_or("missing session cookie")?
        .to_owned();

    let cli_code = run_cli(&[
        "admin".to_owned(),
        "reset-password".to_owned(),
        "--config".to_owned(),
        harness.cfg_path.display().to_string(),
    ])
    .await;
    assert_eq!(cli_code, ExitCode::SUCCESS);

    let revoked_res = client
        .request(
            Request::builder()
                .uri(format!("{base}{entry}/api/config"))
                .header(header::COOKIE, &cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(revoked_res.status(), StatusCode::UNAUTHORIZED);

    for attempt in 1..=6 {
        let bad_login = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}{entry}/api/auth/login"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(
                        r#"{"username":"sgadmin","password":"wrong"}"#,
                    )))?,
            )
            .await?;
        if attempt <= 5 {
            assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(bad_login.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    let _ = harness.shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&harness.dir);
    Ok(())
}

#[tokio::test]
async fn same_port_telemetry_snapshot_restores_real_ips_and_resets_durably() -> TestResult {
    let harness = boot_same_port_admin_harness("telemetry-persist").await?;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{}", harness.proxy_addr);
    let entry = &harness.entry_path;

    let bot_res = client
        .request(
            Request::builder()
                .uri(format!("{base}/dataset/corpus.jsonl"))
                .header(header::USER_AGENT, "GPTBot/1.0")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(bot_res.status(), StatusCode::FORBIDDEN);
    assert!(harness.telemetry_store.flush_if_dirty(&harness.metrics)?);

    let restarted_metrics = GatewayMetrics::new();
    let _restarted_store = TelemetrySnapshotStore::open_and_restore(
        harness.telemetry_path.clone(),
        &restarted_metrics,
    );
    assert_eq!(restarted_metrics.snapshot().ai_training.denied, 1);
    assert_eq!(
        restarted_metrics
            .recent_intercepts()
            .first()
            .map(|r| r.client_ip.as_str()),
        Some("127.0.0.1")
    );

    let login_payload = format!(
        r#"{{"username":"sgadmin","password":"{}"}}"#,
        harness.initial_password
    );
    let login_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}{entry}/api/auth/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(login_payload)))?,
        )
        .await?;
    let cookie_pair = login_ok
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .ok_or("missing session cookie")?
        .to_owned();

    let reset_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}{entry}/api/metrics/reset"))
                .header(header::COOKIE, &cookie_pair)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(reset_res.status(), StatusCode::OK);
    let reset_bytes = reset_res.into_body().collect().await?.to_bytes();
    let reset_snap: MetricsSnapshot = serde_json::from_slice(&reset_bytes)?;
    assert_eq!(reset_snap.ai_training.denied, 0);
    assert!(reset_snap.cumulative_since_unix > 0);

    let post_reset_metrics = GatewayMetrics::new();
    let _post_reset_store = TelemetrySnapshotStore::open_and_restore(
        harness.telemetry_path.clone(),
        &post_reset_metrics,
    );
    assert_eq!(post_reset_metrics.snapshot().ai_training.denied, 0);
    assert_eq!(post_reset_metrics.recent_intercepts().len(), 0);

    let _ = harness.shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&harness.dir);
    Ok(())
}
