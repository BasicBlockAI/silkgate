//! Functional positive and negative test suite for the Web Admin REST API, CLI subcommands, wire error guards, and `502` origin failures.

mod common;

use std::error::Error;
use std::fs;
use std::process::ExitCode;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use silkgate::cli::run_cli;
use silkgate::config::{ConfigStore, MasterSecret, SilkGateConfig};
use silkgate::core::bots::CrawlerKind;
use silkgate::core::metrics::{GatewayMetrics, InterceptEvent};
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate_proto::BotAction;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const ADMIN_TOKEN: &str = "sg_test_admin_bearer_2026";

#[tokio::test]
async fn admin_api_auth_validation_reload_and_cli_top_positive_and_negative_matrix() -> TestResult {
    let dir = common::TempTestDir::new("admin-func")?;
    let cfg_path = dir.join("silkgate.toml");

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let cred_path = dir.join("admin.cred");
    let secret_path = dir.join("master.key");

    let initial_toml = format!(
        "\
[server]
bind = \"{proxy_addr}\"
target = \"http://127.0.0.1:1\"

[admin]
enabled = true
credentials_file = \"{}\"
auth_token = \"{ADMIN_TOKEN}\"
default_locale = \"zh-CN\"

[security]
master_secret_file = \"{}\"

[[routes]]
pattern = \"/open\"
level = \"exempt\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
",
        cred_path.display(),
        secret_path.display()
    );
    fs::write(&cfg_path, &initial_toml)?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let master = MasterSecret::load_or_create(&secret_path)?;
    let (admin_creds, _report) =
        silkgate::admin::credentials::AdminCredentialManager::load_or_create(&cred_path)?;
    let entry_path = admin_creds.entry_path();
    let metrics = Arc::new(GatewayMetrics::new());
    metrics.record_crawler(CrawlerKind::SpoofedSeo, BotAction::Deny);
    metrics.record_intercept(InterceptEvent {
        timestamp_unix: 1_760_000_000,
        client_ip: "198.51.100.88",
        host: "",
        method: "GET",
        path: "/scrape",
        user_agent: "OAI-SearchBot/1.0",
        category: "spoofed_seo",
        reason: "fcrdns_or_cidr_failed",
        action: "deny_403",
        network: None,
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            master,
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(admin_creds),
    );
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{proxy_addr}{entry_path}");

    // 1. Negative Auth cases: missing header, Basic scheme, and wrong Bearer -> 401!
    for bad_auth in [None, Some("Basic dXNlcjpwYXNz"), Some("Bearer short")] {
        let mut b = Request::builder()
            .method(Method::GET)
            .uri(format!("{base}/api/config"));
        if let Some(h) = bad_auth {
            b = b.header(header::AUTHORIZATION, h);
        }
        let res = client.request(b.body(Full::new(Bytes::new()))?).await?;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    for protected_path in [
        "/api/config",
        "/api/config/toml",
        "/api/metrics",
        "/api/intercepts",
        "/metrics",
    ] {
        let res = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("{base}{protected_path}"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    // Embedded Web Admin HTML & SPA client-route fallback remain accessible without header so UI can prompt token:
    for ui_path in ["/", "/policies", "/nonexistent-spa-route"] {
        let res = client
            .request(
                Request::builder()
                    .uri(format!("{base}{ui_path}"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
    }

    // 2. Positive Auth cases across all read endpoints + unknown endpoint 404:
    let bearer = format!("Bearer {ADMIN_TOKEN}");
    for ok_path in ["/api/config", "/api/metrics", "/api/intercepts", "/metrics"] {
        let res = client
            .request(
                Request::builder()
                    .uri(format!("{base}{ok_path}"))
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
    }
    let not_found = client
        .request(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("{base}/api/unknown"))
                .header(header::AUTHORIZATION, &bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

    // 3. Functional CLI `silkgate top --config ... --once` (auto-discovers local secret sub-path!) BEFORE corrupting TOML on disk:
    let top_auto_ok = run_cli(&[
        String::from("top"),
        String::from("--config"),
        cfg_path.display().to_string(),
        String::from("--once"),
    ])
    .await;
    assert_eq!(top_auto_ok, ExitCode::SUCCESS);

    verify_admin_mutations_and_disk_reload(&client, &base, &bearer, &cfg_path, &store).await?;

    let top_ok = run_cli(&[
        String::from("top"),
        String::from("--admin"),
        base.clone(),
        String::from("--token"),
        String::from(ADMIN_TOKEN),
        String::from("--once"),
    ])
    .await;
    assert_eq!(top_ok, ExitCode::SUCCESS);

    let top_unauth = run_cli(&[
        String::from("top"),
        String::from("--admin"),
        base,
        String::from("--token"),
        String::from("wrong"),
        String::from("--once"),
    ])
    .await;
    assert_eq!(top_unauth, ExitCode::FAILURE);

    let top_dead = run_cli(&[
        String::from("top"),
        String::from("--admin=http://127.0.0.1:1"),
        String::from("--once"),
    ])
    .await;
    assert_eq!(top_dead, ExitCode::FAILURE);

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

async fn verify_admin_mutations_and_disk_reload(
    client: &Client<HttpConnector, Full<Bytes>>,
    base: &str,
    bearer: &str,
    cfg_path: &std::path::Path,
    store: &ConfigStore,
) -> TestResult {
    // Positive `PUT /api/config`:
    let valid_patch =
        r#"{"cookie_ttl_secs":7200,"strict_ip_binding":true,"verify_rate_limit_per_min":15}"#;
    let put_ok = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{base}/api/config"))
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(valid_patch.as_bytes())))?,
        )
        .await?;
    assert_eq!(put_ok.status(), StatusCode::OK);
    assert_eq!(store.load().security.cookie_ttl_secs, 7_200);
    assert!(store.load().security.strict_ip_binding);

    // Negative `PUT /api/config`: malformed JSON, semantic validation error, and >64KB payload:
    let oversized_patch = "x".repeat(70 * 1024);
    for bad_body in [
        "{malformed",
        r#"{"cookie_ttl_secs":5}"#,
        oversized_patch.as_str(),
    ] {
        let res = client
            .request(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("{base}/api/config"))
                    .header(header::AUTHORIZATION, bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(bad_body.to_owned())))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
    // Active configuration MUST remain 7_200 after all failed patches:
    assert_eq!(store.load().security.cookie_ttl_secs, 7_200);

    // Negative `POST /api/routes/allowlist`: malformed JSON, missing leading `/`, and >4KB payload:
    let oversized_allow = "y".repeat(5 * 1024);
    for bad_allow in [
        "{bad",
        r#"{"pattern":"relative/path"}"#,
        oversized_allow.as_str(),
    ] {
        let res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}/api/routes/allowlist"))
                    .header(header::AUTHORIZATION, bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(bad_allow.to_owned())))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    // Positive & Negative `POST /api/config/reload`:
    let reload_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/config/reload"))
                .header(header::AUTHORIZATION, bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(reload_ok.status(), StatusCode::OK);

    fs::write(cfg_path, "invalid = [toml")?;
    let reload_bad = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/config/reload"))
                .header(header::AUTHORIZATION, bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(reload_bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(store.load().security.cookie_ttl_secs, 7_200);
    Ok(())
}

#[tokio::test]
async fn verify_endpoint_wire_errors_rate_limiting_and_dead_upstream_502() -> TestResult {
    let mut cfg = SilkGateConfig::default_local();
    // Point upstream to closed loopback port 1 to test graceful 502 Bad Gateway handling:
    cfg.server.target = String::from("http://127.0.0.1:1");
    cfg.security.verify_rate_limit_per_min = 1;
    cfg.routes.insert(
        0,
        silkgate::config::RouteRule::new("/exempt-test", silkgate::config::RouteGateLevel::Exempt),
    );

    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        MasterSecret::from_bytes([0x66; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");

    // 1. `/__silkgate/probe.wasm` positive (`200 OK`) & unknown `/__silkgate/nope` negative (`404`):
    let wasm_res = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/probe.wasm"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(wasm_res.status(), StatusCode::OK);
    assert_eq!(
        wasm_res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/wasm")
    );

    let unknown_internal = client
        .request(
            Request::builder()
                .uri(format!("{base}/__silkgate/unknown"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unknown_internal.status(), StatusCode::NOT_FOUND);

    // 2. Negative `POST /__silkgate/verify` wire payloads: malformed JSON, bad hex, >8KB body:
    let big_body = "z".repeat(9 * 1024);
    for bad_verify in [
        "{not_json",
        r#"{"challenge_token":"tok","sealed_proof_hex":"not_even_64_bytes"}"#,
        big_body.as_str(),
    ] {
        let res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}/__silkgate/verify"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(bad_verify.to_owned())))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    // 3. Well-formed 64-byte hex with bogus token consumes 1st minute slot (403), 2nd hits 429 Too Many Requests!
    let dummy_64_hex = "00".repeat(silkgate_proto::wire::SEALED_TELEMETRY_LEN);
    let body_64 = format!(r#"{{"challenge_token":"bogus","sealed_proof_hex":"{dummy_64_hex}"}}"#);
    let first_try = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/__silkgate/verify"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body_64.clone())))?,
        )
        .await?;
    assert_eq!(first_try.status(), StatusCode::FORBIDDEN);

    let second_try = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/__silkgate/verify"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body_64)))?,
        )
        .await?;
    assert_eq!(second_try.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. Unreachable upstream origin on exempt HTTP & WebSocket upgrade -> 502 Bad Gateway + metric incremented:
    let http_502 = client
        .request(
            Request::builder()
                .uri(format!("{base}/exempt-test"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(http_502.status(), StatusCode::BAD_GATEWAY);

    let ws_502 = client
        .request(
            Request::builder()
                .uri(format!("{base}/exempt-test"))
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(ws_502.status(), StatusCode::BAD_GATEWAY);
    assert!(metrics.snapshot().upstream_errors_total >= 2);

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn cli_subcommands_check_init_version_and_help_positive_and_negative() -> TestResult {
    // Positive & Negative `version`, `help`, `init`, and unknown commands:
    assert_eq!(run_cli(&[String::from("version")]).await, ExitCode::SUCCESS);
    assert_eq!(run_cli(&[String::from("--help")]).await, ExitCode::SUCCESS);
    assert_eq!(
        run_cli(&[String::from("init"), String::from("--nginx")]).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_cli(&[String::from("init"), String::from("--apache")]).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&[String::from("nonexistent-cmd")]).await,
        ExitCode::FAILURE
    );

    // Positive & Negative `silkgate check --config ...` (including TLS cert/key validation):
    let dir = common::TempTestDir::new("cli-check")?;
    let cert = rcgen::generate_simple_self_signed(vec![String::from("localhost")])?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    fs::write(&cert_path, cert.cert.pem())?;
    fs::write(&key_path, cert.signing_key.serialize_pem())?;

    let valid_cfg_path = dir.join("valid.toml");
    let valid_toml = format!(
        "\
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

[tls]
cert_file = \"{}\"
key_file = \"{}\"
",
        cert_path.display(),
        key_path.display()
    );
    fs::write(&valid_cfg_path, valid_toml)?;
    assert_eq!(
        run_cli(&[
            String::from("check"),
            String::from("--config"),
            valid_cfg_path.display().to_string(),
        ])
        .await,
        ExitCode::SUCCESS
    );

    // Negative `check`: missing file, invalid TOML, and corrupted PEM certificate:
    assert_eq!(
        run_cli(&[
            String::from("check"),
            format!("--config={}", dir.join("missing.toml").display()),
        ])
        .await,
        ExitCode::FAILURE
    );

    let broken_toml_path = dir.join("broken.toml");
    fs::write(&broken_toml_path, "[security]\ncookie_ttl_secs = 1\n")?;
    assert_eq!(
        run_cli(&[
            String::from("check"),
            String::from("-c"),
            broken_toml_path.display().to_string(),
        ])
        .await,
        ExitCode::FAILURE
    );

    fs::write(&cert_path, "not a valid PEM certificate")?;
    assert_eq!(
        run_cli(&[
            String::from("check"),
            String::from("--config"),
            valid_cfg_path.display().to_string(),
        ])
        .await,
        ExitCode::FAILURE
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn silkgate_binary_serve_graceful_sigterm_negative_startup_and_fcrdns_cache() -> TestResult {
    // 1. `FcrDnsVerifier` un-mocked loopback lookup + negative TTL cache hit:
    let verifier = FcrDnsVerifier::new_system_or_fallback();
    let loopback_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    assert!(
        !verifier
            .verify(loopback_ip, silkgate::core::bots::SeoEngine::Googlebot)
            .await
    );
    // Second call hits the bounded in-memory negative cache (`< 1 us`):
    assert!(
        !verifier
            .verify(loopback_ip, silkgate::core::bots::SeoEngine::Googlebot)
            .await
    );

    // 2. Real `silkgate` binary negative startup (`missing.toml` -> non-zero exit):
    let bin = env!("CARGO_BIN_EXE_silkgate");
    let dir = common::TempTestDir::new("bin-serve")?;

    let bad_status = std::process::Command::new(bin)
        .args([
            "serve",
            "--config",
            &dir.join("does-not-exist.toml").display().to_string(),
        ])
        .status()?;
    assert!(!bad_status.success());

    // 3. Real `silkgate` binary positive `serve` + `SILKGATE_WORKERS=2` + `/__silkgate/healthz` + graceful `SIGTERM`:
    let probe_p = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_port = probe_p.local_addr()?.port();
    drop(probe_p);

    let cfg_path = dir.join("serve.toml");
    let secret_path = dir.join("master.key");
    let serve_toml = format!(
        "\
[server]
bind = \"127.0.0.1:{proxy_port}\"
target = \"http://127.0.0.1:3000\"

[security]
master_secret_file = \"{}\"
",
        secret_path.display()
    );
    fs::write(&cfg_path, serve_toml)?;

    let mut child = std::process::Command::new(bin)
        .env("SILKGATE_WORKERS", "2")
        .args(["serve", "--config", &cfg_path.display().to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let health_url = format!("http://127.0.0.1:{proxy_port}/__silkgate/healthz");
    let mut ready = false;
    for _ in 0..30 {
        if let Ok(res) = client
            .request(
                Request::builder()
                    .uri(&health_url)
                    .body(Full::new(Bytes::new()))?,
            )
            .await
            && res.status() == StatusCode::OK
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    assert!(ready, "spawned silkgate binary did not become healthy");

    #[cfg(unix)]
    {
        let pid = child.id();
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    let exit = child.wait()?;
    assert!(exit.success());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
