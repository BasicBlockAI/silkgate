//! Unit tests for Web Admin HTTP REST API (`/api/*`), mandatory session/Bearer auth, strict CSRF
//! & same-origin enforcement, server-side logout revocation, Bearer rate limiting, and TOML Studio.

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::api::{AdminState, handle_admin_request_with_context};
use super::auth_api::AdminRequestContext;
use super::credentials::{ADMIN_SESSION_COOKIE_NAME, AdminCredentialManager};
use super::telemetry_store::TelemetrySnapshotStore;
use crate::config::{ConfigStore, MasterSecret};
use crate::core::metrics::GatewayMetrics;
use crate::proxy::bot_feeds::BotFeedManager;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const TEST_BEARER_TOKEN: &str = "sg_bearer_secret_token_2026_ok";

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("sg-adm-api-{label}-{}-{nanos}", std::process::id()))
}

pub(super) async fn spawn_mounted_admin_harness(
    state: Arc<AdminState>,
) -> Result<(SocketAddr, watch::Sender<bool>), Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mount_prefix = state.credentials.entry_path();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else { break; };
                    let st = Arc::clone(&state);
                    let mount = mount_prefix.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            let ctx = AdminRequestContext {
                                mount_prefix: mount.clone(),
                                client_ip: peer_addr.ip(),
                                is_https: false,
                                via_trusted_proxy: false,
                            };
                            let sub_path = req.uri().path().to_owned();
                            handle_admin_request_with_context(Arc::clone(&st), ctx, sub_path, req)
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });
    Ok((addr, shutdown_tx))
}

async fn assert_csrf_and_same_origin_rejections(
    client: &Client<HttpConnector, Full<Bytes>>,
    base: &str,
) -> TestResult {
    for path in ["/api/auth/login", "/api/auth/logout"] {
        let missing_hdr = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}{path}"))
                    .body(Full::new(Bytes::from_static(b"{}")))?,
            )
            .await?;
        assert_eq!(missing_hdr.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            missing_hdr
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert!(
            missing_hdr
                .headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|csp| csp.contains("script-src 'self'"))
        );

        let text_plain_bypass = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}{path}"))
                    .header(header::CONTENT_TYPE, "text/plain; x=application/json")
                    .body(Full::new(Bytes::from_static(b"{}")))?,
            )
            .await?;
        assert_eq!(text_plain_bypass.status(), StatusCode::FORBIDDEN);
    }

    let sibling_fetch_site = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/auth/login"))
                .header("x-silkgate-admin", "1")
                .header("sec-fetch-site", "same-site")
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(sibling_fetch_site.status(), StatusCode::FORBIDDEN);

    let mismatched_origin = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/auth/login"))
                .header("x-silkgate-admin", "1")
                .header(header::ORIGIN, "http://evil-sibling.example.com")
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(mismatched_origin.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn admin_auth_enforces_strict_csrf_same_origin_security_headers_and_logout_revocation()
-> TestResult {
    let dir = unique_temp_dir("api-auth-edges");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n",
    )?;

    let store = Arc::new(ConfigStore::from_file(cfg_path)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let (creds, report) = AdminCredentialManager::in_memory_ephemeral();
    let admin_pw = report
        .one_time_password
        .map_or_else(String::new, |pw| pw.as_str().to_owned());
    let master = Arc::new(MasterSecret::generate());
    let state = Arc::new(
        AdminState::new(store, metrics, Arc::new(BotFeedManager::empty()))
            .with_credentials(creds, master),
    );

    let (addr, shutdown_tx) = spawn_mounted_admin_harness(state).await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");

    assert_csrf_and_same_origin_rejections(&client, &base).await?;

    let login_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/auth/login"))
                .header("x-silkgate-admin", "1")
                .header(header::ORIGIN, &base)
                .header("sec-fetch-site", "same-origin")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"username":"sgadmin","password":"{admin_pw}"}}"#
                ))))?,
        )
        .await?;
    assert_eq!(login_res.status(), StatusCode::OK);
    let cookie_header = login_res
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(cookie_header.contains(ADMIN_SESSION_COOKIE_NAME));
    let session_cookie = cookie_header.split(';').next().unwrap_or("").to_owned();

    for auth_path in ["/api/auth/login", "/api/auth/password"] {
        let malformed = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}{auth_path}"))
                    .header(header::COOKIE, &session_cookie)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from_static(b"{bad")))?,
            )
            .await?;
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

        let oversized = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}{auth_path}"))
                    .header(header::COOKIE, &session_cookie)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from(vec![b'x'; 5 * 1024])))?,
            )
            .await?;
        assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);
    }

    let authed_cfg = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/config"))
                .header(header::COOKIE, &session_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(authed_cfg.status(), StatusCode::OK);

    let logout_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/auth/logout"))
                .header(header::COOKIE, &session_cookie)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(logout_res.status(), StatusCode::OK);

    // Replaying the logged-out `__sg_admin_sess` cookie MUST immediately return `401 Unauthorized`:
    let replay_after_logout = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/config"))
                .header(header::COOKIE, &session_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(replay_after_logout.status(), StatusCode::UNAUTHORIZED);

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn admin_authenticated_control_plane_covers_bearer_rate_limit_password_rotation_and_endpoints()
-> TestResult {
    let dir = unique_temp_dir("api-full-auth");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n\n[admin]\nauth_token = \"{TEST_BEARER_TOKEN}\"\n"
        ),
    )?;

    let store = Arc::new(ConfigStore::from_file(cfg_path)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let telemetry_store = TelemetrySnapshotStore::open_and_restore(dir.join("tel.json"), &metrics);
    let (creds, report) = AdminCredentialManager::load_or_create(&dir.join("admin.cred"))?;
    let initial_pw = report
        .one_time_password
        .map_or_else(String::new, |pw| pw.as_str().to_owned());
    let state = Arc::new(
        AdminState::new(store, metrics, Arc::new(BotFeedManager::empty()))
            .with_credentials(creds, Arc::new(MasterSecret::generate()))
            .with_telemetry_store(telemetry_store)
            .with_geoip(Arc::new(crate::proxy::geoip::GeoIpResolver::empty())),
    );

    let (addr, shutdown_tx) = spawn_mounted_admin_harness(state).await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");

    let unauth = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/config"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    for ui_path in ["/", "/index.html", "/policies"] {
        let ui_res = client
            .request(
                Request::builder()
                    .uri(format!("{base}{ui_path}"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(ui_res.status(), StatusCode::OK);
    }

    for get_path in [
        "/api/auth/session",
        "/metrics",
        "/api/metrics",
        "/api/intercepts",
        "/api/config",
        "/api/config/toml",
    ] {
        let ok_res = client
            .request(
                Request::builder()
                    .uri(format!("{base}{get_path}"))
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER_TOKEN}"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(ok_res.status(), StatusCode::OK);
    }

    let login_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/auth/login"))
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"username":"sgadmin","password":"{initial_pw}"}}"#
                ))))?,
        )
        .await?;
    assert_eq!(login_ok.status(), StatusCode::OK);
    let session_cookie = login_ok
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .unwrap_or("")
        .to_owned();

    // `text/plain; x=application/json` MUST be rejected on authenticated cookie mutations too:
    let csrf_blocked = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/metrics/reset"))
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "text/plain; x=application/json")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(csrf_blocked.status(), StatusCode::FORBIDDEN);

    for (pw_body, expected_status) in [
        (
            r#"{"current_password":"wrong","new_password":"ValidNewPassword2026!"}"#.to_owned(),
            StatusCode::UNAUTHORIZED,
        ),
        (
            format!(r#"{{"current_password":"{initial_pw}","new_password":"short"}}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!(
                r#"{{"current_password":"{initial_pw}","new_password":"ValidNewPassword2026!"}}"#
            ),
            StatusCode::OK,
        ),
    ] {
        let pw_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base}/api/auth/password"))
                    .header(header::COOKIE, &session_cookie)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from(pw_body)))?,
            )
            .await?;
        assert_eq!(pw_res.status(), expected_status);
    }

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn admin_bearer_token_guesses_trigger_brute_force_rate_limit() -> TestResult {
    let dir = unique_temp_dir("api-bearer-lockout");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n\n[admin]\nauth_token = \"{TEST_BEARER_TOKEN}\"\n"
        ),
    )?;
    let store = Arc::new(ConfigStore::from_file(cfg_path)?);
    let state = Arc::new(AdminState::new(
        store,
        Arc::new(GatewayMetrics::new()),
        Arc::new(BotFeedManager::empty()),
    ));
    let (addr, shutdown_tx) = spawn_mounted_admin_harness(state).await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");

    let mut hit_bearer_429 = false;
    for attempt in 0..7 {
        let bad_bearer = client
            .request(
                Request::builder()
                    .uri(format!("{base}/api/auth/session"))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer wrong_bearer_guess_{attempt}_padding_24"),
                    )
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        if bad_bearer.status() == StatusCode::TOO_MANY_REQUESTS {
            hit_bearer_429 = true;
            break;
        }
    }
    assert!(
        hit_bearer_429,
        "expected Bearer token brute-force lockout (429)"
    );

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn admin_authenticated_mutations_cover_config_toml_quick_rules_and_not_found() -> TestResult {
    let dir = unique_temp_dir("api-full-mutations");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n\n[admin]\nauth_token = \"{TEST_BEARER_TOKEN}\"\n"
        ),
    )?;

    let store = Arc::new(ConfigStore::from_file(cfg_path)?);
    let state = Arc::new(AdminState::new(
        store,
        Arc::new(GatewayMetrics::new()),
        Arc::new(BotFeedManager::empty()),
    ));
    let (addr, shutdown_tx) = spawn_mounted_admin_harness(state).await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");
    let bearer = format!("Bearer {TEST_BEARER_TOKEN}");

    for (method, path, body) in [
        (Method::POST, "/api/metrics/reset", "{}"),
        (
            Method::PUT,
            "/api/config",
            r#"{"protection_mode":"observe"}"#,
        ),
        (
            Method::POST,
            "/api/config/validate",
            r#"{"toml":"[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n"}"#,
        ),
        (
            Method::PUT,
            "/api/config/toml",
            r#"{"toml":"[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n[admin]\nauth_token = \"***REDACTED***\"\n"}"#,
        ),
        (
            Method::POST,
            "/api/routes/allowlist",
            r#"{"pattern":"/health-check"}"#,
        ),
        (
            Method::POST,
            "/api/geoip/asn-rule",
            r#"{"asn":24940,"mode":"escalate"}"#,
        ),
        (
            Method::POST,
            "/api/geoip/country-rule",
            r#"{"country":"DE","mode":"escalate"}"#,
        ),
        (
            Method::POST,
            "/api/security/ip-rule",
            r#"{"ip":"198.51.100.44/32","mode":"deny"}"#,
        ),
        (Method::POST, "/api/bots/feeds/sync", "{}"),
    ] {
        let mut_res = client
            .request(
                Request::builder()
                    .method(method)
                    .uri(format!("{base}{path}"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from(body)))?,
            )
            .await?;
        assert_eq!(mut_res.status(), StatusCode::OK, "failed on {path}");
    }

    for unknown_method in [Method::GET, Method::DELETE] {
        let not_found = client
            .request(
                Request::builder()
                    .method(unknown_method)
                    .uri(format!("{base}/api/nonexistent"))
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    }

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn admin_mutation_endpoints_enforce_body_bounds_and_reload_validation() -> TestResult {
    let dir = unique_temp_dir("api-mutation-edges");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n\n[admin]\nauth_token = \"{TEST_BEARER_TOKEN}\"\n"
        ),
    )?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let state = Arc::new(AdminState::new(
        store,
        Arc::new(GatewayMetrics::new()),
        Arc::new(BotFeedManager::empty()),
    ));

    let (addr, shutdown_tx) = spawn_mounted_admin_harness(state).await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");
    let bearer = format!("Bearer {TEST_BEARER_TOKEN}");

    for (method, path, limit_kb) in [
        (Method::PUT, "/api/config", 70_usize),
        (Method::PUT, "/api/config/toml", 70),
        (Method::POST, "/api/config/validate", 70),
        (Method::POST, "/api/routes/allowlist", 6),
        (Method::POST, "/api/geoip/asn-rule", 6),
        (Method::POST, "/api/geoip/country-rule", 6),
        (Method::POST, "/api/security/ip-rule", 6),
    ] {
        let bad_json = client
            .request(
                Request::builder()
                    .method(method.clone())
                    .uri(format!("{base}{path}"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from_static(b"{not-json")))?,
            )
            .await?;
        assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);

        let too_large = client
            .request(
                Request::builder()
                    .method(method)
                    .uri(format!("{base}{path}"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from(vec![b'a'; limit_kb * 1024])))?,
            )
            .await?;
        assert_eq!(too_large.status(), StatusCode::BAD_REQUEST);
    }

    let head_metrics = client
        .request(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("{base}/metrics"))
                .header(header::AUTHORIZATION, &bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(head_metrics.status(), StatusCode::OK);

    let invalid_validate = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/config/validate"))
                .header(header::AUTHORIZATION, &bearer)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from_static(br#"{"toml":"broken = ["}"#)))?,
        )
        .await?;
    assert_eq!(invalid_validate.status(), StatusCode::OK);

    let invalid_apply = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{base}/api/config/toml"))
                .header(header::AUTHORIZATION, &bearer)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from_static(br#"{"toml":"broken = ["}"#)))?,
        )
        .await?;
    assert_eq!(invalid_apply.status(), StatusCode::BAD_REQUEST);

    let reload_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/config/reload"))
                .header(header::AUTHORIZATION, &bearer)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(reload_ok.status(), StatusCode::OK);

    fs::write(&cfg_path, "corrupted = [toml")?;
    let reload_fail = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/config/reload"))
                .header(header::AUTHORIZATION, &bearer)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(reload_fail.status(), StatusCode::BAD_REQUEST);

    fs::write(&cfg_path, [0xFF_u8, 0xFE_u8])?;
    let raw_toml_io_err = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/config/toml"))
                .header(header::AUTHORIZATION, &bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(raw_toml_io_err.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
