//! Regression tests for Web Admin concurrency serialization, `PBKDF2` bulkheads, logout eviction
//! clamping, cold-path `admin.cred` watching, read-only `metrics_token` scoping, and single-flight `GeoIP` updates.

use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use zeroize::Zeroizing;

use super::api::AdminState;
use super::credentials::{ADMIN_SESSION_COOKIE_NAME, AdminCredentialManager, AdminLoginOutcome};
use super::tests_admin_api::spawn_mounted_admin_harness;
use crate::config::{ConfigStore, MasterSecret, SilkGateConfig};
use crate::core::metrics::GatewayMetrics;
use crate::proxy::bot_feeds::BotFeedManager;
use crate::proxy::geoip::GeoIpResolver;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-adm-hard-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[tokio::test]
async fn login_concurrency_queue_prevents_toctou_burst_while_permitting_shared_nat_pair()
-> TestResult {
    let master = Arc::new(MasterSecret::generate());
    let (creds, report) = AdminCredentialManager::in_memory_ephemeral();
    let valid_pw = report
        .one_time_password
        .map_or_else(String::new, |pw| pw.as_str().to_owned());

    // 1. Two coworkers behind one shared NAT IP signing in simultaneously BOTH succeed (`<= 2` queue):
    let nat_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let c1 = Arc::clone(&creds);
    let m1 = Arc::clone(&master);
    let pw1 = valid_pw.clone();
    let c2 = Arc::clone(&creds);
    let m2 = Arc::clone(&master);
    let pw2 = valid_pw.clone();
    let (res1, res2) = tokio::join!(
        tokio::spawn(async move {
            c1.verify_login(&m1, nat_ip, "sgadmin", Zeroizing::new(pw1))
                .await
        }),
        tokio::spawn(async move {
            c2.verify_login(&m2, nat_ip, "sgadmin", Zeroizing::new(pw2))
                .await
        }),
    );
    assert!(matches!(res1?, AdminLoginOutcome::Authenticated { .. }));
    assert!(matches!(res2?, AdminLoginOutcome::Authenticated { .. }));

    // 2. Single-IP parallel 16-request wrong-password burst NEVER executes > 5 failed PBKDF2 checks:
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let mut handles = Vec::with_capacity(16);
    for idx in 0..16_u32 {
        let cr = Arc::clone(&creds);
        let ms = Arc::clone(&master);
        handles.push(tokio::spawn(async move {
            cr.verify_login(
                &ms,
                attacker_ip,
                "sgadmin",
                Zeroizing::new(format!("wrong_guess_{idx}")),
            )
            .await
        }));
    }
    let mut invalid_count = 0_usize;
    let mut rate_limited_count = 0_usize;
    for handle in handles {
        match handle.await? {
            AdminLoginOutcome::InvalidCredentials => invalid_count += 1,
            AdminLoginOutcome::RateLimited { .. } => rate_limited_count += 1,
            AdminLoginOutcome::Authenticated { .. } => {
                return Err("unexpected auth on wrong password".into());
            }
        }
    }
    assert!(
        invalid_count <= 5,
        "expected <= 5 invalid attempts before lockout, got {invalid_count}"
    );
    assert!(rate_limited_count >= 11);

    // 3. Evicting > 256 revoked sessions in the same second still permits immediate re-login:
    let operator_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
    for _ in 0..260 {
        let tok = creds.mint_ephemeral_cli_session(&master, 3_600);
        assert!(creds.verify_session_token(&master, &tok));
        creds.revoke_session_token(&master, &tok);
        assert!(!creds.verify_session_token(&master, &tok));
    }
    let fresh_login = creds
        .verify_login(&master, operator_ip, "sgadmin", Zeroizing::new(valid_pw))
        .await;
    let AdminLoginOutcome::Authenticated { session_token } = fresh_login else {
        return Err(
            "expected immediate re-login to succeed after revocation table eviction".into(),
        );
    };
    assert!(
        creds.verify_session_token(&master, &session_token),
        "clamped issue timestamp must keep freshly minted session valid in same second"
    );

    // 4. Wait-free `match_active_subpath` + `spawn_credentials_watch_loop` live rotation:
    let dir = unique_temp_dir("cred-watch-loop");
    fs::create_dir_all(&dir)?;
    let cred_path = dir.join("admin.cred");
    let (disk_creds, boot) = AdminCredentialManager::load_or_create(&cred_path)?;
    assert_eq!(disk_creds.match_active_subpath("/"), None);
    assert_eq!(
        disk_creds.match_active_subpath(&format!("{}extra", boot.entry_path)),
        None
    );
    assert_eq!(
        disk_creds.match_active_subpath(&boot.entry_path),
        Some((boot.entry_path.clone(), None))
    );
    assert_eq!(
        disk_creds.match_active_subpath(&format!("{}/api/metrics", boot.entry_path)),
        Some((boot.entry_path.clone(), Some("/api/metrics")))
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let watch_handle =
        AdminCredentialManager::spawn_credentials_watch_loop(Arc::clone(&disk_creds), shutdown_rx);
    let rotated = AdminCredentialManager::rotate_path_only_on_disk(&cred_path)?;
    tokio::time::sleep(Duration::from_millis(1_250)).await;
    assert_eq!(
        disk_creds.match_active_subpath(&format!("{}/metrics", rotated.entry_path)),
        Some((rotated.entry_path, Some("/metrics")))
    );
    let _ = shutdown_tx.send(true);
    let _ = watch_handle.await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn metrics_token_enforces_readonly_telemetry_scope_and_geoip_update_is_single_flight()
-> TestResult {
    const FULL_ADMIN_TOKEN: &str = "sg_full_admin_bearer_token_2026";
    const METRICS_ONLY_TOKEN: &str = "sg_metrics_readonly_bearer_2026";

    let dir = unique_temp_dir("api-metrics-scope");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n\n[admin]\nauth_token = \"{FULL_ADMIN_TOKEN}\"\nmetrics_token = \"{METRICS_ONLY_TOKEN}\"\n"
        ),
    )?;

    let store = Arc::new(ConfigStore::from_file(cfg_path)?);
    let geoip = Arc::new(GeoIpResolver::empty());
    let state = Arc::new(
        AdminState::new(
            store,
            Arc::new(GatewayMetrics::new()),
            Arc::new(BotFeedManager::empty()),
        )
        .with_geoip(Arc::clone(&geoip)),
    );
    let (addr, shutdown_tx) = spawn_mounted_admin_harness(state).await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");
    let metrics_bearer = format!("Bearer {METRICS_ONLY_TOKEN}");

    for (method, path) in [
        (Method::GET, "/metrics"),
        (Method::HEAD, "/metrics"),
        (Method::GET, "/api/metrics"),
        (Method::GET, "/api/intercepts"),
    ] {
        let ok_res = client
            .request(
                Request::builder()
                    .method(method)
                    .uri(format!("{base}{path}"))
                    .header(header::AUTHORIZATION, &metrics_bearer)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(ok_res.status(), StatusCode::OK, "expected 200 on {path}");
    }

    let sess_res = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/auth/session"))
                .header(header::AUTHORIZATION, &metrics_bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sess_res.status(), StatusCode::OK);
    let sess_doc: serde_json::Value =
        serde_json::from_slice(&sess_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        sess_doc
            .get("authenticated")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );

    for (method, path) in [
        (Method::GET, "/api/config"),
        (Method::GET, "/api/config/toml"),
        (Method::PUT, "/api/config"),
        (Method::PUT, "/api/config/toml"),
        (Method::POST, "/api/metrics/reset"),
        (Method::POST, "/api/geoip/update"),
        (Method::POST, "/api/routes/allowlist"),
        (Method::POST, "/api/security/ip-rule"),
    ] {
        let denied = client
            .request(
                Request::builder()
                    .method(method)
                    .uri(format!("{base}{path}"))
                    .header(header::AUTHORIZATION, &metrics_bearer)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from_static(b"{}")))?,
            )
            .await?;
        assert_eq!(
            denied.status(),
            StatusCode::FORBIDDEN,
            "expected 403 on {path}"
        );
    }

    let still_ok = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/metrics"))
                .header(header::AUTHORIZATION, &metrics_bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(still_ok.status(), StatusCode::OK);

    let held_update_guard = geoip.try_lock_update();
    assert!(held_update_guard.is_some());
    let conflict_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/geoip/update"))
                .header(header::AUTHORIZATION, format!("Bearer {FULL_ADMIN_TOKEN}"))
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(conflict_res.status(), StatusCode::CONFLICT);
    drop(held_update_guard);

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn cdn_https_origin_pull_permits_same_host_https_origin_while_blocking_downgrade_and_mismatch()
-> TestResult {
    use super::api::handle_admin_request_with_context;
    use super::auth_api::AdminRequestContext;

    let store = Arc::new(ConfigStore::in_memory(SilkGateConfig::default_local())?);
    let master = Arc::new(MasterSecret::generate());
    let (creds, _report) = AdminCredentialManager::in_memory_ephemeral();
    let session_cookie = format!(
        "{ADMIN_SESSION_COOKIE_NAME}={}",
        creds.mint_ephemeral_cli_session(&master, 3_600)
    );
    let state = Arc::new(
        AdminState::new(
            store,
            Arc::new(GatewayMetrics::new()),
            Arc::new(BotFeedManager::empty()),
        )
        .with_credentials(Arc::clone(&creds), Arc::clone(&master)),
    );

    let (listener, proxy_addr) = {
        let bound = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = bound.local_addr()?;
        (bound, addr)
    };
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let srv_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break };
                    let st = Arc::clone(&srv_state);
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let st = Arc::clone(&st);
                            let is_https = req
                                .headers()
                                .get("x-forwarded-proto")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v.eq_ignore_ascii_case("https"));
                            let ctx = AdminRequestContext {
                                mount_prefix: "/admslug".to_owned(),
                                client_ip: peer.ip(),
                                is_https,
                                via_trusted_proxy: false,
                            };
                            let sub_path = req.uri().path().to_owned();
                            handle_admin_request_with_context(st, ctx, sub_path, req)
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let url = format!("http://{proxy_addr}/api/metrics/reset");

    // 1. Blue Team: `https://example.com` over plaintext HTTP:80 CDN origin pull (`is_https = false`) succeeds:
    let cdn_upgrade_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&url)
                .header(header::HOST, "example.com")
                .header(header::ORIGIN, "https://example.com")
                .header(header::COOKIE, &session_cookie)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(cdn_upgrade_ok.status(), StatusCode::OK);

    // 2. Red Team: Plaintext `http://` downgrade against an `https://` control plane (`is_https = true`) is blocked with `csrf_origin_mismatch`:
    let downgrade_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&url)
                .header(header::HOST, "example.com")
                .header(header::ORIGIN, "http://example.com")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, &session_cookie)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(downgrade_res.status(), StatusCode::FORBIDDEN);
    let downgrade_body = downgrade_res.into_body().collect().await?.to_bytes();
    assert_eq!(&downgrade_body[..], br#"{"error":"csrf_origin_mismatch"}"#);

    // 3. Red Team: Cross-host or non-default port mismatch returns `csrf_origin_mismatch`:
    for bad_origin in ["https://evil.example", "https://example.com:8443"] {
        let mismatch_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(&url)
                    .header(header::HOST, "example.com")
                    .header(header::ORIGIN, bad_origin)
                    .header(header::COOKIE, &session_cookie)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(mismatch_res.status(), StatusCode::FORBIDDEN);
        let mismatch_body = mismatch_res.into_body().collect().await?.to_bytes();
        assert_eq!(&mismatch_body[..], br#"{"error":"csrf_origin_mismatch"}"#);
    }

    // 4. Red Team: Missing `x-silkgate-admin` (and non-JSON empty body) still returns `csrf_header_required`:
    let missing_hdr_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&url)
                .header(header::HOST, "example.com")
                .header(header::ORIGIN, "https://example.com")
                .header(header::COOKIE, &session_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(missing_hdr_res.status(), StatusCode::FORBIDDEN);
    let missing_hdr_body = missing_hdr_res.into_body().collect().await?.to_bytes();
    assert_eq!(
        &missing_hdr_body[..],
        br#"{"error":"csrf_header_required"}"#
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn sighup_reload_preserves_revoked_sessions_and_cancelled_login_records_failure() -> TestResult
{
    let dir = unique_temp_dir("sighup-and-cancel");
    fs::create_dir_all(&dir)?;
    let cred_path = dir.join("admin.cred");
    let master = MasterSecret::generate();
    let (creds, report) = AdminCredentialManager::load_or_create(&cred_path)?;
    let valid_pw = report
        .one_time_password
        .ok_or("missing bootstrap password")?;
    let login_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

    // M4: An authenticated session revoked on logout must stay revoked across an unchanged `SIGHUP` `reload_from_disk()`:
    let token = match creds
        .verify_login(&master, login_ip, "sgadmin", valid_pw)
        .await
    {
        AdminLoginOutcome::Authenticated { session_token } => session_token,
        other => return Err(format!("expected login success, got {other:?}").into()),
    };
    assert!(creds.verify_session_token(&master, &token));
    creds.revoke_session_token(&master, &token);
    assert!(!creds.verify_session_token(&master, &token));

    creds.reload_from_disk();
    assert!(
        !creds.verify_session_token(&master, &token),
        "SIGHUP reload with unchanged password hash must not revive logged-out admin sessions"
    );

    // H5: Polling `verify_login` once (entering `spawn_blocking`) and immediately dropping the request
    //     future (simulating an aborted HTTP/2 stream) MUST retain the bulkhead lease until `PBKDF2`
    //     completes AND record the 5th failure to trigger subnet lockout:
    let cancel_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 91));
    for _ in 0..4 {
        creds.record_auth_failure(cancel_ip);
    }
    assert!(
        creds.check_auth_lockout(cancel_ip).is_none(),
        "4 failures must stay one attempt below the 5-failure lockout threshold"
    );

    {
        let mut login_fut = Box::pin(creds.verify_login(
            &master,
            cancel_ip,
            "sgadmin",
            Zeroizing::new(String::from("wrong_password_attempt")),
        ));
        let noop_waker = std::task::Waker::noop();
        let mut poll_ctx = std::task::Context::from_waker(noop_waker);
        assert!(
            matches!(
                login_fut.as_mut().poll(&mut poll_ctx),
                std::task::Poll::Pending
            ),
            "uncontended `verify_login` must reach `spawn_blocking.await` (`Pending`) on first poll"
        );
        // `login_fut` drops here at end of scope, cancelling the outer request immediately!
    }

    let mut locked_out = false;
    for _ in 0..100 {
        if creds.check_auth_lockout(cancel_ip).is_some() {
            locked_out = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        locked_out,
        "cancelled wrong-password login requests must still record failures and trigger brute-force lockout"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn quick_allowlist_for_new_exact_host_reconciles_site_trend_admission() -> TestResult {
    use crate::config::{RouteGateLevel, RouteRule};
    use crate::core::metrics::TrendTrafficKind;

    let bearer = "sg_allowlist_reconcile_token_0123456789abcdef";
    let mut cfg = SilkGateConfig::default_local();
    cfg.admin.auth_token = Some(String::from(bearer));
    let mut wild = RouteRule::new("/*", RouteGateLevel::Silent);
    wild.host = Some(String::from("*.example.com"));
    cfg.routes = vec![wild];
    let metrics = Arc::new(GatewayMetrics::new());
    metrics.reconcile_site_trends(&cfg.configured_site_trend_keys());
    let state = Arc::new(AdminState::new(
        Arc::new(ConfigStore::in_memory(cfg)?),
        Arc::clone(&metrics),
        Arc::new(BotFeedManager::empty()),
    ));
    let (addr, shutdown_tx) = spawn_mounted_admin_harness(state).await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let allow_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{addr}/api/routes/allowlist"))
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from_static(
                    br#"{"host":"blog.example.com","pattern":"/webhook/stripe"}"#,
                )))?,
        )
        .await?;
    assert_eq!(allow_res.status(), StatusCode::OK);
    metrics.record_site_trend("blog.example.com", TrendTrafficKind::Passed);
    assert!(
        metrics
            .snapshot()
            .trends
            .sites
            .contains_key("blog.example.com")
    );
    let _ = shutdown_tx.send(true);
    Ok(())
}
