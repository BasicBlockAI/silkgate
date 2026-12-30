//! Comprehensive unit tests for `credential_file`, `credentials`, `session_crypto`, `ui_assets`,
//! and `telemetry_store` error/boundary guards.

use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::credential_file::{
    MIN_PBKDF2_ITERATIONS, build_hashed_record, load_record_from_disk, persist_record_atomic_0600,
};
use super::credentials::{AdminCredentialManager, AdminLoginOutcome, AdminPasswordChangeOutcome};
use super::session_crypto::{
    decode_hex_fixed, encode_hex, mint_admin_session_token, validate_entry_path,
    verify_admin_session_token,
};
use super::telemetry_store::TelemetrySnapshotStore;
use super::ui_assets::content_type_for_path;
use crate::config::MasterSecret;
use crate::core::metrics::GatewayMetrics;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("sg-adm-cov-{label}-{}-{nanos}", std::process::id()))
}

#[test]
fn credential_file_and_session_crypto_reject_every_malformed_or_downgraded_input() {
    let dir = unique_temp_dir("cred-file");
    let _ = fs::create_dir_all(&dir);
    let cred_path = dir.join("admin.cred");

    // Missing file:
    assert!(load_record_from_disk(&cred_path).is_err());

    // Low PBKDF2 iterations & invalid entry_path rejected at build time:
    assert!(
        build_hashed_record(
            String::from("/validslug123"),
            String::from("sgadmin"),
            "ValidPassword12345",
            10_000,
        )
        .is_err()
    );
    assert!(
        build_hashed_record(
            String::from("missing_leading_slash"),
            String::from("sgadmin"),
            "ValidPassword12345",
            MIN_PBKDF2_ITERATIONS,
        )
        .is_err()
    );

    // Entry path validation negative matrix:
    for bad_path in [
        "noslash123",
        "/short",
        "/has/nested",
        "/UPPERCASE123",
        "/__silkgate_reserved",
    ] {
        assert!(validate_entry_path(bad_path).is_err());
    }
    assert!(validate_entry_path("/k9m2p4x8q1_ok-2").is_ok());

    // Hex codec upper/lower & malformed lengths/chars:
    assert_eq!(
        decode_hex_fixed::<4>("0a1B2c3F").ok(),
        Some([0x0a, 0x1b, 0x2c, 0x3f])
    );
    assert!(decode_hex_fixed::<4>("0a1b2c").is_err());
    assert!(decode_hex_fixed::<4>("0a1b2c3").is_err());
    assert!(decode_hex_fixed::<4>("0a1b2c3g").is_err());
    assert_eq!(encode_hex(&[0xde, 0xad]), "dead");

    // Valid record persists, debug-redacts password_hash, and reloads:
    let valid_record = build_hashed_record(
        String::from("/k9m2p4x8q1w5"),
        String::from("sgadmin"),
        "InitialPassword12345",
        MIN_PBKDF2_ITERATIONS,
    );
    assert!(valid_record.is_ok());
    if let Ok(record) = valid_record {
        assert!(format!("{record:?}").contains("[REDACTED]"));
        assert!(persist_record_atomic_0600(&cred_path, &record).is_ok());
        assert!(load_record_from_disk(&cred_path).is_ok());
    }

    // Corrupted JSON, unsupported version/algorithm, bad username, low iterations, bad salt hex:
    let valid_json = fs::read_to_string(&cred_path).unwrap_or_default();
    for broken_json in [
        String::from("{corrupt"),
        valid_json.replace("\"version\": 1", "\"version\": 2"),
        valid_json.replace("pbkdf2-hmac-sha384", "sha1"),
        valid_json.replace("\"username\": \"sgadmin\"", "\"username\": \"   \""),
        valid_json.replace("\"iterations\": 100000", "\"iterations\": 500"),
        valid_json.replace(
            "\"entry_path\": \"/k9m2p4x8q1w5\"",
            "\"entry_path\": \"/x\"",
        ),
    ] {
        assert!(fs::write(&cred_path, broken_json).is_ok());
        assert!(load_record_from_disk(&cred_path).is_err());
    }

    // Stateless AEAD session cookie mint, verify, tamper, expiry, and malformed strings:
    let master = MasterSecret::from_bytes([0x55_u8; 32]);
    let hash = [0xAA_u8; 48];
    let token = mint_admin_session_token(&master, &hash, 1_700_000_000);
    assert!(verify_admin_session_token(&master, &hash, &token, 1_700_001_000).is_some());
    assert!(verify_admin_session_token(&master, &hash, &token, 1_700_100_000).is_none());
    // Reject token whose `issued_at` is far in the future relative to `now_unix`:
    assert!(verify_admin_session_token(&master, &hash, &token, 1_699_999_000).is_none());
    assert!(verify_admin_session_token(&master, &[0xBB_u8; 48], &token, 1_700_001_000).is_none());
    assert!(verify_admin_session_token(&master, &hash, "short", 1_700_000_000).is_none());
    assert!(verify_admin_session_token(&master, &hash, &"%".repeat(64), 1_700_000_000).is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn credential_manager_covers_rotations_lockouts_weak_passwords_and_reload() -> TestResult {
    let dir = unique_temp_dir("cred-mgr");
    fs::create_dir_all(&dir)?;
    let cred_path = dir.join("admin.cred");

    // 1. `rotate_path_only_on_disk` initializes file when missing, then rotates path while keeping hash:
    let init_report = AdminCredentialManager::rotate_path_only_on_disk(&cred_path)?;
    assert!(format!("{init_report:?}").contains("[REDACTED_ONCE]"));
    let first_path = init_report.entry_path.clone();
    let Some(first_pw) = init_report
        .one_time_password
        .map(|pw| pw.as_str().to_owned())
    else {
        return Err("expected initial password".into());
    };

    let (manager, reload_report) = AdminCredentialManager::load_or_create(&cred_path)?;
    assert!(reload_report.one_time_password.is_none());
    assert!(format!("{manager:?}").contains("AdminCredentialManager"));
    assert_eq!(manager.username(), "sgadmin");

    let rotated = AdminCredentialManager::rotate_path_only_on_disk(&cred_path)?;
    assert_ne!(rotated.entry_path, first_path);
    assert_eq!(manager.entry_path(), rotated.entry_path);

    // Verify original password still works after path-only rotation:
    let master = MasterSecret::generate();
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let login_ok = manager
        .verify_login(&master, ip, "sgadmin", Zeroizing::new(first_pw))
        .await;
    assert!(matches!(login_ok, AdminLoginOutcome::Authenticated { .. }));

    // 2. `reset_on_disk` with `rotate_path = false` vs `true` vs fresh missing file:
    let kept_path_reset = AdminCredentialManager::reset_on_disk(&cred_path, false)?;
    assert_eq!(kept_path_reset.entry_path, rotated.entry_path);
    let new_path_reset = AdminCredentialManager::reset_on_disk(&cred_path, true)?;
    assert_ne!(new_path_reset.entry_path, rotated.entry_path);

    let fresh_cred_path = dir.join("fresh.cred");
    let fresh_reset = AdminCredentialManager::reset_on_disk(&fresh_cred_path, false)?;
    assert!(fresh_reset.one_time_password.is_some());

    // 3. Password validation bounds & brute-force 5-failure lockout on both login & change_password:
    let (ephemeral, eph_report) = AdminCredentialManager::in_memory_ephemeral();
    let eph_pw = eph_report
        .one_time_password
        .map_or_else(String::new, |pw| pw.as_str().to_owned());

    assert_eq!(
        ephemeral
            .change_password(
                &master,
                ip,
                Zeroizing::new(eph_pw.clone()),
                Zeroizing::new(String::from("short")),
            )
            .await,
        AdminPasswordChangeOutcome::WeakNewPassword("password_too_short")
    );
    assert_eq!(
        ephemeral
            .change_password(
                &master,
                ip,
                Zeroizing::new(eph_pw.clone()),
                Zeroizing::new("x".repeat(130)),
            )
            .await,
        AdminPasswordChangeOutcome::WeakNewPassword("password_too_long")
    );

    for _ in 0..5 {
        let bad = ephemeral
            .verify_login(
                &master,
                ip,
                "sgadmin",
                Zeroizing::new(String::from("wrong")),
            )
            .await;
        assert_eq!(bad, AdminLoginOutcome::InvalidCredentials);
    }
    let locked_login = ephemeral
        .verify_login(&master, ip, "sgadmin", Zeroizing::new(eph_pw.clone()))
        .await;
    assert!(matches!(
        locked_login,
        AdminLoginOutcome::RateLimited { .. }
    ));
    let locked_change = ephemeral
        .change_password(
            &master,
            ip,
            Zeroizing::new(eph_pw),
            Zeroizing::new(String::from("ValidNewPassword1234")),
        )
        .await;
    assert!(matches!(
        locked_change,
        AdminPasswordChangeOutcome::RateLimited { .. }
    ));

    // IPv6 `/64` rotation shares one 5-attempt budget across distinct `/128` host addresses:
    let (v6_mgr, v6_rep) = AdminCredentialManager::in_memory_ephemeral();
    let v6_pw = v6_rep
        .one_time_password
        .map_or_else(String::new, |pw| pw.as_str().to_owned());
    for host_idx in 1..=5_u16 {
        let rotated_v6: IpAddr = format!("2001:db8:cafe:42::{host_idx}").parse()?;
        let out = v6_mgr
            .verify_login(
                &master,
                rotated_v6,
                "sgadmin",
                Zeroizing::new(String::from("wrong")),
            )
            .await;
        assert_eq!(out, AdminLoginOutcome::InvalidCredentials);
    }
    let sixth_v6: IpAddr = "2001:db8:cafe:42::9999".parse()?;
    assert!(matches!(
        v6_mgr
            .verify_login(&master, sixth_v6, "sgadmin", Zeroizing::new(v6_pw))
            .await,
        AdminLoginOutcome::RateLimited { .. }
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ui_asset_mime_types_and_corrupted_telemetry_snapshot_recovery() {
    assert_eq!(
        content_type_for_path("index.html"),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        content_type_for_path("assets/app.js"),
        "application/javascript; charset=utf-8"
    );
    assert_eq!(
        content_type_for_path("assets/app.mjs"),
        "application/javascript; charset=utf-8"
    );
    assert_eq!(
        content_type_for_path("assets/style.css"),
        "text/css; charset=utf-8"
    );
    assert_eq!(
        content_type_for_path("manifest.json"),
        "application/json; charset=utf-8"
    );
    assert_eq!(content_type_for_path("logo.svg"), "image/svg+xml");
    assert_eq!(content_type_for_path("favicon.ico"), "image/x-icon");
    assert_eq!(content_type_for_path("inter.woff2"), "font/woff2");
    assert_eq!(
        content_type_for_path("archive.bin"),
        "application/octet-stream"
    );

    // `TelemetrySnapshotStore::in_memory()` no-ops + corrupt/oversized disk recovery:
    let metrics = GatewayMetrics::new();
    let mem_store = TelemetrySnapshotStore::in_memory();
    assert_eq!(mem_store.flush_if_dirty(&metrics).ok(), Some(false));
    assert!(mem_store.force_flush(&metrics).is_ok());

    let dir = unique_temp_dir("telemetry-corrupt");
    let _ = fs::create_dir_all(&dir);
    let corrupt_snap = dir.join("corrupt.json");
    assert!(fs::write(&corrupt_snap, b"{not valid json").is_ok());
    let _recovered = TelemetrySnapshotStore::open_and_restore(corrupt_snap, &metrics);

    let oversized_snap = dir.join("oversized.json");
    assert!(fs::write(&oversized_snap, vec![b' '; 2 * 1024 * 1024 + 64]).is_ok());
    let _recovered_big = TelemetrySnapshotStore::open_and_restore(oversized_snap, &metrics);
    let _ = fs::remove_dir_all(&dir);
}

async fn spawn_in_memory_admin_server() -> TestResult<(String, String)> {
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let mem_store = Arc::new(crate::config::ConfigStore::in_memory(
        crate::config::SilkGateConfig::default_local(),
    )?);
    let (creds, report) = AdminCredentialManager::in_memory_ephemeral();
    let admin_pw = report
        .one_time_password
        .map_or_else(String::new, |pw| pw.as_str().to_owned());
    let entry_slug = creds.entry_path();
    let state = Arc::new(
        super::api::AdminState::new(
            mem_store,
            Arc::new(GatewayMetrics::new()),
            Arc::new(crate::proxy::bot_feeds::BotFeedManager::empty()),
        )
        .with_credentials(creds, Arc::new(MasterSecret::generate())),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let st = Arc::clone(&state);
            let mount = entry_slug.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let ctx = super::auth_api::AdminRequestContext {
                        mount_prefix: mount.clone(),
                        client_ip: peer.ip(),
                        is_https: false,
                        via_trusted_proxy: false,
                    };
                    let sub_path = req.uri().path().to_owned();
                    super::api::handle_admin_request_with_context(
                        Arc::clone(&st),
                        ctx,
                        sub_path,
                        req,
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok((format!("http://{addr}"), admin_pw))
}

#[tokio::test]
async fn admin_handler_enforces_mandatory_loopback_auth_and_validates_in_memory_mutations()
-> TestResult {
    use bytes::Bytes;
    use http::{Method, Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use hyper_util::client::legacy::Client;
    use hyper_util::client::legacy::connect::HttpConnector;
    use hyper_util::rt::TokioExecutor;

    let (base, admin_pw) = spawn_in_memory_admin_server().await?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // Unauthenticated loopback session check MUST NOT leak `entry_path` or `username`,
    // and MUST report `authenticated: false` & `auth_required: true`:
    let sess_none = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/auth/session"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sess_none.status(), StatusCode::OK);
    let sess_json: serde_json::Value =
        serde_json::from_slice(&sess_none.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        sess_json
            .get("authenticated")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        sess_json
            .get("auth_required")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(sess_json.get("entry_path"), Some(&serde_json::Value::Null));
    assert_eq!(
        sess_json
            .get("username")
            .and_then(serde_json::Value::as_str),
        Some("")
    );

    // Unauthenticated loopback config read MUST return `401 Unauthorized`:
    let unauth_toml = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/config/toml"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth_toml.status(), StatusCode::UNAUTHORIZED);

    // Authenticate with `sgadmin` password:
    let login_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{base}/api/auth/login"))
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"username":"sgadmin","password":"{admin_pw}"}}"#
                ))))?,
        )
        .await?;
    assert_eq!(login_res.status(), StatusCode::OK);
    let cookie = login_res
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .unwrap_or("")
        .to_owned();

    let toml_mem = client
        .request(
            Request::builder()
                .uri(format!("{base}/api/config/toml"))
                .header(header::COOKIE, &cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(toml_mem.status(), StatusCode::OK);

    let bots_patch_ok = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{base}/api/config"))
                .header(header::COOKIE, &cookie)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from_static(
                    br#"{"bots":{"auto_sync_official_feeds":false}}"#,
                )))?,
        )
        .await?;
    assert_eq!(bots_patch_ok.status(), StatusCode::OK);

    for (method, path, invalid_payload) in [
        (Method::PUT, "/api/config", r#"{"cookie_ttl_secs":1}"#),
        (
            Method::POST,
            "/api/routes/allowlist",
            r#"{"pattern":"missing_slash"}"#,
        ),
        (
            Method::POST,
            "/api/geoip/asn-rule",
            r#"{"asn":0,"mode":"deny"}"#,
        ),
        (
            Method::POST,
            "/api/security/ip-rule",
            r#"{"ip":"not-an-ip","mode":"deny"}"#,
        ),
    ] {
        let bad_mut = client
            .request(
                Request::builder()
                    .method(method)
                    .uri(format!("{base}{path}"))
                    .header(header::COOKIE, &cookie)
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from(invalid_payload)))?,
            )
            .await?;
        assert_eq!(bad_mut.status(), StatusCode::BAD_REQUEST);
    }
    Ok(())
}

#[tokio::test]
async fn admin_subpath_https_context_enforces_login_and_password_change_rate_limits() -> TestResult
{
    use bytes::Bytes;
    use http::{Method, Request, StatusCode, header};
    use http_body_util::Full;
    use hyper_util::client::legacy::Client;
    use hyper_util::client::legacy::connect::HttpConnector;
    use hyper_util::rt::TokioExecutor;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let mem_store = Arc::new(crate::config::ConfigStore::in_memory(
        crate::config::SilkGateConfig::default_local(),
    )?);
    let (creds, report) = AdminCredentialManager::in_memory_ephemeral();
    let initial_pw = report
        .one_time_password
        .map_or_else(String::new, |pw| pw.as_str().to_owned());
    let state = Arc::new(
        super::api::AdminState::new(
            mem_store,
            Arc::new(GatewayMetrics::new()),
            Arc::new(crate::proxy::bot_feeds::BotFeedManager::empty()),
        )
        .with_credentials(creds, Arc::new(MasterSecret::generate())),
    );

    let sub_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sub_addr = sub_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, peer)) = sub_listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let ctx = super::auth_api::AdminRequestContext {
                        mount_prefix: String::from("/k9m2p4x8q1w5n3r64t"),
                        client_ip: peer.ip(),
                        is_https: true,
                        via_trusted_proxy: false,
                    };
                    let sub_path = req.uri().path().to_owned();
                    super::api::handle_admin_request_with_context(
                        Arc::clone(&st),
                        ctx,
                        sub_path,
                        req,
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let sub_base = format!("http://{sub_addr}");
    let sess_creds = client
        .request(
            Request::builder()
                .uri(format!("{sub_base}/api/auth/session"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sess_creds.status(), StatusCode::OK);

    let valid_login = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{sub_base}/api/auth/login"))
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"username":"sgadmin","password":"{initial_pw}"}}"#
                ))))?,
        )
        .await?;
    let cookie = valid_login
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .unwrap_or("")
        .to_owned();

    let mut hit_login_429 = false;
    for _ in 0..8 {
        let bad_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{sub_base}/api/auth/login"))
                    .header("x-silkgate-admin", "1")
                    .body(Full::new(Bytes::from_static(
                        br#"{"username":"sgadmin","password":"wrong"}"#,
                    )))?,
            )
            .await?;
        if bad_res.status() == StatusCode::TOO_MANY_REQUESTS {
            hit_login_429 = true;
            break;
        }
    }
    assert!(hit_login_429);

    let pw_429 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("{sub_base}/api/auth/password"))
                .header(header::COOKIE, &cookie)
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"current_password":"{initial_pw}","new_password":"AnotherStrongPass2026!"}}"#
                ))))?,
        )
        .await?;
    assert_eq!(pw_429.status(), StatusCode::TOO_MANY_REQUESTS);

    let rec = build_hashed_record(
        String::from("/k9m2p4x8q1w5n3r64t"),
        String::from("sgadmin"),
        "StrongAdminPass2026!",
        MIN_PBKDF2_ITERATIONS,
    )?;
    assert!(format!("{rec:?}").contains("[REDACTED]"));

    let err_dir = unique_temp_dir("cred-io-err");
    fs::create_dir_all(&err_dir)?;
    assert!(persist_record_atomic_0600(&err_dir, &rec).is_err());
    let parent_blocker = err_dir.join("regular_file");
    fs::write(&parent_blocker, b"x")?;
    assert!(persist_record_atomic_0600(&parent_blocker.join("admin.cred"), &rec).is_err());
    let _ = fs::remove_dir_all(&err_dir);
    Ok(())
}

#[tokio::test]
async fn embedded_ui_assets_negotiate_precompressed_gzip_and_identity_fallback() -> TestResult {
    use http::{HeaderMap, HeaderValue, StatusCode, header};
    use http_body_util::BodyExt;

    let index_res = super::ui_assets::serve_embedded_ui_asset("/");
    let index_bytes = index_res.into_body().collect().await?.to_bytes();
    let index_html = String::from_utf8_lossy(&index_bytes);
    if let Some(asset_idx) = index_html.find("assets/")
        && let Some(tail) = index_html.get(asset_idx..)
        && let Some(end_quote) = tail.find(['"', '\''])
        && let Some(asset_rel) = tail.get(..end_quote)
    {
        let plain_res = super::ui_assets::serve_embedded_ui_asset(asset_rel);
        assert_eq!(plain_res.status(), StatusCode::OK);
        assert!(plain_res.headers().get(header::CONTENT_ENCODING).is_none());
        let plain_len = plain_res.into_body().collect().await?.to_bytes().len();

        let mut multi_hdrs = HeaderMap::new();
        multi_hdrs.append(header::ACCEPT_ENCODING, HeaderValue::from_static("br"));
        multi_hdrs.append(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0.9"),
        );
        let gz_res = super::ui_assets::serve_embedded_ui_asset_for_headers(asset_rel, &multi_hdrs);
        assert_eq!(gz_res.status(), StatusCode::OK);
        assert_eq!(
            gz_res
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let gz_len = gz_res.into_body().collect().await?.to_bytes().len();
        assert!(gz_len > 0 && gz_len < plain_len);

        let mut no_gz_hdrs = HeaderMap::new();
        no_gz_hdrs.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0, identity;q=1"),
        );
        assert_eq!(
            super::ui_assets::negotiate_asset_encoding(&no_gz_hdrs),
            super::ui_assets::EncodingPreference::Identity
        );

        let mut reject_all = HeaderMap::new();
        reject_all.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=1, *;q=0"),
        );
        let not_acceptable =
            super::ui_assets::serve_embedded_ui_asset_for_headers(asset_rel, &reject_all);
        assert_eq!(not_acceptable.status(), StatusCode::NOT_ACCEPTABLE);
    }
    Ok(())
}
