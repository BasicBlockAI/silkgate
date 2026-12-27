//! End-to-end tests for `silkgate healthcheck` (HTTP, standalone `Rustls` HTTPS, and Unix socket),
//! Top-10 visitor `Accept-Language` negotiation + `<noscript>` rendering, optional `[challenge]` compliance links,
//! and route-level `Silent -> Checkbox` step-up cookie assurance.

mod common;

use std::collections::BTreeSet;
use std::error::Error;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Deserialize;
use silkgate::cli::run_cli;
use silkgate::config::{
    AdminConfigPatch, ChallengePageConfig, ConfigStore, MasterSecret, RouteGateLevel, RouteRule,
    SilkGateConfig,
};
use silkgate::core::cookie::{
    CookieVerdict, CookieVerifyParams, mint_pass_cookie, mint_tiered_pass_cookie,
    verify_pass_cookie,
};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::{load_rustls_server_config, serve_tcp_listener};
use silkgate_proto::GateLevel;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

#[derive(Debug, Deserialize)]
struct ExtractedChallengeBoot {
    level: u8,
    copy: ExtractedCopy,
    contact_email: Option<String>,
    legal_url: Option<String>,
    legal_label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExtractedCopy {
    verifying: String,
    confirm: String,
    footer: String,
    failed: String,
    #[serde(rename = "legalDefault")]
    legal_default: String,
}

fn parse_boot_json(html: &str) -> Result<ExtractedChallengeBoot, Box<dyn Error + Send + Sync>> {
    let marker = "<script id=\"sg-boot\" type=\"application/json\">";
    let (_, after) = html.split_once(marker).ok_or("missing sg-boot script")?;
    let (json_part, _) = after
        .split_once("</script>")
        .ok_or("missing closing sg-boot tag")?;
    Ok(serde_json::from_str(json_part)?)
}

#[tokio::test]
async fn cli_healthcheck_succeeds_across_https_and_unix_socket_and_fails_when_unhealthy()
-> TestResult {
    let dir = common::TempTestDir::new("healthcheck")?;

    // 1. Negative: probing an unbound port MUST return ExitCode::FAILURE.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead_listener.local_addr()?;
    drop(dead_listener);
    let dead_cfg_path = dir.join("dead.toml");
    std::fs::write(
        &dead_cfg_path,
        format!("[server]\nbind = \"{dead_addr}\"\n"),
    )?;
    let dead_code = run_cli(&[
        String::from("healthcheck"),
        String::from("--config"),
        dead_cfg_path.display().to_string(),
    ])
    .await;
    assert_eq!(dead_code, ExitCode::FAILURE);

    // 2. Positive: standalone `Rustls` HTTPS with a domain-only certificate (`example.com`, NOT `127.0.0.1`)
    //    plus `#[cfg(unix)]` Unix socket listener MUST pass both `healthcheck` and `--healthcheck`!
    let cert = rcgen::generate_simple_self_signed(vec![String::from("example.com")])?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.signing_key.serialize_pem())?;

    let tls_cfg = load_rustls_server_config(&cert_path, &key_path)?;
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_addr = tcp_listener.local_addr()?;

    let mut live_cfg = SilkGateConfig::default_local();
    live_cfg.server.bind = tcp_addr.to_string();
    live_cfg.tls.cert_file = Some(cert_path.clone());
    live_cfg.tls.key_file = Some(key_path.clone());

    #[cfg(unix)]
    let unix_sock_path = dir.join("silkgate.sock");
    #[cfg(unix)]
    {
        live_cfg.server.unix_socket = Some(unix_sock_path.clone());
    }

    let live_cfg_path = dir.join("live.toml");
    std::fs::write(&live_cfg_path, toml::to_string_pretty(&live_cfg)?)?;

    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(live_cfg)?),
        MasterSecret::from_bytes([0x91; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tcp_runtime = Arc::clone(&runtime);
    let tcp_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(tcp_listener, Some(tls_cfg), tcp_runtime, tcp_shutdown).await;
    });

    #[cfg(unix)]
    {
        let uds_path = unix_sock_path.clone();
        let unix_runtime = Arc::clone(&runtime);
        let unix_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = silkgate::proxy::listener::serve_unix_socket(
                &uds_path,
                unix_runtime,
                unix_shutdown,
            )
            .await;
        });
        for _ in 0..20 {
            if unix_sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    for cmd in ["healthcheck", "--healthcheck"] {
        let code = run_cli(&[
            String::from(cmd),
            String::from("--config"),
            live_cfg_path.display().to_string(),
        ])
        .await;
        assert_eq!(code, ExitCode::SUCCESS);
    }

    // 3. Negative on Unix: removing `unix_socket` file while HTTPS TCP stays alive MUST fail healthcheck!
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&unix_sock_path);
        let broken_uds_code = run_cli(&[
            String::from("healthcheck"),
            String::from("--config"),
            live_cfg_path.display().to_string(),
        ])
        .await;
        assert_eq!(broken_uds_code, ExitCode::FAILURE);
    }

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

async fn assert_explicit_lang_query_overrides(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: std::net::SocketAddr,
) -> TestResult {
    for (query_lang, header_lang, expected_html_lang) in [
        ("en", "zh-CN,zh;q=0.9", "en"),
        ("zh-CN", "en-US,en;q=0.9", "zh-CN"),
    ] {
        let res = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "http://{addr}/__silkgate/challenge?lang={query_lang}&return_to=%2Fdocs"
                    ))
                    .header(header::ACCEPT_LANGUAGE, header_lang)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        let html = String::from_utf8(res.into_body().collect().await?.to_bytes().to_vec())?;
        assert!(html.contains(&format!("<html lang=\"{expected_html_lang}\">")));
    }
    Ok(())
}

#[tokio::test]
async fn visitor_challenge_negotiates_top10_locales_noscript_and_optional_compliance_footer()
-> TestResult {
    let store = Arc::new(ConfigStore::in_memory(SilkGateConfig::default_local())?);
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0xA7; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let challenge_url = format!("http://{addr}/__silkgate/challenge?return_to=/docs");

    // 1. Verify all 10 supported visitor locales render distinct localized `<html lang="...">`, `<noscript>`, and `boot.copy`:
    let locale_cases = [
        ("en-US,en;q=0.9", "en"),
        ("zh-CN,zh;q=0.9", "zh-CN"),
        ("zh-HK,zh-TW;q=0.9", "zh-TW"),
        ("fr-CH;q=0.4, ja-JP;q=0.9, en;q=0.8", "ja"),
        ("ko-KR,ko;q=0.9", "ko"),
        ("es-ES,es;q=0.9", "es"),
        ("fr-FR,fr;q=0.9", "fr"),
        ("de-DE,de;q=0.9,en;q=0.7", "de"),
        ("pt-BR,pt;q=0.9", "pt"),
        ("ru-RU,ru;q=0.9", "ru"),
    ];

    let mut distinct_confirms = BTreeSet::new();
    for (accept_lang, expected_tag) in locale_cases {
        let res = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(&challenge_url)
                    .header(header::ACCEPT_LANGUAGE, accept_lang)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
        let html = String::from_utf8(res.into_body().collect().await?.to_bytes().to_vec())?;
        assert!(
            html.contains(&format!("<html lang=\"{expected_tag}\">")),
            "expected <html lang=\"{expected_tag}\"> for `{accept_lang}`"
        );
        assert!(html.contains("<noscript><div class=\"ns\">"));
        let boot = parse_boot_json(&html)?;
        assert!(!boot.copy.verifying.is_empty() && !boot.copy.failed.is_empty());
        assert!(!boot.copy.footer.is_empty() && !boot.copy.legal_default.is_empty());
        assert_eq!(boot.contact_email, None);
        assert_eq!(boot.legal_url, None);
        if expected_tag == "de" {
            assert_eq!(boot.copy.legal_default, "Impressum");
            assert!(html.contains("Bitte aktivieren Sie JavaScript"));
        }
        distinct_confirms.insert(boot.copy.confirm);
    }
    assert!(
        distinct_confirms.len() >= 9,
        "expected distinct localized confirm prompts across Top-10 languages"
    );
    assert_explicit_lang_query_overrides(&client, addr).await?;

    // 2. Default 403 block JSON has zero extra fields when `[challenge]` is unconfigured:
    let deny_before = client
        .request(
            Request::builder()
                .uri(format!("http://{addr}/corpus"))
                .header(header::USER_AGENT, "Mozilla/5.0 (compatible; GPTBot/1.2)")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(deny_before.status(), StatusCode::FORBIDDEN);
    let deny_before_text =
        String::from_utf8(deny_before.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(deny_before_text, r#"{"error":"silkgate_access_denied"}"#);

    // 3. Hot-reload `[challenge]` contact_email + legal_url -> appears in both challenge boot JSON and 403 block JSON!
    store.apply_admin_patch(&AdminConfigPatch {
        challenge: Some(ChallengePageConfig {
            contact_email: Some(String::from("security@example.com")),
            legal_url: Some(String::from("/impressum")),
            legal_label: Some(String::from("Impressum & Privacy")),
        }),
        ..AdminConfigPatch::default()
    })?;

    let de_res = client
        .request(
            Request::builder()
                .uri(&challenge_url)
                .header(header::ACCEPT_LANGUAGE, "de-DE")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let de_html = String::from_utf8(de_res.into_body().collect().await?.to_bytes().to_vec())?;
    let de_boot = parse_boot_json(&de_html)?;
    assert_eq!(
        de_boot.contact_email.as_deref(),
        Some("security@example.com")
    );
    assert_eq!(de_boot.legal_url.as_deref(), Some("/impressum"));
    assert_eq!(de_boot.legal_label.as_deref(), Some("Impressum & Privacy"));

    let deny_after = client
        .request(
            Request::builder()
                .uri(format!("http://{addr}/corpus"))
                .header(header::USER_AGENT, "Mozilla/5.0 (compatible; GPTBot/1.2)")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(deny_after.status(), StatusCode::FORBIDDEN);
    let deny_after_text =
        String::from_utf8(deny_after.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(deny_after_text.contains("\"contact_email\":\"security@example.com\""));
    assert!(deny_after_text.contains("\"legal_url\":\"/impressum\""));

    let _ = shutdown_tx.send(true);
    Ok(())
}

fn spawn_path_echo_origin(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let io = hyper_util::rt::TokioIo::new(stream);
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let body = format!("ORIGIN:{}", req.uri().path());
                            Ok::<_, std::convert::Infallible>(
                                http::Response::new(Full::new(Bytes::from(body))),
                            )
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn silent_pass_cookie_steps_up_to_checkbox_on_checkbox_routes_and_preserves_session_on_upgrade()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, origin_shutdown) = watch::channel(false);
    let proxy_shutdown = origin_shutdown.clone();
    spawn_path_echo_origin(origin_listener, origin_shutdown);

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.security.cookie_ttl_secs = 120;
    config.routes = vec![
        RouteRule::new("/playground/gate/checkbox", RouteGateLevel::Checkbox),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let master_bytes = [0x5C_u8; 32];
    let verify_master = MasterSecret::from_bytes(master_bytes);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        MasterSecret::from_bytes(master_bytes),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, proxy_shutdown).await;
    });

    let user_agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/135.0.0.0";
    let mut fp_headers = http::HeaderMap::new();
    fp_headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static(user_agent),
    );
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let initial_session_id = 0x1234_5678_9ABC_DEF0_u64;
    let silent_cookie = mint_pass_cookie(
        &verify_master,
        now_unix,
        120,
        initial_session_id,
        fp.proto_hash,
    );

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Level-1 `Silent` cookie passes `/*` (`level = "silent"`) straight to origin:
    let home_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/docs"))
                .header(header::USER_AGENT, user_agent)
                .header(header::ACCEPT, "text/html")
                .header(header::COOKIE, format!("__sg_pass={silent_cookie}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(home_res.status(), StatusCode::OK);
    let home_body = String::from_utf8(home_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(home_body, "ORIGIN:/docs");

    // 2. Visiting `/playground/gate/checkbox` (`level = "checkbox"`) with only a `Silent` cookie MUST
    //    step up to the Level 2 Checkbox challenge (`level == 2`) instead of bypassing to origin!
    let step_up_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/playground/gate/checkbox"))
                .header(header::USER_AGENT, user_agent)
                .header(header::ACCEPT, "text/html")
                .header(header::COOKIE, format!("__sg_pass={silent_cookie}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(step_up_res.status(), StatusCode::OK);
    let step_up_html =
        String::from_utf8(step_up_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(!step_up_html.contains("ORIGIN:/playground/gate/checkbox"));
    let boot = parse_boot_json(&step_up_html)?;
    assert_eq!(boot.level, 2);
    assert!(
        metrics
            .recent_intercepts()
            .iter()
            .any(|ev| ev.reason == "step_up_checkbox_required" && ev.action == "challenge_checkbox")
    );

    // 3. Checkbox-tier cookie passes `/playground/gate/checkbox` AND preserves `Checkbox` tier on silent renewal!
    let upgraded_token = mint_tiered_pass_cookie(
        &verify_master,
        now_unix,
        120,
        initial_session_id,
        fp.proto_hash,
        GateLevel::Checkbox,
    );
    let authed_cb_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/playground/gate/checkbox"))
                .header(header::USER_AGENT, user_agent)
                .header(header::ACCEPT, "text/html")
                .header(header::COOKIE, format!("__sg_pass={upgraded_token}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(authed_cb_res.status(), StatusCode::OK);
    let authed_cb_body = String::from_utf8(
        authed_cb_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert_eq!(authed_cb_body, "ORIGIN:/playground/gate/checkbox");

    let aging_checkbox_cookie = mint_tiered_pass_cookie(
        &verify_master,
        now_unix.saturating_sub(80),
        120,
        initial_session_id,
        fp.proto_hash,
        GateLevel::Checkbox,
    );
    let renew_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/docs"))
                .header(header::USER_AGENT, user_agent)
                .header(header::ACCEPT, "text/html")
                .header(header::COOKIE, format!("__sg_pass={aging_checkbox_cookie}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let renewed_set_cookie = renew_res
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .ok_or("expected silent renewal Set-Cookie")?;
    let renewed_pair = renewed_set_cookie.split(';').next().unwrap_or("");
    let (_, renewed_val) = renewed_pair.split_once('=').ok_or("expected k=v")?;
    assert!(matches!(
        verify_pass_cookie(
            &verify_master,
            renewed_val,
            CookieVerifyParams {
                now_unix: now_unix + 2,
                ttl_secs: 120,
                spa_grace_secs: 60,
                proto_hash: fp.proto_hash,
            },
            None,
        ),
        CookieVerdict::Valid {
            session_id,
            assurance: GateLevel::Checkbox,
            ..
        } if session_id == initial_session_id
    ));

    let _ = shutdown_tx.send(true);
    Ok(())
}
