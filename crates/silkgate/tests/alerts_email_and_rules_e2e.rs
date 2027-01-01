//! End-to-end verification of native SMTP email alerts (`Implicit TLS`, `STARTTLS`, and local
//! plain relay), `[alerts.email]` secret redaction & origin-bound `POST /api/alerts/email/test`,
//! per-domain / per-path `[[alerts.rules]]`, `AdminAuthFailed` brute-force alerting, and
//! per-channel partial-failure retry without duplicate webhook spam.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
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
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{
    ConfigStore, CustomAlertRuleConfig, MasterSecret, ProtectionMode, RouteGateLevel, RouteRule,
    SilkGateConfig,
};
use silkgate::core::alerts_email::{SmtpTlsMode, build_alert_mime_message};
use silkgate::core::alerts_format::{AlertLocale, AlertNotification};
use silkgate::core::alerts_signals::{AlertChannelTarget, CustomAlertSignal};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::acme_manager::AcmeManager;
use silkgate::proxy::alerts::spawn_alert_monitor_loop_with_interval;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_reloadable_tcp_listener;
use silkgate::proxy::smtp::{SmtpDeliveryParams, deliver_smtp_email_with_tls_config};
use silkgate::proxy::sni_tls::ListenerTlsReloadHandle;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
type TestHttpClient = Client<HttpConnector, Full<Bytes>>;

const ADMIN_BEARER: &str = "sg_adm_test_email_and_custom_rules_token_2027";

#[derive(Debug, Clone)]
struct CapturedSmtpMessage {
    auth_identity: Option<String>,
    mail_from: String,
    rcpt_to: Vec<String>,
    raw_mime: String,
}

#[derive(Clone, Copy)]
enum MockSmtpTransport {
    Plain,
    ImplicitTls,
    Starttls,
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-alerts-smtp-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn build_loopback_tls_pair() -> TestResult<(Arc<ServerConfig>, Arc<ClientConfig>)> {
    let mut params = CertificateParams::new(vec![String::from("localhost")])?;
    params.distinguished_name = DistinguishedName::new();
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let server_cfg = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)?,
    );
    let mut roots = RootCertStore::empty();
    roots.add(cert_der)?;
    let client_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    Ok((server_cfg, client_cfg))
}

async fn handle_smtp_commands<S>(
    stream: S,
    fail_flag: &AtomicBool,
    captured: &Mutex<Vec<CapturedSmtpMessage>>,
    already_upgraded_starttls: bool,
) -> TestResult
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    if !already_upgraded_starttls {
        reader
            .get_mut()
            .write_all(b"220 localhost ESMTP SilkGateMock\r\n")
            .await?;
    }
    let mut auth_identity = None;
    let mut mail_from = String::new();
    let mut rcpt_to = Vec::new();

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
            reader
                .get_mut()
                .write_all(b"250-localhost\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
                .await?;
        } else if let Some(b64_part) = trimmed.strip_prefix("AUTH PLAIN ") {
            let decoded = BASE64_STANDARD.decode(b64_part.trim())?;
            auth_identity = Some(String::from_utf8_lossy(&decoded).into_owned());
            reader
                .get_mut()
                .write_all(b"235 2.7.0 Authentication successful\r\n")
                .await?;
        } else if upper.starts_with("MAIL FROM:") {
            mail_from = trimmed.get(10..).unwrap_or("").trim().to_owned();
            reader.get_mut().write_all(b"250 2.1.0 Ok\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            rcpt_to.push(trimmed.get(8..).unwrap_or("").trim().to_owned());
            reader.get_mut().write_all(b"250 2.1.5 Ok\r\n").await?;
        } else if upper == "DATA" {
            if fail_flag.load(Ordering::Acquire) {
                reader
                    .get_mut()
                    .write_all(b"451 4.3.0 Temporary backend mail queue busy\r\n")
                    .await?;
                break;
            }
            reader
                .get_mut()
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            let mut mime_buf = String::new();
            loop {
                let mut data_line = String::new();
                if reader.read_line(&mut data_line).await? == 0 {
                    break;
                }
                if data_line == ".\r\n" || data_line == ".\n" {
                    break;
                }
                let unstuffed = data_line.strip_prefix('.').unwrap_or(&data_line);
                mime_buf.push_str(unstuffed);
            }
            captured.lock().push(CapturedSmtpMessage {
                auth_identity: auth_identity.clone(),
                mail_from: mail_from.clone(),
                rcpt_to: rcpt_to.clone(),
                raw_mime: mime_buf,
            });
            reader
                .get_mut()
                .write_all(b"250 2.0.0 Ok: queued\r\n")
                .await?;
        } else if upper == "QUIT" {
            reader.get_mut().write_all(b"221 2.0.0 Bye\r\n").await?;
            break;
        } else {
            reader.get_mut().write_all(b"250 Ok\r\n").await?;
        }
    }
    Ok(())
}

async fn spawn_mock_smtp_server(
    transport: MockSmtpTransport,
    tls_server: Option<Arc<ServerConfig>>,
    fail_flag: Arc<AtomicBool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> TestResult<(SocketAddr, Arc<Mutex<Vec<CapturedSmtpMessage>>>)> {
    let listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let captured = Arc::new(Mutex::new(Vec::<CapturedSmtpMessage>::new()));
    let captured_ref = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let cap = Arc::clone(&captured_ref);
                    let fail = Arc::clone(&fail_flag);
                    let tls_cfg = tls_server.clone();
                    tokio::spawn(async move {
                        match (transport, tls_cfg) {
                            (MockSmtpTransport::Plain, _) => {
                                let _ = handle_smtp_commands(tcp, &fail, &cap, false).await;
                            }
                            (MockSmtpTransport::ImplicitTls, Some(cfg)) => {
                                let acceptor = TlsAcceptor::from(cfg);
                                if let Ok(tls_stream) = acceptor.accept(tcp).await {
                                    let _ = handle_smtp_commands(tls_stream, &fail, &cap, false).await;
                                }
                            }
                            (MockSmtpTransport::Starttls, Some(cfg)) => {
                                let mut pre_reader = BufReader::new(tcp);
                                let _ = pre_reader.get_mut().write_all(b"220 localhost ESMTP\r\n").await;
                                let mut ehlo = String::new();
                                let _ = pre_reader.read_line(&mut ehlo).await;
                                let _ = pre_reader
                                    .get_mut()
                                    .write_all(b"250-localhost\r\n250 STARTTLS\r\n")
                                    .await;
                                let mut stls = String::new();
                                let _ = pre_reader.read_line(&mut stls).await;
                                let _ = pre_reader
                                    .get_mut()
                                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                                    .await;
                                let raw_tcp = pre_reader.into_inner();
                                let acceptor = TlsAcceptor::from(cfg);
                                if let Ok(tls_stream) = acceptor.accept(raw_tcp).await {
                                    let _ = handle_smtp_commands(tls_stream, &fail, &cap, true).await;
                                }
                            }
                            _ => {}
                        }
                    });
                }
            }
        }
    });
    Ok((addr, captured))
}

async fn spawn_simple_webhook_counter(
    mut rx: watch::Receiver<bool>,
) -> TestResult<(SocketAddr, Arc<Mutex<Vec<serde_json::Value>>>)> {
    let listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let items = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let items_ref = Arc::clone(&items);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let vec_ref = Arc::clone(&items_ref);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let vec_ref = Arc::clone(&vec_ref);
                            async move {
                                let raw = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
                                let parsed: serde_json::Value =
                                    serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
                                vec_ref.lock().push(parsed);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                )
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
    Ok((addr, items))
}

#[tokio::test]
async fn smtp_implicit_tls_and_starttls_handshakes_authenticate_and_deliver_mime() -> TestResult {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (server_tls, client_tls) = build_loopback_tls_pair()?;

    for (mode, transport) in [
        (SmtpTlsMode::ImplicitTls, MockSmtpTransport::ImplicitTls),
        (SmtpTlsMode::Starttls, MockSmtpTransport::Starttls),
    ] {
        let (tls_addr, tls_captured) = spawn_mock_smtp_server(
            transport,
            Some(Arc::clone(&server_tls)),
            Arc::new(AtomicBool::new(false)),
            shutdown_rx.clone(),
        )
        .await?;
        let probe = AlertNotification::test_email_probe(AlertLocale::ZhCn, 1_798_761_600);
        let mime = build_alert_mime_message(
            "alerts@example.com",
            Some("SilkGate"),
            &[String::from("ops@example.com")],
            &probe,
            7,
        );
        deliver_smtp_email_with_tls_config(
            SmtpDeliveryParams {
                smtp_host: String::from("localhost"),
                smtp_port: tls_addr.port(),
                tls: mode,
                username: Some(String::from("alerts@example.com")),
                password: Some(Zeroizing::new(String::from("tls_app_code_99"))),
                from_addr: String::from("alerts@example.com"),
                to_addrs: vec![String::from("ops@example.com")],
                mime_message: mime,
            },
            Some(Arc::clone(&client_tls)),
        )
        .await?;
        assert_eq!(tls_captured.lock().len(), 1);
        assert_eq!(
            tls_captured
                .lock()
                .first()
                .and_then(|m| m.auth_identity.as_deref()),
            Some("\0alerts@example.com\0tls_app_code_99")
        );
    }

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn admin_email_test_redacts_secrets_hardens_permissions_and_blocks_password_exfiltration()
-> TestResult {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let dir = unique_temp_dir("control");
    fs::create_dir_all(&dir)?;
    let toml_path = dir.join("silkgate.toml");
    let (plain_smtp_addr, plain_captured) = spawn_mock_smtp_server(
        MockSmtpTransport::Plain,
        None,
        Arc::new(AtomicBool::new(false)),
        shutdown_rx.clone(),
    )
    .await?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.admin.enabled = true;
    cfg.admin.auth_token = Some(String::from(ADMIN_BEARER));
    fs::write(&toml_path, toml::to_string_pretty(&cfg)?)?;
    let store = Arc::new(ConfigStore::from_file(toml_path.clone())?);
    let (admin_creds, boot) = AdminCredentialManager::in_memory_ephemeral();
    let slug = boot.entry_path;
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x42; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_admin_credentials(admin_creds),
    );
    let proxy_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let listener_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(proxy_listener, None, runtime, listener_rx).await;
    });

    let client: TestHttpClient = Client::builder(TokioExecutor::new()).build_http();
    let put_res = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("http://{proxy_addr}{slug}/api/config"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "alerts": {
                            "enabled": true,
                            "email": {
                                "enabled": true,
                                "smtp_host": "127.0.0.1",
                                "smtp_port": plain_smtp_addr.port(),
                                "tls": "none",
                                "username": "alerts@example.com",
                                "password": "saved_smtp_secret_2027",
                                "to": ["ops@example.com", "oncall@example.com"]
                            }
                        }
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(put_res.status(), StatusCode::OK);
    let view_bytes = put_res.into_body().collect().await?.to_bytes();
    let view_str = String::from_utf8_lossy(&view_bytes);
    assert!(!view_str.contains("saved_smtp_secret_2027"));
    assert!(view_str.contains(r#""password_configured":true"#));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&toml_path)?.permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o007,
            0,
            "expected world-unreadable mode, got {mode:o}"
        );
    }

    let toml_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}{slug}/api/config/toml"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let toml_body =
        String::from_utf8_lossy(&toml_res.into_body().collect().await?.to_bytes()).into_owned();
    assert!(!toml_body.contains("saved_smtp_secret_2027"));
    assert!(toml_body.contains("***REDACTED***"));

    // Cross-server saved-password exfiltration attempt MUST be rejected with HTTP 400:
    let exfil_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{slug}/api/alerts/email/test"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "smtp_host": "127.0.0.1",
                        "smtp_port": plain_smtp_addr.port().saturating_add(1),
                        "tls": "none",
                        "username": "alerts@example.com",
                        "use_saved_password": true,
                        "to": ["attacker@evil.example"]
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(exfil_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(plain_captured.lock().len(), 0);

    // Valid test email probe using saved password delivers multipart UTF-8 email to both recipients:
    let test_ok_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}{slug}/api/alerts/email/test"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::json!({ "use_saved_password": true }).to_string(),
                )))?,
        )
        .await?;
    assert_eq!(test_ok_res.status(), StatusCode::OK);
    assert_eq!(plain_captured.lock().len(), 1);
    if let Some(mail) = plain_captured.lock().first() {
        assert_eq!(mail.mail_from, "<alerts@example.com>");
        assert_eq!(
            mail.rcpt_to,
            vec![
                String::from("<ops@example.com>"),
                String::from("<oncall@example.com>")
            ]
        );
        assert!(mail.raw_mime.contains("multipart/alternative"));
    }

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn custom_domain_path_rule_and_admin_login_failures_deliver_with_partial_channel_retry()
-> TestResult {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let smtp_fail_flag = Arc::new(AtomicBool::new(true));
    let (smtp_addr, smtp_captured) = spawn_mock_smtp_server(
        MockSmtpTransport::Plain,
        None,
        Arc::clone(&smtp_fail_flag),
        shutdown_rx.clone(),
    )
    .await?;
    let (hook_addr, hook_captured) = spawn_simple_webhook_counter(shutdown_rx.clone()).await?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.security.protection_mode = ProtectionMode::Enforce;
    cfg.admin.enabled = true;
    cfg.admin.auth_token = Some(String::from(ADMIN_BEARER));
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Silent)];
    cfg.alerts.enabled = true;
    cfg.alerts.webhook_enabled = true;
    cfg.alerts.webhook_url = Some(format!("http://{hook_addr}/hook"));
    cfg.alerts.origin_5xx_per_min = 0;
    cfg.alerts.blocked_403_per_min = 0;
    cfg.alerts.api_abuse_per_min = 0;
    cfg.alerts.admin_login_failed_per_min = 3;
    cfg.alerts.cert_expiry_days = 0;
    cfg.alerts.cooldown_secs = 600;
    cfg.alerts.email.enabled = true;
    cfg.alerts.email.smtp_host = Some(String::from("127.0.0.1"));
    cfg.alerts.email.smtp_port = smtp_addr.port();
    cfg.alerts.email.tls = SmtpTlsMode::None;
    cfg.alerts.email.from = Some(String::from("alerts@example.com"));
    cfg.alerts.email.to = vec![String::from("secops@example.com")];
    cfg.alerts.rules = vec![CustomAlertRuleConfig {
        name: String::from("SMS API hard-block guard"),
        enabled: true,
        signal: CustomAlertSignal::Blocked403,
        host: Some(String::from("api.example.com")),
        path: Some(String::from("/api/sms/*")),
        window_secs: 300,
        threshold: 3,
        cooldown_secs: None,
        channels: AlertChannelTarget::All,
    }];
    cfg.rebuild_compiled_indexes();

    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let acme = Arc::new(AcmeManager::empty());
    let tls_handle = ListenerTlsReloadHandle::Unbound;
    let (admin_creds, boot) = AdminCredentialManager::in_memory_ephemeral();
    let slug = boot.entry_path;
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x66; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(admin_creds)
        .with_tls_listener(tls_handle.clone())
        .with_acme(Arc::clone(&acme)),
    );

    let _monitor = spawn_alert_monitor_loop_with_interval(
        Arc::clone(&store),
        Arc::clone(&metrics),
        Arc::clone(&acme),
        tls_handle,
        Arc::clone(&runtime.alerts),
        Duration::from_millis(120),
        shutdown_rx.clone(),
    );

    let proxy_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let listener_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(proxy_listener, None, runtime, listener_rx).await;
    });

    let client: TestHttpClient = Client::builder(TokioExecutor::new()).build_http();

    // Unrelated host (`www.example.com`) hits must not fire the `api.example.com` custom rule:
    for _ in 0..4 {
        let res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{proxy_addr}/api/sms/send"))
                    .header(header::HOST, "www.example.com")
                    .header(header::ACCEPT, "application/json")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(hook_captured.lock().len(), 0);

    // Trigger 3 `api_403_json` hits on `api.example.com/api/sms/send` + 3 invalid admin Bearer hits:
    for _ in 0..3 {
        let api_res = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{proxy_addr}/api/sms/send"))
                    .header(header::HOST, "api.example.com")
                    .header(header::ACCEPT, "application/json")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(api_res.status(), StatusCode::FORBIDDEN);

        let bad_admin = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}{slug}/api/config"))
                    .header(
                        header::AUTHORIZATION,
                        "Bearer sg_adm_wrong_guess_token_000000",
                    )
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(bad_admin.status(), StatusCode::UNAUTHORIZED);
    }

    // Webhook delivers immediately (`2` events: `custom_rule` + `admin_auth_failed`) while SMTP returns `451`:
    let hook_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < hook_deadline && hook_captured.lock().len() < 2 {
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert_eq!(hook_captured.lock().len(), 2);
    assert_eq!(smtp_captured.lock().len(), 0);
    assert!(
        hook_captured
            .lock()
            .iter()
            .any(|v| { v.get("event").and_then(serde_json::Value::as_str) == Some("custom_rule") })
    );
    assert!(hook_captured.lock().iter().any(|v| {
        v.get("event").and_then(serde_json::Value::as_str) == Some("admin_auth_failed")
    }));

    // Restore SMTP health; verify webhook count stays at `2` (no duplicate webhook spam during cooldown):
    smtp_fail_flag.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hook_captured.lock().len(), 2);

    let _ = shutdown_tx.send(true);
    Ok(())
}
