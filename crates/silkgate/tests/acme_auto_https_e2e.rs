//! End-to-end integration tests for native RFC 8555 (`ACME v2`) & RFC 8737 (`TLS-ALPN-01`)
//! automatic HTTPS issuance, `HTTP-01` + `:80 -> :443` `308` redirects, `0600` persistence,
//! dynamic `[[sites]]` hot-issuance, failure backoff, and manual retry.

#[path = "common/mock_acme_ca.rs"]
mod mock_acme_ca;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use mock_acme_ca::{TestResult, spawn_mock_acme_ca};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};
use silkgate::config::{
    AdminConfigPatch, ConfigStore, MasterSecret, ProtectionMode, SilkGateConfig, SiteConfig,
    TlsPolicyPatch,
};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::acme_manager::{AcmeDomainState, AcmeManager, spawn_acme_reconcile_loop};
use silkgate::proxy::acme_redirect::spawn_http_redirect_supervisor;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_reloadable_tcp_listener;
use silkgate::proxy::sni_tls::{ListenerTlsReloadHandle, load_gateway_rustls_bundle_with_acme};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

fn temp_test_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-acme-e2e-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn start_test_acme_gateway(
    gateway_listener: TcpListener,
    cfg: &SilkGateConfig,
    shutdown_tx: &watch::Sender<bool>,
) -> TestResult<(Arc<ConfigStore>, Arc<AcmeManager>, ListenerTlsReloadHandle)> {
    let store = Arc::new(ConfigStore::in_memory(cfg.clone())?);
    let acme = Arc::new(AcmeManager::from_config(cfg));
    let initial_tls = load_gateway_rustls_bundle_with_acme(cfg, Some(&acme))?;
    assert!(
        initial_tls.is_some(),
        "HTTPS listener must enter TLS mode immediately at t=0ms for TLS-ALPN-01"
    );
    let tls_handle = ListenerTlsReloadHandle::bound(initial_tls);
    let tcp_tls = tls_handle.listener_swap();
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x42; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_tls_listener(tls_handle.clone())
        .with_acme(Arc::clone(&acme)),
    );
    let srv_shutdown = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let _ =
            serve_reloadable_tcp_listener(gateway_listener, tcp_tls, runtime, srv_shutdown).await;
    });
    Ok((store, acme, tls_handle))
}

fn spawn_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let host = req
                                .headers()
                                .get(header::HOST)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none");
                            let body = format!("origin_ok:{host}:{}", req.uri().path());
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });
}

async fn https_get_with_trusted_root(
    https_addr: SocketAddr,
    domain: &str,
    path: &str,
    ca_root_der: CertificateDer<'static>,
) -> Result<String, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    roots.add(ca_root_der).map_err(|e| e.to_string())?;
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(https_addr)
        .await
        .map_err(|e| e.to_string())?;
    let sni = ServerName::try_from(domain.to_owned()).map_err(|e| e.to_string())?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("HTTPS handshake failed for `{domain}`: {e}"))?;
    let raw_req = format!("GET {path} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n");
    tls.write_all(raw_req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut raw_resp = Vec::new();
    tls.read_to_end(&mut raw_resp)
        .await
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&raw_resp).into_owned())
}

async fn assert_http_redirect_and_open_redirect_guard(
    redirect_addr: SocketAddr,
    https_port: u16,
) -> TestResult {
    let http_client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let redirect_resp = http_client
        .request(
            Request::builder()
                .uri(format!("http://{redirect_addr}/pricing?plan=pro"))
                .header(
                    header::HOST,
                    format!("SITE-A.example.com:{}", redirect_addr.port()),
                )
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(redirect_resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        redirect_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("https://site-a.example.com:{https_port}/pricing?plan=pro").as_str())
    );

    let spoof_resp = http_client
        .request(
            Request::builder()
                .uri(format!("http://{redirect_addr}/phish"))
                .header(header::HOST, "evil.attacker.org")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(spoof_resp.status(), StatusCode::MISDIRECTED_REQUEST);
    Ok(())
}

#[tokio::test]
async fn acme_tls_alpn_01_zero_port_80_issuance_and_0600_restart_persistence_work_end_to_end()
-> TestResult {
    let dir = temp_test_dir("alpn01");
    std::fs::create_dir_all(&dir)?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_origin(origin_listener, shutdown_rx.clone());

    let gateway_listener = TcpListener::bind("127.0.0.1:0").await?;
    let gateway_https_addr = gateway_listener.local_addr()?;
    let (ca_addr, mock_ca) =
        spawn_mock_acme_ca(gateway_https_addr, None, true, shutdown_rx).await?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.bind = gateway_https_addr.to_string();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.security.protection_mode = ProtectionMode::Observe;
    cfg.security.master_secret_file = dir.join("master.key");
    cfg.tls.acme_enabled = true;
    cfg.tls.acme_domains = vec![String::from("app.example.com")];
    cfg.tls.acme_directory_url = Some(format!("http://{ca_addr}/directory"));
    cfg.tls.acme_storage_dir = Some(dir.join("acme"));
    cfg.tls.http_redirect_bind = Some(String::from("off"));

    let (store, acme, tls_handle) = start_test_acme_gateway(gateway_listener, &cfg, &shutdown_tx)?;
    let _acme_task = spawn_acme_reconcile_loop(
        Arc::clone(&store),
        Arc::clone(&acme),
        tls_handle,
        shutdown_tx.subscribe(),
    );

    let mut issued = false;
    for _ in 0..50 {
        let status = acme.status_view(&store.load());
        if status
            .domains
            .first()
            .is_some_and(|d| d.state == AcmeDomainState::Valid)
        {
            issued = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        issued,
        "expected TLS-ALPN-01 certificate issuance to succeed"
    );

    let https_resp = https_get_with_trusted_root(
        gateway_https_addr,
        "app.example.com",
        "/hello",
        mock_ca.ca_root_der.clone(),
    )
    .await?;
    assert!(https_resp.contains("200 OK"));
    assert!(https_resp.contains("origin_ok:app.example.com:/hello"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let acct_mode = std::fs::metadata(dir.join("acme/account.key"))?
            .permissions()
            .mode()
            & 0o777;
        let leaf_key_mode = std::fs::metadata(dir.join("acme/certs/app.example.com.key"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(acct_mode, 0o600);
        assert_eq!(leaf_key_mode, 0o600);
    }

    let restarted_acme = AcmeManager::from_config(&store.load());
    let restarted_status = restarted_acme.status_view(&store.load());
    assert_eq!(
        restarted_status.domains.first().map(|d| d.state),
        Some(AcmeDomainState::Valid)
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn acme_http_01_redirect_listener_multi_site_hot_issuance_and_manual_retry_work_end_to_end()
-> TestResult {
    let dir = temp_test_dir("http01");
    std::fs::create_dir_all(&dir)?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_origin(origin_listener, shutdown_rx.clone());

    let gateway_listener = TcpListener::bind("127.0.0.1:0").await?;
    let gateway_https_addr = gateway_listener.local_addr()?;

    let probe_redirect = TcpListener::bind("127.0.0.1:0").await?;
    let redirect_addr = probe_redirect.local_addr()?;
    drop(probe_redirect);

    let (ca_addr, mock_ca) =
        spawn_mock_acme_ca(gateway_https_addr, Some(redirect_addr), false, shutdown_rx).await?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.bind = gateway_https_addr.to_string();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.security.protection_mode = ProtectionMode::Observe;
    cfg.security.master_secret_file = dir.join("master.key");
    cfg.tls.acme_enabled = true;
    cfg.tls.acme_email = Some(String::from("ops@example.com"));
    cfg.tls.acme_directory_url = Some(format!("http://{ca_addr}/directory"));
    cfg.tls.acme_storage_dir = Some(dir.join("acme"));
    cfg.tls.http_redirect_bind = Some(redirect_addr.to_string());
    cfg.sites = vec![
        SiteConfig::new("site-a.example.com", format!("http://{origin_addr}")),
        SiteConfig::new("*.wild.example.com", format!("http://{origin_addr}")),
    ];

    let (store, acme, tls_handle) = start_test_acme_gateway(gateway_listener, &cfg, &shutdown_tx)?;
    let _redirect_task = spawn_http_redirect_supervisor(
        Arc::clone(&store),
        Arc::clone(&acme),
        tls_handle.clone(),
        shutdown_tx.subscribe(),
    );
    let _acme_task = spawn_acme_reconcile_loop(
        Arc::clone(&store),
        Arc::clone(&acme),
        tls_handle,
        shutdown_tx.subscribe(),
    );

    let mut initial_domain_ready = false;
    for _ in 0..50 {
        let st = acme.status_view(&store.load());
        if st.http_redirect_active
            && st
                .domains
                .iter()
                .any(|d| d.domain == "site-a.example.com" && d.state == AcmeDomainState::Valid)
        {
            assert_eq!(st.skipped_wildcards, vec!["*.wild.example.com"]);
            initial_domain_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        initial_domain_ready,
        "expected HTTP-01 issuance for site-a.example.com"
    );

    assert_http_redirect_and_open_redirect_guard(redirect_addr, gateway_https_addr.port()).await?;

    mock_ca.force_fail_challenges.store(true, Ordering::Release);
    let patch = AdminConfigPatch {
        sites: Some(vec![
            SiteConfig::new("site-a.example.com", format!("http://{origin_addr}")),
            SiteConfig::new("site-b.example.com", format!("http://{origin_addr}")),
        ]),
        ..AdminConfigPatch::default()
    };
    let updated = store.apply_admin_patch(&patch)?;
    acme.notify_config_changed(&updated);

    let mut entered_backoff = false;
    for _ in 0..50 {
        let st = acme.status_view(&store.load());
        if st.domains.iter().any(|d| {
            d.domain == "site-b.example.com"
                && d.state == AcmeDomainState::RetryScheduled
                && d.next_retry_unix > 0
                && d.last_error
                    .as_deref()
                    .is_some_and(|msg| msg.contains("simulated DNS"))
        }) {
            entered_backoff = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        entered_backoff,
        "expected failed challenge to enter exponential backoff"
    );

    mock_ca
        .force_fail_challenges
        .store(false, Ordering::Release);
    acme.trigger_immediate_retry();

    let mut added_domain_ready = false;
    for _ in 0..50 {
        let st = acme.status_view(&store.load());
        if st
            .domains
            .iter()
            .any(|d| d.domain == "site-b.example.com" && d.state == AcmeDomainState::Valid)
        {
            added_domain_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        added_domain_ready,
        "expected manual retry to issue site-b.example.com immediately"
    );

    let resp_b = https_get_with_trusted_root(
        gateway_https_addr,
        "site-b.example.com",
        "/v2",
        mock_ca.ca_root_der.clone(),
    )
    .await?;
    assert!(resp_b.contains("200 OK"));
    assert!(resp_b.contains("origin_ok:site-b.example.com:/v2"));

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn acme_http_01_firewall_fallback_to_alpn_01_and_ca_directory_switch_work_end_to_end()
-> TestResult {
    let dir = temp_test_dir("fallback-switch");
    std::fs::create_dir_all(&dir)?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_origin(origin_listener, shutdown_rx.clone());

    let gateway_listener = TcpListener::bind("127.0.0.1:0").await?;
    let gateway_https_addr = gateway_listener.local_addr()?;

    let probe_redirect = TcpListener::bind("127.0.0.1:0").await?;
    let redirect_addr = probe_redirect.local_addr()?;
    drop(probe_redirect);

    let (staging_ca_addr, staging_ca) =
        spawn_mock_acme_ca(gateway_https_addr, Some(redirect_addr), false, shutdown_rx).await?;
    // Simulate a cloud security group blocking external TCP :80 even though local :80 is bound:
    staging_ca.fail_http01_only.store(true, Ordering::Release);

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.bind = gateway_https_addr.to_string();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.security.protection_mode = ProtectionMode::Observe;
    cfg.security.master_secret_file = dir.join("master.key");
    cfg.tls.acme_enabled = true;
    cfg.tls.acme_directory_url = Some(format!("http://{staging_ca_addr}/directory"));
    cfg.tls.acme_storage_dir = Some(dir.join("acme"));
    cfg.tls.http_redirect_bind = Some(redirect_addr.to_string());
    cfg.sites = vec![SiteConfig::new(
        "fw443.example.com",
        format!("http://{origin_addr}"),
    )];

    let (store, acme, tls_handle) = start_test_acme_gateway(gateway_listener, &cfg, &shutdown_tx)?;
    let _redirect_task = spawn_http_redirect_supervisor(
        Arc::clone(&store),
        Arc::clone(&acme),
        tls_handle.clone(),
        shutdown_tx.subscribe(),
    );
    let _acme_task = spawn_acme_reconcile_loop(
        Arc::clone(&store),
        Arc::clone(&acme),
        tls_handle,
        shutdown_tx.subscribe(),
    );

    let mut fw_domain_ready = false;
    for _ in 0..50 {
        let st = acme.status_view(&store.load());
        if st.http_redirect_active
            && st
                .domains
                .iter()
                .any(|d| d.domain == "fw443.example.com" && d.state == AcmeDomainState::Valid)
        {
            fw_domain_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        fw_domain_ready,
        "expected automatic fallback to :443 TLS-ALPN-01 when external TCP :80 is firewalled"
    );

    // Switch `acme_directory_url` from Staging CA to Production CA:
    // Stale Staging certs must be invalidated immediately and re-issued by the Production CA.
    let (prod_ca_addr, prod_ca) = spawn_mock_acme_ca(
        gateway_https_addr,
        Some(redirect_addr),
        false,
        shutdown_tx.subscribe(),
    )
    .await?;
    let switch_ca_patch = AdminConfigPatch {
        tls: Some(TlsPolicyPatch {
            acme_directory_url: Some(format!("http://{prod_ca_addr}/directory")),
            ..TlsPolicyPatch::default()
        }),
        ..AdminConfigPatch::default()
    };
    let updated_prod = store.apply_admin_patch(&switch_ca_patch)?;
    acme.notify_config_changed(&updated_prod);

    let mut prod_reissued = false;
    for _ in 0..60 {
        if let Ok(resp) = https_get_with_trusted_root(
            gateway_https_addr,
            "fw443.example.com",
            "/prod-check",
            prod_ca.ca_root_der.clone(),
        )
        .await
            && resp.contains("origin_ok:fw443.example.com:/prod-check")
        {
            prod_reissued = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        prod_reissued,
        "expected switching acme_directory_url to discard stale CA certs and issue under the new CA"
    );
    assert!(
        https_get_with_trusted_root(
            gateway_https_addr,
            "fw443.example.com",
            "/old-ca",
            staging_ca.ca_root_der.clone(),
        )
        .await
        .is_err(),
        "old Staging CA root must no longer verify the re-issued Production certificate"
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
