//! End-to-end verification of the cold-path anomaly monitor (`origin_5xx` traffic alerting,
//! `HMAC-SHA256` generic webhook signing, anti-flapping cooldown suppression, expiring TLS
//! certificate detection, and `0ms` hot-reload `[Resolved]` recovery notifications).

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use rcgen::{CertificateParams, DistinguishedName, KeyPair, date_time_ymd};
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::alerts_format::compute_generic_hmac_signature;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::acme_manager::AcmeManager;
use silkgate::proxy::alerts::spawn_alert_monitor_loop_with_interval;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_reloadable_tcp_listener;
use silkgate::proxy::sni_tls::{ListenerTlsReloadHandle, load_gateway_rustls_bundle_with_acme};
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
type TestHttpClient = Client<HttpConnector, Full<Bytes>>;

const ADMIN_BEARER: &str = "sg_adm_test_alerts_monitor_bearer_token_2026";

#[derive(Debug, Clone)]
struct CapturedGenericWebhook {
    timestamp_hdr: Option<String>,
    signature_hdr: Option<String>,
    body: serde_json::Value,
    raw_body: Vec<u8>,
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-alerts-mon-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn unix_to_ymd(unix_secs: u64) -> (i32, u8, u8) {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (
        i32::try_from(year).unwrap_or(2026),
        u8::try_from(month).unwrap_or(1),
        u8::try_from(day).unwrap_or(1),
    )
}

fn write_self_signed_cert_with_lifetime(
    dir: &Path,
    stem: &str,
    domain: &str,
    valid_days: u64,
) -> TestResult<(PathBuf, PathBuf)> {
    let mut params = CertificateParams::new(vec![domain.to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (y1, m1, d1) = unix_to_ymd(now_secs.saturating_sub(86_400));
    let (y2, m2, d2) = unix_to_ymd(now_secs.saturating_add(valid_days * 86_400));
    params.not_before = date_time_ymd(y1, m1, d1);
    params.not_after = date_time_ymd(y2, m2, d2);
    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_path = dir.join(format!("{stem}.crt"));
    let key_path = dir.join(format!("{stem}.key"));
    fs::write(&cert_path, cert.pem())?;
    fs::write(&key_path, key_pair.serialize_pem())?;
    Ok((cert_path, key_path))
}

async fn spawn_generic_webhook_receiver(
    mut rx: watch::Receiver<bool>,
) -> TestResult<(SocketAddr, Arc<Mutex<Vec<CapturedGenericWebhook>>>)> {
    let listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let captured = Arc::new(Mutex::new(Vec::<CapturedGenericWebhook>::new()));
    let captured_ref = Arc::clone(&captured);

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
                                let ts_hdr = req
                                    .headers()
                                    .get("x-silkgate-timestamp")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                let sig_hdr = req
                                    .headers()
                                    .get("x-silkgate-signature")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                let raw_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes)
                                    .to_vec();
                                let json_val: serde_json::Value =
                                    serde_json::from_slice(&raw_bytes).unwrap_or(serde_json::Value::Null);
                                store_vec.lock().push(CapturedGenericWebhook {
                                    timestamp_hdr: ts_hdr,
                                    signature_hdr: sig_hdr,
                                    body: json_val,
                                    raw_body: raw_bytes,
                                });
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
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

    Ok((addr, captured))
}

async fn spawn_toggleable_origin(
    fail_origin: Arc<AtomicBool>,
    mut origin_rx: watch::Receiver<bool>,
) -> TestResult<SocketAddr> {
    let origin_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let origin_addr = origin_listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = origin_rx.changed() => break,
                accepted = origin_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let flag = Arc::clone(&fail_origin);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |_req: Request<Incoming>| {
                            let broken = flag.load(Ordering::Acquire);
                            async move {
                                let code = if broken {
                                    StatusCode::BAD_GATEWAY
                                } else {
                                    StatusCode::OK
                                };
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(code)
                                        .body(Full::new(Bytes::from_static(b"upstream")))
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
    Ok(origin_addr)
}

#[tokio::test]
async fn background_monitor_fires_origin_5xx_deduplicates_cooldown_and_resolves_tls_cert_renewal()
-> TestResult {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = unique_temp_dir("monitor");
    fs::create_dir_all(&dir)?;

    let (expiring_cert, expiring_key) =
        write_self_signed_cert_with_lifetime(&dir, "expiring", "alerts.example.test", 4)?;
    let (renewed_cert, renewed_key) =
        write_self_signed_cert_with_lifetime(&dir, "renewed", "alerts.example.test", 85)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (hook_addr, captured) = spawn_generic_webhook_receiver(shutdown_rx.clone()).await?;
    let origin_addr =
        spawn_toggleable_origin(Arc::new(AtomicBool::new(true)), shutdown_rx.clone()).await?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.admin.enabled = true;
    cfg.admin.auth_token = Some(String::from(ADMIN_BEARER));
    cfg.routes = vec![
        RouteRule::new("/api/ping", RouteGateLevel::Exempt),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    cfg.alerts.enabled = true;
    cfg.alerts.webhook_url = Some(format!("http://{hook_addr}/generic"));
    cfg.alerts.secret = Some(String::from("whsec_live_hmac_2026"));
    cfg.alerts.origin_5xx_per_min = 3;
    cfg.alerts.cert_expiry_days = 14;
    cfg.alerts.cooldown_secs = 600;
    cfg.alerts.notify_resolved = true;

    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let acme = Arc::new(AcmeManager::empty());
    let mut tls_seed_cfg: SilkGateConfig = (**store.load()).clone();
    tls_seed_cfg.tls.cert_file = Some(expiring_cert);
    tls_seed_cfg.tls.key_file = Some(expiring_key);
    let tls_reload_handle = ListenerTlsReloadHandle::bound(load_gateway_rustls_bundle_with_acme(
        &tls_seed_cfg,
        Some(&acme),
    )?);

    let (admin_creds, boot) = AdminCredentialManager::in_memory_ephemeral();
    let slug = boot.entry_path;
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x55; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(admin_creds)
        .with_tls_listener(tls_reload_handle.clone())
        .with_acme(Arc::clone(&acme)),
    );

    let _monitor_handle = spawn_alert_monitor_loop_with_interval(
        Arc::clone(&store),
        Arc::clone(&metrics),
        Arc::clone(&acme),
        tls_reload_handle,
        Arc::clone(&runtime.alerts),
        Duration::from_millis(120),
        shutdown_rx.clone(),
    );

    let proxy_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });

    let client: TestHttpClient = Client::builder(TokioExecutor::new()).build_http();
    for _ in 0..4 {
        let res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}/api/ping"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && captured.lock().len() < 2 {
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    {
        let events = captured.lock();
        assert_eq!(events.len(), 2);
        for item in events.iter() {
            let ts = item
                .timestamp_hdr
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let expected_sig =
                compute_generic_hmac_signature(ts, "whsec_live_hmac_2026", &item.raw_body);
            assert_eq!(item.signature_hdr.as_deref(), Some(expected_sig.as_str()));
        }
        assert!(events.iter().any(|e| {
            e.body.get("event").and_then(serde_json::Value::as_str) == Some("origin_5xx")
                && e.body.get("status").and_then(serde_json::Value::as_str) == Some("firing")
        }));
        assert!(events.iter().any(|e| {
            e.body.get("event").and_then(serde_json::Value::as_str) == Some("tls_cert")
                && e.body.get("status").and_then(serde_json::Value::as_str) == Some("firing")
        }));
    }

    for _ in 0..3 {
        let _ = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}/api/ping"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(captured.lock().len(), 2);

    let put_res = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("http://{proxy_addr}{slug}/api/config"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::json!({
                        "tls": {
                            "cert_file": renewed_cert.display().to_string(),
                            "key_file": renewed_key.display().to_string()
                        }
                    })
                    .to_string(),
                )))?,
        )
        .await?;
    assert_eq!(put_res.status(), StatusCode::OK);

    let resolve_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < resolve_deadline && captured.lock().len() < 3 {
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(captured.lock().last().is_some_and(|e| {
        e.body.get("event").and_then(serde_json::Value::as_str) == Some("tls_cert")
            && e.body.get("status").and_then(serde_json::Value::as_str) == Some("resolved")
    }));

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
