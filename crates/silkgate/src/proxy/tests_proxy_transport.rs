//! Unit tests for `proxy::{http_fetch, healthcheck, upstream_tls, reverse_proxy}` transport and error paths.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tower_service::Service;

use super::healthcheck::check_gateway_health;
use super::http_fetch::{atomic_write_bytes, resolve_redirect_url};
use super::reverse_proxy::UpstreamClient;
use super::trusted_ip::{PeerTransport, resolve_client_identity};
use super::upstream_tls::{
    UpstreamConnector, build_upstream_tls_client_config, connect_direct_upgrade_stream,
    encode_unix_pool_uri,
};
use crate::config::{SilkGateConfig, UpstreamTarget};

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-proxy-tr-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn http_fetch_redirect_resolution_and_atomic_write_error_cleanup() {
    let base = Uri::from_static("https://feeds.example.com/v1/list.json");
    assert_eq!(
        resolve_redirect_url(&base, "https://cdn.example.com/list.json"),
        Ok(String::from("https://cdn.example.com/list.json"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "http://127.0.0.1:9000/list.json"),
        Ok(String::from("http://127.0.0.1:9000/list.json"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "/v2/list.json"),
        Ok(String::from("https://feeds.example.com/v2/list.json"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "sub/list.json"),
        Ok(String::from("https://feeds.example.com/v1/sub/list.json"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "../v2/list.json?rev=3"),
        Ok(String::from("https://feeds.example.com/v2/list.json?rev=3"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "c//d"),
        Ok(String::from("https://feeds.example.com/v1/c//d"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "/a/b/../c"),
        Ok(String::from("https://feeds.example.com/a/c"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "#section"),
        Ok(String::from("https://feeds.example.com/v1/list.json"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "?rev=9"),
        Ok(String::from("https://feeds.example.com/v1/list.json?rev=9"))
    );
    assert_eq!(
        resolve_redirect_url(&base, "//cdn.example.com/a/../b"),
        Ok(String::from("https://cdn.example.com/b"))
    );

    let relative_base = Uri::from_static("/relative-only");
    assert!(resolve_redirect_url(&relative_base, "/next").is_err());

    let dir = unique_temp_dir("atomic-write");
    let nested_file = dir.join("nested").join("data.bin");
    assert!(atomic_write_bytes(&nested_file, "bin", b"hello-atomic").is_ok());
    assert_eq!(
        fs::read(&nested_file).ok().as_deref(),
        Some(&b"hello-atomic"[..])
    );

    let existing_dir = dir.join("dir_target");
    assert!(fs::create_dir_all(&existing_dir).is_ok());
    assert!(atomic_write_bytes(&existing_dir, "bin", b"collision").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn healthcheck_covers_wildcard_normalization_bad_status_bad_payload_and_unix_sockets()
-> TestResult {
    let mut bad_cfg = SilkGateConfig::default_local();
    bad_cfg.server.bind = String::from("not-a-socket-addr");
    assert!(check_gateway_health(&bad_cfg).await.is_err());

    let mode = Arc::new(AtomicUsize::new(0));
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp_listener.local_addr()?.port();
    let mode_clone = Arc::clone(&mode);
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp_listener.accept().await {
            let current_mode = mode_clone.load(Ordering::Relaxed);
            tokio::spawn(async move {
                let svc = service_fn(move |_req| async move {
                    let resp = match current_mode {
                        0 => Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#))),
                        1 => Response::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .body(Full::new(Bytes::from_static(b"down"))),
                        _ => Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"unexpected-body"))),
                    }
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                    Ok::<_, Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.bind = format!("0.0.0.0:{port}");
    let healthy_url = check_gateway_health(&cfg).await?;
    assert!(healthy_url.contains(&format!("127.0.0.1:{port}/__silkgate/healthz")));

    mode.store(1, Ordering::Relaxed);
    assert!(check_gateway_health(&cfg).await.is_err());
    mode.store(2, Ordering::Relaxed);
    assert!(check_gateway_health(&cfg).await.is_err());

    let mut v6_cfg = SilkGateConfig::default_local();
    v6_cfg.server.bind = String::from("[::]:1");
    assert!(check_gateway_health(&v6_cfg).await.is_err());

    #[cfg(unix)]
    {
        mode.store(0, Ordering::Relaxed);
        let dir = unique_temp_dir("health-uds");
        fs::create_dir_all(&dir)?;
        let sock_path = dir.join("sg.sock");
        cfg.server.unix_socket = Some(sock_path.clone());
        assert!(check_gateway_health(&cfg).await.is_err());

        let uds_listener = tokio::net::UnixListener::bind(&sock_path)?;
        tokio::spawn(async move {
            while let Ok((stream, _)) = uds_listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|_req| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            br#"{"status":"ok"}"#,
                        ))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        assert!(check_gateway_health(&cfg).await.is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}

#[tokio::test]
async fn upstream_tls_client_config_and_connector_reject_invalid_ca_and_schemes() -> TestResult {
    let dir = unique_temp_dir("upstream-tls");
    fs::create_dir_all(&dir)?;

    assert!(build_upstream_tls_client_config(None, true).is_ok());
    assert!(build_upstream_tls_client_config(Some(&dir.join("missing.pem")), false).is_err());

    let empty_ca = dir.join("empty.pem");
    fs::write(&empty_ca, b"# no certs here\n")?;
    assert!(build_upstream_tls_client_config(Some(&empty_ca), false).is_err());

    let corrupt_ca = dir.join("corrupt.pem");
    fs::write(
        &corrupt_ca,
        b"-----BEGIN CERTIFICATE-----\n!!!!not-base64!!!!\n-----END CERTIFICATE-----\n",
    )?;
    assert!(build_upstream_tls_client_config(Some(&corrupt_ca), false).is_err());

    assert_eq!(encode_unix_pool_uri(std::path::Path::new(""), "/"), None);
    let tls_cfg = build_upstream_tls_client_config(None, true)?;
    let mut connector = UpstreamConnector {
        tls_config: Arc::clone(&tls_cfg),
        override_sni: None,
    };
    assert!(
        connector
            .call(Uri::from_static("ftp://example.com/a"))
            .await
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn reverse_proxy_forwards_over_unix_sockets_websocket_upgrades_and_error_modes() -> TestResult
{
    let dir = unique_temp_dir("upstream-uds");
    fs::create_dir_all(&dir)?;
    let empty_ca = dir.join("empty.pem");
    fs::write(&empty_ca, b"# no certs\n")?;
    let tls_cfg = build_upstream_tls_client_config(None, true)?;
    let mut connector = UpstreamConnector {
        tls_config: Arc::clone(&tls_cfg),
        override_sni: None,
    };
    {
        assert!(
            connector
                .call(Uri::from_static("unix://bad-host/health"))
                .await
                .is_err()
        );

        let sock_path = dir.join("origin.sock");
        let uds_listener = tokio::net::UnixListener::bind(&sock_path)?;
        tokio::spawn(async move {
            while let Ok((stream, _)) = uds_listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map_or("/", http::uri::PathAndQuery::as_str)
                            .to_owned();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(pq))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let encoded_uri = encode_unix_pool_uri(&sock_path, "/v1/ping?ok=1")
            .ok_or("failed encoding unix pool URI")?;
        assert!(connector.call(encoded_uri).await.is_ok());
        let uds_target = UpstreamTarget::parse(&format!("unix://{}", sock_path.display()))?;
        assert!(
            connect_direct_upgrade_stream(&uds_target, &tls_cfg, None)
                .await
                .is_ok()
        );

        let upstream_client = UpstreamClient::default();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = proxy_listener.local_addr()?;
        let sock_target_str = format!("unix://{}", sock_path.display());
        let bad_ca_clone = empty_ca.clone();
        tokio::spawn(async move {
            while let Ok((stream, peer)) = proxy_listener.accept().await {
                let uc = upstream_client.clone();
                let target_str = sock_target_str.clone();
                let ca_err_path = bad_ca_clone.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let uc = uc.clone();
                        let target_str = target_str.clone();
                        let ca_err_path = ca_err_path.clone();
                        async move {
                            let mut cfg = SilkGateConfig::default_local();
                            let mode_hdr = req
                                .headers()
                                .get("x-test-mode")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("unix");
                            match mode_hdr {
                                "bad-uri" => cfg.server.target = String::from(":::invalid"),
                                "bad-ca" => {
                                    cfg.server.target = target_str;
                                    cfg.server.target_ca_cert_file = Some(ca_err_path);
                                }
                                "unreachable" => {
                                    cfg.server.target = String::from("http://127.0.0.1:1/api");
                                }
                                _ => cfg.server.target = target_str,
                            }
                            let resolved = resolve_client_identity(
                                PeerTransport::Tcp {
                                    peer_addr: peer,
                                    terminated_tls: false,
                                },
                                req.headers(),
                                &cfg,
                            );
                            Ok::<_, Infallible>(uc.forward(req, &cfg.server, resolved, None).await)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let http_client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
        let ok_res = http_client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}/hello?a=1"))
                    .header("x-test-mode", "unix")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(ok_res.status(), StatusCode::OK);
        let body = ok_res.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"/hello?a=1");

        for failing_mode in ["bad-uri", "bad-ca", "unreachable"] {
            let err_res = http_client
                .request(
                    Request::builder()
                        .uri(format!("http://{proxy_addr}/fail"))
                        .header("x-test-mode", failing_mode)
                        .body(Full::new(Bytes::new()))?,
                )
                .await?;
            assert_eq!(err_res.status(), StatusCode::BAD_GATEWAY);
        }

        for (ws_mode, expected_status) in [
            ("unix", StatusCode::OK),
            ("unreachable", StatusCode::BAD_GATEWAY),
        ] {
            let ws_res = http_client
                .request(
                    Request::builder()
                        .uri(format!("http://{proxy_addr}/ws-endpoint"))
                        .header("x-test-mode", ws_mode)
                        .header(http::header::CONNECTION, "Upgrade")
                        .header(http::header::UPGRADE, "websocket")
                        .header("sec-websocket-version", "13")
                        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                        .body(Full::new(Bytes::new()))?,
                )
                .await?;
            assert_eq!(ws_res.status(), expected_status);
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnjCCAUOgAwIBAgIUcExY3jBKC83nbyWFMmE4lGjhnLowCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQU2lsa0dhdGUgVGVzdCBDQTAgFw0yNjEyMTUxNjU2NDNaGA8y
MDU2MTIwNzE2NTY0M1owGzEZMBcGA1UEAwwQU2lsa0dhdGUgVGVzdCBDQTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABG3ZSafOX2T9yKYnb67B8tGjHtNc6GdMcnev
x57tpUF15SthtM2qod6DyRlCu4vxhaYYGJuiHK4dIjuUoABbnsOjYzBhMB0GA1Ud
DgQWBBR7YRwgGOpPkDaKGbCdPyruC9mPwTAfBgNVHSMEGDAWgBR7YRwgGOpPkDaK
GbCdPyruC9mPwTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggq
hkjOPQQDAgNJADBGAiEAxKNMQuLghs8KTjJw5Mthx46otuVgRvaaF9sAz3YUjEoC
IQDbyX3DhyMO5N37YcuqFIJsbt6XI5OW8sq/tCLNdZo7PA==
-----END CERTIFICATE-----
";

const TEST_LEAF_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBxjCCAWygAwIBAgIUeJ4jK3FSUYjRsLieQpN5TmcCTWgwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQU2lsa0dhdGUgVGVzdCBDQTAgFw0yNjEyMTUxNjU2NDNaGA8y
MDU2MTIwNzE2NTY0M1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAEt05DDaiL/h0hxhtmapmSZ6RmROPUumZKgJXHBtI0kGDU
Mrnm9VlqeqZ+BWdXMAdveTldeKEq/RrLS1D7AopB4qOBkjCBjzAMBgNVHRMBAf8E
AjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREE
EzARgglsb2NhbGhvc3SHBH8AAAEwHQYDVR0OBBYEFOC6hs9grSzhChdyHBGHyjq/
l0OTMB8GA1UdIwQYMBaAFHthHCAY6k+QNooZsJ0/Ku4L2Y/BMAoGCCqGSM49BAMC
A0gAMEUCIAaMl70FyQvqq6wDJPp+Tlk6wEABeDU5SlV80BgiZ/UvAiEA1Wrten9R
mD/dEJnf9Th47huM2+BU+vicsKhM3tKsBUs=
-----END CERTIFICATE-----
";

const TEST_LEAF_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUETl3w8k8mcpwy68
qls9WTz02QNcSQdy/Z/EbhLwS9ehRANCAAS3TkMNqIv+HSHGG2ZqmZJnpGZE49S6
ZkqAlccG0jSQYNQyueb1WWp6pn4FZ1cwB295OV14oSr9GstLUPsCikHi
-----END PRIVATE KEY-----
";

#[tokio::test]
async fn https_listener_healthcheck_and_tls_upstream_reverse_proxy_round_trip_end_to_end()
-> TestResult {
    let dir = unique_temp_dir("e2e-tls");
    fs::create_dir_all(&dir)?;
    let ca_path = dir.join("ca.crt");
    let cert_path = dir.join("localhost.crt");
    let key_path = dir.join("localhost.key");
    fs::write(&ca_path, TEST_CA_CERT_PEM)?;
    fs::write(&cert_path, TEST_LEAF_CERT_PEM)?;
    fs::write(&key_path, TEST_LEAF_KEY_PEM)?;

    // 1. Start a real `Rustls` HTTPS gateway listener:
    let server_tls = super::listener::load_rustls_server_config(&cert_path, &key_path)?;
    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;

    let mut gw_cfg = SilkGateConfig::default_local();
    gw_cfg.server.bind = tls_addr.to_string();
    gw_cfg.tls.cert_file = Some(cert_path.clone());
    gw_cfg.tls.key_file = Some(key_path.clone());

    let store = Arc::new(crate::config::ConfigStore::in_memory(gw_cfg.clone())?);
    let runtime = Arc::new(super::handlers::ProxyRuntime::new(
        store,
        crate::config::MasterSecret::generate(),
        Arc::new(super::fcrdns::FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(crate::core::metrics::GatewayMetrics::new()),
    ));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let tls_swap = Arc::new(arc_swap::ArcSwapOption::from(Some(server_tls)));
    tokio::spawn(async move {
        let _ = super::listener::serve_reloadable_tcp_listener(
            tls_listener,
            Some(tls_swap),
            runtime,
            shutdown_rx,
        )
        .await;
    });

    // 2. `check_gateway_health` over HTTPS (`https://127.0.0.1:<port>/__silkgate/healthz`):
    let health_endpoint = check_gateway_health(&gw_cfg).await?;
    assert!(health_endpoint.starts_with("https://127.0.0.1:"));

    // 3. `UpstreamClient::forward` + `connect_direct_upgrade_stream` over `https://` using custom CA + `target_sni`:
    let custom_ca_tls = build_upstream_tls_client_config(Some(&ca_path), false)?;
    let https_target = UpstreamTarget::parse(&format!("https://{tls_addr}"))?;
    assert!(
        connect_direct_upgrade_stream(&https_target, &custom_ca_tls, Some("localhost"))
            .await
            .is_ok()
    );

    let upstream_client = UpstreamClient::new();
    let front_listener = TcpListener::bind("127.0.0.1:0").await?;
    let front_addr = front_listener.local_addr()?;
    let ca_for_proxy = ca_path.clone();
    tokio::spawn(async move {
        while let Ok((stream, peer)) = front_listener.accept().await {
            let uc = upstream_client.clone();
            let ca = ca_for_proxy.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let uc = uc.clone();
                    let ca = ca.clone();
                    async move {
                        let mut proxy_cfg = SilkGateConfig::default_local();
                        proxy_cfg.server.target = format!("https://{tls_addr}");
                        proxy_cfg.server.target_ca_cert_file = Some(ca);
                        proxy_cfg.server.target_sni = Some(String::from("localhost"));
                        let resolved = resolve_client_identity(
                            PeerTransport::Tcp {
                                peer_addr: peer,
                                terminated_tls: false,
                            },
                            req.headers(),
                            &proxy_cfg,
                        );
                        Ok::<_, Infallible>(
                            uc.forward(req, &proxy_cfg.server, resolved, None).await,
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let http_client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let proxied_health = http_client
        .request(
            Request::builder()
                .uri(format!("http://{front_addr}/__silkgate/healthz"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(proxied_health.status(), StatusCode::OK);

    // 4. `silkgate check` CLI TLS validation (`valid` vs `corrupted` key):
    let tls_toml = dir.join("tls-ok.toml");
    fs::write(
        &tls_toml,
        format!(
            "[server]\nbind = \"127.0.0.1:8443\"\ntarget = \"http://127.0.0.1:3000\"\n[tls]\ncert_file = \"{}\"\nkey_file = \"{}\"\n",
            cert_path.display(),
            key_path.display()
        ),
    )?;
    assert_eq!(
        crate::cli::run_cli(&[
            String::from("check"),
            String::from("--config"),
            tls_toml.display().to_string(),
        ])
        .await,
        std::process::ExitCode::SUCCESS
    );

    let bad_key = dir.join("bad.key");
    fs::write(&bad_key, b"not-a-private-key")?;
    let bad_tls_toml = dir.join("tls-bad.toml");
    fs::write(
        &bad_tls_toml,
        format!(
            "[server]\nbind = \"127.0.0.1:8443\"\ntarget = \"http://127.0.0.1:3000\"\n[tls]\ncert_file = \"{}\"\nkey_file = \"{}\"\n",
            cert_path.display(),
            bad_key.display()
        ),
    )?;
    assert_eq!(
        crate::cli::run_cli(&[
            String::from("check"),
            String::from("--config"),
            bad_tls_toml.display().to_string(),
        ])
        .await,
        std::process::ExitCode::FAILURE
    );

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
