//! End-to-end tests for zero-overhead reverse-proxy / CDN topology self-diagnostics (`GET /api/config`).

use std::error::Error;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

fn spawn_echo_origin(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                            Ok::<_, std::convert::Infallible>(
                                Response::new(Full::new(Bytes::from_static(b"ORIGIN_OK"))),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn admin_forensics_and_proxy_topology_diagnostics_work_with_zero_client_oracle_leak()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_echo_origin(origin_listener, shutdown_rx.clone());

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    // Start with empty `trusted_proxies` so loopback peer `127.0.0.1` sending `X-Forwarded-For`
    // triggers the untrusted private reverse-proxy self-diagnostic detector:
    cfg.server.trusted_proxies = Vec::new();
    cfg.admin.auth_token = Some(String::from("sg_forensics_test_admin_token_2026"));
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Silent)];

    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x9C; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let docker_bridge_peer: std::net::SocketAddr = "172.18.0.1:44120".parse()?;
    let proxy_rt = Arc::clone(&runtime);
    let entry_path = runtime.admin_creds.entry_path();
    let admin_base = format!("http://{proxy_addr}{entry_path}");
    let bearer = "Bearer sg_forensics_test_admin_token_2026";
    let mut proxy_sd = shutdown_rx;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = proxy_sd.changed() => break,
                accepted = proxy_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let conn_rt = Arc::clone(&proxy_rt);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            handle_proxy_request(
                                Arc::clone(&conn_rt),
                                PeerTransport::Tcp {
                                    peer_addr: docker_bridge_peer,
                                    terminated_tls: false,
                                },
                                None,
                                req,
                            )
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let user_agent = "Mozilla/5.0 Chrome/136.0.0.0 Safari/537.36";

    // 1. Visitor hits `/docs` via untrusted Docker bridge proxy (`172.18.0.1`) sending `X-Forwarded-For`:
    let nav_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/docs"))
                .header(header::USER_AGENT, user_agent)
                .header(header::ACCEPT, "text/html")
                .header("sec-fetch-mode", "navigate")
                .header("x-forwarded-for", "198.51.100.88")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(nav_res.status(), StatusCode::OK);

    // Verify `GET /api/config` exposes `diagnostics.untrusted_private_proxy_ip == "172.18.0.1"`:
    let cfg_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{admin_base}/api/config"))
                .header(header::AUTHORIZATION, bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(cfg_res.status(), StatusCode::OK);
    let cfg_json: serde_json::Value =
        serde_json::from_slice(&cfg_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        cfg_json
            .get("diagnostics")
            .and_then(|d| d.get("untrusted_private_proxy_ip"))
            .and_then(serde_json::Value::as_str),
        Some("172.18.0.1")
    );
    assert_eq!(
        cfg_json
            .get("diagnostics")
            .and_then(|d| d.get("untrusted_private_proxy_hits"))
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    // 2. Adding `172.18.0.0/16` to `trusted_proxies` via hot reload immediately clears
    //    `untrusted_private_proxy_*` in `0 ms`, and container `/__silkgate/healthz` probes do NOT
    //    false-alarm `missing_forwarded_proto_hits`, while real visitor proxy hits missing
    //    `X-Forwarded-Proto` DO increment `missing_forwarded_proto_hits`:
    let mut updated_cfg = (**store.load()).clone();
    updated_cfg.server.trusted_proxies = vec!["172.18.0.0/16".parse()?];
    let updated_toml = toml::to_string_pretty(&updated_cfg)?;
    let put_toml_res = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("{admin_base}/api/config/toml"))
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-silkgate-admin", "1")
                .body(Full::new(Bytes::from(
                    serde_json::json!({ "toml": updated_toml }).to_string(),
                )))?,
        )
        .await?;
    assert_eq!(put_toml_res.status(), StatusCode::OK);

    let health_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/healthz"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(health_res.status(), StatusCode::OK);

    let post_trust_cfg_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{admin_base}/api/config"))
                .header(header::AUTHORIZATION, bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let post_trust_cfg: serde_json::Value =
        serde_json::from_slice(&post_trust_cfg_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        post_trust_cfg
            .get("diagnostics")
            .and_then(|d| d.get("untrusted_private_proxy_hits"))
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );
    assert!(
        post_trust_cfg
            .get("diagnostics")
            .and_then(|d| d.get("untrusted_private_proxy_ip"))
            .is_some_and(serde_json::Value::is_null)
    );
    assert_eq!(
        post_trust_cfg
            .get("diagnostics")
            .and_then(|d| d.get("missing_forwarded_proto_hits"))
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );

    // Real visitor proxy hit from trusted `127.0.0.1` without `X-Forwarded-Proto`:
    let _ = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/pricing"))
                .header(header::USER_AGENT, user_agent)
                .header("x-forwarded-for", "198.51.100.99")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let proto_cfg_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{admin_base}/api/config"))
                .header(header::AUTHORIZATION, bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let proto_cfg: serde_json::Value =
        serde_json::from_slice(&proto_cfg_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        proto_cfg
            .get("diagnostics")
            .and_then(|d| d.get("missing_forwarded_proto_hits"))
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    // Once Nginx is reloaded to forward `X-Forwarded-Proto: https`, the warning auto-heals to 0:
    let _ = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/pricing"))
                .header(header::USER_AGENT, user_agent)
                .header("x-forwarded-for", "198.51.100.99")
                .header("x-forwarded-proto", "https")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let healed_cfg_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("{admin_base}/api/config"))
                .header(header::AUTHORIZATION, bearer)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let healed_cfg: serde_json::Value =
        serde_json::from_slice(&healed_cfg_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        healed_cfg
            .get("diagnostics")
            .and_then(|d| d.get("missing_forwarded_proto_hits"))
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
