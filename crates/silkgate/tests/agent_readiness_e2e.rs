//! End-to-end verification of on-demand origin agent-readiness discovery
//! (`POST /<slug>/api/bots/discover-origin`) and opt-in zero-allocation `Content-Signal`
//! HTTP response header emission across reverse-proxy and `ForwardAuth` flows.

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{
    BotPolicyAction, ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig,
};
use silkgate::core::agent_readiness::{
    BotCategoryField, BotPolicyConflict, OriginAgentDiscoveryReport,
};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;
type TestHttpClient = Client<HttpConnector, Full<Bytes>>;

const ADMIN_BEARER: &str = "sg_adm_test_agent_readiness_bearer_token_2026";
const METRICS_BEARER: &str = "sg_met_test_readonly_metrics_bearer_token_2026";

struct TestGatewayHarness {
    proxy_addr: SocketAddr,
    admin_slug: String,
    store: Arc<ConfigStore>,
    shutdown_tx: watch::Sender<bool>,
}

async fn mock_agent_ready_origin(
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut custom_signal: Option<&'static str> = None;
    let (status, content_type, body) = match req.uri().path() {
        "/robots.txt" => (
            StatusCode::OK,
            "text/plain; charset=utf-8",
            "User-agent: *\nAllow: /\n\nUser-agent: ChatGPT-User\nAllow: /\n\nUser-agent: GPTBot\nDisallow: /\n\nSitemap: https://docs.example.test/sitemap.xml\n",
        ),
        "/llms.txt" => (
            StatusCode::OK,
            "text/markdown; charset=utf-8",
            "# SilkGate Product Docs\n- [Quickstart](/docs/quickstart.md)\n- [External Repo](https://github.com/example/repo/blob/main/README.md)\n",
        ),
        "/docs/quickstart.md" => (
            StatusCode::OK,
            "text/markdown; charset=utf-8",
            "# Quickstart\nZero-intrusion deployment.\n",
        ),
        "/sitemap.xml" => (
            StatusCode::OK,
            "application/xml; charset=utf-8",
            "<?xml version=\"1.0\"?><urlset></urlset>",
        ),
        "/.well-known/api-catalog" => (
            StatusCode::OK,
            "application/linkset+json",
            "{\"linkset\":[]}",
        ),
        // Simulated SPA soft-200 HTML fallback on missing `/.well-known/mcp.json`:
        "/.well-known/mcp.json" => (
            StatusCode::OK,
            "text/html; charset=utf-8",
            "<!doctype html><html><body>SPA Fallback</body></html>",
        ),
        "/custom-signal" => {
            custom_signal = Some("search=no, ai-input=no, ai-train=no");
            (StatusCode::OK, "text/plain", "origin-owned-signal")
        }
        _ => (
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "not_found",
        ),
    };

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(signal_value) = custom_signal {
        builder = builder.header("content-signal", signal_value);
    }
    Ok(builder
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

async fn spawn_agent_ready_harness() -> Result<TestGatewayHarness, Box<dyn Error + Send + Sync>> {
    let origin_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, mut origin_shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = origin_shutdown_rx.changed() => break,
                accepted = origin_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = AutoServerBuilder::new(TokioExecutor::new())
                            .serve_connection(io, service_fn(mock_agent_ready_origin))
                            .await;
                    });
                }
            }
        }
    });

    let (admin_creds, boot_report) = AdminCredentialManager::in_memory_ephemeral();
    let admin_slug = boot_report.entry_path;

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.admin.enabled = true;
    cfg.admin.auth_token = Some(String::from(ADMIN_BEARER));
    cfg.admin.metrics_token = Some(String::from(METRICS_BEARER));
    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x42; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::clone(&metrics),
        )
        .with_admin_credentials(Arc::clone(&admin_creds)),
    );

    let proxy_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, proxy_rx).await;
    });

    Ok(TestGatewayHarness {
        proxy_addr,
        admin_slug,
        store,
        shutdown_tx,
    })
}

async fn verify_post_alignment_traffic(
    client: &TestHttpClient,
    proxy_addr: SocketAddr,
    admin_slug: &str,
) -> TestResult {
    for open_path in ["/llms.txt", "/docs/quickstart.md"] {
        let open_res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}{open_path}"))
                    .header(header::USER_AGENT, "curl/8.7.1")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(open_res.status(), StatusCode::OK);
        assert_eq!(
            open_res
                .headers()
                .get("content-signal")
                .and_then(|value| value.to_str().ok()),
            Some("search=yes, ai-input=yes, ai-train=no")
        );
    }

    let custom_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/custom-signal"))
                .header(header::USER_AGENT, "curl/8.7.1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(custom_res.status(), StatusCode::OK);
    assert_eq!(
        custom_res
            .headers()
            .get("content-signal")
            .and_then(|value| value.to_str().ok()),
        Some("search=no, ai-input=no, ai-train=no")
    );

    let forward_auth_ok = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth"))
                .header("x-original-uri", "/llms.txt")
                .header("x-original-method", "GET")
                .header(header::USER_AGENT, "curl/8.7.1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(forward_auth_ok.status(), StatusCode::OK);
    assert_eq!(
        forward_auth_ok
            .headers()
            .get("content-signal")
            .and_then(|value| value.to_str().ok()),
        Some("search=yes, ai-input=yes, ai-train=no")
    );

    let gptbot_blocked = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/protected-article"))
                .header(header::USER_AGENT, "Mozilla/5.0 (compatible; GPTBot/1.2)")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(gptbot_blocked.status(), StatusCode::FORBIDDEN);

    let rescan_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{proxy_addr}{admin_slug}/api/bots/discover-origin"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let rescan_report: OriginAgentDiscoveryReport =
        serde_json::from_slice(&rescan_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(rescan_report.missing_exempt_routes, Vec::<String>::new());
    assert_eq!(rescan_report.bot_conflicts, Vec::<BotPolicyConflict>::new());
    Ok(())
}

#[tokio::test]
async fn origin_discovery_and_content_signal_header_work_end_to_end() -> TestResult {
    let harness = spawn_agent_ready_harness().await?;
    let proxy_addr = harness.proxy_addr;
    let admin_slug = harness.admin_slug.as_str();
    let client: TestHttpClient = Client::builder(TokioExecutor::new()).build_http();

    let robots_initial = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/robots.txt"))
                .header(header::USER_AGENT, "curl/8.7.1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(robots_initial.status(), StatusCode::OK);
    assert!(robots_initial.headers().get("content-signal").is_none());

    let llms_initial = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/llms.txt"))
                .header(header::USER_AGENT, "Claude-User/1.0")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(llms_initial.status(), StatusCode::FORBIDDEN);

    let unauth_discover = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{proxy_addr}{admin_slug}/api/bots/discover-origin"
                ))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth_discover.status(), StatusCode::UNAUTHORIZED);

    let readonly_discover = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{proxy_addr}{admin_slug}/api/bots/discover-origin"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {METRICS_BEARER}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(readonly_discover.status(), StatusCode::FORBIDDEN);

    let discover_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{proxy_addr}{admin_slug}/api/bots/discover-origin"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(discover_res.status(), StatusCode::OK);
    let report: OriginAgentDiscoveryReport =
        serde_json::from_slice(&discover_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        report.discovered_files,
        vec![
            "/robots.txt",
            "/sitemap.xml",
            "/llms.txt",
            "/.well-known/api-catalog",
        ]
    );
    assert_eq!(
        report.missing_exempt_routes,
        vec![
            "/sitemap.xml",
            "/llms.txt",
            "/docs/quickstart.md",
            "/.well-known/api-catalog",
        ]
    );
    assert_eq!(
        report
            .bot_conflicts
            .first()
            .map(|item| (item.field, item.robots_action)),
        Some((BotCategoryField::AiCoding, BotPolicyAction::Allow))
    );

    let mut updated_bots = harness.store.load().bots.clone();
    updated_bots.ai_coding = BotPolicyAction::Allow;
    updated_bots.emit_content_signals = true;
    let mut updated_routes: Vec<RouteRule> = report
        .missing_exempt_routes
        .iter()
        .map(|pattern| RouteRule {
            host: None,
            pattern: pattern.clone(),
            level: RouteGateLevel::Exempt,
            session_rpm: None,
            require_dynamic_sig: false,
        })
        .collect();
    updated_routes.push(RouteRule {
        host: None,
        pattern: String::from("/custom-signal"),
        level: RouteGateLevel::Exempt,
        session_rpm: None,
        require_dynamic_sig: false,
    });
    updated_routes.extend(harness.store.load().routes.iter().cloned());

    let patch_body = serde_json::json!({
        "bots": updated_bots,
        "routes": updated_routes,
    })
    .to_string();
    let put_res = client
        .request(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("http://{proxy_addr}{admin_slug}/api/config"))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(patch_body)))?,
        )
        .await?;
    assert_eq!(put_res.status(), StatusCode::OK);

    verify_post_alignment_traffic(&client, proxy_addr, admin_slug).await?;
    let _ = harness.shutdown_tx.send(true);
    Ok(())
}
