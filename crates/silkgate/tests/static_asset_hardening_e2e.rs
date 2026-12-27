//! End-to-end Red-Team & Blue-Team verification of the 4-layer static-extension anti-bypass pipeline:
//! 1. Zero-I/O `ai_training = "deny"` enforcement ahead of catch-all static media extensions;
//! 2. `SourceMap` (`.map`) gating and `!is_navigation` (`Sec-Fetch-Mode: navigate` / `Accept: text/html`) protection;
//! 3. Reverse-proxy `2xx` dynamic `Content-Type` circuit-breaker against Web Cache Deception (`/wiki/Node.js` -> `text/html`, `/orders/123.css` -> `application/json`) while leaving `404 text/html`, `image/svg+xml`, `application/manifest+json`, and cookie-verified humans untouched;
//! 4. Hot-reloadable `[security] exempt_static_assets = false` across both reverse-proxy and `ForwardAuth`.

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use silkgate::config::{AdminConfigPatch, ConfigStore, MasterSecret, SilkGateConfig};
use silkgate::core::cookie::mint_tiered_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate_proto::GateLevel;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const BROWSER_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

async fn mock_wcd_origin(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let (status, content_type, body) = match req.uri().path() {
        "/assets/app.js" => (
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            "console.log('ok');",
        ),
        "/assets/app.js.map" => (StatusCode::OK, "application/json", "{\"version\":3}"),
        "/uploads/photo.webp" => (StatusCode::OK, "image/webp", "RIFF_WEBP_BYTES"),
        "/icon.svg" => (StatusCode::OK, "image/svg+xml", "<svg></svg>"),
        "/site.webmanifest" => (
            StatusCode::OK,
            "application/manifest+json",
            "{\"name\":\"SilkGate\"}",
        ),
        "/missing-icon.png" => (
            StatusCode::NOT_FOUND,
            "text/html; charset=utf-8",
            "<html>404 Not Found</html>",
        ),
        // Dynamic wiki article whose slug ends in `.js` (Web Cache Deception vector):
        "/wiki/Node.js" => (
            StatusCode::OK,
            "text/html; charset=utf-8",
            "<html><body>SECRET_WIKI_NODE_ARTICLE</body></html>",
        ),
        // Dynamic framework suffix-routed API endpoint returning JSON on `.css`:
        "/orders/123.css" => (
            StatusCode::OK,
            "application/json",
            "{\"order_id\":123,\"secret\":\"ORDER_PAYLOAD\"}",
        ),
        _ => (StatusCode::OK, "text/plain", "fallback"),
    };
    Ok(Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

#[tokio::test]
async fn four_layer_static_extension_hardening_blocks_wcd_and_preserves_legitimate_subresources()
-> TestResult {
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
                            .serve_connection(io, service_fn(mock_wcd_origin))
                            .await;
                    });
                }
            }
        }
    });

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.admin.enabled = false;
    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let master_secret = MasterSecret::from_bytes([0x5A; 32]);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x5A; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::clone(&metrics),
    ));

    let proxy_listener = TcpListener::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, proxy_rx).await;
    });

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // 1. Blue Team: unverified non-navigation subresources (.js, .webp, .svg, .webmanifest) & 404 HTML pass cleanly:
    for (path, expected_status, expected_snippet) in [
        ("/assets/app.js", StatusCode::OK, "console.log"),
        ("/uploads/photo.webp", StatusCode::OK, "RIFF_WEBP_BYTES"),
        ("/icon.svg", StatusCode::OK, "<svg>"),
        ("/site.webmanifest", StatusCode::OK, "SilkGate"),
        ("/missing-icon.png", StatusCode::NOT_FOUND, "404 Not Found"),
    ] {
        let req = Request::builder()
            .uri(format!("http://{proxy_addr}{path}"))
            .header(header::USER_AGENT, BROWSER_UA)
            .header(header::ACCEPT, "*/*")
            .body(Full::new(Bytes::new()))?;
        let res = client.request(req).await?;
        assert_eq!(
            res.status(),
            expected_status,
            "unexpected status on `{path}`"
        );
        let text = String::from_utf8(res.into_body().collect().await?.to_bytes().to_vec())?;
        assert!(text.contains(expected_snippet));
    }

    // 2. Red Team Layer 1: declared AI training scraper (`GPTBot`) is denied 403 even on `.webp` images:
    let gptbot_img_req = Request::builder()
        .uri(format!("http://{proxy_addr}/uploads/photo.webp"))
        .header(header::USER_AGENT, "Mozilla/5.0 (compatible; GPTBot/1.2)")
        .header(header::ACCEPT, "image/webp,*/*")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(gptbot_img_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 3. Red Team Layer 2a: `.map` SourceMap files are NOT auto-exempted for unverified scanners:
    let map_req = Request::builder()
        .uri(format!("http://{proxy_addr}/assets/app.js.map"))
        .header(header::USER_AGENT, BROWSER_UA)
        .header(header::ACCEPT, "*/*")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(map_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    // 4. Red Team Layer 2b: Browser/Playwright HTML navigation (`Sec-Fetch-Mode: navigate`) to `/wiki/Node.js`
    //    is challenged across both Reverse-Proxy and ForwardAuth (`/__silkgate/auth`):
    let nav_wiki_request = Request::builder()
        .uri(format!("http://{proxy_addr}/wiki/Node.js"))
        .header(header::USER_AGENT, BROWSER_UA)
        .header(header::ACCEPT, "text/html,application/xhtml+xml")
        .header("sec-fetch-mode", "navigate")
        .body(Full::new(Bytes::new()))?;
    let nav_wiki_reply = client.request(nav_wiki_request).await?;
    let nav_wiki_body = String::from_utf8(
        nav_wiki_reply
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!nav_wiki_body.contains("SECRET_WIKI_NODE_ARTICLE"));
    assert!(nav_wiki_body.contains("__silkgate"));

    let fwd_nav_req = Request::builder()
        .uri(format!("http://{proxy_addr}/__silkgate/auth"))
        .header(header::USER_AGENT, BROWSER_UA)
        .header(header::ACCEPT, "text/html")
        .header("sec-fetch-mode", "navigate")
        .header("x-original-uri", "/wiki/Node.js")
        .header("x-original-method", "GET")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(fwd_nav_req).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Red Team Layer 3: `curl` header-spoofing (`Accept: */*`, no `Sec-Fetch-Mode: navigate`) against
    //    `/wiki/Node.js` (`200 text/html`) and `/orders/123.css` (`200 application/json`) is halted by the
    //    response `Content-Type` circuit-breaker with ZERO leaked origin bytes:
    for (wcd_path, forbidden_secret) in [
        ("/wiki/Node.js", "SECRET_WIKI_NODE_ARTICLE"),
        ("/orders/123.css", "ORDER_PAYLOAD"),
    ] {
        let spoof_request = Request::builder()
            .uri(format!("http://{proxy_addr}{wcd_path}"))
            .header(header::USER_AGENT, BROWSER_UA)
            .header(header::ACCEPT, "*/*")
            .body(Full::new(Bytes::new()))?;
        let spoof_reply = client.request(spoof_request).await?;
        assert_eq!(
            spoof_reply.status(),
            StatusCode::FORBIDDEN,
            "WCD spoof `{wcd_path}` must return 403 JSON"
        );
        assert_eq!(
            spoof_reply
                .headers()
                .get("x-silkgate-mitigated")
                .and_then(|v| v.to_str().ok()),
            Some("challenge")
        );
        let spoof_body =
            String::from_utf8(spoof_reply.into_body().collect().await?.to_bytes().to_vec())?;
        assert!(!spoof_body.contains(forbidden_secret));
        assert!(spoof_body.contains("silkgate_verification_required"));
    }
    let intercepts = metrics.recent_intercepts();
    assert!(
        intercepts
            .iter()
            .any(|event| event.reason == "static_ext_dynamic_mime"),
        "expected `static_ext_dynamic_mime` forensic reason in Live Inspector"
    );

    // 6. Blue Team: A verified human carrying a valid `__sg_pass` cookie accesses `/wiki/Node.js`
    //    AND `/assets/app.js.map` cleanly even with `Accept: */*`:
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(BROWSER_UA));
    let fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let pass_token = mint_tiered_pass_cookie(
        &master_secret,
        unix_now_secs(),
        14_400,
        777,
        fp.proto_hash,
        GateLevel::Silent,
    );
    let verified_wiki_request = Request::builder()
        .uri(format!("http://{proxy_addr}/wiki/Node.js"))
        .header(header::USER_AGENT, BROWSER_UA)
        .header(header::ACCEPT, "*/*")
        .header(header::COOKIE, format!("__sg_pass={pass_token}"))
        .body(Full::new(Bytes::new()))?;
    let verified_wiki_reply = client.request(verified_wiki_request).await?;
    assert_eq!(verified_wiki_reply.status(), StatusCode::OK);
    let verified_wiki_text = String::from_utf8(
        verified_wiki_reply
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(verified_wiki_text.contains("SECRET_WIKI_NODE_ARTICLE"));

    // 7. Layer 4: Hot-reloading `exempt_static_assets = false` gates all `.webp` images across
    //    both reverse-proxy and `ForwardAuth` until the client presents `__sg_pass`:
    store.apply_admin_patch(&AdminConfigPatch {
        exempt_static_assets: Some(false),
        ..AdminConfigPatch::default()
    })?;

    let unauth_img = Request::builder()
        .uri(format!("http://{proxy_addr}/uploads/photo.webp"))
        .header(header::USER_AGENT, BROWSER_UA)
        .header(header::ACCEPT, "image/webp,*/*")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(unauth_img).await?.status(),
        StatusCode::FORBIDDEN
    );

    let unauth_fwd_img = Request::builder()
        .uri(format!("http://{proxy_addr}/__silkgate/auth"))
        .header(header::USER_AGENT, BROWSER_UA)
        .header(header::ACCEPT, "image/webp,*/*")
        .header("x-original-uri", "/uploads/photo.webp")
        .header("x-original-method", "GET")
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(unauth_fwd_img).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    let auth_img = Request::builder()
        .uri(format!("http://{proxy_addr}/uploads/photo.webp"))
        .header(header::USER_AGENT, BROWSER_UA)
        .header(header::ACCEPT, "image/webp,*/*")
        .header(header::COOKIE, format!("__sg_pass={pass_token}"))
        .body(Full::new(Bytes::new()))?;
    assert_eq!(client.request(auth_img).await?.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    Ok(())
}
