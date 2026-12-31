//! End-to-end integration tests for opt-in streaming HTML `<head>` `sdk.js` auto-injection
//! (`security.auto_inject_sdk`), `Content-Security-Policy` script-nonce propagation, `ETag`
//! weakening, idempotent deduplication, static-asset compression preservation, and virtual-host isolation.

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use silkgate::config::{
    ConfigStore, MasterSecret, ProtectionMode, RouteGateLevel, RouteRule, SilkGateConfig,
    SiteConfig,
};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";

fn spawn_frontend_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|request: Request<Incoming>| async move {
                            let path = request.uri().path().to_owned();
                            let saw_accept_encoding = request.headers().contains_key(header::ACCEPT_ENCODING);

                            let response = match path.as_str() {
                                "/csp-nonce" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                    .header(
                                        header::CONTENT_SECURITY_POLICY,
                                        "default-src 'self'; script-src 'nonce-N0nc3T0k3n==' 'strict-dynamic'",
                                    )
                                    .header(header::ETAG, "\"strong-v1\"")
                                    .body(Full::new(Bytes::from_static(
                                        b"<!doctype html><html><head><meta charset=\"utf-8\"><script nonce=\"N0nc3T0k3n==\" src=\"/app.js\"></script></head><body>csp</body></html>",
                                    )))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                "/csp-foreign-base" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                    .header(
                                        header::CONTENT_SECURITY_POLICY,
                                        "default-src 'self'; script-src 'nonce-B4s3N0nc3==' 'strict-dynamic'",
                                    )
                                    .body(Full::new(Bytes::from_static(
                                        b"<!doctype html><html><head><meta charset=\"utf-8\"><base href=\"https://attacker.example/sub/\"><script nonce=\"B4s3N0nc3==\" src=\"app.js\"></script></head><body>base</body></html>",
                                    )))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                "/csp-hash-only" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                    .header(
                                        header::CONTENT_SECURITY_POLICY,
                                        "script-src 'sha256-abc123='",
                                    )
                                    .body(Full::new(Bytes::from_static(
                                        b"<!doctype html><html><head><script>1</script></head><body>hash</body></html>",
                                    )))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                "/already-has-sdk" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                    .body(Full::new(Bytes::from_static(
                                        b"<!doctype html><html><head><script src=\"/__silkgate/sdk.js\"></script><script src=\"/app.js\"></script></head><body>manual</body></html>",
                                    )))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                "/forced-gzip" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                    .header(header::CONTENT_ENCODING, "gzip")
                                    .body(Full::new(Bytes::from_static(b"\x1f\x8b\x08\x00fakegzip")))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                "/oversized-frame-head" => {
                                    let mut big_html = String::from(
                                        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><script src=\"/app.js\"></script></head><body>",
                                    );
                                    big_html.push_str(&"X".repeat(256 * 1024));
                                    big_html.push_str("<!--TAIL-END--></body></html>");
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                        .body(Full::new(Bytes::from(big_html)))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                                }
                                "/oversized-frame-no-head" => {
                                    let mut big_fragment = String::from("<div id=\"stream\">");
                                    big_fragment.push_str(&"Y".repeat(256 * 1024));
                                    big_fragment.push_str("<!--FRAG-END--></div>");
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                        .body(Full::new(Bytes::from(big_fragment)))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                                }
                                "/app.js" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/javascript")
                                    .header(
                                        "x-origin-saw-accept-encoding",
                                        if saw_accept_encoding { "true" } else { "false" },
                                    )
                                    .body(Full::new(Bytes::from_static(b"console.log('ok');")))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                _ => {
                                    let inm = request
                                        .headers()
                                        .get(header::IF_NONE_MATCH)
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("");
                                    if inm == "\"home-v1\"" {
                                        return Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::NOT_MODIFIED)
                                                .header(header::ETAG, "\"home-v1\"")
                                                .body(Full::new(Bytes::new()))
                                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                        );
                                    }
                                    let html = format!(
                                        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Frontend ae={saw_accept_encoding}</title><script type=\"module\" src=\"/app.js\"></script></head><body><h1>Hello</h1></body></html>"
                                    );
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                                        .header(header::ETAG, "\"home-v1\"")
                                        .header(header::ACCEPT_RANGES, "bytes")
                                        .body(Full::new(Bytes::from(html)))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
                                }
                            };
                            Ok::<_, Infallible>(response)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

fn spawn_proxy_with_peer(
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    peer_ip: Ipv4Addr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    let runtime_clone = Arc::clone(&runtime);
                    tokio::spawn(async move {
                        let peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(peer_ip), 52400),
                            terminated_tls: false,
                        };
                        let service = service_fn(move |request| {
                            handle_proxy_request(Arc::clone(&runtime_clone), peer, None, request)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn streaming_html_head_sdk_auto_injection_honors_csp_deduplication_compression_and_site_scope()
-> TestResult {
    let web_listener = TcpListener::bind("127.0.0.1:0").await?;
    let web_addr = web_listener.local_addr()?;
    let other_listener = TcpListener::bind("127.0.0.1:0").await?;
    let other_addr = other_listener.local_addr()?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_frontend_origin(web_listener, shutdown_rx.clone());
    spawn_frontend_origin(other_listener, shutdown_rx.clone());

    let master = MasterSecret::from_bytes([0x6E; 32]);
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    fp_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip, deflate, br, zstd"),
    );
    let fingerprint = extract_protocol_fingerprint(None, false, &fp_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pass_token = mint_pass_cookie(
        &master,
        now_unix,
        14_400,
        0xCAFE_0001_2026_9999,
        fingerprint.proto_hash,
    );
    let cookie_header = format!("__sg_pass={pass_token}");

    let mut config = SilkGateConfig::default_local();
    config.security.protection_mode = ProtectionMode::Enforce;
    config.security.cookie_domain = Some(String::from("example.test"));
    config.security.auto_inject_sdk = true;
    config.server.target = format!("http://{web_addr}");
    config.sites = vec![
        SiteConfig {
            host: String::from("www.example.test"),
            target: format!("http://{web_addr}"),
            preserve_host: Some(true),
            target_host: None,
            target_sni: None,
            cert_file: None,
            key_file: None,
        },
        SiteConfig {
            host: String::from("blog.tenant.test"),
            target: format!("http://{other_addr}"),
            preserve_host: Some(true),
            target_host: None,
            target_sni: None,
            cert_file: None,
            key_file: None,
        },
    ];
    config.routes = vec![
        RouteRule {
            host: Some(String::from("api.example.test")),
            pattern: String::from("/v1/*"),
            level: RouteGateLevel::Silent,
            session_rpm: None,
            require_dynamic_sig: true,
        },
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let store = Arc::new(ConfigStore::in_memory(config)?);
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        metrics,
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_proxy_with_peer(
        proxy_listener,
        Arc::clone(&runtime),
        Ipv4Addr::new(198, 51, 100, 77),
        shutdown_rx,
    );

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. HTML navigation on sibling frontend `www.example.test` (sharing signing scope with `api.example.test`):
    let html_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::IF_NONE_MATCH, "\"home-v1\"")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(html_res.status(), StatusCode::OK);
    assert_eq!(
        html_res
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some("W/\"home-v1-sg\"")
    );
    assert!(!html_res.headers().contains_key(header::ACCEPT_RANGES));
    assert!(!html_res.headers().contains_key(header::CONTENT_LENGTH));
    let html_body = String::from_utf8(html_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(html_body.contains("Frontend ae=false"));
    assert!(html_body.contains(
        "<script src=\"/__silkgate/sdk.js\"></script><script type=\"module\" src=\"/app.js\"></script>"
    ));

    // Steady-state revalidation with `If-None-Match: W/"home-v1-sg"` preserves `304 Not Modified` + `ETag: W/"home-v1-sg"`:
    let not_modified_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::IF_NONE_MATCH, "W/\"home-v1-sg\"")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(not_modified_res.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        not_modified_res
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some("W/\"home-v1-sg\"")
    );

    // 2. Static `.js` subresource keeps `Accept-Encoding` untouched (`x-origin-saw-accept-encoding: true`):
    let js_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/app.js"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        js_res
            .headers()
            .get("x-origin-saw-accept-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // 3. CSP `'nonce-...'` page receives matching `<script nonce="N0nc3T0k3n==" src="/__silkgate/sdk.js"></script>`,
    //    while hash-only `script-src 'sha256-...'` skips cleanly without triggering browser CSP violations:
    let csp_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/csp-nonce"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let csp_body = String::from_utf8(csp_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(csp_body.contains(
        "<script nonce=\"N0nc3T0k3n==\" src=\"/__silkgate/sdk.js\"></script><script nonce=\"N0nc3T0k3n==\" src=\"/app.js\"></script>"
    ));

    let hash_csp_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/csp-hash-only"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let hash_csp_body = String::from_utf8(
        hash_csp_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!hash_csp_body.contains("/__silkgate/sdk.js"));
    assert!(hash_csp_body.contains("<body>hash</body>"));

    // 4. Deduplication, forced gzip passthrough, and unrelated co-hosted domain (`blog.tenant.test`) isolation:
    let dedup_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/already-has-sdk"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let dedup_body = String::from_utf8(dedup_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(dedup_body.matches("/__silkgate/sdk.js").count(), 1);

    let gzip_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/forced-gzip"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let gzip_bytes = gzip_res.into_body().collect().await?.to_bytes();
    assert_eq!(&gzip_bytes[..], b"\x1f\x8b\x08\x00fakegzip");

    let other_tenant_html = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/"))
                .header(header::HOST, "blog.tenant.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let other_body = String::from_utf8(
        other_tenant_html
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!other_body.contains("/__silkgate/sdk.js"));
    assert!(other_body.contains("Frontend ae=true"));

    // 5. Oversized `> 256 KiB` single-frame HTML responses split cleanly at the `16 KiB` scan bound
    //    with zero byte loss or truncation (both with `<head>` injection and passthrough without `<head>`):
    let big_injected_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/oversized-frame-head"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let big_injected_body = String::from_utf8(
        big_injected_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(
        big_injected_body.contains(
            "<script src=\"/__silkgate/sdk.js\"></script><script src=\"/app.js\"></script>"
        )
    );
    assert_eq!(big_injected_body.matches('X').count(), 256 * 1024);
    assert!(big_injected_body.ends_with("<!--TAIL-END--></body></html>"));

    let big_no_head_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/oversized-frame-no-head"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let big_no_head_body = String::from_utf8(
        big_no_head_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!big_no_head_body.contains("/__silkgate/sdk.js"));
    assert_eq!(big_no_head_body.matches('Y').count(), 256 * 1024);
    assert!(big_no_head_body.ends_with("<!--FRAG-END--></div>"));

    // 6. Foreign `<base href="https://attacker.example/sub/">` with CSP `'nonce-...' 'strict-dynamic'`
    //    injects `<script nonce="B4s3N0nc3==" src="/__silkgate/sdk.js"></script>` strictly BEFORE `<base>`:
    let foreign_base_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/csp-foreign-base"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("sec-fetch-mode", "navigate")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let foreign_base_body = String::from_utf8(
        foreign_base_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(
        foreign_base_body.contains(
            "<meta charset=\"utf-8\"><script nonce=\"B4s3N0nc3==\" src=\"/__silkgate/sdk.js\"></script><base href=\"https://attacker.example/sub/\">"
        ),
        "injected nonce SDK script must precede `<base>`, got: {foreign_base_body}"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
