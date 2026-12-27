//! Proxy forwarding-header trust chain, `RFC 6265` cookie parsing, and `WHATWG URL` open-redirect regression suite.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::{
    ProxyRuntime, extract_named_cookie, extract_named_cookies, handle_proxy_request,
    sanitize_return_to,
};
use silkgate::proxy::trusted_ip::{PeerTransport, resolve_client_identity};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

#[test]
fn xff_multi_header_port_stripping_and_malformed_hop_rejection() -> TestResult {
    let mut config = SilkGateConfig::default_local();
    config.server.trusted_proxies = vec![
        "127.0.0.0/8".parse()?,
        "10.0.0.0/8".parse()?,
        "172.16.0.0/12".parse()?,
    ];
    let trusted_peer = PeerTransport::Tcp {
        peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44000),
        terminated_tls: false,
    };

    // 1. Whitespace variations and right-to-left multi-hop trusted proxy stripping:
    let mut hop_headers = HeaderMap::new();
    hop_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("66.249.66.1, 192.0.2.1 ,10.0.0.1,10.0.0.2"),
    );
    let resolved_hop = resolve_client_identity(trusted_peer, &hop_headers, &config);
    assert_eq!(
        resolved_hop.client_ip,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    );

    // 2. Multi-header `X-Forwarded-For` & `X-Forwarded-Proto` (RFC 9110 §5.3 header field order):
    //    Client sends initial `X-Forwarded-For` + `X-Forwarded-Proto: https`;
    //    trusted edge proxy appends second header lines carrying the actual peer IP and `http` scheme.
    let mut multi_headers = HeaderMap::new();
    multi_headers.append("x-forwarded-for", HeaderValue::from_static("66.249.66.1"));
    multi_headers.append(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.42, 10.0.0.5"),
    );
    multi_headers.append("x-forwarded-proto", HeaderValue::from_static("https"));
    multi_headers.append("x-forwarded-proto", HeaderValue::from_static("http"));
    let resolved_multi = resolve_client_identity(trusted_peer, &multi_headers, &config);
    assert_eq!(
        resolved_multi.client_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        "client-supplied first XFF header MUST NOT override proxy-appended second XFF header"
    );
    assert!(
        !resolved_multi.is_https,
        "client-supplied first X-Forwarded-Proto MUST NOT override proxy-appended second header"
    );

    // 3. Optional `:port` on IPv4 and `[ipv6]:port` in `X-Forwarded-For` and `X-Real-IP`:
    let mut ipv4_port_headers = HeaderMap::new();
    ipv4_port_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("66.249.66.1, 203.0.113.99:54321"),
    );
    assert_eq!(
        resolve_client_identity(trusted_peer, &ipv4_port_headers, &config).client_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))
    );

    let mut ipv6_port_headers = HeaderMap::new();
    ipv6_port_headers.insert(
        "x-real-ip",
        HeaderValue::from_static("[2001:db8::42]:61234"),
    );
    assert_eq!(
        resolve_client_identity(trusted_peer, &ipv6_port_headers, &config).client_ip,
        IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>()?)
    );

    // 4. IPv4-mapped IPv6 canonicalization (`::ffff:198.51.100.7` -> `198.51.100.7`):
    let mut mapped_headers = HeaderMap::new();
    mapped_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("::ffff:198.51.100.7, ::ffff:10.0.0.1"),
    );
    assert_eq!(
        resolve_client_identity(trusted_peer, &mapped_headers, &config).client_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
    );

    // 5. Right-to-left evaluation MUST halt on any malformed non-empty token (such as `unknown`
    //    or obfuscated RFC 7239 identifiers) rather than skipping leftward to a client-spoofed IP:
    for malformed in [
        "",
        ",",
        ", ",
        ", invalid-hop",
        "66.249.66.1, malformed",
        "66.249.66.1, unknown",
        "66.249.66.1, _obfuscated, 10.0.0.1",
    ] {
        let mut malformed_headers = HeaderMap::new();
        malformed_headers.insert("x-forwarded-for", HeaderValue::from_str(malformed)?);
        let resolved = resolve_client_identity(trusted_peer, &malformed_headers, &config);
        assert_ne!(
            resolved.client_ip,
            IpAddr::V4(Ipv4Addr::new(66, 249, 66, 1)),
            "malformed XFF `{malformed}` MUST NEVER fall through leftward to spoofed crawler IP"
        );
    }

    Ok(())
}

#[test]
fn rfc6265_cookie_parsing_handles_malformed_pairs_and_quoted_values() {
    let mut headers = HeaderMap::new();
    headers.append("cookie", HeaderValue::from_static("theme=dark; = "));
    headers.append("cookie", HeaderValue::from_static("locale=en-US;   "));
    headers.append("cookie", HeaderValue::from_static("; csrf_hint=ok;"));
    headers.append(
        "cookie",
        HeaderValue::from_static("=; __sg_pass=\"quoted_pass_token_value_60ch\""),
    );
    assert_eq!(extract_named_cookie(&headers, "theme"), Some("dark"));
    assert_eq!(extract_named_cookie(&headers, "locale"), Some("en-US"));
    assert_eq!(extract_named_cookie(&headers, "csrf_hint"), Some("ok"));
    assert_eq!(
        extract_named_cookie(&headers, "__sg_pass"),
        Some("quoted_pass_token_value_60ch")
    );
    let all_passes: Vec<&str> = extract_named_cookies(&headers, "__sg_pass").collect();
    assert_eq!(all_passes, vec!["quoted_pass_token_value_60ch"]);
}

#[test]
fn whatwg_url_return_to_sanitization_blocks_open_redirects() -> TestResult {
    let redirect_inputs = [
        "//evil.example",
        "///evil.example",
        "////evil.example",
        "/\\evil.example",
        "\\/evil.example",
        "/\tevil.example",
        "/\t/evil.example",
        "/\n/evil.example",
        "/\r/evil.example",
        "/ /evil.example",
        "/%09/evil.example",
        "/%2f/evil.example",
        "/%5cevil.example",
        "/..//evil.example",
        "https://evil.example/landing",
        "http://evil.example",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "/@evil.example",
        "/:evil.example",
        "/.evil.example",
        "\u{3000}//evil.example",
        " \t//evil.example",
        "/search?q=</script><script>alert(1)</script>&p=<!--",
        "/docs/guide?tab=1\u{2028}line2\u{2029}para",
    ];

    let mut sanitized_outputs = Vec::with_capacity(redirect_inputs.len());
    for raw in redirect_inputs {
        let sanitized = sanitize_return_to(raw);
        assert!(
            sanitized.starts_with('/'),
            "sanitized `{sanitized}` must start with /"
        );
        assert!(
            !sanitized.starts_with("//"),
            "sanitized `{sanitized}` must not start with //"
        );
        assert!(
            !sanitized.contains('\\'),
            "sanitized `{sanitized}` must not contain \\"
        );
        sanitized_outputs.push(sanitized);
    }

    // Cross-check every sanitized target against Node's standard WHATWG `new URL()` parser:
    let json_payload = serde_json::to_string(&sanitized_outputs)?;
    let node_check = Command::new("node")
        .arg("-e")
        .arg(
            "const list = JSON.parse(process.argv[1]); \
             for (const u of list) { \
               const parsed = new URL(u, 'https://app.example.test'); \
               if (parsed.origin !== 'https://app.example.test' || parsed.host !== 'app.example.test') { \
                 console.error('OPEN REDIRECT:', u, '->', parsed.href); \
                 process.exit(1); \
               } \
             }",
        )
        .arg(&json_payload)
        .output()?;
    assert!(
        node_check.status.success(),
        "WHATWG URL check caught open redirect: {}",
        String::from_utf8_lossy(&node_check.stderr)
    );
    Ok(())
}

#[tokio::test]
async fn forward_auth_full_url_target_and_inline_script_html5_escaping_work() -> TestResult {
    let mut config = SilkGateConfig::default_local();
    config.routes = vec![
        RouteRule::new("/wp-login.php", RouteGateLevel::Checkbox),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        MasterSecret::from_bytes([0x61; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    // 1. Full-URL `X-Forwarded-Uri: https://app.example.test/wp-login.php?redirect=1` preserves deep link & route match:
    let auth_request = Request::builder()
        .method("GET")
        .uri("/__silkgate/auth?dialect=traefik")
        .header(
            "x-forwarded-uri",
            "https://app.example.test/wp-login.php?redirect=1",
        )
        .header("x-forwarded-method", "GET")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "app.example.test")
        .header(header::ACCEPT, "text/html")
        .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0.0.0")
        .body(Full::new(Bytes::new()))?;
    let auth_reply = handle_proxy_request(
        Arc::clone(&runtime),
        PeerTransport::UnixSocket,
        None,
        into_incoming_request(auth_request).await?,
    )
    .await?;
    assert_eq!(auth_reply.status(), StatusCode::FOUND);
    let location = auth_reply
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(
        location.contains("return_to=/wp-login.php?redirect=1"),
        "expected normalized path+query return_to, got `{location}`"
    );

    // 2. HTML5 `<script>` inline JSON escaping blocks `</script>`, `<!--`, `\u2028`, `\u2029` breakouts:
    let breakout_request = Request::builder()
        .method("GET")
        .uri("/__silkgate/challenge?return_to=%2Fwp-login.php%3Fq%3D%3C%2Fscript%3E%3C!--%E2%80%A8")
        .header(header::ACCEPT, "text/html")
        .header(header::USER_AGENT, "Mozilla/5.0 Chrome/135.0.0.0")
        .body(Full::new(Bytes::new()))?;
    let breakout_reply = handle_proxy_request(
        runtime,
        PeerTransport::UnixSocket,
        None,
        into_incoming_request(breakout_request).await?,
    )
    .await?;
    assert_eq!(breakout_reply.status(), StatusCode::OK);
    let html = String::from_utf8(
        breakout_reply
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(
        !html.contains("</script><!--"),
        "unescaped HTML5 script breakout survived in challenge HTML"
    );
    assert!(
        html.contains("\"level\":2"),
        "expected /wp-login.php Checkbox level=2 in challenge boot JSON"
    );
    Ok(())
}

async fn into_incoming_request(
    request: Request<Full<Bytes>>,
) -> TestResult<Request<hyper::body::Incoming>> {
    use hyper::service::service_fn;
    use hyper_util::client::legacy::Client;
    use hyper_util::client::legacy::connect::HttpConnector;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = oneshot::channel::<Request<hyper::body::Incoming>>();
    let sender_cell = Arc::new(tokio::sync::Mutex::new(Some(sender)));

    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let cell = Arc::clone(&sender_cell);
            let service = service_fn(move |incoming: Request<hyper::body::Incoming>| {
                let cell = Arc::clone(&cell);
                async move {
                    if let Some(tx) = cell.lock().await.take() {
                        let _ = tx.send(incoming);
                    }
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::new())))
                }
            });
            let _ = AutoConnBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });

    let (mut parts, body) = request.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    parts.uri = format!("http://{addr}{path_and_query}").parse()?;
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let _ = client.request(Request::from_parts(parts, body)).await?;
    Ok(receiver.await?)
}
