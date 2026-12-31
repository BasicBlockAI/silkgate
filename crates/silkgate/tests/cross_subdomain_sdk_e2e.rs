//! End-to-end Red/Blue integration tests for Cross-Subdomain Dynamic API Signing
//! (`www.example.test` -> `api.example.test`), OWASP sibling CORS preflight/response collaboration,
//! multi-tenant virtual-host enumeration isolation, and Tier-3 CDN -> Direct-TLS Tier-2 protocol fallback.

use std::convert::Infallible;
use std::error::Error;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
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
use silkgate::core::api_shield::SdkInitMaterial;
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::trusted_ip::PeerTransport;
use silkgate_proto::api_sig::{
    ApiSigClaims, ApiSigKeySchedule, compute_request_target_hash_with_host, seal_api_request_sig,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";

fn parse_u64_hex(hex: &str) -> u64 {
    u64::from_str_radix(hex, 16).unwrap_or(0)
}

fn mint_wire_sig_from_material(
    material: &SdkInitMaterial,
    method: &str,
    host: &str,
    path: &str,
    query: Option<&str>,
    seq: u32,
    include_ticket: bool,
) -> String {
    let schedule = ApiSigKeySchedule {
        key_k0: parse_u64_hex(&material.k0_hex),
        key_k1: parse_u64_hex(&material.k1_hex),
        opcode_map_le: parse_u64_hex(&material.map_hex),
        program_lo_le: parse_u64_hex(&material.prog_lo_hex),
        program_hi_le: parse_u64_hex(&material.prog_hi_hex),
    };
    let target_hash = compute_request_target_hash_with_host(method, Some(host), path, query);
    let sealed = seal_api_request_sig(
        schedule,
        ApiSigClaims {
            epoch_lsb: material.epoch_lsb,
            webdriver_flagged: false,
            human_idle_secs: 1,
            timestamp_unix: u32::try_from(material.server_unix).unwrap_or(0),
            tab_id: 0x55AA_1122,
            seq,
        },
        target_hash,
    );
    let mut sig_hex = String::with_capacity(64);
    for &byte in &sealed {
        let _ = write!(sig_hex, "{byte:02x}");
    }
    if include_ticket && let Some(ticket) = material.ticket.as_deref() {
        format!("{ticket}.{sig_hex}")
    } else {
        sig_hex
    }
}

/// Simulates a strict `FastAPI` / Spring / Go `rs/cors` API server that ONLY allows
/// `Origin: http://www.example.test` and application headers `authorization, content-type`,
/// returning `400 Bad Request` if `x-silkgate-sig` ever leaks into `Access-Control-Request-Headers`
/// or actual request headers.
fn spawn_strict_cors_api_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|request: Request<Incoming>| async move {
                            let origin = request
                                .headers()
                                .get(header::ORIGIN)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();

                            if request.method() == Method::OPTIONS {
                                let acrh = request
                                    .headers()
                                    .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                if acrh.to_ascii_lowercase().contains("x-silkgate-sig") {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::BAD_REQUEST)
                                            .body(Full::new(Bytes::from_static(
                                                b"Disallowed CORS preflight header x-silkgate-sig",
                                            )))
                                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                    );
                                }
                                if origin == "http://www.example.test" {
                                    return Ok(
                                        Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .header(
                                                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                                                "http://www.example.test",
                                            )
                                            .header(
                                                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                                                "true",
                                            )
                                            .header(
                                                header::ACCESS_CONTROL_ALLOW_METHODS,
                                                "GET, POST, OPTIONS",
                                            )
                                            .header(
                                                header::ACCESS_CONTROL_ALLOW_HEADERS,
                                                "authorization, content-type",
                                            )
                                            .body(Full::new(Bytes::new()))
                                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                    );
                                }
                                return Ok(
                                    Response::builder()
                                        .status(StatusCode::NO_CONTENT)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                );
                            }

                            let leaked_sig = request.headers().contains_key("x-silkgate-sig");
                            let auth = request
                                .headers()
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let body = format!(
                                "{{\"ok\":true,\"sig_leaked\":{leaked_sig},\"auth\":{auth:?},\"uri\":{:?}}}",
                                request.uri().to_string()
                            );
                            let mut builder = Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json");
                            if origin == "http://www.example.test" {
                                builder = builder
                                    .header(
                                        header::ACCESS_CONTROL_ALLOW_ORIGIN,
                                        "http://www.example.test",
                                    )
                                    .header(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
                            }
                            Ok(builder
                                .body(Full::new(Bytes::from(body)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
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
async fn cross_subdomain_jwt_api_signing_and_cors_collaboration_work_end_to_end() -> TestResult {
    let api_listener = TcpListener::bind("127.0.0.1:0").await?;
    let api_addr = api_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_strict_cors_api_origin(api_listener, shutdown_rx.clone());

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
    config.server.target = format!("http://{api_addr}");
    config.sites = vec![
        SiteConfig {
            host: String::from("www.example.test"),
            target: format!("http://{api_addr}"),
            preserve_host: Some(true),
            target_host: None,
            target_sni: None,
            cert_file: None,
            key_file: None,
        },
        SiteConfig {
            host: String::from("api.example.test"),
            target: format!("http://{api_addr}"),
            preserve_host: Some(true),
            target_host: None,
            target_sni: None,
            cert_file: None,
            key_file: None,
        },
        SiteConfig {
            host: String::from("blog.tenant.test"),
            target: format!("http://{api_addr}"),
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
            session_rpm: Some(3),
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

    // 1. Virtual-Host Enumeration Guard on `/__silkgate/sdk.js`:
    //    `www.example.test` gets `self.__sgDomains=["example.test"];`, while `blog.tenant.test` does NOT!
    let www_sdk_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk.js"))
                .header(header::HOST, "www.example.test")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        www_sdk_res
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, max-age=60")
    );
    let www_sdk_js =
        String::from_utf8(www_sdk_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(www_sdk_js.starts_with("self.__sgDomains=[\"example.test\"];\n"));

    let tenant_sdk_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk.js"))
                .header(header::HOST, "blog.tenant.test")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    let tenant_sdk_js = String::from_utf8(
        tenant_sdk_res
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!tenant_sdk_js.contains("example.test"));

    // 2. `GET /__silkgate/sdk-init` returns `domains` + 60-char `ticket` & honors sibling CORS ONLY for `example.test`:
    let init_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(init_res.status(), StatusCode::OK);
    assert_eq!(
        init_res
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://www.example.test")
    );
    let material: SdkInitMaterial =
        serde_json::from_slice(&init_res.into_body().collect().await?.to_bytes())?;
    assert_eq!(material.domains, vec![String::from("example.test")]);
    assert_eq!(material.ticket.as_deref().map(str::len), Some(60));

    let evil_init_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/sdk-init"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://evil.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &cookie_header)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert!(
        !evil_init_res
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );

    // 3. OWASP Transparent Gateway CORS Preflight (`OPTIONS /v1/chat` on `api.example.test`):
    let preflight_ok = client
        .request(
            Request::builder()
                .method(Method::OPTIONS)
                .uri(format!("http://{proxy_addr}/v1/chat"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "authorization, content-type, x-silkgate-sig",
                )
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(preflight_ok.status(), StatusCode::NO_CONTENT);
    let allow_hdrs = preflight_ok
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(allow_hdrs.contains("authorization") && allow_hdrs.contains("x-silkgate-sig"));

    let preflight_evil = client
        .request(
            Request::builder()
                .method(Method::OPTIONS)
                .uri(format!("http://{proxy_addr}/v1/chat"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://evil.test")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "authorization, x-silkgate-sig",
                )
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert!(
        !preflight_evil
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_HEADERS)
    );

    // 4. JWT / Bearer Mode (ZERO `Cookie` header sent to `api.example.test`!) AND
    //    separate host-only API cookie (`S_api != S_www`) coexistence:
    let separate_api_host_cookie = format!(
        "__sg_pass={}",
        mint_pass_cookie(
            &MasterSecret::from_bytes([0x6E; 32]),
            now_unix,
            14_400,
            0xDEAD_1111_2222_3333,
            fingerprint.proto_hash,
        )
    );
    let sig1 = mint_wire_sig_from_material(
        &material,
        "POST",
        "api.example.test",
        "/v1/chat",
        Some("stream=0"),
        1,
        true,
    );
    let jwt_call_1 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/chat?stream=0"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &separate_api_host_cookie)
                .header(header::AUTHORIZATION, "Bearer jwt-tok-1")
                .header("x-silkgate-sig", &sig1)
                .body(Full::new(Bytes::from_static(b"{\"msg\":\"hi\"}")))?,
        )
        .await?;
    assert_eq!(jwt_call_1.status(), StatusCode::OK);
    assert!(
        jwt_call_1
            .headers()
            .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("x-silkgate-sig-error"))
    );
    let call_1_body =
        String::from_utf8(jwt_call_1.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(call_1_body.contains("\"sig_leaked\":false"));
    assert!(call_1_body.contains("\"auth\":\"Bearer jwt-tok-1\""));

    // Replay is rejected with `403` + `x-silkgate-sig-error: 1` + sibling CORS headers:
    let replay_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/chat?stream=0"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-silkgate-sig", &sig1)
                .body(Full::new(Bytes::from_static(b"{\"msg\":\"hi\"}")))?,
        )
        .await?;
    assert_eq!(replay_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        replay_res
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        replay_res
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://www.example.test")
    );

    // Stuffing the 60-char API ticket into `Cookie: __sg_pass=<ticket>` or replaying onto `blog.tenant.test` MUST fail (`403`):
    let stuffed_ticket_cookie = format!(
        "__sg_pass={}",
        material.ticket.as_deref().unwrap_or_default()
    );
    let stuffed_api_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/app-data"))
                .header(header::HOST, "www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header(header::COOKIE, &stuffed_ticket_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(stuffed_api_res.status(), StatusCode::FORBIDDEN);

    let cross_tenant_sig = mint_wire_sig_from_material(
        &material,
        "POST",
        "blog.tenant.test",
        "/v1/posts",
        None,
        2,
        true,
    );
    let cross_tenant_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/posts"))
                .header(header::HOST, "blog.tenant.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-silkgate-sig", &cross_tenant_sig)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(cross_tenant_res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        cross_tenant_res
            .headers()
            .get("x-silkgate-sig-error")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // 5. `ForwardAuth` (`/__silkgate/auth?mode=redirect`) accepts `<ticket>.<sig>` and enforces `session_rpm = 3`:
    let sig2 = mint_wire_sig_from_material(
        &material,
        "POST",
        "api.example.test",
        "/v1/chat",
        None,
        2,
        true,
    );
    let fwd_ok = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/__silkgate/auth?mode=redirect"))
                .header(header::HOST, "api.example.test")
                .header("x-forwarded-host", "api.example.test")
                .header("x-forwarded-uri", "/v1/chat")
                .header("x-forwarded-method", "POST")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-silkgate-sig", &sig2)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(fwd_ok.status(), StatusCode::OK);

    let sig3 = mint_wire_sig_from_material(
        &material,
        "POST",
        "api.example.test",
        "/v1/chat",
        None,
        3,
        true,
    );
    let call_3 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/chat"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-silkgate-sig", &sig3)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(call_3.status(), StatusCode::OK);

    let sig4 = mint_wire_sig_from_material(
        &material,
        "POST",
        "api.example.test",
        "/v1/chat",
        None,
        4,
        true,
    );
    let call_4_limited = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/v1/chat"))
                .header(header::HOST, "api.example.test")
                .header(header::ORIGIN, "http://www.example.test")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
                .header("x-silkgate-sig", &sig4)
                .body(Full::new(Bytes::from_static(b"{}")))?,
        )
        .await?;
    assert_eq!(call_4_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        call_4_limited
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://www.example.test")
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
