//! End-to-end deployment topology tests covering standalone `Rustls` HTTPS (`X25519MLKEM768`), Unix sockets, and Nginx Tier-2 `ForwardAuth`.

mod common;

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::listener::{load_rustls_server_config, serve_tcp_listener};
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
const CHROME_ACCEPT_ENC: &str = "gzip, deflate, br, zstd";

#[tokio::test]
async fn nginx_tier2_forward_auth_mints_and_verifies_without_tier_mismatch_loop() -> TestResult {
    let store = Arc::new(ConfigStore::in_memory(SilkGateConfig::default_local())?);
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        MasterSecret::from_bytes([0x44; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime, shutdown_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base = format!("http://{addr}");

    // 1. Initial `ForwardAuth` subrequest: HTML page navigation emits `x-silkgate-challenge-url`,
    //    whereas AJAX `fetch/XHR` (`Accept: application/json`) omits `x-silkgate-challenge-url` so Nginx returns `403 JSON`!
    let auth_nav = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/__silkgate/auth"))
        .header("x-original-uri", "/dashboard?tab=metrics&range=24h")
        .header("x-original-method", "GET")
        .header(header::ACCEPT, "text/html,application/xhtml+xml")
        .header(header::USER_AGENT, CHROME_UA)
        .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
        .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
        .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519")
        .header("x-silkgate-http-proto", "HTTP/2.0")
        .body(Full::new(Bytes::new()))?;
    let auth_nav_res = client.request(auth_nav).await?;
    assert_eq!(auth_nav_res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        auth_nav_res
            .headers()
            .get("x-silkgate-challenge-url")
            .and_then(|v| v.to_str().ok()),
        Some("/__silkgate/challenge?return_to=/dashboard?tab=metrics&range=24h")
    );

    let auth_xhr = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/__silkgate/auth"))
        .header("x-original-uri", "/api/v1/profile")
        .header("x-original-method", "GET")
        .header(header::ACCEPT, "application/json")
        .header("sec-fetch-mode", "cors")
        .header(header::USER_AGENT, CHROME_UA)
        .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
        .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
        .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519")
        .header("x-silkgate-http-proto", "HTTP/2.0")
        .body(Full::new(Bytes::new()))?;
    let auth_xhr_res = client.request(auth_xhr).await?;
    assert_eq!(auth_xhr_res.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !auth_xhr_res
            .headers()
            .contains_key("x-silkgate-challenge-url")
    );

    // 2. `/__silkgate/challenge` serves multi-param Nginx `$request_uri` return target cleanly:
    let chal_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "{base}/__silkgate/challenge?return_to=/dashboard?tab=metrics&range=24h"
                ))
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
                .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
                .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519")
                .header("x-silkgate-http-proto", "HTTP/2.0")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(chal_res.status(), StatusCode::OK);
    let html = String::from_utf8(chal_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(html.contains(r"/dashboard?tab=metrics\u0026range=24h"));

    let mut tier2_headers = HeaderMap::new();
    tier2_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    tier2_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(CHROME_ACCEPT_ENC),
    );
    tier2_headers.insert(
        "x-silkgate-tls-ciphers",
        HeaderValue::from_static("TLS_AES_128_GCM_SHA256"),
    );
    tier2_headers.insert(
        "x-silkgate-tls-curves",
        HeaderValue::from_static("X25519MLKEM768:X25519"),
    );
    tier2_headers.insert(
        "x-silkgate-http-proto",
        HeaderValue::from_static("HTTP/2.0"),
    );
    let tier2_fp = extract_protocol_fingerprint(None, true, &tier2_headers, None);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let tier2_token = mint_pass_cookie(
        &MasterSecret::from_bytes([0x44; 32]),
        now_unix,
        14_400,
        0x5566_7788_99AA_BBCC,
        tier2_fp.proto_hash,
    );
    let tier2_cookie = format!("__sg_pass={tier2_token}");

    // 3. Subsequent `ForwardAuth` subrequest with Tier-2 cookie + Nginx TLS headers -> 200 OK (zero loop!).
    let auth_ok = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/__silkgate/auth"))
        .header("x-original-uri", "/dashboard")
        .header("x-original-method", "GET")
        .header(header::USER_AGENT, CHROME_UA)
        .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
        .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
        .header("x-silkgate-tls-curves", "X25519MLKEM768:X25519")
        .header("x-silkgate-http-proto", "HTTP/2.0")
        .header(header::COOKIE, &tier2_cookie)
        .body(Full::new(Bytes::new()))?;
    assert_eq!(client.request(auth_ok).await?.status(), StatusCode::OK);

    // 4. Exporting that Tier-2 Chrome cookie to a Python/OpenSSL stack fails Tier-2 binding (401)!
    let auth_spoof = Request::builder()
        .method(Method::GET)
        .uri(format!("{base}/__silkgate/auth"))
        .header("x-original-uri", "/dashboard")
        .header("x-original-method", "GET")
        .header(header::USER_AGENT, CHROME_UA)
        .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
        .header("x-silkgate-tls-ciphers", "TLS_AES_128_GCM_SHA256")
        .header("x-silkgate-tls-curves", "P-256:P-384")
        .header("x-silkgate-http-proto", "HTTP/1.1")
        .header(header::COOKIE, &tier2_cookie)
        .body(Full::new(Bytes::new()))?;
    assert_eq!(
        client.request(auth_spoof).await?.status(),
        StatusCode::UNAUTHORIZED
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn standalone_rustls_https_post_quantum_and_unix_socket_listeners_work() -> TestResult {
    let cert = rcgen::generate_simple_self_signed(vec![String::from("localhost")])?;
    let dir = common::TempTestDir::new("tls-topology")?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.signing_key.serialize_pem())?;

    let tls_server_cfg = load_rustls_server_config(&cert_path, &key_path)?;

    let store = Arc::new(ConfigStore::in_memory(SilkGateConfig::default_local())?);
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        MasterSecret::from_bytes([0x77; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;
    let tls_runtime = Arc::clone(&runtime);
    let tls_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(
            tls_listener,
            Some(tls_server_cfg),
            tls_runtime,
            tls_shutdown,
        )
        .await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(
        cert.cert.der().to_vec(),
    ))?;
    let client_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(client_tls);
    let tcp = TcpStream::connect(tls_addr).await?;
    let domain = rustls::pki_types::ServerName::try_from("localhost")?;
    let tls_stream = connector.connect(domain, tcp).await?;

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("/__silkgate/healthz")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))?;
    let res = sender.send_request(req).await?;
    assert_eq!(res.status(), StatusCode::OK);

    #[cfg(unix)]
    {
        let sock_path = dir.join("silkgate.sock");
        let uds_path_clone = sock_path.clone();
        let uds_runtime = Arc::clone(&runtime);
        let uds_shutdown = shutdown_rx;
        tokio::spawn(async move {
            let _ = silkgate::proxy::listener::serve_unix_socket(
                &uds_path_clone,
                uds_runtime,
                uds_shutdown,
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        let uds_stream = tokio::net::UnixStream::connect(&sock_path).await?;
        let (mut uds_sender, uds_conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(uds_stream)).await?;
        tokio::spawn(async move {
            let _ = uds_conn.await;
        });
        let uds_response = uds_sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("/__silkgate/healthz")
                    .header(header::HOST, "localhost")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(uds_response.status(), StatusCode::OK);
    }

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn format_origin_echo(headers: &HeaderMap, body_len: usize) -> String {
    let hdr = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    format!(
        "xff={}|xfh={}|xrip={}|fwd={}|cf={}|auth={}|hop={}|cl={}|blen={body_len}",
        hdr("x-forwarded-for"),
        hdr("x-forwarded-host"),
        hdr("x-real-ip"),
        hdr("forwarded"),
        hdr("cf-connecting-ip"),
        hdr(header::AUTHORIZATION.as_str()),
        hdr("x-custom-hop"),
        hdr(header::CONTENT_LENGTH.as_str()),
    )
}

#[tokio::test]
async fn untrusted_public_peer_xff_and_xfh_spoofing_is_stripped_before_reaching_upstream()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let smuggled_hits = Arc::new(AtomicU64::new(0));
    let smuggled_for_origin = Arc::clone(&smuggled_hits);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = origin_listener.accept() => {
                    let smuggled = Arc::clone(&smuggled_for_origin);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let smuggled = Arc::clone(&smuggled);
                            async move {
                                if req.uri().query() == Some("smuggled=1") {
                                    smuggled.fetch_add(1, Ordering::Relaxed);
                                }
                                let (parts, incoming) = req.into_parts();
                                let bytes = incoming
                                    .collect()
                                    .await
                                    .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
                                let body = format_origin_echo(&parts.headers, bytes.len());
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                            }
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.routes
        .insert(0, RouteRule::new("/echo", RouteGateLevel::Exempt));
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(cfg)?),
        MasterSecret::from_bytes([0x88; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    // Simulate a public internet client (`203.0.113.99`) connecting directly to Standalone SilkGate:
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let mut proxy_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = proxy_rx.changed() => break,
                Ok((stream, _)) = proxy_listener.accept() => {
                    let rt = Arc::clone(&runtime);
                    tokio::spawn(async move {
                        let untrusted_peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 51234),
                            terminated_tls: true,
                        };
                        let svc = service_fn(move |req| {
                            handle_proxy_request(Arc::clone(&rt), untrusted_peer, None, req)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    // 1a. Raw TCP `CL.CL` Duplicate `Content-Length` & `HTTP/1.0 + Transfer-Encoding` smuggling packets
    //     MUST be rejected with `400 Bad Request`!
    for hard_400_packet in [
        "GET /echo?smuggled=1 HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 4\r\nContent-Length: 0\r\n\r\nABCD",
        "POST /echo?smuggled=1 HTTP/1.0\r\nHost: app.example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ] {
        let mut raw_sock = TcpStream::connect(proxy_addr).await?;
        raw_sock.write_all(hard_400_packet.as_bytes()).await?;
        let mut buf = [0_u8; 256];
        let n = raw_sock.read(&mut buf).await?;
        let reply = std::str::from_utf8(buf.get(..n).unwrap_or(&[]))?;
        assert!(
            reply.is_empty() || reply.contains(" 400 "),
            "expected 400 rejection on malformed framing packet, got: {reply}"
        );
    }

    // 1b. Raw TCP `CL.TE` HTTP Request Smuggling with embedded second request (`GET /echo?smuggled=1`):
    //     Hyper enforces RFC 9112 §6.3 Rule 3: strips `Content-Length: 56`, parses `0\r\n\r\n` (`0` body bytes),
    //     forces `connection: close`, and discards the smuggled pipelined request (`smuggled_hits == 0`)!
    let cl_te_smuggle = "POST /echo HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 56\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /echo?smuggled=1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    let mut smuggle_sock = TcpStream::connect(proxy_addr).await?;
    smuggle_sock.write_all(cl_te_smuggle.as_bytes()).await?;
    let mut smuggle_buf = Vec::new();
    smuggle_sock.read_to_end(&mut smuggle_buf).await?;
    let smuggle_reply = String::from_utf8(smuggle_buf)?;
    let reply_lower = smuggle_reply.to_ascii_lowercase();
    assert!(
        reply_lower.contains("connection: close") || reply_lower.contains(" 400 "),
        "CL.TE socket must force connection: close or 400, got: {smuggle_reply}"
    );
    assert!(
        !smuggle_reply.contains("cl=56") && smuggle_reply.contains("blen=0"),
        "conflicting Content-Length or smuggled body leaked upstream: {smuggle_reply}"
    );
    assert_eq!(
        smuggled_hits.load(Ordering::Relaxed),
        0,
        "smuggled pipelined GET request reached upstream origin!"
    );

    // 2. End-to-end `Connection:` stripping abuse (`RUSTSEC-2026-0390`) + RFC 7239 `Forwarded:` + `CF-Connecting-IP`:
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/echo"))
                .header(header::HOST, "app.example.com")
                .header(header::AUTHORIZATION, "Bearer keep-me")
                .header(
                    header::CONNECTION,
                    "authorization, x-forwarded-for, x-real-ip, x-custom-hop",
                )
                .header("x-custom-hop", "must-be-dropped")
                .header("forwarded", "for=127.0.0.1;host=evil.internal;proto=https")
                .header("cf-connecting-ip", "127.0.0.1")
                .header("x-forwarded-for", "127.0.0.1, 10.0.0.9")
                .header("x-forwarded-host", "evil.internal")
                .header("x-real-ip", "127.0.0.1")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let text = String::from_utf8(res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(
        text,
        "xff=203.0.113.99|xfh=app.example.com|xrip=203.0.113.99|fwd=|cf=|auth=Bearer keep-me|hop=|cl=|blen=0"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
