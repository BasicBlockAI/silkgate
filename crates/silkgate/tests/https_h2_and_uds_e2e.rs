//! End-to-end tests for Standalone `Rustls` TLS 1.3 + `HTTP/2` (`h2` ALPN, `:authority`, RFC 9113
//! §8.2.3 split-cookie coalescing, Tier-1 `ClientHello` binding) and Zero-Port `Unix Domain Socket
//! Listener -> Unix Domain Socket Origin` chaining (`HTTP`, `SSE`, `101 WebSocket`).

mod common;

use std::convert::Infallible;
use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::server::Acceptor as RustlsAcceptor;
use silkgate::config::{ConfigStore, MasterSecret, SilkGateConfig};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::{NativeTlsProfile, extract_protocol_fingerprint};
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::{load_rustls_server_config, serve_tcp_listener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::LazyConfigAcceptor;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0";
const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
const MODERN_ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

async fn capture_client_tls_profile(
    connector: &tokio_rustls::TlsConnector,
) -> Result<NativeTlsProfile, Box<dyn Error + Send + Sync>> {
    let (client_io, server_io) = tokio::io::duplex(16_384);
    let connector_clone = connector.clone();
    let client_task = tokio::spawn(async move {
        let server_name = rustls::pki_types::ServerName::try_from("www.example.com")
            .map_err(|err| err.to_string())?;
        let _ = connector_clone
            .connect(server_name, client_io)
            .await
            .map_err(|err| err.to_string())?;
        Ok::<(), String>(())
    });

    let acceptor = LazyConfigAcceptor::new(RustlsAcceptor::default(), server_io);
    let start = acceptor.await?;
    let profile = NativeTlsProfile::from_client_hello(&start.client_hello());
    drop(start);
    let _ = client_task.await;
    Ok(profile)
}

fn handle_echo_origin_request(mut request: Request<Incoming>) -> Response<Full<Bytes>> {
    if request.uri().path() == "/ws" {
        let on_upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut tunnel = TokioIo::new(upgraded);
                let mut buffer = [0_u8; 64];
                if let Ok(read_len) = tunnel.read(&mut buffer).await {
                    let received = buffer.get(..read_len).unwrap_or(&[]);
                    let mut reply = b"uds-ws:".to_vec();
                    reply.extend_from_slice(received);
                    let _ = tunnel.write_all(&reply).await;
                    let _ = tunnel.shutdown().await;
                }
            }
        });
        return Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    if request.uri().path() == "/sse" {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Full::new(Bytes::from_static(
                b"data: token-1\n\ndata: token-2\n\n",
            )))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    let read_header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
    };
    let cookie_header_count = request.headers().get_all(header::COOKIE).iter().count();
    let summary = format!(
        "host={}|xfp={}|xrip={}|cookie_lines={}|cookie={}|path={}",
        read_header(header::HOST.as_str()),
        read_header("x-forwarded-proto"),
        read_header("x-real-ip"),
        cookie_header_count,
        read_header(header::COOKIE.as_str()),
        request.uri().path(),
    );
    Response::new(Full::new(Bytes::from(summary)))
}

fn spawn_tcp_echo_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|request| {
                            std::future::ready(Ok::<_, Infallible>(handle_echo_origin_request(request)))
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
async fn standalone_rustls_https_http2_h2_mints_secure_cookie_coalesces_cookies_and_enforces_tier1_binding()
-> TestResult {
    let dir = common::TempTestDir::new("h2-standalone")?;
    let cert = rcgen::generate_simple_self_signed(vec![
        String::from("www.example.com"),
        String::from("api.example.com"),
    ])?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.signing_key.serialize_pem())?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_tcp_echo_origin(origin_listener, shutdown_rx.clone());

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.security.cookie_domain = Some(String::from("example.com"));
    let tls_server_config = load_rustls_server_config(&cert_path, &key_path)?;
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        MasterSecret::from_bytes([0x4A; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let https_listener = TcpListener::bind("127.0.0.1:0").await?;
    let https_addr = https_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(
            https_listener,
            Some(tls_server_config),
            runtime,
            shutdown_rx,
        )
        .await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(
        cert.cert.der().to_vec(),
    ))?;
    let mut h2_client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    h2_client_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(h2_client_tls));

    let captured_tls = capture_client_tls_profile(&connector).await?;
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(FIREFOX_UA));
    fp_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(MODERN_ACCEPT_ENCODING),
    );
    let tier1_fp = extract_protocol_fingerprint(Some(&captured_tls), false, &fp_headers, None);
    let master = MasterSecret::from_bytes([0x4A; 32]);
    let aging_token = mint_pass_cookie(
        &master,
        current_unix_secs().saturating_sub(9_000),
        14_400,
        0x4A4A_0001,
        tier1_fp.proto_hash,
    );
    let aging_pair = format!("__sg_pass={aging_token}");

    let tcp = TcpStream::connect(https_addr).await?;
    let server_name = rustls::pki_types::ServerName::try_from("www.example.com")?;
    let tls_stream = connector.connect(server_name, tcp).await?;
    let (_, tls_session) = tls_stream.get_ref();
    assert_eq!(tls_session.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut h2_sender, h2_connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await?;
    tokio::spawn(async move {
        let _ = h2_connection.await;
    });

    // 1. Unauthenticated HTTP/2 navigation (`:authority` only) returns challenge HTML, and half-TTL navigation
    //    silently renews `; Secure; Domain=example.com` from `:authority`:
    let pass_pair = renew_pass_cookie_over_h2(&mut h2_sender, &aging_pair).await?;

    // 3. Forward over HTTP/2 to sibling subdomain `api.example.com` with RFC 9113 §8.2.3 split `cookie:` headers + SSE:
    let mut split_request = Request::builder()
        .method(Method::GET)
        .uri("https://api.example.com/v1/session")
        .header(header::USER_AGENT, FIREFOX_UA)
        .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
        .body(Full::new(Bytes::new()))?;
    split_request
        .headers_mut()
        .append(header::COOKIE, HeaderValue::from_static("app_sid=alice_42"));
    split_request
        .headers_mut()
        .append(header::COOKIE, HeaderValue::from_str(&pass_pair)?);
    let proxied_response = h2_sender.send_request(split_request).await?;
    assert_eq!(proxied_response.status(), StatusCode::OK);
    let proxied_text = String::from_utf8(
        proxied_response
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(proxied_text.contains("host=api.example.com|xfp=https|"));
    assert!(proxied_text.contains("|cookie_lines=1|"));
    assert!(proxied_text.contains(&format!("cookie=app_sid=alice_42; {pass_pair}|")));

    let sse_response = h2_sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://api.example.com/sse")
                .header(header::USER_AGENT, FIREFOX_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &pass_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sse_response.status(), StatusCode::OK);
    let sse_text = String::from_utf8(
        sse_response
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert_eq!(sse_text, "data: token-1\n\ndata: token-2\n\n");

    // 4. Red Team: exporting that Tier-1 TLS-bound cookie to a client offering a different `ClientHello` cipher list fails:
    verify_tier1_cipher_mismatch_rejected(https_addr, roots, &pass_pair).await?;

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

async fn renew_pass_cookie_over_h2(
    h2_sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    aging_pair: &str,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let unauth_nav = h2_sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://www.example.com/feed?topic=rust&sort=top")
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .header(header::USER_AGENT, FIREFOX_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(unauth_nav.status(), StatusCode::OK);
    let unauth_html =
        String::from_utf8(unauth_nav.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(unauth_html.contains("/feed?topic=rust"));
    assert!(!unauth_html.contains("cookie_lines="));

    let renew_nav = h2_sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://www.example.com/feed")
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .header(header::USER_AGENT, FIREFOX_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, aging_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(renew_nav.status(), StatusCode::OK);
    let raw_set_cookie = renew_nav
        .headers()
        .get(header::SET_COOKIE)
        .ok_or("missing Set-Cookie over h2")?
        .to_str()?
        .to_owned();
    assert!(raw_set_cookie.contains("; Secure"));
    assert!(raw_set_cookie.contains("; Domain=example.com"));
    Ok(raw_set_cookie
        .split(';')
        .next()
        .ok_or("empty cookie pair")?
        .to_owned())
}

async fn verify_tier1_cipher_mismatch_rejected(
    https_addr: std::net::SocketAddr,
    roots: rustls::RootCertStore,
    pass_pair: &str,
) -> TestResult {
    let default_provider = rustls::crypto::aws_lc_rs::default_provider();
    let single_suite = default_provider
        .cipher_suites
        .iter()
        .copied()
        .find(|suite| u16::from(suite.suite()) == 0x1301)
        .ok_or("missing TLS_AES_128_GCM_SHA256")?;
    let custom_provider = rustls::crypto::CryptoProvider {
        cipher_suites: vec![single_suite],
        ..default_provider
    };
    let mut forged_tls = rustls::ClientConfig::builder_with_provider(Arc::new(custom_provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    forged_tls.alpn_protocols = vec![b"h2".to_vec()];
    let forged_stream = tokio_rustls::TlsConnector::from(Arc::new(forged_tls))
        .connect(
            rustls::pki_types::ServerName::try_from("api.example.com")?,
            TcpStream::connect(https_addr).await?,
        )
        .await?;
    let (mut forged_h2, forged_connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(forged_stream))
            .await?;
    tokio::spawn(async move {
        let _ = forged_connection.await;
    });
    let exported_response = forged_h2
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://api.example.com/v1/session")
                .header(header::ACCEPT, "application/json")
                .header(header::USER_AGENT, FIREFOX_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, pass_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(exported_response.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_listener_to_unix_socket_origin_full_challenge_sse_and_websocket_chain()
-> TestResult {
    let dir = common::TempTestDir::new("uds-to-uds")?;
    let origin_sock = dir.join("origin.sock");
    let gateway_sock = dir.join("silkgate.sock");

    let origin_uds = tokio::net::UnixListener::bind(&origin_sock)?;
    let (shutdown_tx, mut origin_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = origin_rx.changed() => break,
                Ok((stream, _)) = origin_uds.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|request| {
                            std::future::ready(Ok::<_, Infallible>(handle_echo_origin_request(request)))
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });

    let master = MasterSecret::from_bytes([0x5B; 32]);
    let mut fp_headers = HeaderMap::new();
    fp_headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    fp_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(MODERN_ACCEPT_ENCODING),
    );
    let tier3_fp = extract_protocol_fingerprint(None, true, &fp_headers, None);
    let aging_uds_cookie = format!(
        "__sg_pass={}",
        mint_pass_cookie(
            &master,
            current_unix_secs().saturating_sub(9_000),
            14_400,
            0x5B5B_0002,
            tier3_fp.proto_hash,
        )
    );

    let mut config = SilkGateConfig::default_local();
    config.server.unix_socket = Some(gateway_sock.clone());
    config.server.target = format!("unix://{}", origin_sock.display());
    config.security.cookie_domain = Some(String::from("example.com"));

    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let gateway_sock_clone = gateway_sock.clone();
    let proxy_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let _ =
            silkgate::proxy::listener::serve_unix_socket(&gateway_sock_clone, runtime, proxy_rx)
                .await;
    });
    for _ in 0..30 {
        if gateway_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let uds_stream = tokio::net::UnixStream::connect(&gateway_sock).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(uds_stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    // 1. Unauthenticated navigation over Unix socket listener returns challenge HTML:
    let challenge_response = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/chat?room=general")
                .header(header::HOST, "chat.example.com")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header("x-forwarded-for", "66.249.66.1, 198.51.100.55")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-host", "chat.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(challenge_response.status(), StatusCode::OK);
    let challenge_html = String::from_utf8(
        challenge_response
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(!challenge_html.contains("xrip=198.51.100.55"));

    // 2. Verified HTTP forwarding + silent renewal (`; Secure; Domain=example.com`) across `UnixListener -> UnixStream`:
    let app_response = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/chat")
                .header(header::HOST, "chat.example.com")
                .header(header::ACCEPT, "text/html")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, &aging_uds_cookie)
                .header("x-forwarded-for", "198.51.100.55")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-host", "chat.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(app_response.status(), StatusCode::OK);
    let set_cookie = app_response
        .headers()
        .get(header::SET_COOKIE)
        .ok_or("missing Set-Cookie on UDS listener")?
        .to_str()?
        .to_owned();
    assert!(set_cookie.contains("; Secure"));
    assert!(set_cookie.contains("; Domain=example.com"));
    let cookie_pair = set_cookie
        .split(';')
        .next()
        .ok_or("empty UDS cookie")?
        .to_owned();
    let app_body = String::from_utf8(
        app_response
            .into_body()
            .collect()
            .await?
            .to_bytes()
            .to_vec(),
    )?;
    assert!(app_body.contains("host=chat.example.com|xfp=https|xrip=198.51.100.55|"));

    // 3. Bidirectional `101 WebSocket` upgrade across `UnixListener -> UnixStream`:
    verify_uds_websocket_tunnel(&gateway_sock, &cookie_pair).await?;

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
async fn verify_uds_websocket_tunnel(
    gateway_sock: &std::path::Path,
    cookie_pair: &str,
) -> TestResult {
    let ws_uds = tokio::net::UnixStream::connect(gateway_sock).await?;
    let (mut ws_sender, ws_connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(ws_uds)).await?;
    tokio::spawn(async move {
        let _ = ws_connection.with_upgrades().await;
    });
    let mut ws_response = ws_sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/ws")
                .header(header::HOST, "chat.example.com")
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, MODERN_ACCEPT_ENCODING)
                .header(header::COOKIE, cookie_pair)
                .header("x-forwarded-for", "198.51.100.55")
                .header("x-forwarded-proto", "https")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(ws_response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut upgraded_io = TokioIo::new(hyper::upgrade::on(&mut ws_response).await?);
    upgraded_io.write_all(b"zero-port-ping").await?;
    let mut reply_buffer = Vec::new();
    upgraded_io.read_to_end(&mut reply_buffer).await?;
    assert_eq!(String::from_utf8(reply_buffer)?, "uds-ws:zero-port-ping");
    Ok(())
}
