//! End-to-end tests for RFC 6265 `cookie_domain` cross-subdomain sharing, Nginx-style `Host` / `SNI`
//! controls, custom CA & `target_insecure_skip_verify` HTTPS origins, and `unix://` domain-socket upstreams.

mod common;

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::server::Acceptor as RustlsAcceptor;
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::cookie::mint_pass_cookie;
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::listener::{load_rustls_server_config, serve_tcp_listener};
use silkgate::proxy::trusted_ip::PeerTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::LazyConfigAcceptor;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
const CHROME_ACCEPT_ENC: &str = "gzip, deflate, br, zstd";

fn mint_aging_cookie_pair(master: &MasterSecret) -> String {
    let mut headers = HeaderMap::new();
    headers.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(CHROME_ACCEPT_ENC),
    );
    let fingerprint = extract_protocol_fingerprint(None, false, &headers, None);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let token = mint_pass_cookie(
        master,
        now_unix.saturating_sub(9_000),
        14_400,
        0x3131_0099,
        fingerprint.proto_hash,
    );
    format!("__sg_pass={token}")
}

async fn renew_cookie_for_host(
    client: &Client<HttpConnector, Full<Bytes>>,
    base_url: &str,
    aging_cookie_pair: &str,
    host_header: &str,
    extra_forwarded_host: Option<&str>,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let mut request_builder = Request::builder()
        .method(Method::GET)
        .uri(format!("{base_url}/app"))
        .header(header::HOST, host_header)
        .header(header::ACCEPT, "text/html")
        .header(header::USER_AGENT, CHROME_UA)
        .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
        .header(header::COOKIE, aging_cookie_pair);
    if let Some(xfh) = extra_forwarded_host {
        request_builder = request_builder.header("x-forwarded-host", xfh);
    }
    let response = client
        .request(request_builder.body(Full::new(Bytes::new()))?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .ok_or("missing Set-Cookie")?
        .to_str()?
        .to_owned();
    Ok(set_cookie)
}

#[tokio::test]
async fn cross_subdomain_cookie_domain_shares_across_subdomains_and_blocks_host_tossing()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, mut origin_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = origin_rx.changed() => break,
                Ok((stream, _)) = origin_listener.accept() => {
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let seen_host = req
                                .headers()
                                .get(header::HOST)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let seen_xfh = req
                                .headers()
                                .get("x-forwarded-host")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let out = format!("host={seen_host}|xfh={seen_xfh}");
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(out))))
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let master = MasterSecret::from_bytes([0x31; 32]);
    let aging_cookie_pair = mint_aging_cookie_pair(&master);
    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.security.cookie_domain = Some(String::from(".Example.COM"));
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(cfg)?),
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    // Serve as an untrusted direct public listener so we also verify `X-Forwarded-Host` spoofing resistance:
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
                        let public_peer = PeerTransport::Tcp {
                            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)), 42000),
                            terminated_tls: false,
                        };
                        let svc = service_fn(move |req| {
                            handle_proxy_request(Arc::clone(&rt), public_peer, None, req)
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base_url = format!("http://{proxy_addr}");

    // 1. Renew on `www.example.com:8080` -> `Set-Cookie` MUST emit canonical `; Domain=example.com`.
    let set_cookie_www = renew_cookie_for_host(
        &client,
        &base_url,
        &aging_cookie_pair,
        "www.example.com:8080",
        None,
    )
    .await?;
    assert!(
        set_cookie_www.contains("; Domain=example.com"),
        "expected canonical Domain=example.com on subdomain match, got: {set_cookie_www}"
    );
    let cookie_pair = set_cookie_www
        .split(';')
        .next()
        .ok_or("empty cookie pair")?;

    // 2. Replay that cookie directly to sibling subdomain `api.example.com` -> 200 OK + preserved Host!
    let api_res = client
        .request(
            Request::builder()
                .uri(format!("{base_url}/v1/profile"))
                .header(header::HOST, "api.example.com")
                .header(header::USER_AGENT, CHROME_UA)
                .header(header::ACCEPT_ENCODING, CHROME_ACCEPT_ENC)
                .header(header::COOKIE, cookie_pair)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(api_res.status(), StatusCode::OK);
    let api_body = String::from_utf8(api_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(api_body, "host=api.example.com|xfh=api.example.com");

    // 3. Negative: suffix-collision `badexample.com` and untrusted spoofed `X-Forwarded-Host` MUST omit `Domain=`.
    let set_cookie_collision = renew_cookie_for_host(
        &client,
        &base_url,
        &aging_cookie_pair,
        "badexample.com",
        None,
    )
    .await?;
    assert!(
        !set_cookie_collision.contains("Domain="),
        "suffix collision host must never receive Domain=example.com: {set_cookie_collision}"
    );

    let set_cookie_spoofed_xfh = renew_cookie_for_host(
        &client,
        &base_url,
        &aging_cookie_pair,
        "unrelated.org",
        Some("www.example.com"),
    )
    .await?;
    assert!(
        !set_cookie_spoofed_xfh.contains("Domain="),
        "untrusted X-Forwarded-Host must never trigger Domain=example.com: {set_cookie_spoofed_xfh}"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn nginx_style_preserve_host_and_target_host_override_work_with_hot_reload() -> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, mut origin_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = origin_rx.changed() => break,
                Ok((stream, _)) = origin_listener.accept() => {
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let host = req
                                .headers()
                                .get(header::HOST)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let xfh = req
                                .headers()
                                .get("x-forwarded-host")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                                "host={host}|xfh={xfh}"
                            )))))
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let dir = common::TempTestDir::new("host-reload")?;
    let cfg_path = dir.join("silkgate.toml");
    let write_cfg = |preserve_host: bool, target_host_line: &str| -> TestResult {
        let toml = format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://{origin_addr}\"\npreserve_host = {preserve_host}\n{target_host_line}\n\n[[routes]]\npattern = \"/*\"\nlevel = \"exempt\"\n"
        );
        std::fs::write(&cfg_path, toml)?;
        Ok(())
    };

    write_cfg(true, "")?;
    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x52; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, proxy_rx).await;
    });

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let send_probe = || async {
        let res = client
            .request(
                Request::builder()
                    .uri(format!("http://{proxy_addr}/echo"))
                    .header(header::HOST, "blog.example.com")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        let text = String::from_utf8(res.into_body().collect().await?.to_bytes().to_vec())?;
        Ok::<String, Box<dyn Error + Send + Sync>>(text)
    };

    // 1. Default `preserve_host = true`: keeps `blog.example.com`.
    assert_eq!(
        send_probe().await?,
        "host=blog.example.com|xfh=blog.example.com"
    );

    // 2. Hot-reload `preserve_host = false`: rewrites `Host` to upstream `127.0.0.1:<port>` while keeping `xfh`.
    write_cfg(false, "")?;
    store.reload_from_disk()?;
    assert_eq!(
        send_probe().await?,
        format!("host={origin_addr}|xfh=blog.example.com")
    );

    // 3. Hot-reload `target_host = "custom.internal:9443"`: explicit override wins over `preserve_host = true`.
    write_cfg(true, "target_host = \"custom.internal:9443\"")?;
    store.reload_from_disk()?;
    assert_eq!(
        send_probe().await?,
        "host=custom.internal:9443|xfh=blog.example.com"
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn handle_tls_or_unix_origin_request(
    mut req: Request<Incoming>,
    observed_sni: &str,
) -> Response<Full<Bytes>> {
    if req.uri().path() == "/ws" {
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut stream = TokioIo::new(upgraded);
                let mut buf = [0_u8; 64];
                if let Ok(n) = stream.read(&mut buf).await {
                    let received = buf.get(..n).unwrap_or(&[]);
                    let mut reply = b"ws-echo:".to_vec();
                    reply.extend_from_slice(received);
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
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

    if req.uri().path() == "/sse" {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Full::new(Bytes::from_static(
                b"data: chunk-1\n\ndata: chunk-2\n\n",
            )))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    let seen_host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let body = format!(
        "sni={observed_sni}|host={seen_host}|path={}",
        req.uri().path()
    );
    Response::new(Full::new(Bytes::from(body)))
}

fn spawn_https_origin(
    listener: TcpListener,
    tls_server_cfg: Arc<RustlsServerConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((tcp, _)) = listener.accept() => {
                    let server_cfg = Arc::clone(&tls_server_cfg);
                    tokio::spawn(async move {
                        let acceptor = LazyConfigAcceptor::new(RustlsAcceptor::default(), tcp);
                        let Ok(start) = acceptor.await else {
                            return;
                        };
                        let sni = start
                            .client_hello()
                            .server_name()
                            .unwrap_or("none")
                            .to_owned();
                        let Ok(tls_stream) = start.into_stream(server_cfg).await else {
                            return;
                        };
                        let svc = service_fn(move |req| {
                            std::future::ready(Ok::<_, Infallible>(
                                handle_tls_or_unix_origin_request(req, &sni),
                            ))
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(tls_stream), svc)
                            .await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn https_upstream_custom_ca_sni_insecure_skip_verify_and_wss_upgrade_work() -> TestResult {
    let dir = common::TempTestDir::new("https-origin")?;
    let cert = rcgen::generate_simple_self_signed(vec![String::from("internal.silkgate.test")])?;
    let cert_path = dir.join("origin-cert.pem");
    let key_path = dir.join("origin-key.pem");
    std::fs::write(&cert_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.signing_key.serialize_pem())?;

    let tls_server_cfg = load_rustls_server_config(&cert_path, &key_path)?;
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, origin_rx) = watch::channel(false);
    spawn_https_origin(origin_listener, tls_server_cfg, origin_rx);

    let cfg_path = dir.join("silkgate.toml");
    let write_https_cfg = |extra_server_lines: &str| -> TestResult {
        let toml = format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"https://{origin_addr}\"\n{extra_server_lines}\n\n[[routes]]\npattern = \"/*\"\nlevel = \"exempt\"\n"
        );
        std::fs::write(&cfg_path, toml)?;
        Ok(())
    };

    // 1. Negative: default strict TLS verification MUST reject self-signed cert with 502 Bad Gateway.
    write_https_cfg("")?;
    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::from_bytes([0x63; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_proxy(proxy_listener, runtime, shutdown_tx.subscribe());

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let untrusted_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/secure"))
                .header(header::HOST, "app.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(untrusted_res.status(), StatusCode::BAD_GATEWAY);

    // 2. Negative: trusting `target_ca_cert_file` WITHOUT `target_sni` still rejects IP `127.0.0.1` against SAN `internal.silkgate.test`!
    write_https_cfg(&format!("target_ca_cert_file = '{}'", cert_path.display()))?;
    store.reload_from_disk()?;
    let wrong_sni_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/secure"))
                .header(header::HOST, "app.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(wrong_sni_res.status(), StatusCode::BAD_GATEWAY);

    // 3. Positive A: `target_ca_cert_file` + `target_sni = "internal.silkgate.test"` succeeds for both HTTPS and `101 WebSocket` (`wss://`)!
    write_https_cfg(&format!(
        "target_ca_cert_file = '{}'\ntarget_sni = \"internal.silkgate.test\"",
        cert_path.display()
    ))?;
    store.reload_from_disk()?;
    let ok_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/secure"))
                .header(header::HOST, "app.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(ok_res.status(), StatusCode::OK);
    let ok_body = String::from_utf8(ok_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(
        ok_body,
        "sni=internal.silkgate.test|host=app.example.com|path=/secure"
    );

    assert_eq!(
        verify_websocket_tunnel(proxy_addr, "ping-over-wss").await?,
        "ws-echo:ping-over-wss"
    );

    // 4. Positive B: `target_insecure_skip_verify = true` (without CA or matching SNI) accepts self-signed internal origin.
    write_https_cfg("target_insecure_skip_verify = true")?;
    store.reload_from_disk()?;
    let skip_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/self-signed"))
                .header(header::HOST, "app.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(skip_res.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn spawn_proxy(
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime, shutdown_rx).await;
    });
}

async fn verify_websocket_tunnel(
    proxy_addr: SocketAddr,
    payload: &str,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let tcp = tokio::net::TcpStream::connect(proxy_addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("/ws")
        .header(header::HOST, "realtime.example.com")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .body(Full::new(Bytes::new()))?;
    let mut res = sender.send_request(req).await?;
    assert_eq!(res.status(), StatusCode::SWITCHING_PROTOCOLS);

    let upgraded = hyper::upgrade::on(&mut res).await?;
    let mut ws_io = TokioIo::new(upgraded);
    ws_io.write_all(payload.as_bytes()).await?;
    let mut out = Vec::new();
    ws_io.read_to_end(&mut out).await?;
    Ok(String::from_utf8(out)?)
}

#[cfg(unix)]
#[tokio::test]
async fn unix_domain_socket_upstream_forwards_http_sse_and_websocket_upgrade() -> TestResult {
    let dir = common::TempTestDir::new("uds-origin")?;
    let sock_path = dir.join("origin.sock");
    let uds_listener = tokio::net::UnixListener::bind(&sock_path)?;
    let (shutdown_tx, mut origin_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = origin_rx.changed() => break,
                Ok((stream, _)) = uds_listener.accept() => {
                    tokio::spawn(async move {
                        let svc = service_fn(|req| {
                            std::future::ready(Ok::<_, Infallible>(
                                handle_tls_or_unix_origin_request(req, "unix"),
                            ))
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("unix://{}", sock_path.display());
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Exempt)];
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(cfg)?),
        MasterSecret::from_bytes([0x74; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    spawn_proxy(proxy_listener, runtime, shutdown_tx.subscribe());

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Pooled HTTP over `unix://` with preserved `Host`:
    let http_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/api/chat"))
                .header(header::HOST, "chat.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(http_res.status(), StatusCode::OK);
    let http_body = String::from_utf8(http_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(http_body, "sni=unix|host=chat.example.com|path=/api/chat");

    // 2. Streaming `SSE` (`text/event-stream`) over `unix://`:
    let sse_res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/sse"))
                .header(header::HOST, "chat.example.com")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sse_res.status(), StatusCode::OK);
    let sse_body = String::from_utf8(sse_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(sse_body, "data: chunk-1\n\ndata: chunk-2\n\n");

    // 3. Bidirectional `101 WebSocket` upgrade over `unix://`:
    assert_eq!(
        verify_websocket_tunnel(proxy_addr, "hello-uds-ws").await?,
        "ws-echo:hello-uds-ws"
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
