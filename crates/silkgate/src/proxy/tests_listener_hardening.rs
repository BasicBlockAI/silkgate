//! Integration tests for listener HTTP/2 idle-connection reaping, quiet `SSE` stream preservation,
//! and untrusted per-peer concurrent connection caps.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig as RustlsClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;

use super::conn_guard::{ListenerPolicy, PeerConnectionLimiter};
use super::fcrdns::FcrDnsVerifier;
use super::handlers::ProxyRuntime;
use super::listener::{
    is_per_connection_accept_error, load_rustls_server_config,
    serve_reloadable_tcp_listener_with_policy,
};
use crate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use crate::core::metrics::GatewayMetrics;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-listener-hardening-{label}-{}-{nanos}",
        std::process::id()
    ))
}

struct ReceiverStreamBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
}

impl hyper::body::Body for ReceiverStreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

async fn spawn_mock_sse_and_ok_origin() -> Result<(SocketAddr, watch::Sender<bool>), std::io::Error>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                            if req.uri().path() == "/events" {
                                let (tx, rx) = mpsc::channel(4);
                                tokio::spawn(async move {
                                    let _ = tx
                                        .send(Ok(Frame::data(Bytes::from_static(b"data: first\n\n"))))
                                        .await;
                                    // Stay completely quiet longer than `first_request_timeout` and `idle_keepalive_timeout`:
                                    tokio::time::sleep(Duration::from_millis(280)).await;
                                    let _ = tx
                                        .send(Ok(Frame::data(Bytes::from_static(b"data: second\n\n"))))
                                        .await;
                                });
                                let body = ReceiverStreamBody { rx }.boxed();
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/event-stream")
                                    .header("cache-control", "no-cache")
                                    .body(body)
                                    .unwrap_or_else(|_| {
                                        Response::new(
                                            http_body_util::Full::new(Bytes::new())
                                                .map_err(|never| match never {})
                                                .boxed(),
                                        )
                                    });
                                Ok::<_, Infallible>(resp)
                            } else {
                                let body = http_body_util::Full::new(Bytes::from_static(b"ok"))
                                    .map_err(|never| match never {})
                                    .boxed();
                                Ok::<_, Infallible>(Response::new(body))
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok((addr, shutdown_tx))
}

fn build_h2_tls_connector(
    cert_der: CertificateDer<'static>,
) -> Result<TlsConnector, Box<dyn Error + Send + Sync>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der)?;
    let mut client_cfg = RustlsClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

#[tokio::test]
async fn idle_http2_connections_are_reaped_while_quiet_sse_streams_survive_unbroken() -> TestResult
{
    let (origin_addr, origin_shutdown) = spawn_mock_sse_and_ok_origin().await?;

    let dir = unique_temp_dir("h2-idle-and-sse");
    let _cleanup = TempDirGuard(dir.clone());
    fs::create_dir_all(&dir)?;

    let certified = rcgen::generate_simple_self_signed(vec![String::from("localhost")])?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    fs::write(&cert_path, certified.cert.pem())?;
    fs::write(&key_path, certified.signing_key.serialize_pem())?;
    let server_tls = load_rustls_server_config(&cert_path, &key_path)?;
    let connector = build_h2_tls_connector(certified.cert.der().clone())?;

    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.routes = vec![RouteRule::new("/*", RouteGateLevel::Exempt)];

    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        MasterSecret::from_bytes([0x42; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let gateway_addr = listener.local_addr()?;
    let (gw_shutdown_tx, gw_shutdown_rx) = watch::channel(false);

    let fast_policy = ListenerPolicy {
        max_connections_per_untrusted_peer: 8,
        enforce_peer_cap_on_loopback: false,
        first_request_timeout: Duration::from_millis(120),
        idle_keepalive_timeout: Duration::from_millis(160),
        reaper_poll_interval: Duration::from_millis(25),
        graceful_drain_timeout: Duration::from_millis(60),
        shutdown_drain_timeout: Duration::from_millis(80),
        http2_keep_alive_interval: Duration::from_millis(80),
        http2_keep_alive_timeout: Duration::from_millis(60),
    };

    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener_with_policy(
            listener,
            Some(Arc::new(ArcSwapOption::from(Some(server_tls)))),
            runtime,
            gw_shutdown_rx,
            fast_policy,
        )
        .await;
    });

    // 1. Red Team: HTTP/2 client completes TLS+ALPN(`h2`) handshake and runs its HTTP/2 connection driver
    //    (actively answering HTTP/2 `PING`s!) while sending ZERO streams -> server MUST reap it automatically:
    let tcp_idle = TcpStream::connect(gateway_addr).await?;
    let tls_idle = connector
        .connect(ServerName::try_from("localhost")?, tcp_idle)
        .await?;
    let (_idle_sender, idle_conn): (hyper::client::conn::http2::SendRequest<Empty<Bytes>>, _) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_idle)).await?;
    let reaped_zero_stream = tokio::time::timeout(Duration::from_secs(2), idle_conn).await;
    assert!(
        reaped_zero_stream.is_ok(),
        "zero-stream HTTP/2 connection answering PINGs must be reaped within timeout"
    );

    // 2. Blue Team + Post-Stream Reaper: Quiet `SSE` (`text/event-stream`) pauses 280ms (`> idle_keepalive_timeout`)
    //    mid-stream -> MUST survive unbroken and deliver all chunks, then reap once idle after completion:
    let tcp_sse = TcpStream::connect(gateway_addr).await?;
    let tls_sse = connector
        .connect(ServerName::try_from("localhost")?, tcp_sse)
        .await?;
    let (mut sse_sender, sse_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_sse)).await?;
    let sse_conn_handle = tokio::spawn(sse_conn);

    let sse_req = Request::builder()
        .method("GET")
        .uri("https://localhost/events")
        .body(Empty::<Bytes>::new())?;
    let sse_resp = sse_sender.send_request(sse_req).await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let collected = sse_resp.into_body().collect().await?.to_bytes();
    assert_eq!(
        &collected[..],
        b"data: first\n\ndata: second\n\n",
        "quiet SSE stream must never be killed while in-flight"
    );

    // Now leave `sse_sender` open with 0 active streams -> server must reap after `idle_keepalive_timeout`:
    let reaped_after_sse = tokio::time::timeout(Duration::from_secs(2), sse_conn_handle).await;
    assert!(
        reaped_after_sse.is_ok(),
        "idle HTTP/2 connection must be reaped after SSE stream finishes"
    );

    let _ = gw_shutdown_tx.send(true);
    let _ = origin_shutdown.send(true);
    Ok(())
}

#[tokio::test]
async fn untrusted_peer_connection_cap_blocks_single_ip_exhaustion_while_trusted_proxy_is_exempt()
-> TestResult {
    let (origin_addr, origin_shutdown) = spawn_mock_sse_and_ok_origin().await?;

    // 1. Direct untrusted peer (`trusted_proxies = []`, so `127.0.0.1` acts as a direct public IP)
    //    with `max_connections_per_untrusted_peer = 2`:
    let mut untrusted_cfg = SilkGateConfig::default_local();
    untrusted_cfg.server.target = format!("http://{origin_addr}");
    untrusted_cfg.server.trusted_proxies.clear();
    untrusted_cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Exempt)];

    let untrusted_runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(untrusted_cfg)?),
        MasterSecret::from_bytes([0x55; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let untrusted_listener = TcpListener::bind("127.0.0.1:0").await?;
    let untrusted_addr = untrusted_listener.local_addr()?;
    let (untrusted_tx, untrusted_rx) = watch::channel(false);

    let enforced_cap_policy = ListenerPolicy {
        max_connections_per_untrusted_peer: 2,
        enforce_peer_cap_on_loopback: true,
        ..ListenerPolicy::default()
    };
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener_with_policy(
            untrusted_listener,
            None,
            untrusted_runtime,
            untrusted_rx,
            enforced_cap_policy,
        )
        .await;
    });

    let conn_1 = TcpStream::connect(untrusted_addr).await?;
    let conn_2 = TcpStream::connect(untrusted_addr).await?;
    // Give the accept loop a brief moment to register `conn_1` and `conn_2`:
    tokio::time::sleep(Duration::from_millis(25)).await;

    let mut conn_3 = TcpStream::connect(untrusted_addr).await?;
    let mut buf = [0_u8; 8];
    let third_read = tokio::time::timeout(Duration::from_secs(1), conn_3.read(&mut buf)).await?;
    assert_eq!(
        third_read?, 0,
        "3rd concurrent connection from the same untrusted IP must be dropped immediately (EOF)"
    );

    // Dropping `conn_1` frees a slot so a fresh connection from that IP works immediately:
    drop(conn_1);
    tokio::time::sleep(Duration::from_millis(25)).await;
    let recovered = TcpStream::connect(untrusted_addr).await?;
    let (mut h1_sender, h1_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(recovered)).await?;
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let ok_resp = h1_sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/ok")
                .header("host", "localhost")
                .body(Empty::<Bytes>::new())?,
        )
        .await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    drop(conn_2);
    let _ = untrusted_tx.send(true);

    // 2. Trusted local proxy (`127.0.0.1/8` in `server.trusted_proxies` by default) MUST NOT be capped at 2:
    let mut trusted_cfg = SilkGateConfig::default_local();
    trusted_cfg.server.target = format!("http://{origin_addr}");
    trusted_cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Exempt)];
    let trusted_runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(trusted_cfg)?),
        MasterSecret::from_bytes([0x66; 32]),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let trusted_listener = TcpListener::bind("127.0.0.1:0").await?;
    let trusted_addr = trusted_listener.local_addr()?;
    let (trusted_tx, trusted_rx) = watch::channel(false);
    let default_trusted_policy = ListenerPolicy {
        max_connections_per_untrusted_peer: 2,
        enforce_peer_cap_on_loopback: false,
        ..ListenerPolicy::default()
    };
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener_with_policy(
            trusted_listener,
            None,
            trusted_runtime,
            trusted_rx,
            default_trusted_policy,
        )
        .await;
    });

    let _t1 = TcpStream::connect(trusted_addr).await?;
    let _t2 = TcpStream::connect(trusted_addr).await?;
    let t3 = TcpStream::connect(trusted_addr).await?;
    let (mut t3_sender, t3_conn) = hyper::client::conn::http1::handshake(TokioIo::new(t3)).await?;
    tokio::spawn(async move {
        let _ = t3_conn.await;
    });
    let trusted_resp = t3_sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/ok")
                .header("host", "localhost")
                .body(Empty::<Bytes>::new())?,
        )
        .await?;
    assert_eq!(
        trusted_resp.status(),
        StatusCode::OK,
        "trusted proxy peer connections must bypass per-untrusted-peer cap"
    );

    let _ = trusted_tx.send(true);
    let _ = origin_shutdown.send(true);
    Ok(())
}

#[test]
fn peer_connection_limiter_buckets_ipv4_mapped_v6_and_ipv6_slash64_with_zero_leak_on_drop()
-> TestResult {
    let limiter = PeerConnectionLimiter::new();
    let v4: std::net::IpAddr = "203.0.113.42".parse()?;
    let mapped_v6: std::net::IpAddr = "::ffff:203.0.113.42".parse()?;
    let v6_host_a: std::net::IpAddr = "2001:db8:abcd:1234::1".parse()?;
    let v6_host_b: std::net::IpAddr = "2001:db8:abcd:1234:ffff:ffff:ffff:ffff".parse()?;
    let v6_other_subnet: std::net::IpAddr = "2001:db8:abcd:1235::1".parse()?;

    // IPv4 and IPv4-mapped IPv6 share the exact same `/32` counter:
    let g1 = limiter.try_acquire(v4, 2).ok_or("expected slot 1")?;
    let g2 = limiter.try_acquire(mapped_v6, 2).ok_or("expected slot 2")?;
    assert!(limiter.try_acquire(v4, 2).is_none());

    // Two distinct interface IDs inside the same IPv6 `/64` share one bucket, while a sibling `/64` is independent:
    let v6_1 = limiter
        .try_acquire(v6_host_a, 2)
        .ok_or("expected v6 slot 1")?;
    let v6_2 = limiter
        .try_acquire(v6_host_b, 2)
        .ok_or("expected v6 slot 2")?;
    assert!(limiter.try_acquire(v6_host_b, 2).is_none());
    let v6_other = limiter
        .try_acquire(v6_other_subnet, 2)
        .ok_or("expected independent /64 slot")?;

    assert_eq!(limiter.tracked_keys_len(), 3);
    drop((g1, g2, v6_1, v6_2, v6_other));
    assert_eq!(
        limiter.tracked_keys_len(),
        0,
        "all zero-count entries must be removed immediately on guard drop"
    );
    assert!(is_per_connection_accept_error(&std::io::Error::from(
        std::io::ErrorKind::ConnectionAborted
    )));
    assert!(!is_per_connection_accept_error(&std::io::Error::other(
        "transient EMFILE"
    )));
    Ok(())
}
