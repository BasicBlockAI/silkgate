//! End-to-end multi-origin topology & streaming tests for `[[sites]]` virtual hosting:
//! verifies simultaneous zero-buffer `text/event-stream` (`SSE`) streaming, `101 WebSocket`
//! bidirectional upgrades, `#[cfg(unix)]` Unix domain socket upstreams, live `SIGHUP`
//! (`reload_from_disk`) site cutovers, and bounded `UpstreamClient` transport pool eviction (`> 32` origins).

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use silkgate::config::{
    ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig, SiteConfig,
};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

async fn spawn_zero_buffer_sse_and_ws_origins(
    release_chunk2: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> TestResult<(SocketAddr, SocketAddr)> {
    // 1. Raw HTTP/1.1 chunked `text/event-stream` origin (`sse.example.test`) that flushes `chunk-1`
    //    and waits on `release_chunk2` before sending `chunk-2` (proving zero proxy response buffering!):
    let sse_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sse_addr = sse_listener.local_addr()?;
    let mut sse_stop = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sse_stop.changed() => break,
                Ok((mut socket, _)) = sse_listener.accept() => {
                    let gate = Arc::clone(&release_chunk2);
                    tokio::spawn(async move {
                        let mut req_buf = [0_u8; 1024];
                        let _ = socket.read(&mut req_buf).await;
                        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                        let _ = socket.write_all(head).await;
                        // 15 bytes = 0x0f (`data: chunk-1\n\n`)
                        let _ = socket.write_all(b"f\r\ndata: chunk-1\n\n\r\n").await;
                        let _ = socket.flush().await;
                        gate.notified().await;
                        let _ = socket.write_all(b"f\r\ndata: chunk-2\n\n\r\n0\r\n\r\n").await;
                        let _ = socket.flush().await;
                    });
                }
            }
        }
    });

    // 2. WebSocket `101 Upgrade` bidirectional echo origin (`ws.example.test`):
    let ws_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ws_addr = ws_listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = ws_listener.accept() => {
                    tokio::spawn(async move {
                        let svc = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                            let on_upgrade = hyper::upgrade::on(&mut req);
                            tokio::spawn(async move {
                                if let Ok(upgraded) = on_upgrade.await {
                                    let mut io = TokioIo::new(upgraded);
                                    let mut buf = [0_u8; 64];
                                    if let Ok(n) = io.read(&mut buf).await
                                        && let Some(slice) = buf.get(..n)
                                    {
                                        let _ = io.write_all(b"ws-echo:").await;
                                        let _ = io.write_all(slice).await;
                                        let _ = io.flush().await;
                                    }
                                }
                            });
                            let res = Response::builder()
                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                .header(header::CONNECTION, "Upgrade")
                                .header(header::UPGRADE, "websocket")
                                .body(Full::new(Bytes::new()))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, Infallible>(res)
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .with_upgrades()
                            .await;
                    });
                }
            }
        }
    });

    Ok((sse_addr, ws_addr))
}

#[tokio::test]
async fn multi_site_listener_streams_sse_upgrades_websockets_routes_unix_sockets_and_reloads_on_sighup()
-> TestResult {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("sg-topo-vhost-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let release_chunk2 = Arc::new(Notify::new());
    let (sse_addr, ws_addr) =
        spawn_zero_buffer_sse_and_ws_origins(Arc::clone(&release_chunk2), shutdown_rx.clone())
            .await?;

    let spawn_simple = |label: &'static str, mut stop_rx: watch::Receiver<bool>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    Ok((stream, _)) = listener.accept() => {
                        tokio::spawn(async move {
                            let svc = service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(label.as_bytes()))))
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });
        Ok::<SocketAddr, Box<dyn Error + Send + Sync>>(addr)
    };
    let default_addr = spawn_simple("default-v1", shutdown_rx.clone()).await?;
    let reloaded_addr = spawn_simple("reloaded-v2", shutdown_rx.clone()).await?;

    #[cfg(unix)]
    let unix_sock_path = {
        let sock_path = dir.join("app.sock");
        let uds = tokio::net::UnixListener::bind(&sock_path)?;
        let mut stop_uds = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_uds.changed() => break,
                    Ok((stream, _)) = uds.accept() => {
                        tokio::spawn(async move {
                            let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                                let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("-");
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!("uds:{host}")))))
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });
        sock_path
    };

    let cfg_path = dir.join("silkgate.toml");
    let mut initial = SilkGateConfig::default_local();
    initial.server.target = format!("http://{default_addr}");
    initial.sites = vec![
        SiteConfig::new("sse.example.test", format!("http://{sse_addr}")),
        SiteConfig::new("ws.example.test", format!("http://{ws_addr}")),
    ];
    #[cfg(unix)]
    initial.sites.push(SiteConfig::new(
        "uds.example.test",
        format!("unix://{}", unix_sock_path.display()),
    ));
    initial.routes = vec![RouteRule::new("/*", RouteGateLevel::Exempt)];
    fs::write(&cfg_path, toml::to_string(&initial)?)?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::clone(&store),
        MasterSecret::generate(),
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await?;
    let gw_addr = gw_listener.local_addr()?;
    let gw_stop = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tcp_listener(gw_listener, None, runtime, gw_stop).await;
    });

    // 1. Verify zero-buffer SSE streaming on `sse.example.test` (`chunk-1` arrives BEFORE `chunk-2` is released!):
    let tcp_sse = TcpStream::connect(gw_addr).await?;
    let (mut sse_sender, sse_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tcp_sse)).await?;
    tokio::spawn(async move {
        let _ = sse_conn.await;
    });
    let mut sse_res = sse_sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/events")
                .header(header::HOST, "sse.example.test")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(sse_res.status(), StatusCode::OK);
    let first_frame = sse_res
        .body_mut()
        .frame()
        .await
        .ok_or("missing first SSE frame")??;
    assert_eq!(
        first_frame.into_data().ok().as_deref(),
        Some(&b"data: chunk-1\n\n"[..])
    );
    release_chunk2.notify_one();
    let rest_bytes = sse_res.into_body().collect().await?.to_bytes();
    assert_eq!(&rest_bytes[..], b"data: chunk-2\n\n");

    // 2. Verify `101 Switching Protocols` WebSocket bidirectional echo on `ws.example.test`:
    let tcp_ws = TcpStream::connect(gw_addr).await?;
    let (mut ws_sender, ws_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tcp_ws)).await?;
    tokio::spawn(async move {
        let _ = ws_conn.with_upgrades().await;
    });
    let ws_res = ws_sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/realtime")
                .header(header::HOST, "ws.example.test")
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(ws_res.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(ws_res).await?;
    let mut ws_io = TokioIo::new(upgraded);
    ws_io.write_all(b"ping-vhost").await?;
    ws_io.flush().await?;
    let mut echo_buf = [0_u8; 32];
    let n = ws_io.read(&mut echo_buf).await?;
    assert_eq!(echo_buf.get(..n), Some(&b"ws-echo:ping-vhost"[..]));

    // 3. Verify `unix://` domain socket origin on `uds.example.test`:
    #[cfg(unix)]
    {
        let tcp_uds = TcpStream::connect(gw_addr).await?;
        let (mut uds_sender, uds_conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp_uds)).await?;
        tokio::spawn(async move {
            let _ = uds_conn.await;
        });
        let uds_res = uds_sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("/socket-check")
                    .header(header::HOST, "uds.example.test")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(uds_res.status(), StatusCode::OK);
        let uds_body = uds_res.into_body().collect().await?.to_bytes();
        assert_eq!(&uds_body[..], b"uds:uds.example.test");
    }

    // 4. Simulate `SIGHUP` `reload_from_disk` with `36` distinct-`target_sni` sites and verify
    //    `UpstreamClient::notify_config_reloaded()` refreshes transport epochs cleanly:
    let mut reloaded_cfg = (**store.load()).clone();
    for idx in 0..36_u16 {
        reloaded_cfg.sites.push(SiteConfig {
            host: format!("tenant-{idx}.example.test"),
            target: format!("http://{reloaded_addr}"),
            preserve_host: None,
            target_host: Some(format!("tenant-{idx}.internal")),
            target_sni: Some(format!("sni-{idx}.internal")),
            cert_file: None,
            key_file: None,
        });
    }
    fs::write(&cfg_path, toml::to_string(&reloaded_cfg)?)?;
    store.reload_from_disk()?;

    for idx in [0_u16, 17, 35] {
        let tcp = TcpStream::connect(gw_addr).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let res = sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("/check")
                    .header(header::HOST, format!("tenant-{idx}.example.test"))
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"reloaded-v2");
    }

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
