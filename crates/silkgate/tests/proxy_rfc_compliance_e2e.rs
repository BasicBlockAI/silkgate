//! Clean-room RFC reverse-proxy, `WebSocket` early-frame, `Range`/`Set-Cookie`/`CSP` transparency,
//! and raw-TCP `RFC 9112` request-smuggling end-to-end compliance tests.

use std::convert::Infallible;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Deserialize;
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::cookie::{ProtocolProfileHash, mint_pass_cookie};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
type BoxedOriginBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

struct MultiChunkBody {
    remaining_chunks: usize,
    chunk_bytes: Bytes,
}

impl Body for MultiChunkBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining_chunks == 0 {
            return Poll::Ready(None);
        }
        self.remaining_chunks -= 1;
        Poll::Ready(Some(Ok(Frame::data(self.chunk_bytes.clone()))))
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Debug, Deserialize)]
struct BootJsonExtract {
    level: u8,
    return_to: String,
}

fn full_origin_body(data: impl Into<Bytes>) -> BoxedOriginBody {
    Full::new(data.into()).boxed()
}

fn parse_boot_from_challenge_html(html: &str) -> TestResult<BootJsonExtract> {
    let marker = "<script id=\"sg-boot\" type=\"application/json\">";
    let (_, after) = html.split_once(marker).ok_or("missing sg-boot script")?;
    let (raw_json, _) = after
        .split_once("</script>")
        .ok_or("missing closing sg-boot tag")?;
    Ok(serde_json::from_str(raw_json)?)
}

async fn handle_rfc_origin_request(req: Request<Incoming>) -> Response<BoxedOriginBody> {
    let method = req.method().clone();
    let uri_string = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let path = req.uri().path().to_owned();
    let range_hdr = req
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let if_none_match = req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => Bytes::new(),
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/subapp/multi-cookie-csp") => Response::builder()
            .status(StatusCode::OK)
            .header(
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'nonce-strict123'; object-src 'none'",
            )
            .header(header::SET_COOKIE, "app_sid=alpha; Path=/; HttpOnly")
            .header(header::SET_COOKIE, "csrf_tok=beta; Path=/; SameSite=Strict")
            .header(header::SET_COOKIE, "ui_theme=dark; Path=/")
            .body(full_origin_body("strict-csp-ok"))
            .unwrap_or_else(|_| Response::new(full_origin_body(""))),
        ("GET", "/subapp/media.mp4") => {
            let asset: Vec<u8> = (0..1_024_u32)
                .map(|idx| u8::try_from(idx & 0xFF).unwrap_or(0))
                .collect();
            if range_hdr.as_deref() == Some("bytes=100-199") {
                let slice = asset.get(100..=199).unwrap_or(&[]).to_vec();
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_RANGE, "bytes 100-199/1024")
                    .header(header::CONTENT_TYPE, "video/mp4")
                    .body(full_origin_body(slice))
                    .unwrap_or_else(|_| Response::new(full_origin_body("")))
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(full_origin_body(asset))
                    .unwrap_or_else(|_| Response::new(full_origin_body("")))
            }
        }
        ("HEAD", "/subapp/head-doc") => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/pdf")
            .header(header::CONTENT_LENGTH, "4096")
            .body(full_origin_body(Bytes::new()))
            .unwrap_or_else(|_| Response::new(full_origin_body(""))),
        ("GET", "/subapp/conditional") if if_none_match.as_deref() == Some("\"v42\"") => {
            Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, "\"v42\"")
                .body(full_origin_body(Bytes::new()))
                .unwrap_or_else(|_| Response::new(full_origin_body("")))
        }
        ("DELETE", "/subapp/item/9") => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(full_origin_body(Bytes::new()))
            .unwrap_or_else(|_| Response::new(full_origin_body(""))),
        ("GET", "/subapp/precompressed") => {
            let raw_brotli_fixture =
                Bytes::from_static(b"\x1b\x0f\x00\xf8\x25\x80\xe2\x9c\x93\x03");
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_ENCODING, "br")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(full_origin_body(raw_brotli_fixture))
                .unwrap_or_else(|_| Response::new(full_origin_body("")))
        }
        ("POST", "/subapp/chunked-upload") => {
            let reply = format!("uri={uri_string};bytes={}", body_bytes.len());
            Response::builder()
                .status(StatusCode::OK)
                .body(full_origin_body(reply))
                .unwrap_or_else(|_| Response::new(full_origin_body("")))
        }
        ("OPTIONS", "/subapp/") => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ALLOW, "OPTIONS, GET, HEAD, POST, DELETE")
            .body(full_origin_body(Bytes::new()))
            .unwrap_or_else(|_| Response::new(full_origin_body(""))),
        _ => Response::builder()
            .status(StatusCode::OK)
            .body(full_origin_body(format!("joined={uri_string}")))
            .unwrap_or_else(|_| Response::new(full_origin_body(""))),
    }
}

fn spawn_rfc_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue; };
                    tokio::spawn(async move {
                        let service = service_fn(|req| async move {
                            Ok::<_, Infallible>(handle_rfc_origin_request(req).await)
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

/// Spawns a raw-TCP WebSocket origin that either:
/// - rejects `/subapp/ws-deny` with a regular `403 JSON` response, or
/// - accepts `/subapp/ws-early` and transmits `101 Switching Protocols` + the first server push frame
///   coalesced inside the exact same TCP `write_all` segment, then echoes client lines.
fn spawn_raw_ws_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { continue; };
                    tokio::spawn(async move {
                        let mut req_buf = vec![0_u8; 4_096];
                        let mut read_total = 0_usize;
                        loop {
                            let Some(target_slice) = req_buf.get_mut(read_total..) else { return; };
                            let Ok(n) = socket.read(target_slice).await else { return; };
                            if n == 0 {
                                return;
                            }
                            read_total += n;
                            if req_buf
                                .get(..read_total)
                                .is_some_and(|slice| slice.windows(4).any(|w| w == b"\r\n\r\n"))
                            {
                                break;
                            }
                        }
                        let req_head = String::from_utf8_lossy(req_buf.get(..read_total).unwrap_or(&[]));
                        if req_head.starts_with("GET /subapp/ws-deny ") {
                            let deny_pkt = concat!(
                                "HTTP/1.1 403 Forbidden\r\n",
                                "Content-Type: application/json\r\n",
                                "Content-Length: 26\r\n",
                                "Connection: close\r\n\r\n",
                                "{\"error\":\"ws_auth_denied\"}"
                            );
                            let _ = socket.write_all(deny_pkt.as_bytes()).await;
                            return;
                        }

                        // Coalesce `101 Switching Protocols` headers + immediate early server push frame:
                        let sticky_101 = concat!(
                            "HTTP/1.1 101 Switching Protocols\r\n",
                            "Connection: Upgrade\r\n",
                            "Upgrade: websocket\r\n\r\n",
                            "EARLY_SERVER_FRAME_V1\n"
                        );
                        if socket.write_all(sticky_101.as_bytes()).await.is_err() {
                            return;
                        }
                        let mut echo_buf = [0_u8; 256];
                        if let Ok(n) = socket.read(&mut echo_buf).await
                            && n > 0
                            && let Some(got) = echo_buf.get(..n)
                        {
                            let _ = socket.write_all(b"ECHO:").await;
                            let _ = socket.write_all(got).await;
                        }
                    });
                }
            }
        }
    });
}

async fn setup_gateway_with_target(
    target_url: String,
    routes: Vec<RouteRule>,
) -> TestResult<(SocketAddr, Arc<MasterSecret>, watch::Sender<bool>)> {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.bind = proxy_addr.to_string();
    cfg.server.target = target_url;
    cfg.security.cookie_ttl_secs = 3_600;
    cfg.routes = routes;

    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let fcrdns = Arc::new(FcrDnsVerifier::new_system_or_fallback());
    let metrics = Arc::new(GatewayMetrics::new());
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        MasterSecret::from_bytes([0x6B; 32]),
        fcrdns,
        metrics,
    ));
    let master = Arc::clone(&runtime.master_secret);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
    });
    Ok((proxy_addr, master, shutdown_tx))
}

fn mint_tier3_browser_cookie(master: &MasterSecret, issued_at_unix: u64, ttl_secs: u32) -> String {
    let ua = b"Mozilla/5.0 Chrome/135.0.0.0 Safari/537.36";
    let ae = b"gzip, br, zstd";
    let proto = ProtocolProfileHash::compute(&[b"tier3-http", ua, ae], None);
    mint_pass_cookie(master, issued_at_unix, ttl_secs, 0xABCD_EF01_2345, proto)
}

#[tokio::test]
async fn reverse_proxy_preserves_multi_set_cookie_renewal_range_206_bodyless_frames_and_chunked_post()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (proxy_addr, master, shutdown_tx) = setup_gateway_with_target(
        format!("http://{origin_addr}/subapp"),
        vec![RouteRule::new("/*", RouteGateLevel::Silent)],
    )
    .await?;
    spawn_rfc_origin(origin_listener, shutdown_tx.subscribe());

    let client = Client::builder(TokioExecutor::new()).build_http::<BoxedOriginBody>();
    let ua = "Mozilla/5.0 Chrome/135.0.0.0 Safari/537.36";
    let ae = "gzip, br, zstd";
    // Mint cookie with < half TTL remaining (`issued = now - 2500`, `ttl = 3600`) to trigger silent renewal:
    let near_half_cookie =
        mint_tier3_browser_cookie(&master, now_unix_secs().saturating_sub(2_500), 3_600);
    let cookie_hdr = format!("__sg_pass={near_half_cookie}");

    // 1. Multi-Set-Cookie + Gateway Silent Renewal + Strict CSP zero-clobber check:
    let navigation_request = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{proxy_addr}/multi-cookie-csp"))
        .header(header::USER_AGENT, ua)
        .header(header::ACCEPT_ENCODING, ae)
        .header(header::ACCEPT, "text/html")
        .header("sec-fetch-mode", "navigate")
        .header(header::COOKIE, &cookie_hdr)
        .body(full_origin_body(Bytes::new()))?;
    let navigation_response = client.request(navigation_request).await?;
    assert_eq!(navigation_response.status(), StatusCode::OK);
    assert_eq!(
        navigation_response
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'self'; script-src 'nonce-strict123'; object-src 'none'")
    );
    let set_cookies: Vec<&str> = navigation_response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(set_cookies.len(), 4);
    assert!(set_cookies.iter().any(|c| c.starts_with("app_sid=alpha")));
    assert!(set_cookies.iter().any(|c| c.starts_with("csrf_tok=beta")));
    assert!(set_cookies.iter().any(|c| c.starts_with("ui_theme=dark")));
    assert!(set_cookies.iter().any(|c| c.starts_with("__sg_pass=")));

    // 2. HTML5 Safari/Chrome `<video>` `Range: bytes=100-199` -> `206 Partial Content` + exact binary slice:
    let range_request = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{proxy_addr}/media.mp4"))
        .header(header::USER_AGENT, ua)
        .header(header::ACCEPT_ENCODING, ae)
        .header(header::RANGE, "bytes=100-199")
        .header(header::COOKIE, &cookie_hdr)
        .body(full_origin_body(Bytes::new()))?;
    let range_response = client.request(range_request).await?;
    assert_eq!(range_response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_response
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes 100-199/1024")
    );
    let range_bytes = range_response.into_body().collect().await?.to_bytes();
    assert_eq!(range_bytes.len(), 100);
    assert_eq!(range_bytes.first().copied(), Some(100));
    assert_eq!(range_bytes.last().copied(), Some(199));

    // 3. `HEAD`, `304 Not Modified`, `204 No Content`, and pre-compressed `Content-Encoding: br`:
    let head_res = client
        .request(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("http://{proxy_addr}/head-doc"))
                .header(header::USER_AGENT, ua)
                .header(header::ACCEPT_ENCODING, ae)
                .header(header::COOKIE, &cookie_hdr)
                .body(full_origin_body(Bytes::new()))?,
        )
        .await?;
    assert_eq!(head_res.status(), StatusCode::OK);
    assert_eq!(
        head_res
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("4096")
    );
    assert!(head_res.into_body().collect().await?.to_bytes().is_empty());

    let cond_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/conditional"))
                .header(header::USER_AGENT, ua)
                .header(header::ACCEPT_ENCODING, ae)
                .header(header::IF_NONE_MATCH, "\"v42\"")
                .header(header::COOKIE, &cookie_hdr)
                .body(full_origin_body(Bytes::new()))?,
        )
        .await?;
    assert_eq!(cond_res.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        cond_res
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some("\"v42\"")
    );

    let del_res = client
        .request(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("http://{proxy_addr}/item/9"))
                .header(header::USER_AGENT, ua)
                .header(header::ACCEPT_ENCODING, ae)
                .header(header::COOKIE, &cookie_hdr)
                .body(full_origin_body(Bytes::new()))?,
        )
        .await?;
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);

    let br_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/precompressed"))
                .header(header::USER_AGENT, ua)
                .header(header::ACCEPT_ENCODING, ae)
                .header(header::COOKIE, &cookie_hdr)
                .body(full_origin_body(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        br_res.into_body().collect().await?.to_bytes().as_ref(),
        b"\x1b\x0f\x00\xf8\x25\x80\xe2\x9c\x93\x03"
    );

    // 4. Multi-chunk streaming `POST` (`Transfer-Encoding: chunked`, 8 x 8 KB = 65,536 B) + base-path query join:
    let stream_body = MultiChunkBody {
        remaining_chunks: 8,
        chunk_bytes: Bytes::from(vec![b'x'; 8_192]),
    }
    .boxed();
    let upload_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/chunked-upload?part=1&lang=zh"))
                .header(header::USER_AGENT, ua)
                .header(header::ACCEPT_ENCODING, ae)
                .header(header::COOKIE, &cookie_hdr)
                .body(stream_body)?,
        )
        .await?;
    assert_eq!(upload_res.status(), StatusCode::OK);
    let upload_text =
        String::from_utf8(upload_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(
        upload_text,
        "uri=/subapp/chunked-upload?part=1&lang=zh;bytes=65536"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn websocket_upgrade_preserves_coalesced_early_frame_and_cleanly_returns_403_on_rejected_upgrade()
-> TestResult {
    let ws_origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ws_origin_addr = ws_origin_listener.local_addr()?;
    let (proxy_addr, master, shutdown_tx) = setup_gateway_with_target(
        format!("http://{ws_origin_addr}/subapp"),
        vec![RouteRule::new("/*", RouteGateLevel::Silent)],
    )
    .await?;
    spawn_raw_ws_origin(ws_origin_listener, shutdown_tx.subscribe());

    let cookie = mint_tier3_browser_cookie(&master, now_unix_secs(), 3_600);

    // 1. Coalesced `101 Switching Protocols` + immediate server push bytes in one TCP packet:
    let mut tcp = TcpStream::connect(proxy_addr).await?;
    let handshake = format!(
        concat!(
            "GET /ws-early HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "User-Agent: Mozilla/5.0 Chrome/135.0.0.0 Safari/537.36\r\n",
            "Accept-Encoding: gzip, br, zstd\r\n",
            "Cookie: __sg_pass={cookie}\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n\r\n"
        ),
        cookie = cookie
    );
    tcp.write_all(handshake.as_bytes()).await?;

    let mut wire_in = Vec::with_capacity(512);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !wire_in.windows(22).any(|w| w == b"EARLY_SERVER_FRAME_V1\n") {
        let mut chunk = [0_u8; 256];
        let n = tokio::time::timeout_at(deadline, tcp.read(&mut chunk)).await??;
        if n == 0 {
            break;
        }
        if let Some(slice) = chunk.get(..n) {
            wire_in.extend_from_slice(slice);
        }
    }
    let received_initial = String::from_utf8(wire_in)?;
    assert!(received_initial.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(received_initial.ends_with("EARLY_SERVER_FRAME_V1\n"));

    tcp.write_all(b"CLIENT_PING\n").await?;
    let mut echo_reply = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut echo_reply)).await??;
    assert_eq!(echo_reply.get(..n), Some(b"ECHO:CLIENT_PING\n".as_slice()));
    drop(tcp);

    // 2. Upstream rejects `Upgrade: websocket` with plain `403 JSON` -> gateway returns `403` cleanly:
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let rejected_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_addr}/ws-deny"))
                .header(
                    header::USER_AGENT,
                    "Mozilla/5.0 Chrome/135.0.0.0 Safari/537.36",
                )
                .header(header::ACCEPT_ENCODING, "gzip, br, zstd")
                .header(header::COOKIE, format!("__sg_pass={cookie}"))
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(rejected_res.status(), StatusCode::FORBIDDEN);
    assert!(!rejected_res.headers().contains_key(header::CONNECTION));
    let rejected_body = rejected_res.into_body().collect().await?.to_bytes();
    assert_eq!(rejected_body.as_ref(), br#"{"error":"ws_auth_denied"}"#);

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn raw_tcp_smuggling_is_blocked_and_challenge_preserves_unicode_urls_and_exact_route_tiers()
-> TestResult {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (proxy_addr, master, shutdown_tx) = setup_gateway_with_target(
        format!("http://{origin_addr}/subapp"),
        vec![
            RouteRule::new("/login", RouteGateLevel::Checkbox),
            RouteRule::new("/*", RouteGateLevel::Silent),
        ],
    )
    .await?;
    spawn_rfc_origin(origin_listener, shutdown_tx.subscribe());

    // 1. Exact route `/login` with `?query` MUST keep `GateLevel::Checkbox` (`level == 2`) AND preserve
    //    Unicode UTF-8 + literal `+` + multi-param query strings in `return_to`:
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let chal_res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "http://{proxy_addr}/__silkgate/challenge?return_to=%2Flogin%3Fnext%3D%252F%25E6%2596%2587%25E6%25A1%25A3%252Fc++%26page%3D2"
                ))
                .header(header::ACCEPT, "text/html")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(chal_res.status(), StatusCode::OK);
    let chal_html = String::from_utf8(chal_res.into_body().collect().await?.to_bytes().to_vec())?;
    let boot = parse_boot_from_challenge_html(&chal_html)?;
    assert_eq!(boot.level, 2);
    assert_eq!(
        boot.return_to,
        "/login?next=%2F%E6%96%87%E6%A1%A3%2Fc++&page=2"
    );

    // 2a. Raw TCP socket malformed `Content-Length` & `HTTP/1.0 + TE` framing -> `400 Bad Request`:
    let hard_400_payloads: [&[u8]; 3] = [
        b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\ntest",
        b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +4\r\n\r\ntest",
        b"POST / HTTP/1.0\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ];
    for raw_pkt in hard_400_payloads {
        let mut sock = TcpStream::connect(proxy_addr).await?;
        sock.write_all(raw_pkt).await?;
        let mut resp = [0_u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut resp)).await??;
        let head = String::from_utf8_lossy(resp.get(..n).unwrap_or(&[]));
        assert!(
            head.starts_with("HTTP/1.1 400 ") || head.starts_with("HTTP/1.0 400 "),
            "expected HTTP 400 rejection on malformed framing, got: {head}"
        );
    }

    // 2b. RFC 9112 §6.3 `CL.TE` pipelined desync attempt over a single keep-alive TCP socket:
    // RFC 9112 §6.3 Rule 3 requires stripping `Content-Length` and closing the socket after 1 response
    // so the smuggled `GET /__silkgate/healthz` second request in the byte stream is NEVER executed!
    let auth_cookie = mint_tier3_browser_cookie(&master, now_unix_secs(), 3_600);
    let cl_te_smuggle = format!(
        concat!(
            "POST /chunked-upload HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "User-Agent: Mozilla/5.0 Chrome/135.0.0.0 Safari/537.36\r\n",
            "Accept-Encoding: gzip, br, zstd\r\n",
            "Cookie: __sg_pass={cookie}\r\n",
            "Content-Length: 62\r\n",
            "Transfer-Encoding: chunked\r\n\r\n",
            "0\r\n\r\n",
            "GET /__silkgate/healthz HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n\r\n"
        ),
        cookie = auth_cookie
    );
    let mut cl_te_sock = TcpStream::connect(proxy_addr).await?;
    cl_te_sock.write_all(cl_te_smuggle.as_bytes()).await?;
    let mut full_wire_reply = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        cl_te_sock.read_to_end(&mut full_wire_reply),
    )
    .await??;
    let wire_text = String::from_utf8_lossy(&full_wire_reply);
    // Socket hit EOF after at most ONE HTTP response; smuggled `/__silkgate/healthz` (`{"status":"ok"}`) never ran:
    assert_eq!(wire_text.matches("HTTP/1.1 ").count(), 1);
    assert!(!wire_text.contains(r#""status":"ok""#));

    // 3. `POST` disguised as `Upgrade: websocket` with body MUST NOT open a `101` upgrade tunnel:
    let post_upgrade_res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_addr}/chunked-upload"))
                .header(
                    header::USER_AGENT,
                    "Mozilla/5.0 Chrome/135.0.0.0 Safari/537.36",
                )
                .header(header::ACCEPT_ENCODING, "gzip, br, zstd")
                .header(header::COOKIE, format!("__sg_pass={auth_cookie}"))
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "websocket")
                .body(Full::new(Bytes::from_static(b"no-smuggle")))?,
        )
        .await?;
    assert_eq!(post_upgrade_res.status(), StatusCode::OK);
    assert_ne!(post_upgrade_res.status(), StatusCode::SWITCHING_PROTOCOLS);

    // 4. Server-wide `OPTIONS * HTTP/1.1` over raw TCP normalizes cleanly without `502`:
    let mut opt_sock = TcpStream::connect(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        proxy_addr.port(),
    ))
    .await?;
    opt_sock
        .write_all(
            b"OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nAccess-Control-Request-Method: POST\r\nOrigin: https://app.example.com\r\nConnection: close\r\n\r\n",
        )
        .await?;
    let mut opt_resp = Vec::new();
    opt_sock.read_to_end(&mut opt_resp).await?;
    let opt_head = String::from_utf8_lossy(&opt_resp);
    assert!(
        opt_head.starts_with("HTTP/1.1 204 "),
        "expected 204 No Content on CORS/asterisk OPTIONS *, got: {opt_head}"
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}
