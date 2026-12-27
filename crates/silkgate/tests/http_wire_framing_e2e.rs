//! Raw TCP `HTTP/1.1` wire framing, `RFC 6455` early `WebSocket` frame coalescing, and `RFC 6265` cookie-shadowing suite.
//!
//! Exercises `RFC 9112` chunked transfer coding (chunk extensions, zero-padded hex lengths, micro-chunks,
//! and trailers), `HTTP/1.1` keep-alive pipelining (`GET`, `HEAD`, `204`, `304`), `RFC 6455 §4.2.2` `101 Upgrade`
//! with an early client frame coalesced into the upgrade packet, and `RFC 6265 §5.4` cookie-shadowing defense.

use std::convert::Infallible;
use std::error::Error;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use sha2::{Digest, Sha256};
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::cookie::{ProtocolProfileHash, mint_pass_cookie, mint_tiered_pass_cookie};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::{NativeTlsProfile, extract_protocol_fingerprint};
use silkgate::proxy::handlers::{ProxyRuntime, handle_proxy_request};
use silkgate::proxy::trusted_ip::PeerTransport;
use silkgate_proto::GateLevel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36";
const CHROME_ENC: &str = "gzip, deflate, br, zstd";

fn hex_sha256(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_765_000_000, |duration| duration.as_secs())
}

fn compute_client_proto_hash() -> ProtocolProfileHash {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        header::USER_AGENT,
        http::HeaderValue::from_static(CHROME_UA),
    );
    headers.insert(
        header::ACCEPT_ENCODING,
        http::HeaderValue::from_static(CHROME_ENC),
    );
    extract_protocol_fingerprint(None::<&NativeTlsProfile>, false, &headers, None).proto_hash
}

async fn spawn_framing_origin() -> TestResult<(SocketAddr, watch::Sender<bool>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(handle_framing_origin_request);
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
    Ok((addr, stop_tx))
}

async fn handle_framing_origin_request(
    mut request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = request.uri().path().to_owned();
    if path == "/ws-coalesced" {
        // RFC 6455 §4.2.2 handshake test nonce `dGhlIHNhbXBsZSBub25jZQ==` -> `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`:
        let accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        let on_upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let mut io = TokioIo::new(upgraded);
            // Read masked short text frame (`0x81`, `0x80 | len`, 4-byte mask, masked bytes):
            let mut frame_header = [0_u8; 6];
            if io.read_exact(&mut frame_header).await.is_err() {
                return;
            }
            let payload_len = usize::from(frame_header.get(1).copied().unwrap_or(0) & 0x7F);
            let mask = [
                frame_header.get(2).copied().unwrap_or(0),
                frame_header.get(3).copied().unwrap_or(0),
                frame_header.get(4).copied().unwrap_or(0),
                frame_header.get(5).copied().unwrap_or(0),
            ];
            let mut body = vec![0_u8; payload_len];
            if io.read_exact(&mut body).await.is_err() {
                return;
            }
            for (idx, byte) in body.iter_mut().enumerate() {
                *byte ^= mask.get(idx & 0x03).copied().unwrap_or(0);
            }
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&body);
            let mut frame = vec![0x81, u8::try_from(reply.len()).unwrap_or(0)];
            frame.extend_from_slice(&reply);
            let _ = io.write_all(&frame).await;
            let _ = io.flush().await;
        });
        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header("sec-websocket-accept", accept)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }

    if path == "/chunk-echo" {
        let body = request
            .into_body()
            .collect()
            .await
            .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
        let hex_sha = hex_sha256(&body);
        let json = format!("{{\"len\":{},\"sha256\":\"{hex_sha}\"}}", body.len());
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }

    if path == "/status-204" {
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }
    if path == "/status-304" {
        return Ok(Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, "\"v1\"")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }
    if request.method() == http::Method::HEAD {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, "4096")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }

    let payload = format!("ok:{path}");
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, payload.len().to_string())
        .body(Full::new(Bytes::from(payload)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

async fn spawn_silkgate_test_listener(
    origin_addr: SocketAddr,
    secret: MasterSecret,
    peer: PeerTransport,
) -> TestResult<(SocketAddr, watch::Sender<bool>)> {
    let mut config = SilkGateConfig::default_local();
    config.server.target = format!("http://{origin_addr}");
    config.routes = vec![
        RouteRule::new("/admin/*", RouteGateLevel::Checkbox),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    let runtime = Arc::new(ProxyRuntime::new(
        Arc::new(ConfigStore::in_memory(config)?),
        secret,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    let runtime_clone = Arc::clone(&runtime);
                    tokio::spawn(async move {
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
    Ok((proxy_addr, stop_tx))
}

#[tokio::test]
async fn chunked_extensions_pipelining_coalesced_ws_and_bodyless_responses_work() -> TestResult {
    let (origin_addr, origin_stop) = spawn_framing_origin().await?;
    let secret = MasterSecret::from_bytes([0x4A; 32]);
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let peer = PeerTransport::Tcp {
        peer_addr: SocketAddr::new(client_ip, 51000),
        terminated_tls: false,
    };
    let (proxy_addr, proxy_stop) =
        spawn_silkgate_test_listener(origin_addr, MasterSecret::from_bytes([0x4A; 32]), peer)
            .await?;

    let proto_hash = compute_client_proto_hash();
    let silent_cookie = mint_pass_cookie(
        &secret,
        now_unix_secs(),
        14_400,
        0x1122_3344_5566_7788,
        proto_hash,
    );

    // 1. RFC 9112 §7.1 chunk extensions (`;ext=val`), zero-padded hex sizes, 1-byte micro-chunks, and trailer fields:
    {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let raw_chunked = format!(
            "POST /chunk-echo HTTP/1.1\r\n\
             Host: localhost\r\n\
             User-Agent: {CHROME_UA}\r\n\
             Accept-Encoding: {CHROME_ENC}\r\n\
             Cookie: __sg_pass={silent_cookie}\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n\
             4;ext=val;quoted=\"a;b\"\r\nsilk\r\n\
             0004\r\ngate\r\n\
             1\r\n-\r\n\
             A;chunk=end\r\nstream0123\r\n\
             0\r\n\
             X-Chunk-Trailer: verified\r\n\r\n"
        );
        stream.write_all(raw_chunked.as_bytes()).await?;
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await?;
        let text = String::from_utf8_lossy(&out);
        let expected_sha = hex_sha256(b"silkgate-stream0123");
        assert!(
            text.starts_with("HTTP/1.1 200") && text.contains(&expected_sha),
            "chunked body mutated: {text}"
        );
    }

    // 2. HTTP/1.1 keep-alive pipelining (`GET`, `HEAD`, `204 No Content`, `304 Not Modified` in one TCP write):
    {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let pipelined = format!(
            "GET /first-pipe HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {CHROME_UA}\r\nAccept-Encoding: {CHROME_ENC}\r\nCookie: __sg_pass={silent_cookie}\r\n\r\n\
             HEAD /head-check HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {CHROME_UA}\r\nAccept-Encoding: {CHROME_ENC}\r\nCookie: __sg_pass={silent_cookie}\r\n\r\n\
             GET /status-204 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {CHROME_UA}\r\nAccept-Encoding: {CHROME_ENC}\r\nCookie: __sg_pass={silent_cookie}\r\n\r\n\
             GET /status-304 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {CHROME_UA}\r\nAccept-Encoding: {CHROME_ENC}\r\nCookie: __sg_pass={silent_cookie}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(pipelined.as_bytes()).await?;
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await?;
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("ok:/first-pipe"),
            "missing first pipelined body: {text}"
        );
        assert!(
            text.contains("content-length: 4096"),
            "missing HEAD content-length: {text}"
        );
        assert!(
            text.contains("204 No Content"),
            "missing 204 response: {text}"
        );
        assert!(
            text.contains("304 Not Modified"),
            "missing 304 response: {text}"
        );
    }

    // 3. RFC 6455 `101 Switching Protocols` with an early masked client frame coalesced into the upgrade TCP segment:
    {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let upgrade_head = format!(
            "GET /ws-coalesced HTTP/1.1\r\n\
             Host: localhost\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             User-Agent: {CHROME_UA}\r\n\
             Accept-Encoding: {CHROME_ENC}\r\n\
             Cookie: __sg_pass={silent_cookie}\r\n\r\n"
        );
        let early_msg = b"coalesced-early-ws-frame";
        let mask = [0x12_u8, 0x34, 0x56, 0x78];
        let mut packet = upgrade_head.into_bytes();
        packet.push(0x81);
        packet.push(0x80 | u8::try_from(early_msg.len()).unwrap_or(0));
        packet.extend_from_slice(&mask);
        for (idx, &byte) in early_msg.iter().enumerate() {
            packet.push(byte ^ mask.get(idx & 0x03).copied().unwrap_or(0));
        }

        stream.write_all(&packet).await?;

        let mut response_head = Vec::with_capacity(256);
        let mut single_byte = [0_u8; 1];
        while !response_head.ends_with(b"\r\n\r\n") {
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut single_byte))
                .await??;
            let [ch] = single_byte;
            response_head.push(ch);
        }
        assert!(String::from_utf8_lossy(&response_head).starts_with("HTTP/1.1 101"));

        let mut ws_header = [0_u8; 2];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut ws_header)).await??;
        let payload_len = usize::from(ws_header.get(1).copied().unwrap_or(0) & 0x7F);
        let mut payload = vec![0_u8; payload_len];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut payload)).await??;
        assert_eq!(payload, b"echo:coalesced-early-ws-frame");
    }

    let _ = proxy_stop.send(true);
    let _ = origin_stop.send(true);
    Ok(())
}

#[tokio::test]
async fn rfc6265_multi_cookie_headers_and_cookie_tossing_shadow_defense() -> TestResult {
    let (origin_addr, origin_stop) = spawn_framing_origin().await?;
    let secret = MasterSecret::from_bytes([0x7C; 32]);
    let client_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
    let peer = PeerTransport::Tcp {
        peer_addr: SocketAddr::new(client_ip, 52000),
        terminated_tls: false,
    };
    let (proxy_addr, proxy_stop) =
        spawn_silkgate_test_listener(origin_addr, MasterSecret::from_bytes([0x7C; 32]), peer)
            .await?;

    let proto_hash = compute_client_proto_hash();
    let silent_cookie = mint_pass_cookie(&secret, now_unix_secs(), 14_400, 0xAA01, proto_hash);
    let checkbox_cookie = mint_tiered_pass_cookie(
        &secret,
        now_unix_secs(),
        14_400,
        0xBB02,
        proto_hash,
        GateLevel::Checkbox,
    );

    // 1. Stale subdomain garbage `__sg_pass` ordered BEFORE valid `__sg_pass` across split `Cookie:` headers -> 200 OK:
    {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!(
            "GET /orders HTTP/1.1\r\n\
             Host: app.example.com\r\n\
             User-Agent: {CHROME_UA}\r\n\
             Accept: application/json\r\n\
             Accept-Encoding: {CHROME_ENC}\r\n\
             Cookie: theme=dark; __sg_pass=tossed_subdomain_junk_value\r\n\
             Cookie: __sg_pass={silent_cookie}; locale=zh-CN\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await?;
        assert!(
            String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"),
            "tossed stale cookie shadowed valid cookie: {}",
            String::from_utf8_lossy(&out)
        );
    }

    // 2. Older domain `Silent` `__sg_pass` ordered BEFORE upgraded host `Checkbox` `__sg_pass` on `/admin/panel` -> 200 OK:
    {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!(
            "GET /admin/panel HTTP/1.1\r\n\
             Host: app.example.com\r\n\
             User-Agent: {CHROME_UA}\r\n\
             Accept: application/json\r\n\
             Accept-Encoding: {CHROME_ENC}\r\n\
             Cookie: __sg_pass={silent_cookie}; __sg_pass={checkbox_cookie}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await?;
        assert!(
            String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"),
            "older Silent cookie shadowed upgraded Checkbox cookie: {}",
            String::from_utf8_lossy(&out)
        );
    }

    // 3. CPU bound cap: 4 invalid `__sg_pass` entries before a 5th valid cookie MUST stop at 4 -> 403:
    {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        let request = format!(
            "GET /orders HTTP/1.1\r\n\
             Host: app.example.com\r\n\
             User-Agent: {CHROME_UA}\r\n\
             Accept: application/json\r\n\
             Accept-Encoding: {CHROME_ENC}\r\n\
             Cookie: __sg_pass=junk1; __sg_pass=junk2; __sg_pass=junk3; __sg_pass=junk4; __sg_pass={silent_cookie}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await?;
        assert!(
            String::from_utf8_lossy(&out).starts_with("HTTP/1.1 403"),
            "expected bounded 4-candidate cap to reject 5th cookie: {}",
            String::from_utf8_lossy(&out)
        );
    }

    let _ = proxy_stop.send(true);
    let _ = origin_stop.send(true);
    Ok(())
}
