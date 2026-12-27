//! Self-contained container and process health probe (`silkgate healthcheck`) supporting HTTP,
//! standalone `Rustls` HTTPS, and `#[cfg(unix)]` Unix domain socket listeners without external `curl`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::upstream_tls::{UpstreamStream, build_upstream_tls_client_config};
use crate::config::SilkGateConfig;

const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Probes the configured local `SilkGate` listener(s) at `GET /__silkgate/healthz`.
///
/// Maps wildcard bind addresses (`0.0.0.0` / `[::]`) to loopback, negotiates `Rustls` TLS when
/// `[tls]` is active, and also verifies `server.unix_socket` when configured on Unix platforms.
///
/// # Errors
///
/// Returns a descriptive error string if the probe times out, fails to connect, or receives a
/// non-`200 OK` health payload.
pub async fn check_gateway_health(config: &SilkGateConfig) -> Result<String, String> {
    tokio::time::timeout(HEALTHCHECK_TIMEOUT, probe_all_configured_listeners(config))
        .await
        .map_err(|_| String::from("healthcheck timed out after 3s"))?
}

async fn probe_all_configured_listeners(config: &SilkGateConfig) -> Result<String, String> {
    let bind_addr: SocketAddr = config
        .server
        .bind
        .trim()
        .parse()
        .map_err(|err| format!("invalid `server.bind` `{}`: {err}", config.server.bind))?;
    let probe_addr = normalize_loopback_target(bind_addr);
    let is_https = config.tls.files().is_some();

    let tcp = TcpStream::connect(probe_addr)
        .await
        .map_err(|err| format!("failed to connect `{probe_addr}`: {err}"))?;
    let _ = tcp.set_nodelay(true);

    let stream = if is_https {
        let tls_cfg = build_upstream_tls_client_config(None, true)
            .map_err(|err| format!("failed to build TLS probe config: {err}"))?;
        let server_name = ServerName::try_from("localhost")
            .map_err(|_| String::from("invalid loopback SNI name"))?;
        let tls_stream = TlsConnector::from(tls_cfg)
            .connect(server_name, tcp)
            .await
            .map_err(|err| format!("TLS handshake to `{probe_addr}` failed: {err}"))?;
        UpstreamStream::Tls(Box::new(TokioIo::new(tls_stream)))
    } else {
        UpstreamStream::Tcp(TokioIo::new(tcp))
    };

    verify_healthz_on_stream(stream)
        .await
        .map_err(|err| format!("TCP listener `{probe_addr}` unhealthy: {err}"))?;

    #[cfg(unix)]
    if let Some(socket_path) = &config.server.unix_socket {
        let unix_stream = tokio::net::UnixStream::connect(socket_path)
            .await
            .map_err(|err| {
                format!(
                    "failed to connect `server.unix_socket` `{}`: {err}",
                    socket_path.display()
                )
            })?;
        verify_healthz_on_stream(UpstreamStream::Unix(TokioIo::new(unix_stream)))
            .await
            .map_err(|err| format!("Unix socket `{}` unhealthy: {err}", socket_path.display()))?;
    }

    let scheme = if is_https { "https" } else { "http" };
    Ok(format!("{scheme}://{probe_addr}/__silkgate/healthz"))
}

const fn normalize_loopback_target(bind_addr: SocketAddr) -> SocketAddr {
    let ip = match bind_addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        concrete => concrete,
    };
    SocketAddr::new(ip, bind_addr.port())
}

async fn verify_healthz_on_stream(stream: UpstreamStream) -> Result<(), io::Error> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(stream)
        .await
        .map_err(|err| io::Error::other(format!("HTTP/1.1 handshake error: {err}")))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("/__silkgate/healthz")
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;

    let res = sender
        .send_request(req)
        .await
        .map_err(|err| io::Error::other(format!("request failed: {err}")))?;
    if res.status() != StatusCode::OK {
        return Err(io::Error::other(format!(
            "unexpected HTTP status {}",
            res.status()
        )));
    }
    let body = res
        .into_body()
        .collect()
        .await
        .map_err(|err| io::Error::other(format!("body read error: {err}")))?
        .to_bytes();
    let body_text = std::str::from_utf8(&body).unwrap_or("");
    if !body_text.contains("\"ok\"") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected healthz payload `{body_text}`"),
        ));
    }
    Ok(())
}
