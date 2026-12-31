//! Data-plane TCP, `Rustls` (`X25519MLKEM768` + `LazyConfigAcceptor`), and `#[cfg(unix)]` Unix socket listeners.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::Acceptor as RustlsAcceptor;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::LazyConfigAcceptor;

use super::conn_guard::{
    ConnectionActivity, ListenerPolicy, ListenerStreamTracker, PeerConnectionGuard,
    PeerConnectionLimiter, ScopedStreamExecutor, TrackedResponseBody,
    configure_accepted_tcp_socket, drive_connection_with_idle_reaper,
};
use super::fingerprint::NativeTlsProfile;
use super::handlers::{ProxyRuntime, handle_proxy_request};
use super::sni_tls::leaf_cert_sha256;
use super::trusted_ip::PeerTransport;

/// Maximum concurrent active connections accepted by a single listener instance.
const MAX_CONCURRENT_CONNECTIONS: usize = 8_192;

/// Brief wait window to acquire a connection slot under surge before dropping excess sockets.
const CONNECTION_PERMIT_ACQUIRE_WAIT: Duration = Duration::from_millis(250);

/// Total wall-clock deadline for completing TLS `ClientHello` + handshake (`Slowloris` TLS defense).
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/1.1 request-header read deadline (`Slowloris` header drip defense; does not affect active `SSE`/`WebSocket`).
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum concurrent HTTP/2 streams multiplexed on a single TLS/TCP connection.
const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 256;

/// Brief pause after a transient OS resource error on `accept()` (e.g. `EMFILE`/`ENFILE`) so in-flight
/// sockets can close instead of spinning CPU or permanently killing the listener task.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Drains active HTTP/1.1 & HTTP/2 connections up to `drain_timeout`, then aborts remaining
/// connection tasks AND awaits completion of all spawned HTTP/2 stream `JoinHandle`s so stream
/// cancellation destructors (`499 client_aborted` / `stream_aborted`) finish before final log flush.
async fn drain_spawned_connections(
    mut tasks: JoinSet<()>,
    stream_tracker: &ListenerStreamTracker,
    drain_timeout: Duration,
) {
    if !tasks.is_empty()
        && tokio::time::timeout(drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    stream_tracker.abort_and_join_all().await;
}

/// Returns `true` for per-connection `accept()` errors (aborted/reset handshakes) that require zero backoff.
#[must_use]
pub(crate) fn is_per_connection_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::WouldBlock
    )
}

/// Wraps an underlying socket stream together with its [`OwnedSemaphorePermit`] and optional
/// per-peer [`PeerConnectionGuard`] so connection slots stay reserved for the physical socket's
/// entire lifetime (including detached `101 WebSocket` upgrades).
struct PermittedIo<S> {
    inner: S,
    _permit: OwnedSemaphorePermit,
    _peer_guard: Option<PeerConnectionGuard>,
}

impl<S: AsyncRead + Unpin> AsyncRead for PermittedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PermittedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn configured_auto_conn_builder(
    policy: ListenerPolicy,
    executor: ScopedStreamExecutor,
) -> AutoConnBuilder<ScopedStreamExecutor> {
    let mut builder = AutoConnBuilder::new(executor);
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
        .keep_alive_interval(Some(policy.http2_keep_alive_interval))
        .keep_alive_timeout(policy.http2_keep_alive_timeout);
    builder
}

/// Errors emitted while binding or configuring `SilkGate` data-plane listeners.
#[derive(Debug, Error)]
pub enum ListenerError {
    /// Failed to bind TCP or Unix domain socket.
    #[error("listener socket bind error: {0}")]
    Io(#[from] io::Error),
    /// Failed to parse PEM certificates or private key.
    #[error("TLS certificate/key PEM error: {0}")]
    Pem(String),
    /// `Rustls` server configuration validation failed.
    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),
}

/// Builds a post-quantum-preferring `Rustls` [`RustlsServerConfig`] (`X25519MLKEM768` + `h2` / `http/1.1` ALPN).
///
/// # Errors
///
/// Returns [`ListenerError`] if the PEM certificate chain or private key cannot be loaded.
pub fn load_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<RustlsServerConfig>, ListenerError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let certs_iter = CertificateDer::pem_file_iter(cert_path)
        .map_err(|err| ListenerError::Pem(format!("`{}`: {err}", cert_path.display())))?;
    let mut certs = Vec::new();
    for item in certs_iter {
        let cert =
            item.map_err(|err| ListenerError::Pem(format!("`{}`: {err}", cert_path.display())))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(ListenerError::Pem(format!(
            "no PEM certificates found in `{}`",
            cert_path.display()
        )));
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|err| ListenerError::Pem(format!("`{}`: {err}", key_path.display())))?;

    let mut server_config = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(server_config))
}

/// Serves an already-bound `TcpListener` (plain HTTP or `Rustls` HTTPS) until `shutdown_rx` signals `true`.
///
/// # Errors
///
/// Returns [`ListenerError::Io`] if accepting an incoming TCP socket fails unrecoverably.
pub async fn serve_tcp_listener(
    listener: TcpListener,
    tls_config: Option<Arc<RustlsServerConfig>>,
    runtime: Arc<ProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ListenerError> {
    let reloadable_tls = tls_config.map(|cfg| Arc::new(ArcSwapOption::from(Some(cfg))));
    serve_reloadable_tcp_listener(listener, reloadable_tls, runtime, shutdown_rx).await
}

/// Serves an already-bound `TcpListener` whose optional `Rustls` server certificate configuration
/// can be hot-swapped atomically via [`ArcSwapOption`] (including `0ms` HTTP <-> HTTPS transitions
/// and ACME SNI certificate renewals) without dropping in-flight connections.
///
/// # Errors
///
/// Returns [`ListenerError::Io`] if accepting an incoming TCP socket fails unrecoverably.
pub async fn serve_reloadable_tcp_listener(
    listener: TcpListener,
    tls_config: Option<Arc<ArcSwapOption<RustlsServerConfig>>>,
    runtime: Arc<ProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ListenerError> {
    serve_reloadable_tcp_listener_with_policy(
        listener,
        tls_config,
        runtime,
        shutdown_rx,
        ListenerPolicy::default(),
    )
    .await
}

/// Serves an already-bound `TcpListener` with a custom shutdown connection/stream drain deadline
/// (used by integration tests verifying forced HTTP/2 drain expiry and cancellation flushing).
///
/// # Errors
///
/// Returns [`ListenerError::Io`] if accepting an incoming TCP socket fails unrecoverably.
#[doc(hidden)]
pub async fn serve_tcp_listener_with_drain_timeout(
    listener: TcpListener,
    tls_config: Option<Arc<RustlsServerConfig>>,
    runtime: Arc<ProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
    shutdown_drain_timeout: Duration,
) -> Result<(), ListenerError> {
    let reloadable_tls = tls_config.map(|cfg| Arc::new(ArcSwapOption::from(Some(cfg))));
    let policy = ListenerPolicy {
        shutdown_drain_timeout,
        ..ListenerPolicy::default()
    };
    serve_reloadable_tcp_listener_with_policy(
        listener,
        reloadable_tls,
        runtime,
        shutdown_rx,
        policy,
    )
    .await
}

pub(crate) async fn serve_reloadable_tcp_listener_with_policy(
    listener: TcpListener,
    tls_config: Option<Arc<ArcSwapOption<RustlsServerConfig>>>,
    runtime: Arc<ProxyRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
    policy: ListenerPolicy,
) -> Result<(), ListenerError> {
    let conn_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let peer_limiter = PeerConnectionLimiter::new();
    let stream_tracker = ListenerStreamTracker::new();
    let mut conn_tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    drop(listener);
                    drain_spawned_connections(
                        conn_tasks,
                        &stream_tracker,
                        policy.shutdown_drain_timeout,
                    )
                    .await;
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == io::ErrorKind::InvalidInput => return Err(err.into()),
                    Err(err) => {
                        if !is_per_connection_accept_error(&err) {
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        }
                        continue;
                    }
                };
                configure_accepted_tcp_socket(&stream);
                let bypass_peer_cap = !policy.enforce_peer_cap_on_loopback
                    && super::rfc7239::is_trusted_proxy_with_feeds(
                        peer_addr.ip(),
                        &runtime.config.load(),
                        Some(&runtime.bot_feeds),
                    );
                let peer_guard = if bypass_peer_cap {
                    None
                } else {
                    let Some(guard) = peer_limiter
                        .try_acquire(peer_addr.ip(), policy.max_connections_per_untrusted_peer)
                    else {
                        drop(stream);
                        continue;
                    };
                    Some(guard)
                };
                let Ok(Ok(permit)) = tokio::time::timeout(
                    CONNECTION_PERMIT_ACQUIRE_WAIT,
                    Arc::clone(&conn_limiter).acquire_owned(),
                )
                .await
                else {
                    drop(stream);
                    continue;
                };
                let permitted_stream = PermittedIo {
                    inner: stream,
                    _permit: permit,
                    _peer_guard: peer_guard,
                };
                let conn_runtime = Arc::clone(&runtime);
                let tls_snapshot = tls_config.as_ref().and_then(|swap| swap.load_full());
                let conn_shutdown = shutdown_rx.clone();
                let conn_executor = stream_tracker.executor_for_connection();
                conn_tasks.spawn(async move {
                    serve_tcp_connection(
                        permitted_stream,
                        peer_addr,
                        tls_snapshot,
                        conn_runtime,
                        policy,
                        conn_executor,
                        conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

async fn serve_tcp_connection(
    stream: PermittedIo<TcpStream>,
    peer_addr: SocketAddr,
    tls_config: Option<Arc<RustlsServerConfig>>,
    runtime: Arc<ProxyRuntime>,
    policy: ListenerPolicy,
    executor: ScopedStreamExecutor,
    shutdown_rx: watch::Receiver<bool>,
) {
    let activity = ConnectionActivity::new();
    let builder = configured_auto_conn_builder(policy, executor.clone());
    if let Some(server_config) = tls_config {
        let alpn_runtime = Arc::clone(&runtime);
        let handshake = async {
            let acceptor = LazyConfigAcceptor::new(RustlsAcceptor::default(), stream);
            let start = acceptor.await.ok()?;
            let client_hello = start.client_hello();
            let offers_acme_alpn = client_hello.alpn().is_some_and(|mut protos| {
                protos.any(|proto| proto == super::acme_cert::ACME_TLS_ALPN_PROTOCOL)
            });
            if offers_acme_alpn {
                let sni_name = client_hello.server_name().map(str::to_owned);
                if let Some(alpn_cfg) = alpn_runtime.acme.lookup_alpn01_config(sni_name.as_deref())
                    && let Ok(mut alpn_stream) = start.into_stream(alpn_cfg).await
                {
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut alpn_stream).await;
                }
                return None;
            }
            let cert_sha256 = server_config
                .cert_resolver
                .resolve(client_hello)
                .as_deref()
                .and_then(leaf_cert_sha256);
            let profile = Arc::new(NativeTlsProfile::from_client_hello_with_cert(
                &start.client_hello(),
                cert_sha256,
            ));
            let tls_stream = start.into_stream(server_config).await.ok()?;
            Some((tls_stream, profile))
        };
        let Ok(Some((tls_stream, native_profile))) =
            tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await
        else {
            return;
        };

        let transport = PeerTransport::Tcp {
            peer_addr,
            terminated_tls: true,
        };
        let svc_activity = Arc::clone(&activity);
        let service = service_fn(move |req| {
            let req_runtime = Arc::clone(&runtime);
            let req_profile = Arc::clone(&native_profile);
            let stream_guard = svc_activity.begin_stream();
            async move {
                let resp =
                    handle_proxy_request(req_runtime, transport, Some(req_profile), req).await?;
                Ok::<_, std::convert::Infallible>(
                    resp.map(|body| TrackedResponseBody::new(body, stream_guard)),
                )
            }
        });
        drive_connection_with_idle_reaper(
            &builder,
            executor,
            TokioIo::new(tls_stream),
            service,
            activity,
            policy,
            shutdown_rx,
        )
        .await;
    } else {
        let transport = PeerTransport::Tcp {
            peer_addr,
            terminated_tls: false,
        };
        let svc_activity = Arc::clone(&activity);
        let service = service_fn(move |req| {
            let req_runtime = Arc::clone(&runtime);
            let stream_guard = svc_activity.begin_stream();
            async move {
                let resp = handle_proxy_request(req_runtime, transport, None, req).await?;
                Ok::<_, std::convert::Infallible>(
                    resp.map(|body| TrackedResponseBody::new(body, stream_guard)),
                )
            }
        });
        drive_connection_with_idle_reaper(
            &builder,
            executor,
            TokioIo::new(stream),
            service,
            activity,
            policy,
            shutdown_rx,
        )
        .await;
    }
}

/// Binds a local Unix domain socket (`#[cfg(unix)]`) with explicit octal file permissions (`0o660` or `0o666`).
///
/// # Errors
///
/// Returns [`ListenerError`] if creating parent directories or binding the Unix socket fails.
#[cfg(unix)]
pub fn bind_unix_socket_with_mode(
    socket_path: &Path,
    mode: u32,
) -> Result<tokio::net::UnixListener, ListenerError> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = tokio::net::UnixListener::bind(socket_path)?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode));
    Ok(listener)
}

/// Serves an already-bound `UnixListener` (`#[cfg(unix)]`) until `shutdown_rx` signals `true`.
///
/// # Errors
///
/// Returns [`ListenerError`] if accepting an incoming Unix socket connection fails unrecoverably.
#[cfg(unix)]
pub async fn serve_bound_unix_listener(
    listener: tokio::net::UnixListener,
    socket_path: &Path,
    runtime: Arc<ProxyRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ListenerError> {
    let conn_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let policy = ListenerPolicy::default();
    let stream_tracker = ListenerStreamTracker::new();
    let mut conn_tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    drop(listener);
                    let _ = std::fs::remove_file(socket_path);
                    drain_spawned_connections(
                        conn_tasks,
                        &stream_tracker,
                        policy.shutdown_drain_timeout,
                    )
                    .await;
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == io::ErrorKind::InvalidInput => return Err(err.into()),
                    Err(err) => {
                        if !is_per_connection_accept_error(&err) {
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        }
                        continue;
                    }
                };
                let Ok(Ok(permit)) = tokio::time::timeout(
                    CONNECTION_PERMIT_ACQUIRE_WAIT,
                    Arc::clone(&conn_limiter).acquire_owned(),
                )
                .await
                else {
                    drop(stream);
                    continue;
                };
                let permitted_stream = PermittedIo {
                    inner: stream,
                    _permit: permit,
                    _peer_guard: None,
                };
                let conn_runtime = Arc::clone(&runtime);
                let conn_shutdown = shutdown_rx.clone();
                let conn_executor = stream_tracker.executor_for_connection();
                conn_tasks.spawn(async move {
                    let activity = ConnectionActivity::new();
                    let svc_activity = Arc::clone(&activity);
                    let service = service_fn(move |req| {
                        let req_runtime = Arc::clone(&conn_runtime);
                        let stream_guard = svc_activity.begin_stream();
                        async move {
                            let resp = handle_proxy_request(
                                req_runtime,
                                PeerTransport::UnixSocket,
                                None,
                                req,
                            )
                            .await?;
                            Ok::<_, std::convert::Infallible>(
                                resp.map(|body| TrackedResponseBody::new(body, stream_guard)),
                            )
                        }
                    });
                    let builder = configured_auto_conn_builder(policy, conn_executor.clone());
                    drive_connection_with_idle_reaper(
                        &builder,
                        conn_executor,
                        TokioIo::new(permitted_stream),
                        service,
                        activity,
                        policy,
                        conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

/// Binds (`0o660` permissions) and serves a local Unix domain socket (`#[cfg(unix)]`) for zero-port local Nginx/Caddy chaining.
///
/// # Errors
///
/// Returns [`ListenerError`] if creating parent directories or binding the Unix socket fails.
#[cfg(unix)]
pub async fn serve_unix_socket(
    socket_path: &Path,
    runtime: Arc<ProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ListenerError> {
    let listener = bind_unix_socket_with_mode(socket_path, 0o660)?;
    serve_bound_unix_listener(listener, socket_path, runtime, shutdown_rx).await
}
