//! Per-peer untrusted TCP connection caps, OS TCP keepalive tuning, and stream-aware HTTP/1.1 & HTTP/2
//! idle-connection reaping (protecting `Semaphore(8,192)` capacity without interrupting quiet `SSE` or `101 WebSocket` streams).

use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::rt::TokioExecutor;
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use tokio::net::TcpStream;

use super::reverse_proxy::ProxyBody;

/// Maximum concurrent TCP connections permitted from a single untrusted external IPv4 `/32` or IPv6 `/64`.
pub(super) const DEFAULT_MAX_CONNECTIONS_PER_UNTRUSTED_PEER: usize = 128;

/// Hard upper bound on distinct untrusted peer keys tracked simultaneously (`>= MAX_CONCURRENT_CONNECTIONS`).
const MAX_TRACKED_PEER_KEYS: usize = 16_384;

/// OS-level `SO_KEEPALIVE` idle threshold before the kernel sends TCP keepalive probes.
const TCP_KEEPALIVE_IDLE_TIME: Duration = Duration::from_secs(60);

/// Interval between unanswered OS TCP keepalive probes (`reaps half-open NAT/mobile drops across HTTP, SSE, and WebSockets`).
const TCP_KEEPALIVE_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Deadline for a newly accepted TCP/TLS connection to open its first HTTP request stream (`matches HTTP/1.1 header_read_timeout`).
const DEFAULT_FIRST_REQUEST_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum idle duration with zero active streams before closing an established keep-alive or HTTP/2 connection via `GOAWAY`.
const DEFAULT_IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(60);

/// Poll cadence for checking connection-level zero-stream idle expiry.
const DEFAULT_IDLE_REAPER_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Hard drain deadline after `graceful_shutdown()` (`GOAWAY`) when zero streams remain active.
const DEFAULT_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Interval between Hyper HTTP/2 `PING` keepalive frames.
const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// Timeout waiting for an HTTP/2 `PING ACK` before dropping a dead peer socket.
const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Listener connection limits and idle-reaping deadlines.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ListenerPolicy {
    /// Maximum concurrent connections allowed from one untrusted IPv4 `/32` or IPv6 `/64`.
    pub(crate) max_connections_per_untrusted_peer: usize,
    /// Test-only toggle enabling the per-peer cap on loopback (`127.0.0.1` / `::1`) sockets.
    pub(crate) enforce_peer_cap_on_loopback: bool,
    /// Deadline for opening the first HTTP request after connection establishment.
    pub(crate) first_request_timeout: Duration,
    /// Idle keep-alive timeout once all in-flight streams have completed (`0` active streams).
    pub(crate) idle_keepalive_timeout: Duration,
    /// Watchdog check cadence.
    pub(crate) reaper_poll_interval: Duration,
    /// Post-`GOAWAY` socket drain timeout when `0` streams are active.
    pub(crate) graceful_drain_timeout: Duration,
    /// Hyper HTTP/2 `PING` probe interval.
    pub(crate) http2_keep_alive_interval: Duration,
    /// Hyper HTTP/2 `PING ACK` deadline.
    pub(crate) http2_keep_alive_timeout: Duration,
}

impl Default for ListenerPolicy {
    fn default() -> Self {
        Self {
            max_connections_per_untrusted_peer: DEFAULT_MAX_CONNECTIONS_PER_UNTRUSTED_PEER,
            enforce_peer_cap_on_loopback: false,
            first_request_timeout: DEFAULT_FIRST_REQUEST_IDLE_TIMEOUT,
            idle_keepalive_timeout: DEFAULT_IDLE_KEEPALIVE_TIMEOUT,
            reaper_poll_interval: DEFAULT_IDLE_REAPER_POLL_INTERVAL,
            graceful_drain_timeout: DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
            http2_keep_alive_interval: DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
            http2_keep_alive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
        }
    }
}

/// Enables `TCP_NODELAY` and OS-level `SO_KEEPALIVE` probes on an accepted `TcpStream`.
pub(super) fn configure_accepted_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE_TIME)
        .with_interval(TCP_KEEPALIVE_PROBE_INTERVAL);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PeerConnKey {
    V4(u32),
    V6Prefix64(u64),
}

impl PeerConnKey {
    #[must_use]
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.to_bits()),
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    Self::V4(mapped_v4.to_bits())
                } else {
                    let prefix = u64::try_from(v6.to_bits() >> 64).unwrap_or(0);
                    Self::V6Prefix64(prefix)
                }
            }
        }
    }
}

/// Bounded per-peer concurrent connection tracker for direct untrusted TCP peers.
#[derive(Debug, Default)]
pub(super) struct PeerConnectionLimiter {
    counts: Arc<DashMap<PeerConnKey, usize>>,
}

impl PeerConnectionLimiter {
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            counts: Arc::new(DashMap::new()),
        }
    }

    /// Attempts to reserve a connection slot for `peer_ip`, returning `None` if the peer's IPv4 `/32`
    /// or IPv6 `/64` already holds `max_per_peer` active connections.
    #[must_use]
    pub(super) fn try_acquire(
        &self,
        peer_ip: IpAddr,
        max_per_peer: usize,
    ) -> Option<PeerConnectionGuard> {
        if max_per_peer == 0 {
            return None;
        }
        let key = PeerConnKey::from_ip(peer_ip);
        let total_keys = self.counts.len();
        match self.counts.entry(key) {
            Entry::Occupied(mut occupied) => {
                let current = *occupied.get();
                if current >= max_per_peer {
                    return None;
                }
                *occupied.get_mut() = current.saturating_add(1);
            }
            Entry::Vacant(vacant) => {
                if total_keys >= MAX_TRACKED_PEER_KEYS {
                    return None;
                }
                vacant.insert(1);
            }
        }
        Some(PeerConnectionGuard {
            counts: Arc::clone(&self.counts),
            key,
        })
    }

    #[cfg(test)]
    #[must_use]
    pub(super) fn tracked_keys_len(&self) -> usize {
        self.counts.len()
    }
}

/// RAII guard decrementing (and removing at zero) a peer's active TCP connection count on socket drop.
pub(super) struct PeerConnectionGuard {
    counts: Arc<DashMap<PeerConnKey, usize>>,
    key: PeerConnKey,
}

impl Drop for PeerConnectionGuard {
    fn drop(&mut self) {
        if let Entry::Occupied(mut occupied) = self.counts.entry(self.key) {
            let current = *occupied.get();
            if current <= 1 {
                occupied.remove();
            } else {
                *occupied.get_mut() = current - 1;
            }
        }
    }
}

/// Lock-free per-connection request/stream activity state used by the idle connection reaper.
#[derive(Debug)]
pub(super) struct ConnectionActivity {
    connected_at: Instant,
    in_flight_streams: AtomicUsize,
    total_requests: AtomicU64,
    last_idle_elapsed_ms: AtomicU64,
}

impl ConnectionActivity {
    #[must_use]
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            connected_at: Instant::now(),
            in_flight_streams: AtomicUsize::new(0),
            total_requests: AtomicU64::new(0),
            last_idle_elapsed_ms: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub(super) fn begin_stream(self: &Arc<Self>) -> ActiveStreamGuard {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.in_flight_streams.fetch_add(1, Ordering::AcqRel);
        ActiveStreamGuard {
            activity: Arc::clone(self),
        }
    }

    #[must_use]
    pub(super) fn has_active_streams(&self) -> bool {
        self.in_flight_streams.load(Ordering::Acquire) > 0
    }

    #[must_use]
    pub(super) fn has_exceeded_idle_deadline(&self, now: Instant, policy: ListenerPolicy) -> bool {
        if self.in_flight_streams.load(Ordering::Acquire) > 0 {
            return false;
        }
        let now_ms = elapsed_millis_saturating(self.connected_at, now);
        if self.total_requests.load(Ordering::Acquire) == 0 {
            return Duration::from_millis(now_ms) >= policy.first_request_timeout;
        }
        let idle_since_ms = self.last_idle_elapsed_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms.saturating_sub(idle_since_ms)) >= policy.idle_keepalive_timeout
    }
}

/// RAII guard keeping a stream marked active across both handler execution and response body streaming (`SSE`).
pub(super) struct ActiveStreamGuard {
    activity: Arc<ConnectionActivity>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        let now_ms = elapsed_millis_saturating(self.activity.connected_at, Instant::now());
        // Update `last_idle_elapsed_ms` BEFORE decrementing `in_flight_streams` so any reader observing
        // `in_flight_streams == 0` via `Acquire` is guaranteed to see the latest stream completion time.
        self.activity
            .last_idle_elapsed_ms
            .fetch_max(now_ms, Ordering::AcqRel);
        self.activity
            .in_flight_streams
            .fetch_sub(1, Ordering::AcqRel);
    }
}

fn elapsed_millis_saturating(origin: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(origin).as_millis()).unwrap_or(u64::MAX)
}

/// Zero-allocation [`Body`] wrapper tying an [`ActiveStreamGuard`] to the response body's full streaming lifetime.
pub(super) struct TrackedResponseBody {
    inner: ProxyBody,
    _guard: ActiveStreamGuard,
}

impl TrackedResponseBody {
    #[must_use]
    pub(super) fn new(inner: ProxyBody, guard: ActiveStreamGuard) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }
}

impl Body for TrackedResponseBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Drives a `Hyper` HTTP/1.1 or HTTP/2 connection while closing sockets that remain idle with zero active streams.
pub(super) async fn drive_connection_with_idle_reaper<I, S>(
    builder: &AutoConnBuilder<TokioExecutor>,
    io: I,
    service: S,
    activity: Arc<ConnectionActivity>,
    policy: ListenerPolicy,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    S: hyper::service::Service<
            http::Request<Incoming>,
            Response = http::Response<TrackedResponseBody>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let conn = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(conn);

    let mut check_interval = tokio::time::interval(policy.reaper_poll_interval);
    check_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate t=0 tick so the first poll happens after `reaper_poll_interval`.
    check_interval.tick().await;

    let mut shutdown_started_at: Option<Instant> = None;

    loop {
        tokio::select! {
            _ = conn.as_mut() => {
                return;
            }
            _ = check_interval.tick() => {
                let now = Instant::now();
                if let Some(started) = shutdown_started_at {
                    if !activity.has_active_streams()
                        && now.saturating_duration_since(started) >= policy.graceful_drain_timeout
                    {
                        return;
                    }
                    continue;
                }

                if activity.has_exceeded_idle_deadline(now, policy) {
                    conn.as_mut().graceful_shutdown();
                    shutdown_started_at = Some(now);
                }
            }
        }
    }
}
