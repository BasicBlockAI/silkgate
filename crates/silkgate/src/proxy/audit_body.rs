//! Zero-buffer `http_body::Body` request/response stream wrappers recording exact measured
//! `bytes_in`, `bytes_out`, pre-header cancellation (`499 client_aborted`), and total wall-clock
//! `duration_ms` for compliance access logging.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http::{Request, header};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};

use super::audit_format::AuditRecordInput;
use super::event_log::{CompletedAccessEvent, EventLogSink};
use super::handlers::header_str;
use super::reverse_proxy::ProxyBody;
use crate::config::{EventLogMode, LogDetail, LoggingConfig};
use crate::core::asn::IpNetworkIdentity;
use crate::core::metrics::GatewayMetrics;

/// Zero-buffer incoming request body wrapper counting actual payload bytes polled by `Hyper`
/// (`0` heap allocations when `bytes_read` is `None`).
#[derive(Debug)]
pub(crate) struct MeasuredRequestBody {
    inner: Incoming,
    bytes_read: Option<Arc<AtomicU64>>,
}

impl MeasuredRequestBody {
    /// Wraps `inner` with zero allocation and zero byte-counting overhead.
    #[must_use]
    pub(crate) const fn passthrough(inner: Incoming) -> Self {
        Self {
            inner,
            bytes_read: None,
        }
    }

    /// Wraps `inner` with a lock-free atomic byte counter updated as `Hyper` polls request frames.
    #[must_use]
    pub(crate) fn tracked(inner: Incoming) -> (Self, Arc<AtomicU64>) {
        let counter = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner,
                bytes_read: Some(Arc::clone(&counter)),
            },
            counter,
        )
    }
}

impl Body for MeasuredRequestBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &result
            && let (Some(counter), Some(data)) = (&self.bytes_read, frame.data_ref())
        {
            let chunk_len = u64::try_from(data.len()).unwrap_or(0);
            counter.fetch_add(chunk_len, Ordering::Relaxed);
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) struct CapturedAuditRequestMeta {
    pub(crate) method: String,
    pub(crate) query: Option<String>,
    pub(crate) user_agent: String,
    pub(crate) referer: String,
    pub(crate) bytes_in_counter: Option<Arc<AtomicU64>>,
}

pub(crate) fn prepare_measured_audit_request(
    logging: &LoggingConfig,
    request: Request<Incoming>,
) -> (
    Request<MeasuredRequestBody>,
    Option<CapturedAuditRequestMeta>,
) {
    if logging.event_log == EventLogMode::Off {
        return (request.map(MeasuredRequestBody::passthrough), None);
    }
    let include_standard = matches!(logging.detail, LogDetail::Standard | LogDetail::Forensic);
    let include_forensic = logging.detail == LogDetail::Forensic;
    let method = request.method().as_str().to_owned();
    let query = include_forensic
        .then(|| request.uri().query().map(str::to_owned))
        .flatten();
    let user_agent = if include_standard {
        header_str(request.headers(), header::USER_AGENT.as_str())
            .unwrap_or("")
            .to_owned()
    } else {
        String::new()
    };
    let referer = if include_forensic {
        header_str(request.headers(), header::REFERER.as_str())
            .unwrap_or("")
            .to_owned()
    } else {
        String::new()
    };
    let (parts, incoming_body) = request.into_parts();
    let (measured_body, bytes_in_counter) = if include_standard {
        let (tracked, counter) = MeasuredRequestBody::tracked(incoming_body);
        (tracked, Some(counter))
    } else {
        (MeasuredRequestBody::passthrough(incoming_body), None)
    };
    (
        Request::from_parts(parts, measured_body),
        Some(CapturedAuditRequestMeta {
            method,
            query,
            user_agent,
            referer,
            bytes_in_counter,
        }),
    )
}

/// Owned completion metadata attached to a streaming [`ProxyBody`] ONLY when access/error logging is active.
pub(crate) struct PendingAccessAudit {
    pub(crate) event_log: Arc<EventLogSink>,
    pub(crate) metrics: Arc<GatewayMetrics>,
    pub(crate) logging: LoggingConfig,
    pub(crate) started: Instant,
    pub(crate) started_unix: u64,
    pub(crate) upstream_ms: u64,
    pub(crate) request_id: String,
    pub(crate) client_ip: std::net::IpAddr,
    pub(crate) network: Option<IpNetworkIdentity>,
    pub(crate) host: String,
    pub(crate) site: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
    pub(crate) proto: &'static str,
    pub(crate) tls_tier: &'static str,
    pub(crate) status: u16,
    pub(crate) upstream_status: Option<u16>,
    pub(crate) upstream_target: String,
    pub(crate) action: &'static str,
    pub(crate) category: &'static str,
    pub(crate) bytes_in_counter: Option<Arc<AtomicU64>>,
    pub(crate) user_agent: String,
    pub(crate) referer: String,
    pub(crate) session_tag: Option<String>,
}

impl PendingAccessAudit {
    /// Emits this access record with optional measured `bytes_out` and completion `reason`.
    pub(crate) fn emit_with_outcome(self, bytes_out: Option<u64>, reason: &str) {
        let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let bytes_in = self
            .bytes_in_counter
            .as_ref()
            .map(|counter| counter.load(Ordering::Relaxed));
        self.event_log.emit_access(
            &self.logging,
            &CompletedAccessEvent {
                record: AuditRecordInput {
                    timestamp_unix: self.started_unix,
                    kind: "access",
                    intercept_id: None,
                    request_id: &self.request_id,
                    client_ip: "",
                    client_ip_addr: Some(self.client_ip),
                    network: self.network.as_ref(),
                    host: &self.host,
                    site: &self.site,
                    method: &self.method,
                    path: &self.path,
                    query: self.query.as_deref(),
                    proto: self.proto,
                    tls_tier: self.tls_tier,
                    status: Some(self.status),
                    upstream_status: self.upstream_status,
                    upstream_target: &self.upstream_target,
                    action: self.action,
                    category: self.category,
                    reason,
                    verify_detail: None,
                    duration_ms: Some(duration_ms),
                    upstream_ms: Some(self.upstream_ms),
                    bytes_in,
                    bytes_out,
                    user_agent: &self.user_agent,
                    referer: &self.referer,
                    session_tag: self.session_tag.as_deref(),
                },
            },
            &self.metrics,
        );
    }
}

/// RAII cancellation guard armed *before* awaiting origin response headers so HTTP/2 `RST_STREAM`,
/// client disconnects, or shutdown aborts still emit a `499 client_aborted` compliance record.
pub(crate) struct InFlightOriginAuditGuard {
    origin_started: Instant,
    emit_on_cancel: bool,
    pending: Option<PendingAccessAudit>,
}

impl InFlightOriginAuditGuard {
    #[must_use]
    pub(crate) const fn new(
        origin_started: Instant,
        emit_on_cancel: bool,
        pending: Option<PendingAccessAudit>,
    ) -> Self {
        Self {
            origin_started,
            emit_on_cancel,
            pending,
        }
    }

    /// Transfers ownership of the armed audit state once origin response headers have arrived.
    #[must_use]
    pub(crate) fn disarm(&mut self) -> Option<PendingAccessAudit> {
        self.pending.take()
    }
}

impl Drop for InFlightOriginAuditGuard {
    fn drop(&mut self) {
        if let Some(mut audit) = self.pending.take()
            && self.emit_on_cancel
        {
            audit.status = 499;
            audit.upstream_status = None;
            audit.upstream_ms =
                u64::try_from(self.origin_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            audit.emit_with_outcome(Some(0), "client_aborted");
        }
    }
}

struct AuditTrackedBody {
    inner: ProxyBody,
    bytes_out: u64,
    pending: Option<PendingAccessAudit>,
}

impl Drop for AuditTrackedBody {
    fn drop(&mut self) {
        if let Some(audit) = self.pending.take() {
            let reason = if self.inner.is_end_stream() {
                ""
            } else {
                "stream_aborted"
            };
            audit.emit_with_outcome(Some(self.bytes_out), reason);
        }
    }
}

impl Body for AuditTrackedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        match &result {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let chunk_len = u64::try_from(data.len()).unwrap_or(0);
                    self.bytes_out = self.bytes_out.saturating_add(chunk_len);
                }
                if self.inner.is_end_stream()
                    && let Some(audit) = self.pending.take()
                {
                    audit.emit_with_outcome(Some(self.bytes_out), "");
                }
            }
            Poll::Ready(None) => {
                if let Some(audit) = self.pending.take() {
                    audit.emit_with_outcome(Some(self.bytes_out), "");
                }
            }
            Poll::Ready(Some(Err(_))) => {
                if let Some(audit) = self.pending.take() {
                    audit.emit_with_outcome(Some(self.bytes_out), "stream_error");
                }
            }
            Poll::Pending => {}
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Wraps `body` so exact streamed response bytes and end-to-end duration are logged on stream finish.
#[must_use]
pub(crate) fn wrap_proxy_body_with_audit(
    body: ProxyBody,
    pending: PendingAccessAudit,
) -> ProxyBody {
    AuditTrackedBody {
        inner: body,
        bytes_out: 0,
        pending: Some(pending),
    }
    .boxed()
}
