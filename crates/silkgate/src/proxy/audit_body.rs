//! Zero-buffer `http_body::Body` stream wrapper recording exact `bytes_out` and total wall-clock
//! `duration_ms` upon response completion for compliance access logging.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};

use super::audit_format::AuditRecordInput;
use super::event_log::{CompletedAccessEvent, EventLogSink};
use super::handlers::unix_now_secs;
use super::reverse_proxy::ProxyBody;
use crate::config::LoggingConfig;
use crate::core::asn::IpNetworkIdentity;
use crate::core::metrics::GatewayMetrics;

/// Owned completion metadata attached to a streaming [`ProxyBody`] ONLY when access/error logging is active.
pub(crate) struct PendingAccessAudit {
    pub(crate) event_log: Arc<EventLogSink>,
    pub(crate) metrics: Arc<GatewayMetrics>,
    pub(crate) logging: LoggingConfig,
    pub(crate) started: Instant,
    pub(crate) upstream_ms: u64,
    pub(crate) request_id: String,
    pub(crate) client_ip: std::net::IpAddr,
    pub(crate) network: Option<IpNetworkIdentity>,
    pub(crate) host: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
    pub(crate) proto: &'static str,
    pub(crate) tls_tier: &'static str,
    pub(crate) status: u16,
    pub(crate) upstream_status: u16,
    pub(crate) upstream_target: String,
    pub(crate) action: &'static str,
    pub(crate) category: &'static str,
    pub(crate) bytes_in: u64,
    pub(crate) user_agent: String,
    pub(crate) referer: String,
    pub(crate) session_tag: Option<String>,
}

impl PendingAccessAudit {
    /// Emits this completed access record immediately (used for `101 WebSocket` / `SSE` stream starts or `Drop`).
    pub(crate) fn emit_now(self, bytes_out: u64) {
        let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.event_log.emit_access(
            &self.logging,
            &CompletedAccessEvent {
                record: AuditRecordInput {
                    timestamp_unix: unix_now_secs(),
                    kind: "access",
                    intercept_id: None,
                    request_id: &self.request_id,
                    client_ip: "",
                    client_ip_addr: Some(self.client_ip),
                    network: self.network.as_ref(),
                    host: &self.host,
                    method: &self.method,
                    path: &self.path,
                    query: self.query.as_deref(),
                    proto: self.proto,
                    tls_tier: self.tls_tier,
                    status: Some(self.status),
                    upstream_status: Some(self.upstream_status),
                    upstream_target: &self.upstream_target,
                    action: self.action,
                    category: self.category,
                    reason: "",
                    verify_detail: None,
                    duration_ms: Some(duration_ms),
                    upstream_ms: Some(self.upstream_ms),
                    bytes_in: Some(self.bytes_in),
                    bytes_out: Some(bytes_out),
                    user_agent: &self.user_agent,
                    referer: &self.referer,
                    session_tag: self.session_tag.as_deref(),
                },
            },
            &self.metrics,
        );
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
            audit.emit_now(self.bytes_out);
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
        if let Poll::Ready(Some(Ok(frame))) = &result
            && let Some(data) = frame.data_ref()
        {
            let chunk_len = u64::try_from(data.len()).unwrap_or(0);
            self.bytes_out = self.bytes_out.saturating_add(chunk_len);
        }
        if matches!(&result, Poll::Ready(None | Some(Err(_))))
            && let Some(audit) = self.pending.take()
        {
            audit.emit_now(self.bytes_out);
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
