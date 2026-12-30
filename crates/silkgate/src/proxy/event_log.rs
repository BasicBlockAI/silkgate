//! High-throughput, non-blocking, sharded pre-formatted `JSONL` request audit & security event stream
//! (`0 ns` when `event_log = "off"`, `16` reusable `16 KiB` shards, `512`-chunk burst queue, `200 ms`
//! idle sweep, `0600` quantitative rotation, `.jsonl.gz` archiving, and `logrotate` `SIGHUP` reopen).

use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel,
};
use std::sync::{Arc, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};

use super::audit_format::{AuditRecordInput, write_audit_jsonl_line};
use super::audit_rotate::{AuditFileRotator, FileRotationSpec};
use crate::config::{EventLogMode, LogScope, LoggingConfig};
use crate::core::metrics::{GatewayMetrics, InterceptEvent};

/// Number of cache-friendly worker formatting shards (`16` shards, power of two).
const SHARD_COUNT: usize = 16;

/// Per-shard byte threshold (`16 KiB`) at which a shard immediately dispatches its chunk to the writer thread.
const SHARD_FLUSH_THRESHOLD: usize = 16 * 1024;

/// Initial capacity (`20 KiB`) allocated per reusable shard byte buffer.
const SHARD_BUFFER_CAPACITY: usize = 20 * 1024;

/// Bounded writer channel capacity (`512` chunks * `~32 KiB` = `~16 MiB` peak burst absorption).
const WRITER_QUEUE_CAPACITY: usize = 512;

/// Maximum recycled `Vec<u8>` buffers retained in the lock-free pool (`64` buffers = `~1.25 MiB`).
const MAX_RECYCLED_BUFFERS: usize = 64;

/// Coalesced syscall write buffer high-water mark (`128 KiB`) on the writer OS thread.
const SYSCALL_COALESCE_WATERMARK: usize = 128 * 1024;

/// Maximum idle delay (`200 ms`) before partial shard buffers are swept to disk on low-traffic sites.
const PARTIAL_SHARD_SWEEP_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq)]
enum SinkTarget {
    Stdout,
    File(FileRotationSpec),
}

impl SinkTarget {
    fn from_config(config: &LoggingConfig) -> Option<Self> {
        match config.event_log {
            EventLogMode::Off => None,
            EventLogMode::Stdout => Some(Self::Stdout),
            EventLogMode::File => Some(Self::File(FileRotationSpec {
                path: config.file.clone(),
                max_bytes: u64::from(config.max_file_size_mb).saturating_mul(1024 * 1024),
                max_files: config.max_files.max(1),
                compress_rotated: config.compress_rotated,
            })),
        }
    }
}

#[derive(Default)]
struct ShardBuffer {
    target: Option<SinkTarget>,
    bytes: Vec<u8>,
    records: u64,
}

enum WriterCommand {
    Chunk {
        target: SinkTarget,
        bytes: Vec<u8>,
        records: u64,
    },
    Reopen,
    Flush(SyncSender<()>),
}

struct ActiveAuditPipeline {
    /// Serializes cold-path `flush()`/`reopen()` drain+enqueue so competing flushers never overtake drained chunks.
    barrier_lock: Mutex<()>,
    /// Shared `read()` across shard-unlock-to-`try_send(Chunk)`; exclusive `write()` during `drain_shards_for_barrier()`.
    enqueue_gate: RwLock<()>,
    shards: [Mutex<ShardBuffer>; SHARD_COUNT],
    recycled: Mutex<Vec<Vec<u8>>>,
    next_shard: AtomicUsize,
    unreported_drops: AtomicU64,
    bound_metrics: Arc<Mutex<Option<Weak<GatewayMetrics>>>>,
    tx: SyncSender<WriterCommand>,
}

impl ActiveAuditPipeline {
    fn take_recycled_buffer(&self) -> Vec<u8> {
        self.recycled
            .lock()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(SHARD_BUFFER_CAPACITY))
    }

    fn return_recycled_buffer(&self, mut buf: Vec<u8>) {
        if buf.capacity() > 64 * 1024 {
            return;
        }
        buf.clear();
        let mut pool = self.recycled.lock();
        if pool.len() < MAX_RECYCLED_BUFFERS {
            pool.push(buf);
        }
    }

    fn record_drops(&self, count: u64, metrics: Option<&GatewayMetrics>) {
        let add = count.max(1);
        if let Some(m) = metrics {
            let pending = self.unreported_drops.swap(0, Ordering::Relaxed);
            m.inc_event_logs_dropped(add.saturating_add(pending));
            return;
        }
        let upgraded = self.bound_metrics.lock().as_ref().and_then(Weak::upgrade);
        if let Some(m) = upgraded {
            let pending = self.unreported_drops.swap(0, Ordering::Relaxed);
            m.inc_event_logs_dropped(add.saturating_add(pending));
        } else {
            self.unreported_drops.fetch_add(add, Ordering::Relaxed);
        }
    }

    fn flush_unreported_drops(&self, metrics: &GatewayMetrics) {
        let pending = self.unreported_drops.swap(0, Ordering::Relaxed);
        if pending > 0 {
            metrics.inc_event_logs_dropped(pending);
        }
    }

    fn dispatch_chunk(
        &self,
        target: SinkTarget,
        bytes: Vec<u8>,
        records: u64,
        blocking: bool,
        metrics: Option<&GatewayMetrics>,
    ) {
        if bytes.is_empty() {
            return;
        }
        if let Some(m) = metrics {
            self.flush_unreported_drops(m);
        }
        let cmd = WriterCommand::Chunk {
            target,
            bytes,
            records: records.max(1),
        };
        if blocking {
            if self.tx.send(cmd).is_err() {
                self.record_drops(records, metrics);
            }
        } else {
            match self.tx.try_send(cmd) {
                Ok(()) => {}
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                    self.record_drops(records, metrics);
                }
            }
        }
    }

    fn sweep_partial_shards_background(&self) {
        let Some(_enqueue_guard) = self.enqueue_gate.try_read() else {
            // An explicit `flush()` / `reopen()` holds `write()` and is draining all shards itself.
            return;
        };
        self.sweep_partial_shards_under_read_guard(None);
    }

    fn sweep_partial_shards_under_read_guard(
        &self,
        mut on_between_unlock_and_enqueue: Option<&mut dyn FnMut()>,
    ) {
        for shard_mutex in &self.shards {
            let mut shard = shard_mutex.lock();
            if shard.bytes.is_empty() {
                continue;
            }
            if let Some(target) = shard.target.take() {
                let replacement = self.take_recycled_buffer();
                let chunk = std::mem::replace(&mut shard.bytes, replacement);
                let records = std::mem::replace(&mut shard.records, 0);
                drop(shard);
                if let Some(hook) = on_between_unlock_and_enqueue.as_deref_mut() {
                    hook();
                }
                self.dispatch_chunk(target, chunk, records, false, None);
            } else {
                shard.bytes.clear();
                shard.records = 0;
            }
        }
    }

    /// Acquires the exclusive `enqueue_gate` write barrier (waiting for every concurrent extractor
    /// between shard-unlock and `tx.try_send(Chunk)` to finish enqueuing into `self.tx`) and
    /// atomically extracts all remaining non-empty shard buffers without holding `write()` across
    /// potentially blocking channel sends.
    fn drain_shards_for_barrier(&self) -> Vec<(SinkTarget, Vec<u8>, u64)> {
        let _exclusive_gate = self.enqueue_gate.write();
        let mut drained = Vec::new();
        for shard_mutex in &self.shards {
            let mut shard = shard_mutex.lock();
            if shard.bytes.is_empty() {
                continue;
            }
            if let Some(target) = shard.target.take() {
                let replacement = self.take_recycled_buffer();
                let chunk = std::mem::replace(&mut shard.bytes, replacement);
                let records = std::mem::replace(&mut shard.records, 0);
                drained.push((target, chunk, records));
            } else {
                shard.bytes.clear();
                shard.records = 0;
            }
        }
        drained
    }
}

/// Parameters describing a resolved visitor challenge verification event (`POST /__silkgate/verify`).
#[derive(Debug, Clone, Copy)]
pub struct VerifyStreamEvent<'a> {
    /// Event timestamp in Unix seconds.
    pub timestamp_unix: u64,
    /// Correlated initial intercept sequence `id`, if matched in the ring buffer.
    pub intercept_id: Option<u64>,
    /// Client IP address.
    pub client_ip: IpAddr,
    /// Normalized virtual-host domain, if present.
    pub host: &'a str,
    /// Resolved configured virtual-host site attribution key, if multi-domain policy is active.
    pub site: &'a str,
    /// Optional request correlation ID.
    pub request_id: &'a str,
    /// Exact HTTP status code returned by `/__silkgate/verify` (`200`, `400`, `403`, `408`, `429`).
    pub status: u16,
    /// Outcome code (`"passed_silent"`, `"passed_checkbox"`, `"challenge_checkbox"`, `"failed_challenge"`).
    pub outcome: &'static str,
    /// Optional internal 20-signal probe forensic code.
    pub verify_detail: Option<&'static str>,
}

/// Completed proxied or gateway-answered request event emitted when `scope = "all"` (or `5xx` error).
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompletedAccessEvent<'a> {
    pub(crate) record: AuditRecordInput<'a>,
}

/// Shared non-blocking `JSONL` request audit & security event stream handle cloned across listener tasks.
pub struct EventLogSink {
    pipeline: OnceLock<Option<Arc<ActiveAuditPipeline>>>,
    bound_metrics: Arc<Mutex<Option<Weak<GatewayMetrics>>>>,
}

impl std::fmt::Debug for EventLogSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventLogSink")
            .field("initialized", &self.pipeline.get().is_some())
            .field("metrics_bound", &self.bound_metrics.lock().is_some())
            .finish()
    }
}

impl Default for EventLogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl EventLogSink {
    /// Creates an uninitialized sink (`0` threads and `0` heap allocations until enabled).
    #[must_use]
    pub fn new() -> Self {
        Self {
            pipeline: OnceLock::new(),
            bound_metrics: Arc::new(Mutex::new(None)),
        }
    }

    /// Binds `metrics` weakly so background writer I/O or periodic sweep drop counts publish
    /// directly into `event_logs_dropped_total` without waiting for subsequent logged traffic.
    pub fn bind_metrics(&self, metrics: &Arc<GatewayMetrics>) {
        *self.bound_metrics.lock() = Some(Arc::downgrade(metrics));
        self.drain_pending_drops(metrics);
    }

    /// Transfers any pending background writer drop count into `metrics` in `O(1)` without blocking.
    pub fn drain_pending_drops(&self, metrics: &GatewayMetrics) {
        if let Some(Some(pipe)) = self.pipeline.get() {
            pipe.flush_unreported_drops(metrics);
        }
    }

    /// Enqueues a gate intercept or challenge event (`0 ns` when `event_log == Off`).
    #[expect(
        clippy::too_many_arguments,
        reason = "Extended metadata overload kept private inside proxy layer while emit_intercept preserves existing 4-arg signature"
    )]
    pub(crate) fn emit_intercept_detailed(
        &self,
        logging: &LoggingConfig,
        record_id: u64,
        evt: &InterceptEvent<'_>,
        site: &str,
        status: Option<u16>,
        request_id: &str,
        query: Option<&str>,
        referer: &str,
        proto: &str,
        tls_tier: &str,
        session_tag: Option<&str>,
        metrics: &GatewayMetrics,
    ) {
        let Some(target) = SinkTarget::from_config(logging) else {
            return;
        };
        if logging.scope == LogScope::Blocked && !is_hard_block_action(evt.action) {
            return;
        }
        let input = AuditRecordInput {
            timestamp_unix: evt.timestamp_unix,
            kind: "intercept",
            intercept_id: Some(record_id),
            request_id,
            client_ip: evt.client_ip,
            client_ip_addr: None,
            network: evt.network,
            host: evt.host,
            site,
            method: evt.method,
            path: evt.path,
            query,
            proto,
            tls_tier,
            status,
            upstream_status: None,
            upstream_target: "",
            action: evt.action,
            category: evt.category,
            reason: evt.reason,
            verify_detail: None,
            duration_ms: None,
            upstream_ms: None,
            bytes_in: None,
            bytes_out: None,
            user_agent: evt.user_agent,
            referer,
            session_tag,
        };
        self.append_formatted(target, logging, &input, metrics);
    }

    /// Enqueues an initial gate intercept event without extra HTTP transport context.
    pub fn emit_intercept(
        &self,
        logging: &LoggingConfig,
        record_id: u64,
        evt: &InterceptEvent<'_>,
        metrics: &GatewayMetrics,
    ) {
        self.emit_intercept_detailed(
            logging, record_id, evt, "", None, "", None, "", "", "", None, metrics,
        );
    }

    /// Enqueues a challenge verification resolution event (`passed_*`, `challenge_checkbox`, or `failed_challenge`).
    pub fn emit_verify(
        &self,
        logging: &LoggingConfig,
        event: VerifyStreamEvent<'_>,
        metrics: &GatewayMetrics,
    ) {
        let Some(target) = SinkTarget::from_config(logging) else {
            return;
        };
        if logging.scope == LogScope::Blocked && event.outcome != "failed_challenge" {
            return;
        }
        let input = AuditRecordInput {
            timestamp_unix: event.timestamp_unix,
            kind: "verify",
            intercept_id: event.intercept_id,
            request_id: event.request_id,
            client_ip: "",
            client_ip_addr: Some(event.client_ip),
            network: None,
            host: event.host,
            site: event.site,
            method: "POST",
            path: "/__silkgate/verify",
            query: None,
            proto: "",
            tls_tier: "",
            status: Some(event.status),
            upstream_status: None,
            upstream_target: "",
            action: event.outcome,
            category: "visitor",
            reason: "",
            verify_detail: event.verify_detail,
            duration_ms: None,
            upstream_ms: None,
            bytes_in: None,
            bytes_out: None,
            user_agent: "",
            referer: "",
            session_tag: None,
        };
        self.append_formatted(target, logging, &input, metrics);
    }

    /// Enqueues a completed request access/audit record (`scope = "all"` or upstream `5xx` error).
    pub(crate) fn emit_access(
        &self,
        logging: &LoggingConfig,
        event: &CompletedAccessEvent<'_>,
        metrics: &GatewayMetrics,
    ) {
        let Some(target) = SinkTarget::from_config(logging) else {
            return;
        };
        self.append_formatted(target, logging, &event.record, metrics);
    }

    /// Signals the writer thread to reopen its active file descriptor (for `SIGHUP` / external `logrotate`).
    pub fn reopen(&self) {
        if let Some(Some(pipe)) = self.pipeline.get() {
            let _barrier_guard = pipe.barrier_lock.lock();
            for (target, chunk, records) in pipe.drain_shards_for_barrier() {
                pipe.dispatch_chunk(target, chunk, records, false, None);
            }
            let _ = pipe.tx.try_send(WriterCommand::Reopen);
        }
    }

    /// Synchronously sweeps all 16 worker shards without dropping buffered records, flushes queued
    /// chunks to disk, and waits for any background `.gz` archive compression job.
    pub fn flush(&self) {
        self.flush_internal(None);
    }

    fn flush_internal(&self, on_after_drain_before_enqueue: Option<&mut dyn FnMut()>) {
        let Some(Some(pipe)) = self.pipeline.get() else {
            return;
        };
        let ack_rx = {
            let _barrier_guard = pipe.barrier_lock.lock();
            let drained = pipe.drain_shards_for_barrier();
            if let Some(hook) = on_after_drain_before_enqueue {
                hook();
            }
            for (target, chunk, records) in drained {
                pipe.dispatch_chunk(target, chunk, records, true, None);
            }
            let (ack_tx, ack_rx) = sync_channel(1);
            if pipe.tx.send(WriterCommand::Flush(ack_tx)).is_err() {
                return;
            }
            ack_rx
        };
        let _ = ack_rx.recv();
    }

    /// Synchronously flushes all buffered shards and transfers any background writer I/O or sweep
    /// drop counts into `metrics.event_logs_dropped_total`.
    pub fn flush_with_metrics(&self, metrics: &GatewayMetrics) {
        self.flush();
        if let Some(Some(pipe)) = self.pipeline.get() {
            pipe.flush_unreported_drops(metrics);
        }
    }

    fn append_formatted(
        &self,
        target: SinkTarget,
        logging: &LoggingConfig,
        input: &AuditRecordInput<'_>,
        metrics: &GatewayMetrics,
    ) {
        let maybe_pipe = self
            .pipeline
            .get_or_init(|| spawn_pipeline_threads(Arc::clone(&self.bound_metrics)));
        let Some(pipe) = maybe_pipe else {
            metrics.inc_event_log_dropped();
            return;
        };

        let _enqueue_guard = pipe.enqueue_gate.read();
        let shard_idx = pipe.next_shard.fetch_add(1, Ordering::Relaxed) & (SHARD_COUNT - 1);
        let Some(shard_mutex) = pipe.shards.get(shard_idx) else {
            return;
        };

        let mut prev_flush: Option<(SinkTarget, Vec<u8>, u64)> = None;
        let mut ready_flush: Option<(SinkTarget, Vec<u8>, u64)> = None;

        {
            let mut shard = shard_mutex.lock();
            if let Some(existing_target) = &shard.target
                && *existing_target != target
                && !shard.bytes.is_empty()
            {
                let old_target = existing_target.clone();
                let replacement = pipe.take_recycled_buffer();
                let old_bytes = std::mem::replace(&mut shard.bytes, replacement);
                let old_records = std::mem::replace(&mut shard.records, 0);
                prev_flush = Some((old_target, old_bytes, old_records));
            }
            shard.target = Some(target);
            if shard.bytes.capacity() == 0 {
                shard.bytes = pipe.take_recycled_buffer();
            }
            write_audit_jsonl_line(
                &mut shard.bytes,
                input,
                logging.detail,
                logging.redact_sensitive_query,
            );
            shard.records = shard.records.saturating_add(1);

            if shard.bytes.len() >= SHARD_FLUSH_THRESHOLD
                && let Some(active_target) = shard.target.take()
            {
                let replacement = pipe.take_recycled_buffer();
                let chunk = std::mem::replace(&mut shard.bytes, replacement);
                let count = std::mem::replace(&mut shard.records, 0);
                ready_flush = Some((active_target, chunk, count));
            }
        }

        if let Some((old_t, old_b, old_c)) = prev_flush {
            pipe.dispatch_chunk(old_t, old_b, old_c, false, Some(metrics));
        }
        if let Some((cur_t, cur_b, cur_c)) = ready_flush {
            pipe.dispatch_chunk(cur_t, cur_b, cur_c, false, Some(metrics));
        } else {
            pipe.flush_unreported_drops(metrics);
        }
    }
}

fn is_hard_block_action(action: &str) -> bool {
    matches!(
        action,
        "deny_403"
            | "api_403_json"
            | "sig_403_json"
            | "rate_limit_429"
            | "failed_challenge"
            | "observe_deny_403"
            | "observe_api_403"
            | "observe_sig_403"
            | "observe_rate_429"
    )
}

fn spawn_pipeline_threads(
    bound_metrics: Arc<Mutex<Option<Weak<GatewayMetrics>>>>,
) -> Option<Arc<ActiveAuditPipeline>> {
    let (tx, rx) = sync_channel::<WriterCommand>(WRITER_QUEUE_CAPACITY);
    let pipeline = Arc::new(ActiveAuditPipeline {
        barrier_lock: Mutex::new(()),
        enqueue_gate: RwLock::new(()),
        shards: std::array::from_fn(|_| Mutex::new(ShardBuffer::default())),
        recycled: Mutex::new(Vec::with_capacity(MAX_RECYCLED_BUFFERS)),
        next_shard: AtomicUsize::new(0),
        unreported_drops: AtomicU64::new(0),
        bound_metrics,
        tx,
    });
    let writer_pipe = Arc::clone(&pipeline);
    thread::Builder::new()
        .name(String::from("sg-event-log"))
        .spawn(move || run_writer_loop(&writer_pipe, &rx))
        .ok()?;
    Some(pipeline)
}

fn run_writer_loop(pipeline: &Arc<ActiveAuditPipeline>, rx: &Receiver<WriterCommand>) {
    let mut coalesce_buf: Vec<u8> = Vec::with_capacity(SYSCALL_COALESCE_WATERMARK + 32 * 1024);
    let mut coalesce_records = 0_u64;
    let mut rotator = AuditFileRotator::new();
    let mut last_partial_sweep = Instant::now();

    loop {
        if last_partial_sweep.elapsed() >= PARTIAL_SHARD_SWEEP_INTERVAL {
            pipeline.sweep_partial_shards_background();
            last_partial_sweep = Instant::now();
        }
        let first = match rx.recv_timeout(PARTIAL_SHARD_SWEEP_INTERVAL) {
            Ok(cmd) => cmd,
            Err(RecvTimeoutError::Timeout) => {
                pipeline.sweep_partial_shards_background();
                last_partial_sweep = Instant::now();
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };

        let mut pending_ack: Option<SyncSender<()>> = None;
        let mut pending_reopen = false;
        let mut current_target: Option<SinkTarget> = match first {
            WriterCommand::Chunk {
                target,
                bytes,
                records,
            } => {
                coalesce_buf.extend_from_slice(&bytes);
                coalesce_records = coalesce_records.saturating_add(records);
                pipeline.return_recycled_buffer(bytes);
                Some(target)
            }
            WriterCommand::Reopen => {
                rotator.reopen();
                continue;
            }
            WriterCommand::Flush(ack) => {
                rotator.flush_compression();
                let _ = ack.try_send(());
                continue;
            }
        };

        while coalesce_buf.len() < SYSCALL_COALESCE_WATERMARK {
            match rx.try_recv() {
                Ok(WriterCommand::Chunk {
                    target,
                    bytes,
                    records,
                }) => {
                    if current_target.as_ref() != Some(&target) {
                        if let Some(prev_target) = current_target.take() {
                            if !flush_coalesced(&prev_target, &coalesce_buf, &mut rotator) {
                                pipeline.record_drops(coalesce_records, None);
                            }
                            coalesce_buf.clear();
                            coalesce_records = 0;
                        }
                        current_target = Some(target);
                    }
                    coalesce_buf.extend_from_slice(&bytes);
                    coalesce_records = coalesce_records.saturating_add(records);
                    pipeline.return_recycled_buffer(bytes);
                }
                Ok(WriterCommand::Reopen) => {
                    pending_reopen = true;
                    break;
                }
                Ok(WriterCommand::Flush(ack)) => {
                    pending_ack = Some(ack);
                    break;
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        if let Some(active_target) = current_target.take()
            && !coalesce_buf.is_empty()
        {
            if !flush_coalesced(&active_target, &coalesce_buf, &mut rotator) {
                pipeline.record_drops(coalesce_records, None);
            }
            coalesce_buf.clear();
            coalesce_records = 0;
        }
        if pending_reopen {
            rotator.reopen();
        }
        if let Some(ack) = pending_ack {
            rotator.flush_compression();
            let _ = ack.try_send(());
        }
    }
}

fn flush_coalesced(target: &SinkTarget, batch: &[u8], rotator: &mut AuditFileRotator) -> bool {
    match target {
        SinkTarget::Stdout => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(batch).is_ok()
        }
        SinkTarget::File(spec) => rotator.write_batch(spec, batch),
    }
}

/// Shared `Arc` convenience constructor for [`super::handlers::ProxyRuntime`].
#[must_use]
pub fn new_shared_event_log_sink() -> Arc<EventLogSink> {
    Arc::new(EventLogSink::new())
}

#[cfg(test)]
#[path = "event_log_tests.rs"]
mod tests;
