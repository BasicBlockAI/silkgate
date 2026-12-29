//! Non-blocking, thread-isolated, micro-batched `JSONL` security and verification event stream.
//!
//! Design guarantees:
//! - **`0 ns` & `0` threads when disabled (`event_log = "off"`, default)**: `OnceLock` is never initialized.
//! - **Zero proxy backpressure & constant `< 300 KiB` RAM when enabled**: Proxy tasks enqueue via lock-free
//!   `SyncSender::try_send` into a fixed `1,024`-slot ring; overflow drops in `< 5 ns` into an atomic counter.
//! - **Adaptive `64 KiB` micro-batching on an isolated OS thread (`sg-event-log`)**: Sleeps at `0%` CPU on
//!   `recv()` when idle, and coalesces burst floods via `try_recv()` into single `64 KiB` `write_all` syscalls
//!   with self-rotating `0600` disk files (`<file>` -> `<file>.1`, zero per-write `stat()` calls).

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::sync::{Arc, OnceLock};
use std::thread;

use serde::Serialize;

use crate::config::{EventLogMode, LoggingConfig};
use crate::core::metrics::{GatewayMetrics, InterceptEvent};

/// Fixed bounded queue capacity (`1,024` events; excess burst events drop without blocking proxy workers).
const EVENT_QUEUE_CAPACITY: usize = 1_024;

/// Pre-allocated reusable batch write buffer capacity (`64 KiB`).
const BATCH_BUFFER_CAPACITY: usize = 64 * 1024;

/// High-water mark (`60 KiB`) at which an active micro-batch flushes to the underlying sink.
const BATCH_FLUSH_WATERMARK: usize = 60 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SinkTarget {
    Stdout,
    File { path: PathBuf, max_bytes: u64 },
}

impl SinkTarget {
    fn from_config(config: &LoggingConfig) -> Option<Self> {
        match config.event_log {
            EventLogMode::Off => None,
            EventLogMode::Stdout => Some(Self::Stdout),
            EventLogMode::File => Some(Self::File {
                path: config.file.clone(),
                max_bytes: u64::from(config.max_file_size_mb).saturating_mul(1024 * 1024),
            }),
        }
    }
}

#[derive(Debug, Serialize)]
struct SecurityEventLine {
    ts: u64,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<u64>,
    ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    country: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    asn: Option<u32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    as_org: String,
    #[serde(skip_serializing_if = "is_false")]
    datacenter: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    host: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    method: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    ua: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    category: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    reason: String,
    action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_detail: Option<&'static str>,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes field by reference"
)]
const fn is_false(flag: &bool) -> bool {
    !*flag
}

enum QueuedEvent {
    Record {
        target: SinkTarget,
        line: Box<SecurityEventLine>,
    },
    Flush(SyncSender<()>),
}

/// Parameters describing a resolved visitor challenge verification event (`POST /__silkgate/verify`).
#[derive(Debug, Clone, Copy)]
pub struct VerifyStreamEvent {
    /// Event timestamp in Unix seconds.
    pub timestamp_unix: u64,
    /// Correlated initial intercept sequence `id`, if matched in the ring buffer.
    pub intercept_id: Option<u64>,
    /// Client IP address.
    pub client_ip: IpAddr,
    /// Outcome code (`"passed_silent"`, `"passed_checkbox"`, `"challenge_checkbox"`, `"failed_challenge"`).
    pub outcome: &'static str,
    /// Optional internal 20-signal probe forensic code.
    pub verify_detail: Option<&'static str>,
}

/// Shared non-blocking `JSONL` security event stream handle cloned across proxy listener tasks.
#[derive(Debug, Default)]
pub struct EventLogSink {
    sender: OnceLock<Option<SyncSender<QueuedEvent>>>,
}

impl EventLogSink {
    /// Creates an uninitialized sink (`0` threads and `0` heap allocations until enabled).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sender: OnceLock::new(),
        }
    }

    /// Enqueues an initial gate intercept event without blocking (`0 ns` when `event_log == Off`).
    pub fn emit_intercept(
        &self,
        logging: &LoggingConfig,
        record_id: u64,
        evt: &InterceptEvent<'_>,
        metrics: &GatewayMetrics,
    ) {
        let Some(target) = SinkTarget::from_config(logging) else {
            return;
        };
        let (asn, as_org, country, datacenter) = match evt.network {
            Some(net) => (
                net.asn,
                truncate_chars(&net.as_org, 48),
                truncate_chars(&net.country_code, 4),
                net.is_datacenter,
            ),
            None => (None, String::new(), String::new(), false),
        };
        let line = Box::new(SecurityEventLine {
            ts: evt.timestamp_unix,
            kind: "intercept",
            id: Some(record_id),
            ip: truncate_chars(evt.client_ip, 64),
            country,
            asn,
            as_org,
            datacenter,
            host: truncate_chars(evt.host, 128),
            method: truncate_chars(evt.method, 12),
            path: truncate_chars(evt.path, 160),
            ua: truncate_chars(evt.user_agent, 160),
            category: truncate_chars(evt.category, 32),
            reason: truncate_chars(evt.reason, 48),
            action: truncate_chars(evt.action, 32),
            verify_detail: None,
        });
        self.try_enqueue(QueuedEvent::Record { target, line }, metrics);
    }

    /// Enqueues a challenge verification resolution event (`passed_*`, `challenge_checkbox`, or `failed_challenge`).
    pub fn emit_verify(
        &self,
        logging: &LoggingConfig,
        event: VerifyStreamEvent,
        metrics: &GatewayMetrics,
    ) {
        let Some(target) = SinkTarget::from_config(logging) else {
            return;
        };
        let line = Box::new(SecurityEventLine {
            ts: event.timestamp_unix,
            kind: "verify",
            id: event.intercept_id,
            ip: event.client_ip.to_string(),
            country: String::new(),
            asn: None,
            as_org: String::new(),
            datacenter: false,
            host: String::new(),
            method: String::new(),
            path: String::new(),
            ua: String::new(),
            category: String::from("visitor"),
            reason: String::new(),
            action: String::from(event.outcome),
            verify_detail: event.verify_detail,
        });
        self.try_enqueue(QueuedEvent::Record { target, line }, metrics);
    }

    /// Synchronously drains queued events if the writer thread has been started (used on graceful shutdown & tests).
    pub fn flush(&self) {
        let Some(Some(tx)) = self.sender.get() else {
            return;
        };
        let (ack_tx, ack_rx) = sync_channel(1);
        if tx.send(QueuedEvent::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(std::time::Duration::from_secs(2));
        }
    }

    fn try_enqueue(&self, item: QueuedEvent, metrics: &GatewayMetrics) {
        let maybe_tx = self.sender.get_or_init(spawn_isolated_writer_thread);
        let Some(tx) = maybe_tx else {
            metrics.inc_event_log_dropped();
            return;
        };
        match tx.try_send(item) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                metrics.inc_event_log_dropped();
            }
        }
    }
}

fn spawn_isolated_writer_thread() -> Option<SyncSender<QueuedEvent>> {
    let (tx, rx) = sync_channel::<QueuedEvent>(EVENT_QUEUE_CAPACITY);
    let spawned = thread::Builder::new()
        .name(String::from("sg-event-log"))
        .spawn(move || run_writer_loop(&rx));
    match spawned {
        Ok(_) => Some(tx),
        Err(_) => None,
    }
}

struct OpenRotatingFile {
    path: PathBuf,
    file: File,
    bytes_written: u64,
}

fn run_writer_loop(rx: &Receiver<QueuedEvent>) {
    let mut batch_buf: Vec<u8> = Vec::with_capacity(BATCH_BUFFER_CAPACITY);
    let mut active_file: Option<OpenRotatingFile> = None;

    while let Ok(first) = rx.recv() {
        let mut pending_ack: Option<SyncSender<()>> = None;
        let mut current_target = match first {
            QueuedEvent::Record { target, line } => {
                append_json_line(&mut batch_buf, &line);
                target
            }
            QueuedEvent::Flush(ack) => {
                let _ = ack.try_send(());
                continue;
            }
        };

        // Greedy zero-timer drain: coalesce burst queues up to `60 KiB` into a single syscall.
        while batch_buf.len() < BATCH_FLUSH_WATERMARK {
            match rx.try_recv() {
                Ok(QueuedEvent::Record { target, line }) => {
                    if current_target != target {
                        flush_batch(&current_target, &batch_buf, &mut active_file);
                        batch_buf.clear();
                        current_target = target;
                    }
                    append_json_line(&mut batch_buf, &line);
                }
                Ok(QueuedEvent::Flush(ack)) => {
                    pending_ack = Some(ack);
                    break;
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        if !batch_buf.is_empty() {
            flush_batch(&current_target, &batch_buf, &mut active_file);
            batch_buf.clear();
        }
        if let Some(ack) = pending_ack {
            let _ = ack.try_send(());
        }
    }
}

fn append_json_line(buf: &mut Vec<u8>, line: &SecurityEventLine) {
    if serde_json::to_writer(&mut *buf, line).is_ok() {
        buf.push(b'\n');
    }
}

fn flush_batch(target: &SinkTarget, batch: &[u8], active_file: &mut Option<OpenRotatingFile>) {
    match target {
        SinkTarget::Stdout => {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(batch);
        }
        SinkTarget::File { path, max_bytes } => {
            write_rotating_file_batch(path, *max_bytes, batch, active_file);
        }
    }
}

fn write_rotating_file_batch(
    path: &Path,
    max_bytes: u64,
    batch: &[u8],
    active_file: &mut Option<OpenRotatingFile>,
) {
    let needs_reopen = active_file.as_ref().is_none_or(|open| open.path != path);
    if needs_reopen {
        *active_file = open_append_0600(path).map(|(file, initial_len)| OpenRotatingFile {
            path: path.to_path_buf(),
            file,
            bytes_written: initial_len,
        });
    }

    let batch_len = u64::try_from(batch.len()).unwrap_or(0);
    let should_rotate = active_file.as_ref().is_some_and(|open| {
        max_bytes > 0
            && open.bytes_written > 0
            && open.bytes_written.saturating_add(batch_len) > max_bytes
    });

    if should_rotate {
        *active_file = None;
        let backup_path = rotated_backup_path(path);
        let _ = fs::rename(path, backup_path);
        *active_file = open_truncate_0600(path).map(|file| OpenRotatingFile {
            path: path.to_path_buf(),
            file,
            bytes_written: 0,
        });
    }

    if let Some(open) = active_file.as_mut() {
        if open.file.write_all(batch).is_ok() {
            open.bytes_written = open.bytes_written.saturating_add(batch_len);
        } else {
            *active_file = None;
        }
    }
}

fn rotated_backup_path(path: &Path) -> PathBuf {
    let mut raw: OsString = path.as_os_str().to_os_string();
    raw.push(".1");
    PathBuf::from(raw)
}

fn open_append_0600(path: &Path) -> Option<(File, u64)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let len = file.metadata().map_or(0, |m| m.len());
    Some((file, len))
}

fn open_truncate_0600(path: &Path) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Some(file)
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

/// Shared `Arc` convenience constructor for [`ProxyRuntime`].
#[must_use]
pub fn new_shared_event_log_sink() -> Arc<EventLogSink> {
    Arc::new(EventLogSink::new())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn micro_batches_jsonl_and_rotates_file_at_size_cap_without_blocking() {
        let dir = std::env::temp_dir().join(format!(
            "sg-event-log-unit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let log_path = dir.join("events.jsonl");

        let sink = EventLogSink::new();
        let metrics = GatewayMetrics::new();

        // 1. Disabled mode (`Off`) does not initialize the writer thread or create files:
        let off_cfg = LoggingConfig::default();
        sink.emit_intercept(
            &off_cfg,
            1,
            &InterceptEvent {
                timestamp_unix: 100,
                client_ip: "198.51.100.1",
                host: "",
                method: "GET",
                path: "/.env",
                user_agent: "GPTBot/1.2",
                category: "ai_training",
                reason: "bot_category_policy",
                action: "deny_403",
                network: None,
            },
            &metrics,
        );
        assert!(sink.sender.get().is_none());
        assert!(!log_path.exists());

        // 2. Enabled file mode batches events and writes valid JSONL lines:
        let file_cfg = LoggingConfig {
            event_log: EventLogMode::File,
            file: log_path.clone(),
            max_file_size_mb: 1,
        };
        for idx in 1..=5_u64 {
            sink.emit_intercept(
                &file_cfg,
                idx,
                &InterceptEvent {
                    timestamp_unix: 1_765_000_000 + idx,
                    client_ip: "198.51.100.42",
                    host: "app.example.com",
                    method: "GET",
                    path: "/pricing",
                    user_agent: "HeadlessChrome/136.0",
                    category: "visitor",
                    reason: "missing_cookie",
                    action: "challenge_checkbox",
                    network: None,
                },
                &metrics,
            );
        }
        sink.emit_verify(
            &file_cfg,
            VerifyStreamEvent {
                timestamp_unix: 1_765_000_006,
                intercept_id: Some(5),
                client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
                outcome: "failed_challenge",
                verify_detail: Some("kinematics_dead_center_or_linear"),
            },
            &metrics,
        );
        sink.flush();

        let content = fs::read_to_string(&log_path).unwrap_or_default();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 6);
        assert!(
            lines
                .last()
                .is_some_and(|l| l.contains("kinematics_dead_center_or_linear"))
        );

        // 3. Rotation helper caps disk to `<file>` and `<file>.1`:
        let mut active: Option<OpenRotatingFile> = None;
        let tiny_cap = 120_u64;
        let sample_a = vec![b'a'; 90];
        let sample_b = vec![b'b'; 90];
        let rot_path = dir.join("rot.jsonl");
        write_rotating_file_batch(&rot_path, tiny_cap, &sample_a, &mut active);
        write_rotating_file_batch(&rot_path, tiny_cap, &sample_b, &mut active);
        drop(active);
        assert_eq!(fs::metadata(&rot_path).map(|m| m.len()).ok(), Some(90));
        assert_eq!(
            fs::metadata(rotated_backup_path(&rot_path))
                .map(|m| m.len())
                .ok(),
            Some(90)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
