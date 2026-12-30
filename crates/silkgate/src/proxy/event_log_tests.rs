//! Unit tests for sharded `JSONL` event logging, multi-file `.gz` rotation, drop accounting,
//! and shard-unlock-to-enqueue `flush()` ordering barriers.

use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;

use super::*;
use crate::proxy::audit_rotate::numbered_backup_path;

#[test]
fn sharded_pipeline_batches_jsonl_rotates_multi_file_gzip_and_handles_external_logrotate() {
    let dir = std::env::temp_dir().join(format!(
        "sg-event-log-v2-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    assert!(fs::create_dir_all(&dir).is_ok());
    let log_path = dir.join("events.jsonl");

    let sink = EventLogSink::new();
    let metrics = GatewayMetrics::new();

    // 1. Disabled mode (`Off`) does not initialize the pipeline or create files:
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
    assert!(sink.pipeline.get().is_none());
    assert!(!log_path.exists());

    // 2. Enabled file mode sweeps shards on `flush()` and writes valid JSONL lines:
    let file_cfg = LoggingConfig {
        event_log: EventLogMode::File,
        file: log_path.clone(),
        max_file_size_mb: 1,
        ..LoggingConfig::default()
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
            host: "app.example.com",
            site: "app.example.com",
            request_id: "req_test_verify_001",
            status: 403,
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

    // 3. External `logrotate` moves active file and calls `reopen()` (SIGHUP):
    let external_moved = dir.join("events.jsonl.external");
    assert!(fs::rename(&log_path, &external_moved).is_ok());
    sink.reopen();
    sink.emit_intercept(
        &file_cfg,
        99,
        &InterceptEvent {
            timestamp_unix: 1_765_000_100,
            client_ip: "198.51.100.88",
            host: "app.example.com",
            method: "GET",
            path: "/after-rotate",
            user_agent: "curl/8.0",
            category: "visitor",
            reason: "missing_cookie",
            action: "deny_403",
            network: None,
        },
        &metrics,
    );
    sink.flush();
    let reopened_text = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(reopened_text.contains("/after-rotate"));

    // 4. Multi-file `.gz` rotation keeps `.1.gz` and `.2.gz` readable via `GzDecoder`:
    let mut rotator = AuditFileRotator::new();
    let rot_base = dir.join("audit.jsonl");
    let spec = FileRotationSpec {
        path: rot_base.clone(),
        max_bytes: 80,
        max_files: 2,
        compress_rotated: true,
    };
    rotator.write_batch(
        &spec,
        b"{\"seq\":1,\"msg\":\"first-batch-line-padding-xxxxxxxxxx\"}\n",
    );
    rotator.write_batch(
        &spec,
        b"{\"seq\":2,\"msg\":\"second-batch-line-padding-xxxxxxxxx\"}\n",
    );
    rotator.write_batch(
        &spec,
        b"{\"seq\":3,\"msg\":\"third-batch-line-padding-xxxxxxxxxx\"}\n",
    );
    rotator.flush_compression();

    let gz_1 = numbered_backup_path(&rot_base, 1, true);
    let gz_2 = numbered_backup_path(&rot_base, 2, true);
    assert!(gz_1.is_file());
    assert!(gz_2.is_file());
    if let Ok(file_1) = fs::File::open(&gz_1) {
        let mut decoded = String::new();
        let _ = GzDecoder::new(file_1).read_to_string(&mut decoded);
        assert!(decoded.contains("\"seq\":2"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reports_io_failure_drops_and_auto_sweeps_single_partial_shard() {
    let dir = std::env::temp_dir().join(format!(
        "sg-event-drops-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    assert!(fs::create_dir_all(&dir).is_ok());

    let sink = EventLogSink::new();
    let metrics = Arc::new(GatewayMetrics::new());
    sink.bind_metrics(&metrics);

    // 1. Pointing `file` at an existing directory fails file open on the background 200ms sweep
    // and publishes `event_logs_dropped_total` directly to `metrics.snapshot()` without `flush()`:
    let unwritable_cfg = LoggingConfig {
        event_log: EventLogMode::File,
        file: dir.clone(),
        ..LoggingConfig::default()
    };
    for idx in 1..=3_u64 {
        sink.emit_intercept(
            &unwritable_cfg,
            idx,
            &InterceptEvent {
                timestamp_unix: 1_765_100_000 + idx,
                client_ip: "198.51.100.11",
                host: "app.example.com",
                method: "GET",
                path: "/fail-write",
                user_agent: "curl/8.0",
                category: "visitor",
                reason: "missing_cookie",
                action: "deny_403",
                network: None,
            },
            &metrics,
        );
    }
    thread::sleep(Duration::from_millis(320));
    assert_eq!(metrics.snapshot().event_logs_dropped_total, 3);

    // 2. Single partial shard (< 16 KiB) auto-sweeps to disk within ~200 ms without explicit `flush()`:
    let valid_file = dir.join("auto-sweep.jsonl");
    let valid_cfg = LoggingConfig {
        event_log: EventLogMode::File,
        file: valid_file.clone(),
        ..LoggingConfig::default()
    };
    sink.emit_intercept(
        &valid_cfg,
        10,
        &InterceptEvent {
            timestamp_unix: 1_765_100_099,
            client_ip: "198.51.100.22",
            host: "app.example.com",
            method: "GET",
            path: "/periodic-sweep",
            user_agent: "curl/8.0",
            category: "visitor",
            reason: "missing_cookie",
            action: "deny_403",
            network: None,
        },
        &metrics,
    );
    thread::sleep(Duration::from_millis(320));
    let swept = fs::read_to_string(&valid_file).unwrap_or_default();
    assert!(swept.contains("/periodic-sweep"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn flush_waits_for_in_flight_swept_chunk_between_shard_unlock_and_enqueue() {
    let dir = std::env::temp_dir().join(format!(
        "sg-event-flush-order-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    assert!(fs::create_dir_all(&dir).is_ok());
    let log_file = dir.join("ordered.jsonl");
    let cfg = LoggingConfig {
        event_log: EventLogMode::File,
        file: log_file.clone(),
        ..LoggingConfig::default()
    };

    let sink = Arc::new(EventLogSink::new());
    let metrics = GatewayMetrics::new();
    sink.emit_intercept(
        &cfg,
        777,
        &InterceptEvent {
            timestamp_unix: 1_765_200_000,
            client_ip: "198.51.100.77",
            host: "app.example.com",
            method: "GET",
            path: "/must-flush-before-ack",
            user_agent: "curl/8.0",
            category: "visitor",
            reason: "missing_cookie",
            action: "deny_403",
            network: None,
        },
        &metrics,
    );

    let (unlocked_tx, unlocked_rx) = sync_channel::<()>(1);
    let (resume_tx, resume_rx) = sync_channel::<()>(1);
    let sweep_sink = Arc::clone(&sink);
    let sweep_thread = thread::spawn(move || {
        if let Some(Some(pipe)) = sweep_sink.pipeline.get() {
            let _read_guard = pipe.enqueue_gate.read();
            let mut hook = || {
                let _ = unlocked_tx.send(());
                let _ = resume_rx.recv();
            };
            pipe.sweep_partial_shards_under_read_guard(Some(&mut hook));
        }
    });

    // Wait until the sweep thread has extracted the record AND unlocked `shard_mutex`,
    // pausing right before `tx.try_send(WriterCommand::Chunk)`:
    assert!(unlocked_rx.recv_timeout(Duration::from_secs(1)).is_ok());

    let (flush_done_tx, flush_done_rx) = sync_channel::<()>(1);
    let flush_sink = Arc::clone(&sink);
    let flush_thread = thread::spawn(move || {
        flush_sink.flush();
        let _ = flush_done_tx.send(());
    });

    // `flush()` MUST block on `enqueue_gate.write()` rather than enqueuing `Flush` ahead of `Chunk`!
    assert!(
        flush_done_rx
            .recv_timeout(Duration::from_millis(35))
            .is_err(),
        "flush() must not acknowledge while an extracted chunk has not yet been enqueued"
    );

    // Release the sweep thread -> `Chunk` enqueues first, `Flush` enqueues second:
    let _ = resume_tx.send(());
    assert!(flush_done_rx.recv_timeout(Duration::from_secs(1)).is_ok());
    let _ = sweep_thread.join();
    let _ = flush_thread.join();

    let disk = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        disk.contains("/must-flush-before-ack"),
        "flush() returned before the in-flight swept record reached disk: {disk}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_explicit_flushes_never_acknowledge_ahead_of_sibling_flusher_chunks() {
    let dir = std::env::temp_dir().join(format!(
        "sg-event-two-flushers-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    assert!(fs::create_dir_all(&dir).is_ok());
    let log_file = dir.join("competing-flushers.jsonl");
    let cfg = LoggingConfig {
        event_log: EventLogMode::File,
        file: log_file.clone(),
        ..LoggingConfig::default()
    };

    let sink = Arc::new(EventLogSink::new());
    let metrics = GatewayMetrics::new();
    sink.emit_intercept(
        &cfg,
        888,
        &InterceptEvent {
            timestamp_unix: 1_765_300_000,
            client_ip: "198.51.100.88",
            host: "app.example.com",
            method: "GET",
            path: "/flusher-a-drained-chunk",
            user_agent: "curl/8.0",
            category: "visitor",
            reason: "missing_cookie",
            action: "deny_403",
            network: None,
        },
        &metrics,
    );

    let (a_drained_tx, a_drained_rx) = sync_channel::<()>(1);
    let (a_resume_tx, a_resume_rx) = sync_channel::<()>(1);
    let sink_a = Arc::clone(&sink);
    let flusher_a = thread::spawn(move || {
        let mut hook = || {
            let _ = a_drained_tx.send(());
            let _ = a_resume_rx.recv();
        };
        sink_a.flush_internal(Some(&mut hook));
    });

    // Wait until Flusher A has drained the shard AND released `enqueue_gate.write()`,
    // pausing right before enqueuing its drained chunk into `pipe.tx`:
    assert!(a_drained_rx.recv_timeout(Duration::from_secs(1)).is_ok());

    let (b_done_tx, b_done_rx) = sync_channel::<()>(1);
    let sink_b = Arc::clone(&sink);
    let flusher_b = thread::spawn(move || {
        sink_b.flush();
        let _ = b_done_tx.send(());
    });

    // Flusher B MUST wait on `barrier_lock` rather than draining empty shards and acknowledging early!
    assert!(
        b_done_rx.recv_timeout(Duration::from_millis(35)).is_err(),
        "competing flush() must not overtake a sibling flusher's drained chunks"
    );

    let _ = a_resume_tx.send(());
    assert!(b_done_rx.recv_timeout(Duration::from_secs(1)).is_ok());
    let _ = flusher_a.join();
    let _ = flusher_b.join();

    let disk = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        disk.contains("/flusher-a-drained-chunk"),
        "competing flush() acknowledged before sibling flusher's record hit disk: {disk}"
    );

    let _ = fs::remove_dir_all(&dir);
}
