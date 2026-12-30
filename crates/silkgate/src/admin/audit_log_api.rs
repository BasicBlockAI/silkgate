//! Admin HTTP endpoints for streaming audit log query (`GET /api/logs`) and compliance
//! `JSONL` / `CSV` export (`GET /api/logs/export`).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode, header};
use serde::Serialize;
use tokio::sync::Semaphore;

use super::api::{AdminBody, AdminState, admin_error_json, admin_json, full_admin_body};
use super::audit_log_export::{render_csv_export, render_jsonl_export};
use super::audit_log_query::{AuditLogRow, AuditQueryFilter, ExportFormat};
use super::audit_log_scanner::{ScanOutcome, scan_audit_log_files_with_config};
use crate::config::{EventLogMode, LogDetail, LogScope, SilkGateConfig};

/// Default maximum rows returned by `GET /api/logs`.
const DEFAULT_QUERY_LIMIT: usize = 150;

/// Hard maximum rows returned by interactive UI queries (`GET /api/logs`).
const MAX_UI_QUERY_LIMIT: usize = 300;

/// Hard maximum rows exported in a single `GET /api/logs/export` download.
const MAX_EXPORT_LIMIT: usize = 5_000;

/// Maximum concurrent blocking archive scans across Admin queries/exports (`2` permits).
fn scan_bulkhead() -> &'static Arc<Semaphore> {
    static BULKHEAD: OnceLock<Arc<Semaphore>> = OnceLock::new();
    BULKHEAD.get_or_init(|| Arc::new(Semaphore::new(2)))
}

#[derive(Debug, Serialize)]
struct AuditLogQueryResponse {
    enabled: bool,
    event_log: EventLogMode,
    scope: LogScope,
    detail: LogDetail,
    file_path: String,
    files_count: usize,
    total_disk_bytes: u64,
    max_disk_bytes: u64,
    truncated: bool,
    incomplete: bool,
    items: Vec<AuditLogRow>,
}

/// Handles `GET /api/logs` returning filtered newest-first records from active `.jsonl` and `.gz` archives.
pub(super) async fn handle_get_audit_logs(
    state: &Arc<AdminState>,
    config: Arc<SilkGateConfig>,
    raw_query: Option<&str>,
) -> Response<AdminBody> {
    let Ok(Ok(owned_permit)) = tokio::time::timeout(
        Duration::from_secs(5),
        Arc::clone(scan_bulkhead()).acquire_owned(),
    )
    .await
    else {
        return admin_error_json(StatusCode::TOO_MANY_REQUESTS, "log_scan_busy");
    };
    let filter = AuditQueryFilter::from_query(raw_query, MAX_UI_QUERY_LIMIT, DEFAULT_QUERY_LIMIT);
    let event_log_sink = Arc::clone(&state.event_log);
    let metrics_ref = Arc::clone(&state.metrics);
    let logging = config.logging.clone();
    let config_for_scan = Arc::clone(&config);

    let outcome = tokio::task::spawn_blocking(move || {
        // Hold `owned_permit` inside the blocking closure for the scan's entire lifetime so HTTP
        // client cancellation cannot release bulkhead capacity while blocking I/O is still running.
        let _permit = owned_permit;
        event_log_sink.flush_with_metrics(&metrics_ref);
        scan_audit_log_files_with_config(&config_for_scan.logging, &filter, Some(&config_for_scan))
    })
    .await
    .unwrap_or(ScanOutcome {
        files_count: 0,
        total_disk_bytes: 0,
        truncated: false,
        incomplete: true,
        items: Vec::new(),
    });

    let max_disk_bytes = if logging.max_file_size_mb == 0 {
        0
    } else {
        u64::from(logging.max_file_size_mb)
            .saturating_mul(1024 * 1024)
            .saturating_mul(u64::from(logging.max_files).saturating_add(1))
    };

    let response = AuditLogQueryResponse {
        enabled: logging.event_log == EventLogMode::File,
        event_log: logging.event_log,
        scope: logging.scope,
        detail: logging.detail,
        file_path: logging.file.display().to_string(),
        files_count: outcome.files_count,
        total_disk_bytes: outcome.total_disk_bytes,
        max_disk_bytes,
        truncated: outcome.truncated,
        incomplete: outcome.incomplete,
        items: outcome.items,
    };
    let body = serde_json::to_string(&response).unwrap_or_else(|_| String::from("{}"));
    admin_json(StatusCode::OK, &body)
}

/// Handles `GET /api/logs/export?format=jsonl|csv` returning an attachment download of matching rows
/// together with `X-Silkgate-Truncated` and `X-Silkgate-Count` completeness headers, or `500` if
/// an archive is unreadable/corrupt so partial evidence is never exported as complete.
pub(super) async fn handle_export_audit_logs(
    state: &Arc<AdminState>,
    config: Arc<SilkGateConfig>,
    raw_query: Option<&str>,
) -> Response<AdminBody> {
    let Ok(Ok(owned_permit)) = tokio::time::timeout(
        Duration::from_secs(5),
        Arc::clone(scan_bulkhead()).acquire_owned(),
    )
    .await
    else {
        return admin_error_json(StatusCode::TOO_MANY_REQUESTS, "log_scan_busy");
    };
    let filter = AuditQueryFilter::from_query(raw_query, MAX_EXPORT_LIMIT, MAX_EXPORT_LIMIT);
    let format = filter.export_format;
    let event_log_sink = Arc::clone(&state.event_log);
    let metrics_ref = Arc::clone(&state.metrics);

    let Ok(scan_result) = tokio::task::spawn_blocking(move || {
        let _permit = owned_permit;
        event_log_sink.flush_with_metrics(&metrics_ref);
        let outcome = scan_audit_log_files_with_config(&config.logging, &filter, Some(&config));
        if outcome.incomplete {
            return Err("log_archive_read_error");
        }
        let bytes = match format {
            ExportFormat::Csv => render_csv_export(&outcome.items),
            ExportFormat::Jsonl => render_jsonl_export(&outcome.items),
        };
        Ok((bytes, outcome.items.len(), outcome.truncated))
    })
    .await
    else {
        return admin_error_json(StatusCode::INTERNAL_SERVER_ERROR, "log_export_failed");
    };

    let (rendered, row_count, truncated) = match scan_result {
        Ok(triple) => triple,
        Err(code) => return admin_error_json(StatusCode::INTERNAL_SERVER_ERROR, code),
    };

    let (content_type, filename) = match format {
        ExportFormat::Csv => ("text/csv; charset=utf-8", "silkgate-audit-logs.csv"),
        ExportFormat::Jsonl => (
            "application/x-ndjson; charset=utf-8",
            "silkgate-audit-logs.jsonl",
        ),
    };
    let disposition = format!("attachment; filename=\"{filename}\"");
    let truncated_hdr = if truncated { "true" } else { "false" };
    let count_hdr = row_count.to_string();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-silkgate-truncated", truncated_hdr)
        .header("x-silkgate-incomplete", "false")
        .header("x-silkgate-count", count_hdr)
        .body(full_admin_body(Bytes::from(rendered)))
        .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())))
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::sync_channel;

    use super::*;

    #[tokio::test]
    async fn bulkhead_permit_survives_caller_cancellation_until_blocking_scan_finishes() {
        let sem = Arc::new(Semaphore::new(2));
        let (started_notify, started_wait) = sync_channel::<()>(2);
        let (unblock_alpha, hold_alpha) = sync_channel::<()>(1);
        let (unblock_beta, hold_beta) = sync_channel::<()>(1);

        let spawn_cancelled_holder =
            |sem_ref: Arc<Semaphore>,
             notify_started: std::sync::mpsc::SyncSender<()>,
             hold_gate: std::sync::mpsc::Receiver<()>| {
                async move {
                    let Ok(permit) = sem_ref.acquire_owned().await else {
                        return;
                    };
                    let _ = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let _ = notify_started.send(());
                        let _ = hold_gate.recv();
                    })
                    .await;
                }
            };

        let mut fut1 = Box::pin(spawn_cancelled_holder(
            Arc::clone(&sem),
            started_notify.clone(),
            hold_alpha,
        ));
        let mut fut2 = Box::pin(spawn_cancelled_holder(
            Arc::clone(&sem),
            started_notify,
            hold_beta,
        ));

        // Poll both futures briefly until their `spawn_blocking` tasks start, then DROP (cancel) both futures!
        let _ = tokio::time::timeout(Duration::from_millis(25), &mut fut1).await;
        let _ = tokio::time::timeout(Duration::from_millis(25), &mut fut2).await;
        drop(fut1);
        drop(fut2);
        assert!(started_wait.recv_timeout(Duration::from_secs(1)).is_ok());
        assert!(started_wait.recv_timeout(Duration::from_secs(1)).is_ok());

        // A 3rd acquire MUST fail/timeout while both blocking workers are still running!
        assert_eq!(sem.available_permits(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), Arc::clone(&sem).acquire_owned())
                .await
                .is_err()
        );

        // Releasing one blocking worker frees exactly 1 permit:
        let _ = unblock_alpha.send(());
        let third_permit = tokio::time::timeout(Duration::from_secs(1), sem.acquire_owned()).await;
        assert!(third_permit.is_ok());
        let _ = unblock_beta.send(());
    }
}
