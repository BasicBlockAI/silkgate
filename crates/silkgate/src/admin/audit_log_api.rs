//! Admin HTTP endpoints for streaming audit log query (`GET /api/logs`) and compliance
//! `JSONL` / `CSV` export (`GET /api/logs/export`).

use std::sync::Arc;

use bytes::Bytes;
use http::{Response, StatusCode, header};
use serde::Serialize;

use super::api::{AdminBody, AdminState, admin_error_json, admin_json, full_admin_body};
use super::audit_log_query::{
    AuditLogRow, AuditQueryFilter, ExportFormat, ScanOutcome, render_csv_export,
    render_jsonl_export, scan_audit_log_files,
};
use crate::config::{EventLogMode, LogDetail, LogScope, LoggingConfig};

/// Default maximum rows returned by `GET /api/logs`.
const DEFAULT_QUERY_LIMIT: usize = 150;

/// Hard maximum rows returned by interactive UI queries (`GET /api/logs`).
const MAX_UI_QUERY_LIMIT: usize = 300;

/// Hard maximum rows exported in a single `GET /api/logs/export` download.
const MAX_EXPORT_LIMIT: usize = 5_000;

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
    items: Vec<AuditLogRow>,
}

/// Handles `GET /api/logs` returning filtered newest-first records from active `.jsonl` and `.gz` archives.
pub(super) async fn handle_get_audit_logs(
    state: &Arc<AdminState>,
    logging: LoggingConfig,
    raw_query: Option<&str>,
) -> Response<AdminBody> {
    let filter = AuditQueryFilter::from_query(raw_query, MAX_UI_QUERY_LIMIT, DEFAULT_QUERY_LIMIT);
    let event_log_sink = Arc::clone(&state.event_log);
    let logging_for_scan = logging.clone();

    let outcome = tokio::task::spawn_blocking(move || {
        event_log_sink.flush();
        scan_audit_log_files(&logging_for_scan, &filter)
    })
    .await
    .unwrap_or(ScanOutcome {
        files_count: 0,
        total_disk_bytes: 0,
        truncated: false,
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
        items: outcome.items,
    };
    let body = serde_json::to_string(&response).unwrap_or_else(|_| String::from("{}"));
    admin_json(StatusCode::OK, &body)
}

/// Handles `GET /api/logs/export?format=jsonl|csv` returning an attachment download of matching rows.
pub(super) async fn handle_export_audit_logs(
    state: &Arc<AdminState>,
    logging: LoggingConfig,
    raw_query: Option<&str>,
) -> Response<AdminBody> {
    let filter = AuditQueryFilter::from_query(raw_query, MAX_EXPORT_LIMIT, MAX_EXPORT_LIMIT);
    let format = filter.export_format;
    let event_log_sink = Arc::clone(&state.event_log);

    let Ok(rendered) = tokio::task::spawn_blocking(move || {
        event_log_sink.flush();
        let outcome = scan_audit_log_files(&logging, &filter);
        match format {
            ExportFormat::Csv => render_csv_export(&outcome.items),
            ExportFormat::Jsonl => render_jsonl_export(&outcome.items),
        }
    })
    .await
    else {
        return admin_error_json(StatusCode::INTERNAL_SERVER_ERROR, "log_export_failed");
    };

    let (content_type, filename) = match format {
        ExportFormat::Csv => ("text/csv; charset=utf-8", "silkgate-audit-logs.csv"),
        ExportFormat::Jsonl => (
            "application/x-ndjson; charset=utf-8",
            "silkgate-audit-logs.jsonl",
        ),
    };
    let disposition = format!("attachment; filename=\"{filename}\"");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_admin_body(Bytes::from(rendered)))
        .unwrap_or_else(|_| Response::new(full_admin_body(Bytes::new())))
}
