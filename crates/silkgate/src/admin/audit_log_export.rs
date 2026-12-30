//! Compliance `JSONL` and `CWE-1236`-safe `CSV` export renderers for [`super::audit_log_query::AuditLogRow`].

use super::audit_log_query::AuditLogRow;

/// Serializes `rows` into newline-delimited JSON (`JSONL` / `NDJSON`).
pub(super) fn render_jsonl_export(rows: &[AuditLogRow]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rows.len().saturating_mul(220));
    for row in rows {
        if serde_json::to_writer(&mut out, row).is_ok() {
            out.push(b'\n');
        }
    }
    out
}

/// Serializes `rows` into UTF-8 BOM `CSV` with spreadsheet formula-injection neutralization (`CWE-1236`).
pub(super) fn render_csv_export(rows: &[AuditLogRow]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rows.len().saturating_mul(180).saturating_add(256));
    out.extend_from_slice("\u{FEFF}".as_bytes());
    out.extend_from_slice(
        b"timestamp_unix,kind,request_id,client_ip,country,asn,as_org,host,site,method,path,query,status,upstream_status,upstream_target,action,category,reason,verify_detail,duration_ms,upstream_ms,bytes_in,bytes_out,proto,tls_tier,session_tag,user_agent,referer\r\n",
    );
    for row in rows {
        write_csv_u64(&mut out, Some(row.ts), false);
        write_csv_cell(&mut out, &row.kind);
        write_csv_cell(&mut out, &row.request_id);
        write_csv_cell(&mut out, &row.ip);
        write_csv_cell(&mut out, &row.country);
        write_csv_u64(&mut out, row.asn.map(u64::from), true);
        write_csv_cell(&mut out, &row.as_org);
        write_csv_cell(&mut out, &row.host);
        write_csv_cell(&mut out, &row.site);
        write_csv_cell(&mut out, &row.method);
        write_csv_cell(&mut out, &row.path);
        write_csv_cell(&mut out, &row.query);
        write_csv_u64(&mut out, row.status.map(u64::from), true);
        write_csv_u64(&mut out, row.upstream_status.map(u64::from), true);
        write_csv_cell(&mut out, &row.upstream_target);
        write_csv_cell(&mut out, &row.action);
        write_csv_cell(&mut out, &row.category);
        write_csv_cell(&mut out, &row.reason);
        write_csv_cell(&mut out, row.verify_detail.as_deref().unwrap_or(""));
        write_csv_u64(&mut out, row.duration_ms, true);
        write_csv_u64(&mut out, row.upstream_ms, true);
        write_csv_u64(&mut out, row.bytes_in, true);
        write_csv_u64(&mut out, row.bytes_out, true);
        write_csv_cell(&mut out, &row.proto);
        write_csv_cell(&mut out, &row.tls_tier);
        write_csv_cell(&mut out, &row.session_tag);
        write_csv_cell(&mut out, &row.ua);
        write_csv_cell(&mut out, &row.referer);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn write_csv_u64(out: &mut Vec<u8>, val: Option<u64>, leading_comma: bool) {
    if leading_comma {
        out.push(b',');
    }
    if let Some(num) = val {
        let mut buf = itoa::Buffer::new();
        out.extend_from_slice(buf.format(num).as_bytes());
    }
}

fn write_csv_cell(out: &mut Vec<u8>, value: &str) {
    out.push(b',');
    if value.is_empty() {
        return;
    }
    let trimmed_start = value.trim_start_matches(char::is_whitespace);
    let needs_formula_guard = value.starts_with(['\t', '\r', '\n'])
        || trimmed_start.starts_with([
            '=', '+', '-', '@', '|', '%', '\u{FF1D}', '\u{FF0B}', '\u{FF0D}', '\u{FF20}',
        ]);
    let needs_quotes = needs_formula_guard
        || value
            .bytes()
            .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'));

    if !needs_quotes {
        out.extend_from_slice(value.as_bytes());
        return;
    }
    out.push(b'"');
    if needs_formula_guard {
        out.push(b'\'');
    }
    for &byte in value.as_bytes() {
        if byte == b'"' {
            out.extend_from_slice(b"\"\"");
        } else {
            out.push(byte);
        }
    }
    out.push(b'"');
}
