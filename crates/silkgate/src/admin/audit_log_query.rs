//! Pure streaming `.jsonl` and `.jsonl.gz` audit log scanner, filter matcher, and `CWE-1236`-safe
//! CSV / JSONL export renderers for the Web Admin log explorer.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

use crate::config::LoggingConfig;
use crate::proxy::audit_rotate::list_audit_log_files;

/// Maximum decompressed bytes scanned per query (`64 MiB`) so archive searches always complete fast.
const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum single line length parsed (`16 KiB`) to bound per-line buffer memory.
const MAX_JSONL_LINE_BYTES: usize = 16 * 1024;

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes bool by reference"
)]
const fn is_false(flag: &bool) -> bool {
    !*flag
}

/// Structured audit log row parsed from `events.jsonl` or `events.jsonl.<N>.gz`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct AuditLogRow {
    #[serde(default)]
    pub ts: u64,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub as_org: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub datacenter: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_status: Option<u16>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_target: String,
    #[serde(default)]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_out: Option<u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ua: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub referer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proto: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_tier: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_tag: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionFilter {
    All,
    Passed,
    Challenged,
    Blocked,
    Error,
}

impl ActionFilter {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "passed" | "pass" | "allowed" => Self::Passed,
            "challenged" | "challenge" => Self::Challenged,
            "blocked" | "denied" | "deny" => Self::Blocked,
            "error" | "5xx" | "errors" => Self::Error,
            _ => Self::All,
        }
    }

    fn matches(self, row: &AuditLogRow) -> bool {
        let act = row.action.as_str();
        match self {
            Self::All => true,
            Self::Passed => act.starts_with("pass_") || act.starts_with("passed_"),
            Self::Challenged => {
                act.starts_with("challenge_")
                    || act == "observe_silent"
                    || act == "observe_checkbox"
            }
            Self::Blocked => matches!(
                act,
                "deny_403"
                    | "api_403_json"
                    | "sig_403_json"
                    | "rate_limit_429"
                    | "failed_challenge"
                    | "observe_deny_403"
                    | "observe_api_403"
                    | "observe_sig_403"
                    | "observe_rate_429"
            ),
            Self::Error => {
                act == "upstream_5xx"
                    || row.status.is_some_and(|s| s >= 500)
                    || row.upstream_status.is_some_and(|s| s >= 500)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusFilter {
    Any,
    Exact(u16),
    Class(u16),
}

impl StatusFilter {
    fn parse(raw: &str) -> Self {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() || trimmed == "all" {
            return Self::Any;
        }
        if let Some(prefix) = trimmed.strip_suffix("xx")
            && let Ok(digit) = prefix.parse::<u16>()
            && (1..=5).contains(&digit)
        {
            return Self::Class(digit);
        }
        trimmed
            .parse::<u16>()
            .ok()
            .filter(|&code| (100..=599).contains(&code))
            .map_or(Self::Any, Self::Exact)
    }

    fn matches(self, row: &AuditLogRow) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(target) => {
                row.status == Some(target) || row.upstream_status == Some(target)
            }
            Self::Class(hundreds) => {
                row.status.is_some_and(|s| s / 100 == hundreds)
                    || row.upstream_status.is_some_and(|s| s / 100 == hundreds)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExportFormat {
    Jsonl,
    Csv,
}

#[derive(Debug, Clone)]
pub(super) struct AuditQueryFilter {
    pub from_ts: Option<u64>,
    pub to_ts: Option<u64>,
    host: String,
    action: ActionFilter,
    status: StatusFilter,
    search_lower: String,
    pub limit: usize,
    pub export_format: ExportFormat,
}

impl AuditQueryFilter {
    pub(super) fn from_query(
        raw_query: Option<&str>,
        max_limit: usize,
        default_limit: usize,
    ) -> Self {
        let mut from_ts = None;
        let mut to_ts = None;
        let mut host = String::new();
        let mut action = ActionFilter::All;
        let mut status = StatusFilter::Any;
        let mut search_lower = String::new();
        let mut limit = default_limit;
        let mut export_format = ExportFormat::Jsonl;

        if let Some(query) = raw_query {
            for pair in query.split('&') {
                let Some((raw_k, raw_v)) = pair.split_once('=') else {
                    continue;
                };
                let key = raw_k.trim();
                let val = percent_decode_query_component(raw_v);
                match key {
                    "from" => from_ts = val.trim().parse::<u64>().ok().filter(|&t| t > 0),
                    "to" => to_ts = val.trim().parse::<u64>().ok().filter(|&t| t > 0),
                    "host" => host = val.trim().to_ascii_lowercase(),
                    "action" => action = ActionFilter::parse(&val),
                    "status" => status = StatusFilter::parse(&val),
                    "q" => search_lower = val.trim().to_ascii_lowercase(),
                    "limit" => {
                        if let Ok(parsed) = val.trim().parse::<usize>() {
                            limit = parsed.clamp(1, max_limit);
                        }
                    }
                    "format" if val.trim().eq_ignore_ascii_case("csv") => {
                        export_format = ExportFormat::Csv;
                    }
                    _ => {}
                }
            }
        }

        Self {
            from_ts,
            to_ts,
            host,
            action,
            status,
            search_lower,
            limit: limit.clamp(1, max_limit),
            export_format,
        }
    }

    fn matches(&self, row: &AuditLogRow) -> bool {
        if let Some(min_ts) = self.from_ts
            && row.ts < min_ts
        {
            return false;
        }
        if let Some(max_ts) = self.to_ts
            && row.ts > max_ts
        {
            return false;
        }
        if !self.host.is_empty() && !row.host.eq_ignore_ascii_case(&self.host) {
            return false;
        }
        if !self.action.matches(row) || !self.status.matches(row) {
            return false;
        }
        if !self.search_lower.is_empty() && !row_contains_search(row, &self.search_lower) {
            return false;
        }
        true
    }
}

fn row_contains_search(row: &AuditLogRow, needle_lower: &str) -> bool {
    let fields: [&str; 15] = [
        &row.ip,
        &row.host,
        &row.method,
        &row.path,
        &row.query,
        &row.action,
        &row.category,
        &row.reason,
        row.verify_detail.as_deref().unwrap_or(""),
        &row.request_id,
        &row.session_tag,
        &row.country,
        &row.as_org,
        &row.ua,
        &row.upstream_target,
    ];
    fields
        .iter()
        .any(|field| !field.is_empty() && contains_ascii_case_insensitive(field, needle_lower))
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let n_bytes = needle_lower.as_bytes();
    if n_bytes.is_empty() {
        return true;
    }
    let h_bytes = haystack.as_bytes();
    if h_bytes.len() < n_bytes.len() {
        return false;
    }
    if needle_lower.is_ascii() {
        h_bytes.windows(n_bytes.len()).any(|win| {
            win.iter()
                .zip(n_bytes.iter())
                .all(|(h, n)| h.to_ascii_lowercase() == *n)
        })
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

fn percent_decode_query_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let current = bytes.get(idx).copied().unwrap_or(0);
        if current == b'+' {
            out.push(b' ');
            idx += 1;
        } else if current == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(h), Some(l)) = (decode_hex_nibble(hi), decode_hex_nibble(lo))
        {
            out.push((h << 4) | l);
            idx += 3;
        } else {
            out.push(current);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(super) struct ScanOutcome {
    pub files_count: usize,
    pub total_disk_bytes: u64,
    pub truncated: bool,
    pub items: Vec<AuditLogRow>,
}

pub(super) fn scan_audit_log_files(
    logging: &LoggingConfig,
    filter: &AuditQueryFilter,
) -> ScanOutcome {
    let (files, total_disk_bytes) = list_audit_log_files(&logging.file, logging.max_files);
    let files_count = files.len();
    if files.is_empty() {
        return ScanOutcome {
            files_count: 0,
            total_disk_bytes: 0,
            truncated: false,
            items: Vec::new(),
        };
    }

    let mut collected: Vec<AuditLogRow> = Vec::with_capacity(filter.limit.min(256));
    let mut bytes_scanned = 0_u64;
    let mut truncated = false;

    for file_path in &files {
        let remaining = filter.limit.saturating_sub(collected.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        if bytes_scanned >= MAX_SCAN_BYTES {
            truncated = true;
            break;
        }
        let budget = MAX_SCAN_BYTES.saturating_sub(bytes_scanned);
        let file_res = scan_single_log_file(file_path, filter, remaining, budget);
        bytes_scanned = bytes_scanned.saturating_add(file_res.bytes_read);
        if file_res.hit_cap {
            truncated = true;
        }
        for row in file_res.tail_matches.into_iter().rev() {
            collected.push(row);
        }
        if let (Some(min_filter_ts), Some(max_file_ts)) = (filter.from_ts, file_res.max_ts_seen)
            && max_file_ts < min_filter_ts
        {
            break;
        }
    }

    ScanOutcome {
        files_count,
        total_disk_bytes,
        truncated,
        items: collected,
    }
}

struct SingleFileScan {
    tail_matches: VecDeque<AuditLogRow>,
    bytes_read: u64,
    max_ts_seen: Option<u64>,
    hit_cap: bool,
}

fn scan_single_log_file(
    path: &Path,
    filter: &AuditQueryFilter,
    keep_newest: usize,
    byte_budget: u64,
) -> SingleFileScan {
    let Ok(file) = File::open(path) else {
        return SingleFileScan {
            tail_matches: VecDeque::new(),
            bytes_read: 0,
            max_ts_seen: None,
            hit_cap: false,
        };
    };

    let is_gzip = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"));

    if is_gzip {
        let mut reader = BufReader::with_capacity(64 * 1024, GzDecoder::new(file));
        scan_buffered_lines(&mut reader, filter, keep_newest, byte_budget)
    } else {
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        scan_buffered_lines(&mut reader, filter, keep_newest, byte_budget)
    }
}

fn scan_buffered_lines(
    reader: &mut dyn BufRead,
    filter: &AuditQueryFilter,
    keep_newest: usize,
    byte_budget: u64,
) -> SingleFileScan {
    let mut tail_matches: VecDeque<AuditLogRow> = VecDeque::with_capacity(keep_newest.min(256));
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut bytes_read = 0_u64;
    let mut max_ts_seen: Option<u64> = None;
    let mut hit_cap = false;

    loop {
        line_buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut line_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(u64::try_from(n).unwrap_or(0));
        if line_buf.len() <= MAX_JSONL_LINE_BYTES
            && let Ok(row) = serde_json::from_slice::<AuditLogRow>(&line_buf)
        {
            max_ts_seen = Some(max_ts_seen.map_or(row.ts, |prev| prev.max(row.ts)));
            if filter.matches(&row) {
                if tail_matches.len() >= keep_newest {
                    tail_matches.pop_front();
                    hit_cap = true;
                }
                tail_matches.push_back(row);
            }
        }
        if bytes_read >= byte_budget {
            hit_cap = true;
            break;
        }
    }

    SingleFileScan {
        tail_matches,
        bytes_read,
        max_ts_seen,
        hit_cap,
    }
}

pub(super) fn render_jsonl_export(rows: &[AuditLogRow]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rows.len().saturating_mul(220));
    for row in rows {
        if serde_json::to_writer(&mut out, row).is_ok() {
            out.push(b'\n');
        }
    }
    out
}

pub(super) fn render_csv_export(rows: &[AuditLogRow]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rows.len().saturating_mul(180).saturating_add(256));
    out.extend_from_slice("\u{FEFF}".as_bytes());
    out.extend_from_slice(
        b"timestamp_unix,kind,request_id,client_ip,country,asn,as_org,host,method,path,query,status,upstream_status,upstream_target,action,category,reason,verify_detail,duration_ms,upstream_ms,bytes_in,bytes_out,proto,tls_tier,session_tag,user_agent,referer\r\n",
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
    let trimmed_start = value.trim_start_matches(' ');
    let needs_formula_guard = trimmed_start
        .bytes()
        .next()
        .is_some_and(|b| matches!(b, b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r'));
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use crate::config::EventLogMode;

    #[test]
    fn streams_plain_and_gzipped_archives_newest_first_and_neutralizes_csv_formulas() {
        let dir = std::env::temp_dir().join(format!(
            "sg-audit-query-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let base = dir.join("events.jsonl");

        let gz_path = dir.join("events.jsonl.1.gz");
        if let Ok(gz_file) = File::create(&gz_path) {
            let mut enc = GzEncoder::new(gz_file, Compression::fast());
            let _ = enc.write_all(
                b"{\"ts\":1000,\"kind\":\"access\",\"ip\":\"198.51.100.1\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/old\",\"status\":200,\"action\":\"pass_human\"}\n\
                  {\"ts\":1010,\"kind\":\"intercept\",\"ip\":\"198.51.100.9\",\"host\":\"b.com\",\"method\":\"POST\",\"path\":\"/api/chat\",\"status\":403,\"action\":\"deny_403\",\"ua\":\"=CMD|' /C calc'!A0\"}\n",
            );
            let _ = enc.finish();
        }
        assert!(
            fs::write(
                &base,
                b"{\"ts\":1020,\"kind\":\"access\",\"ip\":\"198.51.100.2\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/home\",\"status\":200,\"action\":\"pass_human\"}\n\
                  {\"ts\":1030,\"kind\":\"access\",\"ip\":\"198.51.100.3\",\"host\":\"b.com\",\"method\":\"GET\",\"path\":\"/api/fail\",\"status\":502,\"upstream_status\":502,\"action\":\"upstream_5xx\"}\n",
            )
            .is_ok()
        );

        let logging = LoggingConfig {
            event_log: EventLogMode::File,
            file: base,
            max_files: 5,
            ..LoggingConfig::default()
        };

        let all_filter = AuditQueryFilter::from_query(None, 50, 50);
        let all_scan = scan_audit_log_files(&logging, &all_filter);
        assert_eq!(all_scan.files_count, 2);
        assert_eq!(all_scan.items.len(), 4);
        assert_eq!(all_scan.items.first().map(|r| r.ts), Some(1030));
        assert_eq!(all_scan.items.last().map(|r| r.ts), Some(1000));

        let spike_filter = AuditQueryFilter::from_query(
            Some("from=1005&to=1015&host=b.com&action=blocked"),
            50,
            50,
        );
        let spike_scan = scan_audit_log_files(&logging, &spike_filter);
        assert_eq!(spike_scan.items.len(), 1);
        assert_eq!(
            spike_scan.items.first().map(|r| r.path.as_str()),
            Some("/api/chat")
        );

        let csv_bytes = render_csv_export(&spike_scan.items);
        let csv_str = String::from_utf8_lossy(&csv_bytes);
        assert!(csv_str.contains("\"'=CMD|' /C calc'!A0\""));

        let _ = fs::remove_dir_all(&dir);
    }
}
