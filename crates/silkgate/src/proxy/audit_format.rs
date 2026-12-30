//! Zero-reflection direct `JSONL` byte formatter, sensitive query redactor, request ID generator,
//! and keyed `session_tag` derivation for [`super::event_log::EventLogSink`].

use std::net::IpAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::config::{LogDetail, MasterSecret};
use crate::core::asn::IpNetworkIdentity;

/// Maximum UTF-8 byte length written for URL paths in audit log lines.
const MAX_LOG_PATH_BYTES: usize = 256;

/// Maximum UTF-8 byte length written for URL query strings in `forensic` mode.
const MAX_LOG_QUERY_BYTES: usize = 384;

/// Maximum UTF-8 byte length written for `User-Agent` and `Referer` headers.
const MAX_LOG_HEADER_BYTES: usize = 224;

/// Maximum UTF-8 byte length written for hostnames.
const MAX_LOG_HOST_BYTES: usize = 255;

/// Hex alphabet used for compact request IDs and irreversible session tags.
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Sensitive query parameter names automatically masked when `redact_sensitive_query = true`.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "code",
    "jwt",
    "sig",
    "signature",
    "auth",
    "authorization",
    "ticket",
];

/// Process-wide lock-free monotonic request trace ID generator (`~3 ns`, zero per-request syscalls).
pub(crate) struct RequestIdGenerator {
    boot_prefix: u64,
    sequence: AtomicU64,
}

impl RequestIdGenerator {
    fn global() -> &'static Self {
        static INSTANCE: OnceLock<RequestIdGenerator> = OnceLock::new();
        INSTANCE.get_or_init(|| Self {
            boot_prefix: rand::random::<u64>(),
            sequence: AtomicU64::new(1),
        })
    }

    /// Generates a 26-byte ASCII trace identifier (`req_<10-hex-boot><12-hex-seq>`).
    #[must_use]
    pub(crate) fn next_id() -> [u8; 26] {
        let state = Self::global();
        let seq = state.sequence.fetch_add(1, Ordering::Relaxed);
        let mut out = [0_u8; 26];
        for (dst, &src) in out.iter_mut().zip(b"req_") {
            *dst = src;
        }
        write_fixed_hex(&mut out, 4, 10, state.boot_prefix);
        write_fixed_hex(&mut out, 14, 12, seq);
        out
    }
}

fn write_fixed_hex(target: &mut [u8], offset: usize, hex_digits: usize, value: u64) {
    for idx in 0..hex_digits {
        let shift = (hex_digits.saturating_sub(1).saturating_sub(idx)) * 4;
        let nibble = usize::try_from((value >> shift) & 0x0F).unwrap_or(0);
        if let (Some(slot), Some(&ch)) = (
            target.get_mut(offset.saturating_add(idx)),
            HEX_LOWER.get(nibble),
        ) {
            *slot = ch;
        }
    }
}

/// Computes an irreversible 12-character keyed hex correlation tag from `(master_secret, session_id)`
/// so `forensic` logs correlate a visitor's multi-request trail without exposing raw cookies or IDs.
#[must_use]
pub(crate) fn compute_session_tag(master_secret: &MasterSecret, session_id: u64) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(b"sg-audit-session-tag-v1:");
    hasher.update(master_secret.as_bytes());
    hasher.update(session_id.to_le_bytes());
    let digest = hasher.finalize();
    let mut tag = [0_u8; 12];
    for idx in 0..6_usize {
        let byte = digest.get(idx).copied().unwrap_or(0);
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        if let (Some(slot_hi), Some(&ch_hi)) = (tag.get_mut(idx * 2), HEX_LOWER.get(hi)) {
            *slot_hi = ch_hi;
        }
        if let (Some(slot_lo), Some(&ch_lo)) = (tag.get_mut(idx * 2 + 1), HEX_LOWER.get(lo)) {
            *slot_lo = ch_lo;
        }
    }
    tag
}

/// Borrowed view of a gateway access, intercept, or challenge-verification log record.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditRecordInput<'a> {
    pub(crate) timestamp_unix: u64,
    pub(crate) kind: &'static str,
    pub(crate) intercept_id: Option<u64>,
    pub(crate) request_id: &'a str,
    pub(crate) client_ip: &'a str,
    pub(crate) client_ip_addr: Option<IpAddr>,
    pub(crate) network: Option<&'a IpNetworkIdentity>,
    pub(crate) host: &'a str,
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) query: Option<&'a str>,
    pub(crate) proto: &'a str,
    pub(crate) tls_tier: &'a str,
    pub(crate) status: Option<u16>,
    pub(crate) upstream_status: Option<u16>,
    pub(crate) upstream_target: &'a str,
    pub(crate) action: &'a str,
    pub(crate) category: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) verify_detail: Option<&'a str>,
    pub(crate) duration_ms: Option<u64>,
    pub(crate) upstream_ms: Option<u64>,
    pub(crate) bytes_in: Option<u64>,
    pub(crate) bytes_out: Option<u64>,
    pub(crate) user_agent: &'a str,
    pub(crate) referer: &'a str,
    pub(crate) session_tag: Option<&'a str>,
}

/// Formats `record` as a single compact `JSONL` line directly into `out` with zero `String` allocations.
pub(crate) fn write_audit_jsonl_line(
    out: &mut Vec<u8>,
    record: &AuditRecordInput<'_>,
    detail: LogDetail,
    redact_sensitive_query: bool,
) {
    let include_standard = matches!(detail, LogDetail::Standard | LogDetail::Forensic);
    let include_forensic = detail == LogDetail::Forensic;

    out.push(b'{');
    write_audit_identity_and_target(
        out,
        record,
        include_standard,
        include_forensic,
        redact_sensitive_query,
    );
    write_audit_outcome_and_metrics(out, record, include_standard);
    if include_forensic {
        write_audit_forensic_tail(out, record);
    }
    out.extend_from_slice(b"}\n");
}

fn write_audit_identity_and_target(
    out: &mut Vec<u8>,
    record: &AuditRecordInput<'_>,
    include_standard: bool,
    include_forensic: bool,
    redact_sensitive_query: bool,
) {
    write_key_u64(out, b"\"ts\":", record.timestamp_unix);
    write_key_escaped_str(out, b",\"kind\":", record.kind, 24);

    if let Some(id) = record.intercept_id {
        write_key_u64(out, b",\"id\":", id);
    }
    if include_forensic && !record.request_id.is_empty() {
        write_key_escaped_str(out, b",\"request_id\":", record.request_id, 48);
    }

    if let Some(addr) = record.client_ip_addr {
        let mut ip_stack = [0_u8; 64];
        let ip_str = format_ip_stack(addr, &mut ip_stack);
        write_key_escaped_str(out, b",\"ip\":", ip_str, 64);
    } else {
        write_key_escaped_str(out, b",\"ip\":", record.client_ip, 64);
    }

    if include_standard && let Some(net) = record.network {
        if !net.country_code.is_empty() {
            write_key_escaped_str(out, b",\"country\":", &net.country_code, 8);
        }
        if let Some(asn) = net.asn {
            write_key_u64(out, b",\"asn\":", u64::from(asn));
        }
        if !net.as_org.is_empty() {
            write_key_escaped_str(out, b",\"as_org\":", &net.as_org, 48);
        }
        if net.is_datacenter {
            out.extend_from_slice(b",\"datacenter\":true");
        }
    }

    if !record.host.is_empty() {
        write_key_escaped_str(out, b",\"host\":", record.host, MAX_LOG_HOST_BYTES);
    }
    if !record.method.is_empty() {
        write_key_escaped_str(out, b",\"method\":", record.method, 16);
    }
    if !record.path.is_empty() {
        write_key_escaped_str(out, b",\"path\":", record.path, MAX_LOG_PATH_BYTES);
    }
    if include_forensic
        && let Some(raw_query) = record.query
        && !raw_query.is_empty()
    {
        out.extend_from_slice(b",\"query\":\"");
        write_sanitized_query(out, raw_query, redact_sensitive_query);
        out.push(b'"');
    }
}

fn write_audit_outcome_and_metrics(
    out: &mut Vec<u8>,
    record: &AuditRecordInput<'_>,
    include_standard: bool,
) {
    if let Some(code) = record.status.filter(|&c| c > 0) {
        write_key_u64(out, b",\"status\":", u64::from(code));
    }
    if include_standard {
        if let Some(up_code) = record.upstream_status.filter(|&c| c > 0) {
            write_key_u64(out, b",\"upstream_status\":", u64::from(up_code));
        }
        if !record.upstream_target.is_empty() {
            write_key_escaped_str(out, b",\"upstream_target\":", record.upstream_target, 128);
        }
    }

    write_key_escaped_str(out, b",\"action\":", record.action, 36);

    if include_standard {
        if !record.category.is_empty() {
            write_key_escaped_str(out, b",\"category\":", record.category, 32);
        }
        if !record.reason.is_empty() {
            write_key_escaped_str(out, b",\"reason\":", record.reason, 48);
        }
        if let Some(detail_code) = record.verify_detail.filter(|s| !s.is_empty()) {
            write_key_escaped_str(out, b",\"verify_detail\":", detail_code, 48);
        }
    }

    if let Some(dur) = record.duration_ms {
        write_key_u64(out, b",\"duration_ms\":", dur);
    }
    if include_standard {
        if let Some(up_ms) = record.upstream_ms {
            write_key_u64(out, b",\"upstream_ms\":", up_ms);
        }
        if let Some(b_in) = record.bytes_in.filter(|&b| b > 0) {
            write_key_u64(out, b",\"bytes_in\":", b_in);
        }
        if let Some(b_out) = record.bytes_out.filter(|&b| b > 0) {
            write_key_u64(out, b",\"bytes_out\":", b_out);
        }
        if !record.user_agent.is_empty() {
            write_key_escaped_str(out, b",\"ua\":", record.user_agent, MAX_LOG_HEADER_BYTES);
        }
    }
}

fn write_audit_forensic_tail(out: &mut Vec<u8>, record: &AuditRecordInput<'_>) {
    if !record.referer.is_empty() {
        write_key_escaped_str(out, b",\"referer\":", record.referer, MAX_LOG_HEADER_BYTES);
    }
    if !record.proto.is_empty() {
        write_key_escaped_str(out, b",\"proto\":", record.proto, 16);
    }
    if !record.tls_tier.is_empty() {
        write_key_escaped_str(out, b",\"tls_tier\":", record.tls_tier, 12);
    }
    if let Some(tag) = record.session_tag.filter(|s| !s.is_empty()) {
        write_key_escaped_str(out, b",\"session_tag\":", tag, 24);
    }
}

fn format_ip_stack(addr: IpAddr, scratch: &mut [u8; 64]) -> &str {
    use std::io::Write as _;
    let mut cursor = &mut scratch[..];
    let _ = write!(cursor, "{addr}");
    let remaining = cursor.len();
    let written = 64_usize.saturating_sub(remaining);
    scratch
        .get(..written)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .unwrap_or("")
}

fn write_key_u64(out: &mut Vec<u8>, prefix: &[u8], value: u64) {
    out.extend_from_slice(prefix);
    let mut buf = itoa::Buffer::new();
    out.extend_from_slice(buf.format(value).as_bytes());
}

fn write_key_escaped_str(out: &mut Vec<u8>, prefix: &[u8], value: &str, max_bytes: usize) {
    out.extend_from_slice(prefix);
    out.push(b'"');
    write_json_escaped_truncated(out, value, max_bytes);
    out.push(b'"');
}

fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input.get(..end).unwrap_or("")
}

fn write_json_escaped_truncated(out: &mut Vec<u8>, raw: &str, max_bytes: usize) {
    let text = truncate_utf8_prefix(raw, max_bytes);
    let bytes = text.as_bytes();
    let needs_slow = bytes.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\');
    if !needs_slow {
        out.extend_from_slice(bytes);
        return;
    }
    for &byte in bytes {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            ctrl if ctrl < 0x20 => {
                out.extend_from_slice(b"\\u00");
                let hi = HEX_LOWER
                    .get(usize::from(ctrl >> 4))
                    .copied()
                    .unwrap_or(b'0');
                let lo = HEX_LOWER
                    .get(usize::from(ctrl & 0x0F))
                    .copied()
                    .unwrap_or(b'0');
                out.push(hi);
                out.push(lo);
            }
            normal => out.push(normal),
        }
    }
}

/// Redacts sensitive URL query parameter values (`?token=abc&page=2` -> `token=[REDACTED]&page=2`)
/// directly into the JSON string output buffer with zero intermediate `Vec` allocations.
pub(crate) fn write_sanitized_query(out: &mut Vec<u8>, raw_query: &str, redact_sensitive: bool) {
    let bounded = truncate_utf8_prefix(raw_query, MAX_LOG_QUERY_BYTES);
    if !redact_sensitive {
        write_json_escaped_truncated(out, bounded, MAX_LOG_QUERY_BYTES);
        return;
    }
    for (idx, segment) in bounded.split('&').enumerate() {
        if idx > 0 {
            out.push(b'&');
        }
        match segment.split_once('=') {
            Some((key, val)) => {
                write_json_escaped_truncated(out, key, MAX_LOG_QUERY_BYTES);
                out.push(b'=');
                if is_sensitive_query_key(key) && !val.is_empty() {
                    out.extend_from_slice(b"[REDACTED]");
                } else {
                    write_json_escaped_truncated(out, val, MAX_LOG_QUERY_BYTES);
                }
            }
            None => write_json_escaped_truncated(out, segment, MAX_LOG_QUERY_BYTES),
        }
    }
}

fn is_sensitive_query_key(raw_key: &str) -> bool {
    let clean = raw_key
        .trim()
        .strip_suffix("[]")
        .or_else(|| raw_key.trim().strip_suffix("%5B%5D"))
        .or_else(|| raw_key.trim().strip_suffix("%5b%5d"))
        .unwrap_or_else(|| raw_key.trim());
    if clean.is_empty() || clean.len() > 48 {
        return false;
    }
    SENSITIVE_QUERY_KEYS
        .iter()
        .any(|&candidate| clean.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_valid_json_across_detail_levels_and_redacts_sensitive_query_tokens() {
        let secret = MasterSecret::from_bytes([0x5A; 32]);
        let tag_a = compute_session_tag(&secret, 42);
        let tag_b = compute_session_tag(&secret, 42);
        let tag_c = compute_session_tag(&secret, 43);
        assert_eq!(tag_a, tag_b);
        assert_ne!(tag_a, tag_c);

        let req_id = RequestIdGenerator::next_id();
        let req_id_str = std::str::from_utf8(&req_id).unwrap_or("");
        assert!(req_id_str.starts_with("req_"));

        let net = IpNetworkIdentity {
            asn: Some(24940),
            as_org: String::from("Hetzner \"Cloud\""),
            country_code: String::from("DE"),
            is_datacenter: true,
        };
        let tag_str = std::str::from_utf8(&tag_a).unwrap_or("");
        let input = AuditRecordInput {
            timestamp_unix: 1_780_000_123,
            kind: "access",
            intercept_id: None,
            request_id: req_id_str,
            client_ip: "198.51.100.7",
            client_ip_addr: None,
            network: Some(&net),
            host: "api.example.com",
            method: "POST",
            path: "/v1/chat/completions",
            query: Some("model=pro&api_key=sk_live_secret123&page=2&Password=abc"),
            proto: "HTTP/2.0",
            tls_tier: "tier1",
            status: Some(200),
            upstream_status: Some(200),
            upstream_target: "http://127.0.0.1:8000",
            action: "pass_human",
            category: "human",
            reason: "",
            verify_detail: None,
            duration_ms: Some(45),
            upstream_ms: Some(41),
            bytes_in: Some(512),
            bytes_out: Some(4096),
            user_agent: "Mozilla/5.0\t\"Test\"",
            referer: "https://www.example.com/chat",
            session_tag: Some(tag_str),
        };

        // 1. Minimal mode omits query, UA, referer, GeoIP, request_id, session_tag:
        let mut min_buf = Vec::new();
        write_audit_jsonl_line(&mut min_buf, &input, LogDetail::Minimal, true);
        let min_json: serde_json::Value =
            serde_json::from_slice(&min_buf).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            min_json.get("status").and_then(serde_json::Value::as_u64),
            Some(200)
        );
        assert!(min_json.get("ua").is_none());
        assert!(min_json.get("query").is_none());
        assert!(min_json.get("session_tag").is_none());

        // 2. Forensic mode writes valid escaped JSON with redacted query tokens and session_tag:
        let mut full_buf = Vec::new();
        write_audit_jsonl_line(&mut full_buf, &input, LogDetail::Forensic, true);
        let full_json: serde_json::Value =
            serde_json::from_slice(&full_buf).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            full_json.get("query").and_then(serde_json::Value::as_str),
            Some("model=pro&api_key=[REDACTED]&page=2&Password=[REDACTED]")
        );
        assert_eq!(
            full_json
                .get("session_tag")
                .and_then(serde_json::Value::as_str),
            Some(tag_str)
        );
        assert_eq!(
            full_json
                .get("upstream_ms")
                .and_then(serde_json::Value::as_u64),
            Some(41)
        );
    }
}
