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
    "session",
    "session_id",
    "sess",
    "cookie",
    "credential",
    "private_key",
    "otp",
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
    pub(crate) site: &'a str,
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
        write_audit_forensic_tail(out, record, redact_sensitive_query);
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
        write_key_escaped_str(out, b",\"request_id\":", record.request_id, 64);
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
    if !record.site.is_empty() {
        write_key_escaped_str(out, b",\"site\":", record.site, MAX_LOG_HOST_BYTES);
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
        if let Some(b_in) = record.bytes_in {
            write_key_u64(out, b",\"bytes_in\":", b_in);
        }
        if let Some(b_out) = record.bytes_out {
            write_key_u64(out, b",\"bytes_out\":", b_out);
        }
        if !record.user_agent.is_empty() {
            write_key_escaped_str(out, b",\"ua\":", record.user_agent, MAX_LOG_HEADER_BYTES);
        }
    }
}

fn write_audit_forensic_tail(
    out: &mut Vec<u8>,
    record: &AuditRecordInput<'_>,
    redact_sensitive_query: bool,
) {
    if !record.referer.is_empty() {
        out.extend_from_slice(b",\"referer\":\"");
        write_sanitized_referer(out, record.referer, redact_sensitive_query);
        out.push(b'"');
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

/// Redacts sensitive URL query parameter values (`?token=abc&page=2;api%5Fkey=xyz` -> `token=[REDACTED]&page=2;api%5Fkey=[REDACTED]`)
/// directly into the JSON string output buffer with zero intermediate `Vec` allocations.
pub(crate) fn write_sanitized_query(out: &mut Vec<u8>, raw_query: &str, redact_sensitive: bool) {
    write_sanitized_params_bounded(out, raw_query, MAX_LOG_QUERY_BYTES, redact_sensitive);
}

fn write_sanitized_referer(out: &mut Vec<u8>, raw_referer: &str, redact_sensitive: bool) {
    let bounded = truncate_utf8_prefix(raw_referer, MAX_LOG_HEADER_BYTES);
    if !redact_sensitive {
        write_json_escaped_truncated(out, bounded, MAX_LOG_HEADER_BYTES);
        return;
    }
    let (before_frag, frag_opt) = match bounded.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (bounded, None),
    };
    match before_frag.split_once('?') {
        Some((base, query)) => {
            write_json_escaped_truncated(out, base, MAX_LOG_HEADER_BYTES);
            out.push(b'?');
            write_sanitized_params_bounded(out, query, MAX_LOG_HEADER_BYTES, true);
        }
        None => write_json_escaped_truncated(out, before_frag, MAX_LOG_HEADER_BYTES),
    }
    if let Some(frag) = frag_opt {
        out.push(b'#');
        if frag.contains('=') {
            write_sanitized_params_bounded(out, frag, MAX_LOG_HEADER_BYTES, true);
        } else {
            write_json_escaped_truncated(out, frag, MAX_LOG_HEADER_BYTES);
        }
    }
}

fn write_sanitized_params_bounded(
    out: &mut Vec<u8>,
    raw_params: &str,
    max_bytes: usize,
    redact_sensitive: bool,
) {
    let bounded = truncate_utf8_prefix(raw_params, max_bytes);
    if !redact_sensitive {
        write_json_escaped_truncated(out, bounded, max_bytes);
        return;
    }
    let bytes = bounded.as_bytes();
    let mut start = 0_usize;
    while start <= bytes.len() {
        let mut end = start;
        while end < bytes.len() && bytes.get(end) != Some(&b'&') && bytes.get(end) != Some(&b';') {
            end += 1;
        }
        let segment = bounded.get(start..end).unwrap_or("");
        match segment.split_once('=') {
            Some((key, val)) => {
                write_json_escaped_truncated(out, key, max_bytes);
                out.push(b'=');
                if is_sensitive_query_key(key) && !val.is_empty() {
                    out.extend_from_slice(b"[REDACTED]");
                } else {
                    write_json_escaped_truncated(out, val, max_bytes);
                }
            }
            None => write_json_escaped_truncated(out, segment, max_bytes),
        }
        if end < bytes.len() {
            if let Some(&sep) = bytes.get(end) {
                out.push(sep);
            }
            start = end + 1;
        } else {
            break;
        }
    }
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_sensitive_query_key(raw_key: &str) -> bool {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() || trimmed.len() > 144 {
        return false;
    }
    // Percent-decode ASCII escapes into a stack buffer (`0` heap allocations) so `%74oken` or
    // `api%5Fkey` or mixed-case `token%5b%5D` cannot bypass sensitive-key classification.
    let src = trimmed.as_bytes();
    let mut decoded = [0_u8; 64];
    let mut d_len = 0_usize;
    let mut idx = 0_usize;
    while idx < src.len() {
        if d_len >= decoded.len() {
            return false;
        }
        let ch = src.get(idx).copied().unwrap_or(0);
        let decoded_byte = if ch == b'+' {
            idx += 1;
            b' '
        } else if ch == b'%'
            && let (Some(&hi), Some(&lo)) = (src.get(idx + 1), src.get(idx + 2))
            && let (Some(h), Some(l)) = (decode_hex_nibble(hi), decode_hex_nibble(lo))
        {
            idx += 3;
            (h << 4) | l
        } else {
            idx += 1;
            ch
        };
        if let Some(slot) = decoded.get_mut(d_len) {
            *slot = decoded_byte;
        }
        d_len += 1;
    }
    let Some(mut slice) = decoded.get(..d_len) else {
        return false;
    };
    while let Some((&first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    let Ok(clean_str) = std::str::from_utf8(slice) else {
        return false;
    };
    if clean_str.is_empty() || clean_str.len() > 64 {
        return false;
    }
    if SENSITIVE_QUERY_KEYS
        .iter()
        .any(|&candidate| clean_str.eq_ignore_ascii_case(candidate))
    {
        return true;
    }
    clean_str
        .split(['[', ']', '.'])
        .filter(|segment| !segment.is_empty())
        .any(|segment| {
            SENSITIVE_QUERY_KEYS
                .iter()
                .any(|&candidate| segment.eq_ignore_ascii_case(candidate))
        })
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
            site: "api.example.com",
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

    #[test]
    fn redacts_percent_encoded_keys_semicolons_nested_brackets_and_referer_urls() {
        let input = AuditRecordInput {
            timestamp_unix: 1_780_000_999,
            kind: "access",
            intercept_id: None,
            request_id: "ext-edge-trace-id-0123456789abcdef0123456789abcdef0123456789",
            client_ip: "203.0.113.9",
            client_ip_addr: None,
            network: None,
            host: "auth.example.com",
            site: "*.example.com",
            method: "GET",
            path: "/oauth/callback",
            query: Some(
                "%74oken=leak_alpha&api%5Fkey=leak_beta&token%5b%5D=leak_gamma&user[password]=leak_delta;session=leak_epsilon;page=2&auth.client_secret=leak_zeta&%ZZbad=keep",
            ),
            proto: "HTTP/2.0",
            tls_tier: "tier1",
            status: Some(200),
            upstream_status: Some(200),
            upstream_target: "http://127.0.0.1:9000",
            action: "pass_human",
            category: "human",
            reason: "",
            verify_detail: None,
            duration_ms: Some(7),
            upstream_ms: Some(5),
            bytes_in: None,
            bytes_out: Some(0),
            user_agent: "Mozilla/5.0",
            referer: "https://idp.example.com/authorize?code=leak_eta&ok=1#access_token=leak_theta&view=done",
            session_tag: None,
        };

        let mut buf = Vec::new();
        write_audit_jsonl_line(&mut buf, &input, LogDetail::Forensic, true);
        let raw_text = String::from_utf8_lossy(&buf);
        assert!(
            !raw_text.contains("leak_"),
            "expected zero secret leaks in formatted JSONL, got: {raw_text}"
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&buf).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            parsed.get("request_id").and_then(serde_json::Value::as_str),
            Some("ext-edge-trace-id-0123456789abcdef0123456789abcdef0123456789")
        );
        assert_eq!(
            parsed.get("bytes_out").and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert!(parsed.get("bytes_in").is_none());
        assert_eq!(
            parsed.get("referer").and_then(serde_json::Value::as_str),
            Some(
                "https://idp.example.com/authorize?code=[REDACTED]&ok=1#access_token=[REDACTED]&view=done"
            )
        );
    }
}
