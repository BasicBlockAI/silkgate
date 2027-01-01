//! Pure SMTP target validation, RFC 2047 UTF-8 `Base64` header encoding, and RFC 5322
//! `multipart/alternative` (`text/plain` + inline-styled `text/html`) MIME message builder.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

use super::alerts_types::{AlertLifecycle, AlertLocale, AlertNotification};
use super::alerts_url::is_forbidden_webhook_ip;

/// Maximum recipient addresses permitted in `[alerts.email].to`.
pub const MAX_ALERT_EMAIL_RECIPIENTS: usize = 16;

/// Transport security mode for outbound SMTP connections (`[alerts.email].tls`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    /// Implicit TLS (`SMTPS`, standard on port `465` for QQ, 163, WeCom/Exmail, Aliyun, Feishu, Gmail).
    #[default]
    #[serde(alias = "tls", alias = "ssl")]
    ImplicitTls,
    /// Opportunistic-turned-mandatory `STARTTLS` upgrade (standard on port `587`).
    #[serde(alias = "start_tls")]
    Starttls,
    /// Unencrypted TCP (allowed only for loopback or private intranet relays such as local `Postfix` on `:25`).
    #[serde(alias = "plain", alias = "off")]
    None,
}

impl SmtpTlsMode {
    /// Canonical `snake_case` TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImplicitTls => "implicit_tls",
            Self::Starttls => "starttls",
            Self::None => "none",
        }
    }
}

/// Validates and normalizes an email address (`local@domain`), forbidding `CRLF`, whitespace,
/// angle brackets, colons, or control characters to prevent SMTP command and MIME header injection.
///
/// # Errors
///
/// Returns a concise English validation error when `raw` is not a safe, well-formed email address.
pub fn validate_email_address(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 254 {
        return Err(String::from("email address must be 3..=254 characters"));
    }
    if trimmed.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'<' | b'>' | b':' | b';' | b'"' | b'\\' | b',')
    }) || !trimmed.is_ascii()
    {
        return Err(String::from(
            "email address must contain valid ASCII characters without spaces or angle brackets",
        ));
    }
    let Some((local, domain)) = trimmed.rsplit_once('@') else {
        return Err(String::from("email address must contain `@`"));
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || local.contains('@')
    {
        return Err(String::from("email address has an invalid local part"));
    }
    let clean_domain = domain.trim_end_matches('.');
    if clean_domain.len() < 3
        || !clean_domain.contains('.')
        || clean_domain.starts_with('.')
        || clean_domain.starts_with('-')
        || clean_domain.ends_with('-')
        || clean_domain.contains("..")
        || !clean_domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(String::from("email address has an invalid domain"));
    }
    Ok(format!("{local}@{}", clean_domain.to_ascii_lowercase()))
}

/// Validates and canonicalizes an SMTP server hostname or IP literal (without `:port` or scheme),
/// rejecting cloud instance metadata hosts and reserved/link-local IPs.
///
/// # Errors
///
/// Returns a concise English validation error when `raw_host` is invalid or targets a forbidden address.
pub fn validate_smtp_host(raw_host: &str) -> Result<String, String> {
    let trimmed = raw_host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(String::from("SMTP host must be 1..=253 characters"));
    }
    if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('@') {
        return Err(String::from(
            "SMTP host must be a hostname or IP without `smtp://`, path, or port",
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(String::from(
            "SMTP host must not contain whitespace or control characters",
        ));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = IpAddr::from_str(unbracketed) {
        if is_forbidden_webhook_ip(ip) {
            return Err(format!(
                "SMTP host cannot target link-local, cloud metadata, or reserved IP `{ip}`"
            ));
        }
        return Ok(ip.to_string());
    }
    if unbracketed.contains(':') {
        return Err(String::from(
            "put the SMTP port in `smtp_port` rather than `smtp_host`",
        ));
    }
    let lower = unbracketed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata.google.internal" | "metadata" | "instance-data"
    ) {
        return Err(String::from(
            "SMTP host cannot target cloud instance metadata hosts",
        ));
    }
    if !lower
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || lower.starts_with('.')
        || lower.starts_with('-')
        || lower.ends_with('-')
        || lower.contains("..")
    {
        return Err(String::from(
            "SMTP host contains invalid hostname characters",
        ));
    }
    Ok(lower)
}

/// Sanitizes an optional sender display name (`from_name`), stripping `CR`/`LF`/control bytes.
#[must_use]
pub fn sanitize_display_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect::<String>()
        .trim()
        .to_owned();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Encodes a header phrase (`Subject` or non-ASCII display name) into RFC 2047 `=?UTF-8?B?...?=`
/// words (`<= 75` ASCII chars per encoded-word, never splitting multi-byte UTF-8 codepoints).
#[must_use]
pub fn encode_rfc2047_utf8(input: &str) -> String {
    let clean: String = input.chars().filter(|c| !c.is_control()).collect();
    if clean.is_empty() {
        return String::new();
    }
    if clean.is_ascii()
        && clean.len() <= 64
        && clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' ' || b == b'-' || b == b'_')
    {
        return clean;
    }
    let mut words = Vec::new();
    let mut chunk_start = 0_usize;
    let mut chunk_len = 0_usize;
    for (idx, ch) in clean.char_indices() {
        let ch_len = ch.len_utf8();
        // 42 raw UTF-8 bytes -> 56 Base64 chars + 12 wrapper chars = 68 chars (<= 75 RFC 2047 cap).
        if chunk_len + ch_len > 42 && chunk_len > 0 {
            if let Some(slice) = clean.get(chunk_start..idx) {
                words.push(format!("=?UTF-8?B?{}?=", BASE64_STANDARD.encode(slice)));
            }
            chunk_start = idx;
            chunk_len = 0;
        }
        chunk_len += ch_len;
    }
    if let Some(tail) = clean.get(chunk_start..)
        && !tail.is_empty()
    {
        words.push(format!("=?UTF-8?B?{}?=", BASE64_STANDARD.encode(tail)));
    }
    words.join("\r\n ")
}

/// Formats a Unix timestamp as an RFC 5322 `Date` header (`Thu, 01 Jan 2027 04:00:00 +0000`).
#[must_use]
pub fn format_rfc5322_date(unix_secs: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let wday_idx = usize::try_from((days + 4).rem_euclid(7)).unwrap_or(4);
    let wday = WEEKDAYS.get(wday_idx).copied().unwrap_or("Thu");

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month_num = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month_num <= 2 { y + 1 } else { y };
    let month_idx = usize::try_from((month_num - 1).clamp(0, 11)).unwrap_or(0);
    let month_abbr = MONTHS.get(month_idx).copied().unwrap_or("Jan");

    format!("{wday}, {day:02} {month_abbr} {year:04} {hour:02}:{minute:02}:{second:02} +0000")
}

/// Builds a complete RFC 5322 `multipart/alternative` (`text/plain` + `text/html`) email payload
/// with `CRLF` line endings and `76`-char `Base64` body lines (excluding the SMTP `\r\n.\r\n` terminator).
#[must_use]
pub fn build_alert_mime_message(
    from_addr: &str,
    from_name: Option<&str>,
    to_addrs: &[String],
    notification: &AlertNotification,
    nonce_id: u64,
) -> Vec<u8> {
    let title = notification.render_title();
    let lines = notification.render_summary_lines();
    let plain_body = format!("{title}\r\n\r\n{}\r\n", lines.join("\r\n"));
    let html_body = render_alert_html_card(&title, &lines, notification);

    let from_domain = from_addr
        .rsplit_once('@')
        .map_or("silkgate.local", |(_, dom)| dom);
    let from_header = match from_name.and_then(sanitize_display_name) {
        Some(name) => format!("{} <{from_addr}>", encode_rfc2047_utf8(&name)),
        None => format!("SilkGate <{from_addr}>"),
    };
    let to_header = to_addrs
        .iter()
        .map(|addr| format!("<{addr}>"))
        .collect::<Vec<_>>()
        .join(", ");
    let date_header = format_rfc5322_date(notification.timestamp_unix);
    let subject_header = encode_rfc2047_utf8(&title);
    let boundary = format!("sg_mime_{:016x}_{}", nonce_id, notification.timestamp_unix);
    let msg_id = format!(
        "<sg-{}-{nonce_id:016x}@{from_domain}>",
        notification.timestamp_unix
    );

    let mut msg = String::with_capacity(plain_body.len() * 2 + html_body.len() * 2 + 512);
    let _ = write!(
        msg,
        "From: {from_header}\r\nTo: {to_header}\r\nDate: {date_header}\r\nMessage-ID: {msg_id}\r\nSubject: {subject_header}\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\nContent-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    );
    append_wrapped_base64(plain_body.as_bytes(), &mut msg);

    let _ = write!(
        msg,
        "--{boundary}\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    );
    append_wrapped_base64(html_body.as_bytes(), &mut msg);

    let _ = write!(msg, "--{boundary}--\r\n");
    msg.into_bytes()
}

fn append_wrapped_base64(bytes: &[u8], out: &mut String) {
    let encoded = BASE64_STANDARD.encode(bytes);
    let mut offset = 0_usize;
    while offset < encoded.len() {
        let end = (offset + 76).min(encoded.len());
        if let Some(line) = encoded.get(offset..end) {
            out.push_str(line);
            out.push_str("\r\n");
        }
        offset = end;
    }
}

fn render_alert_html_card(
    title: &str,
    lines: &[String],
    notification: &AlertNotification,
) -> String {
    let (pill_background, pill_color, pill_label) = match (
        notification.locale,
        notification.lifecycle,
        notification.event.is_test_probe(),
    ) {
        (AlertLocale::ZhCn, _, true) => ("#eff6ff", "#1d4ed8", "连通性测试"),
        (AlertLocale::En, _, true) => ("#eff6ff", "#1d4ed8", "Connectivity Test"),
        (AlertLocale::ZhCn, AlertLifecycle::Resolved, false) => ("#ecfdf5", "#047857", "已恢复"),
        (AlertLocale::En, AlertLifecycle::Resolved, false) => ("#ecfdf5", "#047857", "Resolved"),
        (AlertLocale::ZhCn, AlertLifecycle::Firing, false) => ("#fef2f2", "#b91c1c", "异常告警"),
        (AlertLocale::En, AlertLifecycle::Firing, false) => ("#fef2f2", "#b91c1c", "Firing"),
    };

    let mut rows_html = String::new();
    for line in lines {
        let _ = write!(
            rows_html,
            "<tr><td style=\"padding:6px 0;border-bottom:1px solid #f1f5f9;color:#334155;font-size:14px;line-height:1.5;\">{}</td></tr>",
            escape_html(line)
        );
    }

    format!(
        "<!DOCTYPE html><html><body style=\"margin:0;padding:24px 16px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;\">\
         <div style=\"max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:20px 24px;\">\
         <div style=\"margin-bottom:12px;\"><span style=\"display:inline-block;padding:3px 10px;border-radius:999px;background:{pill_background};color:{pill_color};font-size:12px;font-weight:600;\">{pill_label}</span></div>\
         <h2 style=\"margin:0 0 14px;color:#0f172a;font-size:17px;line-height:1.4;\">{}</h2>\
         <table style=\"width:100%;border-collapse:collapse;\">{rows_html}</table>\
         </div></body></html>",
        escape_html(title)
    )
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
