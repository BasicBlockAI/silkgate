//! Pure SMTP target validation and RFC 5322 `multipart/alternative` (`text/plain` + inline-styled
//! `text/html`) email construction backed by [`lettre::Message`] (`0` network/OS I/O imports).

use std::fmt::Write as _;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use lettre::Address;
use lettre::message::{Mailbox, Message, MultiPart};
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
    /// Mandatory `STARTTLS` upgrade (standard on port `587`; aborts rather than downgrading).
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

/// Validates and normalizes an email address (`local@domain`) via [`lettre::Address`], forbidding
/// control bytes, whitespace, or header-delimiter characters.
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
    let trimmed_dot = trimmed.trim_end_matches('.');
    let parsed = Address::from_str(trimmed_dot)
        .map_err(|err| format!("invalid email address `{trimmed}`: {err}"))?;
    let domain = parsed.domain().to_ascii_lowercase();
    if domain != "localhost" && (domain.len() < 3 || !domain.contains('.')) {
        return Err(String::from("email address has an invalid domain"));
    }
    Ok(format!("{}@{domain}", parsed.user()))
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

/// Builds a strongly typed RFC 5322 [`lettre::Message`] containing `multipart/alternative`
/// (`text/plain` + inline-styled `text/html`) bodies and RFC 2047 internationalized headers.
///
/// # Errors
///
/// Returns an error string if any sender or recipient address fails [`lettre::Address`] validation.
pub fn build_alert_email_message(
    from_addr: &str,
    from_name: Option<&str>,
    to_addrs: &[String],
    notification: &AlertNotification,
) -> Result<Message, String> {
    if to_addrs.is_empty() {
        return Err(String::from("at least one recipient email is required"));
    }
    let clean_from = validate_email_address(from_addr)?;
    let parsed_from = Address::from_str(&clean_from)
        .map_err(|err| format!("invalid sender email `{from_addr}`: {err}"))?;
    let display_name = from_name
        .and_then(sanitize_display_name)
        .or_else(|| Some(String::from("SilkGate")));

    let title = notification.render_title();
    let lines = notification.render_summary_lines();
    let plain_body = format!("{title}\n\n{}\n", lines.join("\n"));
    let html_body = render_alert_html_card(&title, &lines, notification);

    let msg_time = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(notification.timestamp_unix))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let msg_id = format!(
        "<sg-{}-{:032x}@{}>",
        notification.timestamp_unix,
        rand::random::<u128>(),
        parsed_from.domain()
    );

    let mut builder = Message::builder()
        .from(Mailbox::new(display_name, parsed_from))
        .message_id(Some(msg_id))
        .date(msg_time)
        .subject(&title);

    for raw_to in to_addrs {
        let clean_to = validate_email_address(raw_to)?;
        let parsed_to = Address::from_str(&clean_to)
            .map_err(|err| format!("invalid recipient email `{raw_to}`: {err}"))?;
        builder = builder.to(Mailbox::new(None, parsed_to));
    }

    builder
        .multipart(MultiPart::alternative_plain_html(plain_body, html_body))
        .map_err(|err| format!("failed to build RFC 5322 email message: {err}"))
}

/// Formats a complete RFC 5322 `multipart/alternative` MIME payload as raw bytes via [`lettre`].
///
/// # Errors
///
/// Returns an error string if any sender or recipient address is invalid.
pub fn build_alert_mime_message(
    from_addr: &str,
    from_name: Option<&str>,
    to_addrs: &[String],
    notification: &AlertNotification,
) -> Result<Vec<u8>, String> {
    Ok(build_alert_email_message(from_addr, from_name, to_addrs, notification)?.formatted())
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
