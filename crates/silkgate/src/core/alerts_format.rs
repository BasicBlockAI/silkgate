//! Pure multi-platform webhook payload formatters, `HMAC-SHA256` request signers,
//! and upstream response validators (`Feishu`, `DingTalk`, `WeCom`, `Slack`, `Discord`, `Telegram`, `Generic`).

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use zeroize::Zeroizing;

pub use super::alerts_types::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertMetricsPayload, AlertNotification,
    ResolvedWebhookFormat, WebhookFormat, format_utc_timestamp,
};
pub use super::alerts_url::{
    canonical_webhook_target, detect_webhook_format_from_url, is_forbidden_webhook_ip,
    is_official_public_bot_host, redact_webhook_url_for_display, validate_webhook_url_and_format,
};
use super::alerts_url::{extract_telegram_target, parse_http_url, percent_encode_query_value};

/// Complete serialized HTTP `POST` request produced by [`prepare_webhook_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedWebhookRequest {
    /// Final target URL (with `DingTalk` `&timestamp=&sign=` appended when applicable).
    pub target_url: String,
    /// Additional HTTP request headers (excluding `Content-Type: application/json`, which is always sent).
    pub headers: Vec<(&'static str, String)>,
    /// UTF-8 JSON request body bytes.
    pub body: Vec<u8>,
    /// Concrete dialect used to build this payload.
    pub resolved_format: ResolvedWebhookFormat,
}

/// Builds and signs an outbound HTTP `POST` webhook payload for `notification`.
///
/// # Errors
///
/// Returns an error string if the webhook URL is invalid or missing format-required parameters.
pub fn prepare_webhook_request(
    raw_url: &str,
    secret: Option<&str>,
    configured_format: WebhookFormat,
    notification: &AlertNotification,
    timestamp_ms: u64,
) -> Result<PreparedWebhookRequest, String> {
    let resolved_format = validate_webhook_url_and_format(raw_url, configured_format)?;
    let parsed = parse_http_url(raw_url)?;
    let clean_secret = secret.map(str::trim).filter(|s| !s.is_empty());
    let timestamp_secs = timestamp_ms / 1_000;
    let base_url = parsed.to_string();

    let title = notification.render_title();
    let lines = notification.render_summary_lines();
    let plain_summary = lines.join("\n");
    let full_plain = format!("{title}\n{plain_summary}");

    match resolved_format {
        ResolvedWebhookFormat::Feishu => {
            build_feishu_request(base_url, clean_secret, timestamp_secs, &full_plain)
        }
        ResolvedWebhookFormat::Dingtalk => {
            let md_title = notification.render_markdown_title();
            let md_lines = notification.render_markdown_summary_lines();
            build_dingtalk_request(
                &parsed,
                base_url,
                clean_secret,
                timestamp_ms,
                &md_title,
                &md_lines,
            )
        }
        ResolvedWebhookFormat::Wecom => {
            let md_title = notification.render_markdown_title();
            let md_lines = notification.render_markdown_summary_lines();
            build_wecom_request(base_url, clean_secret, timestamp_secs, &md_title, &md_lines)
        }
        ResolvedWebhookFormat::Slack => build_simple_body_request(
            base_url,
            clean_secret,
            timestamp_secs,
            &serde_json::json!({
                "text": escape_slack_mrkdwn(&truncate_chars(&full_plain, 3_500)),
            }),
            ResolvedWebhookFormat::Slack,
        ),
        ResolvedWebhookFormat::Discord => {
            let md_title = notification.render_markdown_title();
            let md_summary = notification.render_markdown_summary_lines().join("\n");
            let full_md = format!("{md_title}\n{md_summary}");
            build_simple_body_request(
                ensure_discord_wait_query(parsed),
                clean_secret,
                timestamp_secs,
                &serde_json::json!({
                    "content": truncate_chars_markdown_safe(&full_md, 1_900),
                    "allowed_mentions": { "parse": [] },
                }),
                ResolvedWebhookFormat::Discord,
            )
        }
        ResolvedWebhookFormat::Telegram => {
            let (chat_id, thread_id) = extract_telegram_target(&parsed)?;
            let mut payload = serde_json::json!({
                "chat_id": chat_id,
                "text": truncate_chars(&full_plain, 4_000),
                "disable_web_page_preview": true,
            });
            if let (Some(tid), Some(obj)) = (thread_id, payload.as_object_mut()) {
                obj.insert(String::from("message_thread_id"), serde_json::json!(tid));
            }
            build_simple_body_request(
                base_url,
                clean_secret,
                timestamp_secs,
                &payload,
                ResolvedWebhookFormat::Telegram,
            )
        }
        ResolvedWebhookFormat::Generic => build_simple_body_request(
            base_url,
            clean_secret,
            timestamp_secs,
            &serde_json::json!({
                "version": 1,
                "event": notification.event.as_str(),
                "status": notification.lifecycle.as_str(),
                "title": title,
                "summary": plain_summary,
                "site": notification.site,
                "timestamp_unix": notification.timestamp_unix,
                "metrics": notification.metrics,
            }),
            ResolvedWebhookFormat::Generic,
        ),
    }
}

fn ensure_discord_wait_query(mut parsed: url::Url) -> String {
    let has_wait = parsed
        .query_pairs()
        .any(|(key, _)| key.eq_ignore_ascii_case("wait"));
    if !has_wait {
        parsed.query_pairs_mut().append_pair("wait", "true");
    }
    parsed.into()
}

fn escape_slack_mrkdwn(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_feishu_request(
    target_url: String,
    clean_secret: Option<&str>,
    timestamp_secs: u64,
    full_plain: &str,
) -> Result<PreparedWebhookRequest, String> {
    let text = truncate_utf8_bytes(full_plain, 8_000);
    let payload = if let Some(sec) = clean_secret {
        serde_json::json!({
            "timestamp": timestamp_secs.to_string(),
            "sign": compute_feishu_sign(timestamp_secs, sec),
            "msg_type": "text",
            "content": { "text": text }
        })
    } else {
        serde_json::json!({
            "msg_type": "text",
            "content": { "text": text }
        })
    };
    Ok(PreparedWebhookRequest {
        target_url,
        headers: Vec::new(),
        body: serialize_json_bytes(&payload)?,
        resolved_format: ResolvedWebhookFormat::Feishu,
    })
}

fn build_dingtalk_request(
    parsed: &url::Url,
    base_url: String,
    clean_secret: Option<&str>,
    timestamp_ms: u64,
    title: &str,
    lines: &[String],
) -> Result<PreparedWebhookRequest, String> {
    let target_url = if let Some(sec) = clean_secret {
        let encoded_sign = compute_dingtalk_encoded_sign(timestamp_ms, sec);
        let sep = if parsed.query().is_some_and(|q| !q.is_empty()) {
            '&'
        } else {
            '?'
        };
        format!("{base_url}{sep}timestamp={timestamp_ms}&sign={encoded_sign}")
    } else {
        base_url
    };
    let md_lines: Vec<String> = lines.iter().map(|line| format!("- {line}")).collect();
    let md_raw = format!("### {title}\n{}", md_lines.join("\n"));
    let payload = serde_json::json!({
        "msgtype": "markdown",
        "markdown": {
            "title": truncate_utf8_bytes_markdown_safe(title, 128),
            "text": truncate_utf8_bytes_markdown_safe(&md_raw, 3_800),
        }
    });
    Ok(PreparedWebhookRequest {
        target_url,
        headers: Vec::new(),
        body: serialize_json_bytes(&payload)?,
        resolved_format: ResolvedWebhookFormat::Dingtalk,
    })
}

fn build_wecom_request(
    target_url: String,
    clean_secret: Option<&str>,
    timestamp_secs: u64,
    title: &str,
    lines: &[String],
) -> Result<PreparedWebhookRequest, String> {
    let md_lines: Vec<String> = lines.iter().map(|line| format!("> {line}")).collect();
    let md_raw = format!("**{title}**\n{}", md_lines.join("\n"));
    let payload = serde_json::json!({
        "msgtype": "markdown",
        "markdown": { "content": truncate_utf8_bytes_markdown_safe(&md_raw, 3_900) }
    });
    build_simple_body_request(
        target_url,
        clean_secret,
        timestamp_secs,
        &payload,
        ResolvedWebhookFormat::Wecom,
    )
}

fn build_simple_body_request(
    target_url: String,
    clean_secret: Option<&str>,
    timestamp_secs: u64,
    payload: &serde_json::Value,
    resolved_format: ResolvedWebhookFormat,
) -> Result<PreparedWebhookRequest, String> {
    let body = serialize_json_bytes(payload)?;
    let headers = build_generic_hmac_headers(clean_secret, timestamp_secs, &body);
    Ok(PreparedWebhookRequest {
        target_url,
        headers,
        body,
        resolved_format,
    })
}

/// Validates an HTTP webhook response status and platform-specific JSON error envelope
/// (catching `HTTP 200` + `code != 0` / `errcode != 0` / `ok: false` rejections).
///
/// # Errors
///
/// Returns a concise, sanitized diagnostic string when delivery failed or was rejected by the platform.
pub fn verify_webhook_response(
    format: ResolvedWebhookFormat,
    status_code: u16,
    body_bytes: &[u8],
) -> Result<(), String> {
    let body_text = std::str::from_utf8(body_bytes).unwrap_or("").trim();
    if !(200..=299).contains(&status_code) {
        let hint = extract_error_message_from_body(body_text);
        return Err(match hint {
            Some(msg) => format!("webhook returned HTTP {status_code}: {msg}"),
            None => format!("webhook returned HTTP {status_code}"),
        });
    }

    let lower_head = truncate_chars(body_text, 32).to_ascii_lowercase();
    if lower_head.starts_with("<!doctype html") || lower_head.starts_with("<html") {
        return Err(String::from(
            "webhook endpoint returned an HTML page instead of an API response",
        ));
    }

    match format {
        ResolvedWebhookFormat::Feishu => {
            if body_text.is_empty() {
                return Ok(());
            }
            let parsed: serde_json::Value = serde_json::from_str(body_text)
                .map_err(|_| String::from("Feishu webhook returned a non-JSON response"))?;
            let code = parsed
                .get("code")
                .and_then(serde_json::Value::as_i64)
                .or_else(|| parsed.get("StatusCode").and_then(serde_json::Value::as_i64));
            if let Some(err_code) = code.filter(|&c| c != 0) {
                let msg = parsed
                    .get("msg")
                    .or_else(|| parsed.get("StatusMessage"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("request rejected");
                return Err(format!(
                    "Feishu rejected webhook (code {err_code}): {}",
                    sanitize_platform_msg(msg)
                ));
            }
            Ok(())
        }
        ResolvedWebhookFormat::Dingtalk | ResolvedWebhookFormat::Wecom => {
            if body_text.is_empty() {
                return Ok(());
            }
            let label = if format == ResolvedWebhookFormat::Dingtalk {
                "DingTalk"
            } else {
                "WeCom"
            };
            let parsed: serde_json::Value = serde_json::from_str(body_text)
                .map_err(|_| format!("{label} webhook returned a non-JSON response"))?;
            if let Some(err_code) = parsed
                .get("errcode")
                .and_then(serde_json::Value::as_i64)
                .filter(|&c| c != 0)
            {
                let msg = parsed
                    .get("errmsg")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("request rejected");
                return Err(format!(
                    "{label} rejected webhook (errcode {err_code}): {}",
                    sanitize_platform_msg(msg)
                ));
            }
            Ok(())
        }
        ResolvedWebhookFormat::Telegram => {
            if body_text.is_empty() {
                return Ok(());
            }
            let parsed: serde_json::Value = serde_json::from_str(body_text)
                .map_err(|_| String::from("Telegram Bot API returned a non-JSON response"))?;
            if parsed.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                let desc = parsed
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Telegram API error");
                return Err(format!(
                    "Telegram rejected webhook: {}",
                    sanitize_platform_msg(desc)
                ));
            }
            Ok(())
        }
        ResolvedWebhookFormat::Slack => {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body_text)
                && parsed.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
            {
                let err = parsed
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Slack error");
                return Err(format!(
                    "Slack rejected webhook: {}",
                    sanitize_platform_msg(err)
                ));
            }
            Ok(())
        }
        ResolvedWebhookFormat::Discord | ResolvedWebhookFormat::Generic => Ok(()),
    }
}

/// Feishu custom bot v2 signature: `Base64(HMAC_SHA256(key = "{timestamp_secs}\n{secret}", msg = b""))`.
#[must_use]
pub fn compute_feishu_sign(timestamp_secs: u64, secret: &str) -> String {
    let string_to_sign = Zeroizing::new(format!("{timestamp_secs}\n{secret}"));
    let key = hmac::Key::new(hmac::HMAC_SHA256, string_to_sign.as_bytes());
    let tag = hmac::sign(&key, b"");
    BASE64_STANDARD.encode(tag.as_ref())
}

/// `DingTalk` custom robot signature: `url_encode(Base64(HMAC_SHA256(key = secret, msg = "{timestamp_ms}\n{secret}")))`.
#[must_use]
pub fn compute_dingtalk_encoded_sign(timestamp_ms: u64, secret: &str) -> String {
    let string_to_sign = Zeroizing::new(format!("{timestamp_ms}\n{secret}"));
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, string_to_sign.as_bytes());
    let b64 = BASE64_STANDARD.encode(tag.as_ref());
    percent_encode_query_value(&b64)
}

/// Generic `SilkGate` webhook signature: `sha256=<hex(HMAC_SHA256(key = secret, msg = "{timestamp_secs}.{body}"))>`.
#[must_use]
pub fn compute_generic_hmac_signature(timestamp_secs: u64, secret: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    let mut ts_buf = itoa::Buffer::new();
    ctx.update(ts_buf.format(timestamp_secs).as_bytes());
    ctx.update(b".");
    ctx.update(body);
    let tag = ctx.sign();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256=");
    encode_lower_hex(tag.as_ref(), &mut out);
    out
}

fn build_generic_hmac_headers(
    secret: Option<&str>,
    timestamp_secs: u64,
    body: &[u8],
) -> Vec<(&'static str, String)> {
    let Some(sec) = secret else {
        return Vec::new();
    };
    let sig = compute_generic_hmac_signature(timestamp_secs, sec, body);
    vec![
        ("x-silkgate-timestamp", timestamp_secs.to_string()),
        ("x-silkgate-signature", sig),
    ]
}

fn serialize_json_bytes(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|err| format!("failed to serialize webhook JSON: {err}"))
}

fn encode_lower_hex(bytes: &[u8], out: &mut String) {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    for &byte in bytes {
        out.push(HEX.get(usize::from(byte >> 4)).copied().unwrap_or('0'));
        out.push(HEX.get(usize::from(byte & 0x0F)).copied().unwrap_or('0'));
    }
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let cap = max_bytes.saturating_sub(3);
    let mut end = cap.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text.get(..end).unwrap_or("").to_owned();
    out.push_str("...");
    out
}

fn truncate_utf8_bytes_markdown_safe(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let cap = max_bytes.saturating_sub(3);
    let mut end = cap.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text.get(..end).unwrap_or("").to_owned();
    strip_dangling_markdown_escape(&mut out);
    out.push_str("...");
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = text.chars().take(keep).collect();
    out.push_str("...");
    out
}

fn truncate_chars_markdown_safe(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = text.chars().take(keep).collect();
    strip_dangling_markdown_escape(&mut out);
    out.push_str("...");
    out
}

fn strip_dangling_markdown_escape(buf: &mut String) {
    let trailing_backslashes = buf.chars().rev().take_while(|&c| c == '\\').count();
    if trailing_backslashes % 2 == 1 {
        let _ = buf.pop();
    }
}

fn extract_error_message_from_body(body_text: &str) -> Option<String> {
    if body_text.is_empty() {
        return None;
    }
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body_text) {
        for key in ["description", "errmsg", "msg", "message", "error"] {
            if let Some(val) = parsed.get(key).and_then(serde_json::Value::as_str) {
                let clean = sanitize_platform_msg(val);
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
    }
    let first_line = body_text.lines().next().unwrap_or("").trim();
    if first_line.starts_with('<') || first_line.is_empty() {
        None
    } else {
        Some(sanitize_platform_msg(first_line))
    }
}

fn sanitize_platform_msg(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_chars(filtered.trim(), 140)
}
