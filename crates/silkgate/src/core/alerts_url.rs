//! Pure webhook URL validation, platform auto-detection, IMDS IP blocking, RFC 3986 query
//! percent-encoding, and log-safe URL token redaction backed by [`url::Url`] (`0` network/OS imports).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use url::{Host, Url};

use super::alerts_types::{ResolvedWebhookFormat, WebhookFormat};

/// RFC 3986 §2.3 unreserved character complement (encodes everything except `A-Z a-z 0-9 - . _ ~`).
const RFC3986_NON_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(super) fn parse_http_url(raw_url: &str) -> Result<Url, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2_048 {
        return Err(String::from("webhook URL must be 1..=2048 characters"));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(String::from(
            "webhook URL must not contain whitespace or control characters",
        ));
    }
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        return Err(String::from(
            "webhook URL must start with `https://` (or `http://` for local/intranet receivers)",
        ));
    }
    let mut parsed = Url::parse(trimmed).map_err(|err| format!("invalid webhook URL: {err}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(String::from(
            "webhook URL must include a valid host without embedded userinfo",
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(String::from("webhook URL must include a valid host"));
    }
    if parsed.port() == Some(0) {
        return Err(String::from("webhook URL port must not be 0"));
    }
    parsed.set_fragment(None);
    Ok(parsed)
}

/// Returns `true` when `host` is a known public `SaaS` bot webhook provider that MUST use `https://`.
#[must_use]
pub fn is_official_public_bot_host(raw_host: &str) -> bool {
    let lower = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = lower.as_str();
    host == "open.feishu.cn"
        || host.ends_with(".feishu.cn")
        || host == "open.larksuite.com"
        || host.ends_with(".larksuite.com")
        || host == "oapi.dingtalk.com"
        || host == "api.dingtalk.com"
        || host.ends_with(".dingtalk.com")
        || host == "qyapi.weixin.qq.com"
        || host == "hooks.slack.com"
        || host == "hooks.slack-gov.com"
        || host == "discord.com"
        || host == "discordapp.com"
        || host.ends_with(".discord.com")
        || host == "api.telegram.org"
}

/// Detects the webhook dialect from a URL's hostname and path, defaulting cleanly to `Generic`.
#[must_use]
pub fn detect_webhook_format_from_url(raw_url: &str) -> ResolvedWebhookFormat {
    let Ok(parsed) = parse_http_url(raw_url) else {
        return ResolvedWebhookFormat::Generic;
    };
    let lower = parsed
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host = lower.as_str();
    if host == "open.feishu.cn"
        || host.ends_with(".feishu.cn")
        || host == "open.larksuite.com"
        || host.ends_with(".larksuite.com")
    {
        ResolvedWebhookFormat::Feishu
    } else if host == "oapi.dingtalk.com"
        || host == "api.dingtalk.com"
        || host.ends_with(".dingtalk.com")
    {
        ResolvedWebhookFormat::Dingtalk
    } else if host == "qyapi.weixin.qq.com" {
        ResolvedWebhookFormat::Wecom
    } else if host == "hooks.slack.com" || host == "hooks.slack-gov.com" {
        ResolvedWebhookFormat::Slack
    } else if (host == "discord.com" || host == "discordapp.com" || host.ends_with(".discord.com"))
        && parsed.path().starts_with("/api/webhooks/")
    {
        ResolvedWebhookFormat::Discord
    } else if host == "api.telegram.org" {
        ResolvedWebhookFormat::Telegram
    } else {
        ResolvedWebhookFormat::Generic
    }
}

/// Returns `true` when `ip` belongs to cloud metadata (`169.254.0.0/16`, `100.100.100.200`,
/// `fd00:ec2::254`), link-local (`fe80::/10`), unspecified (`0.0.0.0/8`, `::`), multicast, or broadcast ranges.
#[must_use]
pub fn is_forbidden_webhook_ip(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    };
    match canonical {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            addr <= u32::from(Ipv4Addr::new(0, 255, 255, 255))
                || v4.is_link_local()
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                || addr >= u32::from(Ipv4Addr::new(224, 0, 0, 0))
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

/// Validates webhook URL syntax, TLS requirements on official `SaaS` bot hosts, IMDS IP blocks, and
/// format-specific parameters (such as `?chat_id=` on Telegram Bot API URLs).
///
/// # Errors
///
/// Returns a human-readable validation message when the URL is malformed or missing required parameters.
pub fn validate_webhook_url_and_format(
    raw_url: &str,
    configured_format: WebhookFormat,
) -> Result<ResolvedWebhookFormat, String> {
    let parsed = parse_http_url(raw_url)?;
    let host_str = parsed.host_str().unwrap_or("");
    if host_str.eq_ignore_ascii_case("metadata.google.internal")
        || host_str.eq_ignore_ascii_case("metadata")
        || host_str.eq_ignore_ascii_case("instance-data")
    {
        return Err(String::from(
            "webhook URL cannot target cloud instance metadata hosts",
        ));
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) if is_forbidden_webhook_ip(IpAddr::V4(v4)) => {
            return Err(format!(
                "webhook URL cannot target link-local, cloud metadata, or reserved IP `{v4}`"
            ));
        }
        Some(Host::Ipv6(v6)) if is_forbidden_webhook_ip(IpAddr::V6(v6)) => {
            return Err(format!(
                "webhook URL cannot target link-local, cloud metadata, or reserved IP `{v6}`"
            ));
        }
        _ => {}
    }
    if is_official_public_bot_host(host_str) && parsed.scheme() != "https" {
        return Err(format!(
            "official bot webhook host `{host_str}` requires `https://`"
        ));
    }
    let resolved = configured_format.resolve(raw_url);
    if resolved == ResolvedWebhookFormat::Telegram {
        let _ = extract_telegram_target(&parsed)?;
    }
    Ok(resolved)
}

/// Masks path and query capability tokens (`scheme://authority/***`) for safe diagnostic logging.
#[must_use]
pub fn redact_webhook_url_for_display(raw_url: &str) -> String {
    match parse_http_url(raw_url) {
        Ok(parsed) => {
            let host = parsed.host_str().unwrap_or("unknown");
            match parsed.port() {
                Some(port) => format!("{}://{host}:{port}/***", parsed.scheme()),
                None => format!("{}://{host}/***", parsed.scheme()),
            }
        }
        Err(_) => String::from("[invalid-webhook-url]"),
    }
}

/// Canonicalizes a webhook URL (`scheme://lowercase_authority/path?query`) for exact target comparison.
#[must_use]
pub fn canonical_webhook_target(raw_url: &str) -> Option<String> {
    parse_http_url(raw_url).ok().map(Url::into)
}

pub(super) fn extract_telegram_target(parsed: &Url) -> Result<(String, Option<i64>), String> {
    if parsed.query().is_none() {
        return Err(String::from(
            "Telegram webhook URL must include `?chat_id=<CHAT_ID>`",
        ));
    }
    let mut chat_id: Option<String> = None;
    let mut thread_id: Option<i64> = None;
    for (key, value) in parsed.query_pairs() {
        if key == "chat_id" {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                chat_id = Some(trimmed.to_owned());
            }
        } else if key == "message_thread_id"
            && let Ok(parsed_tid) = value.trim().parse::<i64>()
        {
            thread_id = Some(parsed_tid);
        }
    }
    let Some(cid) = chat_id else {
        return Err(String::from(
            "Telegram webhook URL must include a non-empty `?chat_id=<CHAT_ID>` parameter",
        ));
    };
    Ok((cid, thread_id))
}

pub(super) fn percent_encode_query_value(input: &str) -> String {
    utf8_percent_encode(input, RFC3986_NON_UNRESERVED).to_string()
}
