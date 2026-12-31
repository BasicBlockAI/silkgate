//! Pure webhook URL parsing, platform auto-detection, IMDS IP blocking, query percent-encoding,
//! and log-safe URL token redaction (`0` network or OS imports).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::alerts_types::{ResolvedWebhookFormat, WebhookFormat};

#[derive(Debug, Clone, Copy)]
pub(super) struct ParsedHttpUrl<'a> {
    pub(super) scheme: &'a str,
    pub(super) authority: &'a str,
    pub(super) host: &'a str,
    pub(super) path: &'a str,
    pub(super) query: Option<&'a str>,
}

pub(super) fn parse_http_url(raw_url: &str) -> Result<ParsedHttpUrl<'_>, String> {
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
    let (scheme, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
        ("https", after)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        ("http", after)
    } else {
        return Err(String::from(
            "webhook URL must start with `https://` (or `http://` for local/intranet receivers)",
        ));
    };

    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (authority_and_path, query) = match without_frag.split_once('?') {
        Some((ap, q)) => (ap, Some(q)),
        None => (without_frag, None),
    };
    let (authority, path) = match authority_and_path.find('/') {
        Some(idx) => (
            authority_and_path.get(..idx).unwrap_or(""),
            authority_and_path.get(idx..).unwrap_or("/"),
        ),
        None => (authority_and_path, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(String::from(
            "webhook URL must include a valid host without embedded userinfo",
        ));
    }
    let host = extract_host_from_authority(authority)?;
    Ok(ParsedHttpUrl {
        scheme,
        authority,
        host,
        path,
        query,
    })
}

fn extract_host_from_authority(authority: &str) -> Result<&str, String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_host, tail)) = after_open.split_once(']') else {
            return Err(String::from("malformed IPv6 bracketed host in webhook URL"));
        };
        if v6_host.is_empty() {
            return Err(String::from("empty IPv6 host in webhook URL"));
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                return Err(String::from(
                    "malformed port after IPv6 host in webhook URL",
                ));
            };
            validate_port_str(port_str)?;
        }
        return Ok(v6_host);
    }
    match authority.rsplit_once(':') {
        Some((host_part, port_part)) => {
            if host_part.is_empty() || host_part.contains(':') {
                return Err(String::from("malformed host or unbracketed IPv6 literal"));
            }
            validate_port_str(port_part)?;
            Ok(host_part)
        }
        None => Ok(authority),
    }
}

fn validate_port_str(port_str: &str) -> Result<(), String> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| String::from("webhook URL port must be between 1 and 65535"))?;
    if port == 0 {
        return Err(String::from("webhook URL port must not be 0"));
    }
    Ok(())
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
    let lower = parsed.host.trim_end_matches('.').to_ascii_lowercase();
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
        && parsed.path.starts_with("/api/webhooks/")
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
    if parsed.host.eq_ignore_ascii_case("metadata.google.internal")
        || parsed.host.eq_ignore_ascii_case("metadata")
        || parsed.host.eq_ignore_ascii_case("instance-data")
    {
        return Err(String::from(
            "webhook URL cannot target cloud instance metadata hosts",
        ));
    }
    if let Ok(ip) = IpAddr::from_str(parsed.host)
        && is_forbidden_webhook_ip(ip)
    {
        return Err(format!(
            "webhook URL cannot target link-local, cloud metadata, or reserved IP `{ip}`"
        ));
    }
    if is_official_public_bot_host(parsed.host) && parsed.scheme != "https" {
        return Err(format!(
            "official bot webhook host `{}` requires `https://`",
            parsed.host
        ));
    }
    let resolved = configured_format.resolve(raw_url);
    if resolved == ResolvedWebhookFormat::Telegram {
        let _ = extract_telegram_target(parsed.query)?;
    }
    Ok(resolved)
}

/// Masks path and query capability tokens (`scheme://authority/***`) for safe diagnostic logging.
#[must_use]
pub fn redact_webhook_url_for_display(raw_url: &str) -> String {
    match parse_http_url(raw_url) {
        Ok(parsed) => format!("{}://{}/***", parsed.scheme, parsed.authority),
        Err(_) => String::from("[invalid-webhook-url]"),
    }
}

/// Canonicalizes a webhook URL (`scheme://lowercase_authority/path?query`) for exact target comparison.
#[must_use]
pub fn canonical_webhook_target(raw_url: &str) -> Option<String> {
    let parsed = parse_http_url(raw_url).ok()?;
    let lower_authority = parsed.authority.to_ascii_lowercase();
    Some(match parsed.query {
        Some(q) if !q.is_empty() => {
            format!("{}://{lower_authority}{}?{q}", parsed.scheme, parsed.path)
        }
        _ => format!("{}://{lower_authority}{}", parsed.scheme, parsed.path),
    })
}

pub(super) fn extract_telegram_target(
    query: Option<&str>,
) -> Result<(String, Option<i64>), String> {
    let Some(raw_q) = query else {
        return Err(String::from(
            "Telegram webhook URL must include `?chat_id=<CHAT_ID>`",
        ));
    };
    let mut chat_id: Option<String> = None;
    let mut thread_id: Option<i64> = None;
    for pair in raw_q.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == "chat_id" {
            let decoded = percent_decode_simple(v);
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                chat_id = Some(trimmed.to_owned());
            }
        } else if k == "message_thread_id"
            && let Ok(parsed_tid) = v.trim().parse::<i64>()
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
    const HEX_UPPER: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
    ];
    let mut out = String::with_capacity(input.len() + 12);
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(
                HEX_UPPER
                    .get(usize::from(byte >> 4))
                    .copied()
                    .unwrap_or('0'),
            );
            out.push(
                HEX_UPPER
                    .get(usize::from(byte & 0x0F))
                    .copied()
                    .unwrap_or('0'),
            );
        }
    }
    out
}

fn percent_decode_simple(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let ch = bytes.get(idx).copied().unwrap_or(0);
        if ch == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(h), Some(l)) = (hex_val(hi), hex_val(lo))
        {
            out.push((h << 4) | l);
            idx += 3;
        } else if ch == b'+' {
            out.push(b' ');
            idx += 1;
        } else {
            out.push(ch);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
