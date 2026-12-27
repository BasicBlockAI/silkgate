//! Zero-flash HTML visitor challenge renderer, localized `<noscript>` escaping, and compliant `403` JSON builder.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{Response, StatusCode, header};
use serde::Serialize;
use silkgate_proto::vm::split_vm_program_words;

use super::challenge_i18n::{
    TEMPLATE_DEFAULT_NOSCRIPT, VisitorChallengeCopy, negotiate_visitor_locale,
};
use super::handlers::json_response;
use super::reverse_proxy::{ProxyBody, full_body};
use crate::config::{ChallengePageConfig, UiLocale};
use crate::core::challenge::IssuedChallenge;

/// Compiled `#![no_std]` browser WASM micro-probe (`<= 16 KB`).
pub const EMBEDDED_WASM_PROBE: &[u8] = include_bytes!("../../assets/silkgate_wasm.wasm");

/// Single-source-of-truth zero-flash HTML challenge template (`web/challenge/index.html`).
const CHALLENGE_HTML_TEMPLATE: &str = include_str!("../../../../web/challenge/index.html");

#[derive(Debug, Serialize)]
pub(crate) struct ChallengeBootJson<'a> {
    token: &'a str,
    level: u8,
    nonce_hex: String,
    mask_hex: String,
    map_hex: String,
    prog_lo_hex: String,
    prog_hi_hex: String,
    wasm_b64: String,
    return_to: String,
    copy: &'a VisitorChallengeCopy,
    #[serde(skip_serializing_if = "Option::is_none")]
    contact_email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legal_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legal_label: Option<&'a str>,
}

/// Request-scoped localization and compliance parameters for rendering a visitor challenge page.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChallengeRenderContext<'a> {
    pub(crate) return_to: &'a str,
    pub(crate) accept_language: Option<&'a str>,
    pub(crate) default_locale: UiLocale,
    pub(crate) page_config: &'a ChallengePageConfig,
}

pub(crate) fn build_challenge_boot_json<'a>(
    challenge: &'a IssuedChallenge,
    return_to: &str,
    copy: &'a VisitorChallengeCopy,
    page_config: &'a ChallengePageConfig,
) -> ChallengeBootJson<'a> {
    let map_u64 = u64::from_le_bytes(challenge.opcode_map);
    let (program_lo, program_hi) = split_vm_program_words(&challenge.program);

    ChallengeBootJson {
        token: &challenge.challenge_token,
        level: challenge.required_level as u8,
        nonce_hex: format!("{:016x}", challenge.nonce),
        mask_hex: format!("{:016x}", challenge.stream_mask_key),
        map_hex: format!("{map_u64:016x}"),
        prog_lo_hex: format!("{program_lo:016x}"),
        prog_hi_hex: format!("{program_hi:016x}"),
        wasm_b64: BASE64_STANDARD.encode(EMBEDDED_WASM_PROBE),
        return_to: return_to.to_owned(),
        copy,
        contact_email: page_config.normalized_contact_email(),
        legal_url: page_config.normalized_legal_url(),
        legal_label: page_config.normalized_legal_label(),
    }
}

/// Renders a `403 Forbidden` JSON response, attaching optional support/legal contacts when configured.
pub(crate) fn forbidden_response(
    error_code: &str,
    page_config: &ChallengePageConfig,
) -> Response<ProxyBody> {
    let contact = page_config.normalized_contact_email();
    let legal = page_config.normalized_legal_url();
    if contact.is_none() && legal.is_none() {
        return json_response(
            StatusCode::FORBIDDEN,
            &format!(r#"{{"error":"{error_code}"}}"#),
        );
    }
    let mut map = serde_json::Map::with_capacity(3);
    map.insert(
        String::from("error"),
        serde_json::Value::String(error_code.to_owned()),
    );
    if let Some(email) = contact {
        map.insert(
            String::from("contact_email"),
            serde_json::Value::String(email.to_owned()),
        );
    }
    if let Some(url) = legal {
        map.insert(
            String::from("legal_url"),
            serde_json::Value::String(url.to_owned()),
        );
    }
    let body = serde_json::Value::Object(map).to_string();
    json_response(StatusCode::FORBIDDEN, &body)
}

/// Renders the self-contained zero-flash HTML challenge response with localized `<noscript>` and inline bootstrap.
pub(crate) fn render_challenge_html_response(
    challenge: &IssuedChallenge,
    ctx: ChallengeRenderContext<'_>,
) -> Response<ProxyBody> {
    let (locale_code, copy) = negotiate_visitor_locale(ctx.accept_language, ctx.default_locale);
    let boot = build_challenge_boot_json(challenge, ctx.return_to, copy, ctx.page_config);
    let raw_json = serde_json::to_string(&boot).unwrap_or_else(|_| String::from("{}"));
    let json_text = escape_inline_script_json(&raw_json);
    let escaped_noscript = escape_html_text(&copy.noscript);
    let html = CHALLENGE_HTML_TEMPLATE
        .replacen(
            "<html lang=\"en\">",
            &format!("<html lang=\"{}\">", locale_code.as_tag()),
            1,
        )
        .replacen(TEMPLATE_DEFAULT_NOSCRIPT, &escaped_noscript, 1)
        .replace("/*__SILKGATE_BOOT__*/", &json_text);

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, private",
        )
        .header("x-robots-tag", "noindex, nofollow")
        .body(full_body(Bytes::from(html)))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

/// Extracts and sanitizes the `return_to` destination from `/__silkgate/challenge?...`, supporting
/// BOTH percent-encoded query values (`return_to=%2Fsearch%3Fq%3D1%26p%3D2`) AND raw unencoded
/// stock-Nginx `$request_uri` redirects (`return_to=/search?q=1&p=2`).
pub(crate) fn extract_challenge_return_to(
    query: Option<&str>,
    sanitize: impl FnOnce(&str) -> String,
) -> String {
    let Some(raw_query) = query else {
        return String::from("/");
    };

    let mut offset = 0_usize;
    while let Some(remaining) = raw_query.get(offset..) {
        if remaining.is_empty() {
            break;
        }
        let next_amp = remaining.find('&');
        let segment = next_amp.map_or(remaining, |pos| remaining.get(..pos).unwrap_or(remaining));
        let (param_key, param_value) = segment.split_once('=').unwrap_or((segment, ""));
        if param_key == "return_to" {
            // If `return_to` starts with a literal `/` (`?return_to=/path?q=c%2B%2B&p=2`), it was
            // interpolated as an already-encoded raw `$request_uri` rather than `encodeURIComponent`,
            // so keep its inner `%`-escapes intact and capture any trailing `&p=2` query parameters.
            if param_value.starts_with('/') {
                let raw_origin_uri = if param_value.contains('?') {
                    remaining.strip_prefix("return_to=").unwrap_or(param_value)
                } else {
                    param_value
                };
                return sanitize(raw_origin_uri);
            }
            let decoded = percent_decode_simple(param_value);
            return sanitize(&decoded);
        }
        match next_amp {
            Some(pos) => offset = offset.saturating_add(pos).saturating_add(1),
            None => break,
        }
    }

    String::from("/")
}

pub(crate) const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn escape_inline_script_json(raw_json: &str) -> String {
    let mut out = String::with_capacity(raw_json.len().saturating_add(16));
    for ch in raw_json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn escape_html_text(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'%'
            && let (Some(&hi_char), Some(&lo_char)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(hi), Some(lo)) = (hex_nibble(hi_char), hex_nibble(lo_char))
        {
            out.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        out.push(byte);
        idx += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| String::from("/"))
}
