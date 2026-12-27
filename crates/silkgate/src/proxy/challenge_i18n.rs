//! Server-side RFC 9110 `Accept-Language` negotiation for the 10-language Visitor Challenge Gate.
//!
//! Loads compile-time verified translations from `web/challenge/locales.json` so `.rs` files remain
//! 100% English while visitor challenge HTML avoids carrying multi-language bundle weight on the wire.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::config::UiLocale;

const EMBEDDED_VISITOR_LOCALES_JSON: &str = include_str!("../../../../web/challenge/locales.json");

/// Default English `<noscript>` text baked into `web/challenge/index.html` at build time.
pub(crate) const TEMPLATE_DEFAULT_NOSCRIPT: &str =
    "Please enable JavaScript and WebAssembly to verify your browser.";

/// Supported Top-10 global visitor locales for the challenge page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VisitorLocaleCode {
    /// English (`en`).
    En,
    /// Simplified Chinese (`zh-CN`).
    ZhCn,
    /// Traditional Chinese (`zh-TW`).
    ZhTw,
    /// Japanese (`ja`).
    Ja,
    /// Korean (`ko`).
    Ko,
    /// Spanish (`es`).
    Es,
    /// French (`fr`).
    Fr,
    /// German (`de`).
    De,
    /// Portuguese (`pt`).
    Pt,
    /// Russian (`ru`).
    Ru,
}

impl VisitorLocaleCode {
    /// Canonical BCP 47 `<html lang="...">` and JSON dictionary key.
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhCn => "zh-CN",
            Self::ZhTw => "zh-TW",
            Self::Ja => "ja",
            Self::Ko => "ko",
            Self::Es => "es",
            Self::Fr => "fr",
            Self::De => "de",
            Self::Pt => "pt",
            Self::Ru => "ru",
        }
    }
}

/// Wire copy injected into `boot.copy` inside `<script id="sg-boot" type="application/json">`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisitorChallengeCopy {
    /// Silent verification progress prompt.
    pub verifying: String,
    /// Level 2 interactive checkbox label.
    pub confirm: String,
    /// Card security footer text.
    pub footer: String,
    /// Failure / retry status text.
    pub failed: String,
    /// Default localized label for `challenge.legal_url` when `challenge.legal_label` is omitted.
    #[serde(rename = "legalDefault")]
    pub legal_default: String,
    /// Localized static `<noscript>` prompt rendered when JavaScript is disabled.
    #[serde(skip_serializing)]
    pub noscript: String,
}

static CATALOG: OnceLock<HashMap<String, VisitorChallengeCopy>> = OnceLock::new();

static FALLBACK_EN: OnceLock<VisitorChallengeCopy> = OnceLock::new();

fn locale_catalog() -> &'static HashMap<String, VisitorChallengeCopy> {
    CATALOG.get_or_init(|| serde_json::from_str(EMBEDDED_VISITOR_LOCALES_JSON).unwrap_or_default())
}

fn fallback_english_copy() -> &'static VisitorChallengeCopy {
    FALLBACK_EN.get_or_init(|| VisitorChallengeCopy {
        verifying: String::from("Verifying connection security..."),
        confirm: String::from("Verify you are human"),
        footer: String::from("Protected by SilkGate"),
        failed: String::from("Verification failed. Please reload."),
        legal_default: String::from("Legal"),
        noscript: String::from(TEMPLATE_DEFAULT_NOSCRIPT),
    })
}

/// Negotiates the best visitor challenge locale from RFC 9110 `Accept-Language` and `admin.default_locale`.
#[must_use]
pub fn negotiate_visitor_locale(
    accept_language: Option<&str>,
    default_locale: UiLocale,
) -> (VisitorLocaleCode, &'static VisitorChallengeCopy) {
    let code = parse_best_accept_language(accept_language).unwrap_or(match default_locale {
        UiLocale::ZhCn => VisitorLocaleCode::ZhCn,
        UiLocale::Auto | UiLocale::En => VisitorLocaleCode::En,
    });
    let copy = locale_catalog()
        .get(code.as_tag())
        .or_else(|| locale_catalog().get("en"))
        .unwrap_or_else(|| fallback_english_copy());
    (code, copy)
}

fn parse_best_accept_language(header_value: Option<&str>) -> Option<VisitorLocaleCode> {
    let raw = header_value?;
    let mut best: Option<(u16, VisitorLocaleCode)> = None;

    for item in raw.split(',').take(16) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split(';');
        let tag = parts.next().map_or("", str::trim);
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let mut quality_milli = 1_000_u16;
        for param in parts {
            if let Some(q_raw) = param
                .trim()
                .strip_prefix("q=")
                .or_else(|| param.trim().strip_prefix("Q="))
            {
                let Some(parsed_q) = parse_quality_milli(q_raw) else {
                    quality_milli = 0;
                    break;
                };
                quality_milli = parsed_q;
            }
        }
        if quality_milli == 0 {
            continue;
        }
        let Some(matched_code) = match_language_tag(tag) else {
            continue;
        };
        let beats_current = match best {
            None => true,
            Some((best_q, _)) => quality_milli > best_q,
        };
        if beats_current {
            best = Some((quality_milli, matched_code));
        }
    }

    best.map(|(_, code)| code)
}

fn parse_quality_milli(raw_q: &str) -> Option<u16> {
    let trimmed = raw_q.trim();
    if trimmed == "1" || trimmed == "1.0" || trimmed == "1.00" || trimmed == "1.000" {
        return Some(1_000);
    }
    if trimmed == "0" || trimmed == "0.0" || trimmed == "0.00" || trimmed == "0.000" {
        return Some(0);
    }
    let decimals = trimmed.strip_prefix("0.")?;
    if decimals.is_empty() || decimals.len() > 3 || !decimals.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: u16 = decimals.parse().ok()?;
    let scale = match decimals.len() {
        1 => 100,
        2 => 10,
        _ => 1,
    };
    Some(parsed.saturating_mul(scale))
}

fn match_language_tag(raw_tag: &str) -> Option<VisitorLocaleCode> {
    let lower = raw_tag.to_ascii_lowercase();
    let primary = lower.split('-').next().unwrap_or("");
    match primary {
        "en" => Some(VisitorLocaleCode::En),
        "zh" => {
            if lower.contains("tw")
                || lower.contains("hk")
                || lower.contains("mo")
                || lower.contains("hant")
            {
                Some(VisitorLocaleCode::ZhTw)
            } else {
                Some(VisitorLocaleCode::ZhCn)
            }
        }
        "ja" => Some(VisitorLocaleCode::Ja),
        "ko" => Some(VisitorLocaleCode::Ko),
        "es" => Some(VisitorLocaleCode::Es),
        "fr" => Some(VisitorLocaleCode::Fr),
        "de" => Some(VisitorLocaleCode::De),
        "pt" => Some(VisitorLocaleCode::Pt),
        "ru" => Some(VisitorLocaleCode::Ru),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_all_ten_locales_quality_weights_and_malformed_q_fallbacks() {
        let cases = [
            ("en-US,en;q=0.9", VisitorLocaleCode::En),
            ("zh-CN,zh;q=0.9", VisitorLocaleCode::ZhCn),
            ("zh-TW;q=0.9,en;q=0.8", VisitorLocaleCode::ZhTw),
            ("zh-HK", VisitorLocaleCode::ZhTw),
            ("zh-Hant-MO", VisitorLocaleCode::ZhTw),
            ("ja-JP,en;q=0.5", VisitorLocaleCode::Ja),
            ("ko-KR", VisitorLocaleCode::Ko),
            ("es-419,es;q=0.8", VisitorLocaleCode::Es),
            ("fr;q=0.4, de-DE;Q=0.85, en;q=0.7", VisitorLocaleCode::De),
            ("fr-CA;q=0.95,pt-BR;q=0.9", VisitorLocaleCode::Fr),
            ("pt-BR,pt;q=0.825", VisitorLocaleCode::Pt),
            ("ru-RU;q=1.000", VisitorLocaleCode::Ru),
        ];
        for (header_val, expected_code) in cases {
            let (resolved_code, copy) = negotiate_visitor_locale(Some(header_val), UiLocale::Auto);
            assert_eq!(resolved_code, expected_code, "header `{header_val}`");
            assert_ne!(copy.confirm, "");
            assert_ne!(copy.noscript, "");
        }

        // Malformed `q=abc`, out-of-range `q=1.5`, wildcard `*`, empty segment, and `q=0` exclusion:
        let (fallback_es, _) = negotiate_visitor_locale(
            Some(" , *;q=1.0, ja;q=0, de;q=0.000, fr;q=abc, ko;q=1.5, ru;q=0.1234, es;q=0.5"),
            UiLocale::En,
        );
        assert_eq!(fallback_es, VisitorLocaleCode::Es);

        // Unmatched languages fall back to configured `admin.default_locale`:
        let (default_zh, _) = negotiate_visitor_locale(Some("it-IT, nl;q=0.8"), UiLocale::ZhCn);
        assert_eq!(default_zh, VisitorLocaleCode::ZhCn);
        let (default_en, _) = negotiate_visitor_locale(None, UiLocale::Auto);
        assert_eq!(default_en, VisitorLocaleCode::En);
    }
}
