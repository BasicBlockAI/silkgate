//! Structured [`AuditLogRow`] schema, query parameter parsing, site-aware drill-down resolution,
//! and case-insensitive substring matching for the Web Admin log explorer.

use serde::{Deserialize, Serialize};

use crate::config::SilkGateConfig;
use crate::core::route_policy::{host_pattern_matches, normalize_request_host};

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
    pub site: String,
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
    site: String,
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
        let mut site = String::new();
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
                    "site" => site = val.trim().to_ascii_lowercase(),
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
            site,
            action,
            status,
            search_lower,
            limit: limit.clamp(1, max_limit),
            export_format,
        }
    }

    pub(super) fn matches(&self, row: &AuditLogRow, config: Option<&SilkGateConfig>) -> bool {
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
        if !self.site.is_empty() && !matches_site_selection(&self.site, row, config) {
            return false;
        }
        if !self.host.is_empty() && !matches_literal_or_wildcard_host(&self.host, &row.host) {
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

fn matches_literal_or_wildcard_host(pattern_lower: &str, row_host: &str) -> bool {
    if pattern_lower.starts_with("*.") {
        host_pattern_matches(pattern_lower, &row_host.to_ascii_lowercase())
    } else {
        row_host.eq_ignore_ascii_case(pattern_lower)
    }
}

fn matches_site_selection(
    target_site_lower: &str,
    row: &AuditLogRow,
    config: Option<&SilkGateConfig>,
) -> bool {
    if !row.site.is_empty() {
        return row.site.eq_ignore_ascii_case(target_site_lower);
    }
    if let Some(cfg) = config
        && cfg.has_multi_domain_policy()
    {
        let normalized = normalize_request_host(&row.host);
        if let Some(resolved) = cfg.resolve_site_trend_key(normalized.as_deref()) {
            return resolved.eq_ignore_ascii_case(target_site_lower);
        }
        return false;
    }
    matches_literal_or_wildcard_host(target_site_lower, &row.host)
}

fn row_contains_search(row: &AuditLogRow, needle_lower: &str) -> bool {
    let fields: [&str; 16] = [
        &row.ip,
        &row.host,
        &row.site,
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
