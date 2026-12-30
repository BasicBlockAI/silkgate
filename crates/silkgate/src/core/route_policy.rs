//! Ordered `[[routes]]` protection rules, virtual-host domain matchers, and zero-backtracking URL path matcher.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use silkgate_proto::GateLevel;

use super::bots::{canonicalize_policy_path, path_targets_dynamic_script};
use super::cookie::canonicalize_cookie_domain;

/// Serde-friendly route protection tier (`"exempt" | "silent" | "checkbox"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteGateLevel {
    /// Zero-overhead passthrough without cookie or challenge checks.
    Exempt,
    /// Sub-15ms silent polymorphic WASM inspection.
    #[default]
    Silent,
    /// Closed Shadow-DOM one-click checkbox verification.
    Checkbox,
}

impl RouteGateLevel {
    /// Canonical TOML string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exempt => "exempt",
            Self::Silent => "silent",
            Self::Checkbox => "checkbox",
        }
    }
}

impl From<RouteGateLevel> for GateLevel {
    fn from(value: RouteGateLevel) -> Self {
        match value {
            RouteGateLevel::Exempt => Self::Exempt,
            RouteGateLevel::Silent => Self::Silent,
            RouteGateLevel::Checkbox => Self::Checkbox,
        }
    }
}

impl From<GateLevel> for RouteGateLevel {
    fn from(value: GateLevel) -> Self {
        match value {
            GateLevel::Exempt => Self::Exempt,
            GateLevel::Silent => Self::Silent,
            GateLevel::Checkbox => Self::Checkbox,
        }
    }
}

/// Ordered URL path (and optional virtual-host) protection rule (`[[routes]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRule {
    /// Optional domain filter (`"chat.example.com"` or `"*.example.com"`). Matches all domains when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// URL path pattern beginning with `/` (supports exact match, `/prefix/*`, or `/prefix*`).
    pub pattern: String,
    /// Gate level enforced when this rule is the first match.
    pub level: RouteGateLevel,
    /// Optional NAT-safe per-session (`session_id`) requests-per-minute quota on this route (`1..=100000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_rpm: Option<u32>,
    /// When `true`, requires a fresh WASM-sealed `X-Silkgate-Sig` dynamic anti-replay signature on every request.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_dynamic_sig: bool,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes field by reference"
)]
const fn is_false(flag: &bool) -> bool {
    !*flag
}

/// Matched route disposition produced by first-match-wins route evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRoutePolicy {
    /// Stable 16-bit index into `config.routes` (`u16::MAX` when falling back to implicit `Silent`).
    pub route_index: u16,
    /// Gate protection tier (`Exempt`, `Silent`, or `Checkbox`).
    pub level: GateLevel,
    /// `true` when matched only by a catch-all fallback (`/*`) rather than a specific operator path rule.
    pub is_catch_all: bool,
    /// Optional per-`session_id` minute request cap.
    pub session_rpm: Option<u32>,
    /// Whether `X-Silkgate-Sig` per-request dynamic API signing is enforced on this route.
    pub require_dynamic_sig: bool,
}

impl RouteRule {
    /// Constructs a host-agnostic baseline route rule with neither `session_rpm` nor `require_dynamic_sig` enabled.
    #[must_use]
    pub fn new(pattern: impl Into<String>, level: RouteGateLevel) -> Self {
        Self {
            host: None,
            pattern: pattern.into(),
            level,
            session_rpm: None,
            require_dynamic_sig: false,
        }
    }

    /// Scopes this route rule to a specific domain or wildcard (`"chat.example.com"` or `"*.example.com"`).
    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        let candidate = host.into();
        let trimmed = candidate.trim();
        self.host = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Evaluates whether `request_path` matches this route pattern (ignoring `self.host` when called directly),
    /// canonicalizing percent-escapes, `//`, `/../`, and Servlet `;matrix` parameters first.
    #[must_use]
    pub fn matches_path(&self, request_path: &str) -> bool {
        let canonical = canonicalize_policy_path(request_path);
        self.matches_canonical_path(&canonical)
    }

    /// Evaluates whether both `normalized_host` (when `self.host` is set) and `request_path` match this rule.
    #[must_use]
    pub fn matches_host_and_path(&self, normalized_host: Option<&str>, request_path: &str) -> bool {
        if !self.matches_normalized_host(normalized_host) {
            return false;
        }
        self.matches_path(request_path)
    }

    #[must_use]
    pub(crate) fn matches_normalized_host(&self, normalized_host: Option<&str>) -> bool {
        match self
            .host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            None => true,
            Some(host_pattern) => normalized_host
                .is_some_and(|candidate_host| host_pattern_matches(host_pattern, candidate_host)),
        }
    }

    #[must_use]
    pub(crate) fn matches_host_and_canonical_path(
        &self,
        normalized_host: Option<&str>,
        canonical_path: &str,
    ) -> bool {
        self.matches_normalized_host(normalized_host) && self.matches_canonical_path(canonical_path)
    }

    #[must_use]
    pub(crate) fn matches_canonical_path(&self, canonical_path: &str) -> bool {
        if self.pattern == "/*" {
            return canonical_path.starts_with('/');
        }
        if let Some(stem) = self.pattern.strip_suffix("/*") {
            let canonical_stem = if stem.is_empty() {
                Cow::Borrowed("/")
            } else {
                canonicalize_policy_path(stem)
            };
            let clean_stem = trim_non_root_trailing_slash(&canonical_stem);
            if clean_stem == "/" {
                return canonical_path.starts_with('/');
            }
            if canonical_path == clean_stem {
                return true;
            }
            return canonical_path.starts_with(clean_stem)
                && canonical_path.as_bytes().get(clean_stem.len()) == Some(&b'/');
        }
        if let Some(prefix) = self.pattern.strip_suffix('*') {
            if prefix.ends_with('/') {
                let dir_prefix = canonicalize_policy_path(prefix);
                return canonical_path.starts_with(&*dir_prefix);
            }
            let canonical_prefix = canonicalize_policy_path(prefix);
            return canonical_path.starts_with(&*canonical_prefix);
        }
        let canonical_pattern = canonicalize_policy_path(&self.pattern);
        let pattern_clean = trim_non_root_trailing_slash(&canonical_pattern);
        let request_clean = trim_non_root_trailing_slash(canonical_path);
        if request_clean == pattern_clean {
            return true;
        }
        // Apache/PHP/CGI/Servlet `PATH_INFO` executes `<script>` when requested as `<script>/<extra>`:
        path_targets_dynamic_script(pattern_clean)
            && request_clean.starts_with(pattern_clean)
            && request_clean.as_bytes().get(pattern_clean.len()) == Some(&b'/')
    }
}

fn has_multiple_colons(value: &str) -> bool {
    value
        .split_once(':')
        .is_some_and(|(_, remainder)| remainder.contains(':'))
}

/// Normalizes an incoming HTTP `Host` / `:authority` / `X-Forwarded-Host` value into a canonical
/// lowercase host without `:port` or trailing root dot (`0` heap allocations when already lowercase).
#[must_use]
pub fn normalize_request_host(raw_host: &str) -> Option<Cow<'_, str>> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    if trimmed.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || matches!(byte, b'@' | b'/' | b'\\' | b'?' | b'#')
    }) {
        return None;
    }

    if let Some(after_open) = trimmed.strip_prefix('[') {
        let (addr_part, rest) = after_open.split_once(']')?;
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
        }
        let ipv6 = addr_part.parse::<Ipv6Addr>().ok()?;
        return Some(Cow::Owned(ipv6.to_string()));
    }

    if has_multiple_colons(trimmed) {
        let ipv6 = trimmed.parse::<Ipv6Addr>().ok()?;
        return Some(Cow::Owned(ipv6.to_string()));
    }

    let host_without_port = match trimmed.split_once(':') {
        Some((host_part, port_str)) => {
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            host_part
        }
        None => trimmed,
    };

    let host_clean = host_without_port
        .strip_suffix('.')
        .unwrap_or(host_without_port);
    if host_clean.is_empty() || host_clean.len() > 253 || host_clean.ends_with('.') {
        return None;
    }

    if host_clean.parse::<Ipv4Addr>().is_ok() {
        return Some(Cow::Borrowed(host_clean));
    }

    if !is_valid_dns_hostname(host_clean) {
        return None;
    }
    if host_clean.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Some(Cow::Owned(host_clean.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(host_clean))
    }
}

/// Validates and canonicalizes a `[[sites]].host` or `[[routes]].host` pattern (`"blog.example.com"`,
/// `"*.example.com"`, `"localhost"`, or an IPv4/IPv6 literal without `:port`).
///
/// # Errors
///
/// Returns a static English diagnostic reason if `raw_pattern` includes a scheme, port, path, single-label
/// wildcard (`"*"`, `"*.com"`), or invalid DNS characters.
pub fn canonicalize_host_pattern(raw_pattern: &str) -> Result<String, &'static str> {
    let trimmed = raw_pattern.trim();
    if trimmed.is_empty() {
        return Err("host pattern must not be empty");
    }
    if trimmed.contains("://")
        || trimmed.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'@')
        })
    {
        return Err(
            "must be a domain or wildcard `*.example.com` without scheme, path, or userinfo",
        );
    }

    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(addr_part) = after_open.strip_suffix(']') else {
            return Err("IPv6 host pattern must not include a `:port` suffix");
        };
        let ipv6 = addr_part
            .parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 literal in host pattern")?;
        return Ok(ipv6.to_string());
    }

    if trimmed.contains(':') {
        if has_multiple_colons(trimmed) {
            let ipv6 = trimmed
                .parse::<Ipv6Addr>()
                .map_err(|_| "invalid IPv6 literal in host pattern")?;
            return Ok(ipv6.to_string());
        }
        return Err("host pattern must not include a `:port` suffix");
    }

    let without_trailing_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_trailing_dot.is_empty()
        || without_trailing_dot.len() > 253
        || without_trailing_dot.ends_with('.')
    {
        return Err("host pattern must be 1..=253 ASCII characters without trailing `..`");
    }

    let lower = without_trailing_dot.to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("*.") {
        if suffix.starts_with('.') || suffix.contains('*') {
            return Err("wildcard `*` is only supported as a leading `*.domain.tld` prefix");
        }
        let canonical_suffix = canonicalize_cookie_domain(suffix)?;
        return Ok(format!("*.{canonical_suffix}"));
    }
    if lower.contains('*') {
        return Err("wildcard `*` is only supported as a leading `*.domain.tld` prefix");
    }
    if let Ok(ipv4) = lower.parse::<Ipv4Addr>() {
        return Ok(ipv4.to_string());
    }
    if !is_valid_dns_hostname(&lower) {
        return Err("invalid DNS hostname in host pattern");
    }
    Ok(lower)
}

/// Evaluates whether a canonicalized request `normalized_host` matches `pattern` (exact host or
/// `*.domain.tld` subdomain wildcard matching any subdomain depth, never bare `domain.tld`).
#[must_use]
pub fn host_pattern_matches(pattern: &str, normalized_host: &str) -> bool {
    let trimmed = pattern.trim();
    let clean_pattern = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if clean_pattern.is_empty() || normalized_host.is_empty() {
        return false;
    }
    if let Some(suffix) = clean_pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        let Some(prefix_len) = normalized_host.len().checked_sub(suffix.len()) else {
            return false;
        };
        if prefix_len < 2 {
            return false;
        }
        return normalized_host.as_bytes().get(prefix_len - 1) == Some(&b'.')
            && normalized_host
                .get(prefix_len..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix));
    }
    let unbracketed = clean_pattern
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(clean_pattern);
    if normalized_host.eq_ignore_ascii_case(unbracketed) {
        return true;
    }
    if unbracketed.contains(':')
        && normalized_host.contains(':')
        && let (Ok(pat_ip6), Ok(req_ip6)) = (
            unbracketed.parse::<Ipv6Addr>(),
            normalized_host.parse::<Ipv6Addr>(),
        )
    {
        return pat_ip6 == req_ip6;
    }
    false
}

/// Evaluates RFC 6125 §6.4.3 X.509 certificate hostname matching where `*.domain.tld` covers
/// strictly single-label subdomains (`blog.domain.tld`, NOT `a.b.domain.tld` or `domain.tld`).
#[must_use]
pub fn host_pattern_matches_rfc6125_single_label(pattern: &str, normalized_host: &str) -> bool {
    let trimmed = pattern.trim();
    let clean_pattern = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if let Some(suffix) = clean_pattern.strip_prefix("*.") {
        if !host_pattern_matches(clean_pattern, normalized_host) {
            return false;
        }
        let Some(prefix_len) = normalized_host.len().checked_sub(suffix.len()) else {
            return false;
        };
        return normalized_host
            .get(..prefix_len.saturating_sub(1))
            .is_some_and(|label| !label.is_empty() && !label.contains('.'));
    }
    host_pattern_matches(clean_pattern, normalized_host)
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
        last_label = label;
    }
    last_label.bytes().any(|byte| byte.is_ascii_alphabetic())
}

fn trim_non_root_trailing_slash(path: &str) -> &str {
    if path.len() > 1 {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    }
}

pub(crate) fn default_routes() -> Vec<RouteRule> {
    vec![RouteRule::new("/*", RouteGateLevel::Silent)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_http_request_hosts_and_matches_exact_and_wildcard_patterns() {
        assert_eq!(
            normalize_request_host("Blog.Example.COM:8443").as_deref(),
            Some("blog.example.com")
        );
        assert_eq!(
            normalize_request_host("blog.example.com.").as_deref(),
            Some("blog.example.com")
        );
        assert_eq!(
            normalize_request_host("[2001:DB8::1]:443").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            normalize_request_host("127.0.0.1:8080").as_deref(),
            Some("127.0.0.1")
        );
        assert!(matches!(
            normalize_request_host("chat.example.com:8080"),
            Some(Cow::Borrowed("chat.example.com"))
        ));
        for bad in [
            "",
            "evil.com/path",
            "user@evil.com",
            "999.0.0.1",
            "example.com:0",
            "example.com:abc",
        ] {
            assert!(
                normalize_request_host(bad).is_none(),
                "expected invalid host for `{bad}`"
            );
        }

        assert_eq!(
            canonicalize_host_pattern("*.Example.COM."),
            Ok(String::from("*.example.com"))
        );
        assert_eq!(
            canonicalize_host_pattern("[2001:DB8::0:1]"),
            Ok(String::from("2001:db8::1"))
        );
        for bad_pattern in [
            "",
            "*",
            "*.com",
            "*.localhost",
            "sub.*.example.com",
            "https://blog.example.com",
            "blog.example.com:443",
            "blog.example.com/api",
        ] {
            assert!(
                canonicalize_host_pattern(bad_pattern).is_err(),
                "expected pattern validation failure for `{bad_pattern}`"
            );
        }

        assert!(host_pattern_matches("*.example.com", "blog.example.com"));
        assert!(host_pattern_matches("*.example.com", "a.b.example.com"));
        assert!(!host_pattern_matches("*.example.com", "example.com"));
        assert!(!host_pattern_matches("*.example.com", "badexample.com"));

        assert!(host_pattern_matches_rfc6125_single_label(
            "*.example.com",
            "blog.example.com"
        ));
        assert!(!host_pattern_matches_rfc6125_single_label(
            "*.example.com",
            "a.b.example.com"
        ));

        let chat_rule =
            RouteRule::new("/api/*", RouteGateLevel::Checkbox).with_host("chat.example.com");
        assert!(chat_rule.matches_host_and_path(Some("chat.example.com"), "/api/completions"));
        assert!(!chat_rule.matches_host_and_path(Some("blog.example.com"), "/api/completions"));
        assert!(!chat_rule.matches_host_and_path(None, "/api/completions"));
    }
}
