//! Ordered `[[routes]]` protection rules and zero-backtracking URL path matcher.

use serde::{Deserialize, Serialize};
use silkgate_proto::GateLevel;

use super::bots::{canonicalize_policy_path, path_targets_dynamic_script};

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

/// Ordered URL path protection rule (`[[routes]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRule {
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
    /// `true` when matched only by the catch-all fallback (`/*`) rather than a specific operator path rule.
    pub is_catch_all: bool,
    /// Optional per-`session_id` minute request cap.
    pub session_rpm: Option<u32>,
    /// Whether `X-Silkgate-Sig` per-request dynamic API signing is enforced on this route.
    pub require_dynamic_sig: bool,
}

impl RouteRule {
    /// Constructs a baseline route rule with neither `session_rpm` nor `require_dynamic_sig` enabled.
    #[must_use]
    pub fn new(pattern: impl Into<String>, level: RouteGateLevel) -> Self {
        Self {
            pattern: pattern.into(),
            level,
            session_rpm: None,
            require_dynamic_sig: false,
        }
    }

    /// Evaluates whether `request_path` matches this route pattern without regex backtracking,
    /// canonicalizing percent-escapes, `//`, `/../`, and Servlet `;matrix` parameters first.
    #[must_use]
    pub fn matches_path(&self, request_path: &str) -> bool {
        let canonical = canonicalize_policy_path(request_path);
        self.matches_canonical_path(&canonical)
    }

    #[must_use]
    pub(crate) fn matches_canonical_path(&self, canonical_path: &str) -> bool {
        if self.pattern == "/*" {
            return canonical_path.starts_with('/');
        }
        if let Some(stem) = self.pattern.strip_suffix("/*") {
            let canonical_stem = if stem.is_empty() {
                std::borrow::Cow::Borrowed("/")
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
