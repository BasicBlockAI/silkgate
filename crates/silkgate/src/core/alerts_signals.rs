//! Anomaly signal taxonomy, channel bitmasks, and compiled per-domain / per-path custom alert
//! rule matchers (`0` network or OS imports).

use serde::{Deserialize, Serialize};

pub use super::alerts_signal_ring::{
    AlertSignalCollector, AlertSignalEvent, AlertSignalsSnapshot, SignalAttribution, SignalRing30,
    SignalWindowCounts,
};
use super::route_policy::{RouteGateLevel, RouteRule};

/// Width of each fine-grained signal ring slot in seconds (`10 seconds`).
pub const SIGNAL_SLOT_SECS: u64 = 10;

/// Number of `10-second` slots retained (`30 * 10s = 300s` = `5 minutes`).
pub const SIGNAL_RING_SLOTS: usize = 30;

/// Maximum configured sites tracked concurrently in per-site signal rings.
pub const MAX_SIGNAL_SITES: usize = 32;

/// Maximum custom `[[alerts.rules]]` entries allowed per configuration.
pub const MAX_CUSTOM_ALERT_RULES: usize = 32;

/// Compact 2-bit delivery channel mask (`WEBHOOK = 0b01`, `EMAIL = 0b10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelMask(u8);

impl ChannelMask {
    /// Empty channel set (`0`).
    pub const NONE: Self = Self(0);
    /// Outbound HTTP webhook / chat bot channel (`0b01`).
    pub const WEBHOOK: Self = Self(0b01);
    /// Outbound SMTP email channel (`0b10`).
    pub const EMAIL: Self = Self(0b10);
    /// Both webhook and email channels (`0b11`).
    pub const ALL: Self = Self(0b11);

    /// Returns `true` when zero channels are selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when all bits in `other` are present in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0 && other.0 != 0
    }

    /// Bitwise union (`self | other`).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection (`self & other`).
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Bitwise set difference (`self & !other`).
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Per-rule notification channel routing selector (`"all" | "webhook" | "email"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannelTarget {
    /// Deliver to every active notification channel configured under `[alerts]`.
    #[default]
    All,
    /// Deliver only to the webhook / group bot channel.
    Webhook,
    /// Deliver only to the `[alerts.email]` SMTP channel.
    Email,
}

impl AlertChannelTarget {
    /// Canonical `snake_case` TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Webhook => "webhook",
            Self::Email => "email",
        }
    }

    /// Intersects this rule's desired channel target with the currently active gateway channels.
    #[must_use]
    pub const fn resolve_mask(self, active: ChannelMask) -> ChannelMask {
        match self {
            Self::All => active,
            Self::Webhook => active.intersection(ChannelMask::WEBHOOK),
            Self::Email => active.intersection(ChannelMask::EMAIL),
        }
    }
}

/// Selectable anomaly signal for custom `[[alerts.rules]]` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomAlertSignal {
    /// Upstream HTTP `5xx` or origin connection failures.
    Origin5xx,
    /// Enforced `HTTP 403` hard blocks (IP/country/crawler blocks, failed proofs, unverified API calls).
    Blocked403,
    /// Combined `HTTP 429` session rate-limit hits and `X-Silkgate-Sig` rejections.
    ApiAbuse,
    /// Enforced `HTTP 429` per-session route quota (`session_rpm`) hits only.
    RateLimit429,
    /// Enforced `X-Silkgate-Sig` dynamic signature / replay rejections only.
    DynamicSig403,
    /// Enforced browser verification challenges issued (`Silent` + `Checkbox`).
    ChallengeSpike,
}

impl CustomAlertSignal {
    /// Canonical `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Origin5xx => "origin_5xx",
            Self::Blocked403 => "blocked_403",
            Self::ApiAbuse => "api_abuse",
            Self::RateLimit429 => "rate_limit_429",
            Self::DynamicSig403 => "dynamic_sig_403",
            Self::ChallengeSpike => "challenge_spike",
        }
    }

    /// Localized human-readable signal description used in alert summaries.
    #[must_use]
    pub const fn label(self, zh: bool) -> &'static str {
        match (zh, self) {
            (true, Self::Origin5xx) => "源站 5xx 错误",
            (false, Self::Origin5xx) => "origin 5xx errors",
            (true, Self::Blocked403) => "403 硬拦截",
            (false, Self::Blocked403) => "HTTP 403 blocks",
            (true, Self::ApiAbuse) => "接口限流与验签拦截",
            (false, Self::ApiAbuse) => "API rate-limit & signature blocks",
            (true, Self::RateLimit429) => "429 会话限流",
            (false, Self::RateLimit429) => "HTTP 429 session rate limits",
            (true, Self::DynamicSig403) => "动态签名拒绝",
            (false, Self::DynamicSig403) => "dynamic signature rejections",
            (true, Self::ChallengeSpike) => "触发人机验证",
            (false, Self::ChallengeSpike) => "browser challenges issued",
        }
    }

    /// Returns `true` when an incoming atomic sample contributes to this custom rule's counter.
    #[must_use]
    pub const fn matches_sample(self, sample: AlertSignalSampleKind) -> bool {
        matches!(
            (self, sample),
            (Self::Origin5xx, AlertSignalSampleKind::Origin5xx)
                | (Self::Blocked403, AlertSignalSampleKind::Blocked403)
                | (
                    Self::ApiAbuse,
                    AlertSignalSampleKind::RateLimit429 | AlertSignalSampleKind::DynamicSig403
                )
                | (Self::RateLimit429, AlertSignalSampleKind::RateLimit429)
                | (Self::DynamicSig403, AlertSignalSampleKind::DynamicSig403)
                | (Self::ChallengeSpike, AlertSignalSampleKind::ChallengeIssued)
        )
    }
}

/// Atomic anomaly event classification recorded off normal `200 OK` pass paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertSignalSampleKind {
    /// Upstream `5xx` response or connection failure.
    Origin5xx,
    /// Enforced `HTTP 403` block (`deny_403` or `api_403_json`).
    Blocked403,
    /// Enforced `HTTP 429` per-session rate limit (`rate_limit_429`).
    RateLimit429,
    /// Enforced `X-Silkgate-Sig` dynamic signature rejection (`sig_403_json`).
    DynamicSig403,
    /// Enforced browser verification challenge issued (`challenge_silent` or `challenge_checkbox`).
    ChallengeIssued,
    /// Failed Web Console login or invalid admin Bearer attempt.
    AdminLoginFailed,
}

impl AlertSignalSampleKind {
    /// Number of distinct sample variants tracked in per-kind attribution arrays.
    pub(super) const COUNT: usize = 6;

    /// Zero-based fixed array slot index for this sample kind.
    #[must_use]
    pub(super) const fn slot_index(self) -> usize {
        match self {
            Self::Origin5xx => 0,
            Self::Blocked403 => 1,
            Self::RateLimit429 => 2,
            Self::DynamicSig403 => 3,
            Self::ChallengeIssued => 4,
            Self::AdminLoginFailed => 5,
        }
    }
}

/// Maps an [`super::metrics_types::InterceptEvent`] `action` code to an enforced [`AlertSignalSampleKind`],
/// ignoring all `observe_*` dry-run actions so onboarding traffic never pages operators.
#[must_use]
pub fn classify_intercept_action_for_alert(action: &str) -> Option<AlertSignalSampleKind> {
    match action {
        "deny_403" | "api_403_json" => Some(AlertSignalSampleKind::Blocked403),
        "rate_limit_429" => Some(AlertSignalSampleKind::RateLimit429),
        "sig_403_json" => Some(AlertSignalSampleKind::DynamicSig403),
        "challenge_silent" | "challenge_checkbox" => Some(AlertSignalSampleKind::ChallengeIssued),
        _ => None,
    }
}

/// Validated specification inputs used to construct a [`CompiledCustomAlertRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomAlertRuleSpec {
    /// Zero-based rule index within `[[alerts.rules]]`.
    pub index: usize,
    /// Operator-supplied display name.
    pub name: String,
    /// Monitored anomaly signal.
    pub signal: CustomAlertSignal,
    /// Optional domain filter (`"api.example.com"` or `"*.example.com"`).
    pub host: Option<String>,
    /// Optional URL path pattern (`"/api/sms/*"` or `"/api/chat"`).
    pub path: Option<String>,
    /// Sliding window width in seconds (`60` or `300`).
    pub window_secs: u32,
    /// Minimum event count within `window_secs` required to trigger (`>= 1`).
    pub threshold: u32,
    /// Per-rule duplicate-suppression cooldown in seconds (`60..=86400`).
    pub cooldown_secs: u32,
    /// Target notification channel(s).
    pub channels: AlertChannelTarget,
}

/// Compiled custom alert rule matcher stored inside `SilkGateConfig` and evaluated on cold ticks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledCustomAlertRule {
    /// Deterministic 64-bit FNV-1a identity key preserving counters across unrelated config edits.
    pub id_hash: u64,
    /// Stable incident scope string (`"rule:<hex_hash>"`).
    pub scope_key: String,
    /// Operator-supplied display name.
    pub name: String,
    /// Monitored anomaly signal.
    pub signal: CustomAlertSignal,
    /// Optional domain filter (`"api.example.com"` or `"*.example.com"`).
    pub host: Option<String>,
    /// Optional URL path pattern (`"/api/sms/*"` or `"/api/chat"`).
    pub path: Option<String>,
    /// Sliding window width in seconds (`60` or `300`).
    pub window_secs: u32,
    /// Minimum event count within `window_secs` required to trigger (`>= 1`).
    pub threshold: u32,
    /// Per-rule duplicate-suppression cooldown in seconds (`60..=86400`).
    pub cooldown_secs: u32,
    /// Target notification channel(s).
    pub channels: AlertChannelTarget,
    matcher: RouteRule,
}

impl CompiledCustomAlertRule {
    /// Compiles a validated [`CustomAlertRuleSpec`] into a fast host + path matcher.
    #[must_use]
    pub fn compile(spec: CustomAlertRuleSpec) -> Self {
        let pattern = spec
            .path
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or("/*")
            .to_owned();
        let mut matcher = RouteRule::new(pattern, RouteGateLevel::Silent);
        if let Some(host_pattern) = spec.host.as_deref().filter(|h| !h.is_empty()) {
            matcher = matcher.with_host(host_pattern);
        }
        let id_hash = compute_rule_id_hash(
            spec.index,
            &spec.name,
            spec.signal,
            spec.host.as_deref(),
            spec.path.as_deref(),
            spec.window_secs,
        );
        let scope_key = format!("rule:{id_hash:016x}");
        Self {
            id_hash,
            scope_key,
            name: spec.name,
            signal: spec.signal,
            host: spec.host,
            path: spec.path,
            window_secs: spec.window_secs,
            threshold: spec.threshold,
            cooldown_secs: spec.cooldown_secs,
            channels: spec.channels,
            matcher,
        }
    }

    /// Evaluates whether `(sample_kind, normalized_host, canonical_path)` matches this rule.
    #[must_use]
    pub fn matches_event(
        &self,
        sample_kind: AlertSignalSampleKind,
        normalized_host: Option<&str>,
        canonical_path: &str,
    ) -> bool {
        self.signal.matches_sample(sample_kind)
            && self
                .matcher
                .matches_host_and_canonical_path(normalized_host, canonical_path)
    }
}

fn compute_rule_id_hash(
    index: usize,
    name: &str,
    signal: CustomAlertSignal,
    host: Option<&str>,
    path: Option<&str>,
    window_secs: u32,
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for part in [
        name.as_bytes(),
        b"\0",
        signal.as_str().as_bytes(),
        b"\0",
        host.unwrap_or("*").as_bytes(),
        b"\0",
        path.unwrap_or("/*").as_bytes(),
        b"\0",
    ] {
        for &byte in part {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    for byte in window_secs.to_le_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    for byte in (index as u64).to_le_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}
