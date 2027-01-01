//! Pure domain types and localized message templates (`en` / `zh-CN`) for anomaly alerts.

use serde::{Deserialize, Serialize};

use super::alerts_format::detect_webhook_format_from_url;

const fn default_window_60() -> u32 {
    60
}

/// Operator-configured webhook dialect (`"auto"` detects from the webhook URL hostname/path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFormat {
    /// Automatically select the platform dialect from the webhook URL (`Generic` fallback).
    #[default]
    Auto,
    /// Structured `SilkGate` JSON v1 payload (`X-Silkgate-Timestamp` + `X-Silkgate-Signature`).
    Generic,
    /// Feishu / Lark custom group bot (`open.feishu.cn`, `open.larksuite.com`).
    #[serde(alias = "lark")]
    Feishu,
    /// `DingTalk` custom group robot (`oapi.dingtalk.com`, `api.dingtalk.com`).
    Dingtalk,
    /// `WeCom` / Enterprise `WeChat` group bot (`qyapi.weixin.qq.com`).
    #[serde(alias = "wework", alias = "qyweixin")]
    Wecom,
    /// Slack Incoming Webhook (`hooks.slack.com`).
    Slack,
    /// Discord channel webhook (`discord.com/api/webhooks/...`).
    Discord,
    /// Telegram Bot API `sendMessage` (`api.telegram.org/bot<TOKEN>/sendMessage?chat_id=...`).
    Telegram,
}

impl WebhookFormat {
    /// Canonical `snake_case` TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Generic => "generic",
            Self::Feishu => "feishu",
            Self::Dingtalk => "dingtalk",
            Self::Wecom => "wecom",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Telegram => "telegram",
        }
    }

    /// Resolves `Auto` against `raw_url` or returns the explicit format override.
    #[must_use]
    pub fn resolve(self, raw_url: &str) -> ResolvedWebhookFormat {
        match self {
            Self::Auto => detect_webhook_format_from_url(raw_url),
            Self::Generic => ResolvedWebhookFormat::Generic,
            Self::Feishu => ResolvedWebhookFormat::Feishu,
            Self::Dingtalk => ResolvedWebhookFormat::Dingtalk,
            Self::Wecom => ResolvedWebhookFormat::Wecom,
            Self::Slack => ResolvedWebhookFormat::Slack,
            Self::Discord => ResolvedWebhookFormat::Discord,
            Self::Telegram => ResolvedWebhookFormat::Telegram,
        }
    }
}

/// Concrete wire dialect used to serialize, sign, and validate an outbound webhook delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedWebhookFormat {
    /// Standard `SilkGate` JSON v1 webhook.
    Generic,
    /// Feishu / Lark custom bot v2 webhook.
    Feishu,
    /// `DingTalk` custom robot webhook.
    Dingtalk,
    /// `WeCom` custom robot markdown webhook.
    Wecom,
    /// Slack Incoming Webhook.
    Slack,
    /// Discord Webhook.
    Discord,
    /// Telegram Bot API `sendMessage`.
    Telegram,
}

impl ResolvedWebhookFormat {
    /// Canonical `snake_case` identifier reported in API responses and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Feishu => "feishu",
            Self::Dingtalk => "dingtalk",
            Self::Wecom => "wecom",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Telegram => "telegram",
        }
    }
}

/// Display language used for human-readable chat and email notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AlertLocale {
    /// English notification copy.
    #[default]
    #[serde(rename = "en")]
    En,
    /// Simplified Chinese notification copy.
    #[serde(rename = "zh-CN", alias = "zh-cn")]
    ZhCn,
}

/// High-signal gateway anomaly categories emitted by the cold-path alert monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    /// Trailing 1-minute upstream `5xx` or origin connection failure spike.
    Origin5xx,
    /// Trailing 1-minute enforced `HTTP 403` hard-block spike (excludes normal visitor challenges).
    Blocked403,
    /// Trailing 1-minute `HTTP 429` session rate-limit and `X-Silkgate-Sig` rejection spike.
    ApiAbuse,
    /// Legacy combined blocked + challenged traffic floor (`block_spike_per_min`).
    BlockSpike,
    /// Built-in ACME renewal failure or active TLS certificate approaching expiration.
    TlsCert,
    /// Trailing 1-minute failed Web Console login / invalid admin Bearer spike.
    AdminAuthFailed,
    /// Operator-defined per-domain / per-path custom alert rule (`[[alerts.rules]]`).
    CustomRule,
    /// Operator-initiated connectivity verification probe (`POST /api/alerts/test` or `/api/alerts/email/test`).
    Test,
}

impl AlertEventKind {
    /// Canonical `snake_case` event name serialized in JSON payloads and status views.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Origin5xx => "origin_5xx",
            Self::Blocked403 => "blocked_403",
            Self::ApiAbuse => "api_abuse",
            Self::BlockSpike => "block_spike",
            Self::TlsCert => "tls_cert",
            Self::AdminAuthFailed => "admin_auth_failed",
            Self::CustomRule => "custom_rule",
            Self::Test => "test",
        }
    }

    /// Returns `true` when this event is a manual test probe.
    #[must_use]
    pub const fn is_test_probe(self) -> bool {
        matches!(self, Self::Test)
    }
}

/// Incident lifecycle transition state (`firing` vs. `resolved`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertLifecycle {
    /// Anomaly threshold is currently breached.
    Firing,
    /// Previously notified anomaly has returned to healthy bounds.
    Resolved,
}

impl AlertLifecycle {
    /// Canonical `snake_case` status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firing => "firing",
            Self::Resolved => "resolved",
        }
    }
}

/// Structured numeric and attribution context attached to an [`AlertNotification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertMetricsPayload {
    /// Trailing 1-minute upstream `5xx` / connect errors observed.
    pub origin_5xx_per_min: u64,
    /// Trailing 1-minute blocked requests observed.
    pub blocked_per_min: u64,
    /// Trailing 1-minute `HTTP 429` + `X-Silkgate-Sig` API Shield rejections observed.
    #[serde(default)]
    pub api_abuse_per_min: u64,
    /// Trailing 1-minute `HTTP 429` per-session quota hits observed.
    #[serde(default)]
    pub rate_limit_429_per_min: u64,
    /// Trailing 1-minute `X-Silkgate-Sig` dynamic signature rejections observed.
    #[serde(default)]
    pub dynamic_sig_403_per_min: u64,
    /// Trailing 1-minute challenged requests observed.
    pub challenged_per_min: u64,
    /// Trailing 1-minute failed Web Console login / Bearer attempts observed.
    #[serde(default)]
    pub admin_auth_failed_per_min: u64,
    /// Trailing 1-minute allowed/forwarded requests observed.
    pub passed_per_min: u64,
    /// Evaluation window width in seconds (`60` for 1m, `300` for 5m custom rules).
    #[serde(default = "default_window_60")]
    pub window_secs: u32,
    /// Observed count for the active signal within `window_secs`.
    #[serde(default)]
    pub observed_count: u64,
    /// Configured threshold that triggered or governed this check.
    pub threshold: u64,
    /// Peak value recorded within `window_secs` while the incident remained active.
    pub peak_per_min: u64,
    /// Elapsed incident duration in seconds (populated on reminders and `resolved` notices).
    pub duration_secs: u64,
    /// Custom rule display name (`CustomRule` events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// Custom rule signal identifier (`CustomRule` events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal_name: Option<String>,
    /// Custom rule URL path pattern (`CustomRule` events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_filter: Option<String>,
    /// Remaining certificate validity in whole days (`TlsCert` expiry alerts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_days_left: Option<u64>,
    /// Dominant mitigated target (`host/path` or `/path`) during a traffic spike.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_target: Option<String>,
    /// Dominant mitigated source summary (`category · country ASxxxx`) during a traffic spike.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_source: Option<String>,
    /// Optional supplementary diagnostic message (e.g. ACME CA failure reason or probe channel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Default for AlertMetricsPayload {
    fn default() -> Self {
        Self {
            origin_5xx_per_min: 0,
            blocked_per_min: 0,
            api_abuse_per_min: 0,
            rate_limit_429_per_min: 0,
            dynamic_sig_403_per_min: 0,
            challenged_per_min: 0,
            admin_auth_failed_per_min: 0,
            passed_per_min: 0,
            window_secs: 60,
            observed_count: 0,
            threshold: 0,
            peak_per_min: 0,
            duration_secs: 0,
            rule_name: None,
            signal_name: None,
            path_filter: None,
            cert_days_left: None,
            top_target: None,
            top_source: None,
            detail: None,
        }
    }
}

/// Platform-agnostic anomaly notification ready to be encoded into any webhook dialect or MIME email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertNotification {
    /// Anomaly event type.
    pub event: AlertEventKind,
    /// `Firing` or `Resolved`.
    pub lifecycle: AlertLifecycle,
    /// Target language for human-readable chat/email rendering.
    pub locale: AlertLocale,
    /// Event Unix timestamp in seconds.
    pub timestamp_unix: u64,
    /// Specific virtual-host or certificate domain (`None` for gateway-wide global scope).
    pub site: Option<String>,
    /// Structured telemetry snapshot.
    pub metrics: AlertMetricsPayload,
}

pub use super::alerts_render::format_utc_timestamp;
