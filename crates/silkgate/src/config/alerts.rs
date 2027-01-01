//! Cold-path anomaly alerting configuration (`[alerts]`, `[alerts.email]`, `[[alerts.rules]]`),
//! secret zeroization, compiled custom rule matchers, and hot-reload patch schema.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::alerts_email::{EmailAlertConfig, EmailAlertPolicyPatch};
pub use super::alerts_rules::CustomAlertRuleConfig;
use super::raw_toml::REDACTED_TOML_SECRET;
use super::schema::{ConfigError, UiLocale};
use crate::core::alerts::AlertThresholds;
use crate::core::alerts_format::{
    AlertLocale, ResolvedWebhookFormat, WebhookFormat, redact_webhook_url_for_display,
    validate_webhook_url_and_format,
};
use crate::core::alerts_signals::{ChannelMask, CompiledCustomAlertRule, MAX_CUSTOM_ALERT_RULES};
use crate::core::route_policy::canonicalize_host_pattern;

/// Default anti-spam duplicate suppression interval (`900 seconds` = 15 minutes).
pub const DEFAULT_ALERT_COOLDOWN_SECS: u32 = 900;

/// Minimum allowed alert cooldown interval (`60 seconds`).
pub const MIN_ALERT_COOLDOWN_SECS: u32 = 60;

/// Maximum allowed alert cooldown interval (`86,400 seconds` = 24 hours).
pub const MAX_ALERT_COOLDOWN_SECS: u32 = 86_400;

/// Default trailing 1-minute upstream `5xx` / connect error threshold (`10` errors/min; `0` disables).
pub const DEFAULT_ORIGIN_5XX_ALERT_PER_MIN: u32 = 10;

/// Maximum configurable `origin_5xx_per_min` threshold (`100,000`).
pub const MAX_ORIGIN_5XX_ALERT_PER_MIN: u32 = 100_000;

/// Default trailing 1-minute enforced `HTTP 403` hard-block threshold (`60` blocks/min; `0` disables).
pub const DEFAULT_BLOCKED_403_ALERT_PER_MIN: u32 = 60;

/// Default trailing 1-minute `HTTP 429` + `X-Silkgate-Sig` API Shield rejection threshold (`30` req/min; `0` disables).
pub const DEFAULT_API_ABUSE_ALERT_PER_MIN: u32 = 30;

/// Default trailing 1-minute failed Web Console login / Bearer threshold (`5` attempts/min; `0` disables).
pub const DEFAULT_ADMIN_LOGIN_FAILED_ALERT_PER_MIN: u32 = 5;

/// Maximum configurable `admin_login_failed_per_min` threshold (`10,000`).
pub const MAX_ADMIN_LOGIN_FAILED_ALERT_PER_MIN: u32 = 10_000;

/// Maximum configurable traffic-rate alert threshold (`1,000,000`).
pub const MAX_BLOCK_SPIKE_ALERT_PER_MIN: u32 = 1_000_000;

/// Default certificate expiry warning horizon in days (`14` days; `0` disables expiry warnings).
pub const DEFAULT_CERT_EXPIRY_ALERT_DAYS: u32 = 14;

/// Maximum configurable `cert_expiry_days` warning horizon (`60` days).
pub const MAX_CERT_EXPIRY_ALERT_DAYS: u32 = 60;

/// Maximum length in ASCII characters for `[alerts].secret`.
pub const MAX_ALERT_SECRET_LEN: usize = 256;

const fn default_cooldown_secs() -> u32 {
    DEFAULT_ALERT_COOLDOWN_SECS
}
const fn default_origin_5xx_per_min() -> u32 {
    DEFAULT_ORIGIN_5XX_ALERT_PER_MIN
}
const fn default_blocked_403_per_min() -> u32 {
    DEFAULT_BLOCKED_403_ALERT_PER_MIN
}
const fn default_api_abuse_per_min() -> u32 {
    DEFAULT_API_ABUSE_ALERT_PER_MIN
}
const fn default_admin_login_failed_per_min() -> u32 {
    DEFAULT_ADMIN_LOGIN_FAILED_ALERT_PER_MIN
}
const fn default_cert_expiry_days() -> u32 {
    DEFAULT_CERT_EXPIRY_ALERT_DAYS
}
const fn default_true() -> bool {
    true
}

/// Lightweight cold-path anomaly webhook & SMTP email notification settings (`[alerts]`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    /// Master switch enabling background anomaly evaluation and outbound notifications (`false` by default).
    #[serde(default)]
    pub enabled: bool,
    /// Enables the outbound webhook channel whenever `webhook_url` is configured (`true` by default).
    #[serde(default = "default_true")]
    pub webhook_enabled: bool,
    /// Destination webhook URL (`Feishu`, `DingTalk`, `WeCom`, `Slack`, `Discord`, `Telegram`, or custom JSON receiver).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    /// Optional platform signing secret (`Feishu` / `DingTalk` bot secret or `X-Silkgate-Signature` HMAC key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Payload dialect (`"auto"` detects from `webhook_url`, falling back to `"generic"` JSON).
    #[serde(default)]
    pub format: WebhookFormat,
    /// Notification language (`"auto"` follows `admin.default_locale` or platform region; `"en"` / `"zh-CN"`).
    #[serde(default)]
    pub locale: UiLocale,
    /// Minimum seconds between duplicate `firing` notifications for the same `(event, scope)` (`60..=86400`, default `900`).
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u32,
    /// Trailing 1-minute upstream `5xx` / connect error threshold (`0..=100000`, default `10`; `0` disables).
    #[serde(default = "default_origin_5xx_per_min")]
    pub origin_5xx_per_min: u32,
    /// Trailing 1-minute enforced `HTTP 403` hard-block threshold (`0..=1000000`, default `60`; `0` disables).
    #[serde(default = "default_blocked_403_per_min")]
    pub blocked_403_per_min: u32,
    /// Trailing 1-minute `HTTP 429` + `X-Silkgate-Sig` API Shield rejection threshold (`0..=1000000`, default `30`; `0` disables).
    #[serde(default = "default_api_abuse_per_min")]
    pub api_abuse_per_min: u32,
    /// Trailing 1-minute failed Web Console login / Bearer threshold (`0..=10000`, default `5`; `0` disables).
    #[serde(default = "default_admin_login_failed_per_min")]
    pub admin_login_failed_per_min: u32,
    /// Optional legacy combined blocked + challenged traffic floor (`0..=1000000`, default `0`; `> 0` enables).
    #[serde(default)]
    pub block_spike_per_min: u32,
    /// Remaining TLS certificate validity warning threshold in days (`0..=60`, default `14`; `0` disables).
    #[serde(default = "default_cert_expiry_days")]
    pub cert_expiry_days: u32,
    /// Send a `[Resolved]` notification once an active anomaly clears (`true` by default).
    #[serde(default = "default_true")]
    pub notify_resolved: bool,
    /// Optional native SMTP email notification channel (`[alerts.email]`).
    #[serde(default)]
    pub email: EmailAlertConfig,
    /// Optional per-domain / per-path custom anomaly rules (`[[alerts.rules]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<CustomAlertRuleConfig>,
    /// Pre-compiled active custom alert rules rebuilt on startup and hot-reload.
    #[serde(skip)]
    pub compiled_rules: Vec<CompiledCustomAlertRule>,
}

impl PartialEq for AlertsConfig {
    fn eq(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.webhook_enabled == other.webhook_enabled
            && self.webhook_url == other.webhook_url
            && self.secret == other.secret
            && self.format == other.format
            && self.locale == other.locale
            && self.cooldown_secs == other.cooldown_secs
            && self.origin_5xx_per_min == other.origin_5xx_per_min
            && self.blocked_403_per_min == other.blocked_403_per_min
            && self.api_abuse_per_min == other.api_abuse_per_min
            && self.admin_login_failed_per_min == other.admin_login_failed_per_min
            && self.block_spike_per_min == other.block_spike_per_min
            && self.cert_expiry_days == other.cert_expiry_days
            && self.notify_resolved == other.notify_resolved
            && self.email == other.email
            && self.rules == other.rules
    }
}

impl Eq for AlertsConfig {}

impl Drop for AlertsConfig {
    fn drop(&mut self) {
        if let Some(url) = &mut self.webhook_url {
            url.zeroize();
        }
        if let Some(sec) = &mut self.secret {
            sec.zeroize();
        }
    }
}

impl fmt::Debug for AlertsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_url = self
            .webhook_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(redact_webhook_url_for_display);
        f.debug_struct("AlertsConfig")
            .field("enabled", &self.enabled)
            .field("webhook_enabled", &self.webhook_enabled)
            .field("webhook_url", &masked_url)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("format", &self.format)
            .field("locale", &self.locale)
            .field("cooldown_secs", &self.cooldown_secs)
            .field("origin_5xx_per_min", &self.origin_5xx_per_min)
            .field("blocked_403_per_min", &self.blocked_403_per_min)
            .field("api_abuse_per_min", &self.api_abuse_per_min)
            .field(
                "admin_login_failed_per_min",
                &self.admin_login_failed_per_min,
            )
            .field("block_spike_per_min", &self.block_spike_per_min)
            .field("cert_expiry_days", &self.cert_expiry_days)
            .field("notify_resolved", &self.notify_resolved)
            .field("email", &self.email)
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_enabled: true,
            webhook_url: None,
            secret: None,
            format: WebhookFormat::Auto,
            locale: UiLocale::Auto,
            cooldown_secs: DEFAULT_ALERT_COOLDOWN_SECS,
            origin_5xx_per_min: DEFAULT_ORIGIN_5XX_ALERT_PER_MIN,
            blocked_403_per_min: DEFAULT_BLOCKED_403_ALERT_PER_MIN,
            api_abuse_per_min: DEFAULT_API_ABUSE_ALERT_PER_MIN,
            admin_login_failed_per_min: DEFAULT_ADMIN_LOGIN_FAILED_ALERT_PER_MIN,
            block_spike_per_min: 0,
            cert_expiry_days: DEFAULT_CERT_EXPIRY_ALERT_DAYS,
            notify_resolved: true,
            email: EmailAlertConfig::default(),
            rules: Vec::new(),
            compiled_rules: Vec::new(),
        }
    }
}

impl AlertsConfig {
    /// Returns the trimmed `webhook_url` when configured and non-empty.
    #[must_use]
    pub fn normalized_webhook_url(&self) -> Option<&str> {
        self.webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
    }

    /// Returns `true` when an HMAC signing secret is configured.
    #[must_use]
    pub fn has_secret(&self) -> bool {
        self.effective_secret().is_some()
    }

    /// Resolves the effective signing secret inside a zeroizing guard.
    #[must_use]
    pub fn effective_secret(&self) -> Option<Zeroizing<String>> {
        if let Ok(env_secret) = std::env::var("SILKGATE_ALERT_SECRET") {
            let guarded = Zeroizing::new(env_secret);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(trimmed.to_owned()));
            }
        }
        self.secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_owned()))
    }

    /// Bitmask of currently enabled and configured delivery channels (`WEBHOOK` and/or `EMAIL`).
    #[must_use]
    pub fn active_channel_mask(&self) -> ChannelMask {
        let mut mask = ChannelMask::NONE;
        if self.webhook_enabled && self.normalized_webhook_url().is_some() {
            mask = mask.union(ChannelMask::WEBHOOK);
        }
        if self.email.enabled {
            mask = mask.union(ChannelMask::EMAIL);
        }
        mask
    }

    /// Resolves the concrete [`ResolvedWebhookFormat`] for the configured URL and format setting.
    #[must_use]
    pub fn resolved_format(&self) -> ResolvedWebhookFormat {
        self.format
            .resolve(self.normalized_webhook_url().unwrap_or(""))
    }

    /// Resolves the notification display locale.
    #[must_use]
    pub fn effective_alert_locale(&self, admin_default_locale: UiLocale) -> AlertLocale {
        let resolved_fmt = if self.normalized_webhook_url().is_some() {
            self.resolved_format()
        } else {
            ResolvedWebhookFormat::Generic
        };
        resolve_effective_alert_locale(self.locale, admin_default_locale, resolved_fmt)
    }

    /// Projects active thresholds into a pure [`AlertThresholds`] value for [`crate::core::alerts::AlertEvaluator`].
    #[must_use]
    pub fn to_thresholds(&self, admin_default_locale: UiLocale) -> AlertThresholds {
        AlertThresholds {
            locale: self.effective_alert_locale(admin_default_locale),
            active_channels: self.active_channel_mask(),
            cooldown_secs: self.cooldown_secs,
            origin_5xx_per_min: self.origin_5xx_per_min,
            blocked_403_per_min: self.blocked_403_per_min,
            api_abuse_per_min: self.api_abuse_per_min,
            admin_login_failed_per_min: self.admin_login_failed_per_min,
            block_spike_per_min: self.block_spike_per_min,
            cert_expiry_days: self.cert_expiry_days,
            notify_resolved: self.notify_resolved,
        }
    }

    /// Applies optional 12-factor alert environment variable overrides (`SILKGATE_ALERTS_ENABLED`,
    /// `SILKGATE_ALERT_WEBHOOK_URL`, `SILKGATE_ALERT_SECRET`, `SILKGATE_ALERT_SMTP_*`, `SILKGATE_ALERT_EMAIL_TO`).
    pub fn apply_env_overrides(&mut self) {
        if let Ok(alerts_enabled_override) = std::env::var("SILKGATE_ALERTS_ENABLED") {
            let normalized = alerts_enabled_override.trim();
            if normalized.eq_ignore_ascii_case("true") || normalized == "1" {
                self.enabled = true;
            } else if normalized.eq_ignore_ascii_case("false") || normalized == "0" {
                self.enabled = false;
            }
        }
        if let Ok(alert_url_override) = std::env::var("SILKGATE_ALERT_WEBHOOK_URL") {
            let guarded = Zeroizing::new(alert_url_override);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                self.webhook_url = Some(trimmed.to_owned());
            }
        }
        if let Ok(alert_secret_override) = std::env::var("SILKGATE_ALERT_SECRET") {
            let guarded = Zeroizing::new(alert_secret_override);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                self.secret = Some(trimmed.to_owned());
            }
        }
        if let Ok(smtp_host_override) = std::env::var("SILKGATE_ALERT_SMTP_HOST") {
            let trimmed = smtp_host_override.trim();
            if !trimmed.is_empty() {
                self.email.smtp_host = Some(trimmed.to_owned());
            }
        }
        if let Ok(smtp_user_override) = std::env::var("SILKGATE_ALERT_SMTP_USER") {
            let trimmed = smtp_user_override.trim();
            if !trimmed.is_empty() {
                self.email.username = Some(trimmed.to_owned());
            }
        }
        if let Ok(smtp_pw_override) = std::env::var("SILKGATE_ALERT_SMTP_PASSWORD") {
            let guarded = Zeroizing::new(smtp_pw_override);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                self.email.password = Some(trimmed.to_owned());
            }
        }
        if let Ok(email_to_override) = std::env::var("SILKGATE_ALERT_EMAIL_TO") {
            let parsed: Vec<String> = email_to_override
                .split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if !parsed.is_empty() {
                self.email.to = parsed;
                if self.email.smtp_host.is_some() {
                    self.email.enabled = true;
                }
            }
        }
    }

    /// Rebuilds pre-compiled custom alert rules (`0` hot-path parsing).
    pub fn rebuild_compiled_rules(&mut self) {
        let mut out = Vec::with_capacity(self.rules.len());
        for (idx, rule) in self.rules.iter_mut().enumerate() {
            let clean_host = rule
                .host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(|h| canonicalize_host_pattern(h).unwrap_or_else(|_| h.to_owned()));
            rule.host.clone_from(&clean_host);
            let clean_path = rule
                .path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned);
            rule.path.clone_from(&clean_path);
            if !rule.enabled {
                continue;
            }
            out.push(CompiledCustomAlertRule::compile(
                crate::core::alerts_signals::CustomAlertRuleSpec {
                    index: idx,
                    name: rule.name.trim().to_owned(),
                    signal: rule.signal,
                    host: clean_host,
                    path: clean_path,
                    window_secs: rule.window_secs,
                    threshold: rule.threshold,
                    cooldown_secs: rule.cooldown_secs.unwrap_or(self.cooldown_secs),
                    channels: rule.channels,
                },
            ));
        }
        self.compiled_rules = out;
    }

    /// Enforces semantic, channel, custom-rule, and URL/SMTP safety invariants on `[alerts]`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if thresholds, channels, custom rules, or secrets are invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_ALERT_COOLDOWN_SECS..=MAX_ALERT_COOLDOWN_SECS).contains(&self.cooldown_secs) {
            return Err(ConfigError::Validation(format!(
                "`alerts.cooldown_secs` must be between {MIN_ALERT_COOLDOWN_SECS} and {MAX_ALERT_COOLDOWN_SECS} seconds"
            )));
        }
        if self.origin_5xx_per_min > MAX_ORIGIN_5XX_ALERT_PER_MIN {
            return Err(ConfigError::Validation(format!(
                "`alerts.origin_5xx_per_min` must be between 0 and {MAX_ORIGIN_5XX_ALERT_PER_MIN}"
            )));
        }
        for (field, val) in [
            ("alerts.blocked_403_per_min", self.blocked_403_per_min),
            ("alerts.api_abuse_per_min", self.api_abuse_per_min),
            ("alerts.block_spike_per_min", self.block_spike_per_min),
        ] {
            if val > MAX_BLOCK_SPIKE_ALERT_PER_MIN {
                return Err(ConfigError::Validation(format!(
                    "`{field}` must be between 0 and {MAX_BLOCK_SPIKE_ALERT_PER_MIN}"
                )));
            }
        }
        if self.admin_login_failed_per_min > MAX_ADMIN_LOGIN_FAILED_ALERT_PER_MIN {
            return Err(ConfigError::Validation(format!(
                "`alerts.admin_login_failed_per_min` must be between 0 and {MAX_ADMIN_LOGIN_FAILED_ALERT_PER_MIN}"
            )));
        }
        if self.cert_expiry_days > MAX_CERT_EXPIRY_ALERT_DAYS {
            return Err(ConfigError::Validation(format!(
                "`alerts.cert_expiry_days` must be between 0 and {MAX_CERT_EXPIRY_ALERT_DAYS} days"
            )));
        }
        if let Some(sec) = self.effective_secret() {
            validate_alert_secret(&sec)?;
        }
        if let Some(url) = self.normalized_webhook_url() {
            validate_webhook_url_and_format(url, self.format).map_err(|reason| {
                ConfigError::Validation(format!("`alerts.webhook_url` is invalid: {reason}"))
            })?;
        }
        self.email.validate()?;

        if self.rules.len() > MAX_CUSTOM_ALERT_RULES {
            return Err(ConfigError::Validation(format!(
                "`alerts.rules` supports at most {MAX_CUSTOM_ALERT_RULES} custom rules"
            )));
        }
        for (idx, rule) in self.rules.iter().enumerate() {
            rule.validate(idx)?;
        }

        if self.enabled {
            let active_mask = self.active_channel_mask();
            if active_mask.is_empty() {
                return Err(ConfigError::Validation(String::from(
                    "configure an active `alerts.webhook_url` (with `webhook_enabled = true`) or enable `alerts.email` when `alerts.enabled = true`",
                )));
            }
            for (idx, rule) in self.rules.iter().enumerate() {
                if rule.enabled && rule.channels.resolve_mask(active_mask).is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "`alerts.rules[{index}]` (`{name}`) targets `{ch}`, which is not enabled",
                        index = idx,
                        name = rule.name.trim(),
                        ch = rule.channels.as_str(),
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Validates an optional `[alerts].secret` string (`1..=256` printable non-whitespace ASCII chars).
///
/// # Errors
///
/// Returns [`ConfigError::Validation`] if `raw_secret` is out of bounds or contains whitespace/control chars.
pub fn validate_alert_secret(raw_secret: &str) -> Result<(), ConfigError> {
    let trimmed = raw_secret.trim();
    if trimmed == REDACTED_TOML_SECRET {
        return Err(ConfigError::Validation(String::from(
            "`alerts.secret` cannot use the redaction placeholder when no prior secret exists",
        )));
    }
    if trimmed.is_empty() || trimmed.len() > MAX_ALERT_SECRET_LEN {
        return Err(ConfigError::Validation(format!(
            "`alerts.secret` must be 1..={MAX_ALERT_SECRET_LEN} printable ASCII characters"
        )));
    }
    if !trimmed.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(ConfigError::Validation(String::from(
            "`alerts.secret` must contain printable non-whitespace ASCII characters (`!`..=`~`)",
        )));
    }
    Ok(())
}

/// Resolves an explicit or `"auto"` alert locale into `AlertLocale`.
#[must_use]
pub const fn resolve_effective_alert_locale(
    alert_locale: UiLocale,
    admin_default_locale: UiLocale,
    resolved_format: ResolvedWebhookFormat,
) -> AlertLocale {
    match alert_locale {
        UiLocale::En => AlertLocale::En,
        UiLocale::ZhCn => AlertLocale::ZhCn,
        UiLocale::Auto => match admin_default_locale {
            UiLocale::En => AlertLocale::En,
            UiLocale::ZhCn => AlertLocale::ZhCn,
            UiLocale::Auto => match resolved_format {
                ResolvedWebhookFormat::Feishu
                | ResolvedWebhookFormat::Dingtalk
                | ResolvedWebhookFormat::Wecom => AlertLocale::ZhCn,
                ResolvedWebhookFormat::Generic
                | ResolvedWebhookFormat::Slack
                | ResolvedWebhookFormat::Discord
                | ResolvedWebhookFormat::Telegram => AlertLocale::En,
            },
        },
    }
}

/// Control-plane hot-reload patch for `[alerts]`, `[alerts.email]`, and `[[alerts.rules]]`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsPolicyPatch {
    /// Optional updated master enabled state.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional updated webhook channel enabled state.
    #[serde(default)]
    pub webhook_enabled: Option<bool>,
    /// Optional updated destination webhook URL (`Some("")` clears back to `None`).
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Optional updated signing secret (`None` preserves existing secret; `Some("")` clears it).
    #[serde(default)]
    pub secret: Option<String>,
    /// Optional updated dialect selector.
    #[serde(default)]
    pub format: Option<WebhookFormat>,
    /// Optional updated notification locale.
    #[serde(default)]
    pub locale: Option<UiLocale>,
    /// Optional updated duplicate-suppression cooldown in seconds (`60..=86400`).
    #[serde(default)]
    pub cooldown_secs: Option<u32>,
    /// Optional updated origin `5xx` errors/min threshold (`0` = disabled).
    #[serde(default)]
    pub origin_5xx_per_min: Option<u32>,
    /// Optional updated `HTTP 403` hard-block threshold (`0` = disabled).
    #[serde(default)]
    pub blocked_403_per_min: Option<u32>,
    /// Optional updated `HTTP 429` + `X-Silkgate-Sig` API Shield rejection threshold (`0` = disabled).
    #[serde(default)]
    pub api_abuse_per_min: Option<u32>,
    /// Optional updated Web Console failed login / Bearer threshold (`0` = disabled).
    #[serde(default)]
    pub admin_login_failed_per_min: Option<u32>,
    /// Optional updated legacy combined blocked + challenged spike threshold (`0` = disabled).
    #[serde(default)]
    pub block_spike_per_min: Option<u32>,
    /// Optional updated certificate expiry warning days (`0` = disabled).
    #[serde(default)]
    pub cert_expiry_days: Option<u32>,
    /// Optional updated recovery (`[Resolved]`) notification toggle.
    #[serde(default)]
    pub notify_resolved: Option<bool>,
    /// Optional updated SMTP email notification settings (`[alerts.email]`).
    #[serde(default)]
    pub email: Option<EmailAlertPolicyPatch>,
    /// Optional updated custom alert rule list (`[[alerts.rules]]`).
    #[serde(default)]
    pub rules: Option<Vec<CustomAlertRuleConfig>>,
}

impl Drop for AlertsPolicyPatch {
    fn drop(&mut self) {
        if let Some(url) = &mut self.webhook_url {
            url.zeroize();
        }
        if let Some(sec) = &mut self.secret {
            sec.zeroize();
        }
    }
}

impl fmt::Debug for AlertsPolicyPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_url = self
            .webhook_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(redact_webhook_url_for_display);
        f.debug_struct("AlertsPolicyPatch")
            .field("enabled", &self.enabled)
            .field("webhook_enabled", &self.webhook_enabled)
            .field("webhook_url", &masked_url)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("format", &self.format)
            .field("locale", &self.locale)
            .field("cooldown_secs", &self.cooldown_secs)
            .field("origin_5xx_per_min", &self.origin_5xx_per_min)
            .field("blocked_403_per_min", &self.blocked_403_per_min)
            .field("api_abuse_per_min", &self.api_abuse_per_min)
            .field(
                "admin_login_failed_per_min",
                &self.admin_login_failed_per_min,
            )
            .field("block_spike_per_min", &self.block_spike_per_min)
            .field("cert_expiry_days", &self.cert_expiry_days)
            .field("notify_resolved", &self.notify_resolved)
            .field("email", &self.email)
            .field("rules", &self.rules.as_ref().map(Vec::len))
            .finish()
    }
}
