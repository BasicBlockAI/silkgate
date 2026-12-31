//! Cold-path anomaly webhook alerting configuration (`[alerts]`), secret zeroization, and hot-reload patch schema.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::raw_toml::REDACTED_TOML_SECRET;
use super::schema::{ConfigError, UiLocale};
use crate::core::alerts::AlertThresholds;
use crate::core::alerts_format::{
    AlertLocale, ResolvedWebhookFormat, WebhookFormat, redact_webhook_url_for_display,
    validate_webhook_url_and_format,
};

/// Default anti-spam duplicate suppression interval per `(event, site)` (`900 seconds` = 15 minutes).
pub const DEFAULT_ALERT_COOLDOWN_SECS: u32 = 900;

/// Minimum allowed alert cooldown interval (`60 seconds`).
pub const MIN_ALERT_COOLDOWN_SECS: u32 = 60;

/// Maximum allowed alert cooldown interval (`86,400 seconds` = 24 hours).
pub const MAX_ALERT_COOLDOWN_SECS: u32 = 86_400;

/// Default trailing 1-minute upstream `5xx` / connect error alert threshold (`10` errors/min; `0` disables).
pub const DEFAULT_ORIGIN_5XX_ALERT_PER_MIN: u32 = 10;

/// Maximum configurable `origin_5xx_per_min` threshold (`100,000`).
pub const MAX_ORIGIN_5XX_ALERT_PER_MIN: u32 = 100_000;

/// Default trailing 1-minute blocked + challenged traffic spike threshold (`120` req/min; `0` disables).
pub const DEFAULT_BLOCK_SPIKE_ALERT_PER_MIN: u32 = 120;

/// Maximum configurable `block_spike_per_min` threshold (`1,000,000`).
pub const MAX_BLOCK_SPIKE_ALERT_PER_MIN: u32 = 1_000_000;

/// Default certificate expiry warning horizon in days (`14` days; `0` disables expiry warnings).
pub const DEFAULT_CERT_EXPIRY_ALERT_DAYS: u32 = 14;

/// Maximum configurable `cert_expiry_days` warning horizon (`60` days).
pub const MAX_CERT_EXPIRY_ALERT_DAYS: u32 = 60;

/// Maximum length in ASCII characters for `[alerts].secret`.
pub const MAX_ALERT_SECRET_LEN: usize = 256;

/// Lightweight cold-path anomaly webhook notification settings (`[alerts]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    /// Enables background anomaly evaluation and outbound webhook delivery (`false` by default).
    #[serde(default)]
    pub enabled: bool,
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
    /// Minimum seconds between duplicate `firing` notifications for the same `(event, site)` (`60..=86400`, default `900`).
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u32,
    /// Trailing 1-minute upstream `5xx` / connect error threshold (`0..=100000`, default `10`; `0` disables).
    #[serde(default = "default_origin_5xx_per_min")]
    pub origin_5xx_per_min: u32,
    /// Trailing 1-minute blocked + challenged traffic threshold (`0..=1000000`, default `120`; `0` disables).
    #[serde(default = "default_block_spike_per_min")]
    pub block_spike_per_min: u32,
    /// Remaining TLS certificate validity warning threshold in days (`0..=60`, default `14`; `0` disables).
    #[serde(default = "default_cert_expiry_days")]
    pub cert_expiry_days: u32,
    /// Send a `[Resolved]` notification once an active anomaly clears (`true` by default).
    #[serde(default = "default_true")]
    pub notify_resolved: bool,
}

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
            .field("webhook_url", &masked_url)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("format", &self.format)
            .field("locale", &self.locale)
            .field("cooldown_secs", &self.cooldown_secs)
            .field("origin_5xx_per_min", &self.origin_5xx_per_min)
            .field("block_spike_per_min", &self.block_spike_per_min)
            .field("cert_expiry_days", &self.cert_expiry_days)
            .field("notify_resolved", &self.notify_resolved)
            .finish()
    }
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url: None,
            secret: None,
            format: WebhookFormat::Auto,
            locale: UiLocale::Auto,
            cooldown_secs: DEFAULT_ALERT_COOLDOWN_SECS,
            origin_5xx_per_min: DEFAULT_ORIGIN_5XX_ALERT_PER_MIN,
            block_spike_per_min: DEFAULT_BLOCK_SPIKE_ALERT_PER_MIN,
            cert_expiry_days: DEFAULT_CERT_EXPIRY_ALERT_DAYS,
            notify_resolved: true,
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

    /// Returns `true` when an HMAC signing secret is configured (via `SILKGATE_ALERT_SECRET` or `alerts.secret`).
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

    /// Resolves the concrete [`ResolvedWebhookFormat`] for the configured URL and format setting.
    #[must_use]
    pub fn resolved_format(&self) -> ResolvedWebhookFormat {
        self.format
            .resolve(self.normalized_webhook_url().unwrap_or(""))
    }

    /// Resolves the notification display locale, defaulting `Auto` to `admin_default_locale` or the
    /// natural language of the target bot platform (`zh-CN` for Feishu / `DingTalk` / `WeCom`, `en` otherwise).
    #[must_use]
    pub fn effective_alert_locale(&self, admin_default_locale: UiLocale) -> AlertLocale {
        resolve_effective_alert_locale(self.locale, admin_default_locale, self.resolved_format())
    }

    /// Projects active thresholds into a pure [`AlertThresholds`] value for [`crate::core::alerts::AlertEvaluator`].
    #[must_use]
    pub fn to_thresholds(&self, admin_default_locale: UiLocale) -> AlertThresholds {
        AlertThresholds {
            locale: self.effective_alert_locale(admin_default_locale),
            cooldown_secs: self.cooldown_secs,
            origin_5xx_per_min: self.origin_5xx_per_min,
            block_spike_per_min: self.block_spike_per_min,
            cert_expiry_days: self.cert_expiry_days,
            notify_resolved: self.notify_resolved,
        }
    }

    /// Enforces semantic and URL/secret safety invariants on `[alerts]`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if thresholds, URL syntax/scheme, or secret characters are invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_ALERT_COOLDOWN_SECS..=MAX_ALERT_COOLDOWN_SECS).contains(&self.cooldown_secs) {
            return Err(ConfigError::Validation(format!(
                "`alerts.cooldown_secs` must be between {MIN_ALERT_COOLDOWN_SECS} and {MAX_ALERT_COOLDOWN_SECS} seconds"
            )));
        }
        if self.origin_5xx_per_min > MAX_ORIGIN_5XX_ALERT_PER_MIN {
            return Err(ConfigError::Validation(format!(
                "`alerts.origin_5xx_per_min` must be between 0 (disabled) and {MAX_ORIGIN_5XX_ALERT_PER_MIN}"
            )));
        }
        if self.block_spike_per_min > MAX_BLOCK_SPIKE_ALERT_PER_MIN {
            return Err(ConfigError::Validation(format!(
                "`alerts.block_spike_per_min` must be between 0 (disabled) and {MAX_BLOCK_SPIKE_ALERT_PER_MIN}"
            )));
        }
        if self.cert_expiry_days > MAX_CERT_EXPIRY_ALERT_DAYS {
            return Err(ConfigError::Validation(format!(
                "`alerts.cert_expiry_days` must be between 0 (disabled) and {MAX_CERT_EXPIRY_ALERT_DAYS} days"
            )));
        }
        if let Some(sec) = self.effective_secret() {
            validate_alert_secret(&sec)?;
        }
        if let Some(url) = self.normalized_webhook_url() {
            validate_webhook_url_and_format(url, self.format).map_err(|reason| {
                ConfigError::Validation(format!("`alerts.webhook_url` is invalid: {reason}"))
            })?;
        } else if self.enabled {
            return Err(ConfigError::Validation(
                "`alerts.webhook_url` must be configured when `alerts.enabled = true`".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Validates an optional `[alerts].secret` string (`1..=256` printable non-whitespace ASCII chars).
///
/// # Errors
///
/// Returns [`ConfigError::Validation`] if `raw_secret` is out of bounds, contains whitespace/control chars,
/// or equals the redaction placeholder.
pub fn validate_alert_secret(raw_secret: &str) -> Result<(), ConfigError> {
    let trimmed = raw_secret.trim();
    if trimmed == REDACTED_TOML_SECRET {
        return Err(ConfigError::Validation(
            "`alerts.secret` cannot use the redaction placeholder when no prior secret exists"
                .to_owned(),
        ));
    }
    if trimmed.is_empty() || trimmed.len() > MAX_ALERT_SECRET_LEN {
        return Err(ConfigError::Validation(format!(
            "`alerts.secret` must be 1..={MAX_ALERT_SECRET_LEN} printable ASCII characters"
        )));
    }
    if !trimmed.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(ConfigError::Validation(
            "`alerts.secret` must contain printable non-whitespace ASCII characters (`!`..=`~`)"
                .to_owned(),
        ));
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

/// Control-plane hot-reload patch for `[alerts]` (`PUT /api/config`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsPolicyPatch {
    /// Optional updated enabled state.
    #[serde(default)]
    pub enabled: Option<bool>,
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
    /// Optional updated blocked + challenged spike threshold (`0` = disabled).
    #[serde(default)]
    pub block_spike_per_min: Option<u32>,
    /// Optional updated certificate expiry warning days (`0` = disabled).
    #[serde(default)]
    pub cert_expiry_days: Option<u32>,
    /// Optional updated recovery (`[Resolved]`) notification toggle.
    #[serde(default)]
    pub notify_resolved: Option<bool>,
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
            .field("webhook_url", &masked_url)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("format", &self.format)
            .field("locale", &self.locale)
            .field("cooldown_secs", &self.cooldown_secs)
            .field("origin_5xx_per_min", &self.origin_5xx_per_min)
            .field("block_spike_per_min", &self.block_spike_per_min)
            .field("cert_expiry_days", &self.cert_expiry_days)
            .field("notify_resolved", &self.notify_resolved)
            .finish()
    }
}

const fn default_cooldown_secs() -> u32 {
    DEFAULT_ALERT_COOLDOWN_SECS
}

const fn default_origin_5xx_per_min() -> u32 {
    DEFAULT_ORIGIN_5XX_ALERT_PER_MIN
}

const fn default_block_spike_per_min() -> u32 {
    DEFAULT_BLOCK_SPIKE_ALERT_PER_MIN
}

const fn default_cert_expiry_days() -> u32 {
    DEFAULT_CERT_EXPIRY_ALERT_DAYS
}

const fn default_true() -> bool {
    true
}
