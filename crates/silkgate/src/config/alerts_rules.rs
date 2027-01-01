//! Operator-defined per-domain and per-path custom anomaly rule configuration (`[[alerts.rules]]`).

use serde::{Deserialize, Serialize};

use super::alerts::{
    MAX_ALERT_COOLDOWN_SECS, MAX_BLOCK_SPIKE_ALERT_PER_MIN, MIN_ALERT_COOLDOWN_SECS,
};
use super::schema::ConfigError;
use crate::core::alerts_signals::{AlertChannelTarget, CustomAlertSignal};
use crate::core::route_policy::canonicalize_host_pattern;

const fn default_rule_window_secs() -> u32 {
    60
}

const fn default_rule_threshold() -> u32 {
    10
}

const fn default_true() -> bool {
    true
}

/// Operator-defined per-domain or per-path anomaly alert rule (`[[alerts.rules]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomAlertRuleConfig {
    /// Human-readable rule label shown in notification titles (e.g. `"SMS API anti-scraping"`).
    pub name: String,
    /// Whether this rule is active (`true` by default).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Monitored anomaly signal (`"origin_5xx" | "blocked_403" | "api_abuse" | "rate_limit_429" | "dynamic_sig_403" | "challenge_spike"`).
    pub signal: CustomAlertSignal,
    /// Optional exact domain or `"*.example.com"` wildcard (matches all domains when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Optional URL path pattern starting with `/` (`"/api/sms/*"` or `"/api/chat"`; matches all paths when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Sliding window width in seconds (`60` = 1 minute, `300` = 5 minutes).
    #[serde(default = "default_rule_window_secs")]
    pub window_secs: u32,
    /// Minimum matching events within `window_secs` required to trigger (`1..=1_000_000`).
    #[serde(default = "default_rule_threshold")]
    pub threshold: u32,
    /// Optional per-rule duplicate-suppression cooldown in seconds (`60..=86400`; defaults to `alerts.cooldown_secs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_secs: Option<u32>,
    /// Target delivery channel(s) (`"all" | "webhook" | "email"`).
    #[serde(default)]
    pub channels: AlertChannelTarget,
}

impl CustomAlertRuleConfig {
    /// Validates rule bounds, host wildcard syntax, and URL path pattern syntax.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if any field is invalid.
    pub fn validate(&self, index: usize) -> Result<(), ConfigError> {
        let trimmed_name = self.name.trim();
        if trimmed_name.is_empty() || trimmed_name.chars().count() > 80 {
            return Err(ConfigError::Validation(format!(
                "`alerts.rules[{index}].name` must be 1..=80 characters"
            )));
        }
        if trimmed_name.chars().any(char::is_control) {
            return Err(ConfigError::Validation(format!(
                "`alerts.rules[{index}].name` must not contain control characters"
            )));
        }
        if !matches!(self.window_secs, 60 | 300) {
            return Err(ConfigError::Validation(format!(
                "`alerts.rules[{index}].window_secs` must be 60 (1 minute) or 300 (5 minutes)"
            )));
        }
        if self.threshold == 0 || self.threshold > MAX_BLOCK_SPIKE_ALERT_PER_MIN {
            return Err(ConfigError::Validation(format!(
                "`alerts.rules[{index}].threshold` must be between 1 and {MAX_BLOCK_SPIKE_ALERT_PER_MIN}"
            )));
        }
        if let Some(cooldown) = self.cooldown_secs
            && !(MIN_ALERT_COOLDOWN_SECS..=MAX_ALERT_COOLDOWN_SECS).contains(&cooldown)
        {
            return Err(ConfigError::Validation(format!(
                "`alerts.rules[{index}].cooldown_secs` must be between {MIN_ALERT_COOLDOWN_SECS} and {MAX_ALERT_COOLDOWN_SECS} seconds"
            )));
        }
        if let Some(raw_host) = self
            .host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            canonicalize_host_pattern(raw_host).map_err(|reason| {
                ConfigError::Validation(format!(
                    "`alerts.rules[{index}].host` (`{raw_host}`) is invalid: {reason}"
                ))
            })?;
        }
        if let Some(raw_path) = self
            .path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            validate_alert_path_pattern(raw_path, index)?;
        }
        Ok(())
    }
}

fn validate_alert_path_pattern(raw_path: &str, index: usize) -> Result<(), ConfigError> {
    if !raw_path.starts_with('/') || raw_path.len() > 256 {
        return Err(ConfigError::Validation(format!(
            "`alerts.rules[{index}].path` must start with `/` and be <= 256 characters"
        )));
    }
    if raw_path
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'?' | b'#'))
    {
        return Err(ConfigError::Validation(format!(
            "`alerts.rules[{index}].path` must not contain whitespace, `?` query strings, or `#` fragments"
        )));
    }
    if let Some(star_pos) = raw_path.find('*')
        && star_pos + 1 != raw_path.len()
    {
        return Err(ConfigError::Validation(format!(
            "`alerts.rules[{index}].path` only supports a trailing `*` wildcard (such as `/api/sms/*`)"
        )));
    }
    Ok(())
}
