//! Outbound SMTP email alert configuration (`[alerts.email]`), credential zeroization,
//! public-network plaintext-auth protection, and hot-reload patch schema.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::raw_toml::REDACTED_TOML_SECRET;
use super::schema::ConfigError;
use crate::core::alerts_email::{
    MAX_ALERT_EMAIL_RECIPIENTS, SmtpTlsMode, sanitize_display_name, validate_email_address,
    validate_smtp_host,
};
use crate::core::bot_feeds::is_safe_remote_public_ip;

/// Default SMTP TCP port (`465` Implicit TLS).
pub const DEFAULT_SMTP_PORT: u16 = 465;

/// Maximum length in characters for `[alerts.email].password`.
pub const MAX_SMTP_PASSWORD_LEN: usize = 256;

const fn default_smtp_port() -> u16 {
    DEFAULT_SMTP_PORT
}

/// Native SMTP email notification channel settings (`[alerts.email]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailAlertConfig {
    /// Enables outbound SMTP email notifications (`false` by default).
    #[serde(default)]
    pub enabled: bool,
    /// SMTP server hostname or IP (e.g. `"smtp.qq.com"`, `"smtp.163.com"`, `"smtp.gmail.com"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_host: Option<String>,
    /// SMTP server TCP port (`1..=65535`, default `465`).
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    /// Transport encryption mode (`"implicit_tls"` on `:465`, `"starttls"` on `:587`, or `"none"` for local relays).
    #[serde(default)]
    pub tls: SmtpTlsMode,
    /// Optional SMTP `AUTH` login username (also used as default `from` address when it contains `@`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional SMTP `AUTH` password or app authorization code (zeroized on drop and redacted in Admin views).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Optional `From` email address (defaults to `username` when `username` is a valid email address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Optional sender display name shown in mail clients (defaults to `"SilkGate"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    /// Recipient email addresses (`1..=16` entries when enabled).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
}

impl Drop for EmailAlertConfig {
    fn drop(&mut self) {
        if let Some(pw) = &mut self.password {
            pw.zeroize();
        }
    }
}

impl fmt::Debug for EmailAlertConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailAlertConfig")
            .field("enabled", &self.enabled)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from)
            .field("from_name", &self.from_name)
            .field("to", &self.to)
            .finish()
    }
}

impl Default for EmailAlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            smtp_host: None,
            smtp_port: DEFAULT_SMTP_PORT,
            tls: SmtpTlsMode::ImplicitTls,
            username: None,
            password: None,
            from: None,
            from_name: None,
            to: Vec::new(),
        }
    }
}

impl EmailAlertConfig {
    /// Trimmed SMTP server host when configured.
    #[must_use]
    pub fn normalized_host(&self) -> Option<&str> {
        self.smtp_host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
    }

    /// Trimmed SMTP login username when configured.
    #[must_use]
    pub fn normalized_username(&self) -> Option<&str> {
        self.username
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
    }

    /// Returns `true` when an SMTP password is configured via `SILKGATE_ALERT_SMTP_PASSWORD` or `password`.
    #[must_use]
    pub fn has_password(&self) -> bool {
        self.effective_password().is_some()
    }

    /// Resolves the effective SMTP password inside a zeroizing guard.
    #[must_use]
    pub fn effective_password(&self) -> Option<Zeroizing<String>> {
        if let Ok(env_pw) = std::env::var("SILKGATE_ALERT_SMTP_PASSWORD") {
            let guarded = Zeroizing::new(env_pw);
            let trimmed = guarded.trim();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(trimmed.to_owned()));
            }
        }
        self.password
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| Zeroizing::new(p.to_owned()))
    }

    /// Resolves the effective `From` email address (`from`, falling back to `username` when `username` contains `@`).
    #[must_use]
    pub fn effective_from_address(&self) -> Option<String> {
        if let Some(explicit) = self
            .from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(explicit.to_owned());
        }
        self.normalized_username()
            .filter(|u| u.contains('@'))
            .map(str::to_owned)
    }

    /// Resolves normalized, non-empty recipient addresses.
    #[must_use]
    pub fn normalized_recipients(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.to.len());
        for raw in &self.to {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
        out
    }

    /// Validates `[alerts.email]` syntax, recipient bounds, and TLS credential-safety rules.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if SMTP fields are malformed or required fields are missing when enabled.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.smtp_port == 0 {
            return Err(ConfigError::Validation(String::from(
                "`alerts.email.smtp_port` must be between 1 and 65535",
            )));
        }
        let validated_host = if let Some(raw_host) = self.normalized_host() {
            Some(validate_smtp_host(raw_host).map_err(|reason| {
                ConfigError::Validation(format!("`alerts.email.smtp_host` is invalid: {reason}"))
            })?)
        } else if self.enabled {
            return Err(ConfigError::Validation(String::from(
                "`alerts.email.smtp_host` must be configured when `alerts.email.enabled = true`",
            )));
        } else {
            None
        };

        if let Some(user) = self.normalized_username()
            && (user.len() > 254 || user.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(ConfigError::Validation(String::from(
                "`alerts.email.username` must be 1..=254 printable characters without control bytes",
            )));
        }
        if let Some(pw) = self.effective_password() {
            validate_smtp_password(&pw)?;
            if self.normalized_username().is_none() && self.enabled {
                return Err(ConfigError::Validation(String::from(
                    "`alerts.email.username` is required when `alerts.email.password` is configured",
                )));
            }
            if self.tls == SmtpTlsMode::None
                && let Some(host_str) = validated_host.as_deref()
                && !is_local_or_private_smtp_host(host_str)
            {
                return Err(ConfigError::Validation(String::from(
                    "`alerts.email.tls = \"none\"` cannot be used with a password on a non-private SMTP host; choose `implicit_tls` (:465) or `starttls` (:587)",
                )));
            }
        }

        if let Some(raw_from) = self.effective_from_address() {
            validate_email_address(&raw_from).map_err(|reason| {
                ConfigError::Validation(format!("`alerts.email.from` is invalid: {reason}"))
            })?;
        } else if self.enabled {
            return Err(ConfigError::Validation(String::from(
                "`alerts.email.from` (or an email `username`) is required when `alerts.email.enabled = true`",
            )));
        }

        if let Some(raw_name) = self.from_name.as_deref()
            && raw_name.chars().any(char::is_control)
        {
            return Err(ConfigError::Validation(String::from(
                "`alerts.email.from_name` must not contain control characters",
            )));
        }
        let _ = self.from_name.as_deref().and_then(sanitize_display_name);

        let recipients = self.normalized_recipients();
        if recipients.len() > MAX_ALERT_EMAIL_RECIPIENTS {
            return Err(ConfigError::Validation(format!(
                "`alerts.email.to` supports at most {MAX_ALERT_EMAIL_RECIPIENTS} recipients"
            )));
        }
        if self.enabled && recipients.is_empty() {
            return Err(ConfigError::Validation(String::from(
                "`alerts.email.to` must contain at least one recipient email when `alerts.email.enabled = true`",
            )));
        }
        for rcpt in &recipients {
            validate_email_address(rcpt).map_err(|reason| {
                ConfigError::Validation(format!(
                    "`alerts.email.to` address `{rcpt}` is invalid: {reason}"
                ))
            })?;
        }
        Ok(())
    }
}

/// Validates an SMTP password or authorization code (`1..=256` non-control ASCII characters).
///
/// # Errors
///
/// Returns [`ConfigError::Validation`] if empty, oversized, containing CR/LF/control chars, or equal to the redaction placeholder.
pub fn validate_smtp_password(raw_pw: &str) -> Result<(), ConfigError> {
    let trimmed = raw_pw.trim();
    if trimmed == REDACTED_TOML_SECRET {
        return Err(ConfigError::Validation(String::from(
            "`alerts.email.password` cannot use the redaction placeholder when no prior password exists",
        )));
    }
    if trimmed.is_empty() || trimmed.len() > MAX_SMTP_PASSWORD_LEN {
        return Err(ConfigError::Validation(format!(
            "`alerts.email.password` must be 1..={MAX_SMTP_PASSWORD_LEN} characters"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b >= 0x7f) {
        return Err(ConfigError::Validation(String::from(
            "`alerts.email.password` must contain printable ASCII characters without control bytes",
        )));
    }
    Ok(())
}

fn is_local_or_private_smtp_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some((_, tld)) = host.rsplit_once('.')
        && (tld.eq_ignore_ascii_case("local") || tld.eq_ignore_ascii_case("internal"))
    {
        return true;
    }
    IpAddr::from_str(host).is_ok_and(|ip| !is_safe_remote_public_ip(ip))
}

/// Control-plane hot-reload patch for `[alerts.email]` (`PUT /api/config`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailAlertPolicyPatch {
    /// Optional updated enabled state.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional updated SMTP host (`Some("")` clears).
    #[serde(default)]
    pub smtp_host: Option<String>,
    /// Optional updated SMTP port (`1..=65535`).
    #[serde(default)]
    pub smtp_port: Option<u16>,
    /// Optional updated TLS transport mode.
    #[serde(default)]
    pub tls: Option<SmtpTlsMode>,
    /// Optional updated SMTP username (`Some("")` clears).
    #[serde(default)]
    pub username: Option<String>,
    /// Optional updated SMTP password (`None` keeps existing; `Some("")` clears).
    #[serde(default)]
    pub password: Option<String>,
    /// Optional updated `From` email address (`Some("")` clears back to `username` fallback).
    #[serde(default)]
    pub from: Option<String>,
    /// Optional updated sender display name (`Some("")` clears).
    #[serde(default)]
    pub from_name: Option<String>,
    /// Optional updated recipient list.
    #[serde(default)]
    pub to: Option<Vec<String>>,
}

impl Drop for EmailAlertPolicyPatch {
    fn drop(&mut self) {
        if let Some(pw) = &mut self.password {
            pw.zeroize();
        }
    }
}

impl fmt::Debug for EmailAlertPolicyPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailAlertPolicyPatch")
            .field("enabled", &self.enabled)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from)
            .field("from_name", &self.from_name)
            .field("to", &self.to)
            .finish()
    }
}
