//! Optional visitor challenge and block-response support contact & legal (`Impressum`) configuration (`[challenge]`).

use std::str::FromStr;

use http::Uri;
use serde::{Deserialize, Serialize};

use super::schema::ConfigError;

/// Optional support contact email and legal (`Impressum` / Privacy) footer links (`[challenge]`).
///
/// All fields default to `None` so the visitor challenge card stays completely minimal unless
/// an operator explicitly configures compliance or support links.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengePageConfig {
    /// Optional support email address rendered as a `mailto:` footer link (e.g. `"security@example.com"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_email: Option<String>,
    /// Optional legal / `Impressum` / Privacy URL (`https://...`, `http://...`, or origin-relative `/...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_url: Option<String>,
    /// Optional custom link label for `legal_url` (falls back to localized `"Legal"` / `"Impressum"` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_label: Option<String>,
}

impl ChallengePageConfig {
    /// Validates `contact_email`, `legal_url`, and `legal_label` against XSS (`javascript:` / `data:`),
    /// protocol-relative open redirects (`//evil.example`), and header/HTML control characters.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if any configured field is malformed or uses a disallowed URI scheme.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(email) = &self.contact_email {
            validate_contact_email(email)?;
        }
        if let Some(url) = &self.legal_url {
            validate_legal_url(url)?;
        }
        if let Some(label) = &self.legal_label {
            validate_legal_label(label)?;
        }
        Ok(())
    }

    /// Returns the trimmed `contact_email` when non-empty.
    #[must_use]
    pub fn normalized_contact_email(&self) -> Option<&str> {
        self.contact_email
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
    }

    /// Returns the trimmed `legal_url` when non-empty.
    #[must_use]
    pub fn normalized_legal_url(&self) -> Option<&str> {
        self.legal_url
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
    }

    /// Returns the trimmed `legal_label` when non-empty.
    #[must_use]
    pub fn normalized_legal_label(&self) -> Option<&str> {
        self.legal_label
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
    }
}

fn validate_contact_email(raw_email: &str) -> Result<(), ConfigError> {
    let trimmed = raw_email.trim();
    if !(3..=128).contains(&trimmed.len()) {
        return Err(ConfigError::Validation(
            "`challenge.contact_email` must be 3..=128 ASCII characters".to_owned(),
        ));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(ConfigError::Validation(format!(
            "`challenge.contact_email` `{raw_email}` is missing `@`"
        )));
    };
    let valid_parts = !local.is_empty()
        && !domain.contains('@')
        && domain.len() >= 3
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.');
    let valid_chars = trimmed.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'.' | b'-' | b'_' | b'+')
    });
    if !valid_parts || !valid_chars {
        return Err(ConfigError::Validation(format!(
            "`challenge.contact_email` `{raw_email}` is not a valid ASCII email address"
        )));
    }
    Ok(())
}

fn validate_legal_url(raw_url: &str) -> Result<(), ConfigError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(ConfigError::Validation(
            "`challenge.legal_url` must be 1..=256 non-whitespace characters".to_owned(),
        ));
    }

    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.contains('\\') {
            return Err(ConfigError::Validation(format!(
                "`challenge.legal_url` `{raw_url}` must not be a protocol-relative `//` URL or contain `\\`"
            )));
        }
        return Ok(());
    }

    let is_http_or_https = trimmed.starts_with("https://") || trimmed.starts_with("http://");
    let has_valid_host = Uri::from_str(trimmed)
        .ok()
        .and_then(|uri| uri.host().map(|host| !host.is_empty()))
        .unwrap_or(false);
    if !is_http_or_https || !has_valid_host {
        return Err(ConfigError::Validation(format!(
            "`challenge.legal_url` `{raw_url}` must use `https://`, `http://`, or an origin-relative `/...` path"
        )));
    }
    Ok(())
}

fn validate_legal_label(raw_label: &str) -> Result<(), ConfigError> {
    let trimmed = raw_label.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 48 || trimmed.chars().any(char::is_control) {
        return Err(ConfigError::Validation(
            "`challenge.legal_label` must be 1..=48 printable characters".to_owned(),
        ));
    }
    Ok(())
}
