//! Email alert parameter preparation, `POST /api/alerts/email/test` payload schema,
//! and strict saved-password `(smtp_host, smtp_port, tls, username)` origin-binding protection.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::alerts::AlertTestError;
use super::smtp::SmtpDeliveryParams;
use crate::config::alerts::resolve_effective_alert_locale;
use crate::config::alerts_email::validate_smtp_password;
use crate::config::{SilkGateConfig, UiLocale};
use crate::core::alerts_email::{
    MAX_ALERT_EMAIL_RECIPIENTS, SmtpTlsMode, build_alert_mime_message, validate_email_address,
    validate_smtp_host,
};
use crate::core::alerts_format::{AlertNotification, ResolvedWebhookFormat};

/// Control-plane payload accepted by `POST /api/alerts/email/test`.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailTestRequest {
    /// Candidate SMTP server host (falls back to saved `alerts.email.smtp_host` when omitted).
    #[serde(default)]
    pub smtp_host: Option<String>,
    /// Candidate SMTP server port (falls back to saved `alerts.email.smtp_port` when omitted).
    #[serde(default)]
    pub smtp_port: Option<u16>,
    /// Candidate TLS transport mode (falls back to saved `alerts.email.tls` when omitted).
    #[serde(default)]
    pub tls: Option<SmtpTlsMode>,
    /// Candidate SMTP login username (falls back to saved `alerts.email.username` when omitted).
    #[serde(default)]
    pub username: Option<String>,
    /// Candidate SMTP password or authorization code.
    #[serde(default)]
    pub password: Option<String>,
    /// Requests reusing the currently saved `alerts.email.password` (honored ONLY when host, port, TLS, and username match).
    #[serde(default)]
    pub use_saved_password: bool,
    /// Candidate `From` address (falls back to candidate `username` or saved `from`).
    #[serde(default)]
    pub from: Option<String>,
    /// Candidate sender display name.
    #[serde(default)]
    pub from_name: Option<String>,
    /// Candidate recipient email list (falls back to saved `alerts.email.to` when omitted).
    #[serde(default)]
    pub to: Option<Vec<String>>,
    /// Candidate notification language override.
    #[serde(default)]
    pub locale: Option<UiLocale>,
}

impl Drop for EmailTestRequest {
    fn drop(&mut self) {
        if let Some(pw) = &mut self.password {
            pw.zeroize();
        }
    }
}

impl fmt::Debug for EmailTestRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailTestRequest")
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("use_saved_password", &self.use_saved_password)
            .field("from", &self.from)
            .field("from_name", &self.from_name)
            .field("to", &self.to)
            .field("locale", &self.locale)
            .finish()
    }
}

/// JSON response returned on a successful `POST /api/alerts/email/test` probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTestResponse {
    /// Always `true` when HTTP `200 OK` is returned.
    pub delivered: bool,
    /// Number of recipient addresses accepted by the SMTP server.
    pub recipients: usize,
    /// Unix timestamp (seconds) when delivery completed.
    pub sent_at_unix: u64,
}

/// Builds [`SmtpDeliveryParams`] for an active background anomaly notification.
pub(super) fn prepare_background_smtp_params(
    config: &SilkGateConfig,
    notification: &AlertNotification,
    nonce_id: u64,
) -> Result<SmtpDeliveryParams, String> {
    let email = &config.alerts.email;
    let raw_host = email
        .normalized_host()
        .ok_or_else(|| String::from("SMTP host is not configured"))?;
    let smtp_host = validate_smtp_host(raw_host)?;
    let raw_from = email
        .effective_from_address()
        .ok_or_else(|| String::from("SMTP From address is not configured"))?;
    let from_addr = validate_email_address(&raw_from)?;

    let raw_rcpts = email.normalized_recipients();
    if raw_rcpts.is_empty() {
        return Err(String::from("no recipient email addresses configured"));
    }
    let mut to_addrs = Vec::with_capacity(raw_rcpts.len());
    for raw_to in &raw_rcpts {
        to_addrs.push(validate_email_address(raw_to)?);
    }

    let mime_message = build_alert_mime_message(
        &from_addr,
        email.from_name.as_deref(),
        &to_addrs,
        notification,
        nonce_id,
    );

    Ok(SmtpDeliveryParams {
        smtp_host,
        smtp_port: email.smtp_port,
        tls: email.tls,
        username: email.normalized_username().map(str::to_owned),
        password: email.effective_password(),
        from_addr,
        to_addrs,
        mime_message,
    })
}

/// Validates and assembles [`SmtpDeliveryParams`] for an interactive `POST /api/alerts/email/test` probe.
pub(super) fn prepare_test_smtp_params(
    config: &SilkGateConfig,
    req: &EmailTestRequest,
    now_secs: u64,
    nonce_id: u64,
) -> Result<(SmtpDeliveryParams, usize), AlertTestError> {
    let saved = &config.alerts.email;
    let explicit_host = req
        .smtp_host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty());
    let raw_host = explicit_host
        .or_else(|| saved.normalized_host())
        .ok_or_else(|| {
            AlertTestError::InvalidInput(String::from("smtp_host is required to send a test email"))
        })?;
    let smtp_host = validate_smtp_host(raw_host).map_err(AlertTestError::InvalidInput)?;
    let smtp_port = req.smtp_port.unwrap_or(saved.smtp_port);
    if smtp_port == 0 {
        return Err(AlertTestError::InvalidInput(String::from(
            "smtp_port must be between 1 and 65535",
        )));
    }
    let tls = req.tls.unwrap_or(saved.tls);

    let username = match req.username.as_deref().map(str::trim) {
        Some("") => None,
        Some(u) => Some(u.to_owned()),
        None => saved.normalized_username().map(str::to_owned),
    };
    let password = resolve_test_smtp_password(
        config,
        req,
        &smtp_host,
        smtp_port,
        tls,
        username.as_deref(),
        explicit_host.is_none(),
    )?;

    let raw_from = req
        .from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            username
                .as_deref()
                .filter(|u| u.contains('@'))
                .map(str::to_owned)
        })
        .or_else(|| saved.effective_from_address())
        .ok_or_else(|| {
            AlertTestError::InvalidInput(String::from(
                "sender `from` email (or an email `username`) is required",
            ))
        })?;
    let from_addr = validate_email_address(&raw_from).map_err(AlertTestError::InvalidInput)?;

    let raw_to_list = match &req.to {
        Some(list) => list
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>(),
        None => saved.normalized_recipients(),
    };
    if raw_to_list.is_empty() {
        return Err(AlertTestError::InvalidInput(String::from(
            "at least one recipient email in `to` is required",
        )));
    }
    if raw_to_list.len() > MAX_ALERT_EMAIL_RECIPIENTS {
        return Err(AlertTestError::InvalidInput(format!(
            "supports at most {MAX_ALERT_EMAIL_RECIPIENTS} recipient emails"
        )));
    }
    let mut to_addrs = Vec::with_capacity(raw_to_list.len());
    for item in &raw_to_list {
        to_addrs.push(validate_email_address(item).map_err(AlertTestError::InvalidInput)?);
    }

    let from_name = match req.from_name.as_deref() {
        Some(n) => Some(n),
        None => saved.from_name.as_deref(),
    };
    let locale = resolve_effective_alert_locale(
        req.locale.unwrap_or(config.alerts.locale),
        config.admin.default_locale,
        ResolvedWebhookFormat::Generic,
    );
    let notification = AlertNotification::test_email_probe(locale, now_secs);
    let mime_message =
        build_alert_mime_message(&from_addr, from_name, &to_addrs, &notification, nonce_id);
    let rcpt_count = to_addrs.len();

    Ok((
        SmtpDeliveryParams {
            smtp_host,
            smtp_port,
            tls,
            username,
            password,
            from_addr,
            to_addrs,
            mime_message,
        },
        rcpt_count,
    ))
}

fn resolve_test_smtp_password(
    config: &SilkGateConfig,
    req: &EmailTestRequest,
    target_host: &str,
    target_port: u16,
    target_tls: SmtpTlsMode,
    target_username: Option<&str>,
    using_implicit_saved_host: bool,
) -> Result<Option<Zeroizing<String>>, AlertTestError> {
    if let Some(inline_pw) = req
        .password
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        validate_smtp_password(inline_pw)
            .map_err(|err| AlertTestError::InvalidInput(err.to_string()))?;
        return Ok(Some(Zeroizing::new(inline_pw.to_owned())));
    }

    let saved = &config.alerts.email;
    if req.use_saved_password || using_implicit_saved_host {
        let saved_canon_host = saved
            .normalized_host()
            .and_then(|h| validate_smtp_host(h).ok());
        let same_target = saved_canon_host.as_deref() == Some(target_host)
            && saved.smtp_port == target_port
            && saved.tls == target_tls
            && saved.normalized_username() == target_username;
        if same_target {
            return Ok(saved.effective_password());
        }
        if req.use_saved_password && saved.has_password() {
            return Err(AlertTestError::InvalidInput(String::from(
                "re-enter the SMTP password when changing SMTP host, port, TLS mode, or username",
            )));
        }
    }
    Ok(None)
}
