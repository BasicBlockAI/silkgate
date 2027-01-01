//! Cold-path anomaly alert supervisor, IMDS-blocking outbound webhook & SMTP email dispatcher,
//! runtime delivery telemetry, and origin-bound test probe verification.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, watch};
use zeroize::{Zeroize, Zeroizing};

use super::acme_manager::AcmeManager;
use super::admin_mount::{unix_now_ms, unix_now_secs};
pub use super::alerts_email::{EmailTestRequest, EmailTestResponse};
use super::alerts_email::{prepare_background_smtp_params, prepare_test_smtp_params};
use super::alerts_http::{WebhookHttpClient, build_webhook_http_client, deliver_prepared_webhook};
use super::smtp::deliver_smtp_email;
use super::sni_tls::ListenerTlsReloadHandle;
use crate::config::alerts::{resolve_effective_alert_locale, validate_alert_secret};
use crate::config::{ConfigStore, SilkGateConfig, UiLocale};
use crate::core::alerts::{
    AlertEvaluationInput, AlertEvaluator, CertHealthObservation, PendingAlertAction,
};
use crate::core::alerts_format::{
    AlertNotification, WebhookFormat, canonical_webhook_target, prepare_webhook_request,
    redact_webhook_url_for_display,
};
use crate::core::alerts_signals::ChannelMask;
use crate::core::metrics::GatewayMetrics;

/// Default cold-path evaluation interval (`10 seconds`).
pub const DEFAULT_ALERT_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Minimum interval between interactive test calls (`800 ms`).
const MIN_TEST_ALERT_INTERVAL: Duration = Duration::from_millis(800);

/// Live webhook & SMTP email delivery health projected in `GET /api/config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertsStatusView {
    /// Concrete dialect resolved from `alerts.format` and `alerts.webhook_url`.
    pub resolved_format: &'static str,
    /// Number of currently active (unresolved) anomaly incidents.
    pub active_incidents: usize,
    /// Cumulative successfully delivered webhook notifications since startup.
    pub total_sent: u64,
    /// Cumulative failed webhook delivery attempts since startup.
    pub total_failed: u64,
    /// Cumulative successfully delivered SMTP email notifications since startup.
    #[serde(default)]
    pub email_sent: u64,
    /// Cumulative failed SMTP email delivery attempts since startup.
    #[serde(default)]
    pub email_failed: u64,
    /// Unix timestamp (seconds) of the last successful delivery (`0` if none yet).
    pub last_sent_unix: u64,
    /// Event identifier of the last delivery attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event: Option<String>,
    /// Sanitized error message from the most recent webhook failure (`None` when healthy).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Sanitized error message from the most recent SMTP email failure (`None` when healthy).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_email_error: Option<String>,
}

/// Control-plane payload accepted by `POST /api/alerts/test`.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertTestRequest {
    /// Optional candidate webhook URL (falls back to saved `alerts.webhook_url` when omitted).
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Optional candidate signing secret (`None` / empty falls back to saved secret only when URL matches).
    #[serde(default)]
    pub secret: Option<String>,
    /// Requests using the currently saved `alerts.secret` (honored ONLY when `webhook_url` matches saved URL).
    #[serde(default)]
    pub use_saved_secret: bool,
    /// Optional candidate dialect override.
    #[serde(default)]
    pub format: Option<WebhookFormat>,
    /// Optional candidate notification locale override.
    #[serde(default)]
    pub locale: Option<UiLocale>,
}

impl Drop for AlertTestRequest {
    fn drop(&mut self) {
        if let Some(url) = &mut self.webhook_url {
            url.zeroize();
        }
        if let Some(sec) = &mut self.secret {
            sec.zeroize();
        }
    }
}

impl fmt::Debug for AlertTestRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_url = self
            .webhook_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(redact_webhook_url_for_display);
        f.debug_struct("AlertTestRequest")
            .field("webhook_url", &masked_url)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("use_saved_secret", &self.use_saved_secret)
            .field("format", &self.format)
            .field("locale", &self.locale)
            .finish()
    }
}

/// JSON response returned on a successful `POST /api/alerts/test` probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertTestResponse {
    /// Always `true` when HTTP `200 OK` is returned.
    pub delivered: bool,
    /// Concrete dialect (`"feishu"`, `"dingtalk"`, `"wecom"`, `"slack"`, `"discord"`, `"telegram"`, `"generic"`).
    pub resolved_format: &'static str,
    /// Unix timestamp (seconds) when the probe completed.
    pub sent_at_unix: u64,
}

/// Categorized errors returned by [`AlertDispatcher::send_test_alert`] and [`AlertDispatcher::send_test_email`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertTestError {
    /// Another test notification is currently in flight (`HTTP 409`).
    InProgress,
    /// Test endpoint clicked faster than `MIN_TEST_ALERT_INTERVAL` (`HTTP 429`).
    RateLimited,
    /// Missing/malformed input or cross-origin saved-secret mismatch (`HTTP 400`).
    InvalidInput(String),
    /// Network timeout, TLS error, SMTP rejection, or platform JSON error code (`HTTP 502`).
    DeliveryFailed(String),
}

#[derive(Debug, Default, Clone)]
struct DeliveryRuntimeStats {
    total_sent: u64,
    total_failed: u64,
    email_sent: u64,
    email_failed: u64,
    last_sent_unix: u64,
    last_event: Option<String>,
    last_error: Option<String>,
    last_email_error: Option<String>,
}

/// Shared cold-path anomaly evaluator and multi-channel (Webhook + SMTP) dispatcher.
pub struct AlertDispatcher {
    client: WebhookHttpClient,
    evaluator: Mutex<AlertEvaluator>,
    stats: Mutex<DeliveryRuntimeStats>,
    test_semaphore: Semaphore,
    last_test_at: Mutex<Option<Instant>>,
    mail_nonce_seq: AtomicU64,
    wake_notify: Notify,
}

impl fmt::Debug for AlertDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active = self.evaluator.lock().active_incident_count();
        f.debug_struct("AlertDispatcher")
            .field("active_incidents", &active)
            .finish_non_exhaustive()
    }
}

impl Default for AlertDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertDispatcher {
    /// Creates an idle cold-path alert dispatcher with a shared outbound `Rustls` pool.
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: build_webhook_http_client(),
            evaluator: Mutex::new(AlertEvaluator::new()),
            stats: Mutex::new(DeliveryRuntimeStats::default()),
            test_semaphore: Semaphore::new(1),
            last_test_at: Mutex::new(None),
            mail_nonce_seq: AtomicU64::new(1),
            wake_notify: Notify::new(),
        }
    }

    /// Projects live delivery counters and resolved dialect for `GET /api/config`.
    #[must_use]
    pub fn status_view(&self, config: &SilkGateConfig) -> AlertsStatusView {
        let active_incidents = self.evaluator.lock().active_incident_count();
        let stats = self.stats.lock().clone();
        AlertsStatusView {
            resolved_format: config.alerts.resolved_format().as_str(),
            active_incidents,
            total_sent: stats.total_sent,
            total_failed: stats.total_failed,
            email_sent: stats.email_sent,
            email_failed: stats.email_failed,
            last_sent_unix: stats.last_sent_unix,
            last_event: stats.last_event,
            last_error: stats.last_error,
            last_email_error: stats.last_email_error,
        }
    }

    /// Clears active incident state (called when telemetry counters are manually reset).
    pub fn reset_incidents(&self) {
        self.evaluator.lock().reset();
    }

    /// Wakes the background monitor after a `silkgate.toml` hot-reload or Admin policy update.
    pub fn notify_config_changed(&self, config: &SilkGateConfig) {
        if !config.alerts.enabled || config.alerts.active_channel_mask().is_empty() {
            self.evaluator.lock().reset();
        }
        self.wake_notify.notify_one();
    }

    fn enforce_outbound_test_rate_limit(&self) -> Result<(), AlertTestError> {
        let mut last_guard = self.last_test_at.lock();
        let now_inst = Instant::now();
        if let Some(prev) = *last_guard
            && now_inst.duration_since(prev) < MIN_TEST_ALERT_INTERVAL
        {
            return Err(AlertTestError::RateLimited);
        }
        *last_guard = Some(now_inst);
        Ok(())
    }

    /// Sends a live webhook test probe (`POST /api/alerts/test`), enforcing strict saved-secret URL binding.
    ///
    /// # Errors
    ///
    /// Returns [`AlertTestError`] if rate-limited, malformed, or rejected by the remote webhook endpoint.
    pub async fn send_test_alert(
        &self,
        config: &SilkGateConfig,
        req: AlertTestRequest,
    ) -> Result<AlertTestResponse, AlertTestError> {
        let Ok(_permit) = self.test_semaphore.try_acquire() else {
            return Err(AlertTestError::InProgress);
        };

        let explicit_url = req
            .webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty());
        let saved_url = config.alerts.normalized_webhook_url();
        let target_url = explicit_url.or(saved_url).ok_or_else(|| {
            AlertTestError::InvalidInput(String::from(
                "webhook_url is required to send a test alert",
            ))
        })?;

        let resolved_secret =
            resolve_test_secret(config, &req, target_url, explicit_url.is_none())?;
        let configured_format = req.format.unwrap_or(config.alerts.format);
        let resolved_format = configured_format.resolve(target_url);
        let locale = resolve_effective_alert_locale(
            req.locale.unwrap_or(config.alerts.locale),
            config.admin.default_locale,
            resolved_format,
        );

        let now_ms = unix_now_ms();
        let now_secs = (now_ms / 1_000).max(1);
        let notification = AlertNotification::test_probe(locale, now_secs);
        let prepared = prepare_webhook_request(
            target_url,
            resolved_secret.as_deref().map(String::as_str),
            configured_format,
            &notification,
            now_ms,
        )
        .map_err(AlertTestError::InvalidInput)?;

        self.enforce_outbound_test_rate_limit()?;

        match deliver_prepared_webhook(&self.client, &prepared).await {
            Ok(()) => {
                let completed_unix = unix_now_secs().max(now_secs);
                let mut guard = self.stats.lock();
                guard.total_sent = guard.total_sent.saturating_add(1);
                guard.last_sent_unix = completed_unix;
                guard.last_event = Some(String::from("test"));
                guard.last_error = None;
                drop(guard);
                Ok(AlertTestResponse {
                    delivered: true,
                    resolved_format: prepared.resolved_format.as_str(),
                    sent_at_unix: completed_unix,
                })
            }
            Err(err_msg) => {
                let mut guard = self.stats.lock();
                guard.total_failed = guard.total_failed.saturating_add(1);
                guard.last_event = Some(String::from("test"));
                guard.last_error = Some(err_msg.clone());
                drop(guard);
                Err(AlertTestError::DeliveryFailed(err_msg))
            }
        }
    }

    /// Sends a live SMTP email test probe (`POST /api/alerts/email/test`), enforcing strict saved-password binding.
    ///
    /// # Errors
    ///
    /// Returns [`AlertTestError`] if rate-limited, malformed, or rejected by the SMTP server.
    pub async fn send_test_email(
        &self,
        config: &SilkGateConfig,
        req: EmailTestRequest,
    ) -> Result<EmailTestResponse, AlertTestError> {
        let Ok(_permit) = self.test_semaphore.try_acquire() else {
            return Err(AlertTestError::InProgress);
        };
        let now_secs = unix_now_secs().max(1);
        let nonce_id = self.mail_nonce_seq.fetch_add(1, Ordering::Relaxed);
        let (smtp_params, rcpt_count) = prepare_test_smtp_params(config, &req, now_secs, nonce_id)?;

        self.enforce_outbound_test_rate_limit()?;

        match deliver_smtp_email(smtp_params).await {
            Ok(()) => {
                let completed_unix = unix_now_secs().max(now_secs);
                let mut guard = self.stats.lock();
                guard.email_sent = guard.email_sent.saturating_add(1);
                guard.last_sent_unix = completed_unix;
                guard.last_event = Some(String::from("test_email"));
                guard.last_email_error = None;
                drop(guard);
                Ok(EmailTestResponse {
                    delivered: true,
                    recipients: rcpt_count,
                    sent_at_unix: completed_unix,
                })
            }
            Err(err_msg) => {
                let mut guard = self.stats.lock();
                guard.email_failed = guard.email_failed.saturating_add(1);
                guard.last_event = Some(String::from("test_email"));
                guard.last_email_error = Some(err_msg.clone());
                drop(guard);
                Err(AlertTestError::DeliveryFailed(err_msg))
            }
        }
    }

    /// Runs a single cold-path evaluation tick and dispatches any due notifications across Webhook and SMTP.
    pub async fn evaluate_and_dispatch_once(
        &self,
        store: &ConfigStore,
        metrics: &GatewayMetrics,
        acme: &AcmeManager,
        tls_listener: &ListenerTlsReloadHandle,
    ) {
        let config = store.load();
        if !config.alerts.enabled || config.alerts.active_channel_mask().is_empty() {
            let mut eval = self.evaluator.lock();
            if eval.active_incident_count() > 0 {
                eval.reset();
            }
            return;
        }

        let now_unix = unix_now_secs().max(1);
        let thresholds = config.alerts.to_thresholds(config.admin.default_locale);
        let has_configured_sites = !config.sites.is_empty();
        let trends = metrics.trends_snapshot(now_unix);
        let signals = metrics.alert_signals_snapshot(now_unix, &config.alerts.compiled_rules);
        let certs = collect_merged_cert_observations(&config, acme, tls_listener);

        let pending_actions: Vec<PendingAlertAction> = {
            let mut eval = self.evaluator.lock();
            eval.evaluate(AlertEvaluationInput {
                now_unix,
                thresholds,
                trends: &trends,
                signals: Some(&signals),
                custom_rules: &config.alerts.compiled_rules,
                has_configured_sites,
                certs: &certs,
            })
        };

        for action in pending_actions {
            let event_tag = format!(
                "{}:{}",
                action.notification.event.as_str(),
                action.notification.lifecycle.as_str()
            );
            if action.channels.contains(ChannelMask::WEBHOOK) {
                self.dispatch_webhook_action(&config, &action, now_unix, &event_tag)
                    .await;
            }
            if action.channels.contains(ChannelMask::EMAIL) {
                self.dispatch_email_action(&config, &action, now_unix, &event_tag)
                    .await;
            }
        }
    }

    async fn dispatch_webhook_action(
        &self,
        config: &SilkGateConfig,
        action: &PendingAlertAction,
        now_unix: u64,
        event_tag: &str,
    ) {
        let Some(raw_url) = config.alerts.normalized_webhook_url() else {
            return;
        };
        let secret = config.alerts.effective_secret();
        let ts_ms = unix_now_ms().max(now_unix.saturating_mul(1_000));
        let prepared = match prepare_webhook_request(
            raw_url,
            secret.as_deref().map(String::as_str),
            config.alerts.format,
            &action.notification,
            ts_ms,
        ) {
            Ok(req) => req,
            Err(err_msg) => {
                self.record_webhook_failure(action, now_unix, raw_url, event_tag, err_msg);
                return;
            }
        };

        match deliver_prepared_webhook(&self.client, &prepared).await {
            Ok(()) => {
                let sent_unix = unix_now_secs().max(now_unix);
                self.evaluator.lock().mark_channel_delivered(
                    &action.key,
                    action.notification.lifecycle,
                    ChannelMask::WEBHOOK,
                    action.target_channels,
                    sent_unix,
                );
                let mut stats = self.stats.lock();
                stats.total_sent = stats.total_sent.saturating_add(1);
                stats.last_sent_unix = sent_unix;
                stats.last_event = Some(event_tag.to_owned());
                stats.last_error = None;
            }
            Err(err_msg) => {
                self.record_webhook_failure(action, now_unix, raw_url, event_tag, err_msg);
            }
        }
    }

    async fn dispatch_email_action(
        &self,
        config: &SilkGateConfig,
        action: &PendingAlertAction,
        now_unix: u64,
        event_tag: &str,
    ) {
        let nonce_id = self.mail_nonce_seq.fetch_add(1, Ordering::Relaxed);
        let params = match prepare_background_smtp_params(config, &action.notification, nonce_id) {
            Ok(p) => p,
            Err(err_msg) => {
                self.record_email_failure(action, now_unix, event_tag, err_msg);
                return;
            }
        };
        match deliver_smtp_email(params).await {
            Ok(()) => {
                let sent_unix = unix_now_secs().max(now_unix);
                self.evaluator.lock().mark_channel_delivered(
                    &action.key,
                    action.notification.lifecycle,
                    ChannelMask::EMAIL,
                    action.target_channels,
                    sent_unix,
                );
                let mut stats = self.stats.lock();
                stats.email_sent = stats.email_sent.saturating_add(1);
                stats.last_sent_unix = sent_unix;
                stats.last_event = Some(event_tag.to_owned());
                stats.last_email_error = None;
            }
            Err(err_msg) => {
                self.record_email_failure(action, now_unix, event_tag, err_msg);
            }
        }
    }

    fn record_webhook_failure(
        &self,
        action: &PendingAlertAction,
        now_unix: u64,
        raw_url: &str,
        event_tag: &str,
        err_msg: String,
    ) {
        let masked = redact_webhook_url_for_display(raw_url);
        eprintln!("alert webhook delivery failed ({event_tag} -> {masked}): {err_msg}");
        self.evaluator.lock().mark_channel_delivery_failed(
            &action.key,
            ChannelMask::WEBHOOK,
            now_unix,
        );
        let mut stats = self.stats.lock();
        stats.total_failed = stats.total_failed.saturating_add(1);
        stats.last_event = Some(event_tag.to_owned());
        stats.last_error = Some(err_msg);
    }

    fn record_email_failure(
        &self,
        action: &PendingAlertAction,
        now_unix: u64,
        event_tag: &str,
        err_msg: String,
    ) {
        eprintln!("alert SMTP email delivery failed ({event_tag}): {err_msg}");
        self.evaluator.lock().mark_channel_delivery_failed(
            &action.key,
            ChannelMask::EMAIL,
            now_unix,
        );
        let mut stats = self.stats.lock();
        stats.email_failed = stats.email_failed.saturating_add(1);
        stats.last_event = Some(event_tag.to_owned());
        stats.last_email_error = Some(err_msg);
    }
}

fn resolve_test_secret(
    config: &SilkGateConfig,
    req: &AlertTestRequest,
    target_url: &str,
    using_implicit_saved_url: bool,
) -> Result<Option<Zeroizing<String>>, AlertTestError> {
    if let Some(inline_secret) = req
        .secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_alert_secret(inline_secret)
            .map_err(|err| AlertTestError::InvalidInput(err.to_string()))?;
        return Ok(Some(Zeroizing::new(inline_secret.to_owned())));
    }

    if req.use_saved_secret || using_implicit_saved_url {
        let saved_canon = config
            .alerts
            .normalized_webhook_url()
            .and_then(canonical_webhook_target);
        let target_canon = canonical_webhook_target(target_url);
        let same_destination = saved_canon.is_some() && saved_canon == target_canon;
        if same_destination {
            return Ok(config.alerts.effective_secret());
        }
        if req.use_saved_secret && config.alerts.has_secret() {
            return Err(AlertTestError::InvalidInput(String::from(
                "re-enter the signing secret when testing an unsaved webhook URL",
            )));
        }
    }
    Ok(None)
}

fn collect_merged_cert_observations(
    config: &SilkGateConfig,
    acme: &AcmeManager,
    tls_listener: &ListenerTlsReloadHandle,
) -> Vec<CertHealthObservation> {
    let mut certs = acme.cert_health_observations(config);
    for manual in tls_listener.manual_cert_health_observations() {
        if !certs
            .iter()
            .any(|existing| existing.domain.eq_ignore_ascii_case(&manual.domain))
        {
            certs.push(manual);
        }
    }
    certs
}

/// Spawns the cold-path anomaly monitor task (`10s` default polling interval, `0` request hot-path cost).
pub fn spawn_alert_monitor_loop(
    store: Arc<ConfigStore>,
    metrics: Arc<GatewayMetrics>,
    acme: Arc<AcmeManager>,
    tls_listener: ListenerTlsReloadHandle,
    alerts: Arc<AlertDispatcher>,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    spawn_alert_monitor_loop_with_interval(
        store,
        metrics,
        acme,
        tls_listener,
        alerts,
        DEFAULT_ALERT_POLL_INTERVAL,
        shutdown_rx,
    )
}

/// Spawns the cold-path anomaly monitor task with a custom tick `poll_interval` (used by E2E tests).
pub fn spawn_alert_monitor_loop_with_interval(
    store: Arc<ConfigStore>,
    metrics: Arc<GatewayMetrics>,
    acme: Arc<AcmeManager>,
    tls_listener: ListenerTlsReloadHandle,
    alerts: Arc<AlertDispatcher>,
    poll_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let _ = interval.tick().await;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = alerts.wake_notify.notified() => {
                    alerts
                        .evaluate_and_dispatch_once(&store, &metrics, &acme, &tls_listener)
                        .await;
                }
                _ = interval.tick() => {
                    alerts
                        .evaluate_and_dispatch_once(&store, &metrics, &acme, &tls_listener)
                        .await;
                }
            }
        }
    })
}
