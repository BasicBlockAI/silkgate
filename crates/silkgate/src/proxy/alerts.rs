//! Cold-path anomaly alert supervisor, IMDS-blocking outbound webhook dispatcher (`0` redirects),
//! runtime delivery telemetry, and `POST /api/alerts/test` origin-bound secret verification.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, watch};
use tower_service::Service;
use zeroize::{Zeroize, Zeroizing};

use super::acme_manager::AcmeManager;
use super::admin_mount::{unix_now_ms, unix_now_secs};
use super::sni_tls::ListenerTlsReloadHandle;
use crate::config::alerts::{resolve_effective_alert_locale, validate_alert_secret};
use crate::config::{ConfigStore, SilkGateConfig, UiLocale};
use crate::core::alerts::{
    AlertEvaluationInput, AlertEvaluator, CertHealthObservation, PendingAlertAction,
};
use crate::core::alerts_format::{
    AlertNotification, PreparedWebhookRequest, WebhookFormat, canonical_webhook_target,
    is_forbidden_webhook_ip, is_official_public_bot_host, prepare_webhook_request,
    redact_webhook_url_for_display, verify_webhook_response,
};
use crate::core::bot_feeds::is_safe_remote_public_ip;
use crate::core::metrics::GatewayMetrics;

/// Default cold-path evaluation interval (`10 seconds`).
pub const DEFAULT_ALERT_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Outbound HTTP webhook connect + response timeout (`5 seconds`).
const WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum response body read from a webhook endpoint (`16 KiB`).
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 16 * 1024;

/// Minimum interval between interactive `POST /api/alerts/test` calls (`800 ms`).
const MIN_TEST_ALERT_INTERVAL: Duration = Duration::from_millis(800);

/// Socket-level DNS resolver for outbound webhook calls that unconditionally blocks cloud instance
/// metadata (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`) and prevents
/// official public bot domains (`open.feishu.cn`, `api.telegram.org`, etc.) from resolving to private IPs.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WebhookDnsResolver;

impl Service<Name> for WebhookDnsResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if resolved.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "webhook DNS resolution returned zero addresses",
                ));
            }
            if resolved
                .iter()
                .any(|addr| is_forbidden_webhook_ip(addr.ip()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked webhook connection to link-local, cloud metadata, or reserved IP",
                ));
            }
            if is_official_public_bot_host(&host)
                && resolved
                    .iter()
                    .any(|addr| !is_safe_remote_public_ip(addr.ip()))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked official bot webhook domain resolving to non-public IP",
                ));
            }
            Ok(resolved.into_iter())
        })
    }
}

type WebhookHttpClient = Client<HttpsConnector<HttpConnector<WebhookDnsResolver>>, Full<Bytes>>;

fn build_webhook_http_client() -> WebhookHttpClient {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut connector = HttpConnector::new_with_resolver(WebhookDnsResolver);
    connector.enforce_http(false);
    connector.set_nodelay(true);
    connector.set_connect_timeout(Some(Duration::from_secs(4)));

    let https = HttpsConnectorBuilder::new()
        .with_native_roots()
        .unwrap_or_else(|_| {
            HttpsConnectorBuilder::new().with_tls_config(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            )
        })
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(connector);

    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(2)
        .build(https)
}

/// Live webhook delivery health projected in `GET /api/config`.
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
    /// Unix timestamp (seconds) of the last successful delivery (`0` if none yet).
    pub last_sent_unix: u64,
    /// Event identifier (`"origin_5xx"`, `"block_spike"`, `"tls_cert"`, `"test"`) of the last attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event: Option<String>,
    /// Sanitized error message from the most recent delivery failure (`None` when last delivery succeeded).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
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

/// Categorized errors returned by [`AlertDispatcher::send_test_alert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertTestError {
    /// Another test webhook is currently in flight (`HTTP 409`).
    InProgress,
    /// Test endpoint clicked faster than `MIN_TEST_ALERT_INTERVAL` (`HTTP 429`).
    RateLimited,
    /// Missing/malformed URL, secret validation failure, or cross-origin saved-secret mismatch (`HTTP 400`).
    InvalidInput(String),
    /// Network timeout, TLS error, non-2xx HTTP status, or platform JSON error code (`HTTP 502`).
    DeliveryFailed(String),
}

#[derive(Debug, Default, Clone)]
struct DeliveryRuntimeStats {
    total_sent: u64,
    total_failed: u64,
    last_sent_unix: u64,
    last_event: Option<String>,
    last_error: Option<String>,
}

/// Shared cold-path anomaly evaluator and non-redirecting webhook HTTP client.
pub struct AlertDispatcher {
    client: WebhookHttpClient,
    evaluator: Mutex<AlertEvaluator>,
    stats: Mutex<DeliveryRuntimeStats>,
    test_semaphore: Semaphore,
    last_test_at: Mutex<Option<Instant>>,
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
            last_sent_unix: stats.last_sent_unix,
            last_event: stats.last_event,
            last_error: stats.last_error,
        }
    }

    /// Clears active incident state (called when telemetry counters are manually reset).
    pub fn reset_incidents(&self) {
        self.evaluator.lock().reset();
    }

    /// Wakes the background monitor after a `silkgate.toml` hot-reload or Admin policy update.
    pub fn notify_config_changed(&self, config: &SilkGateConfig) {
        if !config.alerts.enabled {
            self.evaluator.lock().reset();
        }
        self.wake_notify.notify_one();
    }

    /// Sends a live test probe (`POST /api/alerts/test`), enforcing strict saved-secret URL binding.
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

        {
            let mut last_guard = self.last_test_at.lock();
            let now_inst = Instant::now();
            if let Some(prev) = *last_guard
                && now_inst.duration_since(prev) < MIN_TEST_ALERT_INTERVAL
            {
                return Err(AlertTestError::RateLimited);
            }
            *last_guard = Some(now_inst);
        }

        match self.deliver_prepared(&prepared).await {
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

    /// Runs a single cold-path evaluation tick and dispatches any due notifications asynchronously.
    pub async fn evaluate_and_dispatch_once(
        &self,
        store: &ConfigStore,
        metrics: &GatewayMetrics,
        acme: &AcmeManager,
        tls_listener: &ListenerTlsReloadHandle,
    ) {
        let config = store.load();
        let Some(raw_url) = config
            .alerts
            .normalized_webhook_url()
            .filter(|_| config.alerts.enabled)
            .map(str::to_owned)
        else {
            let mut eval = self.evaluator.lock();
            if eval.active_incident_count() > 0 {
                eval.reset();
            }
            return;
        };
        let target_url = Zeroizing::new(raw_url);
        let secret = config.alerts.effective_secret();
        let configured_format = config.alerts.format;
        let thresholds = config.alerts.to_thresholds(config.admin.default_locale);
        let has_configured_sites = !config.sites.is_empty();

        let now_unix = unix_now_secs().max(1);
        let trends = metrics.trends_snapshot(now_unix);
        let certs = collect_merged_cert_observations(&config, acme, tls_listener);
        drop(config);

        let pending_actions: Vec<PendingAlertAction> = {
            let mut eval = self.evaluator.lock();
            eval.evaluate(AlertEvaluationInput {
                now_unix,
                thresholds,
                trends: &trends,
                has_configured_sites,
                certs: &certs,
            })
        };

        for action in pending_actions {
            let ts_ms = unix_now_ms().max(now_unix.saturating_mul(1_000));
            let event_tag = format!(
                "{}:{}",
                action.notification.event.as_str(),
                action.notification.lifecycle.as_str()
            );
            let prepared = match prepare_webhook_request(
                &target_url,
                secret.as_deref().map(String::as_str),
                configured_format,
                &action.notification,
                ts_ms,
            ) {
                Ok(req) => req,
                Err(err_msg) => {
                    self.record_background_failure(
                        &action,
                        now_unix,
                        &target_url,
                        event_tag,
                        err_msg,
                    );
                    continue;
                }
            };

            match self.deliver_prepared(&prepared).await {
                Ok(()) => {
                    let sent_unix = unix_now_secs().max(now_unix);
                    self.evaluator.lock().mark_delivered(
                        &action.key,
                        action.notification.lifecycle,
                        sent_unix,
                    );
                    let mut stats = self.stats.lock();
                    stats.total_sent = stats.total_sent.saturating_add(1);
                    stats.last_sent_unix = sent_unix;
                    stats.last_event = Some(event_tag);
                    stats.last_error = None;
                }
                Err(err_msg) => {
                    self.record_background_failure(
                        &action,
                        now_unix,
                        &target_url,
                        event_tag,
                        err_msg,
                    );
                }
            }
        }
    }

    fn record_background_failure(
        &self,
        action: &PendingAlertAction,
        now_unix: u64,
        raw_url: &str,
        event_tag: String,
        err_msg: String,
    ) {
        let masked = redact_webhook_url_for_display(raw_url);
        eprintln!("alert webhook delivery failed ({event_tag} -> {masked}): {err_msg}");
        self.evaluator
            .lock()
            .mark_delivery_failed(&action.key, now_unix);
        let mut stats = self.stats.lock();
        stats.total_failed = stats.total_failed.saturating_add(1);
        stats.last_event = Some(event_tag);
        stats.last_error = Some(err_msg);
    }

    async fn deliver_prepared(&self, prepared: &PreparedWebhookRequest) -> Result<(), String> {
        let uri: Uri = prepared
            .target_url
            .parse()
            .map_err(|_| String::from("malformed target webhook URI"))?;

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(
                header::USER_AGENT,
                concat!("SilkGate-Alerts/", env!("CARGO_PKG_VERSION")),
            );

        for (name_str, val_str) in &prepared.headers {
            let name = HeaderName::from_bytes(name_str.as_bytes())
                .map_err(|_| String::from("invalid webhook signature header name"))?;
            let val = HeaderValue::from_str(val_str)
                .map_err(|_| String::from("invalid webhook signature header value"))?;
            builder = builder.header(name, val);
        }

        let request = builder
            .body(Full::new(Bytes::copy_from_slice(&prepared.body)))
            .map_err(|err| format!("failed to construct webhook request: {err}"))?;

        let response = tokio::time::timeout(WEBHOOK_REQUEST_TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| String::from("webhook request timed out after 5s"))?
            .map_err(|err| format!("webhook connection failed: {err}"))?;

        let status_code = response.status().as_u16();
        let limited = Limited::new(response.into_body(), MAX_WEBHOOK_RESPONSE_BYTES);
        let collected = tokio::time::timeout(WEBHOOK_REQUEST_TIMEOUT, limited.collect())
            .await
            .map_err(|_| String::from("webhook response body timed out"))?
            .map_err(|_| String::from("webhook response body exceeded 16 KiB limit"))?;

        verify_webhook_response(prepared.resolved_format, status_code, &collected.to_bytes())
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
    let tick_duration = poll_interval.max(Duration::from_millis(100));
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = alerts.wake_notify.notified() => {}
                () = tokio::time::sleep(tick_duration) => {}
            }
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = alerts.evaluate_and_dispatch_once(&store, &metrics, &acme, &tls_listener) => {}
            }
        }
    })
}
